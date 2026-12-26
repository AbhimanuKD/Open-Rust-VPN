use crate::errors::{Result, VpnError};
use crate::vpngate::VpnGateServer;
use serde::{Deserialize, Serialize};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Creates a background command that never flashes a black console window on Windows.
fn silent_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Temporary Windows VPN profile name managed by Open Rust VPN.
pub const WINDOWS_VPN_PROFILE_NAME: &str = "OpenRustVPN-Relay";

/// Details about a live connected Windows built-in SSTP / L2TP VPN Gate relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveL2tpConnection {
    pub profile_name: String,
    pub protocol: String,
    pub server_ip: String,
    pub host_name: String,
    pub country_code: String,
    pub country_name: String,
    pub operator: String,
    pub log_type: String,
    pub warning: String,
}

/// Validates a VPN Gate hostname contains only safe ASCII characters for PowerShell/rasdial.
fn is_safe_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 128
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Picks the best relays for `country_short`: official `public-vpn-*` relays and highest
/// `score` first (these reliably expose SSTP on TCP port 443), then higher speed.
pub fn ranked_relays_for_country(
    servers: &[VpnGateServer],
    country_short: &str,
    limit: usize,
) -> Vec<VpnGateServer> {
    let target = country_short.trim().to_uppercase();
    let mut matches: Vec<VpnGateServer> = servers
        .iter()
        .filter(|s| s.country_short.eq_ignore_ascii_case(&target))
        .cloned()
        .collect();

    matches.sort_by(|a, b| {
        let a_official = a.host_name.starts_with("public-vpn-");
        let b_official = b.host_name.starts_with("public-vpn-");
        b_official
            .cmp(&a_official)
            .then_with(|| b.speed_bps.cmp(&a.speed_bps))
            .then_with(|| a.ping_ms.unwrap_or(u32::MAX).cmp(&b.ping_ms.unwrap_or(u32::MAX)))
            .then_with(|| b.score.cmp(&a.score))
    });

    matches.truncate(limit);
    matches
}

/// Concurrently probes TCP port `443` (2s timeout, bounded concurrency) on IPv4
/// VPN Gate relays and returns only reachable relays sorted by priority/score.
pub async fn filter_sstp_reachable_relays(servers: &[VpnGateServer]) -> Vec<VpnGateServer> {
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    let mut candidates: Vec<VpnGateServer> = servers
        .iter()
        .filter(|s| s.ip.parse::<std::net::Ipv4Addr>().is_ok())
        .filter(|s| {
            let fqdn = if s.host_name.contains('.') {
                s.host_name.clone()
            } else {
                format!("{}.opengw.net", s.host_name)
            };
            is_safe_hostname(&fqdn)
        })
        .cloned()
        .collect();

    candidates.sort_by(|a, b| {
        let a_official = a.host_name.starts_with("public-vpn-");
        let b_official = b.host_name.starts_with("public-vpn-");
        b_official
            .cmp(&a_official)
            .then_with(|| b.speed_bps.cmp(&a.speed_bps))
            .then_with(|| a.ping_ms.unwrap_or(u32::MAX).cmp(&b.ping_ms.unwrap_or(u32::MAX)))
            .then_with(|| b.score.cmp(&a.score))
    });

    let sem = Arc::new(Semaphore::new(16));
    let mut handles = Vec::with_capacity(candidates.len());
    for server in candidates {
        let permit = sem.clone();
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire_owned().await.ok()?;
            let addr = format!("{}:443", server.ip);
            let open = matches!(
                tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::TcpStream::connect(&addr),
                )
                .await,
                Ok(Ok(_))
            );
            open.then_some(server)
        }));
    }

    let mut reachable = Vec::new();
    for handle in handles {
        if let Ok(Some(server)) = handle.await {
            reachable.push(server);
        }
    }
    reachable
}

/// Translates cryptic Windows SSTP/RasMan error codes into plain English.
pub fn friendly_sstp_error(raw: &str) -> String {
    if raw.contains("-2146762481") {
        "certificate hostname mismatch".to_string()
    } else if raw.contains("-2146762487") {
        "untrusted certificate root".to_string()
    } else if raw.contains("-2146893018") {
        "incompatible SSTP TLS response".to_string()
    } else if raw.contains("-2147014842") {
        "connection closed by relay".to_string()
    } else if raw.contains("756") {
        "Windows VPN service busy (auto-resetting)".to_string()
    } else if raw.contains("720") {
        "Windows Error 720: WAN Miniport (IP) missing TCP/IP binding — reinstall WAN Miniport adapters in Device Manager and restart".to_string()
    } else {
        raw.lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("SSTP dial failed")
            .trim()
            .to_string()
    }
}

/// Removes any `OpenRustVPN-Relay*` Windows VPN profiles and disconnects them cleanly.
/// If Windows RasMan gets stuck (`error 756` / `VPN 817`), restarts `RasMan` once and retries.
pub async fn disconnect_windows_l2tp() -> Result<()> {
    #[cfg(windows)]
    {
        // Purge every profile we may have created (unique names per attempt).
        let ps_purge = format!(
            "Get-VpnConnection | Where-Object {{ $_.Name -like '{prefix}*' }} | Remove-VpnConnection -Force -ErrorAction SilentlyContinue",
            prefix = WINDOWS_VPN_PROFILE_NAME
        );
        let _ = silent_cmd("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_purge])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;

        let ps = format!(
            "if (Get-VpnConnection -Name '{name}' -ErrorAction SilentlyContinue) {{ Remove-VpnConnection -Name '{name}' -Force -ErrorAction Stop }}",
            name = WINDOWS_VPN_PROFILE_NAME
        );
        let out = silent_cmd("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await;

        let needs_reset = match out {
            Ok(ref o) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
                !o.status.success() || text.contains("817") || text.contains("756")
            }
            Err(_) => false,
        };

        if needs_reset {
            let _ = silent_cmd("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Restart-Service RasMan -Force -ErrorAction SilentlyContinue",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            let _ = silent_cmd("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
    }
    Ok(())
}

/// Connects Windows 11's built-in SSTP VPN engine over TCP port 443
/// to the best live VPN Gate relay for `country_short` — zero extra apps needed!
pub async fn connect_windows_l2tp_country(
    servers: &[VpnGateServer],
    country_short: &str,
    max_attempts: usize,
) -> Result<LiveL2tpConnection> {
    #[cfg(not(windows))]
    {
        let _ = (servers, country_short, max_attempts);
        return Err(VpnError::EngineUnavailable {
            engine: "vpngate-windows".to_string(),
            hint: "Built-in Windows VPN runner is Windows-only.".to_string(),
        });
    }

    #[cfg(windows)]
    {
        // Use a unique profile name per connect attempt so Add-VpnConnection never
        // aborts with "This VPN connection has already been created."
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let profile_name = format!("{}-{}", WINDOWS_VPN_PROFILE_NAME, unique);

        let candidates = ranked_relays_for_country(servers, country_short, max_attempts.max(1));
        if candidates.is_empty() {
            return Err(VpnError::NoEngineAvailable);
        }

        // Clean up any stale OpenRustVPN-Relay profiles left by earlier runs.
        let ps_purge = format!(
            "Get-VpnConnection | Where-Object {{ $_.Name -like '{prefix}*' }} | Remove-VpnConnection -Force -ErrorAction SilentlyContinue",
            prefix = WINDOWS_VPN_PROFILE_NAME
        );
        let _ = silent_cmd("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_purge])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;

        let mut errors = Vec::new();
        for server in candidates {
            if server.ip.parse::<std::net::Ipv4Addr>().is_err() {
                continue;
            }
            let fqdn = if server.host_name.contains('.') {
                server.host_name.clone()
            } else {
                format!("{}.opengw.net", server.host_name)
            };
            if !is_safe_hostname(&fqdn) {
                continue;
            }

            // Fast TCP 443 pre-check avoids wasting 18s on relays with closed SSTP ports.
            let tcp_addr = format!("{}:443", server.ip);
            let sstp_open = matches!(
                tokio::time::timeout(
                    Duration::from_millis(2500),
                    tokio::net::TcpStream::connect(&tcp_addr),
                )
                .await,
                Ok(Ok(_))
            );

            if sstp_open {
                let name = profile_name.clone();
                let ps_sstp = format!(
                    "Add-VpnConnection -Name '{name}' -ServerAddress '{host}' \
                     -TunnelType Sstp -EncryptionLevel Optional \
                     -AuthenticationMethod MSChapv2,Pap,Chap -RememberCredential:$false \
                     -Force -ErrorAction Stop",
                    host = fqdn
                );
                let add_out = silent_cmd("powershell")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps_sstp])
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .await;

                let add_ok = match add_out {
                    Ok(ref o) if o.status.success() => true,
                    Ok(ref o) => {
                        let stderr = String::from_utf8_lossy(&o.stderr);
                        let msg = stderr
                            .lines()
                            .find(|l| !l.trim().is_empty())
                            .unwrap_or("Add-VpnConnection failed");
                        errors.push(format!("{}: {}", fqdn, msg.trim()));
                        false
                    }
                    Err(e) => {
                        errors.push(format!("{}: failed to invoke PowerShell ({e})", fqdn));
                        false
                    }
                };

                if add_ok {
                    let mut dial_cmd = silent_cmd("rasdial");
                    dial_cmd
                        .args([name.as_str(), "vpn", "vpn"])
                        .kill_on_drop(true);
                    let dial = tokio::time::timeout(Duration::from_secs(18), dial_cmd.output()).await;
                    if let Ok(Ok(out)) = dial {
                        if out.status.success() {
                            // Verify the tunnel actually came up and owns an IP before
                            // reporting success; rasdial can exit 0 while RasMan hasn't
                            // finished bringing the interface online.
                            let ps_status = format!(
                                "Get-VpnConnection -Name '{name}' | Select-Object -ExpandProperty ConnectionStatus"
                            );
                            let status_out = silent_cmd("powershell")
                                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_status])
                                .stdout(Stdio::piped())
                                .stderr(Stdio::null())
                                .output()
                                .await;
                            let really_connected = match status_out {
                                Ok(ref o) if o.status.success() => {
                                    String::from_utf8_lossy(&o.stdout)
                                        .trim()
                                        .eq_ignore_ascii_case("Connected")
                                }
                                _ => false,
                            };
                            if really_connected {
                                return Ok(LiveL2tpConnection {
                                    profile_name: name,
                                    protocol: "SSTP-443".to_string(),
                                    server_ip: server.ip,
                                    host_name: fqdn,
                                    country_code: server.country_short,
                                    country_name: server.country_long,
                                    operator: server.operator,
                                    log_type: server.log_type,
                                    warning: "Volunteer relay (VPN Gate): run by a stranger. Do not use banking, email, or sensitive passwords. Use HTTPS sites only.".to_string(),
                                });
                            }
                            errors.push(format!(
                                "{}: SSTP dialed but tunnel did not come up",
                                fqdn
                            ));
                        } else {
                            let combined = format!(
                                "{}\n{}",
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr)
                            );
                            errors.push(format!("{}: {}", fqdn, friendly_sstp_error(&combined)));
                        }
                    } else {
                        errors.push(format!("{}: SSTP timed out", fqdn));
                    }
                    // Tear down this attempt's profile before trying the next relay.
                    let ps_drop = format!(
                        "Remove-VpnConnection -Name '{name}' -Force -ErrorAction SilentlyContinue"
                    );
                    let _ = silent_cmd("powershell")
                        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_drop])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
            } else {
                errors.push(format!("{}: port 443 closed", server.ip));
            }
        }

        Err(VpnError::ConnectionFailed(format!(
            "Could not connect to a working {} server right now ({}). Try Japan (JP), which usually has the most active official port-443 relays.",
            country_short.to_uppercase(),
            errors.join(" | ")
        )))
    }
}
