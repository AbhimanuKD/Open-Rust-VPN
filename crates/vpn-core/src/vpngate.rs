use crate::engine::CountryInfo;
use crate::errors::{Result, VpnError};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Official VPN Gate CSV endpoint (University of Tsukuba academic project).
pub const VPNGATE_CSV_URL: &str = "https://www.vpngate.net/api/iphone/";

/// Minimum cache lifetime before refreshing the server list (Section 31.2).
pub const VPNGATE_CACHE_TTL_SECS: u64 = 600;

/// One volunteer relay server parsed from the VPN Gate CSV feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnGateServer {
    pub host_name: String,
    pub ip: String,
    pub score: u64,
    pub ping_ms: Option<u32>,
    pub speed_bps: u64,
    pub country_long: String,
    pub country_short: String,
    pub num_sessions: u32,
    pub uptime_ms: u64,
    pub total_users: u64,
    pub total_traffic: u64,
    pub log_type: String,
    pub operator: String,
    pub message: String,
    pub openvpn_config_base64: String,
}

impl VpnGateServer {
    /// Decodes the base64 OpenVPN profile and appends OpenVPN 2.6+ cipher fallback
    /// directives so legacy `AES-128-CBC` VPN Gate relays negotiate cleanly.
    pub fn decoded_openvpn_config(&self) -> Result<String> {
        let cleaned: String = self
            .openvpn_config_base64
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .map_err(|e| {
                VpnError::VpnGateParse(format!("Invalid base64 config for {}: {e}", self.host_name))
            })?;
        let raw = String::from_utf8(bytes).map_err(|e| {
            VpnError::VpnGateParse(format!(
                "Config is not valid UTF-8 for {}: {e}",
                self.host_name
            ))
        })?;

        Ok(patch_openvpn_26_ciphers(&raw))
    }

    /// Plain-language operator & logging summary required by Section 48.2.
    pub fn operator_summary(&self) -> String {
        let op = if self.operator.is_empty() {
            "Unknown volunteer"
        } else {
            &self.operator
        };
        let log = if self.log_type.is_empty() {
            "Unknown logging policy"
        } else {
            &self.log_type
        };
        format!("Operator: {op} | Log policy: {log}")
    }
}

/// Appends OpenVPN 2.6+ data-cipher negotiation fallback if not already present.
pub fn patch_openvpn_26_ciphers(ovpn: &str) -> String {
    if ovpn.contains("data-ciphers-fallback") {
        return ovpn.to_string();
    }
    let mut patched = ovpn.trim_end().to_string();
    patched.push_str(
        "\n\n# Added for OpenVPN 2.6+ compatibility with VPN Gate legacy CBC relays\n\
         data-ciphers AES-128-CBC:AES-256-CBC:AES-128-GCM:AES-256-GCM\n\
         data-ciphers-fallback AES-128-CBC\n",
    );
    patched
}

/// Splits a single RFC-4180 CSV line while respecting quoted fields and `""` escapes.
fn parse_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    current.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = false;
                }
            }
            '"' if !in_quotes && current.trim().is_empty() => {
                current.clear();
                in_quotes = true;
            }
            ',' if !in_quotes => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            other => current.push(other),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

/// Parses the raw VPN Gate CSV payload (`*vpn_servers`, `#HostName,...`, trailing `*`).
pub fn parse_vpngate_csv(csv_text: &str) -> Result<Vec<VpnGateServer>> {
    let mut servers = Vec::new();
    let mut saw_header = false;

    for raw_line in csv_text.lines() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line == "*" || line == "*vpn_servers" {
            continue;
        }
        if line.starts_with("#HostName") || line.starts_with("HostName,") {
            saw_header = true;
            continue;
        }
        if line.starts_with('#') || line.starts_with('*') {
            continue;
        }

        let cols = parse_csv_row(line);
        if cols.len() < 15 {
            continue;
        }
        let openvpn_b64 = cols[14].trim();
        if openvpn_b64.is_empty() {
            continue;
        }

        servers.push(VpnGateServer {
            host_name: cols[0].clone(),
            ip: cols[1].clone(),
            score: cols[2].parse().unwrap_or(0),
            ping_ms: cols[3].parse().ok(),
            speed_bps: cols[4].parse().unwrap_or(0),
            country_long: cols[5].clone(),
            country_short: cols[6].to_uppercase(),
            num_sessions: cols[7].parse().unwrap_or(0),
            uptime_ms: cols[8].parse().unwrap_or(0),
            total_users: cols[9].parse().unwrap_or(0),
            total_traffic: cols[10].parse().unwrap_or(0),
            log_type: cols[11].clone(),
            operator: cols[12].clone(),
            message: cols[13].clone(),
            openvpn_config_base64: openvpn_b64.to_string(),
        });
    }

    if !saw_header && servers.is_empty() {
        return Err(VpnError::VpnGateParse(
            "Input does not look like a VPN Gate CSV list.".to_string(),
        ));
    }

    Ok(servers)
}

/// Filters servers by 2-letter country code and returns up to `limit` best candidates
/// sorted by lowest ping (if known) then highest throughput.
pub fn top_servers_for_country(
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
        let ping_a = a.ping_ms.unwrap_or(u32::MAX);
        let ping_b = b.ping_ms.unwrap_or(u32::MAX);
        ping_a
            .cmp(&ping_b)
            .then_with(|| b.speed_bps.cmp(&a.speed_bps))
            .then_with(|| b.score.cmp(&a.score))
    });

    matches.truncate(limit);
    matches
}

/// Summarizes available countries and server counts from a parsed VPN Gate list.
pub fn summarize_countries(servers: &[VpnGateServer]) -> Vec<CountryInfo> {
    let mut map: BTreeMap<String, (String, usize, u64, Option<u32>)> = BTreeMap::new();
    for s in servers {
        if s.country_short.trim().is_empty() {
            continue;
        }
        let entry = map
            .entry(s.country_short.clone())
            .or_insert_with(|| (s.country_long.clone(), 0, 0, None));
        entry.1 += 1;
        if s.speed_bps > entry.2 {
            entry.2 = s.speed_bps;
        }
        if let Some(ping) = s.ping_ms {
            entry.3 = Some(match entry.3 {
                Some(best) => best.min(ping),
                None => ping,
            });
        }
    }
    map.into_iter()
        .map(|(code, (name, server_count, max_bps, best_ping_ms))| {
            let best_speed_mbps = if max_bps > 0 {
                Some(((max_bps as f64 / 1_000_000.0) * 10.0).round() / 10.0)
            } else {
                None
            };
            CountryInfo {
                code,
                name,
                server_count,
                best_speed_mbps,
                best_ping_ms,
            }
        })
        .collect()
}
