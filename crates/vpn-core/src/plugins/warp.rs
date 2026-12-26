use crate::engine::{CountryInfo, Engine, EngineMode, EngineStatus, PrivacyLevel, SpeedReport};
use crate::errors::{Result, VpnError};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

/// Official Cloudflare trace endpoint for verifying real IP, country, and WARP status.
pub const CLOUDFLARE_TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

/// Parsed result returned by Cloudflare's official `/cdn-cgi/trace` endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloudflareTrace {
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp: String,
    pub tls: String,
}

impl CloudflareTrace {
    pub fn is_warp_active(&self) -> bool {
        self.warp.eq_ignore_ascii_case("on") || self.warp.eq_ignore_ascii_case("plus")
    }
}

/// Parses key=value lines from `https://www.cloudflare.com/cdn-cgi/trace`.
pub fn parse_cloudflare_trace(text: &str) -> CloudflareTrace {
    let mut trace = CloudflareTrace::default();
    for line in text.lines() {
        if let Some((key, val)) = line.split_once('=') {
            match key.trim() {
                "ip" => trace.ip = val.trim().to_string(),
                "loc" => trace.loc = val.trim().to_uppercase(),
                "colo" => trace.colo = val.trim().to_uppercase(),
                "warp" => trace.warp = val.trim().to_lowercase(),
                "tls" => trace.tls = val.trim().to_string(),
                _ => {}
            }
        }
    }
    trace
}

/// Fetches live IP, country, and Cloudflare WARP status from Cloudflare's trace endpoint.
pub async fn fetch_cloudflare_trace() -> Result<CloudflareTrace> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("open-rust-vpn/0.1")
        .build()
        .map_err(|e| VpnError::Config(format!("HTTP client error: {e}")))?;

    let resp = client
        .get(CLOUDFLARE_TRACE_URL)
        .send()
        .await
        .map_err(|e| VpnError::Config(format!("Could not reach Cloudflare trace: {e}")))?;

    if !resp.status().is_success() {
        return Err(VpnError::Config(format!(
            "Cloudflare trace returned HTTP {}.",
            resp.status()
        )));
    }

    let text = resp
        .text()
        .await
        .map_err(|e| VpnError::Config(format!("Failed reading Cloudflare trace: {e}")))?;

    Ok(parse_cloudflare_trace(&text))
}

/// Finds the official Cloudflare `warp-cli` binary in standard install locations first, then PATH.
pub fn find_warp_cli() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for standard in [
            r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
            r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
        ] {
            let p = PathBuf::from(standard);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for candidate_name in ["warp-cli.exe", "warp-cli"] {
                let candidate = dir.join(candidate_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Official Cloudflare WARP engine adapter.
/// Uses ONLY the official `warp-cli` binary (within Cloudflare's Terms of Service).
/// Never extracts WireGuard keys or uses unofficial third-party endpoints.
#[derive(Debug, Default, Clone)]
pub struct CloudflareWarpEngine;

impl CloudflareWarpEngine {
    pub fn new() -> Self {
        Self
    }

    async fn run_cli(args: &[&str]) -> Result<String> {
        let bin = find_warp_cli().ok_or_else(|| VpnError::EngineUnavailable {
            engine: "warp".to_string(),
            hint: "Install official Cloudflare WARP from https://1.1.1.1/.".to_string(),
        })?;
        let mut cmd = Command::new(bin);
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let output = tokio::time::timeout(Duration::from_secs(15), cmd.args(args).output())
            .await
            .map_err(|_| VpnError::EngineUnavailable {
                engine: "warp".to_string(),
                hint: "warp-cli timed out after 15 seconds.".to_string(),
            })?
            .map_err(|e| VpnError::EngineUnavailable {
                engine: "warp".to_string(),
                hint: format!("Failed to run warp-cli: {e}"),
            })?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !output.status.success() {
            return Err(VpnError::EngineUnavailable {
                engine: "warp".to_string(),
                hint: combined.trim().to_string(),
            });
        }
        Ok(combined)
    }
}

#[async_trait]
impl Engine for CloudflareWarpEngine {
    fn name(&self) -> &str {
        "warp"
    }

    async fn is_available(&self) -> bool {
        find_warp_cli().is_some()
    }

    async fn start(&self, _country: Option<&str>) -> Result<()> {
        // Ensure device registration exists if this is a fresh WARP install.
        if let Ok(st) = Self::run_cli(&["status"]).await {
            if st.to_lowercase().contains("registration missing") {
                Self::run_cli(&["registration", "new"]).await?;
            }
        }
        Self::run_cli(&["connect"]).await?;
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        if find_warp_cli().is_some() {
            let _ = Self::run_cli(&["disconnect"]).await;
        }
        Ok(())
    }

    async fn status(&self) -> EngineStatus {
        match Self::run_cli(&["status"]).await {
            Ok(out) => {
                let lower = out.to_lowercase();
                let is_connected = lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| w == "connected");
                let is_connecting = lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|w| w == "connecting");
                if is_connected {
                    EngineStatus::Connected
                } else if is_connecting {
                    EngineStatus::Connecting
                } else {
                    EngineStatus::Off
                }
            }
            Err(_) => EngineStatus::Off,
        }
    }

    async fn measure(&self) -> Result<SpeedReport> {
        Ok(SpeedReport::default())
    }

    async fn list_countries(&self) -> Result<Vec<CountryInfo>> {
        // Official consumer Cloudflare WARP routes to the nearest Cloudflare edge location.
        Ok(Vec::new())
    }

    fn privacy_level(&self) -> PrivacyLevel {
        // Honest rating: Cloudflare encrypts traffic from your ISP, but Cloudflare sees it.
        PrivacyLevel::Medium
    }

    fn supported_modes(&self) -> Vec<EngineMode> {
        vec![EngineMode::Auto, EngineMode::Private]
    }
}
