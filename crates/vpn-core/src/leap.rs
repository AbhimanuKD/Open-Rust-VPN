use crate::errors::{Result, VpnError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

/// Official public RiseupVPN LEAP/Bitmask `eip-service.json` endpoint (no account required).
pub const RISEUP_EIP_SERVICE_URL: &str =
    "https://api.black.riseup.net/3/config/eip-service.json";

/// Official public CalyxVPN LEAP/Bitmask `eip-service.json` endpoint (no account required).
pub const CALYX_EIP_SERVICE_URL: &str =
    "https://api.calyx.net/3/config/eip-service.json";

/// A single gateway entry parsed from a LEAP `eip-service.json` document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeapGateway {
    pub host: String,
    pub ip_address: String,
    pub location: String,
    pub transports: Vec<String>,
}

/// Country/location summary aggregated from a LEAP gateway list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeapLocationSummary {
    pub location: String,
    pub gateway_count: usize,
}

#[derive(Debug, Deserialize)]
struct RawEipService {
    #[serde(default)]
    gateways: Vec<RawGateway>,
}

#[derive(Debug, Deserialize)]
struct RawGateway {
    #[serde(default)]
    host: String,
    #[serde(default)]
    ip_address: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    capabilities: RawCapabilities,
}

#[derive(Debug, Default, Deserialize)]
struct RawCapabilities {
    #[serde(default)]
    transport: Vec<RawTransport>,
}

#[derive(Debug, Deserialize)]
struct RawTransport {
    #[serde(default, rename = "type")]
    kind: String,
}

/// Parses a LEAP/Bitmask `eip-service.json` payload into normalized gateways.
/// Skips entries missing a host or IP address and deduplicates transport names.
pub fn parse_eip_service_json(raw: &str) -> Result<Vec<LeapGateway>> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    let doc: RawEipService = serde_json::from_str(trimmed)
        .map_err(|e| VpnError::Config(format!("Invalid LEAP eip-service.json: {e}")))?;

    let mut out = Vec::new();
    for gw in doc.gateways {
        let host = gw.host.trim().to_string();
        let ip = gw.ip_address.trim().to_string();
        if host.is_empty() || ip.is_empty() {
            continue;
        }
        let location = if gw.location.trim().is_empty() {
            "unknown".to_string()
        } else {
            gw.location.trim().to_lowercase()
        };
        let mut transports: Vec<String> = gw
            .capabilities
            .transport
            .into_iter()
            .map(|t| t.kind.trim().to_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        transports.sort();
        transports.dedup();
        out.push(LeapGateway {
            host,
            ip_address: ip,
            location,
            transports,
        });
    }
    Ok(out)
}

/// Groups LEAP gateways by normalized location code and returns counts sorted by name.
pub fn summarize_leap_locations(gateways: &[LeapGateway]) -> Vec<LeapLocationSummary> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for gw in gateways {
        *counts.entry(gw.location.clone()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|(location, gateway_count)| LeapLocationSummary {
            location,
            gateway_count,
        })
        .collect()
}

/// Fetches and parses a LEAP `eip-service.json` endpoint with a bounded timeout.
pub async fn fetch_leap_gateways(url: &str, timeout_secs: u64) -> Result<Vec<LeapGateway>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("open-rust-vpn/0.1")
        .build()
        .map_err(|e| VpnError::Config(format!("HTTP client error: {e}")))?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| VpnError::Config(format!("Could not reach LEAP endpoint {url}: {e}")))?;
    if !resp.status().is_success() {
        return Err(VpnError::Config(format!(
            "LEAP endpoint returned HTTP {}.",
            resp.status()
        )));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| VpnError::Config(format!("Failed reading LEAP gateway list: {e}")))?;
    parse_eip_service_json(&body)
}

/// Queries all built-in free LEAP providers (RiseupVPN, CalyxVPN) and returns the first
/// non-empty gateway list found, or a combined error if all are unreachable.
pub async fn fetch_any_free_leap_gateways(timeout_secs: u64) -> Result<Vec<LeapGateway>> {
    let mut last_err = String::new();
    for url in [RISEUP_EIP_SERVICE_URL, CALYX_EIP_SERVICE_URL] {
        match fetch_leap_gateways(url, timeout_secs).await {
            Ok(gws) if !gws.is_empty() => return Ok(gws),
            Ok(_) => {
                last_err = format!("LEAP endpoint {url} returned no gateways.");
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    Err(VpnError::Config(if last_err.is_empty() {
        "All free LEAP providers were unreachable.".to_string()
    } else {
        last_err
    }))
}
