use crate::config::atomic_write;
use crate::errors::{Result, VpnError};
use crate::vpngate::{parse_vpngate_csv, VpnGateServer, VPNGATE_CACHE_TTL_SECS, VPNGATE_CSV_URL};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Third-party public VPN Gate CSV mirror used as fallback / supplement (Blueprint Section 48.1).
pub const VPNGATE_MIRROR_CSV_URL: &str =
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv";

/// Global CDN mirror (jsDelivr) for the same automated VPN Gate snapshot, resistant to GitHub raw blocks.
pub const VPNGATE_CDN_MIRROR_CSV_URL: &str =
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/data/vpngate.csv";

/// Maximum age before an unseen cached relay is evicted (24 hours).
pub const RELAY_STALE_EVICT_SECS: u64 = 24 * 60 * 60;

/// Maximum number of unique relays retained when merging official, mirror, and cached slices.
const MAX_MERGED_RELAYS: usize = 500;

/// Merges two relay lists, deduplicating by IP address while keeping `primary` order first.
fn merge_unique_by_ip(
    primary: Vec<VpnGateServer>,
    extra: Vec<VpnGateServer>,
    cap: usize,
) -> Vec<VpnGateServer> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity((primary.len() + extra.len()).min(cap));
    for server in primary.into_iter().chain(extra) {
        if out.len() >= cap {
            break;
        }
        if server.ip.is_empty() {
            continue;
        }
        if seen.insert(server.ip.clone()) {
            out.push(server);
        }
    }
    out
}

/// On-disk cache format stored in `cache/vpngate.json` (Section 33).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnGateCache {
    pub fetched_at_unix: u64,
    pub source: String,
    pub servers: Vec<VpnGateServer>,
    #[serde(default)]
    pub last_seen_by_ip: HashMap<String, u64>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Drops cached relays that have not appeared in a live feed within `max_age_secs`.
pub fn evict_stale_relays(
    servers: Vec<VpnGateServer>,
    last_seen_by_ip: &mut HashMap<String, u64>,
    now: u64,
    max_age_secs: u64,
) -> Vec<VpnGateServer> {
    let kept = servers
        .into_iter()
        .filter(|s| {
            last_seen_by_ip
                .get(&s.ip)
                .is_none_or(|&seen| now.saturating_sub(seen) <= max_age_secs)
        })
        .collect();
    last_seen_by_ip.retain(|_, &mut seen| now.saturating_sub(seen) <= max_age_secs);
    kept
}

impl VpnGateCache {
    pub fn is_fresh(&self, ttl_secs: u64) -> bool {
        now_unix().saturating_sub(self.fetched_at_unix) < ttl_secs
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(path)?;
        let cache: Self = serde_json::from_str(&text)
            .map_err(|e| VpnError::VpnGateParse(format!("Invalid cache JSON: {e}")))?;
        Ok(Some(cache))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string(self)
            .map_err(|e| VpnError::VpnGateParse(format!("Could not serialize cache: {e}")))?;
        atomic_write(path, &text)
    }
}

async fn fetch_csv_url(client: &reqwest::Client, url: &str) -> Result<Vec<VpnGateServer>> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| VpnError::VpnGateParse(format!("Could not reach {url}: {e}")))?;
    if !resp.status().is_success() {
        return Err(VpnError::VpnGateParse(format!(
            "{url} returned HTTP {}",
            resp.status()
        )));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| VpnError::VpnGateParse(format!("Failed reading response from {url}: {e}")))?;
    let parsed = parse_vpngate_csv(&body)?;
    if parsed.is_empty() {
        return Err(VpnError::VpnGateParse(format!(
            "{url} returned an empty or invalid VPN Gate CSV list."
        )));
    }
    Ok(parsed)
}

/// Fetches the live VPN Gate CSV list (official HTTPS -> HTTP fallback) and merges unique
/// relays from the public mirror so rotating slices cover more countries.
pub async fn fetch_vpngate_live(timeout_secs: u64) -> Result<Vec<VpnGateServer>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("Mozilla/5.0 (compatible; open-rust-vpn/0.1)")
        .build()
        .map_err(|e| VpnError::VpnGateParse(format!("HTTP client error: {e}")))?;

    let mut last_err = String::new();
    let mut official = Vec::new();
    for url in [VPNGATE_CSV_URL, "http://www.vpngate.net/api/iphone/"] {
        match fetch_csv_url(&client, url).await {
            Ok(parsed) => {
                official = parsed;
                break;
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }

    let mut mirror = Vec::new();
    for url in [VPNGATE_CDN_MIRROR_CSV_URL, VPNGATE_MIRROR_CSV_URL] {
        match fetch_csv_url(&client, url).await {
            Ok(parsed) => {
                mirror = parsed;
                break;
            }
            Err(e) => {
                if official.is_empty() {
                    last_err = e.to_string();
                }
            }
        }
    }

    let merged = merge_unique_by_ip(official, mirror, MAX_MERGED_RELAYS);
    if merged.is_empty() {
        return Err(VpnError::VpnGateParse(if last_err.is_empty() {
            "All VPN Gate sources returned empty results.".to_string()
        } else {
            last_err
        }));
    }

    Ok(merged)
}

/// Returns cached VPN Gate relays when fresh (>= 10 min TTL), otherwise fetches live
/// and merges unique relays with any previously cached entries (capped at 500) so
/// rotating slices accumulate more countries over time. Never overwrites a larger valid
/// cache with a smaller transient partial fetch.
pub async fn load_or_fetch_vpngate(cache_path: &Path) -> Result<(Vec<VpnGateServer>, bool)> {
    let existing = VpnGateCache::load(cache_path).unwrap_or(None);
    if let Some(ref c) = existing {
        if c.is_fresh(VPNGATE_CACHE_TTL_SECS) && !c.servers.is_empty() {
            return Ok((c.servers.clone(), true));
        }
    }

    match fetch_vpngate_live(20).await {
        Ok(fetched) => {
            let now = now_unix();
            let mut last_seen = existing
                .as_ref()
                .map(|c| c.last_seen_by_ip.clone())
                .unwrap_or_default();
            for s in &fetched {
                if !s.ip.is_empty() {
                    last_seen.insert(s.ip.clone(), now);
                }
            }
            let previous = existing
                .as_ref()
                .map(|c| c.servers.clone())
                .unwrap_or_default();
            let fresh_previous =
                evict_stale_relays(previous, &mut last_seen, now, RELAY_STALE_EVICT_SECS);
            let merged = merge_unique_by_ip(fetched, fresh_previous, MAX_MERGED_RELAYS);
            let cache = VpnGateCache {
                fetched_at_unix: now,
                source: VPNGATE_CSV_URL.to_string(),
                servers: merged.clone(),
                last_seen_by_ip: last_seen,
            };
            let _ = cache.save(cache_path);
            Ok((merged, false))
        }
        Err(err) => {
            if let Some(c) = existing {
                if !c.servers.is_empty() {
                    return Ok((c.servers, true));
                }
            }
            Err(err)
        }
    }
}
