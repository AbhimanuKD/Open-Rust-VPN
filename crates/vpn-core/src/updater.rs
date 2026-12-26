use crate::errors::{Result, VpnError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Current application version taken from Cargo.toml.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default GitHub Releases API endpoint for update checks.
pub const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/AbhimanuKD/Open-Rust-VPN/releases/latest";

/// Strict URL prefix permitted for update asset downloads.
pub const ALLOWED_UPDATE_URL_PREFIX: &str = "https://github.com/AbhimanuKD/Open-Rust-VPN/releases/";

/// Maximum permitted update binary size (100 MB).
pub const MAX_UPDATE_BYTES: usize = 100 * 1024 * 1024;

/// Allowed redirect hosts used by GitHub Releases asset downloads.
const ALLOWED_REDIRECT_PREFIXES: &[&str] = &[
    ALLOWED_UPDATE_URL_PREFIX,
    "https://objects.githubusercontent.com/",
    "https://release-assets.githubusercontent.com/",
];

/// Returns true only for HTTPS release URLs belonging strictly to this repository.
pub fn is_trusted_update_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with(&ALLOWED_UPDATE_URL_PREFIX.to_ascii_lowercase())
        && !url.contains("..")
        && !url.contains('\\')
        && !url.contains('@')
}

fn is_trusted_redirect_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    !url.contains("..")
        && !url.contains('\\')
        && !url.contains('@')
        && ALLOWED_REDIRECT_PREFIXES
            .iter()
            .any(|p| lower.starts_with(&p.to_ascii_lowercase()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Result of checking GitHub Releases for a newer version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub notes: String,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

/// Parses a simple semantic version string like `"v1.2.3"` or `"0.1.0"`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = trimmed.split(['.', '-', '+']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// Returns true when `latest` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Checks GitHub Releases API for the latest published version.
pub async fn check_for_update() -> Result<UpdateInfo> {
    check_for_update_at(GITHUB_RELEASES_API, APP_VERSION).await
}

/// Checks a specified GitHub Releases API endpoint against `current_version`.
pub async fn check_for_update_at(api_url: &str, current_version: &str) -> Result<UpdateInfo> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("open-rust-vpn-updater/0.1")
        .build()
        .map_err(|e| VpnError::Config(format!("HTTP client error: {e}")))?;

    let resp = client
        .get(api_url)
        .send()
        .await
        .map_err(|e| VpnError::Config(format!("Could not reach GitHub Releases: {e}")))?;

    if resp.status().as_u16() == 404 {
        return Ok(UpdateInfo {
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            update_available: false,
            release_url: "https://github.com/AbhimanuKD".to_string(),
            download_url: None,
            asset_name: None,
            notes: "No GitHub release published yet.".to_string(),
        });
    }

    if !resp.status().is_success() {
        return Err(VpnError::Config(format!(
            "GitHub returned HTTP {} while checking updates.",
            resp.status()
        )));
    }

    let text = resp
        .text()
        .await
        .map_err(|e| VpnError::Config(format!("Failed reading update info: {e}")))?;
    let release: GithubRelease = serde_json::from_str(&text)
        .map_err(|e| VpnError::Config(format!("Invalid GitHub release JSON: {e}")))?;

    let exe_asset = release
        .assets
        .into_iter()
        .find(|a| a.name.to_lowercase().ends_with(".exe"));

    let update_available = is_newer_version(current_version, &release.tag_name);
    let summary_notes = release.body.lines().take(6).collect::<Vec<_>>().join("\n");

    Ok(UpdateInfo {
        current_version: current_version.to_string(),
        latest_version: release.tag_name,
        update_available,
        release_url: release.html_url,
        download_url: exe_asset.as_ref().map(|a| a.browser_download_url.clone()),
        asset_name: exe_asset.map(|a| a.name),
        notes: summary_notes,
    })
}

/// Downloads an update `.exe` strictly from this repository's GitHub Releases
/// into `dest_dir` as `OpenRustVPN.update.exe` so the running binary is never corrupted.
pub async fn download_update_asset(download_url: &str, dest_dir: &Path) -> Result<PathBuf> {
    download_update_asset_verified(download_url, dest_dir, None).await
}

/// Downloads an update `.exe` strictly from this repository's GitHub Releases,
/// enforcing redirect host restrictions, a 100 MB size cap, and optional SHA-256 verification.
pub async fn download_update_asset_verified(
    download_url: &str,
    dest_dir: &Path,
    expected_sha256: Option<&str>,
) -> Result<PathBuf> {
    if !is_trusted_update_url(download_url) {
        return Err(VpnError::Config(
            "Refused to download update from an untrusted URL (official repo HTTPS releases only)."
                .to_string(),
        ));
    }

    let normalized_expected = match expected_sha256.map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref s) if s.is_empty() => None,
        Some(s) => {
            if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(VpnError::Config(
                    "Invalid expected_sha256 checksum (must be 64 hex characters).".to_string(),
                ));
            }
            Some(s)
        }
        None => None,
    };

    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 3 {
            attempt.error("Too many redirects while downloading update.")
        } else if is_trusted_redirect_url(attempt.url().as_str()) {
            attempt.follow()
        } else {
            attempt.error("Refused redirect to an untrusted host while downloading update.")
        }
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(redirect_policy)
        .user_agent("open-rust-vpn-updater/0.1")
        .build()
        .map_err(|e| VpnError::Config(format!("HTTP client error: {e}")))?;

    let mut resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| VpnError::Config(format!("Update download failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(VpnError::Config(format!(
            "Update download returned HTTP {}.",
            resp.status()
        )));
    }

    if let Some(len) = resp.content_length() {
        if len > MAX_UPDATE_BYTES as u64 {
            return Err(VpnError::Config(
                "Refused update download: file exceeds 100 MB safety limit.".to_string(),
            ));
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| VpnError::Config(format!("Failed reading update file: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_UPDATE_BYTES {
            return Err(VpnError::Config(
                "Refused update download: file exceeds 100 MB safety limit.".to_string(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    if let Some(expected) = normalized_expected {
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(VpnError::Config(format!(
                "Update SHA-256 checksum mismatch (expected {expected}, got {actual})."
            )));
        }
    }

    std::fs::create_dir_all(dest_dir)?;
    let out_path = dest_dir.join("OpenRustVPN.update.exe");
    std::fs::write(&out_path, &bytes)?;
    Ok(out_path)
}
