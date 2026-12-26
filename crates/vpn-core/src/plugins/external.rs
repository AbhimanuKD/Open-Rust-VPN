use crate::engine::{CountryInfo, Engine, EngineMode, EngineStatus, PrivacyLevel, SpeedReport};
use crate::errors::{Result, VpnError};
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Checks if an executable exists anywhere on `PATH`.
fn binary_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// Wrapper for external open-source / official engine binaries (keeps GPL/proprietary
/// tools strictly separate from our MIT Rust crate per `THIRD-PARTY.md`).
pub struct ExternalBinaryEngine {
    name: &'static str,
    binary_name: &'static str,
    install_hint: &'static str,
    privacy: PrivacyLevel,
    modes: Vec<EngineMode>,
    status: Arc<Mutex<EngineStatus>>,
}

impl ExternalBinaryEngine {
    pub fn new(
        name: &'static str,
        binary_name: &'static str,
        install_hint: &'static str,
        privacy: PrivacyLevel,
        modes: Vec<EngineMode>,
    ) -> Self {
        Self {
            name,
            binary_name,
            install_hint,
            privacy,
            modes,
            status: Arc::new(Mutex::new(EngineStatus::Off)),
        }
    }
}

#[async_trait]
impl Engine for ExternalBinaryEngine {
    fn name(&self) -> &str {
        self.name
    }

    async fn is_available(&self) -> bool {
        binary_in_path(self.binary_name).is_some()
    }

    async fn start(&self, _country: Option<&str>) -> Result<()> {
        if binary_in_path(self.binary_name).is_none() {
            return Err(VpnError::EngineUnavailable {
                engine: self.name.to_string(),
                hint: self.install_hint.to_string(),
            });
        }
        Err(VpnError::EngineUnavailable {
            engine: self.name.to_string(),
            hint: "Live process runner is scheduled for v0.4; binary was detected.".to_string(),
        })
    }

    async fn stop(&self) -> Result<()> {
        *self.status.lock().expect("external status poisoned") = EngineStatus::Off;
        Ok(())
    }

    async fn status(&self) -> EngineStatus {
        *self.status.lock().expect("external status poisoned")
    }

    async fn measure(&self) -> Result<SpeedReport> {
        Ok(SpeedReport::default())
    }

    async fn list_countries(&self) -> Result<Vec<CountryInfo>> {
        Ok(Vec::new())
    }

    fn privacy_level(&self) -> PrivacyLevel {
        self.privacy
    }

    fn supported_modes(&self) -> Vec<EngineMode> {
        self.modes.clone()
    }
}

/// Returns the default ordered engine list matching Section 48.4:
/// 1. Riseup (Bitmask, GPL-3.0 external)
/// 2. VPN Gate (OpenVPN, GPLv2 external)
/// 3. Official Cloudflare WARP (`warp-cli` only)
/// 4. Tor (BSD-3 external)
/// 5. Psiphon (GPLv3 external)
pub fn default_engines() -> Vec<Arc<dyn Engine>> {
    vec![
        Arc::new(ExternalBinaryEngine::new(
            "riseup",
            "riseup-vpn",
            "Install the official RiseupVPN app (free, no account).",
            PrivacyLevel::High,
            vec![EngineMode::Private],
        )),
        Arc::new(ExternalBinaryEngine::new(
            "vpngate",
            "openvpn",
            "Install OpenVPN Community (free) to connect to VPN Gate relays.",
            PrivacyLevel::Low,
            vec![EngineMode::Country],
        )),
        Arc::new(ExternalBinaryEngine::new(
            "warp",
            "warp-cli",
            "Optional: install the official Cloudflare WARP app.",
            PrivacyLevel::Medium,
            vec![EngineMode::Private],
        )),
        Arc::new(ExternalBinaryEngine::new(
            "tor",
            "tor",
            "Install Tor Expert Bundle (free, BSD-3). Note: slow, not for video.",
            PrivacyLevel::High,
            vec![EngineMode::Bypass, EngineMode::Private],
        )),
        Arc::new(ExternalBinaryEngine::new(
            "psiphon",
            "psiphon-tunnel-core",
            "Install Psiphon tunnel binary (free, GPLv3).",
            PrivacyLevel::Medium,
            vec![EngineMode::Country, EngineMode::Bypass],
        )),
    ]
}
