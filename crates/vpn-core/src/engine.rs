use crate::errors::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Current lifecycle state of a VPN engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineStatus {
    Off,
    Connecting,
    Connected,
    Failed,
}

/// Privacy rating shown to the user in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyLevel {
    Low,
    Medium,
    High,
}

/// User-selectable connection modes (Section 31.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineMode {
    Auto,
    Private,
    Country,
    Bypass,
}

/// Measured speed and latency for an engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpeedReport {
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub ping_ms: u32,
}

/// A country offered by an engine right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CountryInfo {
    pub code: String,
    pub name: String,
    pub server_count: usize,
    #[serde(default)]
    pub best_speed_mbps: Option<f64>,
    #[serde(default)]
    pub best_ping_ms: Option<u32>,
}

/// Shared plugin contract implemented by every engine (Section 31.1).
#[async_trait]
pub trait Engine: Send + Sync {
    /// Short label such as `riseup`, `vpngate`, `warp`, `tor`, or `psiphon`.
    fn name(&self) -> &str;

    /// Returns true if this engine can run on this computer right now.
    async fn is_available(&self) -> bool;

    /// Brings the connection up, optionally targeting a 2-letter country code.
    async fn start(&self, country: Option<&str>) -> Result<()>;

    /// Brings the connection down and cleans up temporary files/processes.
    async fn stop(&self) -> Result<()>;

    /// Current status of the engine.
    async fn status(&self) -> EngineStatus;

    /// Measures download speed, upload speed, and delay.
    async fn measure(&self) -> Result<SpeedReport>;

    /// Lists countries this engine can currently offer.
    async fn list_countries(&self) -> Result<Vec<CountryInfo>>;

    /// Privacy rating shown to the user.
    fn privacy_level(&self) -> PrivacyLevel;

    /// Whether the user must see a volunteer/low-privacy warning before connecting.
    fn requires_warning(&self) -> bool {
        self.privacy_level() == PrivacyLevel::Low
    }

    /// Plain-language warning shown when `requires_warning()` is true.
    fn warning_message(&self) -> Option<&str> {
        if self.requires_warning() {
            Some("A volunteer stranger runs this server. Do not log in to banks, email, or sensitive accounts. Use HTTPS sites only.")
        } else {
            None
        }
    }

    /// Modes in which this engine is eligible.
    fn supported_modes(&self) -> Vec<EngineMode>;
}
