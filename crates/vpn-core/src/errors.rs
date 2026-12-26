use thiserror::Error;

/// Plain-English errors returned by vpn-core.
/// Every variant includes a user-friendly explanation rather than a raw code.
#[derive(Debug, Error)]
pub enum VpnError {
    #[error("No working VPN engine is available right now. Try switching mode or checking your internet connection.")]
    NoEngineAvailable,

    #[error("All available engines failed to connect ({attempts} tried). Try a different country or mode.")]
    AllEnginesFailed { attempts: usize },

    #[error("The engine '{engine}' is not installed on this computer. {hint}")]
    EngineUnavailable { engine: String, hint: String },

    #[error("{0}")]
    ConnectionFailed(String),

    #[error("Connection to '{engine}' timed out after {seconds} seconds.")]
    ConnectTimeout { engine: String, seconds: u64 },

    #[error("Could not read VPN Gate server list: {0}")]
    VpnGateParse(String),

    #[error("Could not read or save settings: {0}")]
    Config(String),

    #[error("Network guard error: {0}")]
    NetworkGuard(String),

    #[error("Input/output error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, VpnError>;
