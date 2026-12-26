use crate::engine::{CountryInfo, Engine, EngineMode, EngineStatus, PrivacyLevel, SpeedReport};
use crate::errors::{Result, VpnError};
use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Configurable simulated engine for server-less testing and failover simulation (Section 47).
#[derive(Debug, Clone)]
pub struct MockEngine {
    name: String,
    available: bool,
    should_fail: bool,
    delay: Duration,
    privacy: PrivacyLevel,
    modes: Vec<EngineMode>,
    countries: Vec<CountryInfo>,
    speed: SpeedReport,
    status: Arc<Mutex<EngineStatus>>,
}

impl MockEngine {
    pub fn new(
        name: impl Into<String>,
        privacy: PrivacyLevel,
        modes: Vec<EngineMode>,
        countries: Vec<CountryInfo>,
    ) -> Self {
        Self {
            name: name.into(),
            available: true,
            should_fail: false,
            delay: Duration::from_millis(20),
            privacy,
            modes,
            countries,
            speed: SpeedReport {
                download_mbps: 42.0,
                upload_mbps: 18.5,
                ping_ms: 48,
            },
            status: Arc::new(Mutex::new(EngineStatus::Off)),
        }
    }

    pub fn with_failure(mut self, should_fail: bool) -> Self {
        self.should_fail = should_fail;
        self
    }

    pub fn with_availability(mut self, available: bool) -> Self {
        self.available = available;
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    pub fn with_speed(mut self, download_mbps: f64, upload_mbps: f64, ping_ms: u32) -> Self {
        self.speed = SpeedReport {
            download_mbps,
            upload_mbps,
            ping_ms,
        };
        self
    }
}

#[async_trait]
impl Engine for MockEngine {
    fn name(&self) -> &str {
        &self.name
    }

    async fn is_available(&self) -> bool {
        self.available
    }

    async fn start(&self, _country: Option<&str>) -> Result<()> {
        *self.status.lock().expect("mock status poisoned") = EngineStatus::Connecting;
        tokio::time::sleep(self.delay).await;
        if self.should_fail {
            *self.status.lock().expect("mock status poisoned") = EngineStatus::Failed;
            return Err(VpnError::EngineUnavailable {
                engine: self.name.clone(),
                hint: "Simulated failure.".to_string(),
            });
        }
        *self.status.lock().expect("mock status poisoned") = EngineStatus::Connected;
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        *self.status.lock().expect("mock status poisoned") = EngineStatus::Off;
        Ok(())
    }

    async fn status(&self) -> EngineStatus {
        *self.status.lock().expect("mock status poisoned")
    }

    async fn measure(&self) -> Result<SpeedReport> {
        Ok(self.speed.clone())
    }

    async fn list_countries(&self) -> Result<Vec<CountryInfo>> {
        Ok(self.countries.clone())
    }

    fn privacy_level(&self) -> PrivacyLevel {
        self.privacy
    }

    fn supported_modes(&self) -> Vec<EngineMode> {
        self.modes.clone()
    }
}
