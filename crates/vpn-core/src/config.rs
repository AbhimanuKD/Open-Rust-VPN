use crate::errors::{Result, VpnError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn default_true() -> bool {
    true
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Writes `content` to a sibling `.tmp` file and renames it into place so crashes
/// or power cuts never leave a half-written or corrupted config/cache file.
pub fn atomic_write(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        "{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state")
    );
    let tmp_path = path.with_file_name(tmp_name);
    std::fs::write(&tmp_path, content)?;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// User preferences stored in `settings.toml` (Section 33).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub kill_switch: bool,
    pub auto_connect: bool,
    pub start_with_windows: bool,
    pub allow_public_nodes: bool,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    pub language: String,
    pub dark_mode: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            kill_switch: true,
            auto_connect: false,
            start_with_windows: false,
            allow_public_nodes: false,
            auto_update: true,
            language: "en".to_string(),
            dark_mode: true,
        }
    }
}

impl AppSettings {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        toml::from_str(&text).map_err(|e| VpnError::Config(e.to_string()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| VpnError::Config(e.to_string()))?;
        atomic_write(path, &text)
    }
}

/// Best-performing engine remembered per country code, plus short failure cooldowns
/// (no user IPs or browsing history).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionHistory {
    pub best_engine_by_country: HashMap<String, String>,
    #[serde(default)]
    pub cooldown_until_by_engine: HashMap<String, u64>,
    #[serde(default)]
    pub failure_count_by_engine: HashMap<String, u32>,
}

impl ConnectionHistory {
    pub fn record_success(&mut self, country: &str, engine_name: &str) {
        self.best_engine_by_country
            .insert(country.to_uppercase(), engine_name.to_string());
        self.cooldown_until_by_engine.remove(engine_name);
        self.failure_count_by_engine.remove(engine_name);
    }

    /// Marks an engine as temporarily cooling down so failover skips it until `cooldown_secs` elapse.
    pub fn record_failure(&mut self, engine_name: &str, cooldown_secs: u64) {
        let until = now_unix().saturating_add(cooldown_secs);
        self.cooldown_until_by_engine
            .insert(engine_name.to_string(), until);
    }

    /// Records a failure with exponential backoff (`base_secs * 2^failures`, capped at `max_secs`).
    /// Returns the applied cooldown duration in seconds.
    pub fn record_failure_backoff(
        &mut self,
        engine_name: &str,
        base_secs: u64,
        max_secs: u64,
    ) -> u64 {
        let count = self
            .failure_count_by_engine
            .entry(engine_name.to_string())
            .or_insert(0);
        let factor = 1u64.checked_shl((*count).min(31)).unwrap_or(u64::MAX);
        let cooldown = base_secs.saturating_mul(factor).min(max_secs);
        *count = count.saturating_add(1);
        let until = now_unix().saturating_add(cooldown);
        self.cooldown_until_by_engine
            .insert(engine_name.to_string(), until);
        cooldown
    }

    pub fn is_cooling_down(&self, engine_name: &str) -> bool {
        self.cooldown_until_by_engine
            .get(engine_name)
            .is_some_and(|&until| until > now_unix())
    }

    pub fn prune_expired_cooldowns(&mut self) {
        let now = now_unix();
        self.cooldown_until_by_engine.retain(|_, &mut until| until > now);
    }

    pub fn best_for(&self, country: &str) -> Option<&str> {
        self.best_engine_by_country
            .get(&country.to_uppercase())
            .map(String::as_str)
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        let mut history: Self =
            serde_json::from_str(&text).map_err(|e| VpnError::Config(e.to_string()))?;
        history.prune_expired_cooldowns();
        Ok(history)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text =
            serde_json::to_string_pretty(self).map_err(|e| VpnError::Config(e.to_string()))?;
        atomic_write(path, &text)
    }
}
