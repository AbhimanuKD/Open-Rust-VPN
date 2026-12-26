use crate::config::ConnectionHistory;
use crate::engine::{Engine, EngineMode, EngineStatus, PrivacyLevel};
use crate::errors::{Result, VpnError};
use crate::network_guard::NetworkGuard;
use std::sync::Arc;
use std::time::Duration;

/// Default connection timeout per engine attempt (Section 31.3).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default cooldown window (seconds) applied after an engine fails to connect.
pub const DEFAULT_FAILURE_COOLDOWN_SECS: u64 = 120;

/// Base window (seconds) for exponential failure backoff (60s -> 120s -> 240s -> 480s -> 600s).
pub const DEFAULT_FAILURE_BACKOFF_BASE_SECS: u64 = 60;

/// Maximum cooldown window (seconds) for exponential failure backoff.
pub const DEFAULT_FAILURE_BACKOFF_MAX_SECS: u64 = 600;

/// Result of a chooser connect attempt, describing which engine won and what was tried.
#[derive(Debug, Clone)]
pub struct ConnectOutcome {
    pub engine_name: String,
    pub privacy_level: PrivacyLevel,
    pub warning_shown: Option<String>,
    pub tried: Vec<String>,
}

/// Manages registered engines, priority ordering, failover, and history (Sections 31.3 & 48.4).
pub struct EngineManager {
    engines: Vec<Arc<dyn Engine>>,
    guard: Arc<dyn NetworkGuard>,
    history: ConnectionHistory,
    connect_timeout: Duration,
}

impl EngineManager {
    pub fn new(engines: Vec<Arc<dyn Engine>>, guard: Arc<dyn NetworkGuard>) -> Self {
        Self {
            engines,
            guard,
            history: ConnectionHistory::default(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn with_history(mut self, history: ConnectionHistory) -> Self {
        self.history = history;
        self
    }

    pub fn engines(&self) -> &[Arc<dyn Engine>] {
        &self.engines
    }

    pub fn history(&self) -> &ConnectionHistory {
        &self.history
    }

    pub fn history_mut(&mut self) -> &mut ConnectionHistory {
        &mut self.history
    }

    /// Picks eligible engines in section 48.4 order, prioritizing the remembered best
    /// engine for the requested country when present.
    pub async fn connect(
        &mut self,
        mode: EngineMode,
        country: Option<&str>,
        kill_switch: bool,
        allow_public_nodes: bool,
    ) -> Result<ConnectOutcome> {
        self.connect_avoiding(mode, country, kill_switch, allow_public_nodes, None)
            .await
    }

    /// Same as `connect`, but pushes `avoid` to the back of the candidate list so a
    /// freshly dropped engine is never immediately retried when alternatives exist.
    pub async fn connect_avoiding(
        &mut self,
        mode: EngineMode,
        country: Option<&str>,
        kill_switch: bool,
        allow_public_nodes: bool,
        avoid: Option<&str>,
    ) -> Result<ConnectOutcome> {
        let mut candidates: Vec<Arc<dyn Engine>> = Vec::new();
        for engine in &self.engines {
            if engine.name() == "public-nodes" && !allow_public_nodes {
                continue;
            }
            if mode != EngineMode::Auto && !engine.supported_modes().contains(&mode) {
                continue;
            }
            if !engine.is_available().await {
                continue;
            }
            candidates.push(Arc::clone(engine));
        }

        if candidates.is_empty() {
            return Err(VpnError::NoEngineAvailable);
        }

        // Prefer healthy engines first, never immediately retrying `avoid` when alternatives exist,
        // and among cooling-down engines try the one that failed earliest first.
        candidates.sort_by_key(|e| {
            let name = e.name();
            let is_avoided = avoid == Some(name);
            let cooling = self.history.is_cooling_down(name);
            let until = if cooling {
                self.history
                    .cooldown_until_by_engine
                    .get(name)
                    .copied()
                    .unwrap_or(0)
            } else {
                0
            };
            (is_avoided, cooling, until)
        });

        // Promote remembered best engine for this country if it is eligible, healthy, and not avoided.
        if let Some(code) = country {
            if let Some(best) = self.history.best_for(code).map(str::to_string) {
                if avoid != Some(best.as_str()) && !self.history.is_cooling_down(&best) {
                    if let Some(pos) = candidates.iter().position(|e| e.name() == best) {
                        let preferred = candidates.remove(pos);
                        candidates.insert(0, preferred);
                    }
                }
            }
        }

        let mut tried = Vec::new();
        for engine in candidates {
            let name = engine.name().to_string();
            tried.push(name.clone());

            if kill_switch {
                self.guard.engage_kill_switch(&name)?;
                self.guard.enable_dns_protection("1.1.1.1")?;
                self.guard.block_ipv6()?;
            }

            let start_result =
                tokio::time::timeout(self.connect_timeout, engine.start(country)).await;
            match start_result {
                Ok(Ok(())) if engine.status().await == EngineStatus::Connected => {
                    if let Some(code) = country {
                        self.history.record_success(code, &name);
                    } else {
                        self.history.cooldown_until_by_engine.remove(&name);
                        self.history.failure_count_by_engine.remove(&name);
                    }
                    return Ok(ConnectOutcome {
                        engine_name: name,
                        privacy_level: engine.privacy_level(),
                        warning_shown: engine.warning_message().map(str::to_string),
                        tried,
                    });
                }
                _ => {
                    self.history.record_failure_backoff(
                        &name,
                        DEFAULT_FAILURE_BACKOFF_BASE_SECS,
                        DEFAULT_FAILURE_BACKOFF_MAX_SECS,
                    );
                    let _ = engine.stop().await;
                }
            }
        }

        Err(VpnError::AllEnginesFailed {
            attempts: tried.len(),
        })
    }

    /// Watchdog helper: checks if `active_engine` is still connected and automatically
    /// fails over to the next healthy engine if the tunnel dropped.
    pub async fn ensure_connected(
        &mut self,
        active_engine: &str,
        mode: EngineMode,
        country: Option<&str>,
        kill_switch: bool,
        allow_public_nodes: bool,
    ) -> Result<Option<ConnectOutcome>> {
        if let Some(engine) = self.engines.iter().find(|e| e.name() == active_engine) {
            if engine.status().await == EngineStatus::Connected {
                return Ok(None);
            }
            let _ = engine.stop().await;
        }
        self.history.record_failure_backoff(
            active_engine,
            DEFAULT_FAILURE_BACKOFF_BASE_SECS,
            DEFAULT_FAILURE_BACKOFF_MAX_SECS,
        );
        let outcome = self
            .connect_avoiding(
                mode,
                country,
                kill_switch,
                allow_public_nodes,
                Some(active_engine),
            )
            .await?;
        Ok(Some(outcome))
    }

    /// Stops all connected engines and releases network guard protections cleanly.
    pub async fn disconnect_all(&self) -> Result<()> {
        for engine in &self.engines {
            if engine.status().await != EngineStatus::Off {
                let _ = engine.stop().await;
            }
        }
        self.guard.emergency_reset()?;
        Ok(())
    }
}
