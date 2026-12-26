use crate::errors::Result;
use std::sync::{Arc, Mutex};

/// Abstract safety guard shared across all engines (Section 31.5).
///
/// On Windows production builds this maps to Windows Filtering Platform (WFP) rules
/// executed by an elevated helper. For tests and dry-runs, use `SimulatedNetworkGuard`.
pub trait NetworkGuard: Send + Sync {
    fn engage_kill_switch(&self, allowed_engine: &str) -> Result<()>;
    fn release_kill_switch(&self) -> Result<()>;
    fn enable_dns_protection(&self, dns_server: &str) -> Result<()>;
    fn disable_dns_protection(&self) -> Result<()>;
    fn block_ipv6(&self) -> Result<()>;
    fn restore_ipv6(&self) -> Result<()>;
    fn emergency_reset(&self) -> Result<()>;
    fn is_kill_switch_active(&self) -> bool;
}

#[derive(Debug, Default)]
struct GuardState {
    kill_switch_active: bool,
    allowed_engine: Option<String>,
    dns_server: Option<String>,
    ipv6_blocked: bool,
}

/// Safe in-memory guard used for simulations and automated tests.
/// Never modifies the host OS firewall or routing table.
#[derive(Debug, Clone, Default)]
pub struct SimulatedNetworkGuard {
    state: Arc<Mutex<GuardState>>,
}

impl SimulatedNetworkGuard {
    pub fn new() -> Self {
        Self::default()
    }
}

impl NetworkGuard for SimulatedNetworkGuard {
    fn engage_kill_switch(&self, allowed_engine: &str) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        s.kill_switch_active = true;
        s.allowed_engine = Some(allowed_engine.to_string());
        Ok(())
    }

    fn release_kill_switch(&self) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        s.kill_switch_active = false;
        s.allowed_engine = None;
        Ok(())
    }

    fn enable_dns_protection(&self, dns_server: &str) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        s.dns_server = Some(dns_server.to_string());
        Ok(())
    }

    fn disable_dns_protection(&self) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        s.dns_server = None;
        Ok(())
    }

    fn block_ipv6(&self) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        s.ipv6_blocked = true;
        Ok(())
    }

    fn restore_ipv6(&self) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        s.ipv6_blocked = false;
        Ok(())
    }

    fn emergency_reset(&self) -> Result<()> {
        let mut s = self.state.lock().expect("guard mutex poisoned");
        *s = GuardState::default();
        Ok(())
    }

    fn is_kill_switch_active(&self) -> bool {
        self.state
            .lock()
            .expect("guard mutex poisoned")
            .kill_switch_active
    }
}
