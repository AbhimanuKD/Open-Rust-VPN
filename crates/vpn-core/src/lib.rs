pub mod chooser;
pub mod config;
pub mod engine;
pub mod errors;
pub mod leap;
pub mod network_guard;
pub mod plugins;
pub mod updater;
pub mod vpngate;
pub mod vpngate_cache;
pub mod wireguard;

pub use chooser::{
    ConnectOutcome, EngineManager, DEFAULT_FAILURE_BACKOFF_BASE_SECS,
    DEFAULT_FAILURE_BACKOFF_MAX_SECS, DEFAULT_FAILURE_COOLDOWN_SECS,
};
pub use config::{atomic_write, AppSettings, ConnectionHistory};
pub use engine::{CountryInfo, Engine, EngineMode, EngineStatus, PrivacyLevel, SpeedReport};
pub use errors::{Result, VpnError};
pub use leap::{
    fetch_any_free_leap_gateways, fetch_leap_gateways, parse_eip_service_json,
    summarize_leap_locations, LeapGateway, LeapLocationSummary, CALYX_EIP_SERVICE_URL,
    RISEUP_EIP_SERVICE_URL,
};
pub use network_guard::{NetworkGuard, SimulatedNetworkGuard};
pub use plugins::{
    connect_windows_l2tp_country, disconnect_windows_l2tp, fetch_cloudflare_trace,
    filter_sstp_reachable_relays, find_warp_cli, parse_cloudflare_trace, CloudflareTrace,
    CloudflareWarpEngine, LiveL2tpConnection, CLOUDFLARE_TRACE_URL, WINDOWS_VPN_PROFILE_NAME,
};
pub use updater::{
    check_for_update, check_for_update_at, download_update_asset, download_update_asset_verified,
    is_newer_version, is_trusted_update_url, parse_semver, UpdateInfo, ALLOWED_UPDATE_URL_PREFIX,
    APP_VERSION, GITHUB_RELEASES_API, MAX_UPDATE_BYTES,
};
pub use vpngate::{
    parse_vpngate_csv, patch_openvpn_26_ciphers, summarize_countries, top_servers_for_country,
    VpnGateServer, VPNGATE_CACHE_TTL_SECS, VPNGATE_CSV_URL,
};
pub use vpngate_cache::{
    evict_stale_relays, fetch_vpngate_live, load_or_fetch_vpngate, VpnGateCache,
    RELAY_STALE_EVICT_SECS, VPNGATE_CDN_MIRROR_CSV_URL, VPNGATE_MIRROR_CSV_URL,
};
pub use wireguard::{
    generate_keypair, parse_wireguard_config, test_local_wireguard_tunnel, LocalTunnelTestResult,
    WgKeyPair, WireGuardConfig, WireGuardSummary,
};
