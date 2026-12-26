use base64::Engine as _;
use std::sync::Arc;
use std::time::Duration;
use vpn_core::plugins::MockEngine;
use vpn_core::{
    parse_vpngate_csv, summarize_countries, top_servers_for_country, AppSettings,
    ConnectionHistory, CountryInfo, Engine, EngineManager, EngineMode, EngineStatus, NetworkGuard,
    PrivacyLevel, SimulatedNetworkGuard,
};

fn sample_csv() -> String {
    let ovpn = "client\ndev tun\nproto tcp\nremote 203.0.113.10 443\ncipher AES-128-CBC\n";
    let b64 = base64::engine::general_purpose::STANDARD.encode(ovpn);
    format!(
        "*vpn_servers\r\n\
         #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n\
         vpn-jp-fast,203.0.113.10,950000,18,120000000,Japan,JP,12,999999,1000,5000000,2weeks,UniversityLab,Academic,{b64}\r\n\
         vpn-jp-slow,203.0.113.11,450000,95,25000000,Japan,JP,50,50000,500,100000,2weeks,VolunteerB,,{b64}\r\n\
         vpn-sg-1,198.51.100.5,800000,32,80000000,Singapore,SG,8,400000,300,200000,2weeks,VolunteerSG,,{b64}\r\n\
         vpn-empty,192.0.2.1,100,10,1000,United States,US,1,1,1,1,2weeks,Empty,,\r\n\
         *\r\n"
    )
}

#[tokio::test]
async fn chooser_fails_over_and_remembers_best_engine() {
    let guard = Arc::new(SimulatedNetworkGuard::new());
    let failing = Arc::new(
        MockEngine::new(
            "riseup",
            PrivacyLevel::High,
            vec![EngineMode::Private],
            vec![],
        )
        .with_failure(true),
    );
    let working = Arc::new(MockEngine::new(
        "vpngate",
        PrivacyLevel::Low,
        vec![EngineMode::Country],
        vec![CountryInfo {
            code: "JP".to_string(),
            name: "Japan".to_string(),
            server_count: 2,
            best_speed_mbps: None,
            best_ping_ms: None,
        }],
    ));

    let mut manager = EngineManager::new(vec![failing, working.clone()], guard.clone());
    let outcome = manager
        .connect(EngineMode::Auto, Some("JP"), true, false)
        .await
        .expect("should fail over to vpngate");

    assert_eq!(outcome.engine_name, "vpngate");
    assert_eq!(outcome.tried, vec!["riseup", "vpngate"]);
    assert!(
        outcome.warning_shown.is_some(),
        "low-privacy engine must emit warning"
    );
    assert!(guard.is_kill_switch_active());
    assert_eq!(manager.history().best_for("JP"), Some("vpngate"));

    // Second connect should try remembered best engine first!
    let outcome2 = manager
        .connect(EngineMode::Auto, Some("JP"), true, false)
        .await
        .expect("second connect should succeed directly");
    assert_eq!(outcome2.tried, vec!["vpngate"]);

    manager.disconnect_all().await.expect("disconnect succeeds");
    assert_eq!(working.status().await, EngineStatus::Off);
    assert!(!guard.is_kill_switch_active());
}

#[tokio::test]
async fn chooser_respects_timeout_and_public_node_opt_in() {
    let guard = Arc::new(SimulatedNetworkGuard::new());
    let slow = Arc::new(
        MockEngine::new(
            "slow",
            PrivacyLevel::High,
            vec![EngineMode::Private],
            vec![],
        )
        .with_delay(Duration::from_millis(250)),
    );
    let public_nodes = Arc::new(MockEngine::new(
        "public-nodes",
        PrivacyLevel::Low,
        vec![EngineMode::Bypass],
        vec![],
    ));

    let mut manager =
        EngineManager::new(vec![slow, public_nodes], guard).with_timeout(Duration::from_millis(40));

    // With allow_public_nodes = false, only slow is eligible and times out -> AllEnginesFailed.
    let err = manager
        .connect(EngineMode::Auto, None, false, false)
        .await
        .expect_err("should fail when only slow engine times out");
    assert!(err.to_string().contains("failed to connect"));

    // With allow_public_nodes = true, falls over cleanly to public-nodes.
    let outcome = manager
        .connect(EngineMode::Auto, None, false, true)
        .await
        .expect("should fall over to public-nodes when explicitly allowed");
    assert_eq!(outcome.engine_name, "public-nodes");
}

#[tokio::test]
async fn private_mode_skips_country_only_engines() {
    let guard = Arc::new(SimulatedNetworkGuard::new());
    let vpngate = Arc::new(MockEngine::new(
        "vpngate",
        PrivacyLevel::Low,
        vec![EngineMode::Country],
        vec![],
    ));
    let mut manager = EngineManager::new(vec![vpngate], guard);
    let err = manager
        .connect(EngineMode::Private, None, false, false)
        .await
        .expect_err("no private engine registered");
    assert!(err.to_string().contains("No working VPN engine"));
}

#[test]
fn vpngate_csv_parses_ranks_and_patches_openvpn_26() {
    let servers = parse_vpngate_csv(&sample_csv()).expect("valid CSV parses");
    assert_eq!(servers.len(), 3, "empty base64 row must be skipped");

    let countries = summarize_countries(&servers);
    assert_eq!(countries.len(), 2);

    let top_jp = top_servers_for_country(&servers, "jp", 5);
    assert_eq!(top_jp.len(), 2);
    assert_eq!(top_jp[0].host_name, "vpn-jp-fast");
    assert!(top_jp[0].operator_summary().contains("UniversityLab"));

    let ovpn = top_jp[0].decoded_openvpn_config().expect("base64 decodes");
    assert!(ovpn.contains("remote 203.0.113.10 443"));
    assert!(ovpn.contains("data-ciphers-fallback AES-128-CBC"));
}

#[test]
fn settings_and_history_roundtrip_without_temp_clutter() {
    let settings = AppSettings::default();
    assert!(settings.kill_switch);
    assert!(!settings.allow_public_nodes);
    assert_eq!(settings.language, "en");

    let mut history = ConnectionHistory::default();
    history.record_success("sg", "vpngate");
    assert_eq!(history.best_for("SG"), Some("vpngate"));
}

#[test]
fn vpngate_cache_freshness_check() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use vpn_core::VpnGateCache;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let fresh = VpnGateCache {
        fetched_at_unix: now,
        source: "test".to_string(),
        servers: vec![],
        last_seen_by_ip: std::collections::HashMap::new(),
    };
    assert!(fresh.is_fresh(600));

    let stale = VpnGateCache {
        fetched_at_unix: now.saturating_sub(1200),
        source: "test".to_string(),
        servers: vec![],
        last_seen_by_ip: std::collections::HashMap::new(),
    };
    assert!(!stale.is_fresh(600));
}

#[test]
fn updater_semver_comparison_works() {
    use vpn_core::{is_newer_version, parse_semver};

    assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
    assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
    assert!(is_newer_version("0.1.0", "v0.2.0"));
    assert!(is_newer_version("0.1.0", "1.0.0"));
    assert!(!is_newer_version("0.2.0", "0.2.0"));
    assert!(!is_newer_version("1.0.0", "0.9.9"));
    assert!(AppSettings::default().auto_update);
}

#[test]
fn cloudflare_trace_parser_detects_warp_state() {
    use vpn_core::parse_cloudflare_trace;

    let sample_on = "ip=203.0.113.42\nloc=IN\ncolo=DEL\nwarp=on\ntls=TLSv1.3\n";
    let t_on = parse_cloudflare_trace(sample_on);
    assert_eq!(t_on.ip, "203.0.113.42");
    assert_eq!(t_on.loc, "IN");
    assert_eq!(t_on.colo, "DEL");
    assert!(t_on.is_warp_active());

    let sample_off = "ip=198.51.100.7\nloc=IN\ncolo=BOM\nwarp=off\ntls=TLSv1.3\n";
    let t_off = parse_cloudflare_trace(sample_off);
    assert!(!t_off.is_warp_active());
}

#[test]
fn wireguard_keygen_config_and_encrypted_tunnel_work() {
    use vpn_core::{generate_keypair, parse_wireguard_config, test_local_wireguard_tunnel};

    let client = generate_keypair().expect("client keypair");
    let server = generate_keypair().expect("server keypair");
    assert_ne!(client.public_key, server.public_key);

    let conf = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n\
         [Peer]\nPublicKey = {}\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
        client.private_key, server.public_key
    );
    let parsed = parse_wireguard_config(&conf).expect("valid wg conf");
    let summary = parsed.safe_summary().expect("safe summary");
    assert_eq!(summary.public_key, client.public_key);
    assert_eq!(summary.peer_public_key, server.public_key);
    assert_eq!(summary.endpoint, "203.0.113.10:51820");

    let test = test_local_wireguard_tunnel().expect("local boringtun tunnel");
    assert!(test.handshake_completed);
    assert!(test.packet_roundtrip_ok);
    assert!(test.ok);
}

#[test]
fn updater_url_check_is_scoped_to_official_repo_releases() {
    use vpn_core::is_trusted_update_url;

    assert!(is_trusted_update_url(
        "https://github.com/AbhimanuKD/open-rust-vpn/releases/download/v0.1.0/OpenRustVPN.exe"
    ));
    assert!(!is_trusted_update_url(
        "https://github.com/attacker/evil/releases/download/v1.0.0/OpenRustVPN.exe"
    ));
    assert!(!is_trusted_update_url(
        "http://github.com/AbhimanuKD/open-rust-vpn/releases/download/v0.1.0/OpenRustVPN.exe"
    ));
    assert!(!is_trusted_update_url(
        "https://github.com/AbhimanuKD/open-rust-vpn/releases/../../attacker/repo"
    ));
    assert!(!is_trusted_update_url(
        "https://objects.githubusercontent.com/arbitrary/blob.exe"
    ));
}

#[test]
fn wireguard_debug_redacts_secrets() {
    use vpn_core::{generate_keypair, parse_wireguard_config};

    let client = generate_keypair().expect("client keypair");
    let server = generate_keypair().expect("server keypair");
    let kp_debug = format!("{client:?}");
    assert!(kp_debug.contains("<redacted>"));
    assert!(!kp_debug.contains(&client.private_key));
    assert!(kp_debug.contains(&client.public_key));

    let psk = generate_keypair().expect("psk keypair").private_key;
    let conf = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.8.0.2/32\n\
         [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = 203.0.113.10:51820\n",
        client.private_key, server.public_key, psk
    );
    let parsed = parse_wireguard_config(&conf).expect("valid wg conf");
    let cfg_debug = format!("{parsed:?}");
    assert!(cfg_debug.contains("<redacted>"));
    assert!(!cfg_debug.contains(&client.private_key));
    assert!(!cfg_debug.contains(&psk));
}

#[test]
fn vpngate_csv_handles_bom_and_quoted_commas() {
    let ovpn = "client\ndev tun\nproto tcp\nremote 203.0.113.20 443\n";
    let b64 = base64::engine::general_purpose::STANDARD.encode(ovpn);
    let csv = format!(
        "\u{feff}*vpn_servers\r\n\
         \u{feff}#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n\
         vpn-kr-quoted,203.0.113.20,900000,25,80000000,\"Korea, Republic of\",KR,10,500000,900,4000000,2weeks,\"Lab, \"\"Seoul\"\"\",\"Hello, world!\",{b64}\r\n\
         *\r\n"
    );
    let servers = parse_vpngate_csv(&csv).expect("BOM + quoted commas CSV parses");
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].country_long, "Korea, Republic of");
    assert_eq!(servers[0].country_short, "KR");
    assert_eq!(servers[0].operator, "Lab, \"Seoul\"");
    assert_eq!(servers[0].message, "Hello, world!");
    assert!(!servers[0].openvpn_config_base64.is_empty());
}

#[test]
fn stale_relay_eviction_drops_expired_entries() {
    use std::collections::HashMap;
    use vpn_core::evict_stale_relays;

    let servers = parse_vpngate_csv(&sample_csv()).expect("valid CSV parses");
    assert_eq!(servers.len(), 3);
    let fresh_ip = servers[0].ip.clone();
    let old_ip = servers[1].ip.clone();
    let now = 1_000_000u64;
    let mut last_seen = HashMap::new();
    last_seen.insert(fresh_ip.clone(), now - 60);
    last_seen.insert(old_ip.clone(), now - 90_000);

    let kept = evict_stale_relays(servers, &mut last_seen, now, 86_400);
    assert!(kept.iter().any(|s| s.ip == fresh_ip));
    assert!(!kept.iter().any(|s| s.ip == old_ip));
    assert!(last_seen.contains_key(&fresh_ip));
    assert!(!last_seen.contains_key(&old_ip));
}

#[tokio::test]
async fn chooser_cooldown_and_watchdog_failover() {
    let guard = Arc::new(SimulatedNetworkGuard::new());
    let primary = Arc::new(MockEngine::new(
        "primary",
        PrivacyLevel::High,
        vec![EngineMode::Private],
        vec![],
    ));
    let backup = Arc::new(MockEngine::new(
        "backup",
        PrivacyLevel::Low,
        vec![EngineMode::Private],
        vec![],
    ));

    let mut history = ConnectionHistory::default();
    history.record_failure("primary", 120);
    assert!(history.is_cooling_down("primary"));

    let mut manager =
        EngineManager::new(vec![primary.clone(), backup.clone()], guard).with_history(history);
    let outcome = manager
        .connect(EngineMode::Private, Some("US"), false, false)
        .await
        .expect("should prefer non-cooling backup");
    assert_eq!(outcome.engine_name, "backup");
    assert_eq!(outcome.tried, vec!["backup"]);

    // Simulate backup dropping and verify watchdog fails over automatically.
    backup.stop().await.expect("stop backup");
    let reconnected = manager
        .ensure_connected("backup", EngineMode::Private, Some("US"), false, false)
        .await
        .expect("watchdog should reconnect")
        .expect("should return new outcome after drop");
    assert_eq!(reconnected.engine_name, "primary");
    assert!(!manager.history().is_cooling_down("primary"));
    assert!(manager.history().is_cooling_down("backup"));
}

#[test]
fn atomic_write_replaces_file_cleanly() {
    use vpn_core::atomic_write;

    let path = std::env::temp_dir().join("open_rust_vpn_atomic_test.toml");
    atomic_write(&path, "first = true\n").expect("first write");
    atomic_write(&path, "second = true\n").expect("second write");
    let content = std::fs::read_to_string(&path).expect("read back");
    assert_eq!(content, "second = true\n");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn leap_eip_service_json_parses_and_groups_locations() {
    use vpn_core::{parse_eip_service_json, summarize_leap_locations};

    let sample = r#"{
        "gateways": [
            {
                "host": "vpn01-ams.riseup.net",
                "ip_address": "198.51.100.10",
                "location": "Amsterdam",
                "capabilities": {
                    "transport": [
                        { "type": "openvpn" },
                        { "type": "obfs4" },
                        { "type": "openvpn" }
                    ]
                }
            },
            {
                "host": "vpn02-nyc.riseup.net",
                "ip_address": "203.0.113.20",
                "location": "nyc",
                "capabilities": { "transport": [ { "type": "openvpn" } ] }
            },
            {
                "host": "vpn03-ams.riseup.net",
                "ip_address": "198.51.100.11",
                "location": "amsterdam",
                "capabilities": { "transport": [ { "type": "obfs4" } ] }
            },
            {
                "host": "",
                "ip_address": "192.0.2.99",
                "location": "skip-me"
            }
        ]
    }"#;

    let gateways = parse_eip_service_json(sample).expect("valid LEAP JSON parses");
    assert_eq!(gateways.len(), 3, "gateway missing host must be skipped");
    assert_eq!(gateways[0].transports, vec!["obfs4", "openvpn"]);

    let summary = summarize_leap_locations(&gateways);
    assert_eq!(summary.len(), 2);
    assert_eq!(summary[0].location, "amsterdam");
    assert_eq!(summary[0].gateway_count, 2);
    assert_eq!(summary[1].location, "nyc");
    assert_eq!(summary[1].gateway_count, 1);
}

#[tokio::test]
async fn stress_test_failover_and_cooldown_5000_cycles() {
    use std::collections::HashMap;
    use vpn_core::evict_stale_relays;

    let guard = Arc::new(SimulatedNetworkGuard::new());
    let eng_a = Arc::new(MockEngine::new(
        "engine-a",
        PrivacyLevel::High,
        vec![EngineMode::Private],
        vec![],
    ));
    let eng_b = Arc::new(MockEngine::new(
        "engine-b",
        PrivacyLevel::Medium,
        vec![EngineMode::Private],
        vec![],
    ));
    let eng_c = Arc::new(MockEngine::new(
        "engine-c",
        PrivacyLevel::Low,
        vec![EngineMode::Private],
        vec![],
    ));

    let mut manager = EngineManager::new(vec![eng_a.clone(), eng_b.clone(), eng_c.clone()], guard);
    let base_servers = parse_vpngate_csv(&sample_csv()).expect("sample CSV");

    for i in 0..5_000u64 {
        let country = match i % 3 {
            0 => "JP",
            1 => "US",
            _ => "SG",
        };
        let outcome = manager
            .connect(EngineMode::Private, Some(country), false, false)
            .await
            .expect("failover must always find a healthy engine");
        assert!(["engine-a", "engine-b", "engine-c"].contains(&outcome.engine_name.as_str()));

        // Every 10th cycle, simulate stale relay eviction.
        if i % 10 == 0 {
            let mut last_seen = HashMap::new();
            let now = 1_000_000 + i;
            last_seen.insert(base_servers[0].ip.clone(), now - 30);
            last_seen.insert(base_servers[1].ip.clone(), now - 90_000);
            let kept = evict_stale_relays(base_servers.clone(), &mut last_seen, now, 86_400);
            assert!(kept.iter().any(|s| s.ip == base_servers[0].ip));
            assert!(!kept.iter().any(|s| s.ip == base_servers[1].ip));
        }

        // Every 25th cycle, simulate an active drop and verify watchdog reconnects.
        if i % 25 == 0 {
            let active = outcome.engine_name.clone();
            match active.as_str() {
                "engine-a" => eng_a.stop().await.expect("stop a"),
                "engine-b" => eng_b.stop().await.expect("stop b"),
                _ => eng_c.stop().await.expect("stop c"),
            }
            let re = manager
                .ensure_connected(&active, EngineMode::Private, Some(country), false, false)
                .await
                .expect("watchdog must succeed")
                .expect("watchdog must reconnect after drop");
            assert_ne!(re.engine_name, active);
        }
    }
}

#[test]
fn connection_history_exponential_backoff_and_reset() {
    let mut history = ConnectionHistory::default();

    assert_eq!(history.record_failure_backoff("warp", 60, 600), 60);
    assert_eq!(history.record_failure_backoff("warp", 60, 600), 120);
    assert_eq!(history.record_failure_backoff("warp", 60, 600), 240);
    assert_eq!(history.record_failure_backoff("warp", 60, 600), 480);
    assert_eq!(history.record_failure_backoff("warp", 60, 600), 600);
    assert_eq!(history.record_failure_backoff("warp", 60, 600), 600);
    assert!(history.is_cooling_down("warp"));
    assert_eq!(history.failure_count_by_engine.get("warp"), Some(&6));

    history.record_success("JP", "warp");
    assert!(!history.is_cooling_down("warp"));
    assert!(!history.failure_count_by_engine.contains_key("warp"));
    assert_eq!(history.record_failure_backoff("warp", 60, 600), 60);
}
