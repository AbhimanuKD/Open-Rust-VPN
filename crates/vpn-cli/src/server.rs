use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use vpn_core::plugins::{default_engines, MockEngine};
use vpn_core::{
    check_for_update, connect_windows_l2tp_country, disconnect_windows_l2tp,
    download_update_asset_verified, fetch_any_free_leap_gateways, fetch_cloudflare_trace,
    filter_sstp_reachable_relays, find_warp_cli, generate_keypair, load_or_fetch_vpngate,
    parse_wireguard_config, summarize_countries, summarize_leap_locations,
    test_local_wireguard_tunnel, AppSettings, CloudflareWarpEngine, ConnectionHistory,
    CountryInfo, Engine, EngineManager, EngineMode, LeapLocationSummary, NetworkGuard,
    PrivacyLevel, SimulatedNetworkGuard, VpnGateServer, APP_VERSION, VPNGATE_CACHE_TTL_SECS,
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<Mutex<BridgeState>>,
    pub connect_epoch: Arc<std::sync::atomic::AtomicU64>,
    pub active_dial: Arc<std::sync::Mutex<Option<tokio::task::AbortHandle>>>,
    pub ui_dir: PathBuf,
    pub settings_path: PathBuf,
    pub cache_path: PathBuf,
    pub history_path: PathBuf,
    pub port: u16,
}

pub struct BridgeState {
    pub connected: bool,
    pub live_connected: bool,
    pub active_engine: Option<String>,
    pub active_country: Option<String>,
    pub privacy_level: Option<PrivacyLevel>,
    pub warning: Option<String>,
    pub settings: AppSettings,
    pub guard: Arc<SimulatedNetworkGuard>,
    pub manager: EngineManager,
    pub countries: Vec<CountryInfo>,
    pub vpngate_servers: Vec<VpnGateServer>,
    pub leap_cache: Option<(std::time::Instant, Vec<LeapLocationSummary>, usize)>,
    pub started_at: std::time::Instant,
    pub last_net_sample: Option<(std::time::Instant, u64, u64)>,
}

#[derive(Serialize)]
struct StatusResponse {
    connected: bool,
    live_mode: bool,
    live_connected: bool,
    warp_installed: bool,
    engine: Option<String>,
    country: Option<String>,
    privacy: Option<String>,
    warning: Option<String>,
    kill_switch: bool,
    countries: Vec<CountryInfo>,
    installed_engines: Vec<String>,
}

#[derive(Deserialize)]
struct ConnectRequest {
    mode: Option<String>,
    country: Option<String>,
}

#[derive(Deserialize)]
struct SettingsPatch {
    kill_switch: Option<bool>,
    auto_connect: Option<bool>,
    allow_public_nodes: Option<bool>,
    auto_update: Option<bool>,
}

#[derive(Deserialize)]
struct DownloadUpdateRequest {
    download_url: String,
    #[serde(default)]
    expected_sha256: Option<String>,
}

#[derive(Deserialize)]
struct WireGuardImportRequest {
    config_text: String,
}

fn parse_mode(s: Option<&str>) -> EngineMode {
    match s.unwrap_or("auto").to_lowercase().as_str() {
        "private" => EngineMode::Private,
        "country" => EngineMode::Country,
        "bypass" => EngineMode::Bypass,
        _ => EngineMode::Auto,
    }
}

fn build_manager(
    guard: Arc<SimulatedNetworkGuard>,
    history: ConnectionHistory,
) -> (EngineManager, bool) {
    let warp_installed = find_warp_cli().is_some();
    if warp_installed {
        // Real official Cloudflare WARP engine — protects real internet traffic!
        let engines: Vec<Arc<dyn Engine>> = vec![Arc::new(CloudflareWarpEngine::new())];
        return (EngineManager::new(engines, guard).with_history(history), true);
    }

    // Simulation fallback until official Cloudflare WARP (https://1.1.1.1/) is installed.
    let engines: Vec<Arc<dyn Engine>> = vec![
        Arc::new(
            MockEngine::new(
                "riseup",
                PrivacyLevel::High,
                vec![EngineMode::Private],
                vec![],
            )
            .with_delay(Duration::from_millis(80)),
        ),
        Arc::new(
            MockEngine::new(
                "vpngate",
                PrivacyLevel::Low,
                vec![EngineMode::Country],
                vec![],
            )
            .with_delay(Duration::from_millis(80)),
        ),
        Arc::new(
            MockEngine::new(
                "tor",
                PrivacyLevel::High,
                vec![EngineMode::Bypass, EngineMode::Private],
                vec![],
            )
            .with_delay(Duration::from_millis(120)),
        ),
    ];
    (EngineManager::new(engines, guard).with_history(history), false)
}

pub async fn bind_listener(port: u16) -> std::io::Result<(TcpListener, u16)> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).await?;
    let actual_port = listener.local_addr()?.port();
    Ok((listener, actual_port))
}

pub async fn run_server(port: u16, ui_dir: PathBuf, cache_path: PathBuf) -> std::io::Result<()> {
    let (listener, actual_port) = bind_listener(port).await?;
    run_server_with_listener(listener, actual_port, ui_dir, cache_path).await
}

pub async fn run_server_with_listener(
    listener: TcpListener,
    actual_port: u16,
    ui_dir: PathBuf,
    cache_path: PathBuf,
) -> std::io::Result<()> {
    let guard = Arc::new(SimulatedNetworkGuard::new());
    let initial_countries = vec![
        CountryInfo {
            code: "JP".to_string(),
            name: "Japan".to_string(),
            server_count: 1,
            best_speed_mbps: None,
            best_ping_ms: None,
        },
        CountryInfo {
            code: "SG".to_string(),
            name: "Singapore".to_string(),
            server_count: 1,
            best_speed_mbps: None,
            best_ping_ms: None,
        },
        CountryInfo {
            code: "US".to_string(),
            name: "United States".to_string(),
            server_count: 1,
            best_speed_mbps: None,
            best_ping_ms: None,
        },
    ];

    let settings_path = PathBuf::from("settings.toml");
    let history_path = cache_path
        .parent()
        .map(|p| p.join("history.json"))
        .unwrap_or_else(|| PathBuf::from("history.json"));
    let loaded_settings = AppSettings::load(&settings_path).unwrap_or_default();
    let loaded_history = ConnectionHistory::load(&history_path).unwrap_or_default();
    let (manager, _is_live) = build_manager(guard.clone(), loaded_history);

    let state = AppState {
        inner: Arc::new(Mutex::new(BridgeState {
            connected: false,
            live_connected: false,
            active_engine: None,
            active_country: None,
            privacy_level: None,
            warning: None,
            settings: loaded_settings,
            guard: guard.clone(),
            manager,
            countries: initial_countries,
            vpngate_servers: Vec::new(),
            leap_cache: None,
            started_at: std::time::Instant::now(),
            last_net_sample: None,
        })),
        connect_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        active_dial: Arc::new(std::sync::Mutex::new(None)),
        ui_dir,
        settings_path,
        cache_path: cache_path.clone(),
        history_path: history_path.clone(),
        port: actual_port,
    };

    println!("Open Rust VPN UI server running at http://127.0.0.1:{actual_port}");
    println!("Press Ctrl+C to stop.");

    // Periodically refresh the live VPN Gate country list in the background (every 10 min)
    // and keep only relays whose SSTP port 443 is reachable — zero manual restarts required.
    // On the first successful load, honor `settings.auto_connect` once if enabled.
    let bg_state = state.inner.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(VPNGATE_CACHE_TTL_SECS));
        let mut auto_connect_attempted = false;
        loop {
            interval.tick().await;
            if let Ok((servers, _from_cache)) = load_or_fetch_vpngate(&cache_path).await {
                let reachable = filter_sstp_reachable_relays(&servers).await;
                let live = summarize_countries(&reachable);
                if !live.is_empty() {
                    let should_auto_connect = {
                        let mut s = bg_state.lock().await;
                        s.countries = live;
                        s.vpngate_servers = reachable.clone();
                        let run = !auto_connect_attempted && s.settings.auto_connect && !s.connected;
                        auto_connect_attempted = true;
                        run
                    };
                    if should_auto_connect {
                        if let Ok(conn) = connect_windows_l2tp_country(&reachable, "JP", 6).await {
                            let mut s = bg_state.lock().await;
                            if !s.connected {
                                s.connected = true;
                                s.live_connected = true;
                                s.active_engine = Some(format!(
                                    "VPN Gate {} ({} · {})",
                                    conn.protocol, conn.server_ip, conn.operator
                                ));
                                s.active_country = Some(conn.country_code);
                                s.privacy_level = Some(PrivacyLevel::Low);
                                s.warning = Some(conn.warning);
                            }
                        } else {
                            let mut s = bg_state.lock().await;
                            if !s.connected {
                                let ks = s.settings.kill_switch;
                                let ap = s.settings.allow_public_nodes;
                                if let Ok(out) = s
                                    .manager
                                    .connect(EngineMode::Auto, Some("JP"), ks, ap)
                                    .await
                                {
                                    let is_real_warp =
                                        find_warp_cli().is_some() && out.engine_name == "warp";
                                    s.connected = true;
                                    s.live_connected = is_real_warp;
                                    s.active_engine = Some(out.engine_name);
                                    s.active_country = Some("JP".to_string());
                                    s.privacy_level = Some(out.privacy_level);
                                    s.warning = out.warning_shown;
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // Background connection watchdog (every 30s): automatically fails over and persists
    // connection history if a managed engine drops unexpectedly.
    let wd_state = state.inner.clone();
    let wd_history_path = history_path;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let mut s = wd_state.lock().await;
            if !s.connected || s.live_connected {
                continue;
            }
            let Some(active) = s.active_engine.clone() else {
                continue;
            };
            let country = s.active_country.clone();
            let kill_switch = s.settings.kill_switch;
            let allow_public = s.settings.allow_public_nodes;
            if let Ok(Some(outcome)) = s
                .manager
                .ensure_connected(
                    &active,
                    EngineMode::Auto,
                    country.as_deref(),
                    kill_switch,
                    allow_public,
                )
                .await
            {
                s.active_engine = Some(outcome.engine_name);
                s.privacy_level = Some(outcome.privacy_level);
                s.warning = outcome.warning_shown;
                let _ = s.manager.history().save(&wd_history_path);
            }
        }
    });

    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, st).await;
        });
    }
}

async fn run_hidden_cmd_timeout(program: &str, args: &[&str], timeout_secs: u64) {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let _ = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await;
}

async fn force_disconnect_all_tunnels() {
    let _ = tokio::time::timeout(Duration::from_secs(3), disconnect_windows_l2tp()).await;
    run_hidden_cmd_timeout("rasdial", &["OpenRustVPN-Relay", "/disconnect"], 3).await;
    run_hidden_cmd_timeout("rasdial", &["/disconnect"], 3).await;
    if let Some(warp_bin) = find_warp_cli() {
        let bin_str = warp_bin.to_string_lossy().into_owned();
        run_hidden_cmd_timeout(&bin_str, &["disconnect"], 5).await;
    }
}

fn abort_active_dial(state: &AppState) {
    if let Ok(mut slot) = state.active_dial.lock() {
        if let Some(handle) = slot.take() {
            handle.abort();
        }
    }
}

fn clear_active_dial(state: &AppState) {
    if let Ok(mut slot) = state.active_dial.lock() {
        let _ = slot.take();
    }
}

async fn sample_windows_net_bytes() -> Option<(u64, u64)> {
    let mut cmd = tokio::process::Command::new("netstat");
    cmd.arg("-e");
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW — prevents flashing console popup!
    }
    let output = cmd.output().await.ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(label), Some(rx_s), Some(tx_s)) = (parts.next(), parts.next(), parts.next()) {
            if label.eq_ignore_ascii_case("Bytes") {
                let rx = rx_s.parse::<u64>().ok()?;
                let tx = tx_s.parse::<u64>().ok()?;
                return Some((rx, tx));
            }
        }
    }
    None
}

async fn measure_tcp_ping_ms() -> Option<u64> {
    let start = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_millis(1200),
        tokio::net::TcpStream::connect("1.1.1.1:443"),
    )
    .await;
    match res {
        Ok(Ok(_)) => Some(start.elapsed().as_millis() as u64),
        _ => None,
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let h = host.to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let o = origin.to_ascii_lowercase();
    o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String), (&'static str, &'static str)> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err(("400 Bad Request", "Empty request")),
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(("400 Bad Request", "Read error")),
            Err(_) => return Err(("408 Request Timeout", "Request timed out")),
        };
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(("431 Request Header Fields Too Large", "Headers too large"));
        }
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(("431 Request Header Fields Too Large", "Headers too large"));
    }

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let content_length = match header_value(&header_str, "content-length") {
        Some(v) => match v.parse::<usize>() {
            Ok(len) => len,
            Err(_) => return Err(("400 Bad Request", "Invalid Content-Length")),
        },
        None => 0,
    };

    if content_length > MAX_BODY_BYTES {
        return Err(("413 Payload Too Large", "Payload too large"));
    }

    let body_start = header_end + 4;
    let mut body = raw[body_start..].to_vec();
    if body.len() > MAX_BODY_BYTES {
        return Err(("413 Payload Too Large", "Payload too large"));
    }

    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut buf = vec![0u8; remaining.min(4096)];
        let n = match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(0)) => return Err(("400 Bad Request", "Incomplete request body")),
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(("400 Bad Request", "Read error")),
            Err(_) => return Err(("408 Request Timeout", "Request timed out")),
        };
        body.extend_from_slice(&buf[..n]);
        if body.len() > MAX_BODY_BYTES {
            return Err(("413 Payload Too Large", "Payload too large"));
        }
    }
    body.truncate(content_length);
    Ok((header_str, String::from_utf8_lossy(&body).into_owned()))
}

async fn handle_connection(mut stream: TcpStream, state: AppState) -> std::io::Result<()> {
    let (headers, body) = match read_http_request(&mut stream).await {
        Ok(parsed) => parsed,
        Err((status, msg)) => {
            return write_response(&mut stream, status, "text/plain", msg.as_bytes()).await;
        }
    };
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let host_ok = header_value(&headers, "host")
        .map(|h| is_allowed_host(h, state.port))
        .unwrap_or(false);
    if !host_ok {
        return write_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"Invalid Host header",
        )
        .await;
    }

    if method == "POST" {
        if let Some(origin) = header_value(&headers, "origin") {
            if !is_allowed_origin(origin, state.port) {
                return write_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Invalid Origin header",
                )
                .await;
            }
        }
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            serve_file(
                &mut stream,
                &state.ui_dir.join("index.html"),
                "text/html; charset=utf-8",
                EMBEDDED_INDEX,
            )
            .await
        }
        ("GET", "/style.css") => {
            serve_file(
                &mut stream,
                &state.ui_dir.join("style.css"),
                "text/css; charset=utf-8",
                EMBEDDED_STYLE,
            )
            .await
        }
        ("GET", "/app.js") => {
            serve_file(
                &mut stream,
                &state.ui_dir.join("app.js"),
                "application/javascript; charset=utf-8",
                EMBEDDED_APP,
            )
            .await
        }
        ("GET", "/api/status") => {
            let mut installed = Vec::new();
            for e in default_engines() {
                if e.is_available().await {
                    installed.push(e.name().to_string());
                }
            }
            let warp_installed = find_warp_cli().is_some();
            if warp_installed && !installed.iter().any(|n| n == "warp") {
                installed.push("warp".to_string());
            }
            let s = state.inner.lock().await;
            let has_l2tp = !s.vpngate_servers.is_empty();
            let resp = StatusResponse {
                connected: s.connected,
                live_mode: warp_installed || has_l2tp,
                live_connected: s.live_connected,
                warp_installed,
                engine: s.active_engine.clone(),
                country: s.active_country.clone(),
                privacy: s.privacy_level.map(|p| format!("{p:?}")),
                warning: s.warning.clone(),
                kill_switch: s.guard.is_kill_switch_active(),
                countries: s.countries.clone(),
                installed_engines: installed,
            };
            let json = serde_json::to_vec(&resp).unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("GET", "/api/security-check") => match fetch_cloudflare_trace().await {
            Ok(trace) => {
                let protected = trace.is_warp_active();
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": true,
                    "ip": trace.ip,
                    "loc": trace.loc,
                    "colo": trace.colo,
                    "warp": trace.warp,
                    "tls": trace.tls,
                    "protected": protected,
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": false,
                    "error": e.to_string(),
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
        },
        ("POST", "/api/connect") => {
            let req_data: ConnectRequest = match serde_json::from_str(&body) {
                Ok(d) => d,
                Err(_) => {
                    return write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        br#"{"ok":false,"error":"Invalid connect JSON payload"}"#,
                    )
                    .await;
                }
            };
            let mode = parse_mode(req_data.mode.as_deref());
            let country = req_data.country.unwrap_or_else(|| "JP".to_string());

            // Bump lock-free connect_epoch and abort any previous in-flight dial immediately.
            let my_epoch = state
                .connect_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            abort_active_dial(&state);

            let mut servers_snapshot = { state.inner.lock().await.vpngate_servers.clone() };
            let warp_ready = find_warp_cli().is_some();

            // If cache refresh hasn't finished yet (e.g. clicked Connect right after launch or cache clear),
            // fetch live VPN Gate relays on-demand instead of silently falling back to simulation.
            if servers_snapshot.is_empty() && !(warp_ready && mode == EngineMode::Private) {
                if let Ok((servers, _)) = load_or_fetch_vpngate(&state.cache_path).await {
                    let reachable = filter_sstp_reachable_relays(&servers).await;
                    let live = summarize_countries(&reachable);
                    if !live.is_empty() {
                        let mut s = state.inner.lock().await;
                        s.countries = live;
                        s.vpngate_servers = reachable.clone();
                        servers_snapshot = reachable;
                    }
                }
            }

            if state.connect_epoch.load(std::sync::atomic::Ordering::SeqCst) != my_epoch {
                return write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    br#"{"ok":false,"cancelled":true,"error":"Connection cancelled."}"#,
                )
                .await;
            }

            // 1. Real country connection via Windows 11 built-in SSTP-443 (abortable task, mutex NOT held).
            if !servers_snapshot.is_empty() && !(warp_ready && mode == EngineMode::Private) {
                let country_for_dial = country.clone();
                let join = tokio::spawn(async move {
                    connect_windows_l2tp_country(&servers_snapshot, &country_for_dial, 6).await
                });
                if let Ok(mut slot) = state.active_dial.lock() {
                    *slot = Some(join.abort_handle());
                }
                let dial_res = join.await;
                clear_active_dial(&state);

                let Ok(inner_res) = dial_res else {
                    // Aborted by Disconnect / Emergency Reset.
                    return write_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        br#"{"ok":false,"cancelled":true,"error":"Connection cancelled."}"#,
                    )
                    .await;
                };

                match inner_res {
                    Ok(live) => {
                        if state.connect_epoch.load(std::sync::atomic::Ordering::SeqCst) != my_epoch
                        {
                            force_disconnect_all_tunnels().await;
                            return write_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                br#"{"ok":false,"cancelled":true,"error":"Connection cancelled."}"#,
                            )
                            .await;
                        }
                        let mut s = state.inner.lock().await;
                        s.connected = true;
                        s.live_connected = true;
                        s.active_engine = Some(format!(
                            "VPN Gate {} ({} · {})",
                            live.protocol, live.server_ip, live.operator
                        ));
                        s.active_country = Some(live.country_code.clone());
                        s.privacy_level = Some(PrivacyLevel::Low);
                        s.warning = Some(live.warning.clone());
                        let json = serde_json::to_vec(&serde_json::json!({
                            "ok": true,
                            "live": true,
                            "engine": s.active_engine,
                            "country": live.country_code,
                            "privacy": "Low",
                            "warning": live.warning,
                            "server_ip": live.server_ip,
                            "operator": live.operator,
                            "log_type": live.log_type,
                            "kill_switch": s.guard.is_kill_switch_active(),
                        }))
                        .unwrap_or_default();
                        return write_response(&mut stream, "200 OK", "application/json", &json)
                            .await;
                    }
                    Err(e) => {
                        if state.connect_epoch.load(std::sync::atomic::Ordering::SeqCst) != my_epoch
                        {
                            return write_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                br#"{"ok":false,"cancelled":true,"error":"Connection cancelled."}"#,
                            )
                            .await;
                        }
                        let json = serde_json::to_vec(&serde_json::json!({
                            "ok": false,
                            "live": false,
                            "error": e.to_string(),
                        }))
                        .unwrap_or_default();
                        return write_response(&mut stream, "200 OK", "application/json", &json)
                            .await;
                    }
                }
            }

            // 2. Fallback to Cloudflare WARP (if installed) or simulation.
            let mut s = state.inner.lock().await;
            if state.connect_epoch.load(std::sync::atomic::Ordering::SeqCst) != my_epoch {
                return write_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    br#"{"ok":false,"cancelled":true,"error":"Connection cancelled."}"#,
                )
                .await;
            }
            let kill_switch = s.settings.kill_switch;
            let allow_public = s.settings.allow_public_nodes;
            match s
                .manager
                .connect(mode, Some(&country), kill_switch, allow_public)
                .await
            {
                Ok(out) => {
                    if state.connect_epoch.load(std::sync::atomic::Ordering::SeqCst) != my_epoch {
                        let _ = s.manager.disconnect_all().await;
                        return write_response(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            br#"{"ok":false,"cancelled":true,"error":"Connection cancelled."}"#,
                        )
                        .await;
                    }
                    let is_real_warp = warp_ready && out.engine_name == "warp";
                    s.connected = true;
                    s.live_connected = is_real_warp;
                    s.active_engine = Some(out.engine_name.clone());
                    s.active_country = Some(country.clone());
                    s.privacy_level = Some(out.privacy_level);
                    s.warning = out.warning_shown.clone();
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "live": is_real_warp,
                        "engine": out.engine_name,
                        "country": country,
                        "privacy": format!("{:?}", out.privacy_level),
                        "warning": out.warning_shown,
                        "tried": out.tried,
                        "kill_switch": s.guard.is_kill_switch_active(),
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
                Err(e) => {
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": false,
                        "error": e.to_string(),
                    }))
                    .unwrap_or_default();
                    write_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json",
                        &json,
                    )
                    .await
                }
            }
        }
        ("POST", "/api/disconnect") => {
            // 1. Immediately (0ms, lock-free) bump connect_epoch and abort any in-flight dial.
            state
                .connect_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            abort_active_dial(&state);

            // 2. Force-drop all Windows VPN profiles & WARP outside the state mutex.
            force_disconnect_all_tunnels().await;

            // 3. Clear state & disconnect manager engines (with bounded wait so we never hang).
            if let Ok(mut s) = tokio::time::timeout(Duration::from_secs(2), state.inner.lock()).await
            {
                let _ = s.manager.disconnect_all().await;
                s.connected = false;
                s.live_connected = false;
                s.active_engine = None;
                s.active_country = None;
                s.privacy_level = None;
                s.warning = None;
            }
            write_response(
                &mut stream,
                "200 OK",
                "application/json",
                br#"{"ok":true,"connected":false,"forced":true}"#,
            )
            .await
        }
        ("POST", "/api/emergency-reset") => {
            state
                .connect_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            abort_active_dial(&state);
            force_disconnect_all_tunnels().await;
            if let Ok(mut s) = tokio::time::timeout(Duration::from_secs(2), state.inner.lock()).await
            {
                let _ = s.manager.disconnect_all().await;
                s.connected = false;
                s.live_connected = false;
                s.active_engine = None;
                s.active_country = None;
                s.privacy_level = None;
                s.warning = None;
                s.settings.kill_switch = false;
                let _ = s.settings.save(&state.settings_path);
            }
            write_response(
                &mut stream,
                "200 OK",
                "application/json",
                br#"{"ok":true,"reset":true,"forced":true}"#,
            )
            .await
        }
        ("GET", "/api/settings") => {
            let s = state.inner.lock().await;
            let json = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "version": APP_VERSION,
                "settings": s.settings,
            }))
            .unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("POST", "/api/settings") => {
            let patch: SettingsPatch = match serde_json::from_str(&body) {
                Ok(p) => p,
                Err(_) => {
                    return write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        br#"{"ok":false,"error":"Invalid settings payload"}"#,
                    )
                    .await;
                }
            };
            let mut s = state.inner.lock().await;
            if let Some(v) = patch.kill_switch {
                s.settings.kill_switch = v;
            }
            if let Some(v) = patch.auto_connect {
                s.settings.auto_connect = v;
            }
            if let Some(v) = patch.allow_public_nodes {
                s.settings.allow_public_nodes = v;
            }
            if let Some(v) = patch.auto_update {
                s.settings.auto_update = v;
            }
            let _ = s.settings.save(&state.settings_path);
            let json = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "settings": s.settings,
            }))
            .unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("POST", "/api/check-update") => match check_for_update().await {
            Ok(info) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": true,
                    "info": info,
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": false,
                    "error": e.to_string(),
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
        },
        ("GET", "/api/leap-locations") => {
            let cached = {
                let s = state.inner.lock().await;
                s.leap_cache.as_ref().and_then(|(at, locs, gw_count)| {
                    if at.elapsed() < Duration::from_secs(VPNGATE_CACHE_TTL_SECS) {
                        Some((locs.clone(), *gw_count))
                    } else {
                        None
                    }
                })
            };
            if let Some((locations, gateway_count)) = cached {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": true,
                    "cached": true,
                    "gateway_count": gateway_count,
                    "locations": locations,
                }))
                .unwrap_or_default();
                return write_response(&mut stream, "200 OK", "application/json", &json).await;
            }
            match fetch_any_free_leap_gateways(10).await {
                Ok(gws) => {
                    let gateway_count = gws.len();
                    let locations = summarize_leap_locations(&gws);
                    {
                        let mut s = state.inner.lock().await;
                        s.leap_cache = Some((
                            std::time::Instant::now(),
                            locations.clone(),
                            gateway_count,
                        ));
                    }
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "cached": false,
                        "gateway_count": gateway_count,
                        "locations": locations,
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
                Err(e) => {
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": false,
                        "cached": false,
                        "gateway_count": 0,
                        "locations": [],
                        "error": e.to_string(),
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
            }
        }
        ("GET", "/api/monitor") => {
            let sample = sample_windows_net_bytes().await;
            let ping_ms = measure_tcp_ping_ms().await;
            let (down_mbps, up_mbps, total_rx_mb, total_tx_mb, relay_count, country_count, uptime_secs, connected, active_engine, active_country) = {
                let mut s = state.inner.lock().await;
                let now = std::time::Instant::now();
                let mut d_mbps = 0.0_f64;
                let mut u_mbps = 0.0_f64;
                let mut rx_mb = 0.0_f64;
                let mut tx_mb = 0.0_f64;
                if let Some((rx, tx)) = sample {
                    rx_mb = rx as f64 / (1024.0 * 1024.0);
                    tx_mb = tx as f64 / (1024.0 * 1024.0);
                    if let Some((prev_t, prev_rx, prev_tx)) = s.last_net_sample {
                        let dt = now.duration_since(prev_t).as_secs_f64();
                        if dt > 0.1 {
                            d_mbps = (rx.saturating_sub(prev_rx) as f64 * 8.0) / (dt * 1_000_000.0);
                            u_mbps = (tx.saturating_sub(prev_tx) as f64 * 8.0) / (dt * 1_000_000.0);
                        }
                    }
                    s.last_net_sample = Some((now, rx, tx));
                }
                (
                    (d_mbps * 10.0).round() / 10.0,
                    (u_mbps * 10.0).round() / 10.0,
                    (rx_mb * 10.0).round() / 10.0,
                    (tx_mb * 10.0).round() / 10.0,
                    s.vpngate_servers.len(),
                    s.countries.len(),
                    s.started_at.elapsed().as_secs(),
                    s.connected,
                    s.active_engine.clone(),
                    s.active_country.clone(),
                )
            };
            let json = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "down_mbps": down_mbps,
                "up_mbps": up_mbps,
                "ping_ms": ping_ms,
                "total_rx_mb": total_rx_mb,
                "total_tx_mb": total_tx_mb,
                "relay_count": relay_count,
                "country_count": country_count,
                "uptime_secs": uptime_secs,
                "connected": connected,
                "engine": active_engine,
                "country": active_country,
            }))
            .unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("POST", "/api/cache/clear") => {
            let _ = std::fs::remove_file(&state.cache_path);
            let _ = std::fs::remove_file(&state.history_path);
            {
                let mut s = state.inner.lock().await;
                s.vpngate_servers.clear();
                let h = s.manager.history_mut();
                h.best_engine_by_country.clear();
                h.cooldown_until_by_engine.clear();
            }
            let bg_state = state.inner.clone();
            let bg_cache = state.cache_path.clone();
            tokio::spawn(async move {
                if let Ok((servers, _)) = load_or_fetch_vpngate(&bg_cache).await {
                    let reachable = filter_sstp_reachable_relays(&servers).await;
                    let live = summarize_countries(&reachable);
                    if !live.is_empty() {
                        let mut s = bg_state.lock().await;
                        s.countries = live;
                        s.vpngate_servers = reachable;
                    }
                }
            });
            let json = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "message": "Cache & previous data cleared. Fetching fresh relays...",
            }))
            .unwrap_or_default();
            write_response(&mut stream, "200 OK", "application/json", &json).await
        }
        ("POST", "/api/wg/generate-key") => match generate_keypair() {
            Ok(kp) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": true,
                    "public_key": kp.public_key,
                    "private_key": kp.private_key,
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": false,
                    "error": e.to_string(),
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
        },
        ("POST", "/api/wg/test-tunnel") => match test_local_wireguard_tunnel() {
            Ok(res) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": res.ok,
                    "result": res,
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
            Err(e) => {
                let json = serde_json::to_vec(&serde_json::json!({
                    "ok": false,
                    "error": e.to_string(),
                }))
                .unwrap_or_default();
                write_response(&mut stream, "200 OK", "application/json", &json).await
            }
        },
        ("POST", "/api/wg/import-config") => {
            let req_data: WireGuardImportRequest = match serde_json::from_str(&body) {
                Ok(d) => d,
                Err(_) => {
                    return write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        br#"{"ok":false,"error":"Invalid config payload"}"#,
                    )
                    .await;
                }
            };
            match parse_wireguard_config(&req_data.config_text).and_then(|c| c.safe_summary()) {
                Ok(summary) => {
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "summary": summary,
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
                Err(e) => {
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": false,
                        "error": e.to_string(),
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
            }
        }
        ("POST", "/api/download-update") => {
            let req_data: DownloadUpdateRequest = match serde_json::from_str(&body) {
                Ok(d) => d,
                Err(_) => {
                    return write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        br#"{"ok":false,"error":"Missing download_url"}"#,
                    )
                    .await;
                }
            };
            let dest_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."));
            match download_update_asset_verified(
                &req_data.download_url,
                &dest_dir,
                req_data.expected_sha256.as_deref(),
            )
            .await
            {
                Ok(path) => {
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": true,
                        "saved_to": path.display().to_string(),
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
                Err(e) => {
                    let json = serde_json::to_vec(&serde_json::json!({
                        "ok": false,
                        "error": e.to_string(),
                    }))
                    .unwrap_or_default();
                    write_response(&mut stream, "200 OK", "application/json", &json).await
                }
            }
        }
        _ => write_response(&mut stream, "404 Not Found", "text/plain", b"Not Found").await,
    }
}

const EMBEDDED_INDEX: &[u8] = include_bytes!("../../../ui/index.html");
const EMBEDDED_STYLE: &[u8] = include_bytes!("../../../ui/style.css");
const EMBEDDED_APP: &[u8] = include_bytes!("../../../ui/app.js");

async fn serve_file(
    stream: &mut TcpStream,
    path: &PathBuf,
    content_type: &str,
    fallback: &[u8],
) -> std::io::Result<()> {
    match tokio::fs::read(path).await {
        Ok(bytes) => write_response(stream, "200 OK", content_type, &bytes).await,
        Err(_) => write_response(stream, "200 OK", content_type, fallback).await,
    }
}
