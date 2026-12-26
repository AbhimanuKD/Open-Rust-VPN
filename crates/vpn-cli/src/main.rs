#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icon;
mod server;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use vpn_core::plugins::{default_engines, MockEngine};
use vpn_core::{
    load_or_fetch_vpngate, parse_vpngate_csv, summarize_countries, top_servers_for_country,
    CountryInfo, Engine, EngineManager, EngineMode, NetworkGuard, PrivacyLevel,
    SimulatedNetworkGuard,
};

#[derive(Parser)]
#[command(
    name = "open-rust-vpn",
    about = "Free, open-source smart VPN client (MIT)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Lists supported engines and whether each is installed on this computer.
    ListEngines,
    /// Runs a server-less failover simulation proving the chooser switches engines cleanly.
    Simulate {
        /// Optional 2-letter country code (e.g. JP, SG, US, DE).
        #[arg(long, default_value = "JP")]
        country: String,
    },
    /// Fetches live VPN Gate relays (cached for 10 min) and prints top servers for a country.
    FetchVpngate {
        /// 2-letter country code filter.
        #[arg(long, default_value = "JP")]
        country: String,
        /// Cache file path.
        #[arg(long, default_value = "cache/vpngate.json")]
        cache: PathBuf,
    },
    /// Parses a local VPN Gate CSV file and displays top relays + operator/log policy.
    ParseVpngate {
        /// Path to a saved VPN Gate CSV file.
        file: PathBuf,
        /// Optional 2-letter country code filter.
        #[arg(long)]
        country: Option<String>,
    },
    /// Starts the local web UI bridge connected to vpn-core.
    Serve {
        #[arg(long, default_value_t = 17890)]
        port: u16,
        #[arg(long, default_value = "ui")]
        ui_dir: PathBuf,
        #[arg(long, default_value = "cache/vpngate.json")]
        cache: PathBuf,
    },
    /// Runs a safe dry-run Emergency Reset of the simulated kill switch / DNS / IPv6 guard.
    EmergencyReset,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_target(false)
        .without_time()
        .init();

    let cli = Cli::parse();
    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            // Single-instance guard on Windows so double-clicking never spawns duplicate tray icons.
            let _single_instance = acquire_single_instance_or_focus();
            if _single_instance.is_none() {
                return;
            }
            // Double-clicking OpenRustVPN.exe binds a guaranteed-free local port (never collides)
            // and opens the native desktop window with zero browser tabs.
            let (port_tx, port_rx) = std::sync::mpsc::channel();
            let ui_dir = PathBuf::from("ui");
            let cache = std::env::var_os("LOCALAPPDATA")
                .map(|d| PathBuf::from(d).join("OpenRustVPN").join("vpngate.json"))
                .unwrap_or_else(|| PathBuf::from("cache/vpngate.json"));
            std::thread::spawn(move || {
                let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
                rt.block_on(async move {
                    if let Ok((listener, actual_port)) = server::bind_listener(0).await {
                        let _ = port_tx.send(actual_port);
                        let _ =
                            server::run_server_with_listener(listener, actual_port, ui_dir, cache)
                                .await;
                    }
                });
            });
            let actual_port = port_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("Failed to start local VPN backend server");
            run_native_window(&format!("http://127.0.0.1:{actual_port}"));
            return;
        }
    };
    match command {
        Commands::ListEngines => {
            println!("Open Rust VPN — Installed Engines (Section 48.4 order):");
            for engine in default_engines() {
                let avail = if engine.is_available().await {
                    "available"
                } else {
                    "not installed"
                };
                println!(
                    "  - {:<10} | privacy: {:<6?} | status: {}",
                    engine.name(),
                    engine.privacy_level(),
                    avail
                );
            }
        }
        Commands::Simulate { country } => {
            println!("Running failover simulation for country '{country}'...");
            let guard = Arc::new(SimulatedNetworkGuard::new());
            let engines: Vec<Arc<dyn Engine>> = vec![
                Arc::new(
                    MockEngine::new(
                        "riseup",
                        PrivacyLevel::High,
                        vec![EngineMode::Private],
                        vec![],
                    )
                    .with_failure(true)
                    .with_delay(Duration::from_millis(25)),
                ),
                Arc::new(
                    MockEngine::new(
                        "vpngate",
                        PrivacyLevel::Low,
                        vec![EngineMode::Country],
                        vec![CountryInfo {
                            code: country.to_uppercase(),
                            name: "Simulated Relay".to_string(),
                            server_count: 5,
                            best_speed_mbps: None,
                            best_ping_ms: None,
                        }],
                    )
                    .with_delay(Duration::from_millis(30))
                    .with_speed(38.4, 14.2, 52),
                ),
                Arc::new(MockEngine::new(
                    "tor",
                    PrivacyLevel::High,
                    vec![EngineMode::Bypass, EngineMode::Private],
                    vec![],
                )),
            ];

            let mut manager = EngineManager::new(engines, guard.clone());
            match manager
                .connect(EngineMode::Auto, Some(&country), true, false)
                .await
            {
                Ok(outcome) => {
                    println!("Connected via: {}", outcome.engine_name);
                    println!("Tried order:   {:?}", outcome.tried);
                    println!("Privacy level: {:?}", outcome.privacy_level);
                    println!("Kill switch:   {}", guard.is_kill_switch_active());
                    if let Some(warning) = outcome.warning_shown {
                        println!("Safety notice: {warning}");
                    }
                    let _ = manager.disconnect_all().await;
                    println!(
                        "Disconnected cleanly. Kill switch: {}",
                        guard.is_kill_switch_active()
                    );
                }
                Err(e) => {
                    eprintln!("Simulation failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::FetchVpngate { country, cache } => match load_or_fetch_vpngate(&cache).await {
            Ok((servers, from_cache)) => {
                let countries = summarize_countries(&servers);
                println!(
                    "Loaded {} VPN Gate relays across {} countries (from_cache={from_cache}).",
                    servers.len(),
                    countries.len()
                );
                let top = top_servers_for_country(&servers, &country, 5);
                println!("Top {} relays for '{}':", top.len(), country.to_uppercase());
                for s in top {
                    println!(
                        "  - {} ({}) | ping: {:?} ms | speed: {:.1} Mbps | {}",
                        s.host_name,
                        s.ip,
                        s.ping_ms,
                        s.speed_bps as f64 / 1_000_000.0,
                        s.operator_summary()
                    );
                }
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        Commands::ParseVpngate { file, country } => {
            let text = match std::fs::read_to_string(&file) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Could not read {}: {e}", file.display());
                    std::process::exit(1);
                }
            };
            match parse_vpngate_csv(&text) {
                Ok(servers) => {
                    let countries = summarize_countries(&servers);
                    println!(
                        "Parsed {} VPN Gate relays across {} countries.",
                        servers.len(),
                        countries.len()
                    );
                    let code = country.as_deref().unwrap_or("JP");
                    let top = top_servers_for_country(&servers, code, 5);
                    println!("Top {} relays for '{}':", top.len(), code.to_uppercase());
                    for s in top {
                        println!(
                            "  - {} ({}) | ping: {:?} ms | speed: {:.1} Mbps | {}",
                            s.host_name,
                            s.ip,
                            s.ping_ms,
                            s.speed_bps as f64 / 1_000_000.0,
                            s.operator_summary()
                        );
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Serve {
            port,
            ui_dir,
            cache,
        } => {
            if let Err(e) = server::run_server(port, ui_dir, cache).await {
                eprintln!("Server error: {e}");
                std::process::exit(1);
            }
        }
        Commands::EmergencyReset => {
            let guard = SimulatedNetworkGuard::new();
            let _ = guard.emergency_reset();
            println!("Emergency reset complete (dry-run simulated guard cleared).");
        }
    }
}

#[cfg(windows)]
struct SingleInstanceGuard(isize);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        extern "system" {
            fn CloseHandle(h_object: isize) -> i32;
        }
        if self.0 != 0 {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_or_focus() -> Option<SingleInstanceGuard> {
    extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *const std::ffi::c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> isize;
        fn GetLastError() -> u32;
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
        fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(h_wnd: isize) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const SW_RESTORE: i32 = 9;

    let name: Vec<u16> = "Local\\OpenRustVPN-SingleInstance\0".encode_utf16().collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle != 0 && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let title: Vec<u16> = "Open Rust VPN\0".encode_utf16().collect();
        unsafe {
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if hwnd != 0 {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            CloseHandle(handle);
        }
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

#[cfg(not(windows))]
fn acquire_single_instance_or_focus() -> Option<()> {
    Some(())
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy)]
struct WindowState {
    width: f64,
    height: f64,
    x: Option<f64>,
    y: Option<f64>,
}

fn window_state_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("OpenRustVPN").join("window_state.json"))
        .unwrap_or_else(|| PathBuf::from("window_state.json"))
}

fn load_window_state(path: &std::path::Path) -> Option<WindowState> {
    let text = std::fs::read_to_string(path).ok()?;
    let st: WindowState = serde_json::from_str(&text).ok()?;
    if !st.width.is_finite() || !st.height.is_finite() || st.width < 200.0 || st.height < 200.0 {
        return None;
    }
    println!(
        "[window] loaded state from {}: {:.0}x{:.0} @ ({:?}, {:?})",
        path.display(),
        st.width,
        st.height,
        st.x.map(|v| v.round()),
        st.y.map(|v| v.round()),
    );
    Some(st)
}

fn save_window_state(window: &tao::window::Window, path: &std::path::Path) {
    if window.is_minimized() {
        return;
    }
    let scale = window.scale_factor();
    let size = window.inner_size().to_logical::<f64>(scale);
    let width = size.width.max(860.0);
    let height = size.height.max(540.0);
    let (x, y) = match window.outer_position() {
        Ok(pos) => {
            let lp = pos.to_logical::<f64>(scale);
            // Ignore Windows minimized/offscreen sentinel coordinates (-32000).
            if lp.x.is_finite() && lp.y.is_finite() && lp.x > -10_000.0 && lp.y > -10_000.0 {
                (Some(lp.x), Some(lp.y))
            } else {
                (None, None)
            }
        }
        Err(_) => (None, None),
    };
    let st = WindowState {
        width,
        height,
        x,
        y,
    };
    if let Ok(json) = serde_json::to_string_pretty(&st) {
        if vpn_core::atomic_write(path, &json).is_ok() {
            println!(
                "[window] saved state to {}: {:.0}x{:.0} @ ({:?}, {:?})",
                path.display(),
                st.width,
                st.height,
                st.x.map(|v| v.round()),
                st.y.map(|v| v.round()),
            );
        }
    }
}

fn open_in_default_browser(url: &str) {
    let _ = std::process::Command::new("explorer.exe").arg(url).spawn();
}

/// Runs a tray-only session (no native window) when WebView2 is not installed.
/// The local HTTP API still drives all connect/disconnect logic; the UI renders
/// in the user's default browser instead.
fn run_tray_only(
    event_loop: tao::event_loop::EventLoop<()>,
    _window: tao::window::Window,
    tray_icon_red: tray_icon::Icon,
    tray_icon_green: tray_icon::Icon,
    url: String,
) {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;
    use tao::event_loop::ControlFlow;
    use serde_json::Value;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{MouseButton, TrayIconBuilder, TrayIconEvent};

    let port: u16 = url
        .rsplit(':')
        .next()
        .and_then(|s| s.trim_end_matches('/').parse().ok())
        .unwrap_or(17890);

    let tray_menu = Menu::new();
    let status_item = MenuItem::new("● Disconnected", false, None);
    let speed_item = MenuItem::new("↓0.0 / ↑0.0 Mbps · Ping —", false, None);
    let toggle_item = MenuItem::new("Connect (Auto)", true, None);
    let reset_item = MenuItem::new("Emergency Reset", true, None);
    let quit_item = MenuItem::new("Quit", true, None);
    let toggle_id = toggle_item.id().clone();
    let reset_id = reset_item.id().clone();
    let quit_id = quit_item.id().clone();
    let _ = tray_menu.append(&status_item);
    let _ = tray_menu.append(&speed_item);
    let _ = tray_menu.append(&toggle_item);
    let _ = tray_menu.append(&reset_item);
    let _ = tray_menu.append(&quit_item);

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("Open Rust VPN — Disconnected")
        .with_icon(tray_icon_red.clone())
        .build()
        .expect("Failed to create system tray icon");

    let (tray_tx, tray_rx_state) = std::sync::mpsc::channel::<(bool, String, String, String)>();
    let tray_monitor_enabled = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let bg_enabled = Arc::clone(&tray_monitor_enabled);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if !bg_enabled.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "GET /api/monitor HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_err() {
                continue;
            }
            let mut raw = String::new();
            if stream.read_to_string(&mut raw).is_err() {
                continue;
            }
            let Some((_, body)) = raw.split_once("\r\n\r\n") else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(body) else {
                continue;
            };
            let connected = val.get("connected").and_then(|v| v.as_bool()).unwrap_or(false);
            let country = val.get("country").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
            let down = val.get("down_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let up = val.get("up_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let ping = val.get("ping_ms").and_then(|v| v.as_u64()).map(|p| format!("{p} ms")).unwrap_or_else(|| "—".to_string());
            let status_line = match (connected, country) {
                (true, Some(cc)) => format!("● Connected ({cc})"),
                (true, None) => "● Connected".to_string(),
                _ => "● Disconnected".to_string(),
            };
            let speed_line = format!("↓{down:.1} / ↑{up:.1} Mbps · Ping {ping}");
            let tip = format!("Open Rust VPN — {} ({speed_line})", status_line.trim_start_matches("● "));
            if tray_tx.send((connected, status_line, speed_line, tip)).is_err() {
                break;
            }
        }
    });

    let fire_post = move |path: &'static str, body: &'static str| {
        std::thread::spawn(move || {
            use std::io::Write;
            use std::net::TcpStream;
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let req = format!(
                    "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(req.as_bytes());
            }
        });
    };

    let menu_rx = MenuEvent::receiver();
    let tray_rx = TrayIconEvent::receiver();
    let mut last_connected = false;

    event_loop.run(move |_event, _, control_flow| {
        let next_tick = std::time::Instant::now() + Duration::from_millis(120);
        *control_flow = ControlFlow::WaitUntil(next_tick);

        while let Ok((connected, status_line, speed_line, tip)) = tray_rx_state.try_recv() {
            if connected != last_connected {
                let next_icon = if connected {
                    tray_icon_green.clone()
                } else {
                    tray_icon_red.clone()
                };
                let _ = tray.set_icon(Some(next_icon));
            }
            last_connected = connected;
            let _ = tray.set_tooltip(Some(tip));
            status_item.set_text(status_line);
            speed_item.set_text(speed_line);
            toggle_item.set_text(if connected { "Disconnect" } else { "Connect (Auto)" });
        }

        while let Ok(menu_ev) = menu_rx.try_recv() {
            if menu_ev.id == toggle_id {
                if last_connected {
                    fire_post("/api/disconnect", "{}");
                } else {
                    fire_post("/api/connect", r#"{"mode":"auto"}"#);
                }
            } else if menu_ev.id == reset_id {
                fire_post("/api/emergency-reset", "{}");
            } else if menu_ev.id == quit_id {
                *control_flow = ControlFlow::Exit;
            }
        }

        while let Ok(tray_ev) = tray_rx.try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                ..
            } = tray_ev
            {
                open_in_default_browser(&url);
            }
        }
    });
}

fn run_native_window(url: &str) {
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoop};
    use tao::window::{Icon as WindowIcon, WindowBuilder};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon as TrayIcon, MouseButton, TrayIconBuilder, TrayIconEvent};
    use wry::WebViewBuilder;

    let icon_rgba_red = icon::guru_yantra_rgba_colored(32, false);
    let icon_rgba_green = icon::guru_yantra_rgba_colored(32, true);
    let win_icon = WindowIcon::from_rgba(icon_rgba_red.clone(), 32, 32).ok();
    let tray_icon_red = TrayIcon::from_rgba(icon_rgba_red, 32, 32).expect("valid red tray icon RGBA");
    let tray_icon_green =
        TrayIcon::from_rgba(icon_rgba_green, 32, 32).expect("valid green tray icon RGBA");

    let event_loop = EventLoop::new();

    let win_state_path = window_state_path();
    let saved_state = load_window_state(&win_state_path);

    // Restore previously saved size & position (clamped to primary monitor),
    // or auto-size and center a spacious 2-column dashboard (~1160x720) on first launch.
    let (win_w, win_h, pos_x, pos_y) = if let Some(mon) = event_loop.primary_monitor() {
        let scale = mon.scale_factor();
        let phys = mon.size();
        let mon_w = phys.width as f64 / scale;
        let mon_h = phys.height as f64 / scale;
        let max_w = (mon_w - 48.0).max(860.0);
        let max_h = (mon_h - 80.0).max(540.0);
        let (target_w, target_h) = match saved_state {
            Some(st) => (st.width, st.height),
            None => (1160.0_f64, 720.0_f64),
        };
        let w = target_w.clamp(860.0, max_w);
        let h = target_h.clamp(540.0, max_h);
        let (x, y) = match saved_state.and_then(|st| st.x.zip(st.y)) {
            Some((sx, sy)) => (
                sx.clamp(0.0, (mon_w - w).max(0.0)),
                sy.clamp(0.0, (mon_h - h).max(0.0)),
            ),
            None => (((mon_w - w) * 0.5).max(0.0), ((mon_h - h) * 0.45).max(0.0)),
        };
        (w, h, Some(x), Some(y))
    } else {
        match saved_state {
            Some(st) => (st.width.max(860.0), st.height.max(540.0), st.x, st.y),
            None => (1160.0, 720.0, None, None),
        }
    };

    let mut builder = WindowBuilder::new()
        .with_title("Open Rust VPN")
        .with_inner_size(LogicalSize::new(win_w, win_h))
        .with_min_inner_size(LogicalSize::new(860.0, 540.0))
        .with_resizable(true);
    if let (Some(x), Some(y)) = (pos_x, pos_y) {
        builder = builder.with_position(tao::dpi::LogicalPosition::new(x, y));
    }
    if let Some(ic) = win_icon {
        builder = builder.with_window_icon(Some(ic));
    }
    let window = builder
        .build(&event_loop)
        .expect("Failed to create desktop window");

    // Re-apply logical size & position after build to avoid HiDPI clamping drift in tao.
    window.set_inner_size(LogicalSize::new(win_w, win_h));
    if let (Some(x), Some(y)) = (pos_x, pos_y) {
        window.set_outer_position(tao::dpi::LogicalPosition::new(x, y));
    }

    // Store WebView2 profile inside %LOCALAPPDATA%\OpenRustVPN so the app folder stays clean.
    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("OpenRustVPN").join("webview"))
        .unwrap_or_else(|| std::env::temp_dir().join("OpenRustVPN-webview"));
    let _ = std::fs::create_dir_all(&data_dir);
    let mut web_context = wry::WebContext::new(Some(data_dir));

    let _webview = match WebViewBuilder::with_web_context(&mut web_context)
        .with_url(url)
        .build(&window)
    {
        Ok(wv) => wv,
        Err(_) => {
            // WebView2 is not installed on this PC: open the UI in the default browser
            // and run tray-only so the app still "shows" and fully works.
            window.set_visible(false);
            open_in_default_browser(url);
            run_tray_only(event_loop, window, tray_icon_red, tray_icon_green, url.to_string());
            return;
        }
    };

    let local_port: u16 = url
        .rsplit(':')
        .next()
        .and_then(|s| s.trim_end_matches('/').parse().ok())
        .unwrap_or(17890);

    // System tray menu right next to Windows Wi-Fi/clock: live status + quick controls.
    let tray_menu = Menu::new();
    let status_item = MenuItem::new("● Disconnected", false, None);
    let speed_item = MenuItem::new("↓0.0 / ↑0.0 Mbps · Ping —", false, None);
    let show_item = MenuItem::new("Show Open Rust VPN", true, None);
    let toggle_item = MenuItem::new("Connect (Auto)", true, None);
    let tip_toggle_item = MenuItem::new("Tray Monitor: ON", true, None);
    let clear_item = MenuItem::new("Clear Cache & Data", true, None);
    let reset_item = MenuItem::new("Emergency Reset", true, None);
    let quit_item = MenuItem::new("Quit", true, None);
    let show_id = show_item.id().clone();
    let toggle_id = toggle_item.id().clone();
    let tip_toggle_id = tip_toggle_item.id().clone();
    let clear_id = clear_item.id().clone();
    let reset_id = reset_item.id().clone();
    let quit_id = quit_item.id().clone();
    let _ = tray_menu.append(&status_item);
    let _ = tray_menu.append(&speed_item);
    let _ = tray_menu.append(&show_item);
    let _ = tray_menu.append(&toggle_item);
    let _ = tray_menu.append(&tip_toggle_item);
    let _ = tray_menu.append(&clear_item);
    let _ = tray_menu.append(&reset_item);
    let _ = tray_menu.append(&quit_item);

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("Open Rust VPN — Disconnected")
        .with_icon(tray_icon_red.clone())
        .build()
        .expect("Failed to create system tray icon");

    // Background thread polls /api/monitor every 2s over loopback TCP (zero extra crates).
    let (tray_tx, tray_rx_state) = std::sync::mpsc::channel::<(bool, String, String, String)>();
    let tray_monitor_enabled = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let bg_enabled = Arc::clone(&tray_monitor_enabled);
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if !bg_enabled.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let Ok(mut stream) = TcpStream::connect(("127.0.0.1", local_port)) else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "GET /api/monitor HTTP/1.1\r\nHost: 127.0.0.1:{local_port}\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_err() {
                continue;
            }
            let mut raw = String::new();
            if stream.read_to_string(&mut raw).is_err() {
                continue;
            }
            let Some((_, body)) = raw.split_once("\r\n\r\n") else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
                continue;
            };
            let connected = val
                .get("connected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let country = val
                .get("country")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let down = val.get("down_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let up = val.get("up_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let ping = val
                .get("ping_ms")
                .and_then(|v| v.as_u64())
                .map(|p| format!("{p} ms"))
                .unwrap_or_else(|| "—".to_string());
            let status_line = match (connected, country) {
                (true, Some(cc)) => format!("● Connected ({cc})"),
                (true, None) => "● Connected".to_string(),
                _ => "● Disconnected".to_string(),
            };
            let speed_line = format!("↓{down:.1} / ↑{up:.1} Mbps · Ping {ping}");
            let tip = format!("Open Rust VPN — {} ({speed_line})", status_line.trim_start_matches("● "));
            if tray_tx.send((connected, status_line, speed_line, tip)).is_err() {
                break;
            }
        }
    });

    let fire_post = move |path: &'static str, body: &'static str| {
        std::thread::spawn(move || {
            use std::io::Write;
            use std::net::TcpStream;
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", local_port)) {
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let req = format!(
                    "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{local_port}\r\nOrigin: http://127.0.0.1:{local_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(req.as_bytes());
            }
        });
    };

    let mut last_connected = false;
    let mut pending_save_at: Option<std::time::Instant> = None;
    let menu_rx = MenuEvent::receiver();
    let tray_rx = TrayIconEvent::receiver();

    event_loop.run(move |event, _, control_flow| {
        let next_tick = std::time::Instant::now() + Duration::from_millis(120);
        *control_flow = ControlFlow::WaitUntil(next_tick);

        if let Some(deadline) = pending_save_at {
            if std::time::Instant::now() >= deadline {
                pending_save_at = None;
                save_window_state(&window, &win_state_path);
            }
        }

        // Apply latest live status/speed updates to the tray icon (GREEN/RED), tooltip & menu items.
        while let Ok((connected, status_line, speed_line, tip)) = tray_rx_state.try_recv() {
            if connected != last_connected {
                let next_icon = if connected {
                    tray_icon_green.clone()
                } else {
                    tray_icon_red.clone()
                };
                let _ = tray.set_icon(Some(next_icon));
            }
            last_connected = connected;
            let _ = tray.set_tooltip(Some(tip));
            status_item.set_text(status_line);
            speed_item.set_text(speed_line);
            toggle_item.set_text(if connected {
                "Disconnect"
            } else {
                "Connect (Auto)"
            });
        }

        // Handle right-click tray menu actions.
        while let Ok(menu_ev) = menu_rx.try_recv() {
            if menu_ev.id == show_id {
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            } else if menu_ev.id == toggle_id {
                if last_connected {
                    fire_post("/api/disconnect", "{}");
                } else {
                    fire_post("/api/connect", r#"{"mode":"auto"}"#);
                }
            } else if menu_ev.id == tip_toggle_id {
                let prev = tray_monitor_enabled.load(std::sync::atomic::Ordering::Relaxed);
                let next = !prev;
                tray_monitor_enabled.store(next, std::sync::atomic::Ordering::Relaxed);
                tip_toggle_item.set_text(if next {
                    "Tray Monitor: ON"
                } else {
                    "Tray Monitor: OFF"
                });
                if !next {
                    speed_item.set_text("Tray monitor paused");
                    let _ = tray.set_tooltip(Some("Open Rust VPN — Monitor paused"));
                }
            } else if menu_ev.id == clear_id {
                fire_post("/api/cache/clear", "{}");
            } else if menu_ev.id == reset_id {
                fire_post("/api/emergency-reset", "{}");
            } else if menu_ev.id == quit_id {
                save_window_state(&window, &win_state_path);
                *control_flow = ControlFlow::Exit;
            }
        }

        // Left-clicking the tray icon restores and focuses the window.
        while let Ok(tray_ev) = tray_rx.try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                ..
            } = tray_ev
            {
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            }
        }

        // Persist window dimensions debounced (~400ms) on resize/move so even abrupt exits restore cleanly.
        if let Event::WindowEvent {
            window_id,
            event: WindowEvent::Resized(_) | WindowEvent::Moved(_),
            ..
        } = event
        {
            if window_id == window.id() && !window.is_minimized() {
                pending_save_at = Some(std::time::Instant::now() + Duration::from_millis(400));
            }
        }

        // Clicking the window Close (X) button saves window dimensions and exits cleanly.
        if let Event::WindowEvent {
            window_id,
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            if window_id == window.id() {
                pending_save_at = None;
                save_window_state(&window, &win_state_path);
                *control_flow = ControlFlow::Exit;
            }
        }
    });
}
