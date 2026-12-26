# Progress Log

## Completed
- Read full `Open Source Rust VPN Blueprint.md` (lines 1–993), including final overrides in Sections 28–31 and audit corrections in Section 48.
- Checked local toolchain: `rustc 1.99.1`, `cargo 1.99.1`, `git 2.56.1`, `node v24.22.3`, `npm 11.19.0`. (`openvpn`, `tor`, `wg`, `warp-cli` are not currently installed in PATH.)
- **Research Round 1 (Section 48.3 verification):** Verified licenses and terms for VPN Gate CSV API, Cloudflare WARP (`warp-cli` only; third-party WireGuard extraction unsupported), RiseupVPN/Bitmask (GPL-3.0), OpenVPN Community (GPLv2), Psiphon (GPLv3), and Tor (3-clause BSD). Documented in `THIRD-PARTY.md`.
- **Research Round 2 (Technical quirks):** Verified VPN Gate CSV structure (`*vpn_servers` preamble, `#HostName` header, base64 `.ovpn` in col 14, trailing `*`) and OpenVPN 2.6+ cipher compatibility requirement (`data-ciphers` + `data-ciphers-fallback AES-128-CBC`).

## In Progress
- Build Cargo workspace (`crates/vpn-core`, `crates/vpn-cli`).
- Implemented `Engine` plugin trait, `EngineManager` chooser/failover, `NetworkGuard` trait with safe `SimulatedNetworkGuard`, `AppSettings` / `ConnectionHistory` stores, VPN Gate CSV parser + OpenVPN 2.6+ cipher patcher, external binary engine wrappers (Riseup, VPN Gate/OpenVPN, official `warp-cli`, Tor, Psiphon), and `MockEngine` simulator.
- Built modern dark-mode UI (`ui/index.html`, `ui/style.css`, `ui/app.js`) with English/Hindi toggle, mode tabs, Connect button, privacy meter, volunteer safety warning banner, settings modal, and Emergency Reset.
- **Environment finding:** Chocolatey's GNU `rustc` in `PATH` shadowed rustup's MSVC toolchain (missing `dlltool.exe`). Verified full build using `$env:USERPROFILE\.cargo\bin` prepended to `PATH` (`rustc 1.99.1`, `x86_64-pc-windows-msvc`).
- **Verification passed:**
  - `cargo fmt --all` — formatted cleanly.
  - `cargo clippy --workspace --all-targets -- -D warnings` — 0 warnings, 0 errors.
  - `cargo test --workspace` — 6/6 simulation & unit tests passed (including `vpngate_cache_freshness_check`).
  - `cargo run -p vpn-cli -- list-engines` — listed all 5 engines in Section 48.4 order.
  - `cargo run -p vpn-cli -- simulate --country JP` — failed over from `riseup` to `vpngate`, engaged kill switch, emitted safety notice, disconnected cleanly.
  - `cargo run -p vpn-cli -- fetch-vpngate --country JP` — handled unreachable `vpngate.net` gracefully with a plain-English message (fallback to cached relays ready).
  - `cargo run -p vpn-cli -- emergency-reset` — cleared simulated guard cleanly.
- **Additional files completed:**
  - `crates/vpn-core/src/vpngate_cache.rs` (HTTPS fetcher using `reqwest` + `rustls-tls`, 10-min disk cache + stale offline fallback).
  - `crates/vpn-core/src/updater.rs` (GitHub Releases API checker, semver comparison, safe HTTPS-only `.exe` download into `OpenRustVPN.update.exe`).
  - `crates/vpn-cli/src/server.rs` (local HTTP bridge on `127.0.0.1:17890` with embedded UI, settings persistence, and update endpoints).
  - Native Windows 11 desktop window (`tao` + `wry` + WebView2) with Guru Yantra startup splash animation and header logo, Live Speed Meter, Auto/Manual updates toggle, Simulation Mode banner, and `@AbhimanuKD` / `@abhimanu_011` links.
  - Complete `README.md` (with screenshot placeholders for after user testing), `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/privacy.md`, `.gitignore`.

## Next / Future Versions
- v0.2: Wire `leap.rs` RiseupVPN/CalyxVPN discovery into live UI selector; adaptive per-engine timeouts with exponential backoff; live process launchers for OpenVPN, Tor (`ExitNodes {cc}`), Psiphon, and Riseup.
- v0.3: Elevated Windows Filtering Platform (WFP) kill switch (with Emergency Reset helper) + DNS/IPv6 leak protection.
- v0.4: Mandatory `.sha256` verification & binary self-swap in updater; `start_with_windows` / `auto_connect` launch hooks; screenshots in README; `cargo-audit` in CI.

## Latest Verified Update (2026-12-25)
- Added Windows single-instance mutex (`Local\OpenRustVPN-SingleInstance`), debounced logical `window_state.json` size/position persistence (`%LOCALAPPDATA%\OpenRustVPN\window_state.json`), and `auto_connect` startup hook.
- Added `GET /api/leap-locations` live RiseupVPN/CalyxVPN gateway endpoint (verified **16 live gateways**).
- Added exponential backoff cooldowns (`60s → 600s` cap, `failure_count_by_engine`, `record_failure_backoff`, reset on success) + `connection_history_exponential_backoff_and_reset` test.
- Fixed Disconnect race/cancellation with lock-free `connect_epoch` (`Arc<AtomicU64>`), `active_dial` (`AbortHandle`), forceful `OpenRustVPN-Relay` + `rasdial /disconnect` + `warp-cli disconnect` teardown (`CREATE_NO_WINDOW`), and 4s UI `AbortController` timeout.
- Updated Close (`X`) button in `main.rs` to save `window_state.json` and exit cleanly (`ControlFlow::Exit`) instead of hiding to tray.
- **Verification passed (`2026-12-25`):** `cargo test --workspace` (**18 passed, 0 failed**), `cargo clippy --workspace --all-targets -- -D warnings` (**0 errors, 0 warnings**), MSVC release build **6.75 MB / 7,077,376 bytes** (`SHA-256: 7d871c115f233f7e6cd7408b309ea5d4c7aea937864aa3c7874bf3b656b36f12`), live concurrent connect + immediate Disconnect verified in **1,687 ms** (`< 5s`, `connected:false`, `live_connected:false`, `kill_switch:false`), and all smoke tests verified (`GET /`, `/api/status`, `/api/monitor`, `/api/leap-locations`, `POST /api/wg/generate-key`, `/api/wg/test-tunnel`, `/api/cache/clear`, `/api/emergency-reset` all **200**; `/overlay` and `/api/overlay` **404** as expected).
- Copied real app screenshot to `docs/screenshots/main.jpg` and embedded it in `README.md` and `index.html`. Synchronized `README.md`, `CHANGELOG.md`, `PROGRESS.md`, and `index.html`.
