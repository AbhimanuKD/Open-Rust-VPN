<p align="center">
  <img src="docs/banner.svg" alt="Open Rust VPN — Guru Yantra Banner" width="100%" />
</p>

# Open Rust VPN

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-blue.svg)](#quick-start-windows)

A free, open-source (**MIT**) Windows smart VPN client written in Rust with a native desktop window (`tao` + `wry` + WebView2), a **Guru Yantra** opening splash animation and emblem logo, a **Live Speed Meter**, and built-in **Automatic / Manual GitHub Updates**.

---

## Honest Limits (Read First)

- At **zero cost** (no payment card, no rented servers), this app does **not** operate its own private servers.
- It is designed as a **smart client** that connects through existing free networks: **RiseupVPN (Bitmask)**, **VPN Gate**, optional official **Cloudflare WARP**, **Tor**, and **Psiphon**.
- **Current build status (`v0.1.0`):** Supports live built-in **Windows SSTP-443** connections for VPN Gate (`windows_l2tp.rs`, no extra binary required) and live **Cloudflare WARP** when official `warp-cli.exe` is installed. Other engines (`riseup-vpn`, `openvpn`, `tor`, `psiphon-tunnel-core`) and the kill switch run in **Simulation Mode** until installed and wired into live process launchers. The UI clearly marks simulated runs with a **Simulation Mode** banner.
- **Volunteer server safety:** On volunteer relays like VPN Gate, strangers run the server and can observe unencrypted traffic. Never log in to banks, email, or sensitive accounts on low-privacy relays. Use HTTPS sites only.
- Free networks can change or go offline at any time; the chooser automatically fails over to the next working engine.

---

## Screenshots

<p align="center">
  <img src="docs/screenshots/main.jpg" alt="Open Rust VPN desktop window" width="100%" />
</p>

> Additional optional captures you can add later:
> - `docs/screenshots/splash.png` — Guru Yantra startup animation
> - `docs/screenshots/settings.png` — Settings, Updates & Links

---

## Features

- **Native Windows 11 Desktop Window & System Tray** — Single standalone `OpenRustVPN.exe` (`~1020×660` spacious 2-column Proton VPN-inspired dark dashboard, min `860×540`) with embedded UI (no browser tab, no black console flash, no `node_modules`). Protected by a **Windows single-instance mutex** (`Local\OpenRustVPN-SingleInstance`), remembers its size and position cleanly via debounced logical **`window_state.json`** (`%LOCALAPPDATA%\OpenRustVPN\window_state.json`), and supports the **`auto_connect`** startup hook. Clicking **X** saves `window_state.json` and exits `OpenRustVPN.exe` cleanly (no orphan background process or lingering tray icon). The system tray icon shows live **green/red status**, country code, and speed/ping readout (left-click to restore, right-click for `Tray Monitor: ON/OFF`, `Connect/Disconnect`, `Clear Cache & Data`, `Emergency Reset`, and `Quit`). Live speed, ping, relays, RX/TX, and uptime sit in the clean **bottom tray bar** (`#bottomTrayBar`) inside the dashboard (toggleable in Settings; the earlier floating `/overlay` window has been cleanly removed).
- **Built-in WireGuard Engine (`boringtun`)** — Pure Rust Curve25519 key generation, `.conf` validation, and real in-process encrypted WireGuard handshake + packet roundtrip verification (`POST /api/wg/test-tunnel`).
- **Official Cloudflare WARP Engine & Live Security Check** — Automatically switches to **LIVE** mode when official `warp-cli.exe` (`https://1.1.1.1/`) is installed, plus a live `cdn-cgi/trace` security check button showing real IP, country, edge POP, and WARP status.
- **Guru Yantra Startup Animation & Logo** — Holographic crimson sacred-geometry opening splash (2.5s, click to skip) and matching header emblem.
- **Modes & Smart Failover Chooser** — `Auto`, `Private`, `Country`, and `Bypass` modes with 15-second connect timeout, exponential backoff cooldowns (`60s → 120s → 240s → 480s → 600s` cap), cooldown-ordered failover (`connect_avoiding`), lock-free forceful Disconnect (`connect_epoch` + `AbortHandle` + `rasdial /disconnect`, verified live in **1,687 ms**), a 30-second background watchdog (`ensure_connected`), and persisted per-country best-engine memory (`history.json`), verified across a **5,000-cycle stress test**.
- **Live Speed Meter** — Real-time Download (Mbps), Upload (Mbps), Ping/Latency (ms), animated gauge bars, and live SVG sparkline.
- **VPN Gate Built-in Windows SSTP-443 Tunnel** — Connects silently via Windows' built-in SSTP VPN stack (`crates/vpn-core/src/plugins/windows_l2tp.rs`, using OS PowerShell/`rasdial` commands with no extra binary bundled). Includes plain-English error translation (`friendly_sstp_error`), including actionable guidance for **Windows Error 720** (missing WAN Miniport IP TCP/IP binding).
- **Multi-Mirror Relay Discovery & Stale Eviction** — Parses `*vpn_servers` feeds, injects OpenVPN 2.6+ cipher fallback (`data-ciphers-fallback AES-128-CBC`), refreshes automatically every **10 minutes** from the official API, **jsDelivr CDN mirror**, and GitHub raw mirror, and evicts unseen relays older than **24 hours**.
- **LEAP / Bitmask Gateway Parser (`leap.rs` & `GET /api/leap-locations`)** — Fetches and parses live `eip-service.json` feeds from **RiseupVPN** and **CalyxVPN** (no account required), deduplicates transports, groups gateways by location, and exposes them via `GET /api/leap-locations` (verified **16 live gateways**).
- **Crash-Safe Persistence & One-Click Recovery** — Atomic write-and-rename (`atomic_write`) protects `settings.toml`, `history.json`, and `vpngate.json` from partial writes. **Settings → Clear Cache & Previous Data** (`POST /api/cache/clear`) deletes cached relays, clears cooldowns and history, and immediately fetches fresh relays.
- **Safety & Transparency** — Plain-language Simulation Mode notice, volunteer server warning banner, Kill Switch toggle, and Emergency Reset button.
- **Automatic & Manual Updates** — Inside **Settings**:
  - **Automatic Updates ON:** Checks GitHub Releases automatically on launch and downloads `OpenRustVPN.update.exe` when a newer `.exe` is available.
  - **Automatic Updates OFF (Manual):** Skips background checks; click **Check for Updates** anytime.
  - Downloads are restricted strictly to `https://github.com/AbhimanuKD/open-rust-vpn/releases/` (max 3 redirects allowed only to that prefix, `objects.githubusercontent.com`, or `release-assets.githubusercontent.com`), capped at 100 MB, and support SHA-256 verification via `sha2` (`download_update_asset_verified`).

---

## Connection Modes Explained

Open Rust VPN has four modes that control which engines the chooser selects (defined in `crates/vpn-core/src/engine.rs` and `chooser.rs`):

| Mode | What It Does | Engines / Features Used |
| --- | --- | --- |
| **Auto** | Default smart mode. Tries eligible engines in priority order, promotes your remembered best engine per country (`history.json`), skips cooling-down engines, and fails over automatically. | Live **VPN Gate SSTP-443** (when cached), **Cloudflare WARP** (`warp-cli`), and registered engines (`riseup`, `vpngate`, `tor`, `psiphon`). |
| **Private** | Prioritizes privacy-oriented engines and skips volunteer country-only relays. | Official **Cloudflare WARP** (`warp-cli`) when installed, **RiseupVPN** (`leap.rs` parser / external client), and **Tor**. *(Falls back to Simulation Mode when none are installed.)* |
| **Country** | Connects directly to a chosen 2-letter country code (e.g., `JP`, `GB`, `FR`, `SE`, `CA`, `AU`). | Built-in **Windows SSTP-443** (`windows_l2tp.rs` / `rasdial`) against live VPN Gate relays filtered for TCP port 443 reachability. |
| **Bypass** | Targets censorship-circumvention engines designed for restrictive networks. | **Tor** and **Psiphon** (external executables; Simulation Mode until installed), plus `public-nodes` only when explicitly enabled in Settings. |

---

## Quick Start (Windows)

1. Download **`OpenRustVPN.exe`** from `releases/` (or the GitHub Releases page).
2. Double-click `OpenRustVPN.exe` to launch the native desktop window.
3. Click the round **Connect** button to test the failover chooser and Live Speed Meter.
4. Click the **⚙ Settings** icon to configure:
   - Kill Switch / Auto-connect / Public node lists (OFF by default)
   - Automatic vs. Manual GitHub Updates
   - Creator GitHub & Instagram links

> **Windows SmartScreen Note:** Because this project is zero-cost and unsigned, Windows may show *"Windows protected your PC"*. Click **More info → Run anyway** if you trust the build (or build from source yourself using the commands below).

---

## Folder Layout

```text
├── .github/workflows/ci.yml           # Windows CI, tests, release build & SHA-256 artifact
├── Cargo.toml                         # Workspace configuration (MIT)
├── OpenRustVPN.exe                    # Standalone Windows release executable
├── releases/OpenRustVPN.exe           # Release copy for GitHub Releases
├── crates/
│   ├── vpn-core/                      # Core Rust library
│   │   ├── src/engine.rs              # Shared Engine plugin trait
│   │   ├── src/chooser.rs             # Priority ordering, cooldown failover & watchdog
│   │   ├── src/config.rs              # atomic_write, settings.toml & history.json cooldown store
│   │   ├── src/errors.rs              # Plain-English error messages
│   │   ├── src/leap.rs                # RiseupVPN / CalyxVPN eip-service.json parser & fetcher
│   │   ├── src/network_guard.rs       # Kill switch / DNS / IPv6 guard trait
│   │   ├── src/vpngate.rs             # CSV parser & OpenVPN 2.6 cipher patcher
│   │   ├── src/vpngate_cache.rs       # Official + jsDelivr + GitHub mirrors & 24h stale eviction
│   │   ├── src/updater.rs             # Repo-scoped GitHub updater + SHA-256 verifier
│   │   ├── src/wireguard.rs           # Built-in boringtun WireGuard engine (redacted Debug)
│   │   └── src/plugins/               # windows_l2tp (SSTP-443), warp-cli, detectors & mock
│   └── vpn-cli/                       # Native desktop window + CLI runner
│       ├── src/main.rs                # tao + wry + tray-icon window & CLI
│       ├── src/icon.rs                # Pure-Rust Guru Yantra RGBA icon renderer
│       └── src/server.rs              # Hardened localhost API bridge & embedded UI
├── ui/                                # English-only HTML/CSS/JS interface
├── docs/banner.svg                    # Guru Yantra README banner (crimson emblem)
├── docs/privacy.md                    # Plain-language privacy policy
├── index.html                         # Standalone public showcase page (Guru Yantra splash)
├── THIRD-PARTY.md                     # Verified licenses & bundling rules
├── CONTRIBUTING.md                    # Contribution guide
├── SECURITY.md                        # Vulnerability reporting & guarantees
├── CHANGELOG.md                       # Release history
└── PROGRESS.md                        # Build & verification log
```

---

## External Engine Licensing (See `THIRD-PARTY.md`)

Our own Rust code is **MIT-licensed**. External copyleft/proprietary tools are **never statically or dynamically linked** into our crates—they run strictly as separate executables:

| Engine | License | Role |
| --- | --- | --- |
| **RiseupVPN / Bitmask** | GPL-3.0 | Privacy (no account) |
| **OpenVPN (for VPN Gate)** | GPLv2 | Country relays (volunteer) |
| **Cloudflare WARP** | Proprietary (`warp-cli`) | Optional fast tunnel (official client only) |
| **Tor** | 3-clause BSD | High privacy / censorship bypass (slow) |
| **Psiphon** | GPLv3 | Censorship bypass |

---

## Build, Test & CLI Commands

Requires Rust (MSVC toolchain on Windows):

```powershell
# Run automated simulation & unit tests
cargo test --workspace

# Run strict linter
cargo clippy --workspace --all-targets -- -D warnings

# Build optimized standalone Windows executable
cargo build --release -p vpn-cli

# CLI utilities (when running via cargo)
cargo run -p vpn-cli -- list-engines
cargo run -p vpn-cli -- simulate --country JP
cargo run -p vpn-cli -- fetch-vpngate --country JP
cargo run -p vpn-cli -- emergency-reset
```

---

## Publishing an Update on GitHub

When you push a new version later:
1. Bump `version` in `Cargo.toml` (e.g. `0.2.0`).
2. Run `cargo build --release -p vpn-cli`.
3. Create a GitHub Release tagged `v0.2.0` on `https://github.com/AbhimanuKD/open-rust-vpn` and attach `OpenRustVPN.exe`.
4. Users with **Automatic Updates ON** will automatically detect and download `OpenRustVPN.update.exe`; users on **Manual** mode can click **Check for Updates** in Settings.

---

## Verified Release Build (`v0.1.0`)

- **Toolchain:** Rust MSVC (`x86_64-pc-windows-msvc`) — if Chocolatey's GNU `cargo.exe` shadows rustup on `PATH`, prepend `$env:USERPROFILE\.cargo\bin`.
- **Tests:** `cargo test --workspace` — **18 passed, 0 failed** (`vpn-core/tests/simulations.rs`, including the **5,000-cycle** failover/cooldown/eviction/watchdog stress test and `connection_history_exponential_backoff_and_reset`).
- **Lint:** `cargo clippy --workspace --all-targets -- -D warnings` — **0 warnings, 0 errors**.
- **Binary:** `releases/OpenRustVPN.exe` (**6.75 MB / 7,077,376 bytes**)
- **SHA-256:** `7d871c115f233f7e6cd7408b309ea5d4c7aea937864aa3c7874bf3b656b36f12` (`releases/OpenRustVPN.exe.sha256`)
- **Live Disconnect check:** Concurrent `POST /api/connect` + immediate `POST /api/disconnect` returned in **1,687 ms** (`< 5s`), leaving `connected:false`, `live_connected:false`, `kill_switch:false`.

## Roadmap

- **v0.1.0 (Done):** Core engine plugin architecture, exponential backoff cooldowns (`60s → 600s`), cooldown-ordered failover (`connect_avoiding`), instant cancellation-safe Disconnect (`connect_epoch` + `rasdial /disconnect`) & 30s background watchdog (`ensure_connected`), VPN Gate parser + 10-minute periodic refresh (official + jsDelivr CDN + GitHub mirrors) + 24-hour stale-relay eviction, `atomic_write` crash-safe persistence, `leap.rs` + `GET /api/leap-locations` RiseupVPN/CalyxVPN discovery (16 live gateways), Windows single-instance mutex (`Local\OpenRustVPN-SingleInstance`), debounced `window_state.json` size/position persistence, `auto_connect` startup hook, one-click **Clear Cache & Previous Data** (`POST /api/cache/clear`), silent built-in Windows SSTP-443 plugin (`windows_l2tp.rs`) with friendly **Error 720** translation, `boringtun` WireGuard engine with redacted `Debug`, Guru Yantra native window, System Tray green/red status icon + live speed/ping, bottom **`#bottomTrayBar`** Live Speed Meter + Task Manager strip (floating `/overlay` cleanly removed), hardened GitHub updater, hardened local HTTP API, GitHub Actions Windows CI & `.sha256` release artifacts, standalone `index.html`, and full docs.
- **v0.2.0:** Wire `leap.rs` into the live UI selector; adaptive per-engine timeouts with exponential backoff; live process launchers for installed RiseupVPN, OpenVPN (with temp `.ovpn` cleanup), official `warp-cli`, Tor (`ExitNodes {cc}`), and Psiphon.
- **v0.3.0:** Elevated Windows Filtering Platform (WFP) kill switch, DNS & IPv6 leak enforcement, and automated leak test suite.
- **v0.4.0:** Screenshots in README, mandatory SHA-256 verification against release `.sha256` files with binary self-swap on restart, `start_with_windows` / `auto_connect` launch hooks, and `cargo-audit` in CI.

---

## Author & Links

- **GitHub:** [@AbhimanuKD](https://github.com/AbhimanuKD)
- **Instagram:** [@abhimanu_011](https://www.instagram.com/abhimanu_011/)
- **License:** [MIT](LICENSE)
