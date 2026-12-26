# Third-Party Licenses & Terms

This project's own code is licensed under the **MIT License**.
External engines are **not statically or dynamically linked** into our MIT codebase.
Where copyleft licenses apply, we treat those programs as separate external executables installed by the user (or mere aggregation), never merged into our source tree.

| Project | License / Terms | Integration Strategy | Notes Verified (2026-12-20) |
| --- | --- | --- | --- |
| **VPN Gate** (`vpngate.net/api/iphone/`) | Academic Experiment Project (University of Tsukuba) | Live CSV fetch + local cache (min 10 min) + built-in Windows SSTP-443 (`windows_l2tp.rs`) | Free for research, education, and censorship circumvention. Strictly **prohibited** to use the server list for IP blacklisting/blocking. Always display `Operator`, `LogType`, and volunteer safety warning. Silent SSTP-443 uses OS PowerShell/`rasdial` commands (no extra binary bundled). |
| **OpenVPN Community** | **GPLv2** | External executable only (spawned via process) | Do not link into MIT code. Keep separate. Note: OpenVPN 2.6+ requires `data-ciphers` / `data-ciphers-fallback AES-128-CBC` for VPN Gate configs. |
| **RiseupVPN / Bitmask** | **GPL-3.0** | External installed client only | Free, no account. Built on Bitmask by LEAP. Do not merge/link into MIT code. |
| **Cloudflare WARP** | Proprietary / Cloudflare Application Terms | Optional control of official `warp-cli` if installed | Unofficial third-party WireGuard clients (e.g. `wgcf`) are **not officially supported** and can break or be blocked. Never extract keys or bypass official client. |
| **Tor** | **3-clause BSD** | Separate process (MIT-compatible) | Keep copyright/license notice if bundled later. Very slow; warn user not suited for video. |
| **Psiphon** | **GPLv3** | External executable only | Do not link into MIT code. Good for censorship bypass. |

## Rust Crate Dependencies (MIT / Apache-2.0 compatible)

- `tokio` (MIT), `serde` (MIT/Apache-2.0), `serde_json` (MIT/Apache-2.0), `toml` (MIT/Apache-2.0), `thiserror` (MIT/Apache-2.0), `async-trait` (MIT/Apache-2.0), `base64` (MIT/Apache-2.0), `boringtun` (BSD-3-Clause), `getrandom` (MIT/Apache-2.0), `reqwest` (MIT/Apache-2.0), `sha2` (MIT/Apache-2.0), `clap` (MIT/Apache-2.0), `tracing` (MIT), `tracing-subscriber` (MIT), `tao` (Apache-2.0), `wry` (Apache-2.0/MIT), `tray-icon` (MIT/Apache-2.0).
