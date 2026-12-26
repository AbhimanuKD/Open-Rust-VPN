# Security Policy

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories (do not open a public issue with exploit details).

## Core Security Guarantees
- No browsing logs, visited websites, or user IP addresses are stored.
- Secrets, private keys, and tokens are never committed to the repository.
- External GPL/proprietary engines run as separate processes—never linked into our MIT crates.
- Low-privacy volunteer relays always show a plain-language warning before connecting.
- Update downloads are restricted strictly to `https://github.com/AbhimanuKD/open-rust-vpn/releases/` (redirect allowlist to official release-asset hosts, max 3 hops, 100 MB cap) with optional SHA-256 verification (`sha2`). Release CI publishes `OpenRustVPN.exe.sha256` alongside every `OpenRustVPN.exe`.
- Localhost HTTP API enforces strict `Host` checks (`127.0.0.1:<port>` / `localhost:<port>`), `Origin` validation on `POST`, `X-Content-Type-Options: nosniff`, read timeouts, and header/body size caps.
- WireGuard secret structs (`WgKeyPair`, `WireGuardConfig`) redact `private_key` and `preshared_key` in `Debug` output.
- Run `cargo audit` before publishing releases (not yet automated in `.github/workflows/ci.yml`; install via `cargo install cargo-audit`).
