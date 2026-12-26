# Contributing

Thank you for helping improve Open Rust VPN!

## Rules
- Keep all contributions under the **MIT License**.
- Never copy closed-source code or merge GPL code directly into `vpn-core` (see `THIRD-PARTY.md`).
- Never commit private keys, tokens, or personal browsing logs.
- Run before opening a PR:
  - `cargo fmt --all -- --check` (run `cargo fmt --all` to auto-format)
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`

## Good First Issues
- Add unit tests for VPN Gate cache expiration and stale fallback.
- Wire automatic end-to-end verification of `OpenRustVPN.exe.sha256` in the updater UI.
- Build a Windows WFP elevated helper crate for production kill-switch enforcement.
