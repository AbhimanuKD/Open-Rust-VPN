use crate::errors::{Result, VpnError};
use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Base64-encoded WireGuard Curve25519 key pair generated locally on the device.
#[derive(Clone, Serialize, Deserialize)]
pub struct WgKeyPair {
    pub public_key: String,
    pub private_key: String,
}

impl std::fmt::Debug for WgKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgKeyPair")
            .field("public_key", &self.public_key)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Parsed `[Interface]` and `[Peer]` settings from a WireGuard `.conf` file.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub address: String,
    pub dns: Option<String>,
    pub peer_public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: String,
    pub persistent_keepalive: Option<u16>,
}

impl std::fmt::Debug for WireGuardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardConfig")
            .field("private_key", &"<redacted>")
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("peer_public_key", &self.peer_public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

/// Safe non-secret summary of a parsed WireGuard config shown in the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardSummary {
    pub public_key: String,
    pub address: String,
    pub dns: Option<String>,
    pub peer_public_key: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub persistent_keepalive: Option<u16>,
}

/// Result of a real in-process `boringtun` encrypted WireGuard handshake + packet roundtrip test.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalTunnelTestResult {
    pub ok: bool,
    pub handshake_completed: bool,
    pub packet_roundtrip_ok: bool,
    pub elapsed_ms: u128,
    pub initiator_public_key: String,
    pub responder_public_key: String,
}

/// Generates a fresh cryptographically random Curve25519 WireGuard key pair.
/// Never logs or transmits the private key.
pub fn generate_keypair() -> Result<WgKeyPair> {
    let mut secret_bytes = [0u8; 32];
    getrandom::getrandom(&mut secret_bytes)
        .map_err(|e| VpnError::Config(format!("OS random generator failed: {e}")))?;
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(WgKeyPair {
        public_key: b64.encode(public.as_bytes()),
        private_key: b64.encode(secret.to_bytes()),
    })
}

fn decode_key_32(b64_key: &str, label: &str) -> Result<[u8; 32]> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64_key.trim())
        .map_err(|e| VpnError::Config(format!("Invalid base64 {label}: {e}")))?;
    let arr: [u8; 32] = decoded.try_into().map_err(|_| {
        VpnError::Config(format!("{label} must be exactly 32 bytes (WireGuard key)."))
    })?;
    Ok(arr)
}

/// Parses and validates a WireGuard `.conf` profile without modifying any secrets.
pub fn parse_wireguard_config(text: &str) -> Result<WireGuardConfig> {
    let mut cfg = WireGuardConfig::default();
    let mut section = "";

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']).trim();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section.to_ascii_lowercase().as_str(), key.as_str()) {
            ("interface", "privatekey") => cfg.private_key = val.to_string(),
            ("interface", "address") => cfg.address = val.to_string(),
            ("interface", "dns") => cfg.dns = Some(val.to_string()),
            ("peer", "publickey") => cfg.peer_public_key = val.to_string(),
            ("peer", "presharedkey") => cfg.preshared_key = Some(val.to_string()),
            ("peer", "endpoint") => cfg.endpoint = val.to_string(),
            ("peer", "allowedips") => cfg.allowed_ips = val.to_string(),
            ("peer", "persistentkeepalive") => cfg.persistent_keepalive = val.parse().ok(),
            _ => {}
        }
    }

    // Validate required fields and keys.
    let priv_bytes = decode_key_32(&cfg.private_key, "PrivateKey")?;
    let _ = StaticSecret::from(priv_bytes);
    let _ = decode_key_32(&cfg.peer_public_key, "Peer PublicKey")?;
    if let Some(ref psk) = cfg.preshared_key {
        let _ = decode_key_32(psk, "PresharedKey")?;
    }
    if cfg.endpoint.is_empty() {
        return Err(VpnError::Config(
            "WireGuard config is missing Peer Endpoint (e.g. 203.0.113.1:51820).".to_string(),
        ));
    }
    if cfg.allowed_ips.is_empty() {
        cfg.allowed_ips = "0.0.0.0/0, ::/0".to_string();
    }
    Ok(cfg)
}

impl WireGuardConfig {
    /// Returns a safe summary with the derived public key (omits private key & PSK).
    pub fn safe_summary(&self) -> Result<WireGuardSummary> {
        let priv_bytes = decode_key_32(&self.private_key, "PrivateKey")?;
        let public = PublicKey::from(&StaticSecret::from(priv_bytes));
        Ok(WireGuardSummary {
            public_key: base64::engine::general_purpose::STANDARD.encode(public.as_bytes()),
            address: self.address.clone(),
            dns: self.dns.clone(),
            peer_public_key: self.peer_public_key.clone(),
            endpoint: self.endpoint.clone(),
            allowed_ips: self.allowed_ips.clone(),
            persistent_keepalive: self.persistent_keepalive,
        })
    }
}

/// Runs a real two-peer encrypted WireGuard handshake + packet roundtrip test using
/// `boringtun::noise::Tunn` entirely in memory (Blueprint Phase 1 proof, no server needed).
pub fn test_local_wireguard_tunnel() -> Result<LocalTunnelTestResult> {
    let start = Instant::now();
    let b64 = base64::engine::general_purpose::STANDARD;

    let mut a_bytes = [0u8; 32];
    let mut b_bytes = [0u8; 32];
    getrandom::getrandom(&mut a_bytes)
        .map_err(|e| VpnError::Config(format!("OS random generator failed: {e}")))?;
    getrandom::getrandom(&mut b_bytes)
        .map_err(|e| VpnError::Config(format!("OS random generator failed: {e}")))?;

    let a_secret = StaticSecret::from(a_bytes);
    let a_public = PublicKey::from(&a_secret);
    let b_secret = StaticSecret::from(b_bytes);
    let b_public = PublicKey::from(&b_secret);

    let mut peer_a = Tunn::new(a_secret, b_public, None, None, 1, None);
    let mut peer_b = Tunn::new(b_secret, a_public, None, None, 2, None);

    let mut buf1 = [0u8; 2048];
    let mut buf2 = [0u8; 2048];
    let mut buf3 = [0u8; 2048];

    // Step 1: Peer A sends handshake initiation to Peer B.
    let init = match peer_a.format_handshake_initiation(&mut buf1, false) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        _ => {
            return Err(VpnError::Config(
                "WireGuard initiation failed inside boringtun.".to_string(),
            ));
        }
    };

    // Step 2: Peer B decapsulates initiation and produces handshake response.
    let resp = match peer_b.decapsulate(None, &init, &mut buf2) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        _ => {
            return Err(VpnError::Config(
                "WireGuard responder failed to accept initiation.".to_string(),
            ));
        }
    };

    // Step 3: Peer A accepts handshake response and confirms session.
    let mut handshake_completed = false;
    match peer_a.decapsulate(None, &resp, &mut buf3) {
        TunnResult::WriteToNetwork(confirm) => {
            handshake_completed = true;
            // Deliver keepalive/empty transport packet to finalize Peer B session.
            let _ = peer_b.decapsulate(None, confirm, &mut buf2);
        }
        TunnResult::Done => {
            handshake_completed = true;
        }
        _ => {}
    }

    // Step 4: Send a minimal valid IPv4 header packet from Peer A -> encrypt -> Peer B decrypt.
    let mut ipv4_pkt = [0u8; 28];
    ipv4_pkt[0] = 0x45; // IPv4, IHL=5
    ipv4_pkt[2] = 0;
    ipv4_pkt[3] = 28; // Total length = 28 bytes
    ipv4_pkt[8] = 64; // TTL
    ipv4_pkt[9] = 17; // UDP
    ipv4_pkt[12..16].copy_from_slice(&[10, 8, 0, 2]);
    ipv4_pkt[16..20].copy_from_slice(&[10, 8, 0, 1]);
    ipv4_pkt[20..28].copy_from_slice(b"VPN011!!");

    let mut packet_roundtrip_ok = false;
    if let TunnResult::WriteToNetwork(encrypted) = peer_a.encapsulate(&ipv4_pkt, &mut buf1) {
        if let TunnResult::WriteToTunnelV4(decrypted, _) =
            peer_b.decapsulate(None, encrypted, &mut buf2)
        {
            packet_roundtrip_ok = decrypted == ipv4_pkt;
        }
    }

    Ok(LocalTunnelTestResult {
        ok: handshake_completed && packet_roundtrip_ok,
        handshake_completed,
        packet_roundtrip_ok,
        elapsed_ms: start.elapsed().as_millis(),
        initiator_public_key: b64.encode(a_public.as_bytes()),
        responder_public_key: b64.encode(b_public.as_bytes()),
    })
}
