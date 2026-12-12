//! WARP identity model: keypair generation, Cloudflare registration
//! request/response shapes, the vendored engine's `aether.toml`
//! identity-file format, and the passphrase-encrypted Identity Vault
//! export bundle.
//!
//! Everything here is pure and deterministic: entropy, clocks and
//! network I/O are supplied by the caller (the privileged service).
//! That keeps the cryptography unit-testable against RFC vectors and
//! keeps this crate free of OS dependencies.
//!
//! What the vendored engine expects (read from
//! `third_party/aether/src/account.rs`, `config.rs`, `consts.rs` at
//! upstream `bfb48bd`):
//!
//! - WireGuard identity: an X25519 keypair, private key clamped
//!   (`k[0] &= 248; k[31] &= 127; k[31] |= 64`), public key sent
//!   base64 in the registration body.
//! - Registration: `POST https://api.cloudflareclient.com/v0a4471/reg`
//!   with `User-Agent: WARP for Android` and
//!   `CF-Client-Version: a-6.35-4471`; the answer carries the device
//!   id, access token, interface addresses, peer public key and a
//!   3-byte `client_id`.
//! - MASQUE identity: the same device plus a P-256 key enrolled with
//!   `PATCH /v0a4471/reg/{device_id}` (`key_type: secp256r1`,
//!   `tunnel_type: masque`, key = base64 SPKI DER); the engine
//!   generates that keypair/certificate itself, so this module only
//!   builds the request shape and never fabricates a certificate.
//! - Persisted identity: flat TOML (`PersistedIdentity`) in
//!   `aether.toml` (WireGuard), `aether-secondary.toml` (WoW inner),
//!   `aether-masque.toml` (MASQUE), `aether-masque-secondary.toml`
//!   (MiM inner) — see `lib.rs::register_identities` upstream.
//!
//! Honesty notes: the registration builder/parser mirror the engine's
//! shapes but have **not** been live-verified against Cloudflare from
//! this codebase; the service provisions through the engine's own
//! `--register` mode (`AETHER_REGISTER`) instead of speaking to the
//! API itself. Nothing here ever invents a registered identity: a
//! `WarpIdentity` only becomes "stored" after a real registration
//! answer (or a user import) produced its fields.
//!
//! Cryptography is implemented locally because this crate must not
//! grow dependencies casually: X25519 (radix-2^51 field arithmetic,
//! RFC 7748), ChaCha20-Poly1305 (RFC 8439) for the export bundle,
//! PBKDF2-HMAC-SHA256 (via the existing `hmac`/`sha2` deps) for the
//! passphrase KDF. All three are pinned to published test vectors in
//! the unit tests below.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------
// Vault method / strategy (shared by IPC, service and UI)
// ---------------------------------------------------------------------

/// Identity Vault method cards, in Android UI order. Wire names match
/// the frontend `identity_method` setting (`gool` = WoW).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMethod {
    Masque,
    Mim,
    Wireguard,
    Gool,
}

impl IdentityMethod {
    pub fn wire_name(&self) -> &'static str {
        match self {
            IdentityMethod::Masque => "masque",
            IdentityMethod::Mim => "mim",
            IdentityMethod::Wireguard => "wireguard",
            IdentityMethod::Gool => "gool",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<IdentityMethod> {
        match name {
            "masque" => Some(IdentityMethod::Masque),
            "mim" => Some(IdentityMethod::Mim),
            "wireguard" | "wg" => Some(IdentityMethod::Wireguard),
            "gool" | "wow" => Some(IdentityMethod::Gool),
            _ => None,
        }
    }

    /// Value for the engine's `AETHER_REGISTER` / `--register`
    /// (upstream `RegisterSet::parse`: masque | wg | gool | mim | all).
    pub fn register_value(&self) -> &'static str {
        match self {
            IdentityMethod::Masque => "masque",
            IdentityMethod::Mim => "mim",
            IdentityMethod::Wireguard => "wg",
            IdentityMethod::Gool => "gool",
        }
    }

    /// Identity files (relative to the service identity directory)
    /// that must exist and be usable for this method to count as
    /// stored, following upstream `register_identities` layout with
    /// base config `aether.toml`.
    pub fn identity_files(&self) -> &'static [&'static str] {
        match self {
            IdentityMethod::Masque => &["aether-masque.toml"],
            IdentityMethod::Mim => &["aether-masque.toml", "aether-masque-secondary.toml"],
            IdentityMethod::Wireguard => &["aether.toml"],
            IdentityMethod::Gool => &["aether.toml", "aether-secondary.toml"],
        }
    }

    /// Whether this method's identities need an enrolled MASQUE
    /// certificate/key, not just WireGuard keys.
    pub fn needs_masque_credentials(&self) -> bool {
        matches!(self, IdentityMethod::Masque | IdentityMethod::Mim)
    }
}

/// Every identity file the vault manages, in stable order.
pub const ALL_IDENTITY_FILES: [&str; 4] = [
    "aether.toml",
    "aether-secondary.toml",
    "aether-masque.toml",
    "aether-masque-secondary.toml",
];

/// Validate/normalise an HTTP proxy endpoint for `AETHER_HTTP_PROXY`:
/// accepts `host:port` or `http://host:port`, rejects credentials,
/// paths and non-HTTP schemes (the engine proxy is plain HTTP
/// CONNECT; embedding credentials would leak them into env/logs).
pub fn normalize_http_proxy(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let rest = if let Some(r) = s.strip_prefix("http://") {
        r
    } else if s.contains("://") {
        return Err(format!(
            "relay proxy must be an HTTP proxy (host:port), got: {raw}"
        ));
    } else {
        s
    };
    if rest.contains('@') || rest.contains('/') || rest.contains(char::is_whitespace) {
        return Err(format!(
            "relay proxy must be plain host:port without credentials or path, got: {raw}"
        ));
    }
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| format!("relay proxy must be host:port, got: {raw}"))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(format!("relay proxy host is invalid: {raw}"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("relay proxy port is invalid: {raw}"))?;
    if port == 0 {
        return Err(format!("relay proxy port must not be 0: {raw}"));
    }
    if host.contains(':') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

/// Identity Vault provisioning strategy cards. Android semantics for
/// Relay/SHARD are unconfirmed (parity checklist §1.11/§9); only the
/// strategies this build can really execute map to engine env, the
/// rest fail honestly instead of pretending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStrategy {
    /// Direct registration calls ("Native Link").
    Plain,
    /// Registration calls with Encrypted Client Hello
    /// (`AETHER_ECH=auto`, "Quantum ECH").
    Ech,
    /// Relay through a third-party endpoint. No relay endpoint is
    /// configured in this build, so this is not executable yet.
    Relay,
    /// Registration carried by a SHARD node. Not wired yet.
    Shard,
}

impl IdentityStrategy {
    pub fn wire_name(&self) -> &'static str {
        match self {
            IdentityStrategy::Plain => "plain",
            IdentityStrategy::Ech => "ech",
            IdentityStrategy::Relay => "relay",
            IdentityStrategy::Shard => "shard",
        }
    }

    pub fn from_wire_name(name: &str) -> Option<IdentityStrategy> {
        match name {
            "plain" => Some(IdentityStrategy::Plain),
            "ech" => Some(IdentityStrategy::Ech),
            "relay" => Some(IdentityStrategy::Relay),
            "shard" => Some(IdentityStrategy::Shard),
            _ => None,
        }
    }

    /// Extra engine environment for a `--register` run under this
    /// strategy, or an honest error when the strategy cannot run.
    /// `carrier_proxy` is the HTTP proxy (`host:port`) the
    /// registration calls must go through: for Relay it is the
    /// user-configured relay endpoint; for SHARD it is the local
    /// HTTP→SOCKS bridge the service starts in front of the SHARD
    /// node's SOCKS5 listener. The engine honours
    /// `AETHER_HTTP_PROXY` for its registration calls.
    pub fn register_env_with(
        &self,
        carrier_proxy: Option<&str>,
    ) -> Result<Vec<(String, String)>, String> {
        match self {
            IdentityStrategy::Plain => Ok(Vec::new()),
            IdentityStrategy::Ech => Ok(vec![("AETHER_ECH".to_string(), "auto".to_string())]),
            IdentityStrategy::Relay | IdentityStrategy::Shard => {
                let proxy = carrier_proxy
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| match self {
                        IdentityStrategy::Relay => {
                            "Relay provisioning needs a relay proxy endpoint \
                             (set MINAB_FUM_RELAY_PROXY=host:port for the service). \
                             Pick Native Link or Quantum ECH, or import an identity."
                                .to_string()
                        }
                        _ => "SHARD-carried provisioning needs a live SHARD carrier; \
                              none could be started. Pick Native Link or Quantum \
                              ECH, or import an identity."
                            .to_string(),
                    })?;
                let normalized = normalize_http_proxy(proxy)?;
                Ok(vec![("AETHER_HTTP_PROXY".to_string(), normalized)])
            }
        }
    }

    /// Back-compat: no carrier configured.
    pub fn register_env(&self) -> Result<Vec<(String, String)>, String> {
        self.register_env_with(None)
    }
}

// ---------------------------------------------------------------------
// Base64 (standard alphabet, strict) — small local implementation so
// identity code does not depend on another module's helpers.
// ---------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some((byte - b'A') as u32),
        b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
        b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict decoder: length must be a multiple of 4, padding only at
/// the end, no whitespace. Identity material is machine-generated;
/// accepting sloppy input only hides corruption.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index == bytes.len() / 4 - 1;
        let mut values = [0u32; 4];
        for (i, &byte) in chunk.iter().enumerate() {
            if byte == b'=' {
                if !last || i < 4 - padding {
                    return None;
                }
                values[i] = 0;
            } else {
                values[i] = b64_value(byte)?;
            }
        }
        let n = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        out.push((n >> 16) as u8);
        if !(last && padding >= 2) {
            out.push((n >> 8) as u8);
        }
        if !(last && padding >= 1) {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn decode_fixed<const N: usize>(field: &str, value: &str) -> Result<[u8; N], String> {
    let decoded = base64_decode(value)
        .ok_or_else(|| format!("identity field {field} is not valid base64"))?;
    if decoded.len() != N {
        return Err(format!(
            "identity field {field} must decode to {N} bytes, found {}",
            decoded.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

// ---------------------------------------------------------------------
// X25519 (RFC 7748), radix-2^51 field arithmetic mod 2^255-19.
// ---------------------------------------------------------------------

const MASK51: u64 = (1 << 51) - 1;
/// 2p in radix-2^51 limbs, added in subtraction to stay positive.
const TWO_P: [u64; 5] = [(1 << 52) - 38, (1 << 52) - 2, (1 << 52) - 2, (1 << 52) - 2, (1 << 52) - 2];
/// p in radix-2^51 limbs.
const P_LIMBS: [u64; 5] = [MASK51 - 18, MASK51, MASK51, MASK51, MASK51];

type Fe = [u64; 5];

fn fe_carry(mut h: Fe) -> Fe {
    let mut c = h[0] >> 51;
    h[1] += c;
    h[0] &= MASK51;
    c = h[1] >> 51;
    h[2] += c;
    h[1] &= MASK51;
    c = h[2] >> 51;
    h[3] += c;
    h[2] &= MASK51;
    c = h[3] >> 51;
    h[4] += c;
    h[3] &= MASK51;
    c = h[4] >> 51;
    h[0] += c * 19;
    h[4] &= MASK51;
    c = h[0] >> 51;
    h[1] += c;
    h[0] &= MASK51;
    h
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    fe_carry([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]])
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    fe_carry([
        a[0] + TWO_P[0] - b[0],
        a[1] + TWO_P[1] - b[1],
        a[2] + TWO_P[2] - b[2],
        a[3] + TWO_P[3] - b[3],
        a[4] + TWO_P[4] - b[4],
    ])
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // Inputs are carried (limbs < ~2^52); every partial sum fits u128.
    let b1 = b[1] as u128 * 19;
    let b2 = b[2] as u128 * 19;
    let b3 = b[3] as u128 * 19;
    let b4 = b[4] as u128 * 19;
    let (a0, a1, a2, a3, a4) = (
        a[0] as u128,
        a[1] as u128,
        a[2] as u128,
        a[3] as u128,
        a[4] as u128,
    );
    let mut s: [u128; 5] = [
        a0 * b[0] as u128 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1,
        a0 * b[1] as u128 + a1 * b[0] as u128 + a2 * b4 + a3 * b3 + a4 * b2,
        a0 * b[2] as u128 + a1 * b[1] as u128 + a2 * b[0] as u128 + a3 * b4 + a4 * b3,
        a0 * b[3] as u128 + a1 * b[2] as u128 + a2 * b[1] as u128 + a3 * b[0] as u128 + a4 * b4,
        a0 * b[4] as u128 + a1 * b[3] as u128 + a2 * b[2] as u128 + a3 * b[1] as u128 + a4 * b[0] as u128,
    ];
    let mask = MASK51 as u128;
    let mut c = s[0] >> 51;
    s[1] += c;
    s[0] &= mask;
    c = s[1] >> 51;
    s[2] += c;
    s[1] &= mask;
    c = s[2] >> 51;
    s[3] += c;
    s[2] &= mask;
    c = s[3] >> 51;
    s[4] += c;
    s[3] &= mask;
    c = s[4] >> 51;
    s[0] += c * 19;
    s[4] &= mask;
    c = s[0] >> 51;
    s[1] += c;
    s[0] &= mask;
    [s[0] as u64, s[1] as u64, s[2] as u64, s[3] as u64, s[4] as u64]
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_mul_small(a: &Fe, n: u64) -> Fe {
    // Limbs are ~2^51 and n is 121665, so a[i] * n overflows u64;
    // propagate carries in u128 instead (debug builds panic on the
    // plain u64 multiply).
    let mask = MASK51 as u128;
    let mut out = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..5 {
        let s = a[i] as u128 * n as u128 + carry;
        out[i] = (s & mask) as u64;
        carry = s >> 51;
    }
    // Fold the overflow past 2^255 back in as carry * 19.
    let mut s = out[0] as u128 + carry * 19;
    out[0] = (s & mask) as u64;
    let mut c = s >> 51;
    for i in 1..5 {
        s = out[i] as u128 + c;
        out[i] = (s & mask) as u64;
        c = s >> 51;
    }
    out[0] += (c * 19) as u64;
    fe_carry(out)
}

fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    // swap is 0 or 1; mask is all-ones when swapping.
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..5 {
        let x = mask & (a[i] ^ b[i]);
        a[i] ^= x;
        b[i] ^= x;
    }
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let w = [
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
    ];
    [
        w[0] & MASK51,
        ((w[0] >> 51) | (w[1] << 13)) & MASK51,
        ((w[1] >> 38) | (w[2] << 26)) & MASK51,
        ((w[2] >> 25) | (w[3] << 39)) & MASK51,
        (w[3] >> 12) & MASK51,
    ]
}

fn fe_to_bytes(h_in: &Fe) -> [u8; 32] {
    let h = fe_carry(fe_carry(*h_in));
    // t = h - p with borrow; keep h when it underflows (h < p).
    let mut t = [0u64; 5];
    let mut borrow: i128 = 0;
    for i in 0..5 {
        let mut d = h[i] as i128 - P_LIMBS[i] as i128 - borrow;
        if d < 0 {
            d += 1 << 51;
            borrow = 1;
        } else {
            borrow = 0;
        }
        t[i] = d as u64;
    }
    let sel = if borrow == 0 { t } else { h };
    let words = [
        (sel[0] as u128 | (sel[1] as u128) << 51) as u64,
        ((sel[1] >> 13) as u128 | (sel[2] as u128) << 38) as u64,
        ((sel[2] >> 26) as u128 | (sel[3] as u128) << 25) as u64,
        ((sel[3] >> 39) as u128 | (sel[4] as u128) << 12) as u64,
    ];
    let mut out = [0u8; 32];
    for (i, word) in words.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn fe_invert(a: &Fe) -> Fe {
    // a^(p-2) by square-and-multiply over the exponent bits.
    // p - 2 = 2^255 - 21.
    let mut result: Fe = [1, 0, 0, 0, 0];
    for i in (0..=254).rev() {
        result = fe_sq(&result);
        let bit = if i >= 5 {
            1 // bits 5..=254 of 2^255-21 are all set
        } else {
            // low 5 bits of -21 mod 32 = 11 = 0b01011
            (11u32 >> i) & 1
        };
        if bit == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

/// X25519 scalar multiplication (RFC 7748 §5), scalar clamped inside
/// exactly as the engine clamps its WireGuard private key.
pub fn x25519(scalar: &[u8; 32], u_coordinate: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = fe_from_bytes(u_coordinate);
    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swap: u64 = 0;
    for t in (0..=254).rev() {
        let bit = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x3 = fe_sq(&fe_add(&da, &cb));
        z3 = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        x2 = fe_mul(&aa, &bb);
        // a24 = (486662 - 2) / 4 = 121665
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul_small(&e, 121665)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    fe_to_bytes(&fe_mul(&x2, &fe_invert(&z2)))
}

/// Public key for a (clamped on use) WireGuard private key.
pub fn x25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private_key, &base)
}

/// A generated WireGuard keypair in the engine's shape: clamped
/// private key bytes plus base64 public key for registration.
#[derive(Clone, PartialEq, Eq)]
pub struct WgKeyPair {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
}

impl std::fmt::Debug for WgKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgKeyPair")
            .field("private_key", &"<redacted>")
            .field("public_key_b64", &base64_encode(&self.public_key))
            .finish()
    }
}

/// Generate a keypair from caller-supplied OS entropy. The private
/// key is clamped in place, mirroring upstream
/// `generate_x25519_keypair`, so the stored bytes are exactly the
/// scalar the engine will use.
pub fn generate_wg_keypair(entropy: [u8; 32]) -> WgKeyPair {
    let mut private_key = entropy;
    private_key[0] &= 248;
    private_key[31] &= 127;
    private_key[31] |= 64;
    let public_key = x25519_public_key(&private_key);
    WgKeyPair {
        private_key,
        public_key,
    }
}

// ---------------------------------------------------------------------
// Cloudflare WARP registration shapes (mirror of upstream account.rs)
// ---------------------------------------------------------------------

pub const WARP_API_HOST: &str = "api.cloudflareclient.com";
pub const WARP_API_VERSION: &str = "v0a4471";
pub const WARP_USER_AGENT: &str = "WARP for Android";
pub const WARP_CF_CLIENT_VERSION: &str = "a-6.35-4471";
pub const WARP_DEFAULT_MODEL: &str = "PC";
pub const WARP_DEFAULT_LOCALE: &str = "en_US";

/// One HTTP request to the WARP API, ready for whatever transport
/// eventually sends it. Building it here keeps the shape tested even
/// though the service currently delegates registration to the
/// engine's `--register` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarpApiRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_json: String,
}

fn warp_headers(bearer: Option<&str>) -> Vec<(String, String)> {
    let mut headers = vec![
        (
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        ),
        ("User-Agent".to_string(), WARP_USER_AGENT.to_string()),
        (
            "CF-Client-Version".to_string(),
            WARP_CF_CLIENT_VERSION.to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    if let Some(token) = bearer {
        headers.push(("Authorization".to_string(), format!("Bearer {token}")));
    }
    headers
}

/// Serial number shape upstream sends: hex of 8 random bytes.
pub fn serial_from_entropy(entropy: [u8; 8]) -> String {
    entropy.iter().map(|b| format!("{b:02x}")).collect()
}

/// `tos` timestamp shape upstream sends
/// (`%Y-%m-%dT%H:%M:%S%.3f%:z`), rendered in UTC from Unix seconds.
/// Civil-date conversion after Howard Hinnant's algorithm.
pub fn tos_timestamp_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000+00:00")
}

/// Registration request for a fresh WireGuard device identity.
/// `install_id`/`fcm_token` are empty in upstream's consumer
/// registration; they are parameters so a future transport can match
/// a different client shape without changing this builder.
pub fn build_registration_request(
    public_key: &[u8; 32],
    model: &str,
    locale: &str,
    serial_number: &str,
    tos: &str,
) -> WarpApiRequest {
    let body = serde_json::json!({
        "key": base64_encode(public_key),
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": model,
        "serial_number": serial_number,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": locale,
    });
    WarpApiRequest {
        method: "POST",
        url: format!("https://{WARP_API_HOST}/{WARP_API_VERSION}/reg"),
        headers: warp_headers(None),
        body_json: body.to_string(),
    }
}

/// `warp_enabled: true` patch upstream sends after MASQUE enrollment.
pub fn build_enable_warp_request(device_id: &str, access_token: &str) -> WarpApiRequest {
    WarpApiRequest {
        method: "PATCH",
        url: format!("https://{WARP_API_HOST}/{WARP_API_VERSION}/reg/{device_id}"),
        headers: warp_headers(Some(access_token)),
        body_json: serde_json::json!({ "warp_enabled": true }).to_string(),
    }
}

/// MASQUE key-enrollment patch. `spki_der` is the P-256 public key
/// in SubjectPublicKeyInfo DER, as upstream `enroll_key` sends it.
/// Generating that keypair/certificate stays with the engine; this
/// builder exists so the shape is documented and tested.
pub fn build_masque_enroll_request(
    device_id: &str,
    access_token: &str,
    spki_der: &[u8],
) -> WarpApiRequest {
    let body = serde_json::json!({
        "key": base64_encode(spki_der),
        "key_type": "secp256r1",
        "tunnel_type": "masque",
    });
    WarpApiRequest {
        method: "PATCH",
        url: format!("https://{WARP_API_HOST}/{WARP_API_VERSION}/reg/{device_id}"),
        headers: warp_headers(Some(access_token)),
        body_json: body.to_string(),
    }
}

// ---------------------------------------------------------------------
// Persisted identity record (upstream PersistedIdentity, flat TOML)
// ---------------------------------------------------------------------

/// One WARP device identity exactly as the engine persists it.
/// Field names/defaults mirror upstream `config::PersistedIdentity`
/// so files written here load in the engine and vice versa.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WarpIdentity {
    pub device_id: String,
    pub access_token: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_issued_at: u64,
    pub ipv4: String,
    pub ipv6: String,
    /// Base64 clamped X25519 private key.
    pub wg_private_key: String,
    /// Base64 X25519 peer (gateway) public key.
    pub wg_peer_public_key: String,
    /// Base64 3-byte client id (may be empty).
    pub client_id: String,
    pub organization: String,
    pub gateway_proxy: String,
    pub assigned_endpoint: String,
}

impl Default for WarpIdentity {
    fn default() -> Self {
        WarpIdentity {
            device_id: String::new(),
            access_token: String::new(),
            cert_pem: String::new(),
            key_pem: String::new(),
            cert_issued_at: 0,
            ipv4: String::new(),
            ipv6: String::new(),
            wg_private_key: String::new(),
            wg_peer_public_key: String::new(),
            client_id: String::new(),
            organization: String::new(),
            gateway_proxy: String::new(),
            assigned_endpoint: String::new(),
        }
    }
}

impl std::fmt::Debug for WarpIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarpIdentity")
            .field("device_id", &self.device_id)
            .field("access_token", &"<redacted>")
            .field("ipv4", &self.ipv4)
            .field("ipv6", &self.ipv6)
            .field("has_masque_credentials", &self.has_masque_credentials())
            .finish()
    }
}

impl WarpIdentity {
    /// Structural validity the engine relies on: non-empty device id
    /// and token, both WireGuard keys decode to 32 bytes, client id
    /// (when present) decodes to 3 bytes.
    pub fn validate(&self) -> Result<(), String> {
        if self.device_id.trim().is_empty() {
            return Err("identity has an empty device_id".to_string());
        }
        if self.access_token.trim().is_empty() {
            return Err("identity has an empty access_token".to_string());
        }
        decode_fixed::<32>("wg_private_key", &self.wg_private_key)?;
        decode_fixed::<32>("wg_peer_public_key", &self.wg_peer_public_key)?;
        if !self.client_id.is_empty() {
            decode_fixed::<3>("client_id", &self.client_id)?;
        }
        Ok(())
    }

    pub fn has_masque_credentials(&self) -> bool {
        !self.cert_pem.trim().is_empty() && !self.key_pem.trim().is_empty()
    }

    /// Usable for a vault method: structurally valid, plus enrolled
    /// MASQUE credentials for MASQUE/MiM.
    pub fn usable_for(&self, method: IdentityMethod) -> bool {
        self.validate().is_ok()
            && (!method.needs_masque_credentials() || self.has_masque_credentials())
    }

    fn toml_escape(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    /// Render in the engine's flat TOML layout (same key order as
    /// upstream `PersistedIdentity` serialization).
    pub fn to_aether_toml(&self) -> String {
        let mut out = String::new();
        let line = |out: &mut String, key: &str, value: &str| {
            out.push_str(key);
            out.push_str(" = ");
            out.push_str(&Self::toml_escape(value));
            out.push('\n');
        };
        line(&mut out, "device_id", &self.device_id);
        line(&mut out, "access_token", &self.access_token);
        line(&mut out, "cert_pem", &self.cert_pem);
        line(&mut out, "key_pem", &self.key_pem);
        out.push_str(&format!("cert_issued_at = {}\n", self.cert_issued_at));
        line(&mut out, "ipv4", &self.ipv4);
        line(&mut out, "ipv6", &self.ipv6);
        line(&mut out, "wg_private_key", &self.wg_private_key);
        line(&mut out, "wg_peer_public_key", &self.wg_peer_public_key);
        line(&mut out, "client_id", &self.client_id);
        line(&mut out, "organization", &self.organization);
        line(&mut out, "gateway_proxy", &self.gateway_proxy);
        line(&mut out, "assigned_endpoint", &self.assigned_endpoint);
        out
    }

    /// Parse the engine's flat TOML. Unknown keys are ignored
    /// (forward compatibility); required keys match upstream
    /// (device_id, access_token, ipv4, ipv6, wg keys), the rest
    /// default. Only the flat `key = "string"` / `key = integer`
    /// shapes the engine writes are accepted.
    pub fn parse_aether_toml(text: &str) -> Result<WarpIdentity, String> {
        let mut identity = WarpIdentity::default();
        let mut seen: Vec<&str> = Vec::new();
        for (index, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("identity TOML line {} has no '='", index + 1))?;
            let key = key.trim();
            let value = value.trim();
            seen.push(match key {
                "device_id" => "device_id",
                "access_token" => "access_token",
                "ipv4" => "ipv4",
                "ipv6" => "ipv6",
                "wg_private_key" => "wg_private_key",
                "wg_peer_public_key" => "wg_peer_public_key",
                _ => "",
            });
            match key {
                "cert_issued_at" => {
                    identity.cert_issued_at = value
                        .parse::<u64>()
                        .map_err(|_| "identity TOML cert_issued_at is not an integer".to_string())?;
                }
                "device_id" | "access_token" | "cert_pem" | "key_pem" | "ipv4" | "ipv6"
                | "wg_private_key" | "wg_peer_public_key" | "client_id" | "organization"
                | "gateway_proxy" | "assigned_endpoint" => {
                    let parsed = parse_toml_basic_string(value)
                        .ok_or_else(|| format!("identity TOML {key} is not a basic string"))?;
                    match key {
                        "device_id" => identity.device_id = parsed,
                        "access_token" => identity.access_token = parsed,
                        "cert_pem" => identity.cert_pem = parsed,
                        "key_pem" => identity.key_pem = parsed,
                        "ipv4" => identity.ipv4 = parsed,
                        "ipv6" => identity.ipv6 = parsed,
                        "wg_private_key" => identity.wg_private_key = parsed,
                        "wg_peer_public_key" => identity.wg_peer_public_key = parsed,
                        "client_id" => identity.client_id = parsed,
                        "organization" => identity.organization = parsed,
                        "gateway_proxy" => identity.gateway_proxy = parsed,
                        _ => identity.assigned_endpoint = parsed,
                    }
                }
                _ => { /* unknown key: ignore for forward compatibility */ }
            }
        }
        for required in [
            "device_id",
            "access_token",
            "ipv4",
            "ipv6",
            "wg_private_key",
            "wg_peer_public_key",
        ] {
            if !seen.contains(&required) {
                return Err(format!("identity TOML is missing {required}"));
            }
        }
        identity.validate()?;
        Ok(identity)
    }
}

fn parse_toml_basic_string(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000C}'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() != 4 {
                    return None;
                }
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            'U' => {
                let hex: String = chars.by_ref().take(8).collect();
                if hex.len() != 8 {
                    return None;
                }
                out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Registration response parsing (upstream AccountData shape)
// ---------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AccountData {
    id: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    config: AccountConfig,
    #[serde(default)]
    account: AccountInfo,
}

#[derive(Debug, Default, Deserialize)]
struct AccountConfig {
    #[serde(default)]
    interface: AccountInterface,
    #[serde(default)]
    peers: Vec<AccountPeer>,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    services: AccountServices,
}

#[derive(Debug, Default, Deserialize)]
struct AccountServices {
    #[serde(default)]
    http_proxy: String,
}

#[derive(Debug, Default, Deserialize)]
struct AccountInterface {
    #[serde(default)]
    addresses: AccountAddresses,
}

#[derive(Debug, Default, Deserialize)]
struct AccountAddresses {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

#[derive(Debug, Deserialize)]
struct AccountPeer {
    public_key: String,
    #[serde(default)]
    endpoint: AccountEndpoint,
}

#[derive(Debug, Default, Deserialize)]
struct AccountEndpoint {
    #[serde(default)]
    v4: String,
}

#[derive(Debug, Default, Deserialize)]
struct AccountInfo {
    #[serde(default)]
    organization: String,
}

/// Turn a registration answer plus the locally generated private key
/// into a persistable identity, mirroring upstream
/// `finish_provision` validation (empty token / missing peer /
/// bad peer key are errors, never a half-identity).
pub fn parse_registration_response(
    body_json: &str,
    wg_private_key: &[u8; 32],
) -> Result<WarpIdentity, String> {
    let account: AccountData = serde_json::from_str(body_json)
        .map_err(|e| format!("registration response is not the expected JSON: {e}"))?;
    if account.token.trim().is_empty() {
        return Err("registration returned an empty token".to_string());
    }
    let peer = account
        .config
        .peers
        .first()
        .ok_or_else(|| "no peers in registration response".to_string())?;
    let peer_key = decode_fixed::<32>("peer public_key", &peer.public_key)?;
    let client_id = if account.config.client_id.is_empty() {
        String::new()
    } else {
        // Upstream tolerates a malformed client_id by zeroing it;
        // keep the value only when it really is 3 bytes.
        match decode_fixed::<3>("client_id", &account.config.client_id) {
            Ok(bytes) => base64_encode(&bytes),
            Err(_) => String::new(),
        }
    };
    let assigned_endpoint = match peer.endpoint.v4.trim().rsplit_once(':') {
        Some((host, _)) if !host.is_empty() => host.to_string(),
        _ => peer.endpoint.v4.trim().to_string(),
    };
    let identity = WarpIdentity {
        device_id: account.id,
        access_token: account.token,
        cert_pem: String::new(),
        key_pem: String::new(),
        cert_issued_at: 0,
        ipv4: account.config.interface.addresses.v4,
        ipv6: account.config.interface.addresses.v6,
        wg_private_key: base64_encode(wg_private_key),
        wg_peer_public_key: base64_encode(&peer_key),
        client_id,
        organization: account.account.organization.trim().to_string(),
        gateway_proxy: account.config.services.http_proxy.trim().to_string(),
        assigned_endpoint,
    };
    identity.validate()?;
    Ok(identity)
}

// ---------------------------------------------------------------------
// Passphrase export bundle: PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305
// ---------------------------------------------------------------------

pub const EXPORT_FORMAT: &str = "minab-fum-identity-export";
pub const EXPORT_VERSION: u32 = 1;
/// OWASP-recommended PBKDF2-HMAC-SHA256 work factor.
pub const EXPORT_PBKDF2_ITERATIONS: u32 = 600_000;
const EXPORT_MIN_ITERATIONS: u32 = 100_000;
const EXPORT_MAX_ITERATIONS: u32 = 2_000_000;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_index: u32 = 1;
    let mut offset = 0;
    while offset < out.len() {
        let mut data = Vec::with_capacity(salt.len() + 4);
        data.extend_from_slice(salt);
        data.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &data);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index += 1;
    }
}

fn rotl32(value: u32, bits: u32) -> u32 {
    value.rotate_left(bits)
}

fn chacha_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = rotl32(state[d], 16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = rotl32(state[b], 12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = rotl32(state[d], 8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = rotl32(state[b], 7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let initial = state;
    for _ in 0..10 {
        chacha_quarter_round(&mut state, 0, 4, 8, 12);
        chacha_quarter_round(&mut state, 1, 5, 9, 13);
        chacha_quarter_round(&mut state, 2, 6, 10, 14);
        chacha_quarter_round(&mut state, 3, 7, 11, 15);
        chacha_quarter_round(&mut state, 0, 5, 10, 15);
        chacha_quarter_round(&mut state, 1, 6, 11, 12);
        chacha_quarter_round(&mut state, 2, 7, 8, 13);
        chacha_quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = state[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = counter;
    for chunk in data.chunks_mut(64) {
        let keystream = chacha20_block(key, counter, nonce);
        counter += 1;
        for (byte, pad) in chunk.iter_mut().zip(keystream.iter()) {
            *byte ^= pad;
        }
    }
}

/// Poly1305 one-time authenticator, radix-2^44 limbs (mod 2^130-5,
/// fold 2^132 ≡ 20). Pinned to the RFC 8439 §2.5.2 vector in tests.
fn poly1305_mac(message: &[u8], key: &[u8; 32]) -> [u8; 16] {
    const MASK44: u64 = (1 << 44) - 1;
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&key[..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;
    let r = u128::from_le_bytes(r_bytes);
    let s = u128::from_le_bytes(key[16..].try_into().unwrap());
    let rl = [
        (r as u64) & MASK44,
        ((r >> 44) as u64) & MASK44,
        ((r >> 88) as u64) & MASK44,
    ];
    let mut acc = [0u64; 3];
    for block in message.chunks(16) {
        // n = block as little-endian integer plus the 1 bit at
        // 8*len(block); a full block's bit lands at 2^128.
        let mut padded = [0u8; 17];
        padded[..block.len()].copy_from_slice(block);
        padded[block.len()] = 1;
        let low = u128::from_le_bytes(padded[..16].try_into().unwrap());
        let high = padded[16] as u128;
        acc[0] += (low as u64) & MASK44;
        acc[1] += ((low >> 44) as u64) & MASK44;
        acc[2] += (((low >> 88) as u64) & MASK44) + ((high as u64) << 40);
        let mut p = [0u128; 5];
        for i in 0..3 {
            for j in 0..3 {
                p[i + j] += acc[i] as u128 * rl[j] as u128;
            }
        }
        p[0] += p[3] * 20;
        p[1] += p[4] * 20;
        let mask = MASK44 as u128;
        let mut c = p[0] >> 44;
        p[1] += c;
        p[0] &= mask;
        c = p[1] >> 44;
        p[2] += c;
        p[1] &= mask;
        c = p[2] >> 44;
        p[0] += c * 20;
        p[2] &= mask;
        c = p[0] >> 44;
        p[1] += c;
        p[0] &= mask;
        acc = [p[0] as u64, p[1] as u64, p[2] as u64];
    }
    // Fully reduce acc mod 2^130-5 limb-wise (2^130 does not fit
    // u128), then add s mod 2^128.
    // Fold acc[2] excess above 2^42: 2^130 == 5 (mod prime).
    acc[0] += (acc[2] >> 42) * 5;
    acc[2] &= (1 << 42) - 1;
    let mut c = acc[0] >> 44;
    acc[1] += c;
    acc[0] &= MASK44;
    c = acc[1] >> 44;
    acc[2] += c;
    acc[1] &= MASK44;
    // Conditional subtract of the prime, whose radix-2^44 limbs are
    // [2^44-5, 2^44-1, 2^42-1]. One subtraction is enough: acc is
    // below prime + 2^88 here.
    let prime_limbs = [(1u64 << 44) - 5, MASK44, (1u64 << 42) - 1];
    let mut t = [0u64; 3];
    let mut borrow: i128 = 0;
    for i in 0..3 {
        let mut d = acc[i] as i128 - prime_limbs[i] as i128 - borrow;
        if d < 0 {
            d += 1 << 44;
            borrow = 1;
        } else {
            borrow = 0;
        }
        t[i] = d as u64;
    }
    let sel = if borrow == 1 { acc } else { t };
    let value = (sel[0] as u128)
        .wrapping_add((sel[1] as u128) << 44)
        .wrapping_add(((sel[2] & ((1 << 40) - 1)) as u128) << 88);
    value.wrapping_add(s).to_le_bytes()
}

fn aead_mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(aad.len() + ciphertext.len() + 48);
    data.extend_from_slice(aad);
    while data.len() % 16 != 0 {
        data.push(0);
    }
    let ct_start = data.len();
    data.extend_from_slice(ciphertext);
    while (data.len() - ct_start) % 16 != 0 {
        data.push(0);
    }
    data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    data
}

/// ChaCha20-Poly1305 AEAD (RFC 8439 §2.8). Returns ciphertext||tag.
fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let one_time_key: [u8; 32] = chacha20_block(key, 0, nonce)[..32].try_into().unwrap();
    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);
    let tag = poly1305_mac(&aead_mac_data(aad, &ciphertext), &one_time_key);
    ciphertext.extend_from_slice(&tag);
    ciphertext
}

fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    let one_time_key: [u8; 32] = chacha20_block(key, 0, nonce)[..32].try_into().unwrap();
    let expected = poly1305_mac(&aead_mac_data(aad, ciphertext), &one_time_key);
    // Constant-time tag comparison.
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Some(plaintext)
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportEnvelope {
    format: String,
    version: u32,
    kdf: String,
    iterations: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ExportPlaintext {
    identities: BTreeMap<String, WarpIdentity>,
}

/// Export identities as a passphrase-encrypted JSON bundle the user
/// can store or move between machines. Salt and nonce are caller
/// supplied OS entropy (16 and 12 bytes). The bundle contains the
/// full identity records; without the passphrase it reveals nothing
/// but the format marker.
pub fn export_bundle(
    identities: &BTreeMap<String, WarpIdentity>,
    passphrase: &str,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("export passphrase must not be empty".to_string());
    }
    if identities.is_empty() {
        return Err("no identities to export".to_string());
    }
    for (name, identity) in identities {
        if !ALL_IDENTITY_FILES.contains(&name.as_str()) {
            return Err(format!("unknown identity file {name}"));
        }
        identity.validate()?;
    }
    let plaintext = serde_json::to_vec(&ExportPlaintext {
        identities: identities.clone(),
    })
    .map_err(|e| format!("export encode failed: {e}"))?;
    let mut key = [0u8; 32];
    pbkdf2_hmac_sha256(
        passphrase.as_bytes(),
        &salt,
        EXPORT_PBKDF2_ITERATIONS,
        &mut key,
    );
    let ciphertext = aead_encrypt(&key, &nonce, &plaintext, EXPORT_FORMAT.as_bytes());
    let envelope = ExportEnvelope {
        format: EXPORT_FORMAT.to_string(),
        version: EXPORT_VERSION,
        kdf: "pbkdf2-hmac-sha256".to_string(),
        iterations: EXPORT_PBKDF2_ITERATIONS,
        salt: base64_encode(&salt),
        nonce: base64_encode(&nonce),
        ciphertext: base64_encode(&ciphertext),
    };
    serde_json::to_string_pretty(&envelope).map_err(|e| format!("export encode failed: {e}"))
}

/// Import a bundle produced by [`export_bundle`]. Wrong passphrase,
/// tampering, unknown format/version and out-of-range KDF work
/// factors are all hard errors; nothing is partially imported.
pub fn import_bundle(
    bundle_text: &str,
    passphrase: &str,
) -> Result<BTreeMap<String, WarpIdentity>, String> {
    let envelope: ExportEnvelope = serde_json::from_str(bundle_text.trim())
        .map_err(|_| "not a Minab Fum identity export bundle".to_string())?;
    if envelope.format != EXPORT_FORMAT || envelope.version != EXPORT_VERSION {
        return Err(format!(
            "unsupported identity bundle format {} v{}",
            envelope.format, envelope.version
        ));
    }
    if envelope.kdf != "pbkdf2-hmac-sha256" {
        return Err(format!("unsupported identity bundle KDF {}", envelope.kdf));
    }
    if !(EXPORT_MIN_ITERATIONS..=EXPORT_MAX_ITERATIONS).contains(&envelope.iterations) {
        return Err("identity bundle KDF work factor out of range".to_string());
    }
    let salt = decode_fixed::<16>("salt", &envelope.salt)?;
    let nonce = decode_fixed::<12>("nonce", &envelope.nonce)?;
    let ciphertext = base64_decode(&envelope.ciphertext)
        .ok_or_else(|| "identity bundle ciphertext is not valid base64".to_string())?;
    let mut key = [0u8; 32];
    pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, envelope.iterations, &mut key);
    let plaintext = aead_decrypt(&key, &nonce, &ciphertext, EXPORT_FORMAT.as_bytes())
        .ok_or_else(|| {
            "could not decrypt identity bundle (wrong passphrase or damaged file)".to_string()
        })?;
    let parsed: ExportPlaintext = serde_json::from_slice(&plaintext)
        .map_err(|_| "identity bundle contents are damaged".to_string())?;
    if parsed.identities.is_empty() {
        return Err("identity bundle contains no identities".to_string());
    }
    for (name, identity) in &parsed.identities {
        if !ALL_IDENTITY_FILES.contains(&name.as_str()) {
            return Err(format!("identity bundle contains unknown file {name}"));
        }
        identity.validate()?;
    }
    Ok(parsed.identities)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn x25519_rfc7748_vectors() {
        // RFC 7748 §5.2
        let scalar: [u8; 32] =
            unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .try_into()
                .unwrap();
        let u: [u8; 32] =
            unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .try_into()
                .unwrap();
        assert_eq!(
            hex(&x25519(&scalar, &u)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
        // RFC 7748 §6.1 Alice
        let alice_private: [u8; 32] =
            unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        assert_eq!(
            hex(&x25519_public_key(&alice_private)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn keypair_is_clamped_and_consistent() {
        let pair = generate_wg_keypair([0xFF; 32]);
        assert_eq!(pair.private_key[0] & 7, 0);
        assert_eq!(pair.private_key[31] & 0xC0, 0x40);
        assert_eq!(pair.public_key, x25519_public_key(&pair.private_key));
        // Diffie-Hellman symmetry sanity.
        let other = generate_wg_keypair([0x11; 32]);
        assert_eq!(
            x25519(&pair.private_key, &other.public_key),
            x25519(&other.private_key, &pair.public_key)
        );
    }

    #[test]
    fn base64_round_trip_and_strictness() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert!(base64_decode("Zm9v YmFy").is_none());
        assert!(base64_decode("Zm9").is_none());
        assert!(base64_decode("Z===").is_none());
        assert!(base64_decode("Zm=v").is_none());
    }

    #[test]
    fn poly1305_rfc8439_vector() {
        let key: [u8; 32] =
            unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        assert_eq!(
            hex(&poly1305_mac(b"Cryptographic Forum Research Group", &key)),
            "a8061dc1305136c6c22b8baf0c0127a9"
        );
    }

    #[test]
    fn aead_rfc8439_vector() {
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = aead_encrypt(&key, &nonce, plaintext, &aad);
        assert_eq!(hex(&sealed[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        assert_eq!(
            hex(&sealed[sealed.len() - 16..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        assert_eq!(
            aead_decrypt(&key, &nonce, &sealed, &aad).unwrap(),
            plaintext
        );
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(aead_decrypt(&key, &nonce, &tampered, &aad).is_none());
    }

    #[test]
    fn pbkdf2_vector() {
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out);
        assert_eq!(
            hex(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    fn sample_identity() -> WarpIdentity {
        WarpIdentity {
            device_id: "device-1".to_string(),
            access_token: "token-1".to_string(),
            cert_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".to_string(),
            key_pem: "-----BEGIN PRIVATE KEY-----\ndef\n-----END PRIVATE KEY-----\n".to_string(),
            cert_issued_at: 1_700_000_000,
            ipv4: "172.16.0.2".to_string(),
            ipv6: "2606:4700::2".to_string(),
            wg_private_key: base64_encode(&[7u8; 32]),
            wg_peer_public_key: base64_encode(&[9u8; 32]),
            client_id: base64_encode(&[1, 2, 3]),
            organization: "example-team".to_string(),
            gateway_proxy: "172.16.0.1:2480".to_string(),
            assigned_endpoint: "162.159.197.2".to_string(),
        }
    }

    #[test]
    fn aether_toml_round_trip() {
        let identity = sample_identity();
        let text = identity.to_aether_toml();
        assert!(text.contains("cert_issued_at = 1700000000"));
        assert_eq!(WarpIdentity::parse_aether_toml(&text).unwrap(), identity);
    }

    #[test]
    fn aether_toml_rejects_missing_and_bad_keys() {
        assert!(WarpIdentity::parse_aether_toml("device_id = \"d\"\n").is_err());
        let mut identity = sample_identity();
        identity.wg_private_key = "AAAA".to_string();
        assert!(WarpIdentity::parse_aether_toml(&identity.to_aether_toml()).is_err());
    }

    #[test]
    fn registration_request_shape() {
        let pair = generate_wg_keypair([3u8; 32]);
        let request = build_registration_request(
            &pair.public_key,
            WARP_DEFAULT_MODEL,
            WARP_DEFAULT_LOCALE,
            &serial_from_entropy([0xAB; 8]),
            &tos_timestamp_utc(1_700_000_000),
        );
        assert_eq!(request.method, "POST");
        assert_eq!(request.url, "https://api.cloudflareclient.com/v0a4471/reg");
        let body: serde_json::Value = serde_json::from_str(&request.body_json).unwrap();
        assert_eq!(body["key"], base64_encode(&pair.public_key));
        assert_eq!(body["key_type"], "curve25519");
        assert_eq!(body["tunnel_type"], "wireguard");
        assert_eq!(body["serial_number"], "abababababababab");
        assert_eq!(body["tos"], "2023-11-14T22:13:20.000+00:00");
        assert!(request
            .headers
            .iter()
            .any(|(k, v)| k == "CF-Client-Version" && v == "a-6.35-4471"));
    }

    #[test]
    fn registration_response_parsing() {
        let peer = base64_encode(&[9u8; 32]);
        let body = format!(
            r#"{{"id":"dev-9","token":"tok-9","config":{{"interface":{{"addresses":{{"v4":"172.16.0.2","v6":"2606:4700::2"}}}},"peers":[{{"public_key":"{peer}","endpoint":{{"v4":"162.159.197.2:2408"}}}}],"client_id":"{}","services":{{"http_proxy":""}}}},"account":{{"id":"acc","account_type":"free","organization":""}}}}"#,
            base64_encode(&[1, 2, 3])
        );
        let identity = parse_registration_response(&body, &[7u8; 32]).unwrap();
        assert_eq!(identity.device_id, "dev-9");
        assert_eq!(identity.ipv4, "172.16.0.2");
        assert_eq!(identity.assigned_endpoint, "162.159.197.2");
        assert_eq!(identity.wg_private_key, base64_encode(&[7u8; 32]));
        assert!(identity.usable_for(IdentityMethod::Wireguard));
        assert!(!identity.usable_for(IdentityMethod::Masque));
        // Empty token and missing peers are hard errors.
        assert!(parse_registration_response(
            r#"{"id":"d","token":"","config":{"peers":[]}}"#,
            &[7u8; 32]
        )
        .is_err());
        assert!(parse_registration_response(
            r#"{"id":"d","token":"t","config":{"peers":[]}}"#,
            &[7u8; 32]
        )
        .is_err());
    }

    #[test]
    fn export_import_round_trip_and_wrong_passphrase() {
        let mut identities = BTreeMap::new();
        identities.insert("aether.toml".to_string(), sample_identity());
        let bundle = export_bundle(&identities, "correct horse", [5u8; 16], [6u8; 12]).unwrap();
        assert!(!bundle.contains("token-1"));
        assert_eq!(import_bundle(&bundle, "correct horse").unwrap(), identities);
        assert!(import_bundle(&bundle, "wrong").is_err());
        assert!(export_bundle(&identities, "", [5u8; 16], [6u8; 12]).is_err());
        assert!(import_bundle("not json", "x").is_err());
    }

    #[test]
    fn method_files_and_strategy_env() {
        assert_eq!(
            IdentityMethod::Gool.identity_files(),
            &["aether.toml", "aether-secondary.toml"]
        );
        assert_eq!(IdentityMethod::Wireguard.register_value(), "wg");
        assert!(IdentityStrategy::Plain.register_env().unwrap().is_empty());
        assert_eq!(
            IdentityStrategy::Ech.register_env().unwrap(),
            vec![("AETHER_ECH".to_string(), "auto".to_string())]
        );
        assert!(IdentityStrategy::Relay.register_env().is_err());
        assert!(IdentityStrategy::Shard.register_env().is_err());
        // With a carrier proxy both map to AETHER_HTTP_PROXY.
        assert_eq!(
            IdentityStrategy::Relay
                .register_env_with(Some("http://relay.example:8080"))
                .unwrap(),
            vec![(
                "AETHER_HTTP_PROXY".to_string(),
                "relay.example:8080".to_string()
            )]
        );
        assert_eq!(
            IdentityStrategy::Shard
                .register_env_with(Some("127.0.0.1:18080"))
                .unwrap()[0]
                .1,
            "127.0.0.1:18080"
        );
        assert!(IdentityStrategy::Relay
            .register_env_with(Some("socks5://127.0.0.1:1080"))
            .is_err());
        assert!(normalize_http_proxy("user:pass@host:8080").is_err());
        assert!(normalize_http_proxy("host:0").is_err());
        assert!(normalize_http_proxy("host").is_err());
        assert_eq!(normalize_http_proxy("[::1]:3128").unwrap(), "[::1]:3128");
    }

    #[test]
    fn tos_timestamp_known_epochs() {
        assert_eq!(tos_timestamp_utc(0), "1970-01-01T00:00:00.000+00:00");
        assert_eq!(
            tos_timestamp_utc(1_700_000_000),
            "2023-11-14T22:13:20.000+00:00"
        );
    }
}
