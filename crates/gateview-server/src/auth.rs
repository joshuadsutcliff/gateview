use axum::http::{HeaderMap, HeaderName, header};
use base64::Engine;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

pub const SESSION_COOKIE_NAME: &str = "gateview_session";
pub const SESSION_TTL_SECS: u64 = 86_400; // 24 hours
pub const RECOMMENDED_MIN_TOKEN_LEN: usize = 16;

const FORBIDDEN_PROXY_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "authorization",
    "proxy-authorization",
    "content-type",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "accept",
    "user-agent",
    "origin",
    "referer",
    "x-gateview-token",
    "x-forwarded-proto",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-real-ip",
    "forwarded",
];

// ---- Pure-Rust FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 ----

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_INIT;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let full_blocks = data.len() / 64;
    for b in 0..full_blocks {
        sha256_compress(&mut state, &data[b * 64..(b + 1) * 64]);
    }

    let rem = &data[full_blocks * 64..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &pad[..64]);
    if pad_len == 128 {
        sha256_compress(&mut state, &pad[64..128]);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Constant-time 32-byte digest equality.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time string comparison keyed by an ephemeral 32-byte HMAC key,
/// eliminating both content and length timing side-channels.
pub fn ct_eq_secret(compare_key: &[u8; 32], expected: &str, provided: &str) -> bool {
    let a = hmac_sha256(compare_key, expected.as_bytes());
    let b = hmac_sha256(compare_key, provided.as_bytes());
    ct_eq_32(&a, &b)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|e| format!("Failed reading OS CSPRNG via getrandom: {e}"))?;
    Ok(buf)
}

/// Returns `true` ONLY when `bind_addr` unambiguously targets a loopback interface
/// (`127.0.0.0/8`, `::1`, or `localhost:<port>`). Everything else fails closed (`false`).
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    // Check hostname:port (e.g. localhost:8787)
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return false;
    };
    if port_str.parse::<u16>().is_err() {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
}

pub fn validate_proxy_user_header(raw: &str) -> Result<HeaderName, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("GATEVIEW_TRUST_PROXY_USER_HEADER is set but empty".to_string());
    }
    let name = HeaderName::from_bytes(trimmed.as_bytes()).map_err(|_| {
        format!("Invalid HTTP header name in GATEVIEW_TRUST_PROXY_USER_HEADER: '{trimmed}'")
    })?;
    if FORBIDDEN_PROXY_HEADERS.contains(&name.as_str()) || name.as_str().starts_with("sec-fetch-") {
        return Err(format!(
            "Unsafe header name '{name}' is forbidden for GATEVIEW_TRUST_PROXY_USER_HEADER"
        ));
    }
    Ok(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IpOrCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpOrCidr {
    fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("Empty entry in GATEVIEW_TRUSTED_PROXY_IPS".to_string());
        }
        let (addr_s, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_s
            .parse()
            .map_err(|_| format!("Invalid IP/CIDR '{s}' in GATEVIEW_TRUSTED_PROXY_IPS"))?;
        match ip {
            IpAddr::V4(v4) => {
                let bits = match prefix_opt {
                    None => 32u8,
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|&b| b <= 32)
                        .ok_or_else(|| format!("Invalid IPv4 prefix length in '{s}'"))?,
                };
                let mask = if bits == 0 { 0u32 } else { u32::MAX << (32 - bits) };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let bits = match prefix_opt {
                        None => 32u8,
                        Some(p) => p
                            .parse::<u8>()
                            .ok()
                            .filter(|&b| (96..=128).contains(&b))
                            .map(|b| b - 96)
                            .ok_or_else(|| format!("Invalid mapped IPv6 prefix length in '{s}'"))?,
                    };
                    let mask = if bits == 0 { 0u32 } else { u32::MAX << (32 - bits) };
                    return Ok(Self::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                    });
                }
                let bits = match prefix_opt {
                    None => 128u8,
                    Some(p) => p
                        .parse::<u8>()
                        .ok()
                        .filter(|&b| b <= 128)
                        .ok_or_else(|| format!("Invalid IPv6 prefix length in '{s}'"))?,
                };
                let mask = if bits == 0 { 0u128 } else { u128::MAX << (128 - bits) };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let canon = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match (self, canon) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.is_loopback())
            .unwrap_or_else(|| Ipv6Addr::is_loopback(&v6)),
    }
}

fn parse_trusted_proxy_ips(raw: Option<&str>) -> Result<Vec<IpOrCidr>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in s.split(',') {
        out.push(IpOrCidr::parse(part)?);
    }
    Ok(out)
}

pub struct AuthConfig {
    auth_token: Option<String>,
    trust_proxy_user_header: Option<HeaderName>,
    trusted_proxy_ips: Vec<IpOrCidr>,
    compare_key: [u8; 32],
    session_key: [u8; 32],
    force_cookie_secure: bool,
    weak_token_warning: bool,
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfig")
            .field("auth_token", &self.auth_token.as_ref().map(|_| "[REDACTED]"))
            .field("trust_proxy_user_header", &self.trust_proxy_user_header)
            .field("force_cookie_secure", &self.force_cookie_secure)
            .finish()
    }
}

impl AuthConfig {
    #[cfg(test)]
    pub fn disabled_for_test() -> Self {
        let compare_key = random_bytes::<32>().unwrap_or([0x42u8; 32]);
        let session_key = random_bytes::<32>().unwrap_or([0x24u8; 32]);
        Self {
            auth_token: None,
            trust_proxy_user_header: None,
            trusted_proxy_ips: Vec::new(),
            compare_key,
            session_key,
            force_cookie_secure: false,
            weak_token_warning: false,
        }
    }

    #[cfg(test)]
    pub fn from_env_values(
        bind_addr: &str,
        raw_auth_token: Option<String>,
        raw_proxy_header: Option<String>,
        force_cookie_secure: bool,
    ) -> Result<Self, String> {
        Self::from_env_values_with_proxies(
            bind_addr,
            raw_auth_token,
            raw_proxy_header,
            None,
            force_cookie_secure,
        )
    }

    pub fn from_env_values_with_proxies(
        bind_addr: &str,
        raw_auth_token: Option<String>,
        raw_proxy_header: Option<String>,
        raw_trusted_proxy_ips: Option<String>,
        force_cookie_secure: bool,
    ) -> Result<Self, String> {
        let trust_proxy_user_header = match raw_proxy_header {
            None => None,
            Some(v) => Some(validate_proxy_user_header(&v)?),
        };
        let trusted_proxy_ips = parse_trusted_proxy_ips(raw_trusted_proxy_ips.as_deref())?;

        let auth_token = match raw_auth_token {
            None => None,
            Some(v) => {
                let trimmed = v.trim().to_string();
                if trimmed.is_empty() {
                    if v.is_empty() && trust_proxy_user_header.is_some() {
                        // Allow literally-empty GATEVIEW_AUTH_TOKEN="" (e.g. Docker Compose `${GATEVIEW_AUTH_TOKEN:-}`)
                        // when proxy-header authentication is explicitly configured.
                        None
                    } else {
                        return Err(
                            "GATEVIEW_AUTH_TOKEN is set but empty/whitespace-only; refusing to start"
                                .to_string(),
                        );
                    }
                } else {
                    Some(trimmed)
                }
            }
        };

        let has_guard = auth_token.is_some() || trust_proxy_user_header.is_some();
        if !is_loopback_bind(bind_addr) && !has_guard {
            return Err(format!(
                "Refusing to bind non-loopback address '{bind_addr}' without authentication. \
                 Bind a loopback address (e.g. 127.0.0.1:8787) or set GATEVIEW_AUTH_TOKEN (16+ chars recommended) \
                 or GATEVIEW_TRUST_PROXY_USER_HEADER (e.g. Tailscale-User-Login / Remote-User)."
            ));
        }

        let weak_token_warning = auth_token
            .as_ref()
            .is_some_and(|t| t.len() < RECOMMENDED_MIN_TOKEN_LEN);

        let compare_key = random_bytes::<32>()?;
        let boot_nonce = random_bytes::<32>()?;
        let mut session_key_material = Vec::with_capacity(
            32 + auth_token.as_ref().map_or(0, String::len),
        );
        session_key_material.extend_from_slice(&boot_nonce);
        if let Some(ref tok) = auth_token {
            session_key_material.extend_from_slice(tok.as_bytes());
        }
        let session_key = hmac_sha256(&session_key_material, b"gateview-session-v1");

        Ok(Self {
            auth_token,
            trust_proxy_user_header,
            trusted_proxy_ips,
            compare_key,
            session_key,
            force_cookie_secure,
            weak_token_warning,
        })
    }

    pub fn from_process_env(bind_addr: &str) -> Result<Self, String> {
        let raw_token = match std::env::var("GATEVIEW_AUTH_TOKEN") {
            Ok(v) => Some(v),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("GATEVIEW_AUTH_TOKEN is not valid UTF-8; refusing to start".to_string());
            }
        };
        let raw_proxy = match std::env::var("GATEVIEW_TRUST_PROXY_USER_HEADER") {
            Ok(v) => Some(v),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(
                    "GATEVIEW_TRUST_PROXY_USER_HEADER is not valid UTF-8; refusing to start"
                        .to_string(),
                );
            }
        };
        let raw_trusted_ips = match std::env::var("GATEVIEW_TRUSTED_PROXY_IPS") {
            Ok(v) => Some(v),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(
                    "GATEVIEW_TRUSTED_PROXY_IPS is not valid UTF-8; refusing to start".to_string(),
                );
            }
        };
        let force_secure = std::env::var("GATEVIEW_COOKIE_SECURE").as_deref() == Ok("1");
        Self::from_env_values_with_proxies(
            bind_addr,
            raw_token,
            raw_proxy,
            raw_trusted_ips,
            force_secure,
        )
    }

    pub fn is_enabled(&self) -> bool {
        self.auth_token.is_some() || self.trust_proxy_user_header.is_some()
    }

    pub fn token_auth_enabled(&self) -> bool {
        self.auth_token.is_some()
    }

    pub fn proxy_header(&self) -> Option<&HeaderName> {
        self.trust_proxy_user_header.as_ref()
    }

    pub fn weak_token_warning(&self) -> bool {
        self.weak_token_warning
    }

    pub fn compare_key(&self) -> &[u8; 32] {
        &self.compare_key
    }

    pub fn auth_meta_value(&self) -> &'static str {
        match (self.auth_token.is_some(), self.trust_proxy_user_header.is_some()) {
            (false, false) => "none",
            (true, false) => "token",
            (false, true) => "proxy",
            (true, true) => "token+proxy",
        }
    }

    pub fn verify_token(&self, provided: &str) -> bool {
        let Some(ref expected) = self.auth_token else {
            return false;
        };
        ct_eq_secret(&self.compare_key, expected, provided)
    }

    pub fn verify_bearer(&self, headers: &HeaderMap) -> bool {
        if self.auth_token.is_none() {
            return false;
        }
        let mut all = headers.get_all(header::AUTHORIZATION).iter();
        let Some(first) = all.next() else {
            return false;
        };
        if all.next().is_some() {
            return false; // Reject duplicate Authorization headers
        }
        let Ok(raw) = first.to_str() else {
            return false;
        };
        let Some((scheme, token)) = raw.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return false;
        }
        let token = token.trim();
        if token.is_empty() {
            return false;
        }
        self.verify_token(token)
    }

    pub fn is_trusted_proxy_peer(&self, peer_ip: Option<IpAddr>) -> bool {
        let Some(ip) = peer_ip else {
            return false;
        };
        if self.trusted_proxy_ips.is_empty() {
            is_loopback_ip(ip)
        } else {
            self.trusted_proxy_ips.iter().any(|entry| entry.contains(ip))
        }
    }

    pub fn verify_proxy_header(&self, headers: &HeaderMap, peer_ip: Option<IpAddr>) -> bool {
        let Some(ref hdr_name) = self.trust_proxy_user_header else {
            return false;
        };
        if !self.is_trusted_proxy_peer(peer_ip) {
            return false;
        }
        let mut all = headers.get_all(hdr_name).iter();
        let Some(first) = all.next() else {
            return false;
        };
        // Reject duplicate proxy headers to prevent header-smuggling ambiguity
        if all.next().is_some() {
            return false;
        }
        let Ok(raw) = first.to_str() else {
            return false;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return false;
        }
        trimmed
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b))
    }

    pub fn is_request_secure(&self, headers: &HeaderMap, peer_ip: Option<IpAddr>) -> bool {
        if self.force_cookie_secure {
            return true;
        }
        if !self.is_trusted_proxy_peer(peer_ip) {
            return false;
        }
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|first| first.trim().eq_ignore_ascii_case("https"))
    }

    pub fn mint_session_cookie(&self, now_secs: u64, is_secure: bool) -> Result<String, String> {
        if self.auth_token.is_none() {
            return Err("Token authentication is not configured".to_string());
        }
        let nonce_bytes = random_bytes::<16>()?;
        let nonce_hex: String = nonce_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let exp = now_secs.saturating_add(SESSION_TTL_SECS);
        let payload = format!("v1.{now_secs}.{exp}.{nonce_hex}");
        let sig = hmac_sha256(&self.session_key, payload.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        let secure_attr = if is_secure { "; Secure" } else { "" };
        Ok(format!(
            "{SESSION_COOKIE_NAME}={payload}.{sig_b64}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}{secure_attr}"
        ))
    }

    pub fn clear_session_cookie(&self, is_secure: bool) -> String {
        let secure_attr = if is_secure { "; Secure" } else { "" };
        format!(
            "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
        )
    }

    pub fn verify_session_cookie_value(&self, value: &str, now_secs: u64) -> bool {
        if self.auth_token.is_none() {
            return false;
        }
        let mut parts = value.split('.');
        let Some(ver) = parts.next() else { return false };
        let Some(iat_s) = parts.next() else { return false };
        let Some(exp_s) = parts.next() else { return false };
        let Some(nonce) = parts.next() else { return false };
        let Some(sig_b64) = parts.next() else { return false };
        if parts.next().is_some() {
            return false;
        }
        if ver != "v1" {
            return false;
        }
        let (Ok(iat), Ok(exp)) = (iat_s.parse::<u64>(), exp_s.parse::<u64>()) else {
            return false;
        };
        if iat > now_secs || now_secs > exp || exp.saturating_sub(iat) > SESSION_TTL_SECS {
            return false;
        }
        if nonce.len() < 16 || nonce.len() > 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(sig_vec) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(sig_b64) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 32], _> = sig_vec.try_into() else {
            return false;
        };
        let payload = format!("{ver}.{iat_s}.{exp_s}.{nonce}");
        let expected = hmac_sha256(&self.session_key, payload.as_bytes());
        ct_eq_32(&expected, &sig_arr)
    }

    pub fn has_session_cookie(&self, headers: &HeaderMap) -> bool {
        for hdr in headers.get_all(header::COOKIE) {
            let Ok(raw) = hdr.to_str() else {
                continue;
            };
            for pair in raw.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=')
                    && k.trim() == SESSION_COOKIE_NAME
                    && !v.trim().is_empty()
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn verify_session_cookie(&self, headers: &HeaderMap, now_secs: u64) -> bool {
        if self.auth_token.is_none() {
            return false;
        }
        for hdr in headers.get_all(header::COOKIE) {
            let Ok(raw) = hdr.to_str() else {
                continue;
            };
            for pair in raw.split(';') {
                let pair = pair.trim();
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                if k.trim() == SESSION_COOKIE_NAME
                    && self.verify_session_cookie_value(v.trim(), now_secs)
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn is_authenticated(
        &self,
        headers: &HeaderMap,
        now_secs: u64,
        peer_ip: Option<IpAddr>,
    ) -> bool {
        if !self.is_enabled() {
            return true;
        }
        self.verify_bearer(headers)
            || self.verify_session_cookie(headers, now_secs)
            || self.verify_proxy_header(headers, peer_ip)
    }
}

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Renders the zero-dependency, strict-CSP (`/theme.js` + `/app.css` only, zero inline scripts)
/// Gateview login page. `error_code` only maps known static codes and never reflects raw input.
pub fn render_login_html(error_code: Option<&str>) -> String {
    let err_html = match error_code {
        Some("invalid") => {
            r#"<div class="login-err" role="alert">Invalid access token. Please try again.</div>"#
        }
        Some("expired") => {
            r#"<div class="login-err" role="alert">Your session expired or the server restarted. Sign in again to continue.</div>"#
        }
        Some("disabled") => {
            r#"<div class="login-err" role="alert">Token sign-in is disabled on this server. Authenticate via the configured reverse proxy.</div>"#
        }
        _ => "",
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
<title>Sign In | Gateview</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230f151b'/%3E%3Cpath d='M16 5l9 4v7c0 5.4-3.8 10.1-9 11-5.2-.9-9-5.6-9-11V9l9-4z' fill='none' stroke='%232dd4bf' stroke-width='2.2'/%3E%3Cpath d='M12 16h8M16 12v8' stroke='%232dd4bf' stroke-width='2' stroke-linecap='round'/%3E%3C/svg%3E" />
<script src="/theme.js"></script>
<link rel="stylesheet" href="/app.css" />
</head>
<body class="login-body">
  <main class="login-shell">
    <section class="login-card" aria-labelledby="loginTitle">
      <div class="login-brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 3l8 3.5v5.5c0 4.8-3.4 8.7-8 9.8-4.6-1.1-8-5-8-9.8V6.5L12 3z"/>
            <path d="M9 12h6M12 9v6"/>
          </svg>
        </div>
        <div>
          <h1 id="loginTitle" class="login-title">Gateview</h1>
          <p class="login-subtitle">Firewall Policy &amp; Audit Console</p>
        </div>
      </div>
      {err_html}
      <form method="POST" action="/api/auth/login" class="login-form">
        <input type="text" name="username" autocomplete="username" value="gateview" class="sr-only" tabindex="-1" aria-hidden="true" />
        <div class="field-group">
          <label for="loginToken">Access Token</label>
          <input type="password" id="loginToken" name="token" autocomplete="current-password" placeholder="Enter access token" required autofocus />
        </div>
        <button type="submit" class="btn btn-primary login-submit">Sign In</button>
      </form>
      <p class="login-footnote">Sessions use signed HttpOnly SameSite=Strict cookies. API clients may pass <span class="mono">Authorization: Bearer</span>.</p>
    </section>
  </main>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_and_hmac_match_nist_and_rfc4231_vectors() {
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        assert_eq!(
            to_hex(&hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2 (Jefe)
        assert_eq!(
            to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6 (key > 64 bytes)
        let key6 = [0xaau8; 131];
        assert_eq!(
            to_hex(&hmac_sha256(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn loopback_bind_detection_fails_closed() {
        assert!(is_loopback_bind("127.0.0.1:8787"));
        assert!(is_loopback_bind("127.0.0.42:9000"));
        assert!(is_loopback_bind("[::1]:8787"));
        assert!(is_loopback_bind("localhost:8787"));
        assert!(is_loopback_bind("LOCALHOST:8080"));

        assert!(!is_loopback_bind(""));
        assert!(!is_loopback_bind("0.0.0.0:8787"));
        assert!(!is_loopback_bind("[::]:8787"));
        assert!(!is_loopback_bind("[::ffff:127.0.0.1]:8787"));
        assert!(!is_loopback_bind("100.64.0.10:8787"));
        assert!(!is_loopback_bind("192.168.1.10:8787"));
        assert!(!is_loopback_bind("localhost.evil.com:8787"));
        assert!(!is_loopback_bind("localhost"));
    }

    #[test]
    fn fail_closed_non_loopback_and_proxy_header_guards() {
        // Loopback without auth succeeds (disabled mode)
        let cfg = AuthConfig::from_env_values("127.0.0.1:8787", None, None, false).unwrap();
        assert!(!cfg.is_enabled());

        // Non-loopback without auth MUST fail closed
        let err = AuthConfig::from_env_values("0.0.0.0:8787", None, None, false)
            .expect_err("0.0.0.0 without auth must fail closed");
        assert!(err.contains("Refusing to bind non-loopback"));

        // Non-loopback with whitespace-only token MUST fail closed
        assert!(AuthConfig::from_env_values("0.0.0.0:8787", Some("   ".into()), None, false).is_err());

        // Literally-empty GATEVIEW_AUTH_TOKEN="" is allowed ONLY when proxy-header auth is configured
        assert!(
            AuthConfig::from_env_values(
                "0.0.0.0:8787",
                Some(String::new()),
                Some("Tailscale-User-Login".into()),
                false,
            )
            .is_ok()
        );
        assert!(
            AuthConfig::from_env_values(
                "0.0.0.0:8787",
                Some("   ".into()),
                Some("Tailscale-User-Login".into()),
                false,
            )
            .is_err()
        );

        // Forbidden proxy headers MUST be rejected
        for bad in ["Host", "Cookie", "Authorization", "X-Gateview-Token", "X-Forwarded-Proto"] {
            assert!(
                AuthConfig::from_env_values("0.0.0.0:8787", None, Some(bad.into()), false).is_err(),
                "forbidden header {bad} must fail"
            );
        }

        // Valid proxy header on non-loopback succeeds and rejects duplicate headers
        let proxy_cfg = AuthConfig::from_env_values(
            "0.0.0.0:8787",
            None,
            Some("Tailscale-User-Login".into()),
            false,
        )
        .unwrap();
        assert!(proxy_cfg.is_enabled());
        let mut h = HeaderMap::new();
        let loopback = Some(IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        let external = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)));
        assert!(!proxy_cfg.is_authenticated(&h, 1_700_000_000, loopback));
        h.insert("tailscale-user-login", "josh@example.ts.net".parse().unwrap());
        assert!(proxy_cfg.is_authenticated(&h, 1_700_000_000, loopback));
        // Untrusted peer IP and missing peer metadata MUST be rejected
        assert!(!proxy_cfg.is_authenticated(&h, 1_700_000_000, external));
        assert!(!proxy_cfg.is_authenticated(&h, 1_700_000_000, None));
        // Duplicate header must be rejected
        h.append("tailscale-user-login", "spoof@evil.test".parse().unwrap());
        assert!(!proxy_cfg.is_authenticated(&h, 1_700_000_000, loopback));

        // Explicit trusted proxy CIDR allows only matching peers
        let cidr_cfg = AuthConfig::from_env_values_with_proxies(
            "0.0.0.0:8787",
            None,
            Some("Tailscale-User-Login".into()),
            Some("172.16.0.0/12,127.0.0.1".into()),
            false,
        )
        .unwrap();
        let mut h2 = HeaderMap::new();
        h2.insert("tailscale-user-login", "josh@example.ts.net".parse().unwrap());
        assert!(cidr_cfg.is_authenticated(&h2, 1_700_000_000, Some(IpAddr::V4(std::net::Ipv4Addr::new(172, 18, 0, 1)))));
        assert!(!cidr_cfg.is_authenticated(&h2, 1_700_000_000, external));
    }

    #[test]
    fn bearer_and_hmac_session_cookie_lifecycle_and_tamper_resistance() {
        let secret = "gv-super-strong-test-token-0123456789";
        let cfg = AuthConfig::from_env_values("0.0.0.0:8787", Some(secret.into()), None, false)
            .unwrap();
        assert!(!cfg.weak_token_warning());
        // Debug must never reveal the raw token
        assert!(!format!("{cfg:?}").contains(secret));

        let now = 1_760_000_000u64;
        let cookie_hdr = cfg.mint_session_cookie(now, false).unwrap();
        assert!(cookie_hdr.contains("HttpOnly"));
        assert!(cookie_hdr.contains("SameSite=Strict"));
        assert!(cookie_hdr.contains("Path=/"));
        assert!(!cookie_hdr.contains("; Secure"));

        let cookie_pair = cookie_hdr.split(';').next().unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie_pair.parse().unwrap());
        assert!(cfg.is_authenticated(&h, now + 10, None));
        // Expired cookie rejected
        assert!(!cfg.is_authenticated(&h, now + SESSION_TTL_SECS + 1, None));
        // Tampered cookie rejected
        let tampered = format!("{cookie_pair}A");
        let mut h_bad = HeaderMap::new();
        h_bad.insert(header::COOKIE, tampered.parse().unwrap());
        assert!(!cfg.is_authenticated(&h_bad, now + 10, None));

        // Bearer auth
        let mut hb = HeaderMap::new();
        hb.insert(header::AUTHORIZATION, format!("Bearer {secret}").parse().unwrap());
        assert!(cfg.is_authenticated(&hb, now, None));
        hb.insert(header::AUTHORIZATION, "Bearer wrong-token".parse().unwrap());
        assert!(!cfg.is_authenticated(&hb, now, None));
    }
}
