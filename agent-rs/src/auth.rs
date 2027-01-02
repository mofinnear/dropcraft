use axum::{
    extract::ConnectInfo,
    http::{header, Extensions, HeaderMap, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_DURATION: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 1024;

pub struct AuthGuard {
    states: Mutex<HashMap<IpAddr, AuthState>>,
}

struct AuthState {
    failed_attempts: u32,
    lockout_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthVerdict {
    Authorized,
    MissingCredentials,
    InvalidPin { remaining_attempts: u32 },
    LockedOut { retry_after_secs: u64 },
}

pub fn extract_client_ip_from_extensions(extensions: &Extensions) -> IpAddr {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

impl AuthGuard {
    pub fn new() -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
        }
    }

    fn prune_if_needed(states: &mut HashMap<IpAddr, AuthState>, now: Instant) {
        if states.len() < MAX_TRACKED_IPS {
            return;
        }
        // First remove entries whose lockout/window has already expired
        states.retain(|_, st| {
            let expired_lock = st.lockout_until.map_or(true, |until| now >= until);
            let stale = now.saturating_duration_since(st.last_seen) >= LOCKOUT_DURATION;
            !(expired_lock && stale)
        });
        // If still at/above cap, evict oldest entries until below MAX_TRACKED_IPS
        while states.len() >= MAX_TRACKED_IPS {
            if let Some(oldest_ip) = states
                .iter()
                .min_by_key(|(_, st)| st.last_seen)
                .map(|(ip, _)| *ip)
            {
                states.remove(&oldest_ip);
            } else {
                break;
            }
        }
    }

    pub fn verify(
        &self,
        client_ip: IpAddr,
        expected_pin: &str,
        supplied_opt: Option<&str>,
    ) -> AuthVerdict {
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();

        if let Some(st) = states.get_mut(&client_ip) {
            if let Some(until) = st.lockout_until {
                if now < until {
                    st.last_seen = now;
                    let wait = until.saturating_duration_since(now).as_secs().max(1);
                    return AuthVerdict::LockedOut {
                        retry_after_secs: wait,
                    };
                }
                // Lockout expired: reset window
                st.lockout_until = None;
                st.failed_attempts = 0;
            }
        }

        let Some(supplied_raw) = supplied_opt else {
            return AuthVerdict::MissingCredentials;
        };
        let supplied = supplied_raw.trim();
        if supplied.is_empty() {
            return AuthVerdict::MissingCredentials;
        }

        if constant_time_eq(supplied, expected_pin) {
            states.remove(&client_ip);
            AuthVerdict::Authorized
        } else {
            if !states.contains_key(&client_ip) {
                Self::prune_if_needed(&mut states, now);
            }
            let st = states.entry(client_ip).or_insert(AuthState {
                failed_attempts: 0,
                lockout_until: None,
                last_seen: now,
            });
            st.last_seen = now;
            st.failed_attempts = st.failed_attempts.saturating_add(1);
            if st.failed_attempts >= MAX_FAILED_ATTEMPTS {
                st.lockout_until = Some(now + LOCKOUT_DURATION);
                AuthVerdict::LockedOut {
                    retry_after_secs: LOCKOUT_DURATION.as_secs(),
                }
            } else {
                AuthVerdict::InvalidPin {
                    remaining_attempts: MAX_FAILED_ATTEMPTS - st.failed_attempts,
                }
            }
        }
    }
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extracts a supplied PIN/Token from:
/// 1. `Authorization: Basic <base64(user:pin)>` (username ignored; if no `:`, uses whole token)
/// 2. `Authorization: Bearer <pin>`
/// 3. `X-DropCraft-Pin: <pin>`
/// 4. Query param `?pin=<pin>`
/// 5. Cookie `dropcraft_pin=<pin>`
pub fn extract_pin_from_request(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    if let Some(auth_hdr) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth_hdr.trim();
        if let Some(b64) = trimmed
            .strip_prefix("Basic ")
            .or_else(|| trimmed.strip_prefix("basic "))
        {
            if let Ok(decoded_bytes) = B64_STANDARD.decode(b64.trim()) {
                if let Ok(decoded) = String::from_utf8(decoded_bytes) {
                    if let Some((_, pass)) = decoded.split_once(':') {
                        return Some(pass.to_string());
                    }
                    return Some(decoded);
                }
            }
        }
        if let Some(tok) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            return Some(tok.trim().to_string());
        }
    }

    if let Some(pin_hdr) = headers.get("x-dropcraft-pin").and_then(|v| v.to_str().ok()) {
        let v = pin_hdr.trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }

    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "pin" {
                    if let Ok(dec) = percent_decode_str(v).decode_utf8() {
                        if !dec.is_empty() {
                            return Some(dec.into_owned());
                        }
                    }
                }
            }
        }
    }

    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for item in cookie_hdr.split(';') {
            if let Some((k, v)) = item.trim().split_once('=') {
                if k == "dropcraft_pin" && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }

    None
}

pub fn unauthorized_response(
    verdict: &AuthVerdict,
    webdav_realm: bool,
) -> (StatusCode, HeaderMap, String) {
    let mut headers = HeaderMap::new();
    match verdict {
        AuthVerdict::LockedOut { retry_after_secs } => {
            headers.insert(
                header::RETRY_AFTER,
                retry_after_secs.to_string().parse().unwrap(),
            );
            if webdav_realm {
                headers.insert(
                    header::WWW_AUTHENTICATE,
                    "Basic realm=\"DropCraft WebDAV\", charset=\"UTF-8\""
                        .parse()
                        .unwrap(),
                );
            }
            (
                StatusCode::TOO_MANY_REQUESTS,
                headers,
                format!("访问码错误次数过多，已锁定 {retry_after_secs} 秒"),
            )
        }
        AuthVerdict::InvalidPin { remaining_attempts } => {
            if webdav_realm {
                headers.insert(
                    header::WWW_AUTHENTICATE,
                    "Basic realm=\"DropCraft WebDAV\", charset=\"UTF-8\""
                        .parse()
                        .unwrap(),
                );
            }
            (
                StatusCode::UNAUTHORIZED,
                headers,
                format!("访问码错误，还剩 {remaining_attempts} 次尝试机会"),
            )
        }
        AuthVerdict::MissingCredentials => {
            if webdav_realm {
                headers.insert(
                    header::WWW_AUTHENTICATE,
                    "Basic realm=\"DropCraft WebDAV\", charset=\"UTF-8\""
                        .parse()
                        .unwrap(),
                );
            }
            (
                StatusCode::UNAUTHORIZED,
                headers,
                "需要提供 DropCraft 访问码 (PIN)".into(),
            )
        }
        AuthVerdict::Authorized => (StatusCode::OK, headers, String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_guard_per_ip_isolation_and_capacity() {
        let guard = AuthGuard::new();
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        for _ in 0..5 {
            let _ = guard.verify(ip1, "123456", Some("000000"));
        }
        assert!(matches!(
            guard.verify(ip1, "123456", Some("123456")),
            AuthVerdict::LockedOut { .. }
        ));
        assert_eq!(
            guard.verify(ip2, "123456", Some("123456")),
            AuthVerdict::Authorized
        );

        // Verify map size stays capped at MAX_TRACKED_IPS
        for i in 0..(MAX_TRACKED_IPS + 50) {
            let b2 = ((i >> 8) & 0xFF) as u8;
            let b3 = (i & 0xFF) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(172, 16, b2, b3));
            let _ = guard.verify(ip, "123456", Some("999999"));
        }
        let map_len = guard.states.lock().unwrap().len();
        assert!(map_len <= MAX_TRACKED_IPS);
    }
}
