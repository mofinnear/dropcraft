use axum::http::{header, HeaderMap, StatusCode};
use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use percent_encoding::percent_decode_str;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_DURATION: Duration = Duration::from_secs(60);

pub struct AuthGuard {
    state: Mutex<AuthState>,
}

struct AuthState {
    failed_attempts: u32,
    lockout_until: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthVerdict {
    Authorized,
    MissingCredentials,
    InvalidPin { remaining_attempts: u32 },
    LockedOut { retry_after_secs: u64 },
}

impl AuthGuard {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AuthState {
                failed_attempts: 0,
                lockout_until: None,
            }),
        }
    }

    pub fn verify(&self, expected_pin: &str, supplied_opt: Option<&str>) -> AuthVerdict {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();

        if let Some(until) = st.lockout_until {
            if now < until {
                let wait = until.saturating_duration_since(now).as_secs().max(1);
                return AuthVerdict::LockedOut {
                    retry_after_secs: wait,
                };
            }
            // Lockout expired: reset window
            st.lockout_until = None;
            st.failed_attempts = 0;
        }

        let Some(supplied_raw) = supplied_opt else {
            return AuthVerdict::MissingCredentials;
        };
        let supplied = supplied_raw.trim();
        if supplied.is_empty() {
            return AuthVerdict::MissingCredentials;
        }

        if constant_time_eq(supplied, expected_pin) {
            st.failed_attempts = 0;
            st.lockout_until = None;
            AuthVerdict::Authorized
        } else {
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
        if let Some(b64) = trimmed.strip_prefix("Basic ").or_else(|| trimmed.strip_prefix("basic ")) {
            if let Ok(decoded_bytes) = B64_STANDARD.decode(b64.trim()) {
                if let Ok(decoded) = String::from_utf8(decoded_bytes) {
                    if let Some((_, pass)) = decoded.split_once(':') {
                        return Some(pass.to_string());
                    }
                    return Some(decoded);
                }
            }
        }
        if let Some(tok) = trimmed.strip_prefix("Bearer ").or_else(|| trimmed.strip_prefix("bearer ")) {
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

pub fn unauthorized_response(verdict: &AuthVerdict, webdav_realm: bool) -> (StatusCode, HeaderMap, String) {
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
