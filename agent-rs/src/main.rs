#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

mod auth;
mod autostart;
mod clash_fix;
mod mcp;
mod messages;
mod sandbox;
mod webdav;
#[cfg(target_os = "windows")]
mod win_gui;

use auth::{
    extract_client_ip_from_extensions, extract_pin_from_request, unauthorized_response, AuthGuard,
    AuthVerdict,
};
use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path as AxumPath, Query, Request, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{any, delete, get, post, put},
    Json, Router,
};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use messages::{DropMessage, MessageStore};
use rand::Rng;
use sandbox::{SandboxError, SandboxRoot, INTERNAL_MESSAGES_FILE};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    process::Command,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::RwLock;
use tokio_util::io::ReaderStream;

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const WEB_HTML: &str = include_str!("web_ui.html");

#[derive(Parser, Debug)]
#[command(
    name = "dropcraft-agent",
    version = AGENT_VERSION,
    about = "DropCraft Cross-Platform Single-Directory WebDAV + WebWorkbench + Live Message Board"
)]
struct Args {
    /// Directory to share exclusively (sandboxed; defaults to ~/DropCraftShare)
    #[arg(short, long)]
    dir: Option<PathBuf>,

    /// Port to listen on (HTTP Web Workbench + WebDAV /dav/ + WebSocket)
    #[arg(short, long, default_value_t = 17910)]
    port: u16,

    /// Bind IP address (default: 0.0.0.0)
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    /// Optional network interface name to bind to (overrides --bind)
    #[arg(long)]
    interface: Option<String>,

    /// Optional custom PIN or token (6-digit random PIN if omitted)
    #[arg(long)]
    pin: Option<String>,

    /// Optional independent data directory for message persistence (defaults to <share>/.dropcraft_messages.json)
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Automatically open http://127.0.0.1:<port>/ in default browser when ready
    #[arg(long, default_value_t = false, conflicts_with = "no_open")]
    open: bool,

    /// Do not automatically open the default browser on startup
    #[arg(long, default_value_t = false)]
    no_open: bool,

    /// Only open the existing DropCraft Web UI in default browser and exit
    #[arg(long, default_value_t = false, conflicts_with = "no_open")]
    open_only: bool,

    /// Run zero-dependency stdio JSON-RPC 2.0 MCP Server for AI Agents
    #[arg(long, default_value_t = false)]
    mcp: bool,

    /// Register unattended autostart (Windows schtasks / macOS LaunchAgent / Linux systemd) and exit
    #[arg(long, default_value_t = false, conflicts_with = "uninstall_autostart")]
    install_autostart: bool,

    /// Uninstall unattended autostart configuration and exit
    #[arg(long, default_value_t = false)]
    uninstall_autostart: bool,

    /// Auto-configure Clash Verge Rev direct bypass rules (Merge.yaml) and exit
    #[arg(long, default_value_t = false)]
    fix_clash: bool,

    /// Preview --install-autostart / --uninstall-autostart / --fix-clash changes without writing files
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub app: String,
    pub version: String,
    pub port: u16,
    pub pid: u32,
    pub host_name: String,
    pub share_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanCandidate {
    pub interface: String,
    pub ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedAddresses {
    pub lan: Vec<LanCandidate>,
    pub tailscale: Vec<LanCandidate>,
    pub has_tun_proxy: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointItem {
    pub interface: String,
    pub ip: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareInfoResponse {
    pub version: String,
    pub host_name: String,
    pub os: String,
    pub share_name: String,
    pub share_path_hint: String,
    pub port: u16,
    pub pin: String,
    pub has_tun_proxy: bool,
    pub one_click_url: String,
    pub webdav_url: String,
    pub webdav_url_no_creds: String,
    pub lan_addresses: Vec<EndpointItem>,
    pub tailscale_addresses: Vec<EndpointItem>,
}

pub struct AppState {
    pub sandbox: SandboxRoot,
    pub messages: MessageStore,
    pub auth_guard: AuthGuard,
    pub pin: RwLock<String>,
    pub port: u16,
    pub host_name: String,
    pub share_name: String,
    pub focus_notifier: Option<Arc<dyn Fn() + Send + Sync>>,
}

fn now_ms_from_system(t: std::time::SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn is_rfc1918_private(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    (oct[0] == 10)
        || (oct[0] == 172 && (16..=31).contains(&oct[1]))
        || (oct[0] == 192 && oct[1] == 168)
}

pub fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 100 && (64..=127).contains(&oct[1])
}

pub fn is_benchmark_or_special(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
}

pub fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let blocked = [
        "meta", "clash", "mihomo", "sing-box", "singbox", "v2ray", "xray",
        "tun", "tap", "utun", "tailscale", "wireguard", "wg", "wintun",
        "wsl", "hyper-v", "vethernet", "vmware", "vmnet", "vbox", "virtual",
        "docker", "podman", "br-", "veth", "cni", "flannel", "calico",
        "zerotier", "zt", "hamachi", "radmin", "npcap", "loopback", "lo",
        "anpi", "awdl", "llw", "bridge", "ap1",
    ];
    blocked.iter().any(|kw| {
        if *kw == "lo" || *kw == "wg" || *kw == "zt" {
            lower == *kw || lower.starts_with(&format!("{kw}0")) || lower.starts_with(&format!("{kw}1"))
        } else {
            lower.contains(kw)
        }
    })
}

fn lan_interface_priority(name: &str, ip: Ipv4Addr) -> (u8, u8) {
    let lower = name.to_ascii_lowercase();
    let iface_rank = if lower.contains("wlan") || lower.contains("wi-fi") || lower.contains("wifi") || lower == "en0" {
        0
    } else if lower.contains("ethernet") || lower.contains("以太网") || lower.starts_with("eth") || lower.starts_with("enp") || lower.starts_with("en") {
        1
    } else {
        2
    };
    let oct = ip.octets();
    let subnet_rank = if oct[0] == 192 && oct[1] == 168 {
        0
    } else if oct[0] == 10 {
        1
    } else {
        2
    };
    (iface_rank, subnet_rank)
}

pub fn classify_interfaces(entries: &[(String, Ipv4Addr)]) -> DetectedAddresses {
    let mut lan = Vec::new();
    let mut tailscale = Vec::new();
    let mut has_tun_proxy = false;

    for (name, ip) in entries {
        let oct = ip.octets();
        let lower = name.to_ascii_lowercase();
        if (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
            || lower.contains("meta")
            || lower.contains("clash")
            || lower.contains("mihomo")
        {
            has_tun_proxy = true;
        }
        if is_tailscale_cgnat(*ip) {
            if !tailscale.iter().any(|c: &LanCandidate| c.ip == *ip) {
                tailscale.push(LanCandidate {
                    interface: name.clone(),
                    ip: *ip,
                });
            }
            continue;
        }
        if is_benchmark_or_special(*ip) {
            continue;
        }
        if !is_rfc1918_private(*ip) {
            continue;
        }
        if is_virtual_interface_name(name) {
            continue;
        }
        if !lan.iter().any(|c: &LanCandidate| c.ip == *ip) {
            lan.push(LanCandidate {
                interface: name.clone(),
                ip: *ip,
            });
        }
    }

    lan.sort_by_key(|c| lan_interface_priority(&c.interface, c.ip));
    DetectedAddresses {
        lan,
        tailscale,
        has_tun_proxy,
    }
}

pub(crate) fn detect_addresses() -> DetectedAddresses {
    let mut raw = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let IpAddr::V4(v4) = iface.ip() {
                raw.push((iface.name, v4));
            }
        }
    }
    classify_interfaces(&raw)
}

pub fn build_connection_urls(
    addrs: &DetectedAddresses,
    port: u16,
    pin: &str,
) -> (String, String, String) {
    let mut ips: Vec<String> = addrs
        .lan
        .iter()
        .chain(addrs.tailscale.iter())
        .map(|c| c.ip.to_string())
        .collect();
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    let primary = &ips[0];
    let alts: Vec<String> = ips.iter().skip(1).cloned().collect();
    let one_click_url = if alts.is_empty() {
        format!("http://{primary}:{port}/?pin={pin}")
    } else {
        format!("http://{primary}:{port}/?pin={pin}&alt={}", alts.join(","))
    };
    let webdav_url = format!("http://dropcraft:{pin}@{primary}:{port}/dav/");
    let webdav_url_no_creds = format!("http://{primary}:{port}/dav/");
    (one_click_url, webdav_url, webdav_url_no_creds)
}

fn resolve_bind_ip(bind: &str, interface_opt: Option<&str>) -> Result<IpAddr, String> {
    if let Some(iface_name) = interface_opt {
        let target_lower = iface_name.trim().to_ascii_lowercase();
        let ifaces = if_addrs::get_if_addrs().map_err(|e| format!("无法枚举本机网卡: {e}"))?;
        for iface in ifaces {
            if let IpAddr::V4(v4) = iface.ip() {
                if iface.name.to_ascii_lowercase() == target_lower {
                    return Ok(IpAddr::V4(v4));
                }
            }
        }
        return Err(format!("未找到名为 \"{iface_name}\" 的 IPv4 网卡"));
    }
    bind.trim()
        .parse::<IpAddr>()
        .map_err(|_| format!("无效的 --bind 地址: \"{bind}\""))
}

fn format_host_url(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("http://{v4}:{port}/"),
        IpAddr::V6(v6) => format!("http://[{v6}]:{port}/"),
    }
}

fn open_in_browser(url: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn().is_ok()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn().is_ok()
    }
}

#[cfg(target_os = "windows")]
fn post_local_focus(probe_ip: IpAddr, port: u16) -> bool {
    let addr = SocketAddr::new(probe_ip, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
    let host_hdr = match probe_ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    let req = format!(
        "POST /api/local-focus HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut raw = Vec::with_capacity(512);
    let _ = stream.take(4 * 1024).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let Some((hdr, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    (hdr.starts_with("HTTP/1.1 200") || hdr.starts_with("HTTP/1.0 200"))
        && body.contains("\"ok\":true")
}

pub(crate) fn probe_existing_dropcraft(probe_ip: IpAddr, port: u16) -> Option<HealthResponse> {
    let addr = SocketAddr::new(probe_ip, port);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
    let host_hdr = match probe_ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    let req = format!("GET /health HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::with_capacity(1024);
    let _ = stream.take(16 * 1024).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (hdr, body) = text.split_once("\r\n\r\n")?;
    if !hdr.starts_with("HTTP/1.1 200") && !hdr.starts_with("HTTP/1.0 200") {
        return None;
    }
    let parsed: HealthResponse = serde_json::from_str(body.trim()).ok()?;
    if parsed.app == "dropcraft-agent" {
        Some(parsed)
    } else {
        None
    }
}

fn describe_port_owner(port: u16) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("netstat").args(["-ano", "-p", "TCP"]).output().ok()?;
        let txt = String::from_utf8_lossy(&out.stdout);
        let needle = format!(":{port} ");
        for line in txt.lines() {
            if line.contains(&needle) && line.contains("LISTENING") {
                if let Some(pid) = line.split_whitespace().last() {
                    return Some(format!("PID {pid}"));
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let out = Command::new("lsof")
            .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-F", "pc"])
            .output()
            .ok()?;
        let txt = String::from_utf8_lossy(&out.stdout);
        let mut pid = None;
        let mut cmd = None;
        for line in txt.lines() {
            if let Some(v) = line.strip_prefix('p') {
                pid = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix('c') {
                cmd = Some(v.to_string());
            }
        }
        pid.map(|p| format!("PID {p} ({})", cmd.unwrap_or_else(|| "unknown".into())))
    }
}

fn generate_pin() -> String {
    let n: u32 = rand::thread_rng().gen_range(100_000..=999_999);
    format!("{n:06}")
}

fn local_hostname() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return v;
            }
        }
    }
    Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "DropCraft-Host".to_string())
}

pub(crate) fn default_share_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return PathBuf::from(home).join("DropCraftShare");
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("DropCraftShare")
}

// MARK: - Auth Helper for API Handlers

async fn require_auth(
    state: &AppState,
    client_ip: IpAddr,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<(), Response> {
    let expected = state.pin.read().await.clone();
    let supplied = extract_pin_from_request(headers, query);
    let verdict = state
        .auth_guard
        .verify(client_ip, &expected, supplied.as_deref());
    if verdict == AuthVerdict::Authorized {
        Ok(())
    } else {
        let (status, hdrs, msg) = unauthorized_response(&verdict, false);
        Err((status, hdrs, msg).into_response())
    }
}

fn is_loopback_connect_info(ci: Option<&ConnectInfo<SocketAddr>>) -> bool {
    match ci {
        Some(ConnectInfo(addr)) => addr.ip().is_loopback(),
        None => false,
    }
}

fn is_loopback_origin_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some(v6_inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6_inner
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    }
    host.parse::<Ipv4Addr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_valid_local_origin(headers: &HeaderMap, expected_port: u16) -> bool {
    if let Some(sec_fetch_site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if sec_fetch_site.trim().eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    let Some(origin_hdr) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin_str) = origin_hdr.to_str() else {
        return false;
    };
    let trimmed = origin_str.trim().trim_end_matches('/');
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    else {
        return false;
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return false;
    }
    let (host, origin_port) = if rest.starts_with('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let host_part = &rest[..=end_bracket];
        let after = &rest[end_bracket + 1..];
        let port = if after.is_empty() {
            80u16
        } else if let Some(p_str) = after.strip_prefix(':') {
            let Ok(p) = p_str.parse::<u16>() else {
                return false;
            };
            p
        } else {
            return false;
        };
        (host_part, port)
    } else if let Some((host_part, p_str)) = rest.split_once(':') {
        let Ok(p) = p_str.parse::<u16>() else {
            return false;
        };
        (host_part, p)
    } else {
        (rest, 80u16)
    };

    origin_port == expected_port && is_loopback_origin_host(host)
}

fn require_local_request(
    ci: Option<&ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    port: u16,
    loopback_msg: &'static str,
) -> Result<(), Response> {
    if !is_loopback_connect_info(ci) {
        return Err((StatusCode::FORBIDDEN, loopback_msg).into_response());
    }
    if !is_valid_local_origin(headers, port) {
        return Err((StatusCode::FORBIDDEN, "跨站 Origin 已拦截").into_response());
    }
    Ok(())
}

fn sandbox_resp(err: SandboxError) -> Response {
    (err.status_code(), err.message().to_string()).into_response()
}

// MARK: - HTTP & API Handlers

async fn index_handler() -> Html<&'static str> {
    Html(WEB_HTML)
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        app: "dropcraft-agent".into(),
        version: AGENT_VERSION.into(),
        port: state.port,
        pid: std::process::id(),
        host_name: state.host_name.clone(),
        share_name: state.share_name.clone(),
    })
}

async fn build_share_info(state: &AppState) -> ShareInfoResponse {
    let pin = state.pin.read().await.clone();
    let addrs = detect_addresses();
    let (one_click_url, webdav_url, webdav_url_no_creds) =
        build_connection_urls(&addrs, state.port, &pin);
    let lan_addresses = addrs
        .lan
        .into_iter()
        .map(|c| EndpointItem {
            interface: c.interface,
            ip: c.ip.to_string(),
            url: format!("http://{}:{}/?pin={}", c.ip, state.port, pin),
        })
        .collect();
    let tailscale_addresses = addrs
        .tailscale
        .into_iter()
        .map(|c| EndpointItem {
            interface: c.interface,
            ip: c.ip.to_string(),
            url: format!("http://{}:{}/?pin={}", c.ip, state.port, pin),
        })
        .collect();

    ShareInfoResponse {
        version: AGENT_VERSION.into(),
        host_name: state.host_name.clone(),
        os: std::env::consts::OS.into(),
        share_name: state.share_name.clone(),
        share_path_hint: state.sandbox.root().display().to_string(),
        port: state.port,
        pin,
        has_tun_proxy: addrs.has_tun_proxy,
        one_click_url,
        webdav_url,
        webdav_url_no_creds,
        lan_addresses,
        tailscale_addresses,
    }
}

async fn local_info_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ci: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    if let Err(resp) = require_local_request(
        ci.as_ref(),
        &headers,
        state.port,
        "仅允许本机回环查询本地信息",
    ) {
        return resp;
    }
    Json(build_share_info(&state).await).into_response()
}

#[derive(Serialize)]
struct PinRefreshResp {
    pin: String,
}

async fn local_pin_refresh_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ci: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    if let Err(resp) = require_local_request(
        ci.as_ref(),
        &headers,
        state.port,
        "仅允许本机回环刷新访问码",
    ) {
        return resp;
    }
    let next = generate_pin();
    *state.pin.write().await = next.clone();
    Json(PinRefreshResp { pin: next }).into_response()
}

async fn local_focus_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ci: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    if let Err(resp) = require_local_request(
        ci.as_ref(),
        &headers,
        state.port,
        "仅允许本机回环唤醒窗口",
    ) {
        return resp;
    }
    if let Some(notify) = &state.focus_notifier {
        notify();
        (StatusCode::OK, "{\"ok\":true}").into_response()
    } else {
        (StatusCode::OK, "{\"ok\":false,\"headless\":true}").into_response()
    }
}

#[derive(Deserialize)]
struct AuthReq {
    pin: String,
}

async fn auth_handler(
    State(state): State<Arc<AppState>>,
    ci: Option<ConnectInfo<SocketAddr>>,
    Json(req): Json<AuthReq>,
) -> Response {
    let client_ip = ci
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let expected = state.pin.read().await.clone();
    let verdict = state
        .auth_guard
        .verify(client_ip, &expected, Some(&req.pin));
    if verdict == AuthVerdict::Authorized {
        let mut hdrs = HeaderMap::new();
        let cookie = format!("dropcraft_pin={}; Path=/; SameSite=Strict", req.pin.trim());
        if let Ok(val) = cookie.parse() {
            hdrs.insert(header::SET_COOKIE, val);
        }
        (StatusCode::OK, hdrs, "{\"ok\":true}").into_response()
    } else {
        let (status, hdrs, msg) = unauthorized_response(&verdict, false);
        (status, hdrs, msg).into_response()
    }
}

async fn info_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    Json(build_share_info(&state).await).into_response()
}

#[derive(Deserialize)]
struct PathQuery {
    path: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileEntryItem {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
    modified_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileListResponse {
    current_path: String,
    entries: Vec<FileEntryItem>,
}

async fn files_list_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PathQuery>,
    req: Request,
) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let rel = q.path.unwrap_or_default();
    let dir_path = match state.sandbox.resolve_existing(&rel) {
        Ok(p) => p,
        Err(e) => return sandbox_resp(e),
    };
    let meta = match tokio::fs::metadata(&dir_path).await {
        Ok(m) => m,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    if !meta.is_dir() {
        return (StatusCode::BAD_REQUEST, "目标不是文件夹").into_response();
    }

    let clean_dir = state.sandbox.relative_display(&dir_path).unwrap_or_default();
    let mut entries = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir_path).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if SandboxRoot::is_internal_hidden_name(&name) {
                continue;
            }
            let child_rel = if clean_dir.is_empty() {
                name.clone()
            } else {
                format!("{clean_dir}/{name}")
            };
            // Verify symlink safety inside sandbox
            let Ok(child_path) = state.sandbox.resolve_existing(&child_rel) else {
                continue;
            };
            let Ok(cmeta) = tokio::fs::metadata(&child_path).await else {
                continue;
            };
            entries.push(FileEntryItem {
                name,
                path: child_rel,
                is_dir: cmeta.is_dir(),
                size: if cmeta.is_dir() { 0 } else { cmeta.len() },
                modified_ms: now_ms_from_system(cmeta.modified().unwrap_or(UNIX_EPOCH)),
            });
        }
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Json(FileListResponse {
        current_path: clean_dir,
        entries,
    })
    .into_response()
}

async fn upload_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PathQuery>,
    req: Request,
) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let rel = q.path.unwrap_or_default();
    let target = match state.sandbox.resolve_target(&rel) {
        Ok(p) => p,
        Err(e) => return sandbox_resp(e),
    };
    if let Ok(m) = tokio::fs::metadata(&target).await {
        if m.is_dir() {
            return (StatusCode::CONFLICT, "目标是一个文件夹").into_response();
        }
    }

    match webdav::stream_body_to_file(req.into_body(), &target).await {
        Ok(bytes) => {
            state.messages.notify_files_changed(&rel);
            (StatusCode::CREATED, format!("{{\"ok\":true,\"bytes\":{bytes}}}")).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

fn sanitize_content_disposition_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '"' || c == '\\' { '_' } else { c })
        .collect();
    if cleaned.trim().is_empty() {
        "download.bin".to_string()
    } else {
        cleaned
    }
}

async fn download_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PathQuery>,
    req: Request,
) -> Result<Response, StatusCode> {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return Ok(resp);
    }
    let rel = q.path.unwrap_or_default();
    let target = match state.sandbox.resolve_existing(&rel) {
        Ok(p) => p,
        Err(e) => return Ok(sandbox_resp(e)),
    };
    let meta = match tokio::fs::metadata(&target).await {
        Ok(m) => m,
        Err(_) => return Ok(StatusCode::NOT_FOUND.into_response()),
    };
    if meta.is_dir() {
        return Ok((StatusCode::BAD_REQUEST, "不支持直接下载文件夹").into_response());
    }
    let total_len = meta.len();
    let mime = webdav::guess_mime_type(&target);
    let fname = sanitize_content_disposition_filename(
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download.bin"),
    );

    if let Some(range_val) = req.headers().get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some((start, end)) = parse_simple_range(range_val, total_len) {
            let len = end - start + 1;
            let Ok(mut file) = tokio::fs::File::open(&target).await else {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            };
            if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
            let stream = ReaderStream::with_capacity(file.take(len), 64 * 1024);
            return Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, mime)
                .header(header::CONTENT_LENGTH, len.to_string())
                .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{total_len}"))
                .body(Body::from_stream(stream))
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    let Ok(file) = tokio::fs::File::open(&target).await else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, total_len.to_string())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{fname}\""),
        )
        .body(Body::from_stream(stream))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn parse_simple_range(hdr: &str, total: u64) -> Option<(u64, u64)> {
    let spec = hdr.trim().strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    let start: u64 = a.parse().ok()?;
    if start >= total || total == 0 {
        return None;
    }
    let end: u64 = if b.is_empty() {
        total - 1
    } else {
        b.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

#[derive(Deserialize)]
struct PathBody {
    path: String,
}

#[derive(Deserialize)]
struct RenameBody {
    from: String,
    to: String,
}

async fn mkdir_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64 * 1024).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(body) = serde_json::from_slice::<PathBody>(&bytes) else {
        return (StatusCode::BAD_REQUEST, "请求格式错误").into_response();
    };
    let target = match state.sandbox.resolve_target(&body.path) {
        Ok(p) => p,
        Err(e) => return sandbox_resp(e),
    };
    if tokio::fs::symlink_metadata(&target).await.is_ok() {
        return (StatusCode::CONFLICT, "同名文件或目录已存在").into_response();
    }
    if let Err(e) = tokio::fs::create_dir(&target).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("创建目录失败: {e}")).into_response();
    }
    state.messages.notify_files_changed(&body.path);
    (StatusCode::CREATED, "{\"ok\":true}").into_response()
}

async fn rename_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64 * 1024).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(body) = serde_json::from_slice::<RenameBody>(&bytes) else {
        return (StatusCode::BAD_REQUEST, "请求格式错误").into_response();
    };
    let src = match state.sandbox.resolve_existing(&body.from) {
        Ok(p) => p,
        Err(e) => return sandbox_resp(e),
    };
    if src == state.sandbox.root() {
        return (StatusCode::FORBIDDEN, "不能重命名根目录").into_response();
    }
    let dst = match state.sandbox.resolve_target(&body.to) {
        Ok(p) => p,
        Err(e) => return sandbox_resp(e),
    };
    if dst.starts_with(&src) {
        return (StatusCode::FORBIDDEN, "不能将目录移动到其自身内部").into_response();
    }
    if tokio::fs::symlink_metadata(&dst).await.is_ok() {
        return (StatusCode::CONFLICT, "目标名称已存在").into_response();
    }
    if let Err(e) = tokio::fs::rename(&src, &dst).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("重命名失败: {e}")).into_response();
    }
    state.messages.notify_files_changed(&body.to);
    (StatusCode::OK, "{\"ok\":true}").into_response()
}

async fn delete_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64 * 1024).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(body) = serde_json::from_slice::<PathBody>(&bytes) else {
        return (StatusCode::BAD_REQUEST, "请求格式错误").into_response();
    };
    let target = match state.sandbox.resolve_existing(&body.path) {
        Ok(p) => p,
        Err(e) => return sandbox_resp(e),
    };
    if target == state.sandbox.root() {
        return (StatusCode::FORBIDDEN, "不能删除根目录").into_response();
    }
    let meta = match tokio::fs::symlink_metadata(&target).await {
        Ok(m) => m,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let res = if meta.file_type().is_symlink() || !meta.is_dir() {
        tokio::fs::remove_file(&target).await
    } else {
        tokio::fs::remove_dir_all(&target).await
    };
    if let Err(e) = res {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("删除失败: {e}")).into_response();
    }
    state.messages.notify_files_changed(&body.path);
    (StatusCode::OK, "{\"ok\":true}").into_response()
}

// MARK: - Messages API + WebSocket

async fn list_messages_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let list: Vec<DropMessage> = state.messages.list().await;
    Json(list).into_response()
}

#[derive(Deserialize)]
struct PostMessageBody {
    sender: Option<String>,
    kind: Option<String>,
    content: String,
}

async fn post_message_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 512 * 1024).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(body) = serde_json::from_slice::<PostMessageBody>(&bytes) else {
        return (StatusCode::BAD_REQUEST, "请求格式错误").into_response();
    };
    let sender = body.sender.unwrap_or_else(|| "设备".into());
    let kind = body.kind.unwrap_or_else(|| "text".into());
    match state.messages.append(sender, kind, body.content).await {
        Ok(msg) => (StatusCode::CREATED, Json(msg)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn delete_message_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    req: Request,
) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    match state.messages.delete_one(&id).await {
        Ok(true) => (StatusCode::OK, "{\"ok\":true}").into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn clear_messages_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    match state.messages.clear().await {
        Ok(()) => (StatusCode::OK, "{\"ok\":true}").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    if let Err(resp) = require_auth(&state, client_ip, req.headers(), req.uri().query()).await {
        return resp;
    }
    ws.on_upgrade(move |socket| handle_ws_client(socket, state))
}

const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

async fn send_ws_text_with_timeout(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    text: String,
) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(Message::Text(text))).await,
        Ok(Ok(()))
    )
}

async fn handle_ws_client(socket: WebSocket, state: Arc<AppState>) {
    let (mut sink, mut stream) = socket.split();
    let mut rx = state.messages.events_tx.subscribe();

    let writer = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(txt) => {
                    if !send_ws_text_with_timeout(&mut sink, txt).await {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if !send_ws_text_with_timeout(
                        &mut sink,
                        "{\"type\":\"sync_required\"}".to_string(),
                    )
                    .await
                    {
                        break;
                    }
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    while let Some(Ok(msg)) = stream.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }
    writer.abort();
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/health", get(health_handler))
        .route("/api/local-info", get(local_info_handler))
        .route("/api/local-pin/refresh", post(local_pin_refresh_handler))
        .route("/api/local-focus", post(local_focus_handler))
        .route("/api/auth", post(auth_handler))
        .route("/api/info", get(info_handler))
        .route("/api/files", get(files_list_handler))
        .route("/api/upload", put(upload_handler))
        .route("/api/download", get(download_handler))
        .route("/api/mkdir", post(mkdir_handler))
        .route("/api/rename", post(rename_handler))
        .route("/api/delete", post(delete_handler))
        .route(
            "/api/messages",
            get(list_messages_handler).post(post_message_handler),
        )
        .route("/api/messages/clear", post(clear_messages_handler))
        .route("/api/messages/:id", delete(delete_message_handler))
        .route("/ws", get(ws_handler))
        .route("/dav", any(webdav::dav_dispatch))
        .route("/dav/", any(webdav::dav_dispatch))
        .route("/dav/*path", any(webdav::dav_dispatch))
        .with_state(state)
}

#[cfg(target_os = "windows")]
fn attach_parent_console_if_cli() {
    use windows_sys::Win32::System::Console::{AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE};

    let mut has_cli_flag = false;
    let mut is_mcp = false;
    for arg in std::env::args_os().skip(1) {
        let s = arg.to_string_lossy();
        if s == "--mcp" {
            is_mcp = true;
        }
        if matches!(
            s.as_ref(),
            "--fix-clash"
                | "--install-autostart"
                | "--uninstall-autostart"
                | "--version"
                | "-V"
                | "--help"
                | "-h"
                | "--open-only"
        ) {
            has_cli_flag = true;
        }
    }
    if has_cli_flag && !is_mcp {
        unsafe {
            if GetStdHandle(STD_OUTPUT_HANDLE).is_null() {
                AttachConsole(0xFFFF_FFFF);
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    attach_parent_console_if_cli();

    let args = Args::parse();

    if args.mcp {
        mcp::run_mcp_stdio();
        return;
    }

    if args.install_autostart {
        let share_dir = args.dir.unwrap_or_else(default_share_dir);
        if !args.dry_run && !share_dir.exists() {
            if let Err(e) = std::fs::create_dir_all(&share_dir) {
                eprintln!("[DropCraft ERROR] 无法创建共享目录 {}: {e}", share_dir.display());
                std::process::exit(1);
            }
        }
        match autostart::install_autostart(&share_dir, args.port, args.pin.as_deref(), args.dry_run) {
            Ok(res) => {
                println!("[DropCraft Autostart] {}", res.message);
                println!("[DropCraft Autostart] 目标: {}", res.target_path);
                if cfg!(target_os = "macos") {
                    println!("\n{}", res.system_daemon_hint);
                }
                return;
            }
            Err(err) => {
                eprintln!("[DropCraft Autostart ERROR] {err}");
                std::process::exit(1);
            }
        }
    }

    if args.uninstall_autostart {
        match autostart::uninstall_autostart(args.dry_run) {
            Ok(res) => {
                println!("[DropCraft Autostart] {}", res.message);
                return;
            }
            Err(err) => {
                eprintln!("[DropCraft Autostart ERROR] {err}");
                std::process::exit(1);
            }
        }
    }

    if args.fix_clash {
        match clash_fix::apply_clash_bypass(None, args.dry_run) {
            Ok(res) => {
                println!("[DropCraft ClashFix] {}", res.message);
                return;
            }
            Err(err) => {
                eprintln!("[DropCraft ClashFix ERROR] {err}");
                std::process::exit(1);
            }
        }
    }

    let bind_ip = match resolve_bind_ip(&args.bind, args.interface.as_deref()) {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("[DropCraft ERROR] {e}");
            std::process::exit(2);
        }
    };
    let probe_ip = if bind_ip.is_unspecified() {
        if bind_ip.is_ipv6() {
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
    } else {
        bind_ip
    };
    let local_url = format_host_url(probe_ip, args.port);

    if args.open_only {
        if let Some(existing) = probe_existing_dropcraft(probe_ip, args.port) {
            println!(
                "[DropCraft] 检测到已运行实例 (PID {} · {})，正在唤醒窗口: {}",
                existing.pid, existing.share_name, local_url
            );
            #[cfg(target_os = "windows")]
            if !post_local_focus(probe_ip, args.port) {
                let _ = open_in_browser(&local_url);
            }
            #[cfg(not(target_os = "windows"))]
            let _ = open_in_browser(&local_url);
            return;
        }
        eprintln!("[DropCraft] 端口 {} 上没有正在运行的 DropCraft 实例。", args.port);
        std::process::exit(1);
    }

    let should_open_browser = if args.no_open {
        false
    } else if args.open {
        true
    } else {
        // Default: open UI automatically when launched directly without --no-open
        true
    };

    if let Some(existing) = probe_existing_dropcraft(probe_ip, args.port) {
        println!(
            "[DropCraft] 已在运行中 (PID {} · 共享目录: {})。",
            existing.pid, existing.share_name
        );
        if should_open_browser {
            #[cfg(target_os = "windows")]
            if !post_local_focus(probe_ip, args.port) {
                let _ = open_in_browser(&local_url);
            }
            #[cfg(not(target_os = "windows"))]
            {
                println!("[DropCraft] 正在打开控制页: {local_url}");
                let _ = open_in_browser(&local_url);
            }
        }
        return;
    }

    let share_dir = args.dir.unwrap_or_else(default_share_dir);
    if !share_dir.exists() {
        if let Err(e) = std::fs::create_dir_all(&share_dir) {
            eprintln!("[DropCraft ERROR] 无法创建共享目录 {}: {e}", share_dir.display());
            std::process::exit(1);
        }
    }

    let sandbox = match SandboxRoot::new(&share_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[DropCraft ERROR] 共享目录初始化失败: {}", e.message());
            std::process::exit(1);
        }
    };

    let share_name = sandbox
        .root()
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("DropCraftShare")
        .to_string();

    let messages_path = match args.data_dir {
        Some(dir) => {
            if let Err(e) = std::fs::create_dir_all(&dir) {
                eprintln!("[DropCraft ERROR] 无法创建数据目录 {}: {e}", dir.display());
                std::process::exit(1);
            }
            dir.join("messages.json")
        }
        None => sandbox.root().join(INTERNAL_MESSAGES_FILE),
    };

    let pin = args
        .pin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(generate_pin);

    let host_name = local_hostname();
    let bind_addr = SocketAddr::new(bind_ip, args.port);

    #[cfg(target_os = "windows")]
    let (event_loop, gui_proxy) = win_gui::create_event_loop();
    #[cfg(target_os = "windows")]
    let focus_notifier: Option<Arc<dyn Fn() + Send + Sync>> = {
        let proxy = gui_proxy.clone();
        Some(Arc::new(move || {
            let _ = proxy.send_event(win_gui::GuiEvent::ShowWindow);
        }))
    };
    #[cfg(not(target_os = "windows"))]
    let focus_notifier: Option<Arc<dyn Fn() + Send + Sync>> = None;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("[DropCraft ERROR] 初始化异步运行时失败: {e}");
            std::process::exit(1);
        });

    let (state, server_handle) = rt.block_on(async {
        // Bind TCP port BEFORE printing ready banner!
        let listener = match tokio::net::TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                if let Some(owner) = describe_port_owner(args.port) {
                    eprintln!(
                        "[DropCraft ERROR] 端口 {} 已被 {} 占用 ({e})，可换用 --port 17911。",
                        args.port, owner
                    );
                } else {
                    eprintln!("[DropCraft ERROR] 绑定监听地址 {bind_addr} 失败: {e}");
                }
                std::process::exit(1);
            }
        };

        let state = Arc::new(AppState {
            sandbox,
            messages: MessageStore::load(messages_path),
            auth_guard: AuthGuard::new(),
            pin: RwLock::new(pin.clone()),
            port: args.port,
            host_name: host_name.clone(),
            share_name: share_name.clone(),
            focus_notifier,
        });

        let cleanup_root = state.sandbox.root().to_path_buf();
        tokio::spawn(async move {
            let _ = webdav::cleanup_stale_upload_temps(cleanup_root, Duration::from_secs(3600)).await;
        });

        let app = build_router(state.clone());
        let server_handle = tokio::spawn(async move {
            if let Err(e) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            {
                eprintln!("[DropCraft ERROR] 服务异常退出: {e}");
            }
        });

        for _ in 0..20 {
            if probe_existing_dropcraft(probe_ip, args.port).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        (state, server_handle)
    });

    let addrs = detect_addresses();
    let (one_click_url, webdav_url, _) = build_connection_urls(&addrs, args.port, &pin);

    println!("============================================================");
    println!("  [已就绪] DropCraft Agent v{} ({})", AGENT_VERSION, std::env::consts::OS);
    println!("  主机名称    : {}", host_name);
    println!("  沙盒共享目录: {}", state.sandbox.root().display());
    println!("  监听地址    : {}", bind_addr);
    println!("  6 位 PIN    : {}", pin);
    println!("  本机控制页  : {}", local_url);
    println!("  一键连接口令: {}", one_click_url);
    println!("  WebDAV 挂载 : {}", webdav_url);
    if addrs.lan.is_empty() {
        println!("  局域网直连  : (未检测到真实私网网卡)");
    } else {
        for c in &addrs.lan {
            println!("  局域网 [{}] : http://{}:{}/?pin={}", c.interface, c.ip, args.port, pin);
        }
    }
    for c in &addrs.tailscale {
        println!("  Tailscale [{}]: http://{}:{}/?pin={}", c.interface, c.ip, args.port, pin);
    }
    println!("============================================================");
    let _ = std::io::stdout().flush();

    #[cfg(target_os = "windows")]
    {
        let webview_url = match probe_ip {
            IpAddr::V4(v4) => format!("http://{v4}:{}/?pin={pin}", args.port),
            IpAddr::V6(v6) => format!("http://[{v6}]:{}/?pin={pin}", args.port),
        };
        std::thread::spawn(move || {
            let _ = rt.block_on(server_handle);
        });
        win_gui::run_event_loop(event_loop, gui_proxy, webview_url, args.no_open);
    }

    #[cfg(not(target_os = "windows"))]
    {
        if should_open_browser {
            let _ = open_in_browser(&local_url);
        }

        let _ = rt.block_on(server_handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use http_body_util::BodyExt;
    use tempfile::TempDir;
    use tower::ServiceExt;

    fn make_test_state(pin: &str) -> (TempDir, Arc<AppState>) {
        let dir = TempDir::new().unwrap();
        let sandbox = SandboxRoot::new(dir.path()).unwrap();
        let msg_path = dir.path().join(INTERNAL_MESSAGES_FILE);
        let state = Arc::new(AppState {
            sandbox,
            messages: MessageStore::load(msg_path),
            auth_guard: AuthGuard::new(),
            pin: RwLock::new(pin.to_string()),
            port: 17910,
            host_name: "TestHost".into(),
            share_name: "Share".into(),
            focus_notifier: None,
        });
        (dir, state)
    }

    fn basic_auth_header(pin: &str) -> String {
        format!("Basic {}", B64.encode(format!("dropcraft:{pin}")))
    }

    async fn read_body_string(resp: Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn test_virtual_nic_filtering() {
        let sample = vec![
            ("Meta".to_string(), Ipv4Addr::new(198, 18, 0, 1)),
            ("utun4".to_string(), Ipv4Addr::new(10, 99, 0, 1)),
            ("Tailscale".to_string(), Ipv4Addr::new(100, 79, 14, 34)),
            ("vEthernet (WSL)".to_string(), Ipv4Addr::new(172, 24, 16, 1)),
            ("VMware Network Adapter VMnet8".to_string(), Ipv4Addr::new(192, 168, 159, 1)),
            ("en0".to_string(), Ipv4Addr::new(192, 168, 1, 88)),
            ("Loopback".to_string(), Ipv4Addr::new(127, 0, 0, 1)),
        ];
        let detected = classify_interfaces(&sample);
        assert!(detected.has_tun_proxy);
        assert_eq!(detected.lan.len(), 1);
        assert_eq!(detected.lan[0].interface, "en0");
        assert_eq!(detected.lan[0].ip, Ipv4Addr::new(192, 168, 1, 88));
        assert_eq!(detected.tailscale.len(), 1);
        assert_eq!(detected.tailscale[0].ip, Ipv4Addr::new(100, 79, 14, 34));

        let (one_click, dav, _) = build_connection_urls(&detected, 17910, "654321");
        assert_eq!(one_click, "http://192.168.1.88:17910/?pin=654321&alt=100.79.14.34");
        assert_eq!(dav, "http://dropcraft:654321@192.168.1.88:17910/dav/");
    }

    #[test]
    fn test_sandbox_path_traversal_and_symlink_escape() {
        let outside = TempDir::new().unwrap();
        let secret_file = outside.path().join("secret.txt");
        std::fs::write(&secret_file, "top-secret").unwrap();

        let share = TempDir::new().unwrap();
        let jail = SandboxRoot::new(share.path()).unwrap();

        // Raw & encoded traversal rejected
        assert!(matches!(jail.resolve_existing("../secret.txt"), Err(SandboxError::Forbidden(_))));
        assert!(matches!(jail.resolve_existing("%2e%2e/secret.txt"), Err(SandboxError::Forbidden(_))));
        assert!(matches!(jail.resolve_existing("sub/../../secret.txt"), Err(SandboxError::Forbidden(_))));
        assert!(matches!(jail.resolve_target("..\\evil.txt"), Err(SandboxError::Forbidden(_))));
        assert!(matches!(jail.resolve_target(".dropcraft_messages.json"), Err(SandboxError::Forbidden(_))));

        // Symlink pointing outside sandbox must be blocked
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret_file, share.path().join("escape_link.txt")).unwrap();
            assert!(matches!(
                jail.resolve_existing("escape_link.txt"),
                Err(SandboxError::Forbidden(_))
            ));
            // Dangling symlink pointing outside must be blocked
            std::os::unix::fs::symlink("/nonexistent_outside_root/foo", share.path().join("dangling")).unwrap();
            assert!(matches!(
                jail.resolve_existing("dangling"),
                Err(SandboxError::Forbidden(_))
            ));
            // Valid internal symlink inside sandbox is permitted
            std::fs::write(share.path().join("real.txt"), "ok").unwrap();
            std::os::unix::fs::symlink(share.path().join("real.txt"), share.path().join("ok_link.txt")).unwrap();
            assert!(jail.resolve_existing("ok_link.txt").is_ok());
        }
    }

    #[tokio::test]
    async fn test_pin_auth_and_bruteforce_lockout() {
        let (_dir, state) = make_test_state("482910");
        let app = build_router(state);
        let attacker_ip = ConnectInfo(SocketAddr::from(([192, 168, 1, 50], 50001)));
        let legit_ip = ConnectInfo(SocketAddr::from(([192, 168, 1, 60], 50002)));

        // 1. Missing credentials -> 401 with WWW-Authenticate on /dav/ (does NOT count toward lockout)
        let mut r0_req = Request::builder()
            .method("PROPFIND")
            .uri("/dav/")
            .body(Body::empty())
            .unwrap();
        r0_req.extensions_mut().insert(attacker_ip);
        let r0 = app.clone().oneshot(r0_req).await.unwrap();
        assert_eq!(r0.status(), StatusCode::UNAUTHORIZED);
        assert!(r0.headers().contains_key(header::WWW_AUTHENTICATE));

        // 2. Five wrong PIN attempts from attacker IP trigger 429 lockout for that IP
        for i in 0..4 {
            let mut req = Request::builder()
                .method("GET")
                .uri("/api/files")
                .header("X-DropCraft-Pin", format!("00000{i}"))
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(attacker_ip);
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let mut r5_req = Request::builder()
            .method("GET")
            .uri("/api/files")
            .header("X-DropCraft-Pin", "999999")
            .body(Body::empty())
            .unwrap();
        r5_req.extensions_mut().insert(attacker_ip);
        let r5 = app.clone().oneshot(r5_req).await.unwrap();
        assert_eq!(r5.status(), StatusCode::TOO_MANY_REQUESTS);

        // Even correct PIN from attacker IP is locked during lockout window
        let mut r_locked_req = Request::builder()
            .method("GET")
            .uri("/api/files?pin=482910")
            .body(Body::empty())
            .unwrap();
        r_locked_req.extensions_mut().insert(attacker_ip);
        let r_locked = app.clone().oneshot(r_locked_req).await.unwrap();
        assert_eq!(r_locked.status(), StatusCode::TOO_MANY_REQUESTS);

        // 3. Different legitimate IP must NOT be locked out by attacker IP
        let mut r_legit_req = Request::builder()
            .method("GET")
            .uri("/api/files?pin=482910")
            .body(Body::empty())
            .unwrap();
        r_legit_req.extensions_mut().insert(legit_ip);
        let r_legit = app.clone().oneshot(r_legit_req).await.unwrap();
        assert_eq!(r_legit.status(), StatusCode::OK);

        // 4. POST /api/auth sets SameSite=Strict cookie
        let mut auth_req = Request::builder()
            .method(Method::POST)
            .uri("/api/auth")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"pin":"482910"}"#))
            .unwrap();
        auth_req.extensions_mut().insert(legit_ip);
        let auth_res = app.oneshot(auth_req).await.unwrap();
        assert_eq!(auth_res.status(), StatusCode::OK);
        let set_cookie = auth_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie.contains("SameSite=Strict"));
    }

    #[tokio::test]
    async fn test_webdav_full_lifecycle() {
        let (_dir, state) = make_test_state("123456");
        let app = build_router(state);
        let auth = basic_auth_header("123456");

        // OPTIONS
        let opt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/dav/")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(opt.status(), StatusCode::OK);
        assert_eq!(opt.headers().get("DAV").unwrap(), "1, 2");

        // MKCOL
        let mkcol = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("MKCOL")
                    .uri("/dav/docs")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mkcol.status(), StatusCode::CREATED);

        // PUT
        let put_req = Request::builder()
            .method(Method::PUT)
            .uri("/dav/docs/hello.txt")
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from("Hello DropCraft WebDAV!"))
            .unwrap();
        let put_res = app.clone().oneshot(put_req).await.unwrap();
        assert_eq!(put_res.status(), StatusCode::CREATED);

        // PROPFIND Depth: 1
        let propfind = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PROPFIND")
                    .uri("/dav/docs/")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Depth", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(propfind.status(), StatusCode::MULTI_STATUS);
        let xml = read_body_string(propfind).await;
        assert!(xml.contains("/dav/docs/hello.txt"));

        // GET + Range
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/dav/docs/hello.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        assert_eq!(read_body_string(get_res).await, "Hello DropCraft WebDAV!");

        let range_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/dav/docs/hello.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::RANGE, "bytes=0-4")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(range_res.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(read_body_string(range_res).await, "Hello");

        // MOVE
        let move_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("MOVE")
                    .uri("/dav/docs/hello.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Destination", "http://localhost:17910/dav/docs/renamed.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(move_res.status(), StatusCode::CREATED);

        // DELETE
        let del_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/dav/docs/renamed.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn test_messages_api_and_persistence() {
        let (dir, state) = make_test_state("778899");
        let app = build_router(state);

        // Unauthenticated blocked
        let unauth = app
            .clone()
            .oneshot(Request::builder().method("GET").uri("/api/messages").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Post message
        let post_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/messages")
                    .header("X-DropCraft-Pin", "778899")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"sender":"MacMini","kind":"code","content":"cargo test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_res.status(), StatusCode::CREATED);

        // List messages
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/messages?pin=778899")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let body = read_body_string(list_res).await;
        assert!(body.contains("MacMini"));
        assert!(body.contains("cargo test"));

        // Verify persisted to .dropcraft_messages.json and hidden from /api/files
        let reloaded = MessageStore::load(dir.path().join(INTERNAL_MESSAGES_FILE));
        assert_eq!(reloaded.list().await.len(), 1);

        let files_res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/files?pin=778899")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let files_body = read_body_string(files_res).await;
        assert!(!files_body.contains(INTERNAL_MESSAGES_FILE));
    }

    #[tokio::test]
    async fn test_local_focus_loopback_only() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = TempDir::new().unwrap();
        let sandbox = SandboxRoot::new(dir.path()).unwrap();
        let msg_path = dir.path().join(INTERNAL_MESSAGES_FILE);
        let called = Arc::new(AtomicBool::new(false));
        let called_clone = called.clone();
        let state = Arc::new(AppState {
            sandbox,
            messages: MessageStore::load(msg_path),
            auth_guard: AuthGuard::new(),
            pin: RwLock::new("123456".to_string()),
            port: 17910,
            host_name: "TestHost".into(),
            share_name: "Share".into(),
            focus_notifier: Some(Arc::new(move || {
                called_clone.store(true, Ordering::SeqCst);
            })),
        });
        let app = build_router(state);

        // Without ConnectInfo -> 403 Forbidden
        let no_ci = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/local-focus")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_ci.status(), StatusCode::FORBIDDEN);
        assert!(!called.load(Ordering::SeqCst));

        // Non-loopback ConnectInfo -> 403 Forbidden
        let mut req_remote = Request::builder()
            .method(Method::POST)
            .uri("/api/local-focus")
            .body(Body::empty())
            .unwrap();
        req_remote
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 168, 1, 50], 54321))));
        let remote_res = app.clone().oneshot(req_remote).await.unwrap();
        assert_eq!(remote_res.status(), StatusCode::FORBIDDEN);
        assert!(!called.load(Ordering::SeqCst));

        // Loopback ConnectInfo -> 200 OK and invokes notifier
        let mut req_local = Request::builder()
            .method(Method::POST)
            .uri("/api/local-focus")
            .body(Body::empty())
            .unwrap();
        req_local
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
        let local_res = app.oneshot(req_local).await.unwrap();
        assert_eq!(local_res.status(), StatusCode::OK);
        assert_eq!(read_body_string(local_res).await, "{\"ok\":true}");
        assert!(called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_webdav_move_overwrite_preserves_and_replaces_safely() {
        let (dir, state) = make_test_state("123456");
        let app = build_router(state);
        let auth = basic_auth_header("123456");

        // 1. Seed source & destination files
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/dav/src.txt")
                        .header(header::AUTHORIZATION, &auth)
                        .body(Body::from("new-data"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/dav/dst.txt")
                        .header(header::AUTHORIZATION, &auth)
                        .body(Body::from("old-data"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );

        // 2. Overwrite=F must preserve old-data with 412 Precondition Failed
        let no_overwrite = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("MOVE")
                    .uri("/dav/src.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Destination", "http://localhost:17910/dav/dst.txt")
                    .header("Overwrite", "F")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_overwrite.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(std::fs::read_to_string(dir.path().join("dst.txt")).unwrap(), "old-data");

        // 3. Overwrite=T replaces dst.txt safely and leaves zero .dropcraft_swap_ leftovers
        let overwrite_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("MOVE")
                    .uri("/dav/src.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Destination", "http://localhost:17910/dav/dst.txt")
                    .header("Overwrite", "T")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(overwrite_ok.status(), StatusCode::NO_CONTENT);
        assert_eq!(std::fs::read_to_string(dir.path().join("dst.txt")).unwrap(), "new-data");
        assert!(!dir.path().join("src.txt").exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".dropcraft_swap_"))
            .collect();
        assert!(leftovers.is_empty(), "swap backup should be cleaned up: {leftovers:?}");

        // 4. Rollback safety: moving a child onto its own parent fails rename after backing up parent,
        // and must restore the parent directory and child intact instead of losing old data!
        std::fs::create_dir_all(dir.path().join("folder")).unwrap();
        std::fs::write(dir.path().join("folder/keep.txt"), "precious-data").unwrap();
        let rollback_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("MOVE")
                    .uri("/dav/folder/keep.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Destination", "http://localhost:17910/dav/folder")
                    .header("Overwrite", "T")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rollback_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("folder/keep.txt")).unwrap(),
            "precious-data"
        );

        // 5. COPY overwrite replaces safely & failed COPY onto parent restores old folder intact
        std::fs::write(dir.path().join("copy_target.txt"), "old-copy").unwrap();
        let copy_overwrite = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("COPY")
                    .uri("/dav/dst.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Destination", "http://localhost:17910/dav/copy_target.txt")
                    .header("Overwrite", "T")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(copy_overwrite.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("copy_target.txt")).unwrap(),
            "new-data"
        );

        let copy_rollback = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("COPY")
                    .uri("/dav/folder/keep.txt")
                    .header(header::AUTHORIZATION, &auth)
                    .header("Destination", "http://localhost:17910/dav/folder")
                    .header("Overwrite", "T")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(copy_rollback.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("folder/keep.txt")).unwrap(),
            "precious-data"
        );
        // .dropcraft_swap_* must also remain hidden from sandbox access
        let hidden_check = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/dav/.dropcraft_swap_test.bak")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hidden_check.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_webdav_upload_temp_guard_and_stale_cleanup() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("aborted.bin");

        // Create a body stream that stalls forever after yielding one chunk, then drop the future.
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
        tx.send(Ok(axum::body::Bytes::from_static(b"partial")))
            .await
            .unwrap();
        let stalled_stream = tokio_stream_from_rx(rx);
        let body = Body::from_stream(stalled_stream);

        let fut = webdav::stream_body_to_file(body, &target);
        assert!(tokio::time::timeout(Duration::from_millis(60), fut).await.is_err());

        // TempFileGuard Drop must have deleted .dropcraft_upload_*.tmp
        let leftover_uploads: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".dropcraft_upload_"))
            .collect();
        assert!(leftover_uploads.is_empty(), "aborted upload temp remained: {leftover_uploads:?}");

        // Test stale cleanup removes old .dropcraft_upload_*.tmp but keeps recent ones
        let old_tmp = dir.path().join(".dropcraft_upload_stale.tmp");
        let fresh_tmp = dir.path().join(".dropcraft_upload_fresh.tmp");
        std::fs::write(&old_tmp, b"old").unwrap();
        std::fs::write(&fresh_tmp, b"fresh").unwrap();
        std::thread::sleep(Duration::from_millis(80));
        // Touch fresh_tmp so it's newer than 40ms
        std::fs::write(&fresh_tmp, b"fresh2").unwrap();

        let cleaned = webdav::cleanup_stale_upload_temps(
            dir.path().to_path_buf(),
            Duration::from_millis(40),
        )
        .await;
        assert_eq!(cleaned, 1);
        assert!(!old_tmp.exists());
        assert!(fresh_tmp.exists());
    }

    fn tokio_stream_from_rx(
        mut rx: tokio::sync::mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    ) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, std::io::Error>> {
        futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
    }

    #[tokio::test]
    async fn test_local_endpoints_origin_csrf_protection() {
        let (_dir, state) = make_test_state("123456");
        let app = build_router(state);

        for (method, uri) in [
            (Method::GET, "/api/local-info"),
            (Method::POST, "/api/local-pin/refresh"),
            (Method::POST, "/api/local-focus"),
        ] {
            for bad_origin in [
                "https://evil.example",
                "http://127.0.0.1:8080",
                "http://localhost:3000",
                "http://127.0.0.1",
            ] {
                let mut bad_req = Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .header(header::ORIGIN, bad_origin)
                    .body(Body::empty())
                    .unwrap();
                bad_req
                    .extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
                let bad_res = app.clone().oneshot(bad_req).await.unwrap();
                assert_eq!(
                    bad_res.status(),
                    StatusCode::FORBIDDEN,
                    "origin {bad_origin} should fail on {uri}"
                );
            }

            let mut good_req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::ORIGIN, "http://127.0.0.1:17910")
                .body(Body::empty())
                .unwrap();
            good_req
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
            let good_res = app.clone().oneshot(good_req).await.unwrap();
            assert_eq!(good_res.status(), StatusCode::OK, "same-origin should pass on {uri}");
        }
    }

    #[tokio::test]
    async fn test_download_sanitizes_control_chars_without_panic() {
        assert_eq!(
            sanitize_content_disposition_filename("evil\r\n\0\"\\name.txt"),
            "evil__name.txt"
        );
        assert_eq!(
            sanitize_content_disposition_filename("\r\n\x07"),
            "download.bin"
        );

        let (dir, state) = make_test_state("123456");
        let app = build_router(state);

        // Filename containing quote inside sandbox (sandbox already blocks '\\' and control chars)
        let tricky_name = "report\"2027.txt";
        std::fs::write(dir.path().join(tricky_name), b"hello-safe").unwrap();

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/download?path=report%222027.txt&pin=123456")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cd = res
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(cd, "attachment; filename=\"report_2027.txt\"");
        assert_eq!(read_body_string(res).await, "hello-safe");
    }
}
