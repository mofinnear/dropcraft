use crate::{
    autostart::{autostart_status, install_autostart},
    clash_fix::{apply_clash_bypass, diagnose_clash},
    default_share_dir, detect_addresses, probe_existing_dropcraft,
    sandbox::SandboxRoot,
    AGENT_VERSION,
};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    time::Duration,
};

const DEFAULT_PORT: u16 = 17910;

pub fn run_mcp_stdio() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = stdin.lock();
    let writer = stdout.lock();
    run_mcp_io(reader, writer);
}

pub fn run_mcp_io<R: BufRead, W: Write>(reader: R, mut writer: W) {
    for line_res in reader.lines() {
        let Ok(line) = line_res else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_line(trimmed) {
            let _ = writeln!(writer, "{resp}");
            let _ = writer.flush();
        }
    }
}

pub fn handle_mcp_line(line: &str) -> Option<String> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {e}")
                    }
                })
                .to_string(),
            );
        }
    };

    let id_opt = req.get("id").filter(|v| !v.is_null()).cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if method == "notifications/initialized" || (method.starts_with("notifications/") && id_opt.is_none()) {
        return None;
    }

    let id = id_opt?;

    let reply = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "dropcraft-agent",
                    "version": AGENT_VERSION
                },
                "instructions": "DropCraft 无人值守文件共享与即时留言板开箱编排流程（尽量零打扰用户）：\n1) 部署或排查时，先调用 dropcraft_diagnose_environment 检测共享目录、LAN/Tailscale IP、Meta/Clash TUN 代理、梯子配置、开机自启状态及 17910 端口状态。\n2) 若尚未完成初始化或需无人值守部署，调用 dropcraft_setup_unattended 一键配齐共享目录、开机自启（Windows ONSTART+SYSTEM / macOS LaunchAgent / Linux systemd）与梯子直连规则（可用 dry_run=true 先预演）。\n3) 需要对外连接时，调用 dropcraft_get_share_token 查询运行中的 DropCraft 实例，直接获取一键连接口令与 WebDAV 挂载地址。"
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": mcp_tools_schema()
            }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match execute_tool(name, &args) {
                Ok((result_json, is_error)) => {
                    let text = serde_json::to_string_pretty(&result_json)
                        .unwrap_or_else(|_| result_json.to_string());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": text
                                }
                            ],
                            "isError": is_error
                        }
                    })
                }
                Err((code, message)) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": code,
                        "message": message
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        }),
    };

    Some(reply.to_string())
}

fn mcp_tools_schema() -> Value {
    json!([
        {
            "name": "dropcraft_diagnose_environment",
            "description": "检测共享目录、LAN/Tailscale IP、Meta/Clash TUN 状态、多梯子配置（Clash Verge Rev / Mihomo Party / FlClash / Clash Nyanpasu）、开机自启状态、17910 端口状态及通用直连 CIDR 清单。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "port": {
                        "type": "integer",
                        "description": "DropCraft 监听端口（默认 17910）"
                    },
                    "share_dir": {
                        "type": "string",
                        "description": "待检测的共享目录路径（默认 ~/DropCraftShare）"
                    }
                },
                "required": []
            }
        },
        {
            "name": "dropcraft_setup_unattended",
            "description": "一键完成 DropCraft 无人值守部署：准备沙盒共享目录、配置跨平台开机自启，并安全备份合并 Clash Verge Rev 直连分流规则。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "share_dir": {
                        "type": "string",
                        "description": "共享目录绝对路径（默认 ~/DropCraftShare）"
                    },
                    "port": {
                        "type": "integer",
                        "description": "监听端口（默认 17910）"
                    },
                    "pin": {
                        "type": "string",
                        "description": "可选固定访问码（建议为开机自启指定固定 6 位以上 PIN，留空则每次随机生成）"
                    },
                    "enable_autostart": {
                        "type": "boolean",
                        "description": "是否注册开机自启（默认 true）"
                    },
                    "fix_proxy": {
                        "type": "boolean",
                        "description": "是否自动写入 Clash 直连放行规则（默认 true）"
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "仅预演检查，不实际写入磁盘或注册系统服务（默认 false）"
                    }
                },
                "required": []
            }
        },
        {
            "name": "dropcraft_get_share_token",
            "description": "查询本机运行中的 DropCraft 实例（默认端口 17910），返回包含 PIN 与自动选路 IP 的一键连接口令与 WebDAV 挂载地址。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "port": {
                        "type": "integer",
                        "description": "本机 DropCraft 实例监听端口（默认 17910）"
                    }
                },
                "required": []
            }
        }
    ])
}

fn parse_port(args: &Value) -> Result<u16, (i64, String)> {
    match args.get("port") {
        None | Some(Value::Null) => Ok(DEFAULT_PORT),
        Some(v) => {
            if let Some(p) = v.as_u64() {
                if let Ok(port) = u16::try_from(p) {
                    if port > 0 {
                        return Ok(port);
                    }
                }
            }
            Err((
                -32602,
                format!("Invalid params: port 必须是 1..=65535 之间的整数，收到: {v}"),
            ))
        }
    }
}

fn execute_tool(name: &str, args: &Value) -> Result<(Value, bool), (i64, String)> {
    match name {
        "dropcraft_diagnose_environment" => {
            let port = parse_port(args)?;
            let share_dir = args
                .get("share_dir")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(default_share_dir);

            let addrs = detect_addresses();
            let clash = diagnose_clash();
            let autostart = autostart_status();
            let running = probe_existing_dropcraft(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let port_in_use = running.is_some()
                || TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).is_err();

            let lan: Vec<Value> = addrs
                .lan
                .iter()
                .map(|c| json!({ "interface": c.interface, "ip": c.ip.to_string(), "url": format!("http://{}:{}/", c.ip, port) }))
                .collect();
            let tailscale: Vec<Value> = addrs
                .tailscale
                .iter()
                .map(|c| json!({ "interface": c.interface, "ip": c.ip.to_string(), "url": format!("http://{}:{}/", c.ip, port) }))
                .collect();

            Ok((
                json!({
                    "os": std::env::consts::OS,
                    "port": port,
                    "portInUse": port_in_use,
                    "dropcraftRunning": running.is_some(),
                    "runningInstance": running,
                    "shareDir": {
                        "path": share_dir.to_string_lossy(),
                        "exists": share_dir.exists(),
                        "isDir": share_dir.is_dir(),
                    },
                    "hasTunProxy": addrs.has_tun_proxy,
                    "lanAddresses": lan,
                    "tailscaleAddresses": tailscale,
                    "detected_proxy": clash.detected_proxy,
                    "clashVerge": clash,
                    "autostart": autostart,
                    "universal_direct_cidrs": ["100.64.0.0/10", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
                    "process_names": ["DropCraft", "dropcraft-agent", "dropcraft-agent.exe", "DeskCraft", "deskcraft-agent.exe"],
                }),
                false,
            ))
        }
        "dropcraft_setup_unattended" => {
            let port = parse_port(args)?;
            let share_dir = args
                .get("share_dir")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(default_share_dir);
            let pin = args
                .get("pin")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let enable_autostart = args
                .get("enable_autostart")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let fix_proxy = args
                .get("fix_proxy")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let dry_run = args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let mut resolved_share = share_dir.clone();
            let mut share_created = false;
            if !dry_run {
                if !share_dir.exists() {
                    if let Err(e) = std::fs::create_dir_all(&share_dir) {
                        return Ok((
                            json!({
                                "ok": false,
                                "error": format!("创建共享目录 {} 失败: {e}", share_dir.display())
                            }),
                            true,
                        ));
                    }
                    share_created = true;
                }
                match SandboxRoot::new(&share_dir) {
                    Ok(sb) => resolved_share = sb.root().to_path_buf(),
                    Err(e) => {
                        return Ok((
                            json!({
                                "ok": false,
                                "error": format!("初始化沙盒共享目录失败: {}", e.message())
                            }),
                            true,
                        ));
                    }
                }
            }

            let autostart_res = if enable_autostart {
                match install_autostart(&resolved_share, port, pin.as_deref(), dry_run) {
                    Ok(r) => json!(r),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            } else {
                json!({ "ok": true, "status": "skipped", "message": "enable_autostart=false，已跳过开机自启配置" })
            };

            let clash_res = if fix_proxy {
                match apply_clash_bypass(None, dry_run) {
                    Ok(r) => json!(r),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            } else {
                json!({ "ok": true, "status": "skipped", "message": "fix_proxy=false，已跳过梯子直连规则" })
            };

            let autostart_ok = autostart_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let clash_ok = clash_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let all_ok = autostart_ok && clash_ok;

            let launch_cmd = if let Some(ref p) = pin {
                format!(
                    "dropcraft-agent --dir \"{}\" --port {} --pin \"{}\" --no-open",
                    resolved_share.display(),
                    port,
                    p
                )
            } else {
                format!(
                    "dropcraft-agent --dir \"{}\" --port {} --no-open",
                    resolved_share.display(),
                    port
                )
            };

            Ok((
                json!({
                    "ok": all_ok,
                    "dryRun": dry_run,
                    "shareDir": {
                        "path": resolved_share.to_string_lossy(),
                        "created": share_created,
                        "exists": resolved_share.exists(),
                    },
                    "port": port,
                    "pinConfigured": pin.is_some(),
                    "autostart": autostart_res,
                    "clashFix": clash_res,
                    "launchCommand": launch_cmd,
                    "nextStep": if dry_run {
                        "确认无误后以 dry_run=false 执行 dropcraft_setup_unattended。"
                    } else {
                        "如当前服务尚未在运行，可用 launchCommand 后台启动，随后调用 dropcraft_get_share_token 获取连接口令。"
                    }
                }),
                !all_ok,
            ))
        }
        "dropcraft_get_share_token" => {
            let port = parse_port(args)?;
            match fetch_local_info(port) {
                Ok(info) => {
                    let pin = info.get("pin").and_then(|v| v.as_str()).unwrap_or("");
                    let host_name = info.get("hostName").and_then(|v| v.as_str()).unwrap_or("");
                    let share_name = info.get("shareName").and_then(|v| v.as_str()).unwrap_or("");
                    let share_path_hint = info.get("sharePathHint").and_then(|v| v.as_str()).unwrap_or("");
                    let one_click_url = info.get("oneClickUrl").and_then(|v| v.as_str()).unwrap_or("");
                    let webdav_url = info.get("webdavUrl").and_then(|v| v.as_str()).unwrap_or("");
                    let webdav_url_no_creds = info.get("webdavUrlNoCreds").and_then(|v| v.as_str()).unwrap_or("");

                    Ok((
                        json!({
                            "ok": true,
                            "hostName": host_name,
                            "shareName": share_name,
                            "sharePathHint": share_path_hint,
                            "port": port,
                            "pin": pin,
                            "oneClickUrl": one_click_url,
                            "smartToken": one_click_url,
                            "webdavUrl": webdav_url,
                            "webdavUrlNoCreds": webdav_url_no_creds,
                            "lanAddresses": info.get("lanAddresses").cloned().unwrap_or_else(|| json!([])),
                            "tailscaleAddresses": info.get("tailscaleAddresses").cloned().unwrap_or_else(|| json!([])),
                        }),
                        false,
                    ))
                }
                Err(err) => Ok((
                    json!({
                        "ok": false,
                        "error": err,
                        "hint": format!("请先启动 DropCraft 服务（端口 {port}），例如 `dropcraft-agent --port {port} --no-open`，或检查端口号是否正确。")
                    }),
                    true,
                )),
            }
        }
        other => Ok((json!({ "error": format!("Unknown tool: {other}") }), true)),
    }
}

fn fetch_local_info(port: u16) -> Result<Value, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("无法连接 127.0.0.1:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let req = format!(
        "GET /api/local-info HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送请求失败: {e}"))?;
    let mut raw = Vec::with_capacity(4096);
    let _ = stream.take(256 * 1024).read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (hdr, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "无效 HTTP 响应".to_string())?;
    if !hdr.starts_with("HTTP/1.1 200") && !hdr.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "DropCraft 返回非 200 状态: {}",
            hdr.lines().next().unwrap_or("")
        ));
    }
    serde_json::from_str::<Value>(body.trim()).map_err(|e| format!("解析 JSON 失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dropcraft_mcp_initialize_and_tools_list() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
        );
        let mut out = Vec::new();
        run_mcp_io(input.as_bytes(), &mut out);
        let output = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2, "notification must not produce a response");

        let init_resp: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(init_resp["jsonrpc"], "2.0");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "dropcraft-agent");
        assert_eq!(init_resp["result"]["serverInfo"]["version"], AGENT_VERSION);
        assert!(init_resp["result"]["capabilities"]["tools"].is_object());
        let instructions = init_resp["result"]["instructions"]
            .as_str()
            .expect("instructions must be present in initialize result");
        assert!(instructions.contains("dropcraft_diagnose_environment"));
        assert!(instructions.contains("dropcraft_setup_unattended"));

        let tools_resp: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(tools_resp["jsonrpc"], "2.0");
        assert_eq!(tools_resp["id"], 2);
        let tools = tools_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"dropcraft_diagnose_environment"));
        assert!(names.contains(&"dropcraft_setup_unattended"));
        assert!(names.contains(&"dropcraft_get_share_token"));
    }

    #[test]
    fn test_dropcraft_mcp_invalid_port_returns_jsonrpc_error() {
        for bad_port in ["0", "70000", "-1", "\"17910\"", "true"] {
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"dropcraft_diagnose_environment","arguments":{{"port":{bad_port}}}}}}}"#
            );
            let resp_str = handle_mcp_line(&line).unwrap();
            let resp: Value = serde_json::from_str(&resp_str).unwrap();
            assert_eq!(resp["id"], 9);
            assert_eq!(resp["error"]["code"], -32602, "expected -32602 for port={bad_port}, got {resp}");
            assert!(resp.get("result").is_none());
        }
    }
}
