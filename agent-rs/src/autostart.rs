#![allow(dead_code)]

use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub const MACOS_AGENT_LABEL: &str = "io.github.mofinnear.dropcraft-agent";
pub const WINDOWS_TASK_NAME: &str = "DropCraftAgent";
pub const LINUX_UNIT_NAME: &str = "dropcraft-agent.service";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutostartStatus {
    pub os: String,
    pub installed: bool,
    pub method: String,
    pub target_path: String,
    pub details: String,
    pub system_daemon_hint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutostartApplyResult {
    pub ok: bool,
    pub status: String,
    pub dry_run: bool,
    pub os: String,
    pub method: String,
    pub target_path: String,
    pub command_preview: String,
    pub config_preview: Option<String>,
    pub system_daemon_hint: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct WindowsTaskPlan {
    pub task_name: String,
    pub task_run: String,
    pub primary_xml: String,
    pub fallback_xml: String,
    pub primary_args: Vec<String>,
    pub fallback_args: Vec<String>,
}

pub fn system_daemon_hint() -> String {
    let plist_name = format!("{MACOS_AGENT_LABEL}.plist");
    format!(
        "若需 macOS 在开机未登录桌面时即可访问共享盘，可将用户级 plist 安装为系统级 LaunchDaemon：\n\
         1) 复制 ~/Library/LaunchAgents/{plist_name} 到 /Library/LaunchDaemons/{plist_name}\n\
         2) 在其中加入 <key>UserName</key><string>$USER</string>（避免以 root 身份创建共享文件）\n\
         3) 执行: sudo chown root:wheel /Library/LaunchDaemons/{plist_name} && sudo chmod 644 /Library/LaunchDaemons/{plist_name} && sudo launchctl bootstrap system /Library/LaunchDaemons/{plist_name}"
    )
}

fn current_exe_or_default() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("dropcraft-agent"))
}

fn build_agent_args(share_dir: &Path, port: u16, pin: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--dir".to_string(),
        share_dir.to_string_lossy().into_owned(),
        "--port".to_string(),
        port.to_string(),
        "--no-open".to_string(),
    ];
    if let Some(p) = pin.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--pin".to_string());
        args.push(p.to_string());
    }
    args
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_macos_plist(exe: &Path, share_dir: &Path, port: u16, pin: Option<&str>) -> String {
    let mut prog_args = vec![exe.to_string_lossy().into_owned()];
    prog_args.extend(build_agent_args(share_dir, port, pin));

    let mut arg_lines = String::new();
    for item in &prog_args {
        arg_lines.push_str(&format!("    <string>{}</string>\n", xml_escape(item)));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{arg_lines}  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>Crashed</key>
    <true/>
  </dict>
</dict>
</plist>
"#,
        label = MACOS_AGENT_LABEL
    )
}

fn systemd_quote(arg: &str) -> String {
    if !arg.is_empty()
        && !arg.contains(char::is_whitespace)
        && !arg.contains('"')
        && !arg.contains('\\')
        && !arg.contains('\'')
    {
        return arg.to_string();
    }
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

pub fn render_linux_systemd_unit(
    exe: &Path,
    share_dir: &Path,
    port: u16,
    pin: Option<&str>,
) -> String {
    let mut parts = vec![systemd_quote(&exe.to_string_lossy())];
    for arg in build_agent_args(share_dir, port, pin) {
        parts.push(systemd_quote(&arg));
    }
    let exec_start = parts.join(" ");

    format!(
        r#"[Unit]
Description=DropCraft Single-Directory WebDAV & Message Share Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
"#
    )
}

fn win_quote(s: &str) -> String {
    if !s.is_empty() && !s.contains(char::is_whitespace) && !s.contains('"') {
        return s.to_string();
    }
    let escaped = s.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

pub fn build_windows_task_xml(
    exe: &Path,
    share_dir: &Path,
    port: u16,
    pin: Option<&str>,
    on_start_system: bool,
) -> String {
    let trigger = if on_start_system {
        "    <BootTrigger>\n      <Enabled>true</Enabled>\n    </BootTrigger>"
    } else {
        "    <LogonTrigger>\n      <Enabled>true</Enabled>\n    </LogonTrigger>"
    };
    let principal = if on_start_system {
        "    <Principal id=\"Author\">\n      <UserId>S-1-5-18</UserId>\n      <RunLevel>HighestAvailable</RunLevel>\n    </Principal>"
    } else {
        "    <Principal id=\"Author\">\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>"
    };
    let args_str = build_agent_args(share_dir, port, pin)
        .into_iter()
        .map(|a| win_quote(&a))
        .collect::<Vec<_>>()
        .join(" ");
    let cmd_escaped = xml_escape(&exe.to_string_lossy());
    let args_escaped = xml_escape(&args_str);

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
{trigger}
  </Triggers>
  <Principals>
{principal}
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd_escaped}</Command>
      <Arguments>{args_escaped}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

pub fn build_windows_task_plan(
    exe: &Path,
    share_dir: &Path,
    port: u16,
    pin: Option<&str>,
) -> WindowsTaskPlan {
    let mut cmd_parts = vec![win_quote(&exe.to_string_lossy())];
    for arg in build_agent_args(share_dir, port, pin) {
        cmd_parts.push(win_quote(&arg));
    }
    let task_run = cmd_parts.join(" ");
    let primary_xml = build_windows_task_xml(exe, share_dir, port, pin, true);
    let fallback_xml = build_windows_task_xml(exe, share_dir, port, pin, false);
    let xml_placeholder = "<DropCraftTask.xml>".to_string();

    let primary_args = vec![
        "/Create".into(),
        "/TN".into(),
        WINDOWS_TASK_NAME.into(),
        "/XML".into(),
        xml_placeholder.clone(),
        "/F".into(),
    ];
    let fallback_args = vec![
        "/Create".into(),
        "/TN".into(),
        WINDOWS_TASK_NAME.into(),
        "/XML".into(),
        xml_placeholder,
        "/F".into(),
    ];

    WindowsTaskPlan {
        task_name: WINDOWS_TASK_NAME.to_string(),
        task_run,
        primary_xml,
        fallback_xml,
        primary_args,
        fallback_args,
    }
}

pub fn macos_launch_agent_path_in(home: &Path) -> PathBuf {
    home.join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_AGENT_LABEL}.plist"))
}

pub fn linux_systemd_unit_path_in(config_home: &Path) -> PathBuf {
    config_home
        .join("systemd")
        .join("user")
        .join(LINUX_UNIT_NAME)
}

fn default_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_linux_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg));
        }
    }
    default_home_dir().map(|h| h.join(".config"))
}

#[cfg(target_os = "macos")]
fn current_uid() -> String {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "501".to_string())
}

pub fn autostart_status() -> AutostartStatus {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = default_home_dir() {
            return autostart_status_macos_at(&macos_launch_agent_path_in(&home));
        }
        return AutostartStatus {
            os: std::env::consts::OS.into(),
            installed: false,
            method: "launchd_agent".into(),
            target_path: String::new(),
            details: "无法定位 HOME 目录".into(),
            system_daemon_hint: system_daemon_hint(),
        };
    }

    #[cfg(target_os = "windows")]
    {
        let out = Command::new("schtasks")
            .args(["/Query", "/TN", WINDOWS_TASK_NAME])
            .output();
        let installed = out.as_ref().map(|o| o.status.success()).unwrap_or(false);
        let details = if installed {
            format!("已注册 Windows 计划任务 {WINDOWS_TASK_NAME}")
        } else {
            format!("未注册 Windows 计划任务 {WINDOWS_TASK_NAME}")
        };
        return AutostartStatus {
            os: std::env::consts::OS.into(),
            installed,
            method: "schtasks".into(),
            target_path: WINDOWS_TASK_NAME.into(),
            details,
            system_daemon_hint: system_daemon_hint(),
        };
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(cfg) = default_linux_config_dir() {
            return autostart_status_linux_at(&linux_systemd_unit_path_in(&cfg));
        }
        AutostartStatus {
            os: std::env::consts::OS.into(),
            installed: false,
            method: "systemd_user".into(),
            target_path: String::new(),
            details: "无法定位 ~/.config 目录".into(),
            system_daemon_hint: system_daemon_hint(),
        }
    }
}

pub fn autostart_status_macos_at(plist_path: &Path) -> AutostartStatus {
    let installed = plist_path.is_file();
    let details = if installed {
        format!("已安装用户级 LaunchAgent: {}", plist_path.display())
    } else {
        format!("未安装用户级 LaunchAgent: {}", plist_path.display())
    };
    AutostartStatus {
        os: "macos".into(),
        installed,
        method: "launchd_agent".into(),
        target_path: plist_path.to_string_lossy().into_owned(),
        details,
        system_daemon_hint: system_daemon_hint(),
    }
}

pub fn autostart_status_linux_at(unit_path: &Path) -> AutostartStatus {
    let installed = unit_path.is_file();
    let details = if installed {
        format!("已安装 systemd user unit: {}", unit_path.display())
    } else {
        format!("未安装 systemd user unit: {}", unit_path.display())
    };
    AutostartStatus {
        os: "linux".into(),
        installed,
        method: "systemd_user".into(),
        target_path: unit_path.to_string_lossy().into_owned(),
        details,
        system_daemon_hint: system_daemon_hint(),
    }
}

pub fn install_autostart(
    share_dir: &Path,
    port: u16,
    pin: Option<&str>,
    dry_run: bool,
) -> Result<AutostartApplyResult, String> {
    let exe = current_exe_or_default();

    #[cfg(target_os = "macos")]
    {
        let home = default_home_dir()
            .ok_or_else(|| "无法定位 HOME 目录，不能写入 LaunchAgents".to_string())?;
        let plist_path = macos_launch_agent_path_in(&home);
        return install_macos_plist_at(&exe, &plist_path, share_dir, port, pin, dry_run, true);
    }

    #[cfg(target_os = "windows")]
    {
        let plan = build_windows_task_plan(&exe, share_dir, port, pin);
        let cmd_preview = format!("schtasks {}", plan.primary_args.join(" "));
        if dry_run {
            return Ok(AutostartApplyResult {
                ok: true,
                status: "dry_run".into(),
                dry_run: true,
                os: "windows".into(),
                method: "schtasks_xml".into(),
                target_path: plan.task_name,
                command_preview: cmd_preview,
                config_preview: Some(plan.primary_xml),
                system_daemon_hint: system_daemon_hint(),
                message: "[Dry-Run] 将通过 /XML 注册 Windows 计划任务 DropCraftAgent（优先开机自启 ONSTART+SYSTEM，无权限时回退当前用户 ONLOGON）".into(),
            });
        }

        let tmp_xml = std::env::temp_dir().join(format!("dropcraft_task_{}.xml", std::process::id()));
        let tmp_str = tmp_xml.to_string_lossy().into_owned();
        fs::write(&tmp_xml, plan.primary_xml.as_bytes())
            .map_err(|e| format!("写入临时任务 XML 失败: {e}"))?;

        let primary_out = Command::new("schtasks")
            .args(["/Create", "/TN", &plan.task_name, "/XML", &tmp_str, "/F"])
            .output();

        if let Ok(ref out) = primary_out {
            if out.status.success() {
                let _ = fs::remove_file(&tmp_xml);
                return Ok(AutostartApplyResult {
                    ok: true,
                    status: "applied".into(),
                    dry_run: false,
                    os: "windows".into(),
                    method: "schtasks_onstart_system".into(),
                    target_path: plan.task_name,
                    command_preview: cmd_preview,
                    config_preview: Some(plan.primary_xml),
                    system_daemon_hint: system_daemon_hint(),
                    message: "已注册 Windows 开机自启任务 DropCraftAgent（XML 方式：ONSTART + SYSTEM，开机未登录即可访问共享盘）".into(),
                });
            }
        }

        fs::write(&tmp_xml, plan.fallback_xml.as_bytes())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_xml);
                format!("写入回退任务 XML 失败: {e}")
            })?;

        let fallback_out = Command::new("schtasks")
            .args(["/Create", "/TN", &plan.task_name, "/XML", &tmp_str, "/F"])
            .output();
        let _ = fs::remove_file(&tmp_xml);

        let fallback_out = fallback_out.map_err(|e| format!("执行 schtasks ONLOGON 回退失败: {e}"))?;
        if fallback_out.status.success() {
            let fallback_preview = format!("schtasks {}", plan.fallback_args.join(" "));
            return Ok(AutostartApplyResult {
                ok: true,
                status: "applied".into(),
                dry_run: false,
                os: "windows".into(),
                method: "schtasks_onlogon".into(),
                target_path: plan.task_name,
                command_preview: fallback_preview,
                config_preview: Some(plan.fallback_xml),
                system_daemon_hint: system_daemon_hint(),
                message: "当前非管理员权限，已回退注册为当前用户登录后自动启动（XML 方式：ONLOGON）".into(),
            });
        }

        let err1 = primary_out
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
            .unwrap_or_else(|e| e.to_string());
        let err2 = String::from_utf8_lossy(&fallback_out.stderr);
        return Err(format!("注册 Windows 计划任务失败: ONSTART({err1}) / ONLOGON({err2})"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let cfg = default_linux_config_dir()
            .ok_or_else(|| "无法定位 ~/.config 目录，不能写入 systemd user unit".to_string())?;
        let unit_path = linux_systemd_unit_path_in(&cfg);
        return install_linux_unit_at(&exe, &unit_path, share_dir, port, pin, dry_run, true);
    }
}

pub fn install_macos_plist_at(
    exe: &Path,
    plist_path: &Path,
    share_dir: &Path,
    port: u16,
    pin: Option<&str>,
    dry_run: bool,
    run_launchctl: bool,
) -> Result<AutostartApplyResult, String> {
    let plist_body = render_macos_plist(exe, share_dir, port, pin);
    let target_str = plist_path.to_string_lossy().into_owned();
    let cmd_preview = format!("launchctl bootstrap gui/<uid> {target_str}");

    if dry_run {
        return Ok(AutostartApplyResult {
            ok: true,
            status: "dry_run".into(),
            dry_run: true,
            os: "macos".into(),
            method: "launchd_agent".into(),
            target_path: target_str,
            command_preview: cmd_preview,
            config_preview: Some(plist_body),
            system_daemon_hint: system_daemon_hint(),
            message: format!("[Dry-Run] 将生成用户级 LaunchAgent plist: {}", plist_path.display()),
        });
    }

    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }
    fs::write(plist_path, plist_body.as_bytes())
        .map_err(|e| format!("写入 {} 失败: {e}", plist_path.display()))?;

    let mut launchctl_note = String::new();
    if run_launchctl {
        #[cfg(target_os = "macos")]
        {
            let domain = format!("gui/{}", current_uid());
            let _ = Command::new("launchctl")
                .args(["bootout", &domain, &target_str])
                .output();
            let boot = Command::new("launchctl")
                .args(["bootstrap", &domain, &target_str])
                .output();
            match boot {
                Ok(out) if out.status.success() => {
                    launchctl_note = "并已通过 launchctl 加载生效".to_string();
                }
                _ => {
                    let legacy = Command::new("launchctl")
                        .args(["load", "-w", &target_str])
                        .output();
                    if legacy.as_ref().map(|o| o.status.success()).unwrap_or(false) {
                        launchctl_note = "并已通过 launchctl load -w 加载生效".to_string();
                    } else {
                        launchctl_note = "（已写入 plist，将在下次登录桌面时自动加载）".to_string();
                    }
                }
            }
        }
    }

    Ok(AutostartApplyResult {
        ok: true,
        status: "applied".into(),
        dry_run: false,
        os: "macos".into(),
        method: "launchd_agent".into(),
        target_path: target_str,
        command_preview: cmd_preview,
        config_preview: Some(plist_body),
        system_daemon_hint: system_daemon_hint(),
        message: format!(
            "已写入用户级 LaunchAgent: {} {}",
            plist_path.display(),
            launchctl_note
        )
        .trim()
        .to_string(),
    })
}

pub fn install_linux_unit_at(
    exe: &Path,
    unit_path: &Path,
    share_dir: &Path,
    port: u16,
    pin: Option<&str>,
    dry_run: bool,
    run_systemctl: bool,
) -> Result<AutostartApplyResult, String> {
    let unit_body = render_linux_systemd_unit(exe, share_dir, port, pin);
    let target_str = unit_path.to_string_lossy().into_owned();
    let cmd_preview = format!("systemctl --user daemon-reload && systemctl --user enable --now {LINUX_UNIT_NAME}");

    if dry_run {
        return Ok(AutostartApplyResult {
            ok: true,
            status: "dry_run".into(),
            dry_run: true,
            os: "linux".into(),
            method: "systemd_user".into(),
            target_path: target_str,
            command_preview: cmd_preview,
            config_preview: Some(unit_body),
            system_daemon_hint: system_daemon_hint(),
            message: format!("[Dry-Run] 将生成 systemd user service: {}", unit_path.display()),
        });
    }

    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }
    fs::write(unit_path, unit_body.as_bytes())
        .map_err(|e| format!("写入 {} 失败: {e}", unit_path.display()))?;

    let mut ctl_note = String::new();
    if run_systemctl {
        let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
        match Command::new("systemctl")
            .args(["--user", "enable", "--now", LINUX_UNIT_NAME])
            .output()
        {
            Ok(out) if out.status.success() => {
                ctl_note = "并已启用 systemctl --user 自启服务（建议执行 loginctl enable-linger $USER 支持未登录常驻）".into();
            }
            _ => {
                ctl_note = "（已写入 unit 文件；如在无 DBus 会话中执行，请登录后运行 systemctl --user enable --now dropcraft-agent.service）".into();
            }
        }
    }

    Ok(AutostartApplyResult {
        ok: true,
        status: "applied".into(),
        dry_run: false,
        os: "linux".into(),
        method: "systemd_user".into(),
        target_path: target_str,
        command_preview: cmd_preview,
        config_preview: Some(unit_body),
        system_daemon_hint: system_daemon_hint(),
        message: format!("已写入 systemd user service: {} {}", unit_path.display(), ctl_note)
            .trim()
            .to_string(),
    })
}

pub fn uninstall_autostart(dry_run: bool) -> Result<AutostartApplyResult, String> {
    #[cfg(target_os = "macos")]
    {
        let home = default_home_dir()
            .ok_or_else(|| "无法定位 HOME 目录".to_string())?;
        let plist_path = macos_launch_agent_path_in(&home);
        return uninstall_file_target_at(&plist_path, "macos", "launchd_agent", dry_run, true);
    }

    #[cfg(target_os = "windows")]
    {
        let cmd_preview = format!("schtasks /Delete /TN {WINDOWS_TASK_NAME} /F");
        if dry_run {
            return Ok(AutostartApplyResult {
                ok: true,
                status: "dry_run".into(),
                dry_run: true,
                os: "windows".into(),
                method: "schtasks".into(),
                target_path: WINDOWS_TASK_NAME.into(),
                command_preview: cmd_preview,
                config_preview: None,
                system_daemon_hint: system_daemon_hint(),
                message: format!("[Dry-Run] 将删除 Windows 计划任务 {WINDOWS_TASK_NAME}"),
            });
        }
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"])
            .output()
            .map_err(|e| format!("执行 schtasks 删除失败: {e}"))?;
        let status = if out.status.success() { "removed" } else { "not_installed" };
        let message = if out.status.success() {
            format!("已删除 Windows 开机自启任务 {WINDOWS_TASK_NAME}")
        } else {
            format!("未找到计划任务 {WINDOWS_TASK_NAME}，无需移除")
        };
        return Ok(AutostartApplyResult {
            ok: true,
            status: status.into(),
            dry_run: false,
            os: "windows".into(),
            method: "schtasks".into(),
            target_path: WINDOWS_TASK_NAME.into(),
            command_preview: cmd_preview,
            config_preview: None,
            system_daemon_hint: system_daemon_hint(),
            message,
        });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let cfg = default_linux_config_dir()
            .ok_or_else(|| "无法定位 ~/.config 目录".to_string())?;
        let unit_path = linux_systemd_unit_path_in(&cfg);
        return uninstall_file_target_at(&unit_path, "linux", "systemd_user", dry_run, true);
    }
}

pub fn uninstall_file_target_at(
    target_path: &Path,
    os_name: &str,
    method: &str,
    dry_run: bool,
    run_service_ctl: bool,
) -> Result<AutostartApplyResult, String> {
    let target_str = target_path.to_string_lossy().into_owned();
    let exists = target_path.exists();

    if dry_run {
        return Ok(AutostartApplyResult {
            ok: true,
            status: "dry_run".into(),
            dry_run: true,
            os: os_name.into(),
            method: method.into(),
            target_path: target_str.clone(),
            command_preview: format!("remove {target_str}"),
            config_preview: None,
            system_daemon_hint: system_daemon_hint(),
            message: if exists {
                format!("[Dry-Run] 将卸载并移除自启配置: {target_str}")
            } else {
                format!("[Dry-Run] 未检测到自启配置: {target_str}")
            },
        });
    }

    if run_service_ctl {
        #[cfg(target_os = "macos")]
        if method == "launchd_agent" {
            let domain = format!("gui/{}", current_uid());
            let _ = Command::new("launchctl")
                .args(["bootout", &domain, &target_str])
                .output();
            let _ = Command::new("launchctl")
                .args(["unload", "-w", &target_str])
                .output();
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        if method == "systemd_user" {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", LINUX_UNIT_NAME])
                .output();
        }
    }

    if exists {
        fs::remove_file(target_path)
            .map_err(|e| format!("移除 {} 失败: {e}", target_path.display()))?;
        #[cfg(all(unix, not(target_os = "macos")))]
        if run_service_ctl && method == "systemd_user" {
            let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
        }
        Ok(AutostartApplyResult {
            ok: true,
            status: "removed".into(),
            dry_run: false,
            os: os_name.into(),
            method: method.into(),
            target_path: target_str.clone(),
            command_preview: format!("removed {target_str}"),
            config_preview: None,
            system_daemon_hint: system_daemon_hint(),
            message: format!("已卸载开机自启配置: {target_str}"),
        })
    } else {
        Ok(AutostartApplyResult {
            ok: true,
            status: "not_installed".into(),
            dry_run: false,
            os: os_name.into(),
            method: method.into(),
            target_path: target_str.clone(),
            command_preview: String::new(),
            config_preview: None,
            system_daemon_hint: system_daemon_hint(),
            message: format!("未安装开机自启配置 ({target_str})，无需卸载"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_dropcraft_autostart_plan() {
        let tmp = TempDir::new().unwrap();
        let share_dir = tmp.path().join("My Share & Files");
        fs::create_dir_all(&share_dir).unwrap();

        // 1. Windows schtasks XML plan (ONSTART + SYSTEM primary, ONLOGON fallback, handles spaces safely)
        let win_exe = Path::new(r"C:\Program Files\DropCraft\dropcraft-agent.exe");
        let win_plan = build_windows_task_plan(win_exe, &share_dir, 17910, Some("482910"));
        assert_eq!(win_plan.task_name, "DropCraftAgent");
        assert!(win_plan.primary_args.contains(&"/XML".to_string()));
        assert!(win_plan.fallback_args.contains(&"/XML".to_string()));
        assert!(win_plan.primary_xml.contains("<BootTrigger>"));
        assert!(win_plan.primary_xml.contains("<UserId>S-1-5-18</UserId>"));
        assert!(win_plan.primary_xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(win_plan.primary_xml.contains("<Command>C:\\Program Files\\DropCraft\\dropcraft-agent.exe</Command>"));
        assert!(win_plan.primary_xml.contains("My Share &amp; Files"));
        assert!(win_plan.primary_xml.contains("--pin 482910"));
        assert!(win_plan.fallback_xml.contains("<LogonTrigger>"));
        assert!(win_plan.fallback_xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(win_plan.task_run.contains("--no-open"));
        assert!(win_plan.task_run.contains("--port 17910"));

        // 2. macOS LaunchAgent plist generation & isolated TempDir install/uninstall (NEVER touches real ~/Library/LaunchAgents)
        let mac_home = tmp.path().join("mac_home");
        let plist_path = macos_launch_agent_path_in(&mac_home);
        assert!(plist_path.ends_with("Library/LaunchAgents/io.github.mofinnear.dropcraft-agent.plist"));
        let mac_exe = Path::new("/Applications/DropCraft.app/Contents/MacOS/dropcraft-agent");

        let dry = install_macos_plist_at(mac_exe, &plist_path, &share_dir, 17910, Some("654321"), true, false).unwrap();
        assert!(dry.dry_run);
        assert!(!plist_path.exists());
        let plist_preview = dry.config_preview.unwrap();
        assert!(plist_preview.contains("<string>io.github.mofinnear.dropcraft-agent</string>"));
        assert!(plist_preview.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(plist_preview.contains("<key>Crashed</key>\n    <true/>"));
        assert!(plist_preview.contains("My Share &amp; Files"));
        assert!(plist_preview.contains("<string>--no-open</string>"));
        assert!(plist_preview.contains("<string>654321</string>"));

        let applied = install_macos_plist_at(mac_exe, &plist_path, &share_dir, 17910, Some("654321"), false, false).unwrap();
        assert_eq!(applied.status, "applied");
        assert!(plist_path.is_file());
        assert!(autostart_status_macos_at(&plist_path).installed);
        assert!(system_daemon_hint().contains("/Library/LaunchDaemons/"));

        let removed = uninstall_file_target_at(&plist_path, "macos", "launchd_agent", false, false).unwrap();
        assert_eq!(removed.status, "removed");
        assert!(!plist_path.exists());

        // 3. Linux systemd user service generation & isolated TempDir lifecycle
        let linux_cfg = tmp.path().join("linux_config");
        let unit_path = linux_systemd_unit_path_in(&linux_cfg);
        assert!(unit_path.ends_with("systemd/user/dropcraft-agent.service"));
        let linux_exe = Path::new("/usr/local/bin/dropcraft-agent");
        let unit_res = install_linux_unit_at(linux_exe, &unit_path, &share_dir, 17910, None, false, false).unwrap();
        assert_eq!(unit_res.status, "applied");
        let unit_text = fs::read_to_string(&unit_path).unwrap();
        assert!(unit_text.contains("Restart=always"));
        assert!(unit_text.contains("--no-open"));
        assert!(unit_text.contains("WantedBy=default.target"));
        assert!(autostart_status_linux_at(&unit_path).installed);
    }
}
