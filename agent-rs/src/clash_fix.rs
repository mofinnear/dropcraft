use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const ROUTE_EXCLUDE_CIDRS: &[&str] = &[
    "100.64.0.0/10",
    "192.168.0.0/16",
    "10.0.0.0/8",
];

pub const PREPEND_RULES: &[&str] = &[
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "PROCESS-NAME,DropCraft,DIRECT",
    "PROCESS-NAME,dropcraft-agent,DIRECT",
    "PROCESS-NAME,dropcraft-agent.exe,DIRECT",
    "PROCESS-NAME,DeskCraft,DIRECT",
    "PROCESS-NAME,deskcraft-agent.exe,DIRECT",
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashDiagnoseResult {
    pub detected_proxy: String,
    pub installed: bool,
    pub merge_path: String,
    pub merge_exists: bool,
    pub already_configured: bool,
    pub missing_route_exclude: Vec<String>,
    pub missing_prepend_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashApplyResult {
    pub ok: bool,
    pub status: String,
    pub detected_proxy: String,
    pub installed: bool,
    pub changed: bool,
    pub already_configured: bool,
    pub dry_run: bool,
    pub merge_path: String,
    pub backup_path: Option<String>,
    pub added_route_exclude: Vec<String>,
    pub added_prepend_rules: Vec<String>,
    pub message: String,
}

pub fn clash_verge_base_dir() -> Option<PathBuf> {
    config_app_dir("io.github.clash-verge-rev.clash-verge-rev")
}

fn config_app_dir(folder: &str) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(folder),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join(folder))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg).join(folder));
            }
        }
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config").join(folder))
    }
}

pub fn detect_installed_proxy() -> String {
    let candidates: &[(&str, &[&str])] = &[
        ("Clash Verge Rev", &["io.github.clash-verge-rev.clash-verge-rev"]),
        ("Mihomo Party", &["mihomo-party"]),
        ("FlClash", &["FlClash", "com.follow.clash"]),
        ("Clash Nyanpasu", &["clash-nyanpasu", "moe.elaina.clash-nyanpasu"]),
    ];
    for (name, folders) in candidates {
        for folder in *folders {
            if config_app_dir(folder).map(|p| p.exists()).unwrap_or(false) {
                return (*name).to_string();
            }
        }
    }
    "unknown_or_none".to_string()
}

pub fn default_merge_yaml_path() -> Option<PathBuf> {
    clash_verge_base_dir().map(|d| d.join("profiles").join("Merge.yaml"))
}

pub fn diagnose_clash() -> ClashDiagnoseResult {
    diagnose_clash_at(None)
}

pub fn diagnose_clash_at(target_override: Option<&Path>) -> ClashDiagnoseResult {
    let (detected_proxy, installed, merge_path_opt) = if let Some(p) = target_override {
        ("Clash Verge Rev".to_string(), true, Some(p.to_path_buf()))
    } else {
        let inst = clash_verge_base_dir().map(|b| b.exists()).unwrap_or(false);
        let merge = default_merge_yaml_path();
        let detected = detect_installed_proxy();
        (detected, inst, merge)
    };

    let Some(merge_path) = merge_path_opt else {
        return ClashDiagnoseResult {
            detected_proxy,
            installed: false,
            merge_path: String::new(),
            merge_exists: false,
            already_configured: false,
            missing_route_exclude: ROUTE_EXCLUDE_CIDRS.iter().map(|s| (*s).to_string()).collect(),
            missing_prepend_rules: PREPEND_RULES.iter().map(|s| (*s).to_string()).collect(),
        };
    };

    let merge_exists = merge_path.is_file();
    let content = if merge_exists {
        fs::read_to_string(&merge_path).unwrap_or_default()
    } else {
        String::new()
    };

    let outcome = merge_clash_yaml(&content);
    let already_configured = merge_exists
        && outcome.added_route_exclude.is_empty()
        && outcome.added_prepend_rules.is_empty();

    ClashDiagnoseResult {
        detected_proxy,
        installed,
        merge_path: merge_path.to_string_lossy().into_owned(),
        merge_exists,
        already_configured,
        missing_route_exclude: outcome.added_route_exclude,
        missing_prepend_rules: outcome.added_prepend_rules,
    }
}

pub fn apply_clash_bypass(
    target_override: Option<&Path>,
    dry_run: bool,
) -> Result<ClashApplyResult, String> {
    let (detected_proxy, installed, merge_path) = if let Some(p) = target_override {
        ("Clash Verge Rev".to_string(), true, p.to_path_buf())
    } else {
        let detected = detect_installed_proxy();
        let base = clash_verge_base_dir()
            .ok_or_else(|| "无法定位系统配置目录（HOME / APPDATA 未设置）".to_string())?;
        if !base.exists() {
            let expected = base.join("profiles").join("Merge.yaml");
            let msg = if detected == "unknown_or_none" {
                "未检测到 Clash Verge Rev 安装目录，已跳过配置".to_string()
            } else {
                format!("检测到 {detected}（非 Clash Verge Rev），请参考直连规则手动放行局域网与 Tailscale 网段")
            };
            return Ok(ClashApplyResult {
                ok: true,
                status: "not_installed".into(),
                detected_proxy: detected,
                installed: false,
                changed: false,
                already_configured: false,
                dry_run,
                merge_path: expected.to_string_lossy().into_owned(),
                backup_path: None,
                added_route_exclude: Vec::new(),
                added_prepend_rules: Vec::new(),
                message: msg,
            });
        }
        ("Clash Verge Rev".to_string(), true, base.join("profiles").join("Merge.yaml"))
    };

    let merge_exists = merge_path.is_file();
    let original = if merge_exists {
        fs::read_to_string(&merge_path)
            .map_err(|e| format!("读取 {} 失败: {e}", merge_path.display()))?
    } else {
        String::new()
    };

    let outcome = merge_clash_yaml(&original);
    let has_changes = !outcome.added_route_exclude.is_empty()
        || !outcome.added_prepend_rules.is_empty()
        || !merge_exists;

    if !has_changes {
        return Ok(ClashApplyResult {
            ok: true,
            status: "already_configured".into(),
            detected_proxy,
            installed,
            changed: false,
            already_configured: true,
            dry_run,
            merge_path: merge_path.to_string_lossy().into_owned(),
            backup_path: None,
            added_route_exclude: Vec::new(),
            added_prepend_rules: Vec::new(),
            message: "Clash Verge Merge.yaml 已包含全部 DropCraft/DeskCraft 直连规则，无需重复修改".into(),
        });
    }

    if dry_run {
        return Ok(ClashApplyResult {
            ok: true,
            status: "dry_run".into(),
            detected_proxy,
            installed,
            changed: true,
            already_configured: false,
            dry_run: true,
            merge_path: merge_path.to_string_lossy().into_owned(),
            backup_path: None,
            added_route_exclude: outcome.added_route_exclude,
            added_prepend_rules: outcome.added_prepend_rules,
            message: format!(
                "[Dry-Run] 将向 {} 合并缺失直连规则（未写入磁盘）",
                merge_path.display()
            ),
        });
    }

    if let Some(parent) = merge_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }

    let mut backup_path_str = None;
    if merge_exists {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let file_name = merge_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Merge.yaml");
        let bak_name = format!("{file_name}.dropcraft-bak-{ts}");
        let bak_path = merge_path.with_file_name(bak_name);
        fs::copy(&merge_path, &bak_path)
            .map_err(|e| format!("备份 {} 到 {} 失败: {e}", merge_path.display(), bak_path.display()))?;
        backup_path_str = Some(bak_path.to_string_lossy().into_owned());
    }

    let file_name = merge_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Merge.yaml");
    let tmp_name = format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4());
    let tmp_path = merge_path.with_file_name(tmp_name);
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("创建临时配置文件 {} 失败: {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(outcome.merged.as_bytes()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("写入临时配置文件 {} 失败: {e}", tmp_path.display()));
        }
        if let Err(e) = f.sync_all() {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("刷盘临时配置文件 {} 失败: {e}", tmp_path.display()));
        }
    }
    if let Err(e) = fs::rename(&tmp_path, &merge_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子替换 {} 失败: {e}", merge_path.display()));
    }

    let msg = match &backup_path_str {
        Some(bak) => format!(
            "已安全合并直连规则到 {}（原配置已备份至 {}）。请在 Clash Verge 中重新启用/重载全局扩展配置或重启 TUN 模式生效。",
            merge_path.display(),
            bak
        ),
        None => format!(
            "已创建 {} 并写入直连规则。请在 Clash Verge 中重载配置或重启 TUN 模式生效。",
            merge_path.display()
        ),
    };

    Ok(ClashApplyResult {
        ok: true,
        status: "applied".into(),
        detected_proxy,
        installed,
        changed: true,
        already_configured: false,
        dry_run: false,
        merge_path: merge_path.to_string_lossy().into_owned(),
        backup_path: backup_path_str,
        added_route_exclude: outcome.added_route_exclude,
        added_prepend_rules: outcome.added_prepend_rules,
        message: msg,
    })
}

pub struct ClashMergeOutcome {
    pub merged: String,
    pub added_route_exclude: Vec<String>,
    pub added_prepend_rules: Vec<String>,
}

fn leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|b| *b == b' ').count()
}

fn split_key_value_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
        return None;
    }
    let colon = trimmed.find(':')?;
    let key = trimmed[..colon].trim();
    if key.is_empty() {
        return None;
    }
    let rest = &trimmed[colon + 1..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') && !rest.starts_with('#') {
        return None;
    }
    Some((key, strip_yaml_comment(rest).trim()))
}

fn strip_yaml_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => {
                if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                    return &s[..i];
                }
            }
            _ => {}
        }
    }
    s
}

fn normalize_scalar(raw: &str) -> String {
    let no_comment = strip_yaml_comment(raw).trim();
    let stripped = no_comment.strip_prefix('-').unwrap_or(no_comment).trim();
    if (stripped.starts_with('\'') && stripped.ends_with('\'') && stripped.len() >= 2)
        || (stripped.starts_with('"') && stripped.ends_with('"') && stripped.len() >= 2)
    {
        stripped[1..stripped.len() - 1].trim().to_string()
    } else {
        stripped.to_string()
    }
}

fn parse_inline_list(val: &str) -> Option<Vec<String>> {
    let t = val.trim();
    if !(t.starts_with('[') && t.ends_with(']')) {
        return None;
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_s = false;
    let mut in_d = false;
    for ch in inner.chars() {
        match ch {
            '\'' if !in_d => {
                in_s = !in_s;
                cur.push(ch);
            }
            '"' if !in_s => {
                in_d = !in_d;
                cur.push(ch);
            }
            ',' if !in_s && !in_d => {
                let s = normalize_scalar(&cur);
                if !s.is_empty() {
                    out.push(s);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let last = normalize_scalar(&cur);
    if !last.is_empty() {
        out.push(last);
    }
    Some(out)
}

fn find_key_line(
    lines: &[String],
    start: usize,
    end: usize,
    target_key: &str,
    exact_indent: Option<usize>,
) -> Option<usize> {
    for (offset, line) in lines[start..end].iter().enumerate() {
        if let Some(req_ind) = exact_indent {
            if leading_spaces(line) != req_ind {
                continue;
            }
        }
        if let Some((k, _)) = split_key_value_line(line) {
            if k == target_key {
                return Some(start + offset);
            }
        }
    }
    None
}

fn mapping_block_bounds(lines: &[String], key_idx: usize, key_indent: usize) -> (usize, usize) {
    let mut end = lines.len();
    let mut last_content = key_idx;
    for (i, line) in lines.iter().enumerate().skip(key_idx + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ind = leading_spaces(line);
        if ind <= key_indent {
            end = i;
            break;
        }
        last_content = i;
    }
    (end, last_content)
}

fn sequence_block_bounds(lines: &[String], key_idx: usize, key_indent: usize) -> (usize, usize) {
    let mut end = lines.len();
    let mut last_content = key_idx;
    for (i, line) in lines.iter().enumerate().skip(key_idx + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ind = leading_spaces(line);
        let is_seq_item = trimmed.starts_with('-')
            && (trimmed.len() == 1 || trimmed.as_bytes()[1].is_ascii_whitespace());
        if ind < key_indent || (ind == key_indent && !is_seq_item) {
            end = i;
            break;
        }
        last_content = i;
    }
    (end, last_content)
}

fn ensure_sequence_items(
    lines: &mut Vec<String>,
    key_idx: usize,
    key_indent: usize,
    required: &[&str],
) -> Vec<String> {
    let val = split_key_value_line(&lines[key_idx])
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();

    let mut existing: Vec<String> = Vec::new();
    let default_item_indent = format!("{}  ", " ".repeat(key_indent));

    if let Some(inline_items) = parse_inline_list(&val) {
        let key_name = split_key_value_line(&lines[key_idx])
            .map(|(k, _)| k.to_string())
            .unwrap();
        lines[key_idx] = format!("{}{}:", " ".repeat(key_indent), key_name);
        let mut expanded: Vec<String> = inline_items
            .iter()
            .map(|item| format!("{default_item_indent}- {item}"))
            .collect();
        existing.extend(inline_items);
        let mut added = Vec::new();
        for &req in required {
            if !existing.iter().any(|e| e == req) {
                expanded.push(format!("{default_item_indent}- {req}"));
                added.push(req.to_string());
            }
        }
        for (offset, row) in expanded.into_iter().enumerate() {
            lines.insert(key_idx + 1 + offset, row);
        }
        return added;
    }

    if val == "null" || val == "~" || val == "{}" {
        let key_name = split_key_value_line(&lines[key_idx])
            .map(|(k, _)| k.to_string())
            .unwrap();
        lines[key_idx] = format!("{}{}:", " ".repeat(key_indent), key_name);
    }

    let (block_end, last_content) = sequence_block_bounds(lines, key_idx, key_indent);
    let mut item_indent: Option<String> = None;
    for line in &lines[(key_idx + 1)..block_end] {
        let trimmed = line.trim();
        if trimmed.starts_with('-')
            && (trimmed.len() == 1 || trimmed.as_bytes()[1].is_ascii_whitespace())
        {
            if item_indent.is_none() {
                item_indent = Some(" ".repeat(leading_spaces(line)));
            }
            existing.push(normalize_scalar(trimmed));
        }
    }

    let indent_str = item_indent.unwrap_or(default_item_indent);
    let mut added = Vec::new();
    let mut to_insert = Vec::new();
    for &req in required {
        if !existing.iter().any(|e| e == req) {
            to_insert.push(format!("{indent_str}- {req}"));
            added.push(req.to_string());
        }
    }
    let insert_at = last_content + 1;
    for (offset, row) in to_insert.into_iter().enumerate() {
        lines.insert(insert_at + offset, row);
    }
    added
}

pub fn merge_clash_yaml(input: &str) -> ClashMergeOutcome {
    let line_ending = if input.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_newline = input.ends_with('\n');

    let mut lines: Vec<String> = if input.trim().is_empty() && input.is_empty() {
        Vec::new()
    } else {
        input
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect()
    };
    if had_trailing_newline && lines.last().map(|s| s.is_empty()).unwrap_or(false) {
        lines.pop();
    }

    // 1. Ensure tun.route-exclude-address
    let added_route_exclude =
        if let Some(tun_idx) = find_key_line(&lines, 0, lines.len(), "tun", Some(0)) {
            let tun_val = split_key_value_line(&lines[tun_idx])
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            if tun_val == "{}" || tun_val == "null" || tun_val == "~" {
                lines[tun_idx] = "tun:".to_string();
                lines.insert(tun_idx + 1, "  route-exclude-address:".to_string());
                ensure_sequence_items(&mut lines, tun_idx + 1, 2, ROUTE_EXCLUDE_CIDRS)
            } else {
                let (tun_end, tun_last) = mapping_block_bounds(&lines, tun_idx, 0);
                if let Some(rea_idx) =
                    find_key_line(&lines, tun_idx + 1, tun_end, "route-exclude-address", None)
                {
                    let rea_ind = leading_spaces(&lines[rea_idx]);
                    ensure_sequence_items(&mut lines, rea_idx, rea_ind, ROUTE_EXCLUDE_CIDRS)
                } else {
                    let child_ind = lines[(tun_idx + 1)..tun_end]
                        .iter()
                        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                        .map(|l| leading_spaces(l))
                        .unwrap_or(2);
                    let insert_at = tun_last + 1;
                    lines.insert(
                        insert_at,
                        format!("{}route-exclude-address:", " ".repeat(child_ind)),
                    );
                    ensure_sequence_items(&mut lines, insert_at, child_ind, ROUTE_EXCLUDE_CIDRS)
                }
            }
        } else {
            if !lines.is_empty() && !lines.last().unwrap().trim().is_empty() {
                lines.push(String::new());
            }
            let tun_idx = lines.len();
            lines.push("tun:".to_string());
            lines.push("  route-exclude-address:".to_string());
            ensure_sequence_items(&mut lines, tun_idx + 1, 2, ROUTE_EXCLUDE_CIDRS)
        };

    // 2. Ensure prepend-rules
    let added_prepend_rules =
        if let Some(pr_idx) = find_key_line(&lines, 0, lines.len(), "prepend-rules", Some(0)) {
            ensure_sequence_items(&mut lines, pr_idx, 0, PREPEND_RULES)
        } else {
            if !lines.is_empty() && !lines.last().unwrap().trim().is_empty() {
                lines.push(String::new());
            }
            let pr_idx = lines.len();
            lines.push("prepend-rules:".to_string());
            ensure_sequence_items(&mut lines, pr_idx, 0, PREPEND_RULES)
        };

    let mut merged = lines.join(line_ending);
    if !merged.is_empty() {
        merged.push_str(line_ending);
    }

    ClashMergeOutcome {
        merged,
        added_route_exclude,
        added_prepend_rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_dropcraft_clash_merge_idempotent() {
        let temp_dir = TempDir::new().unwrap();
        let merge_file = temp_dir.path().join("Merge.yaml");

        let initial_yaml = concat!(
            "# User custom comment\n",
            "profile:\n",
            "  store-selected: true\n",
            "tun:\n",
            "  enable: true\n",
            "  route-exclude-address:\n",
            "    - 172.16.0.0/12 # keep user CIDR\n",
            "    - 192.168.0.0/16\n",
            "prepend-rules:\n",
            "  - DOMAIN-SUFFIX,example.org,DIRECT\n",
            "  - PROCESS-NAME,DropCraft,DIRECT\n",
            "append-rules:\n",
            "  - MATCH,Proxy\n",
        );
        fs::write(&merge_file, initial_yaml).unwrap();

        // Dry run must NOT modify disk or create backups
        let dry = apply_clash_bypass(Some(&merge_file), true).unwrap();
        assert!(dry.changed);
        assert!(dry.backup_path.is_none());
        assert_eq!(fs::read_to_string(&merge_file).unwrap(), initial_yaml);

        // First apply: creates backup + merges missing items only
        let res1 = apply_clash_bypass(Some(&merge_file), false).unwrap();
        assert!(res1.ok);
        assert!(res1.changed);
        assert!(!res1.already_configured);
        let bak_path = PathBuf::from(res1.backup_path.as_ref().expect("backup should exist"));
        assert!(bak_path.is_file());
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), initial_yaml);

        let updated = fs::read_to_string(&merge_file).unwrap();
        assert!(updated.contains("# User custom comment"));
        assert!(updated.contains("store-selected: true"));
        assert!(updated.contains("enable: true"));
        assert!(updated.contains("172.16.0.0/12 # keep user CIDR"));
        assert!(updated.contains("DOMAIN-SUFFIX,example.org,DIRECT"));
        assert!(updated.contains("append-rules:\n  - MATCH,Proxy"));
        for cidr in ROUTE_EXCLUDE_CIDRS {
            assert!(updated.contains(cidr), "missing cidr {cidr}");
        }
        for rule in PREPEND_RULES {
            assert!(updated.contains(rule), "missing rule {rule}");
        }
        // Existing entries must not be duplicated
        assert_eq!(updated.matches("192.168.0.0/16").count(), 2); // 1 in route-exclude, 1 in prepend-rules
        assert_eq!(updated.matches("PROCESS-NAME,DropCraft,DIRECT").count(), 1);

        // Second apply: strictly idempotent (no change, no extra backup)
        let res2 = apply_clash_bypass(Some(&merge_file), false).unwrap();
        assert!(res2.ok);
        assert!(!res2.changed);
        assert!(res2.already_configured);
        assert!(res2.backup_path.is_none());
        assert_eq!(fs::read_to_string(&merge_file).unwrap(), updated);

        // Verify diagnose reports configured
        let diag = diagnose_clash_at(Some(&merge_file));
        assert!(diag.already_configured);
        assert!(diag.missing_route_exclude.is_empty());
        assert!(diag.missing_prepend_rules.is_empty());
    }
}
