use percent_encoding::percent_decode_str;
use std::path::{Component, Path, PathBuf};

pub const INTERNAL_MESSAGES_FILE: &str = ".dropcraft_messages.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    BadPath(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Io(String),
}

impl SandboxError {
    pub fn status_code(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            SandboxError::BadPath(_) => StatusCode::BAD_REQUEST,
            SandboxError::Forbidden(_) => StatusCode::FORBIDDEN,
            SandboxError::NotFound(_) => StatusCode::NOT_FOUND,
            SandboxError::Conflict(_) => StatusCode::CONFLICT,
            SandboxError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            SandboxError::BadPath(s)
            | SandboxError::Forbidden(s)
            | SandboxError::NotFound(s)
            | SandboxError::Conflict(s)
            | SandboxError::Io(s) => s,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxRoot {
    canonical_root: PathBuf,
}

impl SandboxRoot {
    pub fn new(root: &Path) -> Result<Self, SandboxError> {
        let meta = std::fs::metadata(root)
            .map_err(|e| SandboxError::NotFound(format!("共享目录不可访问: {e}")))?;
        if !meta.is_dir() {
            return Err(SandboxError::BadPath("共享路径必须是目录".into()));
        }
        let canonical_root = std::fs::canonicalize(root)
            .map_err(|e| SandboxError::Io(format!("规范化共享目录失败: {e}")))?;
        Ok(Self { canonical_root })
    }

    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn is_internal_hidden_name(name: &str) -> bool {
        name == INTERNAL_MESSAGES_FILE
            || name == ".dropcraft_messages.json.tmp"
            || name.starts_with(".dropcraft_messages.")
            || name.starts_with(".dropcraft_upload_")
            || name.starts_with(".dropcraft_swap_")
    }

    /// Parses and validates a relative path (URL-encoded or plain) into clean path segments.
    /// Rejects NUL bytes, backslashes, `..`, and internal reserved files.
    pub fn parse_segments(raw_rel: &str) -> Result<Vec<String>, SandboxError> {
        let decoded = percent_decode_str(raw_rel)
            .decode_utf8()
            .map_err(|_| SandboxError::BadPath("路径包含无效 UTF-8 编码".into()))?;

        if decoded.contains('\0') {
            return Err(SandboxError::BadPath("路径包含非法空字符".into()));
        }
        if decoded.contains('\\') {
            return Err(SandboxError::Forbidden("禁止使用反斜杠路径分隔符".into()));
        }

        let mut segments = Vec::new();
        for part in decoded.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                return Err(SandboxError::Forbidden("禁止路径穿越 (..)".into()));
            }
            // Reject control characters
            if part.chars().any(|c| c.is_control()) {
                return Err(SandboxError::BadPath("文件名包含非法控制字符".into()));
            }
            segments.push(part.to_string());
        }

        if let Some(first) = segments.first() {
            if Self::is_internal_hidden_name(first) {
                return Err(SandboxError::Forbidden("禁止访问内部元数据文件".into()));
            }
        }
        if let Some(last) = segments.last() {
            if Self::is_internal_hidden_name(last) {
                return Err(SandboxError::Forbidden("禁止访问内部元数据文件".into()));
            }
        }

        Ok(segments)
    }

    /// Resolves an existing file or directory inside the sandbox jail.
    /// Rejects any symlink (including dangling ones) that escapes `canonical_root`.
    pub fn resolve_existing(&self, raw_rel: &str) -> Result<PathBuf, SandboxError> {
        let segments = Self::parse_segments(raw_rel)?;
        self.resolve_existing_segments(&segments)
    }

    pub fn resolve_existing_segments(&self, segments: &[String]) -> Result<PathBuf, SandboxError> {
        let mut cur = self.canonical_root.clone();
        for seg in segments {
            cur.push(seg);
            let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::NotFound(format!("路径不存在: {}", seg))
                } else {
                    SandboxError::Io(format!("读取路径失败: {e}"))
                }
            })?;
            if meta.file_type().is_symlink() {
                let real = std::fs::canonicalize(&cur).map_err(|_| {
                    SandboxError::Forbidden("禁止跟随指向沙盒外部或失效的软链接".into())
                })?;
                if !real.starts_with(&self.canonical_root) {
                    return Err(SandboxError::Forbidden("禁止通过软链接逃逸共享目录".into()));
                }
            }
        }

        let canonical = std::fs::canonicalize(&cur)
            .map_err(|e| SandboxError::NotFound(format!("目标不可访问: {e}")))?;
        if !canonical.starts_with(&self.canonical_root) {
            return Err(SandboxError::Forbidden("路径越界，已拦截".into()));
        }
        Ok(canonical)
    }

    /// Resolves a target path for creation/write (`PUT`, `MKCOL`, `MOVE`, `COPY`),
    /// where the parent directory must exist inside the sandbox and the leaf must not escape.
    pub fn resolve_target(&self, raw_rel: &str) -> Result<PathBuf, SandboxError> {
        let segments = Self::parse_segments(raw_rel)?;
        if segments.is_empty() {
            return Err(SandboxError::Forbidden("不能覆盖或删除共享根目录".into()));
        }
        let (parent_segs, leaf) = segments.split_at(segments.len() - 1);
        let leaf_name = &leaf[0];
        if leaf_name == "." || leaf_name == ".." {
            return Err(SandboxError::Forbidden("非法目标文件名".into()));
        }
        // Double-check normal component
        let mut comps = Path::new(leaf_name).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return Err(SandboxError::Forbidden("非法目标文件名".into())),
        }

        let parent = match self.resolve_existing_segments(parent_segs) {
            Ok(p) => p,
            Err(SandboxError::NotFound(msg)) => return Err(SandboxError::Conflict(msg)),
            Err(e) => return Err(e),
        };
        let parent_meta = std::fs::metadata(&parent)
            .map_err(|e| SandboxError::Conflict(format!("父目录不可访问: {e}")))?;
        if !parent_meta.is_dir() {
            return Err(SandboxError::Conflict("父路径不是目录".into()));
        }

        let target = parent.join(leaf_name);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                let real = std::fs::canonicalize(&target).map_err(|_| {
                    SandboxError::Forbidden("禁止写入指向外部或失效的软链接".into())
                })?;
                if !real.starts_with(&self.canonical_root) {
                    return Err(SandboxError::Forbidden("禁止通过软链接写入共享目录之外".into()));
                }
            }
        }
        Ok(target)
    }

    /// Returns a clean `/`-separated relative path for a canonical path inside the sandbox.
    pub fn relative_display(&self, full: &Path) -> Option<String> {
        let rel = full.strip_prefix(&self.canonical_root).ok()?;
        let parts: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        Some(parts.join("/"))
    }
}
