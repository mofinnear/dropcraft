use crate::auth::{
    extract_client_ip_from_extensions, extract_pin_from_request, unauthorized_response, AuthVerdict,
};
use crate::sandbox::{SandboxError, SandboxRoot};
use crate::AppState;
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

// Encode everything in a path segment except unreserved URI chars and '/'
const PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub async fn dav_dispatch(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let client_ip = extract_client_ip_from_extensions(req.extensions());
    let uri_path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let method = req.method().clone();
    let headers = req.headers().clone();

    // Enforce PIN authentication (Basic Auth / Bearer / Header / ?pin= / Cookie)
    let expected_pin = state.pin.read().await.clone();
    let supplied = extract_pin_from_request(&headers, query.as_deref());
    let verdict = state
        .auth_guard
        .verify(client_ip, &expected_pin, supplied.as_deref());
    if verdict != AuthVerdict::Authorized {
        let (status, hdrs, msg) = unauthorized_response(&verdict, true);
        return (status, hdrs, msg).into_response();
    }

    let rel = strip_dav_prefix(&uri_path);

    match method.as_str() {
        "OPTIONS" => handle_options(),
        "PROPFIND" => handle_propfind(&state, &headers, rel).await,
        "PROPPATCH" => handle_proppatch(&state, rel).await,
        "GET" => handle_get_or_head(&state, &headers, rel, false).await,
        "HEAD" => handle_get_or_head(&state, &headers, rel, true).await,
        "PUT" => handle_put(&state, rel, req).await,
        "MKCOL" => handle_mkcol(&state, rel).await,
        "DELETE" => handle_delete(&state, rel).await,
        "MOVE" => handle_move_or_copy(&state, &headers, rel, true).await,
        "COPY" => handle_move_or_copy(&state, &headers, rel, false).await,
        "LOCK" => handle_lock(&state, rel).await,
        "UNLOCK" => StatusCode::NO_CONTENT.into_response(),
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn strip_dav_prefix(path: &str) -> &str {
    if path == "/dav" || path == "/dav/" {
        ""
    } else if let Some(rest) = path.strip_prefix("/dav/") {
        rest
    } else if let Some(rest) = path.strip_prefix("/dav") {
        rest.trim_start_matches('/')
    } else {
        path.trim_start_matches('/')
    }
}

fn sandbox_err_response(err: SandboxError) -> Response {
    (err.status_code(), err.message().to_string()).into_response()
}

fn handle_options() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ALLOW,
        "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, PROPFIND, PROPPATCH, LOCK, UNLOCK"
            .parse()
            .unwrap(),
    );
    headers.insert("DAV", "1, 2".parse().unwrap());
    headers.insert("MS-Author-Via", "DAV".parse().unwrap());
    headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    (StatusCode::OK, headers, "").into_response()
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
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

fn encode_dav_href(rel: &str, is_dir: bool) -> String {
    if rel.is_empty() {
        return "/dav/".to_string();
    }
    let encoded = rel
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| utf8_percent_encode(seg, PATH_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/");
    if is_dir {
        format!("/dav/{encoded}/")
    } else {
        format!("/dav/{encoded}")
    }
}

pub fn guess_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "log" | "md" | "rs" | "swift" | "py" | "ts" | "js" | "toml" | "yaml" | "yml" => {
            "text/plain; charset=utf-8"
        }
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

fn build_propfind_entry(href: &str, display_name: &str, meta: &std::fs::Metadata, path: &Path) -> String {
    let is_dir = meta.is_dir();
    let len = if is_dir { 0 } else { meta.len() };
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let mtime_secs = mtime.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let http_date = httpdate::fmt_http_date(mtime);
    let etag = format!("\"{mtime_secs}-{len}\"");

    let resource_type = if is_dir { "<D:collection/>" } else { "" };
    let content_props = if is_dir {
        String::new()
    } else {
        format!(
            "<D:getcontentlength>{len}</D:getcontentlength><D:getcontenttype>{}</D:getcontenttype>",
            xml_escape(guess_mime_type(path))
        )
    };

    format!(
        "<D:response>\
         <D:href>{}</D:href>\
         <D:propstat>\
         <D:prop>\
         <D:displayname>{}</D:displayname>\
         <D:resourcetype>{resource_type}</D:resourcetype>\
         <D:getlastmodified>{}</D:getlastmodified>\
         <D:getetag>{}</D:getetag>\
         {content_props}\
         <D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>\
         </D:prop>\
         <D:status>HTTP/1.1 200 OK</D:status>\
         </D:propstat>\
         </D:response>",
        xml_escape(href),
        xml_escape(display_name),
        xml_escape(&http_date),
        xml_escape(&etag)
    )
}

async fn handle_propfind(state: &AppState, headers: &HeaderMap, rel: &str) -> Response {
    let target = match state.sandbox.resolve_existing(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    let depth = headers
        .get("depth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("1")
        .trim()
        .to_ascii_lowercase();

    let meta = match tokio::fs::metadata(&target).await {
        Ok(m) => m,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };

    let clean_rel = state.sandbox.relative_display(&target).unwrap_or_default();
    let root_name = if clean_rel.is_empty() {
        "DropCraft".to_string()
    } else {
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("item")
            .to_string()
    };

    let mut responses = Vec::new();
    responses.push(build_propfind_entry(
        &encode_dav_href(&clean_rel, meta.is_dir()),
        &root_name,
        &meta,
        &target,
    ));

    if meta.is_dir() && depth != "0" {
        if let Ok(mut rd) = tokio::fs::read_dir(&target).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name().to_string_lossy().into_owned();
                if SandboxRoot::is_internal_hidden_name(&name) {
                    continue;
                }
                let child_rel = if clean_rel.is_empty() {
                    name.clone()
                } else {
                    format!("{clean_rel}/{name}")
                };
                // Skip symlinks pointing outside sandbox
                let Ok(child_path) = state.sandbox.resolve_existing(&child_rel) else {
                    continue;
                };
                let Ok(cmeta) = tokio::fs::metadata(&child_path).await else {
                    continue;
                };
                responses.push(build_propfind_entry(
                    &encode_dav_href(&child_rel, cmeta.is_dir()),
                    &name,
                    &cmeta,
                    &child_path,
                ));
            }
        }
    }

    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <D:multistatus xmlns:D=\"DAV:\">{}</D:multistatus>",
        responses.join("")
    );

    Response::builder()
        .status(StatusCode::MULTI_STATUS)
        .header(header::CONTENT_TYPE, "application/xml; charset=\"utf-8\"")
        .body(Body::from(body))
        .unwrap()
}

async fn handle_proppatch(state: &AppState, rel: &str) -> Response {
    let target = match state.sandbox.resolve_existing(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    let clean_rel = state.sandbox.relative_display(&target).unwrap_or_default();
    let is_dir = tokio::fs::metadata(&target).await.map(|m| m.is_dir()).unwrap_or(false);
    let href = encode_dav_href(&clean_rel, is_dir);
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <D:multistatus xmlns:D=\"DAV:\">\
         <D:response><D:href>{}</D:href>\
         <D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
         </D:response></D:multistatus>",
        xml_escape(&href)
    );
    Response::builder()
        .status(StatusCode::MULTI_STATUS)
        .header(header::CONTENT_TYPE, "application/xml; charset=\"utf-8\"")
        .body(Body::from(body))
        .unwrap()
}

async fn handle_lock(state: &AppState, rel: &str) -> Response {
    // Allow locking an existing path or a new target path whose parent exists inside sandbox
    let target = match state.sandbox.resolve_existing(rel) {
        Ok(p) => p,
        Err(SandboxError::NotFound(_)) => match state.sandbox.resolve_target(rel) {
            Ok(p) => p,
            Err(e) => return sandbox_err_response(e),
        },
        Err(e) => return sandbox_err_response(e),
    };
    let _ = target;
    let token = format!("opaquelocktoken:{}", Uuid::new_v4());
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>\
         <D:locktype><D:write/></D:locktype>\
         <D:lockscope><D:exclusive/></D:lockscope>\
         <D:depth>0</D:depth>\
         <D:timeout>Second-3600</D:timeout>\
         <D:locktoken><D:href>{token}</D:href></D:locktoken>\
         </D:activelock></D:lockdiscovery></D:prop>"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/xml; charset=\"utf-8\"")
        .header("Lock-Token", format!("<{token}>"))
        .body(Body::from(body))
        .unwrap()
}

fn parse_byte_range(range_hdr: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = range_hdr.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;
    if total_len == 0 {
        return None;
    }
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end: u64 = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total_len - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

async fn handle_get_or_head(
    state: &AppState,
    headers: &HeaderMap,
    rel: &str,
    head_only: bool,
) -> Response {
    let target = match state.sandbox.resolve_existing(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    let meta = match tokio::fs::metadata(&target).await {
        Ok(m) => m,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    if meta.is_dir() {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(if head_only {
                Body::empty()
            } else {
                Body::from("DropCraft WebDAV Collection")
            })
            .unwrap();
    }

    let total_len = meta.len();
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let mtime_secs = mtime.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let etag = format!("\"{mtime_secs}-{total_len}\"");
    let mime = guess_mime_type(&target);

    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some((start, end)) = parse_byte_range(range_val, total_len) {
            let chunk_len = end - start + 1;
            let builder = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, mime)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, chunk_len.to_string())
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{total_len}"),
                )
                .header(header::ETAG, &etag)
                .header(header::LAST_MODIFIED, httpdate::fmt_http_date(mtime));
            if head_only {
                return builder.body(Body::empty()).unwrap();
            }
            let Ok(mut file) = tokio::fs::File::open(&target).await else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            if file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            let limited = file.take(chunk_len);
            let stream = ReaderStream::with_capacity(limited, 64 * 1024);
            return builder.body(Body::from_stream(stream)).unwrap();
        } else {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
                .body(Body::empty())
                .unwrap();
        }
    }

    let builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, total_len.to_string())
        .header(header::ETAG, &etag)
        .header(header::LAST_MODIFIED, httpdate::fmt_http_date(mtime));

    if head_only {
        return builder.body(Body::empty()).unwrap();
    }

    let Ok(file) = tokio::fs::File::open(&target).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    builder.body(Body::from_stream(stream)).unwrap()
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub async fn cleanup_stale_upload_temps(root: PathBuf, max_age: Duration) -> usize {
    tokio::task::spawn_blocking(move || {
        let now = SystemTime::now();
        let mut removed = 0usize;
        let mut queue = vec![root];
        while let Some(dir) = queue.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if ft.is_dir() {
                    queue.push(path);
                    continue;
                }
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(".dropcraft_upload_") && name_str.ends_with(".tmp") {
                    if let Ok(meta) = entry.metadata() {
                        if let Ok(modified) = meta.modified() {
                            if now.duration_since(modified).unwrap_or_default() > max_age {
                                if std::fs::remove_file(&path).is_ok() {
                                    removed += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        removed
    })
    .await
    .unwrap_or(0)
}

pub async fn stream_body_to_file(body: Body, target: &Path) -> Result<u64, String> {
    let parent = target
        .parent()
        .ok_or_else(|| "无效的目标父目录".to_string())?;
    let tmp_name = format!(".dropcraft_upload_{}.tmp", Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    // Declare guard before file/writer so Drop closes the file handle before unlinking tmp_path.
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let file = tokio::fs::File::create(&tmp_path)
        .await
        .map_err(|e| format!("创建临时上传文件失败: {e}"))?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut stream = body.into_data_stream();
    let mut total_written: u64 = 0;

    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                total_written += chunk.len() as u64;
                if let Err(e) = writer.write_all(&chunk).await {
                    return Err(format!("写入文件失败: {e}"));
                }
            }
            Err(e) => {
                return Err(format!("接收上传流中断: {e}"));
            }
        }
    }

    if let Err(e) = writer.flush().await {
        return Err(format!("刷新文件缓冲失败: {e}"));
    }
    drop(writer);

    if let Err(e) = tokio::fs::rename(&tmp_path, target).await {
        return Err(format!("提交目标文件失败: {e}"));
    }
    tmp_guard.disarm();

    Ok(total_written)
}

async fn handle_put(state: &AppState, rel: &str, req: Request) -> Response {
    let target = match state.sandbox.resolve_target(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    let existed = tokio::fs::metadata(&target).await.ok();
    if let Some(m) = &existed {
        if m.is_dir() {
            return (StatusCode::CONFLICT, "目标路径是一个目录").into_response();
        }
    }

    if let Err(e) = stream_body_to_file(req.into_body(), &target).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    state.messages.notify_files_changed(rel);
    if existed.is_some() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::CREATED.into_response()
    }
}

async fn handle_mkcol(state: &AppState, rel: &str) -> Response {
    let target = match state.sandbox.resolve_target(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    if tokio::fs::symlink_metadata(&target).await.is_ok() {
        return (StatusCode::METHOD_NOT_ALLOWED, "目标已存在").into_response();
    }
    if let Err(e) = tokio::fs::create_dir(&target).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("创建目录失败: {e}")).into_response();
    }
    state.messages.notify_files_changed(rel);
    StatusCode::CREATED.into_response()
}

async fn handle_delete(state: &AppState, rel: &str) -> Response {
    let target = match state.sandbox.resolve_existing(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    if target == state.sandbox.root() {
        return (StatusCode::FORBIDDEN, "不能删除共享根目录").into_response();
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
    state.messages.notify_files_changed(rel);
    StatusCode::NO_CONTENT.into_response()
}

fn parse_destination_rel(dest_hdr: &str) -> Result<String, SandboxError> {
    let raw = dest_hdr.trim();
    let path_part = if let Some(after_scheme) = raw.split("://").nth(1) {
        match after_scheme.find('/') {
            Some(idx) => &after_scheme[idx..],
            None => "/",
        }
    } else {
        raw
    };
    let path_no_query = path_part.split('?').next().unwrap_or(path_part);
    if path_no_query == "/dav" || path_no_query == "/dav/" {
        return Ok(String::new());
    }
    if let Some(rest) = path_no_query.strip_prefix("/dav/") {
        let dec = percent_decode_str(rest)
            .decode_utf8()
            .map_err(|_| SandboxError::BadPath("目标路径编码无效".into()))?;
        return Ok(dec.into_owned());
    }
    Err(SandboxError::Forbidden("Destination 必须位于 /dav/ 共享作用域内".into()))
}

fn copy_dir_recursive_sandboxed(src: &Path, dst: &Path, root: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("创建目标目录失败: {e}"))?;
    for entry in std::fs::read_dir(src).map_err(|e| format!("读取源目录失败: {e}"))? {
        let entry = entry.map_err(|e| format!("遍历目录项失败: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if SandboxRoot::is_internal_hidden_name(&name_str) {
            continue;
        }
        let sp = entry.path();
        let sm = std::fs::symlink_metadata(&sp).map_err(|e| format!("读取属性失败: {e}"))?;
        if sm.file_type().is_symlink() {
            let real = std::fs::canonicalize(&sp).map_err(|_| "跳过失效软链接".to_string())?;
            if !real.starts_with(root) {
                continue;
            }
        }
        let dp = dst.join(&name);
        if sm.is_dir() {
            copy_dir_recursive_sandboxed(&sp, &dp, root)?;
        } else {
            std::fs::copy(&sp, &dp).map_err(|e| format!("复制文件失败: {e}"))?;
        }
    }
    Ok(())
}

async fn remove_path_any(path: &Path) -> std::io::Result<()> {
    let meta = tokio::fs::symlink_metadata(path).await?;
    if !meta.file_type().is_symlink() && meta.is_dir() {
        tokio::fs::remove_dir_all(path).await
    } else {
        tokio::fs::remove_file(path).await
    }
}

async fn handle_move_or_copy(
    state: &AppState,
    headers: &HeaderMap,
    rel: &str,
    is_move: bool,
) -> Response {
    let src = match state.sandbox.resolve_existing(rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };
    if is_move && src == state.sandbox.root() {
        return (StatusCode::FORBIDDEN, "不能移动共享根目录").into_response();
    }

    let Some(dest_hdr) = headers.get("destination").and_then(|v| v.to_str().ok()) else {
        return (StatusCode::BAD_REQUEST, "缺少 Destination 请求头").into_response();
    };
    let dest_rel = match parse_destination_rel(dest_hdr) {
        Ok(r) => r,
        Err(e) => return sandbox_err_response(e),
    };
    let dst = match state.sandbox.resolve_target(&dest_rel) {
        Ok(p) => p,
        Err(e) => return sandbox_err_response(e),
    };

    if src == dst {
        return StatusCode::NO_CONTENT.into_response();
    }
    if dst.starts_with(&src) {
        return (StatusCode::FORBIDDEN, "不能将目录移动或复制到其自身内部").into_response();
    }

    let overwrite = headers
        .get("overwrite")
        .and_then(|v| v.to_str().ok())
        .map(|v| !v.trim().eq_ignore_ascii_case("F"))
        .unwrap_or(true);

    let dst_exists = tokio::fs::symlink_metadata(&dst).await.is_ok();
    let mut swap_path: Option<PathBuf> = None;
    if dst_exists {
        if !overwrite {
            return (StatusCode::PRECONDITION_FAILED, "目标已存在且 Overwrite=F").into_response();
        }
        let Some(dst_parent) = dst.parent() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "无效的目标父目录").into_response();
        };
        let bak_path = dst_parent.join(format!(".dropcraft_swap_{}.bak", Uuid::new_v4()));
        if let Err(e) = tokio::fs::rename(&dst, &bak_path).await {
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("暂存旧目标失败: {e}")).into_response();
        }
        swap_path = Some(bak_path);
    }

    let op_res: Result<(), String> = if is_move {
        tokio::fs::rename(&src, &dst)
            .await
            .map_err(|e| format!("移动失败: {e}"))
    } else {
        let root = state.sandbox.root().to_path_buf();
        let src_c = src.clone();
        let dst_c = dst.clone();
        match tokio::task::spawn_blocking(move || {
            let meta = std::fs::metadata(&src_c).map_err(|e| format!("读取源文件失败: {e}"))?;
            if meta.is_dir() {
                copy_dir_recursive_sandboxed(&src_c, &dst_c, &root)
            } else {
                std::fs::copy(&src_c, &dst_c)
                    .map(|_| ())
                    .map_err(|e| format!("复制文件失败: {e}"))
            }
        })
        .await
        {
            Ok(res) => res,
            Err(e) => Err(format!("任务失败: {e}")),
        }
    };

    if let Err(err_msg) = op_res {
        if let Some(bak) = &swap_path {
            if tokio::fs::symlink_metadata(&dst).await.is_ok() {
                let _ = remove_path_any(&dst).await;
            }
            let _ = tokio::fs::rename(bak, &dst).await;
        } else if !is_move && tokio::fs::symlink_metadata(&dst).await.is_ok() {
            let _ = remove_path_any(&dst).await;
        }
        return (StatusCode::INTERNAL_SERVER_ERROR, err_msg).into_response();
    }

    if let Some(bak) = &swap_path {
        let _ = remove_path_any(bak).await;
    }

    state.messages.notify_files_changed(&dest_rel);
    if dst_exists {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::CREATED.into_response()
    }
}
