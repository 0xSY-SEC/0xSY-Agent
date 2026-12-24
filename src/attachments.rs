//! Session attachment storage: raw bytes + JSON metadata on disk.
//!
//! Layout contract (shared with message attachment injection):
//! - `<OXSY_HOME>/attachments/<session_id>/<attachment_id>` — raw file bytes (`attachment_id` is a
//!   bare UUID v4 string, no extension).
//! - `<OXSY_HOME>/attachments/<session_id>/<attachment_id>.json` — metadata JSON:
//!   `{"id", "filename", "media_type", "kind", "size"}` where `kind` is `"image"` or `"file"`.
//!
//! `<OXSY_HOME>` is [`crate::config::oxsy_home_dir`] (falling back to `std::env::temp_dir()`).
//! Only the UUID is ever used as an on-disk file name; sanitized original names live in metadata.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use uuid::Uuid;

/// Maximum accepted upload size (20 MiB).
pub const MAX_ATTACHMENT_BYTES: usize = 20 * 1024 * 1024;
/// Maximum length (in characters) of the stored display filename.
pub const MAX_FILENAME_CHARS: usize = 120;

/// Metadata persisted to `<attachment_id>.json` (exact five-key contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub id: String,
    pub filename: String,
    pub media_type: String,
    pub kind: String,
    pub size: u64,
}

/// Root directory holding per-session attachment directories.
pub fn attachments_root() -> PathBuf {
    crate::config::oxsy_home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("attachments")
}

/// Directory for one session's attachments under `root` (`<root>/<session_id>`).
pub fn session_dir_in(root: &Path, session_id: &str) -> PathBuf {
    root.join(session_id)
}

/// Whether `file_id` is a safe attachment identifier: `[A-Za-z0-9-]`, 1..=64 chars (no dots/slashes).
pub fn is_valid_file_id(file_id: &str) -> bool {
    !file_id.is_empty()
        && file_id.len() <= 64
        && file_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Strip directory components (`/` and `\`), control characters and surrounding whitespace,
/// and cap length at [`MAX_FILENAME_CHARS`] characters. Never used as a disk file name.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_FILENAME_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "attachment".to_string()
    } else {
        trimmed.to_string()
    }
}

fn extension_lower(filename: &str) -> String {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    match base.rfind('.') {
        Some(idx) if idx + 1 < base.len() => base[idx + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// Basic MIME validity check (type/subtype, no whitespace or control/header characters).
pub fn is_valid_media_type(mime: &str) -> bool {
    let m = mime.trim();
    if m.is_empty() || m.len() > 200 || !m.contains('/') || m.starts_with('/') || m.ends_with('/') {
        return false;
    }
    !m.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
}

fn mime_from_extension(filename: &str) -> Option<&'static str> {
    let ext = extension_lower(filename);
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        "csv" => "text/csv",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "yaml" | "yml" => "text/yaml",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => return None,
    };
    Some(mime)
}

/// Resolve MIME type: caller-supplied valid non-empty `media_type` wins, else filename extension,
/// else `application/octet-stream`.
pub fn infer_media_type(filename: &str, provided: Option<&str>) -> String {
    if let Some(raw) = provided {
        let m = raw.trim();
        if !m.is_empty() && is_valid_media_type(m) {
            return m.to_string();
        }
    }
    mime_from_extension(filename)
        .unwrap_or("application/octet-stream")
        .to_string()
}

/// Whether `media_type` is one of the raster image types that may be served inline.
/// Returns the canonical lowercase MIME type; SVG/HTML/XML and all other types return `None`
/// and are forced to download instead.
pub fn inline_image_media_type(media_type: &str) -> Option<&'static str> {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        _ => None,
    }
}

fn is_dangerous_media_type(media_type: &str) -> bool {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/xml"
            | "application/xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "text/ecmascript"
            | "text/vbscript"
            | "application/x-shockwave-flash"
            | "application/x-httpd-php"
            | "application/x-msdownload"
            | "application/x-msdos-program"
            | "application/x-executable"
            | "application/x-dosexec"
            | "application/x-mach-binary"
            | "application/x-sh"
            | "application/x-shellscript"
            | "text/x-shellscript"
            | "application/java-archive"
            | "application/x-msi"
    )
}

fn is_dangerous_extension(ext: &str) -> bool {
    matches!(
        ext,
        "html"
            | "htm"
            | "xhtml"
            | "xht"
            | "shtml"
            | "svg"
            | "svgz"
            | "xml"
            | "xsl"
            | "xslt"
            | "js"
            | "mjs"
            | "cjs"
            | "swf"
            | "hta"
            | "htc"
            | "php"
            | "phtml"
            | "php3"
            | "php4"
            | "php5"
            | "php7"
            | "php8"
            | "jsp"
            | "jspx"
            | "asp"
            | "aspx"
            | "ashx"
            | "exe"
            | "dll"
            | "com"
            | "bat"
            | "cmd"
            | "scr"
            | "ps1"
            | "vbs"
            | "vbe"
            | "jar"
            | "msi"
            | "sh"
            | "bash"
    )
}

/// Whether an upload is obviously active web content or an executable (HTML / SVG / XML / JS /
/// server-side scripts / binaries). Such types are rejected at upload time; downloads also
/// force `attachment` + `application/octet-stream` for any non-raster type (legacy files).
pub fn is_dangerous_upload(filename: &str, provided_media_type: Option<&str>) -> bool {
    if provided_media_type.is_some_and(is_dangerous_media_type) {
        return true;
    }
    let resolved = infer_media_type(filename, provided_media_type);
    is_dangerous_media_type(&resolved) || is_dangerous_extension(&extension_lower(filename))
}

/// `"image"` when MIME starts with `image/` or extension is png/jpg/jpeg/gif/webp; else `"file"`.
pub fn kind_for(media_type: &str, filename: &str) -> &'static str {
    if media_type.trim().to_ascii_lowercase().starts_with("image/") {
        return "image";
    }
    match extension_lower(filename).as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" => "image",
        _ => "file",
    }
}

/// Atomically write `bytes` to `path` (temp file in the same directory + rename).
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!(".{fname}.part-{}", Uuid::new_v4().simple()));
    if let Err(e) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn absolute_display(path: PathBuf) -> PathBuf {
    std::fs::canonicalize(&path).unwrap_or(path)
}

/// Persist bytes + metadata for a validated session. Returns `(meta, absolute_data_path)`.
pub fn store_attachment(
    root: &Path,
    session_id: &str,
    filename: &str,
    media_type: Option<&str>,
    bytes: &[u8],
) -> Result<(AttachmentMeta, PathBuf), String> {
    crate::session::validate_session_id(session_id).map_err(|e| e.to_string())?;
    if bytes.is_empty() {
        return Err("empty attachment".to_string());
    }
    if bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err("attachment too large (max 20MB)".to_string());
    }
    let clean_name = sanitize_filename(filename);
    let mime = infer_media_type(&clean_name, media_type);
    let kind = kind_for(&mime, &clean_name).to_string();
    let id = Uuid::new_v4().to_string();
    let dir = session_dir_in(root, session_id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create attachment dir: {e}"))?;

    let data_path = dir.join(&id);
    atomic_write(&data_path, bytes).map_err(|e| format!("cannot write attachment: {e}"))?;

    let meta = AttachmentMeta {
        id: id.clone(),
        filename: clean_name,
        media_type: mime,
        kind,
        size: bytes.len() as u64,
    };
    let meta_bytes = serde_json::to_vec(&meta).map_err(|e| e.to_string())?;
    let meta_path = dir.join(format!("{id}.json"));
    if let Err(e) = atomic_write(&meta_path, &meta_bytes) {
        let _ = std::fs::remove_file(&data_path);
        return Err(format!("cannot write attachment metadata: {e}"));
    }
    Ok((meta, absolute_display(data_path)))
}

/// API JSON view of an attachment: only public metadata (`id`, `filename`, `media_type`,
/// `kind`, `size`). Local filesystem paths are never exposed to clients.
pub fn meta_json(meta: &AttachmentMeta) -> serde_json::Value {
    serde_json::json!({
        "id": meta.id,
        "filename": meta.filename,
        "media_type": meta.media_type,
        "kind": meta.kind,
        "size": meta.size,
    })
}

fn read_meta_file(dir: &Path, id: &str) -> Option<AttachmentMeta> {
    let raw = std::fs::read(dir.join(format!("{id}.json"))).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Load attachment bytes and response metadata (`media_type`, `filename`).
/// Missing data file yields `Ok(None)`. Invalid session/file ids yield `Err`.
pub fn load_attachment(
    root: &Path,
    session_id: &str,
    file_id: &str,
) -> Result<Option<(Vec<u8>, String, String)>, String> {
    crate::session::validate_session_id(session_id).map_err(|e| e.to_string())?;
    if !is_valid_file_id(file_id) {
        return Err("invalid file_id".to_string());
    }
    let dir = session_dir_in(root, session_id);
    let data_path = dir.join(file_id);
    if !data_path.is_file() {
        return Ok(None);
    }
    let bytes = match std::fs::read(&data_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read attachment: {e}")),
    };
    let meta = read_meta_file(&dir, file_id);
    let media_type = meta
        .as_ref()
        .map(|m| m.media_type.as_str())
        .filter(|m| is_valid_media_type(m))
        .unwrap_or("application/octet-stream")
        .to_string();
    let filename = meta
        .map(|m| m.filename)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| file_id.to_string());
    Ok(Some((bytes, media_type, filename)))
}

/// List stored attachments for a session (`.json` metadata whose data file exists), sorted by
/// mtime then id (ascending).
pub fn list_session_attachments(
    root: &Path,
    session_id: &str,
) -> Result<Vec<(AttachmentMeta, PathBuf)>, String> {
    crate::session::validate_session_id(session_id).map_err(|e| e.to_string())?;
    let dir = session_dir_in(root, session_id);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot list attachments: {e}")),
    };
    let mut found: Vec<(SystemTime, AttachmentMeta, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_file_id(stem) {
            continue;
        }
        let Some(meta) = read_meta_file(&dir, stem) else {
            continue;
        };
        if meta.id != stem {
            continue;
        }
        let data_path = dir.join(&meta.id);
        if !data_path.is_file() {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        found.push((mtime, meta, absolute_display(data_path)));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
    Ok(found.into_iter().map(|(_, m, p)| (m, p)).collect())
}

/// RFC 5987 percent-encoding for `filename*=UTF-8''...` header values.
pub fn percent_encode_filename(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;

    #[test]
    fn sanitize_filename_removes_paths_controls_and_truncates() {
        assert_eq!(sanitize_filename("../../evil.png"), "evil.png");
        assert_eq!(sanitize_filename("C:\\Users\\alice\\report.pdf"), "report.pdf");
        assert_eq!(sanitize_filename("a/b\\c\\图片 1.png"), "图片 1.png");
        assert_eq!(sanitize_filename("\u{0}\u{7}  hi\u{1b}.txt  "), "hi.txt");
        assert_eq!(sanitize_filename(".."), "attachment");
        assert_eq!(sanitize_filename("///"), "attachment");
        let long = "a".repeat(300) + ".png";
        assert_eq!(sanitize_filename(&long).chars().count(), MAX_FILENAME_CHARS);
    }

    #[test]
    fn media_type_and_kind_rules() {
        assert_eq!(infer_media_type("a.png", None), "image/png");
        assert_eq!(infer_media_type("a.JPG", None), "image/jpeg");
        assert_eq!(infer_media_type("a.md", None), "text/plain");
        assert_eq!(infer_media_type("a.csv", None), "text/csv");
        assert_eq!(infer_media_type("a.zip", None), "application/zip");
        assert_eq!(infer_media_type("a.unknownext", None), "application/octet-stream");
        assert_eq!(infer_media_type("a.txt", Some("application/pdf")), "application/pdf");
        assert_eq!(infer_media_type("a.png", Some("   ")), "image/png");
        assert_eq!(
            infer_media_type("a.txt", Some("text/plain\r\nX-Evil: 1")),
            "text/plain"
        );

        assert_eq!(kind_for("image/png", "a.bin"), "image");
        assert_eq!(kind_for("application/octet-stream", "a.gif"), "image");
        assert_eq!(kind_for("application/octet-stream", "a.webp"), "image");
        assert_eq!(kind_for("text/plain", "a.txt"), "file");
    }

    #[test]
    fn dangerous_upload_and_inline_raster_rules() {
        assert!(is_dangerous_upload("evil.html", None));
        assert!(is_dangerous_upload("evil.HTM", Some("image/png")));
        assert!(is_dangerous_upload("logo.svg", None));
        assert!(is_dangerous_upload("payload.svg", Some("image/svg+xml")));
        assert!(is_dangerous_upload("script.js", None));
        assert!(is_dangerous_upload("page", Some("text/html")));
        assert!(is_dangerous_upload("page", Some("text/html; charset=utf-8")));
        assert!(is_dangerous_upload("tool.exe", None));
        assert!(!is_dangerous_upload("photo.png", None));
        assert!(!is_dangerous_upload("notes.txt", None));
        assert!(!is_dangerous_upload("archive.zip", Some("application/zip")));

        assert_eq!(inline_image_media_type("image/png"), Some("image/png"));
        assert_eq!(inline_image_media_type("IMAGE/JPEG; foo=bar"), Some("image/jpeg"));
        assert_eq!(inline_image_media_type("image/webp"), Some("image/webp"));
        assert_eq!(inline_image_media_type("image/gif"), Some("image/gif"));
        assert_eq!(inline_image_media_type("image/svg+xml"), None);
        assert_eq!(inline_image_media_type("text/html"), None);
        assert_eq!(inline_image_media_type("image/bmp"), None);
    }

    #[test]
    fn file_id_and_percent_encoding() {
        let id = Uuid::new_v4().to_string();
        assert!(is_valid_file_id(&id));
        assert!(is_valid_file_id(&"a".repeat(64)));
        assert!(!is_valid_file_id(&"a".repeat(65)));
        assert!(!is_valid_file_id(".."));
        assert!(!is_valid_file_id("a.b"));
        assert!(!is_valid_file_id("a/b"));
        assert!(!is_valid_file_id(""));
        assert_eq!(
            percent_encode_filename("报告 v1.png"),
            "%E6%8A%A5%E5%91%8A%20v1.png"
        );
        assert_eq!(percent_encode_filename("a+b&c.png"), "a%2Bb%26c.png");
    }

    #[test]
    fn store_load_list_roundtrip_matches_disk_contract() {
        let dir = TempDir::new("att-store");
        let root = dir.path().join("attachments");
        let sid = "sess-test-1";

        let (m1, p1) = store_attachment(&root, sid, "../../pic.png", None, b"\x89PNG\r\n\x1a\nbytes")
            .unwrap();
        assert_eq!(m1.kind, "image");
        assert_eq!(m1.media_type, "image/png");
        assert_eq!(m1.filename, "pic.png");
        assert_eq!(m1.size, 13);
        assert!(Uuid::parse_str(&m1.id).is_ok());
        assert_eq!(
            p1.file_name().unwrap().to_string_lossy().to_string(),
            m1.id.as_str(),
            "data file name must be the bare uuid"
        );

        let sdir = session_dir_in(&root, sid);
        let raw_data = std::fs::read(sdir.join(&m1.id)).unwrap();
        assert_eq!(raw_data, b"\x89PNG\r\n\x1a\nbytes");
        let meta_raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(sdir.join(format!("{}.json", m1.id))).unwrap())
                .unwrap();
        let obj = meta_raw.as_object().unwrap();
        assert_eq!(obj.len(), 5, "metadata file has exact 5 keys: {obj:?}");
        assert_eq!(meta_raw["kind"], "image");
        assert_eq!(meta_raw["size"], 13);

        std::thread::sleep(std::time::Duration::from_millis(15));
        let (m2, _) = store_attachment(&root, sid, "notes.txt", None, b"hello world").unwrap();
        assert_eq!(m2.kind, "file");
        assert_eq!(m2.media_type, "text/plain");

        let loaded = load_attachment(&root, sid, &m1.id).unwrap().unwrap();
        assert_eq!(loaded.0, b"\x89PNG\r\n\x1a\nbytes");
        assert_eq!(loaded.1, "image/png");
        assert_eq!(loaded.2, "pic.png");

        assert!(load_attachment(&root, sid, "missing-file-id")
            .unwrap()
            .is_none());
        assert!(load_attachment(&root, sid, "..").is_err());
        assert!(load_attachment(&root, "..", &m1.id).is_err());

        let list = list_session_attachments(&root, sid).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].0.id, m1.id);
        assert_eq!(list[1].0.id, m2.id);
        let j = meta_json(&list[0].0);
        assert_eq!(j["id"], serde_json::json!(m1.id));
        assert_eq!(j.as_object().unwrap().len(), 5);
        assert!(j.get("path").is_none(), "absolute path must not be exposed: {j}");

        assert_eq!(list_session_attachments(&root, "other-sess").unwrap().len(), 0);
        assert!(list_session_attachments(&root, "..").is_err());
    }
}
