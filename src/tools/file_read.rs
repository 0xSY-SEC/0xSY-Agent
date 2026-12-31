//! `read` tool: read a text file and return it with `cat -n` style line numbers.
//!
//! Behavior (design doc §5 / §8):
//! - `file_path` may be absolute or relative to `ctx.cwd`.
//! - `offset` (1-based, default 1) and `limit` (default 2000 lines) page through large files.
//! - Lines longer than 2000 characters are truncated with a visible marker.
//! - Total output is capped at the context's `max_result_size_chars` (0 = unlimited) so a
//!   single read cannot flood the model; the trailing note tells the model which `offset`
//!   to use next.
//! - Local images (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp` or image magic bytes) up to 10 MiB
//!   are returned as multimodal image attachments for the model to view.
//! - PDF files (`.pdf` or `%PDF-` magic) extract text via `pdftotext` (poppler-utils) and can
//!   render pages to PNG via `pdftoppm` (`render: true`, or automatically for scanned PDFs).
//! - Missing files, directories, non-regular files, binary files (NUL bytes) and files over
//!   10 MiB produce clear messages (or a note) instead of garbage.
//! - Read-only and safe to run concurrently.

use crate::permissions::normalize_permission_subject_path;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolImage, ToolResult};
use crate::tools::util::{
    display_path, input_schema_for, read_line_capped, resolve_path, strip_line_ending, truncate_line,
};
use crate::traffic::base64_encode;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::Deserialize;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use uuid::Uuid;

/// Resolve `path` (already joined against the project cwd) to its final real location and
/// reject anything that ends up outside the project working directory.
///
/// Existing paths use `canonicalize`; missing targets and dangling symlinks are resolved
/// component-by-component with symlink expansion so `..` segments after a symlink cannot
/// escape, and a dangling symlink pointing outside is rejected before the write follows it.
pub(crate) fn resolve_confined_path(cwd: &Path, path: &Path) -> Result<PathBuf, String> {
    let cwd_real = std::fs::canonicalize(cwd)
        .map_err(|e| format!("cannot resolve project directory {}: {e}", cwd.display()))?;
    // A relative `cwd` can make `path` relative too; resolve against the process directory
    // so the final location is compared as an absolute path.
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot resolve current directory: {e}"))?
            .join(path)
    };
    let real = match std::fs::canonicalize(&absolute) {
        Ok(real) => real,
        Err(_) => resolve_real_path_fallback(&absolute).map_err(|e| {
            format!("cannot resolve path {}: {e}", path.display())
        })?,
    };
    if !real.starts_with(&cwd_real) {
        return Err(format!(
            "path is outside the project directory (路径超出了项目目录): {} resolves to {}, which is not inside {}",
            path.display(),
            real.display(),
            cwd_real.display()
        ));
    }
    Ok(real)
}

/// Resolve a path that may not exist (or be a dangling symlink) by walking components and
/// expanding symlinks; once a component is missing the remainder is resolved lexically.
fn resolve_real_path_fallback(path: &Path) -> std::io::Result<PathBuf> {
    resolve_real_path_inner(path, 0)
}

fn resolve_real_path_inner(path: &Path, depth: usize) -> std::io::Result<PathBuf> {
    if depth > 40 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "too many levels of symbolic links",
        ));
    }
    let comps: Vec<std::path::Component<'_>> = path.components().collect();
    let mut cur = PathBuf::new();
    let mut idx = 0usize;
    while idx < comps.len() {
        match comps[idx] {
            std::path::Component::Prefix(prefix) => {
                cur = PathBuf::from(prefix.as_os_str());
            }
            std::path::Component::RootDir => {
                cur.push(std::path::Component::RootDir.as_os_str());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                cur.pop();
            }
            std::path::Component::Normal(name) => {
                let candidate = cur.join(name);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let link = std::fs::read_link(&candidate)?;
                        let mut tail = PathBuf::new();
                        for rest in &comps[idx + 1..] {
                            tail.push(rest.as_os_str());
                        }
                        let base = if link.is_absolute() { link } else { cur.join(link) };
                        let next = if tail.as_os_str().is_empty() { base } else { base.join(tail) };
                        return resolve_real_path_inner(&next, depth + 1);
                    }
                    Ok(_) => cur.push(name),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        cur.push(name);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        idx += 1;
    }
    Ok(cur)
}

/// `~` / `~/...` always refers to the user's home directory (outside the project cwd).
pub(crate) fn is_tilde_path(raw: &str) -> bool {
    let raw = raw.trim();
    raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\")
}

/// Default number of lines returned when `limit` is omitted.
pub const DEFAULT_READ_LIMIT: usize = 2000;
/// Lines longer than this many characters are truncated.
const MAX_LINE_CHARS: usize = 2000;
/// Bytes buffered per physical line; the remainder of an even longer line is skipped.
const MAX_LINE_BYTES: usize = 64 * 1024;
/// Files larger than this get a "large file" note in the output.
const LARGE_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum local image file size accepted for inline viewing (10 MiB).
const MAX_IMAGE_BYTES: u64 = 10 * 1024 * 1024;
/// Default character budget for extracted PDF text.
const DEFAULT_PDF_TEXT_CHARS: usize = 30_000;

pub const READ_DESCRIPTION: &str = "Read a text file from the filesystem and return its contents with `cat -n` style \
line numbers (right-aligned number, a tab, then the line text; numbering is 1-based). \
`file_path` is required and may be absolute or relative to the working directory. By default the \
first 2000 lines are returned; use `offset` (1-based line number to start at, default 1) and \
`limit` (maximum number of lines to return, default 2000) to page through longer files. \
Lines longer than 2000 characters are truncated with a marker, and the output is capped at the \
result size budget; when lines are cut off, the last output line is a bracketed note that says \
which `offset` to use to continue reading. Local image files (`.png`, `.jpg`, `.jpeg`, `.gif`, \
`.webp` by extension or magic bytes, up to 10 MiB) are attached directly for you to view (line \
offset/limit are ignored). PDF files (`.pdf` or `%PDF-` header) have their text extracted with \
`pdftotext` (optional `pages` such as `\"1-3\"` or `\"2\"`, text capped at 30,000 characters by default \
and scaled by `limit`); pass `render: true` to also render pages to PNG images via `pdftoppm`, and \
scanned PDFs without an extractable text layer automatically render their first pages for viewing. \
Other binary files (containing NUL bytes) are rejected, directories are rejected (use `glob`, `grep` \
or `bash` with `ls` for those), and text files larger than 10 MiB get a note suggesting \
offset/limit or `grep`. Prefer this tool over `bash` (cat/head/sed) for reading files.";

/// Input schema for the `read` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadInput {
    /// Absolute path, or path relative to the working directory, of the file to read.
    pub file_path: String,
    /// 1-based line number to start reading from. Defaults to 1 (text files only).
    pub offset: Option<usize>,
    /// Maximum number of lines to return (text files; also scales the PDF text budget). Defaults to 2000.
    pub limit: Option<usize>,
    /// PDF page range to read, e.g. `"1-3"` or `"2"` (digits, '-', ',' and whitespace only).
    pub pages: Option<String>,
    /// For PDF files: render pages to PNG images and attach them (default false).
    pub render: Option<bool>,
}

/// The `read` tool.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReadTool;

impl ReadTool {
    pub fn new() -> Self {
        Self
    }
}

fn read_error(shown_path: &str, reason: &str, message: String) -> ToolResult {
    ToolResult::error(message).with_summary(format!("read {shown_path} → {reason}"))
}

fn image_ext_mime(ext_lower: &str) -> Option<&'static str> {
    match ext_lower {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        _ => None,
    }
}

fn sniff_image_mime(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x89PNG") {
        Some("image/png")
    } else if head.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if head.starts_with(b"GIF8") {
        Some("image/gif")
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

async fn read_local_image(
    path: &Path,
    shown_path: &str,
    ext_lower: &str,
    file_len: u64,
) -> Result<ToolResult, ToolError> {
    if file_len > MAX_IMAGE_BYTES {
        return Ok(read_error(
            shown_path,
            "image too large",
            format!(
                "read: image {} is too large ({file_len} bytes); maximum supported image size is 10MB (10 MiB).",
                path.display()
            ),
        ));
    }
    let bytes = match tokio::fs::read(path).await {
        Ok(b) => b,
        Err(e) => {
            return Ok(read_error(
                shown_path,
                "read error",
                format!("read: failed to read image {}: {e}", path.display()),
            ));
        }
    };
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Ok(read_error(
            shown_path,
            "image too large",
            format!(
                "read: image {} is too large ({} bytes); maximum supported image size is 10MB (10 MiB).",
                path.display(),
                bytes.len()
            ),
        ));
    }
    let mime = sniff_image_mime(&bytes)
        .or_else(|| image_ext_mime(ext_lower))
        .unwrap_or("application/octet-stream");
    let size = bytes.len();
    let b64 = base64_encode(&bytes);
    Ok(ToolResult::text_and_images(
        format!(
            "Image {shown_path} ({mime}): read {size} bytes. The image is attached for you to view."
        ),
        vec![ToolImage::new(mime, b64)],
    )
    .with_summary(format!("read image {shown_path}")))
}

fn parse_page_range(raw: &str) -> Result<Option<(u32, u32)>, String> {
    if raw.trim().is_empty() {
        return Err("read: `pages` must not be blank when provided".to_string());
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_digit() || c == '-' || c == ',' || c.is_whitespace())
    {
        return Err(
            "read: `pages` may only contain digits, '-', ',' and whitespace (e.g. \"1-3\" or \"2\")"
                .to_string(),
        );
    }
    let mut min_a: Option<u32> = None;
    let mut max_b: Option<u32> = None;
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err("read: `pages` contains an empty range segment".to_string());
        }
        let pieces: Vec<&str> = p.split('-').map(str::trim).collect();
        let (a, b) = match pieces.as_slice() {
            [single] => {
                let n: u32 = single
                    .parse()
                    .map_err(|_| format!("read: invalid page number {single:?} in `pages`"))?;
                (n, n)
            }
            [start, end] => {
                let a: u32 = start
                    .parse()
                    .map_err(|_| format!("read: invalid start page {start:?} in `pages`"))?;
                let b: u32 = end
                    .parse()
                    .map_err(|_| format!("read: invalid end page {end:?} in `pages`"))?;
                (a, b)
            }
            _ => return Err(format!("read: invalid page range {p:?} in `pages`")),
        };
        if a < 1 || b < a {
            return Err(format!(
                "read: `pages` range {p:?} must be 1-based with start <= end"
            ));
        }
        min_a = Some(min_a.map_or(a, |cur| cur.min(a)));
        max_b = Some(max_b.map_or(b, |cur| cur.max(b)));
    }
    Ok(match (min_a, max_b) {
        (Some(a), Some(b)) => Some((a, b)),
        _ => None,
    })
}

async fn run_tool_capture(
    program: &str,
    args: &[String],
    timeout_dur: Duration,
) -> std::io::Result<Option<std::process::Output>> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match tokio::time::timeout(timeout_dur, cmd.output()).await {
        Ok(res) => res.map(Some),
        Err(_) => Ok(None),
    }
}

async fn pdf_total_pages(pdf_arg: &str, timeout_dur: Duration) -> Option<usize> {
    let args = vec![pdf_arg.to_string()];
    let out = run_tool_capture("pdfinfo", &args, timeout_dur).await.ok().flatten()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pages:") {
            if let Ok(n) = rest.trim().parse::<usize>() {
                if n > 0 {
                    return Some(n);
                }
            }
        }
    }
    None
}

async fn render_pdf_pages(
    pdf_arg: &str,
    range: (u32, u32),
    timeout_dur: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    let (first, last) = range;
    let tmp_dir = std::env::temp_dir().join(format!("oxsy-pdf-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("cannot create temporary render directory: {e}"))?;
    let prefix = tmp_dir.join("page").to_string_lossy().into_owned();
    let args: Vec<String> = vec![
        "-png".into(),
        "-r".into(),
        "110".into(),
        "-f".into(),
        first.to_string(),
        "-l".into(),
        last.to_string(),
        pdf_arg.to_string(),
        prefix,
    ];
    let out = match run_tool_capture("pdftoppm", &args, timeout_dur).await {
        Ok(Some(out)) => out,
        Ok(None) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(format!(
                "pdftoppm timed out after {}s",
                timeout_dur.as_secs().max(1)
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(
                "PDF page rendering requires poppler-utils (pdftoppm), which was not found on PATH."
                    .to_string(),
            );
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(format!("failed to run pdftoppm: {e}"));
        }
    };

    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&tmp_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_prefix("page-").and_then(|s| s.strip_suffix(".png")) else {
                continue;
            };
            let num: u32 = stem.parse().unwrap_or(u32::MAX);
            found.push((num, entry.path()));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut pages = Vec::new();
    for (_, p) in found {
        if let Ok(bytes) = std::fs::read(&p) {
            if !bytes.is_empty() {
                pages.push(bytes);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    if pages.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let status = out
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        return Err(if stderr.is_empty() {
            format!("pdftoppm exited with status {status} and produced no page images")
        } else {
            format!("pdftoppm failed (status {status}): {stderr}")
        });
    }
    Ok(pages)
}

async fn read_pdf_file(
    path: &Path,
    shown_path: &str,
    pages_range: Option<(u32, u32)>,
    render: bool,
    limit: Option<usize>,
    ctx: &ToolContext,
) -> Result<ToolResult, ToolError> {
    let timeout_dur = Duration::from_millis(ctx.bash_timeout_ms.clamp(1_000, 30_000));
    let pdf_arg = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let mut args: Vec<String> = vec!["-layout".into(), "-enc".into(), "UTF-8".into()];
    if let Some((a, b)) = pages_range {
        args.push("-f".into());
        args.push(a.to_string());
        args.push("-l".into());
        args.push(b.to_string());
    }
    args.push(pdf_arg.clone());
    args.push("-".to_string());

    let text_out = match run_tool_capture("pdftotext", &args, timeout_dur).await {
        Ok(Some(out)) => out,
        Ok(None) => {
            return Ok(read_error(
                shown_path,
                "pdftotext timeout",
                format!(
                    "read: pdftotext timed out after {}s while extracting text from {shown_path}",
                    timeout_dur.as_secs().max(1)
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(read_error(
                shown_path,
                "poppler-utils missing",
                format!(
                    "PDF text extraction requires poppler-utils (pdftotext), which is not installed on PATH. Install poppler-utils to read PDF {}.",
                    path.display()
                ),
            ));
        }
        Err(e) => {
            return Ok(read_error(
                shown_path,
                "pdftotext error",
                format!("read: failed to run pdftotext for {shown_path}: {e}"),
            ));
        }
    };

    let stderr = String::from_utf8_lossy(&text_out.stderr).trim().to_string();
    let raw_text = String::from_utf8_lossy(&text_out.stdout)
        .replace('\u{0c}', "\n")
        .replace("\r\n", "\n");
    let trimmed = raw_text.trim();
    let meaningful_chars = trimmed.chars().filter(|c| !c.is_whitespace()).count();

    if !text_out.status.success() && meaningful_chars == 0 && !render {
        let detail = if stderr.is_empty() {
            String::new()
        } else {
            format!(": {stderr}")
        };
        return Ok(read_error(
            shown_path,
            "pdftotext failed",
            format!(
                "read: pdftotext could not extract text from {shown_path}{detail}. If this is a scanned or image-only PDF, pass render=true to view its pages as images."
            ),
        ));
    }

    let budget = match limit {
        Some(l) => l.saturating_mul(30).clamp(1_000, DEFAULT_PDF_TEXT_CHARS),
        None => {
            if ctx.max_result_size_chars == 0 {
                DEFAULT_PDF_TEXT_CHARS
            } else {
                ctx.max_result_size_chars.min(DEFAULT_PDF_TEXT_CHARS)
            }
        }
    };
    let (body_text, truncated) = if trimmed.chars().count() > budget {
        (trimmed.chars().take(budget).collect::<String>(), true)
    } else {
        (trimmed.to_string(), false)
    };

    let scanned_auto = !render && meaningful_chars < 10;
    let page_desc = match pages_range {
        Some((a, b)) if a == b => format!(", page {a}"),
        Some((a, b)) => format!(", pages {a}-{b}"),
        None => String::new(),
    };
    let total_pages = pdf_total_pages(&pdf_arg, timeout_dur).await;
    let header = match total_pages {
        Some(n) => format!("[PDF: {shown_path} — {n} page(s) total{page_desc}]"),
        None => format!("[PDF: {shown_path}{page_desc}]"),
    };

    let mut images: Vec<ToolImage> = Vec::new();
    let mut render_range_used: Option<(u32, u32)> = None;
    let mut render_note: Option<String> = None;

    if render || scanned_auto {
        let rrange = if render {
            pages_range
                .map(|(a, b)| (a, b.min(a.saturating_add(9))))
                .unwrap_or((1, 3))
        } else {
            pages_range
                .map(|(a, b)| (a, b.min(a.saturating_add(1))))
                .unwrap_or((1, 2))
        };
        match render_pdf_pages(&pdf_arg, rrange, timeout_dur).await {
            Ok(pages_bytes) => {
                render_range_used = Some(rrange);
                for b in pages_bytes {
                    images.push(ToolImage::new("image/png", base64_encode(&b)));
                }
            }
            Err(e) => {
                if body_text.is_empty() {
                    return Ok(read_error(
                        shown_path,
                        "PDF render failed",
                        format!("read: failed to render PDF {shown_path} to images: {e}"),
                    ));
                }
                render_note = Some(format!("[Note: PDF page rendering failed: {e}]"));
            }
        }
    }

    let out_text = if scanned_auto && !images.is_empty() {
        let range_msg = if pages_range.is_none() {
            "该 PDF 无可提取文本层（可能为扫描件），已渲染前两页图片供查看"
        } else {
            "该 PDF 无可提取文本层（可能为扫描件），已渲染对应页码的图片供查看"
        };
        format!(
            "{header}\n{range_msg}（本次渲染并附上 {} 张 PNG 图片，可直接查看页面内容；如需更多页请传 render=true 与 pages=\"a-b\"）。\n(Scanned/image-only PDF: attached {} rendered page image(s) for you to view. Pass render=true and pages to render more pages.)",
            images.len(),
            images.len()
        )
    } else {
        let mut s = String::new();
        s.push_str(&header);
        if !body_text.is_empty() {
            s.push_str("\n\n");
            s.push_str(&body_text);
        }
        if truncated {
            s.push_str(&format!(
                "\n\n… [PDF text truncated at {budget} chars; pass pages=\"a-b\" or a smaller limit to narrow the range.]"
            ));
        }
        if render {
            if !images.is_empty() {
                if let Some((a, b)) = render_range_used {
                    s.push_str(&format!(
                        "\n\nRendered pages {a}-{b} ({} PNG image{} attached for you to view).",
                        images.len(),
                        if images.len() == 1 { "" } else { "s" }
                    ));
                }
            } else if !body_text.is_empty() {
                s.push_str("\n\n[Note: render=true was requested but no page images were produced.]");
            }
        }
        if let Some(note) = render_note {
            s.push_str("\n\n");
            s.push_str(&note);
        }
        if body_text.is_empty() && images.is_empty() {
            s.push_str("\n(No extractable text in the selected page range.)");
        }
        s
    };

    let summary = if images.is_empty() {
        format!("read pdf {shown_path}")
    } else {
        format!(
            "read pdf {shown_path} (+{} image{})",
            images.len(),
            if images.len() == 1 { "" } else { "s" }
        )
    };
    let out_text = crate::logs::redact_text(&out_text);
    Ok(ToolResult::text_and_images(out_text, images).with_summary(summary))
}

#[async_trait]
impl Tool for ReadTool {
    fn name(&self) -> &str {
        "read"
    }

    fn description(&self) -> &str {
        READ_DESCRIPTION
    }

    fn input_schema(&self) -> serde_json::Value {
        input_schema_for::<ReadInput>()
    }

    fn is_read_only(&self, _input: &serde_json::Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &serde_json::Value) -> bool {
        true
    }

    fn validate_input(&self, input: &serde_json::Value, _ctx: &ToolContext) -> Result<(), String> {
        match input.get("file_path").and_then(serde_json::Value::as_str) {
            Some(path) if !path.trim().is_empty() => Ok(()),
            Some(_) => Err("read: `file_path` must not be empty".to_string()),
            None => Err("read: `file_path` is required and must be a string".to_string()),
        }
    }

    fn permission_subject(&self, input: &serde_json::Value) -> Option<String> {
        input
            .get("file_path")
            .and_then(serde_json::Value::as_str)
            .map(normalize_permission_subject_path)
            .filter(|path| !path.is_empty())
    }

    async fn call(&self, input: serde_json::Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed: ReadInput = serde_json::from_value(input)
            .map_err(|e| ToolError::new(format!("invalid input for read: {e}")))?;
        let raw_path = parsed.file_path.trim();
        if raw_path.is_empty() {
            return Err(ToolError::new("read: `file_path` must not be empty"));
        }
        let offset = parsed.offset.unwrap_or(1);
        if offset == 0 {
            return Err(ToolError::new("read: `offset` is 1-based and must be at least 1"));
        }
        let limit = parsed.limit.unwrap_or(DEFAULT_READ_LIMIT);
        if limit == 0 {
            return Err(ToolError::new("read: `limit` must be at least 1"));
        }
        let pages_range = match parsed.pages.as_deref() {
            Some(raw) => parse_page_range(raw).map_err(ToolError::new)?,
            None => None,
        };
        let render_pages = parsed.render.unwrap_or(false);

        let path = resolve_path(&ctx.cwd, raw_path);
        let shown_path = display_path(&path, &ctx.cwd);
        let real_path = match if is_tilde_path(raw_path) {
            Err(format!(
                "path is outside the project directory (路径超出了项目目录): `{raw_path}` refers to the home directory"
            ))
        } else {
            resolve_confined_path(&ctx.cwd, &path)
        } {
            Ok(real) => real,
            Err(msg) => {
                return Ok(read_error(
                    &shown_path,
                    "outside project directory",
                    format!("read: access denied for `{raw_path}`: {msg}"),
                ));
            }
        };

        let meta = match std::fs::metadata(&real_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(read_error(
                    &shown_path,
                    "not found",
                    format!(
                        "read: file not found: {raw_path} (resolved to {}). Check the path or use the glob tool to locate the file.",
                        path.display()
                    ),
                ));
            }
            Err(e) => {
                return Ok(read_error(
                    &shown_path,
                    "cannot access",
                    format!("read: cannot access {}: {e}", path.display()),
                ));
            }
        };
        if meta.is_dir() {
            return Ok(read_error(
                &shown_path,
                "is a directory",
                format!(
                    "read: {} is a directory, not a file. Use the glob or grep tool (or `bash` with `ls`) to inspect directories.",
                    path.display()
                ),
            ));
        }
        if !meta.is_file() {
            return Ok(read_error(
                &shown_path,
                "not a regular file",
                format!("read: {} is not a regular file.", path.display()),
            ));
        }
        let file = match File::open(&real_path) {
            Ok(file) => file,
            Err(e) => {
                return Ok(read_error(
                    &shown_path,
                    "cannot open",
                    format!("read: cannot open {}: {e}", path.display()),
                ));
            }
        };
        let file_len = meta.len();
        let mut reader = BufReader::new(file);

        // Sniff the first buffered block for magic bytes and NUL bytes (binary detection).
        let head = match reader.fill_buf() {
            Ok(head) => head,
            Err(e) => {
                return Ok(read_error(
                    &shown_path,
                    "read error",
                    format!("read: failed to read {}: {e}", path.display()),
                ));
            }
        };
        let ext_lower = real_path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let magic_img = sniff_image_mime(head);
        let ext_img = image_ext_mime(&ext_lower).is_some();
        if magic_img.is_some() || ext_img {
            drop(reader);
            return read_local_image(&real_path, &shown_path, &ext_lower, file_len).await;
        }
        if ext_lower == "pdf" || head.starts_with(b"%PDF-") {
            drop(reader);
            return read_pdf_file(&real_path, &shown_path, pages_range, render_pages, parsed.limit, ctx)
                .await;
        }
        if head.contains(&0) {
            return Ok(read_error(
                &shown_path,
                "binary file",
                format!(
                    "read: {} appears to be a binary file (contains a NUL byte); the read tool only supports text files. Use `bash` (e.g. `file`, `head -c`, `xxd`) to inspect binary data.",
                    path.display()
                ),
            ));
        }

        let char_budget =
            if ctx.max_result_size_chars == 0 { usize::MAX } else { ctx.max_result_size_chars };
        let mut out = String::new();
        let mut out_chars = 0usize;
        let mut line_no = 0usize;
        let mut shown = 0usize;
        let mut last_shown = 0usize;
        let mut hit_more = false;
        let mut hit_budget = false;
        let mut buf: Vec<u8> = Vec::new();

        loop {
            let read = match read_line_capped(&mut reader, &mut buf, MAX_LINE_BYTES) {
                Ok(n) => n,
                Err(e) => {
                    return Ok(read_error(
                        &shown_path,
                        "read error",
                        format!("read: failed to read {}: {e}", path.display()),
                    ));
                }
            };
            if read == 0 {
                break;
            }
            line_no += 1;
            if line_no < offset {
                continue;
            }
            if shown >= limit {
                // Peeked at one more line: there is more to read after this range.
                hit_more = true;
                break;
            }
            if buf.contains(&0) {
                return Ok(read_error(
                    &shown_path,
                    "binary file",
                    format!(
                        "read: {} appears to be a binary file (NUL byte at line {line_no}); the read tool only supports text files.",
                        path.display()
                    ),
                ));
            }
            let text = String::from_utf8_lossy(strip_line_ending(&buf));
            let text = truncate_line(&text, MAX_LINE_CHARS);
            let entry = format!("{line_no:>6}\t{text}\n");
            let entry_chars = entry.chars().count();
            if out_chars.saturating_add(entry_chars) > char_budget {
                let remaining = char_budget.saturating_sub(out_chars);
                if shown == 0 {
                    // The first line itself may exceed the budget: keep a truncated prefix
                    // (bounded by the remaining budget) and mark the budget hit below.
                    if remaining > 0 {
                        let prefix: String = entry.chars().take(remaining).collect();
                        out.push_str(&prefix);
                    }
                    shown += 1;
                    last_shown = line_no;
                }
                hit_budget = true;
                break;
            }
            out.push_str(&entry);
            out_chars += entry_chars;
            shown += 1;
            last_shown = line_no;
        }

        if shown == 0 {
            if line_no == 0 {
                if offset > 1 {
                    return Ok(read_error(
                        &shown_path,
                        "offset out of range",
                        format!(
                            "read: offset {offset} is beyond the end of the file ({} is empty).",
                            path.display()
                        ),
                    ));
                }
                return Ok(ToolResult::ok("(empty file)")
                    .with_summary(format!("read {shown_path} → empty file")));
            }
            return Ok(read_error(
                &shown_path,
                "offset out of range",
                format!(
                    "read: offset {offset} is beyond the end of the file ({} has {line_no} line{}).",
                    path.display(),
                    if line_no == 1 { "" } else { "s" }
                ),
            ));
        }

        if hit_more || hit_budget {
            let next_offset = last_shown + 1;
            let reason = if hit_budget {
                format!("output truncated at {char_budget} chars")
            } else {
                "more lines follow".to_string()
            };
            out.push_str(&format!(
                "… [showing lines {offset}-{last_shown}; {reason}; call read again with offset={next_offset}.]\n"
            ));
        }
        if file_len > LARGE_FILE_BYTES {
            out.push_str(&format!(
                "… [note: large file ({file_len} bytes); showing lines {offset}-{last_shown}. Use offset/limit or grep to inspect specific parts.]\n"
            ));
        }

        let mut summary = format!("read {shown_path} → lines {offset}-{last_shown}");
        if hit_more || hit_budget {
            summary.push_str(" (truncated)");
        }
        // Redact credentials/secrets in the content returned to the model; the file on disk
        // is never modified.
        let out = crate::logs::redact_text(&out);
        Ok(ToolResult::ok(out).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::util::test_support::TempDir;
    use serde_json::json;

    #[tokio::test]
    async fn reads_file_with_cat_n_line_numbers() {
        let dir = TempDir::new("read");
        let ctx = dir.ctx();
        std::fs::write(dir.path().join("a.rs"), "alpha\nbeta\ngamma\n").unwrap();

        let result = ReadTool::new().call(json!({"file_path": "a.rs"}), &ctx).await.unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(
            result.content,
            "     1\talpha\n     2\tbeta\n     3\tgamma\n",
            "content: {}",
            result.content
        );
        let summary = result.summary.unwrap();
        assert_eq!(summary, "read a.rs → lines 1-3");

        // Absolute paths work too, and no trailing newline in the file still counts as a line.
        let abs = dir.path().join("b.txt");
        std::fs::write(&abs, "one\ntwo").unwrap();
        let result = ReadTool::new()
            .call(json!({"file_path": abs.to_string_lossy()}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.content, "     1\tone\n     2\ttwo\n");
        assert_eq!(result.summary.unwrap(), "read b.txt → lines 1-2");
    }

    #[tokio::test]
    async fn offset_and_limit_page_through_a_file() {
        let dir = TempDir::new("read");
        let ctx = dir.ctx();
        let lines: Vec<String> = (1..=10).map(|i| format!("line-{i}")).collect();
        std::fs::write(dir.path().join("many.txt"), lines.join("\n") + "\n").unwrap();

        let result = ReadTool::new()
            .call(json!({"file_path": "many.txt", "offset": 3, "limit": 2}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.starts_with("     3\tline-3\n     4\tline-4\n"), "{}", result.content);
        assert!(result.content.contains("offset=5"), "{}", result.content);
        assert!(!result.content.contains("line-5\t"), "{}", result.content);
        assert!(!result.content.contains("line-1\n"), "{}", result.content);
        assert_eq!(result.summary.unwrap(), "read many.txt → lines 3-4 (truncated)");

        // Reading the exact tail does not claim more lines follow.
        let result = ReadTool::new()
            .call(json!({"file_path": "many.txt", "offset": 9, "limit": 2}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.content, "     9\tline-9\n    10\tline-10\n", "{}", result.content);
        assert!(!result.content.contains("offset="), "{}", result.content);

        // Offset past the end is a clear error.
        let result = ReadTool::new()
            .call(json!({"file_path": "many.txt", "offset": 11, "limit": 2}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("beyond the end of the file"), "{}", result.content);
        assert!(result.content.contains("10 lines"), "{}", result.content);
    }

    #[tokio::test]
    async fn missing_directory_binary_and_empty_files_are_reported_clearly() {
        let dir = TempDir::new("read");
        let ctx = dir.ctx();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("bin.dat"), [b'a', 0, b'b', b'\n']).unwrap();
        std::fs::write(dir.path().join("empty.txt"), "").unwrap();

        let missing = ReadTool::new()
            .call(json!({"file_path": "nope.txt"}), &ctx)
            .await
            .unwrap();
        assert!(missing.is_error);
        assert!(missing.content.contains("not found"), "{}", missing.content);
        assert!(missing.content.contains("nope.txt"), "{}", missing.content);

        let directory = ReadTool::new()
            .call(json!({"file_path": "sub"}), &ctx)
            .await
            .unwrap();
        assert!(directory.is_error);
        assert!(directory.content.contains("is a directory"), "{}", directory.content);

        let binary = ReadTool::new()
            .call(json!({"file_path": "bin.dat"}), &ctx)
            .await
            .unwrap();
        assert!(binary.is_error);
        assert!(binary.content.contains("binary"), "{}", binary.content);
        assert!(binary.content.contains("NUL"), "{}", binary.content);

        let empty = ReadTool::new()
            .call(json!({"file_path": "empty.txt"}), &ctx)
            .await
            .unwrap();
        assert!(!empty.is_error);
        assert!(empty.content.contains("empty"), "{}", empty.content);

        // Invalid arguments are hard errors.
        assert!(ReadTool::new().call(json!({"file_path": "x", "offset": 0}), &ctx).await.is_err());
        assert!(ReadTool::new().call(json!({"file_path": "x", "limit": 0}), &ctx).await.is_err());
        assert!(ReadTool::new().call(json!({"file_path": "  "}), &ctx).await.is_err());
        assert!(ReadTool::new().call(json!({}), &ctx).await.is_err());
    }

    #[tokio::test]
    async fn long_lines_and_result_budget_are_truncated_with_markers() {
        let dir = TempDir::new("read");
        let mut ctx = dir.ctx();
        let long_line = "x".repeat(2500);
        std::fs::write(dir.path().join("long.txt"), format!("{long_line}\nshort\n")).unwrap();

        let result = ReadTool::new()
            .call(json!({"file_path": "long.txt"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("… [line truncated; 2500 chars]"), "{}", result.content);
        assert!(result.content.contains("short\n"), "{}", result.content);

        // A small result budget stops early and tells the model where to resume.
        let lines: Vec<String> = (1..=50).map(|i| format!("row-{i:02}")).collect();
        std::fs::write(dir.path().join("rows.txt"), lines.join("\n") + "\n").unwrap();
        ctx.max_result_size_chars = 100;
        let result = ReadTool::new()
            .call(json!({"file_path": "rows.txt"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error);
        assert!(result.content.contains("output truncated at 100 chars"), "{}", result.content);
        assert!(result.content.contains("offset="), "{}", result.content);
        assert!(result.content.starts_with("     1\trow-01\n"), "{}", result.content);
        assert!(!result.content.contains("row-50"), "{}", result.content);

        // A first line larger than the budget is truncated to the remaining budget and marked.
        let mut tiny_ctx = dir.ctx();
        tiny_ctx.max_result_size_chars = 12;
        let result = ReadTool::new()
            .call(json!({"file_path": "long.txt"}), &tiny_ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("output truncated at 12 chars"), "{}", result.content);
        assert!(result.content.contains("offset=2"), "{}", result.content);
        assert!(!result.content.contains("short"), "{}", result.content);
        let prefix: String = result.content.chars().take(12).collect();
        assert_eq!(prefix, "     1\txxxxx", "content: {}", result.content);
        assert_eq!(result.summary.unwrap(), "read long.txt → lines 1-1 (truncated)");
    }

    fn relative_sibling_path(project: &TempDir, target: &Path) -> String {
        let base = project.path().parent().expect("temp dir has a parent");
        let rel = target.strip_prefix(base).expect("target under same temp root");
        format!("../{}", rel.to_string_lossy().replace('\\', "/"))
    }

    #[tokio::test]
    async fn rejects_paths_outside_project_directory_and_allows_in_project_symlinks() {
        let dir = TempDir::new("read-confine");
        let outside = TempDir::new("read-outside");
        let ctx = dir.ctx();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "TOPSECRET-OUTSIDE\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".0xsy")).unwrap();
        std::fs::write(dir.path().join(".0xsy/data.txt"), "internal\n").unwrap();
        std::fs::write(dir.path().join("inside.txt"), "inside\n").unwrap();
        let tool = ReadTool::new();

        // Absolute path outside the project directory.
        let result = tool
            .call(json!({"file_path": secret.to_string_lossy()}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error, "content: {}", result.content);
        assert!(result.content.contains("outside the project directory"), "{}", result.content);
        assert!(result.content.contains("路径超出了项目目录"), "{}", result.content);
        assert!(!result.content.contains("TOPSECRET-OUTSIDE"), "{}", result.content);

        // Relative path with `..` escaping the project directory.
        let rel = relative_sibling_path(&dir, &secret);
        let result = tool.call(json!({"file_path": rel}), &ctx).await.unwrap();
        assert!(result.is_error, "content: {}", result.content);
        assert!(result.content.contains("outside the project directory"), "{}", result.content);
        assert!(!result.content.contains("TOPSECRET-OUTSIDE"), "{}", result.content);

        // `..` that returns inside is still inside and allowed.
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/../inside.txt"), "inside\n").unwrap();
        let result = tool.call(json!({"file_path": "sub/../inside.txt"}), &ctx).await.unwrap();
        assert!(!result.is_error, "content: {}", result.content);

        // Project-local `.0xsy` data directory is allowed.
        let result = tool.call(json!({"file_path": ".0xsy/data.txt"}), &ctx).await.unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("internal"), "{}", result.content);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlink inside pointing outside (file).
            symlink(&secret, dir.path().join("link-out.txt")).unwrap();
            let result = tool.call(json!({"file_path": "link-out.txt"}), &ctx).await.unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
            assert!(!result.content.contains("TOPSECRET-OUTSIDE"), "{}", result.content);

            // Symlink directory inside pointing outside.
            symlink(outside.path(), dir.path().join("link-dir")).unwrap();
            let result = tool.call(json!({"file_path": "link-dir/secret.txt"}), &ctx).await.unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
            assert!(!result.content.contains("TOPSECRET-OUTSIDE"), "{}", result.content);

            // Symlink with `..` after it must be judged by the final real location.
            symlink(outside.path(), dir.path().join("link-dir2")).unwrap();
            let rel_escape = "link-dir2/../".to_string() + outside.path().file_name().unwrap().to_string_lossy().as_ref() + "/secret.txt";
            symlink(dir.path().join("sub"), dir.path().join("link-deep")).unwrap();
            let _ = rel_escape;
            symlink(outside.path(), dir.path().join("line-out")).unwrap();
            let raw = format!("line-out/../{}/secret.txt", outside.path().file_name().unwrap().to_string_lossy());
            let result = tool.call(json!({"file_path": raw}), &ctx).await.unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);

            // Symlink inside pointing to a file inside the project is allowed.
            symlink(dir.path().join("inside.txt"), dir.path().join("link-in.txt")).unwrap();
            let result = tool.call(json!({"file_path": "link-in.txt"}), &ctx).await.unwrap();
            assert!(!result.is_error, "content: {}", result.content);
            assert!(result.content.contains("inside"), "{}", result.content);

            // Dangling symlink pointing outside is rejected before reporting not found.
            symlink(outside.path().join("missing-out.txt"), dir.path().join("dangling-out")).unwrap();
            let result = tool.call(json!({"file_path": "dangling-out"}), &ctx).await.unwrap();
            assert!(result.is_error, "content: {}", result.content);
            assert!(result.content.contains("outside the project directory"), "{}", result.content);
        }
    }

    #[tokio::test]
    async fn redacts_secrets_in_returned_content_without_modifying_the_file() {
        let dir = TempDir::new("read-redact");
        let ctx = dir.ctx();
        let token = format!("{}{}", "tokzqx", "77123");
        let sk = format!("sk-{}", "77ab8c9d0e1f2a3b");
        let raw = format!(
            "plain=visible\nAuthorization: Bearer {token}\napi_key={sk}\npassword=supersecret99\n"
        );
        let file = dir.path().join("secrets.txt");
        std::fs::write(&file, &raw).unwrap();
        let result = ReadTool::new()
            .call(json!({"file_path": "secrets.txt"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(result.content.contains("plain=visible"), "{}", result.content);
        assert!(result.content.contains("****"), "{}", result.content);
        for leak in [token.as_str(), sk.as_str(), "supersecret99"] {
            assert!(!result.content.contains(leak), "secret leaked to model: {}", result.content);
        }
        // Reading does not modify the file on disk.
        assert_eq!(std::fs::read_to_string(&file).unwrap(), raw);
    }

    #[test]
    fn permission_subject_is_lexically_normalized() {
        let tool = ReadTool::new();
        assert_eq!(
            tool.permission_subject(&json!({"file_path": "./secrets/key.txt"})),
            Some("secrets/key.txt".to_string())
        );
        assert_eq!(
            tool.permission_subject(&json!({"file_path": "src/../secrets/./key.txt"})),
            Some("secrets/key.txt".to_string())
        );
        assert_eq!(tool.permission_subject(&json!({"file_path": "   "})), None);
    }

    #[test]
    fn schema_and_flags() {
        let tool = ReadTool::new();
        let schema = tool.input_schema();
        assert!(schema["properties"]["file_path"].is_object(), "{schema}");
        assert!(schema["properties"]["offset"].is_object(), "{schema}");
        assert!(schema["properties"]["limit"].is_object(), "{schema}");
        assert!(schema["properties"]["pages"].is_object(), "{schema}");
        assert!(schema["properties"]["render"].is_object(), "{schema}");
        assert_eq!(schema["required"], json!(["file_path"]), "{schema}");
        assert!(schema.get("$schema").is_none(), "{schema}");
        assert!(schema.get("title").is_none(), "{schema}");
        let input = json!({});
        assert!(tool.is_read_only(&input));
        assert!(tool.is_concurrency_safe(&input));
        assert_eq!(tool.name(), "read");
    }

    fn tiny_png_bytes() -> Vec<u8> {
        vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
            0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
            0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
            0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
            0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ]
    }

    fn minimal_pdf(stream: &[u8]) -> Vec<u8> {
        let mut content = b"<< /Length ".to_vec();
        content.extend_from_slice(stream.len().to_string().as_bytes());
        content.extend_from_slice(b" >>\nstream\n");
        content.extend_from_slice(stream);
        content.extend_from_slice(b"endstream");
        let objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".to_vec(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            content,
        ];
        let mut buf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, obj) in objs.iter().enumerate() {
            offsets.push(buf.len());
            buf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            buf.extend_from_slice(obj);
            buf.extend_from_slice(b"\nendobj\n");
        }
        let xref_pos = buf.len();
        buf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in offsets {
            buf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        buf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        buf
    }

    #[tokio::test]
    async fn reads_png_and_magic_images_with_base64_roundtrip() {
        let dir = TempDir::new("read-img");
        let ctx = dir.ctx();
        let png = tiny_png_bytes();
        std::fs::write(dir.path().join("pic.png"), &png).unwrap();

        let result = ReadTool::new()
            .call(json!({"file_path": "pic.png", "offset": 99, "limit": 1}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(result.images.len(), 1);
        assert_eq!(result.images[0].media_type, "image/png");
        let decoded = crate::traffic::base64_decode(&result.images[0].data_base64).unwrap();
        assert_eq!(decoded, png);
        assert!(result.content.contains("image/png"), "{}", result.content);
        assert!(result.content.contains("Image"), "{}", result.content);
        assert_eq!(result.summary.as_deref(), Some("read image pic.png"));

        // Magic-byte detection works even with a non-image extension and NUL bytes.
        let mut jpeg_like = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x00, 0x01];
        jpeg_like.extend_from_slice(&[0, 0, 0, 0xff, 0xd9]);
        std::fs::write(dir.path().join("blob.bin"), &jpeg_like).unwrap();
        let result = ReadTool::new()
            .call(json!({"file_path": "blob.bin"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert_eq!(result.images.len(), 1);
        assert_eq!(result.images[0].media_type, "image/jpeg");
        assert_eq!(
            crate::traffic::base64_decode(&result.images[0].data_base64).unwrap(),
            jpeg_like
        );

        // Uppercase extension and WEBP/GIF magic.
        std::fs::write(dir.path().join("ANIM.GIF"), b"GIF89a\x00\x00binaryrest").unwrap();
        let result = ReadTool::new()
            .call(json!({"file_path": "ANIM.GIF"}), &ctx)
            .await
            .unwrap();
        assert_eq!(result.images.len(), 1);
        assert_eq!(result.images[0].media_type, "image/gif");

        // Oversize image (>10MB) is rejected with an error result without loading it.
        let big = dir.path().join("big.png");
        std::fs::write(&big, &png).unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&big).unwrap();
        f.set_len(MAX_IMAGE_BYTES + 1).unwrap();
        drop(f);
        let result = ReadTool::new()
            .call(json!({"file_path": "big.png"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.images.is_empty());
        assert!(result.content.contains("too large"), "{}", result.content);
    }

    #[tokio::test]
    async fn reads_pdf_text_render_and_scanned_pages() {
        let dir = TempDir::new("read-pdf");
        let ctx = dir.ctx();
        let pdf = minimal_pdf(b"BT /F1 24 Tf 72 720 Td (Hello OXSY PDF 123) Tj ET\n");
        std::fs::write(dir.path().join("sample.pdf"), &pdf).unwrap();

        // Text extraction via pdftotext.
        let result = ReadTool::new()
            .call(json!({"file_path": "sample.pdf"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("Hello OXSY PDF 123"), "{}", result.content);
        assert!(result.images.is_empty(), "no images unless render or scanned");
        assert!(result.summary.is_some());

        // Page selection with `pages` string + render:true attaches PNG images.
        let result = ReadTool::new()
            .call(json!({"file_path": "sample.pdf", "pages": "1", "render": true}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(result.content.contains("Hello OXSY PDF 123"), "{}", result.content);
        assert!(!result.images.is_empty(), "render:true must attach images");
        assert_eq!(result.images[0].media_type, "image/png");
        let png_bytes = crate::traffic::base64_decode(&result.images[0].data_base64).unwrap();
        assert!(png_bytes.starts_with(b"\x89PNG"), "rendered image must be PNG");

        // Detected by magic bytes even without `.pdf` extension.
        std::fs::write(dir.path().join("doc.bin"), &pdf).unwrap();
        let result = ReadTool::new()
            .call(json!({"file_path": "doc.bin"}), &ctx)
            .await
            .unwrap();
        assert!(result.content.contains("Hello OXSY PDF 123"), "{}", result.content);

        // Scanned/image-only PDF without text layer auto-renders first pages.
        let blank_pdf = minimal_pdf(b"");
        std::fs::write(dir.path().join("scan.pdf"), &blank_pdf).unwrap();
        let result = ReadTool::new()
            .call(json!({"file_path": "scan.pdf"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "content: {}", result.content);
        assert!(!result.images.is_empty(), "scanned PDF must auto-render images");
        assert!(
            result.content.contains("该 PDF 无可提取文本层（可能为扫描件），已渲染前两页图片供查看"),
            "{}",
            result.content
        );

        // Command-injection-looking `pages` strings are rejected before running anything.
        for bad in [
            "1; touch /tmp/oxsy_pwned_pages",
            "$(touch /tmp/oxsy_pwned_pages)",
            "1`touch /tmp/oxsy_pwned_pages`",
            "1 -b",
            "abc",
            "0",
            "3-1",
        ] {
            let r = ReadTool::new()
                .call(json!({"file_path": "sample.pdf", "pages": bad}), &ctx)
                .await;
            assert!(r.is_err(), "expected invalid pages {bad:?} to fail");
        }
        assert!(!Path::new("/tmp/oxsy_pwned_pages").exists());
    }

    #[test]
    fn page_range_parser_cases() {
        assert_eq!(parse_page_range("2").unwrap(), Some((2, 2)));
        assert_eq!(parse_page_range("1-3").unwrap(), Some((1, 3)));
        assert_eq!(parse_page_range(" 1 - 3 ").unwrap(), Some((1, 3)));
        assert_eq!(parse_page_range("1, 4").unwrap(), Some((1, 4)));
        assert!(parse_page_range("").is_err());
        assert!(parse_page_range("1;ls").is_err());
        assert!(parse_page_range("1-").is_err());
        assert!(parse_page_range("-2").is_err());
    }
}
