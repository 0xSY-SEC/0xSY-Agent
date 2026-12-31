//! 日志敏感信息遮盖。
//!
//! 写入前对日志记录做统一遮盖（写入后的内存与磁盘内容都是遮盖后的结果，导出时同样再次
//! 应用遮盖用于兜底）：
//! - 请求头：`Authorization`、`Cookie`、`Set-Cookie`、`X-API-Key`、`Api-Key`、`Token` 等
//!   （按字段名规则判定，含 `X-Auth-Token`、`Proxy-Authorization`、`X-Amz-Signature` 等变体，
//!   支持无空格写法与多行续行 obs-fold）；
//! - 参数名：包含 `password`、`passwd`、`passphrase`、`secret`、`token`、`apikey`、
//!   `api_key`、`key`、`credential`、`authorization`、`cookie`，或按词段命中 `auth`、`pwd`、
//!   `jwt`、`sig`、`signature`、`bearer` 等，或精确等于 `session`、`sign`、`oauth` 的字段值
//!   （含测绘平台与风鸟 Key 字段名 `fofa_key`、`quake_key`、`yingtu_key`、`shodan_key`、
//!   `fengniao_key`；`session_id`、`project_id`、`task_id`、`author`、`authority`、`signals`、
//!   `signal`、`design`、`assign` 等正常字段不受影响）；
//! - 键值对数组形式的请求头：`[["Authorization", "Bearer ..."]]`；
//! - 字符串里嵌套的 JSON（含双重转义的 `\"key\":\"value\"`）与自由文本里的键值对；
//! - URL 查询参数/片段（`?`、`&`、`#` 之后，参数名含 `token`/`key`/`secret`/`password`/
//!   `passwd`/`pwd`/`auth`/`signature`/`sign`，支持 URL 编码与 `key[]` 形式）与 userinfo
//!   （`https://user:pass@host` 的密码段）；
//! - 自由文本里的裸 `Bearer <token>` 以及 `password=...`、`api_key=...` 等键值对；
//! - 常见令牌格式的字符串（以 `sk-`、`fn_` 开头的连续字符串）。
//!
//! 遮盖规则：保留值的前 4 个字符，其余替换为 `****`；长度不超过 4 的值全部替换为
//! `****`（避免短值完整泄露）。`message` 与 `detail` 中的所有字符串都会应用文本规则。
//!
//! 例外：模型 Token 用量字段（`input_tokens`、`output_tokens`、
//! `cache_read_input_tokens`、`cache_creation_input_tokens`、`total_tokens` 等）是公开
//! 计数而非凭证，不做字段遮盖，否则日志中心的模型调用统计无法使用。

use serde_json::{Map, Value};
use std::sync::LazyLock;

/// 遮盖后的后缀。
pub const MASK_SUFFIX: &str = "****";

/// 字符串值里嵌套 JSON 的最大解析深度（防止恶意深层嵌套）。
const MAX_NESTED_JSON_DEPTH: usize = 8;

/// 模型 Token 用量计数（不是凭证，不能遮盖）。
const USAGE_COUNTER_KEYS: &[&str] = &[
    "input_tokens",
    "output_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "total_tokens",
    "max_tokens",
    "prompt_tokens",
    "completion_tokens",
    "token_count",
];

/// 明确不是敏感字段的业务 ID/普通字段（完整键名，小写比较）。
const NON_SENSITIVE_EXACT_KEYS: &[&str] = &["session_id", "project_id", "task_id", "id"];

/// 字段名（紧凑小写，去掉分隔符）包含这些子串即敏感。
const SENSITIVE_COMPACT_NEEDLES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "key",
    "credential",
    "privatekey",
    "authorization",
    "cookie",
    "setcookie",
];

/// 字段名按词段（`_` `-` `.` 空格与驼峰边界拆分，小写）的一段等于这些词即敏感。
const SENSITIVE_SEGMENTS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "key",
    "credential",
    "privatekey",
    "authorization",
    "cookie",
    "auth",
    "pwd",
    "jwt",
    "sig",
    "signature",
    "bearer",
];

/// 精确字段名（小写）命中即敏感：覆盖 `session`、`sign` 等不能按子串/词段宽泛匹配的词
/// （避免误遮 `session_id`、`author`、`authority`、`signals`、`design`、`assign`）。
const SENSITIVE_EXACT_KEYS: &[&str] = &[
    "session",
    "auth",
    "pwd",
    "jwt",
    "sig",
    "signature",
    "bearer",
    "passphrase",
    "sign",
    "oauth",
];

/// URL userinfo 中的密码段：`https://user:pass@host`。
static USERINFO_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)([a-z][a-z0-9+.\-]*://[^:/\s@"'<>]+:)([^@\s/"'<>]+)(@)"#)
        .expect("valid userinfo regex")
});

/// URL 查询参数 / 片段中的敏感参数（`?`、`&`、`#` 之后；支持 URL 编码与 `key[]`）。
static URL_QUERY_SECRET_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)([?&#])([A-Za-z0-9_%\[\]\-]*(?:token|key|secret|password|passwd|pwd|auth|signature|sign)[A-Za-z0-9_%\[\]\-]*=)([^&#\s"'<>]+)"#,
    )
    .expect("valid query secret regex")
});

/// 自由文本里的 JSON 风格键值对：`"password":"..."`。
static QUOTED_JSON_KV_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#""([^"\r\n]{1,128})"\s*:\s*"((?:\\.|[^"\\\r\n])*)""#)
        .expect("valid quoted json kv regex")
});

/// 自由文本里的多层反斜杠转义 JSON 键值对：`\"password\":\"...\"`、
/// `\\\"password\\\":\\\"...\\\"` 等任意层反斜杠转义（保留原转义层数与引号）。
static ESCAPED_JSON_KV_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(\\+)"([^"\\\r\n]{1,128})(\\+)"(\s*:\s*)(\\+)"((?:\\"|\\.|[^"\\\r\n])*)(\\+)""#,
    )
    .expect("valid escaped json kv regex")
});

/// 请求头行（含多行续行 obs-fold）：`Authorization: Bearer ...`、`Authorization:...`（无空格）。
static INLINE_HEADER_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(^|[^A-Za-z0-9_])([A-Za-z][A-Za-z0-9_\-]{0,63})\s*:\s*([^\r\n]+(?:\r?\n[ \t]+[^\r\n]*)*)"#,
    )
    .expect("valid inline header regex")
});

/// 自由文本里的键值对：`password=...`、`api_key: ...`、`key=...&x=1`（支持双引号与单引号值）。
static BARE_KV_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.\-]{0,63})(\s*[=:]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s&"',;<>(){}]+)"#,
    )
    .expect("valid bare kv regex")
});

/// 自由文本里的裸 Bearer 令牌：`Bearer <secret>`（大小写不敏感）。
static BEARER_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(^|[^A-Za-z0-9_])(bearer\s+)([A-Za-z0-9._~+/=%\-*]{4,})"#)
        .expect("valid bearer regex")
});

/// 短选项形式的密码参数：`-p'secret'`、`-p 'secret'`、`-p='secret'`（如 mysql/sshpass）。
static SHORT_PASSWORD_FLAG_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(^|[^A-Za-z0-9_-])(-[pP]\s*=?\s*)('[^'\r\n]*'|"[^"\r\n]*")"#)
        .expect("valid short password flag regex")
});

/// 常见令牌格式（`sk-...`、`fn_...`）。允许 `*` 以便重复遮盖保持幂等。
static PREFIX_TOKEN_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)(^|[^A-Za-z0-9_])((?:sk-|fn_)[A-Za-z0-9._\-*]+)")
        .expect("valid prefix token regex")
});

/// PEM / OpenSSH / PGP 私钥块：遮盖 BEGIN 与 END 之间的内容。
static PRIVATE_KEY_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?s)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)(.*?)(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)",
    )
    .expect("valid private key regex")
});

/// URL 查询参数 / 片段中的任意键值对（用于先解码参数名再判定敏感参数，覆盖
/// `%74%6F%6B%65%6E=...` 这类百分号编码的参数名）。
static URL_QUERY_PAIR_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(^|[?&#])([^=&#\s"'<>]+)=([^&#\s"'<>]+)"#)
        .expect("valid url query pair regex")
});

/// 单引号 / 混合引号写法的键值对：`{'token': '值'}`、`"token": '值'`。
static SINGLE_QUOTED_KV_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(['"])([^'"\r\n]{1,128})(['"])(\s*:\s*)'([^'\r\n]*)'"#)
        .expect("valid single quoted kv regex")
});

/// JSON 风格键值对里值为非字符串的情况：`"token": 123456`、`"token": ["值"]`、
/// `"token": {"k": "v"}`（键允许单引号或双引号）。
static JSON_NON_STRING_KV_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(['"])([^'"\r\n]{1,128})(['"])(\s*:\s*)(\[[^\[\]\r\n]*\]|\{[^{}\r\n]*\}|-?\d[\d.eE+\-]*|true|false|null)"#,
    )
    .expect("valid json non-string kv regex")
});

/// 文本里的键值对数组（含超过两个元素的请求头数组）：
/// `["Cookie", "值", "额外内容"]`。
static HEADER_PAIR_TEXT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(\[\s*"([^"\r\n]{1,128})"\s*,\s*)"((?:\\.|[^"\\\r\n])*)"((?:\s*,\s*"(?:\\.|[^"\\\r\n])*")*\s*\])"#,
    )
    .expect("valid header pair text regex")
});

/// 任意双引号字符串（用于遮盖请求头数组的额外元素）。
static QUOTED_STRING_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#""((?:\\.|[^"\\\r\n])*)""#).expect("valid quoted string regex")
});

/// 不加引号的短密码选项：`mysql -p密码`、`-p=secret`（值紧跟在选项后，不匹配 `-p 80` 这类
/// 以空格分隔的普通参数）。
static SHORT_PASSWORD_BARE_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(^|[^A-Za-z0-9_-])(-[pP](?:\s*=\s*)?)([^\s'"=][^\s&"',;<>()]*)"#)
        .expect("valid short password bare regex")
});

/// 长选项形式的不加引号密码/令牌：`--token 值`、`--password '值'`、`--api-key=值`。
static LONG_OPTION_SECRET_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(^|[^A-Za-z0-9_])(--[A-Za-z][A-Za-z0-9_\-]{1,63})(\s+|\s*=\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;<>()]+)"#,
    )
    .expect("valid long option secret regex")
});

/// `curl -u 用户名:密码` / `--user 用户名:密码` 中的密码段。
static CURL_USER_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(^|[^A-Za-z0-9_])(-u\s*|--user(?:\s+|=))([^:\s'"<>]+):([^\s'"<>]+)"#)
        .expect("valid curl user regex")
});

/// AWS Access Key ID（`AKIA` + 16 位大写字母数字）。
static AWS_ACCESS_KEY_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\b(AKIA[0-9A-Z]{16})\b").expect("valid aws access key regex")
});

/// GitHub 令牌（`ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` / `github_pat_`）。
static GITHUB_TOKEN_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
        .expect("valid github token regex")
});

/// Google API Key（`AIza` 开头）。
static GOOGLE_API_KEY_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\b(AIza[0-9A-Za-z_\-]{20,})").expect("valid google api key regex")
});

/// JWT 令牌（`eyJ...` 三段 base64url）。
static JWT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})")
        .expect("valid jwt regex")
});

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 解码百分号编码（用于 URL 参数名判定）。
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((high << 4) | low);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 遮盖单个值：保留前 4 个字符，其余替换为 `****`；长度不超过 4 时整体替换为 `****`。
pub fn mask_secret(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let mut chars = value.chars();
    let prefix: String = chars.by_ref().take(4).collect();
    if chars.next().is_none() {
        return MASK_SUFFIX.to_string();
    }
    format!("{prefix}{MASK_SUFFIX}")
}

fn is_usage_counter_key(lower: &str) -> bool {
    USAGE_COUNTER_KEYS.contains(&lower) || USAGE_COUNTER_KEYS.contains(&lower.replace('-', "_").as_str())
}

/// 紧凑小写形式（只保留 ASCII 字母数字）。
fn compact_key(key: &str) -> String {
    key.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

/// 按分隔符（`_` `-` `.` 空格等）与驼峰边界拆分字段名为小写词段。
fn split_key_segments(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut prev_lower_or_digit = false;
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                segments.push(current.to_ascii_lowercase());
                current.clear();
            }
            prev_lower_or_digit = false;
            continue;
        }
        if ch.is_uppercase() && !current.is_empty() {
            let acrnonym_boundary = current.chars().all(|c| c.is_uppercase())
                && chars.get(idx + 1).is_some_and(|next| next.is_lowercase());
            if prev_lower_or_digit || acrnonym_boundary {
                segments.push(std::mem::take(&mut current).to_ascii_lowercase());
            }
        }
        current.push(ch);
        prev_lower_or_digit = ch.is_lowercase() || ch.is_ascii_digit();
    }
    if !current.is_empty() {
        segments.push(current.to_ascii_lowercase());
    }
    segments
}

/// 判断字段名是否敏感（请求头名或包含敏感词/词段的参数名）。
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() || is_usage_counter_key(&lower) {
        return false;
    }
    if NON_SENSITIVE_EXACT_KEYS.contains(&lower.as_str()) {
        return false;
    }
    if SENSITIVE_EXACT_KEYS.contains(&lower.as_str()) {
        return true;
    }
    let compact = compact_key(&lower);
    if SENSITIVE_COMPACT_NEEDLES
        .iter()
        .any(|needle| compact.contains(needle))
    {
        return true;
    }
    split_key_segments(key)
        .iter()
        .any(|segment| SENSITIVE_SEGMENTS.contains(&segment.as_str()))
}

/// 对自由文本应用遮盖规则（userinfo、URL 参数/片段、JSON 键值对、请求头含续行、裸键值对、
/// Bearer 令牌、`sk-`/`fn_` 令牌）。
pub fn redact_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();
    if PRIVATE_KEY_RE.is_match(&out) {
        out = PRIVATE_KEY_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}{}", &caps[1], mask_secret(caps[2].trim()), &caps[3])
            })
            .into_owned();
    }
    if USERINFO_RE.is_match(&out) {
        out = USERINFO_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}{}", &caps[1], mask_secret(&caps[2]), &caps[3])
            })
            .into_owned();
    }
    if URL_QUERY_SECRET_RE.is_match(&out) {
        out = URL_QUERY_SECRET_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}{}", &caps[1], &caps[2], mask_secret(&caps[3]))
            })
            .into_owned();
    }
    if URL_QUERY_PAIR_RE.is_match(&out) {
        out = URL_QUERY_PAIR_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let decoded = percent_decode(&caps[2]);
                if !is_sensitive_key(&decoded) {
                    return caps[0].to_string();
                }
                format!("{}{}={}", &caps[1], &caps[2], mask_secret(&caps[3]))
            })
            .into_owned();
    }
    if QUOTED_JSON_KV_RE.is_match(&out) {
        out = QUOTED_JSON_KV_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                if !is_sensitive_key(&caps[1]) {
                    return caps[0].to_string();
                }
                format!("\"{}\":\"{}\"", &caps[1], mask_secret(&caps[2]))
            })
            .into_owned();
    }
    if JSON_NON_STRING_KV_RE.is_match(&out) {
        out = JSON_NON_STRING_KV_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                if !is_sensitive_key(&caps[2]) {
                    return caps[0].to_string();
                }
                format!("{}{}{}:\"{}\"", &caps[1], &caps[2], &caps[3], MASK_SUFFIX)
            })
            .into_owned();
    }
    if SINGLE_QUOTED_KV_RE.is_match(&out) {
        out = SINGLE_QUOTED_KV_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                if !is_sensitive_key(&caps[2]) {
                    return caps[0].to_string();
                }
                let (q1, key, q3, sep) = (&caps[1], &caps[2], &caps[3], &caps[4]);
                format!("{}{}{}{}'{}'", q1, key, q3, sep, mask_secret(&caps[5]))
            })
            .into_owned();
    }
    if ESCAPED_JSON_KV_RE.is_match(&out) {
        out = ESCAPED_JSON_KV_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let key = &caps[2];
                if !is_sensitive_key(key) {
                    return caps[0].to_string();
                }
                format!(
                    "{}\"{}{}\"{}{}\"{}{}\"",
                    &caps[1],
                    key,
                    &caps[3],
                    &caps[4],
                    &caps[5],
                    mask_secret(&caps[6]),
                    &caps[7]
                )
            })
            .into_owned();
    }
    if HEADER_PAIR_TEXT_RE.is_match(&out) {
        out = HEADER_PAIR_TEXT_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                if !is_sensitive_key(&caps[2]) {
                    return caps[0].to_string();
                }
                let rest = QUOTED_STRING_RE
                    .replace_all(&caps[4], |c: &regex::Captures<'_>| {
                        format!("\"{}\"", mask_secret(&c[1]))
                    })
                    .into_owned();
                format!("{}\"{}\"{}", &caps[1], mask_secret(&caps[3]), rest)
            })
            .into_owned();
    }
    if INLINE_HEADER_RE.is_match(&out) {
        out = INLINE_HEADER_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let name = &caps[2];
                if !is_sensitive_key(name) {
                    return caps[0].to_string();
                }
                format!("{}{}: {}", &caps[1], name, mask_secret(caps[3].trim()))
            })
            .into_owned();
    }
    if BARE_KV_RE.is_match(&out) {
        out = BARE_KV_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let key = &caps[2];
                if !is_sensitive_key(key) {
                    return caps[0].to_string();
                }
                let raw_value = &caps[4];
                let first = raw_value.chars().next();
                let masked = match first {
                    Some(quote @ ('"' | '\''))
                        if raw_value.len() >= 2 && raw_value.ends_with(quote) =>
                    {
                        format!(
                            "{quote}{}{quote}",
                            mask_secret(&raw_value[1..raw_value.len() - 1])
                        )
                    }
                    _ => mask_secret(raw_value),
                };
                format!("{}{}{}{}", &caps[1], key, &caps[3], masked)
            })
            .into_owned();
    }
    if SHORT_PASSWORD_FLAG_RE.is_match(&out) {
        out = SHORT_PASSWORD_FLAG_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let raw = &caps[3];
                let quote = raw.chars().next().unwrap_or('"');
                format!(
                    "{}{}{quote}{}{quote}",
                    &caps[1],
                    &caps[2],
                    mask_secret(&raw[1..raw.len() - 1])
                )
            })
            .into_owned();
    }
    if SHORT_PASSWORD_BARE_RE.is_match(&out) {
        out = SHORT_PASSWORD_BARE_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}{}", &caps[1], &caps[2], mask_secret(&caps[3]))
            })
            .into_owned();
    }
    if LONG_OPTION_SECRET_RE.is_match(&out) {
        out = LONG_OPTION_SECRET_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let key = &caps[2];
                if !is_sensitive_key(key.trim_start_matches('-')) {
                    return caps[0].to_string();
                }
                let raw_value = &caps[4];
                let first = raw_value.chars().next();
                let masked = match first {
                    Some(quote @ ('"' | '\''))
                        if raw_value.len() >= 2 && raw_value.ends_with(quote) =>
                    {
                        format!(
                            "{quote}{}{quote}",
                            mask_secret(&raw_value[1..raw_value.len() - 1])
                        )
                    }
                    _ => mask_secret(raw_value),
                };
                format!("{}{}{}{}", &caps[1], key, &caps[3], masked)
            })
            .into_owned();
    }
    if CURL_USER_RE.is_match(&out) {
        out = CURL_USER_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}{}:{}", &caps[1], &caps[2], &caps[3], mask_secret(&caps[4]))
            })
            .into_owned();
    }
    if BEARER_RE.is_match(&out) {
        out = BEARER_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}{}", &caps[1], &caps[2], mask_secret(&caps[3]))
            })
            .into_owned();
    }
    if JWT_RE.is_match(&out) {
        out = JWT_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| mask_secret(&caps[1]))
            .into_owned();
    }
    if AWS_ACCESS_KEY_RE.is_match(&out) {
        out = AWS_ACCESS_KEY_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| mask_secret(&caps[1]))
            .into_owned();
    }
    if GITHUB_TOKEN_RE.is_match(&out) {
        out = GITHUB_TOKEN_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| mask_secret(&caps[1]))
            .into_owned();
    }
    if GOOGLE_API_KEY_RE.is_match(&out) {
        out = GOOGLE_API_KEY_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| mask_secret(&caps[1]))
            .into_owned();
    }
    if PREFIX_TOKEN_RE.is_match(&out) {
        out = PREFIX_TOKEN_RE
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                format!("{}{}", &caps[1], mask_secret(&caps[2]))
            })
            .into_owned();
    }
    out
}

fn mask_json_value(val: &Value) -> Value {
    match val {
        Value::Null => Value::Null,
        Value::String(s) => Value::String(mask_secret(s.trim())),
        // 数组 / 对象 / 数字 / 布尔值作为敏感字段的值时整体遮盖，避免短值或结构前缀泄露。
        _ => Value::String(MASK_SUFFIX.to_string()),
    }
}

fn redact_string_leaf(s: &str, depth: usize) -> String {
    let trimmed = s.trim();
    let looks_like_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if looks_like_json && depth < MAX_NESTED_JSON_DEPTH {
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            let redacted = redact_value_at(&parsed, depth + 1);
            if let Ok(serialized) = serde_json::to_string(&redacted) {
                return serialized;
            }
        }
    }
    redact_text(s)
}

/// 递归遮盖 JSON 值。敏感字段的值整体遮盖（非字符串值转为字符串后遮盖并保留类型为字符串），
/// 其余字段递归处理；长度为 2 且首元素为敏感键名/请求头名的数组按键值对数组遮盖；字符串
/// 叶子先尝试按嵌套 JSON 递归遮盖，再应用自由文本规则。
pub fn redact_value(value: &Value) -> Value {
    redact_value_at(value, 0)
}

fn redact_value_at(value: &Value, depth: usize) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, val) in map {
                if is_sensitive_key(key) {
                    out.insert(key.clone(), mask_json_value(val));
                } else {
                    out.insert(key.clone(), redact_value_at(val, depth));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            // 键值对数组形式的请求头/参数：`[["Authorization", "Bearer ..."]]`（以及元素多于
            // 两个的数组：`["Cookie", "值", "额外内容"]` 的后续元素全部遮盖）。
            if items.len() >= 2
                && let Some(key) = items[0].as_str()
                && is_sensitive_key(key)
            {
                let mut out = Vec::with_capacity(items.len());
                out.push(items[0].clone());
                for item in &items[1..] {
                    out.push(mask_json_value(item));
                }
                return Value::Array(out);
            }
            Value::Array(items.iter().map(|item| redact_value_at(item, depth)).collect())
        }
        Value::String(s) => Value::String(redact_string_leaf(s, depth)),
        other => other.clone(),
    }
}

/// 对一条日志记录应用全部遮盖规则；`detail` 保证为 JSON 对象。
pub fn sanitize_record(record: &mut super::LogRecord) {
    record.message = redact_text(&record.message);
    let detail = std::mem::take(&mut record.detail);
    let normalized = match detail {
        Value::Object(_) => detail,
        Value::Null => Value::Object(Map::new()),
        other => {
            let mut map = Map::new();
            map.insert("value".to_string(), other);
            Value::Object(map)
        }
    };
    record.detail = redact_value(&normalized);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn assert_no_leak(haystack: &str, secret: &str, context: &str) {
        assert!(
            !haystack.contains(secret),
            "{context}: secret `{secret}` leaked in {haystack}"
        );
    }

    #[test]
    fn mask_secret_keeps_only_first_four_chars() {
        assert_eq!(mask_secret("supersecretvalue"), "supe****");
        assert_eq!(mask_secret("sk-abcdef123"), "sk-a****");
        assert_eq!(mask_secret("fn_abcdef123"), "fn_a****");
        // Short values are fully masked so they are never revealed.
        assert_eq!(mask_secret("abc"), "****");
        assert_eq!(mask_secret("abcd"), "****");
        assert_eq!(mask_secret(""), "");
        // Idempotent.
        let once = mask_secret("supersecretvalue");
        assert_eq!(mask_secret(&once), once);
    }

    #[test]
    fn request_headers_are_masked() {
        let input = json!({
            "headers": {
                "Authorization": "Bearer sk-live-auth-123456",
                "Cookie": "sid=cookie-value-123456",
                "Set-Cookie": "session=set-cookie-value-999",
                "X-API-Key": "x-api-key-value-abcdef",
                "Api-Key": "api-key-value-abcdef",
                "Token": "token-value-abcdef",
                "Content-Type": "application/json"
            }
        });
        let out = redact_value(&input);
        let text = out.to_string();
        for secret in [
            "sk-live-auth-123456",
            "cookie-value-123456",
            "set-cookie-value-999",
            "x-api-key-value-abcdef",
            "api-key-value-abcdef",
            "token-value-abcdef",
        ] {
            assert_no_leak(&text, secret, "headers object");
        }
        assert_eq!(out["headers"]["Authorization"], "Bear****");
        assert_eq!(out["headers"]["Cookie"], "sid=****");
        assert_eq!(out["headers"]["X-API-Key"], "x-ap****");
        assert_eq!(out["headers"]["Content-Type"], "application/json");
        // Inline header lines inside free-form text are covered too.
        let inline = redact_text(
            "Authorization: Bearer sk-live-auth-234567\nCookie: sid=cookie-value-234567",
        );
        assert_no_leak(&inline, "sk-live-auth-234567", "inline header");
        assert_no_leak(&inline, "cookie-value-234567", "inline header");
    }

    #[test]
    fn sensitive_parameter_names_are_masked() {
        for name in [
            "password",
            "passwd",
            "secret",
            "token",
            "apikey",
            "api_key",
            "key",
            "credential",
            "fofa_key",
            "quake_key",
            "yingtu_key",
            "shodan_key",
            "fengniao_key",
            "user_password",
            "access_token",
            "apiKey",
            "x_api_key",
        ] {
            let value = format!("PLACEHOLDER_SECRET_{name}_VALUE");
            let input = json!({ name: value });
            let out = redact_value(&input);
            let rendered = out.to_string();
            assert_no_leak(&rendered, &value, name);
            assert_eq!(out[name], "PLAC****", "field {name}");
        }
        // Nested sensitive fields are covered as well.
        let nested = redact_value(&json!({"params": [{"password": "nested-password-value"}]}));
        assert_no_leak(&nested.to_string(), "nested-password-value", "nested params");
        // Non-secret fields are untouched.
        let plain = redact_value(&json!({"host": "example.com", "status": 200}));
        assert_eq!(plain, json!({"host": "example.com", "status": 200}));
        // Token usage counters are numbers (not secrets) and stay readable.
        let usage = redact_value(&json!({
            "input_tokens": 1200,
            "output_tokens": 300,
            "cache_read_input_tokens": 50,
            "total_tokens": 1550
        }));
        assert_eq!(usage["input_tokens"], 1200);
        assert_eq!(usage["output_tokens"], 300);
    }

    // -----------------------------------------------------------------------
    // 审查打回修复：7 类场景
    // -----------------------------------------------------------------------

    #[test]
    fn review_class1_extended_sensitive_field_names_are_masked() {
        let fields = [
            "pwd",
            "auth",
            "session",
            "jwt",
            "signature",
            "sig",
            "bearer",
            "passphrase",
            "session_token",
            "session_cookie",
            "session_secret",
            "auth_token",
            "auth_header",
            "x-sig",
            "_sig",
            "sig_",
            "X-Signature",
            "authHeader",
        ];
        for (idx, name) in fields.iter().enumerate() {
            let secret = format!("R7{idx}kQ9mX2pL5vT8wZ4c");
            let input = json!({ *name: secret.clone() });
            let out = redact_value(&input);
            let rendered = out.to_string();
            assert_no_leak(&rendered, &secret, &format!("field {name}"));
            assert!(is_sensitive_key(name), "{name} should be sensitive");
        }
    }

    #[test]
    fn review_class1_normal_fields_are_not_masked() {
        let normal = json!({
            "session_id": "sess-9f2c7a1e",
            "project_id": "proj-4b8d2e6f",
            "task_id": "task-71ac9d3b",
            "author": "alice-example",
            "authority": "read-only-authority",
            "signals": ["normal-signal-value"],
            "signal": "high-signal",
            "design": "classic-design",
            "assign": "assigned-to-bob",
            "assignment": "assignment-42",
            "browser_session": "handle-7d2f",
            "session_title": "会话标题",
            "input_tokens": 1200,
            "output_tokens": 300,
            "cache_read_input_tokens": 50,
            "cache_creation_input_tokens": 20,
            "total_tokens": 1570,
            "token_count": 3,
        });
        let out = redact_value(&normal);
        assert_eq!(out, normal, "normal business fields must not be masked");
        for name in [
            "session_id",
            "project_id",
            "task_id",
            "author",
            "authority",
            "signals",
            "signal",
            "design",
            "assign",
            "assignment",
        ] {
            assert!(!is_sensitive_key(name), "{name} must not be sensitive");
        }
        for name in [
            "input_tokens",
            "output_tokens",
            "cache_read_input_tokens",
            "cache_creation_input_tokens",
            "total_tokens",
            "token_count",
        ] {
            assert!(!is_sensitive_key(name), "{name} must stay exempt");
        }
    }

    #[test]
    fn review_class2_header_pair_arrays_are_masked() {
        let secret_auth = "K3f8Qp2Lm7Rt9Vw4Za1";
        let secret_key = "M6t2Xq9Bp4Lc7Nw3Hd8";
        let secret_cookie = "C5v1Jn8Rk3Ts6Yb2Gf9";
        let input = json!({
            "headers": [
                ["Authorization", format!("Bearer {secret_auth}")],
                ["X-API-Key", secret_key],
                ["Cookie", format!("sid={secret_cookie}")],
                ["Content-Type", "application/json"]
            ]
        });
        let out = redact_value(&input);
        let text = out.to_string();
        assert_no_leak(&text, secret_auth, "pair Authorization");
        assert_no_leak(&text, secret_key, "pair X-API-Key");
        assert_no_leak(&text, secret_cookie, "pair Cookie");
        assert_eq!(out["headers"][0][0], "Authorization");
        assert_eq!(out["headers"][0][1], "Bear****");
        assert_eq!(out["headers"][1][1], "M6t2****");
        assert_eq!(out["headers"][2][1], "sid=****");
        assert_eq!(out["headers"][3][1], "application/json");

        // Also works as a nested string JSON (stringified headers array).
        let nested = json!({
            "raw": format!(
                r#"[["Authorization","Bearer {secret_auth}"],["X-API-Key","{secret_key}"]]"#
            )
        });
        let out = redact_value(&nested);
        assert_no_leak(&out.to_string(), secret_auth, "stringified pair Authorization");
        assert_no_leak(&out.to_string(), secret_key, "stringified pair X-API-Key");
    }

    #[test]
    fn review_class3_nested_json_strings_are_masked() {
        let s1 = "N4g7Wp2Qx9Lm5Rt8Vc3";
        let s2 = "P2h9Zk4Bn6Xq3Lw7Ts1";
        let s3 = "D8m2Jr5Vp9Xc4Tb7Nq6";
        let s4 = "E3q9Lm2Wp6Rt4Xc8Kn1";
        let s5 = "F7t3Xp8Qm2Bn9Lk5Vr4";

        // 3a. Plain nested JSON object in a string.
        let plain = json!({ "raw": format!(r#"{{"password":"{s1}"}}"#) });
        let out = redact_value(&plain);
        assert_no_leak(&out.to_string(), s1, "nested json object");
        let parsed: Value = serde_json::from_str(out["raw"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["password"], "N4g7****");

        // 3b. Double-escaped JSON string (literal backslash-quote sequences).
        let escaped_text = format!(r#"{{"raw": "{{\\\"password\\\":\\\"{s2}\\\"}}"}}"#);
        let escaped: Value = serde_json::from_str(&escaped_text).unwrap();
        let out = redact_value(&escaped);
        assert_no_leak(&out.to_string(), s2, "double-escaped nested json");

        // 3c. Nested JSON array with sensitive field.
        let arr = json!({ "raw": format!(r#"[{{"token":"{s3}"}}]"#) });
        let out = redact_value(&arr);
        assert_no_leak(&out.to_string(), s3, "nested json array");

        // 3d. Free text containing a quoted JSON pair.
        let text = format!(r#"see "password":"{s4}" here and "note":"keep-me""#);
        let out = redact_text(&text);
        assert_no_leak(&out, s4, "free text quoted pair");
        assert!(out.contains("\"note\":\"keep-me\""), "{out}");

        // 3e. Free text containing escaped-quote JSON pair.
        let text = format!(r#"raw {{\"token\":\"{s5}\"}} end"#);
        let out = redact_text(&text);
        assert_no_leak(&out, s5, "free text escaped pair");
    }

    #[test]
    fn review_class4_url_query_fragment_and_userinfo_are_masked() {
        let samples = [
            ("q_access_token", "https://x.test/a?access_token=T1a2B3c4D5e6F7g8&x=1", "T1a2B3c4D5e6F7g8"),
            ("q_refresh_token", "https://x.test/a?refresh_token=U2b3C4d5E6f7G8h9", "U2b3C4d5E6f7G8h9"),
            ("q_encoded_key", "https://x.test/a?api%5Fkey=V3c4D5e6F7g8H9i0", "V3c4D5e6F7g8H9i0"),
            ("q_key_brackets", "https://x.test/a?key[]=W4d5E6f7G8h9I0j1", "W4d5E6f7G8h9I0j1"),
            ("q_signature", "https://x.test/a?signature=X5e6F7g8H9i0J1k2", "X5e6F7g8H9i0J1k2"),
            ("q_auth", "https://x.test/a?auth=Y6f7G8h9I0j1K2l3", "Y6f7G8h9I0j1K2l3"),
            ("q_key_id", "https://x.test/a?key_id=Z7g8H9i0J1k2L3m4", "Z7g8H9i0J1k2L3m4"),
            ("frag_token", "https://x.test/a#token=A8h9I0j1K2l3M4n5", "A8h9I0j1K2l3M4n5"),
            ("frag_access_token", "https://x.test/a#access_token=B9i0J1k2L3m4N5o6", "B9i0J1k2L3m4N5o6"),
            ("userinfo", "https://user:C0j1K2l3M4n5O6p7@example.com/path", "C0j1K2l3M4n5O6p7"),
        ];
        for (label, text, secret) in samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, label);
            assert!(out.contains("x.test") || out.contains("example.com"), "{label}: {out}");
            // Idempotent.
            assert_eq!(redact_text(&out), out, "{label}: not idempotent: {out}");
        }
        // Normal query params survive.
        let normal = redact_text("https://x.test/a?q=hello&page=2#section-1");
        assert_eq!(normal, "https://x.test/a?q=hello&page=2#section-1");
    }

    #[test]
    fn review_class5_free_text_bearer_and_key_value_pairs_are_masked() {
        let samples = [
            ("bearer", "upstream failed Bearer D1k2L3m4N5o6P7q8", "D1k2L3m4N5o6P7q8"),
            ("bearer_lower", "retry with bearer E2l3M4n5O6p7Q8r9", "E2l3M4n5O6p7Q8r9"),
            ("password_eq", "login password=F3m4N5o6P7q8R9s0 failed", "F3m4N5o6P7q8R9s0"),
            ("password_colon", "login password: G4n5O6p7Q8r9S0t1 failed", "G4n5O6p7Q8r9S0t1"),
            ("api_key_eq", "request api_key=H5o6P7q8R9s0T1u2 rejected", "H5o6P7q8R9s0T1u2"),
            ("apikey_eq", "request apikey=I6p7Q8r9S0t1U2v3 rejected", "I6p7Q8r9S0t1U2v3"),
            ("key_eq_query", "fetch key=J7q8R9s0T1u2V3w4&x=1 done", "J7q8R9s0T1u2V3w4"),
            ("client_secret", "oauth client_secret=K8r9S0t1U2v3W4x5", "K8r9S0t1U2v3W4x5"),
            ("access_token", "call access_token=L9s0T1u2V3w4X5y6", "L9s0T1u2V3w4X5y6"),
            ("refresh_token", "call refresh_token=M0t1U2v3W4x5Y6z7", "M0t1U2v3W4x5Y6z7"),
        ];
        for (label, text, secret) in samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, label);
            // Idempotent.
            assert_eq!(redact_text(&out), out, "{label}: not idempotent: {out}");
        }
        // Normal prose mentioning non-sensitive keys is untouched.
        let normal = "author: alice, signal: high, design: classic";
        assert_eq!(redact_text(normal), normal);
    }

    #[test]
    fn review_class6_obfuscated_multiline_header_continuations_are_masked() {
        let secret1 = "P1u2V3w4X5y6Z7a8";
        let secret2 = "Q2v3W4x5Y6z7A8b9";
        for (text, kept) in [
            (format!("Authorization: Bearer\n {secret1}\nAccept: */*"), Some("Accept: */*")),
            (format!("Authorization: Bearer {secret1}\r\n\t{secret2}"), None),
            (format!("X-API-Key:\r\n  {secret1}\r\nNext: ok"), Some("Next: ok")),
        ] {
            let out = redact_text(&text);
            assert_no_leak(&out, secret1, "obs-fold");
            assert_no_leak(&out, secret2, "obs-fold");
            if let Some(kept) = kept {
                assert!(out.contains(kept), "{out}");
            }
            assert_eq!(redact_text(&out), out, "obs-fold not idempotent: {out}");
        }
        // Inside a JSON string detail the continuation is masked as well.
        let value = json!({"raw": format!("Authorization: Bearer\n {secret1}")});
        let out = redact_value(&value);
        assert_no_leak(&out.to_string(), secret1, "obs-fold in json");
        assert!(out["raw"].as_str().unwrap().contains("Authorization"));
    }

    #[test]
    fn review_class7_headers_without_space_are_masked() {
        let s1 = "R3w4X5y6Z7a8B9c0";
        let s2 = "S4x5Y6z7A8b9C0d1";
        let s3 = "T5y6Z7a8B9c0D1e2";
        let s4 = "U6z7A8b9C0d1E2f3";
        let samples = [
            ("curl_h", format!("-H 'Authorization:{s1}' https://x.test"), s1),
            ("no_space_bearer", format!("Authorization:Bearer {s2}"), s2),
            ("cookie_no_space", format!("Cookie:sid={s3}; Path=/"), s3),
            ("x_api_key_no_space", format!("X-API-Key:{s4}"), s4),
        ];
        for (label, text, secret) in samples {
            let out = redact_text(&text);
            assert_no_leak(&out, secret, label);
            assert_eq!(redact_text(&out), out, "{label}: not idempotent: {out}");
        }
        let value = json!({"raw": format!("X-API-Key:{s4}")});
        let out = redact_value(&value);
        assert_no_leak(&out.to_string(), s4, "no-space header in json");
    }

    #[tokio::test]
    async fn review_llm_request_error_text_is_masked_in_log_record_disk_and_export() {
        let guard = crate::logs::test_support::GlobalLogGuard::new("redact-llm-error").await;
        let error = "upstream failed api_key=F3x9Kq2Pw7Lm4Rt8Vb1 Bearer Z8p3Qm6Wx2Nc5Lj9Ts4 and password=G2h7Nv3Kp9Xc6Tb1Qw5";
        let secret_api = "F3x9Kq2Pw7Lm4Rt8Vb1";
        let secret_bearer = "Z8p3Qm6Wx2Nc5Lj9Ts4";
        let secret_password = "G2h7Nv3Kp9Xc6Tb1Qw5";
        let record = crate::logs::log_llm_request(
            &crate::logs::LogContext::new()
                .with_project("proj-llm-redact")
                .with_session("sess-llm-redact"),
            "claude-test",
            0,
            0,
            0,
            0,
            120,
            Some(error),
        );
        let text = serde_json::to_string(&record).unwrap();
        for secret in [secret_api, secret_bearer, secret_password] {
            assert_no_leak(&text, secret, "llm_request record");
        }
        assert!(!record.message.contains(secret_api), "{}", record.message);
        assert_eq!(record.detail["input_tokens"], 0);

        // Persisted to disk (temp dir) and read back through a fresh store.
        let dir = std::env::temp_dir().join(format!("oxsy-redact-disk-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::logs::LogStore::open(&dir);
        let published = store.publish(record.clone());
        store.flush();
        let file = dir.join(crate::logs::log_file_name(
            crate::logs::LogCategory::Model,
            published.time,
        ));
        let disk_text = std::fs::read_to_string(&file).expect("model log file written");
        for secret in [secret_api, secret_bearer, secret_password] {
            assert_no_leak(&disk_text, secret, "llm_request disk file");
        }
        // Export path reuses sanitize_record: exported records contain no original secrets.
        let reopened = crate::logs::LogStore::open(&dir);
        let exported = reopened.export(&crate::logs::LogFilter::default(), None);
        let mut body = String::new();
        for mut rec in exported {
            sanitize_record(&mut rec);
            body.push_str(&serde_json::to_string(&rec).unwrap());
            body.push('\n');
        }
        assert!(!body.is_empty());
        for secret in [secret_api, secret_bearer, secret_password] {
            assert_no_leak(&body, secret, "exported jsonl body");
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = guard;
    }

    #[test]
    fn review_round2_single_quoted_values_are_masked() {
        let samples = [
            ("password_single", "password='SINGLE_PASSWORD_SECRET_001'", "SINGLE_PASSWORD_SECRET_001"),
            ("export_password", "export PASSWORD='EXPORT_PASSWORD_SECRET_002'", "EXPORT_PASSWORD_SECRET_002"),
            ("curl_password", "curl --password='CURL_PASSWORD_SECRET_003' https://x.test", "CURL_PASSWORD_SECRET_003"),
            ("api_key_single", "api_key='API_KEY_SECRET_004'", "API_KEY_SECRET_004"),
            ("apikey_single", "apikey='APIKEY_SECRET_005'", "APIKEY_SECRET_005"),
            ("token_single", "token='TOKEN_SECRET_006'", "TOKEN_SECRET_006"),
            ("secret_single", "secret='SECRET_VALUE_007'", "SECRET_VALUE_007"),
            ("access_token_single", "access_token='ACCESS_TOKEN_SECRET_008'", "ACCESS_TOKEN_SECRET_008"),
            ("client_secret_single", "client_secret='CLIENT_SECRET_009'", "CLIENT_SECRET_009"),
            ("passphrase_single", "passphrase='PASSPHRASE_SECRET_010'", "PASSPHRASE_SECRET_010"),
            ("token_colon_single", "token: 'COLON_TOKEN_SECRET_011'", "COLON_TOKEN_SECRET_011"),
            ("api_key_colon_single", "api_key: 'COLON_API_KEY_SECRET_012'", "COLON_API_KEY_SECRET_012"),
            ("dash_password_single", "--password='DASH_PASSWORD_SECRET_013'", "DASH_PASSWORD_SECRET_013"),
            ("short_p_password", "mysql -p'SHORT_PASSWORD_SECRET_015'", "SHORT_PASSWORD_SECRET_015"),
            ("short_p_space", "sshpass -p 'SHORT_SPACE_SECRET_016'", "SHORT_SPACE_SECRET_016"),
            ("double_dash_token", "--token='DDASH_TOKEN_SECRET_017'", "DDASH_TOKEN_SECRET_017"),
        ];
        for (label, text, secret) in samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, label);
            assert!(out.contains("****"), "{label}: not masked: {out}");
            assert_eq!(redact_text(&out), out, "{label}: not idempotent: {out}");
        }
        // 保留外层单引号（key=value 形式）。
        let out = redact_text("password='SINGLE_PASSWORD_SECRET_001'");
        assert_eq!(out, "password='SING****'", "{out}");
        // 常见非敏感单引号文本不被误遮。
        for normal in [
            "msg='hello world'",
            "input_tokens='1200'",
            "input_tokens=1200",
            "note='some value'",
            "author='alice'",
            "sh -c'echo hi'",
        ] {
            assert_eq!(redact_text(normal), normal, "normal text changed: {normal}");
        }
        // JSON detail 字符串中的单引号密钥同样遮盖。
        let value = json!({"command": "export API_KEY='JSON_SINGLE_SECRET_014'"});
        let out = redact_value(&value);
        assert_no_leak(&out.to_string(), "JSON_SINGLE_SECRET_014", "json single quote");
        assert!(out["command"].as_str().unwrap().contains("****"));
    }

    #[test]
    fn review_round2_multi_backslash_escaped_json_is_masked() {
        fn escaped_kv(backslashes: usize, key: &str, value: &str) -> String {
            let esc = "\\".repeat(backslashes);
            format!("raw {{{esc}\"{key}{esc}\":{esc}\"{value}{esc}\"}}")
        }
        let keys = [
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "api_key",
            "apikey",
            "key",
            "credential",
            "authorization",
            "cookie",
            "jwt",
            "signature",
            "bearer",
            "passphrase",
        ];
        // 单层（\"）、双层（\\"）、三层（\\\"）及更多层反斜杠转义。
        for depth in [1usize, 2, 3, 4, 5] {
            let esc = "\\".repeat(depth);
            for (idx, key) in keys.iter().enumerate() {
                let secret = format!("MULTI_{depth}_{idx}_SECRET_VALUE_XYZ");
                let text = escaped_kv(depth, key, &secret);
                let out = redact_text(&text);
                assert_no_leak(&out, &secret, &format!("depth {depth} key {key}"));
                assert!(out.contains("****"), "depth {depth} key {key}: {out}");
                assert!(
                    out.contains(&format!("{esc}\"{key}{esc}\"")),
                    "depth {depth} key {key}: escape/quotes not preserved: {out}"
                );
                assert_eq!(
                    redact_text(&out),
                    out,
                    "depth {depth} key {key}: not idempotent: {out}"
                );

                // redact_value on a string leaf.
                let redacted = redact_value(&json!({"raw": text}));
                assert_no_leak(
                    &redacted.to_string(),
                    &secret,
                    &format!("redact_value depth {depth} key {key}"),
                );

                // 纯 JSON 形态（去空白后以 { 开头）也覆盖。
                let pure = format!("{{{esc}\"{key}{esc}\":{esc}\"{value}{esc}\"}}", value = secret);
                let redacted_pure = redact_value(&json!({"raw": pure}));
                assert_no_leak(
                    &redacted_pure.to_string(),
                    &secret,
                    &format!("redact_value pure depth {depth} key {key}"),
                );

                // sanitize_record on message + detail.
                let mut record = super::super::LogRecord {
                    id: "multi-esc".into(),
                    time: 1,
                    category: super::super::LogCategory::Pentest,
                    level: super::super::LogLevel::Info,
                    event: "tool_call".into(),
                    message: text.clone(),
                    project_id: None,
                    session_id: None,
                    task_id: None,
                    detail: json!({"raw": text}),
                };
                sanitize_record(&mut record);
                let serialized = serde_json::to_string(&record).unwrap();
                assert_no_leak(
                    &serialized,
                    &secret,
                    &format!("sanitize_record depth {depth} key {key}"),
                );
            }
        }
        // 非敏感键不误遮。
        for depth in [1usize, 2, 3] {
            for (key, value) in [("note", "hello-world-keep"), ("session_id", "sess-9f2c7a1e")] {
                let text = escaped_kv(depth, key, value);
                assert_eq!(redact_text(&text), text, "depth {depth} key {key}");
            }
        }
    }

    // -----------------------------------------------------------------------
    // 第 4 组审查补充：编码参数名、单引号键值、非字符串值、长请求头数组、无引号密码、
    // 常见令牌格式、curl -u 密码
    // -----------------------------------------------------------------------

    #[test]
    fn review_group4_percent_encoded_url_keys_are_masked() {
        let samples = [
            ("https://x.test/a?%74%6F%6B%65%6E=ENC_TOKEN_SECRET_001", "ENC_TOKEN_SECRET_001"),
            (
                "https://x.test/a?page=1&%61%70%69%6B%65%79=ENC_APIKEY_SECRET_002",
                "ENC_APIKEY_SECRET_002",
            ),
            ("https://x.test/a#%73%65%63%72%65%74=ENC_SECRET_SECRET_003", "ENC_SECRET_SECRET_003"),
            ("%74%6F%6B%65%6E=ENC_STANDALONE_SECRET_004", "ENC_STANDALONE_SECRET_004"),
        ];
        for (text, secret) in samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, text);
            assert!(out.contains("****"), "{text}: {out}");
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }
        // 非敏感参数的编码参数名保持原样。
        let normal = "https://x.test/a?%70%61%67%65=2";
        assert_eq!(redact_text(normal), normal);
        // 嵌套 JSON 字符串里的编码参数同样遮盖。
        let nested = redact_value(&json!({
            "raw": "https://x.test/a?%74%6F%6B%65%6E=ENC_NESTED_SECRET_005"
        }));
        assert_no_leak(&nested.to_string(), "ENC_NESTED_SECRET_005", "nested encoded key");
    }

    #[test]
    fn review_group4_single_quoted_and_non_string_json_values_are_masked() {
        let samples = [
            ("{'token': 'SINGLE_QUOTE_SECRET_006'}", "SINGLE_QUOTE_SECRET_006"),
            ("{\"api_key\": 'MIXED_QUOTE_SECRET_007'}", "MIXED_QUOTE_SECRET_007"),
            ("{'password': 'SINGLE_PASS_SECRET_008'}", "SINGLE_PASS_SECRET_008"),
            ("{\"token\": 123456789}", "123456789"),
            ("{\"token\": [\"ARRAY_SECRET_009\"]}", "ARRAY_SECRET_009"),
            ("{\"secret\": {\"inner\": \"OBJECT_SECRET_010\"}}", "OBJECT_SECRET_010"),
            ("{'password': 987654321}", "987654321"),
        ];
        for (text, secret) in samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, text);
            assert!(out.contains("****"), "{text}: {out}");
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }
        // detail JSON 对象里的非字符串敏感值整体遮盖。
        let detail = redact_value(&json!({
            "token": 123456,
            "secret": ["ARRAY_DETAIL_SECRET_011"],
            "password": {"nested": "OBJECT_DETAIL_SECRET_012"},
        }));
        let rendered = detail.to_string();
        assert_no_leak(&rendered, "123456", "numeric token detail");
        assert_no_leak(&rendered, "ARRAY_DETAIL_SECRET_011", "array secret detail");
        assert_no_leak(&rendered, "OBJECT_DETAIL_SECRET_012", "object secret detail");
        assert_eq!(detail["token"], "****");
        assert_eq!(detail["secret"], "****");
        assert_eq!(detail["password"], "****");
        // 嵌套 JSON 字符串里的非字符串值（纯 JSON 与普通正文）。
        let nested = redact_value(&json!({"raw": "{\"token\": [\"PURE_ARRAY_SECRET_013\"]}"}));
        assert_no_leak(&nested.to_string(), "PURE_ARRAY_SECRET_013", "pure nested array");
        let embedded = redact_text("before {\"token\": [\"EMBED_ARRAY_SECRET_014\"]} after");
        assert_no_leak(&embedded, "EMBED_ARRAY_SECRET_014", "embedded array");
        assert!(embedded.contains("before") && embedded.contains("after"), "{embedded}");
        // 正常单引号值与业务字段不被误遮。
        for normal in [
            "{'note': 'keep me'}",
            "{'session_id': 'sess-123'}",
            "msg='hello'",
            "author='alice'",
            "input_tokens='1200'",
            "output_tokens=300",
        ] {
            assert_eq!(redact_text(normal), normal, "normal changed: {normal}");
        }
    }

    #[test]
    fn review_group4_header_arrays_with_extra_elements_are_masked() {
        let secret_value = "COOKIE_VALUE_SECRET_015";
        let secret_extra = "COOKIE_EXTRA_SECRET_016";
        let value = json!({
            "headers": [
                ["Cookie", secret_value, secret_extra],
                ["Authorization", "Bearer AUTH_VALUE_SECRET_017", "scope-extra"],
                ["Content-Type", "application/json", "charset"]
            ]
        });
        let out = redact_value(&value);
        let rendered = out.to_string();
        assert_no_leak(&rendered, secret_value, "cookie value");
        assert_no_leak(&rendered, secret_extra, "cookie extra");
        assert_no_leak(&rendered, "AUTH_VALUE_SECRET_017", "auth value");
        assert_eq!(out["headers"][0][0], "Cookie");
        assert_eq!(out["headers"][0].as_array().unwrap().len(), 3);
        assert_ne!(out["headers"][0][1], secret_value);
        assert_ne!(out["headers"][0][2], secret_extra);
        assert_eq!(out["headers"][2][1], "application/json", "non-sensitive array untouched");
        assert_eq!(out["headers"][2][2], "charset");

        // 自由文本与嵌套 JSON 字符串里的长请求头数组。
        let text = format!(
            "headers: [[\"Cookie\", \"{secret_value}\", \"{secret_extra}\"]]"
        );
        let out = redact_text(&text);
        assert_no_leak(&out, secret_value, "text cookie value");
        assert_no_leak(&out, secret_extra, "text cookie extra");
        assert!(out.contains("headers: [[\"Cookie\""), "{out}");
        assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        let nested = redact_value(&json!({"raw": text}));
        assert_no_leak(&nested.to_string(), secret_value, "nested text cookie");
        assert_no_leak(&nested.to_string(), secret_extra, "nested text extra");
        let pure = redact_value(&json!({
            "raw": format!(
                "[[\"Cookie\", \"{secret_value}\", \"{secret_extra}\"]]"
            )
        }));
        assert_no_leak(&pure.to_string(), secret_value, "pure nested cookie");
        assert_no_leak(&pure.to_string(), secret_extra, "pure nested extra");
    }

    #[test]
    fn review_group4_unquoted_passwords_and_curl_user_are_masked() {
        let samples = [
            ("mysql -pMYSQL_PASS_SECRET_018 -u root", "MYSQL_PASS_SECRET_018"),
            ("mysql -p=MYSQL_EQ_SECRET_019", "MYSQL_EQ_SECRET_019"),
            ("tool --token LONG_TOKEN_SECRET_020 --verbose", "LONG_TOKEN_SECRET_020"),
            ("tool --api-key LONG_API_KEY_SECRET_021", "LONG_API_KEY_SECRET_021"),
            (
                "tool --password 'LONG_QUOTED_PASS_SECRET_022'",
                "LONG_QUOTED_PASS_SECRET_022",
            ),
            ("tool --secret=LONG_EQ_SECRET_023", "LONG_EQ_SECRET_023"),
            ("curl -u admin:CURL_PASS_SECRET_024 https://x.test", "CURL_PASS_SECRET_024"),
            (
                "curl --user alice:CURL_LONG_SECRET_025 https://x.test",
                "CURL_LONG_SECRET_025",
            ),
        ];
        for (text, secret) in samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, text);
            assert!(out.contains("****"), "{text}: {out}");
            assert_eq!(redact_text(&out), out, "not idempotent: {out}");
        }
        // 保留用户名、保留非敏感参数与用量计数字段。
        let out = redact_text("curl -u admin:CURL_PASS_SECRET_024 https://x.test");
        assert!(out.contains("admin:") && out.contains("https://x.test"), "{out}");
        for normal in [
            "mkdir -p build",
            "ssh -p 22 host",
            "tool --author alice",
            "tool --input-tokens 1200",
            "grep -n pattern file",
            "session_id=sess-123 project_id=proj-456 task_id=task-789",
            "input_tokens=1200 output_tokens=300 author=alice",
        ] {
            assert_eq!(redact_text(normal), normal, "normal changed: {normal}");
        }
        // JSON detail 里的无引号命令与 curl -u 同样遮盖。
        let detail = redact_value(&json!({
            "command": "mysql -pMYSQL_PASS_SECRET_018; curl -u admin:CURL_PASS_SECRET_024 https://x.test"
        }));
        let rendered = detail.to_string();
        assert_no_leak(&rendered, "MYSQL_PASS_SECRET_018", "detail -p");
        assert_no_leak(&rendered, "CURL_PASS_SECRET_024", "detail curl -u");
    }

    #[test]
    fn review_group4_common_token_formats_are_masked() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqenRfc2VjcmV0XzAyNSIsImlhdCI6MTcwMDAwMDAwMH0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let aws = "AKIAQWERTYUIOPASDFGH";
        let github = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let google = "AIzaSyA1B2C3D4E5F6G7H8I9J0KLmnopqrstuv";
        let key_body = "MIIEowIBAAKCAQEA_PRIVATE_KEY_BODY_SECRET_030";
        let private_key = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{key_body}\n-----END RSA PRIVATE KEY-----"
        );
        let samples: Vec<(&str, String, String)> = vec![
            ("aws", format!("aws key {aws} used"), aws.to_string()),
            ("github", format!("github token {github} used"), github.to_string()),
            ("google", format!("google key {google} used"), google.to_string()),
            ("jwt", format!("jwt {jwt} end"), jwt.to_string()),
            (
                "private_key",
                format!("note\n{private_key}\nend"),
                key_body.to_string(),
            ),
        ];
        for (label, text, secret) in &samples {
            let out = redact_text(text);
            assert_no_leak(&out, secret, label);
            assert!(out.contains("****"), "{label}: {out}");
            assert_eq!(redact_text(&out), out, "{label}: not idempotent: {out}");
        }
        // 私钥头尾保留，正文不再包含原内容。
        let out = redact_text(&format!("note\n{private_key}\nend"));
        assert!(out.contains("BEGIN RSA PRIVATE KEY") && out.contains("END RSA PRIVATE KEY"), "{out}");
        assert!(!out.contains(key_body), "{out}");
        // JSON detail 与嵌套字符串中的令牌同样遮盖。
        let detail = redact_value(&json!({
            "note": format!("found {aws} and {github}"),
            "google_key": google,
            "jwt": jwt,
            "pem": private_key,
            "session_id": "sess-123",
            "project_id": "proj-456",
            "task_id": "task-789",
            "author": "alice",
            "input_tokens": 1200,
            "output_tokens": 300,
        }));
        let rendered = detail.to_string();
        for secret in [aws, github, google, jwt, key_body] {
            assert_no_leak(&rendered, secret, "detail token format");
        }
        assert_eq!(detail["session_id"], "sess-123");
        assert_eq!(detail["project_id"], "proj-456");
        assert_eq!(detail["task_id"], "task-789");
        assert_eq!(detail["author"], "alice");
        assert_eq!(detail["input_tokens"], 1200);
        assert_eq!(detail["output_tokens"], 300);
    }

    #[tokio::test]
    async fn review_group4_all_cases_are_masked_in_memory_disk_and_export() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJqenRfc2VjcmV0XzAyNSIsImlhdCI6MTcwMDAwMDAwMH0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let key_body = "MIIEowIBAAKCAQEA_PRIVATE_KEY_BODY_SECRET_030";
        let message = format!(
            "url https://x.test/a?%74%6F%6B%65%6E=ENC_TOKEN_SECRET_001\n\
             obj {{'token': 'SINGLE_QUOTE_SECRET_006'}}\n\
             json {{\"token\": 123456789}} {{\"token\": [\"ARRAY_SECRET_009\"]}}\n\
             arr [[\"Cookie\", \"COOKIE_VALUE_SECRET_015\", \"COOKIE_EXTRA_SECRET_016\"]]\n\
             cmd mysql -pMYSQL_PASS_SECRET_018 --token LONG_TOKEN_SECRET_020 --password 'LONG_QUOTED_PASS_SECRET_022'\n\
             curl -u admin:CURL_PASS_SECRET_024 https://x.test\n\
             aws {aws} github {github} google {google} jwt {jwt}\n\
             -----BEGIN RSA PRIVATE KEY-----\n{key_body}\n-----END RSA PRIVATE KEY-----\n\
             normal session_id=sess-123 project_id=proj-456 task_id=task-789 input_tokens=1200 output_tokens=300 author=alice",
            aws = "AKIAQWERTYUIOPASDFGH",
            github = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            google = "AIzaSyA1B2C3D4E5F6G7H8I9J0KLmnopqrstuv",
        );
        let secrets = [
            "ENC_TOKEN_SECRET_001",
            "SINGLE_QUOTE_SECRET_006",
            "123456789",
            "ARRAY_SECRET_009",
            "COOKIE_VALUE_SECRET_015",
            "COOKIE_EXTRA_SECRET_016",
            "MYSQL_PASS_SECRET_018",
            "LONG_TOKEN_SECRET_020",
            "LONG_QUOTED_PASS_SECRET_022",
            "CURL_PASS_SECRET_024",
            "AKIAQWERTYUIOPASDFGH",
            "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "AIzaSyA1B2C3D4E5F6G7H8I9J0KLmnopqrstuv",
            jwt,
            key_body,
        ];
        let record = crate::logs::LogRecord {
            id: "group4-redact".into(),
            time: 1_700_000_000_000,
            category: crate::logs::LogCategory::Pentest,
            level: crate::logs::LogLevel::Info,
            event: "tool_call".into(),
            message,
            project_id: Some("proj-456".into()),
            session_id: Some("sess-123".into()),
            task_id: Some("task-789".into()),
            detail: json!({
                "headers": [["Cookie", "COOKIE_VALUE_SECRET_015", "COOKIE_EXTRA_SECRET_016"]],
                "raw": "{\"token\": [\"ARRAY_SECRET_009\"]}",
                "params": {"token": 123456789},
                "normal": {
                    "session_id": "sess-123",
                    "project_id": "proj-456",
                    "task_id": "task-789",
                    "input_tokens": 1200,
                    "output_tokens": 300,
                    "author": "alice"
                }
            }),
        };
        let dir = std::env::temp_dir().join(format!("oxsy-redact-group4-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::logs::LogStore::open(&dir);
        let published = store.publish(record);
        store.flush();
        // In-memory record is sanitized.
        let memory_text = serde_json::to_string(&published).unwrap();
        for secret in secrets {
            assert_no_leak(&memory_text, secret, "in-memory record");
        }
        // Disk JSONL file contains no original secret.
        let file = dir.join(crate::logs::log_file_name(
            crate::logs::LogCategory::Pentest,
            published.time,
        ));
        let disk_text = std::fs::read_to_string(&file).expect("log file written");
        for secret in secrets {
            assert_no_leak(&disk_text, secret, "disk log file");
        }
        // Export path (re-sanitized) contains no original secret and keeps normal fields.
        let reopened = crate::logs::LogStore::open(&dir);
        let exported = reopened.export(&crate::logs::LogFilter::default(), None);
        let mut body = String::new();
        for mut rec in exported {
            sanitize_record(&mut rec);
            body.push_str(&serde_json::to_string(&rec).unwrap());
            body.push('\n');
        }
        assert!(!body.is_empty());
        for secret in secrets {
            assert_no_leak(&body, secret, "exported jsonl body");
        }
        let line: Value = serde_json::from_str(body.lines().next().unwrap()).unwrap();
        assert_eq!(line["detail"]["normal"]["session_id"], "sess-123");
        assert_eq!(line["detail"]["normal"]["project_id"], "proj-456");
        assert_eq!(line["detail"]["normal"]["task_id"], "task-789");
        assert_eq!(line["detail"]["normal"]["input_tokens"], 1200);
        assert_eq!(line["detail"]["normal"]["output_tokens"], 300);
        assert_eq!(line["detail"]["normal"]["author"], "alice");
        assert_eq!(line["project_id"], "proj-456");
        assert_eq!(line["session_id"], "sess-123");
        assert_eq!(line["task_id"], "task-789");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
