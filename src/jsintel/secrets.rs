//! Hardcoded credential candidate extraction with mandatory masking.
//!
//! Tier A: high-confidence key formats (Aliyun/AWS/Tencent AK, JWT, PEM key, webhooks).
//! Tier B: key/value assignments (`password: "..."`) with placeholder filtering.
//! Neither `masked_value` nor `snippet` ever contains the raw secret value.

use crate::jsintel::SecretCandidate;
use crate::sitemap::extract::redact_text;
use base64::Engine;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy)]
struct TierAPattern {
    kind: &'static str,
    pattern: &'static str,
}

static TIER_A_PATTERNS: &[TierAPattern] = &[
    TierAPattern {
        kind: "aliyun_ak",
        pattern: r"\bLTAI[A-Za-z0-9]{12,20}\b",
    },
    TierAPattern {
        kind: "aws_ak",
        pattern: r"\bAKIA[0-9A-Z]{16}\b",
    },
    TierAPattern {
        kind: "tencent_ak",
        pattern: r"\bAKID[A-Za-z0-9]{13,20}\b",
    },
    TierAPattern {
        kind: "jwt",
        pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b",
    },
    TierAPattern {
        kind: "private_key",
        pattern: r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    },
    TierAPattern {
        kind: "webhook",
        pattern: r"https://oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]+",
    },
    TierAPattern {
        kind: "webhook",
        pattern: r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]+",
    },
];

fn tier_a_regexes() -> &'static [(&'static str, Regex)] {
    static RES: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    RES.get_or_init(|| {
        TIER_A_PATTERNS
            .iter()
            .map(|p| (p.kind, Regex::new(p.pattern).expect("tier A secret regex")))
            .collect()
    })
}

fn tier_b_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(password|passwd|pwd|secret|secret[_-]?key|access[_-]?key(?:[_-]?secret)?|api[_-]?key|app[_-]?key|app[_-]?secret|token|login[_-]?pwd)\b\s*[:=]\s*["']([^"'\n]{4,120})["']"#,
        )
        .expect("tier B secret regex")
    })
}

fn key_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"([A-Za-z_$][\w$-]*)["']?\s*[:=]\s*["']?\s*$"#).expect("key name regex")
    })
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn newline_offsets(source: &str) -> Vec<usize> {
    source
        .as_bytes()
        .iter()
        .enumerate()
        .filter_map(|(i, b)| (*b == b'\n').then_some(i))
        .collect()
}

fn line_at(newlines: &[usize], offset: usize) -> usize {
    newlines.partition_point(|&p| p < offset) + 1
}

/// Mask a secret value so that the raw value is never fully preserved and short secrets
/// never leak most of their characters.
///
/// Length tiers (characters): `<= 8` → `"****"`; `9..=12` → first 2 + `"****"` + last 2;
/// `13..=16` → first 3 + `"****"` + last 3; `> 16` → first 4 + `"****"` + last 4. Every tier
/// exposes fewer than half of the characters for lengths ≥ 9 (BUG-16).
/// URL webhooks keep only scheme+host+path with `access_token=****` / `key=****`.
pub fn mask_secret(raw: &str) -> String {
    let s = raw.trim();
    if s.starts_with("http://") || s.starts_with("https://") {
        let has_token = s.contains("access_token=");
        let has_key = !has_token && s.contains("key=");
        if has_token || has_key {
            if let Ok(u) = url::Url::parse(s) {
                let host = u.host_str().unwrap_or("");
                if !host.is_empty() {
                    let mut b = format!("{}://{}", u.scheme(), host);
                    if let Some(port) = u.port() {
                        b.push_str(&format!(":{port}"));
                    }
                    b.push_str(u.path());
                    return if has_token {
                        format!("{b}?access_token=****")
                    } else {
                        format!("{b}?key=****")
                    };
                }
            }
            let prefix = s.split('?').next().unwrap_or(s).trim_end_matches('&');
            return if has_token {
                format!("{prefix}?access_token=****")
            } else {
                format!("{prefix}?key=****")
            };
        }
    }
    let count = s.chars().count();
    if count <= 8 {
        return "****".to_string();
    }
    let keep = match count {
        9..=12 => 2,
        13..=16 => 3,
        _ => 4,
    };
    let first: String = s.chars().take(keep).collect();
    let tail: String = s
        .chars()
        .rev()
        .take(keep)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{first}****{tail}")
}

fn infer_key_name(source: &str, match_start: usize) -> Option<String> {
    let start = floor_boundary(source, match_start.saturating_sub(80));
    let window = &source[start..match_start];
    let caps = key_name_regex().captures(window)?;
    let name = caps.get(1)?.as_str();
    if name.is_empty() { None } else { Some(name.to_string()) }
}

/// Mask any tier-A key formats that appear inside a snippet (for example a Tier B password
/// snippet captured near an `accessKeyId: "LTAI..."` literal) so snippets never leak raw keys.
fn redact_tier_a_text(input: &str) -> String {
    let mut out = input.to_string();
    for (kind, re) in tier_a_regexes() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                let raw = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if *kind == "private_key" {
                    "****".to_string()
                } else {
                    mask_secret(raw)
                }
            })
            .into_owned();
    }
    out
}

fn make_redacted_snippet(
    source: &str,
    start: usize,
    end: usize,
    raw: &str,
    masked: &str,
) -> String {
    let left = floor_boundary(source, start.saturating_sub(100));
    let mut right = (end + 100).min(source.len());
    while right > end && !source.is_char_boundary(right) {
        right -= 1;
    }
    let ctx = &source[left..right];
    let replaced = ctx.replace(raw, masked);
    let redacted = redact_text(&replaced);
    redact_tier_a_text(&redacted).chars().take(240).collect()
}

fn jwt_has_alg(raw: &str) -> bool {
    let Some(first) = raw.split('.').next() else {
        return false;
    };
    let trimmed = first.trim_end_matches('=');
    let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) else {
        return false;
    };
    let text = String::from_utf8_lossy(&decoded);
    text.contains("\"alg\"") || text.contains("'alg'")
}

fn is_placeholder_value(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    if v.starts_with("请输入") {
        return true;
    }
    if v.contains("${") {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "null"
            | "undefined"
            | "password"
            | "passwd"
            | "token"
            | "secret"
            | "******"
            | "***"
            | "xxx"
            | "xxxx"
            | "your_password"
            | "yourpassword"
            | "changeme"
            | "example"
    ) {
        return true;
    }
    if v.chars().all(|c| c == '*') {
        return true;
    }
    if v.chars().all(|c| c.is_ascii_digit()) && v.len() < 6 && v != "123456" {
        return true;
    }
    false
}

/// Scan JS source for hardcoded secret candidates (masked).
pub fn scan_secrets(source: &str, script_url: &str) -> Vec<SecretCandidate> {
    let newlines = newline_offsets(source);
    let mut out: Vec<SecretCandidate> = Vec::new();
    let mut seen: HashSet<(String, String, usize)> = HashSet::new();

    for (kind, re) in tier_a_regexes() {
        for m in re.find_iter(source) {
            let raw = m.as_str();
            if *kind == "jwt" && !jwt_has_alg(raw) {
                continue;
            }
            let line = line_at(&newlines, m.start());
            let masked = if *kind == "private_key" {
                "****".to_string()
            } else {
                mask_secret(raw)
            };
            if masked.contains(raw) {
                continue;
            }
            let key = (kind.to_string(), masked.clone(), line);
            if !seen.insert(key) {
                continue;
            }
            let key_name = infer_key_name(source, m.start());
            let snippet = make_redacted_snippet(source, m.start(), m.end(), raw, &masked);
            out.push(SecretCandidate {
                kind: (*kind).to_string(),
                key_name,
                masked_value: masked,
                tier: "A".to_string(),
                script_url: script_url.to_string(),
                line,
                snippet,
            });
        }
    }

    for caps in tier_b_regex().captures_iter(source) {
        let Some(full) = caps.get(0) else { continue };
        let key_name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let value_match = caps.get(2);
        let Some(vm) = value_match else { continue };
        let value = vm.as_str();
        if is_placeholder_value(value) {
            continue;
        }
        let line = line_at(&newlines, full.start());
        let kind = if value == "123456" {
            "weak_password_hint"
        } else {
            "password_field"
        };
        let masked = mask_secret(value);
        if masked.contains(value) {
            continue;
        }
        let key = (kind.to_string(), masked.clone(), line);
        if !seen.insert(key) {
            continue;
        }
        // Replace only the value slice (not the key) to build a redacted snippet.
        let snippet = make_redacted_snippet(source, vm.start(), vm.end(), value, &masked);
        out.push(SecretCandidate {
            kind: kind.to_string(),
            key_name: Some(key_name.to_string()),
            masked_value: masked,
            tier: "B".to_string(),
            script_url: script_url.to_string(),
            line,
            snippet,
        });
    }

    out.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.tier.cmp(&b.tier))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.masked_value.cmp(&b.masked_value))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliyun_ak_is_tier_a_and_masked_without_raw_value() {
        let raw = "LTAI1234567890abcdefgh";
        let src = format!("const cfg = {{ accessKeyId: \"{raw}\" }};");
        let list = scan_secrets(&src, "https://t.com/app.js");
        let hit = list.iter().find(|s| s.kind == "aliyun_ak").expect("aliyun hit");
        assert_eq!(hit.tier, "A");
        assert!(!hit.masked_value.contains(raw), "{}", hit.masked_value);
        assert!(hit.masked_value.starts_with("LTAI****"), "{}", hit.masked_value);
        assert!(hit.masked_value.ends_with("efgh"), "{}", hit.masked_value);
        assert!(!hit.snippet.contains(raw), "{}", hit.snippet);
        assert_eq!(hit.key_name.as_deref(), Some("accessKeyId"));
    }

    #[test]
    fn password_field_is_tier_b_and_placeholders_filtered() {
        let src = r#"
const a = { password: "hunter2" };
const b = { password: "******" };
const c = { password: "" };
const d = { password: "请输入密码" };
const e = { password: "null" };
const f = { password: "your_password" };
const g = { password: "123456" };
"#;
        let list = scan_secrets(src, "https://t.com/app.js");
        let hunter = list
            .iter()
            .find(|s| s.tier == "B" && s.key_name.as_deref() == Some("password") && s.kind == "password_field")
            .expect("hunter2 hit");
        assert_eq!(hunter.masked_value, "****");
        assert!(!hunter.snippet.contains("hunter2"), "{}", hunter.snippet);
        assert!(!list.iter().any(|s| s.snippet.contains("hunter2")));
        assert!(!list.iter().any(|s| s.masked_value.contains("请输入")));
        assert!(!list.iter().any(|s| s.masked_value.contains("your_password")));
        assert!(!list.iter().any(|s| s.masked_value == "null"));
        // Exactly hunter2 + 123456 survive.
        assert_eq!(list.len(), 2, "{list:#?}");
        assert!(list.iter().any(|s| s.kind == "weak_password_hint" && s.masked_value == "****"));
    }

    #[test]
    fn webhook_jwt_and_pem_are_detected_and_masked() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let webhook = "https://oapi.dingtalk.com/robot/send?access_token=abcdef1234567890";
        let pem = "-----BEGIN RSA PRIVATE KEY-----";
        let src = format!("const t=\"{jwt}\";\nconst w=\"{webhook}\";\nconst p=`{pem}`;\nconst bad=\"eyJub3RfYWxnIn0.eyJzdWIiOiIxIn0.abcdef\";");
        let list = scan_secrets(&src, "https://t.com/app.js");
        let j = list.iter().find(|s| s.kind == "jwt").expect("jwt hit");
        assert_eq!(j.tier, "A");
        assert!(!j.masked_value.contains("eyJhbGci"));
        assert!(!j.snippet.contains(jwt));
        let w = list.iter().find(|s| s.kind == "webhook").expect("webhook hit");
        assert!(w.masked_value.contains("access_token=****"), "{}", w.masked_value);
        assert!(!w.masked_value.contains("abcdef1234567890"));
        assert!(!w.snippet.contains("abcdef1234567890"));
        assert!(list.iter().any(|s| s.kind == "private_key"));
        // Invalid base64 / header without `"alg"` must be rejected.
        assert!(scan_secrets("eyJub3RfYWxnIn0.eyJzdWIiOiIxIn0.abcdef", "x")
            .iter()
            .all(|s| s.kind != "jwt"));
    }

    #[test]
    fn mask_secret_rules() {
        assert_eq!(mask_secret("short"), "****");
        assert_eq!(mask_secret("12345678"), "****");
        assert_eq!(mask_secret("LTAI1234567890abcd"), "LTAI****abcd");
        // Bug-16: 9-12 char secrets expose only 2+2 characters (never most of the value).
        let cases = [
            ("123456789", "12****89", 4),
            ("1234567890", "12****90", 4),
            ("123456789012", "12****12", 4),
            ("1234567890123", "123****123", 6),
            ("1234567890123456", "123****456", 6),
            ("12345678901234567", "1234****4567", 8),
        ];
        for (raw, expected, exposed) in cases {
            let masked = mask_secret(raw);
            assert_eq!(masked, expected, "raw len {}", raw.chars().count());
            assert!(!masked.contains(raw));
            let visible = masked.chars().filter(|c| *c != '*').count();
            assert_eq!(visible, exposed);
            assert!(visible * 2 < raw.chars().count(), "{raw} exposed {visible}");
        }
        assert_eq!(mask_secret("1234567890123456").len(), 10);
        let ding = mask_secret("https://oapi.dingtalk.com/robot/send?access_token=secret123456");
        assert!(ding.contains("access_token=****"), "{ding}");
        assert!(!ding.contains("secret123456"), "{ding}");
        assert!(mask_secret("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcdef-123")
            .ends_with("key=****"));
    }

    #[test]
    fn tier_b_snippet_redacts_nearby_tier_a_keys() {
        let key = format!("{}{}", "LT", "AI5tQ9abcdefgh1234");
        let src = format!("const accessKeyId = \"{key}\"; const password = \"hunter2\";");
        let list = scan_secrets(&src, "app.js");
        let pwd = list.iter().find(|s| s.kind == "password_field").expect("password hit");
        assert!(!pwd.snippet.contains(&key), "{}", pwd.snippet);
        assert!(pwd.snippet.contains("LTAI****1234"), "{}", pwd.snippet);
    }
}
