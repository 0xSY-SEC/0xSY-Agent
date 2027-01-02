//! Fingerprint rules for frontend frameworks/build tools/components and backend/WAF
//! (from traffic response headers + body head).

use crate::jsintel::{FingerprintHit, TechStackReport};
use crate::traffic::TrafficDetail;
use regex::Regex;
use std::sync::OnceLock;

const MAX_JS_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_TRAFFIC_BODY_CHARS: usize = 4 * 1024;
const MAX_EVIDENCE_CHARS: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Category {
    Frontend,
    Components,
}

struct RuleSpec {
    name: &'static str,
    pattern: &'static str,
    category: Category,
    version_pattern: Option<&'static str>,
    version_source: &'static str,
    filename_pattern: Option<&'static str>,
    confidence: &'static str,
}

struct CompiledRule {
    spec: &'static RuleSpec,
    re: Regex,
    version_re: Option<Regex>,
    filename_re: Option<Regex>,
}

/// Static fingerprint rule table (frontend/build-tool/component rules; JS source input).
static RULE_SPECS: &[RuleSpec] = &[
    RuleSpec {
        name: "Webpack 5",
        pattern: r"webpackChunk",
        category: Category::Frontend,
        version_pattern: None,
        version_source: "unknown",
        filename_pattern: None,
        confidence: "medium",
    },
    RuleSpec {
        name: "Webpack 4",
        pattern: r"webpackJsonp",
        category: Category::Frontend,
        version_pattern: None,
        version_source: "unknown",
        filename_pattern: None,
        confidence: "medium",
    },
    RuleSpec {
        name: "Vite",
        pattern: r"__vite__|import\.meta\.(url|env)",
        category: Category::Frontend,
        version_pattern: None,
        version_source: "unknown",
        filename_pattern: None,
        confidence: "medium",
    },
    RuleSpec {
        name: "Next.js",
        pattern: r"__NEXT_DATA__|/_next/static/",
        category: Category::Frontend,
        version_pattern: None,
        version_source: "unknown",
        filename_pattern: None,
        confidence: "medium",
    },
    RuleSpec {
        name: "Nuxt",
        pattern: r"__NUXT__",
        category: Category::Frontend,
        version_pattern: None,
        version_source: "unknown",
        filename_pattern: None,
        confidence: "medium",
    },
    RuleSpec {
        name: "Vue 3",
        pattern: r"__VUE__|createVNode|_openBlock",
        category: Category::Frontend,
        version_pattern: Some(r#"Vue\.version\s*=\s*["']([\d.]+)["']"#),
        version_source: "property",
        filename_pattern: Some(r"(?i)vue[.-]?([\d]+\.[\d.]+)(?:\.min)?\.js"),
        confidence: "high",
    },
    RuleSpec {
        name: "Vue 2",
        pattern: r"\b_vm\b|Vue\.prototype",
        category: Category::Frontend,
        version_pattern: Some(r#"Vue\.version\s*=\s*["']([\d.]+)["']"#),
        version_source: "property",
        filename_pattern: Some(r"(?i)vue[.-]?([\d]+\.[\d.]+)(?:\.min)?\.js"),
        confidence: "high",
    },
    RuleSpec {
        name: "React",
        pattern: r"__reactFiber\$|react\.production\.min\.js|jsxRuntime",
        category: Category::Frontend,
        version_pattern: Some(r#"React\.version\s*=\s*["']([\d.]+)["']"#),
        version_source: "property",
        filename_pattern: Some(r"(?i)react[.-]([\d]+\.[\d.]+)(?:\.production)?(?:\.min)?\.js"),
        confidence: "high",
    },
    RuleSpec {
        name: "Angular",
        pattern: r"ɵcmp|ɵfac|ng-version",
        category: Category::Frontend,
        version_pattern: Some(r#"ng-version\s*=\s*["']?([\d.]+)"#),
        version_source: "property",
        filename_pattern: None,
        confidence: "high",
    },
    RuleSpec {
        name: "Element UI",
        pattern: r"(?s)element-ui|ELEMENT.{0,4000}?el-button",
        category: Category::Components,
        version_pattern: Some(r"(?i)element-ui(?:@|/|[-.])?v?([\d]+\.[\d.]+)"),
        version_source: "property",
        filename_pattern: Some(r"(?i)element-ui[.-]([\d]+\.[\d.]+)"),
        confidence: "medium",
    },
    RuleSpec {
        name: "Element Plus",
        pattern: r"element-plus",
        category: Category::Components,
        version_pattern: Some(r"(?i)element-plus(?:@|/|[-.])?v?([\d]+\.[\d.]+)"),
        version_source: "property",
        filename_pattern: Some(r"(?i)element-plus[.-]([\d]+\.[\d.]+)"),
        confidence: "medium",
    },
    RuleSpec {
        name: "Ant Design",
        pattern: r"\bantd\b|ant-btn",
        category: Category::Components,
        version_pattern: Some(r"(?i)\bantd(?:@|/|[.-])([\d]+\.[\d.]+)"),
        version_source: "property",
        filename_pattern: Some(r"(?i)antd[.-]([\d]+\.[\d.]+)"),
        confidence: "medium",
    },
    RuleSpec {
        name: "jQuery",
        pattern: r"\bjQuery\b",
        category: Category::Components,
        version_pattern: Some(r"(?i)jQuery\s+v?([\d]+\.[\d.]+)"),
        version_source: "banner",
        filename_pattern: Some(r"(?i)jquery-([\d]+\.[\d.]+)(?:\.min)?\.js"),
        confidence: "high",
    },
    RuleSpec {
        name: "Axios",
        pattern: r"\baxios\b",
        category: Category::Components,
        version_pattern: Some(r#"VERSION\s*[:=]\s*["']([\d.]+)["']"#),
        version_source: "property",
        filename_pattern: Some(r"(?i)axios[.-]([\d]+\.[\d.]+)"),
        confidence: "medium",
    },
];

fn compiled_rules() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        RULE_SPECS
            .iter()
            .map(|spec| CompiledRule {
                spec,
                re: Regex::new(spec.pattern).expect("fingerprint pattern regex"),
                version_re: spec.version_pattern.map(|p| Regex::new(p).expect("version regex")),
                filename_re: spec.filename_pattern.map(|p| Regex::new(p).expect("filename regex")),
            })
            .collect()
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn evidence_around(s: &str, start: usize, end: usize) -> String {
    let left = floor_boundary(s, start.saturating_sub(40));
    let mut right = (end + 60).min(s.len());
    while right > end && !s.is_char_boundary(right) {
        right -= 1;
    }
    let raw = s[left..right].replace(['\r', '\n', '\t'], " ");
    raw.trim().chars().take(MAX_EVIDENCE_CHARS).collect()
}

fn truncate_evidence(s: &str) -> String {
    s.trim().chars().take(MAX_EVIDENCE_CHARS).collect()
}

fn confidence_rank(c: &str) -> u8 {
    match c {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Push a hit deduplicating by `(name, version)`, keeping the strongest evidence.
pub fn push_hit(dst: &mut Vec<FingerprintHit>, hit: FingerprintHit) {
    if let Some(existing) = dst
        .iter_mut()
        .find(|h| h.name == hit.name && h.version == hit.version)
    {
        let new_rank = confidence_rank(&hit.confidence);
        let old_rank = confidence_rank(&existing.confidence);
        if new_rank > old_rank
            || (new_rank == old_rank && hit.evidence.len() > existing.evidence.len())
        {
            *existing = hit;
        }
    } else {
        dst.push(hit);
    }
}

/// Merge `incoming` tech stack into `target` deduplicating each category by `(name, version)`.
pub fn merge_tech_stack(target: &mut TechStackReport, incoming: TechStackReport) {
    for hit in incoming.frontend {
        push_hit(&mut target.frontend, hit);
    }
    for hit in incoming.backend {
        push_hit(&mut target.backend, hit);
    }
    for hit in incoming.waf {
        push_hit(&mut target.waf, hit);
    }
    for hit in incoming.components {
        push_hit(&mut target.components, hit);
    }
}

/// Scan a JS bundle (first 2MB) for frontend frameworks, build tools and component libraries.
pub fn scan_js(source: &str, script_url: &str) -> TechStackReport {
    let mut report = TechStackReport::default();
    scan_js_into(source, script_url, &mut report);
    report
}

/// Same as [`scan_js`], merging hits into an existing report.
pub fn scan_js_into(source: &str, script_url: &str, report: &mut TechStackReport) {
    let sample = truncate_utf8(source, MAX_JS_SCAN_BYTES);
    let filename = script_url.rsplit('/').next().unwrap_or(script_url);
    for rule in compiled_rules() {
        let Some(m) = rule.re.find(sample) else {
            continue;
        };
        let mut version: Option<String> = None;
        let mut version_source = "unknown";
        if let Some(vre) = &rule.version_re
            && let Some(caps) = vre.captures(sample)
            && let Some(v) = caps.get(1)
        {
            version = Some(v.as_str().to_string());
            version_source = rule.spec.version_source;
        }
        if version.is_none()
            && let Some(fre) = &rule.filename_re
            && let Some(caps) = fre.captures(filename)
            && let Some(v) = caps.get(1)
        {
            version = Some(v.as_str().to_string());
            version_source = "filename";
        }
        let evidence = evidence_around(sample, m.start(), m.end());
        let hit = FingerprintHit {
            name: rule.spec.name.to_string(),
            version,
            confidence: rule.spec.confidence.to_string(),
            evidence,
            version_source: version_source.to_string(),
        };
        match rule.spec.category {
            Category::Frontend => push_hit(&mut report.frontend, hit),
            Category::Components => push_hit(&mut report.components, hit),
        }
    }
}

fn header<'a>(
    headers_lower: &'a std::collections::BTreeMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    headers_lower.get(name).map(String::as_str)
}

fn traffic_hit(
    dst: &mut Vec<FingerprintHit>,
    name: &str,
    confidence: &str,
    evidence: String,
    version: Option<String>,
    version_source: &str,
) {
    push_hit(
        dst,
        FingerprintHit {
            name: name.to_string(),
            version,
            confidence: confidence.to_string(),
            evidence: truncate_evidence(&evidence),
            version_source: version_source.to_string(),
        },
    );
}

/// Fingerprint backend frameworks and WAFs from captured traffic details
/// (response headers + first 4KB of response body).
pub fn scan_traffic(details: &[TrafficDetail]) -> TechStackReport {
    let mut report = TechStackReport::default();
    scan_traffic_into(details, &mut report);
    report
}

fn activemq_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)ActiveMQ[^0-9]{0,24}([0-9]+[.][0-9]+(?:[.][0-9]+)?)"#)
            .expect("activemq version regex")
    })
}

/// Same as [`scan_traffic`], merging hits into an existing report.
pub fn scan_traffic_into(details: &[TrafficDetail], report: &mut TechStackReport) {
    for d in details {
        let Some(resp) = d.response.as_ref() else {
            continue;
        };
        let mut headers: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
        for (k, v) in &resp.headers {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        let body: String = resp
            .body
            .as_deref()
            .unwrap_or("")
            .chars()
            .take(MAX_TRAFFIC_BODY_CHARS)
            .collect();
        let body_lower = body.to_ascii_lowercase();
        let url_lower = d.summary.url.to_ascii_lowercase();

        // Spring Boot Whitelabel / error JSON or x-application-context header.
        let boot_body = (body.contains("\"timestamp\"")
            && body.contains("\"status\"")
            && body.contains("\"error\"")
            && body.contains("\"path\""))
            || body.contains("Whitelabel Error Page");
        let boot_header = header(&headers, "x-application-context");
        if boot_body || boot_header.is_some() {
            let ev = if let Some(h) = boot_header {
                format!("x-application-context: {h}")
            } else {
                evidence_around(&body, 0, body.len().min(120))
            };
            traffic_hit(
                &mut report.backend,
                "Spring Boot",
                "high",
                ev,
                None,
                if boot_header.is_some() { "header" } else { "body" },
            );
        }

        // Shiro rememberMe=deleteMe cookie.
        let cookie_has_delete = headers
            .iter()
            .filter(|(k, _)| k.contains("cookie"))
            .any(|(_, v)| v.to_ascii_lowercase().contains("rememberme=deleteme"));
        if cookie_has_delete {
            let ev = headers
                .iter()
                .filter(|(k, _)| k.contains("cookie"))
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
                .join("; ");
            traffic_hit(
                &mut report.backend,
                "Shiro",
                "high",
                format!("set-cookie: {ev}"),
                None,
                "header",
            );
        }

        // Fastjson (suspected).
        if body.contains("com.alibaba.fastjson") {
            let pos = body.find("com.alibaba.fastjson").unwrap_or(0);
            traffic_hit(
                &mut report.backend,
                "Fastjson (suspected)",
                "medium",
                evidence_around(&body, pos, pos + "com.alibaba.fastjson".len()),
                None,
                "body",
            );
        }

        // Apache ActiveMQ web console / broker realm.
        let www_auth = header(&headers, "www-authenticate").unwrap_or("");
        let amq_auth = www_auth.to_ascii_lowercase().contains("activemq");
        let amq_body_pos = body_lower.find("activemq");
        if amq_auth || amq_body_pos.is_some() {
            let version = activemq_version_re()
                .captures(&body)
                .and_then(|caps| caps.get(1))
                .map(|m| m.as_str().to_string());
            let (ev, source) = if amq_auth {
                (format!("www-authenticate: {www_auth}"), "header")
            } else {
                let pos = amq_body_pos.unwrap_or(0);
                (evidence_around(&body, pos, pos + "activemq".len()), "body")
            };
            traffic_hit(
                &mut report.backend,
                "Apache ActiveMQ",
                "high",
                ev,
                version,
                source,
            );
        }

        // Springfox / Swagger.
        let sfox_url = url_lower.contains("swagger-resources")
            || url_lower.contains("springfox")
            || url_lower.contains("swagger-ui");
        let sfox_body = body_lower.contains("swagger-resources")
            || body_lower.contains("springfox");
        if sfox_url || sfox_body {
            let ev = if sfox_url {
                d.summary.url.clone()
            } else {
                let pos = body_lower
                    .find("swagger-resources")
                    .or_else(|| body_lower.find("springfox"))
                    .unwrap_or(0);
                evidence_around(&body, pos, pos + 20)
            };
            traffic_hit(
                &mut report.backend,
                "Springfox/Swagger",
                "medium",
                ev,
                None,
                if sfox_url { "header" } else { "body" },
            );
        }

        // Reverse proxies / servers.
        let server = header(&headers, "server").unwrap_or("");
        let server_lower = server.to_ascii_lowercase();
        if server_lower.contains("openresty") {
            traffic_hit(
                &mut report.backend,
                "OpenResty",
                "high",
                format!("server: {server}"),
                None,
                "header",
            );
        }
        if server_lower.contains("nginx") {
            traffic_hit(
                &mut report.backend,
                "Nginx",
                "high",
                format!("server: {server}"),
                None,
                "header",
            );
        }
        let envoy_header = headers.iter().find(|(k, _)| k.starts_with("x-envoy-"));
        if server_lower.contains("envoy") || envoy_header.is_some() {
            let ev = if server_lower.contains("envoy") {
                format!("server: {server}")
            } else if let Some((k, v)) = envoy_header {
                format!("{k}: {v}")
            } else {
                String::new()
            };
            traffic_hit(&mut report.backend, "Envoy", "high", ev, None, "header");
        }

        // Aliyun WAF.
        let acs_header = headers.iter().find(|(k, _)| k.contains("x-acs-"));
        let aliyun_body = body_lower.contains("errors.aliyun.com")
            || (body_lower.contains("aliyun") && body_lower.contains("waf"));
        if acs_header.is_some() || aliyun_body {
            let ev = if let Some((k, v)) = acs_header {
                format!("{k}: {v}")
            } else {
                evidence_around(&body, 0, body.len().min(120))
            };
            traffic_hit(&mut report.waf, "阿里云 WAF", "high", ev, None, "header");
        }

        // Cloudflare.
        if let Some(ray) = header(&headers, "cf-ray") {
            traffic_hit(
                &mut report.waf,
                "Cloudflare",
                "high",
                format!("cf-ray: {ray}"),
                None,
                "header",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{BodyEncoding, TrafficBody, TrafficDetail, TrafficState, TrafficSummary};
    use std::collections::BTreeMap;

    fn names(hits: &[FingerprintHit]) -> Vec<&str> {
        hits.iter().map(|h| h.name.as_str()).collect()
    }

    #[test]
    fn frontend_frameworks_are_distinguished() {
        let vue2 = r#"function Vue(){this._vm=this} Vue.prototype.$http = axios; window.Vue = Vue;"#;
        let r2 = scan_js(vue2, "https://t.com/js/vue-2.6.14.min.js");
        assert!(names(&r2.frontend).contains(&"Vue 2"), "{:?}", r2.frontend);
        assert!(!names(&r2.frontend).contains(&"Vue 3"));
        let v2 = r2.frontend.iter().find(|h| h.name == "Vue 2").unwrap();
        assert_eq!(v2.version.as_deref(), Some("2.6.14"));
        assert_eq!(v2.version_source, "filename");

        let vue3 = r#"const {createVNode, _openBlock} = Vue; window.__VUE__=true; Vue.version="3.4.21";"#;
        let r3 = scan_js(vue3, "https://t.com/js/app.js");
        assert!(names(&r3.frontend).contains(&"Vue 3"), "{:?}", r3.frontend);
        assert!(!names(&r3.frontend).contains(&"Vue 2"));
        assert_eq!(
            r3.frontend.iter().find(|h| h.name == "Vue 3").unwrap().version.as_deref(),
            Some("3.4.21")
        );

        let react = r#"var React=function(){}; "use strict"; __reactFiber$abc; React.version="18.2.0";"#;
        let rr = scan_js(react, "https://t.com/js/react.production.min.js");
        assert!(names(&rr.frontend).contains(&"React"));
        assert_eq!(
            rr.frontend.iter().find(|h| h.name == "React").unwrap().version.as_deref(),
            Some("18.2.0")
        );

        let angular = r#"<app-root ng-version="15.2.0"></app-root><script>var x = ɵcmp;</script>"#;
        let ra = scan_js(angular, "https://t.com/main.js");
        let hit = ra.frontend.iter().find(|h| h.name == "Angular").expect("angular hit");
        assert_eq!(hit.version.as_deref(), Some("15.2.0"));
        let angular_bare = r#"<app-root ng-version=16.1.2></app-root>"#;
        let rb = scan_js(angular_bare, "https://t.com/main.js");
        assert_eq!(
            rb.frontend.iter().find(|h| h.name == "Angular").unwrap().version.as_deref(),
            Some("16.1.2")
        );
    }

    fn detail_with(url: &str, headers: &[(&str, &str)], body: &str) -> TrafficDetail {
        let mut map = BTreeMap::new();
        for (k, v) in headers {
            map.insert((*k).to_string(), (*v).to_string());
        }
        TrafficDetail {
            summary: TrafficSummary {
                id: 1,
                key: "k".into(),
                time: 0,
                method: "GET".into(),
                url: url.into(),
                host: "t.com".into(),
                path: "/".into(),
                status: Some(200),
                status_text: Some("OK".into()),
                mime: Some("text/html".into()),
                size: body.len() as u64,
                body_bytes: body.len() as u64,
                wire_bytes: body.len() as u64,
                duration_ms: None,
                ttfb_ms: None,
                resource_type: Some("Document".into()),
                state: TrafficState::Complete,
                session_id: None,
                project_id: None,
                instance_key: None,
                source: "browser".into(),
                owner: None,
                tab_id: None,
            },
            request: None,
            response: Some(TrafficBody {
                headers: map,
                body: Some(body.to_string()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            error: None,
            frames: Vec::new(),
            frames_truncated: false,
            replayed_from: None,
        }
    }

    #[test]
    fn shiro_cookie_and_spring_boot_whitelabel_detected() {
        let shiro = detail_with(
            "https://t.com/login",
            &[("Set-Cookie", "rememberMe=deleteMe; Path=/")],
            "",
        );
        let rep = scan_traffic(&[shiro]);
        let hit = rep.backend.iter().find(|h| h.name == "Shiro").expect("shiro hit");
        assert_eq!(hit.confidence, "high");

        let boot_body = r#"{"timestamp":"2026-01-01T00:00:00.000+00:00","status":404,"error":"Not Found","path":"/x"}"#;
        let boot = detail_with("https://t.com/x", &[("Content-Type", "application/json")], boot_body);
        let rep2 = scan_traffic(&[boot]);
        assert!(rep2.backend.iter().any(|h| h.name == "Spring Boot"), "{:?}", rep2.backend);
    }

    #[test]
    fn activemq_backend_fingerprint_from_realm_header() {
        let d = detail_with(
            "http://192.168.111.10:8088/",
            &[("WWW-Authenticate", "basic realm=\"ActiveMQRealm\"")],
            "<title>Error 401 Unauthorized</title>",
        );
        let rep = scan_traffic(&[d]);
        let hit = rep
            .backend
            .iter()
            .find(|h| h.name == "Apache ActiveMQ")
            .expect("activemq hit");
        assert_eq!(hit.confidence, "high");
        assert!(hit.evidence.contains("ActiveMQRealm"));
    }

    #[test]
    fn waf_and_proxy_fingerprints() {
        let cf = detail_with(
            "https://t.com/",
            &[("Server", "cloudflare"), ("CF-RAY", "abc123-HKG")],
            "",
        );
        let rep = scan_traffic(&[cf]);
        assert!(rep.waf.iter().any(|h| h.name == "Cloudflare"));

        let ali = detail_with(
            "https://t.com/",
            &[("x-acs-trace-id", "123")],
            "errors.aliyun.com",
        );
        let rep2 = scan_traffic(&[ali]);
        assert!(rep2.waf.iter().any(|h| h.name == "阿里云 WAF"));

        let nginx = detail_with("https://t.com/", &[("Server", "nginx/1.24.0")], "");
        let rep3 = scan_traffic(&[nginx]);
        assert!(rep3.backend.iter().any(|h| h.name == "Nginx"));
    }
}
