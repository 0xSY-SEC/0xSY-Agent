//! Project scope hard gate: authoritative-domain / CIDR / port policy for active requests.
//!
//! [`ScopePolicy`] is attached to a project (`Project.scope`), optionally overridden per
//! session (`SessionMeta.scope`) and threaded through `AgentContext` / `ParentAgentState` so
//! every derived subagent inherits it. Active network tools (`browser`, `web_fetch`, `bash`
//! + its capture proxy) call [`ScopePolicy::check_url`] / [`ScopePolicy::check_bash_command`]
//! before sending traffic.
//!
//! An empty policy (`domains` and `cidrs` both empty) is *not enforced*: [`ScopePolicy::is_enforced`]
//! returns `false` and every check trivially succeeds, preserving pre-scope behavior.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::OnceLock;
use url::{Host, Url};

/// Maximum number of entries accepted in `domains` (and `exclude_domains`).
pub const MAX_SCOPE_DOMAINS: usize = 200;

/// Project / session scope policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePolicy {
    /// Authorized domains or origins: `"example.com"`, `"*.example.com"`,
    /// `"http://127.0.0.1:8787"`, `"192.168.1.10"` (explicit IP).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Excluded domains (checked before `domains`, e.g. third-party CDNs).
    #[serde(default)]
    pub exclude_domains: Vec<String>,
    /// Authorized IPs / CIDRs: `"192.168.111.0/24"`, `"10.0.0.5"`, `"::1/128"`.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Allowed ports (empty = any port; compared after default-port normalization 80/443).
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Whether bare IPs not explicitly listed in `domains`/`cidrs` may be requested
    /// (default `false`). When `domains` contains hostnames, bare IPs stay rejected even with
    /// this flag so a domain-scoped project cannot be bypassed by IP literals.
    #[serde(default)]
    pub allow_ip_direct: bool,
}

/// Scope violation returned by [`ScopePolicy`] checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeError {
    pub host: String,
    pub reason: String,
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "out of scope: host `{}` ({})", self.host, self.reason)
    }
}

impl std::error::Error for ScopeError {}

impl ScopePolicy {
    /// Whether this policy enforces anything (`domains` and `cidrs` both empty = disabled).
    pub fn is_enforced(&self) -> bool {
        !self.domains.is_empty() || !self.cidrs.is_empty()
    }

    /// Whether every field is at its default (used to interpret an empty patch object as
    /// "clear the scope").
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.exclude_domains.is_empty()
            && self.cidrs.is_empty()
            && self.ports.is_empty()
            && !self.allow_ip_direct
    }

    /// Validate the policy for persistence (entry-count caps and CIDR syntax).
    pub fn validate(&self) -> Result<(), String> {
        if self.domains.len() > MAX_SCOPE_DOMAINS {
            return Err(format!(
                "scope.domains must be at most {MAX_SCOPE_DOMAINS} entries"
            ));
        }
        if self.exclude_domains.len() > MAX_SCOPE_DOMAINS {
            return Err(format!(
                "scope.exclude_domains must be at most {MAX_SCOPE_DOMAINS} entries"
            ));
        }
        for cidr in &self.cidrs {
            if parse_cidr(cidr).is_none() {
                return Err(format!("invalid CIDR in scope.cidrs: `{cidr}`"));
            }
        }
        Ok(())
    }

    /// Check a (WHATWG-normalized) URL against this scope. Returns `Ok(())` when the policy is
    /// not enforced.
    ///
    /// Parsing goes through `url::Url` so authority-confusion tricks are resolved the same way
    /// as the rest of the request stack; raw inputs containing `\` are rejected outright
    /// because WHATWG parsers treat `\` as `/` while other consumers may not.
    pub fn check_url(&self, raw_url: &str) -> Result<(), ScopeError> {
        if !self.is_enforced() {
            return Ok(());
        }
        let raw = raw_url.trim();
        if raw.is_empty() {
            return Err(ScopeError { host: String::new(), reason: "empty URL".to_string() });
        }
        if raw.contains('\\') {
            return Err(ScopeError {
                host: raw.to_string(),
                reason: "backslash in URL is not allowed".to_string(),
            });
        }
        let url = Url::parse(raw).map_err(|e| ScopeError {
            host: raw.to_string(),
            reason: format!("invalid URL: {e}"),
        })?;
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(ScopeError {
                host: raw.to_string(),
                reason: format!("scheme `{scheme}` is not allowed"),
            });
        }
        let (host, ip_literal) = host_and_ip(&url).ok_or_else(|| ScopeError {
            host: raw.to_string(),
            reason: "missing host".to_string(),
        })?;
        let port = url
            .port_or_known_default()
            .or_else(|| default_port_for_scheme(&scheme));

        // exclude_domains always wins over domains.
        let excludes = parse_rules(&self.exclude_domains);
        if excludes
            .iter()
            .any(|rule| rule_matches_host(rule, &host, ip_literal, port))
        {
            return Err(ScopeError { host, reason: "excluded by scope".to_string() });
        }

        if !self.ports.is_empty() {
            let port_num = port.unwrap_or(0);
            if !self.ports.contains(&port_num) {
                return Err(ScopeError {
                    host,
                    reason: format!("port {port_num} not in allowed ports"),
                });
            }
        }

        let domain_rules = parse_rules(&self.domains);
        let cidrs: Vec<ParsedCidr> = self.cidrs.iter().filter_map(|c| parse_cidr(c)).collect();

        match ip_literal {
            Some(ip) => {
                let in_cidr = cidrs.iter().any(|cidr| cidr.contains(ip));
                let in_domains = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, Some(ip), port));
                if in_cidr || in_domains {
                    return Ok(());
                }
                let in_domains_any_port = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, Some(ip), None));
                if in_domains_any_port {
                    return Err(ScopeError {
                        host,
                        reason: format!("port {} not allowed for host", port.unwrap_or(0)),
                    });
                }
                let has_hostname_rules = domain_rules
                    .iter()
                    .any(|rule| rule.pattern.parse::<IpAddr>().is_err());
                if self.allow_ip_direct && !has_hostname_rules {
                    return Ok(());
                }
                let reason = if self.allow_ip_direct {
                    "bare IP not explicitly in scope".to_string()
                } else {
                    "bare IP direct disabled".to_string()
                };
                Err(ScopeError { host, reason })
            }
            None => {
                if domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, None, port))
                {
                    return Ok(());
                }
                let host_matched = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &host, None, None));
                if host_matched {
                    return Err(ScopeError {
                        host,
                        reason: format!("port {} not allowed for host", port.unwrap_or(0)),
                    });
                }
                Err(ScopeError { host, reason: "domain not in scope".to_string() })
            }
        }
    }

    /// Validate one URL reported by a browser page/result (final/redirected/current tab URL).
    /// Blank URLs and browser-internal pages (`about:blank`, `chrome-error://`, ...) are ignored;
    /// every other URL must pass [`ScopePolicy::check_url`] (fail closed when enforced).
    pub fn check_reported_url(&self, url: &str) -> Result<(), ScopeError> {
        if !self.is_enforced() {
            return Ok(());
        }
        let trimmed = url.trim();
        if trimmed.is_empty() || is_browser_internal_url(trimmed) {
            return Ok(());
        }
        self.check_url(trimmed)
    }

    /// Validate every URL echoed in a browser sidecar result (`url`, `tabs[].url`,
    /// `bindings[].url` and nested `state` equivalents). Returns the first out-of-scope URL
    /// error; unenforced policies always succeed (BUG-26 defense-in-depth).
    pub fn check_reported_urls(&self, value: &serde_json::Value) -> Result<(), ScopeError> {
        if !self.is_enforced() {
            return Ok(());
        }
        let mut urls: Vec<&str> = Vec::new();
        collect_reported_urls(value, &mut urls, 0);
        for url in urls {
            self.check_reported_url(url)?;
        }
        Ok(())
    }

    /// Whether `host` belongs to `domains` / `cidrs` (used for intel `in_scope` labels; ignores
    /// port restrictions and `ports`, but still checks `exclude_domains` and `allow_ip_direct`).
    /// An unenforced policy treats every non-empty host as in scope.
    pub fn host_in_scope(&self, host: &str) -> bool {        if !self.is_enforced() {
            return true;
        }
        let raw = host.trim();
        if raw.is_empty() || raw.contains('\\') {
            return false;
        }
        let mut normalized = normalize_host(raw);
        // Accept "host:port" shorthand (but not bare IPv6 literals).
        if normalized.parse::<IpAddr>().is_err()
            && let Some((h, p)) = normalized.rsplit_once(':')
            && !h.contains(':')
            && p.parse::<u16>().is_ok()
        {
            normalized = h.to_string();
        }
        let ip_literal = match normalized.parse::<IpAddr>() {
            Ok(ip) => Some(canonical_ip(ip)),
            Err(_) => None,
        };
        let match_host = match ip_literal {
            Some(ip) => ip.to_string(),
            None => normalized.clone(),
        };
        let excludes = parse_rules(&self.exclude_domains);
        if excludes
            .iter()
            .any(|rule| rule_matches_host(rule, &match_host, ip_literal, None))
        {
            return false;
        }
        let domain_rules = parse_rules(&self.domains);
        match ip_literal {
            Some(ip) => {
                let in_cidr = self
                    .cidrs
                    .iter()
                    .filter_map(|c| parse_cidr(c))
                    .any(|cidr| cidr.contains(ip));
                let in_domains = domain_rules
                    .iter()
                    .any(|rule| rule_matches_host(rule, &match_host, Some(ip), None));
                let has_hostname_rules = domain_rules
                    .iter()
                    .any(|rule| rule.pattern.parse::<IpAddr>().is_err());
                in_cidr || in_domains || (self.allow_ip_direct && !has_hostname_rules)
            }
            None => domain_rules
                .iter()
                .any(|rule| rule_matches_host(rule, &match_host, None, None)),
        }
    }

    /// Pre-check a shell command when scope is enforced:
    /// * extract every literal `http(s)://` (and `ws(s)://`/`ftp://`, which are rejected by
    ///   scheme policy) URL from the command text and return the first scope violation;
    /// * reject explicit proxy-bypass / proxy-override flags (`--noproxy`, non-loopback or
    ///   empty `--proxy` / `-x`, non-empty `NO_PROXY=` assignments) and commands that strip
    ///   the proxy variables (`unset HTTP_PROXY`, `env -u HTTPS_PROXY`, `env -i`) that would
    ///   route requests around the scope-enforcing local proxy;
    /// * extract schemeless host / `host:port` targets passed to common network tools
    ///   (`curl example.com`, `wget host:8080/x`, `nc host 80`, `ssh user@host`, `nmap ...`)
    ///   and validate them against scope.
    ///
    /// Tokens containing shell variables / command substitution (`$`, `` ` ``) are not
    /// statically resolvable and are left to the scope-enforcing proxy. Argument values of
    /// `--bind` and `--listen` are ignored (local server bind addresses, not targets).
    ///
    /// **This is best-effort, not an OS-level network sandbox.** Scope enforcement for `bash`
    /// relies on (a) this textual pre-check and (b) the local proxy reached through
    /// `HTTP_PROXY`-style variables injected into the child. A program that ignores proxy
    /// variables (raw TCP/UDP tools, `nc`, `nmap`, DNS) or a sufficiently obfuscated
    /// removal of them cannot be caught here; the proxy only mediates HTTP(S). Treat the
    /// gate as a guard against accidental drift rather than a hard network boundary.
    pub fn check_bash_command(&self, command: &str) -> Result<(), ScopeError> {
        if !self.is_enforced() {
            return Ok(());
        }
        let masked = mask_ignored_bash_args(command);
        let re = url_regex();
        for m in re.find_iter(&masked) {
            if let Err(err) = self.check_url(m.as_str()) {
                return Err(err);
            }
        }
        self.check_bash_proxy_bypass(command)?;
        self.check_bash_schemeless_targets(command)
    }

    fn check_bash_proxy_bypass(&self, command: &str) -> Result<(), ScopeError> {
        static NOPROXY_RE: OnceLock<Regex> = OnceLock::new();
        static NO_PROXY_ENV_RE: OnceLock<Regex> = OnceLock::new();
        static PROXY_LONG_RE: OnceLock<Regex> = OnceLock::new();
        static PROXY_SHORT_RE: OnceLock<Regex> = OnceLock::new();

        let noproxy = NOPROXY_RE.get_or_init(|| {
            Regex::new(r#"(?i)(?:^|[\s;|&(])["']?--noproxy(?:["']|\s+|=|$)"#).expect("noproxy regex")
        });
        if noproxy.is_match(command) {
            return Err(ScopeError {
                host: "--noproxy".to_string(),
                reason: "`--noproxy` bypasses the scope-enforcing proxy (forbidden when scope is enforced)"
                    .to_string(),
            });
        }

        // Stripping the injected proxy variables (`unset HTTP_PROXY`, `env -u HTTPS_PROXY`,
        // `env -i`, `exec env -i`, `export HTTP_PROXY=` with an empty value) lets the child
        // connect directly to any host, so these are hard rejections, not prompts.
        self.check_bash_proxy_strip(command)?;

        let no_proxy_env = NO_PROXY_ENV_RE.get_or_init(|| {
            Regex::new(r#"(?i)(?:^|[\s;|&])(?:export\s+)?NO_PROXY=('[^']*'|"[^"]*"|\S*)"#)
                .expect("NO_PROXY assignment regex")
        });
        for caps in no_proxy_env.captures_iter(command) {
            let raw_val = caps.get(1).map(|m| m.as_str()).unwrap_or("").trim();
            let unquoted = raw_val.trim_matches(|c| c == '"' || c == '\'');
            if !unquoted.is_empty() {
                return Err(ScopeError {
                    host: "--proxy".to_string(),
                    reason: "non-empty `NO_PROXY` assignment bypasses the scope-enforcing proxy"
                        .to_string(),
                });
            }
        }

        static HTTP_PROXY_ENV_RE: OnceLock<Regex> = OnceLock::new();
        let http_proxy_env = HTTP_PROXY_ENV_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)(?:^|[\s;|&])(?:export\s+)?(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)=('[^']*'|"[^"]*"|\S*)"#,
            )
            .expect("HTTP_PROXY assignment regex")
        });
        for caps in http_proxy_env.captures_iter(command) {
            let raw_val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if !is_loopback_env_proxy(raw_val) {
                return Err(ScopeError {
                    host: raw_val.trim_matches(|c| c == '"' || c == '\'').to_string(),
                    reason: "`HTTP_PROXY`/`HTTPS_PROXY` override bypasses the scope-enforcing proxy"
                        .to_string(),
                });
            }
        }

        let is_loopback_proxy_value = is_loopback_proxy_host_value;

        let proxy_long = PROXY_LONG_RE.get_or_init(|| {
            Regex::new(r#"--proxy(?:\s*=\s*|\s+)([^\s;|&]+)"#).expect("long proxy flag regex")
        });
        for caps in proxy_long.captures_iter(command) {
            let val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if !is_loopback_proxy_value(val) {
                return Err(ScopeError {
                    host: val.trim_matches(|c| c == '"' || c == '\'').to_string(),
                    reason: "`--proxy` override bypasses the scope-enforcing proxy".to_string(),
                });
            }
        }

        // `-x` is curl's short proxy flag; only treat it as such when a curl token exists
        // (avoids false positives on `tar -x ...` or other commands).
        let has_curl_word = tokenize_bash_words(command).iter().any(|w| {
            bash_tool_basename(w).as_deref() == Some("curl")
        });
        if has_curl_word {
            let proxy_short = PROXY_SHORT_RE.get_or_init(|| {
                Regex::new(r"(?:^|\s)-x\s+([^\s;|&]+)").expect("short proxy flag regex")
            });
            for caps in proxy_short.captures_iter(command) {
                let val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if !is_loopback_proxy_value(val) {
                    return Err(ScopeError {
                        host: val.trim_matches(|c| c == '"' || c == '\'').to_string(),
                        reason: "`-x` proxy override bypasses the scope-enforcing proxy".to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Reject command segments that would strip the scope-enforcing proxy environment
    /// variables before running a program: `unset HTTP_PROXY ...`, `env -u NAME ...`,
    /// `env -i ...` (empty environment), `export -n HTTP_PROXY`, or re-assigning an empty
    /// value (`HTTP_PROXY=` is already rejected by the assignment check below; this covers the
    /// removal forms). Works per shell segment so `ls && env -u HTTP_PROXY curl x` is caught.
    fn check_bash_proxy_strip(&self, command: &str) -> Result<(), ScopeError> {
        const PROXY_VARS: [&str; 8] = [
            "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy", "rsync_proxy",
            "HTTP_PROXY", "HTTPS_PROXY",
        ];
        let is_proxy_var = |name: &str| {
            let lower = name.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "http_proxy" | "https_proxy" | "all_proxy" | "no_proxy" | "ftp_proxy" | "rsync_proxy"
            )
        };
        let _ = PROXY_VARS;
        let reject = |form: &str| ScopeError {
            host: form.to_string(),
            reason: format!(
                "`{form}` removes the scope-enforcing proxy variables; the command would connect directly and bypass project scope"
            ),
        };
        for segment in tokenize_bash_words(command).split(|t| t == "\u{1}") {
            if segment.is_empty() {
                continue;
            }
            // Skip leading `VAR=value` assignments and wrappers to find the command word.
            let mut idx = 0usize;
            while idx < segment.len() {
                let w = segment[idx].as_str();
                let is_assignment = w
                    .split_once('=')
                    .is_some_and(|(name, _)| !name.is_empty() && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_'));
                let is_wrapper = matches!(w, "sudo" | "command" | "nohup" | "time" | "exec" | "nice" | "builtin");
                if is_assignment || is_wrapper {
                    idx += 1;
                    if is_wrapper {
                        while idx < segment.len() && segment[idx].starts_with('-') {
                            idx += 1;
                        }
                    }
                    continue;
                }
                break;
            }
            let Some(head) = segment.get(idx).map(String::as_str) else { continue };
            let base = bash_tool_basename(head).unwrap_or_default();
            let args = &segment[idx + 1..];
            match base.as_str() {
                "unset" => {
                    if args.iter().any(|a| is_proxy_var(a)) {
                        return Err(reject("unset <proxy>"));
                    }
                }
                "env" => {
                    // `env -i` (ignore environment) or `env -u NAME`.
                    let mut i = 0usize;
                    let mut ignore_env = false;
                    let mut unset_proxy = false;
                    while i < args.len() {
                        let a = args[i].as_str();
                        if a == "-i" || a == "--ignore-environment" {
                            ignore_env = true;
                        } else if a == "-u" || a == "--unset" {
                            if args.get(i + 1).is_some_and(|n| is_proxy_var(n)) {
                                unset_proxy = true;
                            }
                            i += 1;
                        } else if let Some(name) = a.strip_prefix("-u").filter(|n| !n.is_empty()) {
                            if is_proxy_var(name) {
                                unset_proxy = true;
                            }
                        } else if let Some(name) = a.strip_prefix("--unset=") {
                            if is_proxy_var(name) {
                                unset_proxy = true;
                            }
                        } else if a.starts_with('-') {
                            // Bundled short flags such as `-iu HTTP_PROXY`.
                            if a.len() > 1 && a[1..].contains('u') && args.get(i + 1).is_some_and(|n| is_proxy_var(n)) {
                                unset_proxy = true;
                            }
                            if a.contains('i') && !a.starts_with("--") {
                                ignore_env = true;
                            }
                        } else {
                            break;
                        }
                        i += 1;
                    }
                    // `env -i` alone only prints nothing; with a command it strips the proxy.
                    if unset_proxy || (ignore_env && i < args.len()) {
                        return Err(reject(if unset_proxy { "env -u <proxy>" } else { "env -i" }));
                    }
                }
                "export" => {
                    if args.iter().any(|a| *a == "-n" || *a == "--unset")
                        && args.iter().any(|a| is_proxy_var(a))
                    {
                        return Err(reject("export -n <proxy>"));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check_bash_schemeless_targets(&self, command: &str) -> Result<(), ScopeError> {
        let tokens = tokenize_bash_words(command);
        for segment in tokens.split(|t| t == "\u{1}") {
            let Some(tool_idx) = segment.iter().position(|t| {
                bash_tool_basename(t).is_some_and(|b| is_network_tool_name(&b))
            }) else {
                continue;
            };
            let tool_name = bash_tool_basename(&segment[tool_idx]).unwrap_or_default();
            let words = &segment[tool_idx + 1..];
            let mut skip_next = false;
            for raw_word in words {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                let word = raw_word.trim();
                if word.is_empty() {
                    continue;
                }
                if let Some(rest) = word.strip_prefix("--url=") {
                    if let Some(err) = self.check_schemeless_candidate_opt(rest) {
                        return Err(err);
                    }
                    continue;
                }
                if word == "--url" {
                    // Next token is the URL target, never skipped.
                    continue;
                }
                if word.starts_with('-') {
                    let flag_name = if let Some((name, _)) = word.split_once('=') {
                        name
                    } else {
                        word
                    };
                    if !word.contains('=') && flag_takes_non_target_value(&tool_name, flag_name) {
                        skip_next = true;
                    }
                    continue;
                }
                if let Some(err) = self.check_schemeless_candidate_opt(word) {
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn check_schemeless_candidate_opt(&self, word: &str) -> Option<ScopeError> {
        if !looks_like_host_target(word) {
            return None;
        }
        self.check_schemeless_url(word).err()
    }

    fn check_schemeless_url(&self, target: &str) -> Result<(), ScopeError> {
        if target.contains("://") {
            return self.check_url(target);
        }
        // Schemeless curl tries HTTP (80) by default; accept when either default HTTP or
        // default HTTPS satisfies scope (ports list may allow 443 but not 80). A real
        // non-default `:port` still has to match for both.
        let http_res = self.check_url(&format!("http://{target}"));
        match http_res {
            Ok(()) => Ok(()),
            Err(http_err) => {
                let https_res = self.check_url(&format!("https://{target}"));
                if https_res.is_ok() { Ok(()) } else { Err(http_err) }
            }
        }
    }
}

fn is_loopback_proxy_host_value(raw_val: &str) -> bool {
    let val = raw_val.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if val.is_empty() {
        return false;
    }
    let after_scheme = val.split_once("://").map(|(_, r)| r).unwrap_or(val);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, _) = split_authority(hostport);
    matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1")
}

fn is_loopback_env_proxy(raw_val: &str) -> bool {
    is_loopback_proxy_host_value(raw_val)
}

/// Extract quote-stripped shell words, inserting `"\u{1}"` separator tokens at shell
/// command boundaries (`;`, `|`, `&`, `(`, `)`) outside quotes.
pub(crate) fn tokenize_bash_words(command: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            ';' | '|' | '&' | '(' | ')' => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                words.push("\u{1}".to_string());
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

pub(crate) fn bash_tool_basename(word: &str) -> Option<String> {
    let trimmed = word.trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return Some(stripped.to_string());
        }
    }
    if base.is_empty() { None } else { Some(base) }
}

fn is_network_tool_name(base: &str) -> bool {
    matches!(
        base,
        "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "netcat"
            | "ping"
            | "ping6"
            | "nmap"
            | "masscan"
            | "nikto"
            | "nuclei"
            | "httpx"
            | "httprobe"
            | "naabu"
            | "gobuster"
            | "ffuf"
            | "dirsearch"
            | "dirb"
            | "feroxbuster"
            | "wfuzz"
            | "sqlmap"
            | "ssh"
            | "telnet"
            | "ftp"
            | "sftp"
            | "socat"
            | "aria2c"
            | "http"
            | "https"
            | "xh"
    )
}

/// Flags whose next argument is NOT a network target (files, headers, cookies, bodies,
/// methods, wordlists, etc.). Scoped per tool where short flags collide (`-i`, `-p`, ...).
fn flag_takes_non_target_value(tool: &str, flag: &str) -> bool {
    let common = matches!(
        flag,
        "--output"
            | "--header"
            | "--cookie"
            | "--cookie-jar"
            | "--data"
            | "--data-raw"
            | "--data-binary"
            | "--data-ascii"
            | "--data-urlencode"
            | "--post-data"
            | "--post-file"
            | "--body-data"
            | "--body-file"
            | "--form"
            | "--form-string"
            | "--upload-file"
            | "--user-agent"
            | "--referer"
            | "--request"
            | "--method"
            | "--connect-timeout"
            | "--max-time"
            | "--timeout"
            | "--wordlist"
            | "--threads"
            | "--rate"
            | "--delay"
            | "--proxy"
    );
    if common {
        return true;
    }
    match tool {
        "curl" => matches!(
            flag,
            "-o" | "-H" | "-b" | "-c" | "-d" | "-F" | "-A" | "-e" | "-X" | "-w" | "-D" | "-T" | "-m" | "-u" | "-x"
        ),
        "wget" => matches!(flag, "-O" | "-o" | "-P" | "-t" | "-T" | "--bind-address"),
        "ssh" => matches!(flag, "-i" | "-p" | "-o" | "-l" | "-F" | "-J" | "-L" | "-R" | "-D"),
        "nmap" | "masscan" => matches!(flag, "-p" | "--ports" | "-iL" | "-oN" | "-oX" | "-oG" | "--exclude"),
        "gobuster" | "ffuf" | "dirsearch" | "dirb" | "feroxbuster" | "wfuzz" => {
            matches!(flag, "-w" | "-t" | "-o" | "-s" | "-x" | "-b" | "-H" | "-p")
        }
        "nuclei" | "httpx" | "nikto" => matches!(flag, "-H" | "-o" | "-rate" | "-rl" | "-c" | "-t" | "-w"),
        "nc" | "ncat" | "netcat" => matches!(flag, "-p" | "-i" | "-w" | "-s"),
        _ => false,
    }
}

fn looks_like_host_target(word: &str) -> bool {
    if word.is_empty()
        || word.starts_with(['-', '/', '~', '@'])
        || word.contains(['$', '`', '*'])
        || word.contains("://")
        || word.starts_with("./")
        || word.starts_with("../")
        || (word.len() >= 3
            && word.as_bytes()[0].is_ascii_alphabetic()
            && word.as_bytes()[1] == b':'
            && matches!(word.as_bytes()[2], b'\\' | b'/'))
    {
        return false;
    }
    let authority = word.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    if authority.is_empty() {
        return false;
    }
    let (host, _) = split_authority(authority);
    if host.is_empty() {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() || host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // Domain-like: non-empty labels separated by single dots, only [A-Za-z0-9._-].
    host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Browser-internal pages ignored by browser URL policy checks (mirror of the sidecar's
/// post-navigation guard and `Fetch` handler).
fn is_browser_internal_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower == "about:blank"
        || lower.starts_with("chrome-error://")
        || lower.starts_with("chrome://")
        || lower.starts_with("devtools://")
        || lower.starts_with("chrome-extension://")
}

fn collect_reported_urls<'a>(
    value: &'a serde_json::Value,
    out: &mut Vec<&'a str>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let Some(obj) = value.as_object() else { return };
    if let Some(url) = obj.get("url").and_then(serde_json::Value::as_str) {
        out.push(url);
    }
    for key in ["tabs", "bindings"] {
        if let Some(arr) = obj.get(key).and_then(serde_json::Value::as_array) {
            for item in arr.iter().take(200) {
                if let Some(url) = item.get("url").and_then(serde_json::Value::as_str) {
                    out.push(url);
                }
            }
        }
    }
    if let Some(state) = obj.get("state").filter(|state| state.is_object()) {
        collect_reported_urls(state, out, depth + 1);
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        other => other,
    }
}

/// Extract `(normalized_host, canonical IP literal when the host is an IP address)` from a
/// parsed URL. Hosts are lowercased and trailing FQDN dots stripped; IPv6 values are returned
/// without brackets.
fn host_and_ip(url: &Url) -> Option<(String, Option<IpAddr>)> {
    match url.host()? {
        Host::Domain(domain) => {
            let host = domain.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                None
            } else {
                Some((host, None))
            }
        }
        Host::Ipv4(ip) => Some((ip.to_string(), Some(IpAddr::V4(ip)))),
        Host::Ipv6(ip) => Some((ip.to_string(), Some(canonical_ip(IpAddr::V6(ip))))),
    }
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone)]
struct HostRule {
    pattern: String,
    port: Option<u16>,
}

fn parse_rules(entries: &[String]) -> Vec<HostRule> {
    entries.iter().filter_map(|entry| parse_rule(entry)).collect()
}

/// Parse one `domains` / `exclude_domains` entry into a host pattern + optional port.
///
/// * entries with `scheme://` use `url::Url` when possible (falling back to manual authority
///   parsing for wildcard hosts the URL parser rejects); the scheme's default port is used
///   when no explicit port is present;
/// * entries without a scheme have any `/path` stripped and support `host:port`;
/// * a bare `"*"` is treated as invalid (never matches anything).
fn parse_rule(raw: &str) -> Option<HostRule> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "*" {
        return None;
    }
    if let Some(idx) = raw.find("://") {
        let scheme = raw[..idx].trim().to_ascii_lowercase();
        if !raw.contains('*')
            && let Ok(url) = Url::parse(raw)
            && let Some(host) = url.host()
        {
            let pattern = match host {
                Host::Domain(domain) => domain.trim_end_matches('.').to_ascii_lowercase(),
                Host::Ipv4(ip) => ip.to_string(),
                Host::Ipv6(ip) => canonical_ip(IpAddr::V6(ip)).to_string(),
            };
            if pattern.is_empty() {
                return None;
            }
            let port = url.port().or_else(|| default_port_for_scheme(&scheme));
            return Some(HostRule { pattern, port });
        }
        // Manual authority parsing (wildcard hosts like `http://*.example.com:8080`).
        let after = &raw[idx + 3..];
        let authority = after.split(['/', '?', '#']).next().unwrap_or("");
        let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
        let (host, port) = split_authority(authority);
        if host.is_empty() {
            return None;
        }
        let pattern = normalize_pattern_host(&host);
        if pattern.is_empty() {
            return None;
        }
        let port = port.or_else(|| default_port_for_scheme(&scheme));
        return Some(HostRule { pattern, port });
    }
    let authority = raw.split(['/', '?', '#']).next().unwrap_or(raw);
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, port) = split_authority(authority);
    let pattern = normalize_pattern_host(&host);
    if pattern.is_empty() || pattern == "*" {
        return None;
    }
    Some(HostRule { pattern, port })
}

/// Split an authority into `(host, optional_port)`, handling bracketed IPv6 literals.
fn split_authority(authority: &str) -> (String, Option<u16>) {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let after = &rest[end + 1..];
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.trim().parse::<u16>().ok());
            return (host, port);
        }
    }
    if authority.parse::<IpAddr>().is_ok() {
        return (authority.to_string(), None);
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port.trim().parse::<u16>()
    {
        return (host.to_string(), Some(port));
    }
    (authority.to_string(), None)
}

fn normalize_pattern_host(host: &str) -> String {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return canonical_ip(ip).to_string();
    }
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn rule_port_matches(rule: &HostRule, port: Option<u16>) -> bool {
    match (rule.port, port) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => true,
    }
}

fn rule_host_name_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" || pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        return host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.');
    }
    host == pattern
}

fn rule_matches_host(
    rule: &HostRule,
    host: &str,
    ip_literal: Option<IpAddr>,
    port: Option<u16>,
) -> bool {
    if !rule_port_matches(rule, port) {
        return false;
    }
    if let Some(ip) = ip_literal {
        if let Ok(rule_ip) = rule.pattern.parse::<IpAddr>() {
            return canonical_ip(rule_ip) == canonical_ip(ip);
        }
        // Wildcards never match IP literals; an exact textual match is still accepted.
        if rule.pattern.contains('*') {
            return false;
        }
        return rule.pattern == host;
    }
    if rule.pattern.parse::<IpAddr>().is_ok() {
        return false;
    }
    rule_host_name_matches(&rule.pattern, host)
}

#[derive(Debug, Clone, Copy)]
struct ParsedCidr {
    network: IpAddr,
    prefix: u8,
}

impl ParsedCidr {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, canonical_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn parse_cidr(raw: &str) -> Option<ParsedCidr> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let (addr_text, prefix_text) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (text, None),
    };
    let ip: IpAddr = addr_text.trim().parse().ok()?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_text {
        Some(p) => p.trim().parse::<u8>().ok()?,
        None => max_prefix,
    };
    if prefix > max_prefix {
        return None;
    }
    Some(ParsedCidr { network: ip, prefix })
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:https?|wss?|ftp)://[^\s"'`<>|;]+"#).expect("valid URL extraction regex")
    })
}

fn mask_ignored_bash_args(command: &str) -> String {
    static BIND_RE: OnceLock<Regex> = OnceLock::new();
    let re = BIND_RE.get_or_init(|| {
        Regex::new(r#"(?i)--(?:bind|listen)(?:=|\s+)(?:'[^']*'|"[^"]*"|\S+)"#)
            .expect("valid bash argument mask regex")
    });
    let mut masked = re.replace_all(command, |caps: &regex::Captures<'_>| {
        let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        // Keep the flag itself so a flag-looking cluster cannot merge tokens, blank the value.
        let flag_end = matched.find(['=', ' ', '\t']).unwrap_or(matched.len());
        format!("{} ", &matched[..flag_end])
    })
    .into_owned();

    // Proxy override values are validated separately by `check_bash_proxy_bypass` (loopback
    // proxies allowed; anything else rejected), so a loopback proxy URL must not be treated as
    // an outbound target during URL extraction.
    static PROXY_FLAG_RE: OnceLock<Regex> = OnceLock::new();
    let proxy_flag = PROXY_FLAG_RE.get_or_init(|| {
        Regex::new(r#"(?i)--proxy(?:\s*=\s*|\s+)(?:'[^']*'|"[^"]*"|\S+)"#)
            .expect("valid long proxy flag mask regex")
    });
    masked = proxy_flag
        .replace_all(&masked, "--proxy ")
        .into_owned();

    static PROXY_ENV_RE: OnceLock<Regex> = OnceLock::new();
    let proxy_env = PROXY_ENV_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:^|[\s;|&])(?:export\s+)?(?:NO_PROXY|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY)=)(?:'[^']*'|"[^"]*"|\S*)"#,
        )
        .expect("valid proxy env assignment mask regex")
    });
    masked = proxy_env.replace_all(&masked, "${1} ").into_owned();

    // `-x` is curl's short proxy flag; mask its value only when a curl token exists.
    let has_curl_word = tokenize_bash_words(&masked)
        .iter()
        .any(|w| bash_tool_basename(w).as_deref() == Some("curl"));
    if has_curl_word {
        static PROXY_SHORT_RE: OnceLock<Regex> = OnceLock::new();
        let proxy_short = PROXY_SHORT_RE.get_or_init(|| {
            Regex::new(r#"(?i)(?:^|\s)-x(?:\s*=\s*|\s+)(?:'[^']*'|"[^"]*"|\S+)"#)
                .expect("valid short proxy flag mask regex")
        });
        masked = proxy_short.replace_all(&masked, " -x ").into_owned();
    }
    masked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(domains: &[&str]) -> ScopePolicy {
        ScopePolicy {
            domains: domains.iter().map(|s| s.to_string()).collect(),
            ..ScopePolicy::default()
        }
    }

    #[test]
    fn check_bash_command_hard_rejects_proxy_variable_removal() {
        let scope = policy(&["example.com"]);
        // Positive: every removal form is a hard rejection (never a prompt). Commands that
        // also carry an out-of-scope URL may be rejected by the URL check first; both are
        // hard rejections, which is what matters.
        for cmd in [
            "unset HTTP_PROXY",
            "unset HTTPS_PROXY ALL_PROXY",
            "unset http_proxy; curl https://evil.test/",
            "unset HTTP_PROXY && curl https://example.com/",
            "ls && unset HTTP_PROXY",
            "env -u HTTPS_PROXY curl https://example.com/",
            "env -u HTTP_PROXY -u HTTPS_PROXY curl https://evil.test/",
            "env --unset HTTPS_PROXY curl https://example.com/",
            "env -uHTTPS_PROXY curl https://example.com/",
            "env -i curl https://example.com/",
            "env --ignore-environment curl https://example.com/",
            "env -i sh -c 'curl https://evil.test/'",
            "exec env -i bash -c 'curl https://evil.test/'",
            "sudo env -i curl https://example.com/",
            "env -iu HTTP_PROXY curl https://example.com/",
            "export -n HTTP_PROXY",
            "export -n HTTPS_PROXY && curl https://example.com/",
            "NO_PROXY='*' curl https://example.com/",
            "HTTP_PROXY= curl https://example.com/",
        ] {
            assert!(scope.check_bash_command(cmd).is_err(), "{cmd} must be rejected");
        }
        // The removal forms are rejected *by the proxy-strip check* with a message that
        // names the offending form (in-scope URLs, so the URL check does not fire first).
        for (cmd, form) in [
            ("unset HTTP_PROXY", "unset <proxy>"),
            ("unset http_proxy", "unset <proxy>"),
            ("unset HTTP_PROXY && curl https://example.com/", "unset <proxy>"),
            ("env -u HTTPS_PROXY curl https://example.com/", "env -u <proxy>"),
            ("env -i curl https://example.com/", "env -i"),
            ("exec env -i bash -c 'curl https://example.com/'", "env -i"),
            ("sudo env -i curl https://example.com/", "env -i"),
            ("export -n HTTP_PROXY", "export -n <proxy>"),
        ] {
            let err = scope.check_bash_command(cmd).expect_err(cmd);
            assert!(
                err.reason.contains("removes the scope-enforcing proxy"),
                "{cmd}: {}",
                err.reason
            );
            assert_eq!(err.host, form, "{cmd}");
        }

        // Negative: ordinary commands are not blocked.
        for cmd in [
            "curl -s https://example.com/",
            "unset OTHER_VAR",
            "unset PATH_HOME_X",
            "env curl https://example.com/",
            "env FOO=bar curl https://example.com/",
            "env -u OTHER_VAR curl https://example.com/",
            "env -i",
            "env -u HOME",
            "export FOO=bar",
            "export -n OTHER",
            "HTTP_PROXY=http://127.0.0.1:8888 curl https://example.com/",
            "NO_PROXY='' curl https://example.com/",
            "ls",
            "echo unset HTTP_PROXY",
            "grep HTTP_PROXY file.txt",
            "cat .env | grep -i proxy",
            "printf '%s' 'unset HTTP_PROXY'",
            "sed 's/HTTP_PROXY/HTTP_PROX/g' notes.md",
        ] {
            assert!(scope.check_bash_command(cmd).is_ok(), "{cmd}: {:?}", scope.check_bash_command(cmd));
        }
        // Unenforced scope never runs the check.
        let empty = ScopePolicy::default();
        assert!(empty.check_bash_command("unset HTTP_PROXY && curl https://evil.test/").is_ok());
    }

    #[test]
    fn unenforced_policy_allows_everything() {
        let empty = ScopePolicy::default();
        assert!(!empty.is_enforced());
        assert!(empty.check_url("https://evil.example/").is_ok());
        assert!(empty.check_url("not a url").is_ok());
        assert!(empty.host_in_scope("anything.example"));
        assert!(empty.check_bash_command("curl https://evil.example").is_ok());
        assert!(empty.is_empty());

        let only_ports = ScopePolicy { ports: vec![443], ..ScopePolicy::default() };
        assert!(!only_ports.is_enforced());
        assert!(only_ports.check_url("http://evil.example/").is_ok());
    }

    #[test]
    fn wildcard_domains_match_root_and_subdomains_but_not_lookalikes() {
        let scope = policy(&["*.example.com"]);
        assert!(scope.check_url("https://example.com/").is_ok());
        assert!(scope.check_url("https://a.example.com/").is_ok());
        assert!(scope.check_url("https://a.b.example.com/path").is_ok());
        assert!(scope.check_url("http://EXAMPLE.COM/").is_ok());

        let err = scope.check_url("https://evil-example.com/").unwrap_err();
        assert_eq!(err.host, "evil-example.com");
        assert_eq!(err.reason, "domain not in scope");
        assert!(err.to_string().contains("out of scope: host `evil-example.com`"));
        assert!(scope.check_url("https://notexample.com/").is_err());
        assert!(scope.check_url("https://example.com.evil.test/").is_err());
    }

    #[test]
    fn bare_domain_matches_exact_domain_only() {
        let scope = policy(&["example.com"]);
        assert!(scope.check_url("https://example.com/").is_ok());
        assert!(scope.check_url("https://a.example.com/").is_err());
        assert!(scope.check_url("https://example.org/").is_err());
    }

    #[test]
    fn trailing_dot_and_case_are_normalized() {
        let scope = policy(&["Example.COM"]);
        assert!(scope.check_url("https://example.com./x").is_ok());
        assert!(scope.check_url("https://EXAMPLE.com.").is_ok());
        assert!(scope.check_url("https://sub.EXAMPLE.com./").is_err());

        let wildcard = policy(&["*.EXAMPLE.com."]);
        assert!(wildcard.check_url("https://A.example.COM.").is_ok());
        assert!(wildcard.check_url("https://example.com./").is_ok());
    }

    #[test]
    fn exclude_domains_take_priority_over_domains() {
        let scope = ScopePolicy {
            domains: vec!["*.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into(), "*.internal.example.com".into()],
            ..ScopePolicy::default()
        };
        assert!(scope.check_url("https://www.example.com/").is_ok());
        let err = scope.check_url("https://cdn.example.com/lib.js").unwrap_err();
        assert_eq!(err.host, "cdn.example.com");
        assert_eq!(err.reason, "excluded by scope");
        assert!(scope.check_url("https://a.internal.example.com/").is_err());
        assert!(scope.check_url("https://internal.example.com/").is_err());
        assert!(!scope.host_in_scope("cdn.example.com"));
        assert!(scope.host_in_scope("www.example.com"));
    }

    #[test]
    fn port_restrictions_include_default_ports() {
        let scope = ScopePolicy {
            domains: vec!["example.com".into()],
            ports: vec![443],
            ..ScopePolicy::default()
        };
        assert!(scope.check_url("https://example.com/").is_ok());
        let err = scope.check_url("https://example.com:8443/").unwrap_err();
        assert_eq!(err.reason, "port 8443 not in allowed ports");
        let err = scope.check_url("http://example.com:8080/").unwrap_err();
        assert_eq!(err.reason, "port 8080 not in allowed ports");
        assert!(scope.check_url("http://example.com/").is_err(), "default port 80 is not 443");

        let both = ScopePolicy {
            domains: vec!["example.com".into()],
            ports: vec![80, 443],
            ..ScopePolicy::default()
        };
        assert!(both.check_url("http://example.com/").is_ok());
        assert!(both.check_url("https://example.com/").is_ok());
    }

    #[test]
    fn domain_entries_with_scheme_and_port_restrict_port() {
        let scope = policy(&["http://127.0.0.1:8787"]);
        assert!(scope.check_url("http://127.0.0.1:8787/api").is_ok());
        let err = scope.check_url("http://127.0.0.1:8788/").unwrap_err();
        assert!(err.reason.contains("port 8788"), "{err}");
        assert!(scope.check_url("http://127.0.0.1/").is_err());

        let https_origin = policy(&["https://example.com"]);
        assert!(https_origin.check_url("https://example.com/").is_ok());
        assert!(https_origin.check_url("https://example.com:443/").is_ok());
        assert!(https_origin.check_url("https://example.com:8443/").is_err());

        let with_path = policy(&["example.com/some/path"]);
        assert!(with_path.check_url("https://example.com/other").is_ok());

        let wildcard_port = policy(&["*.example.com:8443"]);
        assert!(wildcard_port.check_url("https://a.example.com:8443/").is_ok());
        assert!(wildcard_port.check_url("https://a.example.com/").is_err());
    }

    #[test]
    fn wildcard_star_alone_is_not_valid() {
        let scope = policy(&["*"]);
        assert!(scope.is_enforced());
        assert!(scope.check_url("https://example.com/").is_err());
        // "*" in exclude does not exclude everything either.
        let excluded = ScopePolicy {
            domains: vec!["example.com".into()],
            exclude_domains: vec!["*".into()],
            ..ScopePolicy::default()
        };
        assert!(excluded.check_url("https://example.com/").is_ok());
    }

    #[test]
    fn cidr_allows_network_and_rejects_others_and_bare_ip_direct_disabled() {
        let scope = ScopePolicy {
            cidrs: vec!["192.168.111.0/24".into()],
            ..ScopePolicy::default()
        };
        assert!(scope.is_enforced());
        assert!(scope.check_url("http://192.168.111.10/").is_ok());
        assert!(scope.check_url("http://192.168.111.0/").is_ok());
        assert!(scope.check_url("http://192.168.111.255:8080/").is_ok());
        let err = scope.check_url("http://192.168.112.1/").unwrap_err();
        assert_eq!(err.host, "192.168.112.1");
        assert_eq!(err.reason, "bare IP direct disabled");
        assert!(scope.check_url("http://8.8.8.8/").is_err());

        // Bare IP not in CIDR/domains and allow_ip_direct=false → rejected.
        let hostname_scope = policy(&["example.com"]);
        let err = hostname_scope.check_url("http://203.0.113.5/").unwrap_err();
        assert_eq!(err.reason, "bare IP direct disabled");

        // allow_ip_direct=true still rejects bare IPs when domains contains hostnames.
        let direct_with_domains = ScopePolicy {
            domains: vec!["example.com".into()],
            allow_ip_direct: true,
            ..ScopePolicy::default()
        };
        assert!(direct_with_domains.check_url("http://203.0.113.5/").is_err());
        // ...but allows bare IPs in a pure-CIDR scope.
        let cidr_direct = ScopePolicy {
            cidrs: vec!["10.0.0.0/8".into()],
            allow_ip_direct: true,
            ..ScopePolicy::default()
        };
        assert!(cidr_direct.check_url("http://203.0.113.5/").is_ok());
    }

    #[test]
    fn explicit_ip_in_domains_and_ipv6_cidr() {
        let exact = ScopePolicy {
            domains: vec!["10.0.0.5".into()],
            ..ScopePolicy::default()
        };
        assert!(exact.check_url("http://10.0.0.5/").is_ok());
        assert!(exact.check_url("http://10.0.0.6/").is_err());

        let v6 = ScopePolicy {
            cidrs: vec!["::1/128".into(), "fd00::/8".into()],
            ..ScopePolicy::default()
        };
        assert!(v6.check_url("http://[::1]:8080/").is_ok());
        assert!(v6.check_url("http://[fd12:3456::1]/").is_ok());
        assert!(v6.check_url("http://[2001:db8::1]/").is_err());
        // IPv4-mapped IPv6 canonicalizes to the IPv4 address.
        let mapped = ScopePolicy {
            cidrs: vec!["127.0.0.0/8".into()],
            ..ScopePolicy::default()
        };
        assert!(mapped.check_url("http://[::ffff:127.0.0.1]/").is_ok());

        let bad_prefix = ScopePolicy {
            cidrs: vec!["10.0.0.0/33".into()],
            ..ScopePolicy::default()
        };
        assert!(bad_prefix.check_url("http://10.0.0.1/").is_err());
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("not-a-cidr").is_none());
    }

    #[test]
    fn backslash_urls_are_rejected() {
        let scope = policy(&["example.com", "127.0.0.1"]);
        let err = scope.check_url("http://127.0.0.1\\@evil.com/").unwrap_err();
        assert!(err.reason.contains("backslash"), "{err}");
        let err = scope.check_url("http://evil.com\\@example.com/").unwrap_err();
        assert!(err.reason.contains("backslash"), "{err}");
        assert!(scope.check_url("https://example.com/path").is_ok());
    }

    #[test]
    fn non_http_schemes_and_invalid_urls_are_rejected() {
        let scope = policy(&["example.com"]);
        assert!(scope.check_url("file:///etc/passwd").is_err());
        assert!(scope.check_url("ftp://example.com/x").is_err());
        assert!(scope.check_url("not a url").is_err());
        assert!(scope.check_url("").is_err());
    }

    #[test]
    fn host_in_scope_ignores_ports_but_honors_cidrs_and_excludes() {
        let scope = ScopePolicy {
            domains: vec!["*.example.com".into(), "http://127.0.0.1:8787".into()],
            exclude_domains: vec!["bad.example.com".into()],
            cidrs: vec!["192.168.1.0/24".into()],
            ports: vec![443],
            ..ScopePolicy::default()
        };
        assert!(scope.host_in_scope("example.com"));
        assert!(scope.host_in_scope("a.example.com."));
        assert!(scope.host_in_scope("EXAMPLE.COM:8443"));
        assert!(!scope.host_in_scope("bad.example.com"));
        assert!(scope.host_in_scope("127.0.0.1"));
        assert!(scope.host_in_scope("192.168.1.9"));
        assert!(!scope.host_in_scope("192.168.2.9"));
        assert!(!scope.host_in_scope(""));
        assert!(!scope.host_in_scope("evil.test"));
    }

    #[test]
    fn check_bash_command_extracts_urls_and_blocks_out_of_scope() {
        let scope = policy(&["*.example.com"]);
        let err = scope.check_bash_command("curl -sS https://evil.com/").unwrap_err();
        assert_eq!(err.host, "evil.com");
        assert!(scope.check_bash_command("curl https://a.example.com").is_ok());
        assert!(scope.check_bash_command("echo hello").is_ok());
        // Multiple URLs: the first violating one is reported.
        let err = scope
            .check_bash_command("curl https://a.example.com && curl http://evil.test")
            .unwrap_err();
        assert_eq!(err.host, "evil.test");
        // Scheme-relative/backslash tricks are rejected.
        assert!(scope.check_bash_command("curl 'http://example.com\\@evil.com/'").is_err());
        assert!(scope.check_bash_command("wget HTTP://EVIL.COM/x").is_err());
    }

    #[test]
    fn check_bash_command_blocks_noproxy_but_ignores_listen_addresses() {
        let scope = policy(&["example.com"]);
        // `--noproxy` bypasses the scope proxy and is rejected when scope is enforced.
        assert!(scope.check_bash_command("curl --noproxy https://evil.com https://example.com/").is_err());
        assert!(scope.check_bash_command("curl --noproxy=https://evil.com https://example.com/").is_err());
        assert!(scope.check_bash_command("curl --noproxy '*' https://example.com/").is_err());
        // `--bind` / `--listen` addresses are skipped (server bind, not outbound targets).
        assert!(scope
            .check_bash_command("python -m http.server --bind https://evil.com --listen=https://evil.com")
            .is_ok());
        assert!(scope.check_bash_command("python -m http.server --bind 127.0.0.1 8000").is_ok());
        // A real outbound URL after the ignored flag is still blocked.
        assert!(scope
            .check_bash_command("curl --bind 127.0.0.1 https://evil.com/")
            .is_err());
    }

    #[test]
    fn check_bash_command_blocks_schemeless_targets_and_proxy_overrides() {
        let scope = policy(&["example.com"]);
        // Schemeless hostnames / host:port passed to network tools.
        assert!(scope.check_bash_command("curl example.com/path").is_ok());
        assert!(scope.check_bash_command("curl https://example.com/path").is_ok());
        let err = scope.check_bash_command("curl evil.example/path").unwrap_err();
        assert_eq!(err.host, "evil.example", "{err}");
        assert!(scope.check_bash_command("curl -sS evil.example:8080/api").is_err());
        assert!(scope.check_bash_command("wget evil.example").is_err());
        assert!(scope.check_bash_command("nc evil.example 80").is_err());
        assert!(scope.check_bash_command("ssh user@evil.example").is_err());
        assert!(scope.check_bash_command("curl a.example.com && curl evil.example").is_err());
        // --url target and non-target flag values (output file / header / cookie).
        assert!(scope.check_bash_command("curl --url https://example.com/x -o out.json -H 'Accept: text/html'").is_ok());
        assert!(scope.check_bash_command("curl --url https://evil.example/x -o out.json").is_err());

        // Proxy override flags that route around the injected local proxy.
        assert!(scope.check_bash_command("curl -x http://127.0.0.1:9999 https://example.com").is_ok());
        assert!(scope.check_bash_command("curl --proxy http://proxy.evil.example:8080 https://example.com").is_err());
        assert!(scope.check_bash_command("curl --proxy '' https://example.com").is_err());
        assert!(scope.check_bash_command("curl -x socks5://proxy.evil.example:1080 https://example.com").is_err());
        assert!(scope.check_bash_command("NO_PROXY='*' curl https://example.com").is_err());
        assert!(scope.check_bash_command("NO_PROXY='' curl https://example.com").is_ok());
        assert!(scope.check_bash_command("HTTP_PROXY=http://evil.example:8080 curl https://example.com").is_err());
        assert!(scope.check_bash_command("HTTP_PROXY= curl https://example.com").is_err());
        assert!(scope.check_bash_command("HTTP_PROXY='' curl https://example.com").is_err());
        assert!(scope.check_bash_command("HTTP_PROXY=http://127.0.0.1:8888 curl https://example.com").is_ok());
        // Non-curl `-x` flags are not proxy flags.
        assert!(scope.check_bash_command("grep -x evil.example file.txt").is_ok());

        // Variables / substitution cannot be resolved statically (left to proxy), never
        // false-positive on `$VAR` tokens or local paths.
        assert!(scope.check_bash_command("curl \"$TARGET_URL\"").is_ok());
        assert!(scope.check_bash_command("echo $HOME/out.txt").is_ok());
        // Non-http schemes rejected.
        assert!(scope.check_bash_command("curl ws://evil.example/socket").is_err());
    }

    #[test]
    fn policy_validation_checks_caps_and_cidrs() {
        assert!(ScopePolicy::default().validate().is_ok());
        let ok = ScopePolicy {
            domains: vec!["example.com".into()],
            cidrs: vec!["10.0.0.0/8".into(), "::1/128".into()],
            ..ScopePolicy::default()
        };
        assert!(ok.validate().is_ok());
        let too_many = ScopePolicy {
            domains: (0..=MAX_SCOPE_DOMAINS).map(|i| format!("d{i}.example.com")).collect(),
            ..ScopePolicy::default()
        };
        assert!(too_many.validate().is_err());
        let bad_cidr = ScopePolicy { cidrs: vec!["10.0.0.0/99".into()], ..ScopePolicy::default() };
        assert!(bad_cidr.validate().unwrap_err().contains("invalid CIDR"));
        let bad_ip = ScopePolicy { cidrs: vec!["not-an-ip".into()], ..ScopePolicy::default() };
        assert!(bad_ip.validate().is_err());
    }

    #[test]
    fn browser_reported_urls_are_checked_when_scope_enforced() {
        let scope = ScopePolicy {
            domains: vec!["allowed.test".into()],
            ports: vec![443],
            ..ScopePolicy::default()
        };
        // Unenforced scope never rejects echoed URLs.
        assert!(ScopePolicy::default()
            .check_reported_urls(&serde_json::json!({"url": "https://evil.test/"}))
            .is_ok());

        assert!(scope
            .check_reported_urls(&serde_json::json!({
                "url": "https://allowed.test/page",
                "tabs": [{"url": "https://allowed.test/other"}, {"url": "about:blank"}],
            }))
            .is_ok());
        // Top-level redirected/sub-navigated URL is rejected.
        let err = scope
            .check_reported_urls(&serde_json::json!({"url": "https://evil.test/landed"}))
            .unwrap_err();
        assert_eq!(err.host, "evil.test");
        assert!(err.to_string().starts_with("out of scope: host `evil.test`"));
        // Any out-of-scope tab URL is rejected too.
        let err = scope
            .check_reported_urls(&serde_json::json!({
                "url": "https://allowed.test/page",
                "tabs": [{"url": "https://allowed.test/ok"}, {"url": "https://evil.test/tab"}],
            }))
            .unwrap_err();
        assert_eq!(err.host, "evil.test");
        // Nested `state` / `bindings` URLs are also covered.
        assert!(scope
            .check_reported_urls(&serde_json::json!({"state": {"url": "http://allowed.test/"}}))
            .is_err());
        assert!(scope
            .check_reported_urls(&serde_json::json!({"bindings": [{"url": "https://evil.test/"}]}))
            .is_err());
        // Browser-internal pages are ignored (navigate failure pages).
        assert!(scope
            .check_reported_urls(&serde_json::json!({"url": "chrome-error://chromewebdata/"}))
            .is_ok());
    }

    #[test]
    fn serde_round_trip_and_legacy_empty_object() {
        let scope = ScopePolicy {
            domains: vec!["*.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into()],
            cidrs: vec!["192.168.1.0/24".into()],
            ports: vec![80, 443],
            allow_ip_direct: true,
        };
        let json = serde_json::to_value(&scope).unwrap();
        let back: ScopePolicy = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, scope);
        let default_from_empty: ScopePolicy = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(default_from_empty, ScopePolicy::default());
        assert!(default_from_empty.is_empty());
    }
}
