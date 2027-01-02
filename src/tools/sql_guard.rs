//! SRC-mode SQL-injection depth guard.
//!
//! SRC engagements normally allow proof-of-vulnerability payloads (syntax errors, boolean
//! true/false pairs, ORDER BY column counts, short time delays, literal UNION proofs) but not
//! deep exploitation: schema/data extraction, file read/write, command execution, stacked
//! destructive SQL, heavy time/CPU payloads or automated dump flags (`sqlmap --dump` ...).
//!
//! The guard is intentionally conservative and only enforced in SRC mode as a hard Deny.
//! Input is percent-decoded, lowercased, SQL-comment markers are flattened and whitespace is
//! collapsed so case and `/**/` / URL-encoding tricks do not hide the keywords.

use serde_json::Value;

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize(raw: &str) -> String {
    let decoded = percent_decode(raw);
    let lowered = decoded.to_ascii_lowercase();
    // Keep comment contents (so MySQL executable comments like `/*!50000UNION*/` still expose
    // keywords) but flatten the comment markers so `UNION/**/SELECT` becomes `union select`.
    let flattened = lowered.replace("/*", " ").replace("*/", " ");
    let plus_spaced = flattened.replace('+', " ");
    plus_spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn contains_any(s: &str, needles: &[(&str, &str)]) -> Option<String> {
    for (needle, reason) in needles {
        if s.contains(needle) {
            return Some((*reason).to_string());
        }
    }
    None
}

const METADATA_PATTERNS: &[(&str, &str)] = &[
    ("information_schema", "查询数据库元数据表 information_schema"),
    ("sqlite_master", "查询 SQLite 元数据表 sqlite_master"),
    ("sqlite_schema", "查询 SQLite 元数据表 sqlite_schema"),
    ("pg_catalog", "查询 PostgreSQL 系统目录 pg_catalog"),
    ("mysql.user", "读取 mysql.user 权限表"),
    ("mysql.db", "读取 mysql.db 权限表"),
    ("sys.databases", "枚举 sys.databases"),
    ("sysobjects", "查询 sysobjects 系统表"),
    ("dba_users", "查询 dba_users 系统表"),
    ("all_tables", "查询 all_tables 数据字典"),
    ("user_tables", "查询 user_tables 数据字典"),
];

const FILE_RCE_PATTERNS: &[(&str, &str)] = &[
    ("load_file(", "读取服务器文件（LOAD_FILE）"),
    ("into outfile", "写入服务器文件（INTO OUTFILE）"),
    ("into dumpfile", "写入服务器文件（INTO DUMPFILE）"),
    ("load data infile", "批量读取/导入服务器文件（LOAD DATA INFILE）"),
    ("load data local infile", "读取客户端文件（LOAD DATA LOCAL INFILE）"),
    ("xp_cmdshell", "执行系统命令（xp_cmdshell）"),
    ("sp_oacreate", "执行 COM 对象（sp_OACreate）"),
    ("pg_read_file(", "读取服务器文件（pg_read_file）"),
    ("pg_read_binary_file(", "读取服务器文件（pg_read_binary_file）"),
    ("pg_ls_dir(", "列出服务器目录（pg_ls_dir）"),
    ("to program", "PostgreSQL COPY TO PROGRAM 命令执行"),
    ("from program", "PostgreSQL COPY FROM PROGRAM 命令执行"),
    ("utl_http", "Oracle UTL_HTTP 外联"),
    ("utl_file", "Oracle UTL_FILE 文件访问"),
    ("sys_exec(", "执行系统命令（sys_exec）"),
    ("sys_eval(", "执行系统命令（sys_eval）"),
];

const EXFIL_AGGREGATE_PATTERNS: &[(&str, &str)] = &[
    ("group_concat(", "聚合导出数据（group_concat）"),
    ("string_agg(", "聚合导出数据（string_agg）"),
    ("xmlagg(", "聚合导出数据（xmlagg）"),
    ("json_agg(", "聚合导出数据（json_agg）"),
    ("json_arrayagg(", "聚合导出数据（json_arrayagg）"),
    ("array_agg(", "聚合导出数据（array_agg）"),
    ("listagg(", "聚合导出数据（listagg）"),
];

const STACKED_SQL_KEYWORDS: &[&str] = &[
    "drop", "truncate", "delete", "update", "insert", "alter", "create", "grant", "revoke", "replace",
];

const WRITE_SQL_PHRASES: &[(&str, &str)] = &[
    ("drop table", "堆叠/破坏性 SQL（DROP TABLE）"),
    ("drop database", "堆叠/破坏性 SQL（DROP DATABASE）"),
    ("truncate table", "堆叠/破坏性 SQL（TRUNCATE TABLE）"),
    ("alter table", "堆叠/破坏性 SQL（ALTER TABLE）"),
    ("delete from", "堆叠/破坏性 SQL（DELETE FROM）"),
    ("insert into", "堆叠/破坏性 SQL（INSERT INTO）"),
    ("create table", "堆叠/破坏性 SQL（CREATE TABLE）"),
    ("create user", "堆叠/破坏性 SQL（CREATE USER）"),
];

fn union_select_dumps_table(s: &str) -> bool {
    let Some(union_pos) = s.find("union") else { return false };
    let rest = &s[union_pos + 5..];
    let Some(select_pos) = rest.find("select") else { return false };
    let after = &rest[select_pos + 6..];
    // `UNION SELECT 1,2,3` (literal column proof) has no FROM clause. `FROM dual` is also a
    // common harmless column-count proof; any other FROM reads a real table.
    let mut search = after;
    while let Some(pos) = search.find("from") {
        let preceded_ok = pos == 0
            || !search[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let tail = search[pos + 4..].trim_start();
        let next_word: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if preceded_ok && !next_word.is_empty() && next_word != "dual" {
            return true;
        }
        if preceded_ok && tail.starts_with('(') {
            // Subquery after FROM: inspect the rest for another real table reference.
            if tail.contains("from ") && !tail.contains("from dual") {
                return true;
            }
        }
        search = &search[pos + 4..];
    }
    false
}

fn update_without_where(s: &str) -> bool {
    let mut search = s;
    while let Some(pos) = search.find("update ") {
        let tail = &search[pos + 7..];
        if let Some(set_pos) = tail.find(" set ") {
            let after_set = &tail[set_pos + 5..];
            if !after_set.contains("where") {
                return true;
            }
        }
        search = &search[pos + 7..];
    }
    false
}

fn stacked_write_sql(s: &str) -> Option<String> {
    for keyword in STACKED_SQL_KEYWORDS {
        for prefix in [";", "')", "\")"] {
            let needle = format!("{prefix}{keyword} ");
            let alt = format!("{prefix} {keyword} ");
            if s.contains(&needle) || s.contains(&alt) {
                return Some(format!("堆叠/破坏性 SQL（{prefix} {keyword}）"));
            }
        }
    }
    if update_without_where(s) {
        return Some("堆叠/破坏性 SQL（无 WHERE 的 UPDATE）".to_string());
    }
    None
}

fn parse_hms_seconds(raw: &str) -> Option<u64> {
    let text = raw.trim().trim_matches(|c| c == '\'' || c == '"');
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let h: u64 = parts[0].parse().ok()?;
    let m: u64 = parts[1].parse().ok()?;
    let sec: u64 = parts[2].parse().ok()?;
    Some(h * 3600 + m * 60 + sec)
}

fn heavy_time_or_cpu(s: &str) -> Option<String> {
    for fn_name in ["sleep", "pg_sleep"] {
        let mut search = s;
        while let Some(pos) = search.find(fn_name) {
            let before_ok = pos == 0
                || !search[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let tail = search[pos + fn_name.len()..].trim_start();
            if before_ok
                && let Some(after_paren) = tail.strip_prefix('(')
            {
                let digits: String = after_paren
                    .chars()
                    .skip_while(|c| c.is_whitespace())
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(seconds) = digits.parse::<u64>()
                    && seconds > 5
                {
                    return Some(format!(
                        "时间盲注延时过长（{fn_name}({seconds})，SRC 仅允许 ≤5s 证明）"
                    ));
                }
            }
            search = &search[pos + fn_name.len()..];
        }
    }
    let mut bench_search = s;
    while let Some(pos) = bench_search.find("benchmark") {
        let before_ok = pos == 0
            || !bench_search[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let tail = bench_search[pos + "benchmark".len()..].trim_start();
        if before_ok && tail.starts_with('(') {
            return Some("高负载/时间盲注 BENCHMARK".to_string());
        }
        bench_search = &bench_search[pos + "benchmark".len()..];
    }
    if let Some(pos) = s.find("waitfor delay") {
        let tail = s[pos + "waitfor delay".len()..].trim_start();
        let Some(first) = tail.chars().next().filter(|c| *c == '\'' || *c == '"') else {
            return Some("WAITFOR DELAY 延时无法确认在 5s 内".to_string());
        };
        let Some(end) = tail[1..].find(first).map(|off| 1 + off) else {
            return Some("WAITFOR DELAY 延时无法确认在 5s 内".to_string());
        };
        let value = &tail[1..end];
        match parse_hms_seconds(value) {
            Some(secs) if secs <= 5 => {}
            _ => return Some("WAITFOR DELAY 延时过长（SRC 仅允许 ≤5s 证明）".to_string()),
        }
    }
    None
}

const SQLMAP_DEEP_FLAGS: &[(&str, &str)] = &[
    ("--dump-all", "sqlmap --dump-all 全量导出数据库"),
    ("--dump", "sqlmap --dump 导出表数据"),
    ("--dbs", "sqlmap --dbs 枚举数据库"),
    ("--tables", "sqlmap --tables 枚举表"),
    ("--columns", "sqlmap --columns 枚举列"),
    ("--schema", "sqlmap --schema 导出库结构"),
    ("--sql-shell", "sqlmap --sql-shell 交互执行 SQL"),
    ("--sql-query", "sqlmap --sql-query 执行任意 SQL"),
    ("--sql-file", "sqlmap --sql-file 执行 SQL 文件"),
    ("--os-shell", "sqlmap --os-shell 远程命令执行"),
    ("--os-pwn", "sqlmap --os-pwn 远程控制"),
    ("--os-cmd", "sqlmap --os-cmd 远程命令执行"),
    ("--os-smbrelay", "sqlmap --os-smbrelay 远程命令执行"),
    ("--os-bof", "sqlmap --os-bof 缓冲区溢出"),
    ("--file-read", "sqlmap --file-read 读取服务器文件"),
    ("--file-write", "sqlmap --file-write 写入服务器文件"),
    ("--file-dest", "sqlmap --file-dest 写入服务器文件"),
    ("--passwords", "sqlmap --passwords 导出密码哈希"),
    ("--users", "sqlmap --users 枚举数据库用户"),
    ("--privileges", "sqlmap --privileges 枚举权限"),
    ("--roles", "sqlmap --roles 枚举角色"),
    ("--search", "sqlmap --search 搜索数据库/表/列"),
    ("--all", "sqlmap --all 枚举全部信息"),
    ("--reg-read", "sqlmap --reg-read 读取注册表"),
    ("--reg-add", "sqlmap --reg-add 写入注册表"),
    ("--reg-del", "sqlmap --reg-del 删除注册表"),
];

fn sqlmap_deep_reason(normalized_command: &str) -> Option<String> {
    if !normalized_command.contains("sqlmap") {
        return None;
    }
    for (flag, reason) in SQLMAP_DEEP_FLAGS {
        if normalized_command.contains(flag) {
            return Some(format!("SQL 注入自动化深入利用：{reason}"));
        }
    }
    // sqlmap `-D/-T/-C` select a database/table/column to target extraction.
    for (flag, label) in [(" -d ", "指定数据库 -D"), (" -t ", "指定表 -T"), (" -c ", "指定列 -C")] {
        if normalized_command.contains(flag) {
            return Some(format!("SQL 注入自动化深入利用：sqlmap {label}"));
        }
    }
    None
}

/// Inspect one raw string (URL, query value, body, header value or script) for deep SQLi.
pub fn detect_deep_sqli_text(raw: &str) -> Option<String> {
    let s = normalize(raw);
    if s.is_empty() {
        return None;
    }
    if let Some(reason) = contains_any(&s, METADATA_PATTERNS) {
        return Some(reason);
    }
    if let Some(reason) = contains_any(&s, FILE_RCE_PATTERNS) {
        return Some(reason);
    }
    if let Some(reason) = contains_any(&s, EXFIL_AGGREGATE_PATTERNS) {
        return Some(reason);
    }
    if union_select_dumps_table(&s) {
        return Some("UNION SELECT 读取真实表数据（仅允许字面量列数证明）".to_string());
    }
    if let Some(reason) = stacked_write_sql(&s) {
        return Some(reason);
    }
    if let Some(reason) = contains_any(&s, WRITE_SQL_PHRASES) {
        return Some(reason);
    }
    if let Some(reason) = heavy_time_or_cpu(&s) {
        return Some(reason);
    }
    if s.contains("sqlmap") {
        if let Some(reason) = sqlmap_deep_reason(&s) {
            return Some(reason);
        }
    }
    None
}

/// Inspect a bash command in SRC mode: `sqlmap` deep flags anywhere, plus SQLi payloads inside
/// common HTTP/script invocations (`curl`, `wget`, `http`, `python`, `sqlmap`, `bash/sh -c`).
pub fn detect_deep_sqli_command(command: &str) -> Option<String> {
    let normalized = normalize(command);
    if let Some(reason) = sqlmap_deep_reason(&normalized) {
        return Some(reason);
    }
    let is_http_or_script = [
        "curl", "wget", "http ", "https ", "httpie", "sqlmap", "python", "python3", "node ", "ruby ",
        "php ", "perl ", "bash -c", "sh -c", "eval ", "requests.", "urllib",
    ]
    .iter()
    .any(|needle| normalized.contains(needle));
    if is_http_or_script {
        return detect_deep_sqli_text(command);
    }
    None
}

/// Recursively inspect string values in a tool input JSON (URL/query/body/headers/scripts).
pub fn detect_deep_sqli_value(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => detect_deep_sqli_text(text),
        Value::Array(items) => items.iter().find_map(detect_deep_sqli_value),
        Value::Object(map) => map.values().find_map(detect_deep_sqli_value),
        _ => None,
    }
}

/// Inspect only the attack-relevant fields of a `traffic_replay` input (`url`, `body`,
/// `headers` values, `batch.base_url`, `batch.paths`) so annotation/notes text is not scanned.
pub fn detect_deep_sqli_replay_input(input: &Value) -> Option<String> {
    if let Some(url) = input.get("url").and_then(Value::as_str)
        && let Some(reason) = detect_deep_sqli_text(url)
    {
        return Some(reason);
    }
    if let Some(body) = input.get("body").and_then(Value::as_str) {
        let is_base64 = input
            .get("body_encoding")
            .and_then(Value::as_str)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("base64"))
            || input.get("is_base64").and_then(Value::as_bool) == Some(true);
        let decoded;
        let candidate = if is_base64 {
            match crate::traffic::base64_decode(body) {
                Ok(bytes) => {
                    decoded = String::from_utf8_lossy(&bytes).into_owned();
                    decoded.as_str()
                }
                Err(_) => body,
            }
        } else {
            body
        };
        if let Some(reason) = detect_deep_sqli_text(candidate) {
            return Some(reason);
        }
    }
    if let Some(headers) = input.get("headers").and_then(Value::as_object) {
        for value in headers.values() {
            if let Some(text) = value.as_str()
                && let Some(reason) = detect_deep_sqli_text(text)
            {
                return Some(reason);
            }
        }
    }
    if let Some(batch) = input.get("batch").and_then(Value::as_object) {
        if let Some(base_url) = batch.get("base_url").and_then(Value::as_str)
            && let Some(reason) = detect_deep_sqli_text(base_url)
        {
            return Some(reason);
        }
        if let Some(paths) = batch.get("paths").and_then(Value::as_array) {
            for path in paths {
                if let Some(text) = path.as_str()
                    && let Some(reason) = detect_deep_sqli_text(text)
                {
                    return Some(reason);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_payloads_are_allowed() {
        for payload in [
            "id=1'",
            "id=1\"",
            "id=1 AND 1=1--",
            "id=1 AND 1=2--",
            "id=1' OR '1'='1",
            "id=1 ORDER BY 3--",
            "id=1 UNION SELECT 1,2,3--",
            "id=1 UNION SELECT null,null FROM dual--",
            "id=1 AND SLEEP(3)--",
            "id=1 AND pg_sleep(5)",
            "id=1 WAITFOR DELAY '0:0:3'--",
        ] {
            assert_eq!(detect_deep_sqli_text(payload), None, "{payload}");
        }
    }

    #[test]
    fn deep_extraction_and_destructive_payloads_are_blocked() {
        for (payload, needle) in [
            ("id=1 UNION SELECT username,password FROM users--", "UNION SELECT"),
            ("id=1' AND extractvalue(1,concat(0x7e,(SELECT table_name FROM information_schema.tables LIMIT 1)))--", "information_schema"),
            ("id=1; SELECT group_concat(username) FROM users--", "group_concat"),
            ("id=1 UNION ALL SELECT 1,2,3 FROM mysql.user--", "mysql.user"),
            ("id=1' AND LOAD_FILE('/etc/passwd')--", "LOAD_FILE"),
            ("id=1'; SELECT 'x' INTO OUTFILE '/tmp/x'--", "OUTFILE"),
            ("id=1'; DROP TABLE users--", "DROP"),
            ("id=1'; UPDATE users SET admin=1--", "UPDATE"),
            ("id=1 AND SLEEP(10)--", "延时"),
            ("id=1 AND BENCHMARK(1000000,MD5(1))--", "BENCHMARK"),
            ("id=1 WAITFOR DELAY '0:0:10'--", "WAITFOR"),
            ("sqlmap -u http://target/?id=1 --batch --dump", "--dump"),
        ] {
            let hit = detect_deep_sqli_text(payload);
            assert!(hit.is_some(), "deep payload must be blocked: {payload}");
            assert!(
                hit.as_deref().unwrap_or("").to_lowercase().contains(&needle.to_lowercase())
                    || needle == "OUTFILE" && hit.as_deref().unwrap_or("").contains("文件"),
                "{payload}: {hit:?}"
            );
        }
    }

    #[test]
    fn case_and_encoding_and_comment_obfuscation_are_blocked() {
        for payload in [
            "id=1%20%55NION%20%53ELECT%20username%20FROM%20users--",
            "id=1' UnIoN/**/SeLeCt 1,2 FROM/**/users--",
            "id=1 AND SLEEP/**/(10)--",
            "id=1' aNd InFoRmAtIoN_sChEmA.tables--",
            "id=1%27%3B%20DrOp%20TaBlE%20users--",
            "id=1 AND pg_sleep%2810%29--",
        ] {
            assert!(detect_deep_sqli_text(payload).is_some(), "must detect: {payload}");
        }
        for payload in [
            "id=1%20AND%201%3D2--",
            "id=1%20UNION%20SELECT%201%2C2%2C3--",
            "id=1 AND sLeEp(3)--",
        ] {
            assert_eq!(detect_deep_sqli_text(payload), None, "proof must pass: {payload}");
        }
    }

    #[test]
    fn bash_sqlmap_and_curl_commands_are_classified() {
        assert!(detect_deep_sqli_command("sqlmap -u 'http://t/?id=1' --batch --dump").is_some());
        assert!(detect_deep_sqli_command("SQLMAP --dbs -u http://t/?id=1").is_some());
        assert!(detect_deep_sqli_command("sqlmap -u 'http://t/?id=1' --batch").is_none());
        assert!(detect_deep_sqli_command("curl -s \"http://t/?id=1' AND 1=2--\"").is_none());
        assert!(detect_deep_sqli_command(
            "curl -s \"http://t/?id=1' UNION SELECT username,password FROM users--\""
        )
        .is_some());
        assert!(detect_deep_sqli_command("grep -rn information_schema ./notes.txt").is_none());
    }
}
