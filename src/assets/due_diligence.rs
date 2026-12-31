//! One-click due diligence report (asset collection batch 3).
//!
//! Flow:
//! 1. Confirm the enterprise entity with Fengniao `searchHint` (Chinese company name); when the
//!    search returns multiple candidates the caller must choose an `entid` (never guess). An
//!    explicit `entid` skips the search and is treated as the user's selection.
//! 2. Query the 11 Fengniao dimensions in a fixed order (basic info, shareholders, executives,
//!    investments, changes, abnormal operation, administrative penalty, executed, dishonest,
//!    limit consumption, serious illegal). Each dimension fails independently; quota exhaustion
//!    and the per-run query budget (default 50, max 100) stop further queries while keeping the
//!    partial report.
//! 3. Rate the risk (低风险 / 需要关注 / 高风险) from the risk-dimension record counts and severity
//!    with an explicit, auditable rule set, and list every rating basis item in the report.
//! 4. Save the structured report + generated Markdown as a new asset kind
//!    (`due_diligence_report`, source `due_diligence`) owned by the caller's project/session,
//!    and also write the company/person nodes so later domain brute-force generation can use the
//!    enterprise name.
//!
//! Credentials are read from `FN_API_KEY` by [`CompanyClient::from_env`] only and never appear
//! in the report, asset attributes or Markdown.

use super::ce_sources::CeQueryContext;
use super::company::{
    CompanyAssetNode, CompanyClient, CompanyDimension, CompanyDimensionData, CompanyError,
    CompanyNodeKind, CompanyQueryBudget, CompanySearchHit, dimensions_to_asset_nodes,
    search_hits_to_asset_nodes, write_company_asset_nodes,
};
use super::{
    AssetDraft, AssetKind, AssetNode, AssetSource, AssetSourceRecord, AssetStore, now_unix_ms,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DUE_DILIGENCE_TOOL_NAME: &str = "due_diligence";
/// Default query budget for a single due diligence run (search + 11 dimensions >= 12).
pub const DEFAULT_DUE_DILIGENCE_MAX_QUERIES: usize = 50;
/// Hard upper bound for `max_queries` / the HTTP request body.
pub const MAX_DUE_DILIGENCE_QUERIES: usize = 100;

/// Dimensions queried by due diligence, in the execution/report order specified by the task.
pub const DUE_DILIGENCE_DIMENSIONS: [CompanyDimension; 11] = [
    CompanyDimension::BasicInfo,
    CompanyDimension::Shareholders,
    CompanyDimension::Executives,
    CompanyDimension::Investments,
    CompanyDimension::Changes,
    CompanyDimension::AbnormalOperation,
    CompanyDimension::AdministrativePenalty,
    CompanyDimension::Executed,
    CompanyDimension::Dishonest,
    CompanyDimension::LimitConsumption,
    CompanyDimension::SeriousIllegal,
];

/// Risk dimensions with severity (`高` / `中`) and per-record weight used by the rating rule.
const RISK_DIMENSIONS: [(CompanyDimension, &str, u32); 6] = [
    (CompanyDimension::Executed, "中", 10),
    (CompanyDimension::Dishonest, "高", 30),
    (CompanyDimension::LimitConsumption, "高", 20),
    (CompanyDimension::AbnormalOperation, "中", 5),
    (CompanyDimension::AdministrativePenalty, "中", 5),
    (CompanyDimension::SeriousIllegal, "高", 30),
];

/// Human-readable rating rule text included verbatim in every report.
pub const RISK_RATING_RULES: &str = "风险评级规则（v1）：严重违法 30/条、失信被执行人 30/条、限制高消费 20/条、被执行人 10/条、行政处罚 5/条、经营异常 5/条；风险得分 = 各风险维度记录数 × 权重之和。满足任一条件评为高风险：①严重违法、失信被执行人、限制高消费任一维度存在记录；②风险得分 ≥ 50。未达高风险且风险得分 > 0，或存在风险维度未成功获取时评为需要关注；全部风险维度均成功查询且无风险记录时评为低风险。";

const MAX_SHAREHOLDER_RECORDS: usize = 30;
const MAX_PERSONNEL_RECORDS: usize = 30;
const MAX_INVESTMENT_RECORDS: usize = 30;
const MAX_CHANGE_RECORDS: usize = 20;
const MAX_RISK_RECORDS: usize = 20;
const MAX_COMPACT_RECORD_CHARS: usize = 800;

/// Progress callback `(done, total, message)` used by the background task route.
pub type DueDiligenceProgressFn = Arc<dyn Fn(usize, usize, &str) + Send + Sync>;

#[derive(Debug, Clone)]
pub enum DueDiligenceOutcome {
    /// Search matched more than one company and no `entid` was supplied: the caller must pick.
    NeedsSelection {
        company: String,
        candidates: Vec<CompanySearchHit>,
        queries_used: usize,
        queries_limit: usize,
    },
    /// Report generated, saved to the asset store and returned.
    Completed {
        report: DueDiligenceReport,
        asset_id: Option<u64>,
        assets_written: usize,
        company_nodes_written: usize,
    },
}

#[derive(Debug, Clone)]
pub enum DueDiligenceError {
    Invalid(String),
    NotFound { company: String },
    Company(CompanyError),
    Cancelled,
}

impl fmt::Display for DueDiligenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DueDiligenceError::Invalid(msg) => write!(f, "{msg}"),
            DueDiligenceError::NotFound { company } => write!(
                f,
                "未找到匹配企业 `{company}`（请检查企业中文名称或先使用企业搜索确认）"
            ),
            DueDiligenceError::Company(err) => write!(f, "{err}"),
            DueDiligenceError::Cancelled => write!(f, "任务已取消"),
        }
    }
}

impl std::error::Error for DueDiligenceError {}

impl From<CompanyError> for DueDiligenceError {
    fn from(value: CompanyError) -> Self {
        DueDiligenceError::Company(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskBasis {
    pub dimension: String,
    pub label: String,
    pub queried: bool,
    pub record_count: Option<usize>,
    pub severity: String,
    pub weight: u32,
    pub contribution: u32,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DimensionOutcome {
    pub dimension: String,
    pub label: String,
    /// `ok` | `no_records` | `failed` | `not_queried`
    pub status: String,
    pub record_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DueDiligenceReport {
    pub report_id: String,
    pub queried_at: u64,
    /// UTC calendar date `YYYY-MM-DD`.
    pub query_date: String,
    pub company_name: String,
    pub entid: String,
    pub credit_code: Option<String>,
    pub risk_rating: String,
    pub risk_score: u32,
    pub rating_rules: String,
    pub rating_basis: Vec<RiskBasis>,
    pub rating_basis_summary: String,
    pub basic_info: Value,
    pub equity_structure: Vec<Value>,
    pub equity_structure_total: usize,
    pub key_personnel: Vec<Value>,
    pub key_personnel_total: usize,
    pub investments: Vec<Value>,
    pub investments_total: usize,
    pub recent_changes: Vec<Value>,
    pub recent_changes_total: usize,
    pub risk_info: Value,
    pub comprehensive_judgment: String,
    pub suggestions: Vec<String>,
    pub dimension_status: Vec<DimensionOutcome>,
    pub queries_used: usize,
    pub queries_limit: usize,
    pub partial: bool,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Date formatting (UTC, dependency-free)
// ---------------------------------------------------------------------------

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

/// Format a Unix millisecond timestamp as UTC `YYYY-MM-DD`.
pub fn format_date_utc(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Format a Unix millisecond timestamp as UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_datetime_utc(ms: u64) -> String {
    let secs = (ms / 1000).max(0) as i64;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

// ---------------------------------------------------------------------------
// Record normalization helpers
// ---------------------------------------------------------------------------

fn string_field(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        match map.get(*key) {
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
            Some(Value::Number(n)) => return Some(n.to_string()),
            _ => {}
        }
    }
    None
}

fn deep_field(record: &Value, keys: &[&str]) -> Option<String> {
    let map = record.as_object()?;
    if let Some(found) = string_field(map, keys) {
        return Some(found);
    }
    for nested_key in ["baseInfo", "basicInfo", "base", "info", "company", "companyInfo"] {
        if let Some(nested) = map.get(nested_key).and_then(Value::as_object)
            && let Some(found) = string_field(nested, keys)
        {
            return Some(found);
        }
    }
    None
}

fn record_pick(record: &Value, keys: &[&str]) -> Option<String> {
    let map = record.as_object();
    map.and_then(|m| string_field(m, keys))
        .or_else(|| deep_field(record, keys))
}

fn compact_record(record: &Value) -> Value {
    let text = match serde_json::to_string(record) {
        Ok(text) => text,
        Err(_) => return Value::String("（记录无法序列化）".to_string()),
    };
    if text.chars().count() <= MAX_COMPACT_RECORD_CHARS {
        record.clone()
    } else {
        let mut truncated: String = text.chars().take(MAX_COMPACT_RECORD_CHARS).collect();
        truncated.push('…');
        Value::String(truncated)
    }
}

fn push_opt(obj: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(v) = value {
        obj.insert(key.to_string(), Value::String(v));
    }
}

const NAME_KEYS: &[&str] = &[
    "entName",
    "entname",
    "name",
    "companyName",
    "company_name",
    "entityName",
    "title",
];
const CREDIT_CODE_KEYS: &[&str] = &[
    "creditCode",
    "credit_code",
    "unifiedSocialCreditCode",
    "socialCreditCode",
    "regNo",
    "reg_no",
    "uscc",
    "regNumber",
];
const LEGAL_PERSON_KEYS: &[&str] = &[
    "legalPerson",
    "legal_person",
    "legalPersonName",
    "operName",
    "oper_name",
    "legalRepresentative",
    "legalRep",
];
const STATUS_KEYS: &[&str] = &[
    "status",
    "regStatus",
    "reg_status",
    "operStatus",
    "companyStatus",
    "state",
];

fn normalize_basic_info(
    data: Option<&CompanyDimensionData>,
    fallback_name: &str,
    fallback_credit: Option<&str>,
) -> Value {
    let record = data.and_then(|d| d.records.first());
    let pick = |keys: &[&str]| record.and_then(|r| deep_field(r, keys));
    let name = pick(NAME_KEYS).unwrap_or_else(|| fallback_name.to_string());
    let credit_code = pick(CREDIT_CODE_KEYS).or_else(|| fallback_credit.map(str::to_string));
    json!({
        "name": name,
        "credit_code": credit_code,
        "legal_person": pick(LEGAL_PERSON_KEYS),
        "registered_capital": pick(&["regCapital", "reg_capital", "registeredCapital", "capital"]),
        "establish_date": pick(&["establishDate", "establish_date", "esDate", "foundDate", "regDate"]),
        "status": pick(STATUS_KEYS),
        "address": pick(&["address", "regAddress", "reg_address", "domicile", "businessAddress"]),
        "industry": pick(&["industry", "industryName", "industry_name"]),
        "business_scope": pick(&["businessScope", "business_scope", "scope", "opScope"]),
        "record_count": data.map(|d| d.records.len()).unwrap_or(0),
    })
}

fn normalize_shareholder(record: &Value) -> Value {
    let mut obj = Map::new();
    push_opt(&mut obj, "name", record_pick(record, &[
        "shareholderName", "shName", "name", "investorName", "holderName", "stockName",
    ]));
    push_opt(&mut obj, "type", record_pick(record, &[
        "shareholderType", "holderType", "investorType", "shType", "type", "entityType",
    ]));
    push_opt(&mut obj, "ratio", record_pick(record, &[
        "shareRatio", "share_ratio", "ratio", "proportion", "percent", "stakeRatio", "investmentRatio",
    ]));
    push_opt(&mut obj, "subscribed_capital", record_pick(record, &[
        "subscribedCapital", "subCapital", "capital", "amount", "subscribedAmount", "contributionAmount",
    ]));
    push_opt(&mut obj, "contribution_date", record_pick(record, &[
        "contributionDate", "subDate", "date", "investmentDate",
    ]));
    push_opt(&mut obj, "credit_code", record_pick(record, CREDIT_CODE_KEYS));
    if obj.is_empty() {
        obj.insert("record".to_string(), compact_record(record));
    }
    Value::Object(obj)
}

fn normalize_executive(record: &Value) -> Value {
    let mut obj = Map::new();
    push_opt(&mut obj, "name", record_pick(record, &[
        "name", "executiveName", "personName", "managerName", "execName", "person",
    ]));
    push_opt(&mut obj, "position", record_pick(record, &[
        "position", "job", "title", "post", "office", "duty", "executivePosition",
    ]));
    if obj.is_empty() {
        obj.insert("record".to_string(), compact_record(record));
    }
    Value::Object(obj)
}

fn normalize_investment(record: &Value) -> Value {
    let mut obj = Map::new();
    push_opt(&mut obj, "name", record_pick(record, &[
        "name", "investName", "companyName", "entName", "targetName", "investCompanyName", "investeeName",
    ]));
    push_opt(&mut obj, "ratio", record_pick(record, &[
        "investmentRatio", "shareRatio", "ratio", "percent", "proportion",
    ]));
    push_opt(&mut obj, "amount", record_pick(record, &[
        "investmentAmount", "amount", "subscribedCapital",
    ]));
    push_opt(&mut obj, "status", record_pick(record, STATUS_KEYS));
    push_opt(&mut obj, "credit_code", record_pick(record, CREDIT_CODE_KEYS));
    push_opt(&mut obj, "legal_person", record_pick(record, LEGAL_PERSON_KEYS));
    if obj.is_empty() {
        obj.insert("record".to_string(), compact_record(record));
    }
    Value::Object(obj)
}

fn normalize_change(record: &Value) -> Value {
    let mut obj = Map::new();
    push_opt(&mut obj, "date", record_pick(record, &[
        "changeDate", "change_date", "date", "alterDate", "变更日期",
    ]));
    push_opt(&mut obj, "item", record_pick(record, &[
        "changeItem", "change_item", "item", "projectName", "project_name", "alterItem", "变更事项", "变更项目",
    ]));
    push_opt(&mut obj, "before", record_pick(record, &[
        "beforeContent", "before_content", "before", "contentBefore", "oldContent", "变更前",
    ]));
    push_opt(&mut obj, "after", record_pick(record, &[
        "afterContent", "after_content", "after", "contentAfter", "newContent", "变更后",
    ]));
    if obj.is_empty() {
        obj.insert("record".to_string(), compact_record(record));
    }
    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// Report Markdown
// ---------------------------------------------------------------------------

fn md_cell(raw: &str) -> String {
    raw.replace('|', "\\|")
        .replace('\r', " ")
        .replace('\n', " ")
}

fn json_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn opt_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
        Some(Value::Null) | None => "—".to_string(),
        Some(other) => json_text(other),
    }
}

fn status_label(status: &str) -> &str {
    match status {
        "ok" => "已获取",
        "no_records" => "无记录",
        "failed" => "查询失败",
        "not_queried" => "未查询",
        other => other,
    }
}

impl DueDiligenceReport {
    /// Generate the Markdown representation of this report (saved with the report asset and
    /// returned by the Markdown export endpoint).
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        md.push_str(&format!("# {} 尽调报告\n\n", self.company_name));
        md.push_str(&format!("- 报告 ID：{}\n", self.report_id));
        md.push_str(&format!("- 查询日期：{}\n", self.query_date));
        md.push_str(&format!("- 企业全称：{}\n", self.company_name));
        md.push_str(&format!(
            "- 统一社会信用代码：{}\n",
            self.credit_code.as_deref().unwrap_or("未获取")
        ));
        md.push_str(&format!("- 企业标识（entid）：{}\n", self.entid));
        md.push_str(&format!(
            "- 风险评级：{}（风险得分 {}）\n",
            self.risk_rating, self.risk_score
        ));
        md.push_str(&format!(
            "- 查询次数：{}/{}（{}）\n\n",
            self.queries_used,
            self.queries_limit,
            if self.partial { "部分维度未获取" } else { "维度已全部获取" }
        ));

        md.push_str("## 风险评级与依据\n\n");
        md.push_str(&format!("{}\n\n", self.rating_rules));
        md.push_str("| 风险维度 | 是否获取 | 记录数 | 严重程度 | 权重 | 计入分值 | 说明 |\n");
        md.push_str("|---|---|---|---|---|---|---|\n");
        for basis in &self.rating_basis {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                md_cell(&basis.label),
                if basis.queried { "是" } else { "否" },
                basis.record_count.map(|c| c.to_string()).unwrap_or_else(|| "—".to_string()),
                md_cell(&basis.severity),
                basis.weight,
                basis.contribution,
                md_cell(&basis.note),
            ));
        }
        md.push_str(&format!("\n评级依据汇总：{}\n\n", self.rating_basis_summary));

        md.push_str("## 一、基本信息\n\n");
        let bi = &self.basic_info;
        let fields = [
            ("企业全称", "name"),
            ("统一社会信用代码", "credit_code"),
            ("法定代表人", "legal_person"),
            ("注册资本", "registered_capital"),
            ("成立日期", "establish_date"),
            ("登记状态", "status"),
            ("注册地址", "address"),
            ("所属行业", "industry"),
            ("经营范围", "business_scope"),
        ];
        for (label, key) in fields {
            md.push_str(&format!("- {}：{}\n", label, opt_text(bi.get(key))));
        }
        md.push('\n');

        md.push_str("## 二、股权结构\n\n");
        if self.equity_structure.is_empty() {
            md.push_str("暂无股东记录（或该维度未获取）。\n\n");
        } else {
            md.push_str("| 股东 | 类型 | 持股比例 | 认缴出资额 | 出资日期 | 统一社会信用代码 |\n");
            md.push_str("|---|---|---|---|---|---|\n");
            for item in &self.equity_structure {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    md_cell(&opt_text(item.get("name"))),
                    md_cell(&opt_text(item.get("type"))),
                    md_cell(&opt_text(item.get("ratio"))),
                    md_cell(&opt_text(item.get("subscribed_capital"))),
                    md_cell(&opt_text(item.get("contribution_date"))),
                    md_cell(&opt_text(item.get("credit_code"))),
                ));
            }
            if self.equity_structure_total > self.equity_structure.len() {
                md.push_str(&format!(
                    "\n仅展示前 {} 条，共 {} 条。\n",
                    self.equity_structure.len(),
                    self.equity_structure_total
                ));
            }
            md.push('\n');
        }

        md.push_str("## 三、主要人员\n\n");
        if self.key_personnel.is_empty() {
            md.push_str("暂无主要人员记录（或该维度未获取）。\n\n");
        } else {
            md.push_str("| 姓名 | 职务 |\n|---|---|\n");
            for item in &self.key_personnel {
                md.push_str(&format!(
                    "| {} | {} |\n",
                    md_cell(&opt_text(item.get("name"))),
                    md_cell(&opt_text(item.get("position"))),
                ));
            }
            if self.key_personnel_total > self.key_personnel.len() {
                md.push_str(&format!(
                    "\n仅展示前 {} 条，共 {} 条。\n",
                    self.key_personnel.len(),
                    self.key_personnel_total
                ));
            }
            md.push('\n');
        }

        md.push_str("## 四、对外投资\n\n");
        if self.investments.is_empty() {
            md.push_str("暂无对外投资记录（或该维度未获取）。\n\n");
        } else {
            md.push_str("| 被投资企业 | 投资比例 | 投资金额 | 状态 |\n|---|---|---|---|\n");
            for item in &self.investments {
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    md_cell(&opt_text(item.get("name"))),
                    md_cell(&opt_text(item.get("ratio"))),
                    md_cell(&opt_text(item.get("amount"))),
                    md_cell(&opt_text(item.get("status"))),
                ));
            }
            if self.investments_total > self.investments.len() {
                md.push_str(&format!(
                    "\n仅展示前 {} 条，共 {} 条。\n",
                    self.investments.len(),
                    self.investments_total
                ));
            }
            md.push('\n');
        }

        md.push_str("## 五、近期变更\n\n");
        if self.recent_changes.is_empty() {
            md.push_str("暂无工商变更记录（或该维度未获取）。\n\n");
        } else {
            md.push_str("| 日期 | 变更事项 | 变更前 | 变更后 |\n|---|---|---|---|\n");
            for item in &self.recent_changes {
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    md_cell(&opt_text(item.get("date"))),
                    md_cell(&opt_text(item.get("item"))),
                    md_cell(&opt_text(item.get("before"))),
                    md_cell(&opt_text(item.get("after"))),
                ));
            }
            if self.recent_changes_total > self.recent_changes.len() {
                md.push_str(&format!(
                    "\n仅展示前 {} 条，共 {} 条。\n",
                    self.recent_changes.len(),
                    self.recent_changes_total
                ));
            }
            md.push('\n');
        }

        md.push_str("## 六、风险信息\n\n");
        for (dim, severity, weight) in RISK_DIMENSIONS {
            let info = self.risk_info.get(dim.id());
            let status = info.and_then(|v| v.get("status")).and_then(Value::as_str).unwrap_or("not_queried");
            let count = info.and_then(|v| v.get("record_count")).and_then(Value::as_u64);
            md.push_str(&format!(
                "### {}（{}）\n\n",
                dim.label(),
                count.map(|c| format!("{c} 条")).unwrap_or_else(|| status_label(status).to_string())
            ));
            md.push_str(&format!("- 严重程度：{}；权重：{}/条；查询状态：{}\n", severity, weight, status_label(status)));
            if let Some(err) = info.and_then(|v| v.get("error")).and_then(Value::as_str) {
                md.push_str(&format!("- 未能获取原因：{}\n", err));
            }
            let records = info.and_then(|v| v.get("records")).and_then(Value::as_array);
            match records {
                Some(items) if !items.is_empty() => {
                    for (idx, item) in items.iter().enumerate() {
                        let text: String = json_text(item).chars().take(500).collect();
                        md.push_str(&format!("- 记录 {}：{}\n", idx + 1, md_cell(&text)));
                    }
                    if count.is_some_and(|c| c as usize > items.len()) {
                        md.push_str(&format!(
                            "- 共 {} 条，仅列出前 {} 条。\n",
                            count.unwrap_or(0),
                            items.len()
                        ));
                    }
                }
                _ => {
                    if status == "no_records" || status == "ok" {
                        md.push_str("- 未发现记录。\n");
                    }
                }
            }
            md.push('\n');
        }

        md.push_str("## 七、综合判断\n\n");
        md.push_str(&self.comprehensive_judgment);
        md.push_str("\n\n## 八、建议\n\n");
        for (idx, suggestion) in self.suggestions.iter().enumerate() {
            md.push_str(&format!("{}. {}\n", idx + 1, suggestion));
        }

        md.push_str("\n## 数据完整性\n\n");
        md.push_str("| 维度 | 状态 | 记录数 | 说明 |\n|---|---|---|---|\n");
        for item in &self.dimension_status {
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md_cell(&item.label),
                status_label(&item.status),
                item.record_count.map(|c| c.to_string()).unwrap_or_else(|| "—".to_string()),
                md_cell(item.error.as_deref().unwrap_or("")),
            ));
        }
        if !self.warnings.is_empty() {
            md.push_str("\n警告：\n");
            for warning in &self.warnings {
                md.push_str(&format!("- {}\n", warning));
            }
        }
        md
    }
}

// ---------------------------------------------------------------------------
// Asset persistence
// ---------------------------------------------------------------------------

/// Save a due diligence report as an asset node (`kind = due_diligence_report`, source =
/// `due_diligence`). The structured report JSON and the Markdown text are both stored in
/// `attributes`; the asset value is the report id and the label is the company name.
pub fn save_due_diligence_report(
    store: &AssetStore,
    report: &DueDiligenceReport,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Option<AssetNode> {
    let markdown = report.to_markdown();
    let report_value = serde_json::to_value(report).ok()?;
    let mut attributes = Map::new();
    attributes.insert("report_id".to_string(), json!(report.report_id));
    attributes.insert("company_entid".to_string(), json!(report.entid));
    attributes.insert("company_name".to_string(), json!(report.company_name));
    attributes.insert("credit_code".to_string(), json!(report.credit_code));
    attributes.insert("queried_at".to_string(), json!(report.queried_at));
    attributes.insert("query_date".to_string(), json!(report.query_date));
    attributes.insert("risk_rating".to_string(), json!(report.risk_rating));
    attributes.insert("risk_score".to_string(), json!(report.risk_score));
    attributes.insert("partial".to_string(), json!(report.partial));
    attributes.insert("queries_used".to_string(), json!(report.queries_used));
    attributes.insert("queries_limit".to_string(), json!(report.queries_limit));
    attributes.insert("report".to_string(), report_value);
    attributes.insert("markdown".to_string(), json!(markdown));
    let record = AssetSourceRecord::new(
        AssetSource::DueDiligence,
        Some("due_diligence".to_string()),
        format!("一键尽调报告：{}（{}）", report.company_name, report.risk_rating),
    );
    let draft = AssetDraft::new(
        AssetKind::DueDiligenceReport,
        report.report_id.clone(),
        record,
    )
    .with_label(report.company_name.clone())
    .with_attributes(attributes)
    .with_owner(
        project_id.map(str::to_string),
        session_id.map(str::to_string),
    )
    .with_seen_at(report.queried_at);
    store.upsert(draft)
}

/// Reconstruct the structured report stored in a `due_diligence_report` asset node.
pub fn report_from_asset_node(node: &AssetNode) -> Option<DueDiligenceReport> {
    node.attributes
        .get("report")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
}

// ---------------------------------------------------------------------------
// Due diligence execution
// ---------------------------------------------------------------------------

fn emit_progress(
    progress: Option<&DueDiligenceProgressFn>,
    done: usize,
    total: usize,
    message: &str,
) {
    if let Some(callback) = progress {
        callback(done, total, message);
    }
}

fn check_cancelled(cancel_flag: Option<&AtomicBool>) -> Result<(), DueDiligenceError> {
    if cancel_flag.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        Err(DueDiligenceError::Cancelled)
    } else {
        Ok(())
    }
}

fn valid_entid(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Run the due diligence flow for `company_raw`.
///
/// `entid_input`: when present (the user picked a candidate from an earlier search response),
/// the search step is skipped and the entid is used directly. When absent, `search_hint` is
/// called first; multiple hits return [`DueDiligenceOutcome::NeedsSelection`] without querying
/// any dimension.
#[allow(clippy::too_many_arguments)]
pub async fn run_due_diligence(
    base_client: &CompanyClient,
    query_ctx: &CeQueryContext<'_>,
    store: &AssetStore,
    company_raw: &str,
    entid_input: Option<&str>,
    max_queries: usize,
    project_id: Option<&str>,
    session_id: Option<&str>,
    progress: Option<&DueDiligenceProgressFn>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<DueDiligenceOutcome, DueDiligenceError> {
    let company = company_raw.trim();
    if company.is_empty() {
        return Err(DueDiligenceError::Invalid(
            "company 不能为空（请提供中文企业名称）".to_string(),
        ));
    }
    if company.chars().count() > 100 {
        return Err(DueDiligenceError::Invalid(
            "company 过长（最多 100 个字符）".to_string(),
        ));
    }
    if company.chars().any(|c| c.is_control()) {
        return Err(DueDiligenceError::Invalid(
            "company 包含控制字符".to_string(),
        ));
    }
    let entid_input = entid_input.map(str::trim).filter(|s| !s.is_empty());
    if let Some(entid) = entid_input
        && !valid_entid(entid)
    {
        return Err(DueDiligenceError::Invalid(
            "entid 格式不合法（应为企业搜索返回的企业标识）".to_string(),
        ));
    }
    let limit = max_queries.clamp(1, MAX_DUE_DILIGENCE_QUERIES);
    let budget = Arc::new(CompanyQueryBudget::new(limit));
    let client = base_client.fresh_budget().with_budget(Arc::clone(&budget));
    let total_steps = if entid_input.is_some() {
        DUE_DILIGENCE_DIMENSIONS.len()
    } else {
        1 + DUE_DILIGENCE_DIMENSIONS.len()
    };
    let mut done = 0usize;
    let mut warnings: Vec<String> = Vec::new();

    check_cancelled(cancel_flag)?;
    emit_progress(progress, done, total_steps, "正在确认企业主体");
    let selected_hit: Option<CompanySearchHit>;
    let entid: String;
    let mut company_name: String;
    let mut credit_code: Option<String>;
    if let Some(explicit_entid) = entid_input {
        selected_hit = None;
        entid = explicit_entid.to_string();
        company_name = company.to_string();
        credit_code = None;
    } else {
        match client.search_hint(query_ctx, company).await {
            Ok(hits) => {
                done += 1;
                if hits.is_empty() {
                    return Err(DueDiligenceError::NotFound {
                        company: company.to_string(),
                    });
                }
                if hits.len() > 1 {
                    emit_progress(progress, done, total_steps, "企业搜索返回多个候选，需要用户选择");
                    return Ok(DueDiligenceOutcome::NeedsSelection {
                        company: company.to_string(),
                        candidates: hits.into_iter().take(50).collect(),
                        queries_used: budget.used(),
                        queries_limit: limit,
                    });
                }
                let hit = hits.into_iter().next().expect("hits.len() == 1");
                selected_hit = Some(hit.clone());
                entid = hit.entid;
                company_name = hit.name;
                credit_code = hit.credit_code;
            }
            Err(err) => {
                return Err(DueDiligenceError::Company(err));
            }
        }
    }

    let mut outcomes: Vec<DimensionOutcome> = Vec::new();
    let mut dimension_data: Vec<(CompanyDimension, CompanyDimensionData)> = Vec::new();
    let mut stop_reason: Option<String> = None;

    for dim in DUE_DILIGENCE_DIMENSIONS {
        check_cancelled(cancel_flag)?;
        if let Some(reason) = stop_reason.as_ref() {
            outcomes.push(DimensionOutcome {
                dimension: dim.id().to_string(),
                label: dim.label().to_string(),
                status: "not_queried".to_string(),
                record_count: None,
                error: Some(reason.clone()),
            });
            continue;
        }
        if budget.remaining() == 0 {
            let reason = format!("查询次数已达上限（{limit} 次），未查询该维度");
            warnings.push(reason.clone());
            stop_reason = Some(reason.clone());
            outcomes.push(DimensionOutcome {
                dimension: dim.id().to_string(),
                label: dim.label().to_string(),
                status: "not_queried".to_string(),
                record_count: None,
                error: Some(reason),
            });
            continue;
        }
        emit_progress(
            progress,
            done,
            total_steps,
            &format!("正在查询：{}", dim.label()),
        );
        match client.fetch_dimension(query_ctx, &entid, dim).await {
            Ok(data) => {
                done += 1;
                let empty = data.records.is_empty();
                let count = data.records.len();
                outcomes.push(DimensionOutcome {
                    dimension: dim.id().to_string(),
                    label: dim.label().to_string(),
                    status: if empty { "no_records" } else { "ok" }.to_string(),
                    record_count: Some(count),
                    error: None,
                });
                if !empty {
                    dimension_data.push((dim, data));
                }
                emit_progress(
                    progress,
                    done,
                    total_steps,
                    &format!("已查询：{}（{count} 条）", dim.label()),
                );
            }
            Err(err) => {
                let reason = err.to_string();
                match err {
                    CompanyError::BudgetExhausted { .. } => {
                        warnings.push(reason.clone());
                        stop_reason = Some(reason.clone());
                        outcomes.push(DimensionOutcome {
                            dimension: dim.id().to_string(),
                            label: dim.label().to_string(),
                            status: "not_queried".to_string(),
                            record_count: None,
                            error: Some(reason),
                        });
                    }
                    ref other if other.stops_task() => {
                        warnings.push(reason.clone());
                        outcomes.push(DimensionOutcome {
                            dimension: dim.id().to_string(),
                            label: dim.label().to_string(),
                            status: "failed".to_string(),
                            record_count: None,
                            error: Some(reason.clone()),
                        });
                        stop_reason = Some(format!("前置维度查询中止：{reason}"));
                        done += 1;
                        emit_progress(
                            progress,
                            done,
                            total_steps,
                            &format!("查询中止：{}", dim.label()),
                        );
                    }
                    _ => {
                        outcomes.push(DimensionOutcome {
                            dimension: dim.id().to_string(),
                            label: dim.label().to_string(),
                            status: "failed".to_string(),
                            record_count: None,
                            error: Some(reason.clone()),
                        });
                        warning_unknown_dimension_error(&mut warnings, dim, &reason);
                        done += 1;
                        emit_progress(
                            progress,
                            done,
                            total_steps,
                            &format!("查询失败：{}", dim.label()),
                        );
                    }
                }
            }
        }
    }
    check_cancelled(cancel_flag)?;

    let data_by_dim: HashMap<CompanyDimension, &CompanyDimensionData> = dimension_data
        .iter()
        .map(|(dim, data)| (*dim, data))
        .collect();
    let outcome_for = |dim: CompanyDimension| {
        outcomes.iter().find(|o| o.dimension == dim.id()).cloned()
    };

    let basic_data = data_by_dim.get(&CompanyDimension::BasicInfo).copied();
    let basic_info = normalize_basic_info(basic_data, &company_name, credit_code.as_deref());
    if let Some(name) = basic_info.get("name").and_then(Value::as_str)
        && !name.trim().is_empty()
    {
        company_name = name.trim().to_string();
    }
    if let Some(code) = basic_info.get("credit_code").and_then(Value::as_str)
        && !code.trim().is_empty()
    {
        credit_code = Some(code.trim().to_string());
    }

    let collect_records = |dim: CompanyDimension, limit: usize, normalize: fn(&Value) -> Value| -> (Vec<Value>, usize) {
        match data_by_dim.get(&dim) {
            Some(data) => (
                data.records.iter().take(limit).map(normalize).collect(),
                data.records.len(),
            ),
            None => (Vec::new(), 0),
        }
    };
    let (equity_structure, equity_structure_total) =
        collect_records(CompanyDimension::Shareholders, MAX_SHAREHOLDER_RECORDS, normalize_shareholder);
    let (key_personnel, key_personnel_total) =
        collect_records(CompanyDimension::Executives, MAX_PERSONNEL_RECORDS, normalize_executive);
    let (investments, investments_total) =
        collect_records(CompanyDimension::Investments, MAX_INVESTMENT_RECORDS, normalize_investment);
    let (recent_changes, recent_changes_total) =
        collect_records(CompanyDimension::Changes, MAX_CHANGE_RECORDS, normalize_change);

    // Risk rating: explicit counts + severity weights, auditable basis list.
    let mut rating_basis: Vec<RiskBasis> = Vec::new();
    let mut risk_score: u32 = 0;
    let mut high_present: Vec<&'static str> = Vec::new();
    let mut incomplete_risk: Vec<&'static str> = Vec::new();
    let mut risk_counts: Vec<(CompanyDimension, usize)> = Vec::new();
    for (dim, severity, weight) in RISK_DIMENSIONS {
        let outcome = outcomes.iter().find(|o| o.dimension == dim.id());
        let count = outcome.and_then(|o| o.record_count);
        let queried = count.is_some();
        let contribution = count
            .map(|c| (c as u32).saturating_mul(weight))
            .unwrap_or(0);
        let note = if let Some(c) = count {
            if c > 0 {
                format!("记录 {c} 条，计入 {contribution} 分")
            } else {
                "已查询，未发现记录".to_string()
            }
        } else {
            format!(
                "未获取：{}",
                outcome
                    .and_then(|o| o.error.clone())
                    .unwrap_or_else(|| "查询未完成".to_string())
            )
        };
        if let Some(c) = count {
            if c > 0 {
                risk_counts.push((dim, c));
                if severity == "高" {
                    high_present.push(dim.label());
                }
            }
            risk_score = risk_score.saturating_add(contribution);
        } else {
            incomplete_risk.push(dim.label());
        }
        rating_basis.push(RiskBasis {
            dimension: dim.id().to_string(),
            label: dim.label().to_string(),
            queried,
            record_count: count,
            severity: severity.to_string(),
            weight,
            contribution,
            note,
        });
    }
    let risk_rating = if !high_present.is_empty() || risk_score >= 50 {
        "高风险"
    } else if risk_score > 0 || !incomplete_risk.is_empty() {
        "需要关注"
    } else {
        "低风险"
    }
    .to_string();
    let basis_parts: Vec<String> = rating_basis
        .iter()
        .map(|b| match b.record_count {
            Some(c) => format!(
                "{} {} 条（{}风险项，权重 {}，计入 {}）",
                b.label, c, b.severity, b.weight, b.contribution
            ),
            None => format!("{} 未获取", b.label),
        })
        .collect();
    let trigger = if !high_present.is_empty() {
        format!("存在高风险项记录：{}", high_present.join("、"))
    } else if risk_score >= 50 {
        format!("风险得分 {risk_score} ≥ 50")
    } else if risk_score > 0 {
        format!("存在风险记录，风险得分 {risk_score}")
    } else if !incomplete_risk.is_empty() {
        "已获取的风险维度未发现记录，但存在未获取的风险维度".to_string()
    } else {
        "全部风险维度均已查询且未发现记录".to_string()
    };
    let rating_basis_summary = format!("{}；结论依据：{}", basis_parts.join("；"), trigger);

    // Risk info details.
    let mut risk_info_map = Map::new();
    for (dim, severity, weight) in RISK_DIMENSIONS {
        let outcome = outcome_for(dim);
        let records: Vec<Value> = data_by_dim
            .get(&dim)
            .map(|data| {
                data.records
                    .iter()
                    .take(MAX_RISK_RECORDS)
                    .map(compact_record)
                    .collect()
            })
            .unwrap_or_default();
        let count = outcome.as_ref().and_then(|o| o.record_count);
        risk_info_map.insert(
            dim.id().to_string(),
            json!({
                "label": dim.label(),
                "severity": severity,
                "weight": weight,
                "status": outcome.as_ref().map(|o| o.status.clone()).unwrap_or_else(|| "not_queried".to_string()),
                "record_count": count,
                "records": records,
                "records_truncated": count.is_some_and(|c| c > MAX_RISK_RECORDS),
                "error": outcome.and_then(|o| o.error),
            }),
        );
    }
    let risk_info = Value::Object(risk_info_map);

    let ok_dimensions = outcomes
        .iter()
        .filter(|o| o.status == "ok" || o.status == "no_records")
        .count();
    let missing_dimensions: Vec<String> = outcomes
        .iter()
        .filter(|o| o.status != "ok" && o.status != "no_records")
        .map(|o| o.label.clone())
        .collect();
    let partial = !missing_dimensions.is_empty();
    let queries_used = budget.used();

    let mut judgment_parts: Vec<String> = Vec::new();
    judgment_parts.push(format!(
        "{}（统一社会信用代码：{}，企业标识：{}）。",
        company_name,
        credit_code.as_deref().unwrap_or("未获取"),
        entid
    ));
    if let Some(status) = basic_info.get("status").and_then(Value::as_str) {
        judgment_parts.push(format!("登记状态：{status}。"));
    }
    if let Some(date) = basic_info.get("establish_date").and_then(Value::as_str) {
        judgment_parts.push(format!("成立日期：{date}。"));
    }
    judgment_parts.push(format!(
        "本次共消耗 {} 次风鸟查询（上限 {} 次），成功获取 {}/{} 个维度。",
        queries_used,
        limit,
        ok_dimensions,
        outcomes.len()
    ));
    if partial {
        judgment_parts.push(format!(
            "未获取的维度：{}。",
            missing_dimensions.join("、")
        ));
    }
    judgment_parts.push(format!(
        "风险评级为“{}”（风险得分 {}）：{}。",
        risk_rating, risk_score, rating_basis_summary
    ));
    if partial {
        judgment_parts.push("由于部分维度未获取，以上判断仅基于已获取的数据。".to_string());
    }
    let comprehensive_judgment = judgment_parts.join("");

    let mut suggestions: Vec<String> = Vec::new();
    if !high_present.is_empty() {
        suggestions.push(format!(
            "存在{}记录，属于高风险项，建议列为高风险交易对手，审慎开展合作并核实案件履行、整改及移出情况。",
            high_present.join("、")
        ));
    }
    if let Some((_, count)) = risk_counts
        .iter()
        .find(|(dim, _)| *dim == CompanyDimension::Executed)
    {
        suggestions.push(format!(
            "存在被执行人记录 {count} 条，建议核实执行标的、履行状态及是否已结案。"
        ));
    }
    if let Some((_, count)) = risk_counts
        .iter()
        .find(|(dim, _)| *dim == CompanyDimension::AdministrativePenalty)
    {
        suggestions.push(format!(
            "存在行政处罚记录 {count} 条，建议核实处罚事由、金额及整改完成情况。"
        ));
    }
    if let Some((_, count)) = risk_counts
        .iter()
        .find(|(dim, _)| *dim == CompanyDimension::AbnormalOperation)
    {
        suggestions.push(format!(
            "存在经营异常记录 {count} 条，建议核实异常原因及是否已移出经营异常名录。"
        ));
    }
    if recent_changes_total > 0 {
        suggestions.push(format!(
            "存在工商变更记录 {recent_changes_total} 条，建议核对近期股权、法定代表人及经营范围变化与公开登记是否一致。"
        ));
    }
    if !incomplete_risk.is_empty() {
        suggestions.push(format!(
            "风险维度 {} 未能获取，无法确认是否存在相关记录；建议在凭证/额度/查询上限允许后补充查询并复核结论。",
            incomplete_risk.join("、")
        ));
    }
    if risk_rating == "低风险" {
        suggestions.push(
            "全部风险维度均已查询且未发现记录，建议维持常规合规审查并定期复核。".to_string(),
        );
    }
    suggestions.push(
        "本报告基于风鸟企业信息接口返回的第三方公开数据生成，最终结论请以市场监管、司法等官方渠道信息为准。"
            .to_string(),
    );

    let queried_at = now_unix_ms();
    let report_id = uuid::Uuid::new_v4().simple().to_string();
    let report = DueDiligenceReport {
        report_id,
        queried_at,
        query_date: format_date_utc(queried_at),
        company_name: company_name.clone(),
        entid: entid.clone(),
        credit_code: credit_code.clone(),
        risk_rating,
        risk_score,
        rating_rules: RISK_RATING_RULES.to_string(),
        rating_basis,
        rating_basis_summary,
        basic_info,
        equity_structure,
        equity_structure_total,
        key_personnel,
        key_personnel_total,
        investments,
        investments_total,
        recent_changes,
        recent_changes_total,
        risk_info,
        comprehensive_judgment,
        suggestions,
        dimension_status: outcomes,
        queries_used,
        queries_limit: limit,
        partial,
        warnings,
    };

    // Write company/person asset nodes (including the enterprise name for domain brute-force)
    // and then the report asset itself.
    let mut nodes: Vec<CompanyAssetNode> = Vec::new();
    nodes.push(CompanyAssetNode {
        kind: CompanyNodeKind::Enterprise,
        key: entid.clone(),
        name: company_name.clone(),
        source_dimension: "due_diligence".to_string(),
        role: None,
        properties: json!({
            "entid": entid,
            "company_name": company_name,
            "credit_code": credit_code,
            "risk_rating": report.risk_rating,
            "query_date": report.query_date,
        }),
    });
    if let Some(hit) = selected_hit.as_ref() {
        nodes.extend(search_hits_to_asset_nodes(std::slice::from_ref(hit)));
    }
    nodes.extend(dimensions_to_asset_nodes(
        &entid,
        Some(&company_name),
        &dimension_data,
    ));
    let company_nodes_written = write_company_asset_nodes(store, &nodes, project_id, session_id);
    let saved = save_due_diligence_report(store, &report, project_id, session_id);
    let report_saved = saved.is_some();
    let asset_id = saved.map(|node| node.id);
    let assets_written = company_nodes_written + usize::from(report_saved);
    emit_progress(progress, total_steps, total_steps, "尽调完成");
    Ok(DueDiligenceOutcome::Completed {
        report,
        asset_id,
        assets_written,
        company_nodes_written,
    })
}

fn warning_unknown_dimension_error(
    warnings: &mut Vec<String>,
    dim: CompanyDimension,
    reason: &str,
) {
    warnings.push(format!("{} 查询失败：{reason}", dim.label()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::ce_sources::test_support::{local_policy, start_mock, MockReply, MockRequest};
    use crate::assets::{AssetFilter, AssetStoreConfig};

    const TEST_KEY: &str = "TEST_FN_DD_KEY_PLACEHOLDER";

    fn client_for(base: &str) -> CompanyClient {
        CompanyClient::new(format!("{base}/prod-qbb-api"), Some(TEST_KEY.to_string()))
    }

    fn dimension_reply(version: &str) -> MockReply {
        match version {
            "B1" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entName":"腾讯科技（深圳）有限公司","creditCode":"91440300708461136T","legalPerson":"马化腾","regCapital":"1000万元","establishDate":"1998-11-11","status":"存续","address":"深圳市南山区","industry":"软件和信息技术服务业"}]}"#,
            ),
            "B2" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":{"list":[{"shareholderName":"张三","shareholderType":"自然人股东","shareRatio":"60%","subscribedCapital":"600万元"},{"shareholderName":"某某投资有限公司","shareholderType":"企业法人","shareRatio":"40%","creditCode":"91310000INV"}]}}"#,
            ),
            "B3" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"name":"马化腾","position":"董事长"},{"name":"李四","position":"总经理"}]}"#,
            ),
            "B4" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"name":"腾讯云计算有限公司","investmentRatio":"100%","investmentAmount":"1000万元","status":"存续"}]}"#,
            ),
            "B5" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"changeDate":"2026-01-01","changeItem":"注册资本变更","beforeContent":"500万元","afterContent":"1000万元"}]}"#,
            ),
            "D1" => MockReply::json(
                r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#,
            ),
            "D2" => MockReply::json(
                r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#,
            ),
            "D11" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"penaltyNo":"罚字[2025]1号","reason":"广告违规","amount":"3万元"}]}"#,
            ),
            "C2" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"caseNo":"(2025)粤0305执1号","court":"南山区人民法院","money":"10万元"}]}"#,
            ),
            "C3" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
            "C4" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
            _ => MockReply::status(400, "unexpected version"),
        }
    }

    fn search_hit(id: &str, name: &str) -> MockReply {
        MockReply::json(format!(
            r#"{{"code":200,"msg":"ok","success":true,"data":[{{"entid":"{id}","name":"{name}","creditCode":"91440300708461136T","legalPerson":"马化腾","status":"存续"}}]}}"#
        ))
    }

    fn standard_mock_handler(req: &MockRequest) -> MockReply {
        assert_eq!(req.query_value("apikey"), Some(TEST_KEY));
        match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => search_hit("ENTID001", "腾讯科技（深圳）有限公司"),
            "/prod-qbb-api/skills/dataDimension" => {
                dimension_reply(req.query_value("version").unwrap_or(""))
            }
            other => MockReply::status(404, format!("unexpected path {other}")),
        }
    }

    #[tokio::test]
    async fn multiple_candidates_return_selection_list_without_querying_dimensions() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"E1","name":"示例科技有限公司"},{"entid":"E2","name":"示例网络科技有限公司"}]}"#,
            ),
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        let client = client_for(&mock.base);
        let policy = local_policy();
        let qctx = CeQueryContext::new(&policy, None);
        let store = AssetStore::new(AssetStoreConfig::default());
        let outcome = run_due_diligence(
            &client,
            &qctx,
            &store,
            "示例科技",
            None,
            DEFAULT_DUE_DILIGENCE_MAX_QUERIES,
            Some("p1"),
            Some("s1"),
            None,
            None,
        )
        .await
        .unwrap();
        match outcome {
            DueDiligenceOutcome::NeedsSelection {
                candidates,
                queries_used,
                queries_limit,
                ..
            } => {
                assert_eq!(candidates.len(), 2);
                assert_eq!(candidates[0].entid, "E1");
                assert_eq!(candidates[1].entid, "E2");
                assert_eq!(queries_used, 1);
                assert_eq!(queries_limit, DEFAULT_DUE_DILIGENCE_MAX_QUERIES);
            }
            other => panic!("expected needs_selection, got {other:?}"),
        }
        assert_eq!(mock.request_count(), 1, "no dimension may be queried before selection");
        assert_eq!(store.len(), 0, "no report/asset is written before selection");
    }

    #[tokio::test]
    async fn report_has_rating_basis_markdown_and_is_saved_as_asset() {
        let mock = start_mock(standard_mock_handler).await;
        let client = client_for(&mock.base);
        let policy = local_policy();
        let qctx = CeQueryContext::new(&policy, None);
        let store = AssetStore::new(AssetStoreConfig::default());
        let outcome = run_due_diligence(
            &client,
            &qctx,
            &store,
            "腾讯科技",
            None,
            DEFAULT_DUE_DILIGENCE_MAX_QUERIES,
            Some("p1"),
            Some("s1"),
            None,
            None,
        )
        .await
        .unwrap();
        let report = match outcome {
            DueDiligenceOutcome::Completed {
                report,
                assets_written,
                company_nodes_written,
                asset_id,
            } => {
                assert!(asset_id.is_some());
                assert!(assets_written > 0);
                assert!(company_nodes_written > 0);
                report
            }
            other => panic!("expected completed, got {other:?}"),
        };
        assert_eq!(report.company_name, "腾讯科技（深圳）有限公司");
        assert_eq!(report.credit_code.as_deref(), Some("91440300708461136T"));
        assert_eq!(report.entid, "ENTID001");
        assert!(report.query_date.len() == 10 && report.query_date.ends_with(|c: char| c.is_ascii_digit()));
        // 被执行人 1 条 (10) + 行政处罚 1 条 (5) => score 15, no high-severity dims => 需要关注.
        assert_eq!(report.risk_score, 15, "{}", report.rating_basis_summary);
        assert_eq!(report.risk_rating, "需要关注");
        assert_eq!(report.rating_basis.len(), 6);
        let basis_executed = report
            .rating_basis
            .iter()
            .find(|b| b.dimension == "executed")
            .unwrap();
        assert_eq!(basis_executed.record_count, Some(1));
        assert_eq!(basis_executed.contribution, 10);
        assert!(report.rating_basis_summary.contains("被执行人 1 条"));
        assert!(report.rating_basis_summary.contains("行政处罚 1 条"));
        assert!(report.rating_rules.contains("高风险"));
        assert_eq!(report.equity_structure.len(), 2);
        assert_eq!(report.key_personnel.len(), 2);
        assert_eq!(report.investments.len(), 1);
        assert_eq!(report.recent_changes.len(), 1);
        assert_eq!(report.recent_changes[0]["item"], "注册资本变更");
        assert_eq!(report.basic_info["legal_person"], "马化腾");
        assert_eq!(report.risk_info["administrative_penalty"]["record_count"], 1);
        assert_eq!(report.risk_info["abnormal_operation"]["status"], "no_records");
        assert!(!report.partial);
        assert_eq!(report.queries_used, 12);
        assert_eq!(report.queries_limit, 50);
        assert!(report.comprehensive_judgment.contains("需要关注"));
        assert!(report.comprehensive_judgment.contains("统一社会信用代码"));
        assert!(!report.suggestions.is_empty());
        assert_eq!(mock.request_count(), 12);

        let md = report.to_markdown();
        for section in [
            "查询日期",
            "企业全称",
            "统一社会信用代码",
            "风险评级",
            "基本信息",
            "股权结构",
            "主要人员",
            "对外投资",
            "近期变更",
            "风险信息",
            "综合判断",
            "建议",
            "风险评级与依据",
            "被执行人 1 条",
        ] {
            assert!(md.contains(section), "markdown missing {section}:\n{md}");
        }
        assert!(!md.contains(TEST_KEY));

        // Stored as a new asset kind with ownership, company name, query time, report + markdown.
        let (nodes, total) = store.list(&AssetFilter {
            kind: Some(AssetKind::DueDiligenceReport),
            project_id: Some("p1".to_string()),
            session_id: Some("s1".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        let node = &nodes[0];
        assert_eq!(node.value, report.report_id);
        assert_eq!(node.label.as_deref(), Some("腾讯科技（深圳）有限公司"));
        assert_eq!(node.sources[0].source, AssetSource::DueDiligence);
        assert_eq!(node.attributes["company_entid"], serde_json::json!("ENTID001"));
        assert_eq!(node.attributes["risk_rating"], serde_json::json!("需要关注"));
        assert!(node.attributes["report"]["rating_basis"].is_array());
        assert!(node.attributes["markdown"].as_str().unwrap().contains("## 风险评级与依据"));
        assert!(node.first_seen > 0 && node.last_seen >= node.first_seen);
        assert_eq!(report_from_asset_node(node).unwrap().report_id, report.report_id);
        // Enterprise/person nodes were written too (used by domain brute company source).
        let (companies, _) = store.list(&AssetFilter {
            kind: Some(AssetKind::Company),
            project_id: Some("p1".to_string()),
            session_id: Some("s1".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert!(companies.iter().any(|n| n.value == "ENTID001"));
        assert!(companies.iter().any(|n| n.label.as_deref() == Some("腾讯科技（深圳）有限公司")));
    }

    #[tokio::test]
    async fn high_risk_rating_when_high_severity_record_present() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => search_hit("E9", "高风险测试有限公司"),
            "/prod-qbb-api/skills/dataDimension" => match req.query_value("version").unwrap_or("") {
                "C3" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"caseNo":"失信1号","reason":"有履行能力而拒不履行"}]}"#,
                ),
                _ => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
            },
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        let client = client_for(&mock.base);
        let policy = local_policy();
        let qctx = CeQueryContext::new(&policy, None);
        let store = AssetStore::new(AssetStoreConfig::default());
        let report = match run_due_diligence(
            &client,
            &qctx,
            &store,
            "高风险测试",
            None,
            50,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap()
        {
            DueDiligenceOutcome::Completed { report, .. } => report,
            other => panic!("expected completed, got {other:?}"),
        };
        assert_eq!(report.risk_rating, "高风险");
        assert_eq!(report.risk_score, 30);
        assert!(report.rating_basis_summary.contains("失信被执行人 1 条"));
        assert!(report.rating_basis_summary.contains("存在高风险项记录"));
        assert!(report.suggestions.iter().any(|s| s.contains("高风险")));
    }

    #[tokio::test]
    async fn dimension_failure_is_isolated_and_budget_exhaustion_stops_remaining() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => search_hit("E1", "预算测试有限公司"),
            "/prod-qbb-api/skills/dataDimension" => match req.query_value("version").unwrap_or("") {
                "B1" => dimension_reply("B1"),
                "B2" => MockReply::status(500, "upstream error"),
                "B3" => dimension_reply("B3"),
                _ => dimension_reply("B4"),
            },
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        let client = client_for(&mock.base);
        let policy = local_policy();
        let qctx = CeQueryContext::new(&policy, None);
        let store = AssetStore::new(AssetStoreConfig::default());
        let report = match run_due_diligence(
            &client,
            &qctx,
            &store,
            "预算测试",
            None,
            4, // search + B1 + B2 + B3 => budget exhausted before B4
            Some("p2"),
            None,
            None,
            None,
        )
        .await
        .unwrap()
        {
            DueDiligenceOutcome::Completed { report, .. } => report,
            other => panic!("expected completed partial report, got {other:?}"),
        };
        assert_eq!(mock.request_count(), 4, "budget cap must stop further requests");
        assert_eq!(report.queries_used, 4);
        assert_eq!(report.queries_limit, 4);
        assert!(report.partial);
        let status_of = |id: &str| {
            report
                .dimension_status
                .iter()
                .find(|o| o.dimension == id)
                .unwrap()
                .clone()
        };
        assert_eq!(status_of("shareholders").status, "failed");
        assert!(status_of("shareholders").error.unwrap().contains("风鸟请求失败"));
        assert_eq!(status_of("executives").status, "ok");
        assert_eq!(status_of("investments").status, "not_queried");
        assert!(status_of("investments").error.unwrap().contains("查询次数已达上限"));
        assert_eq!(status_of("serious_illegal").status, "not_queried");
        // Risk dimensions were never queried: rating cannot be low.
        assert_eq!(report.risk_rating, "需要关注");
        assert!(report.rating_basis.iter().filter(|b| !b.queried).count() >= 6);
        assert!(!report.warnings.is_empty());
        let md = report.to_markdown();
        assert!(md.contains("未查询"));
        assert!(md.contains("部分维度未获取"));
    }

    #[tokio::test]
    async fn explicit_entid_skips_search_and_cancelled_run_writes_nothing() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/dataDimension" => dimension_reply(req.query_value("version").unwrap_or("")),
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        let client = client_for(&mock.base);
        let policy = local_policy();
        let qctx = CeQueryContext::new(&policy, None);
        let store = AssetStore::new(AssetStoreConfig::default());
        let report = match run_due_diligence(
            &client,
            &qctx,
            &store,
            "腾讯科技",
            Some("ENTID001"),
            50,
            Some("p1"),
            Some("s1"),
            None,
            None,
        )
        .await
        .unwrap()
        {
            DueDiligenceOutcome::Completed { report, .. } => report,
            other => panic!("expected completed, got {other:?}"),
        };
        assert_eq!(report.entid, "ENTID001");
        assert_eq!(report.company_name, "腾讯科技（深圳）有限公司");
        assert_eq!(mock.request_count(), 11, "explicit entid skips searchHint");
        assert!(mock.requests().iter().all(|r| r.path.ends_with("/dataDimension")));

        let cancelled = AtomicBool::new(true);
        let store2 = AssetStore::new(AssetStoreConfig::default());
        let err = run_due_diligence(
            &client,
            &qctx,
            &store2,
            "腾讯科技",
            Some("ENTID001"),
            50,
            Some("p1"),
            Some("s1"),
            None,
            Some(&cancelled),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DueDiligenceError::Cancelled));
        assert_eq!(mock.request_count(), 11, "cancelled run must not issue requests");
        assert_eq!(store2.len(), 0);
    }

    #[tokio::test]
    async fn not_found_and_not_configured_errors_are_explicit() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(r#"{"code":200,"msg":"ok","success":true,"data":[]}"#),
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        let client = client_for(&mock.base);
        let policy = local_policy();
        let qctx = CeQueryContext::new(&policy, None);
        let store = AssetStore::new(AssetStoreConfig::default());
        let err = run_due_diligence(
            &client,
            &qctx,
            &store,
            "不存在的企业",
            None,
            50,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DueDiligenceError::NotFound { .. }));
        assert!(err.to_string().contains("未找到匹配企业"));

        let unconfigured = CompanyClient::new(format!("{}/prod-qbb-api", mock.base), None);
        let err = run_due_diligence(
            &unconfigured,
            &qctx,
            &store,
            "腾讯科技",
            None,
            50,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DueDiligenceError::Company(CompanyError::NotConfigured)));
        assert!(err.to_string().contains("FN_API_KEY"));
        let _dir = TempDir::new("dd-unit");
    }
}
