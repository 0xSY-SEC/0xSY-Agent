//! Persistent auto-dictionary for asset collection (spec §4.2).
//!
//! Two layers are stored as JSONL under `<OXSY_HOME>/assets/dictionary/`:
//! * `global.jsonl` — global dictionary (capped at 50,000 words; least frequent words evicted);
//! * `<project_id>.jsonl` — per-project dictionary.
//!
//! Extraction turns subdomain prefixes (relative to a project root domain) into words by
//! splitting on `-`, `_` and `.`, filtering out root domains, pure numbers, 32/40-char hex
//! hashes, overlong words and single characters. Extraction records are kept in
//! `extractions.jsonl` and returned by the dictionary API / logging hooks.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use super::now_unix_ms;

/// Global dictionary retention cap (least frequent words are evicted beyond this limit).
pub const GLOBAL_DICTIONARY_LIMIT: usize = 50_000;
/// Maximum dictionary words retained on a single entry's provenance list.
const MAX_ENTRY_SOURCES: usize = 64;
/// Maximum per-extraction word detail records retained.
const MAX_EXTRACTION_WORD_RECORDS: usize = 5_000;
/// Extraction history file inside the dictionary directory.
pub const EXTRACTIONS_FILE: &str = "extractions.jsonl";

/// One provenance record for a dictionary word (project, source channel, source domain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictionarySource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub channel: String,
    #[serde(default)]
    pub domain: String,
}

/// One dictionary word record stored in `global.jsonl` / `<project_id>.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictionaryEntry {
    pub word: String,
    pub count: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    #[serde(default)]
    pub sources: Vec<DictionarySource>,
}

/// Output of [`extract_dictionary_words`]: a word and the domains it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedWord {
    pub word: String,
    pub domains: Vec<String>,
}

/// Word detail inside an extraction record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionWordRecord {
    pub word: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub is_new: bool,
}

/// One persisted dictionary extraction event (returned by `/api/assets/dictionary/extractions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictionaryExtractionRecord {
    pub id: u64,
    pub time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub channel: String,
    pub root_domain: String,
    pub domains_processed: usize,
    pub new_words: usize,
    pub existing_words: usize,
    #[serde(default)]
    pub auto_added: bool,
    #[serde(default)]
    pub words: Vec<ExtractionWordRecord>,
}

/// Options for one extraction + optional dictionary update.
#[derive(Debug, Clone, Copy)]
pub struct ExtractionOptions<'a> {
    pub project_id: Option<&'a str>,
    pub root_domain: &'a str,
    pub domains: &'a [String],
    pub channel: &'a str,
    /// When false the extraction is recorded (and words reported) without modifying dictionaries.
    pub auto_add: bool,
}

/// Output item from a dictionary query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictionaryListItem {
    pub word: String,
    pub count: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    /// `global` or `project`.
    pub scope: String,
    pub sources: Vec<DictionarySource>,
}

/// Validate a project id used as a dictionary file stem (`<project_id>.jsonl`).
pub fn validate_dictionary_project_id(project_id: &str) -> Result<(), String> {
    let id = project_id.trim();
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains("..")
        || id == "extractions"
        || id.starts_with("global")
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("invalid project_id `{project_id}`"));
    }
    Ok(())
}

/// Root directory for dictionary files (`<OXSY_HOME>/assets/dictionary`).
pub fn dictionary_dir() -> PathBuf {
    match crate::config::oxsy_home_dir() {
        Some(home) => home.join("assets").join("dictionary"),
        None => std::env::temp_dir().join("oxsy-assets").join("dictionary"),
    }
}

pub fn global_dictionary_path() -> PathBuf {
    dictionary_dir().join("global.jsonl")
}

pub fn project_dictionary_path(project_id: &str) -> PathBuf {
    dictionary_dir().join(format!("{}.jsonl", project_id.trim()))
}

/// Normalize a dictionary word for lookup/storage (lowercase, trimmed).
pub fn normalize_lookup_word(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Validate one manually supplied word; returns the normalized word.
pub fn normalize_manual_word(raw: &str) -> Result<String, String> {
    let word = normalize_lookup_word(raw);
    if word.is_empty() {
        return Err("word must not be empty".to_string());
    }
    if word.chars().count() > 64 {
        return Err(format!("word `{raw}` is too long (max 64 characters)"));
    }
    if word.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("word `{raw}` must not contain whitespace/control characters"));
    }
    if word.len() > 200 {
        return Err(format!("word `{raw}` is too long"));
    }
    Ok(word)
}

fn normalize_root_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Whether an extracted token is acceptable per spec §4.2.
fn extractable_word(raw: &str) -> Option<String> {
    let word = raw.trim().to_ascii_lowercase();
    if word.is_empty() {
        return None;
    }
    let chars_count = word.chars().count();
    if chars_count <= 1 || chars_count > 20 {
        return None;
    }
    if word.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if (word.len() == 32 || word.len() == 40)
        && word.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    Some(word)
}

/// Extract dictionary words from `domains` relative to `root_domain`.
///
/// Each matching subdomain is reduced to the prefix before `.<root_domain>`, then split on
/// `-`, `_` and `.`; tokens are lowercased and filtered per spec §4.2. The result is
/// deterministic (sorted by word) and maps each word to the sorted source domains.
pub fn extract_dictionary_words(domains: &[String], root_domain: &str) -> Vec<ExtractedWord> {
    let root = normalize_root_domain(root_domain);
    if root.is_empty() {
        return Vec::new();
    }
    let suffix = format!(".{root}");
    let mut words: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for raw in domains {
        let host = raw
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host == root {
            continue;
        }
        let Some(prefix) = host.strip_suffix(&suffix) else {
            continue;
        };
        if prefix.is_empty() {
            continue;
        }
        for token in prefix.split(['-', '_', '.']) {
            if let Some(word) = extractable_word(token) {
                words.entry(word).or_default().insert(host.clone());
            }
        }
    }
    words
        .into_iter()
        .map(|(word, domains)| ExtractedWord {
            word,
            domains: domains.into_iter().collect(),
        })
        .collect()
}

/// In-memory view of the persisted dictionary directory.
#[derive(Debug)]
pub struct DictionaryStore {
    dir: PathBuf,
    global: BTreeMap<String, DictionaryEntry>,
    projects: HashMap<String, BTreeMap<String, DictionaryEntry>>,
    extractions: Vec<DictionaryExtractionRecord>,
}

impl DictionaryStore {
    /// Open the default dictionary directory (`dictionary_dir()`).
    pub fn open_default() -> Self {
        Self::open(dictionary_dir())
    }

    /// Open a specific dictionary directory, loading existing JSONL files.
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let global = load_dictionary_map(&dir.join("global.jsonl"));
        let mut projects: HashMap<String, BTreeMap<String, DictionaryEntry>> = HashMap::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if stem == "global" || stem == "extractions" {
                    continue;
                }
                let map = load_dictionary_map(&path);
                projects.insert(stem.to_string(), map);
            }
        }
        let extractions = load_extractions(&dir.join(EXTRACTIONS_FILE));
        Self { dir, global, projects, extractions }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn global_map(&self) -> &BTreeMap<String, DictionaryEntry> {
        &self.global
    }

    pub fn project_map(&self, project_id: &str) -> Option<&BTreeMap<String, DictionaryEntry>> {
        self.projects.get(project_id)
    }

    pub fn extractions(&self) -> &[DictionaryExtractionRecord] {
        &self.extractions
    }

    fn save_global(&self) -> Result<(), String> {
        save_dictionary_map(&self.dir.join("global.jsonl"), &self.global)
    }

    fn save_project(&self, project_id: &str) -> Result<(), String> {
        if let Some(map) = self.projects.get(project_id) {
            save_dictionary_map(&self.dir.join(format!("{project_id}.jsonl")), map)?;
        }
        Ok(())
    }

    fn append_extraction(&mut self, record: &DictionaryExtractionRecord) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| format!("cannot create dictionary directory: {e}"))?;
        let path = self.dir.join(EXTRACTIONS_FILE);
        let line = serde_json::to_string(record)
            .map_err(|e| format!("cannot serialize extraction record: {e}"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        writeln!(file, "{line}")
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        self.extractions.push(record.clone());
        Ok(())
    }

    fn merge_source(entry: &mut DictionaryEntry, source: DictionarySource) {
        if let Some(existing) = entry.sources.iter_mut().find(|s| {
            s.project_id == source.project_id
                && s.channel == source.channel
                && s.domain == source.domain
        }) {
            let _ = existing;
            return;
        }
        if entry.sources.len() >= MAX_ENTRY_SOURCES {
            entry.sources.remove(0);
        }
        entry.sources.push(source);
    }

    /// Write manually supplied words into the global dictionary (`project_id = None`) or the
    /// project dictionary. Returns `(added, updated, entries_for_words)`.
    pub fn add_manual_words(
        &mut self,
        project_id: Option<&str>,
        raw_words: &[String],
    ) -> Result<(usize, usize, Vec<DictionaryEntry>), String> {
        let mut words: Vec<String> = Vec::new();
        for raw in raw_words {
            let word = normalize_manual_word(raw)?;
            if !words.contains(&word) {
                words.push(word);
            }
        }
        if words.is_empty() {
            return Err("`words` must contain at least one non-empty word".to_string());
        }
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        if let Some(pid) = pid {
            validate_dictionary_project_id(pid)?;
        }
        let now = now_unix_ms();
        let scope_project = pid.map(str::to_string);
        let map = match pid {
            Some(pid) => self.projects.entry(pid.to_string()).or_default(),
            None => &mut self.global,
        };
        let mut added = 0usize;
        let mut updated = 0usize;
        let mut out = Vec::new();
        for word in words {
            if let Some(entry) = map.get_mut(&word) {
                entry.count = entry.count.saturating_add(1);
                entry.last_seen = now;
                Self::merge_source(
                    entry,
                    DictionarySource {
                        project_id: scope_project.clone(),
                        channel: "manual".to_string(),
                        domain: "manual".to_string(),
                    },
                );
                updated += 1;
                out.push(entry.clone());
            } else {
                let entry = DictionaryEntry {
                    word: word.clone(),
                    count: 1,
                    first_seen: now,
                    last_seen: now,
                    sources: vec![DictionarySource {
                        project_id: scope_project.clone(),
                        channel: "manual".to_string(),
                        domain: "manual".to_string(),
                    }],
                };
                map.insert(word, entry.clone());
                added += 1;
                out.push(entry);
            }
        }
        if pid.is_none() {
            enforce_global_limit(&mut self.global);
            self.save_global()?;
        } else if let Some(pid) = pid {
            self.save_project(pid)?;
        }
        Ok((added, updated, out))
    }

    /// Extract words from `domains`, record the extraction, and (when `auto_add` is true) update
    /// the project (or global) dictionary. Returns the extraction record.
    pub fn extract_and_record(
        &mut self,
        options: ExtractionOptions<'_>,
    ) -> Result<DictionaryExtractionRecord, String> {
        let pid = options
            .project_id
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        if let Some(pid) = pid.as_deref() {
            validate_dictionary_project_id(pid)?;
        }
        let now = now_unix_ms();
        let extracted = extract_dictionary_words(options.domains, options.root_domain);
        let id = self
            .extractions
            .iter()
            .map(|r| r.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let mut new_words = 0usize;
        let mut existing_words = 0usize;
        let mut word_records: Vec<ExtractionWordRecord> = Vec::new();

        // Determine new/existing against the destination dictionary before mutating.
        {
            let map = match pid.as_deref() {
                Some(pid) => self.projects.get(pid),
                None => Some(&self.global),
            };
            for item in extracted.iter().take(MAX_EXTRACTION_WORD_RECORDS) {
                let exists = map.is_some_and(|m| m.contains_key(&item.word));
                if exists {
                    existing_words += 1;
                } else {
                    new_words += 1;
                }
                word_records.push(ExtractionWordRecord {
                    word: item.word.clone(),
                    domains: item.domains.clone(),
                    is_new: !exists,
                });
            }
        }
        if extracted.len() > MAX_EXTRACTION_WORD_RECORDS {
            // Counts reflect all extracted words even when per-word details are capped.
            let details_remaining = extracted[MAX_EXTRACTION_WORD_RECORDS..].iter();
            let map = match pid.as_deref() {
                Some(pid) => self.projects.get(pid),
                None => Some(&self.global),
            };
            for item in details_remaining {
                if map.is_some_and(|m| m.contains_key(&item.word)) {
                    existing_words += 1;
                } else {
                    new_words += 1;
                }
            }
        }

        if options.auto_add && !extracted.is_empty() {
            let scope_project = pid.clone();
            let map = match pid.as_deref() {
                Some(pid) => self.projects.entry(pid.to_string()).or_default(),
                None => &mut self.global,
            };
            for item in &extracted {
                let occurrences = item.domains.len().max(1) as u64;
                let entry = map.entry(item.word.clone()).or_insert_with(|| DictionaryEntry {
                    word: item.word.clone(),
                    count: 0,
                    first_seen: now,
                    last_seen: now,
                    sources: Vec::new(),
                });
                entry.count = entry.count.saturating_add(occurrences);
                entry.first_seen = entry.first_seen.min(now);
                entry.last_seen = entry.last_seen.max(now);
                for domain in &item.domains {
                    Self::merge_source(
                        entry,
                        DictionarySource {
                            project_id: scope_project.clone(),
                            channel: options.channel.to_string(),
                            domain: domain.clone(),
                        },
                    );
                }
            }
            if pid.is_none() {
                enforce_global_limit(&mut self.global);
                self.save_global()?;
            } else if let Some(pid) = pid.as_deref() {
                self.save_project(pid)?;
            }
        }

        let record = DictionaryExtractionRecord {
            id,
            time: now,
            project_id: pid,
            channel: options.channel.to_string(),
            root_domain: normalize_root_domain(options.root_domain),
            domains_processed: options.domains.len(),
            new_words,
            existing_words,
            auto_added: options.auto_add,
            words: word_records,
        };
        self.append_extraction(&record)?;
        {
            let mut log_ctx = crate::logs::LogContext::new();
            if let Some(pid) = record.project_id.as_deref() {
                log_ctx = log_ctx.with_project(pid);
            }
            let words = record
                .words
                .iter()
                .take(500)
                .map(|word| {
                    crate::logs::DictionaryWord::new(
                        word.word.clone(),
                        word.domains.iter().cloned(),
                    )
                })
                .collect();
            crate::logs::log_asset_dictionary_extract(
                &log_ctx,
                &crate::logs::DictionaryExtraction {
                    domain_count: record.domains_processed,
                    added: record.new_words,
                    existing: record.existing_words,
                    words,
                },
            );
        }
        Ok(record)
    }

    /// Query dictionary entries according to `scope` (`global` / `project` / `all`).
    pub fn query(
        &self,
        project_id: Option<&str>,
        scope: &str,
        q: Option<&str>,
    ) -> Result<Vec<DictionaryListItem>, String> {
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let needle = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let mut items: Vec<DictionaryListItem> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let push_map = |map: &BTreeMap<String, DictionaryEntry>, scope_name: &str, items: &mut Vec<DictionaryListItem>, seen: &mut BTreeSet<String>| {
            for entry in map.values() {
                if seen.contains(&entry.word) {
                    continue;
                }
                if needle
                    .as_deref()
                    .is_some_and(|needle| !entry.word.to_ascii_lowercase().contains(needle))
                {
                    continue;
                }
                seen.insert(entry.word.clone());
                items.push(DictionaryListItem {
                    word: entry.word.clone(),
                    count: entry.count,
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                    scope: scope_name.to_string(),
                    sources: entry.sources.clone(),
                });
            }
        };
        match scope {
            "global" => push_map(&self.global, "global", &mut items, &mut seen),
            "project" => {
                let pid = pid.ok_or_else(|| "`project_id` is required when scope=project".to_string())?;
                let empty = BTreeMap::new();
                let map = self.projects.get(pid).unwrap_or(&empty);
                push_map(map, "project", &mut items, &mut seen);
            }
            "all" => {
                if let Some(pid) = pid {
                    let empty = BTreeMap::new();
                    let map = self.projects.get(pid).unwrap_or(&empty);
                    push_map(map, "project", &mut items, &mut seen);
                }
                push_map(&self.global, "global", &mut items, &mut seen);
            }
            other => {
                return Err(format!(
                    "invalid `scope` `{other}` (expected global, project or all)"
                ));
            }
        }
        items.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.word.cmp(&b.word))
        });
        Ok(items)
    }

    /// Delete words (or clear the dictionary when `words` is None).
    ///
    /// * `all=true` targets the global dictionary and every project dictionary (full clear);
    /// * `project_id=Some(pid)` targets only that project dictionary (and, with `all=true`, both —
    ///   although the HTTP API rejects that combination);
    /// * use [`DictionaryStore::delete_global`] to clear only the global dictionary without
    ///   touching any project dictionary.
    /// Returns the number of removed entries.
    pub fn delete(
        &mut self,
        project_id: Option<&str>,
        all: bool,
        words: Option<&[String]>,
    ) -> Result<usize, String> {
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        if pid.is_none() && !all {
            return Err("refusing to delete dictionary words: specify `project_id` or `all=true`".to_string());
        }
        if let Some(pid) = pid {
            validate_dictionary_project_id(pid)?;
        }
        let normalized = normalize_delete_words(words)?;
        let mut deleted = 0usize;
        let delete_from = |map: &mut BTreeMap<String, DictionaryEntry>,
                           words: &Option<Vec<String>>|
         -> usize {
            match words {
                Some(list) => {
                    let mut removed = 0;
                    for word in list {
                        if map.remove(word).is_some() {
                            removed += 1;
                        }
                    }
                    removed
                }
                None => {
                    let removed = map.len();
                    map.clear();
                    removed
                }
            }
        };
        if all {
            deleted += delete_from(&mut self.global, &normalized);
            for map in self.projects.values_mut() {
                deleted += delete_from(map, &normalized);
            }
            self.save_global()?;
            for pid in self.projects.keys().cloned().collect::<Vec<_>>() {
                self.save_project(&pid)?;
            }
        } else if let Some(pid) = pid {
            let map = self.projects.entry(pid.to_string()).or_default();
            deleted += delete_from(map, &normalized);
            self.save_project(pid)?;
        }
        Ok(deleted)
    }
}

fn normalize_delete_words(words: Option<&[String]>) -> Result<Option<Vec<String>>, String> {
    let normalized: Option<Vec<String>> = words.map(|list| {
        list.iter()
            .map(|w| normalize_lookup_word(w))
            .filter(|w| !w.is_empty())
            .collect()
    });
    if let Some(list) = normalized.as_ref()
        && list.is_empty()
    {
        return Err("`word`/`words` must not be empty".to_string());
    }
    Ok(normalized)
}

impl DictionaryStore {
    /// Clear (or delete specific words from) only the global dictionary; project dictionaries
    /// are left untouched.
    pub fn delete_global(&mut self, words: Option<&[String]>) -> Result<usize, String> {
        let normalized = normalize_delete_words(words)?;
        let deleted = match &normalized {
            Some(list) => {
                let mut removed = 0;
                for word in list {
                    if self.global.remove(word).is_some() {
                        removed += 1;
                    }
                }
                removed
            }
            None => {
                let removed = self.global.len();
                self.global.clear();
                removed
            }
        };
        self.save_global()?;
        Ok(deleted)
    }

    /// Words for candidate generation: project dictionary first, then global dictionary,
    /// each ordered by count descending (deduplicated preserving project priority).
    pub fn candidate_words(&self, project_id: Option<&str>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let push_map = |map: &BTreeMap<String, DictionaryEntry>, out: &mut Vec<String>| {
            let mut entries: Vec<&DictionaryEntry> = map.values().collect();
            entries.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| b.last_seen.cmp(&a.last_seen))
                    .then_with(|| a.word.cmp(&b.word))
            });
            for entry in entries {
                if !out.contains(&entry.word) {
                    out.push(entry.word.clone());
                }
            }
        };
        if let Some(pid) = project_id.map(str::trim).filter(|p| !p.is_empty())
            && let Some(map) = self.projects.get(pid)
        {
            push_map(map, &mut out);
        }
        push_map(&self.global, &mut out);
        out
    }

    /// List extraction records filtered by project (newest first).
    pub fn list_extractions(
        &self,
        project_id: Option<&str>,
    ) -> Vec<DictionaryExtractionRecord> {
        let pid = project_id.map(str::trim).filter(|p| !p.is_empty());
        let mut out: Vec<DictionaryExtractionRecord> = self
            .extractions
            .iter()
            .filter(|r| match pid {
                Some(pid) => r.project_id.as_deref() == Some(pid),
                None => true,
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| b.id.cmp(&a.id)));
        out
    }
}

fn load_dictionary_map(path: &Path) -> BTreeMap<String, DictionaryEntry> {
    let mut map = BTreeMap::new();
    let Ok(file) = std::fs::File::open(path) else {
        return map;
    };
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut entry) = serde_json::from_str::<DictionaryEntry>(trimmed) else {
            continue;
        };
        entry.word = normalize_lookup_word(&entry.word);
        if entry.word.is_empty() {
            continue;
        }
        if let Some(existing) = map.get_mut(&entry.word) {
            existing.count = existing.count.saturating_add(entry.count);
            existing.first_seen = existing.first_seen.min(entry.first_seen);
            existing.last_seen = existing.last_seen.max(entry.last_seen);
            for source in entry.sources {
                if !existing.sources.iter().any(|s| {
                    s.project_id == source.project_id
                        && s.channel == source.channel
                        && s.domain == source.domain
                }) {
                    existing.sources.push(source);
                }
            }
        } else {
            map.insert(entry.word.clone(), entry);
        }
    }
    map
}

fn save_dictionary_map(path: &Path, map: &BTreeMap<String, DictionaryEntry>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create dictionary directory: {e}"))?;
    }
    let mut content = String::new();
    for entry in map.values() {
        let line = serde_json::to_string(entry)
            .map_err(|e| format!("cannot serialize dictionary entry: {e}"))?;
        content.push_str(&line);
        content.push('\n');
    }
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp, content.as_bytes())
        .map_err(|e| format!("cannot write dictionary temp file: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace dictionary file {}: {e}", path.display())
    })
}

fn load_extractions(path: &Path) -> Vec<DictionaryExtractionRecord> {
    let mut out = Vec::new();
    let Ok(file) = std::fs::File::open(path) else {
        return out;
    };
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(record) = serde_json::from_str::<DictionaryExtractionRecord>(trimmed) {
            out.push(record);
        }
    }
    out
}

fn enforce_global_limit(map: &mut BTreeMap<String, DictionaryEntry>) {
    if map.len() <= GLOBAL_DICTIONARY_LIMIT {
        return;
    }
    let overflow = map.len() - GLOBAL_DICTIONARY_LIMIT;
    let mut ranked: Vec<(String, u64, u64)> = map
        .iter()
        .map(|(word, entry)| (word.clone(), entry.count, entry.last_seen))
        .collect();
    ranked.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    for (word, _, _) in ranked.into_iter().take(overflow) {
        map.remove(&word);
    }
}

/// Convenience helper: extract + record using the default dictionary directory.
pub fn record_extraction(
    project_id: Option<&str>,
    root_domain: &str,
    domains: &[String],
    channel: &str,
    auto_add: bool,
) -> Result<DictionaryExtractionRecord, String> {
    let mut store = DictionaryStore::open_default();
    store.extract_and_record(ExtractionOptions {
        project_id,
        root_domain,
        domains,
        channel,
        auto_add,
    })
}

/// Candidate dictionary words for brute-force / HOST collision generation (project first, then
/// global). Never fails: missing/unreadable dictionary yields an empty list.
pub fn candidate_dictionary_words(project_id: Option<&str>) -> Vec<String> {
    let store = DictionaryStore::open_default();
    store.candidate_words(project_id)
}

/// Resolve the `auto_add_dictionary` setting from the current settings/env for `cwd`.
pub fn auto_add_dictionary_enabled(cwd: &Path) -> bool {
    crate::config::Config::load(cwd)
        .map(|cfg| cfg.auto_add_dictionary)
        .unwrap_or(true)
}

/// Parse a `words` JSON value (string or array of strings) used by manual dictionary add.
pub fn parse_words_value(value: &Value) -> Result<Vec<String>, String> {
    match value {
        Value::String(raw) => Ok(raw
            .split([',', ' ', '\n', '\t', ';', '；'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()),
        Value::Array(items) => {
            if items.len() > 2_000 {
                return Err("`words` accepts at most 2000 entries".to_string());
            }
            let mut out = Vec::new();
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err("`words` must be an array of strings".to_string());
                };
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Ok(out)
        }
        _ => Err("`words` must be an array of strings or a string".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_rules_filter_and_split_prefixes() {
        let domains: Vec<String> = vec![
            "dev-shop.example.com".into(),
            "API_Admin.example.com".into(),
            "a.example.com".into(),
            "12345.example.com".into(),
            "deadbeefdeadbeefdeadbeefdeadbeef.example.com".into(), // 32 hex
            "0123456789abcdef0123456789abcdef01234567.example.com".into(), // 40 hex
            "abcdefghijklmnopqrstu.example.com".into(), // 21 chars
            "example.com".into(),
            "other.test".into(),
        ];
        let words = extract_dictionary_words(&domains, "example.com");
        let map: BTreeMap<String, Vec<String>> = words
            .into_iter()
            .map(|w| (w.word, w.domains))
            .collect();
        assert!(map.contains_key("dev"));
        assert!(map.contains_key("shop"));
        assert!(map.contains_key("api"));
        assert!(map.contains_key("admin"));
        assert_eq!(map["dev"], vec!["dev-shop.example.com".to_string()]);
        assert_eq!(map["api"], vec!["api_admin.example.com".to_string()]);
        // Single char, numeric, hashes, >20 chars, root itself and unrelated domains filtered.
        for filtered in [
            "a", "12345", "deadbeefdeadbeefdeadbeefdeadbeef",
            "0123456789abcdef0123456789abcdef01234567",
            "abcdefghijklmnopqrstu", "example", "com", "other", "test",
        ] {
            assert!(!map.contains_key(filtered), "unexpected word {filtered}: {map:?}");
        }
    }

    #[test]
    fn extraction_dedup_records_new_and_existing_and_respects_auto_add() {
        let dir = std::env::temp_dir().join(format!("oxsy-dict-test-{}", uuid::Uuid::new_v4()));
        let mut store = DictionaryStore::open(&dir);
        let domains = vec!["api.example.com".into(), "api-v2.example.com".into()];
        let rec1 = store
            .extract_and_record(ExtractionOptions {
                project_id: Some("proj-a"),
                root_domain: "example.com",
                domains: &domains,
                channel: "dns",
                auto_add: true,
            })
            .unwrap();
        assert_eq!(rec1.new_words, 2, "{rec1:?}"); // api, v2
        assert_eq!(rec1.existing_words, 0);
        let map = store.project_map("proj-a").unwrap();
        assert_eq!(map["api"].count, 2);
        assert_eq!(map["v2"].count, 1);
        assert!(map["api"].sources.iter().any(|s| s.channel == "dns" && s.domain == "api.example.com"));
        // Repeat extraction: existing words, counts increase, new_words stays 0.
        let rec2 = store
            .extract_and_record(ExtractionOptions {
                project_id: Some("proj-a"),
                root_domain: "example.com",
                domains: &domains,
                channel: "ct",
                auto_add: true,
            })
            .unwrap();
        assert_eq!(rec2.new_words, 0);
        assert_eq!(rec2.existing_words, 2);
        assert_eq!(store.project_map("proj-a").unwrap()["api"].count, 4);
        // auto_add disabled: extraction recorded but dictionary unchanged.
        let rec3 = store
            .extract_and_record(ExtractionOptions {
                project_id: Some("proj-a"),
                root_domain: "example.com",
                domains: &vec!["newthing.example.com".into()],
                channel: "dns",
                auto_add: false,
            })
            .unwrap();
        assert_eq!(rec3.new_words, 1);
        assert!(!store.project_map("proj-a").unwrap().contains_key("newthing"));
        assert_eq!(store.list_extractions(Some("proj-a")).len(), 3);
        // Reopen from disk retains entries and extraction history.
        let reopened = DictionaryStore::open(&dir);
        assert_eq!(reopened.project_map("proj-a").unwrap()["api"].count, 4);
        assert!(reopened.list_extractions(Some("proj-a")).iter().any(|r| r.id == rec3.id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_cap_evicts_least_frequent_words() {
        let dir = std::env::temp_dir().join(format!("oxsy-dict-cap-{}", uuid::Uuid::new_v4()));
        let mut store = DictionaryStore::open(&dir);
        // Build an in-memory global map at the cap with deterministic counts, then add overflow.
        for i in 0..GLOBAL_DICTIONARY_LIMIT {
            let word = format!("w{i}");
            store.global.insert(
                word.clone(),
                DictionaryEntry {
                    word,
                    count: (i % 100) as u64 + 1,
                    first_seen: 1,
                    last_seen: 1 + i as u64,
                    sources: Vec::new(),
                },
            );
        }
        // The least frequent entry (count 1, oldest) is w0 (i=0).
        enforce_global_limit(&mut store.global);
        assert_eq!(store.global.len(), GLOBAL_DICTIONARY_LIMIT);
        // Add one more word and enforce again: cap retained and minimum count evicted.
        store.global.insert(
            "wnew".into(),
            DictionaryEntry {
                word: "wnew".into(),
                count: 500,
                first_seen: 10,
                last_seen: 10,
                sources: Vec::new(),
            },
        );
        enforce_global_limit(&mut store.global);
        assert_eq!(store.global.len(), GLOBAL_DICTIONARY_LIMIT);
        assert!(store.global.contains_key("wnew"));
        assert!(!store.global.contains_key("w0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_words_prefer_project_dictionary_then_global() {
        let dir = std::env::temp_dir().join(format!("oxsy-dict-prio-{}", uuid::Uuid::new_v4()));
        let mut store = DictionaryStore::open(&dir);
        store.add_manual_words(None, &["globalword".to_string()]).unwrap();
        store
            .add_manual_words(Some("proj-a"), &["projectword".to_string()])
            .unwrap();
        let words = store.candidate_words(Some("proj-a"));
        let p = words.iter().position(|w| w == "projectword").unwrap();
        let g = words.iter().position(|w| w == "globalword").unwrap();
        assert!(p < g, "{words:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
