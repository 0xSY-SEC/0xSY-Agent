//! Project container model, validation and persistent store.
//!
//! A project is the first-class container for sessions (and later vulnerabilities, traffic,
//! site maps and tasks). Metadata is stored as a single JSON file:
//!
//! ```text
//! <session_dir>/projects.json
//! ```
//!
//! Placing the file inside the session directory means the default location is
//! `~/.0xsy/sessions/projects.json` (honoring `OXSY_HOME` via
//! [`crate::session::default_session_dir`]; `session_dir` in settings / `OXSY_SESSION_DIR`
//! still override it), and test environments with a temporary `session_dir` are isolated
//! automatically. The file layout is:
//!
//! ```json
//! { "version": 1, "projects": [ { "id": "...", "name": "...", "is_default": true, ... } ] }
//! ```
//!
//! Writes are atomic (unique temp file + rename) and guarded by an in-process write mutex.
//! The store also exposes [`migrate_legacy_sessions`], the idempotent startup migration that
//! assigns pre-project sessions to the default project.

use crate::scope::ScopePolicy;
use crate::session;
use crate::session_meta;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the projects metadata file inside the session directory.
pub const PROJECTS_FILE_NAME: &str = "projects.json";
/// Current on-disk schema version.
pub const PROJECTS_FILE_VERSION: u32 = 1;
/// Name of the built-in default project created on first initialization.
pub const DEFAULT_PROJECT_NAME: &str = "默认项目";
/// Maximum project name length (characters, after trimming).
pub const MAX_PROJECT_NAME_CHARS: usize = 80;
/// Maximum project description length (characters).
pub const MAX_PROJECT_DESCRIPTION_CHARS: usize = 500;
/// Maximum project color token length (characters).
pub const MAX_PROJECT_COLOR_CHARS: usize = 32;
/// Environment variable listing additional allowed project `cwd` roots (colon- or
/// semicolon-separated). The current server working directory is always allowed.
pub const ALLOWED_CWD_ROOTS_ENV: &str = "OXSY_ALLOWED_CWD_ROOTS";

/// Top-level directories that may never be used as a project working directory themselves
/// (system / sensitive locations). Subdirectories are only reachable when one of the allowed
/// roots explicitly contains them.
const FORBIDDEN_CWD_TOP_LEVEL: &[&str] = &[
    "etc", "usr", "bin", "sbin", "lib", "lib32", "lib64", "boot", "proc", "sys", "dev",
    "run", "var", "root", "home", "opt", "srv", "mnt", "media", "tmp", "lost+found",
];

/// One project record (persisted in `projects.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Project {
    /// UUID v4 identifier.
    pub id: String,
    /// Display name (1..=80 characters, trimmed).
    pub name: String,
    /// Optional free-form description (<= 500 characters).
    pub description: String,
    /// Optional UI color token (e.g. `"blue"` or `"#3b82f6"`).
    pub color: Option<String>,
    /// Default working directory for sessions created in this project.
    pub cwd: String,
    /// Whether this is the built-in default project (legacy migration target).
    pub is_default: bool,
    /// Creation timestamp (unix milliseconds).
    pub created_at_ms: u64,
    /// Last update timestamp (unix milliseconds).
    pub updated_at_ms: u64,
    /// Optional project scope hard gate (domains / CIDRs / ports). Missing in older
    /// `projects.json` files → `None` (no scope restriction).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ScopePolicy>,
}

impl Default for Project {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            description: String::new(),
            color: None,
            cwd: String::new(),
            is_default: false,
            created_at_ms: 0,
            updated_at_ms: 0,
            scope: None,
        }
    }
}

/// On-disk wrapper for `projects.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    projects: Vec<Project>,
}

impl Default for ProjectFile {
    fn default() -> Self {
        Self { version: PROJECTS_FILE_VERSION, projects: Vec::new() }
    }
}

/// Errors returned by [`ProjectStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectError {
    /// Input failed validation (HTTP 400).
    Validation(String),
    /// Project id not found (HTTP 404).
    NotFound(String),
    /// Operation conflicts with current project state (HTTP 409).
    Conflict(String),
    /// The default project cannot be deleted (HTTP 409).
    DefaultProject(String),
    /// Filesystem / serialization failure (HTTP 500).
    Io(String),
}

impl std::fmt::Display for ProjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProjectError::Validation(message)
            | ProjectError::NotFound(message)
            | ProjectError::Conflict(message)
            | ProjectError::DefaultProject(message)
            | ProjectError::Io(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ProjectError {}

/// Parameters for creating a project (`POST /api/projects`).
#[derive(Debug, Clone, Default)]
pub struct ProjectInput {
    pub name: String,
    pub description: Option<String>,
    pub color: Option<String>,
    pub cwd: Option<String>,
    pub scope: Option<ScopePolicy>,
}

/// Partial update parameters (`PATCH /api/projects/{id}`).
///
/// `None` means "leave unchanged"; `color: Some(None)` clears the color; an empty scope
/// policy (`{"domains": [], "cidrs": []}` or `ScopePolicy::default()`) clears the scope.
#[derive(Debug, Clone, Default)]
pub struct ProjectPatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub color: Option<Option<String>>,
    pub cwd: Option<String>,
    pub scope: Option<ScopePolicy>,
}

/// Current unix timestamp in milliseconds.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Validate and normalize a project name (trimmed, 1..=80 characters).
pub fn validate_name(raw: &str) -> Result<String, ProjectError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(ProjectError::Validation("name is required".to_string()));
    }
    if name.chars().count() > MAX_PROJECT_NAME_CHARS {
        return Err(ProjectError::Validation(format!(
            "name must be at most {MAX_PROJECT_NAME_CHARS} characters"
        )));
    }
    Ok(name.to_string())
}

/// Validate a project description (trimmed, <= 500 characters).
pub fn validate_description(raw: &str) -> Result<String, ProjectError> {
    let description = raw.trim();
    if description.chars().count() > MAX_PROJECT_DESCRIPTION_CHARS {
        return Err(ProjectError::Validation(format!(
            "description must be at most {MAX_PROJECT_DESCRIPTION_CHARS} characters"
        )));
    }
    Ok(description.to_string())
}

/// Validate an optional project color token.
///
/// Accepted: `None`/blank, a simple token (`[A-Za-z0-9_-]{1,32}`), or a hex color
/// (`#RGB`, `#RGBA`, `#RRGGBB`, `#RRGGBBAA`).
pub fn validate_color(raw: Option<&str>) -> Result<Option<String>, ProjectError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let valid = if let Some(hex) = raw.strip_prefix('#') {
        matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        raw.chars().count() <= MAX_PROJECT_COLOR_CHARS
            && raw.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    };
    if !valid {
        return Err(ProjectError::Validation(
            "color must be a simple token (e.g. \"blue\") or a hex color (#RGB/#RRGGBB)".to_string(),
        ));
    }
    Ok(Some(raw.to_string()))
}

/// Validate an optional project scope policy (domains cap + CIDR syntax).
pub fn validate_scope(scope: &ScopePolicy) -> Result<(), ProjectError> {
    scope.validate().map_err(ProjectError::Validation)
}

/// Normalize a persisted scope: an empty policy is stored as `None`.
fn normalize_scope(scope: Option<&ScopePolicy>) -> Option<ScopePolicy> {
    scope.filter(|policy| !policy.is_empty()).cloned()
}

/// Validate a project working directory: must be an existing absolute directory inside an
/// allowed root (the current server working directory subtree or `OXSY_ALLOWED_CWD_ROOTS`),
/// not a filesystem root or system directory. Symlinks are canonicalized before the check so
/// links cannot escape the allowed roots.
pub fn validate_cwd(raw: &str) -> Result<String, ProjectError> {
    let cwd = raw.trim();
    if cwd.is_empty() {
        return Err(ProjectError::Validation("cwd is required".to_string()));
    }
    validate_cwd_path(Path::new(cwd))?;
    Ok(cwd.to_string())
}

/// Canonicalize `path` and require it to be an existing directory.
fn canonical_existing_dir(path: &Path) -> Result<PathBuf, ProjectError> {
    match std::fs::canonicalize(path) {
        Ok(canonical) => match std::fs::metadata(&canonical) {
            Ok(metadata) if metadata.is_dir() => Ok(canonical),
            _ => Err(ProjectError::Validation(format!(
                "cwd must be an existing directory: {}",
                path.display()
            ))),
        },
        Err(_) => Err(ProjectError::Validation(format!(
            "cwd must be an existing directory: {}",
            path.display()
        ))),
    }
}

/// Whether `canonical` is a filesystem root (`/`, `C:\`).
fn is_filesystem_root(canonical: &Path) -> bool {
    canonical.parent().is_none()
}

/// Whether `canonical` itself is a filesystem root or a forbidden top-level system directory
/// (e.g. `/`, `/etc`, `/root`).
fn is_forbidden_cwd_target(canonical: &Path) -> bool {
    if is_filesystem_root(canonical) {
        return true;
    }
    let mut normals = canonical.components().filter_map(|component| match component {
        std::path::Component::Normal(part) => {
            Some(part.to_string_lossy().to_ascii_lowercase())
        }
        _ => None,
    });
    let Some(first) = normals.next() else {
        return true;
    };
    if normals.next().is_some() {
        return false;
    }
    FORBIDDEN_CWD_TOP_LEVEL.iter().any(|dir| *dir == first)
}

/// Parse the `OXSY_ALLOWED_CWD_ROOTS` value (colon- or semicolon-separated on Unix,
/// semicolon-separated and drive-letter aware on Windows).
fn parse_allowed_cwd_roots(raw: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for chunk in raw.split(';') {
        for path in std::env::split_paths(chunk) {
            if !path.as_os_str().is_empty() {
                roots.push(path);
            }
        }
    }
    roots
}

/// Canonical allowed roots: current server working directory subtree plus the entries of
/// `OXSY_ALLOWED_CWD_ROOTS` (existing directories only; filesystem roots / system dirs ignored).
fn canonical_allowed_cwd_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_root = |path: &Path, reject_forbidden: bool| {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            if !std::fs::metadata(&canonical).map(|meta| meta.is_dir()).unwrap_or(false) {
                return;
            }
            if reject_forbidden && is_forbidden_cwd_target(&canonical) {
                return;
            }
            if !roots.contains(&canonical) {
                roots.push(canonical);
            }
        }
    };
    if let Ok(current) = std::env::current_dir() {
        push_root(&current, true);
    }
    if let Ok(raw) = std::env::var(ALLOWED_CWD_ROOTS_ENV) {
        for root in parse_allowed_cwd_roots(&raw) {
            push_root(&root, true);
        }
    }
    #[cfg(test)]
    {
        // Unit tests create projects under `TempDir` (`std::env::temp_dir()`), outside the
        // workspace cwd; allow that subtree for test builds only.
        push_root(&std::env::temp_dir(), false);
    }
    roots
}

fn is_within_allowed_roots(canonical: &Path, roots: &[PathBuf]) -> bool {
    !roots.is_empty() && roots.iter().any(|root| canonical.starts_with(root))
}

/// Validate that `path` is absolute and points at an existing directory within an allowed
/// root (canonicalized, so symlinks cannot escape) and is not a filesystem/system directory.
pub fn validate_cwd_path(path: &Path) -> Result<(), ProjectError> {
    if !path.is_absolute() {
        return Err(ProjectError::Validation(
            "cwd must be an absolute path to an existing directory".to_string(),
        ));
    }
    let canonical = canonical_existing_dir(path)?;
    if is_forbidden_cwd_target(&canonical) {
        return Err(ProjectError::Validation(format!(
            "cwd is not allowed (filesystem root or system directory): {}",
            path.display()
        )));
    }
    let roots = canonical_allowed_cwd_roots();
    if !is_within_allowed_roots(&canonical, &roots) {
        return Err(ProjectError::Validation(format!(
            "cwd is outside the allowed directories (set {ALLOWED_CWD_ROOTS_ENV} to allow additional roots): {}",
            path.display()
        )));
    }
    Ok(())
}

/// In-memory + on-disk project store, safe to share through `Arc<ProjectStore>`.
pub struct ProjectStore {
    path: PathBuf,
    /// Whether `projects.json` already existed on disk when this store was opened. An existing
    /// file with an empty project list means the user deleted every project; startup must not
    /// silently recreate a default project in that case.
    file_existed: bool,
    projects: RwLock<Vec<Project>>,
    /// Serializes read-modify-write cycles and file persistence.
    write_lock: Mutex<()>,
}

impl ProjectStore {
    /// Open the store at `projects.json` directly (loads existing data when present).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let file_existed = path.exists();
        let projects = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<ProjectFile>(&text) {
                Ok(file) => file.projects,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        %err,
                        "projects.json is corrupt; starting with an empty project list"
                    );
                    Vec::new()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    %err,
                    "cannot read projects.json; starting with an empty project list"
                );
                Vec::new()
            }
        };
        Self { path, file_existed, projects: RwLock::new(projects), write_lock: Mutex::new(()) }
    }

    /// Open `<session_dir>/projects.json`.
    pub fn open(session_dir: &Path) -> Self {
        Self::new(session_dir.join(PROJECTS_FILE_NAME))
    }

    /// Path of the backing `projects.json` file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return all projects sorted by `is_default` (default first), then `updated_at_ms`
    /// descending, then name.
    pub fn list(&self) -> Vec<Project> {
        let mut projects = self.read_projects();
        projects.sort_by(|a, b| {
            b.is_default
                .cmp(&a.is_default)
                .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        projects
    }

    /// Look up a project by id.
    pub fn get(&self, id: &str) -> Option<Project> {
        self.read_projects().into_iter().find(|project| project.id == id)
    }

    /// Return the built-in default project, if any.
    pub fn default_project(&self) -> Option<Project> {
        self.read_projects().into_iter().find(|project| project.is_default)
    }

    /// Read-only helper: id of the default project.
    pub fn default_project_id(&self) -> Option<String> {
        self.default_project().map(|project| project.id)
    }

    /// Read-only helper for downstream data layers (vulns / traffic / tasks): resolve the
    /// project id that owns `session_id`.
    ///
    /// Uses `SessionMeta.project_id` when it points at an existing project. Legacy sessions
    /// without metadata or without a project id fall back to the default project; an explicit
    /// but dangling project id stays unattributed (`None`), matching the `/api/sessions` and
    /// `/api/files/*` unattributed semantics.
    pub fn project_for_session(&self, session_dir: &Path, session_id: &str) -> Option<String> {
        if let Some(meta) = session_meta::load(session_dir, session_id) {
            if let Some(project_id) = meta.project_id {
                return self.get(&project_id).map(|_| project_id);
            }
        }
        self.default_project_id()
    }

    /// Validate a full create input (name, description, color, cwd).
    pub fn validate(input: &ProjectInput) -> Result<(), ProjectError> {
        validate_name(&input.name)?;
        validate_description(input.description.as_deref().unwrap_or(""))?;
        validate_color(input.color.as_deref())?;
        let cwd = input
            .cwd
            .as_deref()
            .ok_or_else(|| ProjectError::Validation("cwd is required".to_string()))?;
        validate_cwd(cwd)?;
        if let Some(scope) = &input.scope {
            validate_scope(scope)?;
        }
        Ok(())
    }

    /// Validate a partial update patch (only provided fields are checked). A blank `cwd`
    /// resets the project to the server default working directory.
    pub fn validate_patch(patch: &ProjectPatch) -> Result<(), ProjectError> {
        if let Some(name) = &patch.name {
            validate_name(name)?;
        }
        if let Some(description) = &patch.description {
            validate_description(description)?;
        }
        if let Some(color) = &patch.color {
            validate_color(color.as_deref())?;
        }
        if let Some(cwd) = &patch.cwd {
            if !cwd.trim().is_empty() {
                validate_cwd(cwd)?;
            }
        }
        if let Some(scope) = &patch.scope {
            validate_scope(scope)?;
        }
        Ok(())
    }

    /// Ensure at least one project exists and that a default project is present.
    ///
    /// * no projects (and no pre-existing projects file) → create `默认项目`;
    /// * projects exist but none is default → add a default project (unique name);
    /// * default already exists → leave everything untouched (idempotent).
    ///
    /// For startup use [`ensure_initialized_opt`] instead, which preserves an intentionally
    /// emptied `projects.json` (all projects deleted by the user).
    pub fn ensure_initialized(&self, default_cwd: &Path) -> Result<Project, ProjectError> {
        self.ensure_initialized_inner(default_cwd, true)?.ok_or_else(|| {
            ProjectError::Io("no default project could be initialized".to_string())
        })
    }

    /// Startup variant: creates a default project when the store is brand new (or when a
    /// non-empty list has lost its default), but does NOT resurrect a default project after
    /// the user deleted the last one (the file exists with an empty list).
    pub fn ensure_initialized_opt(
        &self,
        default_cwd: &Path,
    ) -> Result<Option<Project>, ProjectError> {
        self.ensure_initialized_inner(default_cwd, false)
    }

    fn ensure_initialized_inner(
        &self,
        default_cwd: &Path,
        create_when_empty_existing_file: bool,
    ) -> Result<Option<Project>, ProjectError> {
        let _guard = self.lock_write();
        let mut projects = self.projects.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = projects.iter().find(|project| project.is_default) {
            return Ok(Some(existing.clone()));
        }
        if projects.is_empty() && self.file_existed && !create_when_empty_existing_file {
            return Ok(None);
        }
        let mut name = DEFAULT_PROJECT_NAME.to_string();
        if projects.iter().any(|project| project.name == name) {
            for suffix in 2..=9999 {
                let candidate = format!("{DEFAULT_PROJECT_NAME} {suffix}");
                if !projects.iter().any(|project| project.name == candidate) {
                    name = candidate;
                    break;
                }
            }
        }
        let cwd = normalize_default_cwd(default_cwd);
        let now = now_unix_ms();
        let project = Project {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            description: String::new(),
            color: None,
            cwd,
            is_default: true,
            created_at_ms: now,
            updated_at_ms: now,
            scope: None,
        };
        let mut next = projects.clone();
        next.push(project.clone());
        self.persist(&next)?;
        *projects = next;
        Ok(Some(project))
    }

    /// Create a new project.
    ///
    /// When the store currently has no default project (including an empty list after all
    /// projects were deleted, or a legacy list that lost its default), the first project
    /// created automatically becomes the default so any non-empty list always has exactly one.
    pub fn create(&self, input: &ProjectInput) -> Result<Project, ProjectError> {
        let name = validate_name(&input.name)?;
        let description = validate_description(input.description.as_deref().unwrap_or(""))?;
        let color = validate_color(input.color.as_deref())?;
        let raw_cwd = input
            .cwd
            .as_deref()
            .ok_or_else(|| ProjectError::Validation("cwd is required".to_string()))?;
        let cwd = validate_cwd(raw_cwd)?;
        if let Some(scope) = &input.scope {
            validate_scope(scope)?;
        }
        let scope = normalize_scope(input.scope.as_ref());
        let _guard = self.lock_write();
        let mut projects = self.projects.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let has_default = projects.iter().any(|project| project.is_default);
        let now = now_unix_ms();
        let project = Project {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            description,
            color,
            cwd,
            is_default: !has_default,
            created_at_ms: now,
            updated_at_ms: now,
            scope,
        };
        let mut next = projects.clone();
        next.push(project.clone());
        self.persist(&next)?;
        *projects = next;
        Ok(project)
    }

    /// Atomically read-modify-write a project under the store write lock.
    ///
    /// The closure receives the current project read inside the same critical section that
    /// persists the result, and returns `(updated_project, caller_value)`. The resulting
    /// project is validated, normalized (an empty scope becomes `None`) and persisted before
    /// the lock is released, so concurrent sync / manual edits cannot lose each other's
    /// updates. Returning `Err` from the closure aborts without modifying or persisting.
    pub fn modify_project<R, F>(&self, id: &str, f: F) -> Result<(Project, R), ProjectError>
    where
        F: FnOnce(&Project) -> Result<(Project, R), ProjectError>,
    {
        let _guard = self.lock_write();
        let mut projects = self.projects.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(index) = projects.iter().position(|project| project.id == id) else {
            return Err(ProjectError::NotFound(format!("project not found: {id}")));
        };
        let current = projects[index].clone();
        let (mut updated, value) = f(&current)?;
        // Identity/lifecycle fields are owned by the store, not by modification closures.
        updated.id = current.id.clone();
        updated.is_default = current.is_default;
        updated.created_at_ms = current.created_at_ms;
        validate_name(&updated.name)?;
        validate_description(&updated.description)?;
        updated.color = validate_color(updated.color.as_deref())?;
        if !updated.cwd.trim().is_empty() {
            validate_cwd(&updated.cwd)?;
        }
        if let Some(scope) = &updated.scope {
            validate_scope(scope)?;
        }
        updated.scope = normalize_scope(updated.scope.as_ref());
        updated.updated_at_ms = now_unix_ms().max(current.updated_at_ms);
        let mut next = projects.clone();
        next[index] = updated.clone();
        self.persist(&next)?;
        *projects = next;
        Ok((updated, value))
    }

    /// Update the provided fields of an existing project. Existing sessions keep their own
    /// `SessionMeta.cwd`; changing a project's cwd only affects sessions created afterwards.
    pub fn update(&self, id: &str, patch: &ProjectPatch) -> Result<Project, ProjectError> {
        Self::validate_patch(patch)?;
        let (updated, ()) = self.modify_project(id, |current| {
            let mut updated = current.clone();
            if let Some(name) = &patch.name {
                updated.name = validate_name(name)?;
            }
            if let Some(description) = &patch.description {
                updated.description = validate_description(description)?;
            }
            if let Some(color) = &patch.color {
                updated.color = validate_color(color.as_deref())?;
            }
            if let Some(cwd) = &patch.cwd {
                // Explicit blank / null cwd resets the project to the server default cwd.
                updated.cwd = if cwd.trim().is_empty() {
                    String::new()
                } else {
                    validate_cwd(cwd)?
                };
            }
            if let Some(scope) = &patch.scope {
                validate_scope(scope)?;
                // An empty policy object (e.g. `{"domains": [], "cidrs": []}`) clears the scope.
                updated.scope = normalize_scope(Some(scope));
            }
            Ok((updated, ()))
        })?;
        Ok(updated)
    }

    /// Delete a project. The default project can never be deleted (at least one default
    /// project must always remain). Non-empty project handling (409 / `force`) is enforced
    /// by the HTTP layer before calling this.
    pub fn delete(&self, id: &str) -> Result<(), ProjectError> {
        let _guard = self.lock_write();
        let mut projects = self.projects.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(index) = projects.iter().position(|project| project.id == id) else {
            return Err(ProjectError::NotFound(format!("project not found: {id}")));
        };
        let removed_was_default = projects[index].is_default;
        let mut next: Vec<Project> = projects
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != index)
            .map(|(_, project)| project.clone())
            .collect();
        // Preserve the "one default project" invariant when the default is deleted while other
        // projects remain; deleting the last project leaves an intentionally empty list.
        if removed_was_default && !next.is_empty() {
            next[0].is_default = true;
        }
        self.persist(&next)?;
        *projects = next;
        Ok(())
    }

    fn read_projects(&self) -> Vec<Project> {
        self.projects
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn lock_write(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Persist `projects` atomically (unique temp file + rename).
    fn persist(&self, projects: &[Project]) -> Result<(), ProjectError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                ProjectError::Io(format!(
                    "cannot create project directory {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let file = ProjectFile {
            version: PROJECTS_FILE_VERSION,
            projects: projects.to_vec(),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|err| ProjectError::Io(format!("cannot serialize projects: {err}")))?;
        write_atomic(&self.path, &bytes).map_err(|err| {
            ProjectError::Io(format!("cannot write {}: {err}", self.path.display()))
        })
    }
}

fn normalize_default_cwd(default_cwd: &Path) -> String {
    if default_cwd.is_absolute() {
        return default_cwd.to_string_lossy().into_owned();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.to_string_lossy().into_owned(),
        Err(_) => default_cwd.to_string_lossy().into_owned(),
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic_with(path, content, |from, to| std::fs::rename(from, to))
}

/// Shared atomic-write core with an injectable rename operation (for deterministic tests).
/// Retries only the rename; the destination is never deleted, so a failed write leaves the
/// previous file intact and cleans up the temporary file.
fn write_atomic_with<F>(path: &Path, content: &[u8], mut rename: F) -> std::io::Result<()>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    const ATTEMPTS: u32 = 5;
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.{}.tmp", std::process::id(), counter));
    let tmp = path.with_file_name(tmp_name);
    if let Err(err) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    let mut last_err = None;
    for attempt in 0..ATTEMPTS {
        match rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(5 * u64::from(attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
}

/// Summary of a [`migrate_legacy_sessions`] run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Number of transcript files scanned.
    pub scanned: usize,
    /// Number of session meta files created/updated.
    pub migrated: usize,
    /// Number of transcripts skipped because they could not be read.
    pub failed: usize,
}

/// Idempotent startup migration for pre-project sessions.
///
/// Scans every `<id>.jsonl` in `session_dir`, loads or derives `<id>.meta.json`, and:
/// * assigns sessions with a missing (or dangling) `project_id` to the default project;
/// * fills an empty `cwd` with `default_cwd`;
/// * writes the meta back atomically.
///
/// Individual failures are logged as WARN and skipped; old files are never deleted.
pub fn migrate_legacy_sessions(
    store: &ProjectStore,
    session_dir: &Path,
    default_cwd: &Path,
) -> MigrationReport {
    let mut report = MigrationReport::default();
    let default_id = match store.default_project_id() {
        Some(id) => id,
        None => {
            tracing::warn!("no default project available; skipping legacy session migration");
            return report;
        }
    };
    let default_cwd_str = store
        .default_project()
        .map(|project| project.cwd)
        .filter(|cwd| !cwd.trim().is_empty())
        .unwrap_or_else(|| normalize_default_cwd(default_cwd));

    let read_dir = match std::fs::read_dir(session_dir) {
        Ok(read_dir) => read_dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return report,
        Err(err) => {
            tracing::warn!(
                path = %session_dir.display(),
                %err,
                "cannot scan session directory for legacy migration"
            );
            return report;
        }
    };

    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                tracing::warn!(%err, "skipping unreadable session directory entry during migration");
                continue;
            }
        };
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some(session::SESSION_TRANSCRIPT_EXT) {
            continue;
        }
        if path
            .file_name()
            .is_some_and(|name| session::is_precompact_archive_file_name(&name.to_string_lossy()))
        {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if session::validate_session_id(id).is_err() {
            continue;
        }
        report.scanned += 1;
        let messages = match session::load_session_tolerant(session_dir, id) {
            Ok(messages) => messages,
            Err(err) => {
                tracing::warn!(session_id = %id, %err, "skipping legacy session that cannot be read");
                report.failed += 1;
                continue;
            }
        };

        let mut meta = match session_meta::load(session_dir, id) {
            Some(meta) => meta,
            None => {
                let mut derived = session_meta::load_or_derive(session_dir, id, &messages);
                derived.cwd = default_cwd_str.clone();
                derived.project_id = Some(default_id.clone());
                if let Err(err) = session_meta::save(session_dir, &derived) {
                    tracing::warn!(session_id = %id, %err, "failed to persist migrated session meta");
                    report.failed += 1;
                    continue;
                }
                report.migrated += 1;
                continue;
            }
        };

        let mut changed = false;
        let project_ok = meta
            .project_id
            .as_deref()
            .is_some_and(|project_id| store.get(project_id).is_some());
        if !project_ok {
            meta.project_id = Some(default_id.clone());
            changed = true;
        }
        if meta.cwd.trim().is_empty() {
            meta.cwd = default_cwd_str.clone();
            changed = true;
        }
        if !changed {
            continue;
        }
        if let Err(err) = session_meta::save(session_dir, &meta) {
            tracing::warn!(session_id = %id, %err, "failed to persist migrated session meta");
            report.failed += 1;
            continue;
        }
        report.migrated += 1;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;

    fn make_store(dir: &TempDir) -> (PathBuf, ProjectStore) {
        let session_dir = dir.path().join("sessions");
        std::fs::create_dir_all(&session_dir).unwrap();
        let store = ProjectStore::open(&session_dir);
        (session_dir, store)
    }

    fn input(name: &str, cwd: &Path) -> ProjectInput {
        ProjectInput {
            name: name.to_string(),
            description: None,
            color: None,
            cwd: Some(cwd.to_string_lossy().into_owned()),
            scope: None,
        }
    }

    #[test]
    fn validation_rules() {
        let dir = TempDir::new("projects-validation");
        let name = validate_name("  我的项目  ").unwrap();
        assert_eq!(name, "我的项目");
        assert!(matches!(validate_name("   "), Err(ProjectError::Validation(_))));
        assert!(matches!(
            validate_name(&"字".repeat(MAX_PROJECT_NAME_CHARS + 1)),
            Err(ProjectError::Validation(_))
        ));
        assert!(validate_name(&"字".repeat(MAX_PROJECT_NAME_CHARS)).is_ok());
        assert_eq!(validate_description("  hi  ").unwrap(), "hi");
        assert!(validate_description(&"字".repeat(MAX_PROJECT_DESCRIPTION_CHARS + 1)).is_err());

        assert_eq!(validate_color(None).unwrap(), None);
        assert_eq!(validate_color(Some("  ")).unwrap(), None);
        assert_eq!(validate_color(Some("blue")).unwrap().as_deref(), Some("blue"));
        assert_eq!(validate_color(Some("#3b82f6")).unwrap().as_deref(), Some("#3b82f6"));
        assert_eq!(validate_color(Some("#abc")).unwrap().as_deref(), Some("#abc"));
        assert!(validate_color(Some("bad color")).is_err());
        assert!(validate_color(Some("#12")).is_err());
        assert!(validate_color(Some("x".repeat(MAX_PROJECT_COLOR_CHARS + 1).as_str())).is_err());

        assert!(validate_cwd("relative/path").is_err());
        assert!(validate_cwd(&dir.path().join("missing").to_string_lossy()).is_err());
        let file = dir.path().join("file.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(validate_cwd(&file.to_string_lossy()).is_err());
        assert_eq!(
            validate_cwd(&dir.path().to_string_lossy()).unwrap(),
            dir.path().to_string_lossy()
        );
    }

    #[test]
    fn ensure_initialized_creates_single_default_and_persists() {
        let dir = TempDir::new("projects-init");
        let (session_dir, store) = make_store(&dir);

        let default = store.ensure_initialized(dir.path()).unwrap();
        assert!(default.is_default);
        assert_eq!(default.name, DEFAULT_PROJECT_NAME);
        assert_eq!(default.cwd, dir.path().to_string_lossy());
        assert!(!default.id.is_empty());

        let again = store.ensure_initialized(dir.path()).unwrap();
        assert_eq!(again.id, default.id);
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.default_project_id().as_deref(), Some(default.id.as_str()));

        let raw = std::fs::read_to_string(session_dir.join(PROJECTS_FILE_NAME)).unwrap();
        let file: ProjectFile = serde_json::from_str(&raw).unwrap();
        assert_eq!(file.version, PROJECTS_FILE_VERSION);
        assert_eq!(file.projects.len(), 1);
        assert_eq!(file.projects[0].id, default.id);

        // Reload from disk.
        let reopened = ProjectStore::open(&session_dir);
        assert_eq!(reopened.get(&default.id).unwrap().name, DEFAULT_PROJECT_NAME);
    }

    #[test]
    fn crud_create_update_sort_and_delete_promotes_or_empties() {
        let dir = TempDir::new("projects-crud");
        let (session_dir, store) = make_store(&dir);
        let default = store.ensure_initialized(dir.path()).unwrap();

        let other_dir = dir.path().join("other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let mut create = input("  项目 A  ", &other_dir);
        create.description = Some("desc".into());
        create.color = Some("blue".into());
        let created = store.create(&create).unwrap();
        assert_eq!(created.name, "项目 A");
        assert_eq!(created.description, "desc");
        assert_eq!(created.color.as_deref(), Some("blue"));
        assert_eq!(created.cwd, other_dir.to_string_lossy());
        assert!(!created.is_default);
        assert!(created.created_at_ms > 0);

        // Invalid create rejects.
        assert!(matches!(
            store.create(&input("", &other_dir)),
            Err(ProjectError::Validation(_))
        ));
        assert!(matches!(
            store.create(&input("Bad cwd", &other_dir.join("missing"))),
            Err(ProjectError::Validation(_))
        ));

        // Default sorts first; non-default after it.
        let listed = store.list();
        assert_eq!(listed[0].id, default.id);
        assert_eq!(listed[1].id, created.id);

        // Update name/description/color/cwd.
        let patch = ProjectPatch {
            name: Some("项目 B".into()),
            description: Some("new desc".into()),
            color: Some(Some("#ff0000".into())),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            scope: None,
        };
        let updated = store.update(&created.id, &patch).unwrap();
        assert_eq!(updated.name, "项目 B");
        assert_eq!(updated.description, "new desc");
        assert_eq!(updated.color.as_deref(), Some("#ff0000"));
        assert_eq!(updated.cwd, dir.path().to_string_lossy());
        assert!(updated.updated_at_ms >= updated.created_at_ms);

        // Clear color, invalid cwd rejects without mutating.
        let cleared = store
            .update(&created.id, &ProjectPatch { color: Some(None), ..Default::default() })
            .unwrap();
        assert_eq!(cleared.color, None);
        assert!(matches!(
            store.update(
                &created.id,
                &ProjectPatch { cwd: Some("relative".into()), ..Default::default() }
            ),
            Err(ProjectError::Validation(_))
        ));
        assert!(matches!(
            store.update("missing-id", &ProjectPatch::default()),
            Err(ProjectError::NotFound(_))
        ));

        // Deleting the default project while another project exists promotes the remaining
        // project to default (the invariant "one default project" is preserved).
        store.delete(&default.id).unwrap();
        assert!(store.get(&default.id).is_none());
        let promoted = store.get(&created.id).unwrap();
        assert!(promoted.is_default, "remaining project must become default");
        assert_eq!(store.default_project_id().as_deref(), Some(created.id.as_str()));
        assert_eq!(store.list().len(), 1);

        // Deleting the last project leaves an intentionally empty list that survives reopen;
        // startup must not silently recreate a default project when projects.json exists empty.
        store.delete(&created.id).unwrap();
        assert!(store.get(&created.id).is_none());
        assert!(store.list().is_empty());
        assert!(matches!(store.delete(&created.id), Err(ProjectError::NotFound(_))));

        let reopened = ProjectStore::open(&session_dir);
        assert!(reopened.list().is_empty());
        assert!(reopened.ensure_initialized_opt(dir.path()).unwrap().is_none());

        // Creating the first project on the emptied list makes it the default.
        let fresh = reopened.create(&input("首个项目", &other_dir)).unwrap();
        assert!(fresh.is_default, "first project after deleting all must become default");
        assert_eq!(reopened.default_project_id().as_deref(), Some(fresh.id.as_str()));
        assert_eq!(reopened.list().len(), 1);

        // Restart: the default already exists, so startup does not add another project.
        let reopened_again = ProjectStore::open(&session_dir);
        let ensured = reopened_again.ensure_initialized_opt(dir.path()).unwrap();
        assert_eq!(ensured.map(|project| project.id), Some(fresh.id.clone()));
        assert_eq!(reopened_again.list().len(), 1);
        assert!(reopened_again.list()[0].is_default);
    }

    #[test]
    fn ensure_initialized_adds_default_when_existing_file_has_no_default() {
        let dir = TempDir::new("projects-no-default");
        let (session_dir, _store) = make_store(&dir);
        // Simulate a persisted list with projects but no default flag.
        let existing = Project {
            id: "legacy-project-id".into(),
            name: "custom".into(),
            description: String::new(),
            color: None,
            cwd: dir.path().to_string_lossy().into_owned(),
            is_default: false,
            created_at_ms: 1,
            updated_at_ms: 1,
            scope: None,
        };
        let file = ProjectFile {
            version: PROJECTS_FILE_VERSION,
            projects: vec![existing.clone()],
        };
        std::fs::write(
            session_dir.join(PROJECTS_FILE_NAME),
            serde_json::to_vec_pretty(&file).unwrap(),
        )
        .unwrap();

        let store = ProjectStore::open(&session_dir);
        let default = store.ensure_initialized(dir.path()).unwrap();
        assert!(default.is_default);
        assert_ne!(default.id, existing.id);
        assert_eq!(store.list().len(), 2);
        assert_eq!(store.get(&existing.id).unwrap(), existing, "existing project untouched");
        assert_eq!(store.default_project_id().as_deref(), Some(default.id.as_str()));

        // Idempotent: a second ensure returns the same default without adding projects.
        assert_eq!(store.ensure_initialized(dir.path()).unwrap().id, default.id);
        assert_eq!(store.list().len(), 2);
    }

    #[test]
    fn migrate_legacy_sessions_assigns_default_and_is_idempotent() {
        let dir = TempDir::new("projects-migrate");
        let (session_dir, store) = make_store(&dir);
        let default = store.ensure_initialized(dir.path()).unwrap();

        // 1) legacy meta without project_id (has cwd).
        let legacy_meta_id = "legacy-meta";
        session::save_session(
            &session_dir,
            legacy_meta_id,
            &[anthropic::types::messages::MessageParam::user("hello")],
        )
        .unwrap();
        let now = now_unix_ms();
        let meta = session_meta::SessionMeta {
            id: legacy_meta_id.into(),
            title: "Old".into(),
            custom_title: true,
            title_auto: true,
            title_user_messages: 0,
            cwd: dir.path().to_string_lossy().into_owned(),
            created_at_ms: now,
            updated_at_ms: now,
            forked_from: None,
            project_id: None,
            last_context_tokens: None,
            engagement_mode: crate::engagement::EngagementMode::RedTeam,
            scope: None,
            model: None,
            commander: false,
        };
        session_meta::save(&session_dir, &meta).unwrap();

        // 2) legacy transcript without any meta (and empty cwd after derive).
        let legacy_no_meta_id = "legacy-no-meta";
        session::save_session(
            &session_dir,
            legacy_no_meta_id,
            &[anthropic::types::messages::MessageParam::user("derive title")],
        )
        .unwrap();

        // 3) already-migrated session is left untouched.
        let migrated_id = "already-migrated";
        session::save_session(
            &session_dir,
            migrated_id,
            &[anthropic::types::messages::MessageParam::user("done")],
        )
        .unwrap();
        let mut already = session_meta::SessionMeta::fresh(
            migrated_id,
            "Done",
            dir.path().to_string_lossy().into_owned(),
        );
        already.project_id = Some(default.id.clone());
        session_meta::save(&session_dir, &already).unwrap();

        let report = migrate_legacy_sessions(&store, &session_dir, dir.path());
        assert_eq!(report.scanned, 3);
        assert_eq!(report.migrated, 2);
        assert_eq!(report.failed, 0);

        let migrated_meta = session_meta::load(&session_dir, legacy_meta_id).unwrap();
        assert_eq!(migrated_meta.project_id.as_deref(), Some(default.id.as_str()));
        assert_eq!(migrated_meta.cwd, dir.path().to_string_lossy());
        assert_eq!(migrated_meta.title, "Old");
        assert!(migrated_meta.custom_title);

        let derived_meta = session_meta::load(&session_dir, legacy_no_meta_id).unwrap();
        assert_eq!(derived_meta.project_id.as_deref(), Some(default.id.as_str()));
        assert_eq!(derived_meta.cwd, dir.path().to_string_lossy());
        assert_ne!(derived_meta.title, session_meta::DEFAULT_TITLE);

        let untouched = session_meta::load(&session_dir, migrated_id).unwrap();
        assert_eq!(untouched, already);

        // Idempotent second run: nothing migrates and files are intact.
        let second = migrate_legacy_sessions(&store, &session_dir, dir.path());
        assert_eq!(second.scanned, 3);
        assert_eq!(second.migrated, 0);
        assert_eq!(second.failed, 0);
        assert!(session_dir.join(format!("{legacy_meta_id}.jsonl")).exists());
        assert!(session_dir.join(format!("{legacy_no_meta_id}.meta.json")).exists());
    }

    #[test]
    fn project_for_session_resolves_meta_and_falls_back_to_default() {
        let dir = TempDir::new("projects-for-session");
        let (session_dir, store) = make_store(&dir);
        let default = store.ensure_initialized(dir.path()).unwrap();
        let other = store
            .create(&ProjectInput {
                name: "other".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();

        let sid = "s-project";
        let mut meta = session_meta::SessionMeta::fresh(
            sid,
            "t",
            dir.path().to_string_lossy().into_owned(),
        );
        meta.project_id = Some(other.id.clone());
        session_meta::save(&session_dir, &meta).unwrap();
        assert_eq!(store.project_for_session(&session_dir, sid).as_deref(), Some(other.id.as_str()));

        // Unknown session → default.
        assert_eq!(
            store.project_for_session(&session_dir, "missing").as_deref(),
            Some(default.id.as_str())
        );

        // Dangling explicit project id → unattributed (None), not the default project.
        let dangling = "s-dangling";
        let mut meta = session_meta::SessionMeta::fresh(
            dangling,
            "t",
            dir.path().to_string_lossy().into_owned(),
        );
        meta.project_id = Some("does-not-exist".into());
        session_meta::save(&session_dir, &meta).unwrap();
        assert_eq!(store.project_for_session(&session_dir, dangling), None);
        // Legacy meta without project_id still falls back to the default project.
        let legacy = "s-legacy-no-project";
        let legacy_meta = session_meta::SessionMeta::fresh(
            legacy,
            "t",
            dir.path().to_string_lossy().into_owned(),
        );
        assert!(legacy_meta.project_id.is_none());
        session_meta::save(&session_dir, &legacy_meta).unwrap();
        assert_eq!(
            store.project_for_session(&session_dir, legacy).as_deref(),
            Some(default.id.as_str())
        );
    }

    #[test]
    fn write_atomic_failure_keeps_existing_projects_file_and_cleans_temp() {
        let dir = TempDir::new("projects-atomic-failure");
        let path = dir.path().join("projects.json");
        std::fs::write(&path, b"{\"version\":1,\"projects\":[]}").unwrap();

        let err = write_atomic_with(&path, b"{\"version\":2}", |_from, _to| {
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "rename denied"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"{\"version\":1,\"projects\":[]}",
            "failed write must keep the previous file content"
        );
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up: {leftovers:?}");

        // Real write still succeeds.
        write_atomic(&path, b"{\"version\":2}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"version\":2}");
    }

    #[test]
    fn validate_cwd_restricts_roots_and_rejects_system_or_symlink_escapes() {
        let dir = TempDir::new("projects-cwd-roots");
        let child = dir.path().join("child");
        std::fs::create_dir_all(&child).unwrap();

        // Temp subdirectory is allowed under the test build and returned trimmed.
        assert_eq!(
            validate_cwd(&format!("  {}  ", child.display())).unwrap(),
            child.display().to_string()
        );
        assert!(validate_cwd_path(&child).is_ok());

        // Filesystem root, relative paths, missing paths and files are rejected.
        assert!(validate_cwd("/").is_err());
        assert!(validate_cwd("relative/path").is_err());
        assert!(validate_cwd(&dir.path().join("missing").to_string_lossy()).is_err());
        let file = dir.path().join("file.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(validate_cwd(&file.to_string_lossy()).is_err());

        // System directories are rejected even when they exist.
        for system in ["/etc", "/usr", "/proc", "/root", "/tmp"] {
            let path = Path::new(system);
            if path.is_dir() {
                assert!(
                    validate_cwd(system).is_err(),
                    "system directory {system} must be rejected"
                );
            }
        }

        // Paths outside the allowed roots (current dir + OXSY_ALLOWED_CWD_ROOTS) are rejected.
        let roots = vec![dir.path().to_path_buf()];
        assert!(is_within_allowed_roots(&child, &roots));
        assert!(!is_within_allowed_roots(Path::new("/etc/nginx"), &roots));
        assert!(!is_within_allowed_roots(&child, &[]));

        // Parser supports colon- and semicolon-separated roots.
        let parsed = parse_allowed_cwd_roots("/one:/two;/three");
        assert_eq!(parsed.len(), 3, "{parsed:?}");
        assert!(parsed.contains(&PathBuf::from("/one")));
        assert!(parsed.contains(&PathBuf::from("/two")));
        assert!(parsed.contains(&PathBuf::from("/three")));

        // Current working directory subtree is always allowed (when not a forbidden root).
        if let Ok(current) = std::env::current_dir() {
            if let Ok(canonical) = std::fs::canonicalize(&current) {
                if !is_forbidden_cwd_target(&canonical) {
                    assert!(validate_cwd(&canonical.to_string_lossy()).is_ok());
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn validate_cwd_rejects_symlink_escapes_outside_allowed_roots() {
        use std::os::unix::fs::symlink;

        if !Path::new("/etc").is_dir() {
            return;
        }
        let dir = TempDir::new("projects-cwd-symlink");
        let link = dir.path().join("etc-link");
        symlink("/etc", &link).unwrap();
        let err = validate_cwd(&link.to_string_lossy()).unwrap_err();
        assert!(matches!(err, ProjectError::Validation(_)), "{err}");
    }

    #[test]
    fn blank_cwd_patch_resets_project_to_server_default() {
        let dir = TempDir::new("projects-cwd-reset");
        let (session_dir, store) = make_store(&dir);
        let default = store.ensure_initialized(dir.path()).unwrap();
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        let created = store.create(&input("A", &other)).unwrap();

        // Blank/whitespace patch is valid and resets cwd to "" (server default fallback).
        assert!(ProjectStore::validate_patch(&ProjectPatch {
            cwd: Some("  ".into()),
            ..Default::default()
        })
        .is_ok());
        let reset = store
            .update(&created.id, &ProjectPatch { cwd: Some(String::new()), ..Default::default() })
            .unwrap();
        assert_eq!(reset.cwd, "");
        assert_eq!(store.get(&created.id).unwrap().cwd, "");

        // Invalid targets still fail validation.
        assert!(matches!(
            store.update(
                &created.id,
                &ProjectPatch { cwd: Some("/".into()), ..Default::default() }
            ),
            Err(ProjectError::Validation(_))
        ));
        assert_eq!(store.get(&created.id).unwrap().cwd, "");
        assert_eq!(default.cwd, dir.path().to_string_lossy());
        assert!(session_dir.join(PROJECTS_FILE_NAME).exists());
    }

    #[test]
    fn scope_roundtrip_clear_validation_and_legacy_json_compat() {
        let dir = TempDir::new("projects-scope");
        let (session_dir, store) = make_store(&dir);
        let default = store.ensure_initialized(dir.path()).unwrap();
        assert_eq!(default.scope, None, "default project has no scope");

        let scope = ScopePolicy {
            domains: vec!["example.com".into(), "*.example.com".into()],
            exclude_domains: vec!["cdn.example.com".into()],
            cidrs: vec!["192.168.111.0/24".into()],
            ports: vec![80, 443],
            allow_ip_direct: false,
            ..Default::default()
        };
        let mut create = input("Scoped", dir.path());
        create.scope = Some(scope.clone());
        let created = store.create(&create).unwrap();
        assert_eq!(created.scope.as_ref(), Some(&scope));

        // Persisted and reloaded from disk.
        let reopened = ProjectStore::open(&session_dir);
        assert_eq!(reopened.get(&created.id).unwrap().scope.as_ref(), Some(&scope));

        // Update replaces the scope.
        let patched_scope = ScopePolicy {
            domains: vec!["only.example.org".into()],
            ..ScopePolicy::default()
        };
        let updated = store
            .update(
                &created.id,
                &ProjectPatch { scope: Some(patched_scope.clone()), ..Default::default() },
            )
            .unwrap();
        assert_eq!(updated.scope.as_ref(), Some(&patched_scope));
        assert_eq!(
            ProjectStore::open(&session_dir).get(&created.id).unwrap().scope.as_ref(),
            Some(&patched_scope)
        );

        // An empty policy object clears the scope.
        let cleared = store
            .update(&created.id, &ProjectPatch { scope: Some(ScopePolicy::default()), ..Default::default() })
            .unwrap();
        assert_eq!(cleared.scope, None);

        // Invalid CIDR / too many domains are rejected without mutating the project.
        let bad_cidr = ScopePolicy { cidrs: vec!["10.0.0.0/33".into()], ..ScopePolicy::default() };
        assert!(matches!(
            store.create(&ProjectInput { scope: Some(bad_cidr.clone()), ..create.clone() }),
            Err(ProjectError::Validation(_))
        ));
        assert!(matches!(
            store.update(&created.id, &ProjectPatch { scope: Some(bad_cidr), ..Default::default() }),
            Err(ProjectError::Validation(_))
        ));
        let too_many = ScopePolicy {
            domains: (0..=crate::scope::MAX_SCOPE_DOMAINS).map(|i| format!("d{i}.example.com")).collect(),
            ..ScopePolicy::default()
        };
        assert!(matches!(
            ProjectStore::validate_patch(&ProjectPatch { scope: Some(too_many), ..Default::default() }),
            Err(ProjectError::Validation(_))
        ));
        assert_eq!(store.get(&created.id).unwrap().scope, None);

        // Legacy projects.json without a `scope` key still loads (scope = None).
        let legacy = serde_json::json!({
            "version": 1,
            "projects": [{
                "id": "legacy-1",
                "name": "Legacy",
                "description": "",
                "color": null,
                "cwd": dir.path().to_string_lossy(),
                "is_default": false,
                "created_at_ms": 1,
                "updated_at_ms": 2
            }]
        });
        std::fs::write(session_dir.join(PROJECTS_FILE_NAME), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let legacy_store = ProjectStore::open(&session_dir);
        let loaded = legacy_store.get("legacy-1").expect("legacy project loads");
        assert_eq!(loaded.scope, None);
        // None scopes are omitted from the serialized JSON.
        let raw = std::fs::read_to_string(session_dir.join(PROJECTS_FILE_NAME)).unwrap();
        assert!(raw.contains("legacy-1"));
        legacy_store
            .update("legacy-1", &ProjectPatch { scope: Some(scope.clone()), ..Default::default() })
            .unwrap();
        let persisted = std::fs::read_to_string(session_dir.join(PROJECTS_FILE_NAME)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&persisted).unwrap();
        assert_eq!(parsed["projects"][0]["scope"]["domains"][0], "example.com");
    }

    #[test]
    fn modify_project_serializes_with_update_under_write_lock() {
        use std::sync::{Arc, Barrier, mpsc};
        use std::time::Duration;

        let dir = TempDir::new("projects-modify-lock");
        let (_session_dir, store) = make_store(&dir);
        let project = store.create(&input("Lock target", dir.path())).unwrap();
        let store = Arc::new(store);
        let barrier = Arc::new(Barrier::new(2));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (updated_tx, updated_rx) = mpsc::channel();

        let modify_store = Arc::clone(&store);
        let modify_id = project.id.clone();
        let modify_barrier = Arc::clone(&barrier);
        let modify = std::thread::spawn(move || {
            modify_store
                .modify_project(&modify_id, |current| {
                    started_tx.send(()).unwrap();
                    modify_barrier.wait();
                    release_rx.recv().unwrap();
                    let mut updated = current.clone();
                    updated.description = "from-modify".into();
                    let mut scope = current.scope.clone().unwrap_or_default();
                    scope.domains.push("modify.example.com".into());
                    updated.scope = Some(scope);
                    Ok((updated, ()))
                })
                .unwrap()
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        barrier.wait();

        let patch_store = Arc::clone(&store);
        let patch_id = project.id.clone();
        let patch = std::thread::spawn(move || {
            let result = patch_store.update(
                &patch_id,
                &ProjectPatch { description: Some("from-patch".into()), ..Default::default() },
            );
            updated_tx.send(result).unwrap();
        });
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            updated_rx.try_recv().is_err(),
            "PATCH update must block while modify_project holds the store write lock"
        );
        release_tx.send(()).unwrap();
        let (modified, ()) = modify.join().unwrap();
        let patched = updated_rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        patch.join().unwrap();
        assert_eq!(modified.description, "from-modify");
        assert_eq!(patched.description, "from-patch");
        let final_project = store.get(&project.id).unwrap();
        assert_eq!(final_project.description, "from-patch");
        let domains = final_project.scope.unwrap().domains;
        assert!(domains.contains(&"modify.example.com".to_string()), "{domains:?}");
    }
}
