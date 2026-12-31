//! Per-project Docker container environments.
//!
//! Each project with the environment enabled gets an isolated Docker bridge network and a
//! long-lived container named `oxsy-project-<project_id>`. The project working directory is
//! bind-mounted read-write at `/workspace`, commands run as the host service uid/gid, and
//! resource limits (4 CPUs / 4 GiB) are applied when `docker info` reports support.
//!
//! Network policy: each project network has dedicated iptables chains jumped from
//! `DOCKER-USER` (container egress) and `INPUT` (host-local services). Under an enforced
//! scope only resolved authorized destinations and platform ports are accepted; without a
//! scope only `169.254.169.254` is blocked.

mod build;
mod docker;
mod network;
mod workspace;

pub use build::{BuildStatus, BuildTask};
use docker::{DockerClient, HostLimitSupport, NetworkInfo, STATUS_TIMEOUT};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::scope::ScopePolicy;

pub const DEFAULT_CONTAINER_PREFIX: &str = "oxsy-project-";
pub const TEST_CONTAINER_PREFIX: &str = "oxsy-test-";
pub const EXEC_READY_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_CPUS: &str = "4";
pub const DEFAULT_MAX_MEMORY: &str = "4g";
pub const CONTAINER_PIDS_LIMIT: u32 = 512;
pub const CONTAINER_INIT_SCRIPT: &str = r#"mkdir -p /home/oxsy/.config/nuclei /home/oxsy/.config/uncover /home/oxsy/.cache/nuclei /home/oxsy/.dirsearch /home/oxsy/.local/share/sqlmap && printf 'disable-update-check: true\ntemplates:\n  - /home/oxsy/nuclei-templates\n' > /home/oxsy/.config/nuclei/config.yaml && if [ -f /home/oxsy/nuclei-templates/.nuclei-ignore ]; then cp /home/oxsy/nuclei-templates/.nuclei-ignore /home/oxsy/.config/nuclei/.nuclei-ignore; else printf 'tags: []\nfiles: []\n' > /home/oxsy/.config/nuclei/.nuclei-ignore; fi && exec sleep infinity"#;
const CONTAINER_TMPFS_MOUNTS: &[&str] = &[
    "/tmp:rw,nosuid,nodev,size=256m,mode=1777",
    "/home/oxsy/.config:rw,nosuid,nodev,noexec,size=64m,mode=1777",
    "/home/oxsy/.cache:rw,nosuid,nodev,noexec,size=128m,mode=1777",
    "/home/oxsy/.dirsearch:rw,nosuid,nodev,noexec,size=64m,mode=1777",
    "/home/oxsy/.local:rw,nosuid,nodev,size=64m,mode=1777",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvStatus {
    NotEnabled,
    Creating,
    Running,
    Paused,
    Failed,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectEnvStatus {
    pub project_id: String,
    pub enabled: bool,
    pub status: EnvStatus,
    pub reason: Option<String>,
    pub container_name: Option<String>,
    pub last_executed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectEnvGlobalStatus {
    pub docker_available: bool,
    pub reason: Option<String>,
    pub image: String,
    pub image_built: bool,
    pub enabled_projects: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectEnvLogs {
    pub project_id: String,
    pub container_name: String,
    pub lines: Vec<String>,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectEnvError {
    InvalidProjectId(String),
    NotFound(String),
    NotEnabled(String),
    Conflict(String),
    Unavailable(String),
    MissingDockerfile(String),
    BuildInProgress(String),
    BuildNotFound(String),
    Failed(String),
    Internal(String),
}

impl std::fmt::Display for ProjectEnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidProjectId(message)
            | Self::NotFound(message)
            | Self::NotEnabled(message)
            | Self::Conflict(message)
            | Self::Unavailable(message)
            | Self::MissingDockerfile(message)
            | Self::BuildInProgress(message)
            | Self::BuildNotFound(message)
            | Self::Failed(message)
            | Self::Internal(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ProjectEnvError {}

#[derive(Debug, Clone)]
pub struct ProjectEnvConfig {
    pub enabled: bool,
    pub image: String,
    pub idle_minutes: u64,
    pub state_path: PathBuf,
    pub container_prefix: String,
    pub docker_program: String,
    /// Optional `DOCKER_CONFIG` directory (tests point this at a temp dir so docker CLI
    /// never writes into the user's HOME).
    pub docker_config_dir: Option<PathBuf>,
    pub iptables_program: String,
    pub dockerfile_path: PathBuf,
    pub build_context_dir: PathBuf,
    pub platform_ports: Vec<u16>,
    /// Arguments placed after the container name and before the command (default `bash -lc`).
    pub exec_shell: Vec<String>,
    pub exec_ready_timeout: Duration,
}

impl ProjectEnvConfig {
    pub fn from_app_config(config: &Config, session_dir: &Path) -> Self {
        let root = repository_root();
        // Web API tests construct `WebState` with the production defaults; never let those
        // tests touch the host Docker daemon or production container names. Dedicated tests
        // inject a manager built with `ProjectEnvManager::new` via
        // `WebState::with_project_env_manager`.
        #[cfg(test)]
        let (docker_program, container_prefix) = (
            "oxsy-test-docker-unavailable".to_string(),
            DEFAULT_CONTAINER_PREFIX.to_string(),
        );
        #[cfg(not(test))]
        let (docker_program, container_prefix) = (
            "docker".to_string(),
            DEFAULT_CONTAINER_PREFIX.to_string(),
        );
        Self {
            enabled: config.project_env_enabled,
            image: config.project_env_image.clone(),
            idle_minutes: config.project_env_idle_minutes,
            state_path: session_dir.join("project_env.json"),
            container_prefix,
            docker_program,
            docker_config_dir: None,
            iptables_program: "iptables".to_string(),
            dockerfile_path: root.join("docker").join("project-env").join("Dockerfile"),
            build_context_dir: root,
            platform_ports: Vec::new(),
            exec_shell: vec!["bash".to_string(), "-lc".to_string()],
            exec_ready_timeout: EXEC_READY_TIMEOUT,
        }
    }
}

fn uid_gid_from_proc_status() -> Option<(u32, u32)> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut uid = None;
    let mut gid = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().nth(1).and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().nth(1).and_then(|v| v.parse().ok());
        }
    }
    match (uid, gid) {
        (Some(uid), Some(gid)) => Some((uid, gid)),
        _ => None,
    }
}

fn repository_root() -> PathBuf {
    let manifest_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if manifest_root.join("docker").join("project-env").join("Dockerfile").is_file() {
        return manifest_root;
    }
    if let Ok(cwd) = std::env::current_dir()
        && cwd.join("docker").join("project-env").join("Dockerfile").is_file()
    {
        return cwd;
    }
    manifest_root
}

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Project identifiers are restricted to a conservative filename-safe alphabet. Container
/// names are always generated by the backend; callers never supply names or images.
pub fn validate_project_id(project_id: &str) -> Result<(), ProjectEnvError> {
    let valid = !project_id.is_empty()
        && project_id.len() <= 128
        && project_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-');
    if valid {
        Ok(())
    } else {
        Err(ProjectEnvError::InvalidProjectId(format!(
            "invalid project id for container environment: {project_id:?}"
        )))
    }
}

pub fn container_name_for(prefix: &str, project_id: &str) -> Result<String, ProjectEnvError> {
    validate_project_id(project_id)?;
    if prefix.is_empty()
        || !prefix
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(ProjectEnvError::Internal(
            "invalid internal container name prefix".to_string(),
        ));
    }
    Ok(format!("{prefix}{project_id}"))
}

fn network_name_for(prefix: &str, project_id: &str) -> String {
    let base = prefix.trim_end_matches('-');
    format!("{base}-net-{project_id}")
}

#[derive(Debug, Clone)]
struct ProjectState {
    enabled: bool,
    status: EnvStatus,
    reason: Option<String>,
    container_name: Option<String>,
    network_name: Option<String>,
    subnet: Option<String>,
    gateway: Option<String>,
    ipv6_subnet: Option<String>,
    ipv6_gateway: Option<String>,
    bridge: Option<String>,
    input_chain: Option<String>,
    rules_active: bool,
    last_executed_at_ms: Option<u64>,
    last_activity_at_ms: Option<u64>,
    cwd: Option<PathBuf>,
    scope: Option<ScopePolicy>,
}

impl Default for ProjectState {
    fn default() -> Self {
        Self {
            enabled: false,
            status: EnvStatus::NotEnabled,
            reason: None,
            container_name: None,
            network_name: None,
            subnet: None,
            gateway: None,
            ipv6_subnet: None,
            ipv6_gateway: None,
            bridge: None,
            input_chain: None,
            rules_active: false,
            last_executed_at_ms: None,
            last_activity_at_ms: None,
            cwd: None,
            scope: None,
        }
    }
}

impl ProjectState {
    fn to_status(&self, project_id: &str) -> ProjectEnvStatus {
        ProjectEnvStatus {
            project_id: project_id.to_string(),
            enabled: self.enabled,
            status: self.status,
            reason: self.reason.clone(),
            container_name: self.container_name.clone(),
            last_executed_at_ms: self.last_executed_at_ms,
        }
    }
}

#[derive(Default)]
struct ManagerState {
    projects: HashMap<String, ProjectState>,
    persisted_enabled: HashSet<String>,
}

pub struct ProjectEnvManager {
    config: std::sync::RwLock<ProjectEnvConfig>,
    ip6tables_program: std::sync::RwLock<String>,
    state: Mutex<ManagerState>,
    project_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    build: Arc<build::BuildManager>,
}

fn derive_ip6tables_program(iptables_program: &str) -> String {
    if let Some(prefix) = iptables_program.strip_suffix("iptables") {
        format!("{}ip6tables", prefix)
    } else {
        "ip6tables".to_string()
    }
}

#[derive(Clone)]
pub struct ContainerExecContext {
    pub manager: Arc<ProjectEnvManager>,
    pub project_id: String,
    pub container_name: String,
}

impl ContainerExecContext {
    pub fn docker_program(&self) -> String {
        self.manager.docker_program()
    }

    pub fn exec_shell_args(&self) -> Vec<String> {
        self.manager.exec_shell_args()
    }

    pub fn mark_executed(&self) {
        self.manager.mark_executed(&self.project_id);
    }

    pub async fn kill_token(&self, token: &str) {
        self.manager
            .kill_container_token(&self.container_name, token)
            .await;
    }

    pub async fn allow_transient_port(&self, port: u16) -> bool {
        self.manager
            .add_transient_port(&self.project_id, port)
            .await
            .is_ok()
    }

    pub async fn release_transient_port(&self, port: u16) {
        self.manager
            .remove_transient_port(&self.project_id, port)
            .await;
    }
}

impl ProjectEnvManager {
    pub fn new(config: ProjectEnvConfig) -> Self {
        let persisted = load_persisted_enabled(&config.state_path);
        let mut projects = HashMap::new();
        for project_id in &persisted {
            let container_name = container_name_for(&config.container_prefix, project_id).ok();
            projects.insert(
                project_id.clone(),
                ProjectState {
                    enabled: true,
                    status: EnvStatus::Creating,
                    reason: None,
                    container_name,
                    ..ProjectState::default()
                },
            );
        }
        let ip6tables_program = derive_ip6tables_program(&config.iptables_program);
        Self {
            config: std::sync::RwLock::new(config),
            ip6tables_program: std::sync::RwLock::new(ip6tables_program),
            state: Mutex::new(ManagerState {
                projects,
                persisted_enabled: persisted,
            }),
            project_locks: Mutex::new(HashMap::new()),
            build: Arc::new(build::BuildManager::new()),
        }
    }

    fn ip6tables_program(&self) -> String {
        self.ip6tables_program
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn set_ip6tables_program(&self, program: &str) {
        *self
            .ip6tables_program
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = program.to_string();
    }

    pub fn config_snapshot(&self) -> ProjectEnvConfig {
        self.config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn update_runtime_config(&self, enabled: bool, image: String, idle_minutes: u64) {
        let mut config = self
            .config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        config.enabled = enabled;
        config.image = image;
        config.idle_minutes = idle_minutes;
    }

    pub fn set_platform_ports(&self, ports: Vec<u16>) {
        self.config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .platform_ports = ports;
    }

    pub fn docker_program(&self) -> String {
        self.config_snapshot().docker_program
    }

    pub fn exec_shell_args(&self) -> Vec<String> {
        self.config_snapshot().exec_shell
    }

    fn state_snapshot(&self, project_id: &str) -> Option<ProjectState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .projects
            .get(project_id)
            .cloned()
    }

    fn with_state_mut<R>(&self, project_id: &str, f: impl FnOnce(&mut ProjectState) -> R) -> Option<R> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.projects.get_mut(project_id).map(f)
    }

    fn set_state(&self, project_id: &str, state: ProjectState) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.projects.insert(project_id.to_string(), state);
    }

    pub fn is_enabled(&self, project_id: &str) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .projects
            .get(project_id)
            .is_some_and(|state| state.enabled)
    }

    fn set_enabled_persisted(&self, project_id: &str, enabled: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if enabled {
            guard.persisted_enabled.insert(project_id.to_string());
        } else {
            guard.persisted_enabled.remove(project_id);
        }
        let ids: Vec<String> = guard.persisted_enabled.iter().cloned().collect();
        let config = self.config_snapshot();
        drop(guard);
        persist_enabled_ids(&config.state_path, &ids);
    }

    fn project_lock(&self, project_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .project_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            locks
                .entry(project_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    pub fn status(&self, project_id: &str) -> ProjectEnvStatus {
        match self.state_snapshot(project_id) {
            Some(state) => state.to_status(project_id),
            None => ProjectEnvStatus {
                project_id: project_id.to_string(),
                enabled: false,
                status: EnvStatus::NotEnabled,
                reason: None,
                container_name: container_name_for(
                    &self.config_snapshot().container_prefix,
                    project_id,
                )
                .ok(),
                last_executed_at_ms: None,
            },
        }
    }

    pub fn enabled_project_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .projects
            .values()
            .filter(|state| state.enabled)
            .count()
    }

    async fn docker_probe(&self, client: &DockerClient) -> Result<HostLimitSupport, String> {
        client.info_json().await.map(|(_, support)| support)
    }

    /// Register a newly created project. `requested` is the optional `env_enabled` field from
    /// the create request; when absent the environment is enabled only if the global switch is
    /// on and the base image exists.
    pub async fn register_new_project(
        self: &Arc<Self>,
        project_id: &str,
        cwd: &Path,
        scope: Option<&ScopePolicy>,
        requested: Option<bool>,
    ) -> Result<ProjectEnvStatus, ProjectEnvError> {
        validate_project_id(project_id)?;
        let config = self.config_snapshot();
        let container_name = container_name_for(&config.container_prefix, project_id)?;
        if !config.enabled {
            let reason = "容器环境已在配置中关闭（project_env_enabled=false）".to_string();
            self.set_state(
                project_id,
                ProjectState {
                    enabled: false,
                    status: EnvStatus::NotEnabled,
                    reason: Some(reason),
                    container_name: Some(container_name),
                    cwd: Some(cwd.to_path_buf()),
                    scope: scope.cloned(),
                    ..ProjectState::default()
                },
            );
            return Ok(self.status(project_id));
        }
        if requested == Some(false) {
            let reason = "创建项目时未启用容器环境".to_string();
            self.set_state(
                project_id,
                ProjectState {
                    enabled: false,
                    status: EnvStatus::NotEnabled,
                    reason: Some(reason),
                    container_name: Some(container_name),
                    cwd: Some(cwd.to_path_buf()),
                    scope: scope.cloned(),
                    ..ProjectState::default()
                },
            );
            return Ok(self.status(project_id));
        }
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let probe = self.docker_probe(&client).await;
        let image_exists = match &probe {
            Ok(_) => client.image_exists(&config.image).await,
            Err(_) => Ok(false),
        };
        let explicit = requested == Some(true);
        match (probe, image_exists) {
            (Ok(_), Ok(true)) => {
                self.set_state(
                    project_id,
                    ProjectState {
                        enabled: true,
                        status: EnvStatus::Creating,
                        reason: None,
                        container_name: Some(container_name),
                        cwd: Some(cwd.to_path_buf()),
                        scope: scope.cloned(),
                        last_activity_at_ms: Some(now_unix_ms()),
                        ..ProjectState::default()
                    },
                );
                self.set_enabled_persisted(project_id, true);
                let manager = Arc::clone(self);
                let id = project_id.to_string();
                let cwd = cwd.to_path_buf();
                let scope = scope.cloned();
                tokio::spawn(async move {
                    let _ = manager.create_or_start_project(&id, &cwd, scope.as_ref()).await;
                });
                Ok(self.status(project_id))
            }
            (Ok(_), Ok(false)) => {
                let reason = format!("基础镜像尚未构建：{}", config.image);
                self.set_state(
                    project_id,
                    ProjectState {
                        enabled: explicit,
                        status: EnvStatus::Unavailable,
                        reason: Some(reason),
                        container_name: Some(container_name),
                        cwd: Some(cwd.to_path_buf()),
                        scope: scope.cloned(),
                        ..ProjectState::default()
                    },
                );
                if explicit {
                    self.set_enabled_persisted(project_id, true);
                }
                Ok(self.status(project_id))
            }
            (Ok(_), Err(err)) => {
                let reason = format!("Docker 不可用：{err}");
                self.set_state(
                    project_id,
                    ProjectState {
                        enabled: explicit,
                        status: EnvStatus::Unavailable,
                        reason: Some(reason),
                        container_name: Some(container_name),
                        cwd: Some(cwd.to_path_buf()),
                        scope: scope.cloned(),
                        ..ProjectState::default()
                    },
                );
                if explicit {
                    self.set_enabled_persisted(project_id, true);
                }
                Ok(self.status(project_id))
            }
            (Err(err), _) => {
                let reason = format!("Docker 不可用：{err}");
                self.set_state(
                    project_id,
                    ProjectState {
                        enabled: explicit,
                        status: EnvStatus::Unavailable,
                        reason: Some(reason),
                        container_name: Some(container_name),
                        cwd: Some(cwd.to_path_buf()),
                        scope: scope.cloned(),
                        ..ProjectState::default()
                    },
                );
                if explicit {
                    self.set_enabled_persisted(project_id, true);
                }
                Ok(self.status(project_id))
            }
        }
    }

    /// Effective uid/gid of the running host service process. Used only for the idmapped
    /// workspace mount (host files created by container uid 1000 stay owned by the service
    /// user); the container itself always runs as the image's unprivileged user 1000:1000.
    fn current_host_uid_gid() -> Result<(u32, u32), ProjectEnvError> {
        #[cfg(unix)]
        {
            if let Some(ids) = uid_gid_from_proc_status() {
                return Ok(ids);
            }
            let read_id = |flag: &str| {
                std::process::Command::new("id")
                    .arg(flag)
                    .output()
                    .ok()
                    .filter(|out| out.status.success())
                    .and_then(|out| String::from_utf8(out.stdout).ok())
                    .and_then(|text| text.trim().parse::<u32>().ok())
            };
            if let (Some(uid), Some(gid)) = (read_id("-u"), read_id("-g")) {
                return Ok((uid, gid));
            }
            Err(ProjectEnvError::Failed(
                "无法确定宿主机当前服务用户的 uid/gid，拒绝创建容器".to_string(),
            ))
        }
        #[cfg(not(unix))]
        {
            Err(ProjectEnvError::Failed(
                "当前平台不支持获取宿主机服务用户的 uid/gid".to_string(),
            ))
        }
    }

    fn prepare_project_workspace(
        &self,
        config: &ProjectEnvConfig,
        project_id: &str,
        cwd: &Path,
    ) -> Result<PathBuf, ProjectEnvError> {
        let (host_uid, host_gid) = Self::current_host_uid_gid()?;
        Ok(workspace::prepare_workspace_mount(
            config, project_id, cwd, host_uid, host_gid,
        ))
    }

    async fn create_or_start_project(
        &self,
        project_id: &str,
        cwd: &Path,
        scope: Option<&ScopePolicy>,
    ) -> Result<(), ProjectEnvError> {
        if !self.is_enabled(project_id) {
            return Ok(());
        }
        let lock = self.project_lock(project_id);
        let _guard = lock.lock().await;
        if !self.is_enabled(project_id) {
            return Ok(());
        }
        self.with_state_mut(project_id, |state| {
            state.status = EnvStatus::Creating;
            state.reason = None;
        });
        let result = self.create_or_start_locked(project_id, cwd, scope).await;
        match result {
            Ok((container_name, network, applied)) => {
                let now = now_unix_ms();
                self.with_state_mut(project_id, |state| {
                    state.enabled = true;
                    state.status = EnvStatus::Running;
                    state.reason = None;
                    state.container_name = Some(container_name);
                    state.network_name = Some(network_name_for(
                        &self.config_snapshot().container_prefix,
                        project_id,
                    ));
                    state.subnet = Some(network.subnet.clone());
                    state.gateway = Some(network.gateway.clone());
                    state.ipv6_subnet = network.ipv6_subnet.clone();
                    state.ipv6_gateway = network.ipv6_gateway.clone();
                    state.bridge = Some(network.bridge.clone());
                    state.input_chain = Some(applied.input_chain.clone());
                    state.rules_active = true;
                    state.cwd = Some(cwd.to_path_buf());
                    state.scope = scope.cloned();
                    state.last_activity_at_ms = Some(now);
                });
                Ok(())
            }
            Err(err) => {
                let status = match &err {
                    ProjectEnvError::Unavailable(_) => EnvStatus::Unavailable,
                    _ => EnvStatus::Failed,
                };
                let reason = err.to_string();
                self.with_state_mut(project_id, |state| {
                    state.status = status;
                    state.reason = Some(reason.clone());
                });
                Err(err)
            }
        }
    }

    async fn create_or_start_locked(
        &self,
        project_id: &str,
        cwd: &Path,
        scope: Option<&ScopePolicy>,
    ) -> Result<(String, NetworkInfo, network::RulesApplied), ProjectEnvError> {
        let config = self.config_snapshot();
        if !config.enabled {
            return Err(ProjectEnvError::Unavailable(
                "容器环境已在配置中关闭（project_env_enabled=false）".to_string(),
            ));
        }
        let ip6tables = self.ip6tables_program();
        network::check_ipv6_firewall(&ip6tables)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!(
                "IPv6 防火墙不可用，拒绝创建项目环境：{err}"
            )))?;
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let support = self
            .docker_probe(&client)
            .await
            .map_err(|err| ProjectEnvError::Unavailable(format!("Docker 不可用：{err}")))?;
        let image_exists = client
            .image_exists(&config.image)
            .await
            .map_err(|err| ProjectEnvError::Unavailable(format!("Docker 不可用：{err}")))?;
        if !image_exists {
            return Err(ProjectEnvError::Unavailable(format!(
                "基础镜像尚未构建：{}",
                config.image
            )));
        }
        if !cwd.is_dir() {
            return Err(ProjectEnvError::Failed(format!(
                "项目工作目录不存在或不是目录：{}",
                cwd.display()
            )));
        }
        let workspace_source = self.prepare_project_workspace(&config, project_id, cwd)?;
        let container_name = container_name_for(&config.container_prefix, project_id)?;
        let net_name = network_name_for(&config.container_prefix, project_id);
        let network = match client
            .network_inspect(&net_name)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("Docker 网络查询失败：{err}")))?
        {
            Some(info) => info,
            None => client
                .create_network(&net_name, project_id)
                .await
                .map_err(|err| ProjectEnvError::Failed(format!("创建项目网络失败：{err}")))?,
        };
        if network.enable_ipv6 {
            tracing::warn!(
                project_id = %project_id,
                network = %net_name,
                "project network reports EnableIPv6=true; IPv6 firewall rules remain enforced"
            );
        }

        let existing = client
            .container_status(&container_name)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("Docker 容器查询失败：{err}")))?;
        let existed = existing.is_some();
        if existing.is_none() {
            let mut args: Vec<String> = vec![
                "create".into(),
                "--name".into(),
                container_name.clone(),
                "--user".into(),
                workspace::CONTAINER_USER.into(),
                "--workdir".into(),
                "/workspace".into(),
                "--volume".into(),
                format!("{}:/workspace:rw", workspace_source.display()),
                "--network".into(),
                net_name.clone(),
                "--add-host".into(),
                "host.docker.internal:host-gateway".into(),
                "--cap-drop".into(),
                "ALL".into(),
                "--security-opt".into(),
                "no-new-privileges:true".into(),
                "--pids-limit".into(),
                CONTAINER_PIDS_LIMIT.to_string(),
                "--read-only".into(),
                "--label".into(),
                format!("oxsy.project_env={project_id}"),
            ];
            for tmpfs in CONTAINER_TMPFS_MOUNTS {
                args.push("--tmpfs".into());
                args.push((*tmpfs).to_string());
            }
            if support.cpu {
                args.push("--cpus".into());
                args.push(DEFAULT_MAX_CPUS.into());
            } else {
                tracing::warn!(project_id = %project_id, "docker info reports no CPU quota support; skipping --cpus limit");
            }
            if support.memory {
                args.push("--memory".into());
                args.push(DEFAULT_MAX_MEMORY.into());
            } else {
                tracing::warn!(project_id = %project_id, "docker info reports no memory limit support; skipping --memory limit");
            }
            args.push(config.image.clone());
            args.push("sh".into());
            args.push("-c".into());
            args.push(CONTAINER_INIT_SCRIPT.into());
            client
                .create_container(&args)
                .await
                .map_err(|err| ProjectEnvError::Failed(format!("创建容器失败：{err}")))?;
        }
        let state_now = client
            .container_status(&container_name)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("Docker 容器查询失败：{err}")))?;
        match state_now.as_deref() {
            Some("running") => {}
            Some("paused") => {
                client
                    .unpause_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("恢复容器失败：{err}")))?;
            }
            Some("created") | Some("exited") | Some("dead") | None => {
                client
                    .start_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("启动容器失败：{err}")))?;
            }
            Some(other) => {
                return Err(ProjectEnvError::Failed(format!(
                    "容器状态异常（{other}），无法启动"
                )));
            }
        }
        self.wait_container_init(&client, &container_name).await;
        let _ = existed;
        let platform_ports = config.platform_ports.clone();
        let applied = match network::apply_rules(
            &config.iptables_program,
            &ip6tables,
            project_id,
            &network,
            scope,
            &platform_ports,
        )
        .await
        {
            Ok(applied) => applied,
            Err(err) => {
                network::cleanup_rules(
                    &config.iptables_program,
                    &ip6tables,
                    project_id,
                    Some(&network.subnet),
                    Some(&network.bridge),
                )
                .await;
                return Err(ProjectEnvError::Failed(format!("应用网络规则失败：{err}")));
            }
        };
        Ok((container_name, network, applied))
    }

    fn record_failure(&self, project_id: &str, err: &ProjectEnvError) -> ProjectEnvStatus {
        let status = match err {
            ProjectEnvError::Unavailable(_) => EnvStatus::Unavailable,
            _ => EnvStatus::Failed,
        };
        let reason = err.to_string();
        self.with_state_mut(project_id, |state| {
            state.status = status;
            state.reason = Some(reason);
        });
        self.status(project_id)
    }

    pub async fn start_project(
        &self,
        project_id: &str,
        cwd: &Path,
        scope: Option<&ScopePolicy>,
    ) -> Result<ProjectEnvStatus, ProjectEnvError> {
        validate_project_id(project_id)?;
        let Some(state) = self.state_snapshot(project_id) else {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        };
        if !state.enabled {
            return Err(ProjectEnvError::NotEnabled(state.reason.unwrap_or_else(|| {
                "project environment is not enabled".to_string()
            })));
        }
        let lock = self.project_lock(project_id);
        let _guard = lock.lock().await;
        let current = self.state_snapshot(project_id);
        if current.as_ref().is_none_or(|state| !state.enabled) {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        }
        if current.as_ref().is_some_and(|state| state.status == EnvStatus::Running) {
            return Ok(self.status(project_id));
        }
        let result = self.create_or_start_locked(project_id, cwd, scope).await;
        match result {
            Ok((container_name, network, applied)) => {
                let now = now_unix_ms();
                self.with_state_mut(project_id, |state| {
                    state.status = EnvStatus::Running;
                    state.reason = None;
                    state.container_name = Some(container_name);
                    state.subnet = Some(network.subnet.clone());
                    state.gateway = Some(network.gateway.clone());
                    state.bridge = Some(network.bridge.clone());
                    state.input_chain = Some(applied.input_chain.clone());
                    state.rules_active = true;
                    state.cwd = Some(cwd.to_path_buf());
                    state.scope = scope.cloned();
                    state.last_activity_at_ms = Some(now);
                });
                Ok(self.status(project_id))
            }
            Err(err) => {
                self.record_failure(project_id, &err);
                Err(err)
            }
        }
    }

    pub async fn stop_project(&self, project_id: &str) -> Result<ProjectEnvStatus, ProjectEnvError> {
        validate_project_id(project_id)?;
        let Some(state) = self.state_snapshot(project_id) else {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        };
        if !state.enabled {
            return Err(ProjectEnvError::NotEnabled(state.reason.unwrap_or_else(|| {
                "project environment is not enabled".to_string()
            })));
        }
        let lock = self.project_lock(project_id);
        let _guard = lock.lock().await;
        let state = self.state_snapshot(project_id).ok_or_else(|| {
            ProjectEnvError::NotEnabled("project environment is not enabled".to_string())
        })?;
        if !state.enabled {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        }
        if state.status == EnvStatus::Paused {
            return Ok(self.status(project_id));
        }
        if state.status != EnvStatus::Running {
            return Err(ProjectEnvError::Conflict(format!(
                "project environment is not running (status: {:?})",
                state.status
            )));
        }
        let config = self.config_snapshot();
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let container_name = state
            .container_name
            .clone()
            .or_else(|| container_name_for(&config.container_prefix, project_id).ok())
            .ok_or_else(|| ProjectEnvError::Internal("missing container name".to_string()))?;
        client
            .pause_container(&container_name)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("暂停容器失败：{err}")))?;
        let now = now_unix_ms();
        self.with_state_mut(project_id, |state| {
            state.status = EnvStatus::Paused;
            state.reason = None;
            state.last_activity_at_ms = Some(now);
        });
        Ok(self.status(project_id))
    }

    pub async fn restart_project(
        &self,
        project_id: &str,
        cwd: &Path,
        scope: Option<&ScopePolicy>,
    ) -> Result<ProjectEnvStatus, ProjectEnvError> {
        validate_project_id(project_id)?;
        let Some(state) = self.state_snapshot(project_id) else {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        };
        if !state.enabled {
            return Err(ProjectEnvError::NotEnabled(state.reason.unwrap_or_else(|| {
                "project environment is not enabled".to_string()
            })));
        }
        let lock = self.project_lock(project_id);
        let _guard = lock.lock().await;
        let state = self.state_snapshot(project_id).ok_or_else(|| {
            ProjectEnvError::NotEnabled("project environment is not enabled".to_string())
        })?;
        if !state.enabled {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        }
        let config = self.config_snapshot();
        let ip6tables = self.ip6tables_program();
        if let Err(err) = network::check_ipv6_firewall(&ip6tables).await {
            let err = ProjectEnvError::Failed(format!(
                "IPv6 防火墙不可用，拒绝重启项目环境：{err}"
            ));
            self.record_failure(project_id, &err);
            return Err(err);
        }
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let support = self
            .docker_probe(&client)
            .await
            .map_err(|err| ProjectEnvError::Unavailable(format!("Docker 不可用：{err}")))?;
        let _ = support;
        let image_exists = client
            .image_exists(&config.image)
            .await
            .map_err(|err| ProjectEnvError::Unavailable(format!("Docker 不可用：{err}")))?;
        if !image_exists {
            let err = ProjectEnvError::Unavailable(format!(
                "基础镜像尚未构建：{}",
                config.image
            ));
            self.record_failure(project_id, &err);
            return Err(err);
        }
        if let Err(err) = self.prepare_project_workspace(&config, project_id, cwd) {
            self.record_failure(project_id, &err);
            return Err(err);
        }
        let container_name = state
            .container_name
            .clone()
            .or_else(|| container_name_for(&config.container_prefix, project_id).ok())
            .ok_or_else(|| ProjectEnvError::Internal("missing container name".to_string()))?;
        let net_name = network_name_for(&config.container_prefix, project_id);
        let network = match client
            .network_inspect(&net_name)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("Docker 网络查询失败：{err}")))?
        {
            Some(info) => info,
            None => client
                .create_network(&net_name, project_id)
                .await
                .map_err(|err| ProjectEnvError::Failed(format!("创建项目网络失败：{err}")))?,
        };
        let existing = client
            .container_status(&container_name)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("Docker 容器查询失败：{err}")))?;
        match existing.as_deref() {
            None => {
                let result = self.create_or_start_locked(project_id, cwd, scope).await;
                if let Err(err) = &result {
                    self.record_failure(project_id, err);
                    return Err(err.clone());
                }
            }
            Some("paused") => {
                client
                    .unpause_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("恢复容器失败：{err}")))?;
                client
                    .restart_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("重启容器失败：{err}")))?;
            }
            Some(_) => {
                client
                    .restart_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("重启容器失败：{err}")))?;
            }
        }
        self.wait_container_init(&client, &container_name).await;
        let platform_ports = config.platform_ports.clone();
        let applied = match network::apply_rules(
            &config.iptables_program,
            &ip6tables,
            project_id,
            &network,
            scope,
            &platform_ports,
        )
        .await
        {
            Ok(applied) => applied,
            Err(err) => {
                network::cleanup_rules(
                    &config.iptables_program,
                    &ip6tables,
                    project_id,
                    Some(&network.subnet),
                    Some(&network.bridge),
                )
                .await;
                let err = ProjectEnvError::Failed(format!("应用网络规则失败：{err}"));
                self.record_failure(project_id, &err);
                return Err(err);
            }
        };
        let now = now_unix_ms();
        self.with_state_mut(project_id, |state| {
            state.status = EnvStatus::Running;
            state.reason = None;
            state.container_name = Some(container_name);
            state.network_name = Some(net_name);
            state.subnet = Some(network.subnet.clone());
            state.gateway = Some(network.gateway.clone());
            state.ipv6_subnet = network.ipv6_subnet.clone();
            state.ipv6_gateway = network.ipv6_gateway.clone();
            state.bridge = Some(network.bridge.clone());
            state.input_chain = Some(applied.input_chain.clone());
            state.rules_active = true;
            state.cwd = Some(cwd.to_path_buf());
            state.scope = scope.cloned();
            state.last_activity_at_ms = Some(now);
        });
        Ok(self.status(project_id))
    }

    pub async fn remove_project(&self, project_id: &str) -> Result<(), ProjectEnvError> {
        validate_project_id(project_id)?;
        let lock = self.project_lock(project_id);
        let _guard = lock.lock().await;
        let Some(state) = self.state_snapshot(project_id) else {
            workspace::cleanup_workspace_mount(&self.config_snapshot(), project_id);
            return Ok(());
        };
        let config = self.config_snapshot();
        let should_cleanup_rules = state.subnet.is_some()
            || state.bridge.is_some()
            || state.rules_active
            || matches!(
                state.status,
                EnvStatus::Creating | EnvStatus::Running | EnvStatus::Paused | EnvStatus::Failed
            );
        if should_cleanup_rules {
            network::cleanup_rules(
                &config.iptables_program,
                &self.ip6tables_program(),
                project_id,
                state.subnet.as_deref(),
                state.bridge.as_deref(),
            )
            .await;
        }
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let may_have_docker_objects = state.subnet.is_some()
            || state.rules_active
            || matches!(
                state.status,
                EnvStatus::Creating | EnvStatus::Running | EnvStatus::Paused | EnvStatus::Failed
            )
            || (state.enabled && state.status != EnvStatus::Unavailable);
        let mut first_error: Option<String> = None;
        if may_have_docker_objects {
            let container_name = state
                .container_name
                .clone()
                .or_else(|| container_name_for(&config.container_prefix, project_id).ok());
            if let Some(container_name) = container_name
                && let Err(err) = client.remove_container_force(&container_name).await
            {
                tracing::warn!(project_id = %project_id, %err, "failed to remove project container");
                first_error = Some(err);
            }
            let net_name = state
                .network_name
                .clone()
                .unwrap_or_else(|| network_name_for(&config.container_prefix, project_id));
            if let Err(err) = client.remove_network(&net_name).await {
                tracing::warn!(project_id = %project_id, %err, "failed to remove project network");
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        workspace::cleanup_workspace_mount(&config, project_id);
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.projects.remove(project_id);
            let removed_persisted = guard.persisted_enabled.remove(project_id);
            if removed_persisted {
                let ids: Vec<String> = guard.persisted_enabled.iter().cloned().collect();
                drop(guard);
                persist_enabled_ids(&config.state_path, &ids);
            }
        }
        if let Some(err) = first_error {
            Err(ProjectEnvError::Internal(err))
        } else {
            Ok(())
        }
    }

    pub async fn container_logs(&self, project_id: &str) -> Result<ProjectEnvLogs, ProjectEnvError> {
        validate_project_id(project_id)?;
        let Some(state) = self.state_snapshot(project_id) else {
            return Err(ProjectEnvError::NotEnabled(
                "project environment is not enabled".to_string(),
            ));
        };
        if !state.enabled {
            return Err(ProjectEnvError::NotEnabled(state.reason.unwrap_or_else(|| {
                "project environment is not enabled".to_string()
            })));
        }
        let config = self.config_snapshot();
        let container_name = state
            .container_name
            .or_else(|| container_name_for(&config.container_prefix, project_id).ok())
            .ok_or_else(|| ProjectEnvError::Internal("missing container name".to_string()))?;
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let lines = client
            .logs_tail(&container_name, 200)
            .await
            .map_err(|err| ProjectEnvError::Failed(format!("读取容器日志失败：{err}")))?;
        let count = lines.len();
        Ok(ProjectEnvLogs { project_id: project_id.to_string(), container_name, lines, count })
    }

    pub async fn global_status(&self) -> ProjectEnvGlobalStatus {
        let config = self.config_snapshot();
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let enabled_projects = self.enabled_project_count();
        match self.docker_probe(&client).await {
            Err(err) => ProjectEnvGlobalStatus {
                docker_available: false,
                reason: Some(format!("Docker 不可用：{err}")),
                image: config.image,
                image_built: false,
                enabled_projects,
            },
            Ok(_) => match client.image_exists(&config.image).await {
                Ok(built) => ProjectEnvGlobalStatus {
                    docker_available: true,
                    reason: if built {
                        None
                    } else {
                        Some(format!("基础镜像尚未构建：{}", config.image))
                    },
                    image: config.image,
                    image_built: built,
                    enabled_projects,
                },
                Err(err) => ProjectEnvGlobalStatus {
                    docker_available: false,
                    reason: Some(format!("Docker 不可用：{err}")),
                    image: config.image,
                    image_built: false,
                    enabled_projects,
                },
            },
        }
    }

    pub async fn start_build(&self) -> Result<BuildTask, ProjectEnvError> {
        let config = self.config_snapshot();
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        self.docker_probe(&client)
            .await
            .map_err(|err| ProjectEnvError::Unavailable(format!("Docker 不可用：{err}")))?;
        let task = self.build.begin(
            &config.image,
            &config.dockerfile_path,
            &config.build_context_dir,
        )?;
        build::spawn_build(
            Arc::clone(&self.build),
            task.task_id.clone(),
            config.docker_program,
            config.docker_config_dir,
            config.image,
            config.dockerfile_path,
            config.build_context_dir,
        );
        Ok(task)
    }

    pub fn build_task(&self, task_id: &str) -> Result<BuildTask, ProjectEnvError> {
        self.build.get(task_id).ok_or_else(|| {
            ProjectEnvError::BuildNotFound(format!("build task not found: {task_id}"))
        })
    }

    fn mark_executed(&self, project_id: &str) {
        let now = now_unix_ms();
        self.with_state_mut(project_id, |state| {
            state.last_executed_at_ms = Some(now);
            state.last_activity_at_ms = Some(now);
        });
    }

    async fn add_transient_port(&self, project_id: &str, port: u16) -> Result<(), String> {
        let Some(state) = self.state_snapshot(project_id) else {
            return Ok(());
        };
        if !state.rules_active {
            return Ok(());
        }
        let Some(chain) = state.input_chain else {
            return Ok(());
        };
        let config = self.config_snapshot();
        network::add_transient_port(&config.iptables_program, &chain, port).await
    }

    async fn remove_transient_port(&self, project_id: &str, port: u16) {
        let Some(state) = self.state_snapshot(project_id) else {
            return;
        };
        let Some(chain) = state.input_chain else {
            return;
        };
        let config = self.config_snapshot();
        network::remove_transient_port(&config.iptables_program, &chain, port).await;
    }

    async fn kill_container_token(&self, container_name: &str, token: &str) {
        let config = self.config_snapshot();
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let script = "for d in /proc/[0-9]*; do if tr '\\0' '\\n' < \"$d/environ\" 2>/dev/null | grep -q \"OXSY_EXEC_TOKEN=$1\"; then kill -9 \"${d#/proc/}\" 2>/dev/null; fi; done";
        let _ = client
            .run(
                &["exec", container_name, "sh", "-c", script, "sh", token],
                STATUS_TIMEOUT,
            )
            .await;
    }

    /// Wait briefly for the container init script to finish preparing writable home dirs
    /// (nuclei config, dirsearch reports, etc.) before reporting the environment ready.
    async fn wait_container_init(&self, client: &DockerClient, container_name: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(out) = client
                .run(
                    &[
                        "exec",
                        container_name,
                        "test",
                        "-f",
                        "/home/oxsy/.config/nuclei/config.yaml",
                    ],
                    STATUS_TIMEOUT,
                )
                .await
                && out.success
            {
                return;
            }
            if Instant::now() >= deadline {
                tracing::warn!(
                    container = %container_name,
                    "container init script readiness check timed out"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// If `project_id` belongs to an enabled environment, return the running container target.
    /// Enabling/creation states are waited for (up to the configured timeout).
    async fn ensure_exec_target(
        &self,
        project_id: &str,
        cwd: &Path,
        scope: Option<&ScopePolicy>,
    ) -> Result<Option<String>, ProjectEnvError> {
        validate_project_id(project_id)?;
        let Some(state) = self.state_snapshot(project_id) else {
            return Ok(None);
        };
        if !state.enabled {
            return Ok(None);
        }
        if state.status == EnvStatus::NotEnabled {
            return Ok(None);
        }
        if state.status == EnvStatus::Creating {
            let timeout = self.config_snapshot().exec_ready_timeout;
            let deadline = Instant::now() + timeout;
            loop {
                if Instant::now() >= deadline {
                    return Err(ProjectEnvError::Unavailable(format!(
                        "project environment is not ready after {}s (container is still being created)",
                        timeout.as_secs()
                    )));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                let Some(current) = self.state_snapshot(project_id) else {
                    return Ok(None);
                };
                match current.status {
                    EnvStatus::Creating => continue,
                    EnvStatus::Running | EnvStatus::Paused => break,
                    EnvStatus::NotEnabled => return Ok(None),
                    EnvStatus::Failed => {
                        return Err(ProjectEnvError::Failed(
                            current.reason.unwrap_or_else(|| "project environment failed".to_string()),
                        ));
                    }
                    EnvStatus::Unavailable => {
                        return Err(ProjectEnvError::Unavailable(
                            current.reason.unwrap_or_else(|| "project environment unavailable".to_string()),
                        ));
                    }
                }
            }
        }
        let current = self.state_snapshot(project_id).ok_or_else(|| {
            ProjectEnvError::NotEnabled("project environment is not enabled".to_string())
        })?;
        match current.status {
            EnvStatus::Failed => {
                return Err(ProjectEnvError::Failed(
                    current.reason.unwrap_or_else(|| "project environment failed".to_string()),
                ));
            }
            EnvStatus::Unavailable => {
                return Err(ProjectEnvError::Unavailable(
                    current.reason.unwrap_or_else(|| "project environment unavailable".to_string()),
                ));
            }
            EnvStatus::NotEnabled => return Ok(None),
            EnvStatus::Running | EnvStatus::Paused | EnvStatus::Creating => {}
        }
        let lock = self.project_lock(project_id);
        let _guard = lock.lock().await;
        let Some(mut state) = self.state_snapshot(project_id) else {
            return Ok(None);
        };
        if !state.enabled {
            return Ok(None);
        }
        let config = self.config_snapshot();
        let client = DockerClient::with_config_dir(&config.docker_program, config.docker_config_dir.clone());
        let container_name = state
            .container_name
            .clone()
            .or_else(|| container_name_for(&config.container_prefix, project_id).ok())
            .ok_or_else(|| ProjectEnvError::Internal("missing container name".to_string()))?;
        let status = client
            .container_status(&container_name)
            .await
            .map_err(|err| ProjectEnvError::Unavailable(format!("Docker 不可用：{err}")))?;
        match status.as_deref() {
            Some("running") => {
                if state.status != EnvStatus::Running {
                    state.status = EnvStatus::Running;
                    state.reason = None;
                    self.set_state(project_id, state);
                }
            }
            Some("paused") => {
                client
                    .unpause_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("恢复容器失败：{err}")))?;
                state.status = EnvStatus::Running;
                state.reason = None;
                let now = now_unix_ms();
                state.last_activity_at_ms = Some(now);
                self.set_state(project_id, state);
            }
            Some("created") | Some("exited") | Some("dead") => {
                let ip6tables = self.ip6tables_program();
                network::check_ipv6_firewall(&ip6tables)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!(
                        "IPv6 防火墙不可用，拒绝启动容器：{err}"
                    )))?;
                let start_cwd = if cwd.as_os_str().is_empty() {
                    state.cwd.clone().unwrap_or_else(|| PathBuf::from("/"))
                } else {
                    cwd.to_path_buf()
                };
                self.prepare_project_workspace(&config, project_id, &start_cwd)?;
                client
                    .start_container(&container_name)
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("启动容器失败：{err}")))?;
                self.wait_container_init(&client, &container_name).await;
                let platform_ports = config.platform_ports.clone();
                if let Some(network) = self.network_info_from_state(&state) {
                    let applied = network::apply_rules(
                        &config.iptables_program,
                        &ip6tables,
                        project_id,
                        &network,
                        scope.or(state.scope.as_ref()),
                        &platform_ports,
                    )
                    .await
                    .map_err(|err| ProjectEnvError::Failed(format!("应用网络规则失败：{err}")))?;
                    state.input_chain = Some(applied.input_chain);
                    state.rules_active = true;
                }
                state.status = EnvStatus::Running;
                state.reason = None;
                let now = now_unix_ms();
                state.last_activity_at_ms = Some(now);
                self.set_state(project_id, state);
            }
            None => {
                let effective_scope = scope.cloned().or_else(|| state.scope.clone());
                let cwd = if cwd.as_os_str().is_empty() {
                    state.cwd.clone().unwrap_or_else(|| PathBuf::from("/"))
                } else {
                    cwd.to_path_buf()
                };
                let result = self
                    .create_or_start_locked(project_id, &cwd, effective_scope.as_ref())
                    .await;
                match result {
                    Ok((name, network, applied)) => {
                        let now = now_unix_ms();
                        let mut next = self.state_snapshot(project_id).unwrap_or(state);
                        next.enabled = true;
                        next.status = EnvStatus::Running;
                        next.reason = None;
                        next.container_name = Some(name);
                        next.network_name = Some(network_name_for(
                            &config.container_prefix,
                            project_id,
                        ));
                        next.subnet = Some(network.subnet);
                        next.gateway = Some(network.gateway);
                        next.ipv6_subnet = network.ipv6_subnet;
                        next.ipv6_gateway = network.ipv6_gateway;
                        next.bridge = Some(network.bridge);
                        next.input_chain = Some(applied.input_chain);
                        next.rules_active = true;
                        next.cwd = Some(cwd);
                        next.scope = effective_scope;
                        next.last_activity_at_ms = Some(now);
                        self.set_state(project_id, next);
                    }
                    Err(err) => {
                        self.record_failure(project_id, &err);
                        return Err(err);
                    }
                }
            }
            Some(other) => {
                return Err(ProjectEnvError::Failed(format!(
                    "container is not running (status: {other})"
                )));
            }
        }
        Ok(Some(container_name))
    }

    fn network_info_from_state(&self, state: &ProjectState) -> Option<NetworkInfo> {
        let subnet = state.subnet.clone()?;
        let gateway = state.gateway.clone().unwrap_or_default();
        let bridge = state.bridge.clone()?;
        Some(NetworkInfo {
            subnet,
            gateway,
            bridge,
            ipv6_subnet: state.ipv6_subnet.clone(),
            ipv6_gateway: state.ipv6_gateway.clone(),
            enable_ipv6: state.ipv6_subnet.is_some(),
        })
    }

    pub async fn sweep_idle_once(&self, now_ms: u64) {
        let config = self.config_snapshot();
        if config.idle_minutes == 0 {
            return;
        }
        let threshold = config.idle_minutes.saturating_mul(60_000);
        let candidates: Vec<String> = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .projects
                .iter()
                .filter(|(_, state)| {
                    state.enabled
                        && state.status == EnvStatus::Running
                        && state
                            .last_activity_at_ms
                            .is_some_and(|last| now_ms.saturating_sub(last) >= threshold)
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        for project_id in candidates {
            if let Err(err) = self.stop_project(&project_id).await {
                tracing::warn!(%project_id, %err, "failed to auto-pause idle project environment");
            }
        }
    }

    pub fn spawn_idle_sweeper(self: &Arc<Self>) {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                manager.sweep_idle_once(now_unix_ms()).await;
            }
        });
    }

    /// Ensure every enabled project container is running and its network rules are applied.
    /// Failures are isolated per project.
    pub async fn reconcile_startup(
        &self,
        projects: Vec<(String, PathBuf, Option<ScopePolicy>)>,
    ) {
        for (project_id, cwd, scope) in projects {
            if !self.is_enabled(&project_id) {
                continue;
            }
            let lock = self.project_lock(&project_id);
            let _guard = lock.lock().await;
            let result = self
                .create_or_start_locked(&project_id, &cwd, scope.as_ref())
                .await;
            match result {
                Ok((container_name, network, applied)) => {
                    let now = now_unix_ms();
                    self.with_state_mut(&project_id, |state| {
                        state.enabled = true;
                        state.status = EnvStatus::Running;
                        state.reason = None;
                        state.container_name = Some(container_name);
                        state.network_name = Some(network_name_for(
                            &self.config_snapshot().container_prefix,
                            &project_id,
                        ));
                        state.subnet = Some(network.subnet);
                        state.gateway = Some(network.gateway);
                        state.ipv6_subnet = network.ipv6_subnet;
                        state.ipv6_gateway = network.ipv6_gateway;
                        state.bridge = Some(network.bridge);
                        state.input_chain = Some(applied.input_chain);
                        state.rules_active = true;
                        state.cwd = Some(cwd);
                        state.scope = scope;
                        state.last_activity_at_ms = Some(now);
                    });
                }
                Err(err) => {
                    let status = match &err {
                        ProjectEnvError::Unavailable(_) => EnvStatus::Unavailable,
                        _ => EnvStatus::Failed,
                    };
                    tracing::warn!(%project_id, %err, "project environment startup reconcile failed");
                    self.with_state_mut(&project_id, |state| {
                        state.status = status;
                        state.reason = Some(err.to_string());
                    });
                }
            }
        }
    }

    pub fn spawn_startup_reconcile(
        self: &Arc<Self>,
        projects: Vec<(String, PathBuf, Option<ScopePolicy>)>,
    ) {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            manager.reconcile_startup(projects).await;
        });
    }
}

fn load_persisted_enabled(path: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        tracing::warn!(path = %path.display(), "invalid project_env.json; starting clean");
        return out;
    };
    if let Some(items) = value.get("enabled_projects").and_then(serde_json::Value::as_array) {
        for item in items {
            if let Some(id) = item.as_str()
                && validate_project_id(id).is_ok()
            {
                out.insert(id.to_string());
            }
        }
    }
    out
}

fn persist_enabled_ids(path: &Path, ids: &[String]) {
    let mut sorted = ids.to_vec();
    sorted.sort();
    let payload = serde_json::json!({
        "version": 1,
        "enabled_projects": sorted,
    });
    let bytes = match serde_json::to_vec_pretty(&payload) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(%err, "failed to serialize project env state");
            return;
        }
    };
    if let Some(parent) = path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            tracing::warn!(path = %parent.display(), %err, "failed to create project env state dir");
            return;
        }
    }
    let tmp = path.with_extension(format!("json.tmp-{}", uuid::Uuid::new_v4().simple()));
    if let Err(err) = std::fs::write(&tmp, &bytes) {
        tracing::warn!(path = %tmp.display(), %err, "failed to write project env state");
        return;
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        tracing::warn!(path = %path.display(), %err, "failed to persist project env state");
    }
}

static GLOBAL_MANAGER: OnceLock<Mutex<Option<Arc<ProjectEnvManager>>>> = OnceLock::new();

fn global_slot() -> &'static Mutex<Option<Arc<ProjectEnvManager>>> {
    GLOBAL_MANAGER.get_or_init(|| Mutex::new(None))
}

pub fn set_global_manager(manager: Arc<ProjectEnvManager>) {
    *global_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(manager);
}

pub fn clear_global_manager() {
    *global_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

pub fn global_manager() -> Option<Arc<ProjectEnvManager>> {
    global_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Resolve whether a bash tool call should execute in a project container.
pub async fn resolve_container_for_exec(
    project_id: Option<&str>,
    cwd: &Path,
    scope: Option<Arc<ScopePolicy>>,
) -> Result<Option<ContainerExecContext>, ProjectEnvError> {
    let Some(project_id) = project_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let Some(manager) = global_manager() else {
        return Ok(None);
    };
    if !manager.is_enabled(project_id) {
        return Ok(None);
    }
    let scope_ref = scope.as_deref();
    match manager.ensure_exec_target(project_id, cwd, scope_ref).await? {
        Some(container_name) => Ok(Some(ContainerExecContext {
            manager,
            project_id: project_id.to_string(),
            container_name,
        })),
        None => Ok(None),
    }
}

/// Kill processes inside a container carrying the given `OXSY_EXEC_TOKEN` environment marker.
pub async fn kill_exec_token(container: &str, token: &str, docker_program: &str) {
    let client = DockerClient::new(docker_program);
    let script = "for d in /proc/[0-9]*; do if tr '\\0' '\\n' < \"$d/environ\" 2>/dev/null | grep -q \"OXSY_EXEC_TOKEN=$1\"; then kill -9 \"${d#/proc/}\" 2>/dev/null; fi; done";
    let _ = client
        .run(
            &["exec", container, "sh", "-c", script, "sh", token],
            STATUS_TIMEOUT,
        )
        .await;
}

#[cfg(test)]
pub(crate) fn global_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

#[cfg(test)]
mod tests;
