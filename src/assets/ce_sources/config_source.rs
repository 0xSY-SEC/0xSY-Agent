//! 测绘平台 Key 的动态配置来源（修改配置后立即生效，无需重启）。
//!
//! * 每次发起查询、每次查询配置状态时都重新读取当前配置，不使用启动时的快照；
//! * 读取方式与 [`Config::load`] 保持一致：用户配置 `<oxsy_home>/settings.json`、项目本地
//!   配置 `<cwd>/.0xsy/settings.json`，再经 [`Config::resolve`] 合并环境变量（含
//!   `OXSY_FOFA_KEY` 等 Key 覆盖）；
//! * 读取失败（文件正在写入、内容不完整、非法 JSON、IO 错误等）时沿用上一次成功读取到的
//!   值，并给出“配置读取失败”的说明；不会 panic，也不会让查询崩溃；
//! * Key 只保存在内存中的脱敏包装里，不会出现在日志、错误信息或模型可见输出中。

use super::{CeError, CePlatform, CePlatformStatus, SecretString, configured_key};
use crate::config::{Config, ConfigError, oxsy_home_dir, read_settings_file};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// 一次成功读取到的四个平台 Key 快照（仅内存保存，`Debug` 脱敏）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CeKeysSnapshot {
    fofa: Option<SecretString>,
    quake: Option<SecretString>,
    yingtu: Option<SecretString>,
    shodan: Option<SecretString>,
}

impl CeKeysSnapshot {
    fn from_config(cfg: &Config) -> Self {
        Self {
            fofa: configured_key(cfg, CePlatform::Fofa).and_then(SecretString::new),
            quake: configured_key(cfg, CePlatform::Quake).and_then(SecretString::new),
            yingtu: configured_key(cfg, CePlatform::Yingtu).and_then(SecretString::new),
            shodan: configured_key(cfg, CePlatform::Shodan).and_then(SecretString::new),
        }
    }

    fn key(&self, platform: CePlatform) -> Option<SecretString> {
        match platform {
            CePlatform::Fofa => self.fofa.clone(),
            CePlatform::Quake => self.quake.clone(),
            CePlatform::Yingtu => self.yingtu.clone(),
            CePlatform::Shodan => self.shodan.clone(),
        }
    }

    fn is_configured(&self, platform: CePlatform) -> bool {
        self.key(platform).is_some()
    }
}

/// 单次 Key 查询结果：当前可用 Key（可能来自上一次成功值）+ 配置读取失败说明。
#[derive(Debug, Clone)]
pub struct KeyLookup {
    key: Option<SecretString>,
    config_error: Option<String>,
    used_fallback: bool,
}

impl KeyLookup {
    pub(crate) fn from_static(key: Option<SecretString>) -> Self {
        Self { key, config_error: None, used_fallback: false }
    }

    pub(crate) fn from_dynamic(
        key: Option<SecretString>,
        config_error: Option<String>,
        used_fallback: bool,
    ) -> Self {
        Self { key, config_error, used_fallback }
    }

    /// 当前是否可用（配置读取失败且沿用旧值时，旧 Key 存在则仍为 true）。
    pub fn is_configured(&self) -> bool {
        self.key.is_some()
    }

    /// 配置读取失败时的说明（不含任何 Key）；读取成功时为 `None`。
    pub fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    /// 当前值是否来自上一次成功读取的配置（本次读取失败）。
    pub fn used_fallback(&self) -> bool {
        self.used_fallback
    }

    /// 解析出可直接用于请求的 Key。缺失时：配置读取失败返回 [`CeError::ConfigLoad`]，
    /// 否则返回 [`CeError::NotConfigured`]。
    pub(crate) fn resolve(&self, platform: CePlatform) -> Result<ResolvedKey, CeError> {
        match &self.key {
            Some(secret) => {
                let exposed = secret.expose().to_string();
                Ok(ResolvedKey {
                    secrets: vec![exposed.clone()],
                    key: exposed,
                    warning: self.config_error.clone(),
                })
            }
            None => Err(match &self.config_error {
                Some(message) => CeError::ConfigLoad { platform, message: message.clone() },
                None => CeError::NotConfigured { platform },
            }),
        }
    }
}

/// 已解析的 Key 与脱敏列表、配置读取失败提示（用于错误消息与结果说明）。
#[derive(Clone)]
pub(crate) struct ResolvedKey {
    pub key: String,
    pub secrets: Vec<String>,
    pub warning: Option<String>,
}

impl fmt::Debug for ResolvedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedKey")
            .field("key", &"<redacted>")
            .field("warning", &self.warning)
            .finish()
    }
}

/// 适配器的 Key 来源：静态注入（测试/嵌入）或按需读取的动态配置。
#[derive(Clone)]
pub(crate) enum CeKeySource {
    Static(Option<SecretString>),
    Dynamic(Arc<CeSettingsSource>),
}

impl CeKeySource {
    pub(crate) fn from_static_key(api_key: Option<String>) -> Self {
        Self::Static(api_key.and_then(SecretString::new))
    }

    pub(crate) fn dynamic(settings: Arc<CeSettingsSource>) -> Self {
        Self::Dynamic(settings)
    }

    pub(crate) fn lookup(&self, platform: CePlatform) -> KeyLookup {
        match self {
            CeKeySource::Static(key) => KeyLookup::from_static(key.clone()),
            CeKeySource::Dynamic(settings) => settings.lookup(platform),
        }
    }
}

impl fmt::Debug for CeKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CeKeySource::Static(key) => f
                .debug_struct("Static")
                .field("configured", &key.is_some())
                .finish(),
            CeKeySource::Dynamic(_) => f.write_str("Dynamic(<settings>)"),
        }
    }
}

#[derive(Default)]
struct SettingsState {
    /// 上一次成功读取到的值（含四个平台全部为 None 的合法状态，例如 Key 被删除后）。
    last_good: Option<CeKeysSnapshot>,
    /// 最近一次读取失败的说明（成功后清空）。
    last_error: Option<String>,
}

struct SettingsRead {
    snapshot: CeKeysSnapshot,
    error: Option<String>,
    used_fallback: bool,
}

/// 动态配置来源。每次 `lookup` / `statuses` / `read` 都重新读取配置文件与环境变量。
pub struct CeSettingsSource {
    cwd: PathBuf,
    user_settings_path: Option<PathBuf>,
    project_settings_path: Option<PathBuf>,
    env_override: Option<HashMap<String, String>>,
    state: Mutex<SettingsState>,
}

impl fmt::Debug for CeSettingsSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CeSettingsSource")
            .field("cwd", &self.cwd)
            .field("user_settings_path", &self.user_settings_path)
            .field("project_settings_path", &self.project_settings_path)
            .field("uses_env_override", &self.env_override.is_some())
            .finish()
    }
}

impl CeSettingsSource {
    /// `cwd` 用于定位项目本地配置 `<cwd>/.0xsy/settings.json`；用户配置每次通过
    /// [`oxsy_home_dir`] 解析（默认 `~/.0xsy/settings.json`，`OXSY_HOME` 可覆盖）。
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            user_settings_path: None,
            project_settings_path: None,
            env_override: None,
            state: Mutex::new(SettingsState::default()),
        }
    }

    /// 使用当前工作目录创建（与 `Config::load(cwd)` 的路径规则一致）。
    pub fn from_env() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::new(cwd)
    }

    /// 指定用户配置文件的读取路径（测试/嵌入使用；默认使用 `<oxsy_home>/settings.json`）。
    pub fn with_user_settings_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.user_settings_path = Some(path.into());
        self
    }

    /// 指定项目本地配置的读取路径（测试/嵌入使用；默认 `<cwd>/.0xsy/settings.json`）。
    pub fn with_project_settings_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.project_settings_path = Some(path.into());
        self
    }

    /// 注入环境变量映射（测试使用；默认每次读取进程环境变量）。
    pub fn with_env_map(mut self, env: HashMap<String, String>) -> Self {
        self.env_override = Some(env);
        self
    }

    pub fn cwd(&self) -> &std::path::Path {
        &self.cwd
    }

    fn user_settings_path(&self) -> Option<PathBuf> {
        match &self.user_settings_path {
            Some(path) => Some(path.clone()),
            None => oxsy_home_dir().map(|home| home.join("settings.json")),
        }
    }

    fn project_settings_path(&self) -> PathBuf {
        match &self.project_settings_path {
            Some(path) => path.clone(),
            None => self.cwd.join(".0xsy").join("settings.json"),
        }
    }

    /// 从磁盘与环境变量读取当前配置（与 `Config::load` 相同的来源与合并顺序）。
    fn read_from_disk(&self) -> Result<CeKeysSnapshot, ConfigError> {
        let user = match self.user_settings_path() {
            Some(path) => read_settings_file(&path)?,
            None => None,
        };
        let project = read_settings_file(&self.project_settings_path())?;
        let cfg = match &self.env_override {
            Some(vars) => Config::resolve(&self.cwd, user.as_ref(), project.as_ref(), |name| {
                vars.get(name).cloned()
            })?,
            None => Config::resolve(&self.cwd, user.as_ref(), project.as_ref(), |name| {
                std::env::var(name).ok()
            })?,
        };
        Ok(CeKeysSnapshot::from_config(&cfg))
    }

    /// 按需重新读取；失败时沿用上一次成功读取的值并生成说明。
    fn read(&self) -> SettingsRead {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match self.read_from_disk() {
            Ok(snapshot) => {
                guard.last_good = Some(snapshot.clone());
                guard.last_error = None;
                SettingsRead { snapshot, error: None, used_fallback: false }
            }
            Err(err) => {
                let fallback_available = guard.last_good.is_some();
                let message = describe_config_error(&err, fallback_available);
                let snapshot = guard.last_good.clone().unwrap_or_default();
                guard.last_error = Some(message.clone());
                SettingsRead { snapshot, error: Some(message), used_fallback: fallback_available }
            }
        }
    }

    /// 读取某个平台当前的 Key 状态（每次调用都重新读取配置）。
    pub fn lookup(&self, platform: CePlatform) -> KeyLookup {
        let read = self.read();
        KeyLookup::from_dynamic(
            read.snapshot.key(platform),
            read.error,
            read.used_fallback,
        )
    }

    /// 读取四个平台当前配置状态（每次调用都重新读取配置，含配置读取失败说明，不含 Key）。
    pub fn statuses(&self) -> Vec<CePlatformStatus> {
        let read = self.read();
        CePlatform::ALL
            .into_iter()
            .map(|platform| platform_status(platform, &read.snapshot, read.error.clone()))
            .collect()
    }

    /// 最近一次读取失败说明（不重新读取配置）；读取成功时为 `None`。
    pub fn last_error(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .last_error
            .clone()
    }

    /// 当前是否已为某平台配置 Key（每次调用都重新读取配置）。
    pub fn is_configured(&self, platform: CePlatform) -> bool {
        self.lookup(platform).is_configured()
    }
}

fn platform_status(
    platform: CePlatform,
    snapshot: &CeKeysSnapshot,
    config_error: Option<String>,
) -> CePlatformStatus {
    CePlatformStatus {
        platform,
        id: platform.id().to_string(),
        display_name: platform.display_name().to_string(),
        configured: snapshot.is_configured(platform),
        config_error,
    }
}

/// 生成不含任何凭证值的读取失败说明。
fn describe_config_error(err: &ConfigError, fallback_available: bool) -> String {
    let cause = match err {
        ConfigError::Io { path, source } => {
            format!("无法读取 {}（{}）", path.display(), source)
        }
        ConfigError::Parse { path, .. } => {
            format!("{} 内容不完整或不是合法 JSON", path.display())
        }
        ConfigError::InvalidSetting { key, expected, .. } => {
            format!("配置项 {key} 的值不合法（期望 {expected}）")
        }
        ConfigError::InvalidEnv { name, expected, .. } => {
            format!("环境变量 {name} 的值不合法（期望 {expected}）")
        }
    };
    if fallback_available {
        format!("配置读取失败：{cause}；已沿用上一次成功读取的值")
    } else {
        format!("配置读取失败：{cause}；没有可沿用的历史配置")
    }
}
