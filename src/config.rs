use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    env, fmt,
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Yandex,
    GigaChat,
    OpenRouter,
    Custom,
    Local,
}

impl ProviderKind {
    pub const fn all() -> [Self; 5] {
        [
            Self::Yandex,
            Self::GigaChat,
            Self::OpenRouter,
            Self::Custom,
            Self::Local,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yandex => "yandex",
            Self::GigaChat => "gigachat",
            Self::OpenRouter => "openrouter",
            Self::Custom => "custom",
            Self::Local => "local",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ProviderKind {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "yandex" => Ok(Self::Yandex),
            "gigachat" => Ok(Self::GigaChat),
            "openrouter" => Ok(Self::OpenRouter),
            "custom" => Ok(Self::Custom),
            "local" => Ok(Self::Local),
            _ => {
                bail!("Неизвестный провайдер: доступны yandex, gigachat, openrouter, custom, local")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    #[default]
    Auto,
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

impl Effort {
    pub const fn all() -> [Self; 8] {
        [
            Self::Auto,
            Self::None,
            Self::Minimal,
            Self::Low,
            Self::Medium,
            Self::High,
            Self::Xhigh,
            Self::Max,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }

    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }
}

impl fmt::Display for Effort {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Effort {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::all()
            .into_iter()
            .find(|effort| effort.as_str() == value)
            .ok_or_else(|| anyhow::anyhow!("Неизвестный effort: доступны auto, none, minimal, low, medium, high, xhigh, max"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSettings {
    pub kind: ProviderKind,
    pub model: String,
    #[serde(default, skip_serializing_if = "Effort::is_auto")]
    pub effort: Effort,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub auth_url: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_stream")]
    pub stream: bool,
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: u32,
    /// Ожидание HTTP-ответа генерации до получения заголовков.
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Present only for `kind = local`; cloud entries serialize exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<crate::local::LocalSettings>,
}

const fn default_stream() -> bool {
    true
}
const fn default_max_output_tokens() -> u32 {
    4096
}
const fn default_request_timeout_secs() -> u64 {
    300
}
const fn default_idle_timeout_secs() -> u64 {
    90
}

impl ProviderSettings {
    pub fn new(kind: ProviderKind) -> Self {
        let (model, base_url) = match kind {
            ProviderKind::Yandex => (
                "deepseek-v4.1-flash/latest",
                "https://ai.api.cloud.yandex.net/v1",
            ),
            ProviderKind::GigaChat => ("GigaChat", "https://api.giga.chat/v1"),
            ProviderKind::OpenRouter => ("z-ai/glm-5.3-flash", "https://openrouter.ai/api/v1"),
            ProviderKind::Custom => ("local", "http://localhost:11434/v1"),
            // A draft: the model comes from the server catalog or --model.
            ProviderKind::Local => ("", "http://127.0.0.1:11434/v1"),
        };
        let local = kind == ProviderKind::Local;
        Self {
            kind,
            model: model.into(),
            effort: Effort::Auto,
            base_url: Some(base_url.into()),
            folder_id: None,
            auth_url: None,
            scope: None,
            ca_file: None,
            stream: default_stream(),
            max_output_tokens: default_max_output_tokens(),
            request_timeout_secs: if local {
                crate::local::DEFAULT_REQUEST_TIMEOUT_SECS
            } else {
                default_request_timeout_secs()
            },
            idle_timeout_secs: if local {
                crate::local::DEFAULT_IDLE_TIMEOUT_SECS
            } else {
                default_idle_timeout_secs()
            },
            local: local.then(crate::local::draft_settings),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_effort()?;
        if self.model.trim().is_empty() || self.model.chars().any(char::is_control) {
            bail!("Укажите непустое имя модели без управляющих символов");
        }
        if self.max_output_tokens == 0
            || self.request_timeout_secs == 0
            || self.idle_timeout_secs == 0
        {
            bail!("Лимит выходных токенов и таймауты должны быть больше нуля");
        }
        if self.kind == ProviderKind::Local {
            return crate::local::validate(self);
        }
        if self.local.is_some() {
            bail!("Параметры local допустимы только для провайдера local");
        }
        for endpoint in [&self.base_url, &self.auth_url].into_iter().flatten() {
            validate_endpoint(endpoint)?;
        }
        if self.kind == ProviderKind::Yandex {
            if self.model.starts_with("gpt://") {
                let uri = reqwest::Url::parse(&self.model)
                    .map_err(|_| anyhow::anyhow!("Некорректный URI модели Yandex"))?;
                if uri.host_str().is_none()
                    || uri.path().trim_matches('/').is_empty()
                    || !uri.username().is_empty()
                    || uri.password().is_some()
                    || uri.query().is_some()
                    || uri.fragment().is_some()
                    || has_userinfo(&self.model)
                {
                    bail!("Требуется полный URI модели Yandex: gpt://folder/model/version");
                }
            } else if self
                .folder_id
                .as_deref()
                .is_none_or(|folder| folder.trim().is_empty())
            {
                bail!(
                    "Для Yandex укажите folder_id или полный URI модели gpt://folder/model/version"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn validate_effort(&self) -> Result<()> {
        if self.kind == ProviderKind::Local && !self.effort.is_auto() {
            bail!("Для local effort не настраивается: используется auto (настройки сервера)");
        }
        if matches!(self.kind, ProviderKind::Yandex | ProviderKind::GigaChat)
            && !matches!(
                self.effort,
                Effort::Auto | Effort::Low | Effort::Medium | Effort::High
            )
        {
            bail!(
                "Для {} доступны effort auto, low, medium, high; поддержка зависит от модели",
                self.kind
            );
        }
        Ok(())
    }
}

fn has_userinfo(value: &str) -> bool {
    value.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@'))
    })
}

fn validate_endpoint(value: &str) -> Result<()> {
    if value.trim() != value || value.chars().any(char::is_control) {
        bail!("URL провайдера содержит пробельные или управляющие символы");
    }
    let url =
        reqwest::Url::parse(value).map_err(|_| anyhow::anyhow!("Некорректный URL провайдера"))?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || has_userinfo(value)
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("URL провайдера должен содержать адрес сервера без userinfo, query и fragment");
    }
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let loopback = crate::model_route::is_loopback_or_v4_mapped_host(host);
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        bail!("URL провайдера требует HTTPS; HTTP разрешён только для loopback");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalMode {
    #[default]
    Ask,
    AutoEdit,
    FullAccess,
}

impl ApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::AutoEdit => "auto-edit",
            Self::FullAccess => "full-access",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    pub version: u32,
    pub active: ProviderKind,
    pub providers: BTreeMap<String, ProviderSettings>,
    #[serde(default, skip_serializing_if = "crate::local::LocalProfiles::is_empty")]
    pub local: crate::local::LocalProfiles,
    #[serde(default, skip_serializing_if = "WebSearchSettings::is_unset")]
    pub websearch: WebSearchSettings,
    #[serde(default, skip_serializing_if = "VisionSettings::is_unset")]
    pub vision: VisionSettings,
    #[serde(default, skip_serializing_if = "ReviewTarget::is_same")]
    pub final_review: ReviewTarget,
    #[serde(default, skip_serializing_if = "AdvisorTarget::is_off")]
    pub advisor: AdvisorTarget,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub custom_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) custom_unconfigured_default: Option<bool>,
}

/// Отдельный маршрут дополнительного host-owned финального ревью.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ReviewTarget {
    #[default]
    Same,
    Selected {
        snapshot: ProviderSettings,
    },
}

impl ReviewTarget {
    pub fn is_same(&self) -> bool {
        matches!(self, Self::Same)
    }
}

/// Маршрут модели-советника (`/advisor`, паттерн Executor + Advisor).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum AdvisorTarget {
    #[default]
    Off,
    Selected {
        snapshot: ProviderSettings,
    },
}

impl AdvisorTarget {
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }
}

/// Вспомогательная модель для чтения изображений, если основная их не
/// принимает. Ключи — те же, что у основного провайдера; для local модель —
/// имя профиля, обязанного иметь `--vision`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisionSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl VisionSettings {
    pub fn is_unset(&self) -> bool {
        self.provider.is_none() && self.model.is_none()
    }
}

/// Веб-поиск для `web_search`: провайдер, ключ в `credentials.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSearchSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

impl WebSearchSettings {
    pub fn is_unset(&self) -> bool {
        self.provider.is_none() && self.folder_id.is_none() && self.base_url.is_none()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            active: ProviderKind::Yandex,
            providers: ProviderKind::all()
                .into_iter()
                .filter(|kind| !matches!(*kind, ProviderKind::Local))
                .map(|kind| (kind.as_str().into(), ProviderSettings::new(kind)))
                .collect(),
            local: crate::local::LocalProfiles::default(),
            websearch: WebSearchSettings::default(),
            vision: VisionSettings::default(),
            final_review: ReviewTarget::Same,
            advisor: AdvisorTarget::Off,
            custom_configured: false,
            custom_unconfigured_default: Some(true),
        }
    }
}

impl Settings {
    /// For local: the active profile, or an unsaved draft without a model.
    pub fn provider(&self, kind: ProviderKind) -> ProviderSettings {
        if kind == ProviderKind::Local {
            return self
                .local
                .active_profile()
                .cloned()
                .unwrap_or_else(|| ProviderSettings::new(kind));
        }
        self.providers
            .get(kind.as_str())
            .cloned()
            .unwrap_or_else(|| ProviderSettings::new(kind))
    }

    /// Stores the selected provider and makes it active. Local settings go
    /// into their named profile, never into `providers["local"]`.
    /// A local provider without profile settings is invalid (see `validate`)
    /// and is never stored, in particular not as `providers["local"]`.
    pub fn remember_provider(&mut self, provider: &ProviderSettings) {
        if provider.kind != ProviderKind::Local {
            self.active = provider.kind;
            if provider.kind == ProviderKind::Custom {
                self.custom_configured = true;
                self.custom_unconfigured_default = None;
            }
            self.providers
                .insert(provider.kind.to_string(), provider.clone());
            return;
        }
        if let Some(local) = &provider.local {
            self.active = provider.kind;
            self.local
                .profiles
                .insert(local.profile.clone(), provider.clone());
            self.local.active = Some(local.profile.clone());
        }
    }
}

/// Whether a request may proceed, and with which key.
#[derive(Debug)]
pub enum CredentialState {
    Present(Credential),
    /// A local profile without a stored key: no Authorization header is sent.
    NotRequired,
    Missing,
}

impl CredentialState {
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }

    pub fn into_key(self) -> Option<String> {
        match self {
            Self::Present(credential) => Some(credential.value),
            Self::NotRequired | Self::Missing => None,
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Present(credential) => &credential.source,
            Self::NotRequired => "not_required",
            Self::Missing => "missing",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ProjectPermissions {
    version: u32,
    projects: BTreeMap<PathBuf, ApprovalMode>,
    /// Первый токен shell-команд, разрешённых без подтверждения в проекте
    /// («Разрешить похожие» в диалоге подтверждения).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    shell_allow: BTreeMap<PathBuf, Vec<String>>,
    /// Каталоги, в которых удаления (rm и подобные) больше не спрашиваются:
    /// пользователь явно выдал грант в диалоге удаления.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    delete_scopes: BTreeMap<PathBuf, Vec<PathBuf>>,
    /// Проектная политика OS-песочницы для команд shell модели (`rcode sandbox`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    sandbox: BTreeMap<PathBuf, crate::sandbox::ProjectSandbox>,
}

impl Default for ProjectPermissions {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            projects: BTreeMap::new(),
            shell_allow: BTreeMap::new(),
            delete_scopes: BTreeMap::new(),
            sandbox: BTreeMap::new(),
        }
    }
}

pub struct Credential {
    pub value: String,
    pub source: String,
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credential")
            .field("value", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}

pub(crate) enum LocalProfileWrite<'a> {
    Add {
        force: bool,
        activate: bool,
        allow_draft_model: bool,
    },
    Edit {
        select_for_vision: bool,
        expected: Option<&'a ProviderSettings>,
        expected_key: Option<&'a str>,
        selection: &'a VisionSettings,
    },
}

#[derive(Clone, Debug)]
pub struct ConfigStore {
    root: PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
struct Credentials {
    version: u32,
    providers: BTreeMap<String, String>,
}

// Deliberately omit all values from error diagnostics, including test failures.
impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("version", &self.version)
            .field("providers", &"[REDACTED]")
            .finish()
    }
}

impl Default for Credentials {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            providers: BTreeMap::new(),
        }
    }
}

/// Platform config dir of the pre-0.9.1 layout (`~/Library/Application
/// Support/rcode`, `~/.config/rcode`), when it exists.
fn legacy_home() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "rcode").map(|dirs| dirs.config_dir().to_path_buf())
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|home| !home.as_os_str().is_empty())
        .context("Не удалось определить домашний каталог; укажите RCODE_HOME")
}

/// One-time move of the pre-0.9.1 data directory into `~/.rcode` so configs,
/// skills and sessions transfer between machines by copying one folder.
/// Runs only when the new root is absent or empty; an existing non-empty
/// `~/.rcode` is never touched.
fn migrate_from_legacy(root: &Path, legacy: Option<&Path>) -> Result<()> {
    let Some(legacy) = legacy else {
        return Ok(());
    };
    if legacy == root {
        return Ok(());
    }
    let legacy_meta = match std::fs::symlink_metadata(legacy) {
        Ok(metadata) if metadata.is_dir() => metadata,
        _ => return Ok(()),
    };
    match std::fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(metadata) if metadata.is_dir() => {
            let empty = std::fs::read_dir(root)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(false);
            if !empty {
                return Ok(());
            }
            std::fs::remove_dir(root).ok();
        }
        Ok(_) => return Ok(()),
        Err(_) => return Ok(()),
    }
    let _ = legacy_meta;
    match std::fs::rename(legacy, root) {
        Ok(()) => {
            ensure_private_directory(root)?;
            Ok(())
        }
        Err(_) => {
            // Different filesystems: copy entry by entry, then remove the old tree.
            ensure_private_directory(root)?;
            copy_tree(legacy, root)?;
            std::fs::remove_dir_all(legacy).ok();
            Ok(())
        }
    }
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    for entry in std::fs::read_dir(source)
        .with_context(|| format!("Не удалось прочитать {}", source.display()))?
    {
        let entry = entry.with_context(|| format!("Не удалось прочитать {}", source.display()))?;
        let metadata = std::fs::symlink_metadata(entry.path())
            .with_context(|| format!("Не удалось прочитать {}", entry.path().display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        let target = destination.join(entry.file_name());
        if metadata.is_dir() {
            ensure_private_directory(&target)?;
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)
                .with_context(|| format!("Не удалось скопировать {}", entry.path().display()))?;
        }
    }
    Ok(())
}

impl ConfigStore {
    pub fn planned_root() -> Result<PathBuf> {
        let raw = match env::var_os("RCODE_HOME") {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            Some(_) => bail!("RCODE_HOME не должен быть пустым"),
            None => home_dir()?.join(".rcode"),
        };
        if raw.as_os_str().is_empty() {
            bail!("Путь к каталогу настроек не должен быть пустым");
        }
        if raw.is_absolute() {
            Ok(raw)
        } else {
            Ok(env::current_dir()
                .context("Не удалось определить текущий каталог")?
                .join(raw))
        }
    }

    pub fn new() -> Result<Self> {
        let root = Self::planned_root()?;
        migrate_from_legacy(&root, legacy_home().as_deref())?;
        Self::at(root)
    }

    pub fn at(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            bail!("Путь к каталогу настроек не должен быть пустым");
        }
        let root = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir()
                .context("Не удалось определить текущий каталог")?
                .join(path)
        };
        ensure_private_directory(&root)?;
        ensure_private_directory(&root.join("sessions"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.root.join("sessions")
    }

    pub fn exists(&self) -> bool {
        self.root.join("config.json").exists()
    }

    pub fn permissions_for(&self, root: &Path) -> Result<ApprovalMode> {
        let root = root.canonicalize()?;
        Ok(self
            .load_permissions()?
            .projects
            .get(&root)
            .copied()
            .unwrap_or_default())
    }

    pub fn save_permissions(&self, root: &Path, mode: ApprovalMode) -> Result<()> {
        let root = root.canonicalize()?;
        let _lock = lock_state_file(&self.root.join("permissions.lock"))?;
        let mut permissions = self.load_permissions()?;
        permissions.projects.insert(root, mode);
        write_private_json(&self.root.join("permissions.json"), &permissions)
    }

    pub fn project_sandbox(&self, root: &Path) -> Result<crate::sandbox::ProjectSandbox> {
        let root = root.canonicalize()?;
        Ok(self
            .load_permissions()?
            .sandbox
            .get(&root)
            .copied()
            .unwrap_or_default())
    }

    pub fn save_project_sandbox(
        &self,
        root: &Path,
        sandbox: crate::sandbox::ProjectSandbox,
    ) -> Result<()> {
        let root = root.canonicalize()?;
        let _lock = lock_state_file(&self.root.join("permissions.lock"))?;
        let mut permissions = self.load_permissions()?;
        if sandbox.is_default() {
            permissions.sandbox.remove(&root);
        } else {
            permissions.sandbox.insert(root, sandbox);
        }
        write_private_json(&self.root.join("permissions.json"), &permissions)
    }

    /// Сохранённые правила «Разрешить похожие» для проекта.
    pub fn shell_rules(&self, root: &Path) -> Vec<String> {
        self.load_permissions()
            .ok()
            .and_then(|permissions| {
                let root = root.canonicalize().ok()?;
                permissions.shell_allow.get(&root).cloned()
            })
            .unwrap_or_default()
    }

    pub fn add_shell_rule(&self, root: &Path, token: &str) -> Result<()> {
        if token.is_empty()
            || token.len() > 48
            || token
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            bail!("Недопустимый токен правила «{token:?}»");
        }
        let root = root.canonicalize()?;
        let _lock = lock_state_file(&self.root.join("permissions.lock"))?;
        let mut permissions = self.load_permissions()?;
        let rules = permissions.shell_allow.entry(root).or_default();
        if !rules.iter().any(|rule| rule == token) {
            rules.push(token.to_owned());
            rules.sort();
        }
        write_private_json(&self.root.join("permissions.json"), &permissions)
    }

    /// Каталоги, где удаления не спрашиваются (гранты «Разрешить удаления в …»).
    pub fn delete_scopes(&self, root: &Path) -> Vec<PathBuf> {
        self.load_permissions()
            .ok()
            .and_then(|permissions| {
                let root = root.canonicalize().ok()?;
                permissions.delete_scopes.get(&root).cloned()
            })
            .unwrap_or_default()
    }

    pub fn add_delete_scope(&self, root: &Path, scope: &Path) -> Result<()> {
        let root = root.canonicalize()?;
        let _lock = lock_state_file(&self.root.join("permissions.lock"))?;
        let mut permissions = self.load_permissions()?;
        let scopes = permissions.delete_scopes.entry(root).or_default();
        if !scopes.iter().any(|existing| existing == scope) {
            scopes.push(scope.to_path_buf());
            scopes.sort();
        }
        write_private_json(&self.root.join("permissions.json"), &permissions)
    }

    fn load_permissions(&self) -> Result<ProjectPermissions> {
        let permissions =
            read_json::<ProjectPermissions>(&self.root.join("permissions.json"), "разрешений")?
                .unwrap_or_default();
        check_version(permissions.version, "разрешений")?;
        Ok(permissions)
    }

    fn apply_legacy_custom_migration(&self, settings: &mut Settings) {
        if settings.custom_configured {
            settings.custom_unconfigured_default = None;
        } else if let Some(entry) = settings.providers.get(ProviderKind::Custom.as_str())
            && (settings.active == ProviderKind::Custom
                || *entry != ProviderSettings::new(ProviderKind::Custom)
                || (settings.custom_unconfigured_default != Some(true)
                    && self.load_credentials().ok().is_some_and(|creds| {
                        creds
                            .providers
                            .get(ProviderKind::Custom.as_str())
                            .is_some_and(|v| !v.trim().is_empty())
                    })))
        {
            settings.custom_configured = true;
            settings.custom_unconfigured_default = None;
        }
    }

    fn load_unlocked(&self) -> Result<Settings> {
        let Some(mut settings) = read_json::<Settings>(&self.root.join("config.json"), "настроек")?
        else {
            return Ok(Settings::default());
        };
        check_version(settings.version, "настроек")?;
        self.apply_legacy_custom_migration(&mut settings);
        Ok(settings)
    }

    pub fn load(&self) -> Result<Settings> {
        ensure_directory(&self.root)?;
        self.load_unlocked()
    }

    pub fn save(&self, settings: &Settings) -> Result<()> {
        check_version(settings.version, "настроек")?;
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("config.lock"))?;
        let mut normalized = settings.clone();
        if normalized.custom_configured {
            normalized.custom_unconfigured_default = None;
        }
        write_private_json(&self.root.join("config.json"), &normalized)
    }

    /// Atomically loads `config.json` under `config.lock`, applies `mutate`, and writes back.
    pub fn update_settings<F>(&self, mutate: F) -> Result<Settings>
    where
        F: FnOnce(&mut Settings) -> Result<()>,
    {
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("config.lock"))?;
        let mut settings = self.load_unlocked()?;
        mutate(&mut settings)?;
        if settings.custom_configured {
            settings.custom_unconfigured_default = None;
        }
        check_version(settings.version, "настроек")?;
        write_private_json(&self.root.join("config.json"), &settings)?;
        Ok(settings)
    }

    /// Atomically updates `config.json` while holding `config.lock` -> `credentials.lock`
    /// so secret-dictionary and credential-presence checks cannot race concurrent key writes.
    pub(crate) fn update_settings_with_credentials<F>(&self, mutate: F) -> Result<Settings>
    where
        F: FnOnce(&mut Settings, &BTreeMap<String, String>) -> Result<()>,
    {
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut settings = self.load_unlocked()?;
        let credentials = self.load_credentials()?;
        mutate(&mut settings, &credentials.providers)?;
        if settings.custom_configured {
            settings.custom_unconfigured_default = None;
        }
        check_version(settings.version, "настроек")?;
        write_private_json(&self.root.join("config.json"), &settings)?;
        Ok(settings)
    }

    /// Reads an atomic `(Settings, credentials.providers)` snapshot under `config.lock` -> `credentials.lock`
    /// in a single lock acquisition so route enumeration never re-locks or re-parses per profile.
    pub(crate) fn read_consistent_routing_state(
        &self,
    ) -> Result<(Settings, BTreeMap<String, String>)> {
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let settings = self.load_unlocked()?;
        let credentials = self.load_credentials()?;
        Ok((settings, credentials.providers))
    }

    pub(crate) fn cloud_credential_from_map(
        kind: ProviderKind,
        providers_creds: &BTreeMap<String, String>,
    ) -> Result<Option<Credential>> {
        if kind == ProviderKind::Local {
            return Ok(None);
        }
        if let Some(credential) = credential_from_env(kind, |name| env::var(name).ok())? {
            return Ok(Some(credential));
        }
        providers_creds
            .get(kind.as_str())
            .map(|value| {
                validate_credential(value)?;
                Ok(Credential {
                    value: value.clone(),
                    source: "credentials.json".into(),
                })
            })
            .transpose()
    }

    pub(crate) fn local_credential_state_from_snapshot(
        disk_settings: &Settings,
        providers_creds: &BTreeMap<String, String>,
        provider: &ProviderSettings,
    ) -> Result<CredentialState> {
        let Some(local) = &provider.local else {
            bail!("Профиль local повреждён: нет параметров local");
        };
        crate::local::validate_profile_name(&local.profile)?;
        let Some(disk_profile) = disk_settings.local.profiles.get(&local.profile) else {
            bail!("Профиль local «{}» больше не существует", local.profile);
        };
        let key = providers_creds
            .get(&format!(
                "{}{}",
                crate::local::CREDENTIAL_PREFIX,
                local.profile
            ))
            .map(|value| -> Result<Credential> {
                crate::local::validate_key(value)?;
                Ok(Credential {
                    value: value.clone(),
                    source: "credentials.json".into(),
                })
            })
            .transpose()?;
        let same_endpoint = provider
            .base_url
            .as_deref()
            .and_then(crate::local::endpoint_identity)
            .is_some_and(|snapshot| {
                disk_profile
                    .base_url
                    .as_deref()
                    .and_then(crate::local::endpoint_identity)
                    == Some(snapshot)
            });
        if !same_endpoint {
            if key.is_some() || disk_profile.local.as_ref().is_some_and(|l| l.key_required) {
                bail!("Адрес профиля local «{}» изменился", local.profile);
            }
            return Ok(CredentialState::NotRequired);
        }
        Ok(match key {
            Some(credential) => CredentialState::Present(credential),
            None if disk_profile.local.as_ref().is_some_and(|l| l.key_required) => {
                CredentialState::Missing
            }
            None => CredentialState::NotRequired,
        })
    }

    pub fn credential(&self, kind: ProviderKind) -> Result<Option<Credential>> {
        // Local keys are bound to a profile endpoint: see credential_for.
        if kind == ProviderKind::Local {
            return Ok(None);
        }
        if let Some(credential) = credential_from_env(kind, |name| env::var(name).ok())? {
            return Ok(Some(credential));
        }
        ensure_directory(&self.root)?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        self.credential_from_disk_unlocked(kind)
    }

    fn credential_from_disk_unlocked(&self, kind: ProviderKind) -> Result<Option<Credential>> {
        let credentials = self.load_credentials()?;
        credentials
            .providers
            .get(kind.as_str())
            .map(|value| {
                validate_credential(value)?;
                Ok(Credential {
                    value: value.clone(),
                    source: "credentials.json".into(),
                })
            })
            .transpose()
    }

    fn has_persisted_cloud_provider_unlocked(&self, kind: ProviderKind) -> Result<bool> {
        let Some(mut on_disk) = read_json::<Settings>(&self.root.join("config.json"), "настроек")?
        else {
            return Ok(false);
        };
        check_version(on_disk.version, "настроек")?;
        self.apply_legacy_custom_migration(&mut on_disk);
        Ok(on_disk.providers.contains_key(kind.as_str())
            && crate::model_route::configured_cloud_provider(&on_disk, kind)
                .ok()
                .flatten()
                .is_some())
    }

    /// Reads an atomic `(Settings, Option<Credential>)` snapshot under `config.lock` -> `credentials.lock`.
    pub fn read_consistent_cloud(
        &self,
        kind: ProviderKind,
    ) -> Result<(Settings, Option<Credential>)> {
        let (settings, cred, _) = self.read_consistent_cloud_with_presence(kind)?;
        Ok((settings, cred))
    }

    /// Reads `(Settings, Option<Credential>, persisted_provider_slot_on_disk)` under
    /// `config.lock` -> `credentials.lock` so callers can distinguish a saved connection
    /// in `config.json` from `Settings::default()` when `config.json` is absent.
    pub fn read_consistent_cloud_with_presence(
        &self,
        kind: ProviderKind,
    ) -> Result<(Settings, Option<Credential>, bool)> {
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let persisted = self.has_persisted_cloud_provider_unlocked(kind)?;
        let settings = self.load_unlocked()?;
        let cred = if kind == ProviderKind::Local {
            None
        } else if let Some(c) = credential_from_env(kind, |name| env::var(name).ok())? {
            Some(c)
        } else {
            self.credential_from_disk_unlocked(kind)?
        };
        Ok((settings, cred, persisted))
    }

    /// Atomically commits a cloud connection + key under `config.lock` -> `credentials.lock`,
    /// verifying that neither the on-disk connection nor a reused key changed since `/connect` started,
    /// and never coexisting on disk as `(old_endpoint, new_key)` or `(new_endpoint, old_key)`.
    pub fn commit_cloud_connection(
        &self,
        initial_expected: &ProviderSettings,
        next: &ProviderSettings,
        chosen_key: &str,
        save_key: bool,
    ) -> Result<Settings> {
        self.commit_cloud_connection_with_secrets(
            initial_expected,
            next,
            chosen_key,
            save_key,
            Vec::new,
        )
    }

    pub(crate) fn commit_cloud_connection_with_secrets(
        &self,
        initial_expected: &ProviderSettings,
        next: &ProviderSettings,
        chosen_key: &str,
        save_key: bool,
        extra_secrets: impl FnOnce() -> Vec<String>,
    ) -> Result<Settings> {
        if next.kind == ProviderKind::Local {
            bail!("commit_cloud_connection применяется только к облачным провайдерам");
        }
        if next.ca_file.as_ref().is_some_and(|ca| !ca.is_absolute()) {
            bail!("Путь ca_file в конфигурации должен быть абсолютным");
        }
        next.validate()?;
        validate_credential(chosen_key)?;
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let prev_settings = self.load_unlocked()?;
        let configured_on_disk =
            crate::model_route::configured_cloud_provider(&prev_settings, next.kind)?;
        let current_disk = configured_on_disk
            .clone()
            .unwrap_or_else(|| prev_settings.provider(next.kind));
        if !crate::model_route::RouteIdentity::disk_unchanged(initial_expected, &current_disk) {
            bail!(
                "Конфигурация провайдера {} изменилась в другом процессе; повторите подключение",
                next.kind
            );
        }
        let prev_credentials = self.load_credentials()?;
        let persisted_on_disk = self.has_persisted_cloud_provider_unlocked(next.kind)?;
        let endpoint_changed = !persisted_on_disk
            || configured_on_disk.as_ref().is_none_or(|saved| {
                !crate::model_route::RouteIdentity::same_connection(saved, next)
            });
        let mut to_save = current_disk.clone();
        to_save.kind = next.kind;
        to_save.base_url = next.base_url.clone();
        to_save.folder_id = next.folder_id.clone();
        to_save.auth_url = next.auth_url.clone();
        to_save.scope = next.scope.clone();
        to_save.ca_file = next.ca_file.clone();
        if to_save.model != next.model {
            to_save.model = next.model.clone();
            to_save.effort = next.effort;
        } else if initial_expected.effort != next.effort {
            to_save.effort = next.effort;
        }
        to_save.validate()?;
        let mut live_extra = extra_secrets();
        crate::redaction::push_secret_variants(&mut live_extra, chosen_key);
        let route_dict = crate::model_route::build_route_secret_dictionary_from_raw(
            prev_credentials.providers.values().cloned(),
            &live_extra,
        )?;
        crate::model_route::check_route_against_secret_dictionary(route_dict.as_ref(), &to_save)?;
        let mut settings = prev_settings.clone();
        settings.remember_provider(&to_save);
        check_version(settings.version, "настроек")?;
        let mut cleared_old_disk_key = false;
        if !save_key {
            let current_cred =
                if let Some(c) = credential_from_env(next.kind, |n| env::var(n).ok())? {
                    Some(c)
                } else {
                    self.credential_from_disk_unlocked(next.kind)?
                };
            let Some(cred) = current_cred.filter(|c| c.value == chosen_key) else {
                bail!(
                    "Ключ провайдера {} изменился в другом процессе; повторите подключение",
                    next.kind
                );
            };
            if endpoint_changed && cred.source == "credentials.json" {
                bail!(
                    "Параметры подключения провайдера {} изменились; для нового адреса требуется ввести ключ заново",
                    next.kind
                );
            }
            // If switching endpoint while authenticating via an env var, remove any stale disk key
            // for the previous endpoint so a later run without the env var never sends old key -> new URL.
            if endpoint_changed
                && cred.source != "credentials.json"
                && prev_credentials.providers.contains_key(next.kind.as_str())
            {
                self.clear_credential_slot_before_config(&prev_credentials, next.kind.as_str())?;
                cleared_old_disk_key = true;
            }
        } else if endpoint_changed && prev_credentials.providers.contains_key(next.kind.as_str()) {
            self.clear_credential_slot_before_config(&prev_credentials, next.kind.as_str())?;
            cleared_old_disk_key = true;
        }
        if let Err(err) = write_private_json(&self.root.join("config.json"), &settings) {
            if cleared_old_disk_key
                && let Ok(on_disk) = self.load_unlocked()
                && crate::model_route::RouteIdentity::disk_unchanged(
                    &current_disk,
                    &crate::model_route::configured_cloud_provider(&on_disk, next.kind)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| on_disk.provider(next.kind)),
                )
            {
                let _ = write_private_json(&self.root.join("credentials.json"), &prev_credentials);
            }
            return Err(err);
        }
        if save_key {
            let slot = next.kind.as_str();
            let mut updated_creds = prev_credentials.clone();
            updated_creds
                .providers
                .insert(slot.into(), chosen_key.into());
            if let Err(err) =
                write_private_json(&self.root.join("credentials.json"), &updated_creds)
            {
                // `write_private_json` can fail on directory `fsync` after `rename` already
                // placed `chosen_key` on disk. Never restore `prev_settings` (old endpoint)
                // until `chosen_key` is confirmed absent from `credentials.json`.
                let mut cleared = prev_credentials.clone();
                cleared.providers.remove(slot);
                if self
                    .load_credentials()
                    .ok()
                    .is_none_or(|c| c.providers.contains_key(slot))
                {
                    let _ = write_private_json(&self.root.join("credentials.json"), &cleared);
                }
                if self
                    .load_credentials()
                    .is_ok_and(|c| !c.providers.contains_key(slot))
                    && write_private_json(&self.root.join("config.json"), &prev_settings).is_ok()
                    && prev_credentials.providers.contains_key(slot)
                    && let Ok(on_disk) = self.load_unlocked()
                    && crate::model_route::RouteIdentity::disk_unchanged(
                        &current_disk,
                        &crate::model_route::configured_cloud_provider(&on_disk, next.kind)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| on_disk.provider(next.kind)),
                    )
                {
                    let _ =
                        write_private_json(&self.root.join("credentials.json"), &prev_credentials);
                }
                return Err(err);
            }
        }
        Ok(settings)
    }

    pub fn save_credential(&self, kind: ProviderKind, value: &str) -> Result<()> {
        if kind == ProviderKind::Local {
            // An unscoped "local" entry would never be read or deleted.
            bail!("Ключ local хранится в профиле: rcode local key ИМЯ --stdin");
        }
        validate_credential(value)?;
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut credentials = self.load_credentials()?;
        credentials
            .providers
            .insert(kind.as_str().into(), value.into());
        write_private_json(&self.root.join("credentials.json"), &credentials)
    }

    /// Generic key slot for auxiliary integrations (for example websearch).
    /// Host-only redaction material. Never pass this list to children or tools.
    pub(crate) fn redaction_secrets(&self) -> Result<Vec<String>> {
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        Ok(self
            .load_credentials()?
            .providers
            .into_values()
            .filter(|v| !v.is_empty())
            .collect())
    }

    pub fn named_credential(&self, name: &str) -> Result<Option<String>> {
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let credentials = self.load_credentials()?;
        Ok(credentials.providers.get(name).cloned())
    }

    pub fn save_named_credential(&self, name: &str, value: &str) -> Result<()> {
        validate_credential(value)?;
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut credentials = self.load_credentials()?;
        credentials
            .providers
            .insert(name.to_owned(), value.to_owned());
        write_private_json(&self.root.join("credentials.json"), &credentials)
    }

    pub fn delete_named_credential(&self, name: &str) -> Result<()> {
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut credentials = self.load_credentials()?;
        if credentials.providers.remove(name).is_some() {
            write_private_json(&self.root.join("credentials.json"), &credentials)?;
        }
        Ok(())
    }

    pub fn delete_credential(&self, kind: ProviderKind) -> Result<()> {
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut credentials = self.load_credentials()?;
        if credentials.providers.remove(kind.as_str()).is_some() {
            write_private_json(&self.root.join("credentials.json"), &credentials)?;
        }
        Ok(())
    }

    /// The single resolver for a request snapshot. A local key is returned
    /// only when the snapshot endpoint is the endpoint its profile is bound to.
    pub fn credential_for(&self, provider: &ProviderSettings) -> Result<CredentialState> {
        if provider.kind != ProviderKind::Local {
            return Ok(match self.credential(provider.kind)? {
                Some(credential) => CredentialState::Present(credential),
                None => CredentialState::Missing,
            });
        }
        Ok(self.read_consistent_local(provider)?.1)
    }

    pub fn read_consistent_local(
        &self,
        provider: &ProviderSettings,
    ) -> Result<(Settings, CredentialState)> {
        let Some(local) = &provider.local else {
            bail!("Профиль local повреждён: нет параметров local");
        };
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let settings = self.load_unlocked()?;
        let Some(profile) = settings.local.profiles.get(&local.profile) else {
            // A deleted profile also deleted its key: a server that required
            // one cannot be used until the user chooses a profile again.
            if local.key_required {
                bail!(
                    "Профиль local «{}» удалён вместе с ключом, а его сервер требует ключ. Выберите профиль через /provider или --profile ИМЯ",
                    local.profile
                );
            }
            return Ok((settings, CredentialState::NotRequired));
        };
        let key = self.local_credential_unlocked(&local.profile)?;
        let same_endpoint = provider
            .base_url
            .as_deref()
            .and_then(crate::local::endpoint_identity)
            .is_some_and(|snapshot| {
                profile
                    .base_url
                    .as_deref()
                    .and_then(crate::local::endpoint_identity)
                    == Some(snapshot)
            });
        if !same_endpoint {
            if key.is_some() || profile.local.as_ref().is_some_and(|l| l.key_required) {
                bail!(
                    "Адрес профиля local «{}» изменился или задан вручную; его ключ не отправляется на другой адрес. Выберите профиль заново через /provider или --profile {}",
                    local.profile,
                    local.profile
                );
            }
            return Ok((settings, CredentialState::NotRequired));
        }
        let state = match key {
            Some(credential) => CredentialState::Present(credential),
            None if profile.local.as_ref().is_some_and(|l| l.key_required) => {
                CredentialState::Missing
            }
            None => CredentialState::NotRequired,
        };
        Ok((settings, state))
    }

    pub fn local_credential(&self, profile: &str) -> Result<Option<Credential>> {
        crate::local::validate_profile_name(profile)?;
        ensure_directory(&self.root)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        self.local_credential_unlocked(profile)
    }

    fn local_credential_unlocked(&self, profile: &str) -> Result<Option<Credential>> {
        crate::local::validate_profile_name(profile)?;
        self.load_credentials()?
            .providers
            .get(&format!("{}{profile}", crate::local::CREDENTIAL_PREFIX))
            .map(|value| {
                crate::local::validate_key(value).with_context(|| {
                    format!("Сохранённый ключ профиля {profile} не подходит; сохраните его заново: rcode local key {profile} --stdin")
                })?;
                Ok(Credential {
                    value: value.clone(),
                    source: "credentials.json".into(),
                })
            })
            .transpose()
    }

    /// Atomically adds/replaces a local profile and updates its bound key under
    /// `config.lock` -> `credentials.lock`. Rejects conflicts BEFORE touching credentials.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_local_profile_add(
        &self,
        name: &str,
        force: bool,
        activate: bool,
        allow_draft_model: bool,
        profile: ProviderSettings,
        new_key: Option<&str>,
    ) -> Result<(Settings, bool)> {
        self.commit_local_profile_add_with_secrets(
            name,
            force,
            activate,
            allow_draft_model,
            profile,
            new_key,
            Vec::new,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_local_profile_add_with_secrets(
        &self,
        name: &str,
        force: bool,
        activate: bool,
        allow_draft_model: bool,
        profile: ProviderSettings,
        new_key: Option<&str>,
        extra_secrets: impl FnOnce() -> Vec<String>,
    ) -> Result<(Settings, bool)> {
        self.save_local_profile(
            name,
            LocalProfileWrite::Add {
                force,
                activate,
                allow_draft_model,
            },
            profile,
            new_key,
            extra_secrets,
        )
    }

    pub(crate) fn save_local_profile(
        &self,
        name: &str,
        write: LocalProfileWrite<'_>,
        mut profile: ProviderSettings,
        new_key: Option<&str>,
        extra_secrets: impl FnOnce() -> Vec<String>,
    ) -> Result<(Settings, bool)> {
        let (force, activate, allow_draft_model) = match write {
            LocalProfileWrite::Add {
                force,
                activate,
                allow_draft_model,
            } => (force, activate, allow_draft_model),
            LocalProfileWrite::Edit {
                select_for_vision, ..
            } => {
                if profile.kind != ProviderKind::Local
                    || (select_for_vision && !profile.local.as_ref().is_some_and(|p| p.vision))
                {
                    bail!(
                        "Для чтения изображений нужен локальный профиль с поддержкой изображений"
                    );
                }
                (true, false, false)
            }
        };
        crate::local::validate_profile_name(name)?;
        if profile.ca_file.as_ref().is_some_and(|ca| !ca.is_absolute()) {
            bail!("Путь ca_file профиля local должен быть абсолютным");
        }
        if allow_draft_model && !activate && profile.model.trim().is_empty() {
            profile.validate_effort()?;
            if profile.max_output_tokens == 0
                || profile.request_timeout_secs == 0
                || profile.idle_timeout_secs == 0
            {
                bail!("Лимит выходных токенов и таймауты должны быть больше нуля");
            }
            crate::local::validate(&profile)?;
        } else {
            profile.validate()?;
        }
        if let Some(key) = new_key {
            crate::local::validate_key(key)?;
        }
        let snapshot_name = profile
            .local
            .as_ref()
            .map(|l| l.profile.as_str())
            .context("Профиль local повреждён: нет параметров local")?;
        if snapshot_name != name {
            bail!("Имя профиля local («{name}») не совпадает со снимком («{snapshot_name}»)");
        }
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let prev_settings = self.load_unlocked()?;
        let mut settings = prev_settings.clone();
        let existing = prev_settings.local.profiles.get(name);
        if !force && existing.is_some() {
            bail!("Профиль {name} уже существует; замените его с --force или выберите другое имя");
        }
        let moved = existing.is_some_and(|old| {
            old.base_url
                .as_deref()
                .and_then(crate::local::endpoint_identity)
                != profile
                    .base_url
                    .as_deref()
                    .and_then(crate::local::endpoint_identity)
        });
        let prev_credentials = self.load_credentials()?;
        let mut live_extra = extra_secrets();
        if let Some(key) = new_key {
            crate::redaction::push_secret_variants(&mut live_extra, key);
        }
        let route_dict = crate::model_route::build_route_secret_dictionary_from_raw(
            prev_credentials.providers.values().cloned(),
            &live_extra,
        )?;
        crate::model_route::check_route_against_secret_dictionary(route_dict.as_ref(), &profile)?;
        let cred_slot = format!("{}{name}", crate::local::CREDENTIAL_PREFIX);
        if let LocalProfileWrite::Edit {
            select_for_vision,
            expected,
            expected_key,
            selection,
        } = write
        {
            if existing != expected
                || &prev_settings.vision != selection
                || (expected.is_some()
                    && prev_credentials
                        .providers
                        .get(&cred_slot)
                        .map(String::as_str)
                        != expected_key)
            {
                bail!(
                    "Профиль, ключ или выбор модели изменился в другом процессе. Повторите выбор профиля"
                );
            }
            if select_for_vision
                && prev_settings.active == ProviderKind::Local
                && prev_settings.local.active.as_deref() == Some(name)
            {
                bail!("Это основной профиль. Добавьте отдельный сервер через /vision");
            }
        }
        let kept_key = existing.is_some_and(|old| old.ca_file == profile.ca_file)
            && !moved
            && new_key.is_none()
            && prev_credentials.providers.contains_key(&cred_slot);
        if let Some(local) = profile.local.as_mut() {
            local.key_required = new_key.is_some() || kept_key;
        }
        // Step 1: Drop any stale key BEFORE updating `config.json`, so an untimely kill
        // leaves the old profile without a key rather than pairing `(old_url, new_key)` or `(new_url, old_key)`.
        let mut cleared_old_key = false;
        if !kept_key && prev_credentials.providers.contains_key(&cred_slot) {
            self.clear_credential_slot_before_config(&prev_credentials, &cred_slot)?;
            cleared_old_key = true;
        }
        // Step 2: Persist the new profile in `config.json`.
        settings
            .local
            .profiles
            .insert(name.to_owned(), profile.clone());
        if matches!(
            write,
            LocalProfileWrite::Edit {
                select_for_vision: true,
                ..
            }
        ) {
            settings.vision = VisionSettings {
                provider: Some("local".into()),
                model: Some(name.into()),
            };
        } else if activate {
            settings.remember_provider(&profile);
        } else if !allow_draft_model && settings.local.active.is_none() {
            settings.local.active = Some(name.to_owned());
        }
        check_version(settings.version, "настроек")?;
        if let Err(err) = write_private_json(&self.root.join("config.json"), &settings) {
            if cleared_old_key
                && let Some(old_prof) = existing
                && let Ok(on_disk) = self.load_unlocked()
                && on_disk
                    .local
                    .profiles
                    .get(name)
                    .is_some_and(|p| crate::model_route::RouteIdentity::disk_unchanged(p, old_prof))
            {
                let _ = write_private_json(&self.root.join("credentials.json"), &prev_credentials);
            }
            return Err(err);
        }
        // Step 3: Bind the new key after the new endpoint is persisted on disk.
        if let Some(key) = new_key {
            let mut updated_creds = prev_credentials.clone();
            updated_creds
                .providers
                .insert(cred_slot.clone(), key.to_owned());
            if let Err(err) =
                write_private_json(&self.root.join("credentials.json"), &updated_creds)
            {
                let mut cleared = prev_credentials.clone();
                cleared.providers.remove(&cred_slot);
                if self
                    .load_credentials()
                    .ok()
                    .is_none_or(|c| c.providers.contains_key(&cred_slot))
                {
                    let _ = write_private_json(&self.root.join("credentials.json"), &cleared);
                }
                if self
                    .load_credentials()
                    .is_ok_and(|c| !c.providers.contains_key(&cred_slot))
                    && write_private_json(&self.root.join("config.json"), &prev_settings).is_ok()
                    && prev_credentials.providers.contains_key(&cred_slot)
                    && let Some(old_prof) = existing
                    && let Ok(on_disk) = self.load_unlocked()
                    && on_disk.local.profiles.get(name).is_some_and(|p| {
                        crate::model_route::RouteIdentity::disk_unchanged(p, old_prof)
                    })
                {
                    let _ =
                        write_private_json(&self.root.join("credentials.json"), &prev_credentials);
                }
                return Err(err);
            }
        }
        Ok((settings, moved))
    }

    /// Commits a final `(model, ca_file)` selection from `rcode connect local` on an
    /// existing profile under `config.lock` -> `credentials.lock`, rejecting concurrent
    /// edits/deletions of `initial_expected` and rotating/clearing keys when `ca_file` changed.
    pub fn commit_local_profile_connect(
        &self,
        initial_expected: &ProviderSettings,
        name: &str,
        next_profile: ProviderSettings,
        new_key: Option<&str>,
        catalog_verified_noauth: bool,
    ) -> Result<Settings> {
        self.commit_local_profile_connect_with_secrets(
            initial_expected,
            name,
            next_profile,
            new_key,
            catalog_verified_noauth,
            Vec::new,
        )
    }

    pub(crate) fn commit_local_profile_connect_with_secrets(
        &self,
        initial_expected: &ProviderSettings,
        name: &str,
        next_profile: ProviderSettings,
        new_key: Option<&str>,
        catalog_verified_noauth: bool,
        extra_secrets: impl FnOnce() -> Vec<String>,
    ) -> Result<Settings> {
        crate::local::validate_profile_name(name)?;
        if next_profile
            .ca_file
            .as_ref()
            .is_some_and(|ca| !ca.is_absolute())
        {
            bail!("Путь ca_file профиля local должен быть абсолютным");
        }
        next_profile.validate()?;
        if let Some(key) = new_key {
            crate::local::validate_key(key)?;
        }
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let prev_settings = self.load_unlocked()?;
        let current_disk = crate::model_route::configured_local_profile(&prev_settings, name)?
            .ok_or_else(|| anyhow::anyhow!("Профиль local «{name}» больше не сохранён"))?;
        if !crate::model_route::RouteIdentity::disk_unchanged(initial_expected, &current_disk) {
            bail!(
                "Параметры локального профиля «{name}» изменились в другом процессе; повторите подключение"
            );
        }
        let prev_key_required = current_disk
            .local
            .as_ref()
            .is_some_and(|local| local.key_required);
        let mut merged_profile = current_disk.clone();
        merged_profile.ca_file = next_profile.ca_file;
        merged_profile.model = next_profile.model;
        let prev_credentials = self.load_credentials()?;
        let mut live_extra = extra_secrets();
        if let Some(key) = new_key {
            crate::redaction::push_secret_variants(&mut live_extra, key);
        }
        let route_dict = crate::model_route::build_route_secret_dictionary_from_raw(
            prev_credentials.providers.values().cloned(),
            &live_extra,
        )?;
        crate::model_route::check_route_against_secret_dictionary(
            route_dict.as_ref(),
            &merged_profile,
        )?;
        let cred_slot = format!("{}{name}", crate::local::CREDENTIAL_PREFIX);
        let kept_key = current_disk.ca_file == merged_profile.ca_file
            && new_key.is_none()
            && prev_credentials.providers.contains_key(&cred_slot);
        if let Some(local) = merged_profile.local.as_mut() {
            local.key_required =
                new_key.is_some() || kept_key || (!catalog_verified_noauth && prev_key_required);
        }
        merged_profile.validate()?;
        let mut cleared_old_key = false;
        if !kept_key && prev_credentials.providers.contains_key(&cred_slot) {
            self.clear_credential_slot_before_config(&prev_credentials, &cred_slot)?;
            cleared_old_key = true;
        }
        let mut settings = prev_settings.clone();
        settings.remember_provider(&merged_profile);
        check_version(settings.version, "настроек")?;
        if let Err(err) = write_private_json(&self.root.join("config.json"), &settings) {
            if cleared_old_key
                && let Ok(on_disk) = self.load_unlocked()
                && on_disk.local.profiles.get(name).is_some_and(|p| {
                    crate::model_route::RouteIdentity::disk_unchanged(p, &current_disk)
                })
            {
                let _ = write_private_json(&self.root.join("credentials.json"), &prev_credentials);
            }
            return Err(err);
        }
        if let Some(key) = new_key {
            let mut updated_creds = prev_credentials.clone();
            updated_creds
                .providers
                .insert(cred_slot.clone(), key.to_owned());
            if let Err(err) =
                write_private_json(&self.root.join("credentials.json"), &updated_creds)
            {
                let mut cleared = prev_credentials.clone();
                cleared.providers.remove(&cred_slot);
                if self
                    .load_credentials()
                    .ok()
                    .is_none_or(|c| c.providers.contains_key(&cred_slot))
                {
                    let _ = write_private_json(&self.root.join("credentials.json"), &cleared);
                }
                if self
                    .load_credentials()
                    .is_ok_and(|c| !c.providers.contains_key(&cred_slot))
                    && write_private_json(&self.root.join("config.json"), &prev_settings).is_ok()
                    && prev_credentials.providers.contains_key(&cred_slot)
                    && let Ok(on_disk) = self.load_unlocked()
                    && on_disk.local.profiles.get(name).is_some_and(|p| {
                        crate::model_route::RouteIdentity::disk_unchanged(p, &current_disk)
                    })
                {
                    let _ =
                        write_private_json(&self.root.join("credentials.json"), &prev_credentials);
                }
                return Err(err);
            }
        }
        Ok(settings)
    }

    /// Atomically binds `key` to `name` under `config.lock` -> `credentials.lock` ONLY if
    /// the on-disk profile still matches `expected_profile`'s endpoint.
    pub fn commit_local_profile_key(
        &self,
        expected_profile: &ProviderSettings,
        name: &str,
        key: &str,
    ) -> Result<Settings> {
        crate::local::validate_profile_name(name)?;
        crate::local::validate_key(key)?;
        let snapshot_name = expected_profile
            .local
            .as_ref()
            .map(|l| l.profile.as_str())
            .context("Профиль local повреждён: нет параметров local")?;
        if snapshot_name != name {
            bail!("Имя профиля local («{name}») не совпадает со снимком («{snapshot_name}»)");
        }
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let prev_settings = self.load_unlocked()?;
        crate::local_app::check_commit(&prev_settings, expected_profile)?;
        let prev_credentials = self.load_credentials()?;
        let disk_profile = crate::model_route::configured_local_profile(&prev_settings, name)?
            .unwrap_or_else(|| expected_profile.clone());
        if !crate::model_route::RouteIdentity::same_connection(expected_profile, &disk_profile) {
            bail!(
                "Параметры подключения локального профиля «{name}» изменились в другом процессе; выберите профиль заново"
            );
        }
        let key_slice = [key.to_owned()];
        let dict = crate::model_route::build_route_secret_dictionary_from_raw(
            prev_credentials.providers.values().cloned(),
            &key_slice,
        )?;
        crate::model_route::check_route_against_secret_dictionary(dict.as_ref(), &disk_profile)?;
        let slot = format!("{}{name}", crate::local::CREDENTIAL_PREFIX);
        let mut settings = prev_settings.clone();
        let mut wrote_config = false;
        if let Some(local) = settings
            .local
            .profiles
            .get_mut(name)
            .and_then(|p| p.local.as_mut())
            .filter(|l| !l.key_required)
        {
            local.key_required = true;
            check_version(settings.version, "настроек")?;
            if let Err(err) = write_private_json(&self.root.join("config.json"), &settings) {
                if !prev_credentials.providers.contains_key(&slot)
                    && self.load_unlocked().is_ok_and(|on_disk| {
                        on_disk
                            .local
                            .profiles
                            .get(name)
                            .and_then(|p| p.local.as_ref())
                            .is_some_and(|l| l.key_required)
                    })
                {
                    let _ = write_private_json(&self.root.join("config.json"), &prev_settings);
                }
                return Err(err);
            }
            wrote_config = true;
        }
        let mut updated_creds = prev_credentials;
        updated_creds.providers.insert(slot.clone(), key.to_owned());
        if let Err(err) = write_private_json(&self.root.join("credentials.json"), &updated_creds) {
            if wrote_config
                && self
                    .load_credentials()
                    .is_ok_and(|c| !c.providers.contains_key(&slot))
            {
                let _ = write_private_json(&self.root.join("config.json"), &prev_settings);
            }
            return Err(err);
        }
        Ok(settings)
    }

    pub fn save_local_credential(&self, profile: &str, value: &str) -> Result<()> {
        crate::local::validate_profile_name(profile)?;
        crate::local::validate_key(value)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut credentials = self.load_credentials()?;
        credentials.providers.insert(
            format!("{}{profile}", crate::local::CREDENTIAL_PREFIX),
            value.into(),
        );
        write_private_json(&self.root.join("credentials.json"), &credentials)
    }

    pub fn delete_local_credential(&self, profile: &str) -> Result<()> {
        crate::local::validate_profile_name(profile)?;
        let _lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut credentials = self.load_credentials()?;
        if credentials
            .providers
            .remove(&format!("{}{profile}", crate::local::CREDENTIAL_PREFIX))
            .is_some()
        {
            write_private_json(&self.root.join("credentials.json"), &credentials)?;
        }
        Ok(())
    }

    /// Removes a profile together with its key; the active choice is cleared.
    pub fn remove_local_profile(&self, settings: &mut Settings, profile: &str) -> Result<()> {
        crate::local::validate_profile_name(profile)?;
        ensure_directory(&self.root)?;
        let _cfg_lock = lock_state_file(&self.root.join("config.lock"))?;
        let _cred_lock = lock_state_file(&self.root.join("credentials.lock"))?;
        let mut current = self.load_unlocked()?;
        if current.local.profiles.remove(profile).is_none() {
            bail!("Профиль local «{profile}» не найден");
        }
        if current.local.active.as_deref() == Some(profile) {
            current.local.active = None;
        }
        check_version(current.version, "настроек")?;
        // Remove the profile's key FIRST so an error never orphans an undeletable credential.
        let prev_credentials = self.load_credentials()?;
        let slot = format!("{}{profile}", crate::local::CREDENTIAL_PREFIX);
        let removed_cred = prev_credentials.providers.contains_key(&slot);
        if removed_cred {
            self.clear_credential_slot_before_config(&prev_credentials, &slot)?;
        }
        if let Err(err) = write_private_json(&self.root.join("config.json"), &current) {
            if removed_cred
                && let Ok(on_disk) = self.load_unlocked()
                && on_disk.local.profiles.contains_key(profile)
            {
                let _ = write_private_json(&self.root.join("credentials.json"), &prev_credentials);
            }
            return Err(err);
        }
        *settings = current;
        Ok(())
    }

    /// Clears `slot` from `credentials.json` BEFORE `config.json` has been modified. If
    /// `write_private_json` fails on directory `fsync` after `rename` already removed `slot`,
    /// restores `prev_credentials` because the previous endpoint/profile is still in `config.json`.
    fn clear_credential_slot_before_config(
        &self,
        prev_credentials: &Credentials,
        slot: &str,
    ) -> Result<()> {
        let mut cleared = prev_credentials.clone();
        cleared.providers.remove(slot);
        if let Err(err) = write_private_json(&self.root.join("credentials.json"), &cleared) {
            if self
                .load_credentials()
                .is_ok_and(|c| !c.providers.contains_key(slot))
            {
                let _ = write_private_json(&self.root.join("credentials.json"), prev_credentials);
            }
            return Err(err);
        }
        Ok(())
    }

    fn load_credentials(&self) -> Result<Credentials> {
        ensure_directory(&self.root)?;
        let credentials = read_json::<Credentials>(&self.root.join("credentials.json"), "ключей")?
            .unwrap_or_default();
        check_version(credentials.version, "ключей")?;
        Ok(credentials)
    }
}

fn provider_env_names(kind: ProviderKind) -> &'static [&'static str] {
    match kind {
        ProviderKind::Yandex => &["RCODE_YANDEX_API_KEY", "YANDEX_API_KEY"],
        ProviderKind::GigaChat => &[
            "RCODE_GIGACHAT_AUTH_KEY",
            "GIGACHAT_AUTH_KEY",
            "GIGACHAT_CREDENTIALS",
        ],
        ProviderKind::OpenRouter => &["RCODE_OPENROUTER_API_KEY", "OPENROUTER_API_KEY"],
        ProviderKind::Custom => &["RCODE_CUSTOM_API_KEY", "OPENAI_API_KEY"],
        // Generic and cloud env keys must never reach a local server.
        ProviderKind::Local => &[],
    }
}

pub(crate) fn env_redaction_secrets() -> Vec<String> {
    let mut out = Vec::new();
    for kind in ProviderKind::all() {
        let mut primary_found = false;
        for &name in provider_env_names(kind) {
            if let Ok(value) = env::var(name)
                && validate_credential(&value).is_ok()
            {
                if !(out.contains(&value) || primary_found && value == "-") {
                    out.push(value);
                }
                primary_found = true;
            }
        }
    }
    out
}

fn credential_from_env(
    kind: ProviderKind,
    mut lookup: impl FnMut(&str) -> Option<String>,
) -> Result<Option<Credential>> {
    for name in provider_env_names(kind) {
        if let Some(value) = lookup(name) {
            validate_credential(&value)
                .with_context(|| format!("Некорректный ключ в переменной {name}"))?;
            return Ok(Some(Credential {
                value,
                source: format!("env:{name}"),
            }));
        }
    }
    Ok(None)
}

pub(crate) fn validate_credential(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        bail!("Ключ должен быть непустым и не содержать управляющих символов");
    }
    Ok(())
}

fn check_version(version: u32, kind: &str) -> Result<()> {
    if version != FORMAT_VERSION {
        bail!("Неподдерживаемая версия файла {kind}: {version} (ожидается {FORMAT_VERSION})");
    }
    Ok(())
}

fn ensure_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("Не удалось проверить каталог приложения")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("Каталог приложения должен быть обычным каталогом, а не symlink");
    }
    Ok(())
}

pub(crate) fn ensure_private_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => return ensure_directory(path),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("Не удалось проверить каталог приложения"),
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && !parent.exists()
    {
        ensure_private_directory(parent)?;
    }
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(path) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .context("Не удалось установить права каталога приложения")?;
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => ensure_directory(path),
        Err(error) => Err(error).context("Не удалось создать каталог приложения"),
    }
}

pub(crate) fn lock_state_file(path: &Path) -> Result<fs::File> {
    ensure_private_directory(path.parent().context("Нет каталога файла состояния")?)?;
    check_file(path)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .context("Не удалось открыть блокировку файла состояния")?;
    if !file.metadata()?.is_file() {
        bail!("Блокировка должна быть обычным файлом");
    }
    // Several rcode processes may serialize durable writes on a busy disk.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(file),
            Err(error)
                if error.kind() == fs2::lock_contended_error().kind()
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(error) => {
                return Err(error).context("Файл состояния занят другим процессом или недоступен");
            }
        }
    }
}

pub(crate) fn check_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("Файл состояния должен быть обычным файлом, а не symlink");
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Не удалось проверить файл состояния"),
    }
}

fn read_json<T: DeserializeOwned>(path: &Path, kind: &str) -> Result<Option<T>> {
    if !check_file(path)? {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .context("Не удалось открыть файл состояния")?;
    serde_json::from_reader(file).map(Some).map_err(|error| {
        anyhow::anyhow!(
            "Некорректный JSON файла {kind}: строка {}, столбец {}",
            error.line(),
            error.column()
        )
    })
}

/// Atomically replaces an application-owned JSON file with a private (0600 on Unix) file.
/// Existing parent directories keep their permissions; symlink destinations are refused.
/// Критичные файлы состояния: перед перезаписью предыдущая версия уходит в
/// `backups/` (ротация последних копий) — страховка от случайной очистки.
const BACKED_UP_FILES: &[&str] = &["config.json", "permissions.json", "skills.json"];
const BACKUPS_KEEP: usize = 5;

pub fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|_| anyhow::anyhow!("Не удалось сериализовать файл состояния"))?;
    bytes.push(b'\n');
    write_private_bytes(path, &bytes)
}

fn backup_state_file(path: &Path) {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    if !BACKED_UP_FILES.contains(&name) {
        return;
    }
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(previous) = std::fs::read(path) else {
        return;
    };
    let backups = parent.join("backups");
    if ensure_private_directory(&backups).is_err() {
        return;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos() as u64)
        .unwrap_or_default();
    let _ = std::fs::write(backups.join(format!("{name}.{stamp}")), &previous);
    prune_backups(&backups, name);
}

fn prune_backups(backups: &Path, name: &str) {
    let mut stamps: Vec<u64> = std::fs::read_dir(backups)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| {
                    let file = entry.file_name().to_string_lossy().into_owned();
                    let prefix = format!("{name}.");
                    let stamp = file.strip_prefix(&prefix)?;
                    stamp.parse::<u64>().ok()
                })
                .collect()
        })
        .unwrap_or_default();
    stamps.sort_unstable();
    stamps.reverse();
    for stamp in stamps.into_iter().skip(BACKUPS_KEEP) {
        let _ = std::fs::remove_file(backups.join(format!("{name}.{stamp}")));
    }
}

pub(crate) fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    backup_state_file(path);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_directory(parent)?;
    check_file(path)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .context("Не удалось создать временный файл состояния")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .context("Не удалось установить права файла состояния")?;
    }
    temporary
        .write_all(bytes)
        .context("Не удалось записать файл состояния")?;
    temporary
        .as_file()
        .sync_all()
        .context("Не удалось синхронизировать файл состояния")?;
    // Recheck immediately before replacement; rename does not follow a destination symlink.
    check_file(path)?;
    temporary
        .persist(path)
        .map_err(|error| anyhow::anyhow!("Не удалось заменить файл состояния: {}", error.error))?;
    #[cfg(unix)]
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("Не удалось синхронизировать каталог состояния")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, fs};

    #[test]
    fn state_lock_waits_for_a_slow_writer_without_losing_exclusion() {
        use std::{sync::mpsc, time::Duration};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state.lock");
        let first = lock_state_file(&path).unwrap();
        let (started, ready) = mpsc::channel();
        let (finished, result) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            let lock = lock_state_file(&path);
            finished.send(lock.is_ok()).unwrap();
            lock.unwrap()
        });
        ready.recv().unwrap();
        // A competing process can spend more than 500 ms flushing its state.
        assert!(matches!(
            result.recv_timeout(Duration::from_millis(650)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(first);
        assert!(result.recv_timeout(Duration::from_secs(3)).unwrap());
        drop(worker.join().unwrap());
    }
    #[test]
    fn project_permissions_round_trip_and_legacy_defaults_do_not_enable_full_access_globally() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let store = ConfigStore::at(temp.path().join("state")).unwrap();
        let settings: Settings = serde_json::from_value(
            serde_json::json!({"version":1,"active":"custom","providers":{}}),
        )
        .unwrap();
        store.save(&settings).unwrap();
        assert_eq!(store.permissions_for(&first).unwrap(), ApprovalMode::Ask);
        store
            .save_permissions(&first, ApprovalMode::FullAccess)
            .unwrap();
        let loaded = ConfigStore::at(store.root()).unwrap();
        assert_eq!(
            loaded.permissions_for(&first).unwrap(),
            ApprovalMode::FullAccess
        );
        assert_eq!(loaded.permissions_for(&second).unwrap(), ApprovalMode::Ask);
        use clap::Parser;
        let default = crate::cli::Cli::parse_from(["rcode"]);
        assert_eq!(
            default.for_project(ApprovalMode::FullAccess).permissions(),
            ApprovalMode::FullAccess
        );
        let explicit = crate::cli::Cli::parse_from(["rcode", "--approval-mode", "ask"]);
        assert_eq!(
            explicit.for_project(ApprovalMode::FullAccess).permissions(),
            ApprovalMode::Ask
        );
    }

    #[test]
    fn saving_an_older_provider_snapshot_does_not_restore_revoked_full_access() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        fs::create_dir(&root).unwrap();
        let store = ConfigStore::at(temp.path().join("state")).unwrap();
        store.save(&Settings::default()).unwrap();
        store
            .save_permissions(&root, ApprovalMode::FullAccess)
            .unwrap();
        let stale = store.load().unwrap();
        store.save_permissions(&root, ApprovalMode::Ask).unwrap();
        store.save(&stale).unwrap();
        assert_eq!(store.permissions_for(&root).unwrap(), ApprovalMode::Ask);
    }

    #[test]
    fn explicit_effort_survives_config_round_trip_and_defaults_are_omitted() {
        let settings: ProviderSettings = serde_json::from_value(serde_json::json!({
            "kind": "openrouter", "model": "reasoning-model", "effort": "high"
        }))
        .unwrap();
        assert_eq!(serde_json::to_value(&settings).unwrap()["effort"], "high");
        let legacy: ProviderSettings = serde_json::from_value(serde_json::json!({
            "kind": "openrouter", "model": "legacy-model"
        }))
        .unwrap();
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("effort")
                .is_none()
        );
        assert_eq!(legacy.effort, Effort::Auto);
        for (effort, name) in Effort::all().into_iter().zip([
            "auto", "none", "minimal", "low", "medium", "high", "xhigh", "max",
        ]) {
            assert_eq!(effort.as_str(), name);
            assert_eq!(effort.to_string(), name);
            assert_eq!(name.parse::<Effort>().unwrap(), effort);
            assert_eq!(serde_json::to_value(effort).unwrap(), name);
        }
        assert!("HIGH".parse::<Effort>().is_err());
        assert!("unknown".parse::<Effort>().is_err());
        assert!(
            serde_json::from_value::<ProviderSettings>(serde_json::json!({
                "kind":"openrouter", "model":"reasoning-model", "effort":"unknown"
            }))
            .is_err()
        );
    }

    #[test]
    fn provider_validation_rejects_effort_outside_documented_baseline() {
        for kind in [ProviderKind::Yandex, ProviderKind::GigaChat] {
            for effort in [
                "auto", "low", "medium", "high", "none", "minimal", "xhigh", "max",
            ] {
                let mut value = serde_json::to_value(ProviderSettings::new(kind)).unwrap();
                value["folder_id"] = serde_json::json!("folder");
                value["effort"] = serde_json::json!(effort);
                let settings: ProviderSettings = serde_json::from_value(value).unwrap();
                assert_eq!(
                    settings.validate().is_ok(),
                    matches!(effort, "auto" | "low" | "medium" | "high"),
                    "{kind} accepted unsupported effort {effort}"
                );
            }
        }
        for kind in [ProviderKind::OpenRouter, ProviderKind::Custom] {
            for effort in Effort::all() {
                let mut settings = ProviderSettings::new(kind);
                settings.effort = effort;
                settings.validate().unwrap();
            }
        }
    }

    #[test]
    fn provider_kinds_and_defaults_are_stable() {
        let names = ["yandex", "gigachat", "openrouter", "custom"];
        for (kind, name) in ProviderKind::all().into_iter().zip(names) {
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.to_string(), name);
            assert_eq!(name.parse::<ProviderKind>().unwrap(), kind);
            let settings = ProviderSettings::new(kind);
            assert_eq!(settings.kind, kind);
            assert!(settings.stream);
            assert_eq!(settings.max_output_tokens, 4096);
            assert_eq!(settings.request_timeout_secs, 300);
            assert_eq!(settings.idle_timeout_secs, 90);
        }
        assert!("unknown".parse::<ProviderKind>().is_err());
        assert_eq!(
            ProviderSettings::new(ProviderKind::Yandex).model,
            "deepseek-v4.1-flash/latest"
        );
        assert_eq!(
            ProviderSettings::new(ProviderKind::Yandex)
                .base_url
                .as_deref(),
            Some("https://ai.api.cloud.yandex.net/v1")
        );
        assert_eq!(
            ProviderSettings::new(ProviderKind::GigaChat).model,
            "GigaChat"
        );
        assert_eq!(
            ProviderSettings::new(ProviderKind::GigaChat)
                .base_url
                .as_deref(),
            Some("https://api.giga.chat/v1")
        );
        assert_eq!(
            ProviderSettings::new(ProviderKind::OpenRouter).model,
            "z-ai/glm-5.3-flash"
        );
        assert_eq!(
            ProviderSettings::new(ProviderKind::Custom)
                .base_url
                .as_deref(),
            Some("http://localhost:11434/v1")
        );
    }

    #[test]
    fn provider_validation_enforces_safe_urls_and_yandex_folder() {
        let mut settings = ProviderSettings::new(ProviderKind::Custom);
        for endpoint in [
            "https://example.com/v1",
            "http://localhost:8080/v1",
            "http://127.0.0.2/v1",
            "http://[::1]/v1",
        ] {
            settings.base_url = Some(endpoint.into());
            settings.validate().unwrap();
        }
        for endpoint in [
            "http://example.com/v1",
            "http://localhost.evil/v1",
            "ftp://127.0.0.1/v1",
            "https://user:secret@example.com/v1",
            "https://@example.com/v1",
            "https://example.com/v1?key=secret",
            "https://example.com/v1#secret",
            "https://example.com/\n",
        ] {
            settings.base_url = Some(endpoint.into());
            assert!(settings.validate().is_err(), "accepted an unsafe endpoint");
        }
        settings.base_url = None;
        settings.auth_url = Some("http://example.com/oauth".into());
        assert!(settings.validate().is_err());

        let mut yandex = ProviderSettings::new(ProviderKind::Yandex);
        assert!(yandex.validate().is_err());
        yandex.folder_id = Some("folder-id".into());
        yandex.validate().unwrap();
        yandex.folder_id = None;
        yandex.model = "gpt://folder-id/yandexgpt/latest".into();
        yandex.validate().unwrap();
        yandex.model = "gpt://folder-id".into();
        assert!(yandex.validate().is_err());
    }

    #[test]
    fn optional_settings_deserialize_with_defaults() {
        let settings: ProviderSettings =
            serde_json::from_str(r#"{"kind":"openrouter","model":"model"}"#).unwrap();
        assert!(settings.base_url.is_none());
        assert!(settings.folder_id.is_none());
        assert!(settings.auth_url.is_none());
        assert!(settings.scope.is_none());
        assert!(settings.ca_file.is_none());
        assert!(settings.stream);
        assert_eq!(settings.max_output_tokens, 4096);
        assert_eq!(settings.idle_timeout_secs, 90);
        assert_eq!(
            serde_json::to_value(&settings).unwrap()["request_timeout_secs"],
            300
        );
        let mut settings = Settings::default();
        assert_eq!(settings.version, 1);
        assert_eq!(settings.active, ProviderKind::Yandex);
        assert_eq!(settings.providers.len(), 4);
        settings.providers.remove("openrouter");
        assert_eq!(
            settings.provider(ProviderKind::OpenRouter).kind,
            ProviderKind::OpenRouter
        );
    }

    #[test]
    fn final_review_settings_are_defaulted_and_round_trip_without_changing_active_provider() {
        let legacy: Settings = serde_json::from_value(serde_json::json!({
            "version": 1,
            "active": "custom",
            "providers": {}
        }))
        .unwrap();
        assert!(matches!(legacy.final_review, ReviewTarget::Same));
        let serialized = serde_json::to_value(&legacy).unwrap();
        assert!(serialized.get("final_review").is_none());

        let mut selected = legacy.clone();
        let mut snapshot = ProviderSettings::new(ProviderKind::OpenRouter);
        snapshot.model = "selected-review-model".into();
        snapshot.base_url = Some("https://review.example/v1".into());
        selected.final_review = ReviewTarget::Selected { snapshot };
        let saved = serde_json::to_value(&selected).unwrap();
        let loaded: Settings = serde_json::from_value(saved).unwrap();
        assert_eq!(loaded.active, ProviderKind::Custom);
        assert!(matches!(
            loaded.final_review,
            ReviewTarget::Selected { snapshot }
                if snapshot.kind == ProviderKind::OpenRouter && snapshot.model == "selected-review-model"
        ));
        assert!(loaded.providers.is_empty());
    }

    #[test]
    fn request_timeout_defaults_are_backward_compatible_and_explicit_limits_are_validated() {
        let legacy: ProviderSettings = serde_json::from_value(serde_json::json!({
            "kind":"gigachat", "model":"GigaChat-3-Ultra", "idle_timeout_secs":90
        }))
        .unwrap();
        let value = serde_json::to_value(&legacy).unwrap();
        assert_eq!(value["request_timeout_secs"], 300);
        assert_eq!(value["idle_timeout_secs"], 90);
        for seconds in [0, 1, 7] {
            let mut value = value.clone();
            value["request_timeout_secs"] = serde_json::json!(seconds);
            let settings: ProviderSettings = serde_json::from_value(value).unwrap();
            assert_eq!(settings.validate().is_ok(), seconds > 0);
            assert_eq!(
                serde_json::to_value(&settings).unwrap()["request_timeout_secs"],
                seconds
            );
        }
    }

    #[test]
    fn settings_round_trip_and_corruption_are_explicit() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        assert_eq!(store.root(), temp.path().join("rcode"));
        assert_eq!(store.sessions_dir(), store.root().join("sessions"));
        assert!(!store.exists());
        assert_eq!(store.load().unwrap().version, 1);
        let mut settings = Settings {
            active: ProviderKind::Custom,
            ..Settings::default()
        };
        store.save(&settings).unwrap();
        assert!(store.exists());
        assert_eq!(store.load().unwrap().active, ProviderKind::Custom);
        fs::write(store.root().join("config.json"), b"broken-json").unwrap();
        assert!(store.load().is_err());
        fs::write(
            store.root().join("config.json"),
            br#"{"version":99,"active":"custom","providers":{}}"#,
        )
        .unwrap();
        assert!(store.load().unwrap_err().to_string().contains("99"));
        settings.version = 99;
        assert!(store.save(&settings).is_err());
    }

    #[test]
    fn credential_resolution_is_provider_specific_and_ordered() {
        let env: BTreeMap<String, String> = [
            ("RCODE_OPENROUTER_API_KEY", "rcode-router"),
            ("OPENROUTER_API_KEY", "router"),
            ("RCODE_YANDEX_API_KEY", "rcode-yandex"),
            ("YANDEX_API_KEY", "yandex"),
            ("RCODE_GIGACHAT_AUTH_KEY", "rcode-giga"),
            ("GIGACHAT_AUTH_KEY", "giga"),
            ("GIGACHAT_CREDENTIALS", "giga-legacy"),
            ("RCODE_CUSTOM_API_KEY", "rcode-custom"),
            ("OPENAI_API_KEY", "openai"),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
        for (kind, expected) in [
            (ProviderKind::OpenRouter, "rcode-router"),
            (ProviderKind::Yandex, "rcode-yandex"),
            (ProviderKind::GigaChat, "rcode-giga"),
            (ProviderKind::Custom, "rcode-custom"),
        ] {
            let credential = credential_from_env(kind, |name| env.get(name).cloned())
                .unwrap()
                .unwrap();
            assert_eq!(credential.value, expected);
            assert!(credential.source.starts_with("env:"));
        }
        for (kind, var, expected) in [
            (ProviderKind::OpenRouter, "OPENROUTER_API_KEY", "router"),
            (ProviderKind::Yandex, "YANDEX_API_KEY", "yandex"),
            (ProviderKind::GigaChat, "GIGACHAT_AUTH_KEY", "giga"),
            (
                ProviderKind::GigaChat,
                "GIGACHAT_CREDENTIALS",
                "giga-legacy",
            ),
            (ProviderKind::Custom, "OPENAI_API_KEY", "openai"),
        ] {
            let credential =
                credential_from_env(kind, |name| (name == var).then(|| env[name].clone()))
                    .unwrap()
                    .unwrap();
            assert_eq!(credential.value, expected);
        }
        for kind in [
            ProviderKind::Yandex,
            ProviderKind::GigaChat,
            ProviderKind::OpenRouter,
        ] {
            assert!(
                credential_from_env(kind, |name| (name == "OPENAI_API_KEY")
                    .then(|| "generic-secret".into()))
                .unwrap()
                .is_none()
            );
        }
        assert!(credential_from_env(ProviderKind::Custom, |_| Some("\nsecret".into())).is_err());
    }

    #[test]
    fn public_store_uses_rcode_home_and_provider_env_without_global_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("portable-rcode");
        let store = ConfigStore::at(&root).unwrap();
        store
            .save_credential(ProviderKind::Yandex, "stored-yandex")
            .unwrap();
        store
            .save_credential(ProviderKind::OpenRouter, "stored-router")
            .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::tests::isolated_environment_entrypoint",
                "--ignored",
            ])
            .env_clear()
            .env("RCODE_HOME", &root)
            .env("RCODE_CONFIG_TEST_CHILD", "1")
            .env("OPENAI_API_KEY", "custom-env")
            .env("OPENROUTER_API_KEY", "router-env")
            .env("RCODE_OPENROUTER_API_KEY", "rcode-router-env")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated credential process failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "entrypoint for a test process with an isolated environment"]
    fn isolated_environment_entrypoint() {
        assert_eq!(std::env::var("RCODE_CONFIG_TEST_CHILD").unwrap(), "1");
        let store = ConfigStore::new().unwrap();
        assert_eq!(
            store.root(),
            Path::new(&std::env::var_os("RCODE_HOME").unwrap())
        );
        assert_eq!(
            store
                .credential(ProviderKind::OpenRouter)
                .unwrap()
                .unwrap()
                .value,
            "rcode-router-env"
        );
        assert_eq!(
            store
                .credential(ProviderKind::Custom)
                .unwrap()
                .unwrap()
                .value,
            "custom-env"
        );
        let yandex = store.credential(ProviderKind::Yandex).unwrap().unwrap();
        assert_eq!(yandex.value, "stored-yandex");
        assert_eq!(yandex.source, "credentials.json");
        assert!(store.credential(ProviderKind::GigaChat).unwrap().is_none());
        // Local profiles never inherit OPENAI_API_KEY or another env key, and
        // a stored local key never becomes the custom key.
        let mut settings = store.load().unwrap();
        let profile = crate::local::profile_settings(
            "isolated",
            "http://127.0.0.1:8080/v1",
            crate::local::LocalRuntime::LlamaCpp,
            "m",
        );
        settings.remember_provider(&profile);
        store.save(&settings).unwrap();
        assert!(matches!(
            store.credential_for(&profile).unwrap(),
            CredentialState::NotRequired
        ));
        store
            .save_local_credential("isolated", "isolated-local-key")
            .unwrap();
        assert!(
            store
                .credential(ProviderKind::Custom)
                .unwrap()
                .unwrap()
                .value
                == "custom-env",
            "custom must keep its env key"
        );
        assert!(
            matches!(store.credential_for(&profile).unwrap(), CredentialState::Present(c) if c.value == "isolated-local-key")
        );
        let router = ProviderSettings::new(ProviderKind::GigaChat);
        assert!(matches!(
            store.credential_for(&router).unwrap(),
            CredentialState::Missing
        ));
    }

    #[test]
    fn credentials_are_separate_validated_and_redacted() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let secret = "a-secret-never-log-this";
        store.save(&Settings::default()).unwrap();
        store
            .save_credential(ProviderKind::OpenRouter, secret)
            .unwrap();
        assert!(
            !fs::read_to_string(store.root().join("config.json"))
                .unwrap()
                .contains(secret)
        );
        let saved = store.load_credentials().unwrap();
        assert_eq!(saved.providers.get("openrouter").unwrap(), secret);
        let credential = Credential {
            value: secret.into(),
            source: "credentials.json".into(),
        };
        assert!(!format!("{credential:?}").contains(secret));
        for invalid in ["", "   ", "secret\nsecond", "secret\rsecond"] {
            let error = store
                .save_credential(ProviderKind::OpenRouter, invalid)
                .unwrap_err();
            assert!(!error.to_string().contains("second"));
        }
        store.delete_credential(ProviderKind::OpenRouter).unwrap();
        assert!(
            !store
                .load_credentials()
                .unwrap()
                .providers
                .contains_key("openrouter")
        );
        store.delete_credential(ProviderKind::OpenRouter).unwrap();
        fs::write(
            store.root().join("credentials.json"),
            br#"{"version":1,"providers":{"custom":1234567890}}"#,
        )
        .unwrap();
        let error = store.load_credentials().unwrap_err();
        assert!(!error.to_string().contains("1234567890"));
    }

    #[test]
    fn failed_serialization_does_not_replace_existing_json() {
        struct CannotSerialize;
        impl serde::Serialize for CannotSerialize {
            fn serialize<S: serde::Serializer>(
                &self,
                _: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("serialization failed"))
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state.json");
        write_private_json(&path, &serde_json::json!({"before":true})).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(write_private_json(&path, &CannotSerialize).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn writes_are_private_without_changing_existing_parent_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        store.save(&Settings::default()).unwrap();
        store
            .save_credential(ProviderKind::Custom, "private-key")
            .unwrap();
        for directory in [store.root().to_path_buf(), store.sessions_dir()] {
            assert_eq!(
                fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        for file in ["config.json", "credentials.json"] {
            assert_eq!(
                fs::metadata(store.root().join(file))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::metadata(temp.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn secret_store_refuses_symlinks() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let outside = temp.path().join("outside.json");
        fs::write(&outside, b"do not touch").unwrap();
        symlink(&outside, store.root().join("credentials.json")).unwrap();
        assert!(store.load_credentials().is_err());
        assert!(store.save_credential(ProviderKind::Custom, "key").is_err());
        assert!(store.delete_credential(ProviderKind::Custom).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"do not touch");
        let linked_root = temp.path().join("linked-root");
        symlink(store.root(), &linked_root).unwrap();
        assert!(ConfigStore::at(linked_root).is_err());
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;
    use crate::local::{LocalRuntime, LocalSettings};

    fn local_profile(name: &str, base_url: &str) -> ProviderSettings {
        crate::local::profile_settings(name, base_url, LocalRuntime::Ollama, "qwen3:8b")
    }

    #[test]
    fn local_kind_round_trips_and_all_has_five() {
        assert_eq!(ProviderKind::all().len(), 5);
        assert_eq!(ProviderKind::Local.as_str(), "local");
        assert_eq!(
            "local".parse::<ProviderKind>().unwrap(),
            ProviderKind::Local
        );
        assert_eq!(
            serde_json::to_value(ProviderKind::Local).unwrap(),
            serde_json::json!("local")
        );
        let defaults = Settings::default();
        assert!(!defaults.providers.contains_key("local"));
        let value = serde_json::to_value(&defaults).unwrap();
        assert!(
            value.get("local").is_none(),
            "empty profiles are not written"
        );
    }

    #[test]
    fn old_config_without_local_loads_and_saves_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let legacy = serde_json::json!({
            "version": 1,
            "active": "openrouter",
            "providers": {
                "openrouter": {"kind":"openrouter","model":"z-ai/glm-5.3-flash","base_url":"https://openrouter.ai/api/v1","folder_id":null,"auth_url":null,"scope":null,"ca_file":null,"stream":true,"max_output_tokens":4096,"request_timeout_secs":300,"idle_timeout_secs":90},
                "custom": {"kind":"custom","model":"local","base_url":"http://localhost:11434/v1","folder_id":null,"auth_url":null,"scope":null,"ca_file":null,"stream":true,"max_output_tokens":4096,"request_timeout_secs":300,"idle_timeout_secs":90}
            }
        });
        fs::write(
            store.root().join("config.json"),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let settings = store.load().unwrap();
        assert!(settings.local.is_empty());
        store.save(&settings).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(store.root().join("config.json")).unwrap()).unwrap();
        assert_eq!(saved, legacy);
    }

    #[test]
    fn local_profiles_round_trip_with_active() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let mut settings = Settings::default();
        settings.remember_provider(&local_profile("qwen-mlx", "http://127.0.0.1:8080/v1"));
        settings.remember_provider(&local_profile("ollama", "http://127.0.0.1:11434/v1"));
        assert_eq!(settings.active, ProviderKind::Local);
        assert_eq!(settings.local.active.as_deref(), Some("ollama"));
        settings.local.active = Some("qwen-mlx".into());
        store.save(&settings).unwrap();
        let loaded = ConfigStore::at(store.root()).unwrap().load().unwrap();
        assert_eq!(loaded.active, ProviderKind::Local);
        let active = loaded.provider(ProviderKind::Local);
        assert_eq!(active.base_url.as_deref(), Some("http://127.0.0.1:8080/v1"));
        assert_eq!(active.local.as_ref().unwrap().profile, "qwen-mlx");
        assert!(!loaded.providers.contains_key("local"));
        let raw: serde_json::Value =
            serde_json::from_slice(&fs::read(store.root().join("config.json")).unwrap()).unwrap();
        assert_eq!(raw["local"]["active"], "qwen-mlx");
        assert_eq!(
            raw["local"]["profiles"]["qwen-mlx"]["local"]["runtime"],
            "ollama"
        );
        assert!(raw["providers"]["openrouter"].get("local").is_none());
    }

    #[test]
    fn local_without_profiles_is_an_unsaved_invalid_draft() {
        let settings = Settings::default();
        let draft = settings.provider(ProviderKind::Local);
        assert_eq!(draft.kind, ProviderKind::Local);
        assert!(draft.local.is_some());
        assert!(draft.validate().is_err(), "a draft needs a model");
        assert!(
            serde_json::to_value(&settings)
                .unwrap()
                .get("local")
                .is_none()
        );
    }

    #[test]
    fn local_validate_rejects_non_loopback_and_userinfo() {
        for url in [
            "http://192.168.1.10:8080/v1",
            "https://example.com/v1",
            "http://example.com/v1",
            "http://user@127.0.0.1:8080/v1",
            "http://user:pw@localhost:8080/v1",
            "http://127.0.0.1:8080/v1?key=x",
            "http://localhost.evil/v1",
            "http://[::ffff:127.0.0.1]:8080/v1",
            "ftp://127.0.0.1/v1",
        ] {
            let profile = local_profile("p", url);
            let error = profile.validate().unwrap_err().to_string();
            assert!(
                error.contains("127.0.0.1") || error.contains("URL"),
                "{url}: {error}"
            );
        }
        let mut missing = local_profile("p", "http://127.0.0.1:8080/v1");
        missing.base_url = None;
        assert!(missing.validate().is_err());
        let mut wrong = local_profile("p", "http://127.0.0.1:8080/v1");
        wrong.local = None;
        assert!(wrong.validate().is_err());
    }

    #[test]
    fn local_validate_accepts_localhost_127_x_ipv6() {
        for url in [
            "http://localhost:11434/v1",
            "http://127.0.0.1:8080/v1",
            "http://127.0.0.2:1234/v1",
            "http://[::1]:8080/v1",
            "https://localhost:8443/v1",
        ] {
            local_profile("p", url).validate().unwrap();
        }
    }

    #[test]
    fn local_effort_must_be_auto() {
        for effort in Effort::all() {
            let mut profile = local_profile("p", "http://127.0.0.1:8080/v1");
            profile.effort = effort;
            assert_eq!(
                profile.validate().is_ok(),
                effort == Effort::Auto,
                "{effort}"
            );
        }
    }

    #[test]
    fn local_output_cap_8192_and_quarter_ctx() {
        let mut profile = local_profile("p", "http://127.0.0.1:8080/v1");
        assert_eq!(profile.max_output_tokens, 4096);
        assert_eq!(profile.request_timeout_secs, 600);
        assert_eq!(profile.idle_timeout_secs, 180);
        assert_eq!(profile.local.as_ref().unwrap().context_tokens, 32_768);
        profile.max_output_tokens = 8192;
        profile.validate().unwrap();
        profile.max_output_tokens = 8193;
        assert!(profile.validate().is_err());
        profile.local.as_mut().unwrap().context_tokens = 16_384;
        profile.max_output_tokens = 4096;
        profile.validate().unwrap();
        profile.max_output_tokens = 4097;
        assert!(profile.validate().is_err());
        profile.max_output_tokens = 1024;
        profile.local.as_mut().unwrap().context_tokens = 1024;
        assert!(profile.validate().is_err(), "context below the minimum");
    }

    #[test]
    fn profile_name_rules() {
        for name in ["a", "qwen-mlx", "ollama.2", "x_y", "0abc", &"a".repeat(32)] {
            crate::local::validate_profile_name(name).unwrap();
        }
        for name in [
            "",
            "-a",
            ".a",
            "A",
            "имя",
            "a b",
            "a/b",
            "a:b",
            &"a".repeat(33),
        ] {
            assert!(crate::local::validate_profile_name(name).is_err(), "{name}");
        }
        let mut profile = local_profile("Bad Name", "http://127.0.0.1:8080/v1");
        assert!(profile.validate().is_err());
        profile.local = Some(LocalSettings {
            profile: "ok".into(),
            ..profile.local.clone().unwrap()
        });
        profile.validate().unwrap();
    }

    #[test]
    fn cloud_kinds_cannot_carry_local_settings() {
        let mut custom = ProviderSettings::new(ProviderKind::Custom);
        custom.local = local_profile("p", "http://127.0.0.1:8080/v1").local;
        assert!(custom.validate().is_err());
    }

    #[test]
    fn local_credential_never_reads_env() {
        let env: BTreeMap<&str, &str> = [
            ("OPENAI_API_KEY", "generic-secret"),
            ("RCODE_CUSTOM_API_KEY", "custom-secret"),
            ("RCODE_LOCAL_API_KEY", "local-env-secret"),
        ]
        .into_iter()
        .collect();
        assert!(
            credential_from_env(ProviderKind::Local, |name| env
                .get(name)
                .map(|v| (*v).into()))
            .unwrap()
            .is_none()
        );
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let mut settings = Settings::default();
        let profile = local_profile("noauth", "http://127.0.0.1:8080/v1");
        settings.remember_provider(&profile);
        store.save(&settings).unwrap();
        assert!(store.credential(ProviderKind::Local).unwrap().is_none());
        assert!(matches!(
            store.credential_for(&profile).unwrap(),
            CredentialState::NotRequired
        ));
    }

    #[test]
    fn local_key_stored_under_profile_and_deleted_with_profile() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let mut settings = Settings::default();
        let first = local_profile("first", "http://127.0.0.1:8080/v1");
        let second = local_profile("second", "http://localhost:8080/v1");
        settings.remember_provider(&first);
        settings.remember_provider(&second);
        store.save(&settings).unwrap();
        store
            .save_local_credential("first", "first-secret-key")
            .unwrap();
        let raw: serde_json::Value =
            serde_json::from_slice(&fs::read(store.root().join("credentials.json")).unwrap())
                .unwrap();
        assert_eq!(raw["providers"]["local:first"], "first-secret-key");
        assert!(raw["providers"].get("local").is_none());
        match store.credential_for(&first).unwrap() {
            CredentialState::Present(credential) => {
                assert_eq!(credential.value, "first-secret-key");
                assert_eq!(credential.source, "credentials.json");
            }
            _ => panic!("profile key expected"),
        }
        assert!(matches!(
            store.credential_for(&second).unwrap(),
            CredentialState::NotRequired
        ));
        // Cloud kinds never see a local profile key (env-independent check;
        // the isolated child process covers resolution with a cleared env).
        assert!(!raw["providers"].as_object().unwrap().contains_key("custom"));
        assert!(store.credential(ProviderKind::Local).unwrap().is_none());
        store.remove_local_profile(&mut settings, "first").unwrap();
        assert!(!settings.local.profiles.contains_key("first"));
        assert!(store.local_credential("first").unwrap().is_none());
        assert!(
            ConfigStore::at(store.root())
                .unwrap()
                .load()
                .unwrap()
                .local
                .profiles
                .contains_key("second")
        );
    }

    #[test]
    fn local_credentials_and_settings_never_use_unscoped_local_entries() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        assert!(
            store
                .save_credential(ProviderKind::Local, "orphan-local-key")
                .is_err()
        );
        assert!(store.save_local_credential("box", "short").is_err());
        let mut settings = Settings::default();
        let mut broken = ProviderSettings::new(ProviderKind::Local);
        broken.local = None;
        settings.remember_provider(&broken);
        assert!(!settings.providers.contains_key("local"));
        assert_eq!(settings.active, ProviderKind::Yandex);
        assert!(
            !fs::read_to_string(store.root().join("credentials.json"))
                .unwrap_or_default()
                .contains("orphan-local-key")
        );
    }

    #[test]
    fn deleted_profile_snapshot_works_without_key_and_fails_when_key_was_required() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let mut settings = Settings::default();
        let open = local_profile("open", "http://127.0.0.1:8080/v1");
        let mut keyed = local_profile("keyed", "http://127.0.0.1:8081/v1");
        keyed.local.as_mut().unwrap().key_required = true;
        settings.remember_provider(&open);
        settings.remember_provider(&keyed);
        store.save(&settings).unwrap();
        store
            .save_local_credential("keyed", "keyed-secret-value")
            .unwrap();
        store.remove_local_profile(&mut settings, "open").unwrap();
        store.remove_local_profile(&mut settings, "keyed").unwrap();
        // Session snapshots outlive their profiles.
        assert!(matches!(
            store.credential_for(&open).unwrap(),
            CredentialState::NotRequired
        ));
        let error = store.credential_for(&keyed).unwrap_err().to_string();
        assert!(error.contains("удалён"), "{error}");
        assert!(!error.contains("keyed-secret-value"));
    }

    #[test]
    fn local_key_is_bound_to_the_snapshot_endpoint() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let mut settings = Settings::default();
        let profile = local_profile("keyed", "http://127.0.0.1:8080/v1");
        settings.remember_provider(&profile);
        store.save(&settings).unwrap();
        store
            .save_local_credential("keyed", "keyed-secret")
            .unwrap();
        // Host aliases of the same loopback endpoint keep the key.
        let mut alias = profile.clone();
        alias.base_url = Some("http://localhost:8080/v1/".into());
        assert!(matches!(
            store.credential_for(&alias).unwrap(),
            CredentialState::Present(_)
        ));
        // A different port is a different server: never send the key there.
        let mut moved = profile.clone();
        moved.base_url = Some("http://127.0.0.1:9090/v1".into());
        let error = store.credential_for(&moved).unwrap_err().to_string();
        assert!(
            error.contains("/provider") || error.contains("--profile"),
            "{error}"
        );
        assert!(!error.contains("keyed-secret"));
        // A deleted profile has no key; a no-auth server still works.
        store.remove_local_profile(&mut settings, "keyed").unwrap();
        assert!(matches!(
            store.credential_for(&profile).unwrap(),
            CredentialState::NotRequired
        ));
    }

    #[test]
    fn key_required_profile_without_key_is_missing() {
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        let mut settings = Settings::default();
        let mut profile = local_profile("needs-key", "http://127.0.0.1:8080/v1");
        profile.local.as_mut().unwrap().key_required = true;
        settings.remember_provider(&profile);
        store.save(&settings).unwrap();
        assert!(matches!(
            store.credential_for(&profile).unwrap(),
            CredentialState::Missing
        ));
    }

    #[test]
    fn custom_credential_unchanged() {
        // Values are never printed: developer environments may hold real keys.
        let temp = tempfile::tempdir().unwrap();
        let store = ConfigStore::at(temp.path().join("rcode")).unwrap();
        store
            .save_credential(ProviderKind::Custom, "custom-stored")
            .unwrap();
        let custom = ProviderSettings::new(ProviderKind::Custom);
        assert!(matches!(
            store.credential_for(&custom).unwrap(),
            CredentialState::Present(_)
        ));
    }
}
#[test]
fn shell_rules_roundtrip_per_project() {
    let temp = tempfile::tempdir().unwrap();
    let store = ConfigStore::at(temp.path().join("home")).unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    assert!(store.shell_rules(&project).is_empty());
    store.add_shell_rule(&project, "printf").unwrap();
    store.add_shell_rule(&project, "cargo").unwrap();
    store.add_shell_rule(&project, "printf").unwrap();
    assert_eq!(store.shell_rules(&project), ["cargo", "printf"]);
    let saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(store.root().join("permissions.json")).unwrap())
            .unwrap();
    let project_key = project.canonicalize().unwrap().display().to_string();
    let entry = &saved["shell_allow"][&project_key];
    assert_eq!(entry.as_array().map(Vec::len), Some(2), "файл: {saved}");
    assert_eq!(entry[0], "cargo");
    // Другой проект не получает чужих правил.
    let other = temp.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    assert!(store.shell_rules(&other).is_empty());
    store
        .add_shell_rule(&project, "не токен с пробелом")
        .unwrap_err();
    // Правила и режим сосуществуют в одном файле.
    store.save_permissions(&project, ApprovalMode::Ask).unwrap();
    assert_eq!(store.permissions_for(&project).unwrap(), ApprovalMode::Ask);
    assert_eq!(store.shell_rules(&project), ["cargo", "printf"]);
}
#[test]
fn migration_moves_the_legacy_home_into_rcode_once() {
    let temp = tempfile::tempdir().unwrap();
    let legacy = temp.path().join("legacy").join("rcode");
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("config.json"), "{}").unwrap();
    fs::create_dir_all(legacy.join("skills/demo")).unwrap();
    fs::write(legacy.join("skills/demo/SKILL.md"), "x").unwrap();
    let root = temp.path().join("home").join(".rcode");

    migrate_from_legacy(&root, Some(&legacy)).unwrap();
    assert!(root.join("config.json").is_file());
    assert!(root.join("skills/demo/SKILL.md").is_file());
    assert!(!legacy.exists(), "старый каталог переносится");

    // Повторный запуск не мешает: новый каталог не пуст.
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("stale.json"), "{}").unwrap();
    migrate_from_legacy(&root, Some(&legacy)).unwrap();
    assert!(
        legacy.join("stale.json").is_file(),
        "непустой новый каталог не трогаем"
    );
    assert!(!root.join("stale.json").exists());

    // Пустой новый каталог (без файлов) заполняется переносом.
    fs::remove_dir_all(&root).unwrap();
    fs::create_dir_all(&root).unwrap();
    migrate_from_legacy(&root, Some(&legacy)).unwrap();
    assert!(
        root.join("stale.json").is_file(),
        "пустой новый каталог заполняется"
    );
    assert!(!legacy.exists());

    // Чужой legacy не существует — тихий выход.
    let absent = temp.path().join("absent");
    migrate_from_legacy(&root, Some(&absent)).unwrap();
}

#[test]
fn rcode_home_env_is_not_migrated() {
    // При явном RCODE_HOME миграция выполняется в этот каталог,
    // а платформенный legacy не трогается.
    let temp = tempfile::tempdir().unwrap();
    let legacy = temp.path().join("platform");
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("config.json"), "{}").unwrap();
    let root = temp.path().join("custom");
    migrate_from_legacy(&root, Some(&legacy)).unwrap();
    assert!(root.join("config.json").is_file());
    assert!(!legacy.exists());
}
#[test]
fn critical_state_files_keep_rotating_backups() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("config.json");
    for round in 0..8u64 {
        write_private_json(&path, &serde_json::json!({"version": 1, "round": round})).unwrap();
    }
    let backups: Vec<_> = std::fs::read_dir(temp.path().join("backups"))
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(backups.len(), BACKUPS_KEEP, "{backups:?}");
    let latest = backups.iter().max().map(String::as_str).unwrap();
    let content = std::fs::read_to_string(temp.path().join("backups").join(latest)).unwrap();
    assert!(
        content.contains("\"round\": 6"),
        "предпоследняя копия: {content}"
    );

    // Файлы с секретами не бэкапятся: ключи живут только в credentials.json.
    let credentials = temp.path().join("credentials.json");
    write_private_json(&credentials, &serde_json::json!({"version": 1})).unwrap();
    write_private_json(&credentials, &serde_json::json!({"version": 2})).unwrap();
    assert!(
        !temp
            .path()
            .join("backups")
            .join("credentials.json")
            .exists()
    );
}
