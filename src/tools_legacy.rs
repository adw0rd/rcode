//! Workspace capabilities and durable, per-turn undo. Shell commands run with the
//! user's privileges; their side effects are deliberately not adopted by undo.
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use cap_std::fs::{Dir, OpenOptions, Permissions};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::sync::CancellationToken;

use crate::protocol::{ToolDefinition, ToolOutcome};

const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCAN_FILES: usize = 5_000;
const MAX_ENTRIES: usize = 10_000;
const MAX_RESULTS: usize = 1_000;
const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
const CHECKPOINT_FILE: &str = "checkpoints.json";
pub(crate) const SHELL_NOTE: &str = "Изменения shell-команд не управляются undo; изменения отслеживаемых файлов после записи вызывают конфликт.";

#[derive(Debug, thiserror::Error)]
#[error("Не удалось сохранить checkpoint: {0}")]
struct CheckpointFailure(String);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoints {
    version: u32,
    root: PathBuf,
    turns: Vec<Turn>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Turn {
    entries: Vec<Change>,
    #[serde(default)]
    shell_used: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root: Option<PathBuf>,
    path: PathBuf,
    before: Option<Vec<u8>>,
    mode: Option<u32>,
    readonly: bool,
    after_sha256: String,
}

struct Snapshot {
    bytes: Vec<u8>,
    permissions: Permissions,
    #[cfg(unix)]
    identity: FileIdentity,
    #[cfg(unix)]
    nlink: u64,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
type PathBinding = Vec<FileIdentity>;

struct ReadObservation {
    sha256: String,
    stale: bool,
    #[cfg(unix)]
    identity: FileIdentity,
    #[cfg(unix)]
    binding: PathBinding,
}

struct Prepared {
    root: Option<PathBuf>,
    path: PathBuf,
    parent: Dir,
    name: OsString,
    before: Option<Snapshot>,
    after: Vec<u8>,
    #[cfg(unix)]
    binding: PathBinding,
    missing_dirs: Vec<OsString>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ApprovedWrite {
    before_sha256: Option<String>,
    after_sha256: String,
    #[cfg(unix)]
    before_identity: Option<FileIdentity>,
    #[cfg(unix)]
    binding: PathBinding,
    missing_dirs: Vec<OsString>,
}

impl Prepared {
    fn approval_stamp(&self) -> ApprovedWrite {
        ApprovedWrite {
            before_sha256: self.before.as_ref().map(|s| sha256(&s.bytes)),
            after_sha256: sha256(&self.after),
            #[cfg(unix)]
            before_identity: self.before.as_ref().map(|s| s.identity),
            #[cfg(unix)]
            binding: self.binding.clone(),
            missing_dirs: self.missing_dirs.clone(),
        }
    }
}

struct UndoPrepared<'a> {
    change: &'a Change,
    parent: Dir,
    name: OsString,
    #[cfg(unix)]
    binding: PathBinding,
    #[cfg(unix)]
    file_identity: FileIdentity,
}

pub struct Tools {
    root: PathBuf,
    dir: Dir,
    extra_dirs: BTreeMap<PathBuf, Dir>,
    checkpoint_path: PathBuf,
    checkpoint_root: PathBuf,
    checkpoint_dir: Dir,
    checkpoints: Checkpoints,
    active_turn: Option<usize>,
    // Host observations are ephemeral and private to each model context. A
    // worker cannot inherit another worker's or the coordinator's file reads.
    read_snapshots: HashMap<(Option<String>, PathBuf), ReadObservation>,
    #[cfg(all(test, unix))]
    before_publication_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Tools {
    pub fn new(root: &Path, checkpoint_dir: &Path) -> Result<Self> {
        let root = std::fs::canonicalize(root).context("Рабочий каталог недоступен")?;
        ensure!(root.is_dir(), "Корень проекта должен быть каталогом");
        let checkpoint_absolute = std::path::absolute(checkpoint_dir)?;
        ensure!(
            !checkpoint_absolute.starts_with(&root),
            "Checkpoint должен храниться вне рабочего проекта"
        );
        std::fs::create_dir_all(checkpoint_dir)?;
        let checkpoint_path = std::fs::canonicalize(checkpoint_dir)?;
        ensure!(
            !checkpoint_path.starts_with(&root),
            "Checkpoint должен храниться вне рабочего проекта"
        );
        let dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
        let checkpoint_dir = Dir::open_ambient_dir(&checkpoint_path, cap_std::ambient_authority())?;
        #[cfg(unix)]
        {
            use cap_std::fs::PermissionsExt;
            checkpoint_dir.set_permissions(".", Permissions::from_mode(0o700))?;
        }
        let checkpoints = match snapshot(
            &checkpoint_dir,
            Path::new(CHECKPOINT_FILE),
            MAX_CHECKPOINT_BYTES,
        )? {
            Some(saved) => {
                #[cfg(unix)]
                {
                    use cap_std::fs::PermissionsExt;
                    checkpoint_dir
                        .set_permissions(CHECKPOINT_FILE, Permissions::from_mode(0o600))?;
                }
                let state: Checkpoints =
                    serde_json::from_slice(&saved.bytes).context("Повреждён checkpoint")?;
                ensure!(
                    state.version == 1 && state.root == root,
                    "Checkpoint относится к другому корню или версии"
                );
                ensure!(
                    state.turns.len() <= 1_000,
                    "Слишком много ходов в checkpoint"
                );
                for turn in &state.turns {
                    let mut seen = std::collections::HashSet::new();
                    for change in &turn.entries {
                        ensure!(
                            normalized_path(&change.path, false)? == change.path,
                            "Некорректный путь в checkpoint"
                        );
                        if let Some(extra_root) = &change.root {
                            validate_external_root(extra_root, &checkpoint_path)?;
                            match std::fs::canonicalize(extra_root) {
                                Ok(canonical) => ensure!(
                                    canonical == *extra_root,
                                    "Неканонический корень checkpoint"
                                ),
                                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                                Err(error) => return Err(error.into()),
                            }
                            ensure!(
                                !extra_root.join(&change.path).starts_with(&root),
                                "Внешний корень checkpoint находится внутри проекта"
                            );
                        }
                        ensure!(
                            !change
                                .path
                                .components()
                                .any(|c| secret_component(c.as_os_str())),
                            "Секретный путь в checkpoint"
                        );
                        ensure!(
                            seen.insert(change.root.as_deref().unwrap_or(&root).join(&change.path)),
                            "Повтор пути в checkpoint"
                        );
                        ensure!(
                            change
                                .before
                                .as_ref()
                                .is_none_or(|b| b.len() <= MAX_FILE_BYTES),
                            "Слишком большой preimage"
                        );
                        ensure!(
                            change.after_sha256.len() == 64
                                && change.after_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                            "Некорректный hash в checkpoint"
                        );
                        ensure!(
                            change.mode.is_none_or(|m| m <= 0o7777),
                            "Некорректный mode в checkpoint"
                        );
                    }
                }
                state
            }
            None => Checkpoints {
                version: 1,
                root: root.clone(),
                turns: vec![],
            },
        };
        Ok(Self {
            root,
            dir,
            extra_dirs: BTreeMap::new(),
            checkpoint_path,
            checkpoint_root: checkpoint_absolute,
            checkpoint_dir,
            checkpoints,
            active_turn: None,
            read_snapshots: HashMap::new(),
            #[cfg(all(test, unix))]
            before_publication_hook: None,
        })
    }

    /// Reopens the checkpoint directory handle. The catalog may be deleted
    /// externally while the session is live (an `rm -rf` of RCODE_HOME, for
    /// example); then the cached handle keeps returning ENOENT and every
    /// turn fails at the checkpoint. Recreate and reopen instead.
    fn reopen_checkpoint_dir(&mut self) -> Result<()> {
        std::fs::create_dir_all(&self.checkpoint_root)?;
        let checkpoint_path = std::fs::canonicalize(&self.checkpoint_root)?;
        ensure!(
            !checkpoint_path.starts_with(&self.root),
            "Checkpoint должен храниться вне рабочего проекта"
        );
        let dir = Dir::open_ambient_dir(&checkpoint_path, cap_std::ambient_authority())?;
        #[cfg(unix)]
        {
            use cap_std::fs::PermissionsExt;
            dir.set_permissions(".", Permissions::from_mode(0o700))?;
        }
        self.checkpoint_dir = dir;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Host-only grant. Tool arguments never modify the capability set, and
    /// these grants are deliberately absent from the persisted session.
    pub fn add_directory(&mut self, path: &Path) -> Result<()> {
        let absolute = std::path::absolute(path)?;
        safe_external_path(&absolute, false)?;
        let root = std::fs::canonicalize(&absolute)?;
        validate_external_root(&root, &self.checkpoint_path)?;
        ensure!(root.is_dir(), "Дополнительный путь должен быть каталогом");
        if root.starts_with(&self.root) || self.extra_dirs.keys().any(|r| root.starts_with(r)) {
            return Ok(());
        }
        let dir = open_external_directory(&root)?;
        // A broader explicit grant supersedes narrower roots so their ignore
        // rules cannot be bypassed by selecting a nested capability.
        self.extra_dirs.retain(|r, _| !r.starts_with(&root));
        self.extra_dirs.insert(root, dir);
        Ok(())
    }

    pub fn extra_directory_for(&self, name: &str, args: &Value) -> Result<Option<PathBuf>> {
        if !file_tool(name) {
            return Ok(None);
        }
        validate_args(name, args)?;
        let Some(path) = args.get("path").and_then(Value::as_str).map(Path::new) else {
            return Ok(None);
        };
        if !path.is_absolute() {
            return Ok(None);
        }
        validate_absolute_path(path)?;
        if let Some((dir, root, relative)) =
            self.location(path, matches!(name, "list_files" | "search"))?
        {
            Policy::new(dir, root).check(
                &relative,
                if name == "write_file" {
                    MissingPolicy::AllowMissingSubtree
                } else {
                    MissingPolicy::Disallow
                },
            )?;
            return Ok(None);
        }
        safe_external_path(path, name == "write_file")?;
        let candidate = if matches!(name, "list_files" | "search") {
            ensure!(path.is_dir(), "Для доступа нужен существующий каталог");
            path
        } else {
            path.parent().context("Требуется родительский каталог")?
        };
        let root =
            std::fs::canonicalize(candidate).context("Родительский каталог должен существовать")?;
        validate_external_root(&root, &self.checkpoint_path)?;
        let dir = open_external_directory(&root)?;
        let relative = if matches!(name, "list_files" | "search") {
            Path::new(".")
        } else {
            Path::new(path.file_name().context("Требуется путь к файлу")?)
        };
        Policy::new(&dir, &root).check(
            relative,
            if name == "write_file" {
                MissingPolicy::AllowMissingLeaf
            } else {
                MissingPolicy::Disallow
            },
        )?;
        Ok(Some(root))
    }

    pub fn extra_directories(&self) -> Vec<PathBuf> {
        self.extra_dirs.keys().cloned().collect()
    }

    fn location(&self, path: &Path, allow_root: bool) -> Result<Option<(&Dir, &Path, PathBuf)>> {
        if !path.is_absolute() {
            return Ok(Some((
                &self.dir,
                &self.root,
                normalized_path(path, allow_root)?,
            )));
        }
        validate_absolute_path(path)?;
        // Most calls already carry a canonical root. Check all direct prefixes
        // before resolving aliases, especially during a large external search.
        for (root, dir) in std::iter::once((&self.root, &self.dir)).chain(self.extra_dirs.iter()) {
            if let Ok(relative) = path.strip_prefix(root) {
                return Ok(Some((dir, root, normalized_path(relative, allow_root)?)));
            }
        }
        for (root, dir) in std::iter::once((&self.root, &self.dir)).chain(self.extra_dirs.iter()) {
            if let Some(prefix) = root_prefix(path, root) {
                return Ok(Some((
                    dir,
                    root,
                    normalized_path(path.strip_prefix(prefix)?, allow_root)?,
                )));
            }
        }
        Ok(None)
    }

    fn required_location(&self, path: &Path, allow_root: bool) -> Result<(&Dir, &Path, PathBuf)> {
        self.location(path, allow_root)?
            .context("Путь вне разрешённых рабочих каталогов")
    }

    pub fn definitions() -> Vec<ToolDefinition> {
        let defs = [
            (
                "read_file",
                "Прочитать UTF-8 файл (до 1 MiB): SHA-256 файла, номера строк и пагинация. Относительные пути — в проекте; внешние абсолютные требуют разрешения host на каталог. Symlink, секретные и исключённые файлы закрыты. Не перечитывайте файл сразу после успешного write_file или edit_file для проверки записи.",
                json!({"path":{"type":"string"},"start_line":{"type":"integer","minimum":1},"max_lines":{"type":"integer","minimum":1,"maximum":500}}),
                vec!["path"],
            ),
            (
                "list_files",
                "Список разрешённых файлов проекта или внешнего каталога, явно разрешённого host, с рекурсией и ограничением обхода. Для внешнего каталога укажите абсолютный путь. Не показывает исключённые, секретные файлы и symlink.",
                json!({"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000},"offset":{"type":"integer","minimum":0,"maximum":10000}}),
                vec![],
            ),
            (
                "search",
                "Поиск Rust regex в UTF-8 файлах проекта или внешнего каталога, явно разрешённого host. Для внешнего каталога укажите абсолютный путь. Ограничены regex, размер файлов, общий объём сканирования и результаты. Бинарные файлы пропускаются.",
                json!({"pattern":{"type":"string","maxLength":4096},"path":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":1000},"case_sensitive":{"type":"boolean"}}),
                vec!["pattern"],
            ),
            (
                "write_file",
                "Атомарно записать UTF-8 файл в проекте или разрешённом host внешнем каталоге. Перед перезаписью вызовите read_file: host сверяет снимок чтения. Обычно опускайте expected_sha256 (явно — только read_file.sha256, не хеш артефакта; для нового файла опускайте). Для частичных правок — edit_file; перечитывать файл для проверки записи не нужно. Недостающие подкаталоги внутри корня создаются автоматически; доступно undo.",
                json!({"path":{"type":"string"},"content":{"type":"string"},"expected_sha256":{"type":"string","description":"Необязательно: обычно опускайте после read_file. Явное значение — только sha256 самого файла из read_file, не хеш сохранённого ответа инструмента."}}),
                vec!["path", "content"],
            ),
            (
                "edit_file",
                "Заменить точное непустое old_text в UTF-8 файле проекта или разрешённого внешнего каталога. Не включайте префиксы номеров строк N\\t из read_file; для крупных перезаписей берите write_file после read_file. Совпадение единственное, кроме replace_all=true; перечитывать файл для проверки не нужно. Доступно undo.",
                json!({"path":{"type":"string"},"old_text":{"type":"string","minLength":1},"new_text":{"type":"string"},"replace_all":{"type":"boolean"}}),
                vec!["path", "old_text", "new_text"],
            ),
            (
                "run_command",
                "Выполнить shell-команду с правами пользователя после разрешения приложения. Рабочий каталог — проект, разрешены абсолютные пути в запрошенных пользователем внешних каталогах: mkdir и quoted heredoc создают файлы, cat читает. Ошибка outside_workspace у write_file означает использовать этот инструмент, не повторять write_file. Нельзя обходить отказ пользователя, ignore или ограничения секретных файлов. Это не OS sandbox. Env ограничен, вывод до 64 KiB, timeout 60 сек (макс. 300). Shell-изменения не управляются undo.",
                json!({"command":{"type":"string","maxLength":16384},"timeout_secs":{"type":"integer","minimum":1,"maximum":300}}),
                vec!["command"],
            ),
        ];
        defs.into_iter().map(|(name, description, properties, required)| ToolDefinition {
            name: name.into(), description: description.into(),
            parameters: json!({"type":"object","properties":properties,"required":required,"additionalProperties":false}),
        }).collect()
    }

    pub fn definitions_for_sandbox(
        policy: crate::sandbox::EffectiveSandboxPolicy,
    ) -> Vec<ToolDefinition> {
        let mut defs = Self::definitions();
        if !policy.is_active() {
            return defs;
        }
        let net = if policy.network { "on" } else { "off" };
        let run_desc = match policy.mode {
            crate::sandbox::SandboxMode::Off => unreachable!("checked is_active()"),
            crate::sandbox::SandboxMode::WorkspaceWrite => format!(
                "Выполнить shell-команду внутри активной OS-песочницы (режим workspace-write, сеть {net}) после разрешения приложения. Рабочий каталог — проект; чтение вне проекта/разрешённых каталогов и системного рантайма заблокировано, запись разрешена только в рабочем каталоге, разрешённых внешних каталогах и приватном TMPDIR команды. Ошибка outside_workspace у write_file означает запросить разрешение на внешний каталог или использовать разрешённый путь без обхода отказа пользователя, ignore, ограничений секретных файлов и OS-песочницы. Env ограничен, вывод до 64 KiB, timeout 60 сек (макс. 300). Shell-изменения не управляются undo."
            ),
            crate::sandbox::SandboxMode::ReadOnly => format!(
                "Выполнить shell-команду внутри активной read-only OS-песочницы (режим read-only, сеть {net}) после разрешения приложения. Рабочий каталог — проект; чтение вне проекта/разрешённых каталогов и системного рантайма заблокировано, запись в проект и внешние каталоги запрещена ядром ОС (доступна только в приватный TMPDIR команды). Для разрешённых изменений файлов используйте write_file/edit_file; нельзя обходить отказ пользователя, ignore, ограничения секретных файлов и OS-песочницы. Env ограничен, вывод до 64 KiB, timeout 60 сек (макс. 300). Shell-изменения не управляются undo."
            ),
        };
        for def in &mut defs {
            if def.name == "run_command" {
                def.description = run_desc;
                break;
            }
        }
        defs
    }

    pub fn preview(&self, name: &str, args: &Value) -> Result<Option<String>> {
        self.preview_for(name, args, None)
    }

    fn format_write_preview(
        &self,
        name: &str,
        args: &Value,
        actor: Option<&str>,
    ) -> Result<(String, ApprovedWrite)> {
        let prepared = self.prepare(name, args, actor)?;
        let stamp = prepared.approval_stamp();
        let before = prepared
            .before
            .as_ref()
            .map(|s| std::str::from_utf8(&s.bytes))
            .transpose()?
            .unwrap_or("");
        let after = std::str::from_utf8(&prepared.after)?;
        let diff = unified_diff(
            &display_path(prepared.root.as_deref(), &prepared.path),
            before,
            after,
        );
        Ok((diff, stamp))
    }

    pub(crate) fn preview_write_for(
        &self,
        name: &str,
        args: &Value,
        actor: Option<&str>,
    ) -> Result<(String, ApprovedWrite)> {
        ensure!(
            matches!(name, "write_file" | "edit_file"),
            "Неизвестная файловая операция: {name}"
        );
        validate_args(name, args)?;
        let args = self.workspace_args(name, args)?;
        self.format_write_preview(name, args.as_ref(), actor)
    }

    pub(crate) fn preview_for(
        &self,
        name: &str,
        args: &Value,
        actor: Option<&str>,
    ) -> Result<Option<String>> {
        validate_args(name, args)?;
        let args = self.workspace_args(name, args)?;
        let args = args.as_ref();
        match name {
            "write_file" | "edit_file" => {
                let (diff, _) = self.format_write_preview(name, args, actor)?;
                Ok(Some(diff))
            }
            "run_command" => {
                command_args(args)?;
                Ok(Some(format!(
                    "{}\n{}\n{}",
                    self.root.display(),
                    string_arg(args, "command")?,
                    SHELL_NOTE
                )))
            }
            "read_file" | "list_files" | "search" => Ok(None),
            _ => bail!("Неизвестный инструмент: {name}"),
        }
    }

    fn workspace_args<'a>(
        &self,
        name: &str,
        args: &'a Value,
    ) -> Result<std::borrow::Cow<'a, Value>> {
        use std::borrow::Cow;
        if !matches!(
            name,
            "read_file" | "write_file" | "edit_file" | "list_files" | "search"
        ) {
            return Ok(Cow::Borrowed(args));
        }
        let Some(path) = args.get("path").and_then(Value::as_str) else {
            return Ok(Cow::Borrowed(args));
        };
        let path = Path::new(path);
        if !path.is_absolute() {
            return Ok(Cow::Borrowed(args));
        }
        ensure!(
            !path.components().any(|c| matches!(c, Component::ParentDir)),
            "Путь с .. запрещён; укажите прямой путь без обхода каталогов"
        );
        ensure!(
            path.components().count() <= 64 && path.as_os_str().len() <= 4096,
            "Слишком длинный путь"
        );
        if let Some((_, root, relative)) =
            self.location(path, matches!(name, "list_files" | "search"))?
        {
            let mut normalized = args.clone();
            normalized["path"] = if root == self.root {
                json!(relative)
            } else {
                json!(root.join(relative))
            };
            return Ok(Cow::Owned(normalized));
        }
        ensure!(
            !path
                .components()
                .any(|c| matches!(c, Component::Normal(part) if secret_component(part))),
            "Доступ к секретным файлам и служебным каталогам запрещён"
        );
        bail!(json!({
            "error":"outside_workspace", "path":path, "workspace":self.root,
            "next_tool":"run_command",
            "message":"Файловые инструменты работают внутри workspace. Не повторяй этот вызов с внешним путём. Если пользователь попросил создать проект в этом внешнем каталоге, используй run_command: mkdir -p и cat с quoted heredoc для записи реальных файлов; shell запускается из workspace, поэтому укажи полный путь. Затем проверь проект тем же инструментом. Разрешение запрашивает host; эта ошибка не даёт новых разрешений. Не используй shell для обхода отказов пользователя, ignore, symlink или ограничений секретных файлов."
        }).to_string());
    }

    pub async fn execute(
        &mut self,
        name: &str,
        args: &Value,
        cancel: &CancellationToken,
    ) -> Result<ToolOutcome> {
        self.execute_for(name, args, cancel, None).await
    }

    pub(crate) async fn execute_for(
        &mut self,
        name: &str,
        args: &Value,
        cancel: &CancellationToken,
        actor: Option<&str>,
    ) -> Result<ToolOutcome> {
        self.execute_for_approved(name, args, cancel, actor, None)
            .await
    }

    pub(crate) async fn execute_for_approved(
        &mut self,
        name: &str,
        args: &Value,
        cancel: &CancellationToken,
        actor: Option<&str>,
        approved: Option<&ApprovedWrite>,
    ) -> Result<ToolOutcome> {
        let result = async {
            validate_args(name, args)?;
            check_cancel(cancel)?;
            let args = self.workspace_args(name, args)?;
            let args = args.as_ref();
            match name {
                "read_file" => self.read_file(args, cancel, actor),
                "list_files" => self.list_files(args, cancel).await,
                "search" => self.search(args, cancel).await,
                "write_file" | "edit_file" => self.write(name, args, cancel, actor, approved),
                "run_command" => self.run_command(args, cancel).await,
                _ => bail!("Неизвестный инструмент: {name}"),
            }
        }
        .await;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(error) if error.downcast_ref::<CheckpointFailure>().is_some() => Err(error),
            Err(error) => Ok(ToolOutcome::error(bounded(&format!("{error:#}"), 4_096))),
        }
    }

    pub fn begin_turn(&mut self) -> Result<()> {
        let previous = self.checkpoints.clone();
        self.checkpoints
            .turns
            .retain(|t| !t.entries.is_empty() || t.shell_used);
        ensure!(
            self.checkpoints.turns.len() < 1_000,
            "Лимит ходов checkpoint; начните новую сессию"
        );
        self.checkpoints.turns.push(Turn::default());
        if let Err(error) = self.persist() {
            self.checkpoints = previous;
            return Err(error);
        }
        self.active_turn = Some(self.checkpoints.turns.len() - 1);
        self.read_snapshots.clear();
        Ok(())
    }

    pub fn undo(&mut self) -> Result<String> {
        let Some(index) = self
            .checkpoints
            .turns
            .iter()
            .rposition(|t| !t.entries.is_empty() || t.shell_used)
        else {
            return Ok(format!("Нет файловых правок для отмены. {SHELL_NOTE}"));
        };
        let turn = self.checkpoints.turns[index].clone();
        // Check every entry before touching any file. A conflict keeps the
        // complete journal and all current user bytes unchanged.
        let mut batch = Vec::new();
        for change in &turn.entries {
            let dir = self.change_directory(change)?;
            let root = change.root.as_deref().unwrap_or(&self.root);
            let path = Policy::new(&dir, root).check(&change.path, MissingPolicy::Disallow)?;
            let displayed_path = display_path(change.root.as_deref(), &path);
            #[cfg(unix)]
            let (parent, name, binding) = bound_parent_handle(&dir, root, &path)?;
            #[cfg(not(unix))]
            let (parent, name) = parent_handle(&dir, &path)?;
            let current = snapshot(&parent, Path::new(&name), MAX_FILE_BYTES)?;
            ensure!(
                current
                    .as_ref()
                    .is_some_and(|s| sha256(&s.bytes) == change.after_sha256),
                "Конфликт undo: {} изменён или удалён после правки. {SHELL_NOTE}",
                displayed_path.display()
            );
            let current = current.unwrap();
            if change.before.is_some() {
                ensure!(
                    permission_mode(&current.permissions) == change.mode
                        && current.permissions.readonly() == change.readonly,
                    "Конфликт undo: права {} изменены после правки",
                    displayed_path.display()
                );
            }
            #[cfg(unix)]
            let file_identity = current.identity;
            batch.push(UndoPrepared {
                change,
                parent,
                name,
                #[cfg(unix)]
                binding,
                #[cfg(unix)]
                file_identity,
            });
        }
        // Preflight prevents partial undo for pre-existing conflicts. Each
        // commit also checks again; concurrent external writers are not locked.
        #[cfg(all(test, unix))]
        if let Some(hook) = self.before_publication_hook.take() {
            hook();
        }
        for item in &batch {
            let change = item.change;
            let parent = &item.parent;
            let name = &item.name;
            if let Some(before) = &change.before {
                #[cfg(unix)]
                atomic_write_checked(
                    parent,
                    name,
                    before,
                    change.mode,
                    Some(change.readonly),
                    || self.revalidate_undo(change, &item.binding, item.file_identity),
                )?;
                #[cfg(not(unix))]
                atomic_workspace_write(
                    parent,
                    name,
                    before,
                    Some(&change.after_sha256),
                    change.mode,
                    Some(change.readonly),
                )?;
            } else {
                #[cfg(unix)]
                {
                    let target = self.revalidate_undo(change, &item.binding, item.file_identity)?;
                    ensure_hash(&target, name, Some(&change.after_sha256))?;
                    target.remove_file(name)?;
                }
                #[cfg(not(unix))]
                {
                    ensure_hash(parent, name, Some(&change.after_sha256))?;
                    parent.remove_file(name)?;
                }
            }
        }
        self.checkpoints.turns.truncate(index);
        self.active_turn = None;
        self.persist()?;
        Ok(format!(
            "Отменены файловые правки: {}. {SHELL_NOTE}",
            turn.entries.len()
        ))
    }

    pub fn diff(&self) -> Result<String> {
        Ok(bounded(&self.diff_report()?.into_text(), MAX_OUTPUT_BYTES))
    }

    pub(crate) fn diff_report(&self) -> Result<crate::checkpoint_diff::CheckpointDiff> {
        let mut changes = BTreeMap::<(Option<&Path>, &Path), &Change>::new();
        let mut shell_used = false;
        for turn in &self.checkpoints.turns {
            shell_used |= turn.shell_used;
            for change in &turn.entries {
                changes
                    .entry((change.root.as_deref(), &change.path))
                    .or_insert(change);
            }
        }
        let mut report = crate::checkpoint_diff::CheckpointDiff::default();
        for ((root, relative), change) in changes {
            if report.bytes() >= MAX_OUTPUT_BYTES {
                report.notes.push_str("[список файлов ограничен]\n");
                break;
            }
            let path = display_path(root, relative);
            let current = self.change_directory(change).and_then(|dir| {
                let root = change.root.as_deref().unwrap_or(&self.root);
                let relative =
                    Policy::new(&dir, root).check(relative, MissingPolicy::AllowMissingLeaf)?;
                let (parent, name) = parent_handle(&dir, &relative)?;
                snapshot(&parent, Path::new(&name), MAX_FILE_BYTES)
            });
            let text = match current {
                Ok(current) => {
                    let old = String::from_utf8_lossy(change.before.as_deref().unwrap_or_default());
                    let new = String::from_utf8_lossy(
                        current.as_ref().map_or(&[], |s| s.bytes.as_slice()),
                    );
                    unified_diff(&path, &old, &new)
                }
                Err(error) => format!("{}: {error}\n", path.display()),
            };
            report.push_file(path, text);
        }
        if shell_used {
            report.notes.push_str(SHELL_NOTE);
            report.notes.push('\n');
        }
        Ok(report)
    }

    // Explicit /undo and /diff can access only journaled paths. Opening this
    // root never adds a capability for subsequent model tool calls.
    fn change_directory(&self, change: &Change) -> Result<Dir> {
        match &change.root {
            None => {
                #[cfg(unix)]
                return checked_root(&self.dir, &self.root).map(|(dir, _)| dir);
                #[cfg(not(unix))]
                Ok(self.dir.try_clone()?)
            }
            Some(root) => {
                validate_external_root(root, &self.checkpoint_path)?;
                safe_external_path(root, false)?;
                ensure!(
                    std::fs::canonicalize(root)? == *root,
                    "Корень checkpoint изменён"
                );
                #[cfg(unix)]
                if let Some(retained) = self.extra_dirs.get(root) {
                    return checked_root(retained, root).map(|(dir, _)| dir);
                }
                open_external_directory(root)
            }
        }
    }

    fn persist(&mut self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.checkpoints)?;
        ensure!(
            bytes.len() <= MAX_CHECKPOINT_BYTES,
            "Превышен лимит checkpoint (64 MiB)"
        );
        let attempt = |dir: &Dir| -> Result<()> {
            atomic_write(
                dir,
                OsString::from(CHECKPOINT_FILE).as_os_str(),
                &bytes,
                Some(0o600),
                None,
            )?;
            // cap-std directory handles may use O_PATH on Linux, which cannot be
            // fsynced. Open the same directory for reading through the capability.
            #[cfg(unix)]
            dir.open(".")?.sync_all()?;
            Ok(())
        };
        // Recreate and retry only when the checkpoint directory itself was
        // deleted externally (an `rm -rf` of RCODE_HOME). A present directory
        // with an unwritable journal is corruption: fail fatally, never patch
        // it over.
        let result = if self.checkpoint_root.is_dir() {
            attempt(&self.checkpoint_dir)
        } else {
            self.reopen_checkpoint_dir()
                .and_then(|()| attempt(&self.checkpoint_dir))
        };
        result.map_err(|e| CheckpointFailure(format!("{e:#}")).into())
    }

    fn ensure_turn(&mut self) -> Result<usize> {
        if self.active_turn.is_none() {
            self.begin_turn()?;
        }
        Ok(self.active_turn.unwrap())
    }

    #[cfg(unix)]
    fn allowed_snapshot(
        &self,
        path: &Path,
        allow_missing: bool,
    ) -> Result<Option<(Snapshot, PathBinding, PathBuf)>> {
        let (dir, root, path) = self.required_location(path, false)?;
        let (fresh_root, _) = checked_root(dir, root)?;
        let path = Policy::new(&fresh_root, root).check(
            &path,
            if allow_missing {
                MissingPolicy::AllowMissingLeaf
            } else {
                MissingPolicy::Disallow
            },
        )?;
        let (parent, name, binding) = bound_parent_handle(dir, root, &path)?;
        Ok(snapshot(&parent, Path::new(&name), MAX_FILE_BYTES)?
            .map(|file| (file, binding, root.join(path))))
    }

    #[cfg(not(unix))]
    fn allowed_snapshot(&self, path: &Path, allow_missing: bool) -> Result<Option<Snapshot>> {
        let (dir, root, path) = self.required_location(path, false)?;
        let path = Policy::new(dir, root).check(
            &path,
            if allow_missing {
                MissingPolicy::AllowMissingLeaf
            } else {
                MissingPolicy::Disallow
            },
        )?;
        let (parent, name) = parent_handle(dir, &path)?;
        snapshot(&parent, Path::new(&name), MAX_FILE_BYTES)
    }

    fn read_file(
        &mut self,
        args: &Value,
        cancel: &CancellationToken,
        actor: Option<&str>,
    ) -> Result<ToolOutcome> {
        let path = Path::new(string_arg(args, "path")?);
        #[cfg(unix)]
        let (file, binding, snapshot_key) = self
            .allowed_snapshot(path, false)?
            .context("Файл не найден")?;
        #[cfg(not(unix))]
        let file = self
            .allowed_snapshot(path, false)?
            .context("Файл не найден")?;
        let text = std::str::from_utf8(&file.bytes)
            .context("Файл не является UTF-8; бинарные файлы недоступны")?;
        let start = usize_arg(args, "start_line", 1, 1, usize::MAX)?;
        let max_lines = usize_arg(args, "max_lines", 200, 1, 500)?;
        let total_lines = text.lines().count();
        let mut content = String::new();
        let mut count = 0;
        for (i, line) in text
            .lines()
            .enumerate()
            .skip(start.saturating_sub(1))
            .take(max_lines)
        {
            check_cancel(cancel)?;
            let numbered = format!("{}\t{}\n", i + 1, line);
            if content.len() + numbered.len() > MAX_OUTPUT_BYTES / 2 {
                ensure!(
                    count > 0,
                    "Строка слишком длинная для read_file; используйте search"
                );
                break;
            }
            content.push_str(&numbered);
            count += 1;
        }
        let next = if count > 0 && start.saturating_add(count) <= total_lines {
            Some(start + count)
        } else {
            None
        };
        check_cancel(cancel)?;
        let hash = sha256(&file.bytes);
        let outcome = ToolOutcome::success(json!({"path":path,"sha256":hash,"start_line":start,"total_lines":total_lines,"next_line":next,"ends_with_newline":text.ends_with('\n'),"content":content}).to_string());
        #[cfg(unix)]
        {
            self.read_snapshots.insert(
                (actor.map(str::to_owned), snapshot_key),
                ReadObservation {
                    sha256: hash,
                    stale: false,
                    identity: file.identity,
                    binding,
                },
            );
        }
        #[cfg(not(unix))]
        {
            let (_, root, relative) = self.required_location(path, false)?;
            self.read_snapshots.insert(
                (actor.map(str::to_owned), root.join(relative)),
                ReadObservation {
                    sha256: hash,
                    stale: false,
                },
            );
        }
        Ok(outcome)
    }

    async fn list_files(&self, args: &Value, cancel: &CancellationToken) -> Result<ToolOutcome> {
        let max = usize_arg(args, "max_results", 200, 1, MAX_RESULTS)?;
        let offset = usize_arg(args, "offset", 0, 0, MAX_ENTRIES)?;
        let (files, scan_limited) = self.files(args, cancel).await?;
        let mut output = Vec::new();
        let mut size = 0;
        for file in files.iter().skip(offset).take(max) {
            size += file.as_os_str().len();
            if size > MAX_OUTPUT_BYTES / 4 {
                break;
            }
            output.push(file);
        }
        let next = offset.saturating_add(output.len());
        let truncated = next < files.len() || scan_limited;
        Ok(ToolOutcome::success(json!({"files":output,"truncated":truncated,"next_offset":if next < files.len() {Some(next)} else {None},"scan_limited":scan_limited}).to_string()))
    }

    async fn search(&self, args: &Value, cancel: &CancellationToken) -> Result<ToolOutcome> {
        let pattern = string_arg(args, "pattern")?;
        ensure!(pattern.len() <= 4096, "Regex превышает лимит 4096 байт");
        let case_sensitive = bool_arg(args, "case_sensitive", true)?;
        let regex = RegexBuilder::new(pattern)
            .case_insensitive(!case_sensitive)
            .size_limit(1024 * 1024)
            .dfa_size_limit(2 * 1024 * 1024)
            .build()
            .context("Некорректный regex")?;
        let max_results = usize_arg(args, "max_results", 200, 1, MAX_RESULTS)?;
        let (files, mut truncated) = self.files(args, cancel).await?;
        let mut matches = Vec::new();
        let mut scanned_bytes = 0;
        let mut scanned_files = 0;
        let mut output_bytes = 0;
        for path in files {
            tokio::task::yield_now().await;
            check_cancel(cancel)?;
            if scanned_files >= MAX_SCAN_FILES || scanned_bytes >= MAX_SCAN_BYTES {
                truncated = true;
                break;
            }
            scanned_files += 1;
            let (parent, name) = match self
                .required_location(&path, false)
                .and_then(|(dir, _, path)| parent_handle(dir, &path))
            {
                Ok(x) => x,
                Err(_) => continue,
            };
            // Check the size before opening and bound the read as well, so a
            // concurrently growing file cannot bypass either byte budget.
            let metadata = match parent.symlink_metadata(&name) {
                Ok(m) if m.is_file() && !m.file_type().is_symlink() => m,
                _ => continue,
            };
            if metadata.len() > MAX_FILE_BYTES as u64 {
                continue;
            }
            let remaining = MAX_SCAN_BYTES - scanned_bytes;
            if metadata.len() > remaining as u64 {
                truncated = true;
                break;
            }
            let file = match snapshot(&parent, Path::new(&name), MAX_FILE_BYTES.min(remaining)) {
                Ok(Some(f)) => f,
                _ => continue,
            };
            scanned_bytes += file.bytes.len();
            if file.bytes.contains(&0) {
                continue;
            }
            let text = match std::str::from_utf8(&file.bytes) {
                Ok(t) => t,
                Err(_) => continue,
            };
            for (i, line) in text.lines().enumerate() {
                if i % 128 == 0 {
                    tokio::task::yield_now().await;
                }
                check_cancel(cancel)?;
                if !regex.is_match(line) {
                    continue;
                }
                let row = json!({"path":path,"line":i + 1,"text":bounded(line, 2000)});
                let size = row.to_string().len();
                if matches.len() == max_results || output_bytes + size > MAX_OUTPUT_BYTES / 2 {
                    truncated = true;
                    break;
                }
                output_bytes += size;
                matches.push(row);
            }
            if truncated
                && (matches.len() >= max_results || output_bytes > MAX_OUTPUT_BYTES / 2 - 2500)
            {
                break;
            }
        }
        Ok(ToolOutcome::success(json!({"matches":matches,"truncated":truncated,"scanned_files":scanned_files,"scanned_bytes":scanned_bytes}).to_string()))
    }

    async fn files(
        &self,
        args: &Value,
        cancel: &CancellationToken,
    ) -> Result<(Vec<PathBuf>, bool)> {
        let path = args
            .get("path")
            .map_or(Ok("."), |v| v.as_str().context("path должен быть строкой"))?;
        let (dir, root, path) = self.required_location(Path::new(path), true)?;
        let external_root = (root != self.root).then_some(root);
        let mut policy = Policy::new(dir, root);
        policy.check(&path, MissingPolicy::Disallow)?;
        if dir.symlink_metadata(&path)?.is_file() {
            return Ok((vec![display_path(external_root, &path)], false));
        }
        let mut stack = vec![path];
        let mut files = vec![];
        let mut seen = 0;
        let mut limited = false;
        while let Some(path) = stack.pop() {
            tokio::task::yield_now().await;
            check_cancel(cancel)?;
            let directory = open_directory(dir, &path)?;
            let mut entries = Vec::new();
            for entry in directory.entries()? {
                if seen % 32 == 0 {
                    tokio::task::yield_now().await;
                }
                check_cancel(cancel)?;
                seen += 1;
                if seen > MAX_ENTRIES {
                    limited = true;
                    break;
                }
                let entry = entry?;
                let child = path.join(entry.file_name());
                let Ok(child) = normalized_path(&child, false) else {
                    continue;
                };
                if policy.check(&child, MissingPolicy::Disallow).is_err() {
                    continue;
                }
                let file_type = entry.file_type()?;
                if file_type.is_symlink() {
                    continue;
                }
                if file_type.is_file() {
                    files.push(child);
                } else if file_type.is_dir() && child.components().count() < 64 {
                    entries.push(child);
                }
            }
            entries.sort();
            stack.extend(entries.into_iter().rev());
            if limited || files.len() >= MAX_SCAN_FILES {
                limited = true;
                break;
            }
        }
        files.sort();
        files.truncate(MAX_SCAN_FILES);
        Ok((
            files
                .into_iter()
                .map(|p| display_path(external_root, &p))
                .collect(),
            limited,
        ))
    }

    fn prepare(&self, name: &str, args: &Value, actor: Option<&str>) -> Result<Prepared> {
        let (dir, root, path) =
            self.required_location(Path::new(string_arg(args, "path")?), false)?;
        let policy_mode = if name == "write_file" {
            MissingPolicy::AllowMissingSubtree
        } else {
            MissingPolicy::Disallow
        };
        #[cfg(unix)]
        let (policy_root, _) = checked_root(dir, root)?;
        #[cfg(unix)]
        let path = Policy::new(&policy_root, root).check(&path, policy_mode)?;
        #[cfg(not(unix))]
        let path = Policy::new(dir, root).check(&path, policy_mode)?;
        #[cfg(unix)]
        let (parent, file_name, binding, missing_dirs) = if name == "write_file" {
            bound_write_parent_handle(dir, root, &path)?
        } else {
            let (parent, file_name, binding) = bound_parent_handle(dir, root, &path)?;
            (parent, file_name, binding, Vec::new())
        };
        #[cfg(not(unix))]
        let (parent, file_name, missing_dirs) = if name == "write_file" {
            write_parent_handle(dir, &path)?
        } else {
            let (parent, file_name) = parent_handle(dir, &path)?;
            (parent, file_name, Vec::new())
        };
        let before = if missing_dirs.is_empty() {
            snapshot(&parent, Path::new(&file_name), MAX_FILE_BYTES)?
        } else {
            None
        };
        if let Some(file) = &before {
            std::str::from_utf8(&file.bytes)
                .context("Редактирование бинарного или не UTF-8 файла запрещено")?;
        }
        let after = match name {
            "write_file" => {
                let content = string_arg(args, "content")?;
                let observation = self
                    .read_snapshots
                    .get(&(actor.map(str::to_owned), root.join(&path)));
                if observation.is_some() {
                    ensure!(
                        before.is_some(),
                        "Файл удалён после чтения; перечитайте путь перед записью"
                    );
                }
                let expected = match args.get("expected_sha256") {
                    None | Some(Value::Null) if before.is_some() => {
                        observation.map(|value| value.sha256.as_str())
                    }
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.as_str()),
                    _ => bail!("expected_sha256 должен быть строкой"),
                };
                let actual_sha256 = before.as_ref().map(|file| sha256(&file.bytes));
                if let (Some(observation), Some(file), Some(actual)) =
                    (observation, before.as_ref(), actual_sha256.as_deref())
                {
                    #[cfg(unix)]
                    ensure!(
                        !observation.stale
                            && observation.identity == file.identity
                            && observation.binding == binding,
                        "Файл или каталог был заменён после чтения; перечитайте файл"
                    );
                    #[cfg(not(unix))]
                    {
                        let _ = file;
                        ensure!(
                            !observation.stale,
                            "Файл изменён после чтения; перечитайте файл"
                        );
                    }
                    ensure!(
                        observation.sha256 == actual,
                        "Файл не прочитан в этом контексте или изменён после чтения, либо expected_sha256 неверен. Перечитайте файл через read_file и подготовьте правку по актуальному содержимому; не повторяйте прежнюю запись без проверки"
                    );
                }
                match actual_sha256.as_deref() {
                    Some(actual) => ensure!(
                        expected == Some(actual),
                        "Файл не прочитан в этом контексте или изменён после чтения, либо expected_sha256 неверен. Перечитайте файл через read_file и подготовьте правку по актуальному содержимому; не повторяйте прежнюю запись без проверки"
                    ),
                    None => ensure!(
                        expected.is_none(),
                        "Файл отсутствует, но указан expected_sha256"
                    ),
                }
                content.as_bytes().to_vec()
            }
            "edit_file" => {
                let file = before.as_ref().context("Файл для edit_file не найден")?;
                let text = std::str::from_utf8(&file.bytes)?;
                let old = string_arg(args, "old_text")?;
                let new = string_arg(args, "new_text")?;
                let all = bool_arg(args, "replace_all", false)?;
                let snapshot_is_fresh = || {
                    self.read_snapshots
                        .get(&(actor.map(str::to_owned), root.join(&path)))
                        .is_some_and(|obs| {
                            #[cfg(unix)]
                            let valid = !obs.stale
                                && obs.identity == file.identity
                                && obs.binding == binding;
                            #[cfg(not(unix))]
                            let valid = !obs.stale;
                            valid && obs.sha256 == sha256(&file.bytes)
                        })
                };
                crate::text_edit::apply_edit_text_with_context(
                    text,
                    old,
                    new,
                    all,
                    MAX_FILE_BYTES,
                    snapshot_is_fresh,
                )?
            }
            _ => bail!("Неизвестная файловая операция"),
        };
        ensure!(after.len() <= MAX_FILE_BYTES, "Файл превышает лимит 1 MiB");
        Ok(Prepared {
            root: (root != self.root).then(|| root.to_path_buf()),
            path,
            parent,
            name: file_name,
            before,
            after,
            #[cfg(unix)]
            binding,
            missing_dirs,
        })
    }

    #[cfg(unix)]
    fn revalidate_prepared(&self, prepared: &Prepared) -> Result<Dir> {
        let root_path = prepared.root.as_deref().unwrap_or(&self.root);
        let retained = if root_path == self.root {
            &self.dir
        } else {
            self.extra_dirs
                .get(root_path)
                .context("Разрешённый корень каталога заменён или отозван")?
        };
        let (fresh_root, _) = checked_root(retained, root_path)?;
        Policy::new(&fresh_root, root_path).check(
            &prepared.path,
            if prepared.before.is_none() {
                MissingPolicy::AllowMissingLeaf
            } else {
                MissingPolicy::Disallow
            },
        )?;
        let (parent, name, binding) = bound_parent_handle(retained, root_path, &prepared.path)?;
        ensure!(
            binding == prepared.binding,
            "Каталог в пути был заменён перед записью"
        );
        let current = snapshot(&parent, Path::new(&name), MAX_FILE_BYTES)?;
        match (&prepared.before, &current) {
            (Some(before), Some(current)) => {
                ensure!(
                    current.identity == before.identity
                        && current.bytes == before.bytes
                        && current.nlink == 1
                        && permission_mode(&current.permissions)
                            == permission_mode(&before.permissions)
                        && current.permissions.readonly() == before.permissions.readonly(),
                    "Файл изменился перед публикацией"
                );
            }
            (None, None) => {}
            _ => bail!("Наличие файла изменилось перед публикацией"),
        }
        Ok(parent)
    }

    #[cfg(unix)]
    fn revalidate_undo(
        &self,
        change: &Change,
        binding: &PathBinding,
        file_identity: FileIdentity,
    ) -> Result<Dir> {
        let root_path = change.root.as_deref().unwrap_or(&self.root);
        let retained = self.change_directory(change)?;
        let path =
            Policy::new(&retained, root_path).check(&change.path, MissingPolicy::Disallow)?;
        let (parent, name, current_binding) = bound_parent_handle(&retained, root_path, &path)?;
        ensure!(
            current_binding == *binding,
            "Каталог в пути изменился во время undo"
        );
        let current = snapshot(&parent, Path::new(&name), MAX_FILE_BYTES)?
            .context("Конфликт undo: файл удалён во время отмены")?;
        ensure!(
            current.identity == file_identity && sha256(&current.bytes) == change.after_sha256,
            "Конфликт undo: файл изменён непосредственно перед отменой"
        );
        if change.before.is_some() {
            ensure!(
                permission_mode(&current.permissions) == change.mode
                    && current.permissions.readonly() == change.readonly,
                "Конфликт undo: права файла изменились непосредственно перед отменой"
            );
        }
        Ok(parent)
    }

    fn materialize_missing_dirs(&self, prepared: &mut Prepared) -> Result<()> {
        if prepared.missing_dirs.is_empty() {
            return Ok(());
        }
        let root_path = prepared.root.as_deref().unwrap_or(&self.root);
        let retained = if root_path == self.root {
            &self.dir
        } else {
            self.extra_dirs
                .get(root_path)
                .context("Разрешённый корень каталога заменён или отозван")?
        };
        #[cfg(unix)]
        let (fresh_root, root_identity) = checked_root(retained, root_path)?;
        #[cfg(unix)]
        Policy::new(&fresh_root, root_path)
            .check(&prepared.path, MissingPolicy::AllowMissingSubtree)?;
        #[cfg(not(unix))]
        let fresh_root = retained.try_clone()?;
        #[cfg(not(unix))]
        Policy::new(&fresh_root, root_path)
            .check(&prepared.path, MissingPolicy::AllowMissingSubtree)?;

        let all_parts = prepared
            .path
            .parent()
            .map(|parent| {
                parent
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(part) => Some(part.to_os_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        ensure!(
            prepared.missing_dirs.len() <= all_parts.len(),
            "Некорректный суффикс создаваемых каталогов"
        );
        let existing_len = all_parts.len() - prepared.missing_dirs.len();
        ensure!(
            all_parts[existing_len..] == prepared.missing_dirs[..],
            "Суффикс создаваемых каталогов не совпадает с путём"
        );
        let mut current = fresh_root;
        #[cfg(unix)]
        let mut current_binding = vec![root_identity];
        for part in &all_parts[..existing_len] {
            current = open_child_directory(&current, part)?;
            #[cfg(unix)]
            current_binding.push(directory_identity(&current)?);
        }
        #[cfg(unix)]
        ensure!(
            current_binding == prepared.binding,
            "Каталог в пути был заменён перед записью"
        );
        match current.symlink_metadata(&prepared.missing_dirs[0]) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => bail!("Каталог в пути появился перед записью"),
            Err(error) => return Err(error.into()),
        }
        for part in &prepared.missing_dirs {
            #[cfg(unix)]
            {
                use cap_std::fs::{DirBuilder, DirBuilderExt, MetadataExt as CapUnixMetadataExt};
                let mut builder = DirBuilder::new();
                builder.mode(0o777);
                current.create_dir_with(part, &builder)?;
                {
                    let handle = current.open(".")?;
                    handle.sync_all()?;
                }
                let child = open_child_directory(&current, part)?;
                let named = current.symlink_metadata(part)?;
                ensure!(
                    named.is_dir() && !named.file_type().is_symlink(),
                    "Созданный компонент пути не является обычным каталогом"
                );
                let child_id = directory_identity(&child)?;
                ensure!(
                    (FileIdentity {
                        device: named.dev(),
                        inode: named.ino(),
                    }) == child_id,
                    "Созданный каталог изменился во время открытия"
                );
                current_binding.push(child_id);
                current = child;
            }
            #[cfg(not(unix))]
            {
                current.create_dir(part)?;
                let child = open_child_directory(&current, part)?;
                let named = current.symlink_metadata(part)?;
                ensure!(
                    named.is_dir() && !named.file_type().is_symlink(),
                    "Созданный компонент пути не является обычным каталогом"
                );
                current = child;
            }
        }
        prepared.parent = current;
        #[cfg(unix)]
        {
            prepared.binding = current_binding;
        }
        prepared.missing_dirs.clear();
        Ok(())
    }

    fn write(
        &mut self,
        name: &str,
        args: &Value,
        cancel: &CancellationToken,
        actor: Option<&str>,
        approved: Option<&ApprovedWrite>,
    ) -> Result<ToolOutcome> {
        let mut prepared = self.prepare(name, args, actor)?;
        if let Some(expected) = approved {
            ensure!(
                prepared.approval_stamp() == *expected,
                "Файл изменился после подготовки diff; перечитайте файл через read_file и повторите правку"
            );
        }
        check_cancel(cancel)?;
        let current_hash = prepared.before.as_ref().map(|s| sha256(&s.bytes));
        let absolute = prepared
            .root
            .as_deref()
            .unwrap_or(&self.root)
            .join(&prepared.path);
        let snapshot_key = (actor.map(str::to_owned), absolute.clone());
        let had_matching_observation = match (
            &prepared.before,
            &current_hash,
            self.read_snapshots.get(&snapshot_key),
        ) {
            (Some(before), Some(hash), Some(observation)) => {
                #[cfg(unix)]
                {
                    !observation.stale
                        && observation.sha256 == *hash
                        && observation.identity == before.identity
                        && observation.binding == prepared.binding
                }
                #[cfg(not(unix))]
                {
                    let _ = before;
                    !observation.stale && observation.sha256 == *hash
                }
            }
            _ => false,
        };
        let record_observation =
            name == "write_file" || (name == "edit_file" && had_matching_observation);
        if let Some(before) = prepared
            .before
            .as_ref()
            .filter(|b| b.bytes == prepared.after)
        {
            #[cfg(unix)]
            if name == "write_file" && before.nlink == 1 {
                self.read_snapshots.insert(
                    snapshot_key,
                    ReadObservation {
                        sha256: current_hash.expect("before hash present"),
                        stale: false,
                        identity: before.identity,
                        binding: prepared.binding,
                    },
                );
            } else if name == "edit_file"
                && !had_matching_observation
                && let Some(observation) = self.read_snapshots.get_mut(&snapshot_key)
            {
                observation.stale = true;
            }
            #[cfg(not(unix))]
            if name == "write_file" {
                let _ = before;
                self.read_snapshots.insert(
                    snapshot_key,
                    ReadObservation {
                        sha256: current_hash.expect("before hash present"),
                        stale: false,
                    },
                );
            } else if name == "edit_file"
                && !had_matching_observation
                && let Some(observation) = self.read_snapshots.get_mut(&snapshot_key)
            {
                observation.stale = true;
            }
            return Ok(ToolOutcome::success(
                "Содержимое уже совпадает; файл не изменён",
            ));
        }
        #[cfg(unix)]
        ensure!(
            prepared
                .before
                .as_ref()
                .is_none_or(|before| before.nlink == 1),
            "Hard-linked files cannot be modified by file tools"
        );
        let turn_index = self.ensure_turn()?;
        let old_state = self.checkpoints.clone();
        let after_hash = sha256(&prepared.after);
        let primary_root = &self.root;
        let turn = &mut self.checkpoints.turns[turn_index];
        if let Some(change) = turn
            .entries
            .iter_mut()
            .find(|c| c.root.as_deref().unwrap_or(primary_root).join(&c.path) == absolute)
        {
            ensure!(
                current_hash.as_ref() == Some(&change.after_sha256),
                "Конфликт: файл изменён вне файловых инструментов в этом ходе; исходные пользовательские правки сохранены"
            );
            if change.before.is_some() {
                let permissions = &prepared.before.as_ref().unwrap().permissions;
                ensure!(
                    permission_mode(permissions) == change.mode
                        && permissions.readonly() == change.readonly,
                    "Конфликт: права файла изменены вне файловых инструментов в этом ходе"
                );
            }
            change.after_sha256 = after_hash.clone();
        } else {
            turn.entries.push(Change {
                root: prepared.root.clone(),
                path: prepared.path.clone(),
                before: prepared.before.as_ref().map(|s| s.bytes.clone()),
                mode: prepared
                    .before
                    .as_ref()
                    .and_then(|s| permission_mode(&s.permissions)),
                readonly: prepared
                    .before
                    .as_ref()
                    .is_some_and(|s| s.permissions.readonly()),
                after_sha256: after_hash.clone(),
            });
        }
        // Journal the complete preimage and expected result before the first
        // side effect. A crash between journal and rename fails undo safely.
        if let Err(error) = self.persist() {
            self.checkpoints = old_state;
            return Err(error);
        }
        let mode = prepared
            .before
            .as_ref()
            .and_then(|s| permission_mode(&s.permissions));
        let readonly = prepared.before.as_ref().map(|s| s.permissions.readonly());
        #[cfg(all(test, unix))]
        if let Some(hook) = self.before_publication_hook.take() {
            hook();
        }
        let result = check_cancel(cancel).and_then(|()| {
            self.materialize_missing_dirs(&mut prepared)?;
            #[cfg(unix)]
            {
                atomic_write_checked_proof(
                    &prepared.parent,
                    &prepared.name,
                    &prepared.after,
                    mode,
                    readonly,
                    || self.revalidate_prepared(&prepared),
                )
            }
            #[cfg(not(unix))]
            {
                atomic_write_checked_proof(
                    &prepared.parent,
                    &prepared.name,
                    &prepared.after,
                    mode,
                    readonly,
                    || {
                        ensure_hash(&prepared.parent, &prepared.name, current_hash.as_deref())?;
                        Ok(prepared.parent.try_clone()?)
                    },
                )
            }
        });
        let published = match result {
            Ok(published) => published,
            Err(error) => {
                self.checkpoints = old_state;
                self.persist()?;
                return Err(error);
            }
        };
        for (key, observation) in &mut self.read_snapshots {
            if key.1 == absolute {
                observation.stale = true;
            }
        }
        if record_observation && let Some(proof) = published {
            #[cfg(unix)]
            self.read_snapshots.insert(
                snapshot_key,
                ReadObservation {
                    sha256: after_hash.clone(),
                    stale: false,
                    identity: proof.identity,
                    binding: prepared.binding.clone(),
                },
            );
            #[cfg(not(unix))]
            {
                let () = proof;
                self.read_snapshots.insert(
                    snapshot_key,
                    ReadObservation {
                        sha256: after_hash.clone(),
                        stale: false,
                    },
                );
            }
        }
        let display_path = display_path(prepared.root.as_deref(), &prepared.path);
        Ok(ToolOutcome {
            is_error: false,
            content: json!({"path":display_path,"sha256":after_hash,"bytes":prepared.after.len()})
                .to_string(),
            changed_paths: vec![display_path.to_string_lossy().into_owned()],
            recorded_operation: None,
            recorded_output: None,
        })
    }

    pub(crate) fn mark_shell_used(&mut self) -> Result<()> {
        let turn = self.ensure_turn()?;
        self.checkpoints.turns[turn].shell_used = true;
        self.persist()
    }

    async fn run_command(
        &mut self,
        args: &Value,
        cancel: &CancellationToken,
    ) -> Result<ToolOutcome> {
        {
            let (command, timeout) = command_args(args)?;
            check_cancel(cancel)?;
            self.mark_shell_used()?;
            #[cfg(unix)]
            let mut process = {
                let mut c = tokio::process::Command::new("/bin/sh");
                c.arg("-c");
                c.process_group(0);
                c
            };
            #[cfg(windows)]
            let mut process = {
                let mut c = tokio::process::Command::new("cmd.exe");
                c.args(["/D", "/S", "/C"]);
                c
            };
            #[cfg(not(any(unix, windows)))]
            bail!("run_command не поддерживается на этой платформе");
            process
                .arg(command)
                .current_dir(&self.root)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            for (key, value) in std::env::vars_os() {
                if allowed_env(&key.to_string_lossy()) {
                    process.env(key, value);
                }
            }
            process.env("PWD", &self.root);
            process.env("RCODE_MODEL_SHELL", "1");
            let mut child = process.spawn().context("Не удалось запустить shell")?;
            let mut group = ProcessGroup::new(child.id());
            let stdout = child.stdout.take().context("stdout pipe отсутствует")?;
            let stderr = child.stderr.take().context("stderr pipe отсутствует")?;
            let budget = Arc::new(AtomicUsize::new(0));
            let limit = CancellationToken::new();
            let streams = async {
                tokio::join!(
                    capture(stdout, budget.clone(), limit.clone()),
                    capture(stderr, budget.clone(), limit.clone())
                )
            };
            tokio::pin!(streams);
            let timer = tokio::time::sleep(Duration::from_secs(timeout as u64));
            tokio::pin!(timer);
            let mut output = None;
            let (mut status, reason) = loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break (None, Some("cancelled")),
                    _ = &mut timer => break (None, Some("timeout")),
                    _ = limit.cancelled() => break (None, Some("output_limit")),
                    result = child.wait() => break (Some(result?), None),
                    result = &mut streams, if output.is_none() => { output = Some(result); }
                }
            };
            // Also terminate descendants retaining pipes after their shell exits.
            group.kill();
            if status.is_none() {
                let _ = child.start_kill();
                status = Some(child.wait().await?);
            }
            let output = match output {
                Some(output) => output,
                None => tokio::time::timeout(Duration::from_secs(1), &mut streams)
                    .await
                    .unwrap_or_else(|_| (Ok(Vec::new()), Ok(Vec::new()))),
            };
            let (stdout, stderr) = (output.0?, output.1?);
            let stdout_lossy = std::str::from_utf8(&stdout).is_err();
            let stderr_lossy = std::str::from_utf8(&stderr).is_err();
            let status = status.context("Статус процесса отсутствует")?;
            let reason = reason.or_else(|| {
                if budget.load(Ordering::Relaxed) > MAX_OUTPUT_BYTES {
                    Some("output_limit")
                } else {
                    None
                }
            });
            let output_truncated = reason == Some("output_limit");
            let content = json!({"exit_code":status.code(),"signal":exit_signal(&status),"stdout":String::from_utf8_lossy(&stdout),"stderr":String::from_utf8_lossy(&stderr),"reason":reason,"output_truncated":output_truncated,"stdout_lossy":stdout_lossy,"stderr_lossy":stderr_lossy,"shell_changes_managed":false,"note":SHELL_NOTE,"termination":if cfg!(unix) {"process_group"} else {"best_effort_child_only"}}).to_string();
            Ok(ToolOutcome {
                is_error: reason.is_some() || !status.success(),
                content,
                changed_paths: vec![],
                recorded_operation: None,
                recorded_output: None,
            })
        }
    }
}

fn file_tool(name: &str) -> bool {
    matches!(
        name,
        "read_file" | "write_file" | "edit_file" | "list_files" | "search"
    )
}

fn display_path(root: Option<&Path>, path: &Path) -> PathBuf {
    root.map_or_else(|| path.to_path_buf(), |r| r.join(path))
}

fn validate_absolute_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path.to_str().is_some(),
        "Требуется абсолютный UTF-8 путь"
    );
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir))
            && !path.as_os_str().to_string_lossy().contains('\0'),
        "Путь с .. или NUL запрещён"
    );
    ensure!(
        path.components().count() <= 64 && path.as_os_str().len() <= 4096,
        "Слишком длинный путь"
    );
    Ok(())
}

// Canonicalize only prefixes that resolve to an already granted root. Child
// components stay lexical so ignore rules and symlink denial remain effective.
fn root_prefix<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    if path.starts_with(root) {
        return path.ancestors().find(|p| *p == root);
    }
    path.ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .find(|p| std::fs::canonicalize(p).is_ok_and(|canonical| canonical == root))
}

fn validate_external_root(root: &Path, checkpoint: &Path) -> Result<()> {
    validate_absolute_path(root)?;
    ensure!(
        root.components().any(|c| matches!(c, Component::Normal(_)))
            && !root.components().any(|c| secret_component(c.as_os_str())),
        "Доступ к секретным файлам и служебным каталогам запрещён"
    );
    ensure!(
        !checkpoint.starts_with(root) && !root.starts_with(checkpoint),
        "Дополнительный каталог не должен содержать checkpoint или находиться внутри него"
    );
    for service in [
        "/bin",
        "/sbin",
        "/usr",
        "/etc",
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/boot",
        "/System",
        "/Library",
        "/Applications",
        "/private/etc",
        "/var/run",
        "/private/var/run",
        "/var/log",
        "/private/var/log",
    ] {
        ensure!(
            !root.starts_with(service),
            "Системный или служебный каталог недоступен"
        );
    }
    for broad in [
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/home",
        "/Users",
        "/private",
    ] {
        ensure!(
            root != Path::new(broad),
            "Выберите отдельный каталог проекта"
        );
    }
    Ok(())
}

fn safe_external_path(path: &Path, allow_missing_file: bool) -> Result<()> {
    validate_absolute_path(path)?;
    ensure!(
        !path.components().any(|c| secret_component(c.as_os_str())),
        "Доступ к секретным файлам и служебным каталогам запрещён"
    );
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        // A Windows prefix such as `C:` or `\\?\C:` is not the filesystem
        // root yet. Only inspect it after RootDir has made it a complete path.
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        match std::fs::symlink_metadata(&prefix) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    // macOS public temporary directory aliases are the only
                    // implicit symlink exceptions for a new grant.
                    let system_alias = cfg!(target_os = "macos")
                        && ["/tmp", "/var"].iter().any(|p| prefix == Path::new(p))
                        && std::fs::canonicalize(&prefix).is_ok_and(|p| {
                            p == Path::new("/private").join(prefix.strip_prefix("/").unwrap())
                        });
                    ensure!(system_alias, "Symlink недоступен файловым инструментам");
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && allow_missing_file
                    && prefix == path => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn open_external_directory(root: &Path) -> Result<Dir> {
    let filesystem_root = root
        .ancestors()
        .last()
        .context("Некорректный корень каталога")?;
    let dir = Dir::open_ambient_dir(filesystem_root, cap_std::ambient_authority())?;
    open_directory(&dir, root.strip_prefix(filesystem_root)?)
}

#[cfg(unix)]
fn identity(metadata: &std::fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

#[cfg(unix)]
fn directory_identity(dir: &Dir) -> Result<FileIdentity> {
    let handle = dir.open(".")?;
    let metadata = handle.into_std().metadata()?;
    ensure!(metadata.is_dir(), "Корень файлового инструмента изменён");
    Ok(identity(&metadata))
}

#[cfg(unix)]
fn checked_root(retained: &Dir, root: &Path) -> Result<(Dir, FileIdentity)> {
    let current =
        open_external_directory(root).context("Корень файлового инструмента недоступен")?;
    let expected = directory_identity(retained)?;
    let actual = directory_identity(&current)?;
    ensure!(actual == expected, "Корень файлового инструмента заменён");
    Ok((current, actual))
}

#[cfg(unix)]
fn bound_write_parent_handle(
    retained_root: &Dir,
    root_path: &Path,
    relative: &Path,
) -> Result<(Dir, OsString, PathBinding, Vec<OsString>)> {
    let (root, root_identity) = checked_root(retained_root, root_path)?;
    let name = relative
        .file_name()
        .context("Требуется путь к файлу")?
        .to_os_string();
    let parent_path = relative
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut parent = root;
    let mut binding = vec![root_identity];
    let mut missing_dirs = Vec::new();
    for component in parent_path.components() {
        let Component::Normal(part) = component else {
            if matches!(component, Component::CurDir) {
                continue;
            }
            bail!("Некорректный компонент пути")
        };
        if !missing_dirs.is_empty() {
            missing_dirs.push(part.to_os_string());
            continue;
        }
        match parent.symlink_metadata(part) {
            Ok(metadata) => {
                ensure!(
                    !metadata.file_type().is_symlink(),
                    "Symlink в пути запрещён"
                );
                ensure!(metadata.is_dir(), "Компонент пути не является каталогом");
                parent = open_child_directory(&parent, part)?;
                binding.push(directory_identity(&parent)?);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing_dirs.push(part.to_os_string());
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok((parent, name, binding, missing_dirs))
}

#[cfg(not(unix))]
fn write_parent_handle(root: &Dir, path: &Path) -> Result<(Dir, OsString, Vec<OsString>)> {
    let name = path
        .file_name()
        .context("Требуется путь к файлу")?
        .to_os_string();
    let parent_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut parent = root.try_clone()?;
    let mut missing_dirs = Vec::new();
    for component in parent_path.components() {
        let Component::Normal(part) = component else {
            if matches!(component, Component::CurDir) {
                continue;
            }
            bail!("Некорректный компонент пути")
        };
        if !missing_dirs.is_empty() {
            missing_dirs.push(part.to_os_string());
            continue;
        }
        match parent.symlink_metadata(part) {
            Ok(metadata) => {
                ensure!(
                    !metadata.file_type().is_symlink(),
                    "Symlink в пути запрещён"
                );
                ensure!(metadata.is_dir(), "Компонент пути не является каталогом");
                parent = open_child_directory(&parent, part)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing_dirs.push(part.to_os_string());
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok((parent, name, missing_dirs))
}

#[cfg(unix)]
fn bound_parent_handle(
    retained_root: &Dir,
    root_path: &Path,
    relative: &Path,
) -> Result<(Dir, OsString, PathBinding)> {
    let (root, root_identity) = checked_root(retained_root, root_path)?;
    let name = relative
        .file_name()
        .context("Требуется путь к файлу")?
        .to_os_string();
    let parent_path = relative
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut parent = root.try_clone()?;
    let mut binding = vec![root_identity];
    for component in parent_path.components() {
        let Component::Normal(part) = component else {
            if matches!(component, Component::CurDir) {
                continue;
            }
            bail!("Некорректный компонент пути")
        };
        parent = open_child_directory(&parent, part)?;
        binding.push(directory_identity(&parent)?);
    }
    Ok((parent, name, binding))
}

fn normalized_path(path: &Path, allow_root: bool) -> Result<PathBuf> {
    ensure!(path.to_str().is_some(), "Имена файлов должны быть UTF-8");
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                ensure!(
                    !part.to_string_lossy().contains('\0'),
                    "NUL в пути запрещён"
                );
                clean.push(part);
            }
            Component::CurDir => {}
            _ => bail!("Путь должен быть относительным, без .. и абсолютных компонентов"),
        }
    }
    ensure!(
        clean.components().count() <= 64 && clean.as_os_str().len() <= 4096,
        "Слишком длинный путь"
    );
    ensure!(
        allow_root || !clean.as_os_str().is_empty(),
        "Требуется путь к файлу"
    );
    if clean.as_os_str().is_empty() {
        clean.push(".");
    }
    Ok(clean)
}

pub(crate) fn secret_component(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    matches!(
        name.as_str(),
        ".git"
            | ".ssh"
            | ".aws"
            | ".azure"
            | ".gnupg"
            | ".kube"
            | ".gcp"
            | "gcloud"
            | "keys"
            | "credentials"
            | ".credentials"
            | "secrets"
            | ".secrets"
            | "credentials.json"
            | "secrets.json"
            | "id_rsa"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
    ) || name.starts_with(".env")
        || [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MissingPolicy {
    Disallow,
    AllowMissingLeaf,
    AllowMissingSubtree,
}

struct Policy<'a> {
    dir: &'a Dir,
    root: &'a Path,
    matchers: HashMap<PathBuf, Gitignore>,
}
impl<'a> Policy<'a> {
    fn new(dir: &'a Dir, root: &'a Path) -> Self {
        Self {
            dir,
            root,
            matchers: HashMap::new(),
        }
    }
    fn load_from_dir(&mut self, dir: &Dir, path: &Path, name: &Path, base: &Path) -> Result<()> {
        if self.matchers.contains_key(path) {
            return Ok(());
        }
        let mut builder = GitignoreBuilder::new(self.root.join(base));
        let text = match snapshot(dir, name, 256 * 1024) {
            Ok(Some(file)) => {
                Some(String::from_utf8(file.bytes).context("Ignore-файл не является UTF-8")?)
            }
            Ok(None) => None,
            Err(error)
                if error.downcast_ref::<io::Error>().is_some_and(|e| {
                    e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::NotADirectory
                }) =>
            {
                None
            }
            Err(error) => return Err(error.context("Не удалось безопасно прочитать ignore-файл")),
        };
        if let Some(text) = text {
            ensure!(
                text.lines().count() <= 10_000,
                "Слишком много ignore-правил"
            );
            for line in text.lines() {
                builder
                    .add_line(Some(path.into()), line)
                    .context("Некорректное ignore-правило")?;
            }
        }
        self.matchers.insert(path.into(), builder.build()?);
        Ok(())
    }
    fn load_root_exclude(&mut self) -> Result<()> {
        let path = Path::new(".git/info/exclude");
        if self.matchers.contains_key(path) {
            return Ok(());
        }
        let mut builder = GitignoreBuilder::new(self.root);
        let text = match open_child_directory(self.dir, std::ffi::OsStr::new(".git"))
            .and_then(|git| open_child_directory(&git, std::ffi::OsStr::new("info")))
            .and_then(|info| snapshot(&info, Path::new("exclude"), 256 * 1024))
        {
            Ok(Some(file)) => {
                Some(String::from_utf8(file.bytes).context("Ignore-файл не является UTF-8")?)
            }
            Ok(None) => None,
            Err(error)
                if error.downcast_ref::<io::Error>().is_some_and(|e| {
                    e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::NotADirectory
                }) =>
            {
                None
            }
            Err(error) => return Err(error.context("Не удалось безопасно прочитать ignore-файл")),
        };
        if let Some(text) = text {
            ensure!(
                text.lines().count() <= 10_000,
                "Слишком много ignore-правил"
            );
            for line in text.lines() {
                builder
                    .add_line(Some(path.into()), line)
                    .context("Некорректное ignore-правило")?;
            }
        }
        self.matchers.insert(path.into(), builder.build()?);
        Ok(())
    }
    fn check(&mut self, path: &Path, missing_policy: MissingPolicy) -> Result<PathBuf> {
        let path = normalized_path(
            path,
            !matches!(missing_policy, MissingPolicy::AllowMissingSubtree),
        )?;
        self.load_root_exclude()?;
        self.load_from_dir(
            self.dir,
            Path::new(".gitignore"),
            Path::new(".gitignore"),
            Path::new("."),
        )?;
        let mut layers = vec![
            PathBuf::from(".git/info/exclude"),
            PathBuf::from(".gitignore"),
        ];
        let mut prefix = PathBuf::new();
        let count = path
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .count();
        let mut current_dir: Option<Dir> = Some(self.dir.try_clone()?);
        for (i, component) in path
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .enumerate()
        {
            let part = component.as_os_str();
            ensure!(
                !secret_component(part),
                "Доступ к секретным файлам и служебным каталогам запрещён"
            );
            prefix.push(part);
            let metadata = if let Some(dir) = current_dir.as_ref() {
                match dir.symlink_metadata(part) {
                    Ok(metadata) => {
                        ensure!(
                            !metadata.file_type().is_symlink(),
                            "Symlink недоступен файловым инструментам"
                        );
                        Some(metadata)
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => match missing_policy {
                        MissingPolicy::AllowMissingSubtree => {
                            if i + 1 < count {
                                current_dir = None;
                            }
                            None
                        }
                        MissingPolicy::AllowMissingLeaf if i + 1 == count => None,
                        _ => return Err(error.into()),
                    },
                    Err(error) => return Err(error.into()),
                }
            } else {
                None
            };
            let existing_dir = metadata.as_ref().is_some_and(|m| m.is_dir());
            let match_as_dir = if i + 1 < count {
                metadata.as_ref().is_none_or(|m| m.is_dir())
            } else {
                existing_dir
            };
            let mut ignored = false;
            for layer in &layers {
                let matched = self.matchers[layer].matched(self.root.join(&prefix), match_as_dir);
                if !matched.is_none() {
                    ignored = matched.is_ignore();
                }
            }
            ensure!(
                !ignored,
                "Путь исключён правилами Git ignore: {}",
                prefix.display()
            );
            if i + 1 < count && metadata.is_some() {
                ensure!(existing_dir, "Компонент пути не является каталогом");
            }
            if existing_dir {
                let next_dir =
                    open_child_directory(current_dir.as_ref().expect("parent dir open"), part)?;
                let ignore_path = prefix.join(".gitignore");
                self.load_from_dir(&next_dir, &ignore_path, Path::new(".gitignore"), &prefix)?;
                layers.push(ignore_path);
                current_dir = Some(next_dir);
            }
        }
        Ok(path)
    }
}

fn open_child_directory(dir: &Dir, part: &std::ffi::OsStr) -> Result<Dir> {
    ensure!(
        !dir.symlink_metadata(part)?.file_type().is_symlink(),
        "Symlink в пути запрещён"
    );
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK);
        Ok(Dir::from_std_file(
            dir.open_with(part, &options)?.into_std(),
        ))
    }
    #[cfg(not(unix))]
    {
        Ok(dir.open_dir(part)?)
    }
}

fn open_directory(root: &Dir, path: &Path) -> Result<Dir> {
    let mut dir = root.try_clone()?;
    for component in path.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(part) => dir = open_child_directory(&dir, part)?,
            _ => bail!("Некорректный компонент пути"),
        }
    }
    Ok(dir)
}

fn parent_handle(root: &Dir, path: &Path) -> Result<(Dir, OsString)> {
    let name = path
        .file_name()
        .context("Требуется путь к файлу")?
        .to_os_string();
    let parent = open_directory(
        root,
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    Ok((parent, name))
}

fn snapshot(dir: &Dir, path: &Path, limit: usize) -> Result<Option<Snapshot>> {
    let metadata = match dir.symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "Доступны только обычные файлы, symlink запрещён"
    );
    ensure!(
        metadata.len() <= limit as u64,
        "Размер файла превышает лимит {limit} байт"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = dir.open_with(path, &options)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "Доступны только обычные файлы");
    #[cfg(unix)]
    let native_before = file.try_clone()?.into_std().metadata()?;
    #[cfg(unix)]
    let before_identity = identity(&native_before);
    #[cfg(unix)]
    let before_nlink = {
        use std::os::unix::fs::MetadataExt;
        native_before.nlink()
    };
    let mut bytes = Vec::new();
    (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "Размер файла превышает лимит {limit} байт"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = file.try_clone()?.into_std().metadata()?;
        ensure!(
            identity(&after) == before_identity
                && after.nlink() == before_nlink
                && after.len() == native_before.len()
                && after.mtime() == native_before.mtime()
                && after.mtime_nsec() == native_before.mtime_nsec()
                && after.ctime() == native_before.ctime()
                && after.ctime_nsec() == native_before.ctime_nsec(),
            "Файл изменился во время чтения"
        );
        let current = dir.open_with(path, &options)?.into_std().metadata()?;
        ensure!(
            identity(&current) == before_identity && current.nlink() == before_nlink,
            "Файл заменён во время чтения"
        );
    }
    Ok(Some(Snapshot {
        bytes,
        permissions: metadata.permissions(),
        #[cfg(unix)]
        identity: before_identity,
        #[cfg(unix)]
        nlink: before_nlink,
    }))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn permission_mode(permissions: &Permissions) -> Option<u32> {
    #[cfg(unix)]
    {
        use cap_std::fs::PermissionsExt;
        Some(permissions.mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = permissions;
        None
    }
}

fn ensure_hash(dir: &Dir, name: &std::ffi::OsStr, expected: Option<&str>) -> Result<()> {
    let current = snapshot(dir, Path::new(name), MAX_FILE_BYTES)?;
    ensure!(
        current.as_ref().map(|s| sha256(&s.bytes)).as_deref() == expected,
        "Конфликт: файл изменён непосредственно перед записью"
    );
    Ok(())
}

#[cfg(not(unix))]
fn atomic_workspace_write(
    dir: &Dir,
    name: &std::ffi::OsStr,
    bytes: &[u8],
    expected: Option<&str>,
    mode: Option<u32>,
    readonly: Option<bool>,
) -> Result<()> {
    atomic_write_checked(dir, name, bytes, mode, readonly, || {
        ensure_hash(dir, name, expected)?;
        Ok(dir.try_clone()?)
    })
}

fn atomic_write(
    dir: &Dir,
    name: &std::ffi::OsStr,
    bytes: &[u8],
    mode: Option<u32>,
    readonly: Option<bool>,
) -> Result<()> {
    atomic_write_checked(dir, name, bytes, mode, readonly, || Ok(dir.try_clone()?))
}

#[cfg(unix)]
struct PublishedProof {
    identity: FileIdentity,
}

#[cfg(not(unix))]
type PublishedProof = ();

fn atomic_write_checked(
    dir: &Dir,
    name: &std::ffi::OsStr,
    bytes: &[u8],
    mode: Option<u32>,
    readonly: Option<bool>,
    recheck: impl FnOnce() -> Result<Dir>,
) -> Result<()> {
    atomic_write_checked_inner(dir, name, bytes, mode, readonly, false, recheck, || {}).map(|_| ())
}

fn atomic_write_checked_proof(
    dir: &Dir,
    name: &std::ffi::OsStr,
    bytes: &[u8],
    mode: Option<u32>,
    readonly: Option<bool>,
    recheck: impl FnOnce() -> Result<Dir>,
) -> Result<Option<PublishedProof>> {
    atomic_write_checked_inner(dir, name, bytes, mode, readonly, true, recheck, || {})
}

#[allow(clippy::too_many_arguments)]
fn atomic_write_checked_inner(
    dir: &Dir,
    name: &std::ffi::OsStr,
    bytes: &[u8],
    mode: Option<u32>,
    readonly: Option<bool>,
    verify_published: bool,
    recheck: impl FnOnce() -> Result<Dir>,
    after_rename: impl FnOnce(),
) -> Result<Option<PublishedProof>> {
    let temporary = format!(".rcode-{}.tmp", uuid::Uuid::new_v4().simple());
    let result = (|| -> Result<Option<PublishedProof>> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(not(unix))]
        let _ = mode;
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(mode.unwrap_or(0o666));
        }
        let mut file = dir.open_with(&temporary, &options)?;
        file.write_all(bytes)?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use cap_std::fs::PermissionsExt;
            file.set_permissions(Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        if let Some(readonly) = readonly {
            let mut permissions = file.metadata()?.permissions();
            permissions.set_readonly(readonly);
            file.set_permissions(permissions)?;
        }
        #[cfg(unix)]
        let _ = readonly;
        file.sync_all()?;
        #[cfg(unix)]
        let staged_identity = identity(&file.try_clone()?.into_std().metadata()?);
        let target = recheck()?;
        dir.rename(&temporary, &target, name)?;
        after_rename();
        if !verify_published {
            return Ok(None);
        }
        let Ok(Some(published)) = snapshot(&target, Path::new(name), MAX_FILE_BYTES) else {
            return Ok(None);
        };
        if published.bytes != bytes {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            if published.identity != staged_identity || published.nlink != 1 {
                return Ok(None);
            }
            Ok(Some(PublishedProof {
                identity: staged_identity,
            }))
        }
        #[cfg(not(unix))]
        {
            Ok(Some(()))
        }
    })();
    if result.is_err() {
        let _ = dir.remove_file(&temporary);
    }
    result
}

fn bounded(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max.saturating_sub(32);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[вывод ограничен]\n", &text[..end])
}

fn unified_diff(path: &Path, before: &str, after: &str) -> String {
    let diff = similar::TextDiff::configure()
        .timeout(Duration::from_millis(200))
        .diff_lines(before, after);
    let name = path.to_string_lossy();
    let mut writer = LimitedWriter {
        bytes: vec![],
        max: MAX_OUTPUT_BYTES / 2,
    };
    let _ = diff
        .unified_diff()
        .header(&format!("a/{name}"), &format!("b/{name}"))
        .to_writer(&mut writer);
    String::from_utf8_lossy(&writer.bytes).into_owned()
}

struct LimitedWriter {
    bytes: Vec<u8>,
    max: usize,
}
impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let available = self.max.saturating_sub(self.bytes.len());
        if available == 0 {
            return Err(io::Error::other("Лимит diff"));
        }
        let count = available.min(bytes.len());
        self.bytes.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_cancel(cancel: &CancellationToken) -> Result<()> {
    ensure!(!cancel.is_cancelled(), "cancelled: выполнение отменено");
    Ok(())
}
fn string_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("{key} должен быть строкой"))
}
fn usize_arg(args: &Value, key: &str, default: usize, min: usize, max: usize) -> Result<usize> {
    let value = match args.get(key) {
        None => default,
        Some(value) => usize::try_from(
            value
                .as_u64()
                .with_context(|| format!("{key} должен быть неотрицательным целым"))?,
        )?,
    };
    ensure!(
        (min..=max).contains(&value),
        "{key} должен быть в диапазоне {min}..={max}"
    );
    Ok(value)
}
fn bool_arg(args: &Value, key: &str, default: bool) -> Result<bool> {
    args.get(key).map_or(Ok(default), |v| {
        v.as_bool()
            .with_context(|| format!("{key} должен быть boolean"))
    })
}
pub(crate) fn validate_args(name: &str, args: &Value) -> Result<()> {
    let definition = Tools::definitions()
        .into_iter()
        .find(|d| d.name == name)
        .with_context(|| format!("Неизвестный инструмент: {name}"))?;
    let object = args
        .as_object()
        .context("Аргументы инструмента должны быть JSON object")?;
    let properties = definition.parameters["properties"].as_object().unwrap();
    for key in object.keys() {
        ensure!(
            properties.contains_key(key),
            "Неизвестный аргумент {key} для {name}"
        );
    }
    for key in definition.parameters["required"].as_array().unwrap() {
        ensure!(
            object.contains_key(key.as_str().unwrap()),
            "Обязательный аргумент {key} отсутствует"
        );
    }
    Ok(())
}
pub(crate) fn command_args(args: &Value) -> Result<(&str, usize)> {
    let command = string_arg(args, "command")?;
    ensure!(
        !command.trim().is_empty() && command.len() <= 16_384 && !command.contains('\0'),
        "Команда пуста, содержит NUL или превышает 16 KiB"
    );
    Ok((command, usize_arg(args, "timeout_secs", 60, 1, 300)?))
}
fn allowed_env(key: &str) -> bool {
    #[cfg(windows)]
    let normalized_key = key.to_ascii_uppercase();
    #[cfg(windows)]
    let key = normalized_key.as_str();
    matches!(
        key,
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "LANG"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "SYSTEMROOT"
            | "COMSPEC"
            | "PATHEXT"
    ) || key.starts_with("LC_")
}
async fn capture(
    mut stream: impl AsyncRead + Unpin,
    budget: Arc<AtomicUsize>,
    limit: CancellationToken,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        let used = budget.fetch_add(count, Ordering::Relaxed);
        let available = MAX_OUTPUT_BYTES.saturating_sub(used).min(count);
        output.extend_from_slice(&buffer[..available]);
        if available < count {
            limit.cancel();
        }
    }
    Ok(output)
}

struct ProcessGroup {
    pid: Option<u32>,
}
impl ProcessGroup {
    fn new(pid: Option<u32>) -> Self {
        Self { pid }
    }
    fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid.take() {
            // SAFETY: a positive child PID is used as its private process-group
            // identifier (process_group(0)); no caller-provided PID is accepted.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        #[cfg(not(unix))]
        {
            self.pid = None;
        }
    }
}
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}
fn exit_signal(status: &ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::fs;
    use tempfile::TempDir;

    // Windows prevents deleting the open checkpoint lock; this external-deletion
    // scenario is possible on Unix and must not weaken locking to run on Windows.
    #[cfg(unix)]
    #[test]
    fn externally_deleted_checkpoint_dir_is_recreated_on_the_next_turn() {
        let mut f = Fixture::new();
        std::fs::remove_dir_all(&f.state).unwrap();
        f.tools.begin_turn().unwrap();
        let restored = std::fs::read_to_string(f.state.join("checkpoints.json")).unwrap();
        assert!(restored.contains("\"version\""), "{restored}");
        // После восстановления каталога ход продолжает работать: begin_turn
        // не падает повторно.
        f.tools.begin_turn().unwrap();
        assert!(f.state.join("checkpoints.json").is_file());
    }

    struct Fixture {
        _temp: TempDir,
        root: PathBuf,
        state: PathBuf,
        tools: Tools,
    }
    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("project");
            let state = temp.path().join("state");
            fs::create_dir(&root).unwrap();
            let tools = Tools::new(&root, &state).unwrap();
            Self {
                _temp: temp,
                root,
                state,
                tools,
            }
        }
        fn file(&self, path: &str, content: &str) {
            fs::write(self.root.join(path), content).unwrap();
        }
        async fn call(&mut self, name: &str, args: Value) -> ToolOutcome {
            self.tools
                .execute(name, &args, &CancellationToken::new())
                .await
                .unwrap()
        }
        async fn write(&mut self, path: &str, content: &str) -> ToolOutcome {
            let old = fs::read(self.root.join(path)).ok();
            self.call("write_file", json!({"path":path,"content":content,"expected_sha256":old.as_ref().map(|b| hash(b))})).await
        }
    }
    fn hash(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepublication_recheck_rejects_same_bytes_replacement_after_journal() {
        let mut f = Fixture::new();
        f.file("f", "user original\n");
        assert!(!f.call("read_file", json!({"path":"f"})).await.is_error);
        let path = f.root.join("f");
        let moved = f.root.join("preserved-user-file");
        let preserved = moved.clone();
        f.tools.before_publication_hook = Some(Box::new(move || {
            fs::rename(&path, &preserved).unwrap();
            fs::write(&path, "user original\n").unwrap();
        }));

        let outcome = f
            .call("write_file", json!({"path":"f","content":"agent change\n"}))
            .await;
        assert!(
            outcome.is_error,
            "prepublication identity change must reject the write"
        );
        assert_eq!(fs::read_to_string(&moved).unwrap(), "user original\n");
        assert_eq!(
            fs::read_to_string(f.root.join("f")).unwrap(),
            "user original\n"
        );
        assert!(f.tools.undo().unwrap().contains("Нет файловых правок"));

        assert!(!f.call("read_file", json!({"path":"f"})).await.is_error);
        assert!(!f.write("f", "subsequent change\n").await.is_error);
        f.tools.undo().unwrap();
        assert_eq!(
            fs::read_to_string(f.root.join("f")).unwrap(),
            "user original\n"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepublication_recheck_rejects_replaced_ancestor_after_journal() {
        let mut f = Fixture::new();
        fs::create_dir_all(f.root.join("a/b")).unwrap();
        fs::write(f.root.join("a/b/f"), "user original\n").unwrap();
        assert!(!f.call("read_file", json!({"path":"a/b/f"})).await.is_error);
        let moved_a = f.root.with_file_name("moved-a");
        let root = f.root.clone();
        f.tools.before_publication_hook = Some(Box::new(move || {
            fs::rename(root.join("a"), &moved_a).unwrap();
            fs::create_dir(root.join("a")).unwrap();
            fs::rename(moved_a.join("b"), root.join("a/b")).unwrap();
        }));

        let outcome = f
            .call(
                "write_file",
                json!({"path":"a/b/f","content":"agent change\n"}),
            )
            .await;
        assert!(
            outcome.is_error,
            "replaced ancestor must fail the publication check"
        );
        assert_eq!(
            fs::read_to_string(f.root.join("a/b/f")).unwrap(),
            "user original\n"
        );
        assert!(f.tools.undo().unwrap().contains("Нет файловых правок"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn undo_rejects_same_bytes_inode_replacement_after_preflight() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let mut f = Fixture::new();
        f.file("f", "user original\n");
        assert!(!f.write("f", "agent result\n").await.is_error);
        let path = f.root.join("f");
        let before_inode = fs::metadata(&path).unwrap().ino();
        let before_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let checkpoint = fs::read(f.state.join(CHECKPOINT_FILE)).unwrap();
        let preserved = f.root.join("preserved-agent-file");
        let moved = preserved.clone();
        let replacement = path.clone();
        f.tools.before_publication_hook = Some(Box::new(move || {
            fs::rename(&replacement, &moved).unwrap();
            fs::write(&replacement, "agent result\n").unwrap();
            fs::set_permissions(&replacement, fs::Permissions::from_mode(before_mode)).unwrap();
        }));

        let result = f.tools.undo();
        assert!(
            result.is_err(),
            "undo must reject a post-preflight inode replacement"
        );
        assert_ne!(before_inode, fs::metadata(&path).unwrap().ino());
        assert_eq!(fs::read(&preserved).unwrap(), b"agent result\n");
        assert_eq!(fs::read(&path).unwrap(), b"agent result\n");
        assert_eq!(fs::read(f.state.join(CHECKPOINT_FILE)).unwrap(), checkpoint);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn undo_rejects_workspace_root_replacement_after_preflight() {
        let mut f = Fixture::new();
        f.file("f", "user original\n");
        assert!(!f.write("f", "agent result\n").await.is_error);
        let checkpoint = fs::read(f.state.join(CHECKPOINT_FILE)).unwrap();
        let root = f.root.clone();
        let moved_root = root.with_file_name("preserved-project");
        let replacement_root = root.clone();
        f.tools.before_publication_hook = Some(Box::new(move || {
            fs::rename(&root, &moved_root).unwrap();
            fs::create_dir(&replacement_root).unwrap();
            fs::write(replacement_root.join("f"), "agent result\n").unwrap();
        }));

        let result = f.tools.undo();
        assert!(
            result.is_err(),
            "undo must reject a stale retained root after preflight"
        );
        assert_eq!(
            fs::read(f.root.with_file_name("preserved-project/f")).unwrap(),
            b"agent result\n"
        );
        assert_eq!(fs::read(f.root.join("f")).unwrap(), b"agent result\n");
        assert_eq!(fs::read(f.state.join(CHECKPOINT_FILE)).unwrap(), checkpoint);
    }

    #[tokio::test]
    async fn host_file_observations_are_scoped_to_the_actor() {
        let mut f = Fixture::new();
        f.file("f", "original\n");
        let cancel = CancellationToken::new();
        let read = f
            .tools
            .execute_for("read_file", &json!({"path":"f"}), &cancel, Some("worker-a"))
            .await
            .unwrap();
        assert!(!read.is_error);
        let other_actor = f
            .tools
            .execute_for(
                "write_file",
                &json!({"path":"f","content":"worker b\n"}),
                &cancel,
                Some("worker-b"),
            )
            .await
            .unwrap();
        assert!(other_actor.is_error);
        let own_read = f
            .tools
            .execute_for("read_file", &json!({"path":"f"}), &cancel, Some("worker-b"))
            .await
            .unwrap();
        assert!(!own_read.is_error);
        let own_write = f
            .tools
            .execute_for(
                "write_file",
                &json!({"path":"f","content":"worker b\n"}),
                &cancel,
                Some("worker-b"),
            )
            .await
            .unwrap();
        assert!(!own_write.is_error);
        assert_eq!(fs::read_to_string(f.root.join("f")).unwrap(), "worker b\n");
    }

    #[tokio::test]
    async fn approved_external_directory_supports_all_file_tools_and_shared_undo() {
        let mut f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir(&external).unwrap();
        let file = external.join("same.txt");
        fs::write(&file, "external original").unwrap();
        f.file("same.txt", "primary original");
        assert!(f.call("read_file", json!({"path":file})).await.is_error);
        assert_eq!(
            f.tools
                .extra_directory_for("write_file", &json!({"path":file,"content":"x"}))
                .unwrap(),
            Some(fs::canonicalize(&external).unwrap())
        );
        f.tools.add_directory(&external).unwrap();
        f.tools.begin_turn().unwrap();
        let args = json!({"path":file,"content":"external changed","expected_sha256":hash(b"external original")});
        assert!(
            f.tools
                .preview("write_file", &args)
                .unwrap()
                .unwrap()
                .contains("same.txt")
        );
        let out = f.call("write_file", args).await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(
            out.changed_paths,
            vec![fs::canonicalize(&file).unwrap().to_string_lossy()]
        );
        assert!(!f.write("same.txt", "primary changed").await.is_error);
        let out = f
            .call(
                "edit_file",
                json!({"path":file,"old_text":"changed","new_text":"edited"}),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
        let out = f.call("read_file", json!({"path":file})).await;
        assert!(
            !out.is_error && out.content.contains("external edited"),
            "{}",
            out.content
        );
        for (tool, args) in [
            ("list_files", json!({"path":external})),
            (
                "search",
                json!({"path":external,"pattern":"external edited"}),
            ),
        ] {
            let out = f.call(tool, args).await;
            assert!(
                !out.is_error && out.content.contains("same.txt"),
                "{}",
                out.content
            );
        }
        let diff = f.tools.diff().unwrap();
        assert!(
            diff.contains("external original") && diff.contains("primary original"),
            "{diff}"
        );
        f.tools.undo().unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "external original");
        assert_eq!(
            fs::read_to_string(f.root.join("same.txt")).unwrap(),
            "primary original"
        );
    }

    #[tokio::test]
    async fn resumed_external_changes_allow_exact_undo_without_restoring_grants() {
        let mut f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir(&external).unwrap();
        let file = external.join("new.txt");
        f.tools.add_directory(&external).unwrap();
        let out = f
            .call("write_file", json!({"path":file,"content":"created"}))
            .await;
        assert!(!out.is_error, "{}", out.content);
        f.tools = Tools::new(&f.root, &f.state).unwrap();
        assert!(f.tools.extra_directories().is_empty());
        assert!(f.call("read_file", json!({"path":file})).await.is_error);
        assert!(f.tools.diff().unwrap().contains("created"));
        f.tools.undo().unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn external_path_checks_accept_canonical_directories() {
        let f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir(&external).unwrap();
        fs::write(external.join("existing.txt"), "original").unwrap();
        let root = fs::canonicalize(&external).unwrap();
        safe_external_path(&root, false).unwrap();
        safe_external_path(&root.join("existing.txt"), false).unwrap();
        assert!(safe_external_path(&root.join("missing.txt"), false).is_err());
        safe_external_path(&root.join("missing.txt"), true).unwrap();
        assert!(safe_external_path(&root.join("missing/child.txt"), true).is_err());
        let dir = open_external_directory(&root).unwrap();
        assert_eq!(dir.read("existing.txt").unwrap(), b"original");
    }

    #[cfg(windows)]
    #[test]
    fn external_grants_reject_disk_and_unc_roots() {
        let checkpoint = Path::new(r"Y:\state");
        for root in [
            r"Z:\",
            r"\\?\Z:\",
            r"\\server\share\",
            r"\\?\UNC\server\share\",
        ] {
            assert!(
                validate_external_root(Path::new(root), checkpoint).is_err(),
                "filesystem root accepted: {root}"
            );
        }
    }

    #[tokio::test]
    async fn external_grants_preserve_policy_and_reject_protected_roots() {
        let mut f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir(&external).unwrap();
        fs::write(external.join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(external.join("ignored.txt"), "hidden").unwrap();
        fs::write(external.join(".env"), "secret").unwrap();
        assert!(f.tools.add_directory(&f.state).is_err());
        assert!(f.tools.add_directory(f._temp.path()).is_err());
        assert!(f.tools.add_directory(Path::new("/")).is_err());
        assert!(
            f.tools
                .extra_directory_for("read_file", &json!({"path":external.join(".env")}))
                .is_err()
        );
        assert!(
            f.tools
                .extra_directory_for("read_file", &json!({"path":external.join("ignored.txt")}))
                .is_err()
        );
        assert!(
            f.tools
                .extra_directory_for(
                    "write_file",
                    &json!({"path":external.join("../oops"),"content":"x"})
                )
                .is_err()
        );
        f.tools.add_directory(&external).unwrap();
        for name in ["ignored.txt", ".env"] {
            assert!(
                f.call("read_file", json!({"path":external.join(name)}))
                    .await
                    .is_error
            );
            assert!(
                f.call(
                    "write_file",
                    json!({"path":external.join(name),"content":"x"})
                )
                .await
                .is_error
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&f.state, external.join("link")).unwrap();
            assert!(
                f.call(
                    "read_file",
                    json!({"path":external.join("link/checkpoints.json")})
                )
                .await
                .is_error
            );
            assert!(
                f.tools
                    .extra_directory_for(
                        "read_file",
                        &json!({"path":external.join("link/checkpoints.json")})
                    )
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn mixed_external_undo_preflights_every_root_before_restoring() {
        let mut f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir(&external).unwrap();
        f.tools.add_directory(&external).unwrap();
        f.file("a.txt", "primary original");
        fs::write(external.join("a.txt"), "external original").unwrap();
        assert!(!f.write("a.txt", "primary changed").await.is_error);
        let out = f.call("write_file", json!({"path":external.join("a.txt"),"content":"external changed","expected_sha256":hash(b"external original")})).await;
        assert!(!out.is_error, "{}", out.content);
        fs::write(external.join("a.txt"), "user edit").unwrap();
        assert!(f.tools.undo().is_err());
        assert_eq!(
            fs::read_to_string(f.root.join("a.txt")).unwrap(),
            "primary changed"
        );
        assert_eq!(
            fs::read_to_string(external.join("a.txt")).unwrap(),
            "user edit"
        );
        fs::write(external.join("a.txt"), "external changed").unwrap();
        f.tools.undo().unwrap();
        assert_eq!(
            fs::read_to_string(f.root.join("a.txt")).unwrap(),
            "primary original"
        );
    }

    #[tokio::test]
    async fn checkpoint_rejects_external_alias_duplicates_and_state_roots() {
        let mut f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir_all(external.join("nested")).unwrap();
        f.tools.add_directory(&external).unwrap();
        let out = f
            .call(
                "write_file",
                json!({"path":external.join("nested/new.txt"),"content":"created"}),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
        let journal = f.state.join(CHECKPOINT_FILE);
        let saved: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        let mut altered = saved.clone();
        let mut duplicate = altered["turns"][0]["entries"][0].clone();
        duplicate["root"] = json!(fs::canonicalize(external.join("nested")).unwrap());
        duplicate["path"] = json!("new.txt");
        altered["turns"][0]["entries"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        fs::write(&journal, serde_json::to_vec(&altered).unwrap()).unwrap();
        assert!(
            Tools::new(&f.root, &f.state).is_err(),
            "Duplicate effective path accepted"
        );
        for invalid in [
            f.state.clone(),
            f._temp.path().to_path_buf(),
            external.join(".."),
            external.join(".ssh"),
        ] {
            let mut altered = saved.clone();
            altered["turns"][0]["entries"][0]["root"] = json!(invalid);
            fs::write(&journal, serde_json::to_vec(&altered).unwrap()).unwrap();
            assert!(Tools::new(&f.root, &f.state).is_err());
        }
    }

    #[tokio::test]
    async fn absolute_workspace_paths_work_and_external_paths_explain_the_supported_tool() {
        let mut f = Fixture::new();
        let root = f.tools.root().to_path_buf();
        let file = root.join("new.txt");
        let args = json!({"path":file,"content":"local file"});
        assert!(f.tools.preview("write_file", &args).is_ok());
        let out = f.call("write_file", args).await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(fs::read_to_string(file).unwrap(), "local file");
        let out = f
            .call("read_file", json!({"path":root.join("new.txt")}))
            .await;
        assert!(!out.is_error, "{}", out.content);
        let external = f._temp.path().join("external.txt");
        let out = f
            .call(
                "write_file",
                json!({"path":external,"content":"must not write"}),
            )
            .await;
        assert!(out.is_error);
        let error: Value = serde_json::from_str(&out.content).expect("Structured path error");
        assert_eq!(error["error"], "outside_workspace");
        assert_eq!(error["next_tool"], "run_command");
        assert!(!external.exists());
        f.tools.undo().unwrap();
        assert!(!root.join("new.txt").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn workspace_root_alias_keeps_ignore_and_child_symlink_policy() {
        use std::os::unix::fs::symlink;
        let mut f = Fixture::new();
        let alias = f._temp.path().join("project-alias");
        symlink(f.tools.root(), &alias).unwrap();
        f.file(".gitignore", "ignored.txt\n");
        let out = f
            .call(
                "write_file",
                json!({"path":alias.join("ok.txt"),"content":"ok"}),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(fs::read_to_string(f.root.join("ok.txt")).unwrap(), "ok");
        let listed = f.call("list_files", json!({"path":alias})).await;
        assert!(
            !listed.is_error && listed.content.contains("ok.txt"),
            "{}",
            listed.content
        );
        let out = f
            .call(
                "write_file",
                json!({"path":alias.join("ignored.txt"),"content":"forbidden"}),
            )
            .await;
        assert!(
            out.is_error && !out.content.contains("outside_workspace"),
            "{}",
            out.content
        );
        assert!(!f.root.join("ignored.txt").exists());
        symlink(f.tools.root(), f.root.join("child-link")).unwrap();
        let out = f
            .call(
                "write_file",
                json!({"path":alias.join("child-link/forbidden.txt"),"content":"forbidden"}),
            )
            .await;
        assert!(
            out.is_error && !out.content.contains("outside_workspace"),
            "{}",
            out.content
        );
        assert!(!f.root.join("forbidden.txt").exists());
    }

    #[tokio::test]
    async fn read_returns_hash_utf8_and_bounded_line_pagination() {
        let mut f = Fixture::new();
        f.file("hello.rs", "Привет\nмир\nтретья\n");
        let out = f
            .call(
                "read_file",
                json!({"path":"hello.rs","start_line":2,"max_lines":1}),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(data["sha256"], hash("Привет\nмир\nтретья\n".as_bytes()));
        assert_eq!(data["content"], "2\tмир\n");
        assert_eq!(data["next_line"], 3);
    }

    #[tokio::test]
    async fn invalid_utf8_and_missing_paths_are_regular_errors() {
        let mut f = Fixture::new();
        fs::write(f.root.join("bad.rs"), [0xff, 0xfe]).unwrap();
        assert!(f.call("read_file", json!({"path":"bad.rs"})).await.is_error);
        assert!(
            f.call("read_file", json!({"path":"missing.rs"}))
                .await
                .is_error
        );
        assert!(
            f.call("read_file", json!({"path":"../outside"}))
                .await
                .is_error
        );
        assert!(f.call("read_file", json!({"path":f.state})).await.is_error);
    }

    #[tokio::test]
    async fn ignore_and_secret_policy_applies_to_explicit_paths_and_search() {
        let mut f = Fixture::new();
        fs::create_dir_all(f.root.join(".git/info")).unwrap();
        fs::create_dir_all(f.root.join("nested")).unwrap();
        f.file(".git/info/exclude", "internal/\nlocal.rs\n");
        f.file(".gitignore", "ignored.rs\n");
        f.file("nested/.gitignore", "hidden.rs\n!keep.rs\n");
        for name in [
            "local.rs",
            "ignored.rs",
            ".env.example",
            "server.pem",
            "private.key",
            "nested/hidden.rs",
            "nested/keep.rs",
            "main.rs",
        ] {
            f.file(name, "needle");
        }
        for name in [
            "local.rs",
            "ignored.rs",
            ".env.example",
            "server.pem",
            "private.key",
            "nested/hidden.rs",
            ".git/info/exclude",
        ] {
            assert!(
                f.call("read_file", json!({"path":name})).await.is_error,
                "{name}"
            );
            assert!(f.write(name, "changed").await.is_error, "{name}");
        }
        let out = f.call("search", json!({"pattern":"needle"})).await;
        assert!(!out.is_error, "{}", out.content);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        let found = data["matches"].as_array().unwrap();
        assert_eq!(found.len(), 2, "{}", out.content);
        assert!(
            !f.call("read_file", json!({"path":"main.rs"}))
                .await
                .is_error
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escape_and_alias_to_ignored_files_are_rejected() {
        use std::os::unix::fs::symlink;
        let mut f = Fixture::new();
        let outside = f._temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "outside").unwrap();
        symlink(&outside, f.root.join("escape")).unwrap();
        f.file(".gitignore", "hidden.rs\n");
        f.file("hidden.rs", "private");
        symlink("hidden.rs", f.root.join("alias.rs")).unwrap();
        assert!(
            f.call("read_file", json!({"path":"escape/secret"}))
                .await
                .is_error
        );
        assert!(f.write("escape/new", "bad").await.is_error);
        assert!(!outside.join("new").exists());
        assert!(
            f.call("read_file", json!({"path":"alias.rs"}))
                .await
                .is_error
        );
    }

    #[tokio::test]
    async fn write_without_model_hash_uses_successful_read_snapshot_and_preserves_undo() {
        let mut f = Fixture::new();
        f.file("a.rs", "user original\n");
        f.tools.begin_turn().unwrap();
        let read = f.call("read_file", json!({"path":"a.rs"})).await;
        assert!(!read.is_error, "{}", read.content);
        let args = json!({"path":f.root.join("a.rs"),"content":"agent change\n"});
        assert!(f.tools.preview("write_file", &args).is_ok());
        let out = f.call("write_file", args).await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(
            fs::read_to_string(f.root.join("a.rs")).unwrap(),
            "agent change\n"
        );
        f.tools.undo().unwrap();
        assert_eq!(
            fs::read_to_string(f.root.join("a.rs")).unwrap(),
            "user original\n"
        );
    }

    #[tokio::test]
    async fn read_snapshot_never_overrides_explicit_hash_or_changes_after_read() {
        let mut f = Fixture::new();
        f.file("a.rs", "old");
        assert!(!f.call("read_file", json!({"path":"a.rs"})).await.is_error);
        let bad_hash = f
            .call(
                "write_file",
                json!({"path":"a.rs","content":"bad","expected_sha256":hash(b"wrong")}),
            )
            .await;
        assert!(bad_hash.is_error);
        let args = json!({"path":"a.rs","content":"agent"});
        assert!(f.tools.preview("write_file", &args).is_ok());
        f.file("a.rs", "user changed after preview");
        assert!(f.call("write_file", args).await.is_error);
        assert_eq!(
            fs::read_to_string(f.root.join("a.rs")).unwrap(),
            "user changed after preview"
        );
    }

    #[tokio::test]
    async fn external_read_snapshot_matches_aliases_but_not_same_named_workspace_files() {
        let mut f = Fixture::new();
        let external = f._temp.path().join("external");
        fs::create_dir(&external).unwrap();
        fs::write(external.join("same.txt"), "external").unwrap();
        f.file("same.txt", "workspace");
        f.tools.add_directory(&external).unwrap();
        assert!(
            !f.call("read_file", json!({"path":external.join("same.txt")}))
                .await
                .is_error
        );
        assert!(
            f.call(
                "write_file",
                json!({"path":"same.txt","content":"must fail"})
            )
            .await
            .is_error
        );
        let out = f.call("write_file", json!({"path":external.join("same.txt"),"content":"changed","expected_sha256":null})).await;
        assert!(!out.is_error, "{}", out.content);
        assert_eq!(
            fs::read_to_string(f.root.join("same.txt")).unwrap(),
            "workspace"
        );
    }

    #[tokio::test]
    async fn read_snapshot_is_not_reused_across_turns_or_restored_from_disk() {
        let mut f = Fixture::new();
        f.file("a.rs", "user original");
        assert!(!f.call("read_file", json!({"path":"a.rs"})).await.is_error);
        f.tools.begin_turn().unwrap();
        let args = json!({"path":"a.rs","content":"must fail"});
        assert!(f.call("write_file", args.clone()).await.is_error);
        assert!(!f.call("read_file", json!({"path":"a.rs"})).await.is_error);
        f.tools = Tools::new(&f.root, &f.state).unwrap();
        assert!(f.call("write_file", args).await.is_error);
        assert_eq!(
            fs::read_to_string(f.root.join("a.rs")).unwrap(),
            "user original"
        );
    }

    #[tokio::test]
    async fn stale_write_requires_fresh_read_hash_at_execution() {
        let mut f = Fixture::new();
        f.file("a.rs", "old");
        let args = json!({"path":"a.rs","content":"agent","expected_sha256":hash(b"old")});
        assert!(f.tools.preview("write_file", &args).unwrap().is_some());
        f.file("a.rs", "user");
        assert!(f.call("write_file", args).await.is_error);
        assert_eq!(fs::read_to_string(f.root.join("a.rs")).unwrap(), "user");
        assert!(
            f.call("write_file", json!({"path":"a.rs","content":"no hash"}))
                .await
                .is_error
        );
    }

    #[tokio::test]
    async fn edit_is_exact_unique_unless_replace_all_explicit() {
        let mut f = Fixture::new();
        f.file("a.rs", "кот кот\n");
        assert!(
            f.call(
                "edit_file",
                json!({"path":"a.rs","old_text":"кот","new_text":"пёс"})
            )
            .await
            .is_error
        );
        assert!(
            f.call(
                "edit_file",
                json!({"path":"a.rs","old_text":"","new_text":"x"})
            )
            .await
            .is_error
        );
        assert!(
            !f.call(
                "edit_file",
                json!({"path":"a.rs","old_text":"кот","new_text":"пёс","replace_all":true})
            )
            .await
            .is_error
        );
        assert_eq!(
            fs::read_to_string(f.root.join("a.rs")).unwrap(),
            "пёс пёс\n"
        );
    }

    #[tokio::test]
    async fn undo_keeps_original_wip_across_multiple_writes_and_resume() {
        let mut f = Fixture::new();
        f.file("wip.rs", "user uncommitted");
        f.tools.begin_turn().unwrap();
        assert!(!f.write("wip.rs", "first").await.is_error);
        assert!(!f.write("wip.rs", "second").await.is_error);
        let mut resumed = Tools::new(&f.root, &f.state).unwrap();
        assert!(resumed.diff().unwrap().contains("user uncommitted"));
        resumed.undo().unwrap();
        assert_eq!(
            fs::read_to_string(f.root.join("wip.rs")).unwrap(),
            "user uncommitted"
        );
    }

    #[tokio::test]
    async fn undo_new_file_and_turns_are_lifo() {
        let mut f = Fixture::new();
        f.tools.begin_turn().unwrap();
        assert!(!f.write("new.rs", "one").await.is_error);
        f.tools.begin_turn().unwrap();
        assert!(!f.write("new.rs", "two").await.is_error);
        f.tools.undo().unwrap();
        assert_eq!(fs::read_to_string(f.root.join("new.rs")).unwrap(), "one");
        f.tools.undo().unwrap();
        assert!(!f.root.join("new.rs").exists());
    }

    #[tokio::test]
    async fn undo_preflight_rejects_whole_batch_on_any_conflict() {
        let mut f = Fixture::new();
        f.file("a.rs", "A");
        f.file("b.rs", "B");
        f.tools.begin_turn().unwrap();
        assert!(!f.write("a.rs", "agent A").await.is_error);
        assert!(!f.write("b.rs", "agent B").await.is_error);
        f.file("b.rs", "user B");
        assert!(f.tools.undo().is_err());
        assert_eq!(fs::read_to_string(f.root.join("a.rs")).unwrap(), "agent A");
        assert_eq!(fs::read_to_string(f.root.join("b.rs")).unwrap(), "user B");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn atomic_write_and_undo_preserve_executable_mode_and_private_checkpoint() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut f = Fixture::new();
        f.file("script.sh", "original");
        fs::set_permissions(f.root.join("script.sh"), fs::Permissions::from_mode(0o751)).unwrap();
        assert!(!f.write("script.sh", "changed").await.is_error);
        assert_eq!(
            fs::metadata(f.root.join("script.sh")).unwrap().mode() & 0o777,
            0o751
        );
        f.tools.undo().unwrap();
        assert_eq!(
            fs::metadata(f.root.join("script.sh")).unwrap().mode() & 0o777,
            0o751
        );
        assert_eq!(fs::metadata(&f.state).unwrap().mode() & 0o777, 0o700);
        for file in fs::read_dir(&f.state).unwrap() {
            assert_eq!(file.unwrap().metadata().unwrap().mode() & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn bounded_search_listing_and_cancellation() {
        let mut f = Fixture::new();
        for i in 0..8 {
            f.file(&format!("file{i}.rs"), "x\nx\nx\n");
        }
        let out = f.call("list_files", json!({"max_results":2})).await;
        assert!(!out.is_error, "{}", out.content);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(data["files"].as_array().unwrap().len(), 2);
        assert_eq!(data["truncated"], true);
        let out = f
            .call("search", json!({"pattern":"x","max_results":2}))
            .await;
        let data: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(data["matches"].as_array().unwrap().len(), 2);
        assert!(
            f.call("search", json!({"pattern":"x".repeat(5000)}))
                .await
                .is_error
        );
        let cancel = CancellationToken::new();
        cancel.cancel();
        let out = f
            .tools
            .execute("search", &json!({"pattern":"x"}), &cancel)
            .await
            .unwrap();
        assert!(out.is_error);
    }

    #[tokio::test]
    async fn search_cooperatively_observes_cancellation_during_the_walk() {
        let mut f = Fixture::new();
        for i in 0..100 {
            f.file(&format!("file{i}.rs"), "needle\n");
        }
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let args = json!({"pattern":"needle"});
        let (out, _) = tokio::join!(f.tools.execute("search", &args, &cancel), async move {
            tokio::task::yield_now().await;
            trigger.cancel();
        });
        assert!(out.unwrap().is_error);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_captures_stderr_nonzero_and_only_allowlisted_environment() {
        let mut f = Fixture::new();
        let out = f
            .call(
                "run_command",
                json!({"command":"printf hello; printf problem >&2; exit 7"}),
            )
            .await;
        assert!(out.is_error);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(data["exit_code"], 7);
        assert_eq!(data["stdout"], "hello");
        assert_eq!(data["stderr"], "problem");
        let out = f
            .call("run_command", json!({"command":"/usr/bin/env"}))
            .await;
        assert!(!out.is_error, "{}", out.content);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        for line in data["stdout"].as_str().unwrap().lines() {
            let (key, _) = line.split_once('=').unwrap();
            assert!(
                matches!(
                    key,
                    "PATH"
                        | "HOME"
                        | "USER"
                        | "LOGNAME"
                        | "LANG"
                        | "TMPDIR"
                        | "TEMP"
                        | "TMP"
                        | "SYSTEMROOT"
                        | "COMSPEC"
                        | "PATHEXT"
                        | "PWD"
                        | "SHLVL"
                        | "RCODE_MODEL_SHELL"
                        | "_"
                ) || key.starts_with("LC_"),
                "unexpected {key}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_timeout_cancellation_and_output_limit_do_not_hang() {
        let mut f = Fixture::new();
        let out = f
            .call(
                "run_command",
                json!({"command":"sleep 20","timeout_secs":1}),
            )
            .await;
        assert!(out.is_error);
        assert!(out.content.contains("timeout"));
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let started = std::time::Instant::now();
        let args = json!({"command":"sleep 20"});
        let (_, out) = tokio::join!(
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                trigger.cancel();
            },
            f.tools.execute("run_command", &args, &cancel)
        );
        assert!(out.unwrap().is_error);
        assert!(started.elapsed().as_secs() < 5);
        let out = f.call("run_command", json!({"command":"yes x"})).await;
        assert!(out.is_error);
        assert!(out.content.contains("output_limit"));
        assert!(out.content.len() < 140_000);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_changes_to_tracked_files_remain_undo_conflicts() {
        let mut f = Fixture::new();
        f.file("a.rs", "user");
        assert!(!f.write("a.rs", "agent").await.is_error);
        assert!(
            !f.call("run_command", json!({"command":"printf shell > a.rs"}))
                .await
                .is_error
        );
        assert!(f.tools.undo().is_err());
        assert_eq!(fs::read_to_string(f.root.join("a.rs")).unwrap(), "shell");
        assert!(f.tools.diff().unwrap().contains("shell"));
    }

    #[tokio::test]
    async fn overlapping_edit_matches_are_ambiguous() {
        let mut f = Fixture::new();
        f.file("a.rs", "aaa");
        let out = f
            .call(
                "edit_file",
                json!({"path":"a.rs","old_text":"aa","new_text":"b"}),
            )
            .await;
        assert!(out.is_error);
        assert_eq!(fs::read_to_string(f.root.join("a.rs")).unwrap(), "aaa");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn listing_skips_non_utf8_names_without_panicking() {
        use std::os::unix::ffi::OsStringExt;
        let mut f = Fixture::new();
        fs::write(
            f.root
                .join(OsString::from_vec(vec![0xff, b'.', b'r', b's'])),
            "x",
        )
        .unwrap();
        f.file("valid.rs", "x");
        let out = f.call("list_files", json!({})).await;
        assert!(!out.is_error, "{}", out.content);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(data["files"], json!(["valid.rs"]));
    }

    #[tokio::test]
    async fn checkpoint_failure_is_fatal_and_prevents_workspace_write() {
        let mut f = Fixture::new();
        f.file("a.rs", "user");
        fs::create_dir(f.state.join(CHECKPOINT_FILE)).unwrap();
        let out = f
            .tools
            .execute(
                "write_file",
                &json!({"path":"a.rs","content":"agent","expected_sha256":hash(b"user")}),
                &CancellationToken::new(),
            )
            .await;
        assert!(out.is_err(), "write должен упасть на checkpoint: {out:?}");
        assert_eq!(fs::read_to_string(f.root.join("a.rs")).unwrap(), "user");
    }

    #[tokio::test]
    async fn ignored_parent_cannot_be_reincluded_by_nested_ignore() {
        let mut f = Fixture::new();
        fs::create_dir(f.root.join("private")).unwrap();
        f.file(".gitignore", "private/\n");
        f.file("private/.gitignore", "!visible.rs\n");
        f.file("private/visible.rs", "user");
        assert!(
            f.call("read_file", json!({"path":"private/visible.rs"}))
                .await
                .is_error
        );
        assert!(f.write("private/new.rs", "agent").await.is_error);
        assert!(!f.root.join("private/new.rs").exists());
    }

    #[tokio::test]
    async fn undo_never_deletes_a_user_modified_new_file() {
        let mut f = Fixture::new();
        assert!(!f.write("new.rs", "agent").await.is_error);
        f.file("new.rs", "user");
        assert!(f.tools.undo().is_err());
        assert_eq!(fs::read_to_string(f.root.join("new.rs")).unwrap(), "user");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn user_chmod_on_tracked_file_is_an_undo_conflict() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = Fixture::new();
        f.file("a.rs", "before");
        fs::set_permissions(f.root.join("a.rs"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!f.write("a.rs", "agent").await.is_error);
        fs::set_permissions(f.root.join("a.rs"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(f.tools.undo().is_err());
        assert_eq!(fs::read_to_string(f.root.join("a.rs")).unwrap(), "agent");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_drains_both_streams_and_kills_background_descendants() {
        let mut f = Fixture::new();
        let out = f.call("run_command", json!({"command":"i=0; while [ $i -lt 1000 ]; do printf 'out\\n'; printf 'err\\n' >&2; i=$((i+1)); done"})).await;
        assert!(!out.is_error, "{}", out.content);
        let data: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(data["stdout"].as_str().unwrap().lines().count(), 1000);
        assert_eq!(data["stderr"].as_str().unwrap().lines().count(), 1000);
        let out = f.call("run_command", json!({"command":"(sleep 0.3; printf alive > escaped.txt) & wait", "timeout_secs":1})).await;
        assert!(!out.is_error, "{}", out.content);
        fs::remove_file(f.root.join("escaped.txt")).unwrap();
        let out = f
            .call(
                "run_command",
                json!({"command":"(sleep 0.3; printf alive > escaped.txt) &"}),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!f.root.join("escaped.txt").exists());
    }

    #[tokio::test]
    async fn legacy_write_observations_update_only_verified_author_context() {
        let mut f = Fixture::new();
        let cancel = CancellationToken::new();
        assert!(
            !f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"a.py","content":"v1\n"}),
                    &cancel,
                    Some("worker-a"),
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            !f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"a.py","content":"v2\n"}),
                    &cancel,
                    Some("worker-a"),
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"a.py","content":"hijack\n"}),
                    &cancel,
                    Some("worker-b"),
                )
                .await
                .unwrap()
                .is_error
        );

        // read -> edit -> write updates observation; unobserved edit and undo do not.
        f.file("edit.py", "one = 1\ntwo = 2\n");
        assert!(
            !f.tools
                .execute_for("read_file", &json!({"path":"edit.py"}), &cancel, None)
                .await
                .unwrap()
                .is_error
        );
        assert!(
            !f.tools
                .execute_for(
                    "edit_file",
                    &json!({"path":"edit.py","old_text":"one = 1","new_text":"one = 10"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            !f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"edit.py","content":"one = 100\ntwo = 200\n"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        f.tools.undo().unwrap();
        assert!(
            f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"edit.py","content":"after undo\n"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error,
            "undo must not refresh legacy read_snapshots"
        );

        f.file("blind.py", "x = 1\n");
        assert!(
            !f.tools
                .execute_for(
                    "edit_file",
                    &json!({"path":"blind.py","old_text":"x = 1","new_text":"x = 2"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"blind.py","content":"blind\n"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );

        // No-op write records observation for nlink == 1, while hardlink nlink > 1 does not.
        f.file("noop.py", "same = 1\n");
        assert!(
            !f.tools
                .execute_for(
                    "edit_file",
                    &json!({"path":"noop.py","old_text":"same = 1","new_text":"same = 1"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"noop.py","content":"changed\n"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            !f.tools
                .execute_for(
                    "write_file",
                    &json!({
                        "path": "noop.py",
                        "content": "same = 1\n",
                        "expected_sha256": hash(b"same = 1\n"),
                    }),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        assert!(
            !f.tools
                .execute_for(
                    "write_file",
                    &json!({"path":"noop.py","content":"changed = 2\n"}),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );

        #[cfg(unix)]
        {
            f.file("linked.py", "linked = 1\n");
            fs::hard_link(f.root.join("linked.py"), f.root.join("linked_alias.py")).unwrap();
            let noop_hardlink = f
                .tools
                .execute_for(
                    "write_file",
                    &json!({
                        "path": "linked.py",
                        "content": "linked = 1\n",
                        "expected_sha256": hash(b"linked = 1\n"),
                    }),
                    &cancel,
                    Some("hl-actor"),
                )
                .await
                .unwrap();
            assert!(!noop_hardlink.is_error);
            assert!(
                !f.tools
                    .read_snapshots
                    .contains_key(&(Some("hl-actor".into()), f.root.join("linked.py"))),
                "hard-linked file must not mint a no-op write observation"
            );
            let modify_hardlink = f
                .tools
                .execute_for(
                    "write_file",
                    &json!({
                        "path": "linked.py",
                        "content": "linked = 2\n",
                        "expected_sha256": hash(b"linked = 1\n"),
                    }),
                    &cancel,
                    Some("hl-actor"),
                )
                .await
                .unwrap();
            assert!(modify_hardlink.is_error);
        }

        // Untouched file (no prior checkpoint): read -> in-place external modification ->
        // explicit expected_sha256 matching new disk bytes must still be rejected.
        f.file("in_place_legacy.py", "orig = 1\n");
        assert!(
            !f.tools
                .execute_for(
                    "read_file",
                    &json!({"path": "in_place_legacy.py"}),
                    &cancel,
                    None
                )
                .await
                .unwrap()
                .is_error
        );
        f.file("in_place_legacy.py", "tampered = 2\n");
        let explicit_bypass = f
            .tools
            .execute_for(
                "write_file",
                &json!({
                    "path": "in_place_legacy.py",
                    "content": "overwrite\n",
                    "expected_sha256": hash(b"tampered = 2\n"),
                }),
                &cancel,
                None,
            )
            .await
            .unwrap();
        assert!(
            explicit_bypass.is_error,
            "legacy tools must reject explicit expected_sha256 when read observation sha256 is stale"
        );
        assert_eq!(
            fs::read(f.root.join("in_place_legacy.py")).unwrap(),
            b"tampered = 2\n"
        );

        // No-op edit_file on a modified file without checkpoint marks observation irreversibly stale
        // even if external bytes return to the originally read A on the same inode.
        f.file("aba_legacy.py", "state = 'A'\n");
        assert!(
            !f.tools
                .execute_for(
                    "read_file",
                    &json!({"path": "aba_legacy.py"}),
                    &cancel,
                    None
                )
                .await
                .unwrap()
                .is_error
        );
        f.file("aba_legacy.py", "state = 'B'\n");
        assert!(
            !f.tools
                .execute_for(
                    "edit_file",
                    &json!({
                        "path": "aba_legacy.py",
                        "old_text": "state = 'B'",
                        "new_text": "state = 'B'",
                    }),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error
        );
        f.file("aba_legacy.py", "state = 'A'\n");
        assert!(
            f.tools
                .execute_for(
                    "write_file",
                    &json!({
                        "path": "aba_legacy.py",
                        "content": "overwrite\n",
                        "expected_sha256": hash(b"state = 'A'\n"),
                    }),
                    &cancel,
                    None,
                )
                .await
                .unwrap()
                .is_error,
            "stale flag set by no-op edit_file must remain rejected until re-read"
        );
    }

    #[test]
    fn legacy_published_proof_rejects_post_rename_byte_and_identity_tampering() {
        let f = Fixture::new();
        let dir = Dir::open_ambient_dir(&f.root, cap_std::ambient_authority()).unwrap();

        let ok = atomic_write_checked_inner(
            &dir,
            std::ffi::OsStr::new("verified.txt"),
            b"expected\n",
            None,
            None,
            true,
            || Ok(dir.try_clone()?),
            || {},
        )
        .unwrap();
        assert!(ok.is_some());

        let byte_tampered = atomic_write_checked_inner(
            &dir,
            std::ffi::OsStr::new("tampered.txt"),
            b"expected\n",
            None,
            None,
            true,
            || Ok(dir.try_clone()?),
            || {
                fs::write(f.root.join("tampered.txt"), b"foreign\n").unwrap();
            },
        )
        .unwrap();
        assert!(
            byte_tampered.is_none(),
            "post-rename byte change must withhold proof"
        );

        #[cfg(unix)]
        {
            let replacement = f.root.join("replacement.txt");
            fs::write(&replacement, b"expected\n").unwrap();
            let inode_tampered = atomic_write_checked_inner(
                &dir,
                std::ffi::OsStr::new("inode.txt"),
                b"expected\n",
                None,
                None,
                true,
                || Ok(dir.try_clone()?),
                || {
                    fs::rename(&replacement, f.root.join("inode.txt")).unwrap();
                },
            )
            .unwrap();
            assert!(
                inode_tampered.is_none(),
                "post-rename inode replacement with identical bytes must withhold proof"
            );

            let hardlinked = atomic_write_checked_inner(
                &dir,
                std::ffi::OsStr::new("hardlinked.txt"),
                b"expected\n",
                None,
                None,
                true,
                || Ok(dir.try_clone()?),
                || {
                    fs::hard_link(
                        f.root.join("hardlinked.txt"),
                        f.root.join("hardlinked_alias.txt"),
                    )
                    .unwrap();
                },
            )
            .unwrap();
            assert!(
                hardlinked.is_none(),
                "post-rename hardlink must withhold proof"
            );
        }
    }

    #[tokio::test]
    async fn edit_file_two_stage_fallback_preserves_crlf_and_observation_chain() {
        let mut f = Fixture::new();
        fs::write(
            f.root.join("service.rs"),
            b"fn a() {\r\n    let x = 1;   \r\n}\r\n",
        )
        .unwrap();
        assert!(
            !f.call("read_file", json!({"path": "service.rs"}))
                .await
                .is_error
        );

        let first = f
            .call(
                "edit_file",
                json!({
                    "path": "service.rs",
                    "old_text": "fn a() {\n    let x = 1;\n}",
                    "new_text": "fn a() {\n    let x = 2;\n    let y = 3;\n}",
                }),
            )
            .await;
        assert!(!first.is_error, "{}", first.content);
        assert_eq!(
            fs::read(f.root.join("service.rs")).unwrap(),
            b"fn a() {\r\n    let x = 2;\r\n    let y = 3;\r\n}\r\n"
        );

        let second = f
            .call(
                "edit_file",
                json!({
                    "path": "service.rs",
                    "old_text": "    let y = 3;\n",
                    "new_text": "    let y = 42;\n",
                }),
            )
            .await;
        assert!(!second.is_error, "{}", second.content);
        assert_eq!(
            fs::read(f.root.join("service.rs")).unwrap(),
            b"fn a() {\r\n    let x = 2;\r\n    let y = 42;\r\n}\r\n"
        );
    }

    #[tokio::test]
    async fn approved_write_rejects_concurrent_modification_between_preview_and_execute() {
        let mut f = Fixture::new();
        let cancel = CancellationToken::new();

        f.file("service.toml", "port = 8080\n");
        let args_edit = json!({
            "path": "service.toml",
            "old_text": "port = 8080",
            "new_text": "port = 9090",
        });
        let (preview, approved_edit) = f
            .tools
            .preview_write_for("edit_file", &args_edit, None)
            .unwrap();
        assert!(preview.contains("+++ b/service.toml"), "{preview}");
        fs::write(
            f.root.join("service.toml"),
            "# operator comment\nport = 8080\n",
        )
        .unwrap();

        let rejected_diff = f
            .tools
            .execute_for_approved("edit_file", &args_edit, &cancel, None, Some(&approved_edit))
            .await
            .unwrap();
        assert!(rejected_diff.is_error, "{}", rejected_diff.content);
        assert!(
            rejected_diff
                .content
                .contains("Файл изменился после подготовки diff"),
            "{}",
            rejected_diff.content
        );
        assert_eq!(
            fs::read_to_string(f.root.join("service.toml")).unwrap(),
            "# operator comment\nport = 8080\n"
        );
        assert!(f.tools.undo().unwrap().contains("Нет файловых правок"));

        let args_new = json!({"path": "created.toml", "content": "agent = true\n"});
        let (_, approved_new) = f
            .tools
            .preview_write_for("write_file", &args_new, None)
            .unwrap();
        assert!(approved_new.before_sha256.is_none());
        fs::write(f.root.join("created.toml"), "operator = true\n").unwrap();

        let rejected_new = f
            .tools
            .execute_for_approved("write_file", &args_new, &cancel, None, Some(&approved_new))
            .await
            .unwrap();
        assert!(rejected_new.is_error, "{}", rejected_new.content);
        assert_eq!(
            fs::read_to_string(f.root.join("created.toml")).unwrap(),
            "operator = true\n"
        );

        #[cfg(unix)]
        {
            f.file("config.toml", "port = 8080\n");
            let args_inode = json!({
                "path": "config.toml",
                "old_text": "port = 8080",
                "new_text": "port = 9090",
            });
            let (_, approved_inode) = f
                .tools
                .preview_write_for("edit_file", &args_inode, None)
                .unwrap();
            let replacement = f.root.join("config.toml.tmp");
            fs::write(&replacement, "port = 8080\n").unwrap();
            fs::rename(&replacement, f.root.join("config.toml")).unwrap();

            let rejected_inode = f
                .tools
                .execute_for_approved(
                    "edit_file",
                    &args_inode,
                    &cancel,
                    None,
                    Some(&approved_inode),
                )
                .await
                .unwrap();
            assert!(rejected_inode.is_error, "{}", rejected_inode.content);
            assert!(
                rejected_inode
                    .content
                    .contains("Файл изменился после подготовки diff"),
                "{}",
                rejected_inode.content
            );
            assert_eq!(
                fs::read_to_string(f.root.join("config.toml")).unwrap(),
                "port = 8080\n"
            );
        }
    }

    #[tokio::test]
    async fn write_file_creates_missing_parents_after_approval_and_enforces_policies_in_legacy() {
        let mut f = Fixture::new();
        let cancel = CancellationToken::new();
        f.file(".gitignore", "target/\n");

        // 1) Read-only preview does not create directories, and ApprovedWrite catches missing_dirs race.
        let args = json!({"path": "tests/api/test_crud.py", "content": "assert True\n"});
        let (_, approved) = f
            .tools
            .preview_write_for("write_file", &args, None)
            .unwrap();
        assert!(!f.root.join("tests").exists());

        fs::create_dir(f.root.join("tests")).unwrap();
        let raced = f
            .tools
            .execute_for_approved("write_file", &args, &cancel, None, Some(&approved))
            .await
            .unwrap();
        assert!(raced.is_error, "{}", raced.content);
        assert!(!f.root.join("tests/api").exists());
        fs::remove_dir(f.root.join("tests")).unwrap();

        // 2) Gitignore trailing-slash directory rule and secret components are blocked before mkdir.
        for bad in ["target/out.txt", "newdir/.env", "newdir/.git/HEAD", "."] {
            let out = f
                .call("write_file", json!({"path": bad, "content": "nope\n"}))
                .await;
            assert!(out.is_error, "{bad}: {}", out.content);
        }
        assert!(!f.root.join("target").exists());
        assert!(!f.root.join("newdir").exists());

        // 3) Approved write creates missing parents and file; legacy undo removes the file while
        //    leaving directories in place (documented non-WAL contract).
        let ok = f
            .tools
            .execute_for_approved("write_file", &args, &cancel, None, Some(&approved))
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        assert_eq!(
            fs::read_to_string(f.root.join("tests/api/test_crud.py")).unwrap(),
            "assert True\n"
        );
        f.tools.undo().unwrap();
        assert!(!f.root.join("tests/api/test_crud.py").exists());
        assert!(f.root.join("tests/api").is_dir());
    }

    #[tokio::test]
    async fn edit_file_miss_recovery_hint_tracks_fresh_actor_snapshot_in_legacy() {
        let mut f = Fixture::new();
        let initial = (1..=20)
            .map(|i| format!("line_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(f.root.join("big.py"), &initial).unwrap();
        let broad_miss = (1..=14)
            .map(|i| format!("missing_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n");

        let unread = f
            .call(
                "edit_file",
                json!({"path": "big.py", "old_text": broad_miss, "new_text": "x = 1"}),
            )
            .await;
        assert!(unread.is_error);
        assert!(!unread.content.contains("уже актуален"));

        assert!(
            !f.call("read_file", json!({"path": "big.py"}))
                .await
                .is_error
        );
        let fresh = f
            .call(
                "edit_file",
                json!({"path": "big.py", "old_text": broad_miss, "new_text": "x = 1"}),
            )
            .await;
        assert!(fresh.is_error);
        assert!(
            fresh
                .content
                .contains("снимок файла в текущем ходе уже актуален")
        );
    }
}
