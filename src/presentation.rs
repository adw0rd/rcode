use crate::ui;
use serde_json::Value;
use std::{
    io::{self, Write},
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};
use unicode_width::UnicodeWidthChar;

pub fn clip(text: &str, width: usize) -> String {
    let text = ui::safe(text);
    let mut size = 0;
    let mut result = String::new();
    for c in text.chars() {
        let cells = c.width().unwrap_or(0);
        if size + cells > width {
            break;
        }
        result.push(c);
        size += cells;
    }
    result
}
fn tool_heading(name: &str) -> String {
    let name = ui::safe(name).replace('\n', "\\n").replace('\t', "\\t");
    format!("  ● {}", clip(&name, 80))
}
/// Argument shown next to the tool name: the path or pattern, and for
/// `load_skill` the skill id with an optional supporting file.
fn tool_detail(name: &str, args: &Value) -> String {
    let text = |key: &str| args.get(key).and_then(Value::as_str);
    if name == "run_command" {
        return inline(text("command").unwrap_or_default(), 100);
    }
    if name == "load_skill" {
        let skill = text("name").unwrap_or_default();
        return match text("file") {
            Some(file) if !file.is_empty() => format!("{skill} · {file}"),
            _ => skill.to_owned(),
        };
    }
    if name == crate::web_fetch::TOOL_NAME {
        return text("url").unwrap_or_default().to_owned();
    }
    if name == crate::web_search::TOOL_NAME {
        return text("query").unwrap_or_default().to_owned();
    }
    if name == crate::ask_user::TOOL_NAME {
        return args
            .get("questions")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|first| first.get("question"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
    }
    if name == crate::memory_tool::READ_TOOL_NAME {
        return text("id").unwrap_or_default().to_owned();
    }
    if name == crate::memory_tool::WRITE_TOOL_NAME {
        let op = text("op").unwrap_or_default();
        let scope = text("scope").unwrap_or_default();
        let slug = text("name").unwrap_or_default();
        if !op.is_empty() && !scope.is_empty() && !slug.is_empty() {
            return format!("{op} {scope}/{slug}");
        }
        return text("name").unwrap_or_default().to_owned();
    }
    text("path")
        .or_else(|| text("pattern"))
        .unwrap_or_default()
        .to_owned()
}
fn output_excerpt(text: &str, max: usize) -> Vec<String> {
    let mut lines: Vec<String> = text.lines().take(max).map(|s| clip(s, 200)).collect();
    let rest = text.lines().count().saturating_sub(max);
    if rest > 0 {
        lines.push(hidden_lines(rest, false));
    }
    lines
}
fn command_receipt(content: &str, is_error: bool) -> Option<(String, String)> {
    let value: Value = serde_json::from_str(content).ok()?;
    value.as_object()?;
    let exit_code = value["exit_code"].as_i64();
    let signal = value["signal"].as_i64();
    let reason = value["reason"].as_str().or_else(|| value["error"].as_str());
    let flag = |key: &str| value.get(key).and_then(Value::as_bool) == Some(true);
    let truncated = value.get("rcode_truncated").is_some_and(Value::is_object)
        || flag("truncated")
        || flag("artifact_truncated")
        || flag("output_truncated")
        || flag("payload_unavailable")
        || flag("redaction_incomplete");
    let failure =
        is_error || reason.is_some() || exit_code.is_some_and(|code| code != 0) || signal.is_some();
    let status = match reason {
        Some("cancelled") => "прервано".to_owned(),
        Some("timeout") => "время истекло".to_owned(),
        Some("output_limit") => "лимит вывода".to_owned(),
        Some("interrupted") => "результат неизвестен после прерывания".to_owned(),
        Some(reason) => clip(reason, 100),
        None => match (exit_code, signal) {
            (Some(code), _) => format!("exit {code}"),
            (_, Some(signal)) => format!("сигнал {signal}"),
            _ if failure => "ошибка · статус неизвестен".to_owned(),
            _ => "статус неизвестен".to_owned(),
        },
    };
    let state = if failure {
        "ошибка"
    } else if exit_code == Some(0) && reason.is_none() && signal.is_none() {
        "успешно"
    } else {
        "не подтверждено"
    };
    let mut heading = format!("  ↳ {status} · {state}");
    if truncated {
        heading.push_str(" · вывод ограничен");
    }
    let stdout = value["stdout"].as_str().unwrap_or_default();
    let stderr = value["stderr"].as_str().unwrap_or_default();
    let view = if failure || truncated || exit_code != Some(0) {
        CommandView::ShowStatus
    } else {
        CommandView::Success
    };
    let (compact, mut expanded) = command_output(&heading, stdout, stderr, view);
    if truncated {
        expanded.push_str("\n  ⚠ Показана сохранённая часть вывода");
    }
    Some((compact, expanded))
}

pub(crate) const DIAGNOSTIC_PREFIX: &str = "    │ ";

#[derive(PartialEq, Eq)]
enum CommandView {
    Running,
    Success,
    ShowStatus,
}

fn hidden_lines(count: usize, running: bool) -> String {
    let noun = match (count % 100, count % 10) {
        (11..=14, _) => "строк",
        (_, 1) => "строка",
        (_, 2..=4) => "строки",
        _ => "строк",
    };
    let position = if running { " выше" } else { "" };
    format!("… ещё {count} {noun}{position}")
}

fn command_output(
    heading: &str,
    stdout: &str,
    stderr: &str,
    view: CommandView,
) -> (String, String) {
    let running = view == CommandView::Running;
    let mut compact = Vec::new();
    let mut expanded = heading.to_owned();
    for (diagnostic, output) in [(false, stdout), (true, stderr)] {
        let prefix = |first| match (diagnostic, first) {
            (true, _) => DIAGNOSTIC_PREFIX,
            (false, true) => "    └ ",
            (false, false) => "      ",
        };
        for (index, line) in output.lines().enumerate() {
            expanded.push('\n');
            expanded.push_str(prefix(index == 0));
            expanded.push_str(line);
        }
        let visible = output.trim_matches(['\r', '\n']);
        let hidden = visible.lines().count().saturating_sub(2);
        let mut push = |line: &str, first| compact.push(format!("{}{line}", prefix(first)));
        if running && hidden > 0 {
            push(&hidden_lines(hidden, true), true);
        }
        let skip = if running { hidden } else { 0 };
        for (index, line) in visible.lines().skip(skip).take(2).enumerate() {
            push(&clip(line, 200), index == 0 && skip == 0);
        }
        if !running && hidden > 0 {
            push(&hidden_lines(hidden, false), false);
        }
    }
    if view != CommandView::Success || compact.is_empty() {
        compact.insert(0, heading.to_owned());
    }
    (compact.join("\n"), expanded)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn live_command_output(
    screen: &crate::screen::Screen,
    key: &str,
    stdout: &str,
    stderr: &str,
) {
    let (compact, expanded) =
        command_output("  ↳ выполняется", stdout, stderr, CommandView::Running);
    screen.update_command(key, &compact, &expanded, false);
}
pub fn tone(text: &str, code: &str, rich: bool) -> String {
    if rich && crate::screen::current().is_none() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}
pub fn number(value: u64) -> String {
    if value >= 1_000_000 {
        format!("{:.1}m", value as f64 / 1_000_000.)
    } else if value >= 1000 {
        format!("{:.1}k", value as f64 / 1000.)
    } else {
        value.to_string()
    }
}
pub fn inline(text: &str, width: usize) -> String {
    clip(&text.replace('\n', "\\n").replace('\t', "\\t"), width)
}
pub fn agent_heading(data: &Value) -> String {
    let status = match data["status"].as_str().unwrap_or_default() {
        "running" => "работает",
        "completed" => "готово",
        "failed" => "ошибка",
        "cancelled" => "отменён",
        "interrupted" => "прерван",
        _ => "неизвестно",
    };
    let role = match data["role"].as_str().unwrap_or_default() {
        "worker" => "worker",
        "explorer" => "explorer",
        "reviewer" => "reviewer",
        _ => "агент",
    };
    let id: String = data["id"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(8)
        .collect();
    let route_suffix = match (
        data["provider"].as_str(),
        data["local_profile"].as_str(),
        data["model"].as_str(),
    ) {
        (Some("local"), Some(prof), Some(mdl)) => {
            format!(" · local:{}/{}", inline(prof, 24), inline(mdl, 40))
        }
        (Some(prov), _, Some(mdl)) => format!(" · {}/{}", inline(prov, 24), inline(mdl, 40)),
        _ => String::new(),
    };
    format!(
        "{} [{}] · {}{route_suffix} · {} · ↑{} ↓{}",
        inline(data["name"].as_str().unwrap_or("Субагент"), 60),
        inline(&id, 8),
        role,
        status,
        number(data["usage"]["input_tokens"].as_u64().unwrap_or_default()),
        number(data["usage"]["output_tokens"].as_u64().unwrap_or_default()),
    )
}
struct Phase {
    label: Option<String>,
    since: Instant,
    rendered: bool,
    stop: bool,
}
struct Progress {
    shared: Arc<(Mutex<Phase>, Condvar)>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Progress {
    fn new(rich: bool) -> Self {
        let shared = Arc::new((
            Mutex::new(Phase {
                label: None,
                since: Instant::now(),
                rendered: false,
                stop: false,
            }),
            Condvar::new(),
        ));
        let worker = if rich && crate::screen::current().is_none() {
            let state = shared.clone();
            Some(thread::spawn(move || {
                let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                let mut tick = 0;
                let (mut phase, cond) =
                    (state.0.lock().unwrap_or_else(|e| e.into_inner()), &state.1);
                loop {
                    if phase.stop {
                        break;
                    }
                    if let Some(label) = &phase.label
                        && crate::screen::current().is_none()
                    {
                        let width = crossterm::terminal::size()
                            .map_or(80, |s| s.0 as usize)
                            .saturating_sub(1);
                        let text = clip(
                            &format!(
                                "{} {} · {:.1}s · Ctrl+C прервать",
                                frames[tick % frames.len()],
                                label,
                                phase.since.elapsed().as_secs_f64()
                            ),
                            width,
                        );
                        let _ = write!(io::stderr(), "\r\x1b[2K{}", tone(&text, "38;5;110", true));
                        let _ = io::stderr().flush();
                        phase.rendered = true;
                        tick += 1;
                    }
                    phase = cond
                        .wait_timeout(phase, Duration::from_millis(90))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }))
        } else {
            None
        };
        Self { shared, worker }
    }
    fn set(&self, label: &str) {
        if self.worker.is_some() {
            let mut s = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
            s.label = Some(ui::safe(label).replace('\n', "\\n").replace('\t', "\\t"));
            s.since = Instant::now();
            self.shared.1.notify_one();
        }
    }
    fn pause(&self) {
        let mut s = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        s.label = None;
        if s.rendered {
            if crate::screen::current().is_none() {
                let _ = write!(io::stderr(), "\r\x1b[2K");
                let _ = io::stderr().flush();
            }
            s.rendered = false;
        }
    }
}
impl Drop for Progress {
    fn drop(&mut self) {
        self.pause();
        {
            let mut s = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
            s.stop = true;
            self.shared.1.notify_one();
        }
        if let Some(t) = self.worker.take() {
            let _ = t.join();
        }
    }
}
#[derive(Default)]
struct DisplayState {
    text_open: bool,
    started: Option<Instant>,
    tools: usize,
}
pub struct Human {
    rich: bool,
    progress: Progress,
    state: Mutex<DisplayState>,
}
impl Human {
    pub fn new(rich: bool) -> Self {
        Self {
            rich,
            progress: Progress::new(rich),
            state: Mutex::new(DisplayState::default()),
        }
    }
    pub fn is_rich(&self) -> bool {
        self.rich
    }
    pub fn pause(&self) {
        if let Some(screen) = crate::screen::current() {
            screen.pause();
        }
        self.progress.pause();
    }
    pub fn busy(&self, label: &str) {
        self.busy_to(label, crate::screen::current().as_deref());
    }
    fn busy_to(&self, label: &str, screen: Option<&crate::screen::Screen>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.text_open {
            if let Some(screen) = screen {
                if !self.rich {
                    screen.append("\n");
                }
            } else {
                println!();
            }
            state.text_open = false;
        }
        if let Some(screen) = screen {
            screen.busy(&ui::safe(label));
        } else {
            self.progress.set(label);
        }
    }
    pub fn emit(&self, kind: &str, data: &Value) {
        self.emit_to(kind, data, crate::screen::current().as_deref());
    }
    fn emit_to(&self, kind: &str, data: &Value, screen: Option<&crate::screen::Screen>) {
        self.progress.pause();
        if let Some(screen) = screen {
            screen.pause();
        }
        let rich = self.rich && screen.is_none();
        macro_rules! line {
            ($($arg:tt)*) => {
                if let Some(screen) = screen {
                    screen.line(&format!($($arg)*));
                } else {
                    eprintln!($($arg)*);
                }
            };
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if kind != "text"
            && !matches!(kind, "usage" | "agent_update")
            && data["agent_id"].is_null()
            && let Some(screen) = screen
        {
            screen.finish_markdown();
        }
        if kind != "text" && s.text_open {
            if let Some(screen) = screen {
                if !self.rich {
                    screen.append("\n");
                }
            } else {
                println!();
            }
            s.text_open = false;
        }
        match kind {
            "image" => {
                line!(
                    "  Изображение: {} · {:.1} КиБ",
                    ui::safe(data["name"].as_str().unwrap_or_default()),
                    data["bytes"].as_u64().unwrap_or_default() as f64 / 1024.0
                );
            }
            "shell_start" => {
                line!(
                    "\n{} {}",
                    tone("!", "31", rich),
                    ui::safe(data["command"].as_str().unwrap_or_default())
                );
            }
            "shell_result" => {
                let content = data["content"].as_str().unwrap_or_default();
                if let Ok(result) = serde_json::from_str::<Value>(content) {
                    for key in ["stdout", "stderr"] {
                        let text = result[key]
                            .as_str()
                            .unwrap_or_default()
                            .trim_end_matches('\n');
                        if !text.is_empty() {
                            line!("{}", ui::safe(text));
                        }
                    }
                    let summary = match result["reason"]
                        .as_str()
                        .or_else(|| result["error"].as_str())
                    {
                        Some("cancelled") => "↳ прервано".to_owned(),
                        Some("timeout") => "↳ превышено время выполнения".to_owned(),
                        Some("output_limit") => "↳ достигнут лимит вывода".to_owned(),
                        Some("interrupted") => {
                            "↳ выполнение прервано; результат неизвестен".to_owned()
                        }
                        Some(error) => format!("↳ {}", ui::safe(error)),
                        None => result["exit_code"]
                            .as_i64()
                            .map(|code| format!("↳ exit {code}"))
                            .unwrap_or_else(|| "↳ процесс завершён сигналом".into()),
                    };
                    let elapsed = data["elapsed_secs"]
                        .as_f64()
                        .map(|seconds| format!(" · {seconds:.1}s"))
                        .unwrap_or_default();
                    let error = data["is_error"] == true || result["exit_code"].as_i64() != Some(0);
                    line!(
                        "{}{}",
                        tone(&summary, if error { "31" } else { "2" }, rich),
                        elapsed
                    );
                } else {
                    line!("{}", tone(&ui::safe(content), "31", rich));
                }
            }
            "start" => {
                s.started = Some(Instant::now());
                s.tools = 0;
                if self.rich {
                    line!("\n{}", tone("✦ rcode", "1;38;5;110", rich));
                }
            }
            "text" => {
                let text = ui::safe(data["text"].as_str().unwrap_or_default());
                if let Some(screen) = screen {
                    if self.rich {
                        screen.append_markdown(&text);
                    } else {
                        screen.append(&text);
                    }
                } else {
                    print!("{text}");
                    let _ = io::stdout().flush();
                }
                if !text.is_empty() {
                    s.text_open = !text.ends_with('\n');
                }
            }
            "tool_start" => {
                s.tools += 1;
                let name = data["name"].as_str().unwrap_or("tool");
                let args: Value = serde_json::from_str(data["arguments"].as_str().unwrap_or("{}"))
                    .unwrap_or_default();
                if name == "run_command"
                    && let Some(screen) = screen
                    && let Some(key) = data["id"].as_str()
                {
                    let command = match crate::tools::command_args(&args) {
                        Ok((command, _)) => inline(command, usize::MAX),
                        Err(_) => tool_detail(name, &args),
                    };
                    let brief = clip(&command, 110);
                    let more = if brief.len() < command.len() {
                        "…"
                    } else {
                        ""
                    };
                    screen.start_command(
                        key,
                        &format!("  ● $ {brief}{more}"),
                        &format!("  ● $ {command}"),
                    );
                } else {
                    let detail = tool_detail(name, &args);
                    line!(
                        "{} {}",
                        tone(&tool_heading(name), "38;5;110", rich),
                        clip(&detail, 100)
                    );
                }
            }
            "tool_result" => {
                let error = data["is_error"] == true;
                let content = data["content"].as_str().unwrap_or_default();
                let name = data["name"].as_str().unwrap_or_default();
                if name == "run_command" {
                    let (compact, expanded) =
                        command_receipt(content, error).unwrap_or_else(|| {
                            let status = if error {
                                format!("  ↳ ошибка · {}", inline(content, 200))
                            } else {
                                "  ↳ статус неизвестен".to_owned()
                            };
                            (status.clone(), status)
                        });
                    if let Some(screen) = screen {
                        if !data["id"].as_str().is_some_and(|key| {
                            screen.update_command(key, &compact, &expanded, true)
                        }) {
                            screen.detailed_line(&compact, &expanded);
                        }
                    } else {
                        line!("{}", ui::safe(&expanded));
                    }
                } else if error {
                    line!("{}", tone("    ↳ ошибка", "31", rich));
                    for line in output_excerpt(content, 5) {
                        line!("      {line}");
                    }
                } else if let Some(paths) =
                    data["changed_paths"].as_array().filter(|p| !p.is_empty())
                {
                    for p in paths {
                        line!(
                            "{} {}",
                            tone("    ✓", "32", rich),
                            ui::safe(p.as_str().unwrap_or_default())
                        );
                    }
                } else {
                    let parsed = serde_json::from_str::<Value>(content).ok();
                    let detail = parsed
                        .as_ref()
                        .and_then(|v| v.get("matches").or_else(|| v.get("files")))
                        .and_then(Value::as_array)
                        .map(|a| format!("{} результатов", a.len()))
                        .unwrap_or_else(|| "готово".into());
                    line!("    ↳ {detail}");
                }
            }
            "plan_updated" => {
                if let Some(steps) = data["steps"].as_array() {
                    for step in steps {
                        let mark = match step["status"].as_str().unwrap_or_default() {
                            "completed" => "✓",
                            "in_progress" => "→",
                            _ => "·",
                        };
                        line!(
                            "  {mark} {}",
                            clip(step["step"].as_str().unwrap_or_default(), 160)
                        );
                    }
                }
            }
            "shell_rule" => {
                line!(
                    "{} команды «{} …» больше не запрашиваются в этом проекте",
                    tone("  ✓", "32", rich),
                    clip(data["token"].as_str().unwrap_or("?"), 40)
                );
            }
            "vision" => {
                let model = data["model"].as_str().unwrap_or("-");
                if data["provider"].is_null() {
                    line!("{} чтение изображений выключено", tone("  ✓", "32", rich));
                } else {
                    line!(
                        "{} скрины будет читать {}",
                        tone("  ✓", "32", rich),
                        clip(model, 60)
                    );
                }
            }
            "preview" => {
                for line in data["diff"].as_str().unwrap_or_default().lines() {
                    let color = if line.starts_with('+') {
                        "32"
                    } else if line.starts_with('-') {
                        "31"
                    } else {
                        "2"
                    };
                    line!("{}", tone(&ui::safe(line), color, rich));
                }
            }
            "error" => {
                if let Some(screen) = screen {
                    screen.interrupt_commands();
                }
                line!(
                    "{} {}",
                    tone("✗", "31", rich),
                    ui::safe(data["message"].as_str().unwrap_or_default())
                );
            }
            "warning" => line!(
                "{} {}",
                tone("!", "33", rich),
                ui::safe(data["message"].as_str().unwrap_or_default())
            ),
            "context_compacted" => {
                if data["unit"] == "estimated_tokens" {
                    line!(
                        "↻ Автокомпакт: ~{} → ~{} оценочных токенов",
                        number(data["before"].as_u64().unwrap_or_default()),
                        number(data["after"].as_u64().unwrap_or_default())
                    );
                } else {
                    line!(
                        "↻ Автокомпакт: {} → {} символов",
                        number(data["before_chars"].as_u64().unwrap_or_default()),
                        number(data["after_chars"].as_u64().unwrap_or_default())
                    );
                }
                line!(
                    "{}",
                    ui::safe(
                        data["message"]
                            .as_str()
                            .unwrap_or("Контекст автоматически сжат")
                    )
                );
            }
            "usage" => {
                if let Some(screen) = screen {
                    screen.usage(
                        data["input_tokens"].as_u64().unwrap_or_default(),
                        data["output_tokens"].as_u64().unwrap_or_default(),
                    );
                }
            }
            "review_started" => line!(
                "{} Финальное ревью · {} / {} · ход {}",
                tone("◇", "38;5;110", rich),
                ui::safe(data["provider"].as_str().unwrap_or("?")),
                ui::safe(data["model"].as_str().unwrap_or("?")),
                data["turn_index"].as_u64().unwrap_or_default()
            ),
            "review_result" => {
                line!(
                    "{} Ответ финального ревью · {} / {}",
                    tone("◇", "32", rich),
                    ui::safe(data["provider"].as_str().unwrap_or("?")),
                    ui::safe(data["model"].as_str().unwrap_or("?"))
                );
                for result in data["result"].as_str().unwrap_or_default().lines() {
                    line!("  {}", ui::safe(result));
                }
                if data["usage"].is_null() {
                    line!(
                        "  Отдельное ревью · {} / {} · расход токенов неизвестен",
                        ui::safe(data["provider"].as_str().unwrap_or("?")),
                        ui::safe(data["model"].as_str().unwrap_or("?"))
                    );
                }
            }
            "review_failed" => line!(
                "{} Финальное ревью · {} / {} · {}",
                tone("!", "33", rich),
                ui::safe(data["provider"].as_str().unwrap_or("?")),
                ui::safe(data["model"].as_str().unwrap_or("?")),
                ui::safe(data["message"].as_str().unwrap_or("не выполнено"))
            ),
            "review_usage" => line!(
                "  Отдельное ревью · {} / {} · ↑{} ↓{} токенов",
                ui::safe(data["provider"].as_str().unwrap_or("?")),
                ui::safe(data["model"].as_str().unwrap_or("?")),
                number(data["usage"]["input_tokens"].as_u64().unwrap_or_default()),
                number(data["usage"]["output_tokens"].as_u64().unwrap_or_default())
            ),
            "repair_started" => line!(
                "{} Доработка по финальному ревью · {} / {} · ход {}",
                tone("◇", "38;5;110", rich),
                ui::safe(data["provider"].as_str().unwrap_or("?")),
                ui::safe(data["model"].as_str().unwrap_or("?")),
                data["turn_index"].as_u64().unwrap_or_default()
            ),
            "repair_result" => line!(
                "{} Доработка по финальному ревью завершена · {} · проверка: {}",
                tone("◇", "32", rich),
                ui::safe(data["status"].as_str().unwrap_or("completed")),
                ui::safe(data["verification_status"].as_str().unwrap_or("not_run"))
            ),
            "repair_failed" => line!(
                "{} Доработка по финальному ревью · {}",
                tone("!", "33", rich),
                ui::safe(data["message"].as_str().unwrap_or("не выполнена"))
            ),
            "agent_update" => {
                let color = match data["status"].as_str().unwrap_or_default() {
                    "completed" => "32",
                    "failed" | "cancelled" | "interrupted" => "33",
                    _ => "38;5;110",
                };
                line!("  {}", tone(&agent_heading(data), color, rich));
                if data["status"] != "running" {
                    for content in output_excerpt(data["result"].as_str().unwrap_or_default(), 2) {
                        line!("    ↳ {content}");
                    }
                }
            }
            "done" => {
                let time = s
                    .started
                    .map(|t| t.elapsed().as_secs_f64())
                    .unwrap_or_default();
                line!(
                    "\n{}",
                    tone(
                        &format!(
                            "── {:.1}s · {} действий · ↑{} ↓{} токенов",
                            time,
                            s.tools,
                            number(
                                data["turn_input_tokens"]
                                    .as_u64()
                                    .or_else(|| data["input_tokens"].as_u64())
                                    .unwrap_or_default()
                            ),
                            number(
                                data["turn_output_tokens"]
                                    .as_u64()
                                    .or_else(|| data["output_tokens"].as_u64())
                                    .unwrap_or_default()
                            )
                        ),
                        "2",
                        rich
                    )
                );
            }
            "user_steer" => {
                line!(
                    "\n{} {}",
                    tone("❯", "1;38;5;110", rich),
                    ui::safe(data["text"].as_str().unwrap_or_default())
                );
            }
            "btw_start" => {
                line!(
                    "\n{} {}",
                    tone("◇ btw ›", "1;38;5;110", rich),
                    ui::safe(data["question"].as_str().unwrap_or_default())
                );
            }
            "btw_done" => {
                let elapsed = data["elapsed_secs"].as_f64().unwrap_or_default();
                let inp = number(data["input_tokens"].as_u64().unwrap_or_default());
                let out = number(data["output_tokens"].as_u64().unwrap_or_default());
                line!(
                    "\n{}",
                    tone(
                        &format!(
                            "── btw · {elapsed:.1}s · ↑{inp} ↓{out} токенов · вне истории сессии"
                        ),
                        "2",
                        rich
                    )
                );
            }
            "btw_aborted" => {}
            _ => {}
        }
    }
}
mod welcome;
pub(crate) use welcome::Welcome;

pub fn welcome(root: &std::path::Path, provider: &str, model: &str, rich: bool) {
    welcome_to(
        root,
        provider,
        model,
        rich,
        crate::screen::current().as_deref(),
    );
}
fn welcome_to(
    root: &std::path::Path,
    provider: &str,
    model: &str,
    rich: bool,
    screen: Option<&crate::screen::Screen>,
) {
    if !rich && screen.is_none() {
        eprintln!(
            "rcode {} · {} / {}\n{}\n/help — команды",
            env!("CARGO_PKG_VERSION"),
            inline(provider, usize::MAX),
            inline(model, usize::MAX),
            inline(&root.display().to_string(), usize::MAX)
        );
        return;
    }
    let welcome = Welcome {
        provider: provider.to_owned(),
        model: model.to_owned(),
        path: root.display().to_string(),
    };
    if let Some(screen) = screen {
        screen.welcome(welcome);
    } else {
        let width = crossterm::terminal::size().map_or(80, |s| s.0 as usize);
        for row in welcome.rows(width.saturating_sub(1)) {
            eprintln!("{}", row.text());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn command_preview_groups_streams_and_keeps_status_when_needed() {
        let receipt =
            json!({"exit_code":0, "stdout":"one\ntwo\nthree\nfour\n", "stderr":"\nnote\n"});
        let (compact, expanded) = command_receipt(&receipt.to_string(), false).unwrap();
        assert_eq!(
            compact,
            "    └ one\n      two\n      … ещё 2 строки\n    │ note"
        );
        assert_eq!(
            expanded,
            "  ↳ exit 0 · успешно\n    └ one\n      two\n      three\n      four\n    │ \n    │ note"
        );
        let (live, _) = command_output(
            "  ↳ выполняется",
            "one\ntwo\nthree\n",
            "",
            CommandView::Running,
        );
        assert_eq!(
            live,
            "  ↳ выполняется\n    └ … ещё 1 строка выше\n      two\n      three"
        );
        assert_eq!(
            command_receipt(r#"{"exit_code":0}"#, false).unwrap().0,
            "  ↳ exit 0 · успешно"
        );
        assert_eq!(hidden_lines(11, false), "… ещё 11 строк");
        assert_eq!(hidden_lines(21, false), "… ещё 21 строка");
    }
    #[test]
    fn failed_command_receipt_is_compact_expands_and_never_repeats_shell_note() {
        let receipt = json!({
            "exit_code": 2,
            "signal": null,
            "reason": null,
            "stdout": "generated first\ngenerated second\ngenerated third\n",
            "stderr": "Подтвердите действие флагом --yes без терминала\n",
            "note": crate::tools::SHELL_NOTE,
            "rcode_truncated": {"original_chars": 9000}
        })
        .to_string();
        let (compact, expanded) = command_receipt(&receipt, true).unwrap();
        assert!(compact.contains("exit 2 · ошибка"), "{compact}");
        assert!(
            compact.contains("Подтвердите действие флагом --yes"),
            "{compact}"
        );
        assert!(compact.contains("вывод ограничен"), "{compact}");
        assert!(
            !compact.contains("SHELL_NOTE") && !compact.contains("undo"),
            "{compact}"
        );
        assert!(expanded.contains("generated third"), "{expanded}");
        assert!(
            expanded.contains("Показана сохранённая часть вывода"),
            "{expanded}"
        );
        assert!(
            !expanded.contains("SHELL_NOTE") && !expanded.contains("undo"),
            "{expanded}"
        );
        let unknown = command_receipt(
            &json!({"exit_code":null,"signal":null,"reason":null,"stdout":""}).to_string(),
            false,
        )
        .unwrap()
        .0;
        assert!(
            unknown.contains("статус неизвестен · не подтверждено"),
            "{unknown}"
        );
        let unavailable = command_receipt(
            &json!({"exit_code":0,"stdout":"","output_truncated":true}).to_string(),
            false,
        )
        .unwrap()
        .0;
        assert!(unavailable.contains("вывод ограничен"), "{unavailable}");

        let screen = crate::screen::Screen::test_screen();
        Human::new(true).emit_to(
            "tool_result",
            &json!({"name":"run_command", "is_error":true, "content":receipt}),
            Some(&screen),
        );
        assert!(screen.history_text().contains("exit 2"));
        assert!(!screen.history_text().contains("\"exit_code\""));
        assert!(!screen.history_text().contains("undo"));
    }
    #[test]
    fn expanded_command_receipt_shows_all_retained_lines_and_long_rows() {
        let long_line = format!("BEGIN{}END", "x".repeat(500));
        let many_lines = (0..101)
            .map(|line| format!("retained-{line:03}"))
            .collect::<Vec<_>>()
            .join("\n");
        let receipt = json!({
            "exit_code": 0,
            "stdout": format!("{long_line}\n{many_lines}"),
            "stderr": ""
        })
        .to_string();
        let (_, expanded) = command_receipt(&receipt, false).unwrap();
        assert!(expanded.contains(&long_line), "expanded row was clipped");
        assert!(
            expanded.contains("retained-100"),
            "retained tail line was omitted"
        );
    }
    #[test]
    fn automatic_compaction_notice_reports_actual_char_counts_without_fake_usage() {
        let screen = crate::screen::Screen::test_screen();
        let human = Human::new(true);
        human.emit_to("context_compacted", &json!({"automatic":true,"before_chars":171000,"after_chars":109000,"saved_chars":62000,"message":"Текущий запрос сохранён"}), Some(&screen));
        let history = screen.history_text();
        assert!(history.contains("Автокомпакт: 171.0k → 109.0k символов"));
        assert!(history.contains("Текущий запрос сохранён"));
        assert_eq!(human.state.lock().unwrap().tools, 0);
        assert!(!history.contains("токенов"));
    }
    #[test]
    fn background_agent_events_do_not_split_the_parent_markdown_stream() {
        let screen = crate::screen::Screen::test_screen();
        let human = Human::new(true);
        human.emit_to("text", &json!({"text":"```python\nprint("}), Some(&screen));
        human.emit_to(
            "tool_start",
            &json!({"agent_id":"worker", "name":"read_file"}),
            Some(&screen),
        );
        human.busy_to("Субагент читает файл", Some(&screen));
        human.emit_to(
            "tool_result",
            &json!({"agent_id":"worker", "name":"read_file", "content":"{}"}),
            Some(&screen),
        );
        human.emit_to(
            "usage",
            &json!({"input_tokens":1,"output_tokens":1}),
            Some(&screen),
        );
        human.emit_to("text", &json!({"text":"'ok')\n```"}), Some(&screen));
        human.emit_to("done", &json!({}), Some(&screen));
        let history = screen.history_text();
        assert!(
            history.contains("```python\nprint('ok')\n```"),
            "{history:?}"
        );
        assert!(history.contains("● read_file"));
    }
    #[test]
    fn agent_updates_stay_in_history_without_injecting_terminal_controls() {
        let screen = crate::screen::Screen::test_screen();
        let human = Human::new(true);
        human.emit_to("text", &json!({"text":"Основной ответ"}), Some(&screen));
        let result = (0..20)
            .map(|i| format!("result {i}\x1b[2J\u{202e}"))
            .collect::<Vec<_>>()
            .join("\n");
        human.emit_to(
            "agent_update",
            &json!({
                "id":"12345678-agent", "name":"Обзор\n\x1b[2J\u{202e}",
                "role":"reviewer", "status":"completed", "result":result,
                "usage":{"input_tokens":321,"output_tokens":45}
            }),
            Some(&screen),
        );
        let history = screen.history_text();
        assert!(history.starts_with("Основной ответ\n"), "{history:?}");
        assert!(history.contains("12345678"), "{history:?}");
        assert!(history.contains("Обзор\\n"), "{history:?}");
        assert!(history.contains("↑321 ↓45"), "{history:?}");
        assert!(history.contains("result 0"), "{history:?}");
        assert!(!history.contains("result 19"), "{history:?}");
        assert!(!history.contains('\x1b') && !history.contains('\u{202e}'));
        assert_eq!(human.state.lock().unwrap().tools, 0);
        assert!(!human.state.lock().unwrap().text_open);
    }

    #[test]
    fn viewport_keeps_streamed_text_together_and_separates_tool_output() {
        let screen = crate::screen::Screen::test_screen();
        let human = Human::new(true);
        human.emit_to("text", &json!({"text":"Первая "}), Some(&screen));
        human.emit_to(
            "text",
            &json!({"text":"строка\x1b[2J\u{202e}"}),
            Some(&screen),
        );
        human.emit_to(
            "tool_start",
            &json!({"name":"read_file", "arguments":r#"{"path":"src/lib.rs"}"#}),
            Some(&screen),
        );
        human.emit_to(
            "tool_result",
            &json!({"name":"read_file", "is_error":true,"content":"Ошибка\x1b[2J\u{202e}"}),
            Some(&screen),
        );
        let history = screen.history_text();
        assert!(
            history.starts_with("Первая строка[2J\\u{202e}\n  ● read_file src/lib.rs\n"),
            "{history:?}"
        );
        assert!(
            history.contains("    ↳ ошибка\n      Ошибка[2J\\u{202e}\n"),
            "{history:?}"
        );
        assert!(!history.contains('\x1b') && !history.contains('\u{202e}'));
        assert_eq!(human.state.lock().unwrap().tools, 1);
        assert!(!human.state.lock().unwrap().text_open);
    }
    #[test]
    fn viewport_welcome_sanitizes_fields_without_parsing_markdown() {
        let screen = crate::screen::Screen::test_screen();
        welcome_to(
            std::path::Path::new("/tmp/проект\x1b"),
            "OpenRouter",
            "**model**\x1b\u{202e}\nnext",
            true,
            Some(&screen),
        );
        let history = screen.history_text();
        assert!(history.contains(concat!("rcode  v", env!("CARGO_PKG_VERSION"))));
        assert!(
            history.contains(r"OpenRouter / **model**\u{202e}\nnext"),
            "{history:?}"
        );
        assert!(history.contains("/tmp/проект\n"), "{history:?}");
        assert!(!history.contains('\x1b') && !history.contains('\u{202e}'));
    }
    #[test]
    fn viewport_summary_preserves_action_and_real_token_counts() {
        let screen = crate::screen::Screen::test_screen();
        let human = Human::new(true);
        human.emit_to("start", &json!({}), Some(&screen));
        human.emit_to("tool_start", &json!({"name":"read_file"}), Some(&screen));
        human.emit_to(
            "usage",
            &json!({"input_tokens":321,"output_tokens":45}),
            Some(&screen),
        );
        human.emit_to(
            "done",
            &json!({"turn_input_tokens":321,"turn_output_tokens":45}),
            Some(&screen),
        );
        let history = screen.history_text();
        assert!(
            history.contains("1 действий · ↑321 ↓45 токенов"),
            "{history:?}"
        );
        assert!(human.state.lock().unwrap().started.is_some());
    }
    #[test]
    fn command_output_is_bounded_and_terminal_safe() {
        let output = (0..30)
            .map(|i| format!("line {i}\x1b\u{202e}"))
            .collect::<Vec<_>>()
            .join("\n");
        let lines = output_excerpt(&output, 4);
        assert_eq!(lines.len(), 5);
        assert!(lines.last().unwrap().contains("26"));
        assert!(
            lines
                .iter()
                .all(|s| !s.contains('\x1b') && !s.contains('\u{202e}'))
        );
    }
    #[test]
    fn untrusted_tool_names_cannot_emit_terminal_sequences() {
        let heading = tool_heading("read_file\x1b[2J\x1b]0;HIJACK\x07\u{202e}");
        assert!(
            !heading.contains('\x1b') && !heading.contains('\x07') && !heading.contains('\u{202e}')
        );
    }
    #[test]
    fn labels_fit_narrow_terminals_without_breaking_utf8() {
        for width in 0..20 {
            let text = clip("Привет 世界 👩‍💻", width);
            assert!(unicode_width::UnicodeWidthStr::width(text.as_str()) <= width);
        }
    }

    #[test]
    fn load_skill_start_shows_the_skill_and_file() {
        let screen = crate::screen::Screen::test_screen();
        let human = Human::new(true);
        human.emit_to(
            "tool_start",
            &json!({"name":"load_skill","arguments":r#"{"name":"superpowers:brainstorming"}"#}),
            Some(&screen),
        );
        human.emit_to(
            "tool_start",
            &json!({"name":"load_skill","arguments":r#"{"name":"debug","file":"references/x.md\u001b[2J","start_line":3}"#}),
            Some(&screen),
        );
        let history = screen.history_text();
        assert!(
            history.contains("  ● load_skill superpowers:brainstorming\n"),
            "{history:?}"
        );
        assert!(
            history.contains("  ● load_skill debug · references/x.md[2J\n"),
            "{history:?}"
        );
        assert!(!history.contains('\x1b'));
        // Other tools keep path/pattern; a name argument is not shown for them.
        assert_eq!(tool_detail("spawn_agent", &json!({"name":"worker"})), "");
        assert_eq!(tool_detail("read_file", &json!({"path":"a.rs"})), "a.rs");
        assert_eq!(tool_detail("search", &json!({"pattern":"fn"})), "fn");
    }
}
