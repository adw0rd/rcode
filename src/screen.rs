//! Один владелец viewport, терминального вывода и очереди клавиатуры.
use crate::{
    markdown,
    selection::{Point, Selection},
    terminal::{Footer, Input, PromptRows, ReadState},
    ui,
};
use anyhow::{Result, bail};
use crossterm::{
    clipboard::CopyToClipboard,
    cursor::{Hide, MoveTo, Show},
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
    },
    execute, queue,
    style::{
        Attribute, Color, Print, ResetColor, SetAttribute, SetBackgroundColor, SetForegroundColor,
    },
    terminal::{
        self, BeginSynchronizedUpdate, Clear, ClearType, EndSynchronizedUpdate,
        EnterAlternateScreen, LeaveAlternateScreen,
    },
};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, Write},
    ops::Range,
    sync::{Arc, Condvar, Mutex, OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

// Unix terminals need an opt-in to distinguish Shift+Enter from bare Enter.
// Windows console input already reports modifiers; crossterm's kitty commands
// are unsupported by its legacy Windows backend.
#[cfg(unix)]
const ENABLE_EXTENDED_KEYS: crossterm::event::PushKeyboardEnhancementFlags =
    crossterm::event::PushKeyboardEnhancementFlags(
        crossterm::event::KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES,
    );
#[cfg(unix)]
const DISABLE_EXTENDED_KEYS: crossterm::event::PopKeyboardEnhancementFlags =
    crossterm::event::PopKeyboardEnhancementFlags;
#[cfg(not(unix))]
const ENABLE_EXTENDED_KEYS: Print<&str> = Print("");
#[cfg(not(unix))]
const DISABLE_EXTENDED_KEYS: Print<&str> = Print("");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Paint {
    #[default]
    Normal,
    Border,
    Muted,
    Diagnostic,
    Selected,
    SelectedOption {
        start: usize,
        end: usize,
    },
    Error,
    ShellInput(usize),
    Success,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Editor,
    Picker,
    Approval,
    Busy,
    Transition,
}
#[derive(Clone, Debug)]
pub struct Panel {
    pub rows: Vec<String>,
    pub styles: Vec<Paint>,
    pub cursor: Option<(usize, usize)>,
    pub mode: Mode,
}
enum History {
    Welcome(crate::presentation::Welcome),
    Plain(String),
    Markdown(markdown::Markdown),
    Detailed {
        compact: String,
        expanded: String,
        pending: Option<String>,
    },
}
impl History {
    fn size(&self) -> usize {
        match self {
            Self::Welcome(w) => w.path.len() + w.provider.len() + w.model.len(),
            Self::Plain(text) => text.len(),
            Self::Markdown(doc) => doc.source().len(),
            Self::Detailed {
                compact,
                expanded,
                pending,
            } => compact.len() + expanded.len() + pending.as_ref().map_or(0, String::len),
        }
    }
    fn is_empty(&self) -> bool {
        self.size() == 0
    }
}
struct State {
    footer: Footer,
    balance_id: u64,
    balance_label: String,
    history: VecDeque<History>,
    markdown_active: Option<usize>,
    bytes: usize,
    panel: Option<Panel>,
    mode: Mode,
    phase: Option<(String, Instant)>,
    turn_step: Option<(u32, u32)>,
    scroll: usize,
    anchor: Option<usize>,
    search_active: bool,
    search_row: Option<(u16, usize)>,
    cancel: CancellationToken,
    suspended: usize,
    stop: bool,
    generation: u64,
    input_epoch: u64,
    picker_cancelled: bool,
    editor_events: VecDeque<Event>,
    selection: Option<TextSelection>,
    copy_hint: Option<String>,
    draft: ReadState,
    input_history: Arc<Vec<String>>,
    prompt: Option<PromptRows>,
    queued: VecDeque<String>,
    steer_claimed: bool,
    details_expanded: bool,
    details_available: bool,
}
struct TextSelection {
    prompt_origin: Option<Point>,
    value: Selection,
    snapshot: Frame,
    size: (u16, u16),
}
impl TextSelection {
    fn start(snapshot: Frame, point: Point, size: (u16, u16)) -> Option<Self> {
        let (value, prompt_origin) = if point.row < snapshot.body_count {
            let rows = snapshot.rows[..snapshot.body_count]
                .iter()
                .map(|r| r.0.clone())
                .collect();
            (Selection::new(rows, point), None)
        } else {
            let input = snapshot.prompt.as_ref()?;
            let row = point.row.checked_sub(input.top)?;
            if row >= input.lines.len() {
                return None;
            }
            let start = Point {
                row,
                column: point.column.saturating_sub(input.left),
            };
            (
                Selection::prompt(input.lines.clone(), input.wrapped.clone(), start),
                Some(Point {
                    row: input.top,
                    column: input.left,
                }),
            )
        };
        Some(Self {
            value,
            prompt_origin,
            snapshot,
            size,
        })
    }

    fn drag(&mut self, point: Point) {
        let origin = self.prompt_origin.unwrap_or(Point { row: 0, column: 0 });
        let last = self.value.rows.len().saturating_sub(1);
        let row = point.row.saturating_sub(origin.row);
        let column = if point.row < origin.row {
            0
        } else if row > last && self.prompt_origin.is_some() {
            usize::MAX
        } else {
            point.column.saturating_sub(origin.column)
        };
        self.value.end = Point {
            row: row.min(last),
            column,
        };
    }
}

struct Inbound {
    event: Event,
    mode: Mode,
    epoch: u64,
}
impl State {
    fn trim_history(&mut self) {
        while (self.bytes > 2 * 1024 * 1024 || self.history.len() > 10_000)
            && self.history.len() > 1
        {
            if let Some(old) = self.history.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.size());
                self.markdown_active = self.markdown_active.and_then(|index| index.checked_sub(1));
            }
        }
    }
}
pub struct Screen {
    state: Mutex<State>,
    wake: Condvar,
    io: Mutex<()>,
    rx: Mutex<mpsc::Receiver<io::Result<Inbound>>>,
    tx: mpsc::Sender<io::Result<Inbound>>,
    clipboard_tx: mpsc::SyncSender<String>,
    clipboard_rx: Mutex<Option<mpsc::Receiver<String>>>,
}

/// Пока реплика сохраняется в сессии, её нельзя вернуть в редактор.
/// Любой выход без commit восстанавливает реплику в голове очереди.
pub(crate) struct SteerClaim<'a> {
    screen: &'a Screen,
    text: Option<String>,
}

impl SteerClaim<'_> {
    pub(crate) fn text(&self) -> &str {
        self.text.as_deref().expect("активная реплика")
    }

    pub(crate) fn commit(mut self) {
        self.text = None;
        self.screen.change(|s| s.steer_claimed = false);
    }
}

impl Drop for SteerClaim<'_> {
    fn drop(&mut self) {
        if let Some(text) = self.text.take() {
            self.screen.change(|s| {
                s.queued.push_front(text);
                s.steer_claimed = false;
            });
        }
    }
}

pub(crate) struct TranscriptSearch<'a> {
    screen: &'a Screen,
    previous: Option<(usize, Option<usize>)>,
}

impl TranscriptSearch<'_> {
    pub(crate) fn update(&self, query: &str, position: isize, width: u16) -> (usize, usize) {
        let query = flat(query).to_lowercase();
        let mut result = (0, 0);
        self.screen.change(|s| {
            s.search_row = None;
            if !query.is_empty() {
                let rows = transcript(s, usize::from(width.saturating_sub(1)));
                let matches = transcript_matches(&rows, &query);
                if !matches.is_empty() {
                    let index = position.rem_euclid(matches.len() as isize) as usize;
                    let row = matches[matches.len() - 1 - index];
                    s.anchor = Some(row);
                    s.search_row = Some((width, row));
                    result = (index, matches.len());
                    return;
                }
            }
            if let Some((scroll, anchor)) = self.previous {
                s.scroll = scroll;
                s.anchor = anchor;
            }
        });
        result
    }

    pub(crate) fn confirm(mut self) {
        self.previous = None;
    }
}

impl Drop for TranscriptSearch<'_> {
    fn drop(&mut self) {
        self.screen.change(|s| {
            s.search_active = false;
            s.search_row = None;
            if let Some((scroll, anchor)) = self.previous {
                s.scroll = scroll;
                s.anchor = anchor;
            }
        });
    }
}
pub struct SessionGuard {
    screen: Arc<Screen>,
    workers: Vec<thread::JoinHandle<()>>,
}
pub struct Suspended {
    screen: Option<Arc<Screen>>,
}
static ACTIVE: OnceLock<Mutex<Option<Arc<Screen>>>> = OnceLock::new();
fn active() -> &'static Mutex<Option<Arc<Screen>>> {
    ACTIVE.get_or_init(|| Mutex::new(None))
}
pub fn current() -> Option<Arc<Screen>> {
    active().lock().unwrap_or_else(|e| e.into_inner()).clone()
}
pub fn notice(text: impl AsRef<str>) {
    if let Some(screen) = current() {
        screen.line(text.as_ref());
    } else {
        eprintln!("{}", ui::safe(text.as_ref()));
    }
}
fn footer_rows(height: usize) -> usize {
    if height >= 6 {
        2
    } else if height >= 2 {
        1
    } else {
        0
    }
}
pub fn panel_height(height: u16) -> u16 {
    height
        .saturating_sub(footer_rows(height as usize) as u16)
        .max(1)
}

pub(crate) fn is_steerable_user_text(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('!') {
        return false;
    }
    if trimmed.starts_with('/') {
        let first_word = trimmed.split_whitespace().next().unwrap_or_default();
        if first_word == "/attach" || !first_word[1..].contains(['/', '\\', '.']) {
            return false;
        }
    }
    !crate::images::may_contain_image_attachment(trimmed)
}

impl Screen {
    fn new(footer: Footer) -> Arc<Self> {
        let (tx, rx) = mpsc::channel();
        let (clipboard_tx, clipboard_rx) = mpsc::sync_channel(2);
        Arc::new(Self {
            state: Mutex::new(State {
                footer,
                balance_id: 0,
                balance_label: String::new(),
                history: VecDeque::from([History::Plain(String::new())]),
                markdown_active: None,
                bytes: 0,
                panel: None,
                mode: Mode::Busy,
                phase: None,
                turn_step: None,
                scroll: 0,
                anchor: None,
                search_active: false,
                search_row: None,
                cancel: CancellationToken::new(),
                suspended: 0,
                stop: false,
                generation: 1,
                input_epoch: 0,
                picker_cancelled: false,
                editor_events: VecDeque::new(),
                selection: None,
                copy_hint: None,
                draft: ReadState::busy(),
                input_history: Arc::default(),
                prompt: None,
                queued: VecDeque::new(),
                steer_claimed: false,
                details_expanded: false,
                details_available: false,
            }),
            wake: Condvar::new(),
            io: Mutex::new(()),
            rx: Mutex::new(rx),
            tx,
            clipboard_tx,
            clipboard_rx: Mutex::new(Some(clipboard_rx)),
        })
    }
    fn change(&self, f: impl FnOnce(&mut State)) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut s);
        s.generation = s.generation.wrapping_add(1);
        self.wake.notify_all();
    }
    pub fn begin_balance(&self) -> u64 {
        let mut id = 0;
        self.change(|s| {
            s.balance_id = s.balance_id.wrapping_add(1);
            s.balance_label = "Баланс: …".into();
            id = s.balance_id;
        });
        id
    }
    pub fn set_balance(&self, id: u64, label: String) {
        self.change(|s| {
            if !s.stop && s.balance_id == id {
                s.balance_label = label;
            }
        });
    }
    pub fn set_panel(&self, panel: Panel) {
        self.set_panel_with_prompt(panel, None);
    }
    pub(crate) fn set_panel_with_prompt(&self, panel: Panel, prompt: Option<PromptRows>) {
        self.change(|s| {
            if s.mode != panel.mode {
                s.picker_cancelled = false;
            }
            if s.mode != panel.mode && panel.mode != Mode::Editor {
                s.input_epoch = s.input_epoch.wrapping_add(1);
            }
            if let Some(selected) = &s.selection
                && selected.prompt_origin.is_some()
                && prompt
                    .as_ref()
                    .is_none_or(|input| input.lines != selected.value.rows)
            {
                s.selection = None;
                s.copy_hint = None;
            }
            s.mode = panel.mode;
            s.phase = None;
            s.prompt = prompt;
            s.panel = Some(panel);
        });
    }
    pub fn clear_panel(&self) {
        self.change(|s| {
            s.panel = None;
            s.prompt = None;
            s.picker_cancelled = false;
            s.mode = if s.mode == Mode::Approval {
                Mode::Busy
            } else {
                Mode::Transition
            };
        });
    }
    fn bump_input_epoch(&self) {
        self.change(|s| {
            s.input_epoch = s.input_epoch.wrapping_add(1);
        });
    }
    pub fn event(&self) -> io::Result<Event> {
        self.read_event(None)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))
    }
    pub(crate) fn event_timeout(&self, timeout: Duration) -> io::Result<Option<Event>> {
        self.read_event(Some(timeout))
    }
    fn read_event(&self, timeout: Option<Duration>) -> io::Result<Option<Event>> {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            {
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if s.mode == Mode::Editor
                    && let Some(event) = s.editor_events.pop_front()
                {
                    return Ok(Some(event));
                }
            }
            let input = {
                let rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(deadline) = deadline {
                    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                        Ok(input) => input?,
                        Err(mpsc::RecvTimeoutError::Timeout) => return Ok(None),
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
                        }
                    }
                } else {
                    rx.recv()
                        .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))??
                }
            };
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if input.mode == Mode::Editor && s.mode != Mode::Editor {
                if s.editor_events.len() < 65_536 {
                    s.editor_events.push_back(input.event);
                }
                continue;
            }
            if input.mode == s.mode && (input.mode == Mode::Editor || input.epoch == s.input_epoch)
            {
                return Ok(Some(input.event));
            }
        }
    }
    pub fn set_footer(&self, footer: Footer) {
        self.change(|s| s.footer = footer);
    }
    pub fn append(&self, text: &str) {
        let text = ui::safe(text);
        self.change(|s| {
            for part in text.split_inclusive('\n') {
                if !matches!(s.history.back(), Some(History::Plain(_))) {
                    s.history.push_back(History::Plain(String::new()));
                }
                let content = part.strip_suffix('\n').unwrap_or(part);
                let Some(History::Plain(last)) = s.history.back_mut() else {
                    unreachable!()
                };
                last.push_str(content);
                s.bytes = s.bytes.saturating_add(content.len());
                if last.len() > 131_072 {
                    let mut at = last.len() - 65_536;
                    while !last.is_char_boundary(at) {
                        at += 1;
                    }
                    last.drain(..at);
                    last.insert_str(0, "[…сокращено на экране…] ");
                    s.bytes = s.bytes.saturating_sub(at);
                }
                if part.ends_with('\n') {
                    s.history.push_back(History::Plain(String::new()));
                }
            }
            s.trim_history();
        });
    }
    /// Only assistant replies use Markdown; model data never supplies terminal controls.
    pub fn append_markdown(&self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.change(|s| {
            if s.markdown_active.is_none() {
                // An empty tail is the position for the next transcript entry.
                if s.history.back().is_some_and(History::is_empty) {
                    s.history.pop_back();
                }
                s.history
                    .push_back(History::Markdown(markdown::Markdown::new()));
                s.markdown_active = Some(s.history.len() - 1);
            }
            let Some(History::Markdown(doc)) = s.history.get_mut(s.markdown_active.unwrap()) else {
                unreachable!()
            };
            let before = doc.source().len();
            doc.append(text);
            s.bytes = s.bytes.saturating_add(doc.source().len() - before);
            s.trim_history();
        });
    }
    pub fn finish_markdown(&self) {
        self.change(|s| s.markdown_active = None);
    }
    pub fn line(&self, text: &str) {
        self.append(&format!("{text}\n"));
    }
    pub(crate) fn welcome(&self, welcome: crate::presentation::Welcome) {
        self.push_block(History::Welcome(welcome));
    }
    pub fn detailed_line(&self, compact: &str, expanded: &str) {
        self.push_block(History::Detailed {
            compact: ui::safe(compact),
            expanded: ui::safe(expanded),
            pending: None,
        });
    }
    fn push_block(&self, entry: History) {
        self.change(|s| {
            if s.history.back().is_some_and(History::is_empty) {
                s.history.pop_back();
            }
            s.bytes += entry.size();
            s.details_available |= matches!(entry, History::Detailed { .. });
            s.history.push_back(entry);
            s.trim_history();
        });
    }
    pub(crate) fn start_command(&self, key: &str, short_heading: &str, full_heading: &str) {
        self.push_block(History::Detailed {
            compact: format!("{short_heading}\n  ↳ ожидает запуска"),
            expanded: format!("{full_heading}\n  ↳ ожидает запуска"),
            pending: Some(key.to_owned()),
        });
    }
    pub(crate) fn update_command(
        &self,
        key: &str,
        compact: &str,
        expanded: &str,
        done: bool,
    ) -> bool {
        let mut updated = false;
        self.change(|s| {
            let Some(History::Detailed {
                compact: current_compact,
                expanded: current_expanded,
                pending,
            }) = s.history.iter_mut().rev().find(
                |entry| matches!(entry, History::Detailed { pending: Some(id), .. } if id == key),
            )
            else {
                return;
            };
            let previous = current_compact.len() + current_expanded.len() + key.len();
            for (text, output) in [
                (&mut *current_compact, compact),
                (&mut *current_expanded, expanded),
            ] {
                if let Some(heading_end) = text.find('\n') {
                    text.truncate(heading_end + 1);
                }
                text.push_str(&ui::safe(output));
            }
            if done {
                *pending = None;
            }
            s.bytes = s.bytes.saturating_sub(previous)
                + current_compact.len()
                + current_expanded.len()
                + pending.as_ref().map_or(0, String::len);
            s.trim_history();
            updated = true;
        });
        updated
    }
    pub(crate) fn interrupt_commands(&self) {
        self.change(|s| {
            for entry in &mut s.history {
                let size = entry.size();
                if let History::Detailed {
                    compact,
                    expanded,
                    pending,
                } = entry
                    && pending.take().is_some()
                {
                    for text in [compact, expanded] {
                        let mut lines = text.splitn(3, '\n');
                        let heading = lines.next().unwrap_or_default();
                        let status = lines.next().unwrap_or_default();
                        let start = heading.len() + 1;
                        text.replace_range(
                            start..start + status.len(),
                            "  ↳ результат не подтверждён",
                        );
                    }
                    s.bytes = s.bytes.saturating_sub(size) + entry.size();
                }
            }
        });
    }
    pub fn busy(&self, label: &str) {
        self.change(|s| {
            if s.mode == Mode::Approval && s.panel.is_some() {
                return;
            }
            s.mode = Mode::Busy;
            s.panel = None;
            s.prompt = None;
            s.phase = Some((flat(label), Instant::now()));
        });
    }
    pub fn pause(&self) {
        self.change(|s| s.phase = None);
    }
    pub(crate) fn set_turn_step(&self, step: Option<(u32, u32)>) {
        self.change(|s| s.turn_step = step);
    }
    /// В очередь попадают только явно отправленные сообщения.
    pub fn take_queue(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.change(|s| {
            out = std::mem::take(&mut s.queued).into();
            if s.mode == Mode::Busy {
                s.mode = Mode::Transition;
            }
        });
        out
    }

    pub(crate) fn set_input_history(&self, history: Arc<Vec<String>>) {
        self.change(|s| s.input_history = history);
    }

    pub(crate) fn set_stash(&self, stash: Option<crate::terminal::Buffer>) {
        self.change(|s| s.draft.stashed = stash);
    }

    pub(crate) fn take_composer(&self) -> ReadState {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Следующие события уже принадлежат обычному редактору, даже
        // если он ещё не успел нарисовать первый кадр.
        s.mode = Mode::Transition;
        s.input_history = Arc::default();
        std::mem::replace(&mut s.draft, ReadState::busy())
    }

    /// Резервирует первую готовую реплику для уточнения текущего хода.
    /// Останавливается на активной панели, slash-командах, `!shell` и вложениях.
    pub(crate) fn claim_steer_next(&self) -> Option<SteerClaim<'_>> {
        let mut text = None;
        self.change(|s| {
            if s.panel.is_some() || s.steer_claimed {
                return;
            }
            while s.queued.front().is_some_and(|item| item.trim().is_empty()) {
                s.queued.pop_front();
            }
            if s.queued
                .front()
                .is_some_and(|item| is_steerable_user_text(item))
            {
                text = s.queued.pop_front();
                s.steer_claimed = true;
            }
        });
        text.map(|text| SteerClaim {
            screen: self,
            text: Some(text),
        })
    }
    pub fn bind_cancel(&self, token: CancellationToken) {
        self.change(|s| s.cancel = token);
    }
    pub fn clear_history(&self) {
        self.change(|s| {
            s.history = VecDeque::from([History::Plain(String::new())]);
            s.markdown_active = None;
            s.bytes = 0;
            s.details_available = false;
            s.details_expanded = false;
            s.scroll = 0;
            s.anchor = None;
            s.selection = None;
            s.copy_hint = None;
        });
    }
    pub fn usage(&self, input: u64, output: u64) {
        self.change(|s| {
            s.footer.input_tokens = s.footer.input_tokens.saturating_add(input);
            s.footer.output_tokens = s.footer.output_tokens.saturating_add(output);
        });
    }
    pub fn follow_tail(&self) {
        self.change(|s| {
            s.scroll = 0;
            s.anchor = None;
        });
    }

    pub(crate) fn transcript_search(&self) -> TranscriptSearch<'_> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.search_active = true;
        TranscriptSearch {
            screen: self,
            previous: Some((s.scroll, s.anchor)),
        }
    }
    pub fn context(&self, chars: usize) {
        self.change(|s| s.footer.context_chars = chars);
    }
    pub fn approve(&self, preview: &str, always: Option<&str>) -> Result<crate::ui::Approval> {
        let preview = crate::ui::ApprovalPreview::plain(ui::safe(preview));
        self.approve_preview(&preview, always)
    }
    pub(crate) fn append_approval_preview(&self, preview: &crate::ui::ApprovalPreview) {
        self.line("\nПодтверждение действия:");
        self.finish_markdown();
        for line in preview.before().split('\n') {
            self.line(line);
        }
        if let Some(code) = preview.code() {
            self.finish_markdown();
            self.append_markdown(&ui::code_block_markdown("sh", code));
            self.finish_markdown();
        }
        if !preview.after().is_empty() {
            for line in preview.after().split('\n') {
                self.line(line);
            }
        }
    }
    pub(crate) fn approve_preview(
        &self,
        preview: &crate::ui::ApprovalPreview,
        always: Option<&str>,
    ) -> Result<crate::ui::Approval> {
        self.append_approval_preview(preview);
        self.change(|s| {
            s.scroll = 0;
            s.anchor = None;
        });
        let always = always.filter(|token| !token.is_empty());
        let options = if always.is_some() { 3usize } else { 2usize };
        let mut selected = 0usize;
        let result = (|| -> Result<crate::ui::Approval> {
            loop {
                let marker = |index: usize| {
                    if index == selected {
                        "›".to_owned()
                    } else {
                        " ".to_owned()
                    }
                };
                let mut option_row = String::from("│ ");
                let mut selected_span = None;
                let mut append_option = |index: usize, label: &str| {
                    if index > 0 {
                        option_row.push_str("   ");
                    }
                    let start = UnicodeWidthStr::width(option_row.as_str());
                    option_row.push_str(&format!("{} {label}", marker(index)));
                    if index == selected {
                        selected_span = Some((start, UnicodeWidthStr::width(option_row.as_str())));
                    }
                };
                append_option(0, "Отклонить");
                append_option(1, "Разрешить один раз");
                if let Some(token) = always {
                    append_option(2, &format!("Разрешить «{}» всегда", ui::safe(token)));
                }
                let selected_span = selected_span.expect("selected approval option exists");
                let hint = if always.is_some() {
                    "╰ y — один раз · a — всегда · n/Esc — нет · Enter — выбранное".to_owned()
                } else {
                    "╰ y — разрешить · n/Esc — нет · Enter — выбранное".to_owned()
                };
                self.set_panel(Panel {
                    rows: vec![
                        "╭ Подтверждение действия ─────────────────────".into(),
                        option_row,
                        hint,
                    ],
                    styles: vec![
                        Paint::Border,
                        Paint::SelectedOption {
                            start: selected_span.0,
                            end: selected_span.1,
                        },
                        Paint::Muted,
                    ],
                    cursor: None,
                    mode: Mode::Approval,
                });
                match self.event()? {
                    Event::Key(k) if k.kind != KeyEventKind::Release => match (k.code, k.modifiers)
                    {
                        (KeyCode::Char('c'), m) if m.contains(KeyModifiers::CONTROL) => {
                            return Ok(ui::Approval::Cancel);
                        }
                        (KeyCode::Char('y' | 'Y' | 'д' | 'Д'), _) => {
                            return Ok(ui::Approval::Yes);
                        }
                        (KeyCode::Char('a' | 'A' | 'ф' | 'Ф'), _) if always.is_some() => {
                            return Ok(ui::Approval::Always);
                        }
                        (KeyCode::Char('n' | 'N' | 'н' | 'Н') | KeyCode::Esc, _) => {
                            return Ok(ui::Approval::No);
                        }
                        (KeyCode::Left | KeyCode::Up | KeyCode::BackTab, _) => {
                            selected = (selected + options - 1) % options;
                        }
                        (KeyCode::Right | KeyCode::Down | KeyCode::Tab, _) => {
                            selected = (selected + 1) % options;
                        }
                        (KeyCode::Enter, _) => {
                            return Ok(match selected {
                                1 => ui::Approval::Yes,
                                2 => ui::Approval::Always,
                                _ => ui::Approval::No,
                            });
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        })();
        self.clear_panel();
        result
    }
    /// Multi-choice panel during a turn: the Screen owns stdin, so choices are
    /// keyboard-driven like `approve`; Esc returns None, Enter picks marked.
    pub fn choose(&self, title: &str, options: &[String]) -> Result<Option<usize>> {
        self.line(&format!("\n{}", ui::safe(title)));
        self.change(|s| {
            s.scroll = 0;
            s.anchor = None;
        });
        let mut selected = 0usize;
        let result = (|| -> Result<Option<usize>> {
            loop {
                let mut rows = vec![format!("╭ {} ─────────────────────", ui::safe(title))];
                for (index, option) in options.iter().enumerate() {
                    rows.push(format!(
                        "│ {} {}",
                        if index == selected { "›" } else { " " },
                        ui::safe(option)
                    ));
                }
                rows.push("╰ ↑/↓ — выбор · Enter — подтвердить · Esc — отмена".into());
                self.set_panel(Panel {
                    rows,
                    styles: vec![Paint::Border, Paint::Selected, Paint::Muted],
                    cursor: None,
                    mode: Mode::Approval,
                });
                match self.event()? {
                    Event::Key(k) if k.kind != KeyEventKind::Release => match (k.code, k.modifiers)
                    {
                        (KeyCode::Char('c'), m) if m.contains(KeyModifiers::CONTROL) => {
                            return Ok(None);
                        }
                        (KeyCode::Esc, _) => return Ok(None),
                        (KeyCode::Up | KeyCode::Left | KeyCode::Char('k'), _) => {
                            selected = selected.checked_sub(1).unwrap_or(options.len() - 1);
                        }
                        (KeyCode::Down | KeyCode::Right | KeyCode::Tab | KeyCode::Char('j'), _) => {
                            selected = (selected + 1) % options.len().max(1);
                        }
                        (KeyCode::Enter, _) => return Ok(Some(selected)),
                        _ => {}
                    },
                    _ => {}
                }
            }
        })();
        self.clear_panel();
        result
    }

    /// Открывает отменяемую панель `ask_user` для одного вопроса. Панель живёт
    /// в `Mode::Approval`, не перехватывает `stdin` в обход `Screen` и гарантированно
    /// очищается при `Drop`.
    pub fn begin_ask_question(
        self: &Arc<Self>,
        spec: &crate::ask_user::QuestionSpec,
        index: usize,
        total: usize,
    ) -> AskPanel {
        let size = terminal::size()
            .ok()
            .filter(|(w, h)| *w > 0 && *h > 0)
            .unwrap_or((80, 24));
        self.begin_ask_question_at_size(spec, index, total, size)
    }

    pub(crate) fn begin_ask_question_at_size(
        self: &Arc<Self>,
        spec: &crate::ask_user::QuestionSpec,
        index: usize,
        total: usize,
        size: (u16, u16),
    ) -> AskPanel {
        let header = if total > 1 {
            format!(
                "\nУточнение ({}/{}): {}",
                index + 1,
                total,
                ui::safe(&spec.question)
            )
        } else {
            format!("\nУточнение: {}", ui::safe(&spec.question))
        };
        let mut transcript_block = header;
        for (i, option) in spec.options.iter().enumerate() {
            transcript_block.push_str(&format!("\n  {}. {}", i + 1, ui::safe(option)));
        }
        transcript_block.push_str(&format!(
            "\n  {}. {}",
            spec.options.len() + 1,
            crate::ask_user::CUSTOM_OPTION_LABEL
        ));
        transcript_block.push_str("\n  (Не вводите пароли и API-ключи: ответ передаётся модели)");
        self.line(&transcript_block);
        self.change(|s| {
            s.scroll = 0;
            s.anchor = None;
            // Гарантируем смену эпохи между соседними вопросами одной пачки.
            s.panel = None;
            s.prompt = None;
            s.mode = Mode::Busy;
        });
        let mut options = spec.options.clone();
        options.push(crate::ask_user::CUSTOM_OPTION_LABEL.to_owned());
        let title = if total > 1 {
            format!("Уточнение ({}/{})", index + 1, total)
        } else {
            "Уточнение".to_owned()
        };
        let panel = AskPanel {
            screen: Arc::clone(self),
            title,
            question: ui::safe(&spec.question),
            options,
            selected: 0,
            option_hscroll: 0,
            custom_mode: false,
            draft: crate::terminal::Buffer::default(),
            warning: None,
            size: (size.0.max(1), size.1.max(1)),
        };
        panel.render_panel();
        panel
    }

    #[cfg(test)]
    pub(crate) fn test_screen() -> Arc<Self> {
        Self::new(Footer {
            model: "test-model".into(),
            provider: "custom".into(),
            effort: "auto".into(),
            permissions: "ask".into(),
            plan: false,
            context_chars: 0,
            context_limit: crate::state::CONTEXT_LIMIT,
            context_tokens: false,
            input_tokens: 0,
            output_tokens: 0,
            workspace: "project".into(),
        })
    }
    #[cfg(test)]
    pub(crate) fn push_queued_for_test(&self, text: impl Into<String>) {
        self.change(|s| s.queued.push_back(text.into()));
    }
    #[cfg(test)]
    pub(crate) fn set_draft_for_test(&self, text: impl Into<String>) {
        self.change(|s| s.draft.recall(&text.into()));
    }
    #[cfg(test)]
    pub(crate) fn history_text(&self) -> String {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .history
            .iter()
            .map(|entry| match entry {
                History::Welcome(w) => w
                    .rows(120)
                    .iter()
                    .map(markdown::Row::text)
                    .collect::<Vec<_>>()
                    .join("\n"),
                History::Plain(text) => text.clone(),
                History::Markdown(doc) => doc.source().trim_end_matches('\n').to_owned(),
                History::Detailed {
                    compact, expanded, ..
                } => {
                    if state.details_expanded {
                        expanded.clone()
                    } else {
                        compact.clone()
                    }
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub struct AskPanel {
    screen: Arc<Screen>,
    title: String,
    question: String,
    options: Vec<String>,
    selected: usize,
    option_hscroll: usize,
    custom_mode: bool,
    draft: crate::terminal::Buffer,
    warning: Option<String>,
    size: (u16, u16),
}

impl Drop for AskPanel {
    fn drop(&mut self) {
        self.screen.clear_panel();
    }
}

impl AskPanel {
    pub(crate) fn refresh(&self) {
        self.render_panel();
    }

    /// Неблокирующий или ограниченный по `timeout` шаг обработки событий панели.
    pub fn step(&mut self, timeout: Duration) -> io::Result<Option<crate::ask_user::AskOutcome>> {
        use crate::ask_user::{AskOutcome, MAX_ANSWER_CHARS};
        let mut wait = timeout;
        loop {
            let Some(event) = self.screen.event_timeout(wait)? else {
                return Ok(None);
            };
            wait = Duration::ZERO;
            match event {
                Event::Resize(w, h) => {
                    self.size = (w.max(1), h.max(1));
                    self.render_panel();
                }
                Event::Paste(pasted) if self.custom_mode => {
                    let piece = crate::ask_user::sanitize_paste(&pasted);
                    if !piece.is_empty() {
                        let total_chars = self.draft.text().chars().count() + piece.chars().count();
                        if total_chars > MAX_ANSWER_CHARS {
                            self.warning = Some(format!(
                                "Вставка отклонена ({total_chars} > {MAX_ANSWER_CHARS} симв.): сократите текст"
                            ));
                        } else {
                            self.draft.insert(&piece);
                            self.warning = None;
                        }
                        self.render_panel();
                    }
                }
                Event::Key(k) if k.kind != KeyEventKind::Release => {
                    if !self.custom_mode {
                        match (k.code, k.modifiers) {
                            (KeyCode::Char('c'), m) if m.contains(KeyModifiers::CONTROL) => {
                                return Ok(Some(AskOutcome::Interrupted));
                            }
                            (KeyCode::Esc, _) => return Ok(Some(AskOutcome::Dismissed)),
                            (KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k'), _) => {
                                self.selected = (self.selected + self.options.len() - 1)
                                    % self.options.len().max(1);
                                self.option_hscroll = 0;
                                self.render_panel();
                            }
                            (KeyCode::Down | KeyCode::Tab | KeyCode::Char('j'), _) => {
                                self.selected = (self.selected + 1) % self.options.len().max(1);
                                self.option_hscroll = 0;
                                self.render_panel();
                            }
                            (KeyCode::Left, _) => {
                                self.option_hscroll = self.option_hscroll.saturating_sub(6);
                                self.render_panel();
                            }
                            (KeyCode::Right, _) => {
                                let safe_opt = ui::safe(&self.options[self.selected]);
                                let count = safe_opt.graphemes(true).count();
                                if self.option_hscroll + 6 < count {
                                    self.option_hscroll += 6;
                                }
                                self.render_panel();
                            }
                            (KeyCode::Char(d @ '1'..='9'), m)
                                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                            {
                                let idx = (d as usize) - ('1' as usize);
                                if idx < self.options.len() {
                                    self.selected = idx;
                                    self.option_hscroll = 0;
                                    self.render_panel();
                                }
                            }
                            (KeyCode::Enter, _) => {
                                if self.selected + 1 == self.options.len() {
                                    self.custom_mode = true;
                                    self.warning = None;
                                    self.screen.bump_input_epoch();
                                    self.render_panel();
                                    return Ok(None);
                                }
                                return Ok(Some(AskOutcome::Selected(self.selected)));
                            }
                            _ => {}
                        }
                    } else {
                        match (k.code, k.modifiers) {
                            (KeyCode::Char('c'), m) if m.contains(KeyModifiers::CONTROL) => {
                                return Ok(Some(AskOutcome::Interrupted));
                            }
                            (KeyCode::Esc, _) => {
                                self.custom_mode = false;
                                self.warning = None;
                                self.screen.bump_input_epoch();
                                self.render_panel();
                                return Ok(None);
                            }
                            (KeyCode::Enter, m)
                                if !m.intersects(KeyModifiers::SHIFT | KeyModifiers::ALT) =>
                            {
                                let cleaned =
                                    crate::ask_user::normalize_inline_text(self.draft.text());
                                if cleaned.is_empty() {
                                    self.warning = Some(
                                        "Введите текст ответа или нажмите Esc для возврата".into(),
                                    );
                                    self.render_panel();
                                } else if cleaned.chars().count() > MAX_ANSWER_CHARS {
                                    self.warning = Some(format!(
                                        "Превышен лимит {MAX_ANSWER_CHARS} символов; сократите ответ"
                                    ));
                                    self.render_panel();
                                } else {
                                    return Ok(Some(AskOutcome::Custom(cleaned)));
                                }
                            }
                            (KeyCode::Enter, _) => {
                                if self.draft.text().chars().count() < MAX_ANSWER_CHARS {
                                    self.draft.insert(" ");
                                    self.warning = None;
                                } else {
                                    self.warning = Some(format!(
                                        "Лимит ответа — {MAX_ANSWER_CHARS} символов; сократите текст"
                                    ));
                                }
                                self.render_panel();
                            }
                            (KeyCode::Backspace, m) => {
                                if m.intersects(KeyModifiers::ALT | KeyModifiers::SUPER) {
                                    self.draft.delete_word();
                                } else {
                                    self.draft.backspace();
                                }
                                self.warning = None;
                                self.render_panel();
                            }
                            (KeyCode::Delete, _) => {
                                self.draft.delete();
                                self.warning = None;
                                self.render_panel();
                            }
                            (KeyCode::Left, m) => {
                                if m.intersects(KeyModifiers::ALT | KeyModifiers::CONTROL) {
                                    self.draft.left_word();
                                } else {
                                    self.draft.left();
                                }
                                self.render_panel();
                            }
                            (KeyCode::Right, m) => {
                                if m.intersects(KeyModifiers::ALT | KeyModifiers::CONTROL) {
                                    self.draft.right_word();
                                } else {
                                    self.draft.right();
                                }
                                self.render_panel();
                            }
                            (KeyCode::Home, _) => {
                                self.draft.home();
                                self.render_panel();
                            }
                            (KeyCode::End, _) => {
                                self.draft.end();
                                self.render_panel();
                            }
                            (KeyCode::Char('a'), m) if m.contains(KeyModifiers::CONTROL) => {
                                self.draft.home();
                                self.render_panel();
                            }
                            (KeyCode::Char('e'), m) if m.contains(KeyModifiers::CONTROL) => {
                                self.draft.end();
                                self.render_panel();
                            }
                            (KeyCode::Char('u'), m) if m.contains(KeyModifiers::CONTROL) => {
                                self.draft.clear();
                                self.warning = None;
                                self.render_panel();
                            }
                            (KeyCode::Char('w'), m) if m.contains(KeyModifiers::CONTROL) => {
                                self.draft.delete_word();
                                self.warning = None;
                                self.render_panel();
                            }
                            (KeyCode::Char('k'), m) if m.contains(KeyModifiers::CONTROL) => {
                                self.draft.kill_end();
                                self.warning = None;
                                self.render_panel();
                            }
                            (KeyCode::Char(ch), m)
                                if !m.intersects(KeyModifiers::CONTROL | KeyModifiers::SUPER) =>
                            {
                                let piece = crate::ask_user::sanitize_paste(&ch.to_string());
                                if !piece.is_empty() {
                                    if self.draft.text().chars().count() + piece.chars().count()
                                        > MAX_ANSWER_CHARS
                                    {
                                        self.warning = Some(format!(
                                            "Лимит ответа — {MAX_ANSWER_CHARS} символов; сократите текст"
                                        ));
                                    } else {
                                        self.draft.insert(&piece);
                                        self.warning = None;
                                    }
                                    self.render_panel();
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn render_panel(&self) {
        let cols = usize::from(self.size.0.saturating_sub(1)).max(12);
        let avail = usize::from(panel_height(self.size.1));
        let max_rows = if avail >= 5 { avail - 1 } else { avail.max(2) };
        let mut rows = Vec::new();
        let mut styles = Vec::new();
        let mut cursor = None;

        if !self.custom_mode {
            rows.push(format!("╭ {}: {}", self.title, self.question));
            styles.push(Paint::Border);

            let slots = max_rows.saturating_sub(2).max(1);
            let total_opts = self.options.len();
            let win_start = if total_opts <= slots {
                0
            } else {
                self.selected
                    .saturating_sub(slots / 2)
                    .min(total_opts - slots)
            };
            let win_end = (win_start + slots).min(total_opts);
            let inner_cols = cols.saturating_sub(4).max(4);
            for (index, option) in self
                .options
                .iter()
                .enumerate()
                .skip(win_start)
                .take(win_end - win_start)
            {
                let safe_opt = ui::safe(option);
                let shown = if index == self.selected && self.option_hscroll > 0 {
                    let tail: String = safe_opt.graphemes(true).skip(self.option_hscroll).collect();
                    format!("…{}", clip(&tail, inner_cols.saturating_sub(1)))
                } else {
                    clip(&safe_opt, inner_cols)
                };
                rows.push(format!(
                    "│ {} {}",
                    if index == self.selected { "›" } else { " " },
                    shown
                ));
                styles.push(if index == self.selected {
                    Paint::Selected
                } else {
                    Paint::Normal
                });
            }
            let hint = if cols >= 68 {
                "╰ ↑/↓ — выбор · Enter — подтвердить · Esc — отмена · не вводите ключи"
            } else {
                "╰ ↑/↓ · Enter · Esc · без ключей"
            };
            rows.push(hint.to_owned());
            styles.push(Paint::Muted);
        } else {
            rows.push(format!("╭ Свой ответ · {}: {}", self.title, self.question));
            styles.push(Paint::Border);

            let prefix = "│ › ";
            let prefix_cols = UnicodeWidthStr::width(prefix);
            let field_cols = cols.saturating_sub(prefix_cols + 1).max(4);
            let (visible, cursor_col) =
                horizontal_input_window(self.draft.text(), self.draft.cursor(), field_cols);
            let input_row = rows.len();
            rows.push(format!("{prefix}{visible}"));
            styles.push(Paint::Normal);
            cursor = Some((input_row, prefix_cols + cursor_col));

            if let Some(warn) = &self.warning
                && rows.len() + 1 < max_rows
            {
                rows.push(format!("│ ⚠ {}", ui::safe(warn)));
                styles.push(Paint::Error);
            }
            let hint = if cols >= 68 {
                "╰ Enter — отправить · Esc — к списку · до 400 симв., без ключей"
            } else {
                "╰ Enter · Esc · ≤400 · без ключей"
            };
            rows.push(hint.to_owned());
            styles.push(Paint::Muted);
        }

        self.screen.set_panel(Panel {
            rows,
            styles,
            cursor,
            mode: Mode::Approval,
        });
    }
}

pub(crate) fn horizontal_input_window(
    text: &str,
    cursor_byte: usize,
    max_cols: usize,
) -> (String, usize) {
    let before = ui::safe(&text[..cursor_byte.min(text.len())]);
    let after = ui::safe(&text[cursor_byte.min(text.len())..]);
    let mut items: Vec<(&str, usize)> = Vec::new();
    for g in before.graphemes(true) {
        items.push((g, UnicodeWidthStr::width(g).max(1)));
    }
    let cursor_idx = items.len();
    for g in after.graphemes(true) {
        items.push((g, UnicodeWidthStr::width(g).max(1)));
    }
    let mut start = 0usize;
    loop {
        let ellipsis = usize::from(start > 0);
        let before_cols: usize = items[start..cursor_idx].iter().map(|(_, w)| *w).sum();
        if ellipsis + before_cols <= max_cols || start >= cursor_idx {
            break;
        }
        start += 1;
    }
    let mut out = String::new();
    let mut used = 0usize;
    if start > 0 {
        out.push('…');
        used += 1;
    }
    let cursor_col = used
        + items[start..cursor_idx]
            .iter()
            .map(|(_, w)| *w)
            .sum::<usize>();
    for (g, w) in &items[start..] {
        if used + *w > max_cols {
            break;
        }
        out.push_str(g);
        used += *w;
    }
    (out, cursor_col.min(max_cols))
}

fn flat(text: &str) -> String {
    ui::safe(text).replace('\n', "\\n").replace('\t', "    ")
}
fn clip(text: &str, width: usize) -> String {
    let mut out = String::new();
    let mut cells = 0;
    for g in text.graphemes(true) {
        let w = UnicodeWidthStr::width(g);
        if cells + w > width {
            break;
        }
        out.push_str(g);
        cells += w;
    }
    out
}
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![String::new()];
    }
    let text = flat(text);
    let mut result = vec![];
    let mut row = String::new();
    let mut cells = 0;
    for g in text.graphemes(true) {
        let w = UnicodeWidthStr::width(g);
        if cells + w > width && !row.is_empty() {
            result.push(std::mem::take(&mut row));
            cells = 0;
        }
        if w <= width {
            row.push_str(g);
            cells += w;
        }
    }
    result.push(row);
    result
}
fn num(n: u64) -> String {
    crate::presentation::number(n)
}
fn compact_permission(permission: &str) -> String {
    permission
        .replace("sandbox: workspace-write+net", "sb:rw+net")
        .replace("sandbox: workspace-write", "sb:rw")
        .replace("sandbox: read-only+net", "sb:ro+net")
        .replace("sandbox: read-only", "sb:ro")
        .replace("sandbox: off", "sb:off")
        .replace("auto-edit + shell", "auto-edit+sh")
        .replace("ask + shell", "ask+sh")
}
fn required_status_width(footer: &Footer) -> usize {
    let mode = if footer.plan {
        "ПЛАН"
    } else {
        "РАБОТА"
    };
    UnicodeWidthStr::width(format!("{} · {} · {mode}", footer.effort, footer.permissions).as_str())
}
fn clip_tail(path: &str, max_width: usize) -> Option<String> {
    if UnicodeWidthStr::width(path) <= max_width {
        return Some(path.to_owned());
    }
    if max_width < 4 {
        return None;
    }
    let mut kept = Vec::new();
    let mut used = 1;
    for g in path.graphemes(true).rev() {
        let w = UnicodeWidthStr::width(g);
        if used + w > max_width {
            break;
        }
        used += w;
        kept.push(g);
    }
    if kept.is_empty() {
        return None;
    }
    kept.reverse();
    Some(format!("…{}", kept.concat()))
}
fn status(
    footer: &Footer,
    balance: &str,
    width: usize,
    scroll: usize,
    first_width: usize,
) -> Vec<(String, Paint)> {
    let permission = &footer.permissions;
    let mode = if footer.plan {
        "ПЛАН"
    } else {
        "РАБОТА"
    };
    let full_tail = format!(
        " · {} · {} · {} · {mode}",
        footer.provider, footer.effort, permission
    );
    let full_tail_width = UnicodeWidthStr::width(full_tail.as_str());
    let flat_model = flat(&footer.model);
    let narrow_tail = format!(" · {} · {} · {mode}", footer.effort, permission);
    let narrow_tail_width = UnicodeWidthStr::width(narrow_tail.as_str());
    let compact_effort = match footer.effort.as_str() {
        "thinking:on" => "on",
        "thinking:off" => "off",
        other => other,
    };
    let short_permission = compact_permission(permission);
    let full_without_model = format!(
        "{} · {} · {permission} · {mode}",
        footer.provider, footer.effort
    );
    let no_model = format!("{} · {} · {mode}", footer.effort, permission);
    let compact_no_model = format!("{compact_effort} · {permission} · {mode}");
    let compact_perm_with_effort = format!("{compact_effort} · {short_permission} · {mode}");
    let perm_and_mode = format!("{permission} · {mode}");
    let compact_perm_and_mode = format!("{short_permission} · {mode}");
    let mode_tail = format!(" · {mode}");
    let mode_tail_width = UnicodeWidthStr::width(mode_tail.as_str());
    let first = if first_width >= 54 && full_tail_width < first_width {
        let clipped = clip(&flat_model, first_width - full_tail_width);
        if clipped.is_empty() {
            full_without_model
        } else {
            format!("{clipped}{full_tail}")
        }
    } else if narrow_tail_width < first_width
        && !clip(&flat_model, first_width - narrow_tail_width).is_empty()
    {
        format!(
            "{}{narrow_tail}",
            clip(&flat_model, first_width - narrow_tail_width)
        )
    } else if UnicodeWidthStr::width(no_model.as_str()) <= first_width {
        no_model
    } else if UnicodeWidthStr::width(compact_no_model.as_str()) <= first_width {
        compact_no_model
    } else if UnicodeWidthStr::width(compact_perm_with_effort.as_str()) <= first_width {
        compact_perm_with_effort
    } else if UnicodeWidthStr::width(perm_and_mode.as_str()) <= first_width {
        perm_and_mode
    } else if UnicodeWidthStr::width(compact_perm_and_mode.as_str()) <= first_width {
        compact_perm_and_mode
    } else if mode_tail_width < first_width {
        format!(
            "{}{mode_tail}",
            clip(&short_permission, first_width - mode_tail_width)
        )
    } else {
        mode.into()
    };
    let percent = footer.context_percent();
    let filled = (percent.min(100) / 10).min(10);
    let meter = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));
    // Local servers: estimated tokens of the server context, not characters.
    let unit = if footer.context_tokens {
        format!(
            "~{}/{} ток.",
            num(footer.context_chars as u64),
            num(footer.context_limit as u64)
        )
    } else {
        "лок.".into()
    };
    let second = if width >= 78 {
        format!(
            "Контекст [{meter}] {percent}% {unit} · ↑{} ↓{} ток. · {}",
            num(footer.input_tokens),
            num(footer.output_tokens),
            if scroll == 0 {
                "PgUp/PgDn история".into()
            } else {
                format!("↑{scroll} · Ctrl+End вниз")
            }
        )
    } else {
        format!(
            "Контекст {percent}% {} · ↑{} ↓{}",
            if footer.context_tokens {
                "~ток."
            } else {
                "лок."
            },
            num(footer.input_tokens),
            num(footer.output_tokens)
        )
    };
    let second = if !balance.is_empty() && width >= 60 {
        format!("{balance} · {second}")
    } else {
        second
    };
    vec![
        (clip(&flat(&first), first_width), Paint::Normal),
        (clip(&second, width), Paint::Muted),
    ]
}
#[derive(Debug, Clone)]
struct Frame {
    prompt: Option<PromptRows>,
    rows: Vec<(String, Paint)>,
    rich_rows: BTreeMap<usize, markdown::Row>,
    selection_ranges: BTreeMap<usize, Range<usize>>,
    body_count: usize,
    cursor: Option<(usize, usize)>,
}
struct TranscriptRow {
    text: String,
    paint: Option<Paint>,
    rich: Option<markdown::Row>,
    wraps_previous: bool,
}

impl TranscriptRow {
    fn rich(row: markdown::Row) -> Self {
        Self {
            text: row.text(),
            paint: None,
            wraps_previous: row.wraps_previous,
            rich: Some(row),
        }
    }

    fn search_text(&self) -> &str {
        match &self.rich {
            Some(row) => &self.text[row.search_prefix..self.text.len() - row.search_suffix],
            None => &self.text,
        }
    }
}

fn append_wrapped(rows: &mut Vec<TranscriptRow>, text: &str, width: usize, paint: Option<Paint>) {
    rows.extend(
        wrap(text, width)
            .into_iter()
            .enumerate()
            .map(|(index, text)| TranscriptRow {
                text,
                paint,
                rich: None,
                wraps_previous: index > 0,
            }),
    );
}

fn transcript(s: &State, width: usize) -> Vec<TranscriptRow> {
    let mut rows = Vec::new();
    for entry in &s.history {
        match entry {
            History::Plain(text) => {
                append_wrapped(&mut rows, text, width, None);
            }
            History::Welcome(w) => rows.extend(w.rows(width).into_iter().map(TranscriptRow::rich)),
            History::Markdown(doc) => {
                rows.extend(doc.rows(width).iter().cloned().map(TranscriptRow::rich))
            }
            History::Detailed {
                compact, expanded, ..
            } => {
                let text = if s.details_expanded {
                    expanded
                } else {
                    compact
                };
                for line in text.split('\n') {
                    // Classify the host prefix before wrapping. A continuation
                    // inherits the stream color even if it starts with a symbol.
                    let paint = if line.starts_with(crate::presentation::DIAGNOSTIC_PREFIX) {
                        Paint::Diagnostic
                    } else if line.starts_with("  ● $ ") {
                        Paint::Border
                    } else if line.starts_with("  ⚠ ")
                        || (line.starts_with("  ↳ ") && line.contains("ошибка"))
                    {
                        Paint::Error
                    } else {
                        Paint::Muted
                    };
                    append_wrapped(&mut rows, line, width, Some(paint));
                }
            }
        }
    }
    if rows
        .last()
        .is_some_and(|row| row.text.is_empty() && row.rich.is_none())
        && rows.len() > 1
    {
        rows.pop();
    }
    rows
}

fn transcript_matches(rows: &[TranscriptRow], query: &str) -> Vec<usize> {
    let mut matches = Vec::new();
    let mut line = String::new();
    let mut starts = Vec::new();
    let mut start = 0;
    for (index, row) in rows.iter().enumerate() {
        starts.push(line.len());
        line.push_str(&row.search_text().to_lowercase());
        if rows.get(index + 1).is_some_and(|next| next.wraps_previous) {
            continue;
        }
        matches.extend(
            line.match_indices(query).map(|(offset, _)| {
                start + starts.partition_point(|&position| position <= offset) - 1
            }),
        );
        line.clear();
        starts.clear();
        start = index + 1;
    }
    matches.dedup();
    matches
}
fn busy_row(prefix: &str, text: &str, width: usize) -> String {
    let inner = width.saturating_sub(4 + UnicodeWidthStr::width(prefix));
    let shown = clip(&flat(text), inner);
    let padding = inner - UnicodeWidthStr::width(shown.as_str());
    format!("│ {prefix}{shown}{} │", " ".repeat(padding))
}

fn busy_panel(s: &State, width: u16, height: u16) -> (Panel, Option<PromptRows>) {
    let label = s
        .phase
        .as_ref()
        .map(|(label, since)| {
            let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            format!(
                "{} {label} · {:.1}s",
                spinner[(since.elapsed().as_millis() / 90 % 10) as usize],
                since.elapsed().as_secs_f64()
            )
        })
        .unwrap_or_else(|| {
            if s.mode == Mode::Busy {
                "Получаю ответ… · Esc — отменить".into()
            } else {
                "Готовлю поле ввода…".into()
            }
        });
    let (mut panel, mut prompt) =
        crate::terminal::busy_editor(&s.draft, &s.footer, width, height, &label);
    let room = usize::from(panel_height(height)).saturating_sub(panel.rows.len() + 1);
    if room > 0 && !s.queued.is_empty() {
        let cells = usize::from(width.saturating_sub(1));
        let action = if s.draft.buffer.text().is_empty() {
            "↑ вернуть"
        } else {
            "Enter добавить"
        };
        let mut queue = vec![busy_row(
            "",
            &format!("в очереди: {} · {action}", s.queued.len()),
            cells,
        )];
        let previews = (room - 1).min(3);
        for text in s
            .queued
            .iter()
            .skip(s.queued.len().saturating_sub(previews))
        {
            queue.push(busy_row("· ", &text.replace('\n', " ⏎ "), cells));
        }
        if let Some((row, _)) = &mut panel.cursor {
            *row += queue.len();
        }
        if let Some(prompt) = &mut prompt {
            prompt.top += queue.len();
        }
        panel
            .styles
            .splice(..0, std::iter::repeat_n(Paint::Muted, queue.len()));
        panel.rows.splice(..0, queue);
    }
    (panel, prompt)
}

fn compose(s: &State, width: u16, height: u16) -> Frame {
    let (mut panel, mut prompt) = match &s.panel {
        Some(panel) => (panel.clone(), s.prompt.clone()),
        None => busy_panel(s, width, height),
    };
    let width = usize::from(width.saturating_sub(1));
    let height = usize::from(height.max(1));
    let footer_count = footer_rows(height);
    let available = height.saturating_sub(footer_count);
    let panel_count = panel.rows.len().min(available);
    let panel_offset = panel.rows.len().saturating_sub(panel_count);
    let body_count = available.saturating_sub(panel_count);
    if let Some(input) = &mut prompt {
        if input.top < panel_offset {
            prompt = None;
        } else {
            input.top += body_count;
            input.top -= panel_offset;
        }
    }
    let mut rows = vec![(String::new(), Paint::Normal); height];
    let history = transcript(s, width);
    let mut rich_rows = BTreeMap::new();
    let mut selection_ranges = BTreeMap::new();
    let maximum = history.len().saturating_sub(body_count);
    let start = s
        .anchor
        .map(|a| a.min(maximum))
        .unwrap_or_else(|| maximum.saturating_sub(s.scroll.min(maximum)));
    let scroll = maximum.saturating_sub(start);
    for (i, row) in history.into_iter().skip(start).take(body_count).enumerate() {
        let TranscriptRow {
            text: line,
            rich: rich_row,
            paint,
            ..
        } = row;
        if s.search_row == Some(((width + 1) as u16, start + i)) {
            selection_ranges.insert(i, 0..UnicodeWidthStr::width(line.as_str()));
        }
        if let Some(row) = rich_row {
            rich_rows.insert(i, row);
            rows[i] = (line, Paint::Normal);
            continue;
        }
        let paint = if let Some(paint) = paint {
            paint
        } else if line.starts_with("❯")
            || line.starts_with("✦")
            || line.trim_start().starts_with('●')
        {
            Paint::Border
        } else if line.starts_with("! ") {
            Paint::ShellInput(0)
        } else if line.starts_with("✗") || line.starts_with("Ошибка") {
            Paint::Error
        } else if line.starts_with('✓') || line.starts_with('+') {
            Paint::Success
        } else {
            Paint::Normal
        };
        rows[i] = (line, paint);
    }
    for (i, line) in panel
        .rows
        .drain(..)
        .skip(panel_offset)
        .take(panel_count)
        .enumerate()
    {
        rows[body_count + i] = (
            clip(&flat(&line), width),
            panel
                .styles
                .get(panel_offset + i)
                .copied()
                .unwrap_or_default(),
        );
    }
    // Правая часть статус-строки: путь проекта (хвостом — видно, над чем
    // работаем) и версия; путь уступает место обязательным индикаторам слева.
    let version = if width >= 54 {
        let brand = format!("rcode {}", env!("CARGO_PKG_VERSION"));
        let brand_width = UnicodeWidthStr::width(brand.as_str());
        let path = flat(s.footer.workspace.trim());
        if path.is_empty() {
            brand
        } else {
            let max_first_width = width.saturating_sub(brand_width + 2);
            let reserved_left = required_status_width(&s.footer).min(max_first_width);
            let available_right = width.saturating_sub(reserved_left + 2);
            let max_right = available_right.min((width / 2).clamp(20, 64));
            let budget = max_right.saturating_sub(brand_width + 3);
            match clip_tail(&path, budget) {
                Some(shown) => format!("{shown} · {brand}"),
                None => brand,
            }
        }
    } else {
        format!("v{}", env!("CARGO_PKG_VERSION"))
    };
    let version_width = UnicodeWidthStr::width(version.as_str());
    let first_width = width
        .checked_sub(version_width)
        .map_or(width, |remaining| remaining.saturating_sub(2));
    // Keep interactive hints and progress visible when the context segment needs to shrink.
    let mut suffix = String::new();
    if let Some((current, limit)) = s.turn_step
        && width >= 28
    {
        suffix.push_str(&format!(" · шаг {current}/{limit}"));
    }
    if s.details_available && width >= 60 {
        suffix.push_str(match (s.details_expanded, width >= 90) {
            (true, true) => " · Ctrl+O свернуть вывод",
            (true, false) => " · Ctrl+O свернуть",
            (false, true) => " · Ctrl+O подробности",
            (false, false) => " · Ctrl+O детали",
        });
    }
    let context_width = width.saturating_sub(UnicodeWidthStr::width(suffix.as_str()));
    let status = status(
        &s.footer,
        &s.balance_label,
        context_width,
        scroll,
        first_width,
    );
    if footer_count == 2 {
        rows[height - 2] = status[0].clone();
        rows[height - 1] = (format!("{}{}", status[1].0.trim_end(), suffix), status[1].1);
    } else if footer_count == 1 {
        rows[height - 1] = status[0].clone();
    }
    if let Some(selection) = &s.selection
        && selection.size == ((width + 1) as u16, height as u16)
    {
        if let Some(origin) = selection.prompt_origin {
            // Выделение ввода не должно замораживать поток ответа.
            if let Some(input) = &prompt
                && input.lines == selection.value.rows
            {
                for i in 0..input.lines.len() {
                    if let Some(range) = selection.value.range(i) {
                        selection_ranges.insert(
                            input.top + i,
                            origin.column + range.start..origin.column + range.end,
                        );
                    }
                }
            }
        } else {
            for (i, row) in rows
                .iter_mut()
                .take(body_count.min(selection.snapshot.body_count))
                .enumerate()
            {
                *row = selection.snapshot.rows[i].clone();
                rich_rows.remove(&i);
                if let Some(rich) = selection.snapshot.rich_rows.get(&i) {
                    rich_rows.insert(i, rich.clone());
                }
                if let Some(range) = selection.value.range(i) {
                    selection_ranges.insert(i, range);
                }
            }
        }
    }
    if let Some(hint) = &s.copy_hint
        && footer_count == 2
    {
        rows[height - 2].0 = clip(&format!("{hint} · {}", rows[height - 2].0), width);
    }
    if footer_count > 0 && version_width <= width {
        let row = &mut rows[height - footer_count].0;
        let left = clip(row, first_width);
        let padding = width - UnicodeWidthStr::width(left.as_str()) - version_width;
        *row = format!("{left}{}{version}", " ".repeat(padding));
    }
    let cursor = panel.cursor.and_then(|(row, col)| {
        if row < panel_offset || row >= panel_offset + panel_count || width == 0 {
            None
        } else {
            Some((
                body_count + row - panel_offset,
                col.min(width.saturating_sub(1)),
            ))
        }
    });
    Frame {
        prompt,
        rows,
        rich_rows,
        selection_ranges,
        body_count,
        cursor,
    }
}
fn print_selected(
    out: &mut impl Write,
    text: &str,
    range: Option<&Range<usize>>,
    column: &mut usize,
) -> io::Result<()> {
    let Some(range) = range else {
        *column += UnicodeWidthStr::width(text);
        return queue!(out, Print(text));
    };
    let mut reversed = false;
    let mut run = String::new();
    for g in text.graphemes(true) {
        let size = UnicodeWidthStr::width(g);
        let selected = *column < range.end && *column + size > range.start;
        if selected != reversed {
            queue!(
                out,
                Print(&run),
                SetAttribute(if selected {
                    Attribute::Reverse
                } else {
                    Attribute::NoReverse
                })
            )?;
            run.clear();
            reversed = selected;
        }
        run.push_str(g);
        *column += size;
    }
    queue!(out, Print(run), SetAttribute(Attribute::NoReverse))
}
pub(crate) fn print_shell_input(
    out: &mut impl Write,
    text: &str,
    marker: usize,
    selection: Option<&Range<usize>>,
    column: &mut usize,
) -> io::Result<()> {
    let Some(command) = text.get(marker..).and_then(|tail| tail.strip_prefix('!')) else {
        return print_selected(out, text, selection, column);
    };
    print_selected(out, &text[..marker], selection, column)?;
    queue!(out, SetForegroundColor(Color::Red))?;
    print_selected(out, "!", selection, column)?;
    queue!(out, ResetColor)?;
    print_selected(out, command, selection, column)
}
fn print_approval_option(
    out: &mut impl Write,
    text: &str,
    span: (usize, usize),
    selection: Option<&Range<usize>>,
    column: &mut usize,
) -> io::Result<()> {
    let mut highlighted = false;
    for grapheme in text.graphemes(true) {
        let width = UnicodeWidthStr::width(grapheme);
        let selected = *column < span.1 && *column + width > span.0;
        if selected != highlighted {
            if selected {
                queue!(
                    out,
                    SetBackgroundColor(Color::DarkCyan),
                    SetForegroundColor(Color::White),
                    SetAttribute(Attribute::Bold)
                )?;
            } else {
                queue!(out, SetAttribute(Attribute::Reset), ResetColor)?;
            }
            highlighted = selected;
        }
        print_selected(out, grapheme, selection, column)?;
    }
    if highlighted {
        queue!(out, SetAttribute(Attribute::Reset), ResetColor)?;
    }
    Ok(())
}
fn render(frame: &Frame) -> io::Result<()> {
    let mut out = io::stdout();
    queue!(out, BeginSynchronizedUpdate, Hide)?;
    for (row, (text, paint)) in frame.rows.iter().enumerate() {
        let selection = frame.selection_ranges.get(&row);
        let mut column = 0;
        queue!(
            out,
            MoveTo(0, row as u16),
            SetAttribute(Attribute::Reset),
            ResetColor,
            Clear(ClearType::CurrentLine)
        )?;
        if let Some(rich_row) = frame.rich_rows.get(&row) {
            let color = std::env::var_os("NO_COLOR").is_none();
            for span in &rich_row.spans {
                queue!(out, SetAttribute(Attribute::Reset), ResetColor)?;
                if color {
                    if rich_row.code {
                        queue!(
                            out,
                            SetBackgroundColor(Color::AnsiValue(236)),
                            SetForegroundColor(Color::White)
                        )?;
                    }
                    match span.style.tone {
                        markdown::Tone::Accent | markdown::Tone::InlineCode => {
                            queue!(out, SetForegroundColor(Color::Cyan))?
                        }
                        markdown::Tone::Muted => queue!(out, SetForegroundColor(Color::Grey))?,
                        markdown::Tone::Palette(index) => {
                            queue!(out, SetForegroundColor(Color::AnsiValue(index)))?
                        }
                        markdown::Tone::Normal => {}
                    }
                }
                for (enabled, attribute) in [
                    (span.style.bold, Attribute::Bold),
                    (span.style.italic, Attribute::Italic),
                    (span.style.underline, Attribute::Underlined),
                    (span.style.strike, Attribute::CrossedOut),
                ] {
                    if enabled {
                        queue!(out, SetAttribute(attribute))?;
                    }
                }
                print_selected(&mut out, &span.text, selection, &mut column)?;
            }
            queue!(out, SetAttribute(Attribute::Reset), ResetColor)?;
            continue;
        }
        match paint {
            Paint::Border => queue!(out, SetForegroundColor(Color::Cyan))?,
            Paint::Muted => queue!(out, SetForegroundColor(Color::Grey))?,
            Paint::Diagnostic => queue!(out, SetForegroundColor(Color::Yellow))?,
            Paint::Selected => queue!(
                out,
                SetBackgroundColor(Color::DarkCyan),
                SetForegroundColor(Color::White)
            )?,
            Paint::SelectedOption { start, end } => {
                print_approval_option(&mut out, text, (*start, *end), selection, &mut column)?;
                queue!(out, SetAttribute(Attribute::Reset), ResetColor)?;
                continue;
            }
            Paint::Error => queue!(out, SetForegroundColor(Color::Red))?,
            Paint::Success => queue!(out, SetForegroundColor(Color::Green))?,
            Paint::ShellInput(marker) => {
                print_shell_input(&mut out, text, *marker, selection, &mut column)?;
                continue;
            }
            Paint::Normal => {}
        }
        print_selected(&mut out, text, selection, &mut column)?;
        queue!(out, ResetColor)?;
    }
    if let Some((row, col)) = frame.cursor {
        queue!(out, MoveTo(col as u16, row as u16), Show)?;
    }
    queue!(out, EndSynchronizedUpdate)?;
    out.flush()
}
fn history_viewport_rows(s: &State, width: u16, height: u16) -> usize {
    let height = height.max(1) as usize;
    let available = height.saturating_sub(footer_rows(height));
    let panel = s
        .panel
        .as_ref()
        .map_or_else(
            || busy_panel(s, width, height as u16).0.rows.len(),
            |p| p.rows.len(),
        )
        .min(available);
    available.saturating_sub(panel)
}
fn maximum_scroll(s: &State, width: u16, height: u16) -> usize {
    let body = history_viewport_rows(s, width, height);
    let width = width.saturating_sub(1) as usize;
    let mut lines = s
        .history
        .iter()
        .map(|entry| match entry {
            History::Welcome(w) => w.rows(width).len(),
            History::Plain(text) => wrap(text, width).len(),
            History::Markdown(doc) => doc.rows(width).len(),
            History::Detailed {
                compact, expanded, ..
            } => {
                let text = if s.details_expanded {
                    expanded
                } else {
                    compact
                };
                text.split('\n').map(|line| wrap(line, width).len()).sum()
            }
        })
        .sum::<usize>();
    if s.history.back().is_some_and(History::is_empty) && lines > 1 {
        lines -= 1;
    }
    lines.saturating_sub(body)
}
fn request_copy(screen: &Screen, state: &mut State) {
    let Some(selection) = &state.selection else {
        return;
    };
    let text = selection.value.text();
    if text.is_empty() {
        return;
    }
    state.copy_hint = Some(if text.len() > 128 * 1024 {
        "Слишком большое выделение: выберите меньший фрагмент".into()
    } else if screen.clipboard_tx.try_send(text).is_ok() {
        "Копирую выделение…".into()
    } else {
        "Копирование занято; повторите Ctrl+C".into()
    });
}
fn has_selected_text(state: &State) -> bool {
    state
        .selection
        .as_ref()
        .is_some_and(|selection| !selection.value.text().is_empty())
}
fn route(screen: &Screen, event: Event) {
    if matches!(&event, Event::Mouse(m) if m.kind == MouseEventKind::Moved) {
        return;
    }
    let size = terminal::size()
        .ok()
        .filter(|(w, h)| *w > 0 && *h > 0)
        .unwrap_or((80, 24));
    route_at_size(screen, event, size);
}
fn route_at_size(screen: &Screen, event: Event, (width, height): (u16, u16)) {
    let mut deliver = true;
    let target;
    let epoch;
    {
        let mut s = screen.state.lock().unwrap_or_else(|e| e.into_inner());
        let defer_to_editor = s.mode == Mode::Picker && s.picker_cancelled;
        if s.mode == Mode::Picker
            && !matches!(&event, Event::Key(k) if (k.code==KeyCode::Esc && s.selection.is_some()) || (k.code==KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) && has_selected_text(&s)))
            && matches!(&event,Event::Key(k)if k.kind!=KeyEventKind::Release&&(k.code==KeyCode::Esc||(k.code==KeyCode::Char('c')&&k.modifiers.contains(KeyModifiers::CONTROL))))
        {
            s.picker_cancelled = true;
        }

        let is_scroll = matches!(
            &event,
            Event::Mouse(crossterm::event::MouseEvent {
                kind: MouseEventKind::ScrollUp | MouseEventKind::ScrollDown,
                ..
            }) | Event::Resize(_, _)
                | Event::Key(KeyEvent {
                    code: KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home | KeyCode::End,
                    ..
                })
        );
        if is_scroll {
            let max = maximum_scroll(&s, width, height);
            s.scroll = s
                .anchor
                .map(|a| max.saturating_sub(a))
                .unwrap_or(s.scroll.min(max));
        }
        let step = |state: &State| {
            history_viewport_rows(state, width, height)
                .min(usize::from(height / 2))
                .max(1)
        };
        match &event {
            Event::Key(k) if k.kind != KeyEventKind::Release => {
                let copy = has_selected_text(&s)
                    && k.code == KeyCode::Char('c')
                    && k.modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::SUPER);
                if copy {
                    request_copy(screen, &mut s);
                    deliver = false;
                } else if s.selection.is_some() && k.code == KeyCode::Esc {
                    s.selection = None;
                    s.copy_hint = None;
                    deliver = false;
                } else {
                    s.selection = None;
                    s.copy_hint = None;
                    if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('o') {
                        if s.details_available {
                            s.details_expanded = !s.details_expanded;
                        }
                        deliver = s.search_active;
                    } else if s.mode == Mode::Busy
                        && (k.code == KeyCode::Esc
                            || (k.code == KeyCode::Char('c')
                                && k.modifiers.contains(KeyModifiers::CONTROL)))
                    {
                        s.cancel.cancel();
                        s.phase = Some(("Прерываю…".into(), Instant::now()));
                        deliver = false;
                    } else if s.mode != Mode::Picker && k.code == KeyCode::PageUp {
                        s.scroll = s.scroll.saturating_add(step(&s)).min(100_000);
                        deliver = false;
                    } else if s.mode != Mode::Picker && k.code == KeyCode::PageDown {
                        s.scroll = s.scroll.saturating_sub(step(&s));
                        deliver = false;
                    } else if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::End
                    {
                        s.scroll = 0;
                        deliver = false;
                    } else if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Home
                    {
                        s.scroll = 100_000;
                        deliver = false;
                    } else if s.mode == Mode::Busy {
                        deliver = false;
                        if k.code == KeyCode::Up
                            && k.modifiers.is_empty()
                            && s.draft.buffer.text().is_empty()
                            && let Some(text) = s.queued.pop_back()
                        {
                            s.draft.recall(&text);
                        } else {
                            let state = &mut *s;
                            if let Some(Input::Submit(text)) =
                                state.draft.key(*k, &state.input_history)
                            {
                                if !text.trim().is_empty() {
                                    state.queued.push_back(text);
                                }
                                state.draft.recall("");
                            }
                        }
                    }
                }
            }
            Event::Mouse(m) => {
                match m.kind {
                    MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                        s.selection = None;
                        s.copy_hint = None;
                        if s.mode == Mode::Picker {
                            let code = if m.kind == MouseEventKind::ScrollUp {
                                KeyCode::Up
                            } else {
                                KeyCode::Down
                            };
                            let _ = screen.tx.send(Ok(Inbound {
                                event: Event::Key(KeyEvent::new(code, KeyModifiers::NONE)),
                                mode: s.mode,
                                epoch: s.input_epoch,
                            }));
                        } else if m.kind == MouseEventKind::ScrollUp {
                            s.scroll = s.scroll.saturating_add(3).min(100_000);
                        } else {
                            s.scroll = s.scroll.saturating_sub(3);
                        }
                    }
                    MouseEventKind::Down(MouseButton::Left) => {
                        s.selection = None;
                        s.copy_hint = None;
                        let frame = compose(&s, width, height);
                        if !m.modifiers.contains(KeyModifiers::SHIFT) {
                            let point = Point {
                                row: m.row.into(),
                                column: m.column.into(),
                            };
                            s.selection = TextSelection::start(frame, point, (width, height));
                        }
                    }
                    MouseEventKind::Drag(MouseButton::Left)
                    | MouseEventKind::Up(MouseButton::Left) => {
                        if let Some(selection) = &mut s.selection
                            && selection.value.dragging
                        {
                            selection.drag(Point {
                                row: m.row.into(),
                                column: m.column.into(),
                            });
                            if m.kind == MouseEventKind::Up(MouseButton::Left) {
                                selection.value.dragging = false;
                                if selection.value.text().is_empty() {
                                    s.selection = None;
                                } else {
                                    request_copy(screen, &mut s);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                deliver = false;
            }
            Event::Resize(_, _) => {
                s.selection = None;
                s.copy_hint = None;
            }
            Event::Paste(text) => {
                s.selection = None;
                s.copy_hint = None;
                if s.mode == Mode::Busy {
                    deliver = false;
                    s.draft.paste(text);
                }
            }
            _ => {}
        }
        if is_scroll {
            let max = maximum_scroll(&s, width, height);
            s.scroll = s.scroll.min(max);
            s.anchor = if s.scroll == 0 {
                None
            } else {
                Some(max - s.scroll)
            };
        }
        target = if defer_to_editor || s.mode == Mode::Transition || s.mode == Mode::Busy {
            Mode::Editor
        } else {
            s.mode
        };
        epoch = s.input_epoch;
        s.generation = s.generation.wrapping_add(1);
        screen.wake.notify_all();
    }
    if deliver {
        let _ = screen.tx.send(Ok(Inbound {
            event,
            mode: target,
            epoch,
        }));
    }
}
pub fn start(footer: Footer) -> Result<SessionGuard> {
    if current().is_some() {
        bail!("Терминальный экран уже открыт");
    }
    let screen = Screen::new(footer);
    terminal::enable_raw_mode()?;
    if let Err(e) = execute!(
        io::stdout(),
        EnterAlternateScreen,
        ENABLE_EXTENDED_KEYS,
        EnableBracketedPaste,
        EnableMouseCapture,
        Hide,
        Clear(ClearType::All)
    ) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            DisableMouseCapture,
            DisableBracketedPaste,
            DISABLE_EXTENDED_KEYS,
            Show,
            LeaveAlternateScreen
        );
        return Err(e.into());
    }
    *active().lock().unwrap_or_else(|e| e.into_inner()) = Some(screen.clone());
    let mut guard = SessionGuard {
        screen: screen.clone(),
        workers: vec![],
    };
    // Initialize the shared event source before a temporary readline form can
    // install its own signal handlers. Poll preserves any pending raw input;
    // the guard restores the terminal if initialization fails.
    #[cfg(unix)]
    event::poll(Duration::ZERO)?;
    let draw = screen.clone();
    guard.workers.push(
        thread::Builder::new()
            .name("rcode-screen".into())
            .spawn(move || {
                let mut generation = 0;
                let mut size = (0, 0);
                let mut tick = Instant::now();
                loop {
                    {
                        let s = draw.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.stop {
                            break;
                        }
                        let _ = draw
                            .wake
                            .wait_timeout(s, Duration::from_millis(35))
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    let _io = draw.io.lock().unwrap_or_else(|e| e.into_inner());
                    let s = draw.state.lock().unwrap_or_else(|e| e.into_inner());
                    if s.stop {
                        break;
                    }
                    if s.suspended > 0 {
                        continue;
                    }
                    let new_size = terminal::size().unwrap_or((80, 24));
                    let animated = s.phase.is_some() && tick.elapsed() > Duration::from_millis(90);
                    if s.generation != generation || new_size != size || animated {
                        let frame = compose(&s, new_size.0, new_size.1);
                        generation = s.generation;
                        size = new_size;
                        drop(s);
                        if render(&frame).is_err() {
                            break;
                        }
                        tick = Instant::now();
                    }
                }
            })?,
    );
    let clipboard = screen.clone();
    let receiver = screen
        .clipboard_rx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("clipboard receiver");
    guard.workers.push(
        thread::Builder::new()
            .name("rcode-clipboard".into())
            .spawn(move || {
                loop {
                    if clipboard
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .stop
                    {
                        break;
                    }
                    let text = match receiver.recv_timeout(Duration::from_millis(50)) {
                        Ok(text) => text,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    let native = crate::clipboard::copy_local(&text);
                    let _io = clipboard.io.lock().unwrap_or_else(|e| e.into_inner());
                    {
                        let s = clipboard.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.stop {
                            break;
                        }
                        if s.suspended > 0 {
                            continue;
                        }
                    }
                    let hint = if native {
                        "Скопировано"
                    } else if execute!(io::stdout(), CopyToClipboard::to_clipboard_from(text))
                        .is_ok()
                    {
                        "Выделение передано в буфер терминала"
                    } else {
                        "Не удалось скопировать; используйте Shift + выделение"
                    };
                    clipboard.change(|s| s.copy_hint = Some(hint.into()));
                }
            })?,
    );
    let input = screen.clone();
    guard.workers.push(
        thread::Builder::new()
            .name("rcode-input".into())
            .spawn(move || {
                loop {
                    {
                        let _io = input.io.lock().unwrap_or_else(|e| e.into_inner());
                        let s = input.state.lock().unwrap_or_else(|e| e.into_inner());
                        if s.stop {
                            break;
                        }
                        let suspended = s.suspended > 0;
                        drop(s);
                        if !suspended {
                            match event::poll(Duration::from_millis(15)) {
                                Ok(true) => match event::read() {
                                    Ok(e) => route(&input, e),
                                    Err(e) => {
                                        let _ = input.tx.send(Err(e));
                                        break;
                                    }
                                },
                                Ok(false) => {}
                                Err(e) => {
                                    let _ = input.tx.send(Err(e));
                                    break;
                                }
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            })?,
    );
    Ok(guard)
}
impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut was_suspended = false;
        self.screen.change(|s| {
            was_suspended = s.suspended > 0;
            s.stop = true;
            s.cancel.cancel();
        });
        for t in self.workers.drain(..) {
            let _ = t.join();
        }
        let _io = self.screen.io.lock().unwrap_or_else(|e| e.into_inner());
        *active().lock().unwrap_or_else(|e| e.into_inner()) = None;
        if !was_suspended {
            let _ = execute!(io::stdout(), DISABLE_EXTENDED_KEYS);
        }
        let _ = execute!(
            io::stdout(),
            EndSynchronizedUpdate,
            DisableMouseCapture,
            DisableBracketedPaste,
            ResetColor,
            Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
        let _ = io::stdout().flush();
    }
}
pub fn suspend() -> Result<Suspended> {
    let Some(screen) = current() else {
        return Ok(Suspended { screen: None });
    };
    {
        let _io = screen.io.lock().unwrap_or_else(|e| e.into_inner());
        let mut s = screen.state.lock().unwrap_or_else(|e| e.into_inner());
        s.suspended += 1;
        if s.suspended == 1 {
            let result = (|| -> io::Result<()> {
                execute!(
                    io::stdout(),
                    DisableMouseCapture,
                    DisableBracketedPaste,
                    DISABLE_EXTENDED_KEYS,
                    ResetColor,
                    Show,
                    LeaveAlternateScreen
                )?;
                terminal::disable_raw_mode()
            })();
            if let Err(error) = result {
                s.suspended = 0;
                let _ = terminal::enable_raw_mode();
                let _ = execute!(
                    io::stdout(),
                    EnterAlternateScreen,
                    ENABLE_EXTENDED_KEYS,
                    EnableBracketedPaste,
                    EnableMouseCapture,
                    Hide
                );
                s.generation = s.generation.wrapping_add(1);
                screen.wake.notify_all();
                return Err(error.into());
            }
        }
    }
    Ok(Suspended {
        screen: Some(screen),
    })
}
impl Drop for Suspended {
    fn drop(&mut self) {
        if let Some(screen) = &self.screen {
            let _io = screen.io.lock().unwrap_or_else(|e| e.into_inner());
            let mut s = screen.state.lock().unwrap_or_else(|e| e.into_inner());
            s.suspended = s.suspended.saturating_sub(1);
            if s.suspended == 0 && !s.stop {
                let _ = terminal::enable_raw_mode();
                let _ = execute!(
                    io::stdout(),
                    EnterAlternateScreen,
                    ENABLE_EXTENDED_KEYS,
                    EnableBracketedPaste,
                    EnableMouseCapture,
                    Hide,
                    Clear(ClearType::All)
                );
                s.generation = s.generation.wrapping_add(1);
                screen.wake.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_meter_uses_the_footer_budget_unit() {
        let mut footer = Footer {
            model: "m".into(),
            provider: "local".into(),
            effort: "auto".into(),
            permissions: "ask".into(),
            plan: false,
            context_chars: 90_000,
            context_limit: crate::state::CONTEXT_LIMIT,
            context_tokens: false,
            input_tokens: 0,
            output_tokens: 0,
            workspace: "project".into(),
        };
        let cloud = status(&footer, "", 120, 0, 120)[1].0.clone();
        assert!(cloud.contains("50% лок."), "{cloud}");
        footer.context_tokens = true;
        footer.context_limit = 20_000;
        footer.context_chars = 5_000;
        let local = status(&footer, "", 120, 0, 120)[1].0.clone();
        assert!(local.contains("25% ~5.0k/20.0k ток."), "{local}");
        assert!(status(&footer, "", 60, 0, 60)[1].0.contains("~ток."));
    }

    #[test]
    fn narrow_footer_preserves_thinking_permissions_and_mode_without_clipping() {
        let screen = Screen::test_screen();
        {
            let mut state = screen.state.lock().unwrap();
            state.footer = Footer {
                model: "Qwen3.8-27B-MLX-8bit".into(),
                provider: "local".into(),
                effort: "thinking:off".into(),
                permissions: "ask".into(),
                plan: false,
                context_chars: 5_000,
                context_limit: 32_768,
                context_tokens: true,
                input_tokens: 100,
                output_tokens: 20,
                workspace: "/Users/operator/very/long/nested/workspace/path/project".into(),
            };
        }
        for cols in [60u16, 80, 140] {
            for plan in [false, true] {
                let expected_mode = if plan { "ПЛАН" } else { "РАБОТА" };
                for (effort, short_effort) in [
                    ("auto", "auto"),
                    ("thinking:on", "on"),
                    ("thinking:off", "off"),
                ] {
                    for (perms, short_perms) in [
                        ("ask", "ask"),
                        ("full-access", "full-access"),
                        ("auto-edit + shell", "auto-edit+sh"),
                        ("ask · sandbox: workspace-write", "ask · sb:rw"),
                        (
                            "auto-edit + shell · sandbox: workspace-write+net",
                            "auto-edit+sh · sb:rw+net",
                        ),
                    ] {
                        let mut state = screen.state.lock().unwrap();
                        state.footer.plan = plan;
                        state.footer.effort = effort.into();
                        state.footer.permissions = perms.into();
                        let frame = compose(&state, cols, 24);
                        let line = &frame.rows[22].0;
                        let has_perms = line.contains(&format!(" · {perms} · {expected_mode} "))
                            || line.contains(&format!(" · {short_perms} · {expected_mode} "));
                        assert!(
                            has_perms,
                            "cols={cols} plan={plan} effort={effort} perms={perms} clipped: {line:?}"
                        );
                        let has_effort = line.contains(effort)
                            || line.starts_with(&format!("{short_effort} · "));
                        assert!(
                            has_effort,
                            "cols={cols} plan={plan} effort={effort} perms={perms} lost effort: {line:?}"
                        );
                        assert!(
                            !line.starts_with(" · "),
                            "cols={cols} dangling separator: {line:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn wrapped_command_rows_keep_their_stream_style() {
        let screen = Screen::test_screen();
        screen.detailed_line(
            "  ● $ test\n    └ ● stdout\n    │ diagnostic text that wraps\n  ↳ exit 1 · ошибка",
            "",
        );
        let state = screen.state.lock().unwrap();
        let rows = transcript(&state, 20);
        assert_eq!(rows[0].paint, Some(Paint::Border));
        assert_eq!(rows[1].paint, Some(Paint::Muted));
        assert_eq!(rows[2].paint, Some(Paint::Diagnostic));
        assert_eq!(rows[3].paint, Some(Paint::Diagnostic));
        assert!(rows[3].wraps_previous);
        assert_eq!(rows[4].paint, Some(Paint::Error));
    }

    #[test]
    fn control_o_toggles_only_the_rendered_tool_details() {
        let screen = Screen::test_screen();
        screen.detailed_line(
            "↳ run_command · exit 2 · ошибка",
            "↳ run_command · exit 2 · ошибка\n    │ Подтвердите действие флагом --yes",
        );
        assert!(!screen.history_text().contains("--yes"));
        {
            let state = screen.state.lock().unwrap();
            let frame = compose(&state, 140, 28);
            assert!(frame.rows.last().unwrap().0.contains("Ctrl+O подробности"));
        }
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL)),
        );
        assert!(screen.history_text().contains("--yes"));
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL)),
        );
        assert!(!screen.history_text().contains("--yes"));
    }

    #[test]
    fn approval_preview_styles_only_the_typed_command_block() {
        let screen = Screen::test_screen();
        let preview = crate::ui::ApprovalPreview::shell(
            "Каталог: \"/tmp/**`path**\\nnext\"\nСведения: первая\nвторая\nКоманда:".into(),
            "echo **literal** `ticks`".into(),
            "Предупреждение: **plain**\nне сливать с командой".into(),
        );
        screen.append_approval_preview(&preview);
        let state = screen.state.lock().unwrap();
        let frame = compose(&state, 120, 30);
        for expected in [
            "Каталог: \"/tmp/**`path**\\nnext\"",
            "Сведения: первая",
            "вторая",
            "Команда:",
            "Предупреждение: **plain**",
            "не сливать с командой",
        ] {
            let Some((index, _)) = frame
                .rows
                .iter()
                .enumerate()
                .find(|(_, (line, _))| line == expected)
            else {
                panic!("missing plain metadata row {expected:?}");
            };
            assert!(
                !frame.rich_rows.contains_key(&index),
                "metadata parsed as Markdown"
            );
        }
        let code_rows = frame
            .rich_rows
            .values()
            .filter(|row| row.code)
            .collect::<Vec<_>>();
        assert!(
            !code_rows.is_empty(),
            "typed command was not rendered as a code block"
        );
        assert!(
            code_rows
                .iter()
                .any(|row| row.text().contains("echo **literal** `ticks`"))
        );
    }

    #[test]
    fn expanded_receipt_wraps_long_rows_without_omitting_retained_lines() {
        let screen = Screen::test_screen();
        let long_line = format!("BEGIN{}END", "x".repeat(500));
        let retained_lines = (0..101)
            .map(|index| format!("retained-{index:03}"))
            .collect::<Vec<_>>()
            .join("\n");
        screen.detailed_line("compact receipt", &format!("{long_line}\n{retained_lines}"));
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL)),
        );
        let displayed = screen.history_text();
        assert!(displayed.contains(&long_line));
        assert!(displayed.contains("retained-000"));
        assert!(displayed.contains("retained-100"));
        let state = screen.state.lock().unwrap();
        let frame = compose(&state, 80, 140);
        let lines = frame
            .rows
            .iter()
            .map(|(line, _)| line.as_str())
            .collect::<Vec<_>>();
        assert!(lines.iter().any(|line| line.starts_with("BEGIN")));
        assert!(lines.iter().any(|line| line.ends_with("END")));
        assert!(lines.iter().any(|line| line.contains("retained-100")));
    }

    fn route(screen: &Screen, event: Event) {
        // Match compose's test viewport instead of reading the host console size.
        route_at_size(screen, event, (80, 24));
    }

    #[test]
    fn shell_input_colors_only_its_marker_and_preserves_selection_columns() {
        let text = "│   !printf '🦀 !' │";
        let marker = text.find('!').unwrap();
        let mut output = Vec::new();
        let mut column = 0;
        print_shell_input(&mut output, text, marker, None, &mut column).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(
            output,
            format!(
                "│   {}!{}printf '🦀 !' │",
                SetForegroundColor(Color::Red),
                ResetColor
            )
        );
        if std::env::var_os("NO_COLOR").is_none() {
            assert!(output.contains("\u{1b}[38;5;9m!\u{1b}[0m"));
        }
        assert_eq!(column, UnicodeWidthStr::width(text));

        let mut output = Vec::new();
        let mut column = 0;
        print_shell_input(&mut output, text, marker, Some(&(4..11)), &mut column).unwrap();
        assert_eq!(column, UnicodeWidthStr::width(text));
        assert!(String::from_utf8(output).unwrap().contains("printf"));
    }

    #[test]
    fn manual_shell_transcript_marks_the_prefix_without_coloring_other_output() {
        let screen = Screen::test_screen();
        screen.line("! printf 'привет'");
        screen.line("обычный вывод ! внутри строки");
        let state = screen.state.lock().unwrap();
        let frame = compose(&state, 80, 24);
        assert!(frame.rows.iter().any(|(line, paint)| {
            line == "! printf 'привет'" && *paint == Paint::ShellInput(0)
        }));
        assert!(frame.rows.iter().any(|(line, paint)| {
            line == "обычный вывод ! внутри строки" && *paint == Paint::Normal
        }));
    }

    fn editor() -> Panel {
        Panel {
            rows: vec!["╭ rcode".into(), "│ ".into(), "╰────".into()],
            styles: vec![Paint::Border, Paint::Normal, Paint::Border],
            cursor: Some((1, 2)),
            mode: Mode::Editor,
        }
    }
    #[test]
    fn clearing_selection_inside_a_picker_does_not_consume_future_picker_input() {
        let screen = Screen::test_screen();
        screen.line("History text");
        screen.set_panel(Panel {
            mode: Mode::Picker,
            ..editor()
        });
        for (kind, column) in [
            (MouseEventKind::Down(MouseButton::Left), 0),
            (MouseEventKind::Drag(MouseButton::Left), 7),
        ] {
            route(
                &screen,
                Event::Mouse(crossterm::event::MouseEvent {
                    kind,
                    column,
                    row: 0,
                    modifiers: KeyModifiers::NONE,
                }),
            );
        }
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        );
        let state = screen.state.lock().unwrap();
        assert!(state.selection.is_none());
        assert!(
            !state.picker_cancelled,
            "Esc cleared selection, so the picker must remain live"
        );
        drop(state);
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        );
        assert!(matches!(screen.event().unwrap(), Event::Key(k) if k.code==KeyCode::Enter));
    }
    #[test]
    fn an_empty_mouse_gesture_does_not_block_control_c_cancellation() {
        for release in [false, true] {
            let screen = Screen::test_screen();
            screen.line("abc");
            screen.busy("Waiting");
            let token = CancellationToken::new();
            screen.bind_cancel(token.clone());
            let mouse = |kind, column| {
                route(
                    &screen,
                    Event::Mouse(crossterm::event::MouseEvent {
                        kind,
                        column,
                        row: 0,
                        modifiers: KeyModifiers::NONE,
                    }),
                )
            };
            mouse(MouseEventKind::Down(MouseButton::Left), 15);
            if release {
                mouse(MouseEventKind::Drag(MouseButton::Left), 30);
                mouse(MouseEventKind::Up(MouseButton::Left), 30);
            }
            route(
                &screen,
                Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            );
            assert!(
                token.is_cancelled(),
                "empty gesture (release={release}) must not intercept Ctrl+C"
            );
        }
    }
    #[test]
    fn selected_response_stays_stable_while_streaming_and_footer_keeps_updating() {
        let screen = Screen::test_screen();
        screen.set_panel(editor());
        screen.append_markdown("```rust\nlet value = 1;\n```\n");
        route(
            &screen,
            Event::Mouse(crossterm::event::MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 2,
                row: 1,
                modifiers: KeyModifiers::NONE,
            }),
        );
        route(
            &screen,
            Event::Mouse(crossterm::event::MouseEvent {
                kind: MouseEventKind::Drag(MouseButton::Left),
                column: 16,
                row: 1,
                modifiers: KeyModifiers::NONE,
            }),
        );
        let before = compose(&screen.state.lock().unwrap(), 80, 24).rows;
        screen.append_markdown("\nNEW_STREAM_CONTENT");
        screen.usage(321, 45);
        let during = compose(&screen.state.lock().unwrap(), 80, 24);
        assert_eq!(before[..19], during.rows[..19]);
        assert!(during.rows[23].0.contains("↑321 ↓45"));
        assert_eq!(
            screen
                .state
                .lock()
                .unwrap()
                .selection
                .as_ref()
                .unwrap()
                .value
                .text(),
            "let value = 1;"
        );
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        );
        let after = compose(&screen.state.lock().unwrap(), 80, 24);
        assert!(
            after
                .rows
                .iter()
                .any(|row| row.0.contains("NEW_STREAM_CONTENT"))
        );
    }
    #[test]
    fn footer_is_on_last_rows_and_editor_cursor_above_it() {
        for (w, h) in [(80, 24), (140, 28), (36, 10)] {
            let screen = Screen::test_screen();
            screen.set_panel(editor());
            screen.line("Welcome");
            let s = screen.state.lock().unwrap();
            let frame = compose(&s, w, h);
            assert_eq!(frame.rows.len(), h as usize);
            assert!(frame.rows[h as usize - 1].0.contains("Контекст"));
            assert!(frame.rows[h as usize - 2].0.contains("ask"));
            let version = if w >= 55 {
                format!("rcode {}", env!("CARGO_PKG_VERSION"))
            } else {
                format!("v{}", env!("CARGO_PKG_VERSION"))
            };
            assert!(frame.rows[h as usize - 2].0.ends_with(&version));
            assert_eq!(
                UnicodeWidthStr::width(frame.rows[h as usize - 2].0.as_str()),
                w as usize - 1
            );
            assert_eq!(frame.cursor.unwrap().0, h as usize - 4);
            assert_eq!(frame.rows[0].0, "Welcome");
            drop(s);
            screen.change(|s| {
                s.copy_hint = Some("Скопировано · очень длинное уведомление".repeat(10))
            });
            let frame = compose(&screen.state.lock().unwrap(), w, h);
            assert!(frame.rows[h as usize - 2].0.ends_with(&version));
        }
    }

    #[test]
    fn balance_updates_preserve_input_and_reject_previous_provider_results() {
        let screen = Screen::test_screen();
        screen.set_panel(editor());
        let old = screen.begin_balance();
        let current = screen.begin_balance();
        screen.set_balance(current, "Баланс $12.34".into());
        screen.set_balance(old, "Баланс $999.00".into());
        let s = screen.state.lock().unwrap();
        for width in [80, 140] {
            let frame = compose(&s, width, 28);
            assert!(frame.rows[27].0.contains("Баланс $12.34"));
            assert!(frame.rows[27].0.contains("Контекст"));
            assert!(!frame.rows.iter().any(|row| row.0.contains("999.00")));
            assert_eq!(frame.cursor.unwrap().0, 24);
            assert!(frame.rows[26].0.ends_with(env!("CARGO_PKG_VERSION")));
        }
    }
    #[test]
    fn stream_and_busy_never_overwrite_footer() {
        let screen = Screen::test_screen();
        screen.busy("Ожидаю API");
        for i in 0..100 {
            screen.line(&format!("line {i}"));
        }
        screen.append("partial");
        let s = screen.state.lock().unwrap();
        let frame = compose(&s, 80, 24);
        assert!(frame.rows[23].0.contains("Контекст"));
        assert!(frame.rows[..19].iter().any(|r| r.0 == "partial"));
        assert!(frame.rows[19].0.contains("Ожидаю API"));
        assert_eq!(frame.cursor, Some((20, 2)));
    }
    #[test]
    fn history_scroll_and_unicode_resize_preserve_anchors() {
        let screen = Screen::test_screen();
        screen.set_panel(editor());
        for i in 0..100 {
            screen.line(&format!("Строка {i} 世界"));
        }
        screen.change(|s| s.scroll = 50);
        for (w, h) in [(80, 24), (36, 10), (4, 3), (1, 1), (140, 28)] {
            let s = screen.state.lock().unwrap();
            let f = compose(&s, w, h);
            assert_eq!(f.rows.len(), h as usize);
            for row in &f.rows {
                assert!(UnicodeWidthStr::width(row.0.as_str()) <= w.saturating_sub(1) as usize);
            }
            if h >= 6 {
                assert!(f.rows[h as usize - 1].0.contains("Контекст"));
            }
        }
        assert!(screen.history_text().contains("Строка 0"));
    }
    #[test]
    fn busy_keyboard_cancels_but_menu_control_c_is_delivered() {
        let screen = Screen::test_screen();
        let token = CancellationToken::new();
        screen.bind_cancel(token.clone());
        screen.busy("run");
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        );
        assert!(token.is_cancelled());
        let token = CancellationToken::new();
        screen.bind_cancel(token.clone());
        screen.set_panel(Panel {
            mode: Mode::Picker,
            ..editor()
        });
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        );
        assert!(!token.is_cancelled());
        assert!(matches!(screen.event().unwrap(), Event::Key(_)));
    }
    #[test]
    fn control_sequences_are_data_not_terminal_commands() {
        let screen = Screen::test_screen();
        screen.line("x\x1b[2J\x1b]0;bad\x07\u{202e}");
        let f = compose(&screen.state.lock().unwrap(), 80, 24);
        assert!(
            f.rows.iter().all(|r| !r.0.contains('\x1b')
                && !r.0.contains('\x07')
                && !r.0.contains('\u{202e}'))
        );
    }
    #[test]
    fn scrolling_down_after_home_moves_immediately() {
        let screen = Screen::test_screen();
        screen.set_panel(editor());
        for i in 0..100 {
            screen.line(&format!("line {i}"));
        }
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Home, KeyModifiers::CONTROL)),
        );
        let before = compose(&screen.state.lock().unwrap(), 80, 24).rows[0]
            .0
            .clone();
        assert_eq!(before, "line 0");
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE)),
        );
        let after = compose(&screen.state.lock().unwrap(), 80, 24).rows[0]
            .0
            .clone();
        assert_ne!(after, before);
    }
    #[test]
    fn reading_history_stays_in_place_during_streaming() {
        let screen = Screen::test_screen();
        screen.set_panel(editor());
        for i in 0..100 {
            screen.line(&format!("line {i}"));
        }
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE)),
        );
        let before = compose(&screen.state.lock().unwrap(), 80, 24).rows[0]
            .0
            .clone();
        screen.line("incoming answer");
        let after = compose(&screen.state.lock().unwrap(), 80, 24).rows[0]
            .0
            .clone();
        assert_eq!(after, before);
    }
    #[test]
    fn transition_keystrokes_survive_without_approving_later_dialogs() {
        let screen = Screen::test_screen();
        screen.set_panel(Panel {
            mode: Mode::Picker,
            ..editor()
        });
        screen.clear_panel();
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE)),
        );
        screen.set_panel(Panel {
            mode: Mode::Approval,
            ..editor()
        });
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE)),
        );
        assert_eq!(
            screen.event().unwrap(),
            Event::Key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE))
        );
        screen.clear_panel();
        screen.set_panel(editor());
        assert_eq!(
            screen.event().unwrap(),
            Event::Key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE))
        );
    }
    #[test]
    fn keys_after_picker_cancel_are_kept_even_before_cancel_is_consumed() {
        let screen = Screen::test_screen();
        screen.set_panel(Panel {
            mode: Mode::Picker,
            ..editor()
        });
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        );
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE)),
        );
        assert_eq!(
            screen.event_timeout(Duration::from_millis(10)).unwrap(),
            Some(Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)))
        );
        screen.clear_panel();
        screen.set_panel(editor());
        route(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE)),
        );
        assert_eq!(
            screen.event().unwrap(),
            Event::Key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE))
        );
        assert_eq!(
            screen.event_timeout(Duration::ZERO).unwrap(),
            Some(Event::Key(KeyEvent::new(
                KeyCode::Char('x'),
                KeyModifiers::NONE
            )))
        );
        assert_eq!(
            screen.event_timeout(Duration::from_millis(1)).unwrap(),
            None
        );
    }

    #[test]
    fn ask_panel_handles_custom_unicode_paste_limits_escape_and_burst_epochs() {
        use crate::ask_user::{AskOutcome, MAX_ANSWER_CHARS, QuestionSpec};

        let screen = Screen::test_screen();
        let q1 = QuestionSpec {
            question: "Какой движок хранения выбрать?".into(),
            options: vec!["SQLite (Рекомендуется)".into(), "PostgreSQL".into()],
        };
        let q2 = QuestionSpec {
            question: "Включить ли строгий режим?".into(),
            options: vec!["Да (Рекомендуется)".into(), "Нет".into()],
        };

        // Question 1: navigate to "Свой вариант…", send a double-Enter burst,
        // paste multiline Unicode, test >400 char rejection without truncation,
        // test double-Esc burst returning to list (preserving draft), then submit custom.
        let mut p1 = screen.begin_ask_question_at_size(&q1, 0, 2, (80, 24));
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)),
            (80, 24),
        );
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)),
            (80, 24),
        );
        // Burst: two Enters queued before step() runs!
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (80, 24),
        );
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (80, 24),
        );
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        // Second Enter from burst was discarded by epoch bump; custom mode is open without warning.
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        assert!(p1.custom_mode && p1.warning.is_none());

        // Multiline paste normalizes newlines to spaces and does NOT auto-submit.
        route_at_size(
            &screen,
            Event::Paste("Привет 👩🏽‍💻\nвторая строка".into()),
            (80, 24),
        );
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        assert_eq!(p1.draft.text(), "Привет 👩🏽‍💻 вторая строка");

        // Oversized paste (>400 chars) is rejected with warning and keeps existing draft intact.
        route_at_size(
            &screen,
            Event::Paste("ы".repeat(MAX_ANSWER_CHARS)),
            (80, 24),
        );
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        assert!(p1.warning.as_deref().unwrap().contains("Вставка отклонена"));
        assert_eq!(p1.draft.text(), "Привет 👩🏽‍💻 вторая строка");

        // Burst of two Esc keys in custom mode returns to list WITHOUT dismissing the whole question!
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            (80, 24),
        );
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            (80, 24),
        );
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        assert!(!p1.custom_mode);
        assert_eq!(p1.draft.text(), "Привет 👩🏽‍💻 вторая строка");

        // Re-enter custom mode (draft still preserved!) and submit with a burst of two Enters.
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (80, 24),
        );
        assert_eq!(p1.step(Duration::ZERO).unwrap(), None);
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (80, 24),
        );
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (80, 24),
        );
        assert_eq!(
            p1.step(Duration::ZERO).unwrap(),
            Some(AskOutcome::Custom("Привет 👩🏽‍💻 вторая строка".into()))
        );
        drop(p1);
        assert!(screen.state.lock().unwrap().panel.is_none());

        // Question 2: trailing Enter from Q1's burst must NOT auto-confirm Q2!
        let mut p2 = screen.begin_ask_question_at_size(&q2, 1, 2, (80, 24));
        assert_eq!(p2.step(Duration::ZERO).unwrap(), None);
        // Ctrl+C returns Interrupted.
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            (80, 24),
        );
        assert_eq!(
            p2.step(Duration::ZERO).unwrap(),
            Some(AskOutcome::Interrupted)
        );
    }

    #[test]
    fn ask_panel_preserves_footer_and_cursor_bounds_on_narrow_36x10_screen() {
        use crate::ask_user::QuestionSpec;

        let screen = Screen::test_screen();
        let long_opt = format!("{} ХВОСТ_ВИДЕН", "👩🏽‍💻".repeat(10));
        let long_question = "Какой профиль деплоя ЧАСТЬ_1 выбрать для стенда ЧАСТЬ_2 с учётом квот ЧАСТЬ_3 и окна миграции ЧАСТЬ_4 сегодня?";
        let spec = QuestionSpec {
            question: long_question.into(),
            options: vec![
                long_opt,
                "Второй вариант".into(),
                "Третий вариант".into(),
                "Четвёртый вариант".into(),
            ],
        };
        let mut panel = screen.begin_ask_question_at_size(&spec, 0, 1, (36, 10));
        assert!(screen.history_text().contains("ХВОСТ_ВИДЕН"));
        assert!(
            screen
                .history_text()
                .contains("Не вводите пароли и API-ключи")
        );

        let frame = compose(&screen.state.lock().unwrap(), 36, 10);
        assert!(frame.rows[8].0.contains("auto · ask"));
        assert!(frame.rows[9].0.contains("Контекст"));
        assert!(
            frame
                .rows
                .iter()
                .any(|(text, _)| text.contains("без ключей")),
            "{:?}",
            frame.rows
        );
        // Selected row gets Paint::Selected.
        assert!(
            frame
                .rows
                .iter()
                .any(|(_, paint)| *paint == Paint::Selected)
        );

        // Stepping PageUp on 36x10 must expose EVERY wrapped transcript row in the viewport without skipping a single line.
        let expected_rows: Vec<String> = transcript(&screen.state.lock().unwrap(), 35)
            .into_iter()
            .map(|row| row.text)
            .filter(|line| !line.is_empty())
            .collect();
        assert!(expected_rows.len() >= 10, "{expected_rows:?}");
        let mut seen_rows: std::collections::HashSet<String> = frame.rows[..frame.body_count]
            .iter()
            .map(|(line, _)| line.clone())
            .collect();
        for _ in 0..20 {
            route_at_size(
                &screen,
                Event::Key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE)),
                (36, 10),
            );
            let f = compose(&screen.state.lock().unwrap(), 36, 10);
            for (line, _) in &f.rows[..f.body_count] {
                seen_rows.insert(line.clone());
            }
        }
        for expected in &expected_rows {
            assert!(
                seen_rows.contains(expected),
                "PageUp on 36x10 skipped transcript line {expected:?}; seen={seen_rows:?}"
            );
        }
        let joined_transcript = expected_rows.join("");
        for marker in [
            "ЧАСТЬ_1",
            "ЧАСТЬ_2",
            "ЧАСТЬ_3",
            "ЧАСТЬ_4",
            "Не вводите пароли",
        ] {
            assert!(joined_transcript.contains(marker));
        }

        // Horizontal scroll on ZWJ-expanded option reaches the full tail ("ХВОСТ_ВИДЕН") on 36x10.
        let mut seen_option_text = String::new();
        for _ in 0..20 {
            route_at_size(
                &screen,
                Event::Key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE)),
                (36, 10),
            );
            assert_eq!(panel.step(Duration::ZERO).unwrap(), None);
            let scrolled = compose(&screen.state.lock().unwrap(), 36, 10);
            for (text, paint) in &scrolled.rows {
                if *paint == Paint::Selected {
                    seen_option_text.push_str(text);
                    seen_option_text.push('\n');
                }
            }
        }
        assert!(
            seen_option_text.contains("ХВОСТ") && seen_option_text.contains("ИДЕН"),
            "{seen_option_text}"
        );

        // Switch to custom mode on 36x10 and paste 60 Cyrillic chars: cursor stays in bounds and hint warns about keys!
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE)),
            (36, 10),
        );
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (36, 10),
        );
        assert_eq!(panel.step(Duration::ZERO).unwrap(), None);
        route_at_size(
            &screen,
            Event::Paste(
                "длинный пользовательский ответ для узкого терминала тридцать шесть".into(),
            ),
            (36, 10),
        );
        assert_eq!(panel.step(Duration::ZERO).unwrap(), None);
        let custom_frame = compose(&screen.state.lock().unwrap(), 36, 10);
        assert!(
            custom_frame
                .rows
                .iter()
                .any(|(text, _)| text.contains("без ключей")),
            "{:?}",
            custom_frame.rows
        );
        let (cursor_row, cursor_col) = custom_frame.cursor.expect("visible input cursor");
        assert!(
            cursor_row < 8 && cursor_col < 35,
            "cursor=({cursor_row}, {cursor_col})"
        );
        assert!(custom_frame.rows[9].0.contains("Контекст"));
    }

    #[test]
    fn transcript_search_finds_paths_across_wraps_and_restores_scroll_on_cancel() {
        let screen = Screen::test_screen();
        screen.line("обычный текст /каталог/длинное-имя/файл.rs");
        screen.append_markdown("```text\n/каталог/длинное-имя/файл.rs\n```\n");
        let width = 16;
        let search = screen.transcript_search();
        assert_eq!(
            search.update("КАТАЛОГ/ДЛИННОЕ-ИМЯ/ФАЙЛ.RS", 0, width),
            (0, 2)
        );
        let latest = screen.state.lock().unwrap().search_row.unwrap().1;
        assert_eq!(
            search.update("КАТАЛОГ/ДЛИННОЕ-ИМЯ/ФАЙЛ.RS", 1, width),
            (1, 2)
        );
        assert!(screen.state.lock().unwrap().search_row.unwrap().1 < latest);
        drop(search);
        let state = screen.state.lock().unwrap();
        assert!(state.anchor.is_none());
        assert!(state.search_row.is_none());
    }

    #[test]
    fn busy_queue_previews_recent_entries_above_the_footer() {
        let screen = Screen::test_screen();
        for text in ["первое", "второе", "третье", "!команда\nпродолжение"]
        {
            screen.push_queued_for_test(text);
        }
        let state = screen.state.lock().unwrap();
        let frame = compose(&state, 36, 10);
        assert!(
            frame
                .rows
                .iter()
                .any(|(row, _)| row.contains("в очереди: 4 · ↑ вернуть"))
        );
        assert!(
            frame
                .rows
                .iter()
                .any(|(row, _)| row.contains("!команда ⏎ продолжение"))
        );
        assert!(!frame.rows.iter().any(|(row, _)| row.contains("первое")));
        assert!(frame.rows[9].0.contains("Контекст"));
    }

    #[test]
    fn busy_queue_recall_uses_only_an_empty_draft_and_removes_only_the_tail() {
        let screen = Screen::test_screen();
        screen.push_queued_for_test("первое уточнение");
        screen.push_queued_for_test("последнее уточнение");
        screen.set_draft_for_test("другой черновик");
        let up = Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        route_at_size(&screen, up.clone(), (80, 24));
        assert_eq!(
            screen.state.lock().unwrap().draft.buffer.text(),
            "другой черновик"
        );
        screen.set_draft_for_test("");
        route_at_size(&screen, up, (80, 24));
        assert_eq!(
            screen.state.lock().unwrap().draft.buffer.text(),
            "последнее уточнение"
        );
        assert_eq!(screen.take_queue(), ["первое уточнение"]);
        assert_eq!(screen.take_composer().buffer.text(), "последнее уточнение");
        assert!(screen.take_composer().buffer.text().is_empty());
    }

    #[test]
    fn steer_queue_preserves_draft_fifo_commands_and_image_attachments() {
        assert!(is_steerable_user_text("уточни обработку ошибок"));
        assert!(is_steerable_user_text(
            "/Users/colinfrl/work/rcode/src/lib.rs проверь этот файл"
        ));
        assert!(!is_steerable_user_text("   \n\t "));
        assert!(!is_steerable_user_text("!cargo test"));
        assert!(!is_steerable_user_text("/compact"));
        assert!(!is_steerable_user_text("/btw почему так?"));
        assert!(!is_steerable_user_text("/rstack:review"));
        assert!(!is_steerable_user_text("/attach screen.png"));
        assert!(!is_steerable_user_text("./screen.png"));
        assert!(!is_steerable_user_text(
            "посмотри /Users/me/Desktop/shot.png пожалуйста"
        ));

        let screen = Screen::test_screen();
        screen.set_draft_for_test("недопечатанный черновик");
        screen.push_queued_for_test("   ");
        screen.push_queued_for_test("первое уточнение");
        screen.push_queued_for_test("/compact");
        screen.push_queued_for_test("после команды");

        let claim = screen.claim_steer_next().unwrap();
        assert_eq!(claim.text(), "первое уточнение");
        assert!(screen.claim_steer_next().is_none());
        drop(claim);
        let claim = screen.claim_steer_next().unwrap();
        assert_eq!(claim.text(), "первое уточнение");
        claim.commit();

        // Команды сохраняют порядок, черновик остаётся в редакторе.
        assert!(screen.claim_steer_next().is_none());
        assert_eq!(screen.take_queue(), ["/compact", "после команды"]);
        assert_eq!(
            screen.take_composer().buffer.text(),
            "недопечатанный черновик"
        );
    }

    #[test]
    fn busy_enter_queues_only_the_text_submitted_by_the_user() {
        let screen = Screen::test_screen();
        screen.busy("модель отвечает");
        assert_eq!(screen.state.lock().unwrap().mode, Mode::Busy);

        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Char('п'), KeyModifiers::NONE)),
            (80, 24),
        );
        assert_eq!(screen.state.lock().unwrap().draft.buffer.text(), "п");

        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            (80, 24),
        );

        let state = screen.state.lock().unwrap();
        assert!(state.draft.buffer.text().is_empty());
        assert_eq!(state.queued.iter().collect::<Vec<_>>(), vec!["п"]);
    }

    #[test]
    fn busy_input_survives_modal_and_handoff_without_implicit_submit() {
        let screen = Screen::test_screen();
        screen.busy("Думаю");
        let size = (80, 24);
        let key = |code| {
            route_at_size(
                &screen,
                Event::Key(KeyEvent::new(code, KeyModifiers::NONE)),
                size,
            )
        };
        route_at_size(&screen, Event::Paste("abc\r\nде".into()), size);
        key(KeyCode::Left);
        screen.set_panel(Panel {
            mode: Mode::Approval,
            ..editor()
        });
        key(KeyCode::Enter);
        assert!(matches!(screen.event().unwrap(), Event::Key(_)));
        screen.clear_panel();
        key(KeyCode::Char('ж'));
        assert!(screen.take_queue().is_empty());
        let state = screen.take_composer();
        assert_eq!(state.buffer.text(), "abc\nдже");
        assert_eq!(state.buffer.cursor(), "abc\nдж".len());
        key(KeyCode::Char('!'));
        screen.set_panel(editor());
        assert!(matches!(screen.event().unwrap(), Event::Key(k) if k.code == KeyCode::Char('!')));
    }

    #[test]
    fn busy_history_crosses_multiline_entries_and_restores_cursor_after_handoff() {
        let screen = Screen::test_screen();
        let history = Arc::new(vec!["первый".to_owned(), "две\nстроки".to_owned()]);
        screen.set_input_history(history.clone());
        screen.busy("Думаю");
        let key = |code| {
            route_at_size(
                &screen,
                Event::Key(KeyEvent::new(code, KeyModifiers::NONE)),
                (80, 24),
            )
        };
        screen.set_draft_for_test("кот");
        key(KeyCode::Left);
        key(KeyCode::Up);
        key(KeyCode::Up);
        assert!(screen.take_queue().is_empty());
        let mut state = screen.take_composer();
        assert_eq!(state.buffer.text(), "первый");
        for expected in ["две\nстроки", "кот"] {
            assert_eq!(
                state.key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), &history),
                None
            );
            assert_eq!(state.buffer.text(), expected);
        }
        assert_eq!(state.buffer.cursor(), "ко".len());
    }

    #[test]
    fn busy_queue_cannot_recall_an_entry_while_it_is_claimed_for_steering() {
        let screen = Screen::test_screen();
        screen.push_queued_for_test("одно уточнение");
        let claim = screen.claim_steer_next().unwrap();
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)),
            (80, 24),
        );
        assert!(screen.state.lock().unwrap().draft.buffer.text().is_empty());
        drop(claim);
        assert_eq!(screen.take_queue(), ["одно уточнение"]);
    }

    #[test]
    fn busy_queue_recalled_draft_consumes_paste_once() {
        let screen = Screen::test_screen();
        screen.push_queued_for_test("вернуть");
        route_at_size(
            &screen,
            Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)),
            (80, 24),
        );
        route_at_size(&screen, Event::Paste(" вставку\r\n".into()), (80, 24));
        assert!(screen.take_queue().is_empty());
        assert_eq!(screen.take_composer().buffer.text(), "вернуть вставку\n");
        screen.set_panel(editor());
        assert!(screen.event_timeout(Duration::ZERO).unwrap().is_none());
    }
}
