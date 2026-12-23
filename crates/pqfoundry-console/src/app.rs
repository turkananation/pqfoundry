//! Pure application state and reducer.
//!
//! Every input, including keyboard events and scripted commands, folds into
//! this state. The TUI, the plain renderer, and the JSON renderer all read the
//! same [`App`], so the terminal is only a skin over the headless model.
//!
//! The ceremony itself is owned by [`crate::ceremony::CeremonySession`],
//! which drives `pqfoundry_ceremony::CeremonyCoordinator`; this module never
//! re-implements a transition, quorum count, policy check, or audit link.

use std::path::PathBuf;

use pqfoundry_ceremony::{CeremonyState, Error};

use crate::ceremony::{CeremonySession, CeremonySpec, error_kind};
use crate::command::{self, Command};
use crate::device::DeviceModel;
use crate::headless::custody_json;
use crate::view::{CeremonyView, Event, EventKind, short_digest};

/// Rows moved by one PageUp/PageDown press.
pub const PAGE_ROWS: usize = 10;

/// Terminal-independent key input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Key {
    /// A printable character.
    Char(char),
    /// Ctrl-C.
    CtrlC,
    /// Return.
    Enter,
    /// Escape.
    Escape,
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
    /// Home.
    Home,
    /// End.
    End,
    /// Anything else.
    Other,
}

/// Side effect requested by a key press.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Nothing to do.
    None,
    /// Leave the console.
    Quit,
    /// Redraw without another event.
    Redraw,
}

/// The bottom input line, when one is open.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Prompt {
    /// Free-form command line.
    Command(String),
    /// Typed digest prefix for `execute`.
    Execute(String),
}

impl Prompt {
    /// Returns the prompt label.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Command(_) => "command",
            Self::Execute(_) => "execute digest prefix",
        }
    }

    /// Returns the edited buffer.
    #[must_use]
    pub fn buffer(&self) -> &str {
        match self {
            Self::Command(buffer) | Self::Execute(buffer) => buffer,
        }
    }

    fn buffer_mut(&mut self) -> &mut String {
        match self {
            Self::Command(buffer) | Self::Execute(buffer) => buffer,
        }
    }
}

/// A pending yes/no confirmation for an irreversible action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Confirm {
    /// `finalize` the ceremony.
    Finalize,
    /// Mark the ceremony rejected.
    Reject,
}

impl Confirm {
    /// Returns the question shown in the footer.
    #[must_use]
    pub const fn question(self) -> &'static str {
        match self {
            Self::Finalize => "finalize ceremony? y = confirm, n = cancel",
            Self::Reject => "reject ceremony? y = confirm, n = cancel",
        }
    }
}

/// Pane targeted by scrolling keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Focus {
    /// Approvals table.
    Approvals,
    /// Audit chain table.
    Audit,
    /// Typed events.
    Events,
}

impl Focus {
    /// Returns the next pane in cycle order.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Approvals => Self::Audit,
            Self::Audit => Self::Events,
            Self::Events => Self::Approvals,
        }
    }

    /// Returns the pane label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Approvals => "approvals",
            Self::Audit => "audit",
            Self::Events => "events",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Scroll {
    approvals: usize,
    audit: usize,
    events: usize,
}

/// Complete console state.
pub struct App {
    session: Option<CeremonySession>,
    view: CeremonyView,
    device: DeviceModel,
    events: Vec<Event>,
    next_event: u64,
    capacity: usize,
    prompt: Option<Prompt>,
    confirm: Option<Confirm>,
    focus: Focus,
    scroll: Scroll,
    help: bool,
    message: Option<String>,
    export_path: PathBuf,
    last_export: Option<String>,
    failures: u64,
}

impl App {
    /// Creates an empty console state.
    #[must_use]
    pub fn new(export_path: PathBuf, capacity: usize) -> Self {
        let device = DeviceModel::new();
        Self {
            session: None,
            view: CeremonyView {
                device: device.view(),
                ..CeremonyView::default()
            },
            device,
            events: Vec::new(),
            next_event: 0,
            capacity: capacity.max(1),
            prompt: None,
            confirm: None,
            focus: Focus::Approvals,
            scroll: Scroll::default(),
            help: false,
            message: None,
            export_path,
            last_export: None,
            failures: 0,
        }
    }

    /// Creates a display-only app from a prebuilt view.
    ///
    /// Used by embedding tools and render tests that need a state the live
    /// coordinator cannot reach (for example a tampered audit chain).
    #[must_use]
    pub fn from_view(view: CeremonyView, export_path: PathBuf) -> Self {
        let mut app = Self::new(export_path, 1);
        app.view = view;
        app
    }

    /// Returns the derived pane view.
    #[must_use]
    pub const fn view(&self) -> &CeremonyView {
        &self.view
    }

    /// Returns the typed events, oldest first.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Returns the open prompt, if any.
    #[must_use]
    pub const fn prompt(&self) -> Option<&Prompt> {
        self.prompt.as_ref()
    }

    /// Returns the pending confirmation, if any.
    #[must_use]
    pub const fn confirm(&self) -> Option<Confirm> {
        self.confirm
    }

    /// Returns the focused pane.
    #[must_use]
    pub const fn focus(&self) -> Focus {
        self.focus
    }

    /// Returns `true` while the help overlay is open.
    #[must_use]
    pub const fn help_open(&self) -> bool {
        self.help
    }

    /// Returns the latest status message.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Returns the last export path written.
    #[must_use]
    pub fn last_export(&self) -> Option<&str> {
        self.last_export.as_deref()
    }

    /// Returns `true` when any scripted or interactive command failed.
    #[must_use]
    pub const fn had_failure(&self) -> bool {
        self.failures > 0
    }

    /// Returns the process exit code: nonzero after a failed command.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        if self.failures > 0 { 1 } else { 0 }
    }

    /// Returns the scroll offset of one pane.
    #[must_use]
    pub const fn scroll_offset(&self, focus: Focus) -> usize {
        match focus {
            Focus::Approvals => self.scroll.approvals,
            Focus::Audit => self.scroll.audit,
            Focus::Events => self.scroll.events,
        }
    }

    /// Parses and applies one command line, returning success.
    pub fn run_line(&mut self, line: &str) -> bool {
        match command::parse(line) {
            Ok(command) => self.apply(command),
            Err(error) => {
                self.fail_text(&format!("command: {error}"));
                self.refresh();
                false
            }
        }
    }

    /// Applies one parsed command, returning success.
    pub fn apply(&mut self, command: Command) -> bool {
        let before = self.failures;
        match command {
            Command::Create {
                threshold,
                total,
                max_rejections,
                serial,
                epoch,
            } => self.create(threshold, total, max_rejections, serial, epoch),
            Command::Begin => self.begin(),
            Command::Submit { path } => self.submit_file(&path),
            Command::Paste { record } => {
                self.submit_record(&record);
            }
            Command::Finalize { confirm } => self.finalize(confirm),
            Command::Execute { prefix } => self.execute(&prefix),
            Command::Reject { confirm } => self.reject(confirm),
            Command::Verify => self.verify_audit(),
            Command::Export { path } => self.export(path.as_deref()),
            Command::Help => self.help = true,
        }
        self.refresh();
        self.failures == before
    }

    /// Handles one key press and returns the requested side effect.
    pub fn handle_key(&mut self, key: Key) -> Action {
        if self.help {
            return match key {
                Key::Char('q') | Key::CtrlC => Action::Quit,
                Key::Char('?') | Key::Escape => {
                    self.help = false;
                    Action::Redraw
                }
                _ => Action::None,
            };
        }
        if self.confirm.is_some() {
            return self.handle_confirm(key);
        }
        if self.prompt.is_some() {
            return self.handle_prompt(key);
        }
        match key {
            Key::Char('q') | Key::CtrlC => Action::Quit,
            Key::Char(':') => self.open_prompt(Prompt::Command(String::new())),
            Key::Char('c') => self.open_prompt(Prompt::Command("create t=2 n=3 ".to_owned())),
            Key::Char('b') => self.run_key_command(Command::Begin),
            Key::Char('s') => self.open_prompt(Prompt::Command("submit ".to_owned())),
            Key::Char('p') => self.open_prompt(Prompt::Command("paste ".to_owned())),
            Key::Char('f') => self.open_confirm(Confirm::Finalize),
            Key::Char('x') => self.open_prompt(Prompt::Execute(String::new())),
            Key::Char('r') => self.open_confirm(Confirm::Reject),
            Key::Char('v') => self.run_key_command(Command::Verify),
            Key::Char('e') => self.run_key_command(Command::Export { path: None }),
            Key::Char('?') => {
                self.help = true;
                Action::Redraw
            }
            Key::Tab => {
                self.focus = self.focus.next();
                Action::Redraw
            }
            Key::Up => self.scroll_by(false, 1),
            Key::Down => self.scroll_by(true, 1),
            Key::PageUp => self.scroll_by(false, PAGE_ROWS),
            Key::PageDown => self.scroll_by(true, PAGE_ROWS),
            Key::Home => self.scroll_to_edge(false),
            Key::End => self.scroll_to_edge(true),
            _ => Action::None,
        }
    }

    fn open_prompt(&mut self, prompt: Prompt) -> Action {
        self.prompt = Some(prompt);
        Action::Redraw
    }

    fn open_confirm(&mut self, confirm: Confirm) -> Action {
        self.confirm = Some(confirm);
        Action::Redraw
    }

    fn run_key_command(&mut self, command: Command) -> Action {
        self.apply(command);
        Action::Redraw
    }

    fn handle_confirm(&mut self, key: Key) -> Action {
        match key {
            Key::CtrlC => Action::Quit,
            Key::Char('y' | 'Y') => {
                match self.confirm.take() {
                    Some(Confirm::Finalize) => {
                        self.apply(Command::Finalize { confirm: true });
                    }
                    Some(Confirm::Reject) => {
                        self.apply(Command::Reject { confirm: true });
                    }
                    None => {}
                }
                Action::Redraw
            }
            Key::Char('n' | 'N') | Key::Escape => {
                self.confirm = None;
                Action::Redraw
            }
            _ => Action::None,
        }
    }

    fn handle_prompt(&mut self, key: Key) -> Action {
        match key {
            Key::CtrlC => Action::Quit,
            Key::Escape => {
                self.prompt = None;
                Action::Redraw
            }
            Key::Backspace => {
                if let Some(prompt) = self.prompt.as_mut() {
                    prompt.buffer_mut().pop();
                }
                Action::Redraw
            }
            Key::Enter => {
                if let Some(prompt) = self.prompt.take() {
                    self.submit_prompt(prompt);
                }
                Action::Redraw
            }
            Key::Char(ch) => {
                if let Some(prompt) = self.prompt.as_mut() {
                    prompt.buffer_mut().push(ch);
                }
                Action::Redraw
            }
            _ => Action::None,
        }
    }

    fn submit_prompt(&mut self, prompt: Prompt) {
        match prompt {
            Prompt::Command(buffer) => {
                self.run_line(&buffer);
            }
            Prompt::Execute(prefix) => {
                self.apply(Command::Execute { prefix });
            }
        }
    }

    fn scroll_by(&mut self, down: bool, rows: usize) -> Action {
        let offset = match self.focus {
            Focus::Approvals => &mut self.scroll.approvals,
            Focus::Audit => &mut self.scroll.audit,
            Focus::Events => &mut self.scroll.events,
        };
        *offset = if down {
            offset.saturating_add(rows)
        } else {
            offset.saturating_sub(rows)
        };
        Action::Redraw
    }

    fn scroll_to_edge(&mut self, end: bool) -> Action {
        let last = match self.focus {
            Focus::Approvals => self.view.approvals.len(),
            Focus::Audit => self.view.audit.entries.len(),
            Focus::Events => self.events.len(),
        }
        .saturating_sub(1);
        let offset = if end { last } else { 0 };
        match self.focus {
            Focus::Approvals => self.scroll.approvals = offset,
            Focus::Audit => self.scroll.audit = offset,
            Focus::Events => self.scroll.events = offset,
        }
        Action::Redraw
    }

    fn create(&mut self, threshold: u8, total: u8, max_rejections: u8, serial: String, epoch: u32) {
        if self.session.is_some() {
            self.fail_text("create: a ceremony already exists in this session");
            return;
        }
        let message = format!(
            "create: policy={threshold}-of-{total} max-rejections={max_rejections} serial={serial} epoch={epoch}"
        );
        let spec = CeremonySpec {
            serial,
            epoch,
            threshold,
            total,
            max_rejections,
        };
        match CeremonySession::new(spec) {
            Ok(session) => {
                self.session = Some(session);
                self.push_event(EventKind::Ceremony, message);
            }
            Err(error) => self.fail_error("create", error),
        }
    }

    fn begin(&mut self) {
        let outcome = self.session.as_mut().map(CeremonySession::begin);
        match outcome {
            Some(Ok(())) => {
                self.push_event(EventKind::Ceremony, "begin: state=COLLECTING".to_owned());
            }
            Some(Err(error)) => self.fail_error("begin", error),
            None => self.fail_text("begin: no ceremony; run `create` first"),
        }
    }

    fn submit_file(&mut self, path: &str) {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                self.fail_text(&format!("submit: cannot read {path}: {error}"));
                return;
            }
        };
        let mut records = 0_usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            records = records.saturating_add(1);
            self.submit_record(line);
        }
        if records == 0 {
            self.fail_text(&format!("submit: no approval records in {path}"));
        }
    }

    fn submit_record(&mut self, record: &str) -> bool {
        let outcome = self
            .session
            .as_mut()
            .map(|session| session.submit_text(record));
        match outcome {
            Some(Ok(signer)) => {
                self.push_event(
                    EventKind::Attestation,
                    format!(
                        "approval: signer={} accepted",
                        short_digest(signer.as_bytes())
                    ),
                );
                true
            }
            Some(Err(error)) => {
                self.fail_event(error.kind(), &format!("approval: {}", error.message()));
                false
            }
            None => {
                self.fail_text("approval: no ceremony; run `create` first");
                false
            }
        }
    }

    fn finalize(&mut self, confirm: bool) {
        if !confirm {
            self.fail_text("finalize requires confirmation: run `finalize confirm` or press f");
            return;
        }
        let outcome = self.session.as_mut().map(CeremonySession::finalize);
        match outcome {
            Some(Ok(result)) => {
                self.push_event(
                    EventKind::Quorum,
                    format!(
                        "finalize: APPROVED approvals={} rejections={} signers={}",
                        result.approvals(),
                        result.rejections(),
                        result.signers().len()
                    ),
                );
            }
            Some(Err(error)) => {
                self.fail_error("finalize", error);
                if self.session.as_ref().map(CeremonySession::state)
                    == Some(CeremonyState::Collecting)
                {
                    self.push_event(
                        EventKind::Info,
                        "finalize: state stays COLLECTING; retry allowed".to_owned(),
                    );
                }
            }
            None => self.fail_text("finalize: no ceremony"),
        }
    }

    fn execute(&mut self, prefix: &str) {
        let outcome = self.session.as_mut().map(|session| session.execute(prefix));
        match outcome {
            Some(Ok(head)) => {
                let digest = crate::view::hex(&head);
                self.push_event(
                    EventKind::Ceremony,
                    format!("execute: state=EXECUTED audit-head={digest}"),
                );
            }
            Some(Err(message)) => self.fail_text(&format!("execute: {message}")),
            None => self.fail_text("execute: no ceremony"),
        }
    }

    fn reject(&mut self, confirm: bool) {
        if !confirm {
            self.fail_text("reject requires confirmation: run `reject confirm` or press r");
            return;
        }
        let outcome = self.session.as_mut().map(CeremonySession::reject);
        match outcome {
            Some(Ok(())) => {
                self.push_event(EventKind::Ceremony, "reject: state=REJECTED".to_owned());
            }
            Some(Err(error)) => self.fail_error("reject", error),
            None => self.fail_text("reject: no ceremony"),
        }
    }

    fn verify_audit(&mut self) {
        let outcome = self.session.as_ref().map(CeremonySession::verify_audit);
        match outcome {
            Some(true) => {
                self.push_event(EventKind::Audit, "verify: audit chain verified".to_owned());
            }
            Some(false) => self.fail_text("verify: audit chain is BROKEN"),
            None => self.fail_text("verify: no ceremony"),
        }
    }

    fn export(&mut self, path: Option<&str>) {
        let path = path.map_or_else(|| self.export_path.clone(), PathBuf::from);
        let document = match custody_json(self) {
            Ok(document) => document,
            Err(error) => {
                self.fail_text(&format!("export: JSON error: {error}"));
                return;
            }
        };
        match std::fs::write(&path, document) {
            Ok(()) => {
                self.last_export = Some(path.display().to_string());
                self.push_event(
                    EventKind::Audit,
                    format!("export: wrote {}", path.display()),
                );
            }
            Err(error) => {
                self.fail_text(&format!("export: cannot write {}: {error}", path.display()))
            }
        }
    }

    fn refresh(&mut self) {
        self.view = match self.session.as_ref() {
            Some(session) => session.view(self.device.view()),
            None => CeremonyView {
                device: self.device.view(),
                ..CeremonyView::default()
            },
        };
    }

    fn push_event(&mut self, kind: EventKind, text: String) {
        self.next_event = self.next_event.saturating_add(1);
        if self.events.len() >= self.capacity {
            self.events.remove(0);
        }
        self.message = Some(text.clone());
        self.events.push(Event {
            sequence: self.next_event,
            kind,
            text,
        });
    }

    fn fail_error(&mut self, action: &str, error: Error) {
        let text = format!("{action}: {error}");
        self.fail_event(error_kind(error.code()), &text);
    }

    fn fail_event(&mut self, kind: EventKind, text: &str) {
        self.failures = self.failures.saturating_add(1);
        self.push_event(kind, text.to_owned());
    }

    fn fail_text(&mut self, text: &str) {
        self.fail_event(EventKind::Error, text);
    }
}
