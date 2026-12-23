//! Ratatui view over [`App`].
//!
//! Rendering is read-only and adapts to 80x24 and 120x40 terminals. At 80x24
//! the header, quorum, approvals, audit summary, and footer are drawn; the
//! full layout adds the device panel and the typed events pane. Colour is
//! optional (`NO_COLOR`) and ASCII borders are available through [`Theme`].
//! Every state is also expressed as a word, never by colour alone.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border::Set as BorderSet;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row as TableRow, Table, TableState, Wrap,
};

use crate::app::{App, Focus, Prompt};
use crate::view::{
    AttestationState, CeremonyView, decision_word, digest_word, puf_word, role_word, short_digest,
};

/// Colour and glyph preferences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Theme {
    color: bool,
    ascii: bool,
}

/// ASCII box-drawing set used by `--ascii`.
const ASCII_BORDER: BorderSet<'static> = BorderSet {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

impl Theme {
    /// Creates a theme from explicit switches.
    #[must_use]
    pub const fn new(color: bool, ascii: bool) -> Self {
        Self { color, ascii }
    }

    /// Detects the theme from flags and the `NO_COLOR` environment variable.
    #[must_use]
    pub fn detect(no_color_flag: bool, ascii_flag: bool) -> Self {
        let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        Self::new(!no_color_flag && !no_color_env, ascii_flag)
    }

    /// Returns `true` when colour is enabled.
    #[must_use]
    pub const fn color(self) -> bool {
        self.color
    }

    /// Returns `true` when ASCII glyphs are selected.
    #[must_use]
    pub const fn ascii(self) -> bool {
        self.ascii
    }

    fn block(self, title: &str) -> Block<'_> {
        let block = Block::new().borders(Borders::ALL).title(title.to_owned());
        if self.ascii {
            block.border_set(ASCII_BORDER)
        } else {
            block.border_type(BorderType::Rounded)
        }
    }

    fn accent(self) -> Style {
        if self.color {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        }
    }

    fn good(self) -> Style {
        if self.color {
            Style::new().fg(Color::Green)
        } else {
            Style::new()
        }
    }

    fn bad(self) -> Style {
        let style = Style::new().add_modifier(Modifier::BOLD);
        if self.color {
            style.fg(Color::Red)
        } else {
            style
        }
    }

    fn warning(self) -> Style {
        if self.color {
            Style::new().fg(Color::Yellow)
        } else {
            Style::new()
        }
    }

    fn muted(self) -> Style {
        if self.color {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new()
        }
    }
}

/// Renders the whole console into `frame`.
pub fn render(frame: &mut Frame<'_>, app: &App, theme: Theme) {
    let area = frame.area();
    if compact(area) {
        render_compact(frame, area, app, theme);
    } else {
        render_full(frame, area, app, theme);
    }
    if app.help_open() {
        render_help(frame, area, theme);
    }
}

fn compact(area: Rect) -> bool {
    area.width < 100 || area.height < 30
}

fn render_compact(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let chunks = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(7),
        Constraint::Min(5),
        Constraint::Length(4),
        Constraint::Length(1),
    ])
    .split(area);
    let [header, quorum, approvals, audit, footer] = chunks.as_ref() else {
        return;
    };
    render_header(frame, *header, app, theme);
    render_quorum(frame, *quorum, app, theme);
    render_approvals(frame, *approvals, app, theme);
    render_audit(frame, *audit, app, theme);
    render_footer(frame, *footer, app, theme);
}

fn render_full(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let chunks = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(8),
        Constraint::Min(6),
        Constraint::Length(9),
        Constraint::Length(1),
    ])
    .split(area);
    let [header, middle, audit, bottom, footer] = chunks.as_ref() else {
        return;
    };
    render_header(frame, *header, app, theme);
    let columns =
        Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)]).split(*middle);
    let [quorum, approvals] = columns.as_ref() else {
        return;
    };
    render_quorum(frame, *quorum, app, theme);
    render_approvals(frame, *approvals, app, theme);
    render_audit(frame, *audit, app, theme);
    let columns =
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).split(*bottom);
    let [device, events] = columns.as_ref() else {
        return;
    };
    render_device(frame, *device, app, theme);
    render_events(frame, *events, app, theme);
    render_footer(frame, *footer, app, theme);
}

fn state_style(app: &App, theme: Theme) -> Style {
    match app.view().state {
        None => theme.muted(),
        Some(
            pqfoundry_ceremony::CeremonyState::Approved
            | pqfoundry_ceremony::CeremonyState::Executed,
        ) => theme.good(),
        Some(pqfoundry_ceremony::CeremonyState::Rejected) => theme.bad(),
        Some(
            pqfoundry_ceremony::CeremonyState::Draft
            | pqfoundry_ceremony::CeremonyState::Collecting,
        ) => theme.warning(),
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let view = app.view();
    let lines = vec![
        Line::from(vec![
            Span::raw("state: "),
            Span::styled(view.state_badge(), state_style(app, theme)),
            Span::raw(format!(
                "   policy: {}   max-rejections: {}",
                view.policy_word(),
                view.policy.map_or(0, |policy| policy.max_rejections)
            )),
        ]),
        Line::from(format!(
            "transcript: {}   audit-head: {}",
            digest_word(view.transcript_digest.as_ref()),
            short_digest(&view.audit.head)
        )),
        Line::from(format!("message: {}", app.message().unwrap_or("ready"))),
    ];
    let paragraph = Paragraph::new(lines).block(theme.block("CEREMONY"));
    frame.render_widget(paragraph, area);
}

fn gauge(filled: u8, total: u8, width: usize, ascii: bool) -> String {
    let width = width.max(1);
    let total = usize::from(total.max(1));
    let filled = usize::from(filled).min(total);
    let cells = filled.saturating_mul(width) / total;
    let (full, empty) = if ascii { ("#", "-") } else { ("█", "░") };
    format!(
        "[{}{}]",
        full.repeat(cells),
        empty.repeat(width.saturating_sub(cells))
    )
}

fn render_quorum(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let view = app.view();
    let quorum = &view.quorum;
    let status = if quorum.retryable {
        "NOT MET - retry allowed"
    } else if quorum.met {
        "MET"
    } else {
        "NOT MET"
    };
    let status_style = if quorum.met {
        theme.good()
    } else {
        theme.warning()
    };
    let lines = vec![
        Line::from(format!(
            "{}  {} of {} approvals",
            gauge(quorum.approvals, quorum.threshold, 12, theme.ascii()),
            quorum.approvals,
            quorum.threshold
        )),
        Line::from(format!(
            "remaining: {}   rejections: {}   distinct signers: {}",
            quorum.remaining, quorum.rejections, quorum.distinct_signers
        )),
        Line::from(format!(
            "eligible: {}   submitted: {}",
            quorum.total,
            view.approvals.len()
        )),
        Line::from(Span::styled(format!("status: {status}"), status_style)),
        Line::from(format!(
            "last error: {}",
            quorum.last_error.as_deref().unwrap_or("-")
        )),
    ];
    let paragraph = Paragraph::new(lines)
        .block(theme.block("QUORUM"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn attestation_style(state: AttestationState, theme: Theme) -> Style {
    match state {
        AttestationState::Pending => theme.muted(),
        AttestationState::Verified => theme.good(),
        AttestationState::Invalid => theme.bad(),
    }
}

fn approval_row(row: &crate::view::ApprovalRow, theme: Theme) -> TableRow<'static> {
    let duplicate = if row.duplicate {
        Cell::from("DUP").style(theme.bad())
    } else {
        Cell::from("-")
    };
    TableRow::new(vec![
        Cell::from(row.position.to_string()),
        Cell::from(short_digest(row.signer.as_bytes())),
        Cell::from(role_word(row.role)),
        Cell::from(decision_word(row.decision)),
        Cell::from(row.attestation.label()).style(attestation_style(row.attestation, theme)),
        duplicate,
    ])
}

fn render_approvals(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let view = app.view();
    if view.approvals.is_empty() {
        frame.render_widget(
            Paragraph::new("no approvals submitted").block(theme.block("APPROVALS")),
            area,
        );
        return;
    }
    let rows: Vec<TableRow<'_>> = view
        .approvals
        .iter()
        .map(|row| approval_row(row, theme))
        .collect();
    let widths = [
        Constraint::Length(2),
        Constraint::Length(18),
        Constraint::Length(16),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(3),
    ];
    let table = Table::new(rows, widths)
        .header(TableRow::new([
            "#", "signer", "role", "decision", "attest", "dup",
        ]))
        .block(theme.block("APPROVALS"))
        .column_spacing(1);
    let mut state = TableState::new().with_offset(app.scroll_offset(Focus::Approvals));
    frame.render_stateful_widget(table, area, &mut state);
}

fn audit_rows(view: &CeremonyView) -> Vec<TableRow<'static>> {
    view.audit
        .entries
        .iter()
        .map(|entry| {
            TableRow::new(vec![
                Cell::from(entry.index.to_string()),
                Cell::from(short_digest(&entry.digest)),
                Cell::from(entry.label.clone()),
                Cell::from(view.audit.status.entry_word()),
            ])
        })
        .collect()
}

fn render_audit(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let view = app.view();
    let title = format!(
        "AUDIT  head: {}  verify: {}",
        short_digest(&view.audit.head),
        view.audit.status.label()
    );
    if view.audit.entries.is_empty() {
        frame.render_widget(
            Paragraph::new("no audit entries").block(theme.block(&title)),
            area,
        );
        return;
    }
    let table = Table::new(
        audit_rows(view),
        [
            Constraint::Length(3),
            Constraint::Length(18),
            Constraint::Length(20),
            Constraint::Min(4),
        ],
    )
    .header(TableRow::new(["#", "digest", "label", "verify"]))
    .block(theme.block(&title))
    .column_spacing(1);
    let mut state = TableState::new().with_offset(app.scroll_offset(Focus::Audit));
    frame.render_stateful_widget(table, area, &mut state);
}

fn optional<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

fn render_device(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let device = &app.view().device;
    let csr = device
        .csr_digest
        .as_ref()
        .map_or_else(|| "-".to_owned(), |digest| short_digest(digest));
    let lines = vec![
        Line::from(format!(
            "index: counter={} reserved={}",
            optional(device.index_counter),
            optional(device.index_reserved)
        )),
        Line::from(format!(
            "otp: burned={}/{}",
            optional(device.otp_burned),
            device.otp_bits
        )),
        Line::from(format!("puf: {}", puf_word(device.puf_state))),
        Line::from(format!("csr: {csr} len={}", optional(device.csr_len))),
        Line::from("note: software model, no hardware attached"),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(theme.block("DEVICE (read-only)"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_events(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    let height = usize::from(area.height.saturating_sub(2));
    let lines: Vec<Line<'_>> = app
        .events()
        .iter()
        .rev()
        .skip(app.scroll_offset(Focus::Events))
        .take(height)
        .map(|event| {
            Line::from(format!(
                "{:04} {:<11} {}",
                event.sequence,
                event.kind.label(),
                event.text
            ))
        })
        .collect();
    frame.render_widget(
        Paragraph::new(lines)
            .block(theme.block("EVENTS"))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App, theme: Theme) {
    if let Some(confirm) = app.confirm() {
        frame.render_widget(
            Paragraph::new(confirm.question()).style(theme.warning()),
            area,
        );
        return;
    }
    if let Some(prompt) = app.prompt() {
        let label = match prompt {
            Prompt::Command(_) => "command".to_owned(),
            Prompt::Execute(_) => format!(
                "execute digest prefix (ceremony {})",
                digest_word(app.view().transcript_digest.as_ref())
            ),
        };
        frame.render_widget(
            Paragraph::new(format!("{label}> {}_", prompt.buffer())).style(theme.accent()),
            area,
        );
        return;
    }
    let footer = if area.width < 100 {
        format!(
            "[{}] q quit  b begin  f finalize  x execute  v verify  : cmd  ? help",
            app.focus().label()
        )
    } else {
        format!(
            "q quit  : command  c create  b begin  s submit  p paste  f finalize  x execute  r reject  v verify  e export  ? help  [focus: {}]",
            app.focus().label()
        )
    };
    frame.render_widget(Paragraph::new(footer).style(theme.muted()), area);
}

fn render_help(frame: &mut Frame<'_>, area: Rect, theme: Theme) {
    let width = area.width.saturating_sub(2).min(66);
    let height = area.height.saturating_sub(2).min(18);
    let horizontal = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(width),
        Constraint::Fill(1),
    ])
    .split(area);
    let Some(middle) = horizontal.get(1).copied() else {
        return;
    };
    let vertical = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .split(middle);
    let Some(popup) = vertical.get(1).copied() else {
        return;
    };
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from("q / ctrl-c   quit"),
        Line::from(":            command prompt"),
        Line::from("c            create (prefilled create t=2 n=3)"),
        Line::from("b            begin collecting"),
        Line::from("s            submit approvals from a file"),
        Line::from("p            paste one approval record"),
        Line::from("f            finalize (asks y/n)"),
        Line::from("x            execute (type a digest prefix)"),
        Line::from("r            reject (asks y/n)"),
        Line::from("v            verify the audit chain"),
        Line::from("e            export the custody record"),
        Line::from("tab          focus approvals / audit / events"),
        Line::from("up/down      scroll the focused pane"),
        Line::from("?            close this help"),
        Line::from("commands: create t=2 n=3 | begin | submit FILE | paste <record>"),
        Line::from("finalize confirm | execute <prefix> | reject confirm | verify | export [FILE]"),
    ];
    let paragraph = Paragraph::new(lines)
        .block(theme.block("HELP"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, popup);
}
