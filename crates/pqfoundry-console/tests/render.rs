//! Semantic ratatui `TestBackend` snapshots: labels, row text, and state
//! words, never whole frames.

use std::path::PathBuf;

use pqfoundry_console::view::{AuditRow, AuditStatus, AuditView, CeremonyView, PolicyView};
use pqfoundry_console::{App, CeremonyState, Theme, render};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn signer_hex(signer: u8) -> String {
    format!("{signer:02x}").repeat(16)
}

fn attestation_hex(tag: u8) -> String {
    format!("{tag:02x}{}", "00".repeat(63))
}

fn record(signer: u8, role: &str, decision: &str) -> String {
    format!(
        "signer={} role={role} decision={decision} attestation={}",
        signer_hex(signer),
        attestation_hex(0x42)
    )
}

fn app() -> App {
    App::new(PathBuf::from("pqfoundry-custody.json"), 64)
}

fn draw(app: &App, width: u16, height: u16) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|frame| render(frame, app, Theme::new(false, true)))?;
    let buffer = terminal.backend().buffer();
    let area = buffer.area();
    let width = usize::from(area.width);
    let mut lines = Vec::new();
    for chunk in buffer.content().chunks(width) {
        let mut line = String::new();
        for cell in chunk {
            line.push_str(cell.symbol());
        }
        lines.push(line.trim_end().to_owned());
    }
    Ok(lines)
}

fn text(lines: &[String]) -> String {
    lines.join("\n")
}

fn approved_app() -> App {
    let mut app = app();
    assert!(app.run_line("create t=2 n=3 serial=dev-7 epoch=4"));
    assert!(app.run_line("begin"));
    assert!(app.run_line(&format!("paste {}", record(1, "custodian", "approve"))));
    assert!(app.run_line(&format!("paste {}", record(2, "auditor", "approve"))));
    assert!(app.run_line("finalize confirm"));
    app
}

#[test]
fn main_view_at_120x40_shows_every_pane() -> Result<(), Box<dyn std::error::Error>> {
    let app = approved_app();
    let screen = text(&draw(&app, 120, 40)?);
    for label in [
        "CEREMONY",
        "QUORUM",
        "APPROVALS",
        "AUDIT",
        "DEVICE (read-only)",
        "EVENTS",
        "APPROVED",
        "2-of-3",
        "custodian",
        "auditor",
        "verified",
        "ceremony-approved",
        "software model",
    ] {
        assert!(screen.contains(label), "missing {label} in:\n{screen}");
    }
    assert!(screen.contains("head:"), "missing audit head:\n{screen}");
    Ok(())
}

#[test]
fn main_view_at_80x24_keeps_the_core_panes() -> Result<(), Box<dyn std::error::Error>> {
    let app = approved_app();
    let screen = text(&draw(&app, 80, 24)?);
    for label in ["CEREMONY", "QUORUM", "APPROVALS", "AUDIT", "APPROVED"] {
        assert!(screen.contains(label), "missing {label} in:\n{screen}");
    }
    assert!(
        !screen.contains("DEVICE (read-only)"),
        "unexpected device pane:\n{screen}"
    );
    assert!(
        !screen.contains("EVENTS"),
        "unexpected events pane:\n{screen}"
    );
    Ok(())
}

#[test]
fn empty_state_is_explicit_at_both_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let app = app();
    for (width, height) in [(80_u16, 24_u16), (120, 40)] {
        let screen = text(&draw(&app, width, height)?);
        assert!(
            screen.contains("NO-CEREMONY"),
            "missing NO-CEREMONY at {width}x{height}:\n{screen}"
        );
        assert!(
            screen.contains("no approvals submitted"),
            "missing empty approvals at {width}x{height}"
        );
        assert!(
            screen.contains("no audit entries"),
            "missing empty audit at {width}x{height}"
        );
    }
    Ok(())
}

#[test]
fn duplicate_signer_is_flagged_in_the_table_and_events() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app();
    assert!(app.run_line("create t=2 n=3"));
    assert!(app.run_line("begin"));
    let duplicate = record(1, "custodian", "approve");
    assert!(app.run_line(&format!("paste {duplicate}")));
    assert!(!app.run_line(&format!("paste {duplicate}")));
    let screen = text(&draw(&app, 120, 40)?);
    assert!(screen.contains("DUP"), "missing duplicate flag:\n{screen}");
    assert!(
        screen.contains("duplicate signer"),
        "missing duplicate event:\n{screen}"
    );
    assert!(screen.contains("COLLECTING"), "screen:\n{screen}");
    Ok(())
}

#[test]
fn quorum_not_met_stays_collecting_and_says_retry() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app();
    assert!(app.run_line("create t=2 n=3"));
    assert!(app.run_line("begin"));
    assert!(app.run_line(&format!("paste {}", record(1, "custodian", "approve"))));
    assert!(!app.run_line("finalize confirm"));
    let screen = text(&draw(&app, 120, 40)?);
    assert!(screen.contains("COLLECTING"), "screen:\n{screen}");
    assert!(screen.contains("retry allowed"), "screen:\n{screen}");
    assert!(screen.contains("quorum-not-met"), "screen:\n{screen}");
    assert!(!screen.contains("REJECTED"), "screen:\n{screen}");
    Ok(())
}

#[test]
fn policy_denial_stays_collecting_and_says_retry() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app();
    assert!(app.run_line("create t=2 n=3 max-rejections=0"));
    assert!(app.run_line("begin"));
    assert!(app.run_line(&format!("paste {}", record(1, "custodian", "approve"))));
    assert!(app.run_line(&format!("paste {}", record(2, "auditor", "approve"))));
    assert!(app.run_line(&format!("paste {}", record(3, "auditor", "reject"))));
    assert!(!app.run_line("finalize confirm"));
    let screen = text(&draw(&app, 120, 40)?);
    assert!(screen.contains("COLLECTING"), "screen:\n{screen}");
    assert!(screen.contains("retry allowed"), "screen:\n{screen}");
    assert!(screen.contains("policy-denied"), "screen:\n{screen}");
    Ok(())
}

#[test]
fn audit_verify_failure_is_shown_as_broken() -> Result<(), Box<dyn std::error::Error>> {
    // The live coordinator cannot produce a broken chain through its public
    // API (tamper helpers are test-only in the ceremony crate), so the view
    // is built directly. The chain-level status is what the pane displays.
    let view = CeremonyView {
        state: Some(CeremonyState::Collecting),
        policy: Some(PolicyView {
            threshold: 2,
            total: 3,
            max_rejections: 0,
        }),
        transcript_digest: Some([0xAB; 32]),
        audit: AuditView::new(
            vec![AuditRow {
                index: 0,
                digest: [0x11; 32],
                label: "ceremony-created".to_owned(),
            }],
            [0x22; 32],
            AuditStatus::Broken,
        ),
        ..CeremonyView::default()
    };
    let app = App::from_view(view, PathBuf::from("pqfoundry-custody.json"));
    let screen = text(&draw(&app, 120, 40)?);
    assert!(screen.contains("BROKEN"), "screen:\n{screen}");
    assert!(screen.contains("fail"), "screen:\n{screen}");
    assert!(screen.contains("2222222222222222.."), "screen:\n{screen}");
    Ok(())
}

#[test]
fn ascii_and_unicode_borders_differ() -> Result<(), Box<dyn std::error::Error>> {
    let app = app();
    let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
    terminal.draw(|frame| render(frame, &app, Theme::new(false, true)))?;
    let ascii: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(ascii.contains('+'));

    let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
    terminal.draw(|frame| render(frame, &app, Theme::new(false, false)))?;
    let unicode: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(unicode.contains('╭'), "expected rounded border");
    Ok(())
}

#[test]
fn prompt_and_confirmation_replace_the_footer_hint() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app();
    app.handle_key(pqfoundry_console::Key::Char(':'));
    let screen = text(&draw(&app, 80, 24)?);
    assert!(screen.contains("command> _"), "screen:\n{screen}");
    app.handle_key(pqfoundry_console::Key::Escape);
    app.handle_key(pqfoundry_console::Key::Char('f'));
    let screen = text(&draw(&app, 80, 24)?);
    assert!(
        screen.contains("finalize ceremony? y = confirm, n = cancel"),
        "screen:\n{screen}"
    );
    Ok(())
}
