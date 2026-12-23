//! Reducer unit tests: commands, keys, confirmations, retryability, and the
//! no-secrets rule. Every ceremony verdict comes from the ceremony crate.

use std::path::PathBuf;

use pqfoundry_console::{
    Action, App, AttestationState, AuditStatus, CeremonyState, Confirm, EventKind, Focus, Key,
    Prompt,
};

fn app() -> App {
    App::new(PathBuf::from("pqfoundry-custody.json"), 64)
}

fn signer_hex(signer: u8) -> String {
    format!("{signer:02x}").repeat(16)
}

fn attestation_hex(tag: u8) -> String {
    format!("{tag:02x}{}", "00".repeat(63))
}

/// One approval record with the current transcript binding.
fn record(signer: u8, role: &str, decision: &str, attestation_tag: u8) -> String {
    format!(
        "signer={} role={role} decision={decision} attestation={}",
        signer_hex(signer),
        attestation_hex(attestation_tag)
    )
}

fn digest_prefix(app: &App) -> String {
    let digest = app.view().transcript_digest.unwrap_or([0; 32]);
    digest
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn create_and_begin(app: &mut App, extra: &str) {
    assert!(app.run_line(&format!("create t=2 n=3 {extra}")));
    assert!(app.run_line("begin"));
}

fn approved_ceremony() -> App {
    let mut app = app();
    create_and_begin(&mut app, "serial=dev-7 epoch=4");
    assert!(app.run_line(&format!(
        "paste {}",
        record(1, "custodian", "approve", 0x42)
    )));
    assert!(app.run_line(&format!("paste {}", record(2, "auditor", "approve", 0x42))));
    assert!(app.run_line("finalize confirm"));
    app
}

#[test]
fn empty_app_reports_no_ceremony() {
    let app = app();
    assert_eq!(app.view().state, None);
    assert_eq!(app.view().state_badge(), "NO-CEREMONY");
    assert_eq!(app.view().policy_word(), "-");
    assert_eq!(app.exit_code(), 0);
    assert!(!app.had_failure());
}

#[test]
fn create_builds_a_draft_with_the_typed_policy() {
    let mut app = app();
    assert!(app.run_line("create t=2 n=3 serial=dev-7 epoch=4"));
    assert_eq!(app.view().state, Some(CeremonyState::Draft));
    assert_eq!(app.view().policy_word(), "2-of-3");
    assert_eq!(
        app.view().policy.map(|policy| policy.max_rejections),
        Some(0)
    );
    assert!(app.view().transcript_digest.is_some());
    assert_eq!(app.view().audit.entries.len(), 1);
    assert_eq!(app.view().audit.status, AuditStatus::Verified);
    assert_eq!(app.exit_code(), 0);
}

#[test]
fn invalid_policy_is_rejected_before_a_ceremony_exists() {
    let mut app = app();
    assert!(!app.run_line("create t=4 n=3"));
    assert_eq!(app.view().state, None);
    assert!(app.had_failure());
    assert_eq!(app.exit_code(), 1);
    assert!(
        app.events()
            .iter()
            .any(|event| event.kind == EventKind::Error && event.text.contains("invalid-argument"))
    );
}

#[test]
fn creating_twice_is_refused() {
    let mut app = app();
    assert!(app.run_line("create"));
    assert!(!app.run_line("create"));
    assert!(
        app.message()
            .is_some_and(|text| text.contains("already exists"))
    );
}

#[test]
fn begin_moves_to_collecting_and_a_second_begin_is_refused() {
    let mut app = app();
    assert!(app.run_line("create"));
    assert!(app.run_line("begin"));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    assert!(!app.run_line("begin"));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
}

#[test]
fn begin_without_a_ceremony_fails() {
    let mut app = app();
    assert!(!app.run_line("begin"));
    assert!(
        app.message()
            .is_some_and(|text| text.contains("no ceremony"))
    );
}

#[test]
fn approvals_count_towards_a_distinct_signer_gauge() {
    let mut app = app();
    create_and_begin(&mut app, "");
    assert!(app.run_line(&format!(
        "paste {}",
        record(1, "custodian", "approve", 0x42)
    )));
    assert!(app.run_line(&format!("paste {}", record(2, "auditor", "approve", 0x42))));
    let quorum = &app.view().quorum;
    assert_eq!(quorum.approvals, 2);
    assert_eq!(quorum.threshold, 2);
    assert_eq!(quorum.remaining, 0);
    assert_eq!(quorum.distinct_signers, 2);
    assert!(quorum.met);
    assert!(!quorum.retryable);
}

#[test]
fn duplicate_signer_is_refused_and_flagged() {
    let mut app = app();
    create_and_begin(&mut app, "");
    let duplicate = record(1, "custodian", "approve", 0x42);
    assert!(app.run_line(&format!("paste {duplicate}")));
    assert!(!app.run_line(&format!("paste {duplicate}")));
    assert_eq!(app.view().approvals.len(), 1);
    assert_eq!(
        app.view().approvals.first().map(|row| row.duplicate),
        Some(true)
    );
    assert_eq!(app.view().quorum.distinct_signers, 1);
    assert!(
        app.events()
            .iter()
            .any(|event| event.text.contains("duplicate signer"))
    );
}

#[test]
fn failed_quorum_stays_collecting_and_retries() {
    let mut app = app();
    create_and_begin(&mut app, "");
    assert!(app.run_line(&format!(
        "paste {}",
        record(1, "custodian", "approve", 0x42)
    )));
    assert!(!app.run_line("finalize confirm"));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    assert!(app.view().quorum.retryable);
    assert!(app.view().state_badge().contains("retry allowed"));
    assert!(
        app.view()
            .quorum
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("quorum-not-met"))
    );
    assert!(app.run_line(&format!("paste {}", record(2, "auditor", "approve", 0x42))));
    assert!(app.run_line("finalize confirm"));
    assert_eq!(app.view().state, Some(CeremonyState::Approved));
    assert!(!app.view().quorum.retryable);
}

#[test]
fn policy_denial_stays_collecting() {
    let mut app = app();
    create_and_begin(&mut app, "max-rejections=0");
    assert!(app.run_line(&format!(
        "paste {}",
        record(1, "custodian", "approve", 0x42)
    )));
    assert!(app.run_line(&format!("paste {}", record(2, "auditor", "approve", 0x42))));
    assert!(app.run_line(&format!("paste {}", record(3, "auditor", "reject", 0x42))));
    assert!(!app.run_line("finalize confirm"));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    assert!(app.view().quorum.retryable);
    assert!(
        app.view()
            .quorum
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("policy-denied"))
    );
}

#[test]
fn invalid_attestation_is_visible_and_fails_finalize() {
    let mut app = app();
    assert!(app.run_line("create t=1 n=2"));
    assert!(app.run_line("begin"));
    assert!(app.run_line(&format!(
        "paste {}",
        record(1, "custodian", "approve", 0x00)
    )));
    assert_eq!(
        app.view().approvals.first().map(|row| row.attestation),
        Some(AttestationState::Invalid)
    );
    assert!(!app.run_line("finalize confirm"));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    assert!(
        app.view()
            .quorum
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("authentication-failed"))
    );
}

#[test]
fn execution_needs_the_typed_digest_prefix() {
    let mut app = approved_ceremony();
    let prefix = digest_prefix(&app);
    assert!(!app.run_line("execute deadbeef"));
    assert_eq!(app.view().state, Some(CeremonyState::Approved));
    assert!(!app.run_line("execute"));
    assert_eq!(app.view().state, Some(CeremonyState::Approved));
    assert!(app.run_line(&format!("execute {prefix}")));
    assert_eq!(app.view().state, Some(CeremonyState::Executed));
    assert_eq!(app.view().audit.status, AuditStatus::Verified);
    assert!(
        app.events()
            .iter()
            .any(|event| event.text.contains("audit-head="))
    );
}

#[test]
fn execution_before_approval_is_refused_by_the_coordinator() {
    let mut app = app();
    create_and_begin(&mut app, "");
    let prefix = digest_prefix(&app);
    assert!(!app.run_line(&format!("execute {prefix}")));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    assert!(
        app.message()
            .is_some_and(|text| text.contains("invalid-state"))
    );
}

#[test]
fn reject_requires_confirmation_and_is_terminal() {
    let mut app = app();
    create_and_begin(&mut app, "");
    assert!(!app.run_line("reject"));
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    assert!(app.run_line("reject confirm"));
    assert_eq!(app.view().state, Some(CeremonyState::Rejected));
    assert!(!app.run_line("reject confirm"));
}

#[test]
fn verify_command_reports_the_chain() {
    let mut app = app();
    assert!(app.run_line("create"));
    assert!(app.run_line("verify"));
    assert_eq!(app.view().audit.status, AuditStatus::Verified);
    assert!(
        app.events()
            .last()
            .is_some_and(|event| event.kind == EventKind::Audit && event.text.contains("verified"))
    );
}

#[test]
fn keyboard_prompt_edits_and_runs_a_command() {
    let mut app = app();
    assert_eq!(app.handle_key(Key::Char(':')), Action::Redraw);
    assert!(matches!(app.prompt(), Some(Prompt::Command(buffer)) if buffer.is_empty()));
    for ch in "create t=2 n=3".chars() {
        app.handle_key(Key::Char(ch));
    }
    app.handle_key(Key::Backspace);
    app.handle_key(Key::Char('3'));
    app.handle_key(Key::Enter);
    assert!(app.prompt().is_none());
    assert_eq!(app.view().state, Some(CeremonyState::Draft));
}

#[test]
fn escape_cancels_the_prompt() {
    let mut app = app();
    app.handle_key(Key::Char(':'));
    app.handle_key(Key::Char('c'));
    assert_eq!(app.handle_key(Key::Escape), Action::Redraw);
    assert!(app.prompt().is_none());
    assert_eq!(app.view().state, None);
}

#[test]
fn finalize_key_asks_before_running() {
    let mut app = app();
    create_and_begin(&mut app, "");
    assert!(app.run_line(&format!(
        "paste {}",
        record(1, "custodian", "approve", 0x42)
    )));
    assert_eq!(app.handle_key(Key::Char('f')), Action::Redraw);
    assert_eq!(app.confirm(), Some(Confirm::Finalize));
    app.handle_key(Key::Char('n'));
    assert_eq!(app.confirm(), None);
    assert_eq!(app.view().state, Some(CeremonyState::Collecting));
    app.handle_key(Key::Char('f'));
    app.handle_key(Key::Char('y'));
    assert!(app.view().quorum.retryable);
}

#[test]
fn execute_key_collects_the_digest_prefix() {
    let mut app = approved_ceremony();
    let prefix = digest_prefix(&app);
    assert_eq!(app.handle_key(Key::Char('x')), Action::Redraw);
    assert!(matches!(app.prompt(), Some(Prompt::Execute(buffer)) if buffer.is_empty()));
    for ch in prefix.chars() {
        app.handle_key(Key::Char(ch));
    }
    app.handle_key(Key::Enter);
    assert_eq!(app.view().state, Some(CeremonyState::Executed));
}

#[test]
fn quit_keys_request_exit() {
    let mut app = app();
    assert_eq!(app.handle_key(Key::Char('q')), Action::Quit);
    assert_eq!(app.handle_key(Key::CtrlC), Action::Quit);
    assert_eq!(app.handle_key(Key::Char('?')), Action::Redraw);
    assert!(app.help_open());
    assert_eq!(app.handle_key(Key::Escape), Action::Redraw);
    assert!(!app.help_open());
}

#[test]
fn tab_cycles_focus_and_arrows_scroll() {
    let mut app = app();
    assert_eq!(app.focus(), Focus::Approvals);
    app.handle_key(Key::Tab);
    assert_eq!(app.focus(), Focus::Audit);
    app.handle_key(Key::Tab);
    assert_eq!(app.focus(), Focus::Events);
    app.handle_key(Key::Down);
    assert_eq!(app.scroll_offset(Focus::Events), 1);
    app.handle_key(Key::PageDown);
    assert_eq!(app.scroll_offset(Focus::Events), 11);
    app.handle_key(Key::Home);
    assert_eq!(app.scroll_offset(Focus::Events), 0);
}

#[test]
fn events_are_bounded_by_capacity() {
    let mut app = App::new(PathBuf::from("custody.json"), 2);
    assert!(app.run_line("create"));
    assert!(app.run_line("begin"));
    assert!(app.run_line("verify"));
    assert_eq!(app.events().len(), 2);
    assert_eq!(app.events().last().map(|event| event.sequence), Some(3));
}

#[test]
fn export_writes_the_custody_record_without_secrets() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!("pqf-console-export-{}.json", std::process::id()));
    let mut app = app();
    create_and_begin(&mut app, "");
    let attestation = attestation_hex(0x42);
    assert!(app.run_line(&format!(
        "paste signer={} role=custodian decision=approve attestation={attestation}",
        signer_hex(1)
    )));
    assert!(app.run_line(&format!("export {}", path.display())));
    let text = std::fs::read_to_string(&path)?;
    assert!(text.contains("pqfoundry-custody/1"));
    assert!(text.contains(&signer_hex(1)));
    assert!(
        !text.contains(&attestation),
        "attestation leaked into export"
    );
    assert_eq!(
        app.last_export().map(String::from),
        Some(path.display().to_string())
    );
    std::fs::remove_file(&path)?;
    Ok(())
}

#[test]
fn plain_and_json_output_never_contain_attestation_bytes() -> Result<(), Box<dyn std::error::Error>>
{
    let mut app = app();
    create_and_begin(&mut app, "");
    let attestation = format!("42{}", "ab".repeat(63));
    assert!(app.run_line(&format!(
        "paste signer={} role=auditor decision=approve attestation={attestation}",
        signer_hex(9)
    )));
    let plain = pqfoundry_console::headless::render_plain(&app);
    let json = pqfoundry_console::headless::custody_json(&app)?;
    assert!(!plain.contains(&attestation));
    assert!(!json.contains(&attestation));
    assert!(!plain.contains("abababab"));
    assert!(!json.contains("abababab"));
    assert!(plain.contains("attestation=verified"));
    Ok(())
}

#[test]
fn malformed_approval_reports_the_field_not_the_bytes() {
    let mut app = app();
    create_and_begin(&mut app, "");
    assert!(!app.run_line("paste signer=zz role=custodian decision=approve attestation=42"));
    assert!(
        app.events()
            .last()
            .is_some_and(|event| event.kind == EventKind::Attestation)
    );
}

#[test]
fn submit_reads_records_from_a_file() -> Result<(), Box<dyn std::error::Error>> {
    let path =
        std::env::temp_dir().join(format!("pqf-console-approvals-{}.txt", std::process::id()));
    let text = format!(
        "# two custodians\n{}\n{}\n",
        record(1, "custodian", "approve", 0x42),
        record(2, "security-officer", "approve", 0x42)
    );
    std::fs::write(&path, text)?;
    let mut app = app();
    create_and_begin(&mut app, "");
    assert!(app.run_line(&format!("submit {}", path.display())));
    assert_eq!(app.view().approvals.len(), 2);
    assert_eq!(app.view().quorum.distinct_signers, 2);
    std::fs::remove_file(&path)?;
    Ok(())
}
