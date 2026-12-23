//! Piped (non-TTY) CLI tests: plain and JSON output, exit codes, scripted
//! flows, and the guarantee that no terminal escape sequences are written.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

const SIGNER_A: &str = "0102030405060708090a0b0c0d0e0f10";
const SIGNER_B: &str = "1112131415161718191a1b1c1d1e1f20";

fn attestation(tag: u8) -> String {
    format!("{tag:02x}{}", "00".repeat(63))
}

fn record(signer: &str, role: &str, decision: &str) -> String {
    format!(
        "paste signer={signer} role={role} decision={decision} attestation={}",
        attestation(0x42)
    )
}

fn script_lines() -> Vec<String> {
    vec![
        "create t=2 n=3 serial=cli-1 epoch=2".to_owned(),
        "begin".to_owned(),
        record(SIGNER_A, "custodian", "approve"),
        record(SIGNER_B, "auditor", "approve"),
        "finalize confirm".to_owned(),
    ]
}

fn write_script(name: &str, lines: &[String]) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path =
        std::env::temp_dir().join(format!("pqf-console-{}-{name}.script", std::process::id()));
    std::fs::write(&path, lines.join("\n"))?;
    Ok(path)
}

fn run(args: &[String]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_pqfoundry-console"))
        .args(args)
        .output()?)
}

fn stdout(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    Ok(String::from_utf8(output.stdout.clone())?)
}

fn assert_no_escapes(text: &str) {
    assert!(
        !text.contains('\u{1b}'),
        "terminal escape in headless output"
    );
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// Extracts the short transcript digest from plain output.
fn transcript_prefix(text: &str) -> Option<String> {
    let line = text.lines().find(|line| line.contains("transcript="))?;
    let rest = line.split("transcript=").nth(1)?;
    rest.split("..").next().map(str::to_owned)
}

#[test]
fn piped_stdout_defaults_to_plain_and_exits_zero() -> Result<(), Box<dyn std::error::Error>> {
    let output = run(&[])?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    assert_no_escapes(&text);
    assert!(text.contains("state=NO-CEREMONY"), "stdout:\n{text}");
    assert!(text.contains("quorum: approvals=0/0"), "stdout:\n{text}");
    assert!(text.contains("device: index counter="), "stdout:\n{text}");
    Ok(())
}

#[test]
fn scripted_quorum_failure_exits_one_and_stays_collecting() -> Result<(), Box<dyn std::error::Error>>
{
    let script = write_script(
        "quorum",
        &[
            "create t=2 n=3".to_owned(),
            "begin".to_owned(),
            record(SIGNER_A, "custodian", "approve"),
            "finalize confirm".to_owned(),
        ],
    )?;
    let args = vec![
        "--script".to_owned(),
        script.display().to_string(),
        "--plain".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    std::fs::remove_file(&script)?;
    assert_eq!(output.status.code(), Some(1), "stdout:\n{text}");
    assert_no_escapes(&text);
    assert!(
        text.contains("state=COLLECTING (retry allowed)"),
        "stdout:\n{text}"
    );
    assert!(text.contains("retryable=yes"), "stdout:\n{text}");
    assert!(text.contains("quorum-not-met"), "stdout:\n{text}");
    Ok(())
}

#[test]
fn scripted_ceremony_executes_with_the_digest_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let script = write_script("approved", &script_lines())?;
    let args = vec![
        "--script".to_owned(),
        script.display().to_string(),
        "--plain".to_owned(),
    ];
    let first = run(&args)?;
    let first_text = stdout(&first)?;
    assert_eq!(first.status.code(), Some(0), "stdout:\n{first_text}");
    assert!(
        first_text.contains("state=APPROVED"),
        "stdout:\n{first_text}"
    );
    let prefix = transcript_prefix(&first_text).ok_or("plain output has no transcript digest")?;

    let mut lines = script_lines();
    lines.push(format!("execute {prefix}"));
    let script = write_script("executed", &lines)?;
    let args = vec![
        "--script".to_owned(),
        script.display().to_string(),
        "--plain".to_owned(),
    ];
    let second = run(&args)?;
    let second_text = stdout(&second)?;
    std::fs::remove_file(&script)?;
    assert_eq!(second.status.code(), Some(0), "stdout:\n{second_text}");
    assert!(
        second_text.contains("state=EXECUTED"),
        "stdout:\n{second_text}"
    );
    assert!(
        second_text.contains("audit: verify=verified"),
        "stdout:\n{second_text}"
    );
    Ok(())
}

#[test]
fn wrong_digest_prefix_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let mut lines = script_lines();
    lines.push("execute deadbeef".to_owned());
    let script = write_script("wrong-prefix", &lines)?;
    let args = vec![
        "--script".to_owned(),
        script.display().to_string(),
        "--plain".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    std::fs::remove_file(&script)?;
    assert_eq!(output.status.code(), Some(1), "stdout:\n{text}");
    assert!(text.contains("state=APPROVED"), "stdout:\n{text}");
    assert!(
        text.contains("digest prefix does not match"),
        "stdout:\n{text}"
    );
    Ok(())
}

#[test]
fn json_mode_is_the_custody_document() -> Result<(), Box<dyn std::error::Error>> {
    let script = write_script("json", &script_lines())?;
    let args = vec![
        "--script".to_owned(),
        script.display().to_string(),
        "--json".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    std::fs::remove_file(&script)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    assert_no_escapes(&text);
    let document: Value = serde_json::from_str(&text)?;
    assert_eq!(
        document.get("format").and_then(Value::as_str),
        Some("pqfoundry-custody/1")
    );
    assert_eq!(
        document.get("state").and_then(Value::as_str),
        Some("APPROVED")
    );
    assert_eq!(
        document
            .get("approvals")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        document.pointer("/audit/status").and_then(Value::as_str),
        Some("verified")
    );
    assert_eq!(
        document
            .pointer("/policy/threshold")
            .and_then(Value::as_u64),
        Some(2)
    );
    assert!(
        !text.contains(&attestation(0x42)),
        "attestation leaked into JSON"
    );
    Ok(())
}

#[test]
fn export_command_writes_the_custody_record() -> Result<(), Box<dyn std::error::Error>> {
    let path =
        std::env::temp_dir().join(format!("pqf-console-custody-{}.json", std::process::id()));
    let mut lines = script_lines();
    lines.push(format!("export {}", path.display()));
    let script = write_script("export", &lines)?;
    let args = vec![
        "--script".to_owned(),
        script.display().to_string(),
        "--plain".to_owned(),
    ];
    let output = run(&args)?;
    let text = stdout(&output)?;
    std::fs::remove_file(&script)?;
    assert_eq!(output.status.code(), Some(0), "stdout:\n{text}");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    assert_eq!(
        document.get("format").and_then(Value::as_str),
        Some("pqfoundry-custody/1")
    );
    assert!(text.contains("export: "), "stdout:\n{text}");
    std::fs::remove_file(&path)?;
    Ok(())
}

#[test]
fn usage_errors_exit_two() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        strings(&["--unknown"]),
        strings(&["--plain", "--json"]),
        vec!["--capacity".to_owned(), "0".to_owned()],
        strings(&["--script"]),
        strings(&["--script", "/nonexistent/pqfoundry.script"]),
    ];
    for args in cases {
        let output = run(&args)?;
        assert_eq!(output.status.code(), Some(2), "args: {args:?}");
    }
    Ok(())
}

#[test]
fn help_is_available_without_a_terminal() -> Result<(), Box<dyn std::error::Error>> {
    let output = run(&strings(&["--help"]))?;
    let text = stdout(&output)?;
    assert_eq!(output.status.code(), Some(0));
    assert!(text.contains("USAGE:"));
    assert!(text.contains("--plain"));
    assert!(text.contains("Exit codes: 0 clean"));
    Ok(())
}
