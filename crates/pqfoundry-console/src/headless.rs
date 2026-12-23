//! Line-oriented and JSON renderers for non-TTY or forced-headless runs.
//!
//! Both read the same [`App`] state as the TUI. `--plain` emits stable
//! `key: value` lines; `--json` emits the custody-record document. Neither
//! prints attestation bytes, PUF secrets, or any other secret material.

use serde_json::{Value, json};

use crate::app::App;
use crate::view::{
    AuditStatus, CeremonyView, Event, decision_word, digest_word, hex, puf_word, role_word,
    short_digest, state_word,
};

/// Renders the console state as line-oriented text.
#[must_use]
pub fn render_plain(app: &App) -> String {
    let view = app.view();
    let mut lines = Vec::new();
    lines.push(format!(
        "pqfoundry-console state={} policy={} max-rejections={} transcript={}",
        view.state_badge(),
        view.policy_word(),
        view.policy.map_or(0, |policy| policy.max_rejections),
        digest_word(view.transcript_digest.as_ref())
    ));
    lines.push(quorum_line(view));
    if let Some(error) = &view.quorum.last_error {
        lines.push(format!("quorum-error: {error}"));
    }
    push_approvals(&mut lines, view);
    push_audit(&mut lines, view);
    push_device(&mut lines, view);
    push_events(&mut lines, app.events());
    lines.push(format!("message: {}", app.message().unwrap_or("none")));
    lines.push(format!("export: {}", app.last_export().unwrap_or("none")));
    lines.join("\n")
}

fn quorum_line(view: &CeremonyView) -> String {
    let quorum = &view.quorum;
    format!(
        "quorum: approvals={}/{} remaining={} rejections={} max-rejections={} distinct-signers={} met={} retryable={}",
        quorum.approvals,
        quorum.threshold,
        quorum.remaining,
        quorum.rejections,
        view.policy.map_or(0, |policy| policy.max_rejections),
        quorum.distinct_signers,
        yes_no(quorum.met),
        yes_no(quorum.retryable)
    )
}

fn push_approvals(lines: &mut Vec<String>, view: &CeremonyView) {
    lines.push("approvals:".to_owned());
    if view.approvals.is_empty() {
        lines.push("  (none)".to_owned());
        return;
    }
    for row in &view.approvals {
        lines.push(format!(
            "  {} signer={} role={} decision={} attestation={} duplicate={}",
            row.position,
            short_digest(row.signer.as_bytes()),
            role_word(row.role),
            decision_word(row.decision),
            row.attestation.label(),
            yes_no(row.duplicate)
        ));
    }
}

fn push_audit(lines: &mut Vec<String>, view: &CeremonyView) {
    let audit = &view.audit;
    lines.push(format!(
        "audit: verify={} head={} entries={}",
        audit.status.label(),
        short_digest(&audit.head),
        audit.entries.len()
    ));
    for entry in &audit.entries {
        lines.push(format!(
            "  {} digest={} label={} verify={}",
            entry.index,
            short_digest(&entry.digest),
            entry.label,
            audit.status.entry_word()
        ));
    }
}

fn push_device(lines: &mut Vec<String>, view: &CeremonyView) {
    let device = &view.device;
    lines.push(format!(
        "device: index counter={} reserved={} otp={}/{} puf={} csr={} len={}",
        optional(device.index_counter),
        optional(device.index_reserved),
        optional(device.otp_burned),
        device.otp_bits,
        puf_word(device.puf_state),
        device
            .csr_digest
            .as_ref()
            .map_or_else(|| "-".to_owned(), |digest| short_digest(digest)),
        optional(device.csr_len)
    ));
}

fn push_events(lines: &mut Vec<String>, events: &[Event]) {
    lines.push("events:".to_owned());
    if events.is_empty() {
        lines.push("  (none)".to_owned());
    }
    for event in events {
        lines.push(format!(
            "  {:04} {} {}",
            event.sequence,
            event.kind.label(),
            event.text
        ));
    }
}

fn optional<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Renders the custody record as pretty JSON.
///
/// # Errors
///
/// Returns the `serde_json` error if the document cannot be serialized.
pub fn custody_json(app: &App) -> Result<String, serde_json::Error> {
    let view = app.view();
    let document = json!({
        "format": "pqfoundry-custody/1",
        "state": state_word(view.state),
        "state_badge": view.state_badge(),
        "policy": view.policy.map(|policy| json!({
            "threshold": policy.threshold,
            "total": policy.total,
            "max_rejections": policy.max_rejections,
        })),
        "transcript_digest": view.transcript_digest.as_ref().map(|digest| hex(digest)),
        "quorum": quorum_json(view),
        "approvals": approvals_json(view),
        "audit": audit_json(view),
        "device": device_json(view),
        "events": events_json(app.events()),
    });
    serde_json::to_string_pretty(&document)
}

fn quorum_json(view: &CeremonyView) -> Value {
    let quorum = &view.quorum;
    json!({
        "approvals": quorum.approvals,
        "threshold": quorum.threshold,
        "total": quorum.total,
        "remaining": quorum.remaining,
        "rejections": quorum.rejections,
        "max_rejections": view.policy.map_or(0, |policy| policy.max_rejections),
        "distinct_signers": quorum.distinct_signers,
        "met": quorum.met,
        "retryable": quorum.retryable,
        "last_error": quorum.last_error,
    })
}

fn approvals_json(view: &CeremonyView) -> Vec<Value> {
    view.approvals
        .iter()
        .map(|row| {
            json!({
                "position": row.position,
                "signer": hex(row.signer.as_bytes()),
                "role": role_word(row.role),
                "decision": decision_word(row.decision),
                "attestation": row.attestation.label(),
                "duplicate": row.duplicate,
            })
        })
        .collect()
}

fn audit_json(view: &CeremonyView) -> Value {
    let audit = &view.audit;
    let entries: Vec<Value> = audit
        .entries
        .iter()
        .map(|entry| {
            json!({
                "index": entry.index,
                "digest": hex(&entry.digest),
                "label": entry.label,
                "verify": audit.status.entry_word(),
            })
        })
        .collect();
    json!({
        "status": audit.status.label(),
        "verified": matches!(audit.status, AuditStatus::Verified),
        "head": hex(&audit.head),
        "entries": entries,
    })
}

fn device_json(view: &CeremonyView) -> Value {
    let device = &view.device;
    json!({
        "index_counter": device.index_counter,
        "index_reserved": device.index_reserved,
        "otp_burned": device.otp_burned,
        "otp_bits": device.otp_bits,
        "puf_state": puf_word(device.puf_state),
        "csr_len": device.csr_len,
        "csr_digest": device.csr_digest.as_ref().map(|digest| hex(digest)),
    })
}

fn events_json(events: &[Event]) -> Vec<Value> {
    events
        .iter()
        .map(|event| {
            json!({
                "sequence": event.sequence,
                "kind": event.kind.label(),
                "text": event.text,
            })
        })
        .collect()
}
