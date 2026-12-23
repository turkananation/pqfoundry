//! Text encoding of custodian approvals for files and pasted input.
//!
//! One record per line, fields in any order:
//!
//! ```text
//! signer=<32 hex> role=<role> decision=<approve|reject>
//! digest=<64 hex, optional> attestation=<128 hex>
//! ```
//!
//! With `digest` omitted the approval binds to the current ceremony
//! transcript. The attestation is opaque signature material: it is parsed but
//! never displayed, logged, or echoed in an error message.

use pqfoundry_ceremony::{
    ATTESTATION_BYTES, Approval, ApprovalRole, Decision, SignerId, Transcript,
};

/// Parses one approval record and binds it to `transcript` when no digest is
/// given.
///
/// # Errors
///
/// Returns a message naming the offending field; attestation bytes are never
/// included.
pub fn parse_approval(text: &str, transcript: &Transcript) -> Result<Approval, String> {
    let mut signer: Option<SignerId> = None;
    let mut role: Option<ApprovalRole> = None;
    let mut decision: Option<Decision> = None;
    let mut digest: Option<[u8; pqfoundry_ceremony::DIGEST_BYTES]> = None;
    let mut attestation: Option<[u8; ATTESTATION_BYTES]> = None;
    for token in text.split_whitespace() {
        let (key, value) = token
            .split_once('=')
            .ok_or_else(|| "approval fields must be key=value".to_owned())?;
        match key {
            "signer" => set_once(
                &mut signer,
                SignerId::new(fixed(value, "signer")?)
                    .map_err(|error| format!("signer: {error}"))?,
                key,
            )?,
            "role" => set_once(&mut role, parse_role(value)?, key)?,
            "decision" => set_once(&mut decision, parse_decision(value)?, key)?,
            "digest" => set_once(&mut digest, fixed(value, "digest")?, key)?,
            "attestation" => set_once(&mut attestation, fixed(value, "attestation")?, key)?,
            other => return Err(format!("unknown approval field {other}")),
        }
    }
    let signer = signer.ok_or_else(|| "approval is missing signer=".to_owned())?;
    let role = role.ok_or_else(|| "approval is missing role=".to_owned())?;
    let decision = decision.ok_or_else(|| "approval is missing decision=".to_owned())?;
    let attestation = attestation.ok_or_else(|| "approval is missing attestation=".to_owned())?;
    Ok(match digest {
        Some(digest) => Approval::from_parts(signer, role, decision, digest, attestation),
        None => Approval::new(signer, role, decision, transcript, attestation),
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T, key: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("approval field {key} appears more than once"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_role(word: &str) -> Result<ApprovalRole, String> {
    match word {
        "custodian" => Ok(ApprovalRole::Custodian),
        "security-officer" | "officer" => Ok(ApprovalRole::SecurityOfficer),
        "auditor" => Ok(ApprovalRole::Auditor),
        other => Err(format!("unknown role {other}")),
    }
}

fn parse_decision(word: &str) -> Result<Decision, String> {
    match word {
        "approve" => Ok(Decision::Approve),
        "reject" => Ok(Decision::Reject),
        other => Err(format!("unknown decision {other}")),
    }
}

fn fixed<const N: usize>(text: &str, field: &str) -> Result<[u8; N], String> {
    let bytes = decode_hex(text)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| {
        format!(
            "{field} must be {N} bytes ({} hex digits)",
            N.saturating_mul(2)
        )
    })
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let [high, low] = pair else {
            return Err("hex needs an even number of digits".to_owned());
        };
        out.push((hex_digit(*high)? << 4) | hex_digit(*low)?);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex digit {}", char::from(other))),
    }
}
