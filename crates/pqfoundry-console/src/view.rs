//! Pure view data shared by the TUI, plain, and JSON renderers.
//!
//! Nothing here decides ceremony outcomes: states, verdicts, and digests are
//! copied from `pqfoundry_ceremony` values by [`crate::ceremony`], and the
//! renderers only format them. Attestation bytes and PUF secrets never enter
//! this model.

use std::fmt::Write as _;

use pqfoundry_ceremony::{ApprovalRole, CeremonyState, DIGEST_BYTES, Decision, SignerId};
use pqfoundry_device::PufState;

/// Number of hex characters kept in a short digest.
pub const SHORT_DIGEST_HEX: usize = 16;

/// Minimum hex prefix accepted for the `execute` confirmation.
pub const MIN_DIGEST_PREFIX: usize = 8;

/// Formats bytes as lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Formats a digest as its first [`SHORT_DIGEST_HEX`] hex characters plus `..`.
#[must_use]
pub fn short_digest(bytes: &[u8]) -> String {
    let full = hex(bytes);
    let prefix: String = full.chars().take(SHORT_DIGEST_HEX).collect();
    format!("{prefix}..")
}

/// Formats an optional digest, using `-` when absent.
#[must_use]
pub fn digest_word(digest: Option<&[u8; DIGEST_BYTES]>) -> String {
    digest.map_or_else(|| "-".to_owned(), |bytes| short_digest(bytes))
}

/// Returns `true` when `prefix` is a long-enough hex prefix of `digest`.
#[must_use]
pub fn digest_prefix_matches(prefix: &str, digest: &[u8]) -> bool {
    let prefix = prefix.trim().to_ascii_lowercase();
    if prefix.len() < MIN_DIGEST_PREFIX || !prefix.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return false;
    }
    hex(digest).starts_with(&prefix)
}

/// Ceremony lifecycle as an uppercase word.
#[must_use]
pub const fn state_word(state: Option<CeremonyState>) -> &'static str {
    match state {
        None => "NO-CEREMONY",
        Some(CeremonyState::Draft) => "DRAFT",
        Some(CeremonyState::Collecting) => "COLLECTING",
        Some(CeremonyState::Approved) => "APPROVED",
        Some(CeremonyState::Rejected) => "REJECTED",
        Some(CeremonyState::Executed) => "EXECUTED",
    }
}

/// Custodian role as a lowercase word.
#[must_use]
pub const fn role_word(role: ApprovalRole) -> &'static str {
    match role {
        ApprovalRole::Custodian => "custodian",
        ApprovalRole::SecurityOfficer => "security-officer",
        ApprovalRole::Auditor => "auditor",
    }
}

/// Approval decision as a lowercase word.
#[must_use]
pub const fn decision_word(decision: Decision) -> &'static str {
    match decision {
        Decision::Approve => "approve",
        Decision::Reject => "reject",
    }
}

/// PUF enrollment state as a lowercase word.
#[must_use]
pub const fn puf_word(state: PufState) -> &'static str {
    match state {
        PufState::Unenrolled => "unenrolled",
        PufState::Enrolled => "enrolled",
        PufState::Locked => "locked",
    }
}

/// Result of checking one approval's transcript binding and attestation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttestationState {
    /// Not checked yet.
    Pending,
    /// Bound to this transcript and accepted by the verifier.
    Verified,
    /// Wrong transcript or rejected attestation.
    Invalid,
}

impl AttestationState {
    /// Returns the lowercase word shown in tables.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Invalid => "invalid",
        }
    }
}

/// One row of the approvals table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalRow {
    /// Zero-based submission order.
    pub position: usize,
    /// Custodian identifier; public, never secret.
    pub signer: SignerId,
    /// Custodian role.
    pub role: ApprovalRole,
    /// Approve or reject.
    pub decision: Decision,
    /// Attestation check result.
    pub attestation: AttestationState,
    /// A second submission from this signer was attempted and refused.
    pub duplicate: bool,
}

/// Quorum progress. Tallies are a display preview; only `finalize` decides.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QuorumView {
    /// Approving approvals submitted.
    pub approvals: u8,
    /// Rejecting approvals submitted.
    pub rejections: u8,
    /// Required approvals.
    pub threshold: u8,
    /// Eligible custodians.
    pub total: u8,
    /// Distinct signers among the submitted approvals.
    pub distinct_signers: usize,
    /// Approvals still needed for the threshold.
    pub remaining: u8,
    /// `QuorumPolicy::is_met` for the current approval count.
    pub met: bool,
    /// The last finalize attempt failed while the state stayed `Collecting`.
    pub retryable: bool,
    /// Word for the last finalize failure.
    pub last_error: Option<String>,
}

/// Policy fields shown in the header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyView {
    /// Required approvals.
    pub threshold: u8,
    /// Eligible custodians.
    pub total: u8,
    /// Rejection budget.
    pub max_rejections: u8,
}

/// Verification status of the whole audit chain.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuditStatus {
    /// Not verified in this session yet.
    #[default]
    Unchecked,
    /// `AuditLog::verify` recomputed every link successfully.
    Verified,
    /// `AuditLog::verify` reported a broken chain.
    Broken,
}

impl AuditStatus {
    /// Returns the lowercase status word.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Verified => "verified",
            Self::Broken => "BROKEN",
        }
    }

    /// Returns the per-entry verify column word.
    #[must_use]
    pub const fn entry_word(self) -> &'static str {
        match self {
            Self::Unchecked => "-",
            Self::Verified => "ok",
            Self::Broken => "fail",
        }
    }
}

/// One audit-chain entry as displayed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRow {
    /// Zero-based chain position.
    pub index: u32,
    /// Entry digest.
    pub digest: [u8; DIGEST_BYTES],
    /// Payload label (`ceremony-begin`, `approval`, ...).
    pub label: String,
}

/// Audit chain pane data.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuditView {
    /// Entries in chain order.
    pub entries: Vec<AuditRow>,
    /// Head digest; all-zero for an empty chain.
    pub head: [u8; DIGEST_BYTES],
    /// Chain-level verification status.
    pub status: AuditStatus,
}

impl AuditView {
    /// Creates a view from explicit parts.
    #[must_use]
    pub fn new(entries: Vec<AuditRow>, head: [u8; DIGEST_BYTES], status: AuditStatus) -> Self {
        Self {
            entries,
            head,
            status,
        }
    }

    /// Creates an empty, unchecked view.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }
}

/// Read-only device-model fields. `None` means the device API does not expose
/// the value in the current state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceView {
    /// Durable signing-index counter (burned OTP bits).
    pub index_counter: Option<u32>,
    /// Currently reserved leaf index.
    pub index_reserved: Option<u32>,
    /// Burned OTP bits.
    pub otp_burned: Option<u32>,
    /// Total OTP bits.
    pub otp_bits: u32,
    /// PUF enrollment state.
    pub puf_state: PufState,
    /// Encoded demo-CSR length.
    pub csr_len: Option<usize>,
    /// SHA3-256 digest of the demo CSR.
    pub csr_digest: Option<[u8; DIGEST_BYTES]>,
}

impl DeviceView {
    /// Creates a view with no device attached.
    #[must_use]
    pub const fn unattached() -> Self {
        Self {
            index_counter: None,
            index_reserved: None,
            otp_burned: None,
            otp_bits: pqfoundry_device::OTP_BITS,
            puf_state: PufState::Unenrolled,
            csr_len: None,
            csr_digest: None,
        }
    }
}

impl Default for DeviceView {
    fn default() -> Self {
        Self::unattached()
    }
}

/// Everything the panes display, derived from the ceremony crate.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CeremonyView {
    /// Lifecycle state, `None` before a ceremony exists.
    pub state: Option<CeremonyState>,
    /// Threshold policy.
    pub policy: Option<PolicyView>,
    /// Transcript digest that approvals bind to.
    pub transcript_digest: Option<[u8; DIGEST_BYTES]>,
    /// Submitted approvals in submission order.
    pub approvals: Vec<ApprovalRow>,
    /// Quorum progress.
    pub quorum: QuorumView,
    /// Audit chain.
    pub audit: AuditView,
    /// Read-only device model.
    pub device: DeviceView,
}

impl CeremonyView {
    /// Returns the policy as `t-of-n`, or `-`.
    #[must_use]
    pub fn policy_word(&self) -> String {
        self.policy.map_or_else(
            || "-".to_owned(),
            |policy| format!("{}-of-{}", policy.threshold, policy.total),
        )
    }

    /// Returns the state word with a retry marker after a failed finalize.
    #[must_use]
    pub fn state_badge(&self) -> String {
        let state = state_word(self.state);
        if self.quorum.retryable {
            format!("{state} (retry allowed)")
        } else {
            state.to_owned()
        }
    }
}

/// Kind of a typed console event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// General information.
    Info,
    /// Ceremony lifecycle transition.
    Ceremony,
    /// Quorum evaluation.
    Quorum,
    /// Policy authorization.
    Policy,
    /// Audit chain operation.
    Audit,
    /// Approval parsing or attestation.
    Attestation,
    /// Device model.
    Device,
    /// Failure.
    Error,
}

impl EventKind {
    /// Returns the lowercase label shown in the events pane.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Ceremony => "ceremony",
            Self::Quorum => "quorum",
            Self::Policy => "policy",
            Self::Audit => "audit",
            Self::Attestation => "attestation",
            Self::Device => "device",
            Self::Error => "error",
        }
    }
}

/// One typed event in the events pane.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    /// Monotonic sequence number starting at 1.
    pub sequence: u64,
    /// Typed category.
    pub kind: EventKind,
    /// Human-readable text; never contains secrets or raw approvals.
    pub text: String,
}
