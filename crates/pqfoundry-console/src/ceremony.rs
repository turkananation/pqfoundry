//! Drives [`CeremonyCoordinator`] and derives the console view from it.
//!
//! The console never decides quorum, policy, attestation, or audit outcomes
//! itself: every transition and verdict comes from `pqfoundry_ceremony`. This
//! module only supplies the operator's ceremony parameters, the demo
//! verifier, and display tallies of the coordinator's own state.

use pqfoundry_ceremony::{
    ATTESTATION_BYTES, ApprovalRole, ApprovalVerifier, AuditEntry, CeremonyCoordinator,
    CeremonyPolicy, CeremonyState, DIGEST_BYTES, Decision, Error, ErrorCode, QuorumPolicy,
    QuorumResult, SignerId, Transcript,
};

use crate::approval_input::parse_approval;
use crate::view::{
    ApprovalRow, AttestationState, AuditRow, AuditStatus, AuditView, CeremonyView, DeviceView,
    PolicyView, QuorumView, digest_prefix_matches, hex,
};

/// Demo verifier for attestations whose first byte is `0x42`.
///
/// The platform supplies the real ML-DSA verifier; this console has no
/// signature implementation. Accepting one tag and rejecting everything else
/// lets both outcomes be exercised without claiming cryptographic checks.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleVerifier;

const DETAIL_DEMO_ATTESTATION: u32 = 0x0101;

impl ApprovalVerifier for ConsoleVerifier {
    fn verify(
        &self,
        _signer: &SignerId,
        _role: ApprovalRole,
        _decision: Decision,
        _transcript_digest: &[u8; DIGEST_BYTES],
        attestation: &[u8; ATTESTATION_BYTES],
    ) -> Result<(), Error> {
        if attestation.first() == Some(&0x42) {
            Ok(())
        } else {
            Err(Error::authentication_failed(DETAIL_DEMO_ATTESTATION))
        }
    }
}

/// Operator-supplied ceremony parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CeremonySpec {
    /// Device serial or custody label folded into the transcript.
    pub serial: String,
    /// Monotonic ceremony epoch folded into the transcript.
    pub epoch: u32,
    /// Required approvals.
    pub threshold: u8,
    /// Eligible custodians.
    pub total: u8,
    /// Rejection budget.
    pub max_rejections: u8,
}

impl Default for CeremonySpec {
    fn default() -> Self {
        Self {
            serial: "device-0001".to_owned(),
            epoch: 1,
            threshold: 2,
            total: 3,
            max_rejections: 0,
        }
    }
}

impl CeremonySpec {
    /// Builds the threshold policy.
    ///
    /// # Errors
    ///
    /// Rejects `t = 0`, `n = 0`, or `t > n`.
    pub fn policy(&self) -> Result<CeremonyPolicy, Error> {
        let quorum = QuorumPolicy::new(self.threshold, self.total)?;
        Ok(CeremonyPolicy::new(quorum, self.max_rejections))
    }

    /// Builds the canonical transcript this ceremony's approvals bind to.
    ///
    /// # Errors
    ///
    /// Propagates transcript length errors.
    pub fn transcript(&self) -> Result<Transcript, Error> {
        let mut transcript = Transcript::new(b"pqfoundry-console-ceremony")?;
        transcript.append(self.serial.as_bytes())?;
        transcript.append(&self.epoch.to_be_bytes())?;
        transcript.append(&[self.threshold, self.total, self.max_rejections])?;
        Ok(transcript)
    }
}

/// Why one approval record was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SubmitError {
    /// The record could not be parsed or its attestation was rejected.
    Attestation(String),
    /// The signer already submitted an approval.
    Duplicate(String),
    /// The coordinator refused the submission.
    Coordinator(String),
}

impl SubmitError {
    /// Returns the human-readable message; never includes attestation bytes.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Attestation(message) | Self::Duplicate(message) | Self::Coordinator(message) => {
                message
            }
        }
    }

    /// Returns the event kind for the events pane.
    #[must_use]
    pub const fn kind(&self) -> crate::view::EventKind {
        match self {
            Self::Attestation(_) => crate::view::EventKind::Attestation,
            Self::Duplicate(_) | Self::Coordinator(_) => crate::view::EventKind::Error,
        }
    }
}

/// One live ceremony plus the display bookkeeping the coordinator does not own.
pub struct CeremonySession {
    coordinator: CeremonyCoordinator,
    spec: CeremonySpec,
    verifier: ConsoleVerifier,
    attestations: Vec<(SignerId, AttestationState)>,
    duplicates: Vec<SignerId>,
    finalize_error: Option<String>,
}

impl CeremonySession {
    /// Creates a draft ceremony from `spec`.
    ///
    /// # Errors
    ///
    /// Propagates policy, transcript, and audit-chain errors.
    pub fn new(spec: CeremonySpec) -> Result<Self, Error> {
        let policy = spec.policy()?;
        let transcript = spec.transcript()?;
        let coordinator = CeremonyCoordinator::new(transcript, policy)?;
        Ok(Self {
            coordinator,
            spec,
            verifier: ConsoleVerifier,
            attestations: Vec::new(),
            duplicates: Vec::new(),
            finalize_error: None,
        })
    }

    /// Returns the ceremony parameters.
    pub const fn spec(&self) -> &CeremonySpec {
        &self.spec
    }

    /// Returns the lifecycle state.
    pub const fn state(&self) -> CeremonyState {
        self.coordinator.state()
    }

    /// Returns the transcript digest.
    pub fn transcript_digest(&self) -> [u8; DIGEST_BYTES] {
        self.coordinator.transcript().digest()
    }

    /// Moves from draft to collecting.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn begin(&mut self) -> Result<(), Error> {
        self.coordinator.begin()
    }

    /// Parses, checks, and submits one approval record.
    ///
    /// # Errors
    ///
    /// Returns a typed error for malformed records, duplicate signers, or any
    /// coordinator rejection.
    pub fn submit_text(&mut self, record: &str) -> Result<SignerId, SubmitError> {
        let approval = parse_approval(record, self.coordinator.transcript())
            .map_err(SubmitError::Attestation)?;
        let signer = approval.signer();
        let attestation = match approval.verify(self.coordinator.transcript(), &self.verifier) {
            Ok(()) => AttestationState::Verified,
            Err(_) => AttestationState::Invalid,
        };
        let duplicate = self
            .coordinator
            .approvals()
            .iter()
            .any(|existing| existing.signer() == signer);
        match self.coordinator.submit(approval) {
            Ok(()) => {
                self.record_attestation(signer, attestation);
                Ok(signer)
            }
            Err(error) => {
                let message = error.to_string();
                if duplicate {
                    self.duplicates.push(signer);
                    return Err(SubmitError::Duplicate(format!(
                        "duplicate signer {}: {message}",
                        crate::view::short_digest(signer.as_bytes())
                    )));
                }
                Err(SubmitError::Coordinator(message))
            }
        }
    }

    /// Evaluates quorum and policy through the coordinator.
    ///
    /// # Errors
    ///
    /// Propagates attestation, duplicate, quorum, and policy errors. The
    /// ceremony stays `Collecting` so the operator can retry.
    pub fn finalize(&mut self) -> Result<QuorumResult, Error> {
        match self.coordinator.finalize(&self.verifier) {
            Ok(result) => {
                self.finalize_error = None;
                Ok(result)
            }
            Err(error) => {
                self.finalize_error = Some(error.to_string());
                Err(error)
            }
        }
    }

    /// Marks a collecting ceremony rejected.
    ///
    /// # Errors
    ///
    /// Rejects any other source state.
    pub fn reject(&mut self) -> Result<(), Error> {
        self.coordinator.reject()
    }

    /// Executes an approved ceremony after checking the typed digest prefix.
    ///
    /// # Errors
    ///
    /// Returns a message when the prefix is too short, does not match, or the
    /// coordinator rejects the state.
    pub fn execute(&mut self, prefix: &str) -> Result<[u8; DIGEST_BYTES], String> {
        let digest = self.transcript_digest();
        if prefix.trim().len() < crate::view::MIN_DIGEST_PREFIX {
            return Err(format!(
                "execute needs at least {} hex digits of the ceremony digest",
                crate::view::MIN_DIGEST_PREFIX
            ));
        }
        if !digest_prefix_matches(prefix, &digest) {
            return Err(format!(
                "digest prefix does not match the ceremony digest {}",
                crate::view::short_digest(&digest)
            ));
        }
        self.coordinator
            .execute()
            .map_err(|error| error.to_string())
    }

    /// Recomputes the whole audit chain.
    #[must_use]
    pub fn verify_audit(&self) -> bool {
        self.coordinator.audit().verify().is_ok()
    }

    /// Derives the pane view from the coordinator.
    #[must_use]
    pub fn view(&self, device: DeviceView) -> CeremonyView {
        CeremonyView {
            state: Some(self.coordinator.state()),
            policy: Some(PolicyView {
                threshold: self.coordinator.policy().quorum().threshold(),
                total: self.coordinator.policy().quorum().total(),
                max_rejections: self.coordinator.policy().max_rejections(),
            }),
            transcript_digest: Some(self.transcript_digest()),
            approvals: self.approval_rows(),
            quorum: self.quorum_view(),
            audit: self.audit_view(),
            device,
        }
    }

    fn record_attestation(&mut self, signer: SignerId, state: AttestationState) {
        if let Some(slot) = self
            .attestations
            .iter_mut()
            .find(|(existing, _)| *existing == signer)
        {
            slot.1 = state;
        } else {
            self.attestations.push((signer, state));
        }
    }

    fn attestation(&self, signer: SignerId) -> AttestationState {
        self.attestations
            .iter()
            .find(|(existing, _)| *existing == signer)
            .map_or(AttestationState::Pending, |(_, state)| *state)
    }

    fn approval_rows(&self) -> Vec<ApprovalRow> {
        self.coordinator
            .approvals()
            .iter()
            .enumerate()
            .map(|(position, approval)| ApprovalRow {
                position,
                signer: approval.signer(),
                role: approval.role(),
                decision: approval.decision(),
                attestation: self.attestation(approval.signer()),
                duplicate: self.duplicates.contains(&approval.signer()),
            })
            .collect()
    }

    fn quorum_view(&self) -> QuorumView {
        let policy = self.coordinator.policy().quorum();
        let mut approvals = 0_u8;
        let mut rejections = 0_u8;
        let mut signers: Vec<SignerId> = Vec::new();
        for approval in self.coordinator.approvals() {
            match approval.decision() {
                Decision::Approve => approvals = approvals.saturating_add(1),
                Decision::Reject => rejections = rejections.saturating_add(1),
            }
            if !signers.contains(&approval.signer()) {
                signers.push(approval.signer());
            }
        }
        QuorumView {
            approvals,
            rejections,
            threshold: policy.threshold(),
            total: policy.total(),
            distinct_signers: signers.len(),
            remaining: policy.threshold().saturating_sub(approvals),
            met: policy.is_met(approvals),
            retryable: self.coordinator.state() == CeremonyState::Collecting
                && self.finalize_error.is_some(),
            last_error: self.finalize_error.clone(),
        }
    }

    fn audit_view(&self) -> AuditView {
        let log = self.coordinator.audit();
        let status = if log.verify().is_ok() {
            AuditStatus::Verified
        } else {
            AuditStatus::Broken
        };
        let entries = log.entries().iter().map(audit_row).collect();
        AuditView::new(entries, log.digest(), status)
    }
}

fn audit_row(entry: &AuditEntry) -> AuditRow {
    AuditRow {
        index: entry.sequence(),
        digest: *entry.digest(),
        label: audit_label(entry.payload()),
    }
}

const KNOWN_LABELS: [&[u8]; 6] = [
    b"ceremony-created",
    b"ceremony-begin",
    b"ceremony-approved",
    b"ceremony-rejected",
    b"ceremony-executed",
    b"approval",
];

fn audit_label(payload: &[u8]) -> String {
    for known in KNOWN_LABELS {
        if payload.starts_with(known) {
            return String::from_utf8_lossy(known).into_owned();
        }
    }
    let preview = payload.get(..payload.len().min(8)).unwrap_or_default();
    format!("unknown({})", hex(preview))
}

/// Classifies a coordinator error for the events pane.
#[must_use]
pub fn error_kind(code: ErrorCode) -> crate::view::EventKind {
    match code {
        ErrorCode::QuorumNotMet => crate::view::EventKind::Quorum,
        ErrorCode::PolicyDenied => crate::view::EventKind::Policy,
        ErrorCode::AuthenticationFailed => crate::view::EventKind::Attestation,
        _ => crate::view::EventKind::Error,
    }
}
