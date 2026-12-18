//! End-to-end ceremony test through the public API.

use pqfoundry_ceremony::approval::{Approval, ApprovalRole, ApprovalVerifier, Decision, SignerId};
use pqfoundry_ceremony::coordinator::{CeremonyCoordinator, CeremonyState};
use pqfoundry_ceremony::error::{Error, Result};
use pqfoundry_ceremony::policy::CeremonyPolicy;
use pqfoundry_ceremony::quorum::QuorumPolicy;
use pqfoundry_ceremony::transcript::{DIGEST_BYTES, Transcript};

struct TagVerifier;

impl ApprovalVerifier for TagVerifier {
    fn verify(
        &self,
        _signer: &SignerId,
        _role: ApprovalRole,
        _decision: Decision,
        _transcript_digest: &[u8; DIGEST_BYTES],
        attestation: &[u8; 64],
    ) -> Result<()> {
        if attestation.first() == Some(&0x42) {
            Ok(())
        } else {
            Err(Error::authentication_failed(9))
        }
    }
}

fn approval(seed: u8, transcript: &Transcript) -> Result<Approval> {
    let mut attestation = [0_u8; 64];
    attestation.fill(0x42);
    Ok(Approval::new(
        SignerId::new([seed; 16])?,
        ApprovalRole::Custodian,
        Decision::Approve,
        transcript,
        attestation,
    ))
}

#[test]
fn ceremony_runs_from_draft_to_executed_with_a_verified_audit_chain() -> Result<()> {
    let mut transcript = Transcript::new(b"provision-device-42")?;
    transcript.append(b"serial=0001")?;
    transcript.append(b"epoch=7")?;

    let quorum = QuorumPolicy::new(2, 3)?;
    let policy = CeremonyPolicy::new(quorum, 0);
    let mut coordinator = CeremonyCoordinator::new(transcript, policy)?;

    assert_eq!(coordinator.state(), CeremonyState::Draft);
    assert!(coordinator.execute().is_err());
    coordinator.begin()?;
    assert_eq!(coordinator.state(), CeremonyState::Collecting);
    assert!(coordinator.begin().is_err());

    coordinator.submit(approval(1, coordinator.transcript())?)?;
    coordinator.submit(approval(2, coordinator.transcript())?)?;
    let result = coordinator.finalize(&TagVerifier)?;
    assert_eq!(result.approvals(), 2);
    assert_eq!(coordinator.state(), CeremonyState::Approved);
    assert!(
        coordinator
            .submit(approval(3, coordinator.transcript())?)
            .is_err()
    );

    let digest = coordinator.execute()?;
    assert_eq!(coordinator.state(), CeremonyState::Executed);
    assert!(coordinator.execute().is_err());
    assert_eq!(coordinator.audit().verify(), Ok(()));
    assert_eq!(coordinator.audit().digest(), digest);
    Ok(())
}

#[test]
fn ceremony_without_threshold_stays_collecting() -> Result<()> {
    let transcript = Transcript::new(b"provision-device-43")?;
    let quorum = QuorumPolicy::new(2, 3)?;
    let policy = CeremonyPolicy::new(quorum, 0);
    let mut coordinator = CeremonyCoordinator::new(transcript, policy)?;
    coordinator.begin()?;
    coordinator.submit(approval(1, coordinator.transcript())?)?;
    assert!(coordinator.finalize(&TagVerifier).is_err());
    assert_eq!(coordinator.state(), CeremonyState::Collecting);
    assert_eq!(coordinator.audit().verify(), Ok(()));
    Ok(())
}
