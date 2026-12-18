//! Quorum evaluation tests.

use crate::approval::Decision;
use crate::error::ErrorCode;
use crate::policy::CeremonyPolicy;
use crate::quorum::{QuorumPolicy, evaluate};
use crate::tests::{TagVerifier, approval, transcript};

#[test]
fn threshold_is_met_by_distinct_approvals() -> crate::Result<()> {
    let transcript = transcript()?;
    let approvals = [
        approval(1, Decision::Approve, &transcript)?,
        approval(2, Decision::Approve, &transcript)?,
    ];
    let policy = QuorumPolicy::new(2, 3)?;
    let result = evaluate(&approvals, policy, &transcript, &TagVerifier)?;
    assert_eq!(result.approvals(), 2);
    assert_eq!(result.rejections(), 0);
    assert_eq!(result.signers().len(), 2);
    assert!(result.is_approved(policy));
    Ok(())
}

#[test]
fn missing_threshold_is_rejected() -> crate::Result<()> {
    let transcript = transcript()?;
    let approvals = [approval(1, Decision::Approve, &transcript)?];
    let policy = QuorumPolicy::new(2, 3)?;
    assert_eq!(
        evaluate(&approvals, policy, &transcript, &TagVerifier).map_err(|error| error.code()),
        Err(ErrorCode::QuorumNotMet)
    );
    Ok(())
}

#[test]
fn rejections_do_not_count_toward_the_threshold() -> crate::Result<()> {
    let transcript = transcript()?;
    let approvals = [
        approval(1, Decision::Approve, &transcript)?,
        approval(2, Decision::Reject, &transcript)?,
    ];
    let policy = QuorumPolicy::new(2, 3)?;
    assert_eq!(
        evaluate(&approvals, policy, &transcript, &TagVerifier).map_err(|error| error.code()),
        Err(ErrorCode::QuorumNotMet)
    );
    Ok(())
}

#[test]
fn invalid_attestation_is_rejected() -> crate::Result<()> {
    let transcript = transcript()?;
    let mut approvals = [approval(1, Decision::Approve, &transcript)?];
    if let Some(first) = approvals.first_mut() {
        *first = crate::approval::Approval::from_parts(
            first.signer(),
            first.role(),
            first.decision(),
            *first.transcript_digest(),
            [0x11; 64],
        );
    }
    let policy = QuorumPolicy::new(1, 1)?;
    assert_eq!(
        evaluate(&approvals, policy, &transcript, &TagVerifier).map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn approval_for_another_transcript_is_rejected() -> crate::Result<()> {
    let first = transcript()?;
    let mut second = transcript()?;
    second.append(b"different")?;
    let approvals = [approval(1, Decision::Approve, &first)?];
    let policy = QuorumPolicy::new(1, 1)?;
    assert_eq!(
        evaluate(&approvals, policy, &second, &TagVerifier).map_err(|error| error.code()),
        Err(ErrorCode::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn policy_authorizes_quorum_and_enforces_rejection_budget() -> crate::Result<()> {
    let transcript = transcript()?;
    let approvals = [
        approval(1, Decision::Approve, &transcript)?,
        approval(2, Decision::Approve, &transcript)?,
        approval(3, Decision::Reject, &transcript)?,
    ];
    let quorum = QuorumPolicy::new(2, 3)?;
    let result = evaluate(&approvals, quorum, &transcript, &TagVerifier)?;
    assert_eq!(result.rejections(), 1);

    let strict = CeremonyPolicy::new(quorum, 0);
    assert_eq!(
        strict.authorize(&result).map_err(|error| error.code()),
        Err(ErrorCode::PolicyDenied)
    );
    let lenient = CeremonyPolicy::new(quorum, 1);
    assert_eq!(lenient.authorize(&result), Ok(()));
    Ok(())
}

#[test]
fn transcripts_are_deterministic_and_domain_separated() -> crate::Result<()> {
    let first = transcript()?;
    let second = transcript()?;
    assert_eq!(first, second);
    assert_eq!(first.digest(), second.digest());

    let mut extended = transcript()?;
    extended.append(b"extra")?;
    assert_ne!(extended.digest(), first.digest());

    let mut other_domain = crate::transcript::Transcript::new(b"other-domain")?;
    other_domain.append(b"payload")?;
    assert_ne!(other_domain.digest(), first.digest());
    Ok(())
}

#[test]
fn quorum_policy_validates_threshold_and_total() {
    assert!(QuorumPolicy::new(0, 1).is_err());
    assert!(QuorumPolicy::new(1, 0).is_err());
    assert!(QuorumPolicy::new(3, 2).is_err());
    assert!(QuorumPolicy::new(2, 2).is_ok());
}
