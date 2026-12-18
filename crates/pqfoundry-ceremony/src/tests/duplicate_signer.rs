//! Duplicate-signer rejection at the quorum and coordinator layers.

use crate::approval::Decision;
use crate::coordinator::CeremonyCoordinator;
use crate::error::ErrorCode;
use crate::policy::CeremonyPolicy;
use crate::quorum::{QuorumPolicy, evaluate};
use crate::tests::{TagVerifier, approval, transcript};

#[test]
fn quorum_rejects_two_approvals_from_one_signer() -> crate::Result<()> {
    let transcript = transcript()?;
    let approvals = [
        approval(1, Decision::Approve, &transcript)?,
        approval(1, Decision::Approve, &transcript)?,
    ];
    let policy = QuorumPolicy::new(2, 2)?;
    assert_eq!(
        evaluate(&approvals, policy, &transcript, &TagVerifier).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    Ok(())
}

#[test]
fn coordinator_rejects_a_duplicate_submission() -> crate::Result<()> {
    let quorum = QuorumPolicy::new(2, 3)?;
    let policy = CeremonyPolicy::new(quorum, 0);
    let mut coordinator = CeremonyCoordinator::new(transcript()?, policy)?;
    coordinator.begin()?;
    coordinator.submit(approval(1, Decision::Approve, coordinator.transcript())?)?;
    assert_eq!(
        coordinator
            .submit(approval(1, Decision::Approve, coordinator.transcript())?)
            .map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    Ok(())
}
