//! End-to-end wire protocol test: frame, authenticate, replay-check, rollback-check.

use pqfoundry_wire::Result;
use pqfoundry_wire::anti_replay::ReplayWindow;
use pqfoundry_wire::auth::{MlDsaAteVerifier, tags_match};
use pqfoundry_wire::frame::{Frame, FrameKind, MAX_FRAME_BYTES};
use pqfoundry_wire::rollback::RollbackGuard;

#[test]
fn framed_request_is_authenticated_replay_checked_and_rollback_checked() -> Result<()> {
    let tag = [0x42_u8; 32];
    let frame = Frame::new(FrameKind::ProvisionRequest, 7, 1, &tag, &[1, 2, 3, 4])?;

    let mut buffer = [0_u8; MAX_FRAME_BYTES];
    let len = frame.encode(&mut buffer)?;
    let encoded = match buffer.get(..len) {
        Some(encoded) => encoded,
        None => return Err(pqfoundry_wire::Error::internal(1)),
    };
    let decoded = Frame::decode(encoded)?;
    assert_eq!(decoded.epoch(), 7);
    assert_eq!(decoded.sequence(), 1);
    assert_eq!(decoded.payload(), &[1, 2, 3, 4]);

    let verifier = MlDsaAteVerifier::new(|_, _, _, _, provided| tags_match(&tag, provided));
    decoded.verify(&verifier)?;

    let mut guard = RollbackGuard::new(7, 1);
    guard.check_epoch(decoded.epoch())?;
    guard.check_version(1)?;
    guard.commit_epoch(decoded.epoch())?;

    let mut window = ReplayWindow::new(7);
    window.check_and_update(decoded.epoch(), decoded.sequence())?;
    assert!(
        window
            .check_and_update(decoded.epoch(), decoded.sequence())
            .is_err()
    );
    Ok(())
}

#[test]
fn stale_epoch_and_version_are_rejected() -> Result<()> {
    let guard = RollbackGuard::new(9, 4);
    assert!(guard.check_epoch(8).is_err());
    assert!(guard.check_epoch(9).is_ok());
    assert!(guard.check_version(3).is_err());
    assert!(guard.check_version(4).is_ok());

    let mut window = ReplayWindow::new(9);
    assert!(window.check_and_update(8, 1).is_err());
    assert!(window.check_and_update(9, 1).is_ok());
    assert!(window.reset_epoch(8).is_err());
    assert!(window.reset_epoch(10).is_ok());
    Ok(())
}
