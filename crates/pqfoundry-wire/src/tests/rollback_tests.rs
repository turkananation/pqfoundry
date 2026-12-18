//! Rollback guard tests.

use crate::error::ErrorCode;
use crate::rollback::RollbackGuard;

#[test]
fn floors_reject_older_epochs_and_versions() {
    let guard = RollbackGuard::new(5, 3);
    assert_eq!(guard.epoch_floor(), 5);
    assert_eq!(guard.version_floor(), 3);
    assert!(guard.check_epoch(5).is_ok());
    assert!(guard.check_epoch(6).is_ok());
    assert_eq!(
        guard.check_epoch(4).map_err(|error| error.code()),
        Err(ErrorCode::RollbackDetected)
    );
    assert!(guard.check_version(3).is_ok());
    assert_eq!(
        guard.check_version(2).map_err(|error| error.code()),
        Err(ErrorCode::RollbackDetected)
    );
}

#[test]
fn commits_only_move_forward() -> crate::Result<()> {
    let mut guard = RollbackGuard::new(1, 1);
    guard.commit_epoch(3)?;
    assert_eq!(guard.epoch_floor(), 3);
    assert_eq!(
        guard.commit_epoch(2).map_err(|error| error.code()),
        Err(ErrorCode::RollbackDetected)
    );
    assert_eq!(guard.epoch_floor(), 3);

    guard.commit_version(9)?;
    assert_eq!(guard.version_floor(), 9);
    assert_eq!(
        guard.commit_version(8).map_err(|error| error.code()),
        Err(ErrorCode::RollbackDetected)
    );
    assert_eq!(guard.version_floor(), 9);
    Ok(())
}
