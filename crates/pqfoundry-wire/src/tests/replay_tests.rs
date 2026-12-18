//! Anti-replay window tests.

use crate::anti_replay::ReplayWindow;
use crate::error::ErrorCode;

#[test]
fn accepts_each_sequence_once() -> crate::Result<()> {
    let mut window = ReplayWindow::new(7);
    assert_eq!(window.epoch(), 7);
    assert_eq!(window.highest(), 0);

    assert_eq!(window.check_and_update(7, 1), Ok(()));
    assert_eq!(window.check_and_update(7, 2), Ok(()));
    assert_eq!(window.check_and_update(7, 3), Ok(()));
    assert_eq!(window.highest(), 3);

    assert_eq!(
        window.check_and_update(7, 2).map_err(|error| error.code()),
        Err(ErrorCode::ReplayDetected)
    );
    assert_eq!(
        window.check_and_update(7, 0).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        window.check_and_update(8, 9).map_err(|error| error.code()),
        Err(ErrorCode::ReplayDetected)
    );
    Ok(())
}

#[test]
fn accepts_reordering_inside_the_window() -> crate::Result<()> {
    let mut window = ReplayWindow::new(1);
    assert_eq!(window.check_and_update(1, 60), Ok(()));
    assert_eq!(window.check_and_update(1, 59), Ok(()));
    assert_eq!(window.check_and_update(1, 30), Ok(()));
    assert_eq!(
        window.check_and_update(1, 59).map_err(|error| error.code()),
        Err(ErrorCode::ReplayDetected)
    );
    Ok(())
}

#[test]
fn rejects_sequences_older_than_the_window() -> crate::Result<()> {
    let mut window = ReplayWindow::new(1);
    for sequence in 1..=70 {
        assert_eq!(window.check_and_update(1, sequence), Ok(()));
    }
    assert_eq!(window.highest(), 70);
    assert_eq!(
        window.check_and_update(1, 7).map_err(|error| error.code()),
        Err(ErrorCode::ReplayDetected)
    );
    assert_eq!(
        window.check_and_update(1, 6).map_err(|error| error.code()),
        Err(ErrorCode::ReplayDetected)
    );
    Ok(())
}

#[test]
fn epoch_reset_only_moves_forward() -> crate::Result<()> {
    let mut window = ReplayWindow::new(1);
    assert_eq!(window.check_and_update(1, 5), Ok(()));
    assert_eq!(
        window.reset_epoch(1).map_err(|error| error.code()),
        Err(ErrorCode::RollbackDetected)
    );
    assert_eq!(window.reset_epoch(2), Ok(()));
    assert_eq!(window.epoch(), 2);
    assert_eq!(window.highest(), 0);
    assert_eq!(window.bitmap(), 0);
    assert_eq!(window.check_and_update(2, 1), Ok(()));
    Ok(())
}
