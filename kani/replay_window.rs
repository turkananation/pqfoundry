//! Kani harnesses for the anti-replay window.

use crate::anti_replay::ReplayWindow;

#[kani::proof]
fn a_sequence_is_never_accepted_twice() {
    let sequence: u32 = kani::any();
    kani::assume(sequence > 0);
    let mut window = ReplayWindow::new(1);
    if window.check_and_update(1, sequence).is_ok() {
        assert!(window.check_and_update(1, sequence).is_err());
    }
}

#[kani::proof]
fn a_different_epoch_is_rejected() {
    let epoch: u32 = kani::any();
    kani::assume(epoch != 1);
    let mut window = ReplayWindow::new(1);
    assert!(window.check_and_update(epoch, 1).is_err());
}

#[kani::proof]
#[kani::unwind(6)]
fn accepted_sequences_are_unique_and_highest_is_monotonic() {
    let mut window = ReplayWindow::new(1);
    let mut accepted = [0_u32; 3];
    let mut count = 0_usize;
    for _ in 0..3 {
        let sequence: u32 = kani::any();
        kani::assume(sequence > 0 && sequence <= 16);
        let highest_before = window.highest();
        if window.check_and_update(1, sequence).is_ok() {
            for prior in accepted.iter().take(count) {
                assert!(*prior != sequence);
            }
            if let Some(slot) = accepted.get_mut(count) {
                *slot = sequence;
            }
            count += 1;
        }
        assert!(window.highest() >= highest_before);
    }
}
