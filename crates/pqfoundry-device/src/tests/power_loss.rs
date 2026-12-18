//! Exhaustive bounded power-loss tests for the signing index.

use crate::error::Result;
use crate::index::{IndexManager, IndexStorage};
use crate::otp::SimOtp;

/// Storage that persists an increment and can then report an interruption,
/// modelling power loss between the OTP write and the caller seeing success.
#[derive(Clone, Debug)]
struct InterruptingStorage {
    otp: SimOtp,
    interrupt_on_advance: bool,
}

impl IndexStorage for InterruptingStorage {
    fn read_counter(&self) -> Result<u32> {
        self.otp.read_counter()
    }

    fn advance(&mut self, expected: u32, next: u32) -> Result<()> {
        self.otp.advance(expected, next)?;
        if self.interrupt_on_advance {
            Err(crate::error::Error::interrupted(1))
        } else {
            Ok(())
        }
    }
}

fn fresh() -> InterruptingStorage {
    InterruptingStorage {
        otp: SimOtp::new(),
        interrupt_on_advance: false,
    }
}

#[test]
fn power_loss_after_reserve_skips_the_index() -> Result<()> {
    let mut manager = IndexManager::new(fresh());
    assert_eq!(manager.reserve(), Ok(0));
    let storage = manager.into_storage();

    let mut manager = IndexManager::new(storage);
    assert_eq!(manager.reserve(), Ok(1));
    Ok(())
}

#[test]
fn interrupted_otp_write_still_consumes_the_index() -> Result<()> {
    let mut storage = fresh();
    storage.interrupt_on_advance = true;
    let mut manager = IndexManager::new(storage);
    assert!(manager.reserve().is_err());
    let mut storage = manager.into_storage();
    assert_eq!(storage.read_counter(), Ok(1));
    storage.interrupt_on_advance = false;

    let mut manager = IndexManager::new(storage);
    assert_eq!(manager.reserve(), Ok(1));
    Ok(())
}

#[test]
fn every_bounded_sequence_of_reserve_commit_burn_and_loss_avoids_reuse() -> Result<()> {
    // Operation codes per step: 0 commit, 1 burn, 2 power loss after reserve,
    // 3 interrupted OTP write.
    for pattern in 0_u32..256 {
        let mut storage = fresh();
        let mut history = [0_u32; 4];
        let mut count = 0_usize;
        for step in 0..4 {
            let operation = (pattern >> (step * 2)) & 0b11;
            storage.interrupt_on_advance = operation == 3;
            let mut manager = IndexManager::new(storage);
            let reserved = manager.reserve();
            if let Ok(index) = reserved {
                for prior in history.iter().take(count) {
                    assert_ne!(*prior, index, "index {index} was reused");
                }
                if let Some(slot) = history.get_mut(count) {
                    *slot = index;
                }
                count += 1;
                match operation {
                    0 => {
                        manager.commit()?;
                    }
                    1 => {
                        manager.burn()?;
                    }
                    _ => {}
                }
            }
            storage = manager.into_storage();
        }
        assert!(count <= history.len());
    }
    Ok(())
}
