//! Kani harness: a reserved signing index is never issued twice, even across
//! simulated reboots, commits, burns, and power loss.

use crate::error::{Error, Result};
use crate::index::{IndexManager, IndexStorage};

#[derive(Clone, Copy, Debug)]
struct HarnessStorage {
    counter: u32,
}

impl IndexStorage for HarnessStorage {
    fn read_counter(&self) -> Result<u32> {
        Ok(self.counter)
    }

    fn advance(&mut self, expected: u32, next: u32) -> Result<()> {
        if self.counter != expected {
            return Err(Error::invalid_state(1));
        }
        match expected.checked_add(1) {
            Some(required) if next == required => {}
            Some(_) => return Err(Error::invalid_argument(2)),
            None => return Err(Error::index_exhausted(3)),
        }
        self.counter = next;
        Ok(())
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn reserved_indices_are_never_reissued() {
    let mut storage = HarnessStorage { counter: 0 };
    let mut history = [0_u32; 5];
    let mut count = 0_usize;
    for _ in 0..5 {
        let mut manager = IndexManager::new(storage);
        let index = match manager.reserve() {
            Ok(index) => index,
            Err(_) => break,
        };
        for prior in history.iter().take(count) {
            assert!(*prior != index);
        }
        assert!(index == count as u32);
        if let Some(slot) = history.get_mut(count) {
            *slot = index;
        }
        count += 1;
        match kani::any::<u8>() {
            0 => {
                let _ = manager.commit();
            }
            1 => {
                let _ = manager.burn();
            }
            _ => {}
        }
        storage = manager.into_storage();
    }
}
