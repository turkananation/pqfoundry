//! Generation-checked ceremony handle table.

use std::sync::{Mutex, MutexGuard, OnceLock};

use pqfoundry_ceremony::coordinator::CeremonyCoordinator;
use pqfoundry_wire::{Error, Result};

const MAX_HANDLES: usize = 16;
const HANDLE_SLOT_MASK: u64 = 0xFFFF_FFFF;

const DETAIL_HANDLE_INVALID: u32 = 0x1201;
const DETAIL_HANDLE_TABLE_FULL: u32 = 0x1202;

static HANDLES: OnceLock<Mutex<HandleTable>> = OnceLock::new();

pub(crate) struct Entry {
    pub(crate) generation: u32,
    pub(crate) coordinator: CeremonyCoordinator,
}

pub(crate) struct HandleTable {
    slots: [Option<Entry>; MAX_HANDLES],
    next_generation: u32,
}

impl HandleTable {
    const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_HANDLES],
            next_generation: 1,
        }
    }

    fn allocate(&mut self, coordinator: CeremonyCoordinator) -> Result<u64> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                let generation = self.next_generation;
                let next = generation.wrapping_add(1);
                self.next_generation = if next == 0 { 1 } else { next };
                *slot = Some(Entry {
                    generation,
                    coordinator,
                });
                let index =
                    u64::try_from(index).map_err(|_| Error::internal(DETAIL_HANDLE_INVALID))?;
                return Ok((u64::from(generation) << 32) | index);
            }
        }
        Err(Error::out_of_range(DETAIL_HANDLE_TABLE_FULL))
    }

    fn entry(&mut self, handle: u64) -> Result<&mut Entry> {
        let (index, generation) = decode(handle)?;
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(Error::invalid_argument(DETAIL_HANDLE_INVALID))?;
        match slot {
            Some(entry) if entry.generation == generation => Ok(entry),
            _ => Err(Error::invalid_argument(DETAIL_HANDLE_INVALID)),
        }
    }

    fn release(&mut self, handle: u64) -> Result<()> {
        let (index, generation) = decode(handle)?;
        let slot = self
            .slots
            .get_mut(index)
            .ok_or(Error::invalid_argument(DETAIL_HANDLE_INVALID))?;
        match slot {
            Some(entry) if entry.generation == generation => {
                *slot = None;
                Ok(())
            }
            _ => Err(Error::invalid_argument(DETAIL_HANDLE_INVALID)),
        }
    }
}

fn decode(handle: u64) -> Result<(usize, u32)> {
    if handle == 0 {
        return Err(Error::invalid_argument(DETAIL_HANDLE_INVALID));
    }
    let generation = (handle >> 32) as u32;
    if generation == 0 {
        return Err(Error::invalid_argument(DETAIL_HANDLE_INVALID));
    }
    let index = usize::try_from(handle & HANDLE_SLOT_MASK)
        .map_err(|_| Error::invalid_argument(DETAIL_HANDLE_INVALID))?;
    Ok((index, generation))
}

fn table() -> MutexGuard<'static, HandleTable> {
    let mutex = HANDLES.get_or_init(|| Mutex::new(HandleTable::new()));
    match mutex.lock() {
        Ok(guard) => guard,
        // No Rust panic may cross a critical section; a poisoned lock is a bug,
        // not a reason to lose the table.
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(crate) fn create(coordinator: CeremonyCoordinator) -> Result<u64> {
    table().allocate(coordinator)
}

pub(crate) fn destroy(handle: u64) -> Result<()> {
    table().release(handle)
}

pub(crate) fn with_entry<T>(
    handle: u64,
    operation: impl FnOnce(&mut Entry) -> Result<T>,
) -> Result<T> {
    let mut table = table();
    let entry = table.entry(handle)?;
    operation(entry)
}
