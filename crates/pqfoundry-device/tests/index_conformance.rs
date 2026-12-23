//! Index state-machine conformance against PQCore.
//!
//! The shared vectors in `tests/vectors/index_state_machine.json` are replayed
//! against two independent durable-index implementations:
//!
//! - `pqfoundry_device::IndexManager` over the one-way OTP double
//!   (reserve-burn-commit);
//! - PQCore's LMS `Journal` plus `ReservationAuthority` (the
//!   `ReservationToken` protocol).
//!
//! Both sides must hand out strictly increasing indices, agree on the ledger,
//! and end at the same durable counter. Intentional semantic differences are
//! covered by the two implementation-specific tests at the bottom and are
//! documented in `docs/index-conformance.md`.

use std::cell::{Cell, RefCell};
use std::error::Error as StdError;
use std::rc::Rc;

use pqcore_abi::{KeyClass, KeyHandle, ReservationAuthority, ReservationToken};
use pqcore_lms::state::{Journal, PARAMS_LMS, ReservationBinding};
use pqcore_lms::traversal::AUTH_BYTES;
use pqcore_types::traits::StateStore;
use pqcore_types::{Error as PqcoreError, Result as PqcoreResult};
use pqfoundry_device::{
    Error as FoundryError, IndexManager, IndexStorage, Result as FoundryResult, SimOtp,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn StdError>>;

const KEY_ID: [u8; 32] = [0xA5; 32];
const DEVICE_KEY: [u8; 32] = [0x5A; 32];
const EPOCH: u64 = 7;
const HEIGHT: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Reserve,
    Commit,
    Abort,
    PowerLoss,
    TornWrite,
}

fn parse_operation(name: &str) -> Option<Operation> {
    match name {
        "reserve" => Some(Operation::Reserve),
        "commit" => Some(Operation::Commit),
        "abort" => Some(Operation::Abort),
        "power_loss" => Some(Operation::PowerLoss),
        "torn_write" => Some(Operation::TornWrite),
        _ => None,
    }
}

/// One durable-index implementation under test.
trait Driver {
    fn reserve(&mut self) -> Option<u32>;
    fn commit(&mut self) -> bool;
    fn abort(&mut self) -> bool;
    fn power_loss(&mut self);
    fn torn_write(&mut self);
    fn durable_counter(&self) -> Option<u32>;
}

// ---------------------------------------------------------------------------
// pqfoundry-device side: reserve-burn-commit over the OTP double.
// ---------------------------------------------------------------------------

/// OTP storage that can persist an increment and then report an interruption.
struct FoundryStorage {
    otp: SimOtp,
    interrupt: Rc<Cell<bool>>,
}

impl IndexStorage for FoundryStorage {
    fn read_counter(&self) -> FoundryResult<u32> {
        self.otp.read_counter()
    }

    fn advance(&mut self, expected: u32, next: u32) -> FoundryResult<()> {
        self.otp.advance(expected, next)?;
        if self.interrupt.get() {
            Err(FoundryError::interrupted(1))
        } else {
            Ok(())
        }
    }
}

struct FoundrySide {
    manager: Option<IndexManager<FoundryStorage>>,
    interrupt: Rc<Cell<bool>>,
}

impl FoundrySide {
    fn new() -> Self {
        let interrupt = Rc::new(Cell::new(false));
        let storage = FoundryStorage {
            otp: SimOtp::new(),
            interrupt: Rc::clone(&interrupt),
        };
        Self {
            manager: Some(IndexManager::new(storage)),
            interrupt,
        }
    }
}

impl Driver for FoundrySide {
    fn reserve(&mut self) -> Option<u32> {
        self.manager
            .as_mut()
            .and_then(|manager| manager.reserve().ok())
    }

    fn commit(&mut self) -> bool {
        self.manager
            .as_mut()
            .is_some_and(|manager| manager.commit().is_ok())
    }

    fn abort(&mut self) -> bool {
        self.manager
            .as_mut()
            .is_some_and(|manager| manager.burn().is_ok())
    }

    fn power_loss(&mut self) {
        if let Some(manager) = self.manager.take() {
            self.manager = Some(IndexManager::new(manager.into_storage()));
        }
    }

    fn torn_write(&mut self) {
        let pending = self
            .manager
            .as_ref()
            .is_some_and(|manager| manager.reserved().is_some());
        if pending {
            return;
        }
        self.interrupt.set(true);
        if let Some(manager) = self.manager.as_mut() {
            let _ = manager.reserve();
        }
        self.interrupt.set(false);
        self.power_loss();
    }

    fn durable_counter(&self) -> Option<u32> {
        self.manager
            .as_ref()
            .and_then(|manager| manager.storage().read_counter().ok())
    }
}

// ---------------------------------------------------------------------------
// PQCore side: LMS journal plus the ReservationToken authority.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoreMode {
    Durable,
    FailAfterWrite,
    Torn(usize),
}

struct StoreData {
    bytes: Vec<u8>,
    mode: StoreMode,
}

#[derive(Clone)]
struct MemoryStore {
    data: Rc<RefCell<StoreData>>,
}

impl MemoryStore {
    fn new() -> Self {
        Self {
            data: Rc::new(RefCell::new(StoreData {
                bytes: Vec::new(),
                mode: StoreMode::Durable,
            })),
        }
    }

    fn set_mode(&self, mode: StoreMode) {
        self.data.borrow_mut().mode = mode;
    }
}

impl StateStore for MemoryStore {
    fn read(&mut self, out: &mut [u8]) -> PqcoreResult<usize> {
        let data = self.data.borrow();
        let length = data.bytes.len().min(out.len());
        let source = data.bytes.get(..length).ok_or(PqcoreError::internal(1))?;
        let target = out.get_mut(..length).ok_or(PqcoreError::internal(2))?;
        target.copy_from_slice(source);
        Ok(length)
    }

    fn advance(&mut self, expected: &[u8], next: &[u8]) -> PqcoreResult<()> {
        let mut data = self.data.borrow_mut();
        if !expected.is_empty() && data.bytes.as_slice() != expected {
            return Err(PqcoreError::invalid_state(3));
        }
        match data.mode {
            StoreMode::Durable => {
                data.bytes = next.to_vec();
                Ok(())
            }
            StoreMode::FailAfterWrite => {
                data.bytes = next.to_vec();
                Err(PqcoreError::internal(4))
            }
            StoreMode::Torn(prefix) => {
                let length = prefix.min(next.len());
                data.bytes = next.get(..length).unwrap_or(&[]).to_vec();
                Err(PqcoreError::internal(5))
            }
        }
    }
}

struct PqcoreSide {
    journal: Option<Journal<MemoryStore>>,
    store: MemoryStore,
    authority: ReservationAuthority,
    pending: Option<ReservationToken>,
}

fn key_handle() -> Option<KeyHandle> {
    KeyHandle::new(KeyClass::Lms, 1, 0).ok()
}

fn binding() -> PqcoreResult<ReservationBinding> {
    let handle = key_handle().ok_or(PqcoreError::invalid_argument(1))?;
    ReservationBinding::new(handle, EPOCH)
}

impl PqcoreSide {
    fn new() -> Result<Self, Box<dyn StdError>> {
        let store = MemoryStore::new();
        let handle = key_handle().ok_or("invalid key handle")?;
        let authority = ReservationAuthority::provision(handle, EPOCH)?;
        let journal = Journal::provision(
            store.clone(),
            PARAMS_LMS,
            &KEY_ID,
            &DEVICE_KEY,
            &[HEIGHT],
            0,
            0,
            &[0_u8; AUTH_BYTES],
            &[],
            binding()?,
        )?;
        Ok(Self {
            journal: Some(journal),
            store,
            authority,
            pending: None,
        })
    }

    fn reopen(&mut self) -> PqcoreResult<()> {
        if let Some(journal) = self.journal.take() {
            let store = journal.into_store();
            self.journal = Some(Journal::open(
                store,
                PARAMS_LMS,
                &KEY_ID,
                &DEVICE_KEY,
                &[HEIGHT],
                binding()?,
            )?);
        }
        Ok(())
    }
}

impl Driver for PqcoreSide {
    fn reserve(&mut self) -> Option<u32> {
        if self.pending.is_some() || self.journal.is_none() {
            return None;
        }
        let request = self.authority.request().ok()?;
        let token = self.authority.reserve(request).ok()?;
        let journal = self.journal.as_mut()?;
        match journal.reserve(&token, 0, 0, &[0_u8; AUTH_BYTES], &[]) {
            Ok(reserved) => {
                self.pending = Some(token);
                reserved.index().first().copied()
            }
            Err(_) => {
                let _ = self.authority.burn(token);
                None
            }
        }
    }

    fn commit(&mut self) -> bool {
        match self.pending.take() {
            Some(token) => self.authority.commit(token).is_ok(),
            None => false,
        }
    }

    fn abort(&mut self) -> bool {
        match self.pending.take() {
            Some(token) => self.authority.burn(token).is_ok(),
            None => false,
        }
    }

    fn power_loss(&mut self) {
        self.pending = None;
        self.authority.crash();
        let _ = self.reopen();
    }

    fn torn_write(&mut self) {
        if self.pending.is_some() {
            return;
        }
        self.store.set_mode(StoreMode::FailAfterWrite);
        let _ = self.reserve();
        self.store.set_mode(StoreMode::Durable);
        self.power_loss();
    }

    fn durable_counter(&self) -> Option<u32> {
        self.journal
            .as_ref()
            .and_then(|journal| u32::try_from(journal.generation()).ok())
    }
}

// ---------------------------------------------------------------------------
// Shared replay.
// ---------------------------------------------------------------------------

fn record(ledger: &mut Vec<u32>, index: u32, label: &str) {
    let strictly_increasing = ledger.last().is_none_or(|prior| index > *prior);
    assert!(
        strictly_increasing,
        "{label}: index {index} was reissued; ledger {ledger:?}"
    );
    ledger.push(index);
}

fn step(
    operation: Operation,
    foundry: &mut FoundrySide,
    pqcore: &mut PqcoreSide,
    foundry_ledger: &mut Vec<u32>,
    pqcore_ledger: &mut Vec<u32>,
    label: &str,
) {
    match operation {
        Operation::Reserve => {
            let ours = foundry.reserve();
            let theirs = pqcore.reserve();
            assert_eq!(
                ours.is_some(),
                theirs.is_some(),
                "{label}: reserve diverged"
            );
            if let Some(index) = ours {
                record(foundry_ledger, index, label);
            }
            if let Some(index) = theirs {
                record(pqcore_ledger, index, label);
            }
        }
        Operation::Commit => {
            assert_eq!(
                foundry.commit(),
                pqcore.commit(),
                "{label}: commit diverged"
            );
        }
        Operation::Abort => {
            assert_eq!(foundry.abort(), pqcore.abort(), "{label}: abort diverged");
        }
        Operation::PowerLoss => {
            foundry.power_loss();
            pqcore.power_loss();
        }
        Operation::TornWrite => {
            foundry.torn_write();
            pqcore.torn_write();
        }
    }
}

fn replay(vector: &Value) -> TestResult {
    let name = vector
        .get("name")
        .and_then(Value::as_str)
        .ok_or("vector has no name")?;
    let operations = vector
        .get("operations")
        .and_then(Value::as_array)
        .ok_or("vector has no operations")?;
    let mut foundry = FoundrySide::new();
    let mut pqcore = PqcoreSide::new()?;
    let mut foundry_ledger = Vec::new();
    let mut pqcore_ledger = Vec::new();
    for operation in operations {
        let raw = operation.as_str().ok_or("operation is not a string")?;
        let parsed = parse_operation(raw).ok_or_else(|| format!("{name}: unknown {raw}"))?;
        step(
            parsed,
            &mut foundry,
            &mut pqcore,
            &mut foundry_ledger,
            &mut pqcore_ledger,
            name,
        );
    }
    assert_eq!(foundry_ledger, pqcore_ledger, "{name}: ledgers diverged");
    assert!(
        !foundry_ledger.is_empty(),
        "{name}: no index was ever reserved"
    );
    assert_eq!(
        foundry.durable_counter(),
        pqcore.durable_counter(),
        "{name}: durable counters diverged"
    );
    Ok(())
}

fn load_vectors() -> TestResult {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/vectors/index_state_machine.json"
    );
    let text = std::fs::read_to_string(path)?;
    let document: Value = serde_json::from_str(&text)?;
    let vectors = document
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or("document has no vectors")?;
    assert!(!vectors.is_empty());
    for vector in vectors {
        replay(vector)?;
    }
    Ok(())
}

#[test]
fn shared_vectors_agree_and_never_reissue_an_index() -> TestResult {
    load_vectors()
}

// ---------------------------------------------------------------------------
// Intentional differences, asserted instead of hidden.
// ---------------------------------------------------------------------------

#[test]
fn pqcore_torn_prefix_fails_closed_instead_of_reissuing() -> TestResult {
    let mut side = PqcoreSide::new()?;
    assert_eq!(side.reserve(), Some(0));
    assert!(side.commit());
    side.store.set_mode(StoreMode::Torn(16));
    assert_eq!(side.reserve(), None);
    side.store.set_mode(StoreMode::Durable);
    side.power_loss();
    assert!(
        side.journal.is_none(),
        "an unauthenticated torn record must not reopen"
    );
    assert_eq!(side.reserve(), None, "the key must fail closed");
    Ok(())
}

#[test]
fn foundry_interrupted_otp_write_still_consumes_the_index() {
    let mut side = FoundrySide::new();
    side.interrupt.set(true);
    assert_eq!(side.reserve(), None);
    side.interrupt.set(false);
    assert_eq!(
        side.reserve(),
        Some(1),
        "the burned bit is durable even when the caller saw an error"
    );
}
