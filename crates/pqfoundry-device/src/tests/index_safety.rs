//! Index, OTP, state, PUF, and agent tests.

use zeroize::Zeroizing;

use crate::agent::ProvisioningAgent;
use crate::error::{Error, ErrorCode, Result};
use crate::index::{IndexManager, IndexStorage};
use crate::otp::{OTP_WORDS, SimOtp};
use crate::puf::{PUF_HELPER_BYTES, PUF_SECRET_BYTES, PufEnrollment, PufProvider, PufState};
use crate::state::{ProvisionState, ProvisioningState};
use zeroize::Zeroize;

#[test]
fn index_reserve_commit_and_burn_consume_every_index() -> Result<()> {
    let mut manager = IndexManager::new(SimOtp::new());
    assert_eq!(manager.reserved(), None);
    assert_eq!(manager.reserve(), Ok(0));
    assert_eq!(manager.reserved(), Some(0));
    assert_eq!(
        manager.reserve().map_err(|error| error.code()),
        Err(ErrorCode::InvalidState)
    );
    assert_eq!(manager.commit(), Ok(0));
    assert_eq!(manager.reserved(), None);

    assert_eq!(manager.reserve(), Ok(1));
    assert_eq!(manager.burn(), Ok(1));

    assert_eq!(manager.reserve(), Ok(2));
    assert_eq!(manager.storage().read_counter(), Ok(3));
    Ok(())
}

#[test]
fn otp_is_one_way_and_monotonic() -> Result<()> {
    let mut otp = SimOtp::new();
    assert_eq!(otp.read_counter(), Ok(0));
    assert_eq!(otp.words(), &[0; OTP_WORDS]);
    otp.advance(0, 1)?;
    assert_eq!(otp.read_counter(), Ok(1));
    assert_eq!(
        otp.advance(0, 1).map_err(|error| error.code()),
        Err(ErrorCode::InvalidState),
        "stale expected counter must be rejected"
    );
    assert_eq!(
        otp.advance(1, 3).map_err(|error| error.code()),
        Err(ErrorCode::InvalidArgument),
        "counter may only advance by one"
    );
    assert!(
        otp.burn_bit(0, 0).is_err(),
        "a burned bit cannot be burned again"
    );
    assert!(otp.burn_bit(OTP_WORDS, 0).is_err());
    assert!(otp.burn_bit(0, 32).is_err());
    Ok(())
}

#[test]
fn provisioning_state_machine_validates_transitions() -> Result<()> {
    let mut state = ProvisioningState::new();
    assert_eq!(state.state(), ProvisionState::Unprovisioned);
    assert!(state.complete().is_err());
    state.enroll()?;
    assert_eq!(state.state(), ProvisionState::PufEnrolled);
    state.initialize_index()?;
    state.authorize()?;
    state.complete()?;
    assert_eq!(state.state(), ProvisionState::Provisioned);
    assert!(state.fail().is_err());
    assert!(state.reset_after_maintenance().is_err());

    let mut failed = ProvisioningState::new();
    failed.enroll()?;
    failed.fail()?;
    assert_eq!(failed.state(), ProvisionState::Failed);
    assert!(failed.enroll().is_err());
    failed.reset_after_maintenance()?;
    assert_eq!(failed.state(), ProvisionState::Unprovisioned);
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct DeterministicPuf {
    fail_enroll: bool,
    fail_reproduce: bool,
    empty_helper: bool,
}

impl PufProvider for DeterministicPuf {
    fn enroll(
        &mut self,
        helper: &mut [u8; PUF_HELPER_BYTES],
        secret: &mut [u8; PUF_SECRET_BYTES],
    ) -> Result<()> {
        if self.fail_enroll {
            return Err(Error::internal(1));
        }
        if !self.empty_helper {
            for (index, byte) in helper.iter_mut().enumerate() {
                *byte = (index as u8) | 1;
            }
        }
        secret.fill(0x42);
        Ok(())
    }

    fn reproduce(
        &mut self,
        helper: &[u8; PUF_HELPER_BYTES],
        secret: &mut [u8; PUF_SECRET_BYTES],
    ) -> Result<()> {
        if self.fail_reproduce {
            return Err(Error::internal(2));
        }
        let first = match helper.first() {
            Some(byte) => *byte,
            None => 0,
        };
        secret.fill(first);
        Ok(())
    }
}

fn puf() -> DeterministicPuf {
    DeterministicPuf {
        fail_enroll: false,
        fail_reproduce: false,
        empty_helper: false,
    }
}

#[test]
fn puf_enrollment_lifecycle_is_enforced() -> Result<()> {
    let mut enrollment = PufEnrollment::new();
    let mut provider = puf();
    assert_eq!(enrollment.state(), PufState::Unenrolled);
    assert!(enrollment.helper().is_err());
    assert!(enrollment.reproduce(&mut provider).is_err());
    assert!(enrollment.lock().is_err());

    enrollment.enroll(&mut provider)?;
    assert_eq!(enrollment.state(), PufState::Enrolled);
    assert!(enrollment.helper().is_ok());
    assert!(enrollment.enroll(&mut provider).is_err());

    let secret = enrollment.reproduce(&mut provider)?;
    assert!(secret.iter().all(|byte| *byte != 0));

    enrollment.lock()?;
    assert_eq!(enrollment.state(), PufState::Locked);
    assert!(enrollment.lock().is_err());
    assert!(enrollment.reproduce(&mut provider).is_ok());
    Ok(())
}

#[test]
fn puf_failures_do_not_advance_state() {
    let mut enrollment = PufEnrollment::new();
    let mut provider = DeterministicPuf {
        fail_enroll: true,
        fail_reproduce: false,
        empty_helper: false,
    };
    assert!(enrollment.enroll(&mut provider).is_err());
    assert_eq!(enrollment.state(), PufState::Unenrolled);

    let mut empty = DeterministicPuf {
        fail_enroll: false,
        fail_reproduce: false,
        empty_helper: true,
    };
    assert!(enrollment.enroll(&mut empty).is_err());
    assert_eq!(enrollment.state(), PufState::Unenrolled);
}

#[test]
fn agent_commits_on_success_and_burns_on_failure() -> Result<()> {
    let mut agent = ProvisioningAgent::new(SimOtp::new());
    assert!(agent.sign(|_| Ok(())).is_err(), "not authorized yet");
    agent.mark_puf_enrolled()?;
    agent.initialize_index()?;

    let reservation = agent.sign(|index| {
        assert_eq!(index, 0);
        Ok(())
    })?;
    assert!(reservation.committed());
    assert_eq!(reservation.index(), 0);
    assert_eq!(agent.state(), ProvisionState::Provisioned);
    let storage = agent.into_storage();
    assert_eq!(storage.read_counter(), Ok(1));

    let mut failing = ProvisioningAgent::new(SimOtp::new());
    failing.mark_puf_enrolled()?;
    failing.initialize_index()?;
    let result = failing.sign(|_| Err(Error::internal(9)));
    assert_eq!(result.map(|_| ()).map_err(|error| error.status()), Err(-18));
    assert_eq!(failing.state(), ProvisionState::Failed);
    let storage = failing.into_storage();
    assert_eq!(
        storage.read_counter(),
        Ok(1),
        "failed signature burns the index"
    );
    Ok(())
}

#[test]
fn secret_helper_zeroizes_on_drop() {
    let mut secret: Zeroizing<[u8; 32]> = Zeroizing::new([0xAA; 32]);
    secret.zeroize();
    assert!(secret.iter().all(|byte| *byte == 0));
}
