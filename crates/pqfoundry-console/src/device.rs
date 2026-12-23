//! Read-only view of the host-side device software model.
//!
//! This owns the same `pqfoundry-device` types the firmware model uses: a
//! simulated OTP image, the reserve-burn-commit signing index, and PUF
//! enrollment state. It never signs, burns, or enrolls anything by itself; the
//! console only reads the values the device API exposes. No silicon is
//! attached, and the PUF secret is never requested.

use pqfoundry_ceremony::DIGEST_BYTES;
use pqfoundry_device::csr::{MAX_CSR_BYTES, build_csr};
use pqfoundry_device::{IndexManager, PufEnrollment, SimOtp};
use sha3::{Digest, Sha3_256};

use crate::view::DeviceView;

const DEMO_COMMON_NAME: &str = "pqfoundry-console";
const DEMO_PUBLIC_KEY: [u8; 32] = [0x11; 32];
const DEMO_SIGNATURE: [u8; 64] = [0x22; 64];

/// Host-side device double: OTP image, signing index, and PUF enrollment.
pub struct DeviceModel {
    index: IndexManager<SimOtp>,
    puf: PufEnrollment,
}

impl DeviceModel {
    /// Creates an unprovisioned device double.
    #[must_use]
    pub fn new() -> Self {
        Self {
            index: IndexManager::new(SimOtp::new()),
            puf: PufEnrollment::new(),
        }
    }

    /// Returns the read-only panel values.
    #[must_use]
    pub fn view(&self) -> DeviceView {
        let otp = self.index.storage();
        let (csr_len, csr_digest) = csr_summary();
        DeviceView {
            index_counter: otp.burned_count().ok(),
            index_reserved: self.index.reserved(),
            otp_burned: otp.burned_count().ok(),
            otp_bits: pqfoundry_device::OTP_BITS,
            puf_state: self.puf.state(),
            csr_len,
            csr_digest,
        }
    }
}

impl Default for DeviceModel {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the fixed-template demo CSR and hashes it with SHA3-256.
fn csr_summary() -> (Option<usize>, Option<[u8; DIGEST_BYTES]>) {
    let mut buffer = [0_u8; MAX_CSR_BYTES];
    let Ok(length) = build_csr(
        DEMO_COMMON_NAME,
        &DEMO_PUBLIC_KEY,
        &DEMO_SIGNATURE,
        &mut buffer,
    ) else {
        return (None, None);
    };
    let Some(bytes) = buffer.get(..length) else {
        return (Some(length), None);
    };
    let mut hasher = Sha3_256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0_u8; DIGEST_BYTES];
    out.copy_from_slice(&digest);
    (Some(length), Some(out))
}
