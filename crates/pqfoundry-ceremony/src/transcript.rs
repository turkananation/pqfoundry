//! Canonical, length-prefixed ceremony transcripts.

use sha3::{Digest, Sha3_256};

use crate::error::{Error, Result};

/// Digest length in bytes.
pub const DIGEST_BYTES: usize = 32;

const DOMAIN_PREFIX: &[u8] = b"PQFOUNDRY-CEREMONY-V1";
const DETAIL_LENGTH: u32 = 0x0101;

/// Canonical byte transcript with unambiguous field boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transcript {
    bytes: Vec<u8>,
}

impl Transcript {
    /// Starts a transcript for `domain`.
    ///
    /// # Errors
    ///
    /// Rejects fields longer than `u32::MAX`.
    pub fn new(domain: &[u8]) -> Result<Self> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(DOMAIN_PREFIX);
        Self::append_raw(&mut bytes, domain)?;
        Ok(Self { bytes })
    }

    /// Appends a length-prefixed field.
    ///
    /// # Errors
    ///
    /// Rejects fields longer than `u32::MAX`.
    pub fn append(&mut self, field: &[u8]) -> Result<()> {
        Self::append_raw(&mut self.bytes, field)
    }

    fn append_raw(bytes: &mut Vec<u8>, field: &[u8]) -> Result<()> {
        let length =
            u32::try_from(field.len()).map_err(|_| Error::length_mismatch(DETAIL_LENGTH))?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(field);
        Ok(())
    }

    /// Returns the SHA3-256 digest of the canonical bytes.
    pub fn digest(&self) -> [u8; DIGEST_BYTES] {
        let mut hasher = Sha3_256::new();
        hasher.update(&self.bytes);
        let digest = hasher.finalize();
        let mut out = [0_u8; DIGEST_BYTES];
        out.copy_from_slice(&digest);
        out
    }

    /// Returns the canonical bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the canonical byte length.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when no bytes are present.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}
