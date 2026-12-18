//! Append-only hash-chained audit log.
//!
//! Each entry binds its sequence number, the previous digest, and a
//! length-prefixed payload with SHA3-256. Verification recomputes the whole
//! chain, so altering any entry or reordering entries is detected.

use sha3::{Digest, Sha3_256};

use crate::error::{Error, Result};
use crate::transcript::DIGEST_BYTES;

/// Digest of the empty log.
pub const GENESIS_DIGEST: [u8; DIGEST_BYTES] = [0; DIGEST_BYTES];

const AUDIT_DOMAIN: &[u8] = b"PQFOUNDRY-AUDIT-V1";
const DETAIL_LENGTH: u32 = 0x0501;
const DETAIL_CHAIN: u32 = 0x0502;

/// One immutable audit record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEntry {
    sequence: u32,
    previous: [u8; DIGEST_BYTES],
    digest: [u8; DIGEST_BYTES],
    payload: Vec<u8>,
}

impl AuditEntry {
    /// Returns the zero-based sequence number.
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Returns the previous entry digest.
    pub const fn previous(&self) -> &[u8; DIGEST_BYTES] {
        &self.previous
    }

    /// Returns this entry's digest.
    pub const fn digest(&self) -> &[u8; DIGEST_BYTES] {
        &self.digest
    }

    /// Returns the payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

fn compute(
    sequence: u32,
    previous: &[u8; DIGEST_BYTES],
    payload: &[u8],
) -> Result<[u8; DIGEST_BYTES]> {
    let length = u32::try_from(payload.len()).map_err(|_| Error::length_mismatch(DETAIL_LENGTH))?;
    let mut hasher = Sha3_256::new();
    hasher.update(AUDIT_DOMAIN);
    hasher.update(sequence.to_be_bytes());
    hasher.update(previous);
    hasher.update(length.to_be_bytes());
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0_u8; DIGEST_BYTES];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Append-only hash chain.
#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Creates an empty log.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Appends a payload and returns the new head digest.
    ///
    /// # Errors
    ///
    /// Rejects payloads longer than `u32::MAX` or a sequence overflow.
    pub fn append(&mut self, payload: &[u8]) -> Result<[u8; DIGEST_BYTES]> {
        let sequence =
            u32::try_from(self.entries.len()).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
        let previous = match self.entries.last() {
            Some(entry) => entry.digest,
            None => GENESIS_DIGEST,
        };
        let digest = compute(sequence, &previous, payload)?;
        self.entries.push(AuditEntry {
            sequence,
            previous,
            digest,
            payload: payload.to_vec(),
        });
        Ok(digest)
    }

    /// Recomputes the chain.
    ///
    /// # Errors
    ///
    /// Rejects sequence gaps, broken links, and payloads whose digest does not
    /// match the stored value.
    pub fn verify(&self) -> Result<()> {
        let mut previous = GENESIS_DIGEST;
        for (position, entry) in self.entries.iter().enumerate() {
            let expected = u32::try_from(position).map_err(|_| Error::overflow(DETAIL_LENGTH))?;
            if entry.sequence != expected || entry.previous != previous {
                return Err(Error::internal(DETAIL_CHAIN));
            }
            if compute(entry.sequence, &entry.previous, &entry.payload)? != entry.digest {
                return Err(Error::authentication_failed(DETAIL_CHAIN));
            }
            previous = entry.digest;
        }
        Ok(())
    }

    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the log is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the head digest, or [`GENESIS_DIGEST`].
    pub fn digest(&self) -> [u8; DIGEST_BYTES] {
        match self.entries.last() {
            Some(entry) => entry.digest,
            None => GENESIS_DIGEST,
        }
    }

    /// Returns the entries.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Replaces an entry payload without updating its digest.
    ///
    /// Test-only helper for tamper-detection tests.
    #[cfg(test)]
    pub(crate) fn tamper_payload(&mut self, position: usize, payload: &[u8]) -> Result<()> {
        let entry = self
            .entries
            .get_mut(position)
            .ok_or(Error::out_of_range(DETAIL_CHAIN))?;
        entry.payload.clear();
        entry.payload.extend_from_slice(payload);
        Ok(())
    }

    /// Replaces an entry link without updating its digest.
    ///
    /// Test-only helper for tamper-detection tests.
    #[cfg(test)]
    pub(crate) fn tamper_previous(
        &mut self,
        position: usize,
        previous: [u8; DIGEST_BYTES],
    ) -> Result<()> {
        let entry = self
            .entries
            .get_mut(position)
            .ok_or(Error::out_of_range(DETAIL_CHAIN))?;
        entry.previous = previous;
        Ok(())
    }
}
