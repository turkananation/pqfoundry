//! Length-prefixed provisioning frames with CRC-32C.
//!
//! Wire format (big-endian):
//!
//! ```text
//! offset  size  field
//! 0       2     magic 0x5044
//! 2       1     version (1)
//! 3       1     kind
//! 4       4     epoch
//! 8       4     sequence
//! 12      2     payload length
//! 14      2     reserved (0)
//! 16      32    authentication tag (opaque)
//! 48      N     payload
//! 48+N    4     CRC-32C over header, tag, and payload
//! ```
//!
//! The CRC detects accidental corruption only. Authenticity is a separate
//! contract implemented in [`crate::auth`].

use crate::codec;
use crate::crc32c::crc32c;
use crate::error::{Error, Result};

/// Frame magic value (`"PD"`).
pub const FRAME_MAGIC: u16 = 0x5044;
/// Frame format version.
pub const FRAME_VERSION: u8 = 1;
/// Fixed header size in bytes.
pub const FRAME_HEADER_BYTES: usize = 16;
/// Authentication tag size in bytes.
pub const AUTH_TAG_BYTES: usize = 32;
/// CRC trailer size in bytes.
pub const FRAME_CRC_BYTES: usize = 4;
/// Offset of the authentication tag.
pub const AUTH_TAG_OFFSET: usize = FRAME_HEADER_BYTES;
/// Offset of the payload.
pub const PAYLOAD_OFFSET: usize = AUTH_TAG_OFFSET + AUTH_TAG_BYTES;
/// Bytes added around a payload.
pub const FRAME_OVERHEAD: usize = PAYLOAD_OFFSET + FRAME_CRC_BYTES;
/// Maximum payload size in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 1024;
/// Maximum encoded frame size in bytes.
pub const MAX_FRAME_BYTES: usize = FRAME_OVERHEAD + MAX_PAYLOAD_BYTES;

const DETAIL_LENGTH: u32 = 0x0201;
const DETAIL_MAGIC: u32 = 0x0202;
const DETAIL_VERSION: u32 = 0x0203;
const DETAIL_KIND: u32 = 0x0204;
const DETAIL_RESERVED: u32 = 0x0205;
const DETAIL_PAYLOAD: u32 = 0x0206;
const DETAIL_CRC: u32 = 0x0207;
const DETAIL_EPOCH: u32 = 0x0208;
const DETAIL_SEQUENCE: u32 = 0x0209;
const DETAIL_TAG: u32 = 0x020A;

/// Frame role in the provisioning protocol.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    /// Fab/ATE to device provisioning request.
    ProvisionRequest = 1,
    /// Device to ATE provisioning response.
    ProvisionResponse = 2,
    /// Device attestation evidence.
    Attestation = 3,
    /// Custodian approval.
    Approval = 4,
    /// Typed protocol error.
    Error = 5,
}

impl FrameKind {
    /// Decodes a frame kind.
    pub const fn from_raw(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::ProvisionRequest),
            2 => Ok(Self::ProvisionResponse),
            3 => Ok(Self::Attestation),
            4 => Ok(Self::Approval),
            5 => Ok(Self::Error),
            _ => Err(Error::invalid_argument(DETAIL_KIND)),
        }
    }

    /// Returns the wire value.
    pub const fn raw(self) -> u8 {
        self as u8
    }
}

/// A validated frame borrowing its payload and authentication tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    kind: FrameKind,
    epoch: u32,
    sequence: u32,
    auth_tag: &'a [u8; AUTH_TAG_BYTES],
    payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Creates a frame.
    ///
    /// # Errors
    ///
    /// Rejects a zero epoch or sequence and payloads above
    /// [`MAX_PAYLOAD_BYTES`].
    pub fn new(
        kind: FrameKind,
        epoch: u32,
        sequence: u32,
        auth_tag: &'a [u8; AUTH_TAG_BYTES],
        payload: &'a [u8],
    ) -> Result<Self> {
        if epoch == 0 {
            return Err(Error::invalid_argument(DETAIL_EPOCH));
        }
        if sequence == 0 {
            return Err(Error::invalid_argument(DETAIL_SEQUENCE));
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::out_of_range(DETAIL_PAYLOAD));
        }
        Ok(Self {
            kind,
            epoch,
            sequence,
            auth_tag,
            payload,
        })
    }

    /// Returns the frame kind.
    pub const fn kind(&self) -> FrameKind {
        self.kind
    }

    /// Returns the provisioning epoch.
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns the monotonic sequence number.
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Returns the opaque authentication tag.
    pub const fn auth_tag(&self) -> &'a [u8; AUTH_TAG_BYTES] {
        self.auth_tag
    }

    /// Returns the payload.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Encodes the frame into `out` and returns the encoded length.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LengthMismatch`] when `out` is too small.
    ///
    /// [`ErrorCode::LengthMismatch`]: crate::error::ErrorCode::LengthMismatch
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let total = FRAME_OVERHEAD
            .checked_add(self.payload.len())
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        if out.len() < total {
            return Err(Error::length_mismatch(DETAIL_LENGTH));
        }
        codec::write_u16(out, 0, FRAME_MAGIC)?;
        codec::write_u8(out, 2, FRAME_VERSION)?;
        codec::write_u8(out, 3, self.kind.raw())?;
        codec::write_u32(out, 4, self.epoch)?;
        codec::write_u32(out, 8, self.sequence)?;
        // Bounded by `new`, so the payload length always fits in a u16.
        codec::write_u16(out, 12, self.payload.len() as u16)?;
        codec::write_u16(out, 14, 0)?;
        codec::write_bytes(out, AUTH_TAG_OFFSET, self.auth_tag)?;
        codec::write_bytes(out, PAYLOAD_OFFSET, self.payload)?;
        let crc_offset = total
            .checked_sub(FRAME_CRC_BYTES)
            .ok_or(Error::internal(DETAIL_LENGTH))?;
        let checksum = crc32c(codec::read_bytes(out, 0, crc_offset)?);
        codec::write_u32(out, crc_offset, checksum)?;
        Ok(total)
    }

    /// Decodes and validates a frame.
    ///
    /// # Errors
    ///
    /// Rejects truncation, trailing bytes, wrong magic/version/kind, zero epoch
    /// or sequence, non-zero reserved fields, oversized payloads, and CRC
    /// mismatches.
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < FRAME_OVERHEAD {
            return Err(Error::length_mismatch(DETAIL_LENGTH));
        }
        if codec::read_u16(bytes, 0)? != FRAME_MAGIC {
            return Err(Error::invalid_argument(DETAIL_MAGIC));
        }
        if codec::read_u8(bytes, 2)? != FRAME_VERSION {
            return Err(Error::unsupported(DETAIL_VERSION));
        }
        let kind = FrameKind::from_raw(codec::read_u8(bytes, 3)?)?;
        let epoch = codec::read_u32(bytes, 4)?;
        if epoch == 0 {
            return Err(Error::invalid_argument(DETAIL_EPOCH));
        }
        let sequence = codec::read_u32(bytes, 8)?;
        if sequence == 0 {
            return Err(Error::invalid_argument(DETAIL_SEQUENCE));
        }
        let payload_len = usize::from(codec::read_u16(bytes, 12)?);
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(Error::out_of_range(DETAIL_PAYLOAD));
        }
        if codec::read_u16(bytes, 14)? != 0 {
            return Err(Error::invalid_argument(DETAIL_RESERVED));
        }
        let expected = FRAME_OVERHEAD
            .checked_add(payload_len)
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        if bytes.len() != expected {
            return Err(Error::length_mismatch(DETAIL_LENGTH));
        }
        let crc_offset = expected
            .checked_sub(FRAME_CRC_BYTES)
            .ok_or(Error::internal(DETAIL_LENGTH))?;
        let provided = codec::read_u32(bytes, crc_offset)?;
        let computed = crc32c(codec::read_bytes(bytes, 0, crc_offset)?);
        if provided != computed {
            return Err(Error::invalid_argument(DETAIL_CRC));
        }
        let tag_slice = codec::read_bytes(bytes, AUTH_TAG_OFFSET, AUTH_TAG_BYTES)?;
        let auth_tag: &[u8; AUTH_TAG_BYTES] = match tag_slice.try_into() {
            Ok(tag) => tag,
            Err(_) => return Err(Error::internal(DETAIL_TAG)),
        };
        let payload = codec::read_bytes(bytes, PAYLOAD_OFFSET, payload_len)?;
        Ok(Self {
            kind,
            epoch,
            sequence,
            auth_tag,
            payload,
        })
    }
}
