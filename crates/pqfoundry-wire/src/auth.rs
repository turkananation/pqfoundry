//! Frame-authentication contract and ATE-side adapter.
//!
//! This module does **not** implement ML-DSA. It defines the boundary where an
//! ATE-side verifier plugs in, plus a constant-time tag comparison helper. The
//! 32-byte tag is opaque to this crate; any ML-DSA signature encoding,
//! truncation, or domain separation is the adapter's responsibility. No
//! FIPS 204 conformance is claimed.

use subtle::ConstantTimeEq;

use crate::error::{Error, Result};
use crate::frame::{AUTH_TAG_BYTES, Frame, FrameKind};

const DETAIL_TAG: u32 = 0x0301;

/// Verifies the authentication tag of a provisioning frame.
///
/// Implementations must be deterministic, must not panic, and should compare
/// tags in constant time.
pub trait FrameAuthenticator {
    /// Verifies `tag` over the canonical frame fields.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AuthenticationFailed`] when the tag is invalid.
    ///
    /// [`ErrorCode::AuthenticationFailed`]: crate::error::ErrorCode::AuthenticationFailed
    fn verify(
        &self,
        kind: FrameKind,
        epoch: u32,
        sequence: u32,
        payload: &[u8],
        tag: &[u8; AUTH_TAG_BYTES],
    ) -> Result<()>;
}

impl Frame<'_> {
    /// Verifies this frame with `authenticator`.
    ///
    /// # Errors
    ///
    /// Propagates the authenticator's rejection.
    pub fn verify(&self, authenticator: &impl FrameAuthenticator) -> Result<()> {
        authenticator.verify(
            self.kind(),
            self.epoch(),
            self.sequence(),
            self.payload(),
            self.auth_tag(),
        )
    }
}

/// ATE-side ML-DSA adapter parameterized by a caller-supplied verifier.
///
/// The closure receives the canonical frame fields and returns whether the
/// opaque tag is valid. The platform supplies the actual ML-DSA verification
/// implementation.
pub struct MlDsaAteVerifier<F> {
    verify: F,
}

impl<F> MlDsaAteVerifier<F>
where
    F: Fn(FrameKind, u32, u32, &[u8], &[u8; AUTH_TAG_BYTES]) -> bool,
{
    /// Wraps a verification function.
    pub const fn new(verify: F) -> Self {
        Self { verify }
    }
}

impl<F> FrameAuthenticator for MlDsaAteVerifier<F>
where
    F: Fn(FrameKind, u32, u32, &[u8], &[u8; AUTH_TAG_BYTES]) -> bool,
{
    fn verify(
        &self,
        kind: FrameKind,
        epoch: u32,
        sequence: u32,
        payload: &[u8],
        tag: &[u8; AUTH_TAG_BYTES],
    ) -> Result<()> {
        if (self.verify)(kind, epoch, sequence, payload, tag) {
            Ok(())
        } else {
            Err(Error::authentication_failed(DETAIL_TAG))
        }
    }
}

/// Compares two authentication tags in constant time.
pub fn tags_match(expected: &[u8; AUTH_TAG_BYTES], provided: &[u8; AUTH_TAG_BYTES]) -> bool {
    bool::from(expected.as_slice().ct_eq(provided.as_slice()))
}
