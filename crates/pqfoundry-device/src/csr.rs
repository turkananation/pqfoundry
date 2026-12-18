//! Fixed-template PKCS#10 CSR builder.
//!
//! The template is deliberately narrow: one common name, a caller-supplied
//! public key and signature, and placeholder lab OIDs. It is **not** claimed
//! to interoperate with a public CA. The OID enterprise arc is deliberately
//! unassigned (`1.3.6.1.4.1.0...`), so it cannot collide with a registered
//! private enterprise number.
//!
//! Encoding is DER with minimal-length rules, written into a caller-provided
//! buffer with no allocation and no panics.

use crate::error::{Error, Result};

/// Maximum encoded CSR size.
pub const MAX_CSR_BYTES: usize = 1024;
/// Maximum common-name length.
pub const MAX_COMMON_NAME_BYTES: usize = 64;
/// Maximum public-key length.
pub const MAX_PUBLIC_KEY_BYTES: usize = 256;
/// Maximum signature length.
pub const MAX_SIGNATURE_BYTES: usize = 256;

const DETAIL_NAME: u32 = 0x0501;
const DETAIL_KEY: u32 = 0x0502;
const DETAIL_SIGNATURE: u32 = 0x0503;
const DETAIL_BUFFER: u32 = 0x0504;
const DETAIL_LENGTH: u32 = 0x0505;

// Placeholder lab OIDs, documented as unassigned.
const CN_OID_TLV: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
const LAB_KEY_OID_TLV: [u8; 9] = [0x06, 0x07, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x00, 0x01];
const LAB_SIGNATURE_OID_TLV: [u8; 10] =
    [0x06, 0x08, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x00, 0x01, 0x02];

fn add(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right)
        .ok_or(Error::overflow(DETAIL_LENGTH))
}

fn length_len(content: usize) -> Result<usize> {
    if content < 0x80 {
        Ok(1)
    } else if content <= 0xFF {
        Ok(2)
    } else if content <= 0xFFFF {
        Ok(3)
    } else {
        Err(Error::out_of_range(DETAIL_LENGTH))
    }
}

fn tlv_len(content: usize) -> Result<usize> {
    add(add(1, length_len(content)?)?, content)
}

struct Plan {
    name_content: usize,
    rdn_content: usize,
    atv_content: usize,
    algorithm_content: usize,
    spki_bitstring_content: usize,
    spki_content: usize,
    cri_content: usize,
    signature_algorithm_content: usize,
    signature_bitstring_content: usize,
    outer_content: usize,
    total: usize,
}

impl Plan {
    fn new(common_name: usize, public_key: usize, signature: usize) -> Result<Self> {
        let atv_content = add(CN_OID_TLV.len(), tlv_len(common_name)?)?;
        let rdn_content = tlv_len(atv_content)?;
        let name_content = tlv_len(rdn_content)?;
        let algorithm_content = LAB_KEY_OID_TLV.len();
        let spki_bitstring_content = add(1, public_key)?;
        let spki_content = add(
            tlv_len(algorithm_content)?,
            tlv_len(spki_bitstring_content)?,
        )?;
        // version INTEGER (3) + subject + SPKI + empty attributes (2)
        let cri_content = add(
            add(add(3, tlv_len(name_content)?)?, tlv_len(spki_content)?)?,
            2,
        )?;
        let signature_algorithm_content = LAB_SIGNATURE_OID_TLV.len();
        let signature_bitstring_content = add(1, signature)?;
        let outer_content = add(
            add(tlv_len(cri_content)?, tlv_len(signature_algorithm_content)?)?,
            tlv_len(signature_bitstring_content)?,
        )?;
        let total = tlv_len(outer_content)?;
        if total > MAX_CSR_BYTES {
            return Err(Error::out_of_range(DETAIL_LENGTH));
        }
        Ok(Self {
            name_content,
            rdn_content,
            atv_content,
            algorithm_content,
            spki_bitstring_content,
            spki_content,
            cri_content,
            signature_algorithm_content,
            signature_bitstring_content,
            outer_content,
            total,
        })
    }
}

struct DerWriter<'a> {
    buffer: &'a mut [u8],
    position: usize,
}

impl<'a> DerWriter<'a> {
    fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            position: 0,
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .position
            .checked_add(bytes.len())
            .ok_or(Error::overflow(DETAIL_LENGTH))?;
        let destination = self
            .buffer
            .get_mut(self.position..end)
            .ok_or(Error::length_mismatch(DETAIL_BUFFER))?;
        destination.copy_from_slice(bytes);
        self.position = end;
        Ok(())
    }

    fn write_length(&mut self, content: usize) -> Result<()> {
        if content < 0x80 {
            self.write_bytes(&[content as u8])
        } else if content <= 0xFF {
            self.write_bytes(&[0x81, content as u8])
        } else if content <= 0xFFFF {
            self.write_bytes(&[0x82, (content >> 8) as u8, content as u8])
        } else {
            Err(Error::out_of_range(DETAIL_LENGTH))
        }
    }

    fn write_tlv_header(&mut self, tag: u8, content: usize) -> Result<()> {
        self.write_bytes(&[tag])?;
        self.write_length(content)
    }
}

/// Builds the fixed-template PKCS#10 CSR and returns its encoded length.
///
/// # Errors
///
/// Rejects an empty or overlong common name, non-printable names, empty or
/// overlong keys/signatures, and too-small output buffers.
pub fn build_csr(
    common_name: &str,
    public_key: &[u8],
    signature: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    let name = common_name.as_bytes();
    if name.is_empty() || name.len() > MAX_COMMON_NAME_BYTES {
        return Err(Error::invalid_argument(DETAIL_NAME));
    }
    if !name
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return Err(Error::invalid_argument(DETAIL_NAME));
    }
    if public_key.is_empty() || public_key.len() > MAX_PUBLIC_KEY_BYTES {
        return Err(Error::invalid_argument(DETAIL_KEY));
    }
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
        return Err(Error::invalid_argument(DETAIL_SIGNATURE));
    }
    let plan = Plan::new(name.len(), public_key.len(), signature.len())?;
    if out.len() < plan.total {
        return Err(Error::length_mismatch(DETAIL_BUFFER));
    }
    let mut writer = DerWriter::new(out);

    writer.write_tlv_header(0x30, plan.outer_content)?;
    writer.write_tlv_header(0x30, plan.cri_content)?;
    writer.write_bytes(&[0x02, 0x01, 0x00])?;

    writer.write_tlv_header(0x30, plan.name_content)?;
    writer.write_tlv_header(0x31, plan.rdn_content)?;
    writer.write_tlv_header(0x30, plan.atv_content)?;
    writer.write_bytes(&CN_OID_TLV)?;
    writer.write_tlv_header(0x0C, name.len())?;
    writer.write_bytes(name)?;

    writer.write_tlv_header(0x30, plan.spki_content)?;
    writer.write_tlv_header(0x30, plan.algorithm_content)?;
    writer.write_bytes(&LAB_KEY_OID_TLV)?;
    writer.write_tlv_header(0x03, plan.spki_bitstring_content)?;
    writer.write_bytes(&[0x00])?;
    writer.write_bytes(public_key)?;

    writer.write_bytes(&[0xA0, 0x00])?;

    writer.write_tlv_header(0x30, plan.signature_algorithm_content)?;
    writer.write_bytes(&LAB_SIGNATURE_OID_TLV)?;
    writer.write_tlv_header(0x03, plan.signature_bitstring_content)?;
    writer.write_bytes(&[0x00])?;
    writer.write_bytes(signature)?;

    if writer.position != plan.total {
        return Err(Error::internal(DETAIL_LENGTH));
    }
    Ok(plan.total)
}
