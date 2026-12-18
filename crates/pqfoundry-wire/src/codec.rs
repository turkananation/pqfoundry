//! Bounds-checked big-endian codec helpers.
//!
//! Every helper validates the offset and length with checked arithmetic before
//! touching the buffer, so malformed wire data returns a typed error instead
//! of panicking.

use crate::error::{Error, Result};

const DETAIL_RANGE: u32 = 0x0101;
const DETAIL_OVERFLOW: u32 = 0x0102;

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or(Error::overflow(DETAIL_OVERFLOW))?;
    let slice = bytes
        .get(offset..end)
        .ok_or(Error::length_mismatch(DETAIL_RANGE))?;
    <[u8; N]>::try_from(slice).map_err(|_| Error::length_mismatch(DETAIL_RANGE))
}

/// Reads one byte.
pub fn read_u8(bytes: &[u8], offset: usize) -> Result<u8> {
    match bytes.get(offset) {
        Some(value) => Ok(*value),
        None => Err(Error::length_mismatch(DETAIL_RANGE)),
    }
}

/// Reads a big-endian `u16`.
pub fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let [high, low] = read_array::<2>(bytes, offset)?;
    Ok(u16::from_be_bytes([high, low]))
}

/// Reads a big-endian `u32`.
pub fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let [a, b, c, d] = read_array::<4>(bytes, offset)?;
    Ok(u32::from_be_bytes([a, b, c, d]))
}

/// Borrows `len` bytes at `offset`.
pub fn read_bytes(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(len)
        .ok_or(Error::overflow(DETAIL_OVERFLOW))?;
    bytes
        .get(offset..end)
        .ok_or(Error::length_mismatch(DETAIL_RANGE))
}

/// Mutably borrows `len` bytes at `offset`.
pub fn read_bytes_mut(bytes: &mut [u8], offset: usize, len: usize) -> Result<&mut [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or(Error::overflow(DETAIL_OVERFLOW))?;
    bytes
        .get_mut(offset..end)
        .ok_or(Error::length_mismatch(DETAIL_RANGE))
}

/// Writes one byte.
pub fn write_u8(bytes: &mut [u8], offset: usize, value: u8) -> Result<()> {
    match bytes.get_mut(offset) {
        Some(slot) => {
            *slot = value;
            Ok(())
        }
        None => Err(Error::length_mismatch(DETAIL_RANGE)),
    }
}

/// Writes a big-endian `u16`.
pub fn write_u16(bytes: &mut [u8], offset: usize, value: u16) -> Result<()> {
    write_bytes(bytes, offset, &value.to_be_bytes())
}

/// Writes a big-endian `u32`.
pub fn write_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<()> {
    write_bytes(bytes, offset, &value.to_be_bytes())
}

/// Copies `source` into `bytes` at `offset`.
pub fn write_bytes(bytes: &mut [u8], offset: usize, source: &[u8]) -> Result<()> {
    let end = offset
        .checked_add(source.len())
        .ok_or(Error::overflow(DETAIL_OVERFLOW))?;
    let destination = bytes
        .get_mut(offset..end)
        .ok_or(Error::length_mismatch(DETAIL_RANGE))?;
    destination.copy_from_slice(source);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{read_u16, read_u32, write_bytes, write_u32};

    #[test]
    fn roundtrips_through_a_buffer() -> crate::Result<()> {
        let mut buffer = [0_u8; 8];
        write_u32(&mut buffer, 0, 0xDEAD_BEEF)?;
        write_bytes(&mut buffer, 4, &[1, 2, 3, 4])?;
        assert_eq!(read_u32(&buffer, 0), Ok(0xDEAD_BEEF));
        assert_eq!(read_u16(&buffer, 4), Ok(0x0102));
        Ok(())
    }

    #[test]
    fn rejects_out_of_range_offsets() {
        let mut buffer = [0_u8; 4];
        assert!(write_u32(&mut buffer, 1, 0).is_err());
        assert!(write_u32(&mut buffer, usize::MAX, 0).is_err());
        assert!(read_u32(&buffer, 4).is_err());
        assert!(read_u16(&buffer, 3).is_err());
    }
}
