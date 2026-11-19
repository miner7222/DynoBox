//! Bounds-checked little-endian integer reads and writes at byte offsets.
//!
//! Every function returns `None` instead of panicking when the requested
//! range does not fit in the slice, including when `off + N` would overflow
//! `usize`. Callers map `None` to their own error type, so a truncated or
//! malformed image yields an error rather than a slice-index panic.

macro_rules! impl_le {
    ($get:ident, $put:ident, $ty:ty, $n:expr) => {
        /// Reads a little-endian integer at `off`, or `None` if out of range.
        pub fn $get(b: &[u8], off: usize) -> Option<$ty> {
            let end = off.checked_add($n)?;
            let raw: [u8; $n] = b.get(off..end)?.try_into().ok()?;
            Some(<$ty>::from_le_bytes(raw))
        }

        /// Writes a little-endian integer at `off`, or `None` if out of range.
        pub fn $put(b: &mut [u8], off: usize, v: $ty) -> Option<()> {
            let end = off.checked_add($n)?;
            b.get_mut(off..end)?.copy_from_slice(&v.to_le_bytes());
            Some(())
        }
    };
}

impl_le!(u16_le, put_u16_le, u16, 2);
impl_le!(u32_le, put_u32_le, u32, 4);
impl_le!(u64_le, put_u64_le, u64, 8);

/// Reads a big-endian `u32` at `off`, or `None` if out of range.
pub fn u32_be(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    Some(u32::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

/// Reads a big-endian `u64` at `off`, or `None` if out of range.
pub fn u64_be(b: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    Some(u64::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    #[test]
    fn reads_in_range() {
        assert_eq!(u16_le(&DATA, 0), Some(0x0201));
        assert_eq!(u32_le(&DATA, 2), Some(0x0605_0403));
        assert_eq!(u64_le(&DATA, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(u32_be(&DATA, 0), Some(0x0102_0304));
        assert_eq!(u64_be(&DATA, 0), Some(0x0102_0304_0506_0708));
    }

    #[test]
    fn reads_at_end_boundary() {
        assert_eq!(u16_le(&DATA, 6), Some(0x0807));
        assert_eq!(u32_le(&DATA, 4), Some(0x0807_0605));
        assert_eq!(u64_le(&DATA, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(u32_be(&DATA, 4), Some(0x0506_0708));
    }

    #[test]
    fn reads_out_of_range() {
        assert_eq!(u16_le(&DATA, 7), None);
        assert_eq!(u32_le(&DATA, 5), None);
        assert_eq!(u64_le(&DATA, 1), None);
        assert_eq!(u32_be(&DATA, 5), None);
        assert_eq!(u64_be(&DATA, 1), None);
        assert_eq!(u16_le(&[], 0), None);
    }

    #[test]
    fn reads_max_offset() {
        assert_eq!(u16_le(&DATA, usize::MAX), None);
        assert_eq!(u32_le(&DATA, usize::MAX), None);
        assert_eq!(u64_le(&DATA, usize::MAX), None);
        assert_eq!(u32_be(&DATA, usize::MAX), None);
        assert_eq!(u64_be(&DATA, usize::MAX), None);
    }

    #[test]
    fn writes_in_range_and_boundary() {
        let mut b = [0u8; 8];
        assert_eq!(put_u16_le(&mut b, 0, 0x0201), Some(()));
        assert_eq!(put_u32_le(&mut b, 4, 0x0807_0605), Some(()));
        assert_eq!(b, [1, 2, 0, 0, 5, 6, 7, 8]);
        assert_eq!(put_u64_le(&mut b, 0, 0x0807_0605_0403_0201), Some(()));
        assert_eq!(b, DATA);
    }

    #[test]
    fn writes_out_of_range_leave_slice_untouched() {
        let mut b = [0u8; 8];
        assert_eq!(put_u16_le(&mut b, 7, 0xffff), None);
        assert_eq!(put_u32_le(&mut b, 5, 0xffff_ffff), None);
        assert_eq!(put_u64_le(&mut b, 1, u64::MAX), None);
        assert_eq!(put_u16_le(&mut b, usize::MAX, 1), None);
        assert_eq!(put_u32_le(&mut b, usize::MAX, 1), None);
        assert_eq!(put_u64_le(&mut b, usize::MAX, 1), None);
        assert_eq!(b, [0u8; 8]);
    }
}
