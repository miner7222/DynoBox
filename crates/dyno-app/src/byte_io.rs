//! Panicking little-endian helpers over [`dynobox_core::bytes`].
//!
//! Kept only for callers that bounds-check the surrounding structure first and
//! cannot return an error; an out-of-range offset is a bug and panics. New
//! code that can return an error should use `dynobox_core::bytes` directly.

use dynobox_core::bytes;

#[track_caller]
pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    bytes::u16_le(bytes, off).unwrap_or_else(|| out_of_range("read", off, bytes.len()))
}

#[track_caller]
pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    bytes::u32_le(bytes, off).unwrap_or_else(|| out_of_range("read", off, bytes.len()))
}

#[track_caller]
pub(crate) fn write_u32_le(bytes: &mut [u8], off: usize, value: u32) {
    let len = bytes.len();
    bytes::put_u32_le(bytes, off, value).unwrap_or_else(|| out_of_range("write", off, len));
}

#[track_caller]
pub(crate) fn write_u16_le(bytes: &mut [u8], off: usize, value: u16) {
    let len = bytes.len();
    bytes::put_u16_le(bytes, off, value).unwrap_or_else(|| out_of_range("write", off, len));
}

#[cold]
#[track_caller]
fn out_of_range(op: &str, off: usize, len: usize) -> ! {
    panic!("byte_io: {op} at offset {off} is out of range for a {len}-byte buffer")
}
