use crate::asn1::{Error, ErrorKind};

pub(in crate::asn1) fn insufficient(required: usize, offset: u64) -> Error {
    Error::new(ErrorKind::InsufficientSize { required }, offset)
}

/// Copies `src` to the start of `out`, writing nothing if it doesn't fit.
pub(in crate::asn1) fn write_slice(out: &mut [u8], src: &[u8]) -> Result<usize, Error> {
    match out.get_mut(..src.len()) {
        Some(dst) => {
            dst.copy_from_slice(src);
            Ok(src.len())
        }
        None => Err(insufficient(src.len(), 0)),
    }
}

pub(in crate::asn1) fn tail(bytes: &[u8], len: usize) -> &[u8] {
    bytes.get(len..).unwrap_or(&[])
}

pub(in crate::asn1) fn head(bytes: &[u8], len: usize) -> &[u8] {
    bytes.get(..len).unwrap_or(bytes)
}

pub(in crate::asn1) fn saturating_to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}
