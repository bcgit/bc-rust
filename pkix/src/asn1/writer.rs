//! Layer 6: encoding.

use crate::asn1::codec::{Identifier, Length};
use crate::asn1::util::{insufficient, saturating_to_u64};
use crate::asn1::{Encode, Error, FixedTag};

/// A forward writer into a caller-provided slice.
///
/// Every write that doesn't fit fails with
/// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) and writes nothing.
pub struct Writer<'b> {
    out: &'b mut [u8],
    position: usize,
}

/// The lengths and none of the octets: what is written may be a key, and the rest is whatever the
/// caller's buffer held.
impl core::fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Writer(<{} of {} octets>)", self.position, self.out.len())
    }
}

impl<'b> Writer<'b> {
    /// A writer at the start of `out`.
    pub fn new(out: &'b mut [u8]) -> Self {
        Writer { out, position: 0 }
    }

    /// Writes the identifier octets and the definite length `len`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize).
    pub fn write_header(&mut self, id: Identifier, len: u64) -> Result<(), Error> {
        let length = Length::Definite(len);
        let id_len = id.encoded_len();
        let total = id_len + length.encoded_len();
        let dst = self.reserve(total)?;
        let (id_out, length_out) =
            dst.split_at_mut_checked(id_len).ok_or(insufficient(total, 0))?;
        id.encode(id_out)?;
        length.encode(length_out)?;
        Ok(())
    }

    /// Writes the header of a `T` with `len` content bytes.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize).
    pub fn write_header_of<T: FixedTag>(&mut self, len: usize) -> Result<(), Error> {
        self.write_header(Identifier::of::<T>(), saturating_to_u64(len))
    }

    /// Writes `bytes`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize).
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.reserve(bytes.len())?.copy_from_slice(bytes);
        Ok(())
    }

    /// The number of bytes written so far.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Writes `item` as one TLV.
    ///
    /// # Errors
    ///
    /// Whatever `item`'s encoder reports.
    pub fn write<T: Encode + ?Sized>(&mut self, item: &T) -> Result<(), Error> {
        item.encode(self)
    }

    pub(in crate::asn1) fn reserve(&mut self, n: usize) -> Result<&mut [u8], Error> {
        let start = self.position;
        let end = start.saturating_add(n);
        let required = end;
        let dst = self
            .out
            .get_mut(start..end)
            .ok_or_else(|| insufficient(required, saturating_to_u64(start)))?;
        self.position = end;
        Ok(dst)
    }

    pub(in crate::asn1) fn written(&self) -> &[u8] {
        self.out.get(..self.position).unwrap_or(&[])
    }
}

/// Encodes `value` as DER into `out` and returns the bytes written.
///
/// Computes the encoded length first and fails without writing if `out` is too small.
///
/// # Errors
///
/// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) with the size needed,
/// and whatever `value`'s encoder reports.
pub fn encode_to_slice<'b, T: Encode + ?Sized>(
    value: &T,
    out: &'b mut [u8],
) -> Result<&'b [u8], Error> {
    let len = value.encoded_len()?;
    let dst = out.get_mut(..len).ok_or_else(|| insufficient(len, 0))?;
    let mut writer = Writer::new(dst);
    value.encode(&mut writer)?;
    let written = writer.position();
    if written != len {
        return Err(Error::new(crate::asn1::ErrorKind::InvalidState, saturating_to_u64(written)));
    }
    Ok(&*dst)
}

/// Encodes `value` as DER into a new `Vec` of its length.
///
/// # Errors
///
/// Whatever `value`'s encoder reports.
#[cfg(feature = "alloc")]
pub fn encode_to_vec<T: Encode + ?Sized>(value: &T) -> Result<alloc::vec::Vec<u8>, Error> {
    let mut out = alloc::vec![0u8; value.encoded_len()?];
    encode_to_slice(value, &mut out)?;
    Ok(out)
}

/// Encodes `value` as DER into a new [`heapless::Vec`] of capacity `N`.
///
/// # Errors
///
/// As [`encode_to_slice`], with `N` as the slice length.
#[cfg(feature = "heapless")]
pub fn encode_to_heapless<T: Encode + ?Sized, const N: usize>(
    value: &T,
) -> Result<heapless::Vec<u8, N>, Error> {
    let len = value.encoded_len()?;
    let mut out = heapless::Vec::new();
    out.resize(len, 0).map_err(|_| insufficient(len, 0))?;
    encode_to_slice(value, &mut out)?;
    Ok(out)
}
