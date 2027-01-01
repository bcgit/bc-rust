//! The presentation language of RFC 9846 Section 3 as it meets the wire: big-endian
//! integers of one, two, three and four octets, and vectors, whose contents follow a
//! length "in the form of a number consuming as many bytes as required to hold the
//! vector's specified maximum (ceiling) length" (Section 3.4).

use core::ops::RangeInclusive;

use crate::TLSError;

/// Reads values from the front of a slice. Every read that would pass its end is a
/// [`TLSError::Decode`], and nothing here panics on what it is given.
#[derive(Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

/// The length of what has not been read, and none of its octets.
impl core::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Reader(<{} octets left>)", self.rest.len())
    }
}

impl<'a> Reader<'a> {
    /// A reader of `data`.
    pub const fn new(data: &'a [u8]) -> Self {
        Reader { rest: data }
    }

    /// What has not been read.
    pub const fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Whether everything has been read.
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next `len` octets.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if there are fewer.
    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8], TLSError> {
        let (taken, rest) =
            self.rest.split_at_checked(len).ok_or(TLSError::Decode("a value is cut short"))?;
        self.rest = rest;
        Ok(taken)
    }

    /// The next `N` octets.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if there are fewer.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], TLSError> {
        let (taken, rest) =
            self.rest.split_first_chunk::<N>().ok_or(TLSError::Decode("a value is cut short"))?;
        self.rest = rest;
        Ok(*taken)
    }

    /// A `uint8`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] at the end of the data.
    pub fn u8(&mut self) -> Result<u8, TLSError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    /// A `uint16`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if fewer than two octets are left.
    pub fn u16(&mut self) -> Result<u16, TLSError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// A `uint24`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if fewer than three octets are left.
    pub fn u24(&mut self) -> Result<u32, TLSError> {
        let [a, b, c] = self.array()?;
        Ok(u32::from_be_bytes([0, a, b, c]))
    }

    /// A `uint32`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if fewer than four octets are left.
    pub fn u32(&mut self) -> Result<u32, TLSError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// The contents of a vector whose length field is `prefix`'s and whose length in
    /// octets is to be within `bounds`, the `<floor..ceiling>` of its definition.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if the length is outside `bounds` or more than what is left.
    pub fn vector(
        &mut self,
        prefix: Prefix,
        bounds: RangeInclusive<usize>,
    ) -> Result<&'a [u8], TLSError> {
        let len = match prefix {
            Prefix::U8 => usize::from(self.u8()?),
            Prefix::U16 => usize::from(self.u16()?),
            // A uint24 fits a usize of 32 bits or more; on a smaller one it is cut short.
            Prefix::U24 => usize::try_from(self.u24()?).unwrap_or(usize::MAX),
        };
        if !bounds.contains(&len) {
            return Err(TLSError::Decode("a vector's length is out of range"));
        }
        self.bytes(len)
    }

    /// Ends the reading: a structure is read whole.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if anything is left.
    pub const fn finish(&self) -> Result<(), TLSError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(TLSError::Decode("data follows the end of a value"))
        }
    }
}

/// The length field of a variable-length vector: one that holds its ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefix {
    /// One octet, for a ceiling up to 2^8-1.
    U8,
    /// Two octets, for a ceiling up to 2^16-1.
    U16,
    /// Three octets, for a ceiling up to 2^24-1.
    U24,
}

impl Prefix {
    /// How many octets the field is.
    pub const fn width(self) -> usize {
        match self {
            Prefix::U8 => 1,
            Prefix::U16 => 2,
            Prefix::U24 => 3,
        }
    }

    /// The largest length the field holds.
    pub const fn max(self) -> usize {
        match self {
            Prefix::U8 => 0xFF,
            Prefix::U16 => 0xFFFF,
            Prefix::U24 => 0xFF_FFFF,
        }
    }
}

/// Writes values to the front of a caller's buffer. A write that does not fit is a
/// [`TLSError::OutputTooShort`] and leaves the writer as it was.
pub struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
}

/// The lengths and none of the octets: what is written may be a key, and the rest is whatever the
/// caller's buffer held.
impl core::fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Writer(<{} of {} octets>)", self.len, self.out.len())
    }
}

impl<'a> Writer<'a> {
    /// A writer into `out`.
    pub const fn new(out: &'a mut [u8]) -> Self {
        Writer { out, len: 0 }
    }

    /// How much has been written.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing has been written.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The octets there is still the room for.
    pub(crate) const fn room(&self) -> usize {
        self.out.len().saturating_sub(self.len)
    }

    /// Takes back what was written after the first `len` octets.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    /// What has been written.
    pub fn written(&self) -> &[u8] {
        self.out.get(..self.len).unwrap_or_default()
    }

    /// Ends the writing: what was written, with the buffer's lifetime.
    pub fn finish(self) -> &'a mut [u8] {
        let len = self.len.min(self.out.len());
        self.out.split_at_mut(len).0
    }

    /// Writes `data`.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if it does not fit.
    pub fn bytes(&mut self, data: &[u8]) -> Result<(), TLSError> {
        let end = self.len.saturating_add(data.len());
        self.out
            .get_mut(self.len..end)
            .ok_or(TLSError::OutputTooShort { required: end })?
            .copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    /// Writes what `write` puts at the front of the `max_len` octets it is given, which
    /// is as many of them as it returns: for a value that is made where it goes.
    ///
    /// # Errors
    /// What `write` returns, [`TLSError::InvalidForSending`] if it claims more than it
    /// was given, and [`TLSError::OutputTooShort`] if `max_len` octets do not fit, whatever
    /// `write` would have used of them. The writer is then as it was.
    pub fn bytes_with(
        &mut self,
        max_len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, TLSError>,
    ) -> Result<(), TLSError> {
        let end = self.len.saturating_add(max_len);
        let room =
            self.out.get_mut(self.len..end).ok_or(TLSError::OutputTooShort { required: end })?;
        let len = write(room)?;
        if len > room.len() {
            return Err(TLSError::InvalidForSending("more was written than there was room for"));
        }
        self.len += len;
        Ok(())
    }

    /// Writes a `uint8`.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if it does not fit.
    pub fn u8(&mut self, value: u8) -> Result<(), TLSError> {
        self.bytes(&[value])
    }

    /// Writes a `uint16`.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if it does not fit.
    pub fn u16(&mut self, value: u16) -> Result<(), TLSError> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a `uint24`.
    ///
    /// # Errors
    /// [`TLSError::InvalidForSending`] if `value` is 2^24 or more, and
    /// [`TLSError::OutputTooShort`] if it does not fit.
    pub fn u24(&mut self, value: u32) -> Result<(), TLSError> {
        match value.to_be_bytes() {
            [0, low @ ..] => self.bytes(&low),
            _ => Err(TLSError::InvalidForSending("a uint24 is under 2^24")),
        }
    }

    /// Writes a `uint32`.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if it does not fit.
    pub fn u32(&mut self, value: u32) -> Result<(), TLSError> {
        self.bytes(&value.to_be_bytes())
    }

    /// Writes a vector: its length field, `prefix`'s, then what `contents` writes, whose
    /// length is to be within `bounds`.
    ///
    /// # Errors
    /// What `contents` returns, [`TLSError::InvalidForSending`] if what it wrote is
    /// outside `bounds` or more than the field holds, and [`TLSError::OutputTooShort`];
    /// the writer is then as it was before the call.
    pub fn vector(
        &mut self,
        prefix: Prefix,
        bounds: RangeInclusive<usize>,
        contents: impl FnOnce(&mut Self) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        let start = self.len;
        let result = self.vector_from(start, prefix, bounds, contents);
        if result.is_err() {
            self.len = start;
        }
        result
    }

    fn vector_from(
        &mut self,
        start: usize,
        prefix: Prefix,
        bounds: RangeInclusive<usize>,
        contents: impl FnOnce(&mut Self) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        self.bytes(&[0u8; 3][..prefix.width()])?;
        let body = self.len;
        contents(self)?;
        let len = self.len.saturating_sub(body);
        if !bounds.contains(&len) || len > prefix.max() {
            return Err(TLSError::InvalidForSending("a vector's length is out of range"));
        }
        // The length, in the low octets of eight, into the field that was left for it.
        let be = (len as u64).to_be_bytes();
        let field =
            self.out.get_mut(start..body).ok_or(TLSError::OutputTooShort { required: body })?;
        let low = be.len().saturating_sub(field.len());
        field.copy_from_slice(be.get(low..).unwrap_or_default());
        Ok(())
    }
}
