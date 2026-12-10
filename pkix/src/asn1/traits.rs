//! The typed decoding and encoding traits.

use crate::asn1::codec::{Header, Identifier, Length};
use crate::asn1::util::saturating_to_u64;
use crate::asn1::{ContentCodec, Error, ErrorKind, SliceReader, Tag, Writer};

/// A type with one statically known tag.
///
/// # Implementing a type by hand
///
/// Implement `FixedTag`, [`DecodeValue`] and [`EncodeValue`] (or [`ContentCodec`] for a
/// primitive); blanket impls provide the rest. A CHOICE implements [`Decode`], [`Encode`] and
/// [`MatchTag`] instead.
///
/// ```
/// use bouncycastle_pkix::asn1::codec::Header;
/// use bouncycastle_pkix::asn1::*;
///
/// /// `Pair ::= SEQUENCE { number INTEGER, flag BOOLEAN }`
/// #[derive(Debug, PartialEq)]
/// struct Pair<'a> {
///     number: Int<'a>,
///     flag: bool,
/// }
///
/// impl FixedTag for Pair<'_> {
///     const TAG: Tag = Tag::SEQUENCE;
///     const CONSTRUCTED: bool = true;
/// }
///
/// impl<'a> DecodeValue<'a> for Pair<'a> {
///     fn decode_value(_: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
///         Ok(Pair { number: contents.read()?, flag: contents.read()? })
///     }
/// }
///
/// impl EncodeValue for Pair<'_> {
///     fn value_len(&self) -> Result<usize, Error> {
///         Ok(self.number.encoded_len()? + self.flag.encoded_len()?)
///     }
///     fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
///         self.number.encode(w)?;
///         self.flag.encode(w)
///     }
/// }
///
/// let der = [0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF];
/// let pair: Pair = decode_from_slice(&der, &Config::DER)?;
/// assert_eq!(pair.number.as_bytes(), [5]);
/// assert_eq!(encode_to_slice(&pair, &mut [0u8; 8])?, der);
/// # Ok::<(), Error>(())
/// ```
pub trait FixedTag {
    /// The tag.
    const TAG: Tag;
    /// Whether the encoding is constructed.
    const CONSTRUCTED: bool;
}

/// Decides, from a tag alone, whether a type would decode a value; used for OPTIONAL, DEFAULT
/// and CHOICE dispatch.
pub trait MatchTag {
    /// Whether a value tagged `tag` can be decoded as this type.
    fn matches_tag(tag: Tag) -> bool;
}

/// Decodes a value from its contents only, which enables IMPLICIT tagging.
pub trait DecodeValue<'a>: Sized {
    /// Decodes from `contents`, a reader over exactly the contents of the value whose header
    /// is `header`. It has the enclosing reader's configuration, and any tolerance it uses is
    /// reported by the enclosing reader's [`deviations`](SliceReader::deviations).
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error>;
}

/// Decodes a whole TLV.
pub trait Decode<'a>: Sized {
    /// Reads one value from `r`.
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error>;
}

/// Encodes a value's contents only.
pub trait EncodeValue {
    /// The number of content octets.
    fn value_len(&self) -> Result<usize, Error>;
    /// Writes the contents.
    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error>;
}

/// Encodes a whole TLV as DER.
pub trait Encode {
    /// The total encoded length, header included.
    fn encoded_len(&self) -> Result<usize, Error>;
    /// Writes the TLV.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error>;
}

impl<'a, T: ContentCodec<'a>> DecodeValue<'a> for T {
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
        let rules = contents.rules();
        let invalid = |e| Error::value(e, header.content_offset());
        if !header.constructed() {
            let bytes = contents.read_contents()?;
            return T::decode_content(bytes, rules).map_err(invalid);
        }
        if T::MAX_COPY_LEN == 0 {
            return Err(Error::new(ErrorKind::ConstructedNotAllowed, header.offset()));
        }
        let mut copy = [0u8; 32];
        let len = contents.copy_segments(T::MAX_COPY_LEN, &mut copy)?;
        let bytes = copy.get(..len).unwrap_or(&[]);
        T::decode_from_copy(bytes, rules).map_err(invalid)
    }
}

impl<'a, T: ContentCodec<'a>> EncodeValue for T {
    fn value_len(&self) -> Result<usize, Error> {
        Ok(self.content_len())
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let len = self.content_len();
        let dst = w.reserve(len)?;
        let written = self.encode_content(dst)?;
        if written != len {
            return Err(Error::new(ErrorKind::InvalidState, 0));
        }
        Ok(())
    }
}

impl<T: FixedTag> MatchTag for T {
    fn matches_tag(tag: Tag) -> bool {
        tag == T::TAG
    }
}

impl<'a, T: FixedTag + DecodeValue<'a>> Decode<'a> for T {
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        r.read_tlv_with(Some(T::TAG), |header, contents| T::decode_value(header, contents))
    }
}

impl<T: FixedTag + EncodeValue> Encode for T {
    fn encoded_len(&self) -> Result<usize, Error> {
        let len = self.value_len()?;
        Ok(header_len(T::TAG, T::CONSTRUCTED, len).saturating_add(len))
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let len = self.value_len()?;
        w.write_header(Identifier::of::<T>(), saturating_to_u64(len))?;
        let start = w.position();
        self.encode_value(w)?;
        if w.position() - start != len {
            return Err(Error::new(ErrorKind::InvalidState, saturating_to_u64(w.position())));
        }
        Ok(())
    }
}

/// The length of the header of a TLV with the given tag, form and content length.
pub fn header_len(tag: Tag, constructed: bool, content_len: usize) -> usize {
    let id = Identifier { tag, constructed };
    id.encoded_len() + Length::Definite(saturating_to_u64(content_len)).encoded_len()
}

impl<T: Encode> Encode for Option<T> {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.as_ref().map_or(Ok(0), Encode::encoded_len)
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.as_ref().map_or(Ok(()), |v| v.encode(w))
    }
}
