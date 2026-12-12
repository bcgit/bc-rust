//! Layer 4: one type per universal primitive, each with a codec over content bytes.

mod bitstring;
mod boolean;
mod integer;
mod oid;
pub(in crate::asn1) mod strings;
mod time;

pub use bitstring::{BitString, NamedBits};
pub use integer::{Enumerated, Int};
pub use oid::{Arcs, Null, OID, RelativeOID};
pub use strings::{
    BMPString, IA5String, NumericString, OctetString, PrintableString, TeletexString, UTF8String,
    UniversalString, VisibleString,
};
pub use time::{GeneralizedTime, UTCTime, days_in_month};

use crate::asn1::{Error, Rules, ValueError};

/// A codec over the content bytes of one primitive type; the header is already parsed.
///
/// Every implementation also implements [`FixedTag`](crate::asn1::FixedTag), and gets
/// [`DecodeValue`](crate::asn1::DecodeValue) and [`EncodeValue`](crate::asn1::EncodeValue) from blanket
/// impls.
pub trait ContentCodec<'a>: Sized {
    /// Decodes and validates `content` under `rules`.
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError>;

    /// The number of content octets [`encode_content`](ContentCodec::encode_content) writes.
    fn content_len(&self) -> usize;

    /// Writes the contents in DER and returns the number of bytes written.
    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error>;

    /// The longest contents, at most 32 octets, accepted in a BER constructed encoding; only
    /// for types that don't borrow their contents. `0`, the default, rejects the constructed
    /// form with [`ErrorKind::ConstructedNotAllowed`](crate::asn1::ErrorKind::ConstructedNotAllowed).
    const MAX_COPY_LEN: usize = 0;

    /// Decodes the joined contents of a BER constructed encoding. Called only when
    /// [`MAX_COPY_LEN`](ContentCodec::MAX_COPY_LEN) is non-zero.
    fn decode_from_copy(content: &[u8], rules: Rules) -> Result<Self, ValueError> {
        let _ = (content, rules);
        Err(ValueError::InvalidLength)
    }
}

/// Validates `content` as the universal primitive `tag` under `rules`; tags without a
/// validated primitive pass.
pub(in crate::asn1) fn validate_content(
    tag: crate::asn1::Tag,
    content: &[u8],
    rules: Rules,
) -> Result<(), ValueError> {
    if tag.class != crate::asn1::Class::Universal {
        return Ok(());
    }
    match tag.number {
        1 => bool::decode_content(content, rules).map(drop),
        2 => Int::decode_content(content, rules).map(drop),
        10 => Enumerated::decode_content(content, rules).map(drop),
        5 => Null::decode_content(content, rules).map(drop),
        6 => OID::decode_content(content, rules).map(drop),
        13 => RelativeOID::decode_content(content, rules).map(drop),
        23 => UTCTime::decode_content(content, rules).map(drop),
        24 => GeneralizedTime::decode_content(content, rules).map(drop),
        _ => Ok(()),
    }
}

macro_rules! fixed_tag {
    ($t:ty, $tag:expr) => {
        impl $crate::asn1::FixedTag for $t {
            const TAG: $crate::asn1::Tag = $tag;
            const CONSTRUCTED: bool = false;
        }
    };
}
pub(in crate::asn1) use fixed_tag;
