use core::fmt;

use super::{ContentCodec, fixed_tag};
use crate::asn1::codec::base128;
use crate::asn1::util::write_slice;
use crate::asn1::{Error, Rules, Tag, ValueError};

/// NULL.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Null;

fixed_tag!(Null, Tag::NULL);

impl<'a> ContentCodec<'a> for Null {
    fn decode_content(content: &'a [u8], _rules: Rules) -> Result<Self, ValueError> {
        if content.is_empty() { Ok(Null) } else { Err(ValueError::NullNotEmpty) }
    }

    fn content_len(&self) -> usize {
        0
    }

    fn encode_content(&self, _out: &mut [u8]) -> Result<usize, Error> {
        Ok(0)
    }
}

/// Checks the component structure shared by OBJECT IDENTIFIER and RELATIVE-OID.
const fn validate_components(mut bytes: &[u8]) -> Result<(), ValueError> {
    if bytes.is_empty() {
        return Err(ValueError::OIDEmpty);
    }
    let mut at_start = true;
    let mut value: u128 = 0;
    while let [b, rest @ ..] = bytes {
        if at_start && *b == 0x80 {
            return Err(ValueError::OIDNotMinimal);
        }
        if value >> 121 != 0 {
            return Err(ValueError::OIDArcTooLarge);
        }
        value = (value << 7) | (*b & 0x7F) as u128;
        at_start = *b & 0x80 == 0;
        if at_start {
            value = 0;
        }
        bytes = rest;
    }
    if at_start { Ok(()) } else { Err(ValueError::OIDTruncated) }
}

/// An OBJECT IDENTIFIER, borrowing its validated encoding.
///
/// Equality, ordering and hashing compare encodings, so ordering is not numeric arc order.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OID<'a> {
    bytes: &'a [u8],
}

impl<'a> OID<'a> {
    /// Wraps already-encoded OBJECT IDENTIFIER contents after validating them.
    ///
    /// # Errors
    ///
    /// [`ValueError::OIDEmpty`], [`ValueError::OIDNotMinimal`], [`ValueError::OIDTruncated`]
    /// or [`ValueError::OIDArcTooLarge`].
    pub const fn new(bytes: &'a [u8]) -> Result<Self, ValueError> {
        match validate_components(bytes) {
            Ok(()) => Ok(OID { bytes }),
            Err(e) => Err(e),
        }
    }

    /// Encodes `arcs` into `out` and wraps the result.
    ///
    /// # Errors
    ///
    /// [`ValueError::OIDEmpty`] for no arcs, [`ValueError::OIDFirstArc`] for fewer than two
    /// arcs, a first arc above 2 or a second arc of 40 or more under first arc 0 or 1, and
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if `out` is too small.
    pub fn from_arcs(arcs: &[u128], out: &'a mut [u8]) -> Result<Self, Error> {
        let invalid = |e| Error::value(e, 0);
        let (&first, rest) = arcs.split_first().ok_or(invalid(ValueError::OIDEmpty))?;
        let (&second, rest) = rest.split_first().ok_or(invalid(ValueError::OIDFirstArc))?;
        if first > 2 || (first < 2 && second >= 40) {
            return Err(invalid(ValueError::OIDFirstArc));
        }
        let head = first * 40;
        let head = head.checked_add(second).ok_or(invalid(ValueError::OIDArcTooLarge))?;
        let mut used = base128::encode(head, out)?;
        for &arc in rest {
            let tail = out.get_mut(used..).unwrap_or_default();
            used += base128::encode(arc, tail)?;
        }
        let encoded: &'a [u8] = out;
        Ok(OID { bytes: encoded.get(..used).unwrap_or(&[]) })
    }

    /// The validated contents octets.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The arcs, decoded lazily.
    pub fn arcs(&self) -> Arcs<'a> {
        Arcs { rest: self.bytes, pending: None, split_first: true }
    }
}

impl fmt::Display for OID<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_arcs(f, self.arcs())
    }
}

/// The dotted form under the type's name: `OID(1.2.840.113549.1.1.11)`.
impl fmt::Debug for OID<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OID({self})")
    }
}

fn write_arcs(f: &mut fmt::Formatter<'_>, arcs: Arcs<'_>) -> fmt::Result {
    for (i, arc) in arcs.enumerate() {
        if i > 0 {
            f.write_str(".")?;
        }
        write!(f, "{arc}")?;
    }
    Ok(())
}

/// The arcs of an [`OID`] or [`RelativeOID`].
#[derive(Clone, Debug)]
pub struct Arcs<'a> {
    rest: &'a [u8],
    pending: Option<u128>,
    split_first: bool,
}

impl Iterator for Arcs<'_> {
    type Item = u128;

    fn next(&mut self) -> Option<u128> {
        if let Some(arc) = self.pending.take() {
            return Some(arc);
        }
        let (value, used) = base128::decode::<u128>(self.rest).ok()?;
        self.rest = self.rest.get(used..).unwrap_or(&[]);
        if !core::mem::take(&mut self.split_first) {
            return Some(value);
        }
        let first = (value / 40).min(2);
        self.pending = Some(value - first * 40);
        Some(first)
    }
}

fixed_tag!(OID<'_>, Tag::OBJECT_IDENTIFIER);

impl<'a> ContentCodec<'a> for OID<'a> {
    fn decode_content(content: &'a [u8], _rules: Rules) -> Result<Self, ValueError> {
        OID::new(content)
    }

    fn content_len(&self) -> usize {
        self.bytes.len()
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        write_slice(out, self.bytes)
    }
}

/// A RELATIVE-OID.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelativeOID<'a> {
    bytes: &'a [u8],
}

impl<'a> RelativeOID<'a> {
    /// Wraps already-encoded RELATIVE-OID contents after validating them.
    ///
    /// # Errors
    ///
    /// [`ValueError::OIDEmpty`], [`ValueError::OIDNotMinimal`], [`ValueError::OIDTruncated`]
    /// or [`ValueError::OIDArcTooLarge`].
    pub const fn new(bytes: &'a [u8]) -> Result<Self, ValueError> {
        match validate_components(bytes) {
            Ok(()) => Ok(RelativeOID { bytes }),
            Err(e) => Err(e),
        }
    }

    /// The validated contents octets.
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The arcs, lazily.
    pub fn arcs(&self) -> Arcs<'a> {
        Arcs { rest: self.bytes, pending: None, split_first: false }
    }
}

impl fmt::Display for RelativeOID<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_arcs(f, self.arcs())
    }
}

/// The dotted form under the type's name: `RelativeOID(8571.2)`.
impl fmt::Debug for RelativeOID<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelativeOID({self})")
    }
}

fixed_tag!(RelativeOID<'_>, Tag::RELATIVE_OID);

impl<'a> ContentCodec<'a> for RelativeOID<'a> {
    fn decode_content(content: &'a [u8], _rules: Rules) -> Result<Self, ValueError> {
        RelativeOID::new(content)
    }

    fn content_len(&self) -> usize {
        self.bytes.len()
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        write_slice(out, self.bytes)
    }
}
