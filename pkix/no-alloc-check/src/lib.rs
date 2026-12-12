//! A build check, not a library: encoding with `bouncycastle-pkix`, derived code included,
//! must build without `alloc`:
//!
//! ```text
//! cargo build -p bouncycastle-pkix-no-alloc-check --target thumbv7em-none-eabihf
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bouncycastle_pkix::asn1::{
    Asn1, Error, Int, NamedBits, OID, PrintableString, SequenceOf, SetOf, encode_to_heapless,
    encode_to_slice, oid, sort_der_set_of,
};

/// The size of every output buffer here.
pub const BUFFER: usize = 256;

/// A derived SEQUENCE that uses every kind of field the encoder handles.
#[derive(Asn1, Debug)]
pub struct Sample<'a> {
    /// `[0] EXPLICIT INTEGER`.
    #[asn1(explicit = 0)]
    pub version: u8,
    /// `INTEGER OPTIONAL`.
    pub serial: Option<Int<'a>>,
    /// `SEQUENCE OF INTEGER`.
    pub numbers: SequenceOf<'a, u8>,
    /// `SET OF INTEGER`.
    pub set: SetOf<'a, u8>,
    /// A named bit list.
    pub usage: NamedBits<'a>,
}

/// `AttributeTypeAndValue` with a `PrintableString` value.
#[derive(Asn1, Debug, Clone)]
pub struct AttributeTypeAndValue<'a> {
    /// The attribute type.
    pub oid: OID<'a>,
    /// The attribute value.
    pub value: PrintableString<'a>,
}

/// `RelativeDistinguishedName ::= SET OF AttributeTypeAndValue`.
#[derive(Asn1, Debug, Clone)]
#[asn1(transparent)]
pub struct RelativeDistinguishedName<'a>(pub SetOf<'a, AttributeTypeAndValue<'a>>);

/// `Name ::= SEQUENCE OF RelativeDistinguishedName`.
#[derive(Asn1, Debug, Clone)]
#[asn1(transparent)]
pub struct Name<'a>(pub SequenceOf<'a, RelativeDistinguishedName<'a>>);

/// id-at-countryName.
pub const COUNTRY: OID<'static> = oid!("2.5.4.6");
/// id-at-organizationName.
pub const ORGANIZATION: OID<'static> = oid!("2.5.4.10");
/// id-at-commonName.
pub const COMMON_NAME: OID<'static> = oid!("2.5.4.3");

fn with_sample<R>(f: impl FnOnce(&Sample<'_>) -> Result<R, Error>) -> Result<R, Error> {
    let mut scratch = [0u8; 8];
    let sample = Sample {
        version: 2,
        serial: Some(Int::new(&[0x01, 0x00])?),
        numbers: SequenceOf::from_slice(&[1, 2]),
        set: SetOf::from_slice(&[3, 4]),
        // keyCertSign and cRLSign.
        usage: NamedBits::from_bits(1 << 5 | 1 << 6, &mut scratch),
    };
    f(&sample)
}

/// Encodes the [`Sample`] into `out` and returns the length written.
pub fn sample_to_slice(out: &mut [u8; BUFFER]) -> Result<usize, Error> {
    with_sample(|sample| encode_to_slice(sample, out).map(<[u8]>::len))
}

/// Encodes the [`Sample`] into a `heapless::Vec`.
pub fn sample_to_heapless() -> Result<heapless::Vec<u8, BUFFER>, Error> {
    with_sample(|sample| encode_to_heapless::<_, BUFFER>(sample))
}

/// Sorts the multi-valued RDN `{ O=Example Inc., CN=User 1 }` into DER order with
/// [`sort_der_set_of`], encodes it as a SET OF into `out`, and returns the length written.
pub fn sorted_rdn(out: &mut [u8; BUFFER]) -> Result<usize, Error> {
    let mut rdn = [
        AttributeTypeAndValue { oid: ORGANIZATION, value: PrintableString::new("Example Inc.")? },
        AttributeTypeAndValue { oid: COMMON_NAME, value: PrintableString::new("User 1")? },
    ];
    let mut scratch = [0u8; 64];
    sort_der_set_of(&mut rdn, &mut scratch)?;
    encode_to_slice(&SetOf::from_slice(&rdn), out).map(<[u8]>::len)
}

/// Builds `C=US, O=Example Inc., CN=User 1` from slices, encodes it into `out`, and returns
/// the length written.
pub fn built_name(out: &mut [u8; BUFFER]) -> Result<usize, Error> {
    let c = [AttributeTypeAndValue { oid: COUNTRY, value: PrintableString::new("US")? }];
    let o =
        [AttributeTypeAndValue { oid: ORGANIZATION, value: PrintableString::new("Example Inc.")? }];
    let cn = [AttributeTypeAndValue { oid: COMMON_NAME, value: PrintableString::new("User 1")? }];
    let rdns = [
        RelativeDistinguishedName(SetOf::from_slice(&c)),
        RelativeDistinguishedName(SetOf::from_slice(&o)),
        RelativeDistinguishedName(SetOf::from_slice(&cn)),
    ];
    encode_to_slice(&Name(SequenceOf::from_slice(&rdns)), out).map(<[u8]>::len)
}
