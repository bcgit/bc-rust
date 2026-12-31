//! A `no_std` ASN.1 BER and DER library that needs no allocator and can decode input of any
//! size in constant memory, for uses such as X.509 and CMS, including streaming verification
//! of large CRLs and signed firmware on embedded devices.
//!
//! # Overview
//!
//! - **Configuration**: [`Config`] and [`Rules`] choose BER or DER and set decoding limits;
//!   every failure is an [`Error`].
//! - **Typed decoding** ([`decode_from_slice`], [`SliceReader`], [`Decode`]): zero-copy
//!   decoding of a complete buffer into Rust types, written by hand or with `#[derive(Asn1)]`.
//! - **Encoding** ([`encode_to_slice`], [`Writer`], [`Encode`]): DER encoding into a
//!   caller-provided buffer.
//! - **Primitives** ([`Int`], [`OID`], [`BitString`], …): one type per universal type.
//! - **Streaming** ([`stream`]): decoding and encoding in constant memory. A
//!   [`Tokenizer`](stream::Tokenizer) turns input supplied in chunks into header, content and
//!   end events; [`Tokenizer::validating`](stream::Tokenizer::validating) adds content
//!   validation and string reassembly; [`StreamEncoder`](stream::StreamEncoder) writes values
//!   piece by piece.
//! - **Low-level codecs** ([`codec`]): identifier, length and header octets and base-128
//!   numbers.
//!
//! # Usage Examples
//!
//! ```
//! use bouncycastle_pkix::asn1::{Config, SliceReader, OID, Null};
//!
//! // AlgorithmIdentifier { sha256WithRSAEncryption, NULL }
//! let der = [
//!     0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
//! ];
//! let mut reader = SliceReader::new(&der, &Config::DER);
//! let (oid, _params) = reader.read_sequence(|seq| {
//!     let oid: OID = seq.read()?;
//!     let params: Null = seq.read()?;
//!     Ok((oid, params))
//! })?;
//! reader.finish()?;
//! assert_eq!(oid.to_string(), "1.2.840.113549.1.1.11");
//! # Ok::<(), bouncycastle_pkix::asn1::Error>(())
//! ```
//!
//! The same with the derive, which the default `derive` feature provides:
//!
//! ```
//! use bouncycastle_pkix::asn1::{Any, Asn1, Config, OID, decode_from_slice, encode_to_slice, oid};
//!
//! #[derive(Asn1)]
//! struct AlgorithmIdentifier<'a> {
//!     algorithm: OID<'a>,
//!     parameters: Option<Any<'a>>,
//! }
//!
//! let der = [
//!     0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
//! ];
//! let id: AlgorithmIdentifier = decode_from_slice(&der, &Config::DER)?;
//! assert_eq!(id.algorithm, oid!("1.2.840.113549.1.1.11"));
//! assert_eq!(encode_to_slice(&id, &mut [0u8; 15])?, der);
//! # Ok::<(), bouncycastle_pkix::asn1::Error>(())
//! ```
//!
//! # Security Considerations
//!
//! Strict DER is the default. Every limit ([`Config::with_max_value_len`],
//! [`Config::with_max_tag_number`], the tokenizer's `DEPTH`) bounds what hostile input can
//! make the parser do; raise them only for a known schema. Nothing panics, nothing allocates
//! unless you decode into a `Vec` with the `alloc` feature, and decoding never sorts or
//! re-encodes, so what was read is exactly the input.
//!
//! Two things do re-encode, each under a name that says so. [`definite_out`] writes BER
//! with strings in segments again for the types that borrow their strings. And a signature
//! that is "computed upon the ASN.1 DER encoded" value is verified over
//! [`write_der_form`] of a value that was read in another encoding, with the members of
//! its SETs put in order; the work that takes is bounded by a multiple of the value's
//! length, past which the value is refused.
//!
//! # Memory Usage
//!
//! Everything lives on the stack; nothing allocates. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `Tokenizer<8>` / `Tokenizer<32>` / `Tokenizer<64>` | 432 / 1 392 / 2 672 |
//! | `ContentValidator<Tokenizer<32>>` | 1 568 |
//! | `StringReassembler<ContentValidator<Tokenizer<32>>>` | 1 624 |
//! | `StreamEncoder<32>` | 784 |
//! | `SliceReader` | 72 |
//! | `SequenceOf` / `SetOf` (either form) | 80 |
//! | `Any` | 72 |
//! | `Header` | 56 |
//! | `Config` | 16 |
//! | `Error` | 24 |
//!
//! Reading an indefinite-length value, a constructed time or, under DER, a [`WithRaw`] with a
//! `SliceReader` briefly uses one `Tokenizer<32>` on the stack. A `const` constraint is an
//! [`IntervalSet`] of 1 040 bytes in the binary's read-only data, not on the stack.
//!
//! # Features
//!
//! `derive` (default) re-exports the `#[derive(Asn1)]` and `oid!` macros. `alloc` adds
//! `Vec`-backed conveniences and `heapless` adds bounded collections and `encode_to_heapless`;
//! encoding needs neither.

#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod collections;
mod config;
mod constraint;
mod definite;
mod der_form;
mod error;
mod filters;
mod header;
mod identifier;
mod length;
mod primitives;
mod reader;
mod stream_encoder;
mod tokenizer;
mod traits;
mod types;
mod util;
mod writer;

pub mod codec;

pub mod stream {
    //! Constant-memory decoding and encoding of input of any size.
    //!
    //! Filters wrap any [`EventSource`] and implement it themselves, so they stack. Put
    //! [`ContentValidator`] closest to the tokenizer and [`StringReassembler`] outside it:
    //! `StringReassembler::new(ContentValidator::new(Tokenizer::<32>::new(config)))`, which is
    //! what [`Tokenizer::validating`] builds.

    pub use crate::asn1::filters::{ContentValidator, StringReassembler, ValidatingTokenizer};
    pub use crate::asn1::stream_encoder::StreamEncoder;
    pub use crate::asn1::tokenizer::{Event, EventSource, Step, StepKind, Tokenizer};
}

pub use collections::{SequenceOf, SequenceOfIter, SetOf, SetOfIter, sort_der_set_of};
pub use config::{Config, Deviations, Rules, Tolerance, Tolerances, ValueCount};
pub use constraint::{
    AlphabetConstrainable, IntervalSet, MAX_INTERVALS, RangeConstrainable, SizeConstrainable,
    check_alphabet, check_range, check_size,
};
pub use definite::{
    ImplicitStrings, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ, ValuesAsRead, definite_len,
    definite_out, has_constructed_strings,
};
#[cfg(feature = "pbe")]
pub(crate) use definite::{reencode, wrap_out};
#[cfg(feature = "digest")]
pub(crate) use der_form::write_der_form_within;
pub(crate) use der_form::{
    ImplicitSets, NO_IMPLICIT_SETS, Work as DerFormWork, der_form_len_within, is_der_form_of_set,
    is_der_form_with, write_der_form_of_set, write_der_form_with,
};
pub use der_form::{is_der_form, write_der_form};
pub use error::{Error, ErrorKind, ValueError};
pub use identifier::{Class, Tag};
pub use primitives::{
    Arcs, BMPString, BitString, ContentCodec, Enumerated, GeneralizedTime, IA5String, Int,
    NamedBits, Null, NumericString, OID, OctetString, PrintableString, RelativeOID, TeletexString,
    UTCTime, UTF8String, UniversalString, VisibleString, days_in_month,
};
pub use reader::{SliceReader, decode_from_slice};
pub use traits::{Decode, DecodeValue, Encode, EncodeValue, FixedTag, MatchTag, header_len};
pub use types::{
    Any, Containing, DefinedBySet, Explicit, ExplicitTagged, Implicit, ImplicitTagged, SetOrder,
    StaticTags, TagList, Unknown, UnknownIter, WithRaw,
};
#[cfg(feature = "alloc")]
pub use writer::encode_to_vec;
pub use writer::{Writer, encode_to_slice};

#[cfg(feature = "heapless")]
pub use writer::encode_to_heapless;

pub use bouncycastle_pkix_derive::{Asn1, oid};
