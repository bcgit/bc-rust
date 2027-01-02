//! [`AttributesBuilder`], the attributes of a certification request.

use crate::PKIXError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Config, Encode, Error, ErrorKind, OID, SetOf, SliceReader, Tag, Writer, header_len,
};
use crate::pkcs::ID_EXTENSION_REQUEST;
use crate::scratch::Scratch;
use crate::x509::{Attribute, Extensions};

const SEQUENCE: Identifier = Identifier { tag: Tag::SEQUENCE, constructed: true };
const SET: Identifier = Identifier { tag: Tag::SET, constructed: true };

/// Builds the attributes of a [`CertificationRequest`](crate::pkcs::CertificationRequest) into the
/// caller's scratch space, one at a time and in any order: [`finish`](Self::finish) gives them in
/// that of DER, no two of one type, for
/// [`with_attributes`](crate::pkcs::CertificationRequestBuilder::with_attributes).
///
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after it
/// do nothing.
///
/// ```
/// use bouncycastle_pkix::asn1::{UTF8String, oid};
/// use bouncycastle_pkix::pkcs::AttributesBuilder;
/// use bouncycastle_pkix::x509::{ExtensionsBuilder, KeyUsage};
///
/// let mut extensions = [0u8; 64];
/// let extensions = ExtensionsBuilder::new(&mut extensions)
///     .with_key_usage(true, KeyUsage::digitalSignature)
///     .finish()?;
/// // pkcs-9-at-challengePassword (RFC 2985 Section 5.4.1).
/// let challenge_password = oid!("1.2.840.113549.1.9.7");
/// let mut scratch = [0u8; 128];
/// let attributes = AttributesBuilder::new(&mut scratch)
///     .with_extension_request(&extensions)
///     .with_value(challenge_password, &UTF8String::new("one-time secret"))
///     .finish()?;
/// assert_eq!(attributes.len(), 2);
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
#[derive(Debug)]
pub struct AttributesBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the attributes from its start, in order.
    len: usize,
    error: Option<PKIXError>,
}

impl<'s> AttributesBuilder<'s> {
    /// No attributes yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        AttributesBuilder { scratch: Scratch::Fixed(scratch), len: 0, error: None }
    }

    /// No attributes yet, to be encoded into `scratch`, which is lengthened as needed.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        AttributesBuilder { scratch: Scratch::Growing(scratch), len: 0, error: None }
    }

    /// Adds the `extensionRequest` attribute (RFC 2985 Section 5.4.2) for `extensions`.
    pub fn with_extension_request(self, extensions: &Extensions<'_>) -> Self {
        self.with_value(ID_EXTENSION_REQUEST, extensions)
    }

    /// Adds the attribute `id` with the one value `value`.
    pub fn with_value<T: Encode>(mut self, id: OID<'_>, value: &T) -> Self {
        if self.error.is_none() {
            self.error = self.add(&id, value).err();
        }
        self
    }

    /// The attributes, borrowed from the scratch space.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`]: the first step's that failed, with [`ErrorKind::InsufficientSize`] for
    /// a slice that is too small; and [`PKIXError::InvalidForCreation`] for a second attribute of
    /// one type.
    pub fn finish(self) -> Result<SetOf<'s, Attribute<'s>>, PKIXError> {
        let AttributesBuilder { mut scratch, len, error } = self;
        if let Some(error) = error {
            return Err(error);
        }
        // The attributes were written from the start: move them up to make room for the header.
        let header = header_len(Tag::SET, true, len);
        scratch.reserve(len, header);
        let scratch = scratch.into_slice();
        let total = header.saturating_add(len);
        if total > scratch.len() {
            return Err(insufficient(total).into());
        }
        scratch.copy_within(..len, header);
        Writer::new(&mut *scratch).write_header(SET, u64::try_from(len).unwrap_or(u64::MAX))?;
        let encoded: &'s [u8] = &*scratch;
        let mut reader = SliceReader::new(encoded.get(..total).unwrap_or(&[]), &Config::DER);
        let attributes = reader.read()?;
        reader.finish()?;
        Ok(attributes)
    }

    fn add(&mut self, id: &OID<'_>, value: &dyn Encode) -> Result<(), PKIXError> {
        let value_len = value.encoded_len()?;
        let set_len = header_len(Tag::SET, true, value_len).saturating_add(value_len);
        let content_len = id.encoded_len()?.saturating_add(set_len);
        let written = header_len(Tag::SEQUENCE, true, content_len).saturating_add(content_len);
        self.scratch.reserve(self.len, written);
        let (added, free) = self
            .scratch
            .split_at_mut_checked(self.len)
            .filter(|(_, free)| free.len() >= written)
            .ok_or_else(|| insufficient(self.len.saturating_add(written)))?;
        let mut writer = Writer::new(&mut *free);
        writer.write_header(SEQUENCE, u64::try_from(content_len).unwrap_or(u64::MAX))?;
        id.encode(&mut writer)?;
        writer.write_header(SET, u64::try_from(value_len).unwrap_or(u64::MAX))?;
        value.encode(&mut writer)?;
        // X.690 Section 11.6: "The encodings of the component values of a set-of value shall appear
        // in ascending order". It goes in front of the first that comes after it.
        let new = free.get(..written).unwrap_or_default();
        let mut place = 0;
        let mut reader = SliceReader::new(added, &Config::BER);
        while !reader.is_empty() {
            let attribute = reader.read::<Any<'_>>()?;
            if SliceReader::new(attribute.contents(), &Config::BER).read::<OID<'_>>()? == *id {
                return Err(PKIXError::InvalidForCreation("a request has one attribute of a type"));
            }
            if attribute.raw() <= new {
                place += attribute.raw().len();
            }
        }
        self.len += written;
        if let Some(moved) = self.scratch.get_mut(place..self.len) {
            moved.rotate_right(written);
        }
        Ok(())
    }
}

fn insufficient(required: usize) -> Error {
    Error::new(ErrorKind::InsufficientSize { required }, 0)
}
