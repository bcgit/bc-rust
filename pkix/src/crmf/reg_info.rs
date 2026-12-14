//! The registration information of a request, RFC 4211 Sections 3 and 7.

use crate::asn1::{Asn1, Config, Decode, Encode, OID, SequenceOf, SequenceOfIter, UTF8String};
use crate::scratch::Scratch;

use crate::crmf::controls::AttributeValuesBuilder;
use crate::crmf::error::CRMFError;
use crate::crmf::messages::{AttributeTypeAndValue, CertRequest};
use crate::crmf::oid;

/// regInfo: `SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue` (RFC 4211 Section 3), the types
/// of Section 7.
///
/// Made with a [`RegInfoBuilder`]; a value is read with the method named for its type, or
/// [`get`](Self::get) for a type defined elsewhere.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct RegInfo<'a>(pub SequenceOf<'a, AttributeTypeAndValue<'a>>);

impl<'a> RegInfo<'a> {
    /// The values, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, AttributeTypeAndValue<'a>> {
        self.0.iter()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The value of type `id`, decoded as a `T`, if it is there.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] if an entry or the value does not decode, and
    /// [`CRMFError::RepeatedControl`] if `id` is there twice.
    pub fn get<T: Decode<'a>>(&self, id: &OID<'_>) -> Result<Option<T>, CRMFError> {
        let mut found = None;
        for entry in self.0.iter() {
            let entry = entry?;
            if entry.r#type != *id {
                continue;
            }
            if found.is_some() {
                return Err(CRMFError::RepeatedControl);
            }
            found = Some(entry.value.decode_as::<T>(&Config::DER)?);
        }
        Ok(found)
    }

    /// The name and value pairs (Section 7.1), `Name?Value%[Name?Value%]*`, as they were
    /// written: each of them, since "This control can appear multiple times in the regInfo
    /// structure".
    ///
    /// # Errors
    /// Each item is a [`CRMFError::ASN1`] for pairs whose value is not a `UTF8String`, after
    /// which the iterator goes on to the next entry, and for an entry that is not an
    /// `AttributeTypeAndValue`, which is the iterator's last item.
    pub fn utf8_pairs(&self) -> impl Iterator<Item = Result<UTF8String<'a>, CRMFError>> + use<'a> {
        self.0.iter().filter_map(|entry| match entry {
            Ok(entry) if entry.r#type == oid::ID_REG_INFO_UTF8_PAIRS => {
                Some(entry.value.decode_as::<UTF8String<'a>>(&Config::DER).map_err(Into::into))
            }
            Ok(_) => None,
            Err(e) => Some(Err(e.into())),
        })
    }

    /// The request an RA has put in place of the subject's (Section 7.2): "If this control
    /// exists in the regInfo structure, then the certificate template in the request is
    /// ignored."
    ///
    /// # Errors
    /// As [`get`](Self::get): "There can only be one instance of this attribute in the
    /// regInfo sequence."
    pub fn cert_req(&self) -> Result<Option<CertRequest<'a>>, CRMFError> {
        self.get(&oid::ID_REG_INFO_CERT_REQ)
    }
}

/// Builds a [`RegInfo`] into the caller's scratch space, one value at a time.
///
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after it
/// do nothing.
///
/// ```
/// use bouncycastle_pkix::crmf::RegInfoBuilder;
///
/// let mut scratch = [0u8; 64];
/// let reg_info = RegInfoBuilder::new(&mut scratch).with_utf8_pairs("version?1%").finish()?;
/// let pairs = reg_info.utf8_pairs().next().unwrap()?;
/// assert_eq!(pairs.as_str(), "version?1%");
/// # Ok::<(), bouncycastle_pkix::crmf::CRMFError>(())
/// ```
#[derive(Debug)]
pub struct RegInfoBuilder<'s>(AttributeValuesBuilder<'s>);

impl<'s> RegInfoBuilder<'s> {
    /// No values yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        RegInfoBuilder(AttributeValuesBuilder::new(Scratch::Fixed(scratch)))
    }

    /// No values yet, to be encoded into `scratch`, which is lengthened as needed.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        RegInfoBuilder(AttributeValuesBuilder::new(Scratch::Growing(scratch)))
    }

    /// Adds `value` under the type `id`.
    pub fn with_value<T: Encode>(mut self, id: OID<'_>, value: &T) -> Self {
        self.0.add(&id, value);
        self
    }

    /// Adds name and value pairs (Section 7.1), in Appendix A's form, which is the caller's
    /// to write. It may be added more than once.
    pub fn with_utf8_pairs(self, pairs: &str) -> Self {
        self.with_value(oid::ID_REG_INFO_UTF8_PAIRS, &UTF8String::new(pairs))
    }

    /// Adds the request an RA puts in place of the subject's (Section 7.2), once.
    pub fn with_cert_req(self, cert_req: &CertRequest<'_>) -> Self {
        self.with_value(oid::ID_REG_INFO_CERT_REQ, cert_req)
    }

    /// The values, borrowed from the scratch space.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`]: the first step's that failed, with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) for a slice
    /// that is too small, and
    /// [`ErrorKind::ConstraintViolated`](crate::asn1::ErrorKind::ConstraintViolated) if no
    /// value was added.
    pub fn finish(self) -> Result<RegInfo<'s>, CRMFError> {
        Ok(self.0.finish()?)
    }
}
