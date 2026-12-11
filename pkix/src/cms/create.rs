//! Creating a signed-data message, RFC 5652 Sections 5.1 to 5.5: [`SignedDataBuilder`] for
//! any number of signers, each a [`ContentSigner`], and [`sign_data_out`] for the one-signer
//! case.
//!
//! The lazy sets of the decoded types cannot be built from parts (see the `asn1` module's
//! `SequenceOf`), so the message is encoded here from small encode-only types over the
//! caller's values. Each signer's `SignerInfo` is encoded as it is added, into scratch the
//! caller owns, and the message is assembled around those encodings at the end.

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Encode, EncodeValue, Error, ErrorKind, Explicit, FixedTag, Implicit, OctetString, Oid,
    SequenceOf, SetOf, Tag, Writer, encode_to_slice, header_len, sort_der_set_of,
};
use crate::operator::ContentSigner;
use crate::operator::{sign_encoded, zeroized_on_error};
use crate::scratch::Scratch;
use crate::x509::{AlgorithmIdentifier, Certificate};
use bouncycastle_core::traits::{HashAlgParams, HashOneShot};

use crate::cms::error::CmsError;
use crate::cms::oid::{ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA};
use crate::cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};

/// Builds a signed-data message over `id-data` content with any number of signers, each a
/// [`ContentSigner`] (a key through [`KeySigner`](bouncycastle_pkix::operator::KeySigner), or the
/// caller's own over a key held elsewhere), and any certificates the recipient may need.
///
/// Each signer carries the two signed attributes Section 5.3 requires, content-type
/// `id-data` and the message digest of the content under the signer's digest, and its
/// signature is over their DER encoding under the `SET` tag (Section 5.4), the value in the
/// signer's form. The versions follow Sections 5.1 and 5.3: a signer named by subject key
/// identifier is version 3 and makes the message version 3, otherwise both are 1. The
/// `digestAlgorithms` set lists each distinct digest algorithm once.
///
/// `MAX_SIGNERS` bounds the signers; `scratch` holds every signer's `SignerInfo` encoding
/// plus, while a signer is added, the working space of its
/// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets.
pub struct SignedDataBuilder<'a, 'b, const MAX_SIGNERS: usize = 8> {
    content: &'a [u8],
    certificates: &'a [Certificate<'a>],
    scratch: Scratch<'b>,
    used: usize,
    signers: [(usize, usize); MAX_SIGNERS],
    versions: [u8; MAX_SIGNERS],
    count: usize,
    digest_algorithms: [Option<AlgorithmIdentifier<'static>>; MAX_SIGNERS],
}

impl<'a, 'b> SignedDataBuilder<'a, 'b> {
    /// A builder over `content` for up to 8 signers, with `scratch` for the signers'
    /// encodings.
    pub fn new(content: &'a [u8], scratch: &'b mut [u8]) -> Self {
        Self::new_bounded(content, scratch)
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the signers need: an
    /// empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(content: &'a [u8], scratch: &'b mut alloc::vec::Vec<u8>) -> Self {
        Self::over(content, Scratch::Growing(scratch))
    }
}

impl<'a, 'b, const MAX_SIGNERS: usize> SignedDataBuilder<'a, 'b, MAX_SIGNERS> {
    /// As [`new`](SignedDataBuilder::new), for up to `MAX_SIGNERS` signers:
    /// `SignedDataBuilder::<2>::new_bounded(content, scratch)`.
    pub fn new_bounded(content: &'a [u8], scratch: &'b mut [u8]) -> Self {
        Self::over(content, Scratch::Fixed(scratch))
    }

    fn over(content: &'a [u8], scratch: Scratch<'b>) -> Self {
        SignedDataBuilder {
            content,
            certificates: &[],
            scratch,
            used: 0,
            signers: [(0, 0); MAX_SIGNERS],
            versions: [1; MAX_SIGNERS],
            count: 0,
            digest_algorithms: [const { None }; MAX_SIGNERS],
        }
    }

    /// The certificates to carry in the `certificates` field (Section 5.1). They are
    /// written in the order given, not sorted: a chain stays a chain.
    pub fn with_certificates(mut self, certificates: &'a [Certificate<'a>]) -> Self {
        self.certificates = certificates;
        self
    }

    /// Adds a signer named by `sid`, signing with `signer`, whose digest is the content's
    /// ([`WithDigest`](bouncycastle_pkix::operator::WithDigest) chooses another).
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with
    /// [`ErrorKind::CapacityExceeded`](bouncycastle_pkix::asn1::ErrorKind::CapacityExceeded) past
    /// `MAX_SIGNERS` signers or
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) when
    /// the scratch is full, and the signer's own.
    pub fn add_signer<S: ContentSigner>(
        &mut self,
        sid: &SignerIdentifier<'_>,
        signer: S,
    ) -> Result<(), CmsError> {
        if self.count == MAX_SIGNERS {
            return Err(Error::new(ErrorKind::CapacityExceeded, 0).into());
        }
        // The `SignerInfo` twice over and the signature value's working space, with 256 for
        // each copy of the attributes, the algorithm identifiers and the headers.
        let room = 2 * sid.encoded_len()? + 3 * signer.max_signature_value_len() + 512;
        self.scratch.reserve(self.used, room);
        let free = self.scratch.get_mut(self.used..).unwrap_or_default();
        let (len, version, digest_algorithm) =
            encode_signer_info(&ID_DATA, self.content, None, sid, signer, free)?;
        if let Some(slot) = self.signers.get_mut(self.count) {
            *slot = (self.used, len);
        }
        if let Some(slot) = self.versions.get_mut(self.count) {
            *slot = version;
        }
        self.used += len;
        self.count += 1;
        // Each distinct digest algorithm once (Section 5.1).
        let known = self.digest_algorithms.iter().flatten().any(|a| *a == digest_algorithm);
        if !known && let Some(slot) = self.digest_algorithms.iter_mut().find(|s| s.is_none()) {
            *slot = Some(digest_algorithm);
        }
        Ok(())
    }

    /// Writes the DER `ContentInfo` into the front of `out`, zeroized first and left so on
    /// every error, and returns its length.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] if `out` is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)), the
    /// certificates are out of order, or a value cannot be encoded.
    pub fn finish_out(self, out: &mut [u8]) -> Result<usize, CmsError> {
        zeroized_on_error(out, |out| self.finish_into(out))
    }

    /// Returns the DER `ContentInfo`: [`finish_out`](Self::finish_out) into a buffer sized
    /// here.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn finish(self) -> Result<alloc::vec::Vec<u8>, CmsError> {
        // The content, the certificates and the signers as they are, a digest algorithm a
        // signer, and the headers of the six structures around them.
        let mut capacity = self.content.len() + self.used + 32 * self.count + 96;
        for certificate in self.certificates {
            capacity += certificate.encoded_len()?;
        }
        crate::operator::written(capacity, |out| self.finish_out(out))
    }

    fn finish_into(self, out: &mut [u8]) -> Result<usize, CmsError> {
        // Section 5.1: SignerInfos is a SET OF, so under DER the encodings are in ascending
        // order; an insertion sort of the indices, compared on the bytes.
        let signer = |i: usize| -> &[u8] {
            let (start, len) = self.signers.get(i).copied().unwrap_or((0, 0));
            self.scratch.get(start..start + len).unwrap_or(&[])
        };
        let mut order: [usize; MAX_SIGNERS] = core::array::from_fn(|i| i);
        for i in 1..self.count {
            let mut j = i;
            while j > 0 {
                let before = order.get(j - 1).copied().unwrap_or(0);
                let here = order.get(j).copied().unwrap_or(0);
                if signer(before) <= signer(here) {
                    break;
                }
                order.swap(j - 1, j);
                j -= 1;
            }
        }
        let items: [&[u8]; MAX_SIGNERS] = core::array::from_fn(|i| {
            if i < self.count { signer(order.get(i).copied().unwrap_or(0)) } else { &[] }
        });
        let signers = RawSet { items: items.get(..self.count).unwrap_or(&[]) };

        // The digest algorithms, a SET OF in DER order too.
        let mut digest_algorithms: [AlgorithmIdentifier<'static>; MAX_SIGNERS] =
            core::array::from_fn(|i| {
                self.digest_algorithms
                    .get(i)
                    .and_then(Clone::clone)
                    .unwrap_or(AlgorithmIdentifier::new(ID_DATA))
            });
        let digest_count = self.digest_algorithms.iter().flatten().count();
        let mut sort_scratch = [0u8; 64];
        sort_der_set_of(
            digest_algorithms.get_mut(..digest_count).unwrap_or_default(),
            &mut sort_scratch,
        )?;

        let versions = self.versions.get(..self.count).unwrap_or(&[]);
        let signed_data = SignedData {
            version: if versions.contains(&3) { 3 } else { 1 },
            digest_algorithms: digest_algorithms.get(..digest_count).unwrap_or(&[]),
            encap_content_info: EncapsulatedContentInfo {
                e_content_type: ID_DATA,
                e_content: Some(OctetString::new(self.content)),
            },
            certificates: self.certificates,
            signers,
        };
        let info = ContentInfo { signed_data: &signed_data };
        Ok(encode_to_slice(&info, out)?.len())
    }
}

/// Signs `content` as `id-data` with one signer and writes the DER `ContentInfo` into the
/// front of `out`, zeroized first and left so on every error, returning its length: what a
/// [`SignedDataBuilder`] with one signer gives, `certificate` carried when given, in one
/// buffer.
///
/// `out` must hold the message plus the signer's `SignerInfo` encoding (which the message
/// also contains, so roughly the message plus a signature) plus the signer's
/// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets.
///
/// # Errors
/// Those of [`SignedDataBuilder::add_signer`] and [`SignedDataBuilder::finish_out`].
pub fn sign_data_out<S: ContentSigner>(
    content: &[u8],
    sid: &SignerIdentifier<'_>,
    certificate: Option<&Certificate<'_>>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, CmsError> {
    zeroized_on_error(out, |out| sign_into(&ID_DATA, content, None, sid, certificate, signer, out))
}

/// [`sign_data_out`] into a buffer sized here, returning the DER `ContentInfo`.
///
/// # Errors
/// As [`sign_data_out`], less the buffer's.
#[cfg(feature = "alloc")]
pub fn sign_data<S: ContentSigner>(
    content: &[u8],
    sid: &SignerIdentifier<'_>,
    certificate: Option<&Certificate<'_>>,
    signer: S,
) -> Result<alloc::vec::Vec<u8>, CmsError> {
    use crate::asn1::Encode;
    let certificate_len = match certificate {
        Some(certificate) => certificate.encoded_len()?,
        None => 0,
    };
    // The message, the `SignerInfo` a second time and the signature value's working
    // space: the content and the certificate once, the signer's identifier twice, the
    // signature three times, and 256 for each copy of the signed attributes, the algorithm
    // identifiers and the headers.
    let capacity = content.len()
        + certificate_len
        + 2 * sid.encoded_len()?
        + 3 * signer.max_signature_value_len()
        + 512;
    crate::operator::written(capacity, |out| sign_data_out(content, sid, certificate, signer, out))
}

/// [`sign_data_out`] without the zeroizing, over content of type `e_content_type` and with
/// `extra` as a third signed attribute.
pub(crate) fn sign_into<S: ContentSigner>(
    e_content_type: &Oid<'_>,
    content: &[u8],
    extra: Option<EncodedAttribute<'_>>,
    sid: &SignerIdentifier<'_>,
    certificate: Option<&Certificate<'_>>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, CmsError> {
    // The signer is encoded at the front of `out`, the message after it, and the message is
    // then moved to the front: one buffer, with the signer's encoding as the scratch.
    let (signer_len, version, digest_algorithm) =
        encode_signer_info(e_content_type, content, extra, sid, signer, out)?;
    let (signer, rest) = out.split_at_mut(signer_len);
    let certificates = certificate.map(core::slice::from_ref).unwrap_or(&[]);
    let signed_data = SignedData {
        // Section 5.1: the version is 3 when the content type is other than id-data.
        version: if *e_content_type == ID_DATA { version } else { 3 },
        digest_algorithms: core::slice::from_ref(&digest_algorithm),
        encap_content_info: EncapsulatedContentInfo {
            e_content_type: e_content_type.clone(),
            e_content: Some(OctetString::new(content)),
        },
        certificates,
        signers: RawSet { items: &[signer] },
    };
    let info = ContentInfo { signed_data: &signed_data };
    let len = encode_to_slice(&info, rest)?.len();
    out.copy_within(signer_len..signer_len + len, 0);
    out.get_mut(len..).unwrap_or_default().fill(0);
    Ok(len)
}

/// Signs `content`, of type `e_content_type`, for one signer and encodes its `SignerInfo`
/// into the front of `scratch`, using the end of `scratch` as working space; returns the
/// encoding's length, the signer's version and its digest algorithm.
fn encode_signer_info<S: ContentSigner>(
    e_content_type: &Oid<'_>,
    content: &[u8],
    extra: Option<EncodedAttribute<'_>>,
    sid: &SignerIdentifier<'_>,
    signer: S,
    scratch: &mut [u8],
) -> Result<(usize, u8, AlgorithmIdentifier<'static>), CmsError> {
    const { assert!(S::Digest::OUTPUT_LEN <= 64, "a digest longer than 64 bytes") };
    let mut digest = [0u8; 64];
    let digest_len = S::Digest::hash_out(content, &mut digest);
    let digest = digest.get(..digest_len).unwrap_or(&[]);
    encode_signer_info_over(e_content_type, digest, extra, sid, signer, scratch)
}

/// As [`encode_signer_info`], over the content's digest under the signer's digest
/// algorithm.
pub(in crate::cms) fn encode_signer_info_over<S: ContentSigner>(
    e_content_type: &Oid<'_>,
    digest: &[u8],
    extra: Option<EncodedAttribute<'_>>,
    sid: &SignerIdentifier<'_>,
    signer: S,
    scratch: &mut [u8],
) -> Result<(usize, u8, AlgorithmIdentifier<'static>), CmsError> {
    let digest_algorithm = signer.digest_algorithm_identifier()?;
    let signature_algorithm = signer.algorithm_identifier();

    // The signed attributes, in DER order (Section 5.3: "SignedAttributes MUST be DER
    // encoded"); the sort compares encodings, which a 256-byte scratch holds twice over.
    let (mut two, mut three);
    let content_type = Attribute::ContentType(e_content_type.clone());
    let message_digest = Attribute::MessageDigest(OctetString::new(digest));
    let attributes: &mut [Attribute<'_>] = match extra {
        None => {
            two = [content_type, message_digest];
            &mut two
        }
        Some(extra) => {
            three = [content_type, message_digest, Attribute::Encoded(extra)];
            &mut three
        }
    };
    let mut sort_scratch = [0u8; 256];
    sort_der_set_of(attributes, &mut sort_scratch)?;
    let signed_attributes = AttributeSet(attributes);

    // The attributes are signed under their SET tag (Section 5.4); the SignerInfo then
    // overwrites their encoding at the front of the scratch.
    let (front, value) = sign_encoded(&signed_attributes, signer, scratch)?;

    let version = match sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => 1,
        SignerIdentifier::SubjectKeyIdentifier(_) => 3,
    };
    let signer = SignerInfo {
        version,
        sid,
        digest_algorithm: &digest_algorithm,
        signed_attributes,
        signature_algorithm,
        signature: OctetString::new(value),
    };
    let len = encode_to_slice(&signer, front)?.len();
    Ok((len, version, digest_algorithm))
}

/// One signed attribute, encode-only (Section 5.3's `Attribute` with a single value).
pub(in crate::cms) enum Attribute<'a> {
    ContentType(Oid<'a>),
    MessageDigest(OctetString<'a>),
    Encoded(EncodedAttribute<'a>),
}

/// A signed attribute of type `attr_type` whose one value is the DER encoding `value`.
pub(crate) struct EncodedAttribute<'a> {
    pub(crate) attr_type: Oid<'a>,
    pub(crate) value: &'a [u8],
}

impl FixedTag for Attribute<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for Attribute<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let (ty, value) = match self {
            Attribute::ContentType(oid) => (&ID_CONTENT_TYPE, oid.encoded_len()?),
            Attribute::MessageDigest(digest) => (&ID_MESSAGE_DIGEST, digest.encoded_len()?),
            Attribute::Encoded(attribute) => (&attribute.attr_type, attribute.value.len()),
        };
        // The one-element SET around the value.
        let set = header_len(Tag::SET, true, value).saturating_add(value);
        Ok(ty.encoded_len()?.saturating_add(set))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        match self {
            Attribute::ContentType(oid) => {
                w.write(&ID_CONTENT_TYPE)?;
                w.write(&SetOf::from_slice(core::slice::from_ref(oid)))
            }
            Attribute::MessageDigest(digest) => {
                w.write(&ID_MESSAGE_DIGEST)?;
                w.write(&SetOf::from_slice(core::slice::from_ref(digest)))
            }
            Attribute::Encoded(attribute) => {
                w.write(&attribute.attr_type)?;
                let len = u64::try_from(attribute.value.len()).unwrap_or(u64::MAX);
                w.write_header(Identifier { tag: Tag::SET, constructed: true }, len)?;
                w.write_bytes(attribute.value)
            }
        }
    }
}

/// The signed attributes as a `SET OF`, encode-only, over attributes already in DER order.
/// (`SetOf` encodes only elements that also decode, which [`Attribute`] does not.)
pub(in crate::cms) struct AttributeSet<'a>(pub(in crate::cms) &'a [Attribute<'a>]);

impl FixedTag for AttributeSet<'_> {
    const TAG: Tag = Tag::SET;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for AttributeSet<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        self.0.iter().try_fold(0usize, |sum, a| Ok(sum.saturating_add(a.encoded_len()?)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.0.iter().try_for_each(|a| w.write(a))
    }
}

/// `SignerInfo` for one signer with signed attributes, encode-only.
struct SignerInfo<'a> {
    version: u8,
    sid: &'a SignerIdentifier<'a>,
    digest_algorithm: &'a AlgorithmIdentifier<'a>,
    signed_attributes: AttributeSet<'a>,
    signature_algorithm: AlgorithmIdentifier<'static>,
    signature: OctetString<'a>,
}

impl FixedTag for SignerInfo<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for SignerInfo<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let parts = [
            self.version.encoded_len()?,
            self.sid.encoded_len()?,
            self.digest_algorithm.encoded_len()?,
            Implicit::<0, _>::encoded_len_of(&self.signed_attributes)?,
            self.signature_algorithm.encoded_len()?,
            self.signature.encoded_len()?,
        ];
        Ok(parts.iter().fold(0usize, |sum, len| sum.saturating_add(*len)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&self.version)?;
        w.write(self.sid)?;
        w.write(self.digest_algorithm)?;
        Implicit::<0, _>::encode_of(&self.signed_attributes, w)?;
        w.write(&self.signature_algorithm)?;
        w.write(&self.signature)
    }
}

/// A `SET OF` of already-encoded elements, given in DER order.
struct RawSet<'a> {
    items: &'a [&'a [u8]],
}

impl FixedTag for RawSet<'_> {
    const TAG: Tag = Tag::SET;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for RawSet<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        Ok(self.items.iter().fold(0usize, |sum, item| sum.saturating_add(item.len())))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.items.iter().try_for_each(|item| w.write_bytes(item))
    }
}

/// `SignedData` with encapsulated content, encode-only.
struct SignedData<'a> {
    version: u8,
    digest_algorithms: &'a [AlgorithmIdentifier<'a>],
    encap_content_info: EncapsulatedContentInfo<'a>,
    certificates: &'a [Certificate<'a>],
    signers: RawSet<'a>,
}

impl FixedTag for SignedData<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for SignedData<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let certificates = if self.certificates.is_empty() {
            0
        } else {
            Implicit::<0, _>::encoded_len_of(&SequenceOf::from_slice(self.certificates))?
        };
        let parts = [
            self.version.encoded_len()?,
            SetOf::from_slice(self.digest_algorithms).encoded_len()?,
            self.encap_content_info.encoded_len()?,
            certificates,
            self.signers.encoded_len()?,
        ];
        Ok(parts.iter().fold(0usize, |sum, len| sum.saturating_add(*len)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&self.version)?;
        w.write(&SetOf::from_slice(self.digest_algorithms))?;
        w.write(&self.encap_content_info)?;
        if !self.certificates.is_empty() {
            Implicit::<0, _>::encode_of(&SequenceOf::from_slice(self.certificates), w)?;
        }
        w.write(&self.signers)
    }
}

/// `ContentInfo` around a `SignedData`, encode-only.
struct ContentInfo<'a> {
    signed_data: &'a SignedData<'a>,
}

impl FixedTag for ContentInfo<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for ContentInfo<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let content = Explicit::<0, _>::encoded_len_of(self.signed_data)?;
        Ok(ID_SIGNED_DATA.encoded_len()?.saturating_add(content))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&ID_SIGNED_DATA)?;
        Explicit::<0, _>::encode_of(self.signed_data, w)
    }
}
