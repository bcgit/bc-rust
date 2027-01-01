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
    Any, Encode, EncodeValue, Error, ErrorKind, Explicit, FixedTag, Implicit, Int, OID,
    OctetString, SequenceOf, SetOf, Tag, Writer, encode_to_slice, header_len, sort_der_set_of,
};
use crate::operator::ContentSigner;
use crate::operator::oid::ID_SHA1;
use crate::operator::{MAX_DIGEST_LEN, digest_written, sign_encoded, zeroized_on_error};
use crate::scratch::Scratch;
use crate::tsp::oid::{ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V2};
use crate::tsp::{ESSCertID, ESSCertIDv2, IssuerSerial, SigningCertificate, SigningCertificateV2};
use crate::x509::{
    AlgorithmIdentifier, Certificate, CertificateList, GeneralName, GeneralNames, Name, Time,
};

use crate::cms::error::CMSError;
use crate::cms::oid::{
    ID_AA_CMS_ALGORITHM_PROTECTION, ID_CONTENT_TYPE, ID_COUNTERSIGNATURE, ID_DATA,
    ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};
use crate::cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};

/// Builds a signed-data message over content, `id-data` unless another type is given,
/// with any number of signers, each a
/// [`ContentSigner`] (a key through [`KeySigner`](bouncycastle_pkix::operator::KeySigner), or the
/// caller's own over a key held elsewhere), and any certificates the recipient may need.
///
/// Each signer carries the two signed attributes Section 5.3 requires, the content's type
/// and the message digest of the content under the signer's digest, beside what
/// [`SignerAttributes`] describes, and its signature is over their DER encoding under the
/// `SET` tag (Section 5.4), the value in the signer's form. The versions follow Sections
/// 5.1 and 5.3: a signer named by subject key identifier is version 3 and makes the
/// message version 3, as does content that is not `id-data`; otherwise both are 1. The
/// `digestAlgorithms` set lists each distinct digest algorithm once.
///
/// `MAX_SIGNERS` bounds the signers; `scratch` holds every signer's `SignerInfo` encoding
/// plus, while a signer is added, the working space of its
/// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets, and no less
/// than twice its longest attribute or, for
/// [`with_signing_certificate`](SignerAttributes::with_signing_certificate), the
/// certificate.
pub struct SignedDataBuilder<'a, 'b, const MAX_SIGNERS: usize = 8> {
    content: &'a [u8],
    certificates: &'a [Certificate<'a>],
    crls: &'a [CertificateList<'a>],
    detached: bool,
    content_type: OID<'a>,
    /// The type the first signer signed, once there is a signer.
    signed_content_type: Option<OID<'a>>,
    /// A later signer signed another type than the first.
    mixed_content_types: bool,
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

impl<'a> SignedDataBuilder<'a, 'static, 0> {
    /// A message of `certificates`, in the order given, with no content and no signer, and room
    /// for none: the "degenerate case" of RFC 5652 Section 5.2, a PKCS #7 certificate file or a
    /// Simple PKI Response of CMC. Nothing in it is authenticated.
    /// [`with_crls`](Self::with_crls) adds CRLs.
    ///
    /// ```
    /// # #[cfg(feature = "alloc")] {
    /// use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder};
    /// # let certificates = [];
    /// let message = SignedDataBuilder::new_certificates_only(&certificates).finish()?;
    ///
    /// let mut scratch = Vec::new();
    /// let data = ContentInfo::from_ber_vec_backed(&message, &mut scratch)?.signed_data()?;
    /// assert_eq!(data.certificates().count(), certificates.len());
    /// # }
    /// # Ok::<(), bouncycastle_pkix::cms::CMSError>(())
    /// ```
    pub fn new_certificates_only(certificates: &'a [Certificate<'a>]) -> Self {
        Self::over(&[], Scratch::Fixed(&mut [])).detached().with_certificates(certificates)
    }
}

impl<'a, 'b, const MAX_SIGNERS: usize> SignedDataBuilder<'a, 'b, MAX_SIGNERS> {
    /// As [`new`](SignedDataBuilder::new), for up to `MAX_SIGNERS` signers:
    /// `SignedDataBuilder::<2>::new_bounded(content, scratch)`.
    pub fn new_bounded(content: &'a [u8], scratch: &'b mut [u8]) -> Self {
        Self::over(content, Scratch::Fixed(scratch))
    }

    pub(crate) fn over(content: &'a [u8], scratch: Scratch<'b>) -> Self {
        SignedDataBuilder {
            content,
            certificates: &[],
            crls: &[],
            detached: false,
            content_type: ID_DATA,
            signed_content_type: None,
            mixed_content_types: false,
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

    /// The CRLs to carry in the `crls` field (Section 5.1), written in the order given, not
    /// sorted. They leave the version as it is: only a revocation format other than a CRL,
    /// which is not offered, changes it.
    pub fn with_crls(mut self, crls: &'a [CertificateList<'a>]) -> Self {
        self.crls = crls;
        self
    }

    /// The content's type, `eContentType`, in place of `id-data`: the content is then the
    /// octets of that type's value, and each signer's content-type attribute names it
    /// (RFC 5652 Section 11.1). Any type but `id-data` makes the message version 3
    /// (Section 5.1). Call it before the signers are added: a signer signs the type the
    /// message has when it is added, and a message that ends with a type other than the
    /// one every signer signed is refused by [`finish_out`](Self::finish_out) as
    /// `ConstraintViolated`.
    pub fn with_content_type(mut self, content_type: OID<'a>) -> Self {
        self.content_type = content_type;
        self
    }

    /// Leaves the content out of the message: an external signature (RFC 5652 Section
    /// 5.2), whose signers sign the content as they would were it there. A reader is given
    /// the content beside the message
    /// ([`verify_signer_detached`](crate::cms::SignedData::verify_signer_detached)).
    pub fn detached(mut self) -> Self {
        self.detached = true;
        self
    }

    /// Adds a signer named by `sid`, signing with `signer`, whose digest is the content's
    /// ([`WithDigest`](bouncycastle_pkix::operator::WithDigest) chooses another).
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with
    /// [`ErrorKind::CapacityExceeded`](bouncycastle_pkix::asn1::ErrorKind::CapacityExceeded) past
    /// `MAX_SIGNERS` signers or
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) when
    /// the scratch is full, and the signer's own.
    pub fn add_signer<S: ContentSigner>(
        &mut self,
        sid: &SignerIdentifier<'_>,
        signer: S,
    ) -> Result<(), CMSError> {
        self.add_signer_with_attributes(sid, signer, &SignerAttributes::new())
    }

    /// As [`add_signer`](Self::add_signer), the signer carrying `attributes` as well.
    ///
    /// # Errors
    /// As [`add_signer`](Self::add_signer); [`CMSError::RefusedAttribute`] for an attribute
    /// [`SignerAttributes`] does not take from the caller; [`CMSError::ASN1`] with
    /// `CapacityExceeded` past [`SignerAttributes::MAX_ATTRIBUTES`] in either set, and with
    /// the decoder's error for a value that is not one DER encoding.
    pub fn add_signer_with_attributes<S: ContentSigner>(
        &mut self,
        sid: &SignerIdentifier<'_>,
        signer: S,
        attributes: &SignerAttributes<'_>,
    ) -> Result<(), CMSError> {
        if self.count == MAX_SIGNERS {
            return Err(Error::new(ErrorKind::CapacityExceeded, 0).into());
        }
        let room = signer_info_room(sid, &signer, attributes)?;
        self.scratch.reserve(self.used, room);
        let free = self.scratch.get_mut(self.used..).unwrap_or_default();
        let (len, version, digest_algorithm) =
            encode_signer_info(&self.content_type, self.content, attributes, sid, signer, free)?;
        if let Some(slot) = self.signers.get_mut(self.count) {
            *slot = (self.used, len);
        }
        if let Some(slot) = self.versions.get_mut(self.count) {
            *slot = version;
        }
        self.used += len;
        self.count += 1;
        match &self.signed_content_type {
            None => self.signed_content_type = Some(self.content_type.clone()),
            Some(signed) => self.mixed_content_types |= *signed != self.content_type,
        }
        // Each distinct digest algorithm once (Section 5.1).
        let known = self.digest_algorithms.iter().flatten().any(|a| *a == digest_algorithm);
        if !known && let Some(slot) = self.digest_algorithms.iter_mut().find(|s| s.is_none()) {
            *slot = Some(digest_algorithm);
        }
        Ok(())
    }

    /// Writes the `ContentInfo` into the front of `out`, zeroized first and left so on
    /// every error, and returns its length. It is DER but for the certificates and the
    /// CRLs, which are in the order given.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if `out` is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize))
    /// or a value cannot be encoded.
    pub fn finish_out(self, out: &mut [u8]) -> Result<usize, CMSError> {
        zeroized_on_error(out, |out| {
            // Section 11.1: "The content-type attribute value MUST match the
            // encapContentInfo eContentType value", for every signer.
            let other = self.signed_content_type.as_ref().is_some_and(|t| *t != self.content_type);
            if self.mixed_content_types || other {
                return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
            }
            self.finish_into(out)
        })
    }

    /// Returns the `ContentInfo`: [`finish_out`](Self::finish_out) into a buffer sized
    /// here.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn finish(self) -> Result<alloc::vec::Vec<u8>, CMSError> {
        // The content, the certificates and the signers as they are, a digest algorithm a
        // signer, and the headers of the six structures around them.
        let mut capacity = self.content.len() + self.used + 32 * self.count + 96;
        capacity += self.content_type.encoded_len()?;
        for certificate in self.certificates {
            capacity += certificate.encoded_len()?;
        }
        for crl in self.crls {
            capacity += crl.encoded_len()?;
        }
        crate::operator::written(capacity, |out| self.finish_out(out))
    }

    fn finish_into(self, out: &mut [u8]) -> Result<usize, CMSError> {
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
            // Section 5.1: version 3 if "any SignerInfo structures are version 3" or
            // "encapContentInfo eContentType is other than id-data".
            version: if versions.contains(&3) || self.content_type != ID_DATA { 3 } else { 1 },
            digest_algorithms: digest_algorithms.get(..digest_count).unwrap_or(&[]),
            encap_content_info: EncapsulatedContentInfo {
                e_content_type: self.content_type.clone(),
                // Section 5.2: "If the eContent value within EncapsulatedContentInfo is
                // absent, then the signatureValue is calculated and the eContentType is
                // assigned as though the eContent value was present."
                e_content: (!self.detached).then(|| OctetString::new(self.content)),
            },
            certificates: self.certificates,
            crls: self.crls,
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
) -> Result<usize, CMSError> {
    zeroized_on_error(out, |out| {
        sign_into(&ID_DATA, content, Extras::NONE, sid, certificate, signer, out)
    })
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
) -> Result<alloc::vec::Vec<u8>, CMSError> {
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
/// `extras` beside the two signed attributes every signer has.
pub(crate) fn sign_into<S: ContentSigner>(
    e_content_type: &OID<'_>,
    content: &[u8],
    extras: Extras<'_>,
    sid: &SignerIdentifier<'_>,
    certificate: Option<&Certificate<'_>>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, CMSError> {
    // The signer is encoded at the front of `out`, the message after it, and the message is
    // then moved to the front: one buffer, with the signer's encoding as the scratch.
    let mut digest = [0u8; MAX_DIGEST_LEN];
    let digest_len = signer.content_digest_out(content, &mut digest)?;
    let digest = digest_written(&digest, digest_len)?;
    let (signer_len, version, digest_algorithm) =
        encode_signer_info_from(e_content_type, digest, extras, sid, signer, out)?;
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
        crls: &[],
        signers: RawSet { items: &[signer] },
    };
    let info = ContentInfo { signed_data: &signed_data };
    let len = encode_to_slice(&info, rest)?.len();
    out.copy_within(signer_len..signer_len + len, 0);
    out.get_mut(len..).unwrap_or_default().fill(0);
    Ok(len)
}

/// A buffer length that serves a signer's `SignerInfo` while it is made: the `SignerInfo`
/// twice over and the signature value's working space, with 256 for each copy of the
/// attributes the builder writes, the algorithm identifiers and the headers, and what the
/// caller's attributes take.
pub(in crate::cms) fn signer_info_room<S: ContentSigner>(
    sid: &SignerIdentifier<'_>,
    signer: &S,
    attributes: &SignerAttributes<'_>,
) -> Result<usize, CMSError> {
    let fixed = 2 * sid.encoded_len()? + 3 * signer.max_signature_value_len() + 512;
    Ok(fixed.saturating_add(attributes.room()?))
}

/// Signs `content`, of type `e_content_type`, for one signer and encodes its `SignerInfo`
/// into the front of `scratch`, using the end of `scratch` as working space; returns the
/// encoding's length, the signer's version and its digest algorithm.
fn encode_signer_info<S: ContentSigner>(
    e_content_type: &OID<'_>,
    content: &[u8],
    attributes: &SignerAttributes<'_>,
    sid: &SignerIdentifier<'_>,
    signer: S,
    scratch: &mut [u8],
) -> Result<(usize, u8, AlgorithmIdentifier<'static>), CMSError> {
    let mut digest = [0u8; MAX_DIGEST_LEN];
    let digest_len = signer.content_digest_out(content, &mut digest)?;
    let digest = digest_written(&digest, digest_len)?;
    encode_signer_info_over(e_content_type, digest, attributes, sid, signer, scratch)
}

/// As [`encode_signer_info`], over the content's digest under the signer's digest
/// algorithm.
pub(in crate::cms) fn encode_signer_info_over<S: ContentSigner>(
    e_content_type: &OID<'_>,
    digest: &[u8],
    attributes: &SignerAttributes<'_>,
    sid: &SignerIdentifier<'_>,
    signer: S,
    scratch: &mut [u8],
) -> Result<(usize, u8, AlgorithmIdentifier<'static>), CMSError> {
    attributes.check()?;
    let mut hash = [0u8; MAX_DIGEST_LEN];
    let signing_certificate = match attributes.signing_certificate {
        None => None,
        Some(certificate) => {
            // "certHash is computed over the entire DER encoded certificate including the
            // signature" (RFC 2634 Section 5.4.1), which the scratch holds meanwhile.
            let der = encode_to_slice(certificate, scratch)?;
            let hash_len = signer.content_digest_out(der, &mut hash)?;
            // RFC 5035 Section 3: "The encoding of the ESSCertIDv2 for this certificate
            // SHOULD include the issuerSerial field. If other constraints ensure that
            // issuerAndSerialNumber will be present in the SignerInfo, the issuerSerial
            // field MAY be omitted."
            let tbs = certificate.tbs();
            let issuer_serial = match sid {
                SignerIdentifier::IssuerAndSerialNumber(_) => None,
                SignerIdentifier::SubjectKeyIdentifier(_) => {
                    Some((&tbs.issuer, &tbs.serial_number))
                }
            };
            Some(SigningCertificateId {
                hash_algorithm: signer.digest_algorithm_identifier()?.algorithm,
                cert_hash: digest_written(&hash, hash_len)?,
                issuer_serial,
            })
        }
    };
    let extras = Extras {
        signing_time: attributes.signing_time.clone(),
        signing_certificate,
        signed: attributes.signed,
        unsigned: attributes.unsigned,
        algorithm_protection: attributes.algorithm_protection,
    };
    encode_signer_info_from(e_content_type, digest, extras, sid, signer, scratch)
}

/// What a signer carries beside content-type and message-digest, as it is encoded.
pub(crate) struct Extras<'a> {
    signing_time: Option<Time>,
    signing_certificate: Option<SigningCertificateId<'a>>,
    signed: &'a [EncodedAttribute<'a>],
    unsigned: &'a [EncodedAttribute<'a>],
    algorithm_protection: bool,
}

impl<'a> Extras<'a> {
    pub(crate) const NONE: Self = Extras {
        signing_time: None,
        signing_certificate: None,
        signed: &[],
        unsigned: &[],
        algorithm_protection: true,
    };

    /// The signing-certificate attribute alone.
    pub(crate) const fn signing_certificate(id: SigningCertificateId<'a>) -> Self {
        Extras { signing_certificate: Some(id), ..Self::NONE }
    }
}

/// The attributes of one set, in an array that holds the most there can be.
pub(in crate::cms) struct AttributeList<'a, const N: usize> {
    items: [Attribute<'a>; N],
    len: usize,
}

impl<'a, const N: usize> AttributeList<'a, N> {
    pub(in crate::cms) fn new() -> Self {
        AttributeList { items: core::array::from_fn(|_| Attribute::ContentType(ID_DATA)), len: 0 }
    }

    /// Adds `attribute`. The arrays are sized for every attribute the builder writes and
    /// [`SignerAttributes::MAX_ATTRIBUTES`] of the caller's, which was checked.
    pub(in crate::cms) fn push(&mut self, attribute: Attribute<'a>) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = attribute;
            self.len += 1;
        }
    }

    /// The attributes in DER `SET OF` order, sorted in `scratch`.
    pub(in crate::cms) fn sorted(&mut self, scratch: &mut [u8]) -> Result<AttributeSet<'_>, Error> {
        let attributes = self.items.get_mut(..self.len).unwrap_or_default();
        sort_der_set_of(attributes, scratch)?;
        Ok(AttributeSet(attributes))
    }
}

/// The signed attributes the builder writes itself: content-type, message-digest,
/// signing-time, signing-certificate and the algorithm protection.
const BUILT_ATTRIBUTES: usize = 5;

/// As [`encode_signer_info_over`], with the signing certificate already hashed.
fn encode_signer_info_from<S: ContentSigner>(
    e_content_type: &OID<'_>,
    digest: &[u8],
    extras: Extras<'_>,
    sid: &SignerIdentifier<'_>,
    signer: S,
    scratch: &mut [u8],
) -> Result<(usize, u8, AlgorithmIdentifier<'static>), CMSError> {
    let digest_algorithm = signer.digest_algorithm_identifier()?;
    let signature_algorithm = signer.algorithm_identifier();

    let mut signed =
        AttributeList::<{ BUILT_ATTRIBUTES + SignerAttributes::MAX_ATTRIBUTES }>::new();
    signed.push(Attribute::ContentType(e_content_type.clone()));
    signed.push(Attribute::MessageDigest(OctetString::new(digest)));
    if let Some(time) = &extras.signing_time {
        // RFC 5652 Section 11.3: "Dates between 1 January 1950 and 31 December 2049
        // (inclusive) MUST be encoded as UTCTime. Any dates with year values before 1950 or
        // after 2049 MUST be encoded as GeneralizedTime", without fractional seconds:
        // `Time::new` chooses, whichever form the caller's value has.
        let (year, month, day, hour, minute, second) = time.fields();
        signed.push(Attribute::SigningTime(Time::new(year, month, day, hour, minute, second)?));
    }
    if let Some(id) = extras.signing_certificate {
        signed.push(Attribute::SigningCertificate(id));
    }
    // The CMS algorithm protection attribute (RFC 6211): nothing else the signature
    // covers says which digest and signature algorithm, with which parameters, it was
    // made under.
    if extras.algorithm_protection {
        signed.push(Attribute::AlgorithmProtection(AlgorithmProtection {
            digest_algorithm: &digest_algorithm,
            protected: ProtectedAlgorithm::SignatureAlgorithm(&signature_algorithm),
        }));
    }
    for attribute in extras.signed {
        signed.push(Attribute::Encoded(attribute.clone()));
    }
    let mut unsigned = AttributeList::<{ SignerAttributes::MAX_ATTRIBUTES }>::new();
    for attribute in extras.unsigned {
        unsigned.push(Attribute::Encoded(attribute.clone()));
    }
    // Both sets in DER order (Section 5.3: "SignedAttributes MUST be DER encoded"); the
    // sort compares encodings, two at a time, in the scratch.
    let unsigned_attributes = unsigned.sorted(scratch)?;
    let signed_attributes = signed.sorted(scratch)?;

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
        signature_algorithm: &signature_algorithm,
        signature: OctetString::new(value),
        unsigned_attributes,
    };
    let len = encode_to_slice(&signer, front)?.len();
    Ok((len, version, digest_algorithm))
}

/// An attribute with one value, the value as its DER encoding: what a
/// [`SignerAttributes`] takes for an attribute it has no method for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedAttribute<'a> {
    pub(in crate::cms) attr_type: OID<'a>,
    pub(in crate::cms) value: &'a [u8],
}

impl<'a> EncodedAttribute<'a> {
    /// The attribute of type `attr_type` whose one value is `value_der`, a whole DER
    /// encoding with its tag and length.
    pub const fn new(attr_type: OID<'a>, value_der: &'a [u8]) -> Self {
        EncodedAttribute { attr_type, value: value_der }
    }
}

/// What one signer carries beside the content-type and message-digest attributes, which
/// every signer has: given to [`SignedDataBuilder::add_signer_with_attributes`] and the stream
/// writer's `signer_with_attributes_out`.
///
/// Each attribute has one value, and both sets are written in DER order. The caller's
/// attributes are refused ([`CMSError::RefusedAttribute`]) where the builder writes the
/// type itself (content-type, message-digest, the CMS algorithm protection, and
/// signing-time or the signing-certificate types once asked for here), where a type is
/// given twice (but for countersignatures, RFC 5652 Section 11.4), and where RFC 5652
/// Section 11, RFC 5035 or RFC 6211 keeps the type out of that set: a countersignature is
/// not signed, and the others named here are not unsigned.
///
/// The CMS algorithm protection attribute (RFC 6211), a signed copy of the signer's
/// digest and signature algorithm identifiers, is not asked for: every signer carries it
/// unless [`without_algorithm_protection`](Self::without_algorithm_protection) is called.
#[derive(Clone, Debug)]
pub struct SignerAttributes<'a> {
    signing_time: Option<Time>,
    signing_certificate: Option<&'a Certificate<'a>>,
    signed: &'a [EncodedAttribute<'a>],
    unsigned: &'a [EncodedAttribute<'a>],
    algorithm_protection: bool,
}

impl Default for SignerAttributes<'_> {
    /// As [`new`](Self::new).
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SignerAttributes<'a> {
    /// The most attributes [`with_signed`](Self::with_signed) takes, and
    /// [`with_unsigned`](Self::with_unsigned).
    pub const MAX_ATTRIBUTES: usize = 8;

    /// No attributes beyond the three a signer has unless told otherwise: content-type,
    /// message-digest and the CMS algorithm protection.
    pub const fn new() -> Self {
        SignerAttributes {
            signing_time: None,
            signing_certificate: None,
            signed: &[],
            unsigned: &[],
            algorithm_protection: true,
        }
    }

    /// Leaves out the CMS algorithm protection attribute (RFC 6211), for a recipient that
    /// refuses a signed attribute it does not know. Nothing the signature covers then
    /// names the signer's digest and signature algorithm identifiers.
    pub fn without_algorithm_protection(mut self) -> Self {
        self.algorithm_protection = false;
        self
    }

    /// The signing-time attribute (RFC 5652 Section 11.3): `time` to the second, as
    /// UTCTime for the years 1950 to 2049 and as GeneralizedTime otherwise.
    pub fn with_signing_time(mut self, time: Time) -> Self {
        self.signing_time = Some(time);
        self
    }

    /// The ESS signing-certificate attribute, which binds the signature to `certificate`,
    /// the signer's: signing-certificate-v2 (RFC 5035) over the hash of its DER encoding
    /// under the signer's digest, or signing-certificate (RFC 2634) where that is SHA-1.
    /// The issuer and serial number are in it when the signer is named by subject key
    /// identifier; otherwise the signer identifier has them.
    pub fn with_signing_certificate(mut self, certificate: &'a Certificate<'a>) -> Self {
        self.signing_certificate = Some(certificate);
        self
    }

    /// Signed attributes of the caller's, at most [`MAX_ATTRIBUTES`](Self::MAX_ATTRIBUTES).
    pub fn with_signed(mut self, attributes: &'a [EncodedAttribute<'a>]) -> Self {
        self.signed = attributes;
        self
    }

    /// Unsigned attributes, at most [`MAX_ATTRIBUTES`](Self::MAX_ATTRIBUTES). Nothing
    /// protects them, and nothing here makes a countersignature.
    pub fn with_unsigned(mut self, attributes: &'a [EncodedAttribute<'a>]) -> Self {
        self.unsigned = attributes;
        self
    }

    /// What these add to the working space of a signer: the caller's attributes twice, as
    /// they are sorted, and for the signing certificate its encoding, to hash, and its
    /// issuer and serial number twice.
    fn room(&self) -> Result<usize, CMSError> {
        let mut room = 0usize;
        for attribute in self.signed.iter().chain(self.unsigned) {
            let encoded = Attribute::Encoded(attribute.clone()).encoded_len()?;
            room = room.saturating_add(encoded.saturating_mul(2));
        }
        if let Some(certificate) = self.signing_certificate {
            let tbs = certificate.tbs();
            let named = tbs.issuer.encoded_len()?.saturating_add(tbs.serial_number.encoded_len()?);
            room = room.saturating_add(Encode::encoded_len(certificate)?);
            room = room.saturating_add(named.saturating_add(32).saturating_mul(2));
        }
        Ok(room)
    }

    /// Refuses what the type's documentation says is refused.
    fn check(&self) -> Result<(), CMSError> {
        if self.signed.len() > Self::MAX_ATTRIBUTES || self.unsigned.len() > Self::MAX_ATTRIBUTES {
            return Err(Error::new(ErrorKind::CapacityExceeded, 0).into());
        }
        let signing_certificate =
            |ty: &OID<'_>| *ty == ID_AA_SIGNING_CERTIFICATE || *ty == ID_AA_SIGNING_CERTIFICATE_V2;
        for (i, attribute) in self.signed.iter().enumerate() {
            let ty = &attribute.attr_type;
            Any::from_der(attribute.value)?;
            // Section 11.4: "The countersignature attribute MUST be an unsigned attribute".
            let refused = *ty == ID_CONTENT_TYPE
                || *ty == ID_MESSAGE_DIGEST
                || *ty == ID_AA_CMS_ALGORITHM_PROTECTION
                || *ty == ID_COUNTERSIGNATURE
                || (*ty == ID_SIGNING_TIME && self.signing_time.is_some())
                || (signing_certificate(ty) && self.signing_certificate.is_some())
                || self.signed.iter().take(i).any(|earlier| earlier.attr_type == *ty);
            if refused {
                return Err(CMSError::RefusedAttribute);
            }
        }
        for (i, attribute) in self.unsigned.iter().enumerate() {
            let ty = &attribute.attr_type;
            Any::from_der(attribute.value)?;
            // Sections 11.1 to 11.3 of each of the three, RFC 5035 Sections 3 and 5 of the
            // two signing-certificate types and RFC 6211 Section 2 of the algorithm
            // protection: "it MUST NOT be an unsigned attribute".
            // Section 11.4: "The UnsignedAttributes in a signerInfo may include multiple
            // instances of the countersignature attribute."
            let refused = *ty == ID_CONTENT_TYPE
                || *ty == ID_MESSAGE_DIGEST
                || *ty == ID_SIGNING_TIME
                || *ty == ID_AA_CMS_ALGORITHM_PROTECTION
                || signing_certificate(ty)
                || (*ty != ID_COUNTERSIGNATURE
                    && self.unsigned.iter().take(i).any(|earlier| earlier.attr_type == *ty));
            if refused {
                return Err(CMSError::RefusedAttribute);
            }
        }
        Ok(())
    }
}

/// One attribute, encode-only (Section 5.3's `Attribute` with a single value).
pub(in crate::cms) enum Attribute<'a> {
    ContentType(OID<'a>),
    MessageDigest(OctetString<'a>),
    SigningTime(Time),
    SigningCertificate(SigningCertificateId<'a>),
    AlgorithmProtection(AlgorithmProtection<'a>),
    Encoded(EncodedAttribute<'a>),
}

/// `CMSAlgorithmProtection ::= SEQUENCE { digestAlgorithm DigestAlgorithmIdentifier,
/// signatureAlgorithm [1] SignatureAlgorithmIdentifier OPTIONAL, macAlgorithm [2]
/// MessageAuthenticationCodeAlgorithm OPTIONAL }` (RFC 6211 Section 2, in a module of
/// IMPLICIT TAGS): `digestAlgorithm` "contains a copy of the SignerInfo.digestAlgorithm
/// field or the AuthenticatedData.digestAlgorithm field", and "Exactly one of
/// signatureAlgorithm or macAlgorithm SHALL be present". Encode-only.
pub(in crate::cms) struct AlgorithmProtection<'a> {
    pub(in crate::cms) digest_algorithm: &'a AlgorithmIdentifier<'a>,
    pub(in crate::cms) protected: ProtectedAlgorithm<'a>,
}

/// The second algorithm of an [`AlgorithmProtection`].
pub(in crate::cms) enum ProtectedAlgorithm<'a> {
    /// A signer's: "a copy of the signature algorithm identifier and any parameters
    /// associated with it (SignerInfo.signatureAlgorithm)".
    SignatureAlgorithm(&'a AlgorithmIdentifier<'a>),
    /// An authenticated-data's: "a copy of the message authentication code algorithm
    /// identifier and any parameters associated with it (AuthenticatedData.macAlgorithm)".
    #[cfg(feature = "mac")]
    MACAlgorithm(&'a AlgorithmIdentifier<'a>),
}

impl AlgorithmProtection<'_> {
    fn protected_len(&self) -> Result<usize, Error> {
        match self.protected {
            ProtectedAlgorithm::SignatureAlgorithm(algorithm) => {
                Implicit::<1, _>::encoded_len_of(algorithm)
            }
            #[cfg(feature = "mac")]
            ProtectedAlgorithm::MACAlgorithm(algorithm) => {
                Implicit::<2, _>::encoded_len_of(algorithm)
            }
        }
    }
}

impl FixedTag for AlgorithmProtection<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for AlgorithmProtection<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        Ok(self.digest_algorithm.encoded_len()?.saturating_add(self.protected_len()?))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(self.digest_algorithm)?;
        match self.protected {
            ProtectedAlgorithm::SignatureAlgorithm(algorithm) => {
                Implicit::<1, _>::encode_of(algorithm, w)
            }
            #[cfg(feature = "mac")]
            ProtectedAlgorithm::MACAlgorithm(algorithm) => {
                Implicit::<2, _>::encode_of(algorithm, w)
            }
        }
    }
}

/// The signer's certificate as an ESS signing-certificate attribute identifies it: by
/// `cert_hash`, its hash under `hash_algorithm`, "computed over the entire DER encoded
/// certificate including the signature" (RFC 2634 Section 5.4.1), and by its issuer and
/// serial number where those are given.
pub(crate) struct SigningCertificateId<'a> {
    pub(crate) hash_algorithm: OID<'a>,
    pub(crate) cert_hash: &'a [u8],
    pub(crate) issuer_serial: Option<(&'a Name<'a>, &'a Int<'a>)>,
}

/// What is done with the value of a signing-certificate attribute, whichever type it has.
trait ValueUse {
    type Output;
    fn apply<T: Encode>(self, value: &T) -> Self::Output;
}

struct ValueLen;

impl ValueUse for ValueLen {
    type Output = Result<usize, Error>;
    fn apply<T: Encode>(self, value: &T) -> Self::Output {
        value.encoded_len()
    }
}

struct ValueWrite<'w, 'b>(&'w mut Writer<'b>);

impl ValueUse for ValueWrite<'_, '_> {
    type Output = Result<(), Error>;
    fn apply<T: Encode>(self, value: &T) -> Self::Output {
        self.0.write(value)
    }
}

impl SigningCertificateId<'_> {
    /// RFC 5035 Section 2: "When the SHA-1 hash function is used, the SigningCertificate
    /// attribute MUST be used. The SigningCertificateV2 attribute MUST be used if any
    /// algorithm other than SHA-1 is used and SHOULD NOT be used for SHA-1."
    fn attr_type(&self) -> &'static OID<'static> {
        if self.hash_algorithm == ID_SHA1 {
            &ID_AA_SIGNING_CERTIFICATE
        } else {
            &ID_AA_SIGNING_CERTIFICATE_V2
        }
    }

    /// The attribute's value, a `SigningCertificate` or a `SigningCertificateV2` that
    /// identifies the one certificate, handed to `with`.
    fn value<U: ValueUse>(&self, with: U) -> U::Output {
        let cert_hash = OctetString::new(self.cert_hash);
        // RFC 2634 Section 5.4.1: "the issuer MUST contain only the issuer name from the
        // certificate encoded in the directoryName choice of GeneralNames".
        let names =
            self.issuer_serial.map(|(issuer, _)| [GeneralName::DirectoryName(issuer.clone())]);
        let issuer_serial = match (&names, self.issuer_serial) {
            (Some(names), Some((_, serial))) => Some(IssuerSerial {
                issuer: GeneralNames::from_slice(names),
                serial_number: serial.clone(),
            }),
            _ => None,
        };
        if self.hash_algorithm == ID_SHA1 {
            let certs = [ESSCertID { cert_hash, issuer_serial }];
            with.apply(&SigningCertificate {
                certs: SequenceOf::from_slice(&certs),
                policies: None,
            })
        } else {
            // SHA-256 is the DEFAULT, which the encoder omits.
            let hash_algorithm = AlgorithmIdentifier::new(self.hash_algorithm.clone());
            let certs = [ESSCertIDv2 { hash_algorithm, cert_hash, issuer_serial }];
            with.apply(&SigningCertificateV2 {
                certs: SequenceOf::from_slice(&certs),
                policies: None,
            })
        }
    }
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
            Attribute::SigningTime(time) => (&ID_SIGNING_TIME, time.encoded_len()?),
            Attribute::SigningCertificate(id) => (id.attr_type(), id.value(ValueLen)?),
            Attribute::AlgorithmProtection(protection) => {
                (&ID_AA_CMS_ALGORITHM_PROTECTION, protection.encoded_len()?)
            }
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
            Attribute::SigningTime(time) => {
                w.write(&ID_SIGNING_TIME)?;
                w.write(&SetOf::from_slice(core::slice::from_ref(time)))
            }
            Attribute::Encoded(attribute) => {
                w.write(&attribute.attr_type)?;
                let len = u64::try_from(attribute.value.len()).unwrap_or(u64::MAX);
                w.write_header(Identifier { tag: Tag::SET, constructed: true }, len)?;
                w.write_bytes(attribute.value)
            }
            Attribute::AlgorithmProtection(protection) => {
                w.write(&ID_AA_CMS_ALGORITHM_PROTECTION)?;
                let len = u64::try_from(protection.encoded_len()?).unwrap_or(u64::MAX);
                w.write_header(Identifier { tag: Tag::SET, constructed: true }, len)?;
                w.write(protection)
            }
            Attribute::SigningCertificate(id) => {
                w.write(id.attr_type())?;
                let len = u64::try_from(id.value(ValueLen)?).unwrap_or(u64::MAX);
                w.write_header(Identifier { tag: Tag::SET, constructed: true }, len)?;
                id.value(ValueWrite(w))
            }
        }
    }
}

/// Attributes as a `SET OF`, encode-only, over attributes already in DER order.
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

/// `SignerInfo` for one signer with signed attributes, encode-only; the unsigned ones are
/// left out when there are none.
struct SignerInfo<'a> {
    version: u8,
    sid: &'a SignerIdentifier<'a>,
    digest_algorithm: &'a AlgorithmIdentifier<'a>,
    signed_attributes: AttributeSet<'a>,
    signature_algorithm: &'a AlgorithmIdentifier<'a>,
    signature: OctetString<'a>,
    unsigned_attributes: AttributeSet<'a>,
}

impl SignerInfo<'_> {
    fn unsigned_len(&self) -> Result<usize, Error> {
        if self.unsigned_attributes.0.is_empty() {
            return Ok(0);
        }
        Implicit::<1, _>::encoded_len_of(&self.unsigned_attributes)
    }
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
            self.unsigned_len()?,
        ];
        Ok(parts.iter().fold(0usize, |sum, len| sum.saturating_add(*len)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&self.version)?;
        w.write(self.sid)?;
        w.write(self.digest_algorithm)?;
        Implicit::<0, _>::encode_of(&self.signed_attributes, w)?;
        w.write(self.signature_algorithm)?;
        w.write(&self.signature)?;
        if !self.unsigned_attributes.0.is_empty() {
            Implicit::<1, _>::encode_of(&self.unsigned_attributes, w)?;
        }
        Ok(())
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
    crls: &'a [CertificateList<'a>],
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
        let crls = if self.crls.is_empty() {
            0
        } else {
            Implicit::<1, _>::encoded_len_of(&SequenceOf::from_slice(self.crls))?
        };
        let parts = [
            self.version.encoded_len()?,
            SetOf::from_slice(self.digest_algorithms).encoded_len()?,
            self.encap_content_info.encoded_len()?,
            certificates,
            crls,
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
        if !self.crls.is_empty() {
            // crls [1] IMPLICIT RevocationInfoChoices, a CRL being the untagged choice; in
            // the order given, as the certificates are.
            Implicit::<1, _>::encode_of(&SequenceOf::from_slice(self.crls), w)?;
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
