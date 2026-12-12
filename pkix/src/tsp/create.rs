//! The TSA's side: [`TimeStampTokenBuilder`], which signs a [`TSTInfo`] into a time-stamp
//! token or the response that grants it, and the `TimeStampResp` of a refusal.

use core::marker::PhantomData;

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Encode, EncodeValue, Error, ErrorKind, FixedTag, GeneralizedTime, Int, OctetString, Oid,
    SequenceOf, Tag, Writer, encode_to_slice, header_len,
};
use crate::cms::{EncodedAttribute, SignerIdentifier, sign_into};
use crate::operator::oid::ID_SHA1;
use crate::operator::{ContentSigner, zeroized_on_error};
use crate::x509::{AlgorithmIdentifier, Certificate, Extensions, GeneralName};
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};

use crate::PkixError;
use crate::operator::{MAX_DIGEST_LEN, digest_identifier, digest_out};
use crate::tsp::error::TspError;
use crate::tsp::ess::{ESSCertID, ESSCertIDv2, SigningCertificate, SigningCertificateV2};
use crate::tsp::messages::{Accuracy, PKIStatusInfo, TSTInfo, TimeStampReq};
use crate::tsp::oid::{ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V2, ID_CT_TST_INFO};
use crate::tsp::token::check_tsa_certificate;

/// Builds a time-stamp token, or the `granted` response that carries it, as the TSA whose
/// certificate is `tsa_certificate`, in DER:
///
/// ```no_run
/// # use bouncycastle_pkix::asn1::{GeneralizedTime, Int, Oid};
/// # use bouncycastle_pkix::operator::ContentSigner;
/// # use bouncycastle_pkix::tsp::{TimeStampReq, TimeStampTokenBuilder, TspError};
/// # fn answer(request_der: &[u8], tsa_certificate: &[u8], policy: Oid<'_>, serial: Int<'_>,
/// #     time: GeneralizedTime, signer: impl ContentSigner, out: &mut [u8])
/// #     -> Result<usize, TspError> {
/// let request = TimeStampReq::from_der(request_der)?;
/// TimeStampTokenBuilder::for_request(tsa_certificate, &request, policy, serial, time)?
///     .sign_response_out(signer, out)
/// # }
/// ```
///
/// The token is a version 3 signed-data over the DER of the [`TSTInfo`] as `id-ct-TSTInfo`,
/// with one signer, named by the certificate's issuer and serial number, whose signed
/// attributes are the content type, the message digest and the certificate's identifier
/// under a hash, the signer's digest unless
/// [`with_certificate_hash`](Self::with_certificate_hash) names another:
/// signing-certificate-v2 (RFC 5816), or signing-certificate when the hash is SHA-1, for
/// which RFC 5035 Section 2 says that attribute "MUST be used". The identifier is the hash
/// alone, the issuer and serial number being the signer identifier's.
#[derive(Clone, Debug)]
pub struct TimeStampTokenBuilder<'a, H = SignerDigest> {
    tsa_certificate: &'a [u8],
    tst_info: TSTInfo<'a>,
    include_certificate: bool,
    hash: PhantomData<H>,
}

/// In place of a hash on a [`TimeStampTokenBuilder`]: the certificate's identifier is
/// hashed with the signer's digest.
#[derive(Clone, Copy, Debug)]
pub enum SignerDigest {}

/// What names the hash of the certificate's identifier in a token signed by `S`: a hash
/// type, or [`SignerDigest`].
pub trait CertificateHash<S: ContentSigner> {
    /// The hash's identifier.
    ///
    /// # Errors
    /// As [`ContentSigner::digest_algorithm_identifier`].
    fn algorithm(signer: &S) -> Result<AlgorithmIdentifier<'static>, PkixError>;

    /// The hash of `certificate` into the front of `out`; returns its length.
    ///
    /// # Errors
    /// As [`ContentSigner::content_digest_out`].
    fn hash_out(
        signer: &S,
        certificate: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError>;
}

impl<S: ContentSigner> CertificateHash<S> for SignerDigest {
    fn algorithm(signer: &S) -> Result<AlgorithmIdentifier<'static>, PkixError> {
        signer.digest_algorithm_identifier()
    }

    fn hash_out(
        signer: &S,
        certificate: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError> {
        signer.content_digest_out(certificate, out)
    }
}

impl<S: ContentSigner, H: HashOneShot + HashAlgParams + AlgorithmOID> CertificateHash<S> for H {
    fn algorithm(_: &S) -> Result<AlgorithmIdentifier<'static>, PkixError> {
        digest_identifier::<H>()
    }

    fn hash_out(
        _: &S,
        certificate: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError> {
        Ok(digest_out::<H>(certificate, out))
    }
}

impl<'a> TimeStampTokenBuilder<'a> {
    /// A token over `tst_info`, without the certificate.
    pub const fn new(tsa_certificate: &'a [u8], tst_info: TSTInfo<'a>) -> Self {
        TimeStampTokenBuilder {
            tsa_certificate,
            tst_info,
            include_certificate: false,
            hash: PhantomData,
        }
    }

    /// The token that answers `request` under `policy`, with a serial number and a time of
    /// the TSA's own: the request's imprint and nonce ([`TSTInfo::for_request`]), and the
    /// certificate if the request's `certReq` asks for it.
    ///
    /// # Errors
    /// [`TspError::PolicyMismatch`] if the request names another policy.
    pub fn for_request(
        tsa_certificate: &'a [u8],
        request: &TimeStampReq<'a>,
        policy: Oid<'a>,
        serial_number: Int<'a>,
        gen_time: GeneralizedTime,
    ) -> Result<Self, TspError> {
        let tst_info = TSTInfo::for_request(request, policy, serial_number, gen_time)?;
        Ok(Self::new(tsa_certificate, tst_info).with_certificate(request.cert_req))
    }
}

impl<'a, H> TimeStampTokenBuilder<'a, H> {
    /// Hashes the certificate's identifier with `Hash` in place of the signer's digest:
    /// `builder.with_certificate_hash::<SHA512>()`.
    pub fn with_certificate_hash<Hash>(self) -> TimeStampTokenBuilder<'a, Hash>
    where
        Hash: HashOneShot + HashAlgParams + AlgorithmOID,
    {
        TimeStampTokenBuilder {
            tsa_certificate: self.tsa_certificate,
            tst_info: self.tst_info,
            include_certificate: self.include_certificate,
            hash: PhantomData,
        }
    }

    /// Sets the accuracy of the time.
    pub fn with_accuracy(mut self, accuracy: Accuracy) -> Self {
        self.tst_info.accuracy = Some(accuracy);
        self
    }

    /// Sets `ordering`: whether this TSA's tokens can always be ordered by their time.
    pub fn with_ordering(mut self, ordering: bool) -> Self {
        self.tst_info.ordering = ordering;
        self
    }

    /// Sets the `tsa` field, a hint of the TSA's name; it "MUST correspond to one of the
    /// subject names included in the certificate" (RFC 3161 Section 2.4.2), which is not
    /// checked here.
    pub fn with_tsa(mut self, tsa: GeneralName<'a>) -> Self {
        self.tst_info.tsa = Some(tsa);
        self
    }

    /// Sets the `TSTInfo`'s extensions.
    pub fn with_extensions(mut self, extensions: Extensions<'a>) -> Self {
        self.tst_info.extensions = Some(extensions);
        self
    }

    /// Sets whether the token carries the certificate: the request's `certReq`. It is
    /// carried when that is set and "MUST not be present" otherwise (RFC 3161 Section
    /// 2.4.1).
    pub fn with_certificate(mut self, include: bool) -> Self {
        self.include_certificate = include;
        self
    }

    /// The `TSTInfo` the token will sign.
    pub fn tst_info(&self) -> &TSTInfo<'a> {
        &self.tst_info
    }

    /// Signs and writes the DER time-stamp token into the front of `out`, zeroized first
    /// and left so on every error, returning its length.
    ///
    /// `out` must hold the token, the DER of the `TSTInfo` and the signer's `SignerInfo` a
    /// second time, and the signer's
    /// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets.
    ///
    /// # Errors
    /// [`TspError::InvalidForCreation`] if the `TSTInfo` is not version 1,
    /// [`TspError::ExtendedKeyUsage`] if the certificate is not a TSA's
    /// ([`check_tsa_certificate`]), [`TspError::X509`] or [`TspError::Asn1`] if it does not
    /// decode, [`TspError::Asn1`] if `out` is too small, and the signer's own.
    pub fn sign_out<S: ContentSigner>(self, signer: S, out: &mut [u8]) -> Result<usize, TspError>
    where
        H: CertificateHash<S>,
    {
        zeroized_on_error(out, |out| self.sign_into(signer, out))
    }

    /// Signs and writes the DER `TimeStampResp` that grants the token into the front of
    /// `out`, zeroized first and left so on every error, returning its length. A refusal is
    /// [`time_stamp_resp_out`].
    ///
    /// `out` is sized as for [`sign_out`](Self::sign_out): the response's own ten octets or
    /// so take the place of the `TSTInfo`'s second copy.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out).
    pub fn sign_response_out<S: ContentSigner>(
        self,
        signer: S,
        out: &mut [u8],
    ) -> Result<usize, TspError>
    where
        H: CertificateHash<S>,
    {
        zeroized_on_error(out, |out| {
            let token_len = self.sign_into(signer, out)?;
            // The token is at the front: move it up behind the response's header and the
            // status, which is five octets.
            let mut status = [0u8; 8];
            let status = encode_to_slice(&PKIStatusInfo::granted(), &mut status)?;
            let content_len = status.len().saturating_add(token_len);
            let front = header_len(Tag::SEQUENCE, true, content_len).saturating_add(status.len());
            let total = front.saturating_add(token_len);
            if total > out.len() {
                return Err(Error::new(ErrorKind::InsufficientSize { required: total }, 0).into());
            }
            out.copy_within(..token_len, front);
            let mut writer = Writer::new(out.get_mut(..front).unwrap_or(&mut []));
            writer.write_header(
                Identifier { tag: Tag::SEQUENCE, constructed: true },
                u64::try_from(content_len).unwrap_or(u64::MAX),
            )?;
            writer.write_bytes(status)?;
            Ok(total)
        })
    }

    /// Signs and returns the DER time-stamp token: [`sign_out`](Self::sign_out) into a
    /// buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(self, signer: S) -> Result<alloc::vec::Vec<u8>, TspError>
    where
        H: CertificateHash<S>,
    {
        let capacity = self.capacity(&signer)?;
        crate::operator::written(capacity, |out| self.sign_out(signer, out))
    }

    /// Signs and returns the DER `TimeStampResp` that grants the token:
    /// [`sign_response_out`](Self::sign_response_out) into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign_response<S: ContentSigner>(self, signer: S) -> Result<alloc::vec::Vec<u8>, TspError>
    where
        H: CertificateHash<S>,
    {
        let capacity = self.capacity(&signer)?;
        crate::operator::written(capacity, |out| self.sign_response_out(signer, out))
    }

    /// A buffer length [`sign_out`](Self::sign_out) and
    /// [`sign_response_out`](Self::sign_response_out) are served by: the `TSTInfo` twice,
    /// the certificate if it is carried, and a `SignerInfo` twice, whose attributes and
    /// identifier are no longer than 512 octets and the certificate together.
    #[cfg(feature = "alloc")]
    fn capacity<S: ContentSigner>(&self, signer: &S) -> Result<usize, TspError> {
        let content = self.tst_info.encoded_len()?;
        let certificate = self.tsa_certificate.len();
        let signer_info = 512 + certificate;
        Ok(crate::operator::signed_capacity(2 * content, signer, certificate + 2 * signer_info)?)
    }

    fn sign_into<S: ContentSigner>(self, signer: S, out: &mut [u8]) -> Result<usize, TspError>
    where
        H: CertificateHash<S>,
    {
        sign_token_into::<H, S>(
            &self.tst_info, self.tsa_certificate, self.include_certificate, signer, out,
        )
    }
}

fn sign_token_into<H, S>(
    tst_info: &TSTInfo<'_>,
    tsa_certificate: &[u8],
    include_certificate: bool,
    signer: S,
    out: &mut [u8],
) -> Result<usize, TspError>
where
    H: CertificateHash<S>,
    S: ContentSigner,
{
    if tst_info.version != 1 {
        return Err(TspError::InvalidForCreation("TSTInfo version must be 1"));
    }
    let certificate = Certificate::from_der(tsa_certificate)?;
    check_tsa_certificate(&certificate)?;

    // "certHash is computed over the entire DER encoded certificate including the
    // signature" (RFC 2634 Section 5.4.1).
    let mut hash = [0u8; MAX_DIGEST_LEN];
    let hash_len = H::hash_out(&signer, tsa_certificate, &mut hash)?;
    let cert_hash = OctetString::new(crate::operator::digest_written(&hash, hash_len)?);
    let hash_oid = H::algorithm(&signer)?.algorithm;

    // The attribute's value: three nested SEQUENCE headers, an AlgorithmIdentifier of 13
    // octets for a hash of the SHA-2 or SHA-3 arcs, and a hash of at most 66. A longer
    // identifier is refused as not fitting.
    let mut value = [0u8; 96];
    let (attr_type, value_len) = if hash_oid == ID_SHA1 {
        let certs = [ESSCertID { cert_hash, issuer_serial: None }];
        let signing = SigningCertificate { certs: SequenceOf::from_slice(&certs), policies: None };
        (ID_AA_SIGNING_CERTIFICATE, encode_to_slice(&signing, &mut value)?.len())
    } else {
        // SHA-256 is the DEFAULT, which the encoder omits.
        let hash_algorithm = AlgorithmIdentifier::new(hash_oid);
        let certs = [ESSCertIDv2 { hash_algorithm, cert_hash, issuer_serial: None }];
        let signing =
            SigningCertificateV2 { certs: SequenceOf::from_slice(&certs), policies: None };
        (ID_AA_SIGNING_CERTIFICATE_V2, encode_to_slice(&signing, &mut value)?.len())
    };
    let signing_certificate =
        EncodedAttribute { attr_type, value: value.get(..value_len).unwrap_or(&[]) };

    // The content is encoded at the end of `out` and the token made in front of it.
    let content_len = tst_info.encoded_len()?;
    let split = out
        .len()
        .checked_sub(content_len)
        .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required: content_len }, 0))?;
    let (work, content) = out.split_at_mut(split);
    encode_to_slice(tst_info, content)?;
    let sid = SignerIdentifier::from_certificate(&certificate);
    let len = sign_into(
        &ID_CT_TST_INFO,
        content,
        Some(signing_certificate),
        &sid,
        include_certificate.then_some(&certificate),
        signer,
        work,
    )?;
    content.fill(0);
    Ok(len)
}

/// Writes the DER `TimeStampResp` of `status` and, for a `granted` or `grantedWithMods`
/// status, the DER time-stamp token `token`, into the front of `out`, zeroized first, and
/// returns its length. The token is copied as given.
///
/// # Errors
/// [`TspError::InvalidForCreation`] for a granted status without a token or another status
/// with one (RFC 3161 Section 2.4.2), and [`TspError::Asn1`] if `out` is too small.
pub fn time_stamp_resp_out(
    status: &PKIStatusInfo<'_>,
    token: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, TspError> {
    out.fill(0);
    if status.status.is_granted() != token.is_some() {
        return Err(TspError::InvalidForCreation(
            "a TimeStampResp has a token exactly when its status is granted",
        ));
    }
    let response = Response { status, token: token.unwrap_or(&[]) };
    Ok(encode_to_slice(&response, out)?.len())
}

/// `TimeStampResp` over a token already encoded, encode-only.
struct Response<'a> {
    status: &'a PKIStatusInfo<'a>,
    token: &'a [u8],
}

impl FixedTag for Response<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for Response<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        Ok(self.status.encoded_len()?.saturating_add(self.token.len()))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(self.status)?;
        w.write_bytes(self.token)
    }
}
