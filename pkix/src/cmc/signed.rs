//! A PKI Request or Response in a signed-data.

use crate::PKIXError;
use crate::asn1::{Config, OID, OctetString};
use crate::cmc::body_part::BodyPartID;
use crate::cmc::error::CMCError;
use crate::cmc::message::{CMCUnsignedData, PKIData, PKIResponse, TaggedRequest};
use crate::cmc::oid::{
    ID_AA_CMC_UNSIGNED_DATA, ID_CCT_PKI_DATA, ID_CCT_PKI_RESPONSE, ID_CMC_REVOKE_REQUEST,
};
use crate::cms::oid::ID_DATA;
use crate::cms::{
    Attribute, AuthenticatedData, CMSError, EncapsulatedContentInfo, SignedData, SignedDataBuilder,
    SignerAttributes, SignerIdentifier, SignerInfo,
};
#[cfg(feature = "digest")]
use crate::operator::NoSignatureSigner;
use crate::operator::{ContentSigner, ContentVerifierProvider, is_no_signature};
use crate::scratch::Scratch;
use crate::x509::{Certificate, CertificateList, SubjectPublicKeyInfo};

/// The most signers of a message that [`CertificateSignedRequest::verify`] and
/// [`CertificateSignedResponse::verify`] verify. The limit is this library's, not RFC 10002's:
/// the message's maker chooses how many signers there are, and each costs a signature
/// verification over the content and a search of the certificates.
pub const MAX_SIGNERS: usize = 16;

/// The certificates in `signed_data` that its signers name, one for each signer and in their order.
///
/// **They are candidates, and nothing says that they are good**: anyone can put a certificate in a
/// message. Validate each, and check that its holder may send what the message is, before giving
/// them all to [`CertificateSignedRequest::verify`] or [`CertificateSignedResponse::verify`]. The
/// message is from all of them: to go by the first alone is to pass over who else signed. For a
/// message that is to have one sender there is [`unvalidated_sole_signer_certificate`].
///
/// # Errors
/// [`CMCError::TooManySigners`] above [`MAX_SIGNERS`] and [`CMCError::SignerCount`] if there is no
/// signer. Each item is a certificate, [`CMCError::NoSignerCertificate`] if the message has none
/// for that signer, which may be the requested key ([`SelfSignedRequest`]), or [`CMCError::CMS`]
/// or [`CMCError::ASN1`] for a signer or a certificate that does not decode.
pub fn unvalidated_signer_certificates<'a>(
    signed_data: &SignedData<'a>,
) -> Result<impl Iterator<Item = Result<Certificate<'a>, CMCError>>, CMCError> {
    if signer_count(signed_data)? == 0 {
        return Err(CMCError::SignerCount);
    }
    Ok(signed_data.signers().map(|signer| {
        signed_data.find_certificate(&signer?.sid)?.ok_or(CMCError::NoSignerCertificate)
    }))
}

/// The certificate in `signed_data` that its one signer names.
///
/// **It is a candidate, and nothing says that it is good**, as [`unvalidated_signer_certificates`]
/// has it. The [module's examples](crate::cmc#usage-examples) validate it and verify the message
/// with it.
///
/// # Errors
/// [`CMCError::SignerCount`] unless there is one signer exactly, and those of an item of
/// [`unvalidated_signer_certificates`].
pub fn unvalidated_sole_signer_certificate<'a>(
    signed_data: &SignedData<'a>,
) -> Result<Certificate<'a>, CMCError> {
    let mut signers = signed_data.signers();
    let (Some(signer), None) = (signers.next(), signers.next()) else {
        return Err(CMCError::SignerCount);
    };
    signed_data.find_certificate(&signer?.sid)?.ok_or(CMCError::NoSignerCertificate)
}

/// The `PKIData` in `encap_content_info`, the field of that name of a
/// [`SignedData`] or an [`AuthenticatedData`](crate::cms::AuthenticatedData), **which nothing
/// authenticates**: for a server to refuse a request that it did not verify, with its transaction
/// identifier and nonce ([`add_readable_returned_controls`][readable]) and the numbers of what is
/// wrong, and for nothing that the message asks. A message in which a number is repeated or 0 is
/// read too.
///
/// What verified is read from the type that says so, such as
/// [`CertificateSignedRequest::pki_data`].
///
/// [readable]: crate::cmc::PKIResponseBuilder::add_readable_returned_controls
///
/// # Errors
/// [`CMCError::ContentType`] if the content is not a `PKIData`,
/// [`CMSError::NoEncapsulatedContent`] in a [`CMCError::CMS`] if there is none, and those of
/// [`PKIData::from_ber_allow_any_body_part_id`].
pub fn unauthenticated_pki_data<'a>(
    encap_content_info: &EncapsulatedContentInfo<'a>,
) -> Result<PKIData<'a>, CMCError> {
    let content = content_of(encap_content_info, &ID_CCT_PKI_DATA)?;
    PKIData::from_ber_allow_any_body_part_id(content, &Config::BER)
}

/// A Full PKI Request every signature of which verified with the key of a certificate the
/// caller gave (RFC 10002 Section 3.2: "a previously certified signature key").
///
/// It is from the holders of those certificates' keys, and who they are is as sure as the
/// certificates: [`verify`](Self::verify) validates none of them.
pub struct CertificateSignedRequest<'a> {
    content: &'a [u8],
}

impl<'a> CertificateSignedRequest<'a> {
    /// Verifies every signer of `signed_data` with the key of the one of `certificates` that it
    /// names, `provider_for` making the verifier for a key
    /// (`AnyKeyVerifierProvider::from_spki`, for one). Each certificate has to have signed: there
    /// is one for each signer, in any order.
    ///
    /// The certificates are ones the caller has validated, or holds from elsewhere:
    /// [`unvalidated_signer_certificates`] gives those in the message, which anyone can put there.
    ///
    /// # Errors
    /// [`CMCError::ContentType`] if the content is not a `PKIData`,
    /// [`CMCError::TooManySigners`] above [`MAX_SIGNERS`], [`CMCError::SignerCount`] if
    /// there is no signer or not one for each certificate,
    /// [`CMCError::SignerCertificateMismatch`] if a signer names none of the certificates, or two
    /// with different keys, or no signer names one of them, and [`CMCError::CMS`] with what
    /// [`SignedData::verify_signer`] or `provider_for` refuses.
    pub fn verify<P, F>(
        signed_data: &SignedData<'a>,
        certificates: &[Certificate<'_>],
        provider_for: F,
    ) -> Result<Self, CMCError>
    where
        P: ContentVerifierProvider,
        F: Fn(&SubjectPublicKeyInfo<'_>) -> Result<P, PKIXError>,
    {
        let content = content_of(&signed_data.encap_content_info, &ID_CCT_PKI_DATA)?;
        verify_signers(signed_data, certificates, provider_for)?;
        Ok(CertificateSignedRequest { content })
    }

    /// The encoding of the `PKIData`, for a message that [`pki_data`](Self::pki_data) refuses.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// The request.
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_with`].
    pub fn pki_data(&self) -> Result<PKIData<'a>, CMCError> {
        PKIData::from_ber_with(self.content, &Config::BER)
    }
}

/// A Full PKI Request signed by the key that one of the requests in it asks a certificate for.
///
/// **Nobody has been authenticated.** The signature shows that the sender holds the private key
/// of [`signing_request`](Self::signing_request), and anyone can make a key. The names in the
/// message are claims, for an identity proof or the operator to confirm, and the other requests
/// in it have shown nothing of their keys.
pub struct SelfSignedRequest<'a> {
    content: &'a [u8],
    signing_request: TaggedRequest<'a>,
}

impl<'a> SelfSignedRequest<'a> {
    /// Verifies the signer of `signed_data` with the public key of the request in it that asks
    /// for the signer's subject key identifier, by the rules of RFC 10002 Section 3.2 for such a
    /// message. `provider_for` is as [`CertificateSignedRequest::verify`] has it.
    ///
    /// # Errors
    /// [`CMCError::ContentType`] if the content is not a `PKIData`, [`CMCError::SignerCount`]
    /// unless there is one signer, [`CMCError::SignerNotByKeyIdentifier`] if it is named by
    /// issuer and serial number, [`CMCError::InvalidRequestExtensions`] if the extensions of any
    /// request do not decode, [`CMCError::NoSubjectKeyIdentifier`] if there are requests and none
    /// asks for the extension, [`CMCError::NoRequestForSigner`] if none has the signer's value,
    /// [`CMCError::AmbiguousSigner`] if two with different keys do, and [`CMCError::CMS`] as
    /// [`CertificateSignedRequest::verify`]. Those of
    /// [`PKIData::from_ber_allow_any_body_part_id`].
    pub fn verify<P, F>(signed_data: &SignedData<'a>, provider_for: F) -> Result<Self, CMCError>
    where
        P: ContentVerifierProvider,
        F: Fn(&SubjectPublicKeyInfo<'_>) -> Result<P, PKIXError>,
    {
        let (content, signer, signing_request, key) = signer_by_request(signed_data)?;
        signed_data.verify_signer(&signer, &provider_for(&key)?)?;
        Ok(SelfSignedRequest { content, signing_request })
    }

    /// The request whose private key the sender holds, the first if several ask for that key.
    pub fn signing_request(&self) -> &TaggedRequest<'a> {
        &self.signing_request
    }

    /// The encoding of the `PKIData`, as [`CertificateSignedRequest::content`] gives it, from a
    /// sender nobody has identified.
    pub fn content_of_unidentified_sender(&self) -> &'a [u8] {
        self.content
    }

    /// The request, from a sender nobody has identified.
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_with`].
    pub fn pki_data_of_unidentified_sender(&self) -> Result<PKIData<'a>, CMCError> {
        PKIData::from_ber_with(self.content, &Config::BER)
    }
}

/// A Full PKI Request that says it has no signature (RFC 10002 Appendix C.1, and Appendix B.4 for
/// its use): its one `SignerInfo` is under `id-alg-noSignature`, for a client whose only key cannot
/// sign.
///
/// **Nothing about it has been verified, and nothing can be**: anyone can make one, for anyone's
/// public key, and change one on its way. Not even the digest in it is looked at. "If this signature
/// type is on a certification request and the CA policy requires proof-of-possession of the private
/// key, the POP mechanism defined in Section 6.7 MUST be used": the server answers with a challenge
/// for each key (`PopChallenge`, feature `mac`), and who the client is, is for an identity proof to
/// show. `CertificateSignedRequest::verify` and `SelfSignedRequest::verify` refuse such a message.
///
/// `pki_data_without_signature` (feature `digest`) writes one.
pub struct NoSignatureRequest<'a> {
    content: &'a [u8],
    named_request: TaggedRequest<'a>,
}

impl<'a> NoSignatureRequest<'a> {
    /// Takes `signed_data` as a request without a signature.
    ///
    /// # Errors
    /// Those of [`SelfSignedRequest::verify`] but for a signature, and in a [`CMCError::CMS`]
    /// [`CMSError::SignatureAlgorithmMismatch`] if the signer is under another algorithm than
    /// `id-alg-noSignature` with NULL parameters.
    pub fn from_signed_data(signed_data: &SignedData<'a>) -> Result<Self, CMCError> {
        // "it cannot fill in the issuerAndSerialNumber and MUST use the subjectKeyIdentifier
        // choice", which is that of a request, no certificate being there.
        let (content, signer, named_request, _) = signer_by_request(signed_data)?;
        if !is_no_signature(&signer.signature_algorithm) {
            return Err(CMSError::SignatureAlgorithmMismatch.into());
        }
        Ok(NoSignatureRequest { content, named_request })
    }

    /// The request whose subject key identifier the message names, the first if several ask for
    /// that key. That the sender has the key is not shown.
    pub fn named_request(&self) -> &TaggedRequest<'a> {
        &self.named_request
    }

    /// The encoding of the `PKIData`, as [`CertificateSignedRequest::content`] gives it, from a
    /// sender nobody has identified.
    pub fn content_of_unidentified_sender(&self) -> &'a [u8] {
        self.content
    }

    /// The request, from a sender nobody has identified.
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_with`].
    pub fn pki_data_of_unidentified_sender(&self) -> Result<PKIData<'a>, CMCError> {
        PKIData::from_ber_with(self.content, &Config::BER)
    }
}

/// A revocation request that nobody signed (RFC 10002 Section 6.11: "the unsigned message
/// consisting of a SignedData with no signatures"), from a client that has lost its key. "Servers
/// MUST be capable of accepting both forms of revocation requests", this one and a signed one.
///
/// **Nobody has been authenticated, and the message may have been changed on its way.** What can
/// authorize a revocation is the secret that was registered for that certificate, which
/// [`RevokeRequest::shared_secret_matches`](crate::cmc::RevokeRequest::shared_secret_matches)
/// looks for, and that for each [`RevokeRequest`](crate::cmc::RevokeRequest) by itself: "The
/// acceptability of this practice is a matter of local security policy". Nothing else in the
/// message is to be acted on.
///
/// A [`SignedDataBuilder`] of the content type [`ID_CCT_PKI_DATA`] that has no signer writes one.
pub struct UnsignedRevocationRequest<'a> {
    content: &'a [u8],
}

impl<'a> UnsignedRevocationRequest<'a> {
    /// Takes `signed_data` as an unsigned revocation request.
    ///
    /// # Errors
    /// [`CMCError::SignerCount`] if it has a signer, [`CMCError::ContentType`] if the content is
    /// not a `PKIData`, [`CMCError::NotRevocationRequest`] if that has no Revocation Request
    /// control, or has a certification request, for which a signature or a MAC is needed (Section
    /// 3.2), or a message nested in its `cmsSequence`, and those of
    /// [`PKIData::from_ber_allow_any_body_part_id`].
    pub fn from_signed_data(signed_data: &SignedData<'a>) -> Result<Self, CMCError> {
        if signed_data.signers().next().is_some() {
            return Err(CMCError::SignerCount);
        }
        let content = content_of(&signed_data.encap_content_info, &ID_CCT_PKI_DATA)?;
        let pki_data = PKIData::from_ber_allow_any_body_part_id(content, &Config::BER)?;
        let mut revokes = false;
        for control in pki_data.control_sequence.iter() {
            revokes |= control?.attr_type == ID_CMC_REVOKE_REQUEST;
        }
        let asks_more =
            !pki_data.req_sequence.value.is_empty() || !pki_data.cms_sequence.is_empty();
        if !revokes || asks_more {
            return Err(CMCError::NotRevocationRequest);
        }
        Ok(UnsignedRevocationRequest { content })
    }

    /// The encoding of the `PKIData`, as [`CertificateSignedRequest::content`] gives it, from a
    /// sender nobody has identified.
    pub fn content_of_unidentified_sender(&self) -> &'a [u8] {
        self.content
    }

    /// The request, from a sender nobody has identified.
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_with`].
    pub fn pki_data_of_unidentified_sender(&self) -> Result<PKIData<'a>, CMCError> {
        PKIData::from_ber_with(self.content, &Config::BER)
    }
}

/// A Full PKI Response every signature of which verified with the key of a certificate the
/// caller gave. Whether the signer may answer for the CA is for the caller to know of the
/// certificate. A response that no one signed is [`CMCError::SignerCount`] here: its content can be
/// read by hand, with [`SignedData::content`] and [`PKIResponse::from_ber_with`], and nothing
/// authenticates it.
///
/// The certificates and CRLs beside the `PKIResponse` in the signed-data, the issued certificate
/// among them, are under no signature but their own: "Clients MUST NOT implicitly trust an
/// included self-signed certificate(s) merely due to its presence in the certificates field"
/// (RFC 10002 Section 4.2), nor "assume the certificates are in any order".
pub struct CertificateSignedResponse<'a> {
    content: &'a [u8],
}

impl<'a> CertificateSignedResponse<'a> {
    /// Verifies every signer of `signed_data`, as [`CertificateSignedRequest::verify`] does.
    ///
    /// # Errors
    /// Those of [`CertificateSignedRequest::verify`], for content that is not a `PKIResponse`.
    pub fn verify<P, F>(
        signed_data: &SignedData<'a>,
        certificates: &[Certificate<'_>],
        provider_for: F,
    ) -> Result<Self, CMCError>
    where
        P: ContentVerifierProvider,
        F: Fn(&SubjectPublicKeyInfo<'_>) -> Result<P, PKIXError>,
    {
        let content = content_of(&signed_data.encap_content_info, &ID_CCT_PKI_RESPONSE)?;
        verify_signers(signed_data, certificates, provider_for)?;
        Ok(CertificateSignedResponse { content })
    }

    /// The encoding of the `PKIResponse`, for a message that
    /// [`pki_response`](Self::pki_response) refuses.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// The response.
    ///
    /// # Errors
    /// Those of [`PKIResponse::from_ber_with`].
    pub fn pki_response(&self) -> Result<PKIResponse<'a>, CMCError> {
        PKIResponse::from_ber_with(self.content, &Config::BER)
    }
}

/// A Simple PKI Response (RFC 10002 Section 4.1): a signed-data that has certificates, and no
/// content and no signer.
///
/// **Nothing in it is authenticated**: anyone can make one. A client takes from it the
/// certificate that has its own public key and that validates to a trust anchor it already had,
/// and no certificate becomes one by being there. [`SignedDataBuilder::new_certificates_only`]
/// writes one.
pub struct SimplePKIResponse<'a> {
    signed_data: SignedData<'a>,
}

impl<'a> SimplePKIResponse<'a> {
    /// Takes `signed_data` as a Simple PKI Response.
    ///
    /// # Errors
    /// [`CMCError::NotCertsOnly`] if it has content, a content type other than `id-data` or a
    /// signer, and [`CMCError::NoCertificates`] if it has no X.509 certificate.
    pub fn from_signed_data(signed_data: SignedData<'a>) -> Result<Self, CMCError> {
        // RFC 5652 Section 5.2, of the "degenerate case": "the content type within the
        // EncapsulatedContentInfo value being "signed" MUST be id-data (as defined in Section
        // 4), and the content field of the EncapsulatedContentInfo value MUST be omitted."
        let info = &signed_data.encap_content_info;
        if info.e_content_type != ID_DATA
            || info.e_content.is_some()
            || signed_data.signers().next().is_some()
        {
            return Err(CMCError::NotCertsOnly);
        }
        if signed_data.certificates().next().is_none() {
            return Err(CMCError::NoCertificates);
        }
        Ok(SimplePKIResponse { signed_data })
    }

    /// The certificates, in the order the message has them: "Clients MUST NOT assume the
    /// certificates are in any order."
    pub fn unauthenticated_certificates(
        &self,
    ) -> impl Iterator<Item = Result<Certificate<'a>, CMSError>> + '_ {
        self.signed_data.certificates()
    }

    /// The one certificate for `key`, as [`SignedData::find_unvalidated_certificate_for_key`] gives
    /// it: for a client, the key it asked about.
    ///
    /// # Errors
    /// Those of [`SignedData::find_unvalidated_certificate_for_key`].
    pub fn find_unvalidated_certificate_for_key(
        &self,
        key: &SubjectPublicKeyInfo<'_>,
    ) -> Result<Option<Certificate<'a>>, CMSError> {
        self.signed_data.find_unvalidated_certificate_for_key(key)
    }

    /// The CRLs.
    pub fn unauthenticated_crls(
        &self,
    ) -> impl Iterator<Item = Result<CertificateList<'a>, CMSError>> + '_ {
        self.signed_data.crls()
    }
}

/// A builder over `pki_data`, the encoding of a [`PKIData`], with its one signer added: `signer`,
/// named by the issuer and serial number of `certificate`. `scratch` is as [`SignedDataBuilder`]
/// has it.
///
/// Two things are left to the caller. **No certificate is in the message**, not `certificate`
/// either: a server that does not have it needs
/// [`with_certificates`](SignedDataBuilder::with_certificates) on what this gives. And `signer`,
/// whose key may be in a device, is not checked to hold the key of `certificate`: with another key
/// the message does not verify.
///
/// For several signers, or signed attributes beside those that are always there, there is the
/// [`SignedDataBuilder`] itself, and for a request signed by the key it asks a certificate for
/// [`sign_with_requested_key`].
///
/// # Errors
/// Those of [`PKIData::from_ber_with`], for content that is no `PKIData` too, and of
/// [`SignedDataBuilder::add_signer`].
pub fn sign_pki_data<'a, 'b, S: ContentSigner>(
    pki_data: &'a [u8],
    certificate: &Certificate<'_>,
    signer: S,
    scratch: &'b mut [u8],
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    PKIData::from_ber_with(pki_data, &MADE_HERE)?;
    sign_as(pki_data, ID_CCT_PKI_DATA, certificate, signer, Scratch::Fixed(scratch))
}

/// [`sign_pki_data`] into a `Vec` that is lengthened as the signer needs: an empty one will do.
/// What it held is overwritten.
///
/// # Errors
/// Those of [`sign_pki_data`], less the scratch's.
#[cfg(feature = "alloc")]
pub fn sign_pki_data_vec_backed<'a, 'b, S: ContentSigner>(
    pki_data: &'a [u8],
    certificate: &Certificate<'_>,
    signer: S,
    scratch: &'b mut alloc::vec::Vec<u8>,
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    PKIData::from_ber_with(pki_data, &MADE_HERE)?;
    sign_as(pki_data, ID_CCT_PKI_DATA, certificate, signer, Scratch::Growing(scratch))
}

/// As [`sign_pki_data`] for `pki_response`, the encoding of a [`PKIResponse`]. The certificates
/// that were issued, and CRLs, go beside it with
/// [`with_certificates`](SignedDataBuilder::with_certificates) and
/// [`with_crls`](SignedDataBuilder::with_crls), and are not under the signature.
///
/// # Errors
/// Those of [`sign_pki_data`], for content that is no `PKIResponse`.
pub fn sign_pki_response<'a, 'b, S: ContentSigner>(
    pki_response: &'a [u8],
    certificate: &Certificate<'_>,
    signer: S,
    scratch: &'b mut [u8],
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    PKIResponse::from_ber_with(pki_response, &MADE_HERE)?;
    sign_as(pki_response, ID_CCT_PKI_RESPONSE, certificate, signer, Scratch::Fixed(scratch))
}

/// [`sign_pki_response`] into a `Vec`, as [`sign_pki_data_vec_backed`].
///
/// # Errors
/// Those of [`sign_pki_response`], less the scratch's.
#[cfg(feature = "alloc")]
pub fn sign_pki_response_vec_backed<'a, 'b, S: ContentSigner>(
    pki_response: &'a [u8],
    certificate: &Certificate<'_>,
    signer: S,
    scratch: &'b mut alloc::vec::Vec<u8>,
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    PKIResponse::from_ber_with(pki_response, &MADE_HERE)?;
    sign_as(pki_response, ID_CCT_PKI_RESPONSE, certificate, signer, Scratch::Growing(scratch))
}

/// What the caller's own message is read under before it is signed: its length is no concern.
pub(in crate::cmc) const MADE_HERE: Config = Config::BER.with_max_value_len(u64::MAX);

fn sign_as<'a, 'b, S: ContentSigner>(
    content: &'a [u8],
    content_type: OID<'static>,
    certificate: &Certificate<'_>,
    signer: S,
    scratch: Scratch<'b>,
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    let mut builder =
        SignedDataBuilder::<1>::over(content, scratch).with_content_type(content_type);
    builder.add_signer(&SignerIdentifier::from_certificate(certificate), signer)?;
    Ok(builder)
}

/// A builder over `pki_data`, the encoding of a [`PKIData`], with its one signer added: the key
/// that the request numbered `request` asks a certificate for, named by the subject key
/// identifier that request asks for (RFC 10002 Section 3.2). `signer` holds that key, and
/// `scratch` is as [`SignedDataBuilder`] has it.
///
/// What a server learns of the sender is what [`SelfSignedRequest`] says.
///
/// # Errors
/// [`CMCError::InvalidForCreation`] if `pki_data` has no such PKCS #10 or CRMF request,
/// [`CMCError::NoSubjectKeyIdentifier`] if the request does not ask for the extension,
/// [`CMCError::InvalidRequestExtensions`] if its extensions do not decode, and those of
/// [`PKIData::from_ber_with`] and [`SignedDataBuilder::add_signer_with_attributes`].
pub fn sign_with_requested_key<'a, 'b, S: ContentSigner>(
    pki_data: &'a [u8],
    request: BodyPartID,
    signer: S,
    attributes: &SignerAttributes<'_>,
    scratch: &'b mut [u8],
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    sign_over(pki_data, request, signer, attributes, Scratch::Fixed(scratch))
}

/// [`sign_with_requested_key`] into a `Vec` that is lengthened as the signer needs: an empty one
/// will do. What it held is overwritten.
///
/// # Errors
/// Those of [`sign_with_requested_key`], less the scratch's.
#[cfg(feature = "alloc")]
pub fn sign_with_requested_key_vec_backed<'a, 'b, S: ContentSigner>(
    pki_data: &'a [u8],
    request: BodyPartID,
    signer: S,
    attributes: &SignerAttributes<'_>,
    scratch: &'b mut alloc::vec::Vec<u8>,
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    sign_over(pki_data, request, signer, attributes, Scratch::Growing(scratch))
}

fn sign_over<'a, 'b, S: ContentSigner>(
    pki_data: &'a [u8],
    id: BodyPartID,
    signer: S,
    attributes: &SignerAttributes<'_>,
    scratch: Scratch<'b>,
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    let message = PKIData::from_ber_with(pki_data, &MADE_HERE)?;
    let mut key = None;
    for request in message.req_sequence.value.iter() {
        let request = request?;
        if request.body_part_id()? == id {
            key = requested_key(&request)?;
            break;
        }
    }
    let Some(RequestedKey { identifier, .. }) = key else {
        return Err(CMCError::InvalidForCreation(
            "the signer's request is not a PKCS #10 or CRMF request of the message",
        ));
    };
    let sid =
        SignerIdentifier::SubjectKeyIdentifier(identifier.ok_or(CMCError::NoSubjectKeyIdentifier)?);
    let mut builder =
        SignedDataBuilder::<1>::over(pki_data, scratch).with_content_type(ID_CCT_PKI_DATA);
    builder.add_signer_with_attributes(&sid, signer, attributes)?;
    Ok(builder)
}

/// A builder over `pki_data`, the encoding of a [`PKIData`], that says in place of a signature that
/// there is none (RFC 10002 Appendix C.1), for the request numbered `request`, whose key cannot
/// sign and whose subject key identifier names it. `scratch` is as [`SignedDataBuilder`] has it.
///
/// A client that has any key that can sign signs with that, even for a request about one that
/// cannot: what a server learns from this message is what [`NoSignatureRequest`] says, nothing.
///
/// # Errors
/// Those of [`sign_with_requested_key`].
#[cfg(feature = "digest")]
pub fn pki_data_without_signature<'a, 'b>(
    pki_data: &'a [u8],
    request: BodyPartID,
    attributes: &SignerAttributes<'_>,
    scratch: &'b mut [u8],
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    let signer = NoSignatureSigner::default();
    sign_over(pki_data, request, signer, attributes, Scratch::Fixed(scratch))
}

/// [`pki_data_without_signature`] into a `Vec`, as [`sign_with_requested_key_vec_backed`].
///
/// # Errors
/// Those of [`pki_data_without_signature`], less the scratch's.
#[cfg(all(feature = "alloc", feature = "digest"))]
pub fn pki_data_without_signature_vec_backed<'a, 'b>(
    pki_data: &'a [u8],
    request: BodyPartID,
    attributes: &SignerAttributes<'_>,
    scratch: &'b mut alloc::vec::Vec<u8>,
) -> Result<SignedDataBuilder<'a, 'b, 1>, CMCError> {
    let signer = NoSignatureSigner::default();
    sign_over(pki_data, request, signer, attributes, Scratch::Growing(scratch))
}

impl<'a> CMCUnsignedData<'a> {
    /// The values of the CMC Unsigned Data attribute of `signed_data`'s signers, none if they do
    /// not have it. No signature covers them, verified or not.
    ///
    /// # Errors
    /// [`CMCError::UnsignedData`] if a signer has the attribute twice or without a value, or the
    /// signers do not all have the same values in the same order, and [`CMCError::ASN1`] if one
    /// does not decode.
    pub fn in_signed_data(
        signed_data: &SignedData<'a>,
    ) -> Result<impl Iterator<Item = Result<Self, CMCError>> + use<'a>, CMCError> {
        let mut first: Option<Option<Attribute<'a>>> = None;
        for signer in signed_data.signers() {
            let signer = signer?;
            let attribute = unsigned_data(signer.unsigned_attrs.iter().flat_map(|set| set.iter()))?;
            match &first {
                None => first = Some(attribute),
                Some(first) => {
                    if !values(first.clone()).eq(values(attribute)) {
                        return Err(CMCError::UnsignedData);
                    }
                }
            }
        }
        Ok(values(first.flatten()))
    }

    /// The values of the CMC Unsigned Data attribute of `authenticated_data`, none if it does
    /// not have it. No MAC covers them, verified or not.
    ///
    /// # Errors
    /// Those of [`in_signed_data`](Self::in_signed_data).
    pub fn in_authenticated_data(
        authenticated_data: &AuthenticatedData<'a>,
    ) -> Result<impl Iterator<Item = Result<Self, CMCError>> + use<'a>, CMCError> {
        let attributes = authenticated_data.unauth_attrs.iter().flat_map(|set| set.iter());
        Ok(values(unsigned_data(attributes)?))
    }
}

/// The one CMC Unsigned Data attribute among `attributes` (RFC 10002 Section 3.2.3: "There MUST
/// be at most one", with "any number of values greater than zero").
fn unsigned_data<'a>(
    attributes: impl Iterator<Item = Result<Attribute<'a>, crate::asn1::Error>>,
) -> Result<Option<Attribute<'a>>, CMCError> {
    let mut found = None;
    for attribute in attributes {
        let attribute = attribute?;
        if attribute.attr_type != ID_AA_CMC_UNSIGNED_DATA {
            continue;
        }
        if found.is_some() || attribute.attr_values.iter().next().is_none() {
            return Err(CMCError::UnsignedData);
        }
        found = Some(attribute);
    }
    Ok(found)
}

fn values<'a>(
    attribute: Option<Attribute<'a>>,
) -> impl Iterator<Item = Result<CMCUnsignedData<'a>, CMCError>> + use<'a> {
    attribute
        .into_iter()
        .flat_map(|attribute| attribute.attr_values.iter())
        .map(|value| Ok(value?.decode_as::<CMCUnsignedData<'a>>(&Config::BER)?))
}

/// The content of `info`, which is to be of type `content_type`.
pub(in crate::cmc) fn content_of<'a>(
    info: &EncapsulatedContentInfo<'a>,
    content_type: &OID<'_>,
) -> Result<&'a [u8], CMCError> {
    if info.e_content_type != *content_type {
        return Err(CMCError::ContentType);
    }
    match &info.e_content {
        Some(content) => Ok(content.as_bytes()),
        None => Err(CMSError::NoEncapsulatedContent.into()),
    }
}

/// The number of signers, counted before a signature or a certificate is worked on.
fn signer_count(signed_data: &SignedData<'_>) -> Result<usize, CMCError> {
    let signers = signed_data.signers().take(MAX_SIGNERS + 1).count();
    if signers > MAX_SIGNERS { Err(CMCError::TooManySigners) } else { Ok(signers) }
}

/// RFC 10002 Section 3.2.1.3.4: "As part of processing a PKI Request/Response, the signature(s)
/// MUST be verified."
fn verify_signers<P, F>(
    signed_data: &SignedData<'_>,
    certificates: &[Certificate<'_>],
    provider_for: F,
) -> Result<(), CMCError>
where
    P: ContentVerifierProvider,
    F: Fn(&SubjectPublicKeyInfo<'_>) -> Result<P, PKIXError>,
{
    let signers = signer_count(signed_data)?;
    if signers == 0 || signers != certificates.len() {
        return Err(CMCError::SignerCount);
    }
    for certificate in certificates {
        let mut signed = false;
        for signer in signed_data.signers() {
            signed |= names(&signer?.sid, certificate)?;
        }
        if !signed {
            return Err(CMCError::SignerCertificateMismatch);
        }
    }
    for signer in signed_data.signers() {
        let signer = signer?;
        let mut key: Option<&SubjectPublicKeyInfo<'_>> = None;
        for certificate in certificates {
            if names(&signer.sid, certificate)? {
                let its_key = &certificate.tbs().subject_public_key_info;
                // Of two keys under one identifier only one can have signed.
                if *key.get_or_insert(its_key) != its_key {
                    return Err(CMCError::SignerCertificateMismatch);
                }
            }
        }
        let provider = provider_for(key.ok_or(CMCError::SignerCertificateMismatch)?)?;
        signed_data.verify_signer(&signer, &provider)?;
    }
    Ok(())
}

/// Whether `sid` names `certificate`.
fn names(sid: &SignerIdentifier<'_>, certificate: &Certificate<'_>) -> Result<bool, CMSError> {
    Ok(match sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => {
            *sid == SignerIdentifier::from_certificate(certificate)
        }
        SignerIdentifier::SubjectKeyIdentifier(_) => {
            SignerIdentifier::from_certificate_key_identifier(certificate)?
                .is_some_and(|by_key| by_key == *sid)
        }
    })
}

/// The content of `signed_data`, its one signer, and the request in it that asks for the signer's
/// subject key identifier, with the key that is for: RFC 10002 Section 3.2 for a message under a
/// requested key. Nothing is verified.
// Inlined, since what it gives is over a kilobyte and moved by each caller that is not.
#[inline]
#[allow(clippy::type_complexity)]
fn signer_by_request<'a>(
    signed_data: &SignedData<'a>,
) -> Result<(&'a [u8], SignerInfo<'a>, TaggedRequest<'a>, SubjectPublicKeyInfo<'a>), CMCError> {
    let content = content_of(&signed_data.encap_content_info, &ID_CCT_PKI_DATA)?;
    // "If the request key is used for signing, there MUST be only one SignerInfo in the
    // SignedData."
    let mut signers = signed_data.signers();
    let (Some(signer), None) = (signers.next(), signers.next()) else {
        return Err(CMCError::SignerCount);
    };
    let signer = signer?;
    // "2. The subjectKeyIdentifier form of the signerIdentifier in SignerInfo MUST be used."
    let SignerIdentifier::SubjectKeyIdentifier(named) = &signer.sid else {
        return Err(CMCError::SignerNotByKeyIdentifier);
    };
    let pki_data = PKIData::from_ber_allow_any_body_part_id(content, &Config::BER)?;
    let (mut any_key, mut any_identifier) = (false, false);
    let mut found: Option<(TaggedRequest<'a>, SubjectPublicKeyInfo<'a>)> = None;
    for request in pki_data.req_sequence.value.iter() {
        let request = request?;
        let Some(RequestedKey { key, identifier }) = requested_key(&request)? else { continue };
        any_key = true;
        let Some(identifier) = identifier else { continue };
        any_identifier = true;
        // "3. The value of the subjectKeyIdentifier form of SignerInfo MUST be the Subject
        // Key Identifier specified in the corresponding certification request."
        if identifier != *named {
            continue;
        }
        match &found {
            None => found = Some((request, key)),
            Some((_, first)) if *first == key => {}
            Some(_) => return Err(CMCError::AmbiguousSigner),
        }
    }
    let Some((signing_request, key)) = found else {
        return Err(if any_key && !any_identifier {
            CMCError::NoSubjectKeyIdentifier
        } else {
            CMCError::NoRequestForSigner
        });
    };
    Ok((content, signer, signing_request, key))
}

/// What a certification request asks a certificate for.
pub(in crate::cmc) struct RequestedKey<'a> {
    pub(in crate::cmc) key: SubjectPublicKeyInfo<'a>,
    /// The subject key identifier, if it asks for one.
    pub(in crate::cmc) identifier: Option<OctetString<'a>>,
}

/// The key `request` asks a certificate for, if it is a PKCS #10 or CRMF request that has one.
pub(in crate::cmc) fn requested_key<'a>(
    request: &TaggedRequest<'a>,
) -> Result<Option<RequestedKey<'a>>, CMCError> {
    let (key, extensions) = match request {
        TaggedRequest::tcr(request) => {
            let info = request.certification_request.info();
            (info.subject_pk_info.clone(), info.extension_request())
        }
        TaggedRequest::crm(request) => {
            let template = request.cert_template();
            let Some(key) = template.public_key.clone() else { return Ok(None) };
            (key, Ok(template.extensions.clone()))
        }
        TaggedRequest::orm(_) => return Ok(None),
    };
    let identifier = extensions.and_then(|extensions| match extensions {
        Some(extensions) => extensions.subject_key_identifier(),
        None => Ok(None),
    });
    match identifier {
        Ok(identifier) => Ok(Some(RequestedKey { key, identifier })),
        Err(e) => Err(CMCError::InvalidRequestExtensions(request.body_part_id()?, e)),
    }
}

impl core::fmt::Debug for CertificateSignedRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CertificateSignedRequest(<{} octets>)", self.content.len())
    }
}

impl core::fmt::Debug for SelfSignedRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SelfSignedRequest(<{} octets>)", self.content.len())
    }
}

impl core::fmt::Debug for NoSignatureRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NoSignatureRequest(<{} octets>)", self.content.len())
    }
}

impl core::fmt::Debug for UnsignedRevocationRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UnsignedRevocationRequest(<{} octets>)", self.content.len())
    }
}

impl core::fmt::Debug for CertificateSignedResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CertificateSignedResponse(<{} octets>)", self.content.len())
    }
}

impl core::fmt::Debug for SimplePKIResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SimplePKIResponse(<{} certificates>)", self.signed_data.certificates().count())
    }
}
