//! The authenticated-data content type, RFC 5652 Section 9: the decoded type and, with
//! the `mac` feature, verifying one and `AuthenticatedDataBuilder`. The recipients are
//! those of enveloped-data.

#[cfg(feature = "mac")]
use bouncycastle_core::errors::SymmetricCipherError;
#[cfg(feature = "mac")]
use bouncycastle_core::traits::RNG;

#[cfg(feature = "mac")]
use crate::PKIXError;
#[cfg(feature = "mac")]
use crate::any_digest::AnyDigest;
#[cfg(feature = "mac")]
use crate::asn1::{
    Any, Encode, EncodeValue, Error, ErrorKind, FixedTag, Implicit, OID, Writer, encode_to_slice,
};
use crate::asn1::{Asn1, OctetString, SetOf, SetOfIter, SliceReader, Tag};
#[cfg(feature = "mac")]
use crate::operator::mac::{
    HMACInputVerifierProvider, InputMACVerifier, InputMACVerifierProvider, MAX_MAC_LEN,
    OutputMACCalculator, names_hmac_sha1,
};
#[cfg(feature = "mac")]
use crate::operator::oid::{ID_SHA1, ID_SHAKE128, ID_SHAKE256};
#[cfg(feature = "pbe")]
use crate::operator::pbe::PasswordKeyWrapper;
#[cfg(feature = "mac")]
use crate::operator::{
    KEMKeyWrapper, KeyAgreeKeyWrapper, KeyWrapper, MAX_DIGEST_LEN, zeroized_on_error,
};
#[cfg(feature = "mac")]
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;
#[cfg(feature = "mac")]
use crate::x509::{AlgorithmParameters, Certificate, CertificateList};

#[cfg(feature = "mac")]
use crate::cms::create::{
    AlgorithmProtection, Attribute as AttributeOut, AttributeList, AttributeSet, EncodedAttribute,
    ProtectedAlgorithm,
};
#[cfg(feature = "mac")]
use crate::cms::enveloped_data::{ContentInfoOut, OriginatorInfoOut, RawSet, Recipients};
use crate::cms::enveloped_data::{OriginatorInfo, RecipientIdentifier, RecipientInfo};
use crate::cms::error::CMSError;
use crate::cms::oid::ID_CT_AUTH_DATA;
#[cfg(feature = "mac")]
use crate::cms::oid::{
    ID_AA_CMS_ALGORITHM_PROTECTION, ID_CONTENT_TYPE, ID_COUNTERSIGNATURE, ID_DATA,
    ID_MESSAGE_DIGEST,
};
#[cfg(feature = "mac")]
use crate::cms::recipient::RecipientKeyUnwrapper;
use crate::cms::recipient::{Recipient, password_recipients, recipient_for, recipient_for_kek};
use crate::cms::signed_data::{
    Attribute, ContentInfo, EncapsulatedContentInfo, ORDER_KEPT, SignedAttributes,
};
#[cfg(feature = "mac")]
use crate::cms::verify::{algorithm_protection, same_algorithm};

impl<'a> ContentInfo<'a> {
    /// The content as authenticated-data.
    ///
    /// # Errors
    /// [`CMSError::NotAuthenticatedData`] if `contentType` is not `id-ct-authData`,
    /// [`CMSError::ASN1`] if the content is not an `AuthenticatedData`.
    pub fn authenticated_data(&self) -> Result<AuthenticatedData<'a>, CMSError> {
        if self.content_type != ID_CT_AUTH_DATA {
            return Err(CMSError::NotAuthenticatedData);
        }
        let mut reader =
            SliceReader::with_base(self.content.raw(), self.content.header().offset(), &ORDER_KEPT);
        let authenticated_data = reader.read::<AuthenticatedData<'a>>()?;
        reader.finish()?;
        Ok(authenticated_data)
    }
}

impl<'a> AuthenticatedData<'a> {
    /// Decodes an `AuthenticatedData` that is not in a `ContentInfo`, the whole of `ber`.
    /// `scratch` is as [`ContentInfo::from_ber`] has it.
    ///
    /// # Errors
    /// As [`ContentInfo::from_ber`].
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, CMSError> {
        use crate::asn1::NO_IMPLICIT_STRINGS;
        use crate::asn1::codec::Identifier;
        use crate::cms::signed_data::bare_from_ber;
        fn auth_attributes(path: &[Identifier]) -> bool {
            let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
            let two = Identifier { tag: Tag::context(2), constructed: true };
            path == [sequence, two]
        }
        bare_from_ber(ber, scratch, NO_IMPLICIT_STRINGS, &auth_attributes)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length the value needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, CMSError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }
}

/// `AuthenticatedData ::= SEQUENCE { version CMSVersion, originatorInfo [0] IMPLICIT
/// OriginatorInfo OPTIONAL, recipientInfos RecipientInfos, macAlgorithm
/// MessageAuthenticationCodeAlgorithm, digestAlgorithm [1] DigestAlgorithmIdentifier
/// OPTIONAL, encapContentInfo EncapsulatedContentInfo, authAttrs [2] IMPLICIT AuthAttributes
/// OPTIONAL, mac MessageAuthenticationCode, unauthAttrs [3] IMPLICIT UnauthAttributes
/// OPTIONAL }` (RFC 5652 Section 9.1, in a module of IMPLICIT TAGS).
///
/// What decides the input of the MAC is checked as the value is read, a value that breaks
/// it being
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated):
/// "If the digestAlgorithm field is present, then the authAttrs field MUST also be
/// present", as the other way about. The version is not held to what Section 9.1 derives
/// from `originatorInfo`, as an enveloped-data's is not: nothing authenticates either.
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = fields_agree)]
pub struct AuthenticatedData<'a> {
    /// The syntax version.
    #[asn1(constraint = "0..5")]
    pub version: u8,
    /// The originator's certificates and CRLs.
    #[asn1(implicit = 0)]
    pub originator_info: Option<OriginatorInfo<'a>>,
    /// The per-recipient information: "There MUST be at least one element".
    pub recipient_infos: SetOf<'a, RecipientInfo<'a>>,
    /// The message authentication code algorithm, with its parameters.
    pub mac_algorithm: AlgorithmIdentifier<'a>,
    /// The algorithm the content is digested with for the message-digest attribute,
    /// present when the authenticated attributes are.
    #[asn1(implicit = 1)]
    pub digest_algorithm: Option<AlgorithmIdentifier<'a>>,
    /// The authenticated content, or its type alone when the content is held elsewhere.
    pub encap_content_info: EncapsulatedContentInfo<'a>,
    /// The authenticated attributes: `AuthAttributes ::= SET SIZE (1..MAX) OF Attribute`,
    /// the type signed attributes have, kept with its content octets since the MAC is over
    /// them.
    #[asn1(implicit = 2)]
    pub auth_attrs: Option<SignedAttributes<'a>>,
    /// The message authentication code.
    pub mac: OctetString<'a>,
    /// The attributes that are not authenticated.
    #[asn1(implicit = 3)]
    pub unauth_attrs: Option<SetOf<'a, Attribute<'a>>>,
}

fn fields_agree(data: &AuthenticatedData<'_>) -> bool {
    data.digest_algorithm.is_some() == data.auth_attrs.is_some()
}

impl<'a> AuthenticatedData<'a> {
    /// The content as the message carries it, which nothing has authenticated: `verify`,
    /// with the `mac` feature, returns it once the MAC has verified. `None` when it is
    /// held elsewhere.
    pub fn content(&self) -> Option<&'a [u8]> {
        self.encap_content_info.e_content.as_ref().map(|content| content.as_bytes())
    }

    /// The recipients, in order.
    pub fn recipients(&self) -> SetOfIter<'a, RecipientInfo<'a>> {
        self.recipient_infos.iter()
    }

    /// The password recipients, in order, as
    /// [`EnvelopedData::password_recipients`](crate::cms::EnvelopedData::password_recipients)
    /// has them.
    pub fn password_recipients(&self) -> impl Iterator<Item = Result<Recipient<'a>, CMSError>> {
        password_recipients(self.recipients())
    }

    /// The entry for the recipient whose certificate `rid` names, whatever its kind.
    ///
    /// # Errors
    /// [`CMSError::NoRecipient`] if there is none, and [`CMSError::ASN1`] if an entry is
    /// malformed.
    pub fn recipient_for(&self, rid: &RecipientIdentifier<'_>) -> Result<Recipient<'a>, CMSError> {
        recipient_for(self.recipients(), rid)
    }

    /// The entry for the key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// [`CMSError::NoRecipient`] if there is none, and [`CMSError::ASN1`] if an entry is
    /// malformed.
    pub fn recipient_for_kek(&self, key_identifier: &[u8]) -> Result<Recipient<'a>, CMSError> {
        recipient_for_kek(self.recipients(), key_identifier)
    }
}

#[cfg(feature = "mac")]
impl<'a> AuthenticatedData<'a> {
    /// Verifies the message as `recipient`, found by [`recipient_for`](Self::recipient_for)
    /// or [`recipient_for_kek`](Self::recipient_for_kek), and returns its content, which is
    /// authentic only when this returns it: the message-authentication key is recovered
    /// with `unwrapper`, which is of the entry's kind, and a verifier for `macAlgorithm` is
    /// taken from `provider`.
    ///
    /// With authenticated attributes (RFC 5652 Section 9.3): the content-type attribute
    /// must be the content's type, the message-digest attribute the digest of the content
    /// under `digestAlgorithm`, recomputed here, and the MAC is checked over the DER
    /// encoding of the attributes under the `SET` tag (Section 9.2): their DER form if
    /// the message has them in another encoding, and failing that, for a provider that
    /// [accepts it](InputMACVerifierProvider::accepts_authenticated_as_read), the encoding
    /// they have. A CMS algorithm protection attribute among them (RFC 6211) must name the
    /// message's `digestAlgorithm` and `macAlgorithm`. Without them, which only `id-data`
    /// content may be, the MAC is checked over the content.
    ///
    /// The digest is SHA-224, SHA-256, SHA-384, SHA-512 or one of the three SHA-3 hashes
    /// of those lengths, named with absent or NULL parameters; and SHA-1 where the MAC is
    /// HMAC with SHA-1 and the provider
    /// [allows it](HMACInputVerifierProvider::allow_hmac_with_sha1), for older peers. The
    /// attributes then tie the MAC to the content only as far as SHA-1 resists collisions:
    /// where another party chooses content the sender authenticates, a second content
    /// with the same digest verifies under the same MAC.
    ///
    /// Every holder of the message-authentication key can make such a message, each
    /// recipient among them: a MAC that verifies says the message is from one of them.
    ///
    /// # Errors
    /// [`CMSError::NoEncapsulatedContent`] if the content is held elsewhere, for which
    /// [`verify_detached_with`](Self::verify_detached_with) is the call;
    /// [`CMSError::UnsupportedRecipient`], [`CMSError::NoAuthenticatedAttributes`],
    /// [`CMSError::ContentTypeMismatch`], [`CMSError::DigestAlgorithmMismatch`],
    /// [`CMSError::MessageDigestMismatch`], [`CMSError::AlgorithmProtectionMismatch`] and
    /// the attribute errors of [`SignedAttributes`]; [`CMSError::ASN1`] with
    /// `ConstraintViolated` for a value made with one of `digest_algorithm` and
    /// `auth_attrs` and not the other; and [`CMSError::PKIX`] with the
    /// unwrapper's refusal, with [`PKIXError::AlgorithmMismatch`] for a MAC algorithm the
    /// provider does not serve, and with [`PKIXError::MAC`] if the MAC does not verify.
    pub fn verify_with<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<&'a [u8], CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputMACVerifierProvider,
    {
        let content = self.content().ok_or(CMSError::NoEncapsulatedContent)?;
        self.verify_content(content, recipient, unwrapper, provider)?;
        Ok(content)
    }

    /// [`verify_with`](Self::verify_with) with the MAC algorithms of
    /// [`HMACInputVerifierProvider::new`], which HMAC with SHA-1 is not among.
    ///
    /// # Errors
    /// As [`verify_with`](Self::verify_with).
    pub fn verify<U, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
    ) -> Result<&'a [u8], CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.verify_with(recipient, unwrapper, &HMACInputVerifierProvider::new())
    }

    /// Verifies the message as `recipient` over `content` held outside it, as
    /// [`verify_with`](Self::verify_with) does over the content a message carries.
    ///
    /// # Errors
    /// [`CMSError::ContentNotDetached`] if the message carries its content, and otherwise
    /// as [`verify_with`](Self::verify_with).
    pub fn verify_detached_with<U, P, Kind>(
        &self,
        content: &[u8],
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<(), CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputMACVerifierProvider,
    {
        if self.content().is_some() {
            return Err(CMSError::ContentNotDetached);
        }
        self.verify_content(content, recipient, unwrapper, provider)
    }

    /// [`verify_detached_with`](Self::verify_detached_with) with the MAC algorithms of
    /// [`HMACInputVerifierProvider`].
    ///
    /// # Errors
    /// As [`verify_detached_with`](Self::verify_detached_with).
    pub fn verify_detached<U, Kind>(
        &self,
        content: &[u8],
        recipient: &Recipient<'_>,
        unwrapper: &U,
    ) -> Result<(), CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.verify_detached_with(content, recipient, unwrapper, &HMACInputVerifierProvider::new())
    }

    fn verify_content<U, P, Kind>(
        &self,
        content: &[u8],
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<(), CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputMACVerifierProvider,
    {
        let e_content_type = &self.encap_content_info.e_content_type;
        let authenticated = match (&self.auth_attrs, &self.digest_algorithm) {
            (Some(attributes), Some(digest_algorithm)) => {
                check_attributes(
                    attributes, e_content_type, digest_algorithm, &self.mac_algorithm,
                )?;
                let mut digest = [0u8; MAX_DIGEST_LEN];
                let mut hash = content_digest_for(provider, &self.mac_algorithm, digest_algorithm)?;
                hash.do_update(content);
                let len = hash.digest_out(&mut digest);
                check_message_digest(attributes, digest.get(..len).unwrap_or(&[]))?;
                Authenticated::Attributes(attributes)
            }
            (None, None) => {
                check_no_attributes(e_content_type)?;
                Authenticated::Content(content)
            }
            // One without the other, which is not read and can only have been put together
            // by hand.
            _ => return Err(Error::new(ErrorKind::ConstraintViolated, 0).into()),
        };
        let (algorithm, mac) = (&self.mac_algorithm, self.mac.as_bytes());
        unwrapper.content_key(
            recipient,
            |key| key_taken(provider, algorithm, key),
            |key| verify_mac(provider, algorithm, key, &authenticated, mac),
        )
    }
}

/// What the MAC is over (RFC 5652 Section 9.2).
#[cfg(feature = "mac")]
enum Authenticated<'m, 'a> {
    /// "the input to the MAC calculation process is the value of the encapContentInfo
    /// eContent OCTET STRING".
    Content(&'m [u8]),
    /// "the input to the MAC calculation process is the DER encoding of authAttrs".
    Attributes(&'m SignedAttributes<'a>),
}

/// A password recipient's question of whether `key` is one the MAC takes: RFC 3211 Section
/// 2.3.2 has a key of a length the algorithm does not take as a wrong password, which is
/// reported as a cipher's refusal is.
#[cfg(feature = "mac")]
pub(in crate::cms) fn key_taken<P: InputMACVerifierProvider>(
    provider: &P,
    algorithm: &AlgorithmIdentifier<'_>,
    key: &[u8],
) -> Result<(), PKIXError> {
    match provider.get(algorithm, key) {
        Ok(_) => Ok(()),
        Err(PKIXError::NotAcceptedByPolicy) => {
            Err(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed))
        }
        Err(e) => Err(e),
    }
}

/// Section 9.1: "The authAttrs structure is optional, but it MUST be present if the
/// content type of the EncapsulatedContentInfo value being authenticated is not id-data."
#[cfg(feature = "mac")]
pub(in crate::cms) fn check_no_attributes(e_content_type: &OID<'_>) -> Result<(), CMSError> {
    if *e_content_type == ID_DATA { Ok(()) } else { Err(CMSError::NoAuthenticatedAttributes) }
}

/// What Section 9.3 and RFC 6211 Section 3.2 ask of authenticated attributes before the
/// content is seen: "the content-type attribute value MUST match the AuthenticatedData
/// encapContentInfo eContentType value", there is one message-digest attribute, and of an
/// algorithm protection attribute, "The AuthenticatedData.digestAlgorithm field MUST be
/// compared to the digestAlgorithm field in the attribute. If the fields are not same
/// (modulo encoding), then authentication MUST fail", with the same of `macAlgorithm`.
#[cfg(feature = "mac")]
pub(in crate::cms) fn check_attributes(
    attributes: &SignedAttributes<'_>,
    e_content_type: &OID<'_>,
    digest_algorithm: &AlgorithmIdentifier<'_>,
    mac_algorithm: &AlgorithmIdentifier<'_>,
) -> Result<(), CMSError> {
    if attributes.content_type()? != *e_content_type {
        return Err(CMSError::ContentTypeMismatch);
    }
    attributes.message_digest()?;
    let Some(protection) = algorithm_protection(attributes)? else { return Ok(()) };
    let same = match (&protection.signature_algorithm, &protection.mac_algorithm) {
        (None, Some(protected)) => {
            same_algorithm(&protection.digest_algorithm, digest_algorithm)
                && same_algorithm(protected, mac_algorithm)
        }
        _ => false,
    };
    if same { Ok(()) } else { Err(CMSError::AlgorithmProtectionMismatch) }
}

/// Section 9.3: "the content message digest value calculated by the recipient MUST be the
/// same as the message digest value included in the authAttrs message-digest attribute".
#[cfg(feature = "mac")]
pub(in crate::cms) fn check_message_digest(
    attributes: &SignedAttributes<'_>,
    digest: &[u8],
) -> Result<(), CMSError> {
    if attributes.message_digest()?.as_bytes() == digest {
        Ok(())
    } else {
        Err(CMSError::MessageDigestMismatch)
    }
}

/// The hash a message's `digestAlgorithm` names, for its content. SHA-1 is taken only
/// where `sha1` says so: beside HMAC with SHA-1, which is what an older peer sends with
/// it, for a provider that allows that MAC.
///
/// # Errors
/// [`CMSError::DigestAlgorithmMismatch`] for SHA-1 otherwise, a SHAKE or a hash that is
/// none of the library's, and for parameters that are neither absent nor NULL.
#[cfg(feature = "mac")]
pub(in crate::cms) fn content_digest(
    algorithm: &AlgorithmIdentifier<'_>,
    sha1: bool,
) -> Result<AnyDigest, CMSError> {
    let parameters_ok = matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_)));
    let refused = |digest: &AnyDigest| {
        digest.is(&ID_SHAKE128) || digest.is(&ID_SHAKE256) || (digest.is(&ID_SHA1) && !sha1)
    };
    match AnyDigest::new(&algorithm.algorithm) {
        Some(digest) if parameters_ok && !refused(&digest) => Ok(digest),
        _ => Err(CMSError::DigestAlgorithmMismatch),
    }
}

/// [`content_digest`] for a message under `mac_algorithm` read with `provider`, which is
/// asked whether SHA-1 is taken beside that MAC. A message under HMAC with SHA-1 is not
/// digested for a provider that does not take SHA-1 with it, and is refused as its MAC
/// would be.
///
/// # Errors
/// [`PKIXError::AlgorithmMismatch`] for that message, and otherwise as [`content_digest`].
#[cfg(feature = "mac")]
pub(in crate::cms) fn content_digest_for<P: InputMACVerifierProvider>(
    provider: &P,
    mac_algorithm: &AlgorithmIdentifier<'_>,
    digest_algorithm: &AlgorithmIdentifier<'_>,
) -> Result<AnyDigest, CMSError> {
    let sha1 = provider.accepts_sha1_content_digest(mac_algorithm);
    if !sha1 && digest_algorithm.algorithm == ID_SHA1 && names_hmac_sha1(mac_algorithm) {
        return Err(PKIXError::AlgorithmMismatch.into());
    }
    content_digest(digest_algorithm, sha1)
}

/// What a builder holds its calculator's MAC algorithm to, so that it writes no message
/// [`HMACInputVerifierProvider::new`] refuses for its algorithm: not HMAC with SHA-1,
/// under either of its names.
///
/// # Errors
/// [`PKIXError::AlgorithmMismatch`] for HMAC with SHA-1.
#[cfg(feature = "mac")]
pub(in crate::cms) fn check_written_mac(
    mac_algorithm: &AlgorithmIdentifier<'_>,
) -> Result<(), CMSError> {
    if names_hmac_sha1(mac_algorithm) {
        return Err(PKIXError::AlgorithmMismatch.into());
    }
    Ok(())
}

/// Checks `mac` under `key` over what was authenticated.
#[cfg(feature = "mac")]
fn verify_mac<P: InputMACVerifierProvider>(
    provider: &P,
    algorithm: &AlgorithmIdentifier<'_>,
    key: &[u8],
    authenticated: &Authenticated<'_, '_>,
    mac: &[u8],
) -> Result<(), CMSError> {
    let mut verifier = provider.get(algorithm, key)?;
    let attributes = match authenticated {
        Authenticated::Content(content) => {
            verifier.do_update(content);
            return Ok(verifier.do_verify_final(mac)?);
        }
        Authenticated::Attributes(attributes) => attributes,
    };
    // Section 9.2: "The IMPLICIT [2] tag in the authAttrs field is not used for the DER
    // encoding, rather an EXPLICIT SET OF tag is used."
    attributes.write_der_for_signature(&mut |piece| verifier.do_update(piece))?;
    match verifier.do_verify_final(mac) {
        Err(_) if !attributes.is_der_as_read() && provider.accepts_authenticated_as_read() => {
            // A sender that wrote another encoding and authenticated that.
            let mut verifier = provider.get(algorithm, key)?;
            for piece in attributes.as_read_for_signature() {
                verifier.do_update(piece);
            }
            Ok(verifier.do_verify_final(mac)?)
        }
        result => Ok(result?),
    }
}

/// The attributes an authenticated-data message carries, given to
/// [`AuthenticatedDataBuilder::with_attributes`]. With them the message has authenticated
/// attributes: content-type and message-digest, which Section 9.2 requires of them, the
/// CMS algorithm protection (RFC 6211), an authenticated copy of the message's digest and
/// MAC algorithm identifiers, unless
/// [`without_algorithm_protection`](Self::without_algorithm_protection) is called, and the
/// caller's.
///
/// Each attribute has one value, and both sets are written in DER order. The caller's
/// attributes are refused ([`CMSError::RefusedAttribute`]) where the builder writes the
/// type itself, where a type is given twice, and where the three types named are given
/// as unauthenticated or a countersignature, which is a signer's (RFC 5652 Section 11.4),
/// as either.
#[cfg(feature = "mac")]
#[derive(Clone, Debug)]
pub struct AuthenticatedAttributes<'a> {
    pub(in crate::cms) authenticated: &'a [EncodedAttribute<'a>],
    pub(in crate::cms) unauthenticated: &'a [EncodedAttribute<'a>],
    pub(in crate::cms) algorithm_protection: bool,
}

#[cfg(feature = "mac")]
impl Default for AuthenticatedAttributes<'_> {
    /// As [`new`](Self::new).
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "mac")]
impl<'a> AuthenticatedAttributes<'a> {
    /// The most attributes [`with_authenticated`](Self::with_authenticated) takes, and
    /// [`with_unauthenticated`](Self::with_unauthenticated).
    pub const MAX_ATTRIBUTES: usize = 8;

    /// The three authenticated attributes a message has unless told otherwise:
    /// content-type, message-digest and the CMS algorithm protection.
    pub const fn new() -> Self {
        AuthenticatedAttributes {
            authenticated: &[],
            unauthenticated: &[],
            algorithm_protection: true,
        }
    }

    /// Leaves out the CMS algorithm protection attribute (RFC 6211), for a recipient that
    /// refuses an authenticated attribute it does not know. Nothing the MAC covers then
    /// names the message's digest and MAC algorithm identifiers.
    pub fn without_algorithm_protection(mut self) -> Self {
        self.algorithm_protection = false;
        self
    }

    /// Authenticated attributes of the caller's, at most
    /// [`MAX_ATTRIBUTES`](Self::MAX_ATTRIBUTES).
    pub fn with_authenticated(mut self, attributes: &'a [EncodedAttribute<'a>]) -> Self {
        self.authenticated = attributes;
        self
    }

    /// Unauthenticated attributes, at most [`MAX_ATTRIBUTES`](Self::MAX_ATTRIBUTES).
    /// Nothing protects them.
    pub fn with_unauthenticated(mut self, attributes: &'a [EncodedAttribute<'a>]) -> Self {
        self.unauthenticated = attributes;
        self
    }

    /// What these add to the working space of a message: every attribute three times, as
    /// the sets are sorted and the authenticated one is then encoded.
    pub(in crate::cms) fn room(&self, content_type: &OID<'_>) -> Result<usize, CMSError> {
        let mut room = BUILT_ATTRIBUTES_LEN.saturating_add(content_type.encoded_len()?);
        for attribute in self.authenticated.iter().chain(self.unauthenticated) {
            room = room.saturating_add(AttributeOut::Encoded(attribute.clone()).encoded_len()?);
        }
        Ok(room.saturating_mul(3))
    }

    /// Refuses what the type's documentation says is refused.
    pub(in crate::cms) fn check(&self) -> Result<(), CMSError> {
        let max = Self::MAX_ATTRIBUTES;
        if self.authenticated.len() > max || self.unauthenticated.len() > max {
            return Err(Error::new(ErrorKind::CapacityExceeded, 0).into());
        }
        let built = |ty: &OID<'_>| {
            *ty == ID_CONTENT_TYPE
                || *ty == ID_MESSAGE_DIGEST
                || *ty == ID_AA_CMS_ALGORITHM_PROTECTION
                || *ty == ID_COUNTERSIGNATURE
        };
        for set in [self.authenticated, self.unauthenticated] {
            for (i, attribute) in set.iter().enumerate() {
                let ty = &attribute.attr_type;
                Any::from_der(attribute.value)?;
                if built(ty) || set.iter().take(i).any(|earlier| earlier.attr_type == *ty) {
                    return Err(CMSError::RefusedAttribute);
                }
            }
        }
        Ok(())
    }
}

/// The authenticated attributes the builder writes itself: content-type, message-digest
/// and the algorithm protection.
#[cfg(feature = "mac")]
pub(in crate::cms) const BUILT_ATTRIBUTES: usize = 3;

/// More than the three take beside the content type: a digest of 64 octets, two algorithm
/// identifiers and the headers.
#[cfg(feature = "mac")]
const BUILT_ATTRIBUTES_LEN: usize = 256;

/// Builds an authenticated-data message: the recipients are added as to an
/// [`EnvelopedDataBuilder`](crate::cms::EnvelopedDataBuilder), each with the wrapper that
/// encrypts the message-authentication key for it, and [`finish_out`](Self::finish_out)
/// authenticates the content with the [`OutputMACCalculator`] the builder was made with,
/// whose key it is. `scratch` holds the recipients' encodings and then the attributes.
///
/// A calculator of the caller's is held to what [`AuthenticatedData::verify`] reads: its
/// MAC algorithm is not HMAC with SHA-1, and the digest it names for a message with
/// authenticated attributes is neither SHA-1 nor a SHAKE.
///
/// `MAX_RECIPIENTS` bounds the recipients.
#[cfg(feature = "mac")]
pub struct AuthenticatedDataBuilder<'s, M, const MAX_RECIPIENTS: usize = 8> {
    pub(in crate::cms) calculator: M,
    pub(in crate::cms) recipients: Recipients<'s, MAX_RECIPIENTS>,
    pub(in crate::cms) attributes: Option<AuthenticatedAttributes<'s>>,
    pub(in crate::cms) originator: OriginatorInfoOut<'s>,
    pub(in crate::cms) content_type: OID<'s>,
    pub(in crate::cms) detached: bool,
}

#[cfg(feature = "mac")]
impl<'s, 'm, M: OutputMACCalculator<'m>> AuthenticatedDataBuilder<'s, M> {
    /// A builder for up to 8 recipients, with none yet and no authenticated attributes, of
    /// a message whose content `calculator` authenticates.
    pub fn new(scratch: &'s mut [u8], calculator: M) -> Self {
        Self::new_bounded(scratch, calculator)
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the recipients and the
    /// attributes need: an empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>, calculator: M) -> Self {
        Self::over(Scratch::Growing(scratch), calculator)
    }
}

#[cfg(feature = "mac")]
impl<'s, 'm, M: OutputMACCalculator<'m>, const MAX_RECIPIENTS: usize>
    AuthenticatedDataBuilder<'s, M, MAX_RECIPIENTS>
{
    /// As [`new`](AuthenticatedDataBuilder::new), for up to `MAX_RECIPIENTS` recipients:
    /// `AuthenticatedDataBuilder::<_, 2>::new_bounded(scratch, calculator)`.
    pub fn new_bounded(scratch: &'s mut [u8], calculator: M) -> Self {
        Self::over(Scratch::Fixed(scratch), calculator)
    }

    fn over(scratch: Scratch<'s>, calculator: M) -> Self {
        AuthenticatedDataBuilder {
            calculator,
            recipients: Recipients::new(scratch),
            attributes: None,
            originator: OriginatorInfoOut::NONE,
            content_type: ID_DATA,
            detached: false,
        }
    }

    /// The originator's certificates, for an `originatorInfo` (RFC 5652 Section 9.1),
    /// written in the order given.
    pub fn with_originator_certificates(mut self, certificates: &'s [Certificate<'s>]) -> Self {
        self.originator.certificates = certificates;
        self
    }

    /// CRLs for the `originatorInfo`, written in the order given.
    pub fn with_originator_crls(mut self, crls: &'s [CertificateList<'s>]) -> Self {
        self.originator.crls = crls;
        self
    }

    /// Labels the content as `content_type` in place of `id-data`: the content given is
    /// then the octets of that type's value. The message then has authenticated
    /// attributes, those of [`AuthenticatedAttributes::new`] unless others are given:
    /// "The authAttrs structure is optional, but it MUST be present if the content type
    /// of the EncapsulatedContentInfo value being authenticated is not id-data" (RFC 5652
    /// Section 9.1).
    pub fn with_content_type(mut self, content_type: OID<'s>) -> Self {
        self.content_type = content_type;
        self
    }

    /// With authenticated attributes, so that the MAC is over them and the content's type
    /// and digest are among them (RFC 5652 Section 9.2), and with whatever else
    /// `attributes` holds. Without this call a message of `id-data` content has no
    /// attributes, and its MAC is over the content.
    pub fn with_attributes(mut self, attributes: AuthenticatedAttributes<'s>) -> Self {
        self.attributes = Some(attributes);
        self
    }

    /// Leaves the content out of the message, which then carries its type alone: the
    /// recipient is given the content beside it
    /// ([`verify_detached_with`](AuthenticatedData::verify_detached_with)).
    pub fn detached(mut self) -> Self {
        self.detached = true;
        self
    }

    /// Adds a recipient that holds the key-encryption key `key_identifier` names (RFC 5652
    /// Section 6.2.3), with `wrapper` over that key. As for every recipient, what the
    /// wrapper draws comes from `rng`, and a recipient that is refused is not added.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with [`ErrorKind::CapacityExceeded`] past `MAX_RECIPIENTS` or
    /// [`ErrorKind::InsufficientSize`] when the scratch is full, and the wrapper's own,
    /// a failure of `rng` among them.
    pub fn add_kek_recipient<W: KeyWrapper>(
        &mut self,
        key_identifier: &[u8],
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_kek(key_identifier, wrapper, self.calculator.key(), rng)
    }

    /// Adds a recipient by its certificate (RFC 5652 Section 6.2.1), with `wrapper` over the
    /// certificate's public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_key_trans_recipient<W: KeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_key_trans(rid, wrapper, self.calculator.key(), rng)
    }

    /// Adds a KEM recipient by its certificate (RFC 9629 Section 3), with `wrapper` over the
    /// certificate's KEM public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_kem_recipient<W: KEMKeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_kem(rid, wrapper, self.calculator.key(), rng)
    }

    /// Adds a key agreement recipient by its certificate (RFC 5652 Section 6.2.2), with
    /// `wrapper` over the certificate's public key and an originator's key generated here.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_key_agree_recipient<W: KeyAgreeKeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_key_agree(rid, wrapper, self.calculator.key(), rng)
    }

    /// Adds a recipient that holds a password (RFC 5652 Section 6.2.4), with `wrapper` made
    /// from the password.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    #[cfg(feature = "pbe")]
    pub fn add_password_recipient<W: PasswordKeyWrapper>(
        &mut self,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_password(wrapper, self.calculator.key(), rng)
    }

    /// The attributes the message is written with: those given, or for content that is
    /// not `id-data` the default ones.
    pub(in crate::cms) fn attributes(&self) -> Option<AuthenticatedAttributes<'s>> {
        match &self.attributes {
            None if self.content_type != ID_DATA => Some(AuthenticatedAttributes::new()),
            attributes => attributes.clone(),
        }
    }

    /// Authenticates `content` and writes the DER `ContentInfo` into the front of `out`,
    /// zeroized first and left so on every error, returning its length.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with [`ErrorKind::ConstraintViolated`] if there is no recipient
    /// ("There MUST be at least one element"), [`ErrorKind::InsufficientSize`] if the
    /// scratch or `out` is too small or the MAC is longer than is written here, and
    /// [`ErrorKind::CapacityExceeded`] for more attributes than
    /// [`AuthenticatedAttributes::MAX_ATTRIBUTES`]; [`CMSError::RefusedAttribute`];
    /// [`CMSError::DigestAlgorithmMismatch`] if the message has authenticated attributes
    /// and the calculator's digest is SHA-1, a SHAKE or none of the library's, and
    /// [`CMSError::PKIX`] with [`PKIXError::AlgorithmMismatch`] if its MAC algorithm is
    /// HMAC with SHA-1, each before the content is looked at; and the calculator's own.
    pub fn finish_out(self, content: &[u8], out: &mut [u8]) -> Result<usize, CMSError> {
        let attributes = self.attributes();
        let (mut calculator, content_type) = (self.calculator, self.content_type);
        let (originator, detached) = (self.originator, self.detached);
        zeroized_on_error(out, |out| {
            check_written_mac(&calculator.algorithm_identifier())?;
            let room = match &attributes {
                Some(attributes) => {
                    attributes.check()?;
                    attributes.room(&content_type)?
                }
                None => 0,
            };
            self.recipients.finish(room, |recipients, free| {
                let mac_algorithm = calculator.algorithm_identifier();
                let digest_algorithm = AlgorithmIdentifier::new(calculator.digest_algorithm());
                let mut digest = [0u8; MAX_DIGEST_LEN];
                let mut authenticated = AttributeList::<
                    { BUILT_ATTRIBUTES + AuthenticatedAttributes::MAX_ATTRIBUTES },
                >::new();
                let mut unauthenticated =
                    AttributeList::<{ AuthenticatedAttributes::MAX_ATTRIBUTES }>::new();
                let mut auth_attrs = None;
                let mut unauth_attrs = None;
                if let Some(attributes) = &attributes {
                    let mut hash = content_digest(&digest_algorithm, false)?;
                    hash.do_update(content);
                    let len = hash.digest_out(&mut digest);
                    let digest = digest.get(..len).unwrap_or(&[]);
                    let protection = attributes
                        .algorithm_protection
                        .then_some((&digest_algorithm, &mac_algorithm));
                    push_authenticated(
                        &mut authenticated, &content_type, digest, protection,
                        attributes.authenticated,
                    );
                    let set = authenticated.sorted(free)?;
                    // Section 9.2: the MAC is over the attributes under their SET tag.
                    calculator.do_update(encode_to_slice(&set, free)?);
                    auth_attrs = Some(set);
                    if !attributes.unauthenticated.is_empty() {
                        for attribute in attributes.unauthenticated {
                            unauthenticated.push(AttributeOut::Encoded(attribute.clone()));
                        }
                        unauth_attrs = Some(unauthenticated.sorted(free)?);
                    }
                } else {
                    calculator.do_update(content);
                }
                let mut mac = [0u8; MAX_MAC_LEN];
                let mac_len = calculator.do_final_out(&mut mac)?;
                let message = AuthenticatedDataOut {
                    originator,
                    recipients,
                    mac_algorithm: &mac_algorithm,
                    digest_algorithm: auth_attrs.is_some().then_some(&digest_algorithm),
                    encap_content_info: EncapsulatedContentInfo {
                        e_content_type: content_type.clone(),
                        e_content: (!detached).then(|| OctetString::new(content)),
                    },
                    auth_attrs,
                    mac: OctetString::new(mac.get(..mac_len).unwrap_or(&[])),
                    unauth_attrs,
                };
                let info = ContentInfoOut(ID_CT_AUTH_DATA, &message);
                Ok(encode_to_slice(&info, out)?.len())
            })
        })
    }

    /// Authenticates `content` and returns the DER `ContentInfo`:
    /// [`finish_out`](Self::finish_out) into a buffer sized here.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out), less `out`'s.
    #[cfg(feature = "alloc")]
    pub fn finish(self, content: &[u8]) -> Result<alloc::vec::Vec<u8>, CMSError> {
        // The recipients as they are, the originator's certificates and CRLs, the content,
        // the attributes, and the algorithm identifiers, MAC and headers around them.
        let attributes = match self.attributes() {
            Some(attributes) => attributes.room(&self.content_type)?,
            None => 0,
        };
        let capacity = self.recipients.used()
            + self.originator.field_len()?
            + if self.detached { 0 } else { content.len() }
            + attributes
            + self.content_type.encoded_len()?
            + 256;
        crate::operator::written(capacity, |out| self.finish_out(content, out))
    }
}

/// Puts the authenticated attributes of a message in `list`: content-type, message-digest,
/// the algorithm protection over `protection`'s digest and MAC algorithms, and `extra`.
#[cfg(feature = "mac")]
pub(in crate::cms) fn push_authenticated<'a, const N: usize>(
    list: &mut AttributeList<'a, N>,
    content_type: &OID<'a>,
    digest: &'a [u8],
    protection: Option<(&'a AlgorithmIdentifier<'a>, &'a AlgorithmIdentifier<'a>)>,
    extra: &[EncodedAttribute<'a>],
) {
    list.push(AttributeOut::ContentType(content_type.clone()));
    list.push(AttributeOut::MessageDigest(OctetString::new(digest)));
    if let Some((digest_algorithm, mac_algorithm)) = protection {
        list.push(AttributeOut::AlgorithmProtection(AlgorithmProtection {
            digest_algorithm,
            protected: ProtectedAlgorithm::MACAlgorithm(mac_algorithm),
        }));
    }
    for attribute in extra {
        list.push(AttributeOut::Encoded(attribute.clone()));
    }
}

/// `AuthenticatedData` as a builder writes it, encode-only: version 0, the originator's
/// certificates and CRLs being X.509's.
#[cfg(feature = "mac")]
struct AuthenticatedDataOut<'a> {
    originator: OriginatorInfoOut<'a>,
    recipients: RawSet<'a>,
    mac_algorithm: &'a AlgorithmIdentifier<'a>,
    digest_algorithm: Option<&'a AlgorithmIdentifier<'a>>,
    encap_content_info: EncapsulatedContentInfo<'a>,
    auth_attrs: Option<AttributeSet<'a>>,
    mac: OctetString<'a>,
    unauth_attrs: Option<AttributeSet<'a>>,
}

#[cfg(feature = "mac")]
impl FixedTag for AuthenticatedDataOut<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

#[cfg(feature = "mac")]
impl EncodeValue for AuthenticatedDataOut<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let parts = [
            0u8.encoded_len()?,
            self.originator.field_len()?,
            self.recipients.encoded_len()?,
            self.mac_algorithm.encoded_len()?,
            match self.digest_algorithm {
                Some(algorithm) => Implicit::<1, _>::encoded_len_of(algorithm)?,
                None => 0,
            },
            self.encap_content_info.encoded_len()?,
            match &self.auth_attrs {
                Some(attributes) => Implicit::<2, _>::encoded_len_of(attributes)?,
                None => 0,
            },
            self.mac.encoded_len()?,
            match &self.unauth_attrs {
                Some(attributes) => Implicit::<3, _>::encoded_len_of(attributes)?,
                None => 0,
            },
        ];
        Ok(parts.iter().fold(0usize, |sum, len| sum.saturating_add(*len)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&0u8)?;
        self.originator.encode_field(w)?;
        w.write(&self.recipients)?;
        w.write(self.mac_algorithm)?;
        if let Some(algorithm) = self.digest_algorithm {
            Implicit::<1, _>::encode_of(algorithm, w)?;
        }
        w.write(&self.encap_content_info)?;
        if let Some(attributes) = &self.auth_attrs {
            Implicit::<2, _>::encode_of(attributes, w)?;
        }
        w.write(&self.mac)?;
        if let Some(attributes) = &self.unauth_attrs {
            Implicit::<3, _>::encode_of(attributes, w)?;
        }
        Ok(())
    }
}
