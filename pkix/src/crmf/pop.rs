//! Proof of possession, RFC 4211 Section 4.

use crate::PKIXError;
use crate::asn1::{
    Asn1, BitString, Config, ContentCodec, Error, FixedTag, Implicit, NO_IMPLICIT_SETS, Null,
    Rules, Tag, ValueError, WithRaw, is_der_form, write_der_form,
};
use crate::cms::EnvelopedData;
use crate::operator::{ContentVerifier, ContentVerifierProvider, verify_pieces, verify_signed};
use crate::x509::{AlgorithmIdentifier, GeneralName, SubjectPublicKeyInfo};

use crate::crmf::error::CRMFError;
use crate::crmf::messages::CertReqMsg;

/// `ProofOfPossession ::= CHOICE { raVerified [0] NULL, signature [1] POPOSigningKey,
/// keyEncipherment [2] POPOPrivKey, keyAgreement [3] POPOPrivKey }` (RFC 4211 Section 4).
#[derive(Asn1, Clone, Debug)]
pub enum ProofOfPossession<'a> {
    /// "Used if the RA has already verified that the requester is in possession of the
    /// private key".
    #[asn1(implicit = 0)]
    RAVerified(Null),
    /// A signature with the key to be certified.
    #[asn1(implicit = 1)]
    Signature(POPOSigningKey<'a>),
    /// For a key encipherment key.
    #[asn1(explicit = 2)]
    KeyEncipherment(POPOPrivKey<'a>),
    /// For a key agreement key.
    #[asn1(explicit = 3)]
    KeyAgreement(POPOPrivKey<'a>),
}

/// `POPOSigningKey ::= SEQUENCE { poposkInput [0] POPOSigningKeyInput OPTIONAL,
/// algorithmIdentifier AlgorithmIdentifier, signature BIT STRING }` (RFC 4211 Section 4.1).
#[derive(Asn1, Clone, Debug)]
pub struct POPOSigningKey<'a> {
    /// "The data to be signed, when present", with its bytes when decoded: "MUST be present
    /// when the certificate template does not contain both the public key value and a
    /// subject name value".
    /// The `[0]` replaces the SEQUENCE tag, in the bytes too. What is signed is the
    /// encoding under the SEQUENCE tag, with its length: RFC 9810 Section 5.2.8.2's "the
    /// "value" OCTETs of the POPOSigningKeyInput DER" is read as that, as bc-java reads it.
    pub poposk_input: Option<WithRaw<'a, Implicit<0, POPOSigningKeyInput<'a>>>>,
    /// The signature algorithm.
    pub algorithm_identifier: AlgorithmIdentifier<'a>,
    /// "If poposkInput is present, the signature is computed over the DER-encoded value of
    /// poposkInput. If poposkInput is absent, the signature is computed over the DER-encoded
    /// value of certReq."
    pub signature: BitString<'a>,
}

/// `POPOSigningKeyInput ::= SEQUENCE { authInfo CHOICE { sender [0] GeneralName, publicKeyMAC
/// PKMACValue }, publicKey SubjectPublicKeyInfo }` (RFC 4211 Section 4.1).
#[derive(Asn1, Clone, Debug)]
pub struct POPOSigningKeyInput<'a> {
    /// Who the requester is.
    pub auth_info: AuthInfo<'a>,
    /// "A copy of the public key from the certificate template."
    pub public_key: SubjectPublicKeyInfo<'a>,
}

/// The `authInfo` of a [`POPOSigningKeyInput`].
#[derive(Asn1, Clone, Debug)]
pub enum AuthInfo<'a> {
    /// `sender [0] GeneralName`: "an authenticated identity that has been previously
    /// established for the subject".
    #[asn1(explicit = 0)]
    Sender(GeneralName<'a>),
    /// `publicKeyMAC PKMACValue`: "a computed value that uses a shared secret between the
    /// CA/RA and the certificate requestor".
    PublicKeyMAC(PKMACValue<'a>),
}

/// `PKMACValue ::= SEQUENCE { algId AlgorithmIdentifier, value BIT STRING }` (RFC 4211
/// Section 4.1). "The MAC value is computed over the DER-encoded public key of the
/// certificate subject."
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKMACValue<'a> {
    /// The MAC algorithm: "All implementations MUST support id-PasswordBasedMAC."
    pub alg_id: AlgorithmIdentifier<'a>,
    /// The MAC.
    pub value: BitString<'a>,
}

/// `POPOPrivKey ::= CHOICE { thisMessage [0] BIT STRING, subsequentMessage [1]
/// SubsequentMessage, dhMAC [2] BIT STRING, agreeMAC [3] PKMACValue, encryptedKey [4]
/// EnvelopedData }` (RFC 4211 Section 4.2).
// An enveloped-data is the form in use; the others are deprecated or small.
#[allow(clippy::large_enum_variant)]
#[derive(Asn1, Clone, Debug)]
pub enum POPOPrivKey<'a> {
    /// The encrypted private key; deprecated "in favor of encryptedKey".
    #[asn1(implicit = 0)]
    ThisMessage(BitString<'a>),
    /// "The POP will be completed by decrypting a message from the CA/RA and returning a
    /// response."
    #[asn1(implicit = 1)]
    SubsequentMessage(SubsequentMessage),
    /// A MAC from a Diffie-Hellman agreement; deprecated "in favor of the agreeMAC field".
    #[asn1(implicit = 2)]
    #[allow(non_camel_case_types)]
    DH_MAC(BitString<'a>),
    /// "A computed MAC that is obtained by using the requestor's private key and a matching
    /// CA/RA public key."
    #[asn1(implicit = 3)]
    AgreeMAC(PKMACValue<'a>),
    /// "The encrypted private key matching the public key for which the certificate is to be
    /// issued", in an enveloped-data whose content type "MUST be id-ct-encKeyWithID".
    #[asn1(implicit = 4)]
    EncryptedKey(EnvelopedData<'a>),
}

/// `SubsequentMessage ::= INTEGER { encrCert (0), challengeResp (1) }` (RFC 4211 Section
/// 4.2). Another value does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum SubsequentMessage {
    /// "The certificate issued is to be returned in an encrypted form."
    encrCert = 0,
    /// "A challenge message is to be sent from the CA/RA to the requestor."
    challengeResp = 1,
}

impl FixedTag for SubsequentMessage {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for SubsequentMessage {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(SubsequentMessage::encrCert),
            1 => Ok(SubsequentMessage::challengeResp),
            _ => Err(ValueError::IntegerOutOfRange),
        }
    }

    fn content_len(&self) -> usize {
        1
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        (*self as u8).encode_content(out)
    }
}

/// Checks `value` over the DER of a value read under an implicit tag: `raw` with its
/// first octet, the tag, put back to SEQUENCE's, in its DER form, and failing that, if
/// `as_read`, as it was read. A string or a SET under an IMPLICIT tag inside it, as a
/// template's unique identifiers are, is not put into the DER form.
fn verify_as_sequence<V: ContentVerifier>(
    verifier: &dyn Fn() -> Result<V, PKIXError>,
    as_read: bool,
    raw: &[u8],
) -> Result<(), PKIXError> {
    let write_der = |sink: &mut dyn FnMut(&[u8])| {
        let mut first = true;
        write_der_form(raw, &Config::BER, &mut |piece| {
            if core::mem::take(&mut first) {
                sink(&[0x30]);
                sink(piece.get(1..).unwrap_or_default());
            } else {
                sink(piece);
            }
        })
    };
    let write_as_read = |sink: &mut dyn FnMut(&[u8])| {
        sink(&[0x30]);
        sink(raw.get(1..).unwrap_or_default());
    };
    let der = is_der_form(raw, &Config::BER);
    verify_pieces(verifier, as_read, der, &write_der, &write_as_read)
}

impl<'a> CertReqMsg<'a> {
    /// The signature proof of possession, if that is what the request has.
    ///
    /// # Errors
    /// [`CRMFError::NoProofOfPossession`] and [`CRMFError::ProofOfPossessionKind`].
    pub fn pop_signature(&self) -> Result<&POPOSigningKey<'a>, CRMFError> {
        match &self.popo {
            Some(ProofOfPossession::Signature(pop)) => Ok(pop),
            Some(_) => Err(CRMFError::ProofOfPossessionKind),
            None => Err(CRMFError::NoProofOfPossession),
        }
    }

    /// The proof of possession by a static key agreement (RFC 6955 Section 6), **which is still to
    /// be checked**, or `None` if the request has another kind or none:
    /// [`ecdh_pop`](crate::operator::ecdh_pop) has who can check it. It is that of a
    /// [`POPOPrivKey::AgreeMAC`] for a key agreement key; a [`POPOPrivKey::DH_MAC`], which is
    /// deprecated and does not say its algorithm, is not read.
    ///
    /// # Errors
    /// [`CRMFError::IncompleteTemplate`] without the subject and the public key in the template,
    /// and those of `CertificationRequest::ecdh_pop`.
    #[cfg(all(feature = "ecdh", feature = "mac"))]
    pub fn ecdh_pop(&self) -> Result<Option<crate::operator::ecdh_pop::ECDHPop<'a>>, CRMFError> {
        let Some(ProofOfPossession::KeyAgreement(POPOPrivKey::AgreeMAC(mac))) = &self.popo else {
            return Ok(None);
        };
        let template = self.cert_template();
        let (Some(_), Some(key)) = (&template.subject, &template.public_key) else {
            return Err(CRMFError::IncompleteTemplate);
        };
        Ok(crate::operator::ecdh_pop::ECDHPop::read(
            &mac.alg_id,
            &mac.value,
            self.cert_req.raw,
            |_, _| false,
            key,
        )?)
    }

    /// Checks the rules of RFC 4211 Section 4.1 that tie `poposkInput` to the template, and
    /// returns the input if there is one.
    fn checked_poposk_input(
        &self,
        pop: &'_ POPOSigningKey<'a>,
    ) -> Result<Option<WithRaw<'a, Implicit<0, POPOSigningKeyInput<'a>>>>, CRMFError> {
        let template = self.cert_template();
        let full = template.subject.is_some() && template.public_key.is_some();
        match (&pop.poposk_input, full) {
            // "If the CertReqMsg certReq CertTemplate contains the subject and publicKey
            // values, then poposkInput MUST be omitted".
            (None, true) => Ok(None),
            (Some(input), false) => {
                // "This MUST be exactly the same value as is contained in the certificate
                // template."
                if template.public_key.as_ref() != Some(&input.value.0.public_key) {
                    return Err(CRMFError::PublicKeyMismatch);
                }
                Ok(Some(input.clone()))
            }
            _ => Err(CRMFError::PoposkInput),
        }
    }

    fn verify_signature_over<P: ContentVerifierProvider>(
        &self,
        pop: &POPOSigningKey<'a>,
        input: Option<&WithRaw<'a, Implicit<0, POPOSigningKeyInput<'a>>>>,
        provider: &P,
    ) -> Result<(), CRMFError> {
        if pop.signature.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature.into());
        }
        let (algorithm, value) = (&pop.algorithm_identifier, pop.signature.data());
        match input {
            Some(input) if !input.raw.is_empty() => {
                let as_read = provider.accepts_signed_as_read();
                Ok(verify_as_sequence(&|| provider.verifier(algorithm, value), as_read, input.raw)?)
            }
            None if !self.cert_req.raw.is_empty() => {
                Ok(verify_signed(provider, algorithm, self.cert_req.raw, NO_IMPLICIT_SETS, value)?)
            }
            _ => Err(PKIXError::NoSignedBytes.into()),
        }
    }

    /// Checks the signature proof of possession with a verifier from `provider`, which holds
    /// the public key to be certified: over `certReq` where the template has both the
    /// subject and the public key, and over `poposkInput` where it has no subject, whose
    /// public key must be the template's. Either is "the DER-encoded value": the DER form
    /// of what was read, and for a provider that
    /// [accepts it](ContentVerifierProvider::accepts_signed_as_read), failing that, the
    /// bytes as decoded. A
    /// `poposkInput` authenticated by a `publicKeyMAC` is refused here:
    /// `verify_pop_signature_with_mac` (feature `mac`) takes it.
    ///
    /// The name in a `sender` is the caller's to check.
    ///
    /// # Errors
    /// [`CRMFError::NoProofOfPossession`], [`CRMFError::ProofOfPossessionKind`],
    /// [`CRMFError::PoposkInput`], [`CRMFError::PublicKeyMismatch`],
    /// [`CRMFError::PublicKeyMAC`], [`CRMFError::PKIX`] when the provider does not serve
    /// the algorithm or the request was built and not decoded, and
    /// [`CRMFError::Signature`] when the signature does not verify.
    pub fn verify_pop_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), CRMFError> {
        let pop = self.pop_signature()?;
        let input = self.checked_poposk_input(pop)?;
        if matches!(&input, Some(input) if matches!(input.value.0.auth_info, AuthInfo::PublicKeyMAC(_)))
        {
            return Err(CRMFError::PublicKeyMAC);
        }
        self.verify_signature_over(pop, input.as_ref(), provider)
    }

    /// Checks a signature proof of possession whose `poposkInput` carries a
    /// `publicKeyMAC`: that MAC, over the DER of the input's public key, with a verifier
    /// from `mac_provider`, which holds the secret shared with the requester, and then the
    /// signature as [`verify_pop_signature`](Self::verify_pop_signature) does. A request
    /// with no `publicKeyMAC` is refused, so that success means the secret was used.
    ///
    /// # Errors
    /// As [`verify_pop_signature`](Self::verify_pop_signature), with
    /// [`CRMFError::NoPublicKeyMAC`] in place of [`CRMFError::PublicKeyMAC`], and
    /// [`CRMFError::PKIX`] when the MAC's algorithm is not served and [`CRMFError::MAC`]
    /// when the MAC does not verify.
    #[cfg(feature = "mac")]
    pub fn verify_pop_signature_with_mac<P, M>(
        &self,
        provider: &P,
        mac_provider: &M,
    ) -> Result<(), CRMFError>
    where
        P: ContentVerifierProvider,
        M: crate::operator::mac::MACVerifierProvider,
    {
        let pop = self.pop_signature()?;
        let input = self.checked_poposk_input(pop)?;
        let Some(input) = &input else { return Err(CRMFError::NoPublicKeyMAC) };
        let AuthInfo::PublicKeyMAC(mac) = &input.value.0.auth_info else {
            return Err(CRMFError::NoPublicKeyMAC);
        };
        {
            if mac.value.unused_bits() != 0 {
                return Err(PKIXError::UnusedBitsInSignature.into());
            }
            // The public key is the input's last field.
            let whole: crate::asn1::Any<'_> =
                crate::asn1::decode_from_slice(input.raw, &Config::BER)?;
            let mut fields = whole.contents_reader(&Config::BER);
            let mut key = None;
            while !fields.is_empty() {
                key = Some(fields.read::<crate::asn1::Any<'_>>()?);
            }
            let key = key.ok_or(PKIXError::NoSignedBytes)?.raw();
            verify_pieces(
                &|| mac_provider.verifier(&mac.alg_id, mac.value.data()),
                mac_provider.accepts_authenticated_as_read(),
                is_der_form(key, &Config::BER),
                &|sink| write_der_form(key, &Config::BER, sink),
                &|sink| sink(key),
            )?;
        }
        self.verify_signature_over(pop, Some(input), provider)
    }
}
