//! Making a certificate request message.

use crate::asn1::{BitString, Implicit, Int, Null, WithRaw, encode_to_slice};
use crate::operator::{ContentSigner, sign_encoded, zeroized_on_error};
use crate::x509::GeneralName;

use crate::crmf::controls::Controls;
use crate::crmf::error::CRMFError;
use crate::crmf::messages::{CertReqMsg, CertRequest, CertTemplate};
use crate::crmf::pop::{AuthInfo, POPOSigningKey, POPOSigningKeyInput, ProofOfPossession};
#[cfg(all(feature = "ecdh", feature = "mac"))]
use crate::crmf::pop::{PKMACValue, POPOPrivKey};
use crate::crmf::reg_info::RegInfo;

/// A certificate request message to be made: the request, and how possession of the private
/// key is proved, which is the choice of the method that writes it.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_pkix::asn1::Int;
/// use bouncycastle_pkix::crmf::{CertReqMsg, CertReqMsgBuilder, CertTemplate};
/// use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
/// use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
/// use bouncycastle_pkix::x509::NameBuilder;
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
/// let mut spki_scratch = [0u8; 128];
/// let mut name_scratch = [0u8; 64];
/// let subject = NameBuilder::new(&mut name_scratch).with_common_name("example.org").finish()?;
/// let template =
///     CertTemplate::new().with_subject(subject).with_public_key(pk.to_spki(&mut spki_scratch)?);
///
/// let der = CertReqMsgBuilder::new(Int::new(&[0])?, template)
///     .sign(KeySigner::new(&sk, &mut rng)?)?;
///
/// let request = CertReqMsg::from_der(&der)?;
/// request.verify_pop_signature(&KeyVerifierProvider::new(&pk))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct CertReqMsgBuilder<'a> {
    cert_req: CertRequest<'a>,
    reg_info: Option<RegInfo<'a>>,
}

impl<'a> CertReqMsgBuilder<'a> {
    /// A request numbered `cert_req_id` for a certificate like `cert_template`, with no
    /// controls and no registration information.
    pub const fn new(cert_req_id: Int<'a>, cert_template: CertTemplate<'a>) -> Self {
        CertReqMsgBuilder {
            cert_req: CertRequest { cert_req_id, cert_template, controls: None },
            reg_info: None,
        }
    }

    /// With `controls`, from a [`ControlsBuilder`](crate::crmf::ControlsBuilder).
    pub fn with_controls(mut self, controls: Controls<'a>) -> Self {
        self.cert_req.controls = Some(controls);
        self
    }

    /// With registration information, from a
    /// [`RegInfoBuilder`](crate::crmf::RegInfoBuilder).
    pub fn with_reg_info(mut self, reg_info: RegInfo<'a>) -> Self {
        self.reg_info = Some(reg_info);
        self
    }

    fn message(&self, popo: Option<ProofOfPossession<'a>>) -> CertReqMsg<'a> {
        CertReqMsg {
            cert_req: WithRaw { value: self.cert_req.clone(), raw: &[] },
            popo,
            reg_info: self.reg_info.clone(),
        }
    }

    fn template_is_full(&self) -> bool {
        let template = &self.cert_req.cert_template;
        template.subject.is_some() && template.public_key.is_some()
    }

    /// Writes the DER `CertReqMsg` with `popo` as its proof of possession, or with none,
    /// into the front of `out`, zeroized first, and returns its length: for a request whose
    /// key the CA is to generate, which has no proof, and for the proofs this builder does
    /// not compute.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] if `out` is too small or a value cannot be encoded.
    pub fn encode_out(
        &self,
        popo: Option<ProofOfPossession<'a>>,
        out: &mut [u8],
    ) -> Result<usize, CRMFError> {
        out.fill(0);
        Ok(encode_to_slice(&self.message(popo), out)?.len())
    }

    /// As [`encode_out`](Self::encode_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`encode_out`](Self::encode_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn encode(
        &self,
        popo: Option<ProofOfPossession<'a>>,
    ) -> Result<alloc::vec::Vec<u8>, CRMFError> {
        use crate::asn1::Encode;
        let capacity = self.message(popo.clone()).encoded_len()?;
        crate::operator::written(capacity, |out| self.encode_out(popo, out))
    }

    /// Writes the request with `raVerified` as its proof, for an RA that has checked
    /// possession itself (RFC 4211 Section 4).
    ///
    /// # Errors
    /// As [`encode_out`](Self::encode_out).
    pub fn ra_verified_out(&self, out: &mut [u8]) -> Result<usize, CRMFError> {
        self.encode_out(Some(ProofOfPossession::RAVerified(Null)), out)
    }

    /// As [`ra_verified_out`](Self::ra_verified_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`ra_verified_out`](Self::ra_verified_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn ra_verified(&self) -> Result<alloc::vec::Vec<u8>, CRMFError> {
        self.encode(Some(ProofOfPossession::RAVerified(Null)))
    }

    /// Signs the request with `signer`, over the private key of the template's public key,
    /// and writes the DER `CertReqMsg` into the front of `out`, zeroized first and left so
    /// on every error, returning its length. The template must have both the subject and
    /// the public key, and the signature is over `certReq` (RFC 4211 Section 4.1, case 3).
    /// `out` must hold the message plus
    /// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets of working
    /// space.
    ///
    /// # Errors
    /// [`CRMFError::InvalidForCreation`] if the template lacks the subject or the public
    /// key, [`CRMFError::PKIX`] or [`CRMFError::Signature`] from the signer, and
    /// [`CRMFError::ASN1`] if `out` is too small.
    pub fn sign_out<S: ContentSigner>(
        &self,
        signer: S,
        out: &mut [u8],
    ) -> Result<usize, CRMFError> {
        out.fill(0);
        if !self.template_is_full() {
            return Err(CRMFError::InvalidForCreation(
                "a signature over certReq needs the subject and the public key in the template",
            ));
        }
        zeroized_on_error(out, |out| {
            let algorithm_identifier = signer.algorithm_identifier();
            let (front, value) = sign_encoded(&self.cert_req, signer, out)?;
            let pop = POPOSigningKey {
                poposk_input: None,
                algorithm_identifier,
                signature: BitString::new(0, value)?,
            };
            let message = self.message(Some(ProofOfPossession::Signature(pop)));
            Ok(encode_to_slice(&message, front)?.len())
        })
    }

    /// As [`sign_out`](Self::sign_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(&self, signer: S) -> Result<alloc::vec::Vec<u8>, CRMFError> {
        use crate::asn1::Encode;
        let rest = self.message(None).encoded_len()?;
        let capacity =
            crate::operator::signed_capacity(self.cert_req.encoded_len()?, &signer, rest)?;
        crate::operator::written(capacity, |out| self.sign_out(signer, out))
    }

    /// Writes the request with a proof, for `recipient` alone, that the requester has `key`, the
    /// ECDH private key of the template's public key, as [`sign_out`](Self::sign_out) writes a
    /// signed one: a [`POPOPrivKey::AgreeMAC`] over `certReq` (RFC 4211 Section 4.3) under an
    /// algorithm of RFC 6955 Section 6.1, whose value is the DER of a
    /// [`DhSigStatic`](crate::operator::ecdh_pop::DhSigStatic).
    /// [`ecdh_pop`](crate::operator::ecdh_pop) says what it proves and to whom.
    ///
    /// # Errors
    /// [`CRMFError::InvalidForCreation`] if the template lacks the subject or the public key, and
    /// those of `CertificationRequestBuilder::finish_with_ecdh_pop_out`.
    #[cfg(all(feature = "ecdh", feature = "mac"))]
    pub fn ecdh_pop_out<K>(
        &self,
        key: &K,
        recipient: &crate::operator::ecdh_pop::ECDHPopRecipient<'_>,
        hash: crate::operator::key_agree::KeyAgreeHash,
        out: &mut [u8],
    ) -> Result<usize, CRMFError>
    where
        K: crate::operator::ecdh_pop::ECDHPopPrivateKey + ?Sized,
    {
        zeroized_on_error(out, |out| {
            let signer = self.pop_signer(key, recipient, hash)?;
            let alg_id = signer.algorithm_identifier();
            let (front, value) = sign_encoded(&self.cert_req, signer, out)?;
            let mac = PKMACValue { alg_id, value: BitString::new(0, value)? };
            let popo = ProofOfPossession::KeyAgreement(POPOPrivKey::AgreeMAC(mac));
            Ok(encode_to_slice(&self.message(Some(popo)), front)?.len())
        })
    }

    /// As [`ecdh_pop_out`](Self::ecdh_pop_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`ecdh_pop_out`](Self::ecdh_pop_out), less the buffer's.
    #[cfg(all(feature = "ecdh", feature = "mac", feature = "alloc"))]
    pub fn ecdh_pop<K>(
        &self,
        key: &K,
        recipient: &crate::operator::ecdh_pop::ECDHPopRecipient<'_>,
        hash: crate::operator::key_agree::KeyAgreeHash,
    ) -> Result<alloc::vec::Vec<u8>, CRMFError>
    where
        K: crate::operator::ecdh_pop::ECDHPopPrivateKey + ?Sized,
    {
        use crate::asn1::Encode;
        let rest = self.message(None).encoded_len()?;
        let signer = self.pop_signer(key, recipient, hash)?;
        let capacity =
            crate::operator::signed_capacity(self.cert_req.encoded_len()?, &signer, rest)?;
        crate::operator::written(capacity, |out| self.ecdh_pop_out(key, recipient, hash, out))
    }

    /// "certReq [..] must include both subject and publicKey" (RFC 4211 Section 4.2).
    #[cfg(all(feature = "ecdh", feature = "mac"))]
    fn pop_signer<'p, K>(
        &self,
        key: &'p K,
        recipient: &'p crate::operator::ecdh_pop::ECDHPopRecipient<'p>,
        hash: crate::operator::key_agree::KeyAgreeHash,
    ) -> Result<crate::operator::ecdh_pop::PopSigner<'p, K>, CRMFError>
    where
        K: crate::operator::ecdh_pop::ECDHPopPrivateKey + ?Sized,
    {
        let template = &self.cert_req.cert_template;
        let (Some(_), Some(requester)) = (&template.subject, &template.public_key) else {
            return Err(CRMFError::InvalidForCreation(
                "a MAC over certReq needs the subject and the public key in the template",
            ));
        };
        Ok(crate::operator::ecdh_pop::PopSigner::new(requester, key, recipient, hash)?)
    }

    /// Signs a `poposkInput` holding `auth_info` and the template's public key, for a
    /// template without a subject.
    fn sign_input_out<S: ContentSigner>(
        &self,
        auth_info: AuthInfo<'_>,
        signer: S,
        out: &mut [u8],
    ) -> Result<usize, CRMFError> {
        out.fill(0);
        let template = &self.cert_req.cert_template;
        let (Some(public_key), None) = (&template.public_key, &template.subject) else {
            return Err(CRMFError::InvalidForCreation(
                "a signature over poposkInput needs the public key, and no subject, in the template",
            ));
        };
        let input = POPOSigningKeyInput { auth_info, public_key: public_key.clone() };
        zeroized_on_error(out, |out| {
            let algorithm_identifier = signer.algorithm_identifier();
            let (front, value) = sign_encoded(&input, signer, out)?;
            let pop = POPOSigningKey {
                poposk_input: Some(WithRaw { value: Implicit(input.clone()), raw: &[] }),
                algorithm_identifier,
                signature: BitString::new(0, value)?,
            };
            let message = CertReqMsg {
                cert_req: WithRaw { value: self.cert_req.clone(), raw: &[] },
                popo: Some(ProofOfPossession::Signature(pop)),
                reg_info: self.reg_info.clone(),
            };
            Ok(encode_to_slice(&message, front)?.len())
        })
    }

    /// Signs the request with `signer` where the template has the public key and no
    /// subject, the requester being known to the CA as `sender`, "an authenticated identity
    /// that has been previously established for the subject": the signature is over a
    /// `poposkInput` that names it (RFC 4211 Section 4.1, case 2). `out` as for
    /// [`sign_out`](Self::sign_out).
    ///
    /// # Errors
    /// [`CRMFError::InvalidForCreation`] if the template has a subject or lacks the public
    /// key, and as [`sign_out`](Self::sign_out).
    pub fn sign_as_sender_out<S: ContentSigner>(
        &self,
        sender: GeneralName<'_>,
        signer: S,
        out: &mut [u8],
    ) -> Result<usize, CRMFError> {
        self.sign_input_out(AuthInfo::Sender(sender), signer, out)
    }

    /// As [`sign_as_sender_out`](Self::sign_as_sender_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_as_sender_out`](Self::sign_as_sender_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign_as_sender<S: ContentSigner>(
        &self,
        sender: GeneralName<'_>,
        signer: S,
    ) -> Result<alloc::vec::Vec<u8>, CRMFError> {
        use crate::asn1::Encode;
        let capacity = self.input_capacity(sender.encoded_len()?, &signer)?;
        crate::operator::written(capacity, |out| self.sign_as_sender_out(sender, signer, out))
    }

    /// A length that serves a request signed over a `poposkInput` whose `authInfo` is of
    /// `auth_info_len` octets: the input is signed in the buffer and is in the message too.
    #[cfg(feature = "alloc")]
    fn input_capacity<S: ContentSigner>(
        &self,
        auth_info_len: usize,
        signer: &S,
    ) -> Result<usize, CRMFError> {
        use crate::asn1::Encode;
        let message = self.message(None).encoded_len()?;
        // The public key is in the message's template already; 16 covers the input's
        // headers.
        let input = message.saturating_add(auth_info_len).saturating_add(16);
        Ok(crate::operator::signed_capacity(input, signer, message.saturating_add(input))?)
    }

    /// Signs the request with `signer` where the template has the public key and no
    /// subject, and the requester shares a secret with the CA: the signature is over a
    /// `poposkInput` that carries `mac`'s MAC over the DER of the public key (RFC 4211
    /// Section 4.1, case 1). `out` as for [`sign_out`](Self::sign_out).
    ///
    /// # Errors
    /// [`CRMFError::InvalidForCreation`] if the template has a subject or lacks the public
    /// key, or the MAC is longer than [`MAX_MAC_LEN`](crate::operator::mac::MAX_MAC_LEN),
    /// [`CRMFError::MAC`] from the calculator, and as [`sign_out`](Self::sign_out).
    #[cfg(feature = "mac")]
    pub fn sign_with_public_key_mac_out<'s, M, S>(
        &self,
        mut mac: M,
        signer: S,
        out: &mut [u8],
    ) -> Result<usize, CRMFError>
    where
        M: crate::operator::mac::MACCalculator<'s>,
        S: ContentSigner,
    {
        use crate::operator::mac::MAX_MAC_LEN;
        out.fill(0);
        let Some(public_key) = &self.cert_req.cert_template.public_key else {
            return Err(CRMFError::InvalidForCreation(
                "a signature over poposkInput needs the public key in the template",
            ));
        };
        if mac.max_mac_len() > MAX_MAC_LEN {
            return Err(CRMFError::InvalidForCreation("the MAC is longer than MAX_MAC_LEN"));
        }
        let alg_id = mac.algorithm_identifier();
        let mut value = [0u8; MAX_MAC_LEN];
        // The key's DER is encoded in `out` for the MAC to read, and cleared after.
        let staged = (|| {
            mac.do_update(encode_to_slice(public_key, &mut *out)?);
            Ok::<_, CRMFError>(mac.do_final_out(&mut value)?)
        })();
        out.fill(0);
        let value = BitString::new(0, value.get(..staged?).unwrap_or_default())?;
        let mac = crate::crmf::pop::PKMACValue { alg_id, value };
        self.sign_input_out(AuthInfo::PublicKeyMAC(mac), signer, out)
    }

    /// As [`sign_with_public_key_mac_out`](Self::sign_with_public_key_mac_out), into a
    /// buffer sized here.
    ///
    /// # Errors
    /// As [`sign_with_public_key_mac_out`](Self::sign_with_public_key_mac_out), less the
    /// buffer's.
    #[cfg(all(feature = "mac", feature = "alloc"))]
    pub fn sign_with_public_key_mac<'s, M, S>(
        &self,
        mac: M,
        signer: S,
    ) -> Result<alloc::vec::Vec<u8>, CRMFError>
    where
        M: crate::operator::mac::MACCalculator<'s>,
        S: ContentSigner,
    {
        use crate::asn1::Encode;
        // A `PKMACValue`: the identifier, and the MAC in a BIT STRING.
        let auth_info = mac
            .algorithm_identifier()
            .encoded_len()?
            .saturating_add(crate::operator::mac::MAX_MAC_LEN)
            .saturating_add(16);
        let capacity = self.input_capacity(auth_info, &signer)?;
        crate::operator::written(capacity, |out| {
            self.sign_with_public_key_mac_out(mac, signer, out)
        })
    }
}
