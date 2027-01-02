//! The PKI message and its protection, RFC 9810 Sections 5.1 and 5.1.3.

use crate::PKIXError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Asn1, BitString, Config, Decode, DerFormWork, Error, SequenceOf, SliceReader, Tag, WithRaw,
    Writer, der_form_len_within, encode_to_slice, is_der_form, write_der_form,
};
use crate::cmp::body::PKIBody;
use crate::cmp::error::CMPError;
use crate::cmp::header::{PKIHeader, Pvno};
use crate::cmp::oid::ID_IT_IMPLICIT_CONFIRM;
use crate::operator::{
    ContentSigner, ContentVerifier, ContentVerifierProvider, sign_encoded, verify_pieces,
    zeroized_on_error,
};
use crate::x509::Certificate;

/// Decodes the whole of `der` as one `T` under strict DER.
pub(in crate::cmp) fn decode_whole<'a, T: Decode<'a>>(der: &'a [u8]) -> Result<T, CMPError> {
    let mut reader = SliceReader::new(der, &Config::DER);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

/// `PKIMessage ::= SEQUENCE { header PKIHeader, body PKIBody, protection [0] PKIProtection
/// OPTIONAL, extraCerts [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate OPTIONAL }` (RFC 9810
/// Section 5.1).
///
/// Made with a [`PKIMessageBuilder`]; read with [`from_der`](Self::from_der), and its
/// protection checked with [`verify_signature`](Self::verify_signature) or
/// `verify_mac` (feature `mac`) before anything in it is relied on.
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIMessage<'a> {
    /// The header, with its bytes when decoded.
    pub header: WithRaw<'a, PKIHeader<'a>>,
    /// The body, with its bytes when decoded.
    pub body: WithRaw<'a, PKIBody<'a>>,
    /// `PKIProtection ::= BIT STRING`: the signature or MAC over the header and the body.
    #[asn1(explicit = 0)]
    pub protection: Option<BitString<'a>>,
    /// "Certificates that may be useful to the recipient", the sender's protection
    /// certificate first when the message is signed (Section 5.1.3.3). Unauthenticated: the
    /// protection does not cover them.
    #[asn1(explicit = 1, constraint = "SIZE (1..MAX)")]
    pub extra_certs: Option<SequenceOf<'a, Certificate<'a>>>,
}

/// `ProtectedPart ::= SEQUENCE { header PKIHeader, body PKIBody }` (RFC 9810 Section 5.1.3),
/// whose DER the protection is computed over.
#[derive(Asn1, Clone, Debug)]
pub struct ProtectedPart<'a> {
    /// The header.
    pub header: PKIHeader<'a>,
    /// The body.
    pub body: PKIBody<'a>,
}

const SEQUENCE: Identifier = Identifier { tag: Tag::SEQUENCE, constructed: true };

impl<'a> PKIMessage<'a> {
    /// Decodes a DER `PKIMessage`, the whole of `der`, its header and body, the protected
    /// part, held to the DER form ([`WithRaw`](crate::asn1::WithRaw)).
    ///
    /// # Errors
    /// [`CMPError::ASN1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, CMPError> {
        decode_whole(der)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration. The
    /// protection of a message read in another encoding is checked over its DER form, in
    /// which a string or a SET under an IMPLICIT tag is as it was read.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, CMPError> {
        let mut reader = SliceReader::new(ber, config);
        let value = reader.read::<Self>()?;
        reader.finish()?;
        Ok(value)
    }

    /// The header's and the body's octets as they were read, empty for a message that was not.
    #[cfg(feature = "mac")]
    pub(in crate::cmp) fn raw_parts(&self) -> (&'a [u8], &'a [u8]) {
        (self.header.raw, self.body.raw)
    }

    /// The header.
    pub fn header(&self) -> &PKIHeader<'a> {
        &self.header.value
    }

    /// The body.
    pub fn body(&self) -> &PKIBody<'a> {
        &self.body.value
    }

    /// Whether the message carries protection.
    pub fn is_protected(&self) -> bool {
        self.protection.is_some()
    }

    /// Checks `value` over the `ProtectedPart`, "the DER encoding of" a SEQUENCE of the
    /// header and the body (Section 5.1.3): a SEQUENCE header and the DER forms of the
    /// two, and failing that, if `as_read`, one over the two as they were read.
    fn verify_protected_part<V: ContentVerifier>(
        &self,
        verifier: &dyn Fn() -> Result<V, PKIXError>,
        as_read: bool,
    ) -> Result<(), CMPError> {
        let (header, body) = (self.header.raw, self.body.raw);
        if header.is_empty() || body.is_empty() {
            return Err(PKIXError::NoSignedBytes.into());
        }
        let sequence = |len: usize| -> Result<([u8; 16], usize), Error> {
            let mut sequence = [0u8; 16];
            let mut writer = Writer::new(&mut sequence);
            writer.write_header(SEQUENCE, u64::try_from(len).unwrap_or(u64::MAX))?;
            let written = writer.position();
            Ok((sequence, written))
        };
        let (start, start_len) = sequence(header.len().saturating_add(body.len()))?;
        let write_der = |sink: &mut dyn FnMut(&[u8])| {
            let work = DerFormWork::for_len(header.len().saturating_add(body.len()));
            let mut len = 0u64;
            for part in [header, body] {
                len = len.saturating_add(der_form_len_within(part, &Config::BER, &work)?);
            }
            let (start, start_len) = sequence(usize::try_from(len).unwrap_or(usize::MAX))?;
            sink(start.get(..start_len).unwrap_or_default());
            write_der_form(header, &Config::BER, sink)?;
            write_der_form(body, &Config::BER, sink)
        };
        let der = is_der_form(header, &Config::BER) && is_der_form(body, &Config::BER);
        let write_as_read = |sink: &mut dyn FnMut(&[u8])| {
            sink(start.get(..start_len).unwrap_or_default());
            sink(header);
            sink(body);
        };
        Ok(verify_pieces(verifier, as_read, der, &write_der, &write_as_read)?)
    }

    /// The protection's octets, and the algorithm they are to be checked under.
    fn protection(&self) -> Result<(&crate::x509::AlgorithmIdentifier<'a>, &'a [u8]), CMPError> {
        let (Some(protection), Some(algorithm)) = (&self.protection, &self.header().protection_alg)
        else {
            return Err(CMPError::NotProtected);
        };
        if protection.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature.into());
        }
        Ok((algorithm, protection.data()))
    }

    /// Checks signature-based protection (RFC 9810 Section 5.1.3.3) with a verifier from
    /// `provider`, which holds the sender's public key, over the DER form of the header
    /// and body, and for a provider that
    /// [accepts it](ContentVerifierProvider::accepts_signed_as_read), failing that, over
    /// the two as they were decoded.
    ///
    /// Which key the sender's is, from `sender`, `senderKID` and a certificate the verifier
    /// trusts, is the caller's to settle: a certificate in `extraCerts` is a hint, and
    /// verifying with its key shows only that its holder sent the message.
    ///
    /// # Errors
    /// [`CMPError::NotProtected`] without `protection` or `protectionAlg`, and
    /// [`CMPError::PKIX`] when the provider does not serve the algorithm or the message
    /// was built and not decoded, and [`CMPError::Signature`] when the signature does not
    /// verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), CMPError> {
        let (algorithm, value) = self.protection()?;
        let as_read = provider.accepts_signed_as_read();
        self.verify_protected_part(&|| provider.verifier(algorithm, value), as_read)
    }

    /// Checks MAC-based protection (RFC 9810 Section 5.1.3.1) with a verifier from
    /// `provider`, which holds the secret shared with the sender, over the header and body
    /// as [`verify_signature`](Self::verify_signature) has them.
    ///
    /// # Errors
    /// As [`verify_signature`](Self::verify_signature), for the MAC, one that does not
    /// verify being [`CMPError::MAC`].
    #[cfg(feature = "mac")]
    pub fn verify_mac<M: crate::operator::mac::MACVerifierProvider>(
        &self,
        provider: &M,
    ) -> Result<(), CMPError> {
        let (algorithm, value) = self.protection()?;
        let as_read = provider.accepts_authenticated_as_read();
        self.verify_protected_part(&|| provider.verifier(algorithm, value), as_read)
    }
}

/// `PKIMessages ::= SEQUENCE SIZE (1..MAX) OF PKIMessage` (RFC 9810 Section 5.1), the
/// content of a nested message.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIMessages<'a>(pub SequenceOf<'a, PKIMessage<'a>>);

impl<'a> PKIMessages<'a> {
    /// The messages, in order.
    pub fn iter(&self) -> crate::asn1::SequenceOfIter<'a, PKIMessage<'a>> {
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

    /// The messages of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(messages: &'a [PKIMessage<'a>]) -> Self {
        PKIMessages(SequenceOf::from_slice(messages))
    }
}

/// A PKI message to be made: the header and the body, and the certificates to send with
/// them. The method that writes it chooses the protection and sets `protectionAlg`. None writes an
/// `implicitConfirm` with a certificate that is encrypted
/// ([`CMPError::InvalidForCreation`]), whose confirmation is the proof of possession.
#[derive(Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIMessageBuilder<'a> {
    header: PKIHeader<'a>,
    body: PKIBody<'a>,
    extra_certs: Option<SequenceOf<'a, Certificate<'a>>>,
}

impl<'a> PKIMessageBuilder<'a> {
    /// A message with `header` and `body` and no extra certificates.
    pub const fn new(header: PKIHeader<'a>, body: PKIBody<'a>) -> Self {
        PKIMessageBuilder { header, body, extra_certs: None }
    }

    /// With `certificates` as `extraCerts`, which must not be empty: for a signed message
    /// the sender's protection certificate first, then its chain (Section 5.1.3.3).
    pub fn with_extra_certs(mut self, certificates: &'a [Certificate<'a>]) -> Self {
        self.extra_certs = Some(SequenceOf::from_slice(certificates));
        self
    }

    /// The header as it was given.
    #[cfg(all(feature = "kem", feature = "mac"))]
    pub(in crate::cmp) fn header(&self) -> &PKIHeader<'a> {
        &self.header
    }

    /// Refuses what no message has, however it is protected: an `implicitConfirm` granted for a
    /// certificate that is encrypted, and whose confirmation is the proof of possession (RFC 9810
    /// Section 5.2.8.3.2), and a `hashAlg` in a `certConf` of another version than `cmp2021`
    /// (Section 5.3.18).
    fn check(&self) -> Result<(), CMPError> {
        if self.header.general_info(&ID_IT_IMPLICIT_CONFIRM)?.is_some()
            && self.body.has_encrypted_certificate()
        {
            return Err(CMPError::InvalidForCreation(
                "implicitConfirm with an encrypted certificate, which has to be confirmed",
            ));
        }
        if let PKIBody::certConf(statuses) = &self.body
            && self.header.pvno != Pvno::cmp2021
            && statuses.iter().any(|status| status.is_ok_and(|status| status.hash_alg.is_some()))
        {
            return Err(CMPError::InvalidForCreation("hashAlg in a certConf is for cmp2021"));
        }
        Ok(())
    }

    fn message<'m>(
        &self,
        header: PKIHeader<'m>,
        protection: Option<BitString<'m>>,
    ) -> PKIMessage<'m>
    where
        'a: 'm,
    {
        PKIMessage {
            header: WithRaw { value: header, raw: &[] },
            body: WithRaw { value: self.body.clone(), raw: &[] },
            protection,
            extra_certs: self.extra_certs.clone(),
        }
    }

    /// Writes the DER `PKIMessage` with no protection into the front of `out`, zeroized
    /// first, and returns its length: for a message protected by other means, or an error
    /// message to a sender no key is shared with (Section 5.1.3).
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if `out` is too small or a value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, CMPError> {
        out.fill(0);
        self.check()?;
        let mut header = self.header.clone();
        header.protection_alg = None;
        Ok(encode_to_slice(&self.message(header, None), out)?.len())
    }

    /// As [`encode_out`](Self::encode_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`encode_out`](Self::encode_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, CMPError> {
        use crate::asn1::Encode;
        let mut header = self.header.clone();
        header.protection_alg = None;
        let capacity = self.message(header, None).encoded_len()?;
        crate::operator::written(capacity, |out| self.encode_out(out))
    }

    /// Signs the header and body with `signer` (RFC 9810 Section 5.1.3.3), whose algorithm
    /// becomes `protectionAlg`, and writes the DER `PKIMessage` into the front of `out`,
    /// zeroized first and left so on every error, returning its length. `out` must hold the
    /// message plus
    /// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets of working
    /// space.
    ///
    /// # Errors
    /// [`CMPError::PKIX`] or [`CMPError::Signature`] from the signer, and
    /// [`CMPError::ASN1`] if `out` is too small
    /// or a value cannot be encoded.
    pub fn sign_out<S: ContentSigner>(&self, signer: S, out: &mut [u8]) -> Result<usize, CMPError> {
        zeroized_on_error(out, |out| {
            self.check()?;
            let mut header = self.header.clone();
            header.protection_alg = Some(signer.algorithm_identifier());
            let part = ProtectedPart { header: header.clone(), body: self.body.clone() };
            let (front, value) = sign_encoded(&part, signer, out)?;
            let message = self.message(header, Some(BitString::new(0, value)?));
            Ok(encode_to_slice(&message, front)?.len())
        })
    }

    /// As [`sign_out`](Self::sign_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(&self, signer: S) -> Result<alloc::vec::Vec<u8>, CMPError> {
        use crate::asn1::Encode;
        let rest = self.message(self.header.clone(), None).encoded_len()?;
        let capacity = crate::operator::signed_capacity(rest, &signer, rest)?;
        crate::operator::written(capacity, |out| self.sign_out(signer, out))
    }

    /// Protects the header and body with `mac` (RFC 9810 Section 5.1.3.1), whose algorithm
    /// becomes `protectionAlg`, and writes the DER `PKIMessage` into the front of `out`,
    /// zeroized first and left so on every error, returning its length.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] if the MAC is longer than
    /// [`MAX_MAC_LEN`](crate::operator::mac::MAX_MAC_LEN), [`CMPError::PKIX`] or
    /// [`CMPError::MAC`] from the calculator, [`CMPError::MAC`] too for a MAC that is empty or all
    /// zero, which a device that wrote none leaves, and [`CMPError::ASN1`] if `out` is too small
    /// or a value cannot be encoded.
    #[cfg(feature = "mac")]
    pub fn protect_mac_out<'s, M>(&self, mut mac: M, out: &mut [u8]) -> Result<usize, CMPError>
    where
        M: crate::operator::mac::MACCalculator<'s>,
    {
        use crate::operator::mac::MAX_MAC_LEN;
        use bouncycastle_core::errors::MACError;
        use bouncycastle_utils::ct::ct_eq_zero_bytes;
        zeroized_on_error(out, |out| {
            self.check()?;
            if mac.max_mac_len() > MAX_MAC_LEN {
                return Err(CMPError::InvalidForCreation("the MAC is longer than MAX_MAC_LEN"));
            }
            let mut header = self.header.clone();
            header.protection_alg = Some(mac.algorithm_identifier());
            let part = ProtectedPart { header: header.clone(), body: self.body.clone() };
            // The protected part is encoded in `out` for the MAC to read, and overwritten.
            mac.do_update(encode_to_slice(&part, &mut *out)?);
            let mut value = [0u8; MAX_MAC_LEN];
            let len = mac.do_final_out(&mut value)?;
            let value = value.get(..len).unwrap_or_default();
            // What a calculator over a device that failed unnoticed leaves. Empty is zero too.
            if ct_eq_zero_bytes(value) {
                return Err(CMPError::MAC(MACError::GenericError("the calculator gave no MAC")));
            }
            let value = BitString::new(0, value)?;
            out.fill(0);
            Ok(encode_to_slice(&self.message(header, Some(value)), out)?.len())
        })
    }

    /// As [`protect_mac_out`](Self::protect_mac_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`protect_mac_out`](Self::protect_mac_out), less the buffer's.
    #[cfg(all(feature = "mac", feature = "alloc"))]
    pub fn protect_mac<'s, M>(&self, mac: M) -> Result<alloc::vec::Vec<u8>, CMPError>
    where
        M: crate::operator::mac::MACCalculator<'s>,
    {
        let mut header = self.header.clone();
        header.protection_alg = Some(mac.algorithm_identifier());
        use crate::asn1::Encode;
        let len = self.message(header, None).encoded_len()?;
        // The BIT STRING, its `[0]` and the headers that grow with it: 32 covers them.
        let capacity = len + crate::operator::mac::MAX_MAC_LEN + 32;
        crate::operator::written(capacity, |out| self.protect_mac_out(mac, out))
    }
}
