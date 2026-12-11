//! The PKI message and its protection, RFC 9810 Sections 5.1 and 5.1.3.

use crate::PkixError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Asn1, BitString, Config, Decode, SequenceOf, SliceReader, Tag, WithRaw, Writer, encode_to_slice,
};
use crate::cmp::body::PKIBody;
use crate::cmp::error::CmpError;
use crate::cmp::header::PKIHeader;
use crate::operator::{
    ContentSigner, ContentVerifier, ContentVerifierProvider, sign_encoded, zeroized_on_error,
};
use crate::x509::Certificate;

/// Decodes the whole of `der` as one `T` under strict DER.
pub(in crate::cmp) fn decode_whole<'a, T: Decode<'a>>(der: &'a [u8]) -> Result<T, CmpError> {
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
/// [`verify_mac`](Self::verify_mac) before anything in it is relied on.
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
    /// Decodes a DER `PKIMessage`, the whole of `der`.
    ///
    /// # Errors
    /// [`CmpError::Asn1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, CmpError> {
        decode_whole(der)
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

    /// Feeds `verifier` the DER of the `ProtectedPart`: a SEQUENCE header, then the header's
    /// and the body's bytes as they were decoded.
    fn update_protected_part(&self, verifier: &mut impl ContentVerifier) -> Result<(), CmpError> {
        let (header, body) = (self.header.raw, self.body.raw);
        if header.is_empty() || body.is_empty() {
            return Err(PkixError::NoSignedBytes.into());
        }
        let len = header.len().saturating_add(body.len());
        let mut sequence = [0u8; 16];
        let mut writer = Writer::new(&mut sequence);
        writer.write_header(SEQUENCE, u64::try_from(len).unwrap_or(u64::MAX))?;
        let written = writer.position();
        verifier.do_update(sequence.get(..written).unwrap_or_default());
        verifier.do_update(header);
        verifier.do_update(body);
        Ok(())
    }

    /// The protection's octets, and the algorithm they are to be checked under.
    fn protection(&self) -> Result<(&crate::x509::AlgorithmIdentifier<'a>, &'a [u8]), CmpError> {
        let (Some(protection), Some(algorithm)) = (&self.protection, &self.header().protection_alg)
        else {
            return Err(CmpError::NotProtected);
        };
        if protection.unused_bits() != 0 {
            return Err(PkixError::UnusedBitsInSignature.into());
        }
        Ok((algorithm, protection.data()))
    }

    /// Checks signature-based protection (RFC 9810 Section 5.1.3.3) with a verifier from
    /// `provider`, which holds the sender's public key, over the header and body as they
    /// were decoded.
    ///
    /// Which key the sender's is, from `sender`, `senderKID` and a certificate the verifier
    /// trusts, is the caller's to settle: a certificate in `extraCerts` is a hint, and
    /// verifying with its key shows only that its holder sent the message.
    ///
    /// # Errors
    /// [`CmpError::NotProtected`] without `protection` or `protectionAlg`, and
    /// [`CmpError::Operator`] when the provider does not serve the algorithm, the message
    /// was built and not decoded, or the signature does not verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), CmpError> {
        let (algorithm, value) = self.protection()?;
        let mut verifier = provider.verifier(algorithm)?;
        self.update_protected_part(&mut verifier)?;
        Ok(verifier.do_verify_final(value)?)
    }

    /// Checks MAC-based protection (RFC 9810 Section 5.1.3.1) with a verifier from
    /// `provider`, which holds the secret shared with the sender, over the header and body
    /// as they were decoded.
    ///
    /// # Errors
    /// As [`verify_signature`](Self::verify_signature), for the MAC.
    #[cfg(feature = "mac")]
    pub fn verify_mac<M: crate::operator::mac::MacVerifierProvider>(
        &self,
        provider: &M,
    ) -> Result<(), CmpError> {
        let (algorithm, value) = self.protection()?;
        let mut verifier = provider.verifier(algorithm)?;
        self.update_protected_part(&mut verifier)?;
        Ok(verifier.do_verify_final(value)?)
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

    /// The messages of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(messages: &'a [PKIMessage<'a>]) -> Self {
        PKIMessages(SequenceOf::from_slice(messages))
    }
}

/// A PKI message to be made: the header and the body, and the certificates to send with
/// them. The method that writes it chooses the protection and sets `protectionAlg`.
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
    /// [`CmpError::Asn1`] if `out` is too small or a value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, CmpError> {
        out.fill(0);
        let mut header = self.header.clone();
        header.protection_alg = None;
        Ok(encode_to_slice(&self.message(header, None), out)?.len())
    }

    /// Signs the header and body with `signer` (RFC 9810 Section 5.1.3.3), whose algorithm
    /// becomes `protectionAlg`, and writes the DER `PKIMessage` into the front of `out`,
    /// zeroized first and left so on every error, returning its length. `out` must hold the
    /// message plus
    /// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets of working
    /// space.
    ///
    /// # Errors
    /// [`CmpError::Operator`] from the signer, and [`CmpError::Asn1`] if `out` is too small
    /// or a value cannot be encoded.
    pub fn sign_out<S: ContentSigner>(&self, signer: S, out: &mut [u8]) -> Result<usize, CmpError> {
        zeroized_on_error(out, |out| {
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
    pub fn sign<S: ContentSigner>(&self, signer: S) -> Result<alloc::vec::Vec<u8>, CmpError> {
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
    /// [`CmpError::InvalidForCreation`] if the MAC is longer than
    /// [`MAX_MAC_LEN`](crate::operator::mac::MAX_MAC_LEN), [`CmpError::Operator`] from the
    /// calculator, and [`CmpError::Asn1`] if `out` is too small or a value cannot be
    /// encoded.
    #[cfg(feature = "mac")]
    pub fn protect_mac_out<'s, M>(&self, mut mac: M, out: &mut [u8]) -> Result<usize, CmpError>
    where
        M: crate::operator::mac::MacCalculator<'s>,
    {
        use crate::operator::mac::MAX_MAC_LEN;
        zeroized_on_error(out, |out| {
            if mac.max_mac_len() > MAX_MAC_LEN {
                return Err(CmpError::InvalidForCreation("the MAC is longer than MAX_MAC_LEN"));
            }
            let mut header = self.header.clone();
            header.protection_alg = Some(mac.algorithm_identifier());
            let part = ProtectedPart { header: header.clone(), body: self.body.clone() };
            // The protected part is encoded in `out` for the MAC to read, and overwritten.
            mac.do_update(encode_to_slice(&part, &mut *out)?);
            let mut value = [0u8; MAX_MAC_LEN];
            let len = mac.do_final_out(&mut value)?;
            let value = BitString::new(0, value.get(..len).unwrap_or_default())?;
            out.fill(0);
            Ok(encode_to_slice(&self.message(header, Some(value)), out)?.len())
        })
    }

    /// As [`protect_mac_out`](Self::protect_mac_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`protect_mac_out`](Self::protect_mac_out), less the buffer's.
    #[cfg(all(feature = "mac", feature = "alloc"))]
    pub fn protect_mac<'s, M>(&self, mac: M) -> Result<alloc::vec::Vec<u8>, CmpError>
    where
        M: crate::operator::mac::MacCalculator<'s>,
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
