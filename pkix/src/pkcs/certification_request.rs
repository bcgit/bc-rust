//! `CertificationRequest`, PKCS #10 as RFC 2986 Section 4 gives it, with its builder.

use crate::PKIXError;
use crate::asn1::{
    Asn1, BitString, Config, Error, ErrorKind, OID, SetOf, SetOfIter, SliceReader, Tag, WithRaw,
    encode_to_slice, oid,
};
use crate::operator::{
    ContentSigner, ContentVerifierProvider, is_no_signature, sign_encoded, verify_signed,
    zeroized_on_error,
};
use crate::x509::{AlgorithmIdentifier, Attribute, Extensions, Name, SubjectPublicKeyInfo};

/// `pkcs-9-at-extensionRequest ::= { pkcs-9 14 }`, with `pkcs-9 ::= { iso(1) member-body(2)
/// us(840) rsadsi(113549) pkcs(1) 9 }` (RFC 2985 Section 5.4.2).
pub const ID_EXTENSION_REQUEST: OID<'static> = oid!("1.2.840.113549.1.9.14");

/// `CertificationRequest ::= SEQUENCE { certificationRequestInfo CertificationRequestInfo,
/// signatureAlgorithm AlgorithmIdentifier, signature BIT STRING }` (RFC 2986 Section 4.2).
///
/// Decoded with [`from_der`](Self::from_der) and checked with
/// [`verify_signature`](Self::verify_signature); made with [`CertificationRequestBuilder`].
#[derive(Asn1, Clone, Debug)]
pub struct CertificationRequest<'a> {
    /// The signed part, with the exact bytes the signature covers when decoded.
    pub certification_request_info: WithRaw<'a, CertificationRequestInfo<'a>>,
    /// The algorithm the subject signed with.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The signature over the DER of `certificationRequestInfo`.
    pub signature: BitString<'a>,
}

/// `CertificationRequestInfo ::= SEQUENCE { version INTEGER { v1(0) }, subject Name,
/// subjectPKInfo SubjectPublicKeyInfo, attributes [0] Attributes }` (RFC 2986 Section 4.1;
/// the module's tags are IMPLICIT). The version "shall be 0", and another is refused on
/// decode and encode.
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = version_is_v1)]
pub struct CertificationRequestInfo<'a> {
    /// `v1(0)`.
    pub version: u8,
    /// The name to be certified.
    pub subject: Name<'a>,
    /// The public key to be certified.
    pub subject_pk_info: SubjectPublicKeyInfo<'a>,
    /// Other information about the subject; the set is always present and may be empty.
    #[asn1(implicit = 0, tolerate(unsorted_set_of))]
    pub attributes: SetOf<'a, Attribute<'a>>,
}

fn version_is_v1(info: &CertificationRequestInfo<'_>) -> bool {
    info.version == 0
}

impl<'a> CertificationRequestInfo<'a> {
    /// The request information for `subject` and its key, with no attributes.
    pub fn new(subject: Name<'a>, subject_pk_info: SubjectPublicKeyInfo<'a>) -> Self {
        CertificationRequestInfo {
            version: 0,
            subject,
            subject_pk_info,
            attributes: SetOf::from_slice(&[]),
        }
    }

    /// The attributes, in the order the request has them: that of DER unless it was read
    /// under a configuration that tolerates another.
    pub fn attributes(&self) -> SetOfIter<'a, Attribute<'a>> {
        self.attributes.iter()
    }

    /// The extensions the subject asks for: the value of the `extensionRequest` attribute
    /// (RFC 2985 Section 5.4.2), if there is one.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if an attribute does not decode, the attribute is there twice or
    /// does not have its one value ([`ErrorKind::ConstraintViolated`]; it is "SINGLE VALUE
    /// TRUE"), or the value is not an `Extensions`.
    pub fn extension_request(&self) -> Result<Option<Extensions<'a>>, PKIXError> {
        let mut found = None;
        for attribute in self.attributes.iter() {
            let attribute = attribute?;
            if attribute.r#type != ID_EXTENSION_REQUEST {
                continue;
            }
            let mut values = attribute.values();
            let (Some(value), None, None) = (values.next(), values.next(), found.take()) else {
                return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
            };
            found = Some(value?.decode_as::<Extensions<'a>>(&Config::DER)?);
        }
        Ok(found)
    }
}

/// An `extensionRequest` attribute for `extensions`, encoded into `scratch` and borrowed
/// from it, to go into a request's attributes.
///
/// # Errors
/// [`PKIXError::ASN1`] if `scratch` is too small ([`ErrorKind::InsufficientSize`]) or the
/// extensions cannot be encoded.
pub fn extension_request_attribute<'s>(
    extensions: &Extensions<'_>,
    scratch: &'s mut [u8],
) -> Result<Attribute<'s>, PKIXError> {
    let written = {
        let values = [extensions.clone()];
        let attribute =
            AttributeOut { r#type: ID_EXTENSION_REQUEST, values: SetOf::from_slice(&values) };
        encode_to_slice(&attribute, &mut *scratch)?.len()
    };
    let encoded: &'s [u8] = &*scratch;
    let mut reader = SliceReader::new(encoded.get(..written).unwrap_or(&[]), &Config::DER);
    let attribute = reader.read::<Attribute<'s>>()?;
    reader.finish()?;
    Ok(attribute)
}

/// An `Attribute` over typed values, encode-only.
#[derive(Asn1)]
struct AttributeOut<'a> {
    r#type: OID<'a>,
    values: SetOf<'a, Extensions<'a>>,
}

/// `attributes [0] IMPLICIT SET OF Attribute` is the one SET of the request info that is not
/// under its own tag.
fn is_attributes(depth: usize, tag: Tag) -> bool {
    depth == 1 && tag == Tag::context(0)
}

impl<'a> CertificationRequest<'a> {
    /// Decodes a DER certification request, the whole of `der`, its signed part held to
    /// the DER form ([`WithRaw`](crate::asn1::WithRaw)).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the strict DER rules refuse, a version that is not
    /// `v1`, and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(der: &'a [u8], config: &Config) -> Result<Self, PKIXError> {
        let mut reader = SliceReader::new(der, config);
        let request = reader.read::<Self>()?;
        reader.finish()?;
        Ok(request)
    }

    /// The signed part.
    pub fn info(&self) -> &CertificationRequestInfo<'a> {
        &self.certification_request_info.value
    }

    /// The bytes the signature covers, as decoded.
    pub fn info_raw(&self) -> &'a [u8] {
        self.certification_request_info.raw
    }

    /// Checks the signature with a verifier from `provider`, which for the proof of
    /// possession a request is (RFC 2986 Section 3, Note 2) holds the request's own
    /// `subjectPKInfo` key: `signatureAlgorithm` must be one the provider serves, the
    /// signature whole octets, and the verifier must accept it over the
    /// `certificationRequestInfo`: over its DER form when it was read in another encoding,
    /// the attributes put in order, and failing that, for a provider that
    /// [accepts it](ContentVerifierProvider::accepts_signed_as_read), over the bytes as
    /// decoded. Nothing else about the request is checked.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`], [`PKIXError::UnusedBitsInSignature`],
    /// [`PKIXError::NoSignedBytes`] on a value built rather than decoded, and
    /// [`PKIXError::Signature`] when the value is not the algorithm's form or does not
    /// verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), PKIXError> {
        if self.signature.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature);
        }
        let signed = self.info_raw();
        if signed.is_empty() {
            return Err(PKIXError::NoSignedBytes);
        }
        verify_signed(
            provider,
            &self.signature_algorithm,
            signed,
            &is_attributes,
            self.signature.data(),
        )
    }

    /// Checks that the request is signed by the key it asks a certificate for, `provider_for`
    /// making the verifier for that key (`AnyKeyVerifierProvider::from_spki`, for one): whoever
    /// made the request held the private key. It says nothing of who that is, nor that the name
    /// and the extensions may be had, and a copy of the request passes as well as the first.
    ///
    /// A key that cannot sign, one for key agreement or a KEM, has no such signature, and shows
    /// possession in another way: for it this is an error, for a request that
    /// [`is_without_signature`](Self::is_without_signature) and for one with the proof of
    /// `operator::ecdh_pop` too.
    ///
    /// # Errors
    /// What `provider_for` refuses, and those of [`verify_signature`](Self::verify_signature).
    pub fn verify_proof_of_possession<P, F>(&self, provider_for: F) -> Result<(), PKIXError>
    where
        P: ContentVerifierProvider,
        F: FnOnce(&SubjectPublicKeyInfo<'_>) -> Result<P, PKIXError>,
    {
        self.verify_signature(&provider_for(&self.info().subject_pk_info)?)
    }

    /// Whether the request has no signature, and says so: its algorithm is `id-alg-noSignature`
    /// with NULL parameters (RFC 10002 Appendix C.1), for a key that cannot sign. **Such a request
    /// proves nothing**: whoever made it need not have the private key, and it may have been
    /// changed since. What it has for a signature, a hash, is not looked at.
    ///
    /// Possession of the key is then to be shown otherwise, in CMC by the answer to a challenge
    /// (`cmc::PopChallenge`, feature `mac`).
    pub fn is_without_signature(&self) -> bool {
        is_no_signature(&self.signature_algorithm)
    }

    /// The proof of possession by a static key agreement that the request has in place of a
    /// signature (RFC 6955 Section 6), **which is still to be checked**, or `None` if its algorithm
    /// is another: [`ecdh_pop`](crate::operator::ecdh_pop) has who can check it.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] for an algorithm with parameters, [`PKIXError::ASN1`] if
    /// the value is not a `DhSigStatic`, [`PKIXError::PopRecipient`] if it does not name its
    /// recipient, [`PKIXError::UnusedBitsInSignature`], and [`PKIXError::NoSignedBytes`] on a value
    /// built rather than decoded.
    #[cfg(all(feature = "ecdh", feature = "mac"))]
    pub fn ecdh_pop(&self) -> Result<Option<crate::operator::ecdh_pop::ECDHPop<'a>>, PKIXError> {
        crate::operator::ecdh_pop::ECDHPop::read(
            &self.signature_algorithm,
            &self.signature,
            self.info_raw(),
            is_attributes,
            &self.info().subject_pk_info,
        )
    }
}

/// A certification request to be signed: the subject's name and public key, and the
/// attributes it adds. [`sign_out`](Self::sign_out) signs with the subject's private key
/// and takes `signatureAlgorithm` from the signer.
///
/// ```
/// use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
/// use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
/// use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
/// use bouncycastle_pkix::x509::NameBuilder;
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
/// let mut spki_scratch = [0u8; 128];
/// let mut name_scratch = [0u8; 64];
/// let subject = NameBuilder::new(&mut name_scratch).with_common_name("example.org").finish()?;
///
/// let der = CertificationRequestBuilder::new(subject, pk.to_spki(&mut spki_scratch)?)
///     .sign(KeySigner::new(&sk, &mut rng)?)?;
///
/// let request = CertificationRequest::from_der(&der)?;
/// request.verify_signature(&KeyVerifierProvider::new(&pk))?;
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
#[derive(Clone, Debug)]
pub struct CertificationRequestBuilder<'a> {
    info: CertificationRequestInfo<'a>,
}

impl<'a> CertificationRequestBuilder<'a> {
    /// A request for `subject` and its key, with no attributes.
    pub fn new(subject: Name<'a>, subject_pk_info: SubjectPublicKeyInfo<'a>) -> Self {
        CertificationRequestBuilder {
            info: CertificationRequestInfo::new(subject, subject_pk_info),
        }
    }

    /// With `attributes` in place of those it has, from an
    /// [`AttributesBuilder`](crate::pkcs::AttributesBuilder), or from a slice by
    /// [`SetOf::from_slice`] after [`sort_der_set_of`](crate::asn1::sort_der_set_of).
    /// [`with_extension_request`](Self::with_extension_request) sets the usual one alone.
    pub fn with_attributes(mut self, attributes: SetOf<'a, Attribute<'a>>) -> Self {
        self.info.attributes = attributes;
        self
    }

    /// With an `extensionRequest` for `extensions` as the request's attributes, encoded into
    /// `scratch`: the extensions' encoding and about twenty octets more.
    ///
    /// ```
    /// # use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
    /// # use bouncycastle_digest::sha2::SHA256;
    /// # use bouncycastle_ec::P256;
    /// # use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
    /// # use bouncycastle_pkix::operator::KeySigner;
    /// # use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
    /// # use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
    /// # use bouncycastle_pkix::x509::{ExtensionsBuilder, KeyUsage, NameBuilder};
    /// # let mut rng = bouncycastle_rng::DefaultRNG::default();
    /// # let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
    /// # let mut spki_scratch = [0u8; 128];
    /// # let mut name_scratch = [0u8; 64];
    /// # let subject = NameBuilder::new(&mut name_scratch).with_common_name("example.org").finish()?;
    /// let mut extensions_scratch = [0u8; 64];
    /// let extensions = ExtensionsBuilder::new(&mut extensions_scratch)
    ///     .with_key_usage(true, KeyUsage::digitalSignature)
    ///     .finish()?;
    ///
    /// let mut request_scratch = [0u8; 64];
    /// let der = CertificationRequestBuilder::new(subject, pk.to_spki(&mut spki_scratch)?)
    ///     .with_extension_request(&extensions, &mut request_scratch)?
    ///     .sign(KeySigner::new(&sk, &mut rng)?)?;
    ///
    /// let request = CertificationRequest::from_der(&der)?;
    /// assert_eq!(request.info().extension_request()?, Some(extensions));
    /// # Ok::<(), bouncycastle_pkix::PKIXError>(())
    /// ```
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small ([`ErrorKind::InsufficientSize`]).
    pub fn with_extension_request(
        mut self,
        extensions: &Extensions<'_>,
        scratch: &'a mut [u8],
    ) -> Result<Self, PKIXError> {
        let written = {
            let values = [extensions.clone()];
            let attributes =
                [AttributeOut { r#type: ID_EXTENSION_REQUEST, values: SetOf::from_slice(&values) }];
            encode_to_slice(&SetOf::from_slice(&attributes), &mut *scratch)?.len()
        };
        let encoded: &'a [u8] = &*scratch;
        let mut reader = SliceReader::new(encoded.get(..written).unwrap_or(&[]), &Config::DER);
        self.info.attributes = reader.read()?;
        reader.finish()?;
        Ok(self)
    }

    /// As [`with_extension_request`](Self::with_extension_request), with `scratch` a `Vec`
    /// made the length the attribute needs: an empty one will do. What it held is
    /// overwritten.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn with_extension_request_vec_backed(
        self,
        extensions: &Extensions<'_>,
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        // The extensions in a SET, an attribute and a SET: three headers and the type.
        let len = crate::asn1::Encode::encoded_len(extensions)?.saturating_add(64);
        if scratch.len() < len {
            scratch.resize(len, 0);
        }
        self.with_extension_request(extensions, scratch)
    }

    /// Signs the request information with `signer`, over the subject's private key, and
    /// writes the DER `CertificationRequest` into the front of `out`, zeroized first and
    /// left so on every error, returning its length. `out` must hold the request plus
    /// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets of working
    /// space.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] from the signer, and [`PKIXError::ASN1`] if `out` is too
    /// small ([`ErrorKind::InsufficientSize`]) or a value cannot be encoded: attributes that
    /// are not in DER order ([`ErrorKind::SetOfNotSorted`]) among them.
    pub fn sign_out<S: ContentSigner>(self, signer: S, out: &mut [u8]) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| {
            let signature_algorithm = signer.algorithm_identifier();
            // The signed bytes are the request information's DER, encoded at the front for
            // the signer and again inside the request (DER is canonical, so identically).
            let (front, value) = sign_encoded(&self.info, signer, out)?;
            let request = CertificationRequest {
                certification_request_info: WithRaw { value: self.info.clone(), raw: &[] },
                signature_algorithm,
                signature: BitString::new(0, value)?,
            };
            Ok(encode_to_slice(&request, front)?.len())
        })
    }

    /// Signs with `signer` and returns the DER `CertificationRequest`:
    /// [`sign_out`](Self::sign_out) into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(self, signer: S) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        use crate::asn1::Encode;
        let capacity = crate::operator::signed_capacity(self.info.encoded_len()?, &signer, 0)?;
        crate::operator::written(capacity, |out| self.sign_out(signer, out))
    }

    /// Writes the request with a proof, for `recipient` alone, that the requester has `key`, the
    /// ECDH private key of its public key (RFC 6955 Section 6), as [`sign_out`](Self::sign_out)
    /// writes a signed one; [`ecdh_pop`](crate::operator::ecdh_pop) says what it proves and to
    /// whom. The working space is that of the proof: the recipient's issuer and serial number and
    /// about 80 octets.
    ///
    /// # Errors
    /// [`PKIXError::UnsupportedKeyAlgorithm`] if the request's key is not an `id-ecPublicKey`,
    /// [`PKIXError::PopRecipient`] if it, `key` and the recipient's are not on one curve, those of
    /// `key`, and [`PKIXError::ASN1`] as for [`sign_out`](Self::sign_out). That `key` is not the
    /// one of the request does not show: the recipient refuses the proof.
    #[cfg(all(feature = "ecdh", feature = "mac"))]
    pub fn finish_with_ecdh_pop_out<K>(
        self,
        key: &K,
        recipient: &crate::operator::ecdh_pop::ECDHPopRecipient<'_>,
        hash: crate::operator::key_agree::KeyAgreeHash,
        out: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        K: crate::operator::ecdh_pop::ECDHPopPrivateKey + ?Sized,
    {
        let signer = crate::operator::ecdh_pop::PopSigner::new(
            &self.info.subject_pk_info,
            key,
            recipient,
            hash,
        );
        zeroized_on_error(out, |out| self.sign_out(signer?, out))
    }

    /// [`finish_with_ecdh_pop_out`](Self::finish_with_ecdh_pop_out) into a buffer sized here.
    ///
    /// # Errors
    /// As [`finish_with_ecdh_pop_out`](Self::finish_with_ecdh_pop_out), less the buffer's.
    #[cfg(all(feature = "ecdh", feature = "mac", feature = "alloc"))]
    pub fn finish_with_ecdh_pop<K>(
        self,
        key: &K,
        recipient: &crate::operator::ecdh_pop::ECDHPopRecipient<'_>,
        hash: crate::operator::key_agree::KeyAgreeHash,
    ) -> Result<alloc::vec::Vec<u8>, PKIXError>
    where
        K: crate::operator::ecdh_pop::ECDHPopPrivateKey + ?Sized,
    {
        let signer = crate::operator::ecdh_pop::PopSigner::new(
            &self.info.subject_pk_info,
            key,
            recipient,
            hash,
        )?;
        self.sign(signer)
    }

    /// Writes the request without a signature, for a key that cannot sign, as
    /// [`sign_out`](Self::sign_out) writes a signed one with 22 octets of working space. What
    /// that says to a CA is in
    /// [`is_without_signature`](CertificationRequest::is_without_signature): nothing of the key.
    ///
    /// # Errors
    /// Those of [`sign_out`](Self::sign_out), less the signer's.
    #[cfg(feature = "digest")]
    pub fn finish_without_signature_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.sign_out(crate::operator::NoSignatureSigner::default(), out)
    }

    /// [`finish_without_signature_out`](Self::finish_without_signature_out) into a buffer sized
    /// here.
    ///
    /// # Errors
    /// As [`finish_without_signature_out`](Self::finish_without_signature_out), less the
    /// buffer's.
    #[cfg(all(feature = "alloc", feature = "digest"))]
    pub fn finish_without_signature(self) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        self.sign(crate::operator::NoSignatureSigner::default())
    }
}
