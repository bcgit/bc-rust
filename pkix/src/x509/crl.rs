//! The certificate revocation list, RFC 5280 Section 5: the decoded types, signature
//! verification and [`CRLBuilder`].

use crate::PKIXError;
use crate::asn1::{
    Asn1, BitString, Config, Int, NO_IMPLICIT_SETS, SequenceOf, SequenceOfIter, SliceReader,
    WithRaw,
};
use crate::operator::{
    ContentSigner, ContentVerifierProvider, sign_encoded, verify_signed, zeroized_on_error,
};
use crate::x509::certificate::{AlgorithmIdentifier, Time, Version};
use crate::x509::certificate::{encode_out, encoded_len};
use crate::x509::extensions::Extensions;
use crate::x509::name::Name;
use crate::x509::signature::SerialNumber;

/// `CertificateList ::= SEQUENCE { tbsCertList TBSCertList, signatureAlgorithm
/// AlgorithmIdentifier, signatureValue BIT STRING }` (RFC 5280 Section 5.1): a CRL.
///
/// Decoded with [`from_der`](Self::from_der) and checked with
/// [`verify_signature`](Self::verify_signature); made with [`CRLBuilder`].
#[derive(Asn1, Clone, Debug)]
pub struct CertificateList<'a> {
    /// The signed part, with the exact bytes the signature covers when decoded.
    pub tbs_cert_list: WithRaw<'a, TBSCertList<'a>>,
    /// The algorithm the issuer signed with. "MUST contain the same algorithm identifier as
    /// the signature field in the sequence tbsCertList" (Section 5.1.1.2).
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The signature "computed upon the ASN.1 DER encoded tbsCertList" (Section 5.1.1.3).
    pub signature_value: BitString<'a>,
}

/// `TBSCertList` (RFC 5280 Section 5.1), the part the CRL issuer signs.
///
/// Decoding and encoding hold the version to the fields: "if present, MUST be v2", and CRL
/// extensions and CRL entry extensions need it. A `revokedCertificates` that is present
/// and empty is refused ("When there are no revoked certificates, the revoked certificates
/// list MUST be absent", Section 5.1.2.6). A value breaking either is
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated).
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = version_covers_fields)]
#[allow(clippy::upper_case_acronyms)]
pub struct TBSCertList<'a> {
    /// `Version OPTIONAL`: absent for a `v1` CRL, `v2` otherwise.
    pub version: Option<Version>,
    /// The signature algorithm, the same as the CRL's `signatureAlgorithm` (Section 5.1.2.2).
    pub signature: AlgorithmIdentifier<'a>,
    /// The CRL issuer's distinguished name, non-empty (Section 5.1.2.3).
    pub issuer: Name<'a>,
    /// When this CRL was issued.
    pub this_update: Time,
    /// The date by which the next CRL will be issued; a conforming issuer includes it
    /// (Section 5.1.2.5).
    pub next_update: Option<Time>,
    /// The revoked certificates; absent when there are none.
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub revoked_certificates: Option<SequenceOf<'a, RevokedCertificate<'a>>>,
    /// `[0] EXPLICIT Extensions OPTIONAL`, in a `v2` CRL only (Section 5.1.2.7).
    #[asn1(explicit = 0)]
    pub crl_extensions: Option<Extensions<'a>>,
}

/// One entry of `revokedCertificates`: `SEQUENCE { userCertificate CertificateSerialNumber,
/// revocationDate Time, crlEntryExtensions Extensions OPTIONAL }` (RFC 5280 Section 5.1).
#[derive(Asn1, Clone, Debug)]
pub struct RevokedCertificate<'a> {
    /// The revoked certificate's serial number.
    pub user_certificate: Int<'a>,
    /// "The date on which the revocation occurred" (Section 5.1.2.6).
    pub revocation_date: Time,
    /// The entry's extensions (Section 5.3), in a `v2` CRL only.
    pub crl_entry_extensions: Option<Extensions<'a>>,
}

impl<'a> RevokedCertificate<'a> {
    /// An entry with no extensions.
    pub const fn new(user_certificate: Int<'a>, revocation_date: Time) -> Self {
        RevokedCertificate { user_certificate, revocation_date, crl_entry_extensions: None }
    }

    /// With the entry's extensions, which make the CRL `v2`.
    pub fn with_extensions(mut self, extensions: Extensions<'a>) -> Self {
        self.crl_entry_extensions = Some(extensions);
        self
    }
}

/// Whether any entry has extensions. An entry that does not decode is left to surface,
/// with its own error, when it is read.
fn any_entry_extensions(entries: &Option<SequenceOf<'_, RevokedCertificate<'_>>>) -> bool {
    entries
        .iter()
        .flat_map(|entries| entries.iter())
        .any(|entry| matches!(entry, Ok(RevokedCertificate { crl_entry_extensions: Some(_), .. })))
}

fn version_covers_fields(tbs: &TBSCertList<'_>) -> bool {
    match tbs.version {
        Some(Version::V2) => true,
        Some(_) => false,
        None => tbs.crl_extensions.is_none() && !any_entry_extensions(&tbs.revoked_certificates),
    }
}

impl<'a> TBSCertList<'a> {
    /// The entries, in order; none when `revokedCertificates` is absent.
    pub fn revoked_certificates(
        &self,
    ) -> impl Iterator<Item = Result<RevokedCertificate<'a>, PKIXError>> + '_ {
        let entries: Option<SequenceOfIter<'a, RevokedCertificate<'a>>> =
            self.revoked_certificates.as_ref().map(|entries| entries.iter());
        entries.into_iter().flatten().map(|entry| entry.map_err(PKIXError::from))
    }

    /// The entry for `serial_number`, an [`Int`] or a `u64`, if the CRL lists it. Entries
    /// are matched by serial number alone: on an indirect CRL, whose entries may belong to
    /// other issuers (the certificate issuer entry extension, Section 5.3.3), that is the
    /// caller's to resolve.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if an entry before the match does not decode.
    pub fn find_revoked<'s>(
        &self,
        serial_number: impl Into<SerialNumber<'s>>,
    ) -> Result<Option<RevokedCertificate<'a>>, PKIXError> {
        let serial_number = serial_number.into();
        let serial_number = serial_number.as_int()?;
        for entry in self.revoked_certificates() {
            let entry = entry?;
            if entry.user_certificate.as_bytes() == serial_number.as_bytes() {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// The length of the DER encoding.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PKIXError> {
        encoded_len(self)
    }

    /// Writes the DER encoding, the bytes a signature covers, into the front of `out`,
    /// zeroized first, and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is shorter than [`encoded_len`](Self::encoded_len) or a
    /// value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PKIXError> {
        encode_out(self, out)
    }

    /// The DER encoding: [`encode_out`](Self::encode_out) into a buffer sized here.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }
}

impl<'a> CertificateList<'a> {
    /// A CRL from its parts, for a signature made elsewhere: `signature_value` is the
    /// signature over the DER of `tbs` and `signature_algorithm` is `tbs.signature`.
    pub fn new(
        tbs: TBSCertList<'a>,
        signature_algorithm: AlgorithmIdentifier<'a>,
        signature_value: BitString<'a>,
    ) -> Self {
        CertificateList {
            tbs_cert_list: WithRaw { value: tbs, raw: &[] },
            signature_algorithm,
            signature_value,
        }
    }

    /// Decodes a DER CRL, the whole of `der`, its signed part held to the DER form as a
    /// certificate's is ([`Certificate::from_der`](crate::x509::Certificate::from_der)).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the strict DER rules refuse, a constraint of
    /// [`TBSCertList`] broken, and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// Decodes a CRL in BER, the whole of `ber`: any length form, an encoded DEFAULT
    /// and the members of a SET in any order, as [`from_ber_with`](Self::from_ber_with)
    /// reads under [`Config::BER`] with every tolerance, and beyond that a string in
    /// segments. One with such a string is written again into `scratch` with its strings
    /// whole and read there, for which [`definite_len`](crate::asn1::definite_len) of its
    /// length serves; without one `scratch` may be empty. `scratch` is zeroized first.
    ///
    /// [`verify_signature`](Self::verify_signature) is over the DER form of what was
    /// signed, whichever way it was read. A provider that accepts the encoding as it was
    /// read is given that of `ber` unless the signed part has a string in segments, when
    /// it is the encoding in `scratch`.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the BER rules refuse, a constraint of the types
    /// broken, trailing bytes, and a `scratch` that is too short.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(
            crate::x509::certificate::unsegmented(ber, scratch)?,
            &crate::x509::certificate::BER,
        )
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length `ber` needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(der: &'a [u8], config: &Config) -> Result<Self, PKIXError> {
        let mut reader = SliceReader::new(der, config);
        let crl = reader.read::<Self>()?;
        reader.finish()?;
        Ok(crl)
    }

    /// The signed part.
    pub fn tbs(&self) -> &TBSCertList<'a> {
        &self.tbs_cert_list.value
    }

    /// The issuer's name.
    pub fn issuer(&self) -> &Name<'a> {
        &self.tbs().issuer
    }

    /// When the CRL was issued.
    pub fn this_update(&self) -> &Time {
        &self.tbs().this_update
    }

    /// When the next CRL is due by, if the CRL says.
    pub fn next_update(&self) -> Option<&Time> {
        self.tbs().next_update.as_ref()
    }

    /// As [`TBSCertList::find_revoked`].
    ///
    /// # Errors
    /// Those of [`TBSCertList::find_revoked`].
    pub fn find_revoked<'s>(
        &self,
        serial_number: impl Into<SerialNumber<'s>>,
    ) -> Result<Option<RevokedCertificate<'a>>, PKIXError> {
        self.tbs().find_revoked(serial_number)
    }

    /// The bytes the signature covers, as decoded; empty on a value built with
    /// [`new`](Self::new).
    pub fn tbs_raw(&self) -> &'a [u8] {
        self.tbs_cert_list.raw
    }

    /// The length of the DER encoding.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PKIXError> {
        encoded_len(self)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is shorter than [`encoded_len`](Self::encoded_len) or a
    /// value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PKIXError> {
        encode_out(self, out)
    }

    /// The DER encoding: [`encode_out`](Self::encode_out) into a buffer sized here.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }

    /// Checks the signature with a verifier from `provider`, which holds the CRL issuer's
    /// key: `signatureAlgorithm` and `tbsCertList.signature` must be the same identifier
    /// (Section 5.1.1.2) and one the provider serves, the signature value whole octets, and
    /// the verifier must accept it over the TBSCertList, as
    /// [`Certificate::verify_signature`](crate::x509::Certificate::verify_signature) has
    /// it for one read in another encoding than DER. Nothing else is checked: not the dates, the issuer's name, or the extensions.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`], [`PKIXError::UnusedBitsInSignature`],
    /// [`PKIXError::NoSignedBytes`] on a CRL built rather than decoded, and
    /// [`PKIXError::Signature`] when the value is not the algorithm's form or does not
    /// verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), PKIXError> {
        if self.signature_algorithm != self.tbs().signature {
            return Err(PKIXError::AlgorithmMismatch);
        }
        if self.signature_value.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature);
        }
        let signed = self.tbs_raw();
        if signed.is_empty() {
            return Err(PKIXError::NoSignedBytes);
        }
        let value = self.signature_value.data();
        verify_signed(provider, &self.signature_algorithm, signed, NO_IMPLICIT_SETS, value)
    }
}

/// A CRL to be signed: what the issuer decides, with the signature algorithm left to the
/// signer. [`sign_out`](Self::sign_out) takes the `signature` field from the signer's
/// identifier, and the version from the fields present: `v2` with CRL extensions or an
/// entry extension, absent without.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_pkix::asn1::{Int, SequenceOf};
/// use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
/// use bouncycastle_pkix::x509::{
///     CRLBuilder, CertificateList, NameBuilder, RevokedCertificate, Time,
/// };
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
/// let mut name_scratch = [0u8; 64];
/// let issuer = NameBuilder::new(&mut name_scratch).with_common_name("Example CA").finish()?;
///
/// let revoked = [RevokedCertificate::new(Int::new(&[0x12, 0x34])?, Time::new(2026, 6, 1, 0, 0, 0)?)];
/// let der = CRLBuilder::new(issuer, Time::new(2026, 7, 1, 0, 0, 0)?)
///     .with_next_update(Time::new(2026, 8, 1, 0, 0, 0)?)
///     .with_revoked_certificates(SequenceOf::from_slice(&revoked))
///     .sign(KeySigner::new(&sk, &mut rng)?)?;
///
/// let crl = CertificateList::from_der(&der)?;
/// crl.verify_signature(&KeyVerifierProvider::new(&pk))?;
/// assert!(crl.tbs().find_revoked(0x1234u64)?.is_some());
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
#[derive(Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct CRLBuilder<'a> {
    issuer: Name<'a>,
    this_update: Time,
    next_update: Option<Time>,
    revoked_certificates: Option<SequenceOf<'a, RevokedCertificate<'a>>>,
    crl_extensions: Option<Extensions<'a>>,
}

impl<'a> CRLBuilder<'a> {
    /// A CRL from `issuer`, issued at `this_update`, with no revoked certificates.
    pub fn new(issuer: Name<'a>, this_update: Time) -> Self {
        CRLBuilder {
            issuer,
            this_update,
            next_update: None,
            revoked_certificates: None,
            crl_extensions: None,
        }
    }

    /// Sets `nextUpdate`: "Conforming CRL issuers MUST include the nextUpdate field in all
    /// CRLs" (Section 5.1.2.5).
    pub fn with_next_update(mut self, next_update: Time) -> Self {
        self.next_update = Some(next_update);
        self
    }

    /// Sets the revoked certificates, which a caller holding a slice of entries makes with
    /// [`SequenceOf::from_slice`]. An empty list is left out, as Section 5.1.2.6 has it.
    pub fn with_revoked_certificates(
        mut self,
        revoked_certificates: SequenceOf<'a, RevokedCertificate<'a>>,
    ) -> Self {
        self.revoked_certificates =
            if revoked_certificates.is_empty() { None } else { Some(revoked_certificates) };
        self
    }

    /// Sets the CRL extensions (Section 5.2), which make the CRL `v2`. A conforming issuer
    /// includes the CRL number and the authority key identifier.
    pub fn with_extensions(mut self, extensions: Extensions<'a>) -> Self {
        self.crl_extensions = Some(extensions);
        self
    }

    /// Signs with `signer`, under its algorithm identifier, and writes the DER
    /// `CertificateList` into the front of `out`, zeroized first and left so on every
    /// error, returning its length. `out` must hold the CRL plus
    /// [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets of working
    /// space.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for an empty issuer (Section 5.1.2.3),
    /// [`PKIXError::Signature`] from the signer, and [`PKIXError::ASN1`] if `out` is too
    /// small ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize))
    /// or a value cannot be encoded.
    pub fn sign_out<S: ContentSigner>(self, signer: S, out: &mut [u8]) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| {
            if self.issuer.is_empty() {
                return Err(PKIXError::InvalidForCreation("the issuer name is empty"));
            }
            let identifier = signer.algorithm_identifier();
            let tbs = self.tbs(&signer);
            // The signed bytes are the TBSCertList's DER, encoded at the front for the
            // signer and again inside the CRL (DER is canonical, so identically).
            let (front, value) = sign_encoded(&tbs, signer, out)?;
            CertificateList::new(tbs, identifier, BitString::new(0, value)?).encode_out(front)
        })
    }

    /// Signs with `signer` and returns the DER `CertificateList`:
    /// [`sign_out`](Self::sign_out) into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(self, signer: S) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        let to_sign = self.clone().tbs(&signer).encoded_len()?;
        let capacity = crate::operator::signed_capacity(to_sign, &signer, 0)?;
        crate::operator::written(capacity, |out| self.sign_out(signer, out))
    }

    /// The `TBSCertList` of these fields under `signer`'s algorithm identifier.
    fn tbs<S: ContentSigner>(self, signer: &S) -> TBSCertList<'a> {
        let v2 = self.crl_extensions.is_some() || any_entry_extensions(&self.revoked_certificates);
        TBSCertList {
            version: v2.then_some(Version::V2),
            signature: signer.algorithm_identifier(),
            issuer: self.issuer,
            this_update: self.this_update,
            next_update: self.next_update,
            revoked_certificates: self.revoked_certificates,
            crl_extensions: self.crl_extensions,
        }
    }
}
