//! Certificate, CRL and CRL entry extensions, RFC 5280 Sections 4.2, 5.2 and 5.3: the
//! container with a typed reader for each, and the values of basicConstraints (Section 4.2.1.9), keyUsage
//! (Section 4.2.1.3), extKeyUsage (Section 4.2.1.12) and cRLNumber (Section 5.2.3).

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, Config, Decode, Encode, ErrorKind, Int, NamedBits, OID, OctetString, SequenceOf,
    SequenceOfIter, SliceReader, Tag, Writer, encode_to_slice, header_len,
};
use crate::scratch::Scratch;

use crate::PKIXError;
use crate::x509::attribute::SubjectDirectoryAttributes;
use crate::x509::certificate::Certificate;
#[cfg(feature = "digest")]
use crate::x509::certificate::SubjectPublicKeyInfo;
use crate::x509::crl_entry::{CRLReason, InvalidityDate};
use crate::x509::distribution_point::{CRLDistributionPoints, IssuingDistributionPoint};
use crate::x509::general_name::GeneralNames;
use crate::x509::info_access::{AuthorityInfoAccess, SubjectInfoAccess};
use crate::x509::key_identifier::AuthorityKeyIdentifier;
use crate::x509::name_constraints::NameConstraints;
use crate::x509::oid::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_ISSUER,
    ID_CE_CERTIFICATE_POLICIES, ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_CRL_NUMBER, ID_CE_CRL_REASONS,
    ID_CE_DELTA_CRL_INDICATOR, ID_CE_EXT_KEY_USAGE, ID_CE_FRESHEST_CRL, ID_CE_INHIBIT_ANY_POLICY,
    ID_CE_INVALIDITY_DATE, ID_CE_ISSUER_ALT_NAME, ID_CE_ISSUING_DISTRIBUTION_POINT,
    ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS, ID_CE_POLICY_CONSTRAINTS, ID_CE_POLICY_MAPPINGS,
    ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES, ID_CE_SUBJECT_KEY_IDENTIFIER,
    ID_PE_AUTHORITY_INFO_ACCESS, ID_PE_SUBJECT_INFO_ACCESS,
};
use crate::x509::policies::{CertificatePolicies, PolicyConstraints, PolicyMappings};

/// The most elements an [`Extensions`] or a
/// [`CertificatePolicies`](crate::x509::CertificatePolicies) value is read or written with:
/// the bound on the check that none repeats.
pub const MAX_EXTENSIONS: usize = 128;

/// `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension` (RFC 5280 Section 4.1.2.9), of at
/// most [`MAX_EXTENSIONS`].
///
/// "A certificate MUST NOT include more than one instance of a particular extension" (Section
/// 4.2): a repeated `extnID`, or more extensions than the bound, is refused on decode and
/// encode as
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)", validate = no_repeated_extension)]
pub struct Extensions<'a>(pub SequenceOf<'a, Extension<'a>>);

fn no_repeated_extension(extensions: &Extensions<'_>) -> bool {
    match extensions.0.encoded() {
        Some(elements) => no_repeated_id(leading_ids(elements)),
        None => no_repeated_id(extensions.iter().map(|e| e.ok().map(|e| e.extn_id))),
    }
}

/// The identifier each of `elements` starts with, a SEQUENCE whose first component is an
/// OBJECT IDENTIFIER; `None` for an element with no such start, which is left to surface,
/// with its own error, when it is read as what it should be. Nothing after the identifier
/// is read.
pub(in crate::x509) fn leading_ids<'a>(
    mut elements: SliceReader<'a>,
) -> impl Iterator<Item = Option<OID<'a>>> + Clone {
    core::iter::from_fn(move || {
        if elements.is_empty() {
            return None;
        }
        let Ok((raw, ())) = elements.read_with_raw(|r| r.read::<Any<'a>>().map(drop)) else {
            elements = SliceReader::new(&[], elements.config());
            return None;
        };
        let id = SliceReader::new(raw, elements.config()).read_tlv_with(
            Some(Tag::SEQUENCE),
            |header, contents| {
                let components = contents.read_contents()?;
                if !header.constructed() {
                    return Err(crate::asn1::Error::new(
                        ErrorKind::WrongUniversalForm,
                        header.offset(),
                    ));
                }
                SliceReader::new(components, contents.config()).read::<OID<'a>>()
            },
        );
        Some(id.ok())
    })
}

/// Whether no two of `ids` are equal and there are at most [`MAX_EXTENSIONS`] elements, one
/// with no identifier counted. The bound is what keeps comparing every pair cheap.
pub(in crate::x509) fn no_repeated_id<'a>(
    mut ids: impl Iterator<Item = Option<OID<'a>>> + Clone,
) -> bool {
    let mut count = 0usize;
    while let Some(id) = ids.next() {
        count += 1;
        if count > MAX_EXTENSIONS {
            return false;
        }
        let Some(id) = id else { continue };
        let rest = ids.clone().take(MAX_EXTENSIONS);
        if rest.flatten().any(|other| other == id) {
            return false;
        }
    }
    true
}

impl<'a> Extensions<'a> {
    /// The extensions, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, Extension<'a>> {
        self.0.iter()
    }

    /// The number of extensions, at least one.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Never true for a decoded value; here for the collection shape.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The extension identified by `id`, if present.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if an extension before it does not decode.
    pub fn get(&self, id: &OID<'_>) -> Result<Option<Extension<'a>>, PKIXError> {
        for extension in self.iter() {
            let extension = extension?;
            if extension.extn_id == *id {
                return Ok(Some(extension));
            }
        }
        Ok(None)
    }

    /// The basicConstraints extension's value, if present (Section 4.2.1.9).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `BasicConstraints`, or breaks its rule
    /// on `pathLenConstraint`.
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, PKIXError> {
        self.get(&ID_CE_BASIC_CONSTRAINTS)?.map(|e| e.value()).transpose()
    }

    /// The keyUsage extension's value, if present (Section 4.2.1.3).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER named bit list.
    pub fn key_usage(&self) -> Result<Option<KeyUsage<'a>>, PKIXError> {
        self.get(&ID_CE_KEY_USAGE)?.map(|e| e.value()).transpose()
    }

    /// The extKeyUsage extension's value, if present (Section 4.2.1.12).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `ExtKeyUsageSyntax`.
    pub fn extended_key_usage(&self) -> Result<Option<ExtendedKeyUsage<'a>>, PKIXError> {
        self.get(&ID_CE_EXT_KEY_USAGE)?.map(|e| e.value()).transpose()
    }

    /// The cRLDistributionPoints extension's value, if present (Section 4.2.1.13).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `CRLDistributionPoints`.
    pub fn crl_distribution_points(&self) -> Result<Option<CRLDistributionPoints<'a>>, PKIXError> {
        self.get(&ID_CE_CRL_DISTRIBUTION_POINTS)?.map(|e| e.value()).transpose()
    }

    /// The issuingDistributionPoint extension's value, if present: a CRL extension (Section
    /// 5.2.5).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `IssuingDistributionPoint`.
    pub fn issuing_distribution_point(
        &self,
    ) -> Result<Option<IssuingDistributionPoint<'a>>, PKIXError> {
        self.get(&ID_CE_ISSUING_DISTRIBUTION_POINT)?.map(|e| e.value()).transpose()
    }

    /// The authorityKeyIdentifier extension's value, if present (Sections 4.2.1.1 and 5.2.1).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `AuthorityKeyIdentifier`.
    pub fn authority_key_identifier(
        &self,
    ) -> Result<Option<AuthorityKeyIdentifier<'a>>, PKIXError> {
        self.get(&ID_CE_AUTHORITY_KEY_IDENTIFIER)?.map(|e| e.value()).transpose()
    }

    /// The subjectKeyIdentifier extension's value, the identifier, if present (Section 4.2.1.2).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER OCTET STRING.
    pub fn subject_key_identifier(&self) -> Result<Option<OctetString<'a>>, PKIXError> {
        self.get(&ID_CE_SUBJECT_KEY_IDENTIFIER)?.map(|e| e.value()).transpose()
    }

    /// The certificatePolicies extension's value, if present (Section 4.2.1.4).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `CertificatePolicies`.
    pub fn certificate_policies(&self) -> Result<Option<CertificatePolicies<'a>>, PKIXError> {
        self.get(&ID_CE_CERTIFICATE_POLICIES)?.map(|e| e.value()).transpose()
    }

    /// The policyMappings extension's value, if present (Section 4.2.1.5).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `PolicyMappings`.
    pub fn policy_mappings(&self) -> Result<Option<PolicyMappings<'a>>, PKIXError> {
        self.get(&ID_CE_POLICY_MAPPINGS)?.map(|e| e.value()).transpose()
    }

    /// The subjectAltName extension's value, if present (Section 4.2.1.6).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `GeneralNames`.
    pub fn subject_alt_name(&self) -> Result<Option<GeneralNames<'a>>, PKIXError> {
        self.get(&ID_CE_SUBJECT_ALT_NAME)?.map(|e| e.value()).transpose()
    }

    /// The issuerAltName extension's value, if present (Sections 4.2.1.7 and 5.2.2).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `GeneralNames`.
    pub fn issuer_alt_name(&self) -> Result<Option<GeneralNames<'a>>, PKIXError> {
        self.get(&ID_CE_ISSUER_ALT_NAME)?.map(|e| e.value()).transpose()
    }

    /// The subjectDirectoryAttributes extension's value, if present (Section 4.2.1.8).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `SubjectDirectoryAttributes`.
    pub fn subject_directory_attributes(
        &self,
    ) -> Result<Option<SubjectDirectoryAttributes<'a>>, PKIXError> {
        self.get(&ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES)?.map(|e| e.value()).transpose()
    }

    /// The nameConstraints extension's value, if present (Section 4.2.1.10).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `NameConstraints`.
    pub fn name_constraints(&self) -> Result<Option<NameConstraints<'a>>, PKIXError> {
        self.get(&ID_CE_NAME_CONSTRAINTS)?.map(|e| e.value()).transpose()
    }

    /// The policyConstraints extension's value, if present (Section 4.2.1.11).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `PolicyConstraints`.
    pub fn policy_constraints(&self) -> Result<Option<PolicyConstraints>, PKIXError> {
        self.get(&ID_CE_POLICY_CONSTRAINTS)?.map(|e| e.value()).transpose()
    }

    /// The inhibitAnyPolicy extension's value, the number of further certificates in which
    /// anyPolicy is still honoured, if present (Section 4.2.1.14).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER INTEGER from 0 to 2^32 - 1.
    pub fn inhibit_any_policy(&self) -> Result<Option<u32>, PKIXError> {
        self.get(&ID_CE_INHIBIT_ANY_POLICY)?.map(|e| e.value()).transpose()
    }

    /// The freshestCRL extension's value, where the delta CRLs are, if present (Sections
    /// 4.2.1.15 and 5.2.6).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `CRLDistributionPoints`.
    pub fn freshest_crl(&self) -> Result<Option<CRLDistributionPoints<'a>>, PKIXError> {
        self.get(&ID_CE_FRESHEST_CRL)?.map(|e| e.value()).transpose()
    }

    /// The authorityInfoAccess extension's value, if present (Sections 4.2.2.1 and 5.2.7).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `AuthorityInfoAccessSyntax`.
    pub fn authority_info_access(&self) -> Result<Option<AuthorityInfoAccess<'a>>, PKIXError> {
        self.get(&ID_PE_AUTHORITY_INFO_ACCESS)?.map(|e| e.value()).transpose()
    }

    /// The subjectInfoAccess extension's value, if present (Section 4.2.2.2).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `SubjectInfoAccessSyntax`.
    pub fn subject_info_access(&self) -> Result<Option<SubjectInfoAccess<'a>>, PKIXError> {
        self.get(&ID_PE_SUBJECT_INFO_ACCESS)?.map(|e| e.value()).transpose()
    }

    /// The cRLNumber extension's value, if present: a CRL extension (Section 5.2.3).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER non-negative INTEGER.
    pub fn crl_number(&self) -> Result<Option<CRLNumber<'a>>, PKIXError> {
        self.get(&ID_CE_CRL_NUMBER)?.map(|e| e.value()).transpose()
    }

    /// The deltaCRLIndicator extension's value, the number of the CRL this one is a delta
    /// to, if present: a CRL extension (Section 5.2.4).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER non-negative INTEGER.
    pub fn delta_crl_indicator(&self) -> Result<Option<CRLNumber<'a>>, PKIXError> {
        self.get(&ID_CE_DELTA_CRL_INDICATOR)?.map(|e| e.value()).transpose()
    }

    /// The reasonCode extension's value, if present: a CRL entry extension (Section 5.3.1).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `CRLReason` with one of its values.
    pub fn reason_code(&self) -> Result<Option<CRLReason>, PKIXError> {
        self.get(&ID_CE_CRL_REASONS)?.map(|e| e.value()).transpose()
    }

    /// The invalidityDate extension's value, if present: a CRL entry extension (Section
    /// 5.3.2).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER GeneralizedTime in whole seconds.
    pub fn invalidity_date(&self) -> Result<Option<InvalidityDate>, PKIXError> {
        self.get(&ID_CE_INVALIDITY_DATE)?.map(|e| e.value()).transpose()
    }

    /// The certificateIssuer extension's value, if present: a CRL entry extension of an
    /// indirect CRL (Section 5.3.3), which CRL issuers "MUST mark .. as critical".
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the value is not a DER `GeneralNames`.
    pub fn certificate_issuer(&self) -> Result<Option<GeneralNames<'a>>, PKIXError> {
        self.get(&ID_CE_CERTIFICATE_ISSUER)?.map(|e| e.value()).transpose()
    }

    /// The first critical extension whose identifier is not in `recognized`. Section 4.2: "A
    /// certificate-using system MUST reject the certificate if it encounters a critical
    /// extension it does not recognize"; the caller lists the ones it handles, which this
    /// module's typed readers help with and do not decide.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if an extension does not decode.
    pub fn unrecognized_critical(
        &self,
        recognized: &[OID<'_>],
    ) -> Result<Option<Extension<'a>>, PKIXError> {
        for extension in self.iter() {
            let extension = extension?;
            if extension.critical && !recognized.contains(&extension.extn_id) {
                return Ok(Some(extension));
            }
        }
        Ok(None)
    }

    /// Extensions from a slice, in its order, encoded into `scratch` and borrowed from it.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)), the
    /// slice is empty or an identifier repeats
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)).
    pub fn from_slice<'s>(
        extensions: &[Extension<'_>],
        scratch: &'s mut [u8],
    ) -> Result<Extensions<'s>, PKIXError> {
        let encoded = encode_to_slice(&SequenceOf::from_slice(extensions), scratch)?;
        let mut reader = SliceReader::new(encoded, &Config::DER);
        let extensions = reader.read::<Extensions<'s>>()?;
        reader.finish()?;
        Ok(extensions)
    }
}

/// Builds [`Extensions`] an extension at a time, each value encoded straight into one
/// scratch buffer:
///
/// ```
/// use bouncycastle_pkix::x509::{BasicConstraints, ExtensionsBuilder, KeyUsage};
///
/// let mut scratch = [0u8; 64];
/// let extensions = ExtensionsBuilder::new(&mut scratch)
///     .with_basic_constraints(true, BasicConstraints::ca())
///     .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
///     .finish()?;
/// assert!(extensions.basic_constraints()?.is_some_and(|bc| bc.is_ca()));
/// assert!(extensions.key_usage()?.is_some_and(|ku| ku.has(KeyUsage::cRLSign)));
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
///
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after it
/// do nothing. An extension with no step of its own goes in by [`with_value`](Self::with_value).
#[derive(Debug)]
pub struct ExtensionsBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the extensions from its start.
    len: usize,
    error: Option<PKIXError>,
}

impl<'s> ExtensionsBuilder<'s> {
    /// No extensions yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        ExtensionsBuilder { scratch: Scratch::Fixed(scratch), len: 0, error: None }
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the extensions need: an empty one
    /// will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        ExtensionsBuilder { scratch: Scratch::Growing(scratch), len: 0, error: None }
    }

    /// With the extension `extn_id`, whose value is `value`.
    pub fn with_value<T: Encode>(mut self, extn_id: OID<'_>, critical: bool, value: &T) -> Self {
        if self.error.is_none() {
            match self.write(&extn_id, critical, value) {
                Ok(written) => self.len += written,
                Err(e) => self.error = Some(e.into()),
            }
        }
        self
    }

    /// With an extension whose value is already DER.
    pub fn with_extension(mut self, extension: &Extension<'_>) -> Self {
        if self.error.is_none() {
            if let Ok(extension_len) = extension.encoded_len() {
                self.scratch.reserve(self.len, extension_len);
            }
            let mut writer = Writer::new(self.scratch.get_mut(self.len..).unwrap_or(&mut []));
            match writer.write(extension) {
                Ok(()) => self.len += writer.position(),
                Err(e) => self.error = Some(e.into()),
            }
        }
        self
    }

    /// With basicConstraints (Section 4.2.1.9), critical in a CA certificate whose key signs
    /// certificates.
    pub fn with_basic_constraints(self, critical: bool, value: BasicConstraints) -> Self {
        self.with_value(ID_CE_BASIC_CONSTRAINTS, critical, &value)
    }

    /// With keyUsage (Section 4.2.1.3) from a mask of [`KeyUsage`]'s bits, which "SHOULD" be
    /// critical.
    pub fn with_key_usage(mut self, critical: bool, bits: u16) -> Self {
        let mut octets = [0u8; 2];
        match KeyUsage::from_bits(bits, &mut octets) {
            Ok(value) => self.with_value(ID_CE_KEY_USAGE, critical, &value),
            Err(e) => {
                self.error.get_or_insert(e);
                self
            }
        }
    }

    /// With extKeyUsage (Section 4.2.1.12): the purposes, at least one.
    pub fn with_extended_key_usage(self, critical: bool, purposes: &[OID<'_>]) -> Self {
        self.with_value(ID_CE_EXT_KEY_USAGE, critical, &ExtendedKeyUsage::from_slice(purposes))
    }

    /// With subjectKeyIdentifier (Section 4.2.1.2), which is not critical.
    pub fn with_subject_key_identifier(self, key_identifier: &[u8]) -> Self {
        self.with_value(ID_CE_SUBJECT_KEY_IDENTIFIER, false, &OctetString::new(key_identifier))
    }

    /// With authorityKeyIdentifier (Section 4.2.1.1), which is not critical.
    pub fn with_authority_key_identifier(self, value: &AuthorityKeyIdentifier<'_>) -> Self {
        self.with_value(ID_CE_AUTHORITY_KEY_IDENTIFIER, false, value)
    }

    /// With subjectKeyIdentifier made from `key`, the certificate's own, by
    /// [`SubjectPublicKeyInfo::key_identifier`], Section 4.2.1.2's method (1). For another
    /// method, give its value to [`with_subject_key_identifier`](Self::with_subject_key_identifier).
    #[cfg(feature = "digest")]
    pub fn with_subject_key_identifier_from_key(self, key: &SubjectPublicKeyInfo<'_>) -> Self {
        self.with_subject_key_identifier(&key.key_identifier())
    }

    /// With authorityKeyIdentifier naming `issuer`, the certificate of the key that signs:
    /// its keyIdentifier alone, which is "the subject key identifier in the issuer's
    /// certificate" (Section 4.2.1.1), copied and not made again from the key: "Where a key
    /// identifier has been previously established, the CA SHOULD use the previously
    /// established identifier".
    ///
    /// [`finish`](Self::finish) reports [`PKIXError::InvalidForCreation`] if `issuer` has no
    /// subject key identifier, and [`PKIXError::ASN1`] if its extensions do not decode.
    pub fn with_authority_key_identifier_from_issuer(mut self, issuer: &Certificate<'_>) -> Self {
        let identifier = match issuer.extensions() {
            Some(extensions) => extensions.subject_key_identifier(),
            None => Ok(None),
        };
        match identifier {
            Ok(Some(id)) => self.with_authority_key_identifier(
                &AuthorityKeyIdentifier::from_key_identifier(id.as_bytes()),
            ),
            Ok(None) => {
                self.error.get_or_insert(PKIXError::InvalidForCreation(
                    "the issuer's certificate has no subject key identifier",
                ));
                self
            }
            Err(e) => {
                self.error.get_or_insert(e);
                self
            }
        }
    }

    /// With authorityKeyIdentifier made from `key`, the key that signs, by
    /// [`SubjectPublicKeyInfo::key_identifier`]: for a self-signed certificate, and for an
    /// issuer that has no certificate yet. Where the issuer has one, its identifier is
    /// [`with_authority_key_identifier_from_issuer`](Self::with_authority_key_identifier_from_issuer)'s.
    #[cfg(feature = "digest")]
    pub fn with_authority_key_identifier_from_key(self, key: &SubjectPublicKeyInfo<'_>) -> Self {
        self.with_authority_key_identifier(&AuthorityKeyIdentifier::from_key_identifier(
            &key.key_identifier(),
        ))
    }

    /// With subjectAltName (Section 4.2.1.6), critical when the subject name is empty.
    pub fn with_subject_alt_name(self, critical: bool, names: &GeneralNames<'_>) -> Self {
        self.with_value(ID_CE_SUBJECT_ALT_NAME, critical, names)
    }

    /// With certificatePolicies (Section 4.2.1.4).
    pub fn with_certificate_policies(
        self,
        critical: bool,
        policies: &CertificatePolicies<'_>,
    ) -> Self {
        self.with_value(ID_CE_CERTIFICATE_POLICIES, critical, policies)
    }

    /// With policyMappings (Section 4.2.1.5), which "SHOULD" be critical.
    pub fn with_policy_mappings(self, critical: bool, mappings: &PolicyMappings<'_>) -> Self {
        self.with_value(ID_CE_POLICY_MAPPINGS, critical, mappings)
    }

    /// With issuerAltName (Sections 4.2.1.7 and 5.2.2), which "SHOULD" be non-critical.
    pub fn with_issuer_alt_name(self, critical: bool, names: &GeneralNames<'_>) -> Self {
        self.with_value(ID_CE_ISSUER_ALT_NAME, critical, names)
    }

    /// With nameConstraints (Section 4.2.1.10), which is critical.
    pub fn with_name_constraints(self, constraints: &NameConstraints<'_>) -> Self {
        self.with_value(ID_CE_NAME_CONSTRAINTS, true, constraints)
    }

    /// With policyConstraints (Section 4.2.1.11), which is critical.
    pub fn with_policy_constraints(self, constraints: PolicyConstraints) -> Self {
        self.with_value(ID_CE_POLICY_CONSTRAINTS, true, &constraints)
    }

    /// With cRLDistributionPoints (Section 4.2.1.13), which "SHOULD" be non-critical.
    pub fn with_crl_distribution_points(
        self,
        critical: bool,
        points: &CRLDistributionPoints<'_>,
    ) -> Self {
        self.with_value(ID_CE_CRL_DISTRIBUTION_POINTS, critical, points)
    }

    /// With inhibitAnyPolicy (Section 4.2.1.14), the number of further certificates in which
    /// anyPolicy is still honoured, which is critical.
    pub fn with_inhibit_any_policy(self, skip_certs: u32) -> Self {
        self.with_value(ID_CE_INHIBIT_ANY_POLICY, true, &skip_certs)
    }

    /// With freshestCRL (Sections 4.2.1.15 and 5.2.6), where the delta CRLs are, which is not
    /// critical.
    pub fn with_freshest_crl(self, points: &CRLDistributionPoints<'_>) -> Self {
        self.with_value(ID_CE_FRESHEST_CRL, false, points)
    }

    /// With authorityInfoAccess (Sections 4.2.2.1 and 5.2.7), which is not critical.
    pub fn with_authority_info_access(self, access: &AuthorityInfoAccess<'_>) -> Self {
        self.with_value(ID_PE_AUTHORITY_INFO_ACCESS, false, access)
    }

    /// With subjectInfoAccess (Section 4.2.2.2), which is not critical.
    pub fn with_subject_info_access(self, access: &SubjectInfoAccess<'_>) -> Self {
        self.with_value(ID_PE_SUBJECT_INFO_ACCESS, false, access)
    }

    /// With cRLNumber, a CRL extension (Section 5.2.3), which is not critical.
    pub fn with_crl_number(self, number: &CRLNumber<'_>) -> Self {
        self.with_value(ID_CE_CRL_NUMBER, false, number)
    }

    /// With deltaCRLIndicator, a CRL extension (Section 5.2.4): the number of the CRL this
    /// one is a delta to. It is critical.
    pub fn with_delta_crl_indicator(self, base: &CRLNumber<'_>) -> Self {
        self.with_value(ID_CE_DELTA_CRL_INDICATOR, true, base)
    }

    /// With issuingDistributionPoint, a CRL extension (Section 5.2.5), which is critical.
    pub fn with_issuing_distribution_point(self, point: &IssuingDistributionPoint<'_>) -> Self {
        self.with_value(ID_CE_ISSUING_DISTRIBUTION_POINT, true, point)
    }

    /// With reasonCode, a CRL entry extension (Section 5.3.1), which is not critical.
    pub fn with_reason_code(self, reason: CRLReason) -> Self {
        self.with_value(ID_CE_CRL_REASONS, false, &reason)
    }

    /// With invalidityDate, a CRL entry extension (Section 5.3.2), which is not critical.
    pub fn with_invalidity_date(self, date: &InvalidityDate) -> Self {
        self.with_value(ID_CE_INVALIDITY_DATE, false, date)
    }

    /// With certificateIssuer, a CRL entry extension of an indirect CRL (Section 5.3.3),
    /// which is critical.
    pub fn with_certificate_issuer(self, issuer: &GeneralNames<'_>) -> Self {
        self.with_value(ID_CE_CERTIFICATE_ISSUER, true, issuer)
    }

    /// The extensions, borrowed from the scratch.
    ///
    /// # Errors
    /// The first error of a step: [`PKIXError::ASN1`] if the scratch is too small or a value
    /// breaks a constraint of its type. Otherwise [`PKIXError::ASN1`] if there is no
    /// extension, an identifier repeats, or the scratch has no room for the outer header.
    pub fn finish(self) -> Result<Extensions<'s>, PKIXError> {
        let ExtensionsBuilder { mut scratch, len, error } = self;
        if let Some(error) = error {
            return Err(error);
        }
        // The extensions were written from the start: move them up to make room for the header.
        let header = header_len(Tag::SEQUENCE, true, len);
        scratch.reserve(len, header);
        let scratch = scratch.into_slice();
        let total = header.saturating_add(len);
        if total > scratch.len() {
            let kind = ErrorKind::InsufficientSize { required: total };
            return Err(crate::asn1::Error::new(kind, 0).into());
        }
        scratch.copy_within(..len, header);
        Writer::new(&mut *scratch)
            .write_header(SEQUENCE, u64::try_from(len).unwrap_or(u64::MAX))?;
        let encoded: &'s [u8] = &*scratch;
        let mut reader = SliceReader::new(encoded.get(..total).unwrap_or(&[]), &Config::DER);
        let extensions = reader.read::<Extensions<'s>>()?;
        reader.finish()?;
        Ok(extensions)
    }

    /// Writes one `Extension` after those written, returning its length.
    fn write<T: Encode>(
        &mut self,
        extn_id: &OID<'_>,
        critical: bool,
        value: &T,
    ) -> Result<usize, crate::asn1::Error> {
        let value_len = value.encoded_len()?;
        let content_len = extn_id.encoded_len()?
            + if critical { true.encoded_len()? } else { 0 }
            + header_len(Tag::OCTET_STRING, false, value_len)
            + value_len;
        self.scratch.reserve(self.len, header_len(Tag::SEQUENCE, true, content_len) + content_len);
        let mut writer = Writer::new(self.scratch.get_mut(self.len..).unwrap_or(&mut []));
        writer.write_header(SEQUENCE, u64::try_from(content_len).unwrap_or(u64::MAX))?;
        writer.write(extn_id)?;
        if critical {
            writer.write(&true)?;
        }
        writer.write_header_of::<OctetString<'_>>(value_len)?;
        writer.write(value)?;
        Ok(writer.position())
    }
}

const SEQUENCE: Identifier = Identifier { tag: Tag::SEQUENCE, constructed: true };

impl PartialEq for Extensions<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .zip(other.iter())
                .all(|(a, b)| matches!((a, b), (Ok(a), Ok(b)) if a == b))
    }
}

impl Eq for Extensions<'_> {}

/// `Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE,
/// extnValue OCTET STRING }` (RFC 5280 Section 4.1.2.9), the OCTET STRING holding "the DER
/// encoding of an ASN.1 value corresponding to the extension type identified by extnID".
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct Extension<'a> {
    /// The extension's identifier.
    pub extn_id: OID<'a>,
    /// Whether a user that does not recognize the extension must reject the certificate
    /// (Section 4.2).
    #[asn1(default = false, tolerate(encoded_default))]
    pub critical: bool,
    /// The value's DER encoding.
    pub extn_value: OctetString<'a>,
}

impl<'a> Extension<'a> {
    /// An extension from the DER encoding of its value.
    pub const fn new(extn_id: OID<'a>, critical: bool, value_der: &'a [u8]) -> Self {
        Extension { extn_id, critical, extn_value: OctetString::new(value_der) }
    }

    /// An extension from its value, the DER of which is encoded into `scratch` and borrowed
    /// from it: the way to build one whose value has no type of its own, such as a
    /// subjectAltName from [`GeneralNames`] or a subjectKeyIdentifier from an
    /// [`OctetString`].
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the value breaks a rule of its type.
    pub fn from_value<T: Encode>(
        extn_id: OID<'a>,
        critical: bool,
        value: &T,
        scratch: &'a mut [u8],
    ) -> Result<Self, PKIXError> {
        Ok(Extension::new(extn_id, critical, encode_to_slice(value, scratch)?))
    }

    /// The value, decoded as `T` under strict DER: the whole of `extnValue` must be one `T`.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if it is not.
    pub fn value<T: Decode<'a>>(&self) -> Result<T, PKIXError> {
        let mut reader = SliceReader::new(self.extn_value.as_bytes(), &Config::DER);
        let value = reader.read::<T>()?;
        reader.finish()?;
        Ok(value)
    }
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER
/// (0..MAX) OPTIONAL }` (RFC 5280 Section 4.2.1.9).
///
/// "CAs MUST NOT include the pathLenConstraint field unless the cA boolean is asserted": the
/// constructors build no such value, and one is refused on decode as
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated). The
/// `(0..MAX)` is the type's: a negative INTEGER does not decode as `u32`.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(validate = path_len_only_with_ca)]
pub struct BasicConstraints {
    #[asn1(default = false, tolerate(encoded_default))]
    ca: bool,
    path_len_constraint: Option<u32>,
}

fn path_len_only_with_ca(value: &BasicConstraints) -> bool {
    value.ca || value.path_len_constraint.is_none()
}

impl BasicConstraints {
    /// The value for a certificate whose key signs no certificates.
    pub const fn end_entity() -> Self {
        BasicConstraints { ca: false, path_len_constraint: None }
    }

    /// The value for a CA certificate, with no limit on the path below it.
    pub const fn ca() -> Self {
        BasicConstraints { ca: true, path_len_constraint: None }
    }

    /// The value for a CA certificate that at most `path_len` non-self-issued intermediate
    /// certificates may follow in a valid path.
    pub const fn ca_with_path_len(path_len: u32) -> Self {
        BasicConstraints { ca: true, path_len_constraint: Some(path_len) }
    }

    /// Whether the certified key may verify certificate signatures.
    pub const fn is_ca(&self) -> bool {
        self.ca
    }

    /// The most non-self-issued intermediate certificates that may follow this one in a
    /// valid path; no limit when absent.
    pub const fn path_len_constraint(&self) -> Option<u32> {
        self.path_len_constraint
    }

    /// `BasicConstraints` as an extension, its DER encoded into `scratch` and borrowed from
    /// it. A conforming CA marks it critical in a CA certificate whose key signs certificates
    /// (Section 4.2.1.9).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_BASIC_CONSTRAINTS, critical, der))
    }
}

/// `KeyUsage ::= BIT STRING { digitalSignature(0), nonRepudiation(1), keyEncipherment(2),
/// dataEncipherment(3), keyAgreement(4), keyCertSign(5), cRLSign(6), encipherOnly(7),
/// decipherOnly(8) }` (RFC 5280 Section 4.2.1.3).
///
/// A named bit list: under DER the encoding carries no trailing zero bits, so a decoded value
/// may be shorter than nine bits, and a missing bit reads as clear. "When the keyUsage
/// extension appears in a certificate, at least one of the bits MUST be set to 1": one with
/// none is refused on decode and encode.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent, validate = some_bit)]
pub struct KeyUsage<'a>(pub NamedBits<'a>);

fn some_bit(usage: &KeyUsage<'_>) -> bool {
    mask_of(&usage.0) != 0
}

#[allow(non_upper_case_globals)]
impl<'a> KeyUsage<'a> {
    // Each constant is its bit as the encoding has it, the first content octet in the low
    // byte and the second in the high byte: ASN.1 numbers named bits from the most
    // significant end, so named bit 0 is 0x80 of the first octet and named bit 8 is 0x80 of
    // the second.

    /// `digitalSignature (0)`.
    pub const digitalSignature: u16 = 1 << 7;
    /// `nonRepudiation (1)`, "renamed .. to contentCommitment" by recent editions of X.509.
    pub const nonRepudiation: u16 = 1 << 6;
    /// `keyEncipherment (2)`.
    pub const keyEncipherment: u16 = 1 << 5;
    /// `dataEncipherment (3)`.
    pub const dataEncipherment: u16 = 1 << 4;
    /// `keyAgreement (4)`.
    pub const keyAgreement: u16 = 1 << 3;
    /// `keyCertSign (5)`; "the cA bit in the basic constraints extension .. MUST also be
    /// asserted".
    pub const keyCertSign: u16 = 1 << 2;
    /// `cRLSign (6)`.
    pub const cRLSign: u16 = 1 << 1;
    /// `encipherOnly (7)`.
    pub const encipherOnly: u16 = 1 << 0;
    /// `decipherOnly (8)`.
    pub const decipherOnly: u16 = 1 << 15;

    /// Every named bit.
    pub const ALL: u16 = 0x80FF;

    /// Whether every bit of `mask`, one of the constants or several joined with `|`, is
    /// asserted.
    pub fn has(&self, mask: u16) -> bool {
        self.bits() & mask == mask
    }

    /// Whether no bit outside `mask`, one of the constants or several joined with `|`, is
    /// asserted.
    pub fn has_only(&self, mask: u16) -> bool {
        self.bits() & !mask == 0
    }

    /// The asserted bits, as the constants joined with `|`.
    pub fn bits(&self) -> u16 {
        mask_of(&self.0)
    }

    /// A key usage from the constants joined with `|` (`KeyUsage::keyCertSign |
    /// KeyUsage::cRLSign`), in DER's shortest form, borrowed from `scratch`.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] if a bit outside [`ALL`](Self::ALL) is set, or
    /// none is.
    pub fn from_bits(bits: u16, scratch: &'a mut [u8; 2]) -> Result<KeyUsage<'a>, PKIXError> {
        if bits & !Self::ALL != 0 {
            return Err(PKIXError::InvalidForCreation("KeyUsage has nine named bits"));
        }
        if bits == 0 {
            return Err(PKIXError::InvalidForCreation("KeyUsage has a bit set"));
        }
        Ok(KeyUsage(named_bits_of(bits, scratch)?))
    }

    /// `KeyUsage` as an extension, its DER encoded into `scratch` and borrowed from it. "When
    /// present, conforming CAs SHOULD mark this extension as critical" (Section 4.2.1.3).
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_KEY_USAGE, critical, der))
    }
}

/// `ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId` (RFC 5280 Section
/// 4.2.1.12), the value of the extKeyUsage extension: the purposes the key may be used
/// for, each an identifier such as [`ID_KP_SERVER_AUTH`](crate::x509::oid::ID_KP_SERVER_AUTH).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct ExtendedKeyUsage<'a>(pub SequenceOf<'a, OID<'a>>);

impl<'a> ExtendedKeyUsage<'a> {
    /// The purposes, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, OID<'a>> {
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

    /// The purposes of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(purposes: &'a [OID<'a>]) -> Self {
        ExtendedKeyUsage(SequenceOf::from_slice(purposes))
    }

    /// Whether `purpose` is listed. `anyExtendedKeyUsage` is a purpose like another here:
    /// "Applications that require the presence of a particular purpose MAY reject
    /// certificates that include the anyExtendedKeyUsage OID but not the particular OID",
    /// so whether it stands for `purpose` is the caller's to decide.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a purpose does not decode, wherever it is in the list.
    pub fn has(&self, purpose: &OID<'_>) -> Result<bool, PKIXError> {
        // Every purpose is read before the answer is given, so that it does not depend on
        // where in the list one that does not decode is.
        let mut found = false;
        for listed in self.iter() {
            found |= listed? == *purpose;
        }
        Ok(found)
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or there are no purposes.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_EXT_KEY_USAGE, critical, der))
    }
}

/// `CRLNumber ::= INTEGER (0..MAX)` (RFC 5280 Section 5.2.3), the value of the cRLNumber
/// extension and, as `BaseCRLNumber`, of deltaCRLIndicator (Section 5.2.4). A negative
/// INTEGER is refused on decode and encode.
///
/// "CRL verifiers MUST be able to handle CRLNumber values up to 20 octets", so the value is
/// kept as its octets.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent, validate = not_negative)]
#[allow(clippy::upper_case_acronyms)]
pub struct CRLNumber<'a>(pub Int<'a>);

fn not_negative(number: &CRLNumber<'_>) -> bool {
    !number.0.is_negative()
}

impl<'a> CRLNumber<'a> {
    /// The number as a cRLNumber extension, its DER encoded into `scratch` and borrowed
    /// from it; a CRL issuer "MUST mark this extension as non-critical". A
    /// deltaCRLIndicator, which is critical, is [`Extension::from_value`] under
    /// [`ID_CE_DELTA_CRL_INDICATOR`].
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the number is negative.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_CRL_NUMBER, critical, der))
    }
}

/// A nine-bit named bit list as a mask of its bits as encoded, the first content octet in
/// the low byte and the second in the high: named bit i is `0x80 >> i` of the first octet,
/// and named bit 8 is `0x80` of the second.
pub(in crate::x509) fn mask_of(bits: &NamedBits<'_>) -> u16 {
    (0..9usize)
        .filter(|&i| bits.is_set(i))
        .fold(0, |mask, i| mask | if i < 8 { 0x80 >> i } else { 0x8000 })
}

/// The named bit list of such a mask, in DER's shortest form, borrowed from `scratch`.
pub(in crate::x509) fn named_bits_of(
    mask: u16,
    scratch: &mut [u8; 2],
) -> Result<NamedBits<'_>, PKIXError> {
    let [first, second] = mask.to_le_bytes();
    *scratch = [first, second];
    // DER keeps the bits up to the last asserted one: both octets with named bit 8, which
    // is the top bit of the second, and otherwise the first less its trailing zero bits.
    let (octets, unused) = match (first, second) {
        (0, 0) => (0, 0),
        (_, 0) => (1, first.trailing_zeros() as u8),
        _ => (2, 7),
    };
    let data = scratch.get(..octets).unwrap_or(&[]);
    NamedBits::new(unused, data)
        .map_err(|e| crate::asn1::Error::new(ErrorKind::InvalidValue(e), 0).into())
}
