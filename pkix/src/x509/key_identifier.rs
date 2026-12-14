//! The authority key identifier extension (RFC 5280 Sections 4.2.1.1 and 5.2.1). The subject
//! key identifier (Section 4.2.1.2) is an OCTET STRING and has no type of its own; one is
//! made from a key by `SubjectPublicKeyInfo::key_identifier` and its SHA-2 forms.

use crate::PKIXError;
use crate::asn1::{Asn1, Int, OctetString, encode_to_slice};
use crate::x509::extensions::Extension;
use crate::x509::general_name::GeneralNames;
use crate::x509::oid::ID_CE_AUTHORITY_KEY_IDENTIFIER;

/// `AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] KeyIdentifier OPTIONAL,
/// authorityCertIssuer [1] GeneralNames OPTIONAL, authorityCertSerialNumber [2]
/// CertificateSerialNumber OPTIONAL }` (RFC 5280 Section 4.2.1.1).
///
/// "authorityCertIssuer and authorityCertSerialNumber MUST both be present or both be
/// absent" (Appendix A.2): a value with one of them is refused on decode and encode.
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = issuer_and_serial_together)]
pub struct AuthorityKeyIdentifier<'a> {
    /// The issuer's subject key identifier.
    #[asn1(implicit = 0)]
    pub key_identifier: Option<OctetString<'a>>,
    /// The issuer of the issuer's certificate.
    #[asn1(implicit = 1)]
    pub authority_cert_issuer: Option<GeneralNames<'a>>,
    /// The serial number of the issuer's certificate.
    #[asn1(implicit = 2)]
    pub authority_cert_serial_number: Option<Int<'a>>,
}

fn issuer_and_serial_together(value: &AuthorityKeyIdentifier<'_>) -> bool {
    value.authority_cert_issuer.is_some() == value.authority_cert_serial_number.is_some()
}

impl<'a> AuthorityKeyIdentifier<'a> {
    /// The form a conforming CA generates: the key identifier alone, the issuer's subject
    /// key identifier (Section 4.2.1.1).
    pub const fn from_key_identifier(key_identifier: &'a [u8]) -> Self {
        AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new(key_identifier)),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        }
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    /// "Conforming CAs MUST mark this extension as non-critical."
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the value breaks the rule above.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_AUTHORITY_KEY_IDENTIFIER, critical, der))
    }
}
