//! The CRL entry extensions of RFC 5280 Section 5.3: the reason code and the invalidity date.
//! The certificate issuer (Section 5.3.3) is a `GeneralNames` and has no type of its own.

use crate::PKIXError;
use crate::asn1::{
    Asn1, ContentCodec, Error, FixedTag, GeneralizedTime, Rules, Tag, ValueError, encode_to_slice,
};
use crate::x509::extensions::Extension;
use crate::x509::oid::{ID_CE_CRL_REASONS, ID_CE_INVALIDITY_DATE};

/// `CRLReason ::= ENUMERATED { unspecified (0), keyCompromise (1), cACompromise (2),
/// affiliationChanged (3), superseded (4), cessationOfOperation (5), certificateHold (6),
/// removeFromCRL (8), privilegeWithdrawn (9), aACompromise (10) }` (RFC 5280 Section 5.3.1),
/// the value of the reasonCode CRL entry extension. "value 7 is not used", and it and any
/// value past 10 are refused on decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum CRLReason {
    /// `unspecified (0)`; the extension "SHOULD be absent instead of using" it.
    Unspecified = 0,
    /// `keyCompromise (1)`.
    KeyCompromise = 1,
    /// `cACompromise (2)`.
    CACompromise = 2,
    /// `affiliationChanged (3)`.
    AffiliationChanged = 3,
    /// `superseded (4)`.
    Superseded = 4,
    /// `cessationOfOperation (5)`.
    CessationOfOperation = 5,
    /// `certificateHold (6)`.
    CertificateHold = 6,
    /// `removeFromCRL (8)`, which "may only appear in delta CRLs".
    RemoveFromCRL = 8,
    /// `privilegeWithdrawn (9)`.
    PrivilegeWithdrawn = 9,
    /// `aACompromise (10)`.
    AACompromise = 10,
}

impl FixedTag for CRLReason {
    const TAG: Tag = Tag::ENUMERATED;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for CRLReason {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(CRLReason::Unspecified),
            1 => Ok(CRLReason::KeyCompromise),
            2 => Ok(CRLReason::CACompromise),
            3 => Ok(CRLReason::AffiliationChanged),
            4 => Ok(CRLReason::Superseded),
            5 => Ok(CRLReason::CessationOfOperation),
            6 => Ok(CRLReason::CertificateHold),
            8 => Ok(CRLReason::RemoveFromCRL),
            9 => Ok(CRLReason::PrivilegeWithdrawn),
            10 => Ok(CRLReason::AACompromise),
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

impl CRLReason {
    /// The reason as an extension, its DER encoded into `scratch` and borrowed from it; a
    /// "non-critical CRL entry extension".
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_CRL_REASONS, critical, der))
    }
}

/// `InvalidityDate ::= GeneralizedTime` (RFC 5280 Section 5.3.2), the value of the
/// invalidityDate CRL entry extension: when "it is known or suspected that the private key
/// was compromised or that the certificate otherwise became invalid".
///
/// It is "specified and interpreted as defined in Section 4.1.2.5.2", where "GeneralizedTime
/// values MUST NOT include fractional seconds": a time with a fraction is refused on decode
/// and encode.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent, validate = whole_seconds)]
pub struct InvalidityDate(pub GeneralizedTime);

fn whole_seconds(date: &InvalidityDate) -> bool {
    date.0.nanos() == 0
}

impl InvalidityDate {
    /// The date as an extension, its DER encoded into `scratch` and borrowed from it; a
    /// "non-critical CRL entry extension".
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the time has a fraction of a second.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_INVALIDITY_DATE, critical, der))
    }
}
