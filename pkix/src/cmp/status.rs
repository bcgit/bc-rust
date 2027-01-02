//! Status and failure information, RFC 9810 Section 5.2.3.

use crate::asn1::{Asn1, ContentCodec, Error, FixedTag, NamedBits, Rules, Tag, ValueError};
use crate::cmp::error::CMPError;
use crate::tsp::PKIFreeText;

/// `PKIStatus` (RFC 9810 Section 5.2.3). Another value does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
pub enum PKIStatus {
    /// "You got exactly what you asked for."
    accepted = 0,
    /// "You got something like what you asked for; the requester is responsible for
    /// ascertaining the differences."
    grantedWithMods = 1,
    /// "You don't get it, more information elsewhere in the message."
    rejection = 2,
    /// "The request body part has not yet been processed; expect to hear more later."
    waiting = 3,
    /// "This message contains a warning that a revocation is imminent."
    revocationWarning = 4,
    /// "Notification that a revocation has occurred."
    revocationNotification = 5,
    /// "Update already done for the oldCertId specified in CertReqMsg."
    keyUpdateWarning = 6,
}

impl PKIStatus {
    /// Whether the status is `accepted` or `grantedWithMods`.
    pub const fn is_granted(self) -> bool {
        matches!(self, PKIStatus::accepted | PKIStatus::grantedWithMods)
    }
}

impl FixedTag for PKIStatus {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for PKIStatus {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(PKIStatus::accepted),
            1 => Ok(PKIStatus::grantedWithMods),
            2 => Ok(PKIStatus::rejection),
            3 => Ok(PKIStatus::waiting),
            4 => Ok(PKIStatus::revocationWarning),
            5 => Ok(PKIStatus::revocationNotification),
            6 => Ok(PKIStatus::keyUpdateWarning),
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

/// `PKIFailureInfo` (RFC 9810 Section 5.2.3): "since we can fail in more than one way". A
/// bit the syntax does not name is carried and not interpreted, "more codes may be added in
/// the future".
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIFailureInfo<'a>(pub NamedBits<'a>);

#[allow(non_upper_case_globals)]
impl<'a> PKIFailureInfo<'a> {
    // Named bit i is `1 << i`.

    /// "Unrecognized or unsupported algorithm identifier."
    pub const badAlg: u32 = 1 << 0;
    /// "Integrity check failed (e.g., signature did not verify)."
    pub const badMessageCheck: u32 = 1 << 1;
    /// "Transaction not permitted or supported."
    pub const badRequest: u32 = 1 << 2;
    /// "messageTime was not sufficiently close to the system time, as defined by local
    /// policy."
    pub const badTime: u32 = 1 << 3;
    /// "No certificate could be found matching the provided criteria."
    pub const badCertId: u32 = 1 << 4;
    /// "The data submitted has the wrong format."
    pub const badDataFormat: u32 = 1 << 5;
    /// "The authority indicated in the request is different from the one creating the
    /// response token."
    pub const wrongAuthority: u32 = 1 << 6;
    /// "The requester's data is incorrect (for notary services)."
    pub const incorrectData: u32 = 1 << 7;
    /// "When the timestamp is missing but should be there (by policy)."
    pub const missingTimeStamp: u32 = 1 << 8;
    /// "The POP failed."
    pub const badPOP: u32 = 1 << 9;
    /// "The certificate has already been revoked."
    pub const certRevoked: u32 = 1 << 10;
    /// "The certificate has already been confirmed."
    pub const certConfirmed: u32 = 1 << 11;
    /// "KEM ciphertext missing for MAC-based protection of response, or not valid integrity
    /// of message received (password based instead of signature or vice versa)."
    pub const wrongIntegrity: u32 = 1 << 12;
    /// "Not valid recipient nonce, either missing or wrong value."
    pub const badRecipientNonce: u32 = 1 << 13;
    /// "The TSA's time source is not available."
    pub const timeNotAvailable: u32 = 1 << 14;
    /// "The requested TSA policy is not supported by the TSA."
    pub const unacceptedPolicy: u32 = 1 << 15;
    /// "The requested extension is not supported by the TSA."
    pub const unacceptedExtension: u32 = 1 << 16;
    /// "The additional information requested could not be understood or is not available."
    pub const addInfoNotAvailable: u32 = 1 << 17;
    /// "Not valid sender nonce, either missing or wrong size."
    pub const badSenderNonce: u32 = 1 << 18;
    /// "Not valid cert. template or missing mandatory information."
    pub const badCertTemplate: u32 = 1 << 19;
    /// "Signer of the message unknown or not trusted."
    pub const signerNotTrusted: u32 = 1 << 20;
    /// "The transaction identifier is already in use."
    pub const transactionIdInUse: u32 = 1 << 21;
    /// "The version of the message is not supported."
    pub const unsupportedVersion: u32 = 1 << 22;
    /// "The sender was not authorized to make the preceding request or perform the preceding
    /// action."
    pub const notAuthorized: u32 = 1 << 23;
    /// "The request cannot be handled due to system unavailability."
    pub const systemUnavail: u32 = 1 << 24;
    /// "The request cannot be handled due to system failure."
    pub const systemFailure: u32 = 1 << 25;
    /// "Certificate cannot be issued because a duplicate certificate already exists."
    pub const duplicateCertReq: u32 = 1 << 26;

    /// Every bit the syntax names.
    pub const ALL: u32 = (1 << 27) - 1;

    /// Whether every bit of `mask` is set.
    pub fn has(&self, mask: u32) -> bool {
        self.bits() & mask == mask
    }

    /// The first 32 bits, bit i as `1 << i`.
    pub fn bits(&self) -> u32 {
        (0..32usize).filter(|&bit| self.0.is_set(bit)).fold(0, |mask, bit| mask | (1 << bit))
    }

    /// The failures of `bits`, encoded into `scratch`.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] for a bit the syntax does not name.
    pub fn from_bits(bits: u32, scratch: &'a mut [u8; 8]) -> Result<Self, CMPError> {
        if bits & !Self::ALL != 0 {
            return Err(CMPError::InvalidForCreation("PKIFailureInfo has 27 named bits"));
        }
        Ok(PKIFailureInfo(NamedBits::from_bits(u64::from(bits), scratch)))
    }
}

/// `PKIStatusInfo ::= SEQUENCE { status PKIStatus, statusString PKIFreeText OPTIONAL, failInfo
/// PKIFailureInfo OPTIONAL }` (RFC 9810 Section 5.2.3).
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIStatusInfo<'a> {
    /// The status.
    pub status: PKIStatus,
    /// Text for a person to read.
    pub status_string: Option<PKIFreeText<'a>>,
    /// Why, for a status that is not an acceptance.
    pub fail_info: Option<PKIFailureInfo<'a>>,
}

impl<'a> PKIStatusInfo<'a> {
    /// `accepted`, with nothing else.
    pub const fn accepted() -> Self {
        PKIStatusInfo { status: PKIStatus::accepted, status_string: None, fail_info: None }
    }

    /// `rejection` for the reasons in `fail_info`.
    pub const fn rejection(fail_info: PKIFailureInfo<'a>) -> Self {
        PKIStatusInfo {
            status: PKIStatus::rejection,
            status_string: None,
            fail_info: Some(fail_info),
        }
    }

    /// The first string of `status_string`, as the other side wrote it; `None` if there is none.
    /// It is for a person to read and nothing to decide by, and may have control characters.
    pub fn text(&self) -> Option<&'a str> {
        Some(self.status_string.as_ref()?.iter().next()?.ok()?.as_str())
    }

    /// With text for a person to read.
    pub fn with_status_string(mut self, status_string: PKIFreeText<'a>) -> Self {
        self.status_string = Some(status_string);
        self
    }
}
