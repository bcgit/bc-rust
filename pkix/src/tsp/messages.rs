//! The request and response, RFC 3161 Sections 2.4.1 and 2.4.2.

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Asn1, Config, ContentCodec, Decode, Encode, Error, FixedTag, GeneralizedTime, Int,
    NO_IMPLICIT_STRINGS, NamedBits, OID, OctetString, Rules, SequenceOf, SequenceOfIter,
    SliceReader, Tag, UTF8String, ValueError, WithRaw, definite_out, encode_to_slice,
    has_constructed_strings,
};
use crate::cms::ContentInfo;
use crate::x509::{AlgorithmIdentifier, Extensions, GeneralName};
use bouncycastle_core::traits::RNGExt;

use crate::tsp::error::TSPError;
use crate::tsp::token::TimeStampToken;

/// Decodes the whole of `der` as one `T` under strict DER.
pub(in crate::tsp) fn decode_whole<'a, T: Decode<'a>>(der: &'a [u8]) -> Result<T, TSPError> {
    let mut reader = SliceReader::new(der, &Config::DER);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

/// Writes the DER of `value` into the front of `out`, zeroized first, and returns its length.
pub(in crate::tsp) fn encode_whole<T: Encode>(
    value: &T,
    out: &mut [u8],
) -> Result<usize, TSPError> {
    out.fill(0);
    Ok(encode_to_slice(value, out)?.len())
}

/// `MessageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET
/// STRING }` (RFC 3161 Section 2.4.1): the hash of the datum to be time-stamped.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct MessageImprint<'a> {
    /// The hash algorithm.
    pub hash_algorithm: AlgorithmIdentifier<'a>,
    /// The hash value, whose "length MUST match the length of the hash value for that
    /// algorithm".
    pub hashed_message: OctetString<'a>,
}

impl<'a> MessageImprint<'a> {
    /// The imprint of `digest` under the hash `hash_algorithm` names (one of
    /// [`operator::oid`](crate::operator::oid)'s, say), its parameters absent.
    pub const fn new(hash_algorithm: OID<'a>, digest: &'a [u8]) -> Self {
        MessageImprint {
            hash_algorithm: AlgorithmIdentifier::new(hash_algorithm),
            hashed_message: OctetString::new(digest),
        }
    }

    /// Whether this is the imprint of `digest` under `hash_algorithm`: the algorithm's
    /// identifier and the hash value are compared, the algorithm's parameters are not (RFC
    /// 3161 Section 2.2 has the requester check "the correct data imprint and the correct
    /// hash algorithm OID").
    pub fn matches(&self, hash_algorithm: &OID<'_>, digest: &[u8]) -> bool {
        self.hash_algorithm.algorithm == *hash_algorithm && self.hashed_message.as_bytes() == digest
    }
}

/// `TimeStampReq` (RFC 3161 Section 2.4.1).
///
/// A requester makes one with [`new`](Self::new) and the `with_` steps and writes it with
/// [`encode_out`](Self::encode_out); a TSA reads one with [`from_der`](Self::from_der).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct TimeStampReq<'a> {
    /// `INTEGER { v1(1) }`, kept as encoded.
    pub version: u8,
    /// The hash of the datum to be time-stamped.
    pub message_imprint: MessageImprint<'a>,
    /// `TSAPolicyId ::= OBJECT IDENTIFIER`, "the TSA policy under which the TimeStampToken
    /// SHOULD be provided".
    pub req_policy: Option<OID<'a>>,
    /// A number the requester uses once, to be returned in the token.
    pub nonce: Option<Int<'a>>,
    /// `BOOLEAN DEFAULT FALSE`: whether the TSA is to put its certificate in the token.
    #[asn1(default = false)]
    pub cert_req: bool,
    /// `[0] IMPLICIT Extensions OPTIONAL`. A TSA that does not recognize one "SHALL not issue
    /// a token and SHALL return a failure (unacceptedExtension)".
    #[asn1(implicit = 0)]
    pub extensions: Option<Extensions<'a>>,
}

impl<'a> TimeStampReq<'a> {
    /// A version 1 request for `message_imprint`, with no policy, no nonce and no request
    /// for the certificate.
    pub const fn new(message_imprint: MessageImprint<'a>) -> Self {
        TimeStampReq {
            version: 1,
            message_imprint,
            req_policy: None,
            nonce: None,
            cert_req: false,
            extensions: None,
        }
    }

    /// Asks for a token under `policy`.
    pub fn with_policy(mut self, policy: OID<'a>) -> Self {
        self.req_policy = Some(policy);
        self
    }

    /// Sends `nonce`, which the token must return: "a large random number with a high
    /// probability that the client generates it only once (e.g., a 64 bit integer)". Random
    /// octets whose first is between `0x01` and `0x7F` are a positive INTEGER in its shortest
    /// form, which [`Int::new`] takes.
    pub fn with_nonce(mut self, nonce: Int<'a>) -> Self {
        self.nonce = Some(nonce);
        self
    }

    /// Sends a 64-bit nonce drawn from `rng` into `scratch`: eight random octets, the first
    /// made one between `0x40` and `0x7F` so that they are a positive INTEGER in its
    /// shortest form.
    ///
    /// # Errors
    /// [`TSPError::RNG`] if `rng` fails.
    pub fn with_random_nonce(
        self,
        rng: &mut dyn bouncycastle_core::traits::RNG,
        scratch: &'a mut [u8; 8],
    ) -> Result<Self, TSPError> {
        rng.next_bytes_exact_out(scratch).map_err(TSPError::RNG)?;
        scratch[0] = (scratch[0] & 0x7F) | 0x40;
        Ok(self.with_nonce(Int::new(scratch)?))
    }

    /// Asks the TSA to put its certificate in the token, or not to.
    pub fn with_cert_req(mut self, cert_req: bool) -> Self {
        self.cert_req = cert_req;
        self
    }

    /// Decodes a DER `TimeStampReq`, the whole of `der`.
    ///
    /// # Errors
    /// [`TSPError::ASN1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, TSPError> {
        decode_whole(der)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration, for a
    /// request that is not DER.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` allows.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, TSPError> {
        let mut reader = SliceReader::new(ber, config);
        let request = reader.read::<Self>()?;
        reader.finish()?;
        Ok(request)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length.
    ///
    /// # Errors
    /// [`TSPError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) if `out`
    /// is too small.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, TSPError> {
        encode_whole(self, out)
    }

    /// The DER encoding.
    ///
    /// # Errors
    /// [`TSPError::ASN1`] if a field does not encode.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, TSPError> {
        crate::operator::written(self.encoded_len()?, |out| self.encode_out(out))
    }
}

/// `PKIStatus` (RFC 3161 Section 2.4.2). "Compliant clients MUST generate an error if values
/// it does not understand are present": another value does not decode
/// ([`ValueError::IntegerOutOfRange`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum PKIStatus {
    /// `granted (0)`: "a TimeStampToken, as requested, is present".
    granted = 0,
    /// `grantedWithMods (1)`: "a TimeStampToken, with modifications, is present".
    grantedWithMods = 1,
    /// `rejection (2)`.
    rejection = 2,
    /// `waiting (3)`.
    waiting = 3,
    /// `revocationWarning (4)`: "a revocation is imminent".
    revocationWarning = 4,
    /// `revocationNotification (5)`: "a revocation has occurred".
    revocationNotification = 5,
}

impl PKIStatus {
    /// Whether a token comes with this status: `granted` and `grantedWithMods`.
    pub const fn is_granted(self) -> bool {
        matches!(self, PKIStatus::granted | PKIStatus::grantedWithMods)
    }
}

impl FixedTag for PKIStatus {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for PKIStatus {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(PKIStatus::granted),
            1 => Ok(PKIStatus::grantedWithMods),
            2 => Ok(PKIStatus::rejection),
            3 => Ok(PKIStatus::waiting),
            4 => Ok(PKIStatus::revocationWarning),
            5 => Ok(PKIStatus::revocationNotification),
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

/// `PKIFailureInfo ::= BIT STRING` (RFC 3161 Section 2.4.2), "the reason why the time-stamp
/// request was rejected". The eight named bits are "the only values of PKIFailureInfo that
/// SHALL be supported", and a client "MUST generate an error" for another: a value with any
/// other bit set does not decode
/// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent, validate = only_defined_failures)]
pub struct PKIFailureInfo<'a>(pub NamedBits<'a>);

fn only_defined_failures(info: &PKIFailureInfo<'_>) -> bool {
    info.0.as_bit_string().ones().all(|bit| bit < 32 && PKIFailureInfo::ALL & (1 << bit) != 0)
}

#[allow(non_upper_case_globals)]
impl<'a> PKIFailureInfo<'a> {
    // Named bit i is `1 << i`.

    /// `badAlg (0)`: "unrecognized or unsupported Algorithm Identifier".
    pub const badAlg: u32 = 1 << 0;
    /// `badRequest (2)`: "transaction not permitted or supported".
    pub const badRequest: u32 = 1 << 2;
    /// `badDataFormat (5)`: "the data submitted has the wrong format".
    pub const badDataFormat: u32 = 1 << 5;
    /// `timeNotAvailable (14)`: "the TSA's time source is not available".
    pub const timeNotAvailable: u32 = 1 << 14;
    /// `unacceptedPolicy (15)`: "the requested TSA policy is not supported by the TSA".
    pub const unacceptedPolicy: u32 = 1 << 15;
    /// `unacceptedExtension (16)`: "the requested extension is not supported by the TSA".
    pub const unacceptedExtension: u32 = 1 << 16;
    /// `addInfoNotAvailable (17)`: "the additional information requested could not be
    /// understood or is not available".
    pub const addInfoNotAvailable: u32 = 1 << 17;
    /// `systemFailure (25)`: "the request cannot be handled due to system failure".
    pub const systemFailure: u32 = 1 << 25;

    /// Every named bit.
    pub const ALL: u32 = Self::badAlg
        | Self::badRequest
        | Self::badDataFormat
        | Self::timeNotAvailable
        | Self::unacceptedPolicy
        | Self::unacceptedExtension
        | Self::addInfoNotAvailable
        | Self::systemFailure;

    /// Whether every bit of `mask`, one of the constants or several joined with `|`, is
    /// asserted.
    pub fn has(&self, mask: u32) -> bool {
        self.bits() & mask == mask
    }

    /// The asserted bits, as the constants joined with `|`.
    pub fn bits(&self) -> u32 {
        (0..32usize).filter(|&bit| self.0.is_set(bit)).fold(0, |mask, bit| mask | (1 << bit))
    }

    /// A failure from the constants joined with `|`, in DER's shortest form, borrowed from
    /// `scratch`.
    ///
    /// # Errors
    /// [`TSPError::InvalidForCreation`] if a bit outside [`ALL`](Self::ALL) is set.
    pub fn from_bits(bits: u32, scratch: &'a mut [u8; 8]) -> Result<Self, TSPError> {
        if bits & !Self::ALL != 0 {
            return Err(TSPError::InvalidForCreation("PKIFailureInfo has eight named bits"));
        }
        Ok(PKIFailureInfo(NamedBits::from_bits(u64::from(bits), scratch)))
    }
}

/// `PKIFreeText ::= SEQUENCE SIZE (1..MAX) OF UTF8String` (RFC 2510 Section 3.1.1, which RFC
/// 3161's module imports): reason text.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct PKIFreeText<'a>(pub SequenceOf<'a, UTF8String<'a>>);

impl<'a> PKIFreeText<'a> {
    /// The strings, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, UTF8String<'a>> {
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

    /// The strings of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(strings: &'a [UTF8String<'a>]) -> Self {
        PKIFreeText(SequenceOf::from_slice(strings))
    }
}

/// `PKIStatusInfo ::= SEQUENCE { status PKIStatus, statusString PKIFreeText OPTIONAL,
/// failInfo PKIFailureInfo OPTIONAL }` (RFC 3161 Section 2.4.2).
#[derive(Asn1, Clone, Debug)]
pub struct PKIStatusInfo<'a> {
    /// The status.
    pub status: PKIStatus,
    /// Reason text, "such as \"messageImprint field is not correctly formatted\"".
    pub status_string: Option<PKIFreeText<'a>>,
    /// Why the request was rejected, "when the TimeStampToken is not present".
    pub fail_info: Option<PKIFailureInfo<'a>>,
}

impl<'a> PKIStatusInfo<'a> {
    /// `granted`, with no text.
    pub const fn granted() -> Self {
        PKIStatusInfo { status: PKIStatus::granted, status_string: None, fail_info: None }
    }

    /// `rejection` for the reason `fail_info`, with no text.
    pub const fn rejection(fail_info: PKIFailureInfo<'a>) -> Self {
        PKIStatusInfo {
            status: PKIStatus::rejection,
            status_string: None,
            fail_info: Some(fail_info),
        }
    }

    /// Adds reason text.
    pub fn with_status_string(mut self, status_string: PKIFreeText<'a>) -> Self {
        self.status_string = Some(status_string);
        self
    }
}

/// `TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken TimeStampToken
/// OPTIONAL }` (RFC 3161 Section 2.4.2).
///
/// A requester reads one with [`from_ber`](Self::from_ber) and checks it against the request
/// with [`validate`](Self::validate); a TSA writes one with
/// [`time_stamp_resp_out`](crate::tsp::time_stamp_resp_out).
#[derive(Asn1, Clone, Debug)]
pub struct TimeStampResp<'a> {
    /// The status.
    pub status: PKIStatusInfo<'a>,
    /// `TimeStampToken ::= ContentInfo`, with its encoding, which is what a requester keeps.
    pub time_stamp_token: Option<WithRaw<'a, ContentInfo<'a>>>,
}

impl<'a> TimeStampResp<'a> {
    /// Decodes a `TimeStampResp`, the whole of `ber`: the token in it is a CMS message,
    /// which is BER. `scratch` is used as [`ContentInfo::from_ber`] uses its own, for a
    /// response with a string in segments, and is zeroized first; the token's encoding is
    /// then the one written there, with the lengths of what is not signed in another form
    /// than the TSA's.
    ///
    /// # Errors
    /// [`TSPError::ASN1`] for anything the BER rules refuse, a status or failure bit RFC
    /// 3161 does not define, and trailing bytes.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, TSPError> {
        fn read<'a>(ber: &'a [u8]) -> Result<TimeStampResp<'a>, TSPError> {
            let mut reader = SliceReader::new(ber, &Config::BER);
            let value = reader.read::<TimeStampResp<'a>>()?;
            reader.finish()?;
            Ok(value)
        }
        scratch.fill(0);
        if !has_constructed_strings(ber, &Config::BER, NO_IMPLICIT_STRINGS)? {
            return read(ber);
        }
        // The token is the second member; its signer's signed attributes stay as they are.
        let signed = |path: &[Identifier]| {
            path.split_first().is_some_and(|(_, token)| crate::cms::signed_attributes(token))
        };
        let len = definite_out(ber, scratch, &Config::BER, NO_IMPLICIT_STRINGS, &signed)?;
        read(scratch.get(..len).unwrap_or_default())
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length `ber` needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, TSPError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// Checks this response against the `request` it answers, as RFC 3161 Section 2.4.2 has
    /// the requester do, and returns the token: the status is `granted` or
    /// `grantedWithMods` and a token is present, the token is one
    /// ([`TimeStampToken::from_content_info`]), its `messageImprint` is the request's
    /// ([`MessageImprint::matches`]), its nonce is the request's if the request had one, and
    /// its policy is the request's if the request named one.
    ///
    /// The signature is not checked here: `TimeStampToken::verify` does that. Whether the
    /// token carries a certificate as `certReq` asked is not checked either.
    ///
    /// # Errors
    /// [`TSPError::NotGranted`], [`TSPError::MissingToken`], [`TSPError::UnexpectedToken`],
    /// [`TSPError::MessageImprintMismatch`], [`TSPError::NonceMismatch`],
    /// [`TSPError::PolicyMismatch`], and those of [`TimeStampToken::from_content_info`].
    pub fn validate(&self, request: &TimeStampReq<'_>) -> Result<TimeStampToken<'a>, TSPError> {
        let status = self.status.status;
        // "When the status contains the value zero or one, a TimeStampToken MUST be present.
        // When status contains a value other than zero or one, a TimeStampToken MUST NOT be
        // present."
        let token = match (&self.time_stamp_token, status.is_granted()) {
            (Some(token), true) => TimeStampToken::from_content_info(&token.value)?,
            (None, true) => return Err(TSPError::MissingToken),
            (Some(_), false) => return Err(TSPError::UnexpectedToken),
            (None, false) => return Err(TSPError::NotGranted(status)),
        };
        let info = token.tst_info();
        // "The messageImprint MUST have the same value as the similar field in TimeStampReq".
        let imprint = &request.message_imprint;
        if !info
            .message_imprint
            .matches(&imprint.hash_algorithm.algorithm, imprint.hashed_message.as_bytes())
        {
            return Err(TSPError::MessageImprintMismatch);
        }
        // "The nonce field MUST be present if it was present in the TimeStampReq. In such a
        // case it MUST equal the value provided in the TimeStampReq structure."
        if request.nonce.is_some() && info.nonce != request.nonce {
            return Err(TSPError::NonceMismatch);
        }
        // "If a similar field was present in the TimeStampReq, then it MUST have the same
        // value".
        if request.req_policy.as_ref().is_some_and(|policy| *policy != info.policy) {
            return Err(TSPError::PolicyMismatch);
        }
        Ok(token)
    }
}

/// `TSTInfo` (RFC 3161 Section 2.4.2), the content a time-stamp token signs.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub struct TSTInfo<'a> {
    /// `INTEGER { v1(1) }`, kept as encoded.
    pub version: u8,
    /// "The TSA's policy under which the response was produced".
    pub policy: OID<'a>,
    /// The request's imprint.
    pub message_imprint: MessageImprint<'a>,
    /// "An integer assigned by the TSA to each TimeStampToken", unique for the TSA, of up to
    /// 160 bits.
    pub serial_number: Int<'a>,
    /// "The time at which the time-stamp token has been created by the TSA", in UTC, which
    /// here may carry a fraction of a second.
    pub gen_time: GeneralizedTime,
    /// "The time deviation around the UTC time contained in GeneralizedTime".
    pub accuracy: Option<Accuracy>,
    /// `BOOLEAN DEFAULT FALSE`: whether "every time-stamp token from the same TSA can always
    /// be ordered based on the genTime field, regardless of the genTime accuracy".
    #[asn1(default = false)]
    pub ordering: bool,
    /// The request's nonce.
    pub nonce: Option<Int<'a>>,
    /// `[0] GeneralName OPTIONAL`, "a hint in identifying the name of the TSA". The tag is
    /// explicit, a `GeneralName` being a CHOICE.
    #[asn1(explicit = 0)]
    pub tsa: Option<GeneralName<'a>>,
    /// `[1] IMPLICIT Extensions OPTIONAL`.
    #[asn1(implicit = 1)]
    pub extensions: Option<Extensions<'a>>,
}

impl<'a> TSTInfo<'a> {
    /// A version 1 `TSTInfo` of the required fields, for a TSA.
    pub const fn new(
        policy: OID<'a>,
        message_imprint: MessageImprint<'a>,
        serial_number: Int<'a>,
        gen_time: GeneralizedTime,
    ) -> Self {
        TSTInfo {
            version: 1,
            policy,
            message_imprint,
            serial_number,
            gen_time,
            accuracy: None,
            ordering: false,
            nonce: None,
            tsa: None,
            extensions: None,
        }
    }

    /// The `TSTInfo` that answers `request` under `policy`: [`new`](Self::new) with the
    /// request's imprint, and its nonce if it has one, as Section 2.4.2 requires of both.
    ///
    /// # Errors
    /// [`TSPError::PolicyMismatch`] if the request names another policy, for which the
    /// answer is a rejection with
    /// [`unacceptedPolicy`](PKIFailureInfo::unacceptedPolicy).
    pub fn for_request(
        request: &TimeStampReq<'a>,
        policy: OID<'a>,
        serial_number: Int<'a>,
        gen_time: GeneralizedTime,
    ) -> Result<Self, TSPError> {
        if request.req_policy.as_ref().is_some_and(|requested| *requested != policy) {
            return Err(TSPError::PolicyMismatch);
        }
        let mut info = Self::new(policy, request.message_imprint.clone(), serial_number, gen_time);
        info.nonce = request.nonce.clone();
        Ok(info)
    }

    /// Sets the accuracy.
    pub fn with_accuracy(mut self, accuracy: Accuracy) -> Self {
        self.accuracy = Some(accuracy);
        self
    }

    /// Checks that the token time-stamps `digest`, a hash the caller computed over its own
    /// data under `hash_algorithm` ([`MessageImprint::matches`]).
    ///
    /// # Errors
    /// [`TSPError::MessageImprintMismatch`] if it does not.
    pub fn check_imprint(&self, hash_algorithm: &OID<'_>, digest: &[u8]) -> Result<(), TSPError> {
        if self.message_imprint.matches(hash_algorithm, digest) {
            Ok(())
        } else {
            Err(TSPError::MessageImprintMismatch)
        }
    }

    /// Decodes a DER `TSTInfo`, the whole of `der`.
    ///
    /// # Errors
    /// [`TSPError::ASN1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, TSPError> {
        decode_whole(der)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length.
    ///
    /// # Errors
    /// [`TSPError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) if `out`
    /// is too small.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, TSPError> {
        encode_whole(self, out)
    }
}

/// `Accuracy ::= SEQUENCE { seconds INTEGER OPTIONAL, millis [0] INTEGER (1..999) OPTIONAL,
/// micros [1] INTEGER (1..999) OPTIONAL }` (RFC 3161 Section 2.4.2). "If either seconds,
/// millis or micros is missing, then a value of zero MUST be taken for the missing field."
#[derive(Asn1, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accuracy {
    /// Whole seconds.
    pub seconds: Option<u32>,
    /// Milliseconds, 1 to 999.
    #[asn1(implicit = 0, constraint = "1..999")]
    pub millis: Option<u16>,
    /// Microseconds, 1 to 999.
    #[asn1(implicit = 1, constraint = "1..999")]
    pub micros: Option<u16>,
}
