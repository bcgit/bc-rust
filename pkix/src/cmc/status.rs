//! The status of a request or of a part of one, RFC 10002 Section 6.1.

use crate::asn1::{
    Any, Asn1, Decode, DecodeValue, Encode, Error, ErrorKind, FixedTag, GeneralizedTime, Implicit,
    MatchTag, OID, OctetString, SequenceOf, SliceReader, StaticTags, Tag, TagList, UTF8String,
    Writer,
};

use crate::cmc::body_part::{BodyPartID, BodyPartList, BodyPartReference};
use crate::cmc::controls::Control;
use crate::cmc::error::CMCError;
use crate::cmc::oid;

/// `CMCStatus ::= INTEGER { success (0), failed (2), pending (3), noSupport (4),
/// confirmRequired (5), popRequired (6), partial (7) }` (RFC 10002 Section 6.1.3).
///
/// The names do not limit the type, and a value with none decodes as it is, if it is one of 64
/// bits. It is not [`SUCCESS`](Self::SUCCESS), and is to be treated as what it is not known to
/// be.
#[derive(Asn1, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[asn1(transparent)]
pub struct CMCStatus(pub i64);

impl CMCStatus {
    /// `success`: "the request was granted or the action was completed".
    pub const SUCCESS: CMCStatus = CMCStatus(0);
    /// `failed`: "the request was not granted or the action was not completed".
    pub const FAILED: CMCStatus = CMCStatus(2);
    /// `pending`: "the PKI Request has yet to be processed". The requester asks again with a
    /// [`QueryPending`](crate::cmc::QueryPending).
    pub const PENDING: CMCStatus = CMCStatus(3);
    /// `noSupport`: "the requested operation is not supported".
    pub const NO_SUPPORT: CMCStatus = CMCStatus(4);
    /// `confirmRequired`: a [`CMCCertId`](crate::cmc::CMCCertId) "must be returned before the
    /// certificate can be used".
    pub const CONFIRM_REQUIRED: CMCStatus = CMCStatus(5);
    /// `popRequired`: "a direct POP operation is required".
    pub const POP_REQUIRED: CMCStatus = CMCStatus(6);
    /// `partial`: "a partial PKI Response is returned", and the requester asks again for the
    /// rest.
    pub const PARTIAL: CMCStatus = CMCStatus(7);
}

/// RFC 10002's name, `noSupport` for one, or the number of a value that has none.
impl core::fmt::Display for CMCStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.pad(match *self {
            Self::SUCCESS => "success",
            Self::FAILED => "failed",
            Self::PENDING => "pending",
            Self::NO_SUPPORT => "noSupport",
            Self::CONFIRM_REQUIRED => "confirmRequired",
            Self::POP_REQUIRED => "popRequired",
            Self::PARTIAL => "partial",
            CMCStatus(value) => return core::fmt::Display::fmt(&value, f),
        })
    }
}

/// `CMCFailInfo ::= INTEGER { badAlg (0), .., authDataFail (13) }` (RFC 10002 Section 6.1.4).
///
/// A value with no name decodes as it is, if it is one of 64 bits: a closed environment may
/// define its own, which "MUST be in the range from 1000 to 1999".
#[derive(Asn1, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[asn1(transparent)]
pub struct CMCFailInfo(pub i64);

impl CMCFailInfo {
    /// `badAlg`: "unrecognized or unsupported algorithm".
    pub const BAD_ALG: CMCFailInfo = CMCFailInfo(0);
    /// `badMessageCheck`: "integrity check failed".
    pub const BAD_MESSAGE_CHECK: CMCFailInfo = CMCFailInfo(1);
    /// `badRequest`: "transaction was not permitted or supported". The answer to a control
    /// that is not recognized (Section 3.2.1.1).
    pub const BAD_REQUEST: CMCFailInfo = CMCFailInfo(2);
    /// `badTime`: "message time field was not sufficiently close to the system time".
    pub const BAD_TIME: CMCFailInfo = CMCFailInfo(3);
    /// `badCertId`: "no certificate could be identified matching the provided criteria".
    pub const BAD_CERT_ID: CMCFailInfo = CMCFailInfo(4);
    /// `unsupportedExt`: "a requested X.509 extension is not supported by the recipient CA".
    pub const UNSUPPORTED_EXT: CMCFailInfo = CMCFailInfo(5);
    /// `mustArchiveKeys`: "private key material must be supplied".
    pub const MUST_ARCHIVE_KEYS: CMCFailInfo = CMCFailInfo(6);
    /// `badIdentity`: "identification control failed to verify".
    pub const BAD_IDENTITY: CMCFailInfo = CMCFailInfo(7);
    /// `popRequired`: "server requires a POP before issuing certificate".
    pub const POP_REQUIRED: CMCFailInfo = CMCFailInfo(8);
    /// `popFailed`: "POP processing failed".
    pub const POP_FAILED: CMCFailInfo = CMCFailInfo(9);
    /// `noKeyReuse`: "server policy does not allow key reuse".
    pub const NO_KEY_REUSE: CMCFailInfo = CMCFailInfo(10);
    /// `internalCAError`: "the CA had an unknown internal failure". It "may be assumed" for an
    /// [`ExtendedFailInfo`] that is not recognized.
    pub const INTERNAL_CA_ERROR: CMCFailInfo = CMCFailInfo(11);
    /// `tryLater`: "the server is not accepting requests at this time".
    pub const TRY_LATER: CMCFailInfo = CMCFailInfo(12);
    /// `authDataFail`: "failure occurred during processing of authenticated data".
    pub const AUTH_DATA_FAIL: CMCFailInfo = CMCFailInfo(13);
}

/// RFC 10002's name, `badRequest` for one, or the number of a value that has none.
impl core::fmt::Display for CMCFailInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.pad(match *self {
            Self::BAD_ALG => "badAlg",
            Self::BAD_MESSAGE_CHECK => "badMessageCheck",
            Self::BAD_REQUEST => "badRequest",
            Self::BAD_TIME => "badTime",
            Self::BAD_CERT_ID => "badCertId",
            Self::UNSUPPORTED_EXT => "unsupportedExt",
            Self::MUST_ARCHIVE_KEYS => "mustArchiveKeys",
            Self::BAD_IDENTITY => "badIdentity",
            Self::POP_REQUIRED => "popRequired",
            Self::POP_FAILED => "popFailed",
            Self::NO_KEY_REUSE => "noKeyReuse",
            Self::INTERNAL_CA_ERROR => "internalCAError",
            Self::TRY_LATER => "tryLater",
            Self::AUTH_DATA_FAIL => "authDataFail",
            CMCFailInfo(value) => return core::fmt::Display::fmt(&value, f),
        })
    }
}

/// `PendInfo ::= SEQUENCE { pendToken OCTET STRING, pendTime GeneralizedTime }` (RFC 10002
/// Section 6.1.1).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PendInfo<'a> {
    /// What the client sends back in a [`QueryPending`](crate::cmc::QueryPending).
    pub pend_token: OctetString<'a>,
    /// "the suggested time the server wants to be queried".
    pub pend_time: GeneralizedTime,
}

impl<'a> PendInfo<'a> {
    /// The token, and the time to ask again at: a [`GeneralizedTime`] or a
    /// [`Time`](crate::x509::Time).
    pub fn new(pend_token: &'a [u8], pend_time: impl Into<GeneralizedTime>) -> Self {
        PendInfo { pend_token: OctetString::new(pend_token), pend_time: pend_time.into() }
    }
}

/// The `extendedFailInfo` of a [`CMCStatusInfoV2`]: `SEQUENCE { failInfoOID OBJECT IDENTIFIER,
/// failInfoValue ANY DEFINED BY failInfoOID }` (RFC 10002 Section 6.1.1).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct ExtendedFailInfo<'a> {
    /// What set of error codes the value is of.
    pub fail_info_oid: OID<'a>,
    /// The error code, as encoded.
    pub fail_info_value: Any<'a>,
}

/// The `otherInfo` of a [`CMCStatusInfo`]: `CHOICE { failInfo CMCFailInfo, pendInfo PendInfo }`
/// (RFC 10002 Section 6.1.2).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum OtherInfo<'a> {
    /// Why it failed: "present only if cMCStatus is failed".
    failInfo(CMCFailInfo),
    /// When to ask again about a request that is pending or answered in part.
    pendInfo(PendInfo<'a>),
}

/// The `otherInfo` of a [`CMCStatusInfoV2`]: `CHOICE { failInfo CMCFailInfo, pendInfo
/// PendInfo, extendedFailInfo [1] SEQUENCE { .. } }` (RFC 10002 Section 6.1.1).
///
/// `extendedFailInfo` has no tag in RFC 5272, nor in RFC 6402's 1988 module. That form is read
/// as well, a SEQUENCE being one if its first member is an OBJECT IDENTIFIER and a `PendInfo`
/// otherwise; `[1]` is always written. Two values are equal whichever form they were read from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum OtherInfoV2<'a> {
    /// Why it failed: "present only if cMCStatus contains the value failed".
    failInfo(CMCFailInfo),
    /// When to ask again about a request that is pending or answered in part.
    pendInfo(PendInfo<'a>),
    /// Why it failed, in an application's own codes. RFC 10004 Section 5 would have
    /// `failInfo` used and this not.
    extendedFailInfo(ExtendedFailInfo<'a>),
}

/// `extendedFailInfo` as it is written.
type Tagged<'a> = Implicit<1, ExtendedFailInfo<'a>>;

impl<'a> Decode<'a> for OtherInfoV2<'a> {
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        let tag = r.peek_tag()?.ok_or(Error::new(ErrorKind::Truncated, r.offset()))?;
        match tag {
            Tag::INTEGER => r.read().map(OtherInfoV2::failInfo),
            Tagged::TAG => r.read::<Tagged<'_>>().map(|info| OtherInfoV2::extendedFailInfo(info.0)),
            Tag::SEQUENCE => r.read_tlv_with(None, |header, contents| {
                if contents.peek_tag()? == Some(Tag::OBJECT_IDENTIFIER) {
                    ExtendedFailInfo::decode_value(header, contents)
                        .map(OtherInfoV2::extendedFailInfo)
                } else {
                    PendInfo::decode_value(header, contents).map(OtherInfoV2::pendInfo)
                }
            }),
            found => {
                Err(Error::new(ErrorKind::UnexpectedTag { expected: None, found }, r.offset()))
            }
        }
    }
}

impl StaticTags for OtherInfoV2<'_> {
    const TAGS: TagList = TagList::single(Tag::INTEGER)
        .extend(&TagList::single(Tag::SEQUENCE))
        .expect("three tags fit")
        .extend(&TagList::single(Tagged::TAG))
        .expect("three tags fit");
}

impl MatchTag for OtherInfoV2<'_> {
    fn matches_tag(tag: Tag) -> bool {
        matches!(tag, Tag::INTEGER | Tag::SEQUENCE | Tagged::TAG)
    }
}

impl Encode for OtherInfoV2<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        match self {
            OtherInfoV2::failInfo(info) => info.encoded_len(),
            OtherInfoV2::pendInfo(info) => info.encoded_len(),
            OtherInfoV2::extendedFailInfo(info) => Tagged::encoded_len_of(info),
        }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        match self {
            OtherInfoV2::failInfo(info) => info.encode(w),
            OtherInfoV2::pendInfo(info) => info.encode(w),
            OtherInfoV2::extendedFailInfo(info) => Tagged::encode_of(info, w),
        }
    }
}

/// `CMCStatusInfo ::= SEQUENCE { cMCStatus CMCStatus, bodyList BodyPartList, statusString
/// UTF8String OPTIONAL, otherInfo CHOICE { .. } OPTIONAL }` (RFC 10002 Section 6.1.2): the
/// older form of [`CMCStatusInfoV2`], to which what that says applies. A server may send both.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CMCStatusInfo<'a> {
    /// The status.
    pub cmc_status: CMCStatus,
    /// The parts it applies to.
    pub body_list: BodyPartList<'a>,
    /// A description, for a person to read.
    pub status_string: Option<UTF8String<'a>>,
    /// What there is to add to the status.
    pub other_info: Option<OtherInfo<'a>>,
}

/// `CMCStatusInfoV2 ::= SEQUENCE { cMCStatus CMCStatus, bodyList SEQUENCE SIZE (1..MAX) OF
/// BodyPartReference, statusString UTF8String OPTIONAL, otherInfo CHOICE { .. } OPTIONAL }`
/// (RFC 10002 Section 6.1.1): the status of a request, or of what is in it.
///
/// "Clients MUST be able to deal with multiple CMC Status Info controls in a PKI Response",
/// for one part too, and a refusal may come in a [`CMCStatusInfo`] alone: a client that reads this
/// form only takes that for success. [`PKIResponse::statuses`] reads both. A client sends one as
/// well, to accept or reject a certificate (Section 6.14) or to give up on a proof of possession
/// (Section 6.7).
///
/// [`PKIResponse::statuses`]: crate::cmc::PKIResponse::statuses
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CMCStatusInfoV2<'a> {
    /// The status.
    pub cmc_status: CMCStatus,
    /// The parts it applies to, which in a response are those of the request. For a Simple
    /// PKI Request it is the one number 1.
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub body_list: SequenceOf<'a, BodyPartReference<'a>>,
    /// A description, for a person to read.
    pub status_string: Option<UTF8String<'a>>,
    /// What there is to add to the status.
    pub other_info: Option<OtherInfoV2<'a>>,
}

impl<'a> CMCStatusInfo<'a> {
    /// The status of `body_list`, with no description and nothing to add.
    pub const fn new(cmc_status: CMCStatus, body_list: BodyPartList<'a>) -> Self {
        CMCStatusInfo { cmc_status, body_list, status_string: None, other_info: None }
    }

    /// With a description.
    pub fn with_status_string(mut self, status_string: &'a str) -> Self {
        self.status_string = Some(UTF8String::new(status_string));
        self
    }

    /// With what there is to add.
    pub fn with_other_info(mut self, other_info: OtherInfo<'a>) -> Self {
        self.other_info = Some(other_info);
        self
    }
}

impl<'a> CMCStatusInfoV2<'a> {
    /// The status of `body_list`, with no description and nothing to add.
    pub const fn new(cmc_status: CMCStatus, body_list: &'a [BodyPartReference<'a>]) -> Self {
        CMCStatusInfoV2 {
            cmc_status,
            body_list: SequenceOf::from_slice(body_list),
            status_string: None,
            other_info: None,
        }
    }

    /// With a description.
    pub fn with_status_string(mut self, status_string: &'a str) -> Self {
        self.status_string = Some(UTF8String::new(status_string));
        self
    }

    /// With what there is to add.
    pub fn with_other_info(mut self, other_info: OtherInfoV2<'a>) -> Self {
        self.other_info = Some(other_info);
        self
    }
}

/// The numbers that a client gave its requests, to look up those that a status names.
pub(in crate::cmc) struct RequestNumbers<'n> {
    numbers: &'n [BodyPartID],
    /// Whether each is greater than the one before it.
    ascending: bool,
}

impl<'n> RequestNumbers<'n> {
    pub(in crate::cmc) fn new(numbers: &'n [BodyPartID]) -> Self {
        RequestNumbers { numbers, ascending: numbers.is_sorted_by(|a, b| a < b) }
    }

    /// Hands `each` every place that `number` has among them, and says whether it has one.
    /// [`BodyPartID::CURRENT`] is no request's.
    pub(in crate::cmc) fn for_each_place(
        &self,
        number: BodyPartID,
        mut each: impl FnMut(usize),
    ) -> bool {
        #[cfg(test)]
        crate::cmc::body_part::tests::count_a_read();
        if number == BodyPartID::CURRENT {
            return false;
        }
        if self.ascending {
            return self.numbers.binary_search(&number).map(each).is_ok();
        }
        let mut found = false;
        for (place, one) in self.numbers.iter().enumerate() {
            #[cfg(test)]
            crate::cmc::body_part::tests::count_a_read();
            if *one == number {
                each(place);
                found = true;
            }
        }
        found
    }
}

/// A status from [`PKIResponse::statuses`](crate::cmc::PKIResponse::statuses), whichever of the two
/// controls it came in.
#[derive(Clone, Debug)]
pub struct Status<'a> {
    /// The status.
    pub cmc_status: CMCStatus,
    /// A description, for a person to read.
    pub status_string: Option<UTF8String<'a>>,
    /// What there is to add to the status.
    pub other_info: Option<OtherInfoV2<'a>>,
    body_list: StatusBodyList<'a>,
}

#[derive(Clone, Debug)]
enum StatusBodyList<'a> {
    Numbers(BodyPartList<'a>),
    References(SequenceOf<'a, BodyPartReference<'a>>),
}

impl<'a> Status<'a> {
    /// The description, for a person to read.
    pub fn text(&self) -> Option<&'a str> {
        self.status_string.as_ref().map(UTF8String::as_str)
    }

    /// Why it failed, if it says. For an [`extended_fail_info`](Self::extended_fail_info) that is
    /// [`INTERNAL_CA_ERROR`](CMCFailInfo::INTERNAL_CA_ERROR), which "may be assumed if the extended
    /// error is not recognized" (RFC 10002 Section 6.1.1).
    pub fn fail_info(&self) -> Option<CMCFailInfo> {
        match &self.other_info {
            Some(OtherInfoV2::failInfo(info)) => Some(*info),
            Some(OtherInfoV2::extendedFailInfo(_)) => Some(CMCFailInfo::INTERNAL_CA_ERROR),
            Some(OtherInfoV2::pendInfo(_)) | None => None,
        }
    }

    /// Why it failed, if it says so in an application's own codes.
    pub fn extended_fail_info(&self) -> Option<&ExtendedFailInfo<'a>> {
        match &self.other_info {
            Some(OtherInfoV2::extendedFailInfo(info)) => Some(info),
            _ => None,
        }
    }

    /// When to ask again, and with what token, if it says.
    pub fn pend_info(&self) -> Option<&PendInfo<'a>> {
        match &self.other_info {
            Some(OtherInfoV2::pendInfo(info)) => Some(info),
            _ => None,
        }
    }

    /// The parts of the request it is about. A number is a part of the request itself, and a path
    /// of several a part of a message nested in it. A Simple PKI Request is the number 1 (RFC 10002
    /// Section 6.1.1).
    ///
    /// # Errors
    /// An item is [`CMCError::ASN1`] for a reference that does not decode.
    pub fn body_list(
        &self,
    ) -> impl Iterator<Item = Result<BodyPartReference<'a>, CMCError>> + use<'a> {
        let (numbers, references) = match &self.body_list {
            StatusBodyList::Numbers(list) => (Some(list.iter()), None),
            StatusBodyList::References(list) => (None, Some(list.iter())),
        };
        let numbers = numbers.into_iter().flatten().map(|id| id.map(BodyPartReference::BodyPartID));
        numbers.chain(references.into_iter().flatten()).map(|part| part.map_err(CMCError::from))
    }

    /// Whether it names nothing but parts that are in `requests` and are not `id`. It names one at
    /// least, or it did not decode.
    pub(in crate::cmc) fn is_only_about_others(
        &self,
        id: BodyPartID,
        requests: &RequestNumbers<'_>,
    ) -> Result<bool, CMCError> {
        let mut others = true;
        for part in self.body_list() {
            others &= part?
                .sole_number()?
                .is_some_and(|number| number != id && requests.for_each_place(number, |_| ()));
        }
        Ok(others)
    }

    /// Whether it names the part of the request numbered `id`, or the whole request with
    /// [`BodyPartID::CURRENT`], as the refusal of a request that did not verify does. A path of
    /// several numbers names neither, one of 0 and `id` too.
    ///
    /// **`false` does not mean that the part was granted.** A request is refused as well by a
    /// status that names one of the controls sent with it, such as one the server does not
    /// recognize, a proof of identity or an Add Extensions, and that status does not apply to the
    /// request's own number: PKIResponse's [`first_unsuccessful_status`] is what to ask first.
    ///
    /// [`first_unsuccessful_status`]: crate::cmc::PKIResponse::first_unsuccessful_status
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if any of its references does not decode.
    pub fn applies_to(&self, id: BodyPartID) -> Result<bool, CMCError> {
        let mut found = false;
        for part in self.body_list() {
            let number = part?.sole_number()?;
            found |= number == Some(id) || number == Some(BodyPartID::CURRENT);
        }
        Ok(found)
    }
}

impl<'a> From<CMCStatusInfo<'a>> for Status<'a> {
    fn from(status: CMCStatusInfo<'a>) -> Self {
        Status {
            cmc_status: status.cmc_status,
            status_string: status.status_string,
            other_info: status.other_info.map(|info| match info {
                OtherInfo::failInfo(info) => OtherInfoV2::failInfo(info),
                OtherInfo::pendInfo(info) => OtherInfoV2::pendInfo(info),
            }),
            body_list: StatusBodyList::Numbers(status.body_list),
        }
    }
}

impl<'a> From<CMCStatusInfoV2<'a>> for Status<'a> {
    fn from(status: CMCStatusInfoV2<'a>) -> Self {
        Status {
            cmc_status: status.cmc_status,
            status_string: status.status_string,
            other_info: status.other_info,
            body_list: StatusBodyList::References(status.body_list),
        }
    }
}

/// What a status adds, for the rules that are the same in both forms.
enum Adds {
    Nothing,
    FailInfo(CMCFailInfo),
    ExtendedFailInfo,
    PendInfo,
}

/// Refuses a status that RFC 10002 does not define, or that adds what its value does not go
/// with.
fn check(status: CMCStatus, adds: Adds) -> Result<(), CMCError> {
    if !matches!(status.0, 0 | 2..=7) {
        return Err(CMCError::InvalidForCreation("a CMCStatus that RFC 10002 does not define"));
    }
    match adds {
        Adds::FailInfo(_) | Adds::ExtendedFailInfo if status != CMCStatus::FAILED => {
            Err(CMCError::InvalidForCreation("a status other than failed has no failInfo"))
        }
        Adds::FailInfo(CMCFailInfo(code)) if !matches!(code, 0..=13 | 1000..=1999) => {
            Err(CMCError::InvalidForCreation(
                "a CMCFailInfo is one of RFC 10002's or in the range from 1000 to 1999",
            ))
        }
        Adds::PendInfo if !matches!(status, CMCStatus::PENDING | CMCStatus::PARTIAL) => Err(
            CMCError::InvalidForCreation("a status other than pending and partial has no pendInfo"),
        ),
        _ => Ok(()),
    }
}

impl<'a> Control<'a> for CMCStatusInfo<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_STATUS_INFO;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        check(
            self.cmc_status,
            match &self.other_info {
                None => Adds::Nothing,
                Some(OtherInfo::failInfo(code)) => Adds::FailInfo(*code),
                Some(OtherInfo::pendInfo(_)) => Adds::PendInfo,
            },
        )
    }
}

impl<'a> Control<'a> for CMCStatusInfoV2<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_STATUS_INFO_V2;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        check(
            self.cmc_status,
            match &self.other_info {
                None => Adds::Nothing,
                Some(OtherInfoV2::failInfo(code)) => Adds::FailInfo(*code),
                Some(OtherInfoV2::pendInfo(_)) => Adds::PendInfo,
                Some(OtherInfoV2::extendedFailInfo(_)) => Adds::ExtendedFailInfo,
            },
        )
    }
}
