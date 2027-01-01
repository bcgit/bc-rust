//! What a client and a server of CMC (RFC 10002) make and give back: nonces, transaction
//! identifiers and the values with constructors. Nothing here needs a feature or a heap.

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_pkix::asn1::{
    Encode, Error, ErrorKind, GeneralizedTime, Int, Null, OID, OctetString, SequenceOf, UTF8String,
    encode_to_slice, oid as new_oid,
};
use bouncycastle_pkix::cmc::{
    BodyPartID, BodyPartList, BodyPartPath, BodyPartReference, CMCError, CMCFailInfo, CMCStatus,
    CMCStatusInfo, CMCStatusInfoV2, Control, ControlsProcessed, DataReturn, ExtendedFailInfo,
    GetCRL, NONCE_LEN, OtherInfo, OtherInfoV2, PKIData, PKIDataBuilder, PKIResponse,
    PKIResponseBuilder, PendInfo, RecipientNonce, RevokeRequest, SenderNonce, Status,
    TransactionId,
};
use bouncycastle_pkix::x509::{CRLReason, Name, Time};

/// An RNG that fails, after it has written to its buffer.
struct Failing;

impl RNG for Failing {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::ReseedRequired)
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(0xEE);
        Err(RNGError::ReseedRequired)
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::ReseedRequired)
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

const FAILED: CMCError = CMCError::RNG(RNGError::ReseedRequired);

fn encoded<'o, T: Encode>(value: &T, out: &'o mut [u8]) -> &'o [u8] {
    encode_to_slice(value, out).unwrap()
}

/// What the RNG gives is what is sent and what the sender is left with, to compare an answer with.
#[test]
fn an_identifier_and_a_nonce_are_drawn() {
    for first in [0x00, 0x3F, 0x40, 0x7F, 0x80, 0xFF] {
        let mut drawn = [0xA5; NONCE_LEN];
        drawn[0] = first;
        let mut octets = [0xCC; NONCE_LEN];
        let id = TransactionId::from_rng(&mut FixedSeedRNG::new(drawn), &mut octets).unwrap();
        assert!(!id.0.is_negative());
        assert_eq!(id.0.as_bytes()[0], 0x40 | (first & 0x3F));
        assert_eq!(id.0.as_bytes()[1..], drawn[1..]);
        let id = id.0.as_bytes().as_ptr();
        assert_eq!(Int::new(&octets).unwrap().as_bytes().as_ptr(), id);

        let mut octets = [0xCC; NONCE_LEN];
        let nonce = SenderNonce::from_rng(&mut FixedSeedRNG::new(drawn), &mut octets).unwrap();
        assert_eq!(nonce, SenderNonce(OctetString::new(&drawn)));
        assert_eq!(octets, drawn);
    }
    let mut octets = [0xCC; NONCE_LEN];
    assert_eq!(TransactionId::from_rng(&mut Failing, &mut octets), Err(FAILED));
    assert_eq!(octets, [0; NONCE_LEN]);
    let mut octets = [0xCC; NONCE_LEN];
    assert_eq!(SenderNonce::from_rng(&mut Failing, &mut octets), Err(FAILED));
    assert_eq!(octets, [0; NONCE_LEN]);
}

/// `pendTime` is a GeneralizedTime whatever the year, where a certificate's time is a UTCTime.
#[test]
fn a_time_of_a_certificate_is_a_generalized_time() {
    for (year, text) in [(2027, b"20270203040506Z"), (2050, b"20500203040506Z")] {
        let time = Time::new(year, 2, 3, 4, 5, 6).unwrap();
        let info = PendInfo::new(&[9], time.clone());
        let mut out = [0; 32];
        let mut expected = [0x30, 20, 0x04, 1, 9, 0x18, 15].into_iter().chain(text.iter().copied());
        assert!(encoded(&info, &mut out).iter().copied().eq(expected.by_ref()));
        let generalized = GeneralizedTime::new(year, 2, 3, 4, 5, 6, 0).unwrap();
        assert_eq!(info, PendInfo::new(&[9], generalized.clone()));
        assert_eq!(info.pend_time, generalized);

        let request = RevokeRequest::new(
            Name(SequenceOf::from_slice(&[])),
            Int::small(7),
            CRLReason::Superseded,
        );
        assert_eq!(request.with_invalidity_date(time).invalidity_date, Some(generalized));
    }
}

/// A request made with the constructor is the one its fields make, each field set by its own
/// method.
#[test]
fn a_revoke_request_is_made_of_its_fields() {
    let name = || Name(SequenceOf::from_slice(&[]));
    let date = GeneralizedTime::new(2027, 1, 2, 3, 4, 5, 0).unwrap();
    let fields = |date: Option<&GeneralizedTime>, secret, comment| RevokeRequest {
        issuer_name: name(),
        serial_number: Int::small(7),
        reason: CRLReason::KeyCompromise,
        invalidity_date: date.cloned(),
        shared_secret: secret,
        comment,
    };
    let secret: &[u8] = &[1, 2, 3];
    let new = || RevokeRequest::new(name(), Int::small(7), CRLReason::KeyCompromise);
    for (made, expected) in [
        (new(), fields(None, None, None)),
        (new().with_invalidity_date(date.clone()), fields(Some(&date), None, None)),
        (new().with_shared_secret(secret), fields(None, Some(OctetString::new(secret)), None)),
        (new().with_comment("lost"), fields(None, None, Some(UTF8String::new("lost")))),
    ] {
        let (mut a, mut b) = ([0; 64], [0; 64]);
        assert_eq!(encoded(&made, &mut a), encoded(&expected, &mut b));
    }
}

const OTHER: OID<'static> = new_oid!("1.3.6.1.4.1.22554.999.1");

/// A request with `ids` transaction identifiers, `nonces` sender nonces and these Data Return
/// controls.
fn request<'s>(
    scratch: &'s mut [u8],
    ids: usize,
    nonces: usize,
    data_returns: &[&[u8]],
) -> PKIData<'s> {
    let mut builder = PKIDataBuilder::new(scratch);
    for data in data_returns {
        builder.add_control(&DataReturn(OctetString::new(data))).unwrap();
    }
    for _ in 0..nonces {
        builder.add_control(&SenderNonce(OctetString::new(&[0x11; 9]))).unwrap();
    }
    for _ in 0..ids {
        builder.add_control(&TransactionId(Int::small(77))).unwrap();
    }
    PKIData::from_der(builder.finish().unwrap()).unwrap()
}

/// RFC 10002 Sections 6.4 and 6.6: each is given back where the request has it, and a nonce of the
/// server's own goes only with the client's.
#[test]
fn a_response_gives_back_what_the_request_has() {
    let data: [&[u8]; 2] = [b"one", b""];
    for ids in [0, 1] {
        for nonces in [0, 1] {
            for data_returns in [&data[..0], &data[..1], &data[..]] {
                let (mut scratch, mut out) = ([0; 256], [0; 256]);
                let request = request(&mut scratch, ids, nonces, data_returns);
                let mut builder = PKIResponseBuilder::new(&mut out);
                // Without a nonce in the request none is drawn.
                let made = if nonces == 1 {
                    builder.add_returned_controls(&request, &mut FixedSeedRNG::new([0xA5]))
                } else {
                    builder.add_returned_controls(&request, &mut Failing)
                };
                let nonce = (nonces == 1).then_some([0xA5; NONCE_LEN]);
                assert_eq!(made, Ok(nonce));
                let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
                let id = (ids == 1).then_some(TransactionId(Int::small(77)));
                assert_eq!(response.control(), Ok(id));
                let theirs = (nonces == 1).then_some(RecipientNonce(OctetString::new(&[0x11; 9])));
                assert_eq!(response.control(), Ok(theirs));
                let ours = nonce.as_ref().map(|nonce| SenderNonce(OctetString::new(nonce)));
                assert_eq!(response.control(), Ok(ours));
                let returned = response.controls::<DataReturn<'_>>().map(|data| data.unwrap().1);
                let sent = data_returns.iter().map(|data| DataReturn(OctetString::new(data)));
                assert!(returned.eq(sent));
                let count = ids + 2 * nonces + data_returns.len();
                assert_eq!(response.control_sequence.iter().count(), count);
            }
        }
    }
}

/// On an error, wherever in the call it is, the response is what it was before: the parts before
/// and after the controls, and the number of the next one.
#[test]
fn on_an_error_nothing_is_given_back() {
    fn with_parts<'s>(scratch: &'s mut [u8]) -> PKIResponseBuilder<'s> {
        let mut builder = PKIResponseBuilder::new(scratch);
        builder.add_control(&DataReturn(OctetString::new(b"before"))).unwrap();
        builder.add_other_msg(&OTHER, &OctetString::new(b"after the controls")).unwrap();
        builder
    }
    let (mut a, mut b, mut c, mut d) = ([0; 256], [0; 256], [0; 256], [0; 256]);
    let good = request(&mut a, 1, 1, &[b"one", b"two"]);
    let two_ids = request(&mut b, 2, 1, &[]);
    let two_nonces = request(&mut c, 1, 2, &[]);
    let finished = |mut builder: PKIResponseBuilder<'_>| {
        builder.add_control(&DataReturn(OctetString::new(b"z"))).unwrap();
        let mut out = [0; 128];
        let message = builder.finish().unwrap();
        out[..message.len()].copy_from_slice(message);
        out
    };
    let expected = finished(with_parts(&mut d));

    let mut scratch = [0; 256];
    for (request, error) in [(&two_ids, BodyPartID(3)), (&two_nonces, BodyPartID(2))] {
        let mut builder = with_parts(&mut scratch);
        let refused = builder.add_returned_controls(request, &mut FixedSeedRNG::new([1]));
        assert_eq!(refused, Err(CMCError::RepeatedControl(error)));
        assert_eq!(refused.unwrap_err().body_part_id(), Some(error));
        assert_eq!(finished(builder), expected);
    }
    let mut builder = with_parts(&mut scratch);
    assert_eq!(builder.add_returned_controls(&good, &mut Failing), Err(FAILED));
    assert_eq!(finished(builder), expected);

    // Too little room, for each of the controls in its turn: from what the rest needs, to enough.
    let (mut refused, mut taken) = (0, 0);
    for len in 91..256 {
        let mut builder = with_parts(&mut scratch[..len]);
        match builder.add_returned_controls(&good, &mut FixedSeedRNG::new([1])) {
            Ok(_) => taken += 1,
            Err(CMCError::ASN1(_)) => {
                refused += 1;
                assert_eq!(finished(builder), expected, "{len}");
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(refused > 50 && taken > 50, "{refused} {taken}");
}

/// RFC 10002 Section 3.2.1.1: every control but those the server names and those that are
/// given back, by its number. A type this library has is not one the server acts on for that.
#[test]
fn the_controls_a_server_does_not_recognize() {
    let (mut scratch, mut out) = ([0; 512], [0; 512]);
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_control(&TransactionId(Int::small(1))).unwrap();
    let first = builder.add_other_control(&OTHER, &Null).unwrap();
    builder.add_control(&SenderNonce(OctetString::new(b"s"))).unwrap();
    let nonce = builder.add_control(&RecipientNonce(OctetString::new(b"r"))).unwrap();
    let revoke = RevokeRequest::new(
        Name(SequenceOf::from_slice(&[])),
        Int::small(7),
        CRLReason::KeyCompromise,
    );
    let revoke = builder.add_control(&revoke).unwrap();
    builder.add_control(&DataReturn(OctetString::new(b"d"))).unwrap();
    let second = builder.add_other_control(&OTHER, &Null).unwrap();
    let processed = [BodyPartReference::BodyPartID(first)];
    let body_list = SequenceOf::from_slice(&processed);
    let marks = builder.add_control(&ControlsProcessed { body_list }).unwrap();
    let request = PKIData::from_der(builder.finish().unwrap()).unwrap();
    let unrecognized = |recognized: &[OID<'_>], expected: &[BodyPartID]| {
        let numbers = request.unrecognized_controls(recognized).map(Result::unwrap);
        assert!(numbers.eq(expected.iter().copied()), "{recognized:?}");
    };
    let all =
        [ControlsProcessed::ATTR_TYPE, RevokeRequest::ATTR_TYPE, RecipientNonce::ATTR_TYPE, OTHER];
    assert_eq!(request.first_unrecognized_control(&[]), Ok(Some(first)));
    assert_eq!(request.first_unrecognized_control(&all[2..]), Ok(Some(revoke)));
    assert_eq!(request.first_unrecognized_control(&all), Ok(None));
    unrecognized(&[], &[first, nonce, revoke, second, marks]);
    unrecognized(&[RevokeRequest::ATTR_TYPE], &[first, nonce, second, marks]);
    unrecognized(&[GetCRL::ATTR_TYPE, OTHER], &[nonce, revoke, marks]);
    unrecognized(&[RecipientNonce::ATTR_TYPE, OTHER], &[revoke, marks]);
    unrecognized(&[ControlsProcessed::ATTR_TYPE, OTHER, RevokeRequest::ATTR_TYPE], &[nonce]);

    // An authorized RA's marks, which are the caller's to take out.
    let marked = request.control::<ControlsProcessed<'_>>().unwrap().unwrap();
    let recognized =
        [ControlsProcessed::ATTR_TYPE, RevokeRequest::ATTR_TYPE, RecipientNonce::ATTR_TYPE];
    let left = request
        .unrecognized_controls(&recognized)
        .map(Result::unwrap)
        .filter(|id| !marked.has(*id).unwrap());
    assert!(left.eq([second]));

    // The answer has each of them.
    let mut response = PKIResponseBuilder::new(&mut out);
    for id in request.unrecognized_controls(&recognized) {
        let body_list = [BodyPartReference::BodyPartID(id.unwrap())];
        let status = CMCStatusInfoV2::new(CMCStatus::FAILED, &body_list)
            .with_other_info(OtherInfoV2::failInfo(CMCFailInfo::BAD_REQUEST));
        response.add_control(&status).unwrap();
    }
    let response = PKIResponse::from_der(response.finish().unwrap()).unwrap();
    assert_eq!(response.controls::<CMCStatusInfoV2<'_>>().count(), 2);
}

/// A control that does not decode is an error in its place, and the end: what comes after it is not
/// given, and only the error says that there may be more.
#[test]
fn a_control_that_does_not_decode_is_not_passed_over() {
    // SEQUENCE { SEQUENCE { [1, OTHER, {}], [NULL], [3, OTHER, {}] }, {}, {}, {} }, whose second
    // control has no number.
    let control = |id| [0x30, 9, 0x02, 1, id, 0x06, 2, 0x2A, 3, 0x31, 0];
    let mut message = [0u8; 34];
    message[..4].copy_from_slice(&[0x30, 32, 0x30, 24]);
    message[4..15].copy_from_slice(&control(1));
    message[15..17].copy_from_slice(&[0x05, 0]);
    message[17..28].copy_from_slice(&control(3));
    message[28..].copy_from_slice(&[0x30, 0, 0x30, 0, 0x30, 0]);
    let mut reader =
        bouncycastle_pkix::asn1::SliceReader::new(&message, &bouncycastle_pkix::asn1::Config::BER);
    let request = reader
        .read_sequence(|r| {
            Ok(PKIData {
                control_sequence: r.read()?,
                req_sequence: r.read()?,
                cms_sequence: r.read()?,
                other_msg_sequence: r.read()?,
            })
        })
        .unwrap();
    let mut found = request.unrecognized_controls(&[]);
    assert_eq!(found.next(), Some(Ok(BodyPartID(1))));
    assert!(matches!(found.next(), Some(Err(CMCError::ASN1(_)))));
    assert!(found.next().is_none());

    // The one before it is the answer if it is not recognized, and the error if it is.
    assert_eq!(request.first_unrecognized_control(&[]), Ok(Some(BodyPartID(1))));
    let recognized = request.first_unrecognized_control(&[new_oid!("1.2.3")]);
    assert!(matches!(recognized, Err(CMCError::ASN1(_))));
}

/// The refusal of a request whose transaction identifier is there twice still has the nonce, which
/// is given back by itself.
#[test]
fn a_refusal_gives_back_what_can_be_read() {
    let (mut scratch, mut out, mut octets) = ([0; 256], [0; 256], [0; NONCE_LEN]);
    let request = request(&mut scratch, 2, 1, &[]);
    let mut builder = PKIResponseBuilder::new(&mut out);
    let mut rng = FixedSeedRNG::new([0xA5]);
    let error = builder.add_returned_controls(&request, &mut rng).unwrap_err();
    assert!(request.control::<TransactionId<'_>>().is_err());
    let SenderNonce(nonce) = request.control().unwrap().unwrap();
    builder.add_control(&RecipientNonce(nonce)).unwrap();
    builder.add_control(&SenderNonce::from_rng(&mut rng, &mut octets).unwrap()).unwrap();
    let body_list = [BodyPartReference::BodyPartID(error.body_part_id().unwrap())];
    builder.add_control(&CMCStatusInfoV2::new(CMCStatus::FAILED, &body_list)).unwrap();
    let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
    assert_eq!(response.control(), Ok(Some(RecipientNonce(OctetString::new(&[0x11; 9])))));
    assert!(response.control::<SenderNonce<'_>>().unwrap().is_some());
    assert!(
        response.first_unsuccessful_status().unwrap().unwrap().applies_to(BodyPartID(3)).unwrap()
    );
}

/// A control is one of an RA's by its number in this message, as a number or as a path of one.
#[test]
fn the_controls_an_ra_has_processed() {
    let (one, nested, zero) = ([BodyPartID(5)], [BodyPartID(6), BodyPartID(7)], [BodyPartID(0)]);
    let references = [
        BodyPartReference::BodyPartID(BodyPartID(4)),
        BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&one)),
        BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&nested)),
        BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&zero)),
    ];
    let processed = ControlsProcessed { body_list: SequenceOf::from_slice(&references) };
    let has: [_; 9] = core::array::from_fn(|id| processed.has(BodyPartID(id as u32)).unwrap());
    assert_eq!(has, [false, false, false, false, true, true, false, false, false]);

    // A reference that does not decode is an error wherever it is.
    let mut scratch = [0; 64];
    let out = encoded(
        &ControlsProcessed { body_list: SequenceOf::from_slice(&references[..2]) },
        &mut scratch,
    );
    let mut der = [0; 64];
    let len = out.len();
    der[..len].copy_from_slice(out);
    // The path's number, 5, is made an OCTET STRING.
    der[len - 3] = 0x04;
    let config = bouncycastle_pkix::asn1::Config::BER;
    let read: ControlsProcessed<'_> =
        bouncycastle_pkix::asn1::decode_from_slice(&der[..len], &config).unwrap();
    assert!(matches!(read.has(BodyPartID(4)), Err(CMCError::ASN1(_))));

    // Nor is a path cut short at its second number: { { 9, 8, -1 } }, and { { 9, -1 } }.
    for der in [
        &[0x30, 13, 0x30, 11, 0x30, 9, 0x02, 1, 9, 0x02, 1, 8, 0x02, 1, 0xFF][..],
        &[0x30, 10, 0x30, 8, 0x30, 6, 0x02, 1, 9, 0x02, 1, 0xFF],
    ] {
        let read: ControlsProcessed<'_> =
            bouncycastle_pkix::asn1::decode_from_slice(der, &config).unwrap();
        for id in [5, 9] {
            assert!(matches!(read.has(BodyPartID(id)), Err(CMCError::ASN1(_))));
        }
    }
}

/// The part an error is about, where it is about one.
#[test]
fn an_error_has_the_number_of_its_part() {
    let id = BodyPartID(9);
    let asn1 = || Error::new(ErrorKind::TrailingData, 0);
    for error in [
        CMCError::InvalidControlValue(id, asn1()),
        CMCError::ControlValueCount(id),
        CMCError::RepeatedControl(id),
        CMCError::MisplacedControl(id),
        CMCError::InvalidRequestExtensions(id, asn1().into()),
    ] {
        assert_eq!(error.body_part_id(), Some(id), "{error:?}");
    }
    for error in [
        CMCError::ASN1(asn1()),
        CMCError::RepeatedBodyPartID(id),
        CMCError::ReservedBodyPartID,
        CMCError::SignerCount,
    ] {
        assert_eq!(error.body_part_id(), None, "{error:?}");
    }

    // A Data Return that is an INTEGER.
    let (mut scratch, mut out) = ([0; 64], [0; 64]);
    let mut builder = PKIDataBuilder::new(&mut scratch);
    let id = builder.add_other_control(&DataReturn::ATTR_TYPE, &Int::small(5)).unwrap();
    let request = PKIData::from_der(builder.finish().unwrap()).unwrap();
    let mut response = PKIResponseBuilder::new(&mut out);
    let refused = response.add_returned_controls(&request, &mut Failing).unwrap_err();
    assert!(matches!(refused, CMCError::InvalidControlValue(..)));
    assert_eq!(refused.body_part_id(), Some(id));
}

fn nth_status<'a>(response: &PKIResponse<'a>, at: usize) -> Result<Option<Status<'a>>, CMCError> {
    response.statuses().nth(at).transpose()
}

/// A refusal in the older control alone is there, and each form has all it says.
#[test]
fn a_status_is_read_in_either_form() {
    let (two, mut scratch, mut out) = ([BodyPartID(2), BodyPartID(3)], [0; 256], [0; 256]);
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    let older = CMCStatusInfo::new(CMCStatus::FAILED, BodyPartList::from_slice(&two))
        .with_status_string("not yours")
        .with_other_info(OtherInfo::failInfo(CMCFailInfo::BAD_REQUEST));
    builder.add_control(&older).unwrap();
    let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
    assert_eq!(response.controls::<CMCStatusInfoV2<'_>>().count(), 0);
    assert_eq!(response.statuses().count(), 1);
    let status = nth_status(&response, 0).unwrap().unwrap();
    assert_eq!(status.cmc_status, CMCStatus::FAILED);
    assert_eq!(status.status_string, Some(UTF8String::new("not yours")));
    assert_eq!(status.other_info, Some(OtherInfoV2::failInfo(CMCFailInfo::BAD_REQUEST)));
    assert!(status.body_list().map(Result::unwrap).eq(two.map(BodyPartReference::BodyPartID)));
    let applies = [0, 1, 2, 3, 4].map(|id| status.applies_to(BodyPartID(id)).unwrap());
    assert_eq!(applies, [false, false, true, true, false]);

    // Both forms, which disagree, and between them a control that is no status.
    let time = GeneralizedTime::new(2027, 6, 2, 12, 0, 0, 0).unwrap();
    let pending = PendInfo::new(b"token", time);
    let (one, nested) = ([BodyPartID(5)], [BodyPartID(6), BodyPartID(7)]);
    let newer_list = [
        BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&one)),
        BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&nested)),
    ];
    let mut builder = PKIResponseBuilder::new(&mut out);
    let older = CMCStatusInfo::new(CMCStatus::PENDING, BodyPartList::from_slice(&one))
        .with_other_info(OtherInfo::pendInfo(pending.clone()));
    builder.add_control(&older).unwrap();
    builder.add_control(&TransactionId(Int::small(1))).unwrap();
    builder.add_control(&CMCStatusInfoV2::new(CMCStatus::SUCCESS, &newer_list)).unwrap();
    let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
    let seen = response.statuses().map(|status| {
        let status = status.unwrap();
        assert_eq!(status.applies_to(BodyPartID(6)), Ok(false));
        assert_eq!(status.applies_to(BodyPartID(7)), Ok(false));
        (status.cmc_status, status.applies_to(BodyPartID(5)).unwrap(), status.other_info)
    });
    assert!(seen.eq([
        (CMCStatus::PENDING, true, Some(OtherInfoV2::pendInfo(pending))),
        (CMCStatus::SUCCESS, true, None),
    ]));
    let newer = nth_status(&response, 1).unwrap().unwrap();
    assert!(newer.body_list().map(Result::unwrap).eq(newer_list));
}

/// A status for the whole request is about each of its parts, and there is none where the
/// response has none.
#[test]
fn a_status_of_the_whole_request_applies_to_its_parts() {
    let whole = [BodyPartID::CURRENT];
    let references = [BodyPartReference::BodyPartID(BodyPartID::CURRENT)];
    let (mut scratch, mut out) = ([0; 128], [0; 128]);
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    let newer = CMCStatusInfoV2::new(CMCStatus::FAILED, &references)
        .with_status_string("changed")
        .with_other_info(OtherInfoV2::failInfo(CMCFailInfo::BAD_MESSAGE_CHECK));
    builder.add_control(&newer).unwrap();
    let older = CMCStatusInfo::new(CMCStatus::FAILED, BodyPartList::from_slice(&whole))
        .with_status_string("changed")
        .with_other_info(OtherInfo::failInfo(CMCFailInfo::BAD_MESSAGE_CHECK));
    builder.add_control(&older).unwrap();
    let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
    assert_eq!(response.statuses().count(), 2);
    for status in response.statuses() {
        let status = status.unwrap();
        assert_eq!(status.cmc_status, CMCStatus::FAILED);
        assert_eq!(status.status_string, Some(UTF8String::new("changed")));
        let info = OtherInfoV2::failInfo(CMCFailInfo::BAD_MESSAGE_CHECK);
        assert_eq!(status.other_info, Some(info));
        for id in [BodyPartID::CURRENT, BodyPartID(1), BodyPartID(u32::MAX)] {
            assert_eq!(status.applies_to(id), Ok(true));
        }
    }
    let mut builder = PKIResponseBuilder::new(&mut out);
    builder.add_control(&TransactionId(Int::small(1))).unwrap();
    let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
    assert!(response.statuses().next().is_none());
}

/// A status that does not decode, in either form, is an error in its place.
#[test]
fn a_status_that_does_not_decode_is_not_passed_over() {
    for malformed in [CMCStatusInfo::ATTR_TYPE, CMCStatusInfoV2::ATTR_TYPE] {
        let references = [BodyPartReference::BodyPartID(BodyPartID(1))];
        let mut scratch = [0; 128];
        let mut builder = PKIResponseBuilder::new(&mut scratch);
        builder.add_control(&CMCStatusInfoV2::new(CMCStatus::SUCCESS, &references)).unwrap();
        let id = builder.add_other_control(&malformed, &Int::small(2)).unwrap();
        builder.add_control(&CMCStatusInfoV2::new(CMCStatus::PARTIAL, &references)).unwrap();
        let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
        let mut statuses = response.statuses();
        assert_eq!(statuses.next().unwrap().unwrap().cmc_status, CMCStatus::SUCCESS);
        let refused = statuses.next().unwrap().unwrap_err();
        assert!(matches!(refused, CMCError::InvalidControlValue(at, _) if at == id));
        assert_eq!(statuses.next().unwrap().unwrap().cmc_status, CMCStatus::PARTIAL);
        assert!(statuses.next().is_none());
    }
    // A number out of range after the one that is asked for, as itself and in a path:
    // [failed, { 1, -1 }] and [failed, { 1, { 1, -1 } }].
    let number = [0x30, 11, 0x02, 1, 2, 0x30, 6, 0x02, 1, 1, 0x02, 1, 0xFF];
    let path = [0x30, 16, 0x02, 1, 2, 0x30, 11, 0x02, 1, 1, 0x30, 6, 0x02, 1, 1, 0x02, 1, 0xFF];
    // In a path of others, after its first number and its second: { { 9, -1 } }, { { 9, 8, -1 } }.
    let second = [0x30, 13, 0x02, 1, 2, 0x30, 8, 0x30, 6, 0x02, 1, 9, 0x02, 1, 0xFF];
    let third = [0x30, 16, 0x02, 1, 2, 0x30, 11, 0x30, 9, 0x02, 1, 9, 0x02, 1, 8, 0x02, 1, 0xFF];
    for (form, status) in [
        (CMCStatusInfo::ATTR_TYPE, &number[..]),
        (CMCStatusInfoV2::ATTR_TYPE, &number),
        (CMCStatusInfoV2::ATTR_TYPE, &path),
        (CMCStatusInfoV2::ATTR_TYPE, &second),
        (CMCStatusInfoV2::ATTR_TYPE, &third),
    ] {
        let mut scratch = [0; 128];
        let mut builder = PKIResponseBuilder::new(&mut scratch);
        let status = bouncycastle_pkix::asn1::Any::from_der(status).unwrap();
        builder.add_other_control(&form, &status).unwrap();
        let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
        let status = response.statuses().next().unwrap();
        let refused = status.and_then(|status| status.applies_to(BodyPartID(1)));
        assert!(refused.is_err(), "{refused:?}");
    }
}

/// The first status that is not success is the answer, whatever it names, and an error is one where
/// it comes first.
#[test]
fn the_first_status_that_is_not_success() {
    let numbers = [BodyPartReference::BodyPartID(BodyPartID(1))];
    let path = [BodyPartID(0), BodyPartID(1)];
    let path = [BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&path))];
    let response = |statuses: &[Option<(i64, &[BodyPartReference<'_>])>]| {
        let mut scratch = [0; 256];
        let mut builder = PKIResponseBuilder::new(&mut scratch);
        for status in statuses {
            match status {
                Some((value, list)) => {
                    builder.add_control(&CMCStatusInfoV2::new(CMCStatus(*value), list)).unwrap()
                }
                None => {
                    builder.add_other_control(&CMCStatusInfoV2::ATTR_TYPE, &Int::small(2)).unwrap()
                }
            };
        }
        let response = PKIResponse::from_der(builder.finish().unwrap()).unwrap();
        response
            .first_unsuccessful_status()
            .map(|status| status.map(|s| (s.cmc_status.0, s.applies_to(BodyPartID(1)).unwrap())))
    };
    let success: Option<(i64, &[BodyPartReference<'_>])> = Some((0, &numbers));
    assert_eq!(response(&[]), Ok(None));
    assert_eq!(response(&[success, success]), Ok(None));
    assert_eq!(response(&[success, Some((3, &numbers)), Some((2, &numbers))]), Ok(Some((3, true))));
    // A refusal that does not apply to the request by its number.
    assert_eq!(response(&[success, Some((2, &path))]), Ok(Some((2, false))));
    assert!(matches!(response(&[success, None]), Err(CMCError::InvalidControlValue(..))));
    assert!(response(&[None, Some((2, &numbers))]).is_err());
    assert_eq!(response(&[Some((2, &numbers)), None]), Ok(Some((2, true))));
}

/// A control that does not decode ends the statuses with an error, which hides a refusal after it
/// from whoever skips it, and not from the one question.
#[test]
fn a_response_with_an_undecodable_control_is_not_a_success() {
    let references = [BodyPartReference::BodyPartID(BodyPartID(1))];
    let mut scratch = [0; 128];
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    builder.add_control(&CMCStatusInfoV2::new(CMCStatus::SUCCESS, &references)).unwrap();
    builder.add_other_control(&new_oid!("1.2.3"), &Null).unwrap();
    builder.add_control(&CMCStatusInfoV2::new(CMCStatus::FAILED, &references)).unwrap();
    let mut message = builder.finish().unwrap().to_vec();
    // The identifier of the second control becomes an OCTET STRING.
    let at = message.windows(4).position(|w| w == [0x06, 2, 0x2A, 3]).unwrap();
    message[at] = 0x04;
    let response = PKIResponse::from_der(&message).unwrap();
    let mut statuses = response.statuses();
    assert_eq!(statuses.next().unwrap().unwrap().cmc_status, CMCStatus::SUCCESS);
    assert!(matches!(statuses.next(), Some(Err(CMCError::ASN1(_)))));
    assert!(statuses.next().is_none());
    assert!(matches!(response.first_unsuccessful_status(), Err(CMCError::ASN1(_))));
}

/// What a status adds, in each of its forms.
#[test]
fn what_a_status_adds() {
    let references = [BodyPartReference::BodyPartID(BodyPartID(1))];
    let extended = ExtendedFailInfo {
        fail_info_oid: OTHER,
        fail_info_value: bouncycastle_pkix::asn1::Any::from_der(&[0x02, 1, 5]).unwrap(),
    };
    let time = GeneralizedTime::new(2027, 6, 2, 12, 0, 0, 0).unwrap();
    let pending = PendInfo::new(b"token", time);
    let failed = CMCStatusInfoV2::new(CMCStatus::FAILED, &references).with_status_string("why");
    let fail_info = failed.clone().with_other_info(OtherInfoV2::failInfo(CMCFailInfo::BAD_TIME));
    let fail_info = Status::from(fail_info);
    assert_eq!(fail_info.text(), Some("why"));
    assert_eq!(fail_info.fail_info(), Some(CMCFailInfo::BAD_TIME));
    assert_eq!((fail_info.extended_fail_info(), fail_info.pend_info()), (None, None));

    let other = failed.with_other_info(OtherInfoV2::extendedFailInfo(extended.clone()));
    let other = Status::from(other);
    assert_eq!(other.fail_info(), Some(CMCFailInfo::INTERNAL_CA_ERROR));
    assert_eq!((other.extended_fail_info(), other.pend_info()), (Some(&extended), None));

    let none = CMCStatusInfoV2::new(CMCStatus::PENDING, &references);
    let asks = none.clone().with_other_info(OtherInfoV2::pendInfo(pending.clone()));
    for (status, pend_info) in [(none, None), (asks, Some(&pending))] {
        let status = Status::from(status);
        assert_eq!((status.text(), status.fail_info()), (None, None));
        assert_eq!((status.extended_fail_info(), status.pend_info()), (None, pend_info));
    }
}
