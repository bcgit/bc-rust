//! Possession shown by decrypting a number (RFC 9810 Section 5.2.8.3.3): the two messages, in the
//! form of each version, for each kind of key that cannot sign behind a stand-in for a device, and
//! what either side refuses.

use super::ber_common::ber_around;
use super::cmp_bc_java::{bc_java, from_hex, to_hex};
use super::cmp_common::{
    Contents, Identity, fail_info, general_name, in_der_and_ber, in_der_and_ber_less_algorithms,
    name, null_dn, rng, trusting,
};
use super::cmp_keys::{ECKey, MLKEMKey, RSAKey, Subject, X448Key, X25519Key};

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, KeyStrength, MACGenerationKey};
use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator};
use bouncycastle_core_test_framework::{FailingRNG, ShortRNG};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, IA5String, Int, Null, OctetString, SequenceOf, WithRaw, encode_to_vec,
};
use bouncycastle_pkix::cmp::{
    CMPError, Challenge, KemBasedMacAlgorithms, KemBasedMacKey, KemBasedMacVerifier, PKIBody,
    PKIFailureInfo, PKIHeader, PKIMessage, PKIMessageBuilder, PopAnswer, PopChallenge,
    PopChallenges, Pvno, Rand,
};
use bouncycastle_pkix::cms::{
    ContentInfo, EnvelopedData, EnvelopedDataBuilder, IssuerAndSerialNumber, RecipientIdentifier,
    SignerIdentifier,
};
use bouncycastle_pkix::crmf::{
    CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate, ProofOfPossession,
    SubsequentMessage,
};
use bouncycastle_pkix::operator::aes::{AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::mac::{PasswordBasedMACCalculator, PasswordMACVerifierProvider};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA256, ID_SHA512};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, Password};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, GeneralName, NameBuilder,
    SubjectPublicKeyInfo,
};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;

type Encryptor = AESOutputEncryptor<16>;
type HmacKey = HMACKey<SHA256>;

fn encryptor() -> Encryptor {
    Encryptor::new(AESMode::CBC, &mut rng()).unwrap()
}

/// A request for `spki`, numbered `id`, with `proof`.
fn request(
    id: i8,
    spki: Option<&SubjectPublicKeyInfo<'_>>,
    proof: ProofOfPossession<'_>,
) -> Vec<u8> {
    let mut subject = Vec::new();
    let mut template = CertTemplate::new().with_subject(name(&mut subject, "client"));
    if let Some(spki) = spki {
        template = template.with_public_key(spki.clone());
    }
    CertReqMsgBuilder::new(Int::small(id), template).encode(Some(proof)).unwrap()
}

fn asks<S: Subject>(id: i8, key: &S) -> Vec<u8> {
    request(id, Some(&key.spki()), S::proof(SubsequentMessage::challengeResp))
}

fn message(pvno: Pvno, sender: GeneralName<'_>, body: PKIBody<'_>) -> Vec<u8> {
    let (secret, mut scratch) = (Password::from_bytes(b"a shared secret").unwrap(), [0; 128]);
    let mac = PasswordBasedMACCalculator::<SHA256>::new(&secret, &[5; 16], 1000, &mut scratch);
    let builder = PKIMessageBuilder::new(PKIHeader::new(pvno, sender, null_dn()), body);
    builder.protect_mac(mac.unwrap()).unwrap()
}

fn popdecc(pvno: Pvno, sender: GeneralName<'_>, challenges: &[Challenge<'_>]) -> Vec<u8> {
    message(pvno, sender, PKIBody::popdecc(SequenceOf::from_slice(challenges)))
}

fn popdecr(numbers: &[Int<'_>]) -> Vec<u8> {
    message(Pvno::cmp2021, null_dn(), PKIBody::popdecr(SequenceOf::from_slice(numbers)))
}

fn a_ca() -> GeneralName<'static> {
    GeneralName::DNSName(IA5String::new("ca.example").unwrap())
}

/// The challenges in `message`, whose own sender is the one expected.
fn read<'m, 'a>(
    message: &'m PKIMessage<'a>,
    requests: usize,
) -> Result<PopChallenges<'m, 'a>, CMPError> {
    PopChallenges::read_under_shared_secret(message, &message.header().sender, requests)
}

/// The server's `popdecc` for `challenge`, encrypted to the key in `spki`.
fn sent<S: Subject>(challenge: &PopChallenge<'_, '_>, sender: &GeneralName<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let spki = challenge.subject_public_key_info();
    let challenge = challenge
        .challenge_vec_backed(
            sender,
            encryptor(),
            |builder, rid| S::add(spki, builder, rid, &mut rng()),
            &mut out,
        )
        .unwrap();
    popdecc(Pvno::cmp2021, sender.clone(), &[challenge])
}

/// What is said of any challenge that does not open.
const UNOPENED: CMPError =
    CMPError::Validation { fail_info: PKIFailureInfo::badPOP, what: "the challenge does not open" };

fn round_trip<S: Subject>() {
    let (key, other) = (S::new(), S::new());
    let mut ca = Vec::new();
    let ca = general_name(&mut ca, "CA");
    let asked = asks(5, &key);
    let asked = CertReqMsg::from_der(&asked).unwrap();
    let challenge = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    assert_eq!(*challenge.subject_public_key_info(), key.spki());
    in_der_and_ber_less_algorithms(&sent::<S>(&challenge, &ca), |message| {
        let PKIBody::popdecc(challenges) = message.body() else { panic!() };
        let found = challenges.iter().next().unwrap().unwrap();
        // "a NULL-DN as issuer and the certReqId as serialNumber", and no octets in the old form.
        let mut issuer = [0; 8];
        let named = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: NameBuilder::new(&mut issuer).finish().unwrap(),
            serial_number: Int::small(5),
        });
        let data = found.encrypted_rand.unwrap();
        assert!(data.recipient_for(&named).is_ok());
        assert!(found.challenge.as_bytes().is_empty());

        let mut challenges = read(message, 1).unwrap();
        let before = key.asked();
        let answer = key.open_challenge(&mut challenges).unwrap();
        assert!(key.asked() > before);
        assert_eq!(answer.number().as_bytes(), challenge.number());
        assert!(!format!("{answer:?}{challenge:?}{challenges:?}").contains("number"));
        let none_left = key.open_challenge(&mut challenges);
        assert_eq!(fail_info(none_left), PKIFailureInfo::badDataFormat);
        in_der_and_ber(&popdecr(&[answer.number()]), |message| {
            PopChallenge::verify_answers(std::slice::from_ref(&challenge), message).unwrap();
        });

        let mut challenges = read(message, 1).unwrap();
        assert_eq!(other.open_challenge(&mut challenges).err(), Some(UNOPENED));
    });
    let sent = sent::<S>(&challenge, &ca);
    let message = PKIMessage::from_der(&sent).unwrap();
    key.silence();
    let before = key.asked();
    let mut challenges = read(&message, 1).unwrap();
    assert_eq!(key.open_challenge(&mut challenges).err(), Some(UNOPENED));
    assert!(key.asked() > before);
}

#[test]
fn with_an_rsa_key() {
    round_trip::<RSAKey>();
}

#[test]
fn with_an_ecdh_key() {
    round_trip::<ECKey>();
}

#[test]
fn with_an_x25519_key() {
    round_trip::<X25519Key>();
}

#[test]
fn with_an_x448_key() {
    round_trip::<X448Key>();
}

#[test]
fn with_an_mlkem_key() {
    round_trip::<MLKEMKey>();
}

/// Two requests in one message, for keys of two kinds: each number is for its own request, in
/// their order, and each is needed.
#[test]
fn two_requests() {
    let (first, second) = (MLKEMKey::new(), X25519Key::new());
    let (a, b) = (asks(0, &first), asks(1, &second));
    let (a, b) = (CertReqMsg::from_der(&a).unwrap(), CertReqMsg::from_der(&b).unwrap());
    let challenges = [&a, &b].map(|asked| PopChallenge::from_rng(asked, &mut rng()).unwrap());
    let sender = a_ca();
    let (mut x, mut y) = (Vec::new(), Vec::new());
    let (a_key, b_key) = (first.spki(), second.spki());
    let x = challenges[0].challenge_vec_backed(
        &sender,
        encryptor(),
        |builder, rid| MLKEMKey::add(&a_key, builder, rid, &mut rng()),
        &mut x,
    );
    let y = challenges[1].challenge_vec_backed(
        &sender,
        encryptor(),
        |builder, rid| X25519Key::add(&b_key, builder, rid, &mut rng()),
        &mut y,
    );
    // "MAY be omitted in any subsequent Challenge".
    let mut sent = [x.unwrap(), y.unwrap()];
    sent[1].owf = None;
    let message = popdecc(Pvno::cmp2021, a_ca(), &sent);
    let message = PKIMessage::from_der(&message).unwrap();
    for requests in [0, 1, 3] {
        let bad = PKIFailureInfo::badDataFormat;
        assert_eq!(fail_info(read(&message, requests)), bad);
    }
    let none = popdecc(Pvno::cmp2021, a_ca(), &[]);
    let none = PKIMessage::from_der(&none).unwrap();
    assert_eq!(fail_info(read(&none, 0)), PKIFailureInfo::badDataFormat);
    let mut opened = read(&message, 2).unwrap();
    let answers =
        [first.open_challenge(&mut opened).unwrap(), second.open_challenge(&mut opened).unwrap()];
    let numbers = answers.each_ref().map(|answer| answer.number());
    let [one, two] = &numbers;
    assert_ne!(one, two);
    let verify = |numbers: &[Int<'_>]| {
        let answer = popdecr(numbers);
        PopChallenge::verify_answers(&challenges, &PKIMessage::from_der(&answer).unwrap())
    };
    assert_eq!(verify(&numbers), Ok(()));
    let bad = PKIFailureInfo::badPOP;
    for wrong in [
        &[][..],
        std::slice::from_ref(one),
        &[two.clone(), one.clone()],
        &[one.clone(), one.clone()],
        &[two.clone(), two.clone()],
        &[one.clone(), two.clone(), two.clone()],
    ] {
        assert_eq!(fail_info(verify(wrong)), bad);
    }
    let answer = popdecr(&numbers);
    let answer = PKIMessage::from_der(&answer).unwrap();
    let none = PopChallenge::verify_answers(&[], &answer);
    assert!(matches!(none, Err(CMPError::InvalidForCreation(_))));
    let empty = popdecr(&[]);
    let none = PopChallenge::verify_answers(&[], &PKIMessage::from_der(&empty).unwrap());
    assert!(matches!(none, Err(CMPError::InvalidForCreation(_))));
    let other = PopChallenge::verify_answers(&challenges, &message);
    assert_eq!(fail_info(other), PKIFailureInfo::badRequest);
    let answer =
        self::message(Pvno::cmp2021, a_ca(), PKIBody::popdecr(SequenceOf::from_slice(&numbers)));
    let answer = PKIMessage::from_der(&answer).unwrap();
    assert_eq!(fail_info(read(&answer, 2)), PKIFailureInfo::badRequest);
}

/// The number from an RNG, kept, and refused.
#[test]
fn the_number() {
    let key = X25519Key::new();
    let asked = asks(5, &key);
    let asked = CertReqMsg::from_der(&asked).unwrap();
    let challenge = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    let other = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    assert_ne!(challenge.number(), other.number());
    // An INTEGER of 32 octets, whatever was drawn.
    for octet in [0, 0xFF] {
        let mut drawn = [octet; 32];
        drawn[31] = 1;
        let challenge = PopChallenge::from_kept_number(&asked, &drawn).unwrap();
        assert!(matches!(challenge.number()[0], 0x40..=0x7F));
        assert_eq!(challenge.number()[1..], drawn[1..]);
    }
    let kept = PopChallenge::from_kept_number(&asked, challenge.number()).unwrap();
    assert_eq!(kept.number(), challenge.number());
    let answer = popdecr(&[Int::new(challenge.number()).unwrap()]);
    let answer = PKIMessage::from_der(&answer).unwrap();
    assert_eq!(PopChallenge::verify_answers(&[kept], &answer), Ok(()));
    assert_eq!(fail_info(PopChallenge::verify_answers(&[other], &answer)), PKIFailureInfo::badPOP);

    let refused = |made: Result<PopChallenge<'_, '_>, CMPError>| {
        assert!(matches!(made, Err(CMPError::InvalidForCreation(_))), "{made:?}");
    };
    refused(PopChallenge::from_kept_number(&asked, &[0; 32]));
    let mut weak = FixedSeedRNG::new([7; 64]);
    weak.set_security_strength(SecurityStrength::_112bit);
    refused(PopChallenge::from_rng(&asked, &mut weak));
    refused(PopChallenge::from_rng(&asked, &mut FixedSeedRNG::new([0; 64])));
    // One of no strength, and one that gives less than it is asked for.
    refused(PopChallenge::from_rng(&asked, &mut FailingRNG));
    let failed = PopChallenge::from_rng(&asked, &mut ShortRNG);
    assert!(matches!(failed, Err(CMPError::RNG(_))), "{failed:?}");
}

/// Only a request that asks for it, and has a key, is challenged.
#[test]
fn what_is_challenged() {
    let key = X25519Key::new();
    let spki = key.spki();
    let made = |spki: Option<&SubjectPublicKeyInfo<'_>>, proof| {
        let asked = request(0, spki, proof);
        PopChallenge::from_rng(&CertReqMsg::from_der(&asked).unwrap(), &mut rng()).map(|_| ())
    };
    let challenged = || X25519Key::proof(SubsequentMessage::challengeResp);
    assert_eq!(made(Some(&spki), challenged()), Ok(()));
    assert_eq!(made(Some(&spki), RSAKey::proof(SubsequentMessage::challengeResp)), Ok(()));
    let bad = PKIFailureInfo::badPOP;
    assert_eq!(fail_info(made(Some(&spki), X25519Key::proof(SubsequentMessage::encrCert))), bad);
    assert_eq!(fail_info(made(Some(&spki), ProofOfPossession::RAVerified(Null))), bad);
    assert_eq!(fail_info(made(None, challenged())), PKIFailureInfo::badCertTemplate);
}

/// A key whose MACs are what it is told.
struct Told(&'static [u8], usize, SecurityStrength);

impl KeyStrength for Told {
    fn security_strength(&self) -> SecurityStrength {
        self.2
    }
}

impl MACGenerationKey<32> for Told {
    type Generator<'k> = <HmacKey as MACGenerationKey<32>>::Generator<'k>;

    fn create_generator(&self) -> Self::Generator<'_> {
        unreachable!("the number is one MAC")
    }

    fn mac_out(&self, _: &[u8], out: &mut [u8; 32]) -> usize {
        out[..self.0.len()].copy_from_slice(self.0);
        self.1
    }
}

/// The number that is made again from the message: the same for that one alone, and for each
/// request in it another; checked against HMAC over the octets put together here.
#[test]
fn a_derived_number() {
    let (key, other) = (X25519Key::new(), X25519Key::new());
    let (mine, others) = (asks(0, &key), asks(0, &other));
    let requests = [CertReqMsg::from_der(&mine).unwrap(), CertReqMsg::from_der(&others).unwrap()];
    let cr = |id: u8, requests: &[CertReqMsg<'_>]| {
        let (id, nonce) = ([id; 16], [1; 16]);
        let header = PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn())
            .with_transaction_id(&id)
            .with_sender_nonce(&nonce);
        PKIMessageBuilder::new(header, PKIBody::cr(CertReqMessages::from_slice(requests)))
            .encode()
            .unwrap()
    };
    let mac_key = |octet: u8| {
        HmacKey::from_key_material(
            &KeyMaterial::<32>::from_bytes_as_type(&[octet; 32], KeyType::MACKey).unwrap(),
        )
        .unwrap()
    };
    let server = mac_key(0x42);
    let number = |message: &[u8], place: usize, key: &HmacKey| {
        let message = PKIMessage::from_der(message).unwrap();
        let PKIBody::cr(requests) = message.body() else { panic!() };
        let request = requests.iter().nth(place).unwrap().unwrap();
        *PopChallenge::derived(&message, &request, place, key).unwrap().number()
    };
    let message = cr(1, &requests);
    let first = number(&message, 0, &server);
    assert_eq!(first, number(&message, 0, &server));
    // Two requests with one number, for two keys: the answer for the one is not the other's.
    assert_ne!(first, number(&message, 1, &server));
    assert_ne!(first, number(&cr(2, &requests), 0, &server));
    assert_ne!(first, number(&cr(1, &requests[..1]), 0, &server));
    assert_ne!(first, number(&message, 0, &mac_key(0x43)));
    // One request twice: "a different INTEGER MUST be used for each Challenge".
    let twice = cr(1, &[requests[0].clone(), requests[0].clone()]);
    assert_ne!(number(&twice, 0, &server), number(&twice, 1, &server));

    // The parts: the header and the body follow the outer SEQUENCE's header.
    fn tlv(at: &[u8]) -> (usize, usize) {
        match at[1] {
            len @ 0..=0x7F => (2, 2 + usize::from(len)),
            0x81 => (3, 3 + usize::from(at[2])),
            _ => (4, 4 + (usize::from(at[2]) << 8 | usize::from(at[3]))),
        }
    }
    let inner = &message[tlv(&message).0..];
    let (header, body) = inner.split_at(tlv(inner).1);
    let asked = &mine[tlv(&mine).0..];
    let asked = &asked[..tlv(asked).1];
    let mut input = b"bouncycastle cmp popdecc number ".to_vec();
    for part in [header, body, asked] {
        input.extend(SHA256::hash(part));
    }
    let mut expected = [0; 32];
    input.extend([0; 32]);
    server.mac_out(&input, &mut expected);
    expected[0] = expected[0] & 0x7F | 0x40;
    assert_eq!(first, expected);
    // The position is at the end, whatever it is.
    let decoded = PKIMessage::from_der(&message).unwrap();
    let far = PopChallenge::derived(&decoded, &requests[0], 0x0102, &server).unwrap();
    input.truncate(input.len() - 2);
    input.extend([1, 2]);
    server.mac_out(&input, &mut expected);
    expected[0] = expected[0] & 0x7F | 0x40;
    assert_eq!(*far.number(), expected);

    let strong = SecurityStrength::_128bit;
    for told in [
        Told(&[], 32, strong),
        Told(&[7; 32], 31, strong),
        Told(&[7; 32], 0, strong),
        Told(&[7; 32], 32, SecurityStrength::_112bit),
    ] {
        let made = PopChallenge::derived(&decoded, &requests[0], 0, &told);
        assert!(matches!(made, Err(CMPError::InvalidForCreation(_))), "{made:?}");
    }
    assert!(PopChallenge::derived(&decoded, &requests[0], 0, &Told(&[7; 32], 32, strong)).is_ok());

    // What was put together here has no octets that were received.
    let value = requests[0].cert_req.value.clone();
    let built = CertReqMsg { cert_req: WithRaw { value, raw: &[] }, ..requests[0].clone() };
    let refused = PopChallenge::derived(&decoded, &built, 0, &server);
    assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::NoSignedBytes))), "{refused:?}");
}

/// `content` encrypted to `key` for as many recipients as `count`, past the constructor.
fn sealed(key: &X25519Key, content: &[u8], count: usize) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor());
    let rid = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"any"));
    for _ in 0..count {
        X25519Key::add(&key.spki(), &mut builder, &rid, &mut rng()).unwrap();
    }
    builder.finish(content).unwrap()
}

fn data(encoded: &[u8]) -> EnvelopedData<'_> {
    ContentInfo::from_ber(encoded, &mut []).unwrap().enveloped_data().unwrap()
}

/// From the decryption on all is one error, and what is returned is the number of a `Rand` that
/// has the sender of the message and the witness's hash.
#[test]
fn what_a_client_does_not_answer() {
    let key = X25519Key::new();
    let (mut ca, mut impostor) = (Vec::new(), Vec::new());
    let (ca, other) = (general_name(&mut ca, "CA"), general_name(&mut impostor, "another"));
    let int = Int::new(&[0x55; 20]).unwrap();
    let witness = SHA256::hash(&encode_to_vec(&int).unwrap());
    let rand = encode_to_vec(&Rand { int: int.clone(), sender: ca.clone() }).unwrap();
    let sha256 = || Some(AlgorithmIdentifier::new(ID_SHA256));
    let open = |content: &[u8], count: usize, witness: &[u8], owf, sender: &GeneralName<'_>| {
        let encrypted = sealed(&key, content, count);
        let challenge = Challenge {
            owf,
            witness: OctetString::new(witness),
            challenge: OctetString::new(&[]),
            encrypted_rand: Some(data(&encrypted)),
        };
        let message = popdecc(Pvno::cmp2021, sender.clone(), &[challenge]);
        let message = PKIMessage::from_der(&message).unwrap();
        let answer = key.open_challenge(&mut read(&message, 1).unwrap())?;
        Ok(answer.number().as_bytes().to_vec())
    };
    // Whatever the recipient is called.
    assert_eq!(open(&rand, 1, &witness, sha256(), &ca), Ok(vec![0x55; 20]));
    let sha512 = SHA512::hash(&encode_to_vec(&int).unwrap());
    let with_null = AlgorithmIdentifier {
        algorithm: ID_SHA512,
        parameters: Some(AlgorithmParameters::Null(Null)),
    };
    assert!(open(&rand, 1, &sha512, Some(with_null), &ca).is_ok());

    let in_ber = ber_around(&rand, &|_| false);
    assert_ne!(in_ber, rand);
    assert_eq!(open(&in_ber, 1, &witness, sha256(), &ca), Ok(vec![0x55; 20]));

    let others = encode_to_vec(&Rand { int: int.clone(), sender: other.clone() }).unwrap();
    let long = [0x55; 129];
    let long = Int::new(&long).unwrap();
    let long_witness = SHA256::hash(&encode_to_vec(&long).unwrap());
    let long = encode_to_vec(&Rand { int: long, sender: ca.clone() }).unwrap();
    for refused in [
        open(&rand, 1, &witness, sha256(), &other),
        open(&others, 1, &witness, sha256(), &ca),
        open(&rand, 2, &witness, sha256(), &ca),
        open(&rand, 1, &SHA256::hash(&[0x55; 20]), sha256(), &ca),
        open(&rand, 1, &witness[..31], sha256(), &ca),
        open(&rand, 1, &[], sha256(), &ca),
        open(&rand[..rand.len() - 1], 1, &witness, sha256(), &ca),
        open(&[&rand[..], &[0]].concat(), 1, &witness, sha256(), &ca),
        open(&encode_to_vec(&int).unwrap(), 1, &witness, sha256(), &ca),
        open(&[], 1, &witness, sha256(), &ca),
        open(&long, 1, &long_witness, sha256(), &ca),
        open(&[0x30; 1025], 1, &witness, sha256(), &ca),
    ] {
        assert_eq!(refused, Err(UNOPENED));
    }
    // A sender that is no directory name.
    let host = |name| GeneralName::DNSName(IA5String::new(name).unwrap());
    let named = encode_to_vec(&Rand { int: int.clone(), sender: host("ca.example") }).unwrap();
    assert!(open(&named, 1, &witness, sha256(), &host("ca.example")).is_ok());
    for sender in [host("another.example"), ca.clone()] {
        assert_eq!(open(&named, 1, &witness, sha256(), &sender), Err(UNOPENED));
    }

    // Before anything is decrypted: a hash that is not served, and none.
    let before = key.asked();
    let sha1 = SHA1::hash(&encode_to_vec(&int).unwrap());
    let sha1 = open(&rand, 1, &sha1, Some(AlgorithmIdentifier::new(ID_SHA1)), &ca);
    assert_eq!(fail_info(sha1), PKIFailureInfo::badAlg);
    assert_eq!(fail_info(open(&rand, 1, &witness, None, &ca)), PKIFailureInfo::badAlg);
    assert_eq!(key.asked(), before);
}

/// A hash that is not served is none for the challenges after it either: the one before is not used
/// for a witness that says it is another's.
#[test]
fn a_later_hash_that_is_not_served() {
    let key = X25519Key::new();
    let int = Int::new(&[0x55; 20]).unwrap();
    let witness = SHA256::hash(&encode_to_vec(&int).unwrap());
    let encrypted = sealed(&key, &encode_to_vec(&Rand { int, sender: a_ca() }).unwrap(), 1);
    let challenge = |owf| Challenge {
        owf,
        witness: OctetString::new(&witness),
        challenge: OctetString::new(&[]),
        encrypted_rand: Some(data(&encrypted)),
    };
    let hash = |id| Some(AlgorithmIdentifier::new(id));
    let message = popdecc(
        Pvno::cmp2021,
        a_ca(),
        &[challenge(hash(ID_SHA256)), challenge(hash(ID_SHA1)), challenge(None)],
    );
    let message = PKIMessage::from_der(&message).unwrap();
    let mut challenges = read(&message, 3).unwrap();
    assert!(key.open_challenge(&mut challenges).is_ok());
    for _ in 0..2 {
        assert_eq!(fail_info(key.open_challenge(&mut challenges)), PKIFailureInfo::badAlg);
    }
}

/// A CA that the client trusts has asked another for a certificate for the client's key, and sends
/// the client the challenge that it was given, protected by itself under the other's name. The
/// protection is good, and the challenge would open: the name refuses it. Under its own name the
/// challenge is another's. What the CA sends of its own is answered.
#[test]
fn a_challenge_passed_on_by_another_ca() {
    let (key, root) = (X25519Key::new(), Identity::ca("root"));
    let between = Identity::new(&Contents::new("between", "root"), Some(&root));
    let (kem_key, kem) = MLKEM768PrivateKey::generate(&mut rng()).unwrap();
    let kem_certificate = Contents::new("between", "root").sign_key(&kem_key, &root.key);
    let kem_certificate = Certificate::from_der(&kem_certificate).unwrap();
    let (mut issuing, mut passing) = (Vec::new(), Vec::new());
    let (issuing, passing) =
        (general_name(&mut issuing, "issuing"), general_name(&mut passing, "between"));
    let asked = asks(0, &key);
    let asked = CertReqMsg::from_der(&asked).unwrap();
    let challenge = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    let (others, own) =
        (sent::<X25519Key>(&challenge, &issuing), sent::<X25519Key>(&challenge, &passing));
    let bad = PKIFailureInfo::badMessageCheck;
    let (certificate, extra) = (between.certificate(), [between.certificate()]);
    let secret = Password::from_bytes(b"between and the client").unwrap();

    // The client's ciphertext for the CA's KEM key, in its request.
    let (id, mut scratch) = ([7; 16], Vec::new());
    let (verifier, ciphertext) =
        KemBasedMacVerifier::new_vec_backed(&mut rng(), &kem_key, (), &id, &mut scratch).unwrap();
    let info = [ciphertext];
    let header = PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn()).with_transaction_id(&id);
    let request = PKIMessageBuilder::new(header.with_general_info(&info), PKIBody::pkiconf(Null));
    let request = request.encode().unwrap();
    let request = PKIMessage::from_der(&request).unwrap();
    let algorithms = KemBasedMacAlgorithms::new::<SHA256, SHA256>();
    let mac_key = KemBasedMacKey::from_message(&kem, &request, &algorithms).unwrap();
    let verifier = verifier.with_holder(&kem_certificate);

    for (sent, sender, named) in
        [(&others, &issuing, false), (&others, &passing, true), (&own, &passing, true)]
    {
        let sent = PKIMessage::from_der(sent).unwrap();
        let header =
            PKIHeader::new(Pvno::cmp2021, sender.clone(), null_dn()).with_transaction_id(&id);
        let builder = PKIMessageBuilder::new(header, sent.body().clone()).with_extra_certs(&extra);
        let check = |challenges: Result<PopChallenges<'_, '_>, CMPError>| {
            if !named {
                return assert_eq!(fail_info(challenges), bad);
            }
            let answer = key.open_challenge(&mut challenges.unwrap());
            if std::ptr::eq(sender, &passing) && sent.header().sender == passing {
                assert_eq!(answer.unwrap().number().as_bytes(), challenge.number());
            } else {
                assert_eq!(answer.err(), Some(UNOPENED));
            }
        };

        let message = builder.encode().unwrap();
        let message = PKIMessage::from_der(&message).unwrap();
        for challenges in [
            PopChallenges::read(&message, &certificate, 1),
            PopChallenges::read_under_shared_secret(&message, sender, 1),
        ] {
            assert!(matches!(challenges, Err(CMPError::NotProtected)));
        }

        let message = builder.sign(between.signer()).unwrap();
        let message = PKIMessage::from_der(&message).unwrap();
        // A signature is not by a shared secret, whoever the sender is.
        let signed = PopChallenges::read_under_shared_secret(&message, sender, 1);
        assert_eq!(fail_info(signed), PKIFailureInfo::wrongIntegrity);
        let provider = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
        message.verify_signature(&provider).unwrap();
        check(PopChallenges::read(&message, &certificate, 1));
        trusting(&root, |params| match message.verify_signed_by_sender(&params) {
            Ok(signer) => check(PopChallenges::read(&message, &signer, 1)),
            refused => assert!(!named && fail_info(refused) == bad),
        });

        let message = mac_key.protect(&builder).unwrap();
        let message = PKIMessage::from_der(&message).unwrap();
        let verified = verifier.verify(&message).unwrap();
        check(PopChallenges::read(verified.message(), verified.holder(), 1));
        check(PopChallenges::read_under_shared_secret(verified.message(), &passing, 1));

        let mut scratch = [0; 128];
        let mac = PasswordBasedMACCalculator::<SHA256>::new(&secret, &[5; 16], 1000, &mut scratch);
        let message = builder.protect_mac(mac.unwrap()).unwrap();
        let message = PKIMessage::from_der(&message).unwrap();
        message.verify_mac(&PasswordMACVerifierProvider::new(&secret)).unwrap();
        check(PopChallenges::read_under_shared_secret(&message, &passing, 1));
        // A name that is nobody's is not the sender's.
        let nobody = PopChallenges::read_under_shared_secret(&message, &null_dn(), 1);
        assert_eq!(fail_info(nobody), bad);
    }

    // Nor if the message has it as well.
    let nobody = sent::<X25519Key>(&challenge, &null_dn());
    let nobody = PKIMessage::from_der(&nobody).unwrap();
    assert_eq!(fail_info(read(&nobody, 1)), bad);
    assert_eq!(fail_info(PopChallenges::read(&nobody, &certificate, 1)), bad);
}

/// Each version has its form, and neither is taken for the other.
#[test]
fn the_form_of_each_version() {
    let key = X25519Key::new();
    let sender = a_ca();
    let asked = asks(0, &key);
    let asked = CertReqMsg::from_der(&asked).unwrap();
    let challenge = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    // A stand-in for the encryption under the key's own algorithm.
    let mask = |from: &[u8], out: &mut [u8]| {
        for (to, from) in out[..from.len()].iter_mut().zip(from) {
            *to = from ^ 0xA5;
        }
        Ok(from.len())
    };
    let (mut old, mut new) = ([0; 256], Vec::new());
    let old = challenge.challenge_cmp2000(&sender, mask, &mut old).unwrap();
    assert!(old.encrypted_rand.is_none());
    let spki = key.spki();
    let new = challenge
        .challenge_vec_backed(
            &sender,
            encryptor(),
            |builder, rid| X25519Key::add(&spki, builder, rid, &mut rng()),
            &mut new,
        )
        .unwrap();
    let both = Challenge { encrypted_rand: new.encrypted_rand.clone(), ..old.clone() };
    let neither = Challenge { encrypted_rand: None, ..new.clone() };
    let number = challenge.number();
    let open = |pvno, challenge: &Challenge<'_>| {
        let message = popdecc(pvno, a_ca(), std::slice::from_ref(challenge));
        let message = PKIMessage::from_der(&message).unwrap();
        let read_it = || read(&message, 1).unwrap();
        let number = *number;
        let octets = move |answer: PopAnswer| {
            assert_eq!(answer.number().as_bytes(), number);
        };
        (
            key.open_challenge(&mut read_it()).map(octets),
            read_it().open_next_cmp2000(mask).map(octets),
        )
    };
    let bad = PKIFailureInfo::badDataFormat;
    for (pvno, sent, is_new, is_old) in [
        (Pvno::cmp2021, &new, true, false),
        (Pvno::cmp2000, &old, false, true),
        (Pvno::cmp2000, &new, false, false),
        (Pvno::cmp2021, &old, false, false),
        (Pvno::cmp2000, &both, false, false),
        (Pvno::cmp2021, &both, false, false),
        (Pvno::cmp2000, &neither, false, false),
        (Pvno::cmp2021, &neither, false, false),
    ] {
        let (as_new, as_old) = open(pvno, sent);
        for (opened, expected) in [(as_new, is_new), (as_old, is_old)] {
            match expected {
                true => assert_eq!(opened, Ok(())),
                false => assert_eq!(fail_info(opened), bad),
            }
        }
    }

    // A device that fails, or says that it is done and is not, on either side.
    let message = popdecc(Pvno::cmp2000, a_ca(), &[old]);
    let message = PKIMessage::from_der(&message).unwrap();
    let open = |with: fn(&[u8], &mut [u8]) -> Result<usize, PKIXError>| {
        read(&message, 1).unwrap().open_next_cmp2000(with).err()
    };
    assert_eq!(open(|_, _| Err(PKIXError::AlgorithmMismatch)), Some(UNOPENED));
    assert_eq!(open(|encrypted, _| Ok(encrypted.len())), Some(UNOPENED));
    assert_eq!(open(|_, _| Ok(0)), Some(UNOPENED));
    assert_eq!(open(|_, _| Ok(usize::MAX)), Some(UNOPENED));
    let make = |with: fn(&[u8], &mut [u8]) -> Result<usize, PKIXError>| {
        let mut out = [0xFF; 256];
        challenge.challenge_cmp2000(&sender, with, &mut out).err()
    };
    assert_eq!(
        make(|_, _| Err(PKIXError::AlgorithmMismatch)),
        Some(CMPError::PKIX(PKIXError::AlgorithmMismatch))
    );
    for nothing in [make(|rand, _| Ok(rand.len())), make(|_, _| Ok(0)), make(|_, _| Ok(257))] {
        assert!(matches!(nothing, Some(CMPError::InvalidForCreation(_))), "{nothing:?}");
    }
}

/// The constructor in the caller's memory, and its refusals.
#[test]
fn a_challenge_is_for_one_recipient() {
    let key = X25519Key::new();
    let spki = key.spki();
    let asked = asks(3, &key);
    let asked = CertReqMsg::from_der(&asked).unwrap();
    let challenge = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    let make = |sender: &GeneralName<'_>, count: usize, scratch_len: usize, out_len: usize| {
        let (mut scratch, mut out) = ([0; 4096], [0; 4096]);
        let made = challenge.challenge(
            sender,
            encryptor(),
            |builder, rid| {
                for _ in 0..count {
                    X25519Key::add(&spki, builder, rid, &mut rng())?;
                }
                Ok(())
            },
            &mut scratch[..scratch_len],
            &mut out[..out_len],
        )?;
        let message = popdecc(Pvno::cmp2021, sender.clone(), &[made]);
        let message = PKIMessage::from_der(&message).unwrap();
        let answer = key.open_challenge(&mut read(&message, 1).unwrap())?;
        assert_eq!(answer.number().as_bytes(), challenge.number());
        Ok(())
    };
    assert_eq!(make(&a_ca(), 1, 4096, 4096), Ok(()));
    assert!(matches!(make(&a_ca(), 0, 4096, 4096), Err(CMPError::ASN1(_))));
    assert!(matches!(make(&a_ca(), 2, 4096, 4096), Err(CMPError::InvalidForCreation(_))));
    assert!(matches!(make(&a_ca(), 1, 16, 4096), Err(CMPError::ASN1(_))));
    assert!(matches!(make(&a_ca(), 1, 4096, 64), Err(CMPError::ASN1(_))));
    // The longest name that a client here reads is one that is written.
    let (mut written, mut refused) = (0, 0);
    for len in 900..1000 {
        let mut scratch = Vec::new();
        let sender = general_name(&mut scratch, &"n".repeat(len));
        match make(&sender, 1, 4096, 4096) {
            Ok(()) => written += 1,
            Err(CMPError::InvalidForCreation(_)) => refused += 1,
            other => panic!("{len}: {other:?}"),
        }
    }
    assert!(written > 0 && refused > 0, "{written} {refused}");
}

/// bc-java opens the challenge made here, and its challenges open here: two, the second without
/// an `owf`.
#[test]
fn with_bc_java() {
    let lines = |args: &[&str]| {
        let output = bc_java(args)?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        Some(text.lines().map(|line| from_hex(line.trim())).collect::<Vec<_>>())
    };
    let Some(theirs) = lines(&["rsa"]) else { return };
    let spki: SubjectPublicKeyInfo<'_> =
        Any::from_der(&theirs[0]).unwrap().decode_as(&Config::DER).unwrap();
    let proof = RSAKey::proof(SubsequentMessage::challengeResp);
    let asked = request(0, Some(&spki), proof);
    let asked = CertReqMsg::from_der(&asked).unwrap();
    let challenge = PopChallenge::from_rng(&asked, &mut rng()).unwrap();
    let mut ca = Vec::new();
    let message = sent::<RSAKey>(&challenge, &general_name(&mut ca, "bc-rust"));
    let opened = lines(&["open", &to_hex(&message), &to_hex(&theirs[1])]).unwrap();
    assert_eq!(opened, [challenge.number()]);

    let key = RSAKey::new();
    let made = lines(&["challenge", &to_hex(&encode_to_vec(&key.spki()).unwrap())]).unwrap();
    let message = PKIMessage::from_ber_with(&made[0], &Config::BER).unwrap();
    let mut challenges = read(&message, 2).unwrap();
    for number in &made[1..] {
        let answer = key.open_challenge(&mut challenges).unwrap();
        assert_eq!(answer.number().as_bytes(), number);
    }
}
