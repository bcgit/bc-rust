//! CMC's identity proofs and POP links, RFC 10002 Sections 6.2 and 6.3.1, against a second
//! computation: HMAC and PBKDF2 written out here over the hash, and three values from Python's
//! `hashlib` and `hmac`.
#![cfg(all(feature = "mac", feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;

use core::cell::RefCell;

use bouncycastle_core::errors::MACError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::traits::{HashAlgParams, HashOneShot};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_digest::pbkdf2::admit_password;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, Encode, Null, OID, OctetString, UTF8String, oid as new_oid,
};
use bouncycastle_pkix::cmc::{
    BodyPartID, CMCError, CMCFailInfo, Control, Identification, IdentityProofV2, PKIData,
    PKIDataBuilder, POP_LINK_RANDOM_LEN, POP_LINK_SCRATCH_LEN, PopLink, PopLinkAlgorithms,
    PopLinkRandom, PopLinkWitnessV2, ProofHash, ProofKeyDerivation, ProofMAC, ProofMACInput,
    ProofVerifier, SharedSecret, TaggedAttribute, TaggedRequest, oid,
};
use bouncycastle_pkix::cms::CMSError;
use bouncycastle_pkix::crmf::{CertReqMsg, CertReqMsgBuilder, CertTemplate, ControlsBuilder};
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA1, ID_HMAC_WITH_SHA256, ID_HMAC_WITH_SHA512, ID_PBKDF2, MAX_MAC_LEN,
    PBKDF2_params, PBKDF2Salt,
};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA256, ID_SHA512};
use bouncycastle_pkix::pkcs::{
    AttributesBuilder, CertificationRequest, CertificationRequestBuilder,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, GeneralName, NameBuilder};
use bouncycastle_rng::DefaultRNG;

use cmc_cms_common::{Key, der};

const IDENTIFIER: &str = "client-17 \u{e9}";
const SECRET: &[u8] = b"a shared secret of the client";
const OTHER: OID<'static> = new_oid!("1.3.6.1.4.1.22554.999.1");

const HASH: PopLinkAlgorithms = PopLinkAlgorithms::new(ProofHash::SHA256);

fn secret() -> SharedSecret<'static> {
    SharedSecret::new(IDENTIFIER, SECRET).unwrap()
}

fn rng() -> DefaultRNG {
    DefaultRNG::default()
}

// The second computation.

fn hmac<H: HashOneShot + HashAlgParams + Default>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = if key.len() > H::BLOCK_LEN { H::hash(key) } else { key.to_vec() };
    block.resize(H::BLOCK_LEN, 0);
    let pad = |with: u8, then: &[u8]| {
        let mut input: Vec<u8> = block.iter().map(|octet| octet ^ with).collect();
        input.extend(then);
        H::hash(&input)
    };
    pad(0x5C, &pad(0x36, message))
}

/// The MAC of `message` under the hash of `secret`, which is the octets that the key is made of.
fn proof<H: HashOneShot + HashAlgParams + Default>(secret: &[u8], message: &[u8]) -> Vec<u8> {
    hmac::<H>(&H::hash(secret), message)
}

fn pbkdf2<H: HashOneShot + HashAlgParams + Default>(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    len: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    for block in 1u32.. {
        if out.len() >= len {
            break;
        }
        let mut u = hmac::<H>(password, &[salt, &block.to_be_bytes()].concat());
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac::<H>(password, &u);
            t.iter_mut().zip(&u).for_each(|(t, u)| *t ^= u);
        }
        out.extend(t);
    }
    out.truncate(len);
    out
}

/// "the 'parameter' component SHOULD be present but have type NULL" (RFC 4231 Section 3.1).
fn hmac_identifier(algorithm: OID<'_>) -> AlgorithmIdentifier<'_> {
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) }
}

fn with_identifier() -> Vec<u8> {
    [SECRET, IDENTIFIER.as_bytes()].concat()
}

// Messages.

/// A PKCS #10 request with `witness` as its attribute, if there is one.
fn pkcs10<'w, W: Control<'w> + bouncycastle_pkix::asn1::Encode>(
    key: &Key,
    witness: Option<&W>,
) -> Vec<u8> {
    let (mut name, mut attributes) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name("client").finish().unwrap();
    let mut request = CertificationRequestBuilder::new(name, key.spki());
    if let Some(witness) = witness {
        let attributes = AttributesBuilder::new_vec_backed(&mut attributes)
            .with_value(W::ATTR_TYPE, witness)
            .finish()
            .unwrap();
        request = request.with_attributes(attributes);
    }
    request.sign(key.signer()).unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Pop {
    OverRequest,
    OverInput,
    RAVerified,
    None,
}

/// A CRMF request numbered `id`, with `witness` as its control and `pop` as its proof of possession.
fn crmf(key: &Key, id: u8, witness: &PopLinkWitnessV2<'_>, pop: Pop) -> Vec<u8> {
    crmf_with(key, id, PopLinkWitnessV2::ATTR_TYPE, witness, pop)
}

fn crmf_with(key: &Key, id: u8, attr_type: OID<'_>, witness: &impl Encode, pop: Pop) -> Vec<u8> {
    let (mut name, mut controls) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name("client").finish().unwrap();
    let mut template = CertTemplate::new().with_public_key(key.spki());
    if pop != Pop::OverInput {
        template = template.with_subject(name.clone());
    }
    let controls = ControlsBuilder::new_vec_backed(&mut controls)
        .with_value(attr_type, witness)
        .finish()
        .unwrap();
    let id = [id];
    let id = bouncycastle_pkix::asn1::Int::new(&id).unwrap();
    let builder = CertReqMsgBuilder::new(id, template).with_controls(controls);
    match pop {
        Pop::OverRequest => builder.sign(key.signer()).unwrap(),
        Pop::OverInput => {
            builder.sign_as_sender(GeneralName::DirectoryName(name), key.signer()).unwrap()
        }
        Pop::RAVerified => builder.ra_verified().unwrap(),
        Pop::None => builder.encode(None).unwrap(),
    }
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let value = parts.concat();
    let len = u16::try_from(value.len()).unwrap().to_be_bytes();
    let mut out = vec![tag];
    match value.len() {
        0..=127 => out.push(len[1]),
        128..=255 => out.extend([0x81, len[1]]),
        _ => out.extend([0x82, len[0], len[1]]),
    }
    out.extend(value);
    out
}

/// A control numbered `id`, as it is encoded.
fn control(id: u8, attr_type: &OID<'_>, value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&[2, 1, id], &der(attr_type), &tlv(0x31, &[value])])
}

fn typed<'a, T: Control<'a> + bouncycastle_pkix::asn1::Encode>(id: u8, value: &T) -> Vec<u8> {
    control(id, &T::ATTR_TYPE, &der(value))
}

/// A PKCS #10 request with these attributes, of types that may have no encoding here.
fn pkcs10_with(key: &Key, values: &[(OID<'static>, Vec<u8>)]) -> Vec<u8> {
    let (mut name, mut attributes) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name("client").finish().unwrap();
    let mut builder = AttributesBuilder::new_vec_backed(&mut attributes);
    for (id, value) in values {
        builder = builder.with_value(id.clone(), &Any::from_der(value).unwrap());
    }
    CertificationRequestBuilder::new(name, key.spki())
        .with_attributes(builder.finish().unwrap())
        .sign(key.signer())
        .unwrap()
}

/// The CRMF `request`, which has no proof of possession, with `popo` as one.
fn with_popo(request: &[u8], popo: &[u8]) -> Vec<u8> {
    tlv(0x30, &[Any::from_der(request).unwrap().contents(), popo])
}

/// The PKCS #10 `request` numbered `id`.
fn tcr(id: u8, request: &[u8]) -> Vec<u8> {
    tlv(0xA0, &[&[2, 1, id], request])
}

/// The CRMF `request`, under the tag it has in a `reqSequence`.
fn crm(request: &[u8]) -> Vec<u8> {
    let mut request = request.to_vec();
    request[0] = 0xA1;
    request
}

/// What [`PKIDataBuilder`] would not write.
fn raw_message(controls: &[Vec<u8>], requests: &[Vec<u8>]) -> Vec<u8> {
    let (controls, requests) = (controls.concat(), requests.concat());
    tlv(0x30, &[&tlv(0x30, &[&controls]), &tlv(0x30, &[&requests]), &[0x30, 0], &[0x30, 0]])
}

fn read(message: &[u8]) -> PKIData<'_> {
    PKIData::from_ber_with(message, &Config::BER).unwrap()
}

/// A whole request by `secret`: a PKCS #10 and a CRMF request with the link and an identity proof.
fn whole(secret: &SharedSecret<'_>, algorithms: &PopLinkAlgorithms, hash: ProofHash) -> Vec<u8> {
    let (first, second) = (Key::new(), Key::new());
    let mut link = [0; POP_LINK_SCRATCH_LEN];
    let link = PopLink::from_rng(secret, algorithms, &mut rng(), &mut link).unwrap();
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_control(link.random()).unwrap();
    let request = pkcs10(&first, Some(link.witness()));
    builder.add_certification_request(&CertificationRequest::from_der(&request).unwrap()).unwrap();
    let request = crmf(&second, 9, link.witness(), Pop::OverRequest);
    builder.add_cert_req_msg(&CertReqMsg::from_der(&request).unwrap()).unwrap();
    builder.add_identity_proof(secret, hash).unwrap();
    builder.finish().unwrap().to_vec()
}

fn verify(message: &[u8], secret: &SharedSecret<'_>) -> Result<(), CMCError> {
    ProofVerifier::new(secret).verify(&read(message)).map(drop)
}

const ERROR_IN_DEVICE: CMCError = CMCError::CMS(CMSError::PKIX(PKIXError::AlgorithmMismatch));

// Making.

#[test]
fn a_link_is_what_python_computes() {
    let salt_and_random = || FixedSeedRNG::new([0x42]);
    for (algorithms, expected) in [
        (HASH, "8ae9987707118a67d14a54a6149da5f5a4a3e0fdc5a10c94b7f26d9b9526df16"),
        (
            HASH.with_identifier_in_key(),
            "9fa6685fdaca16d120b9a328ad036d300c606468c38a690d41faa829420f5877",
        ),
        (
            PopLinkAlgorithms::new(ProofHash::SHA384).with_pbkdf2(1000),
            concat!(
                "ebe09716b44eb32d64844934a52af1e625e6836ce1eab9464d8ab910c7b08bf2",
                "27a479a4a78549a04447b7b9a727a098"
            ),
        ),
    ] {
        let mut scratch = [0xFF; POP_LINK_SCRATCH_LEN];
        let link = PopLink::from_rng(&secret(), &algorithms, &mut salt_and_random(), &mut scratch)
            .unwrap();
        assert_eq!(link.random().0.as_bytes(), [0x42; POP_LINK_RANDOM_LEN]);
        assert_eq!(hex::encode(link.witness().witness.as_bytes()), expected);
    }
}

#[test]
fn an_identity_proof_is_what_python_computes() {
    let mut scratch = [0; 256];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_other_request(&OTHER, &Null).unwrap();
    let id = builder.add_identity_proof(&secret(), ProofHash::SHA256).unwrap();
    let message = builder.finish().unwrap();
    let message = read(message);
    assert_eq!(
        hex::encode(message.req_sequence.raw),
        "3014a212020101060b2b0601040181b01a8767010500"
    );
    let proof = message.control::<IdentityProofV2<'_>>().unwrap().unwrap();
    assert_eq!(
        hex::encode(proof.witness.as_bytes()),
        "fc4213fc583fa9701cc548e745f394e806ab86f37cf4b989d78911c29f7d37c0"
    );
    let secret = secret();
    let verifier = ProofVerifier::new(&secret);
    let proved = verifier.verify_allow_no_pop_links(&message).unwrap();
    assert_eq!(proved.identity_proof(), id);
    assert!(!proved.has_pop_links());
    assert_eq!(verifier.verify(&message).map(drop), Err(CMCError::NoPopLinkRandom));
}

fn each_hash<H: HashOneShot + HashAlgParams + Default>(hash: ProofHash) {
    let algorithms = PopLinkAlgorithms::new(hash);
    for (algorithms, pbkdf2_used) in [(algorithms, false), (algorithms.with_pbkdf2(100), true)] {
        let message = whole(&secret(), &algorithms, hash);
        let message = read(&message);
        let random = message.control::<PopLinkRandom<'_>>().unwrap().unwrap();
        let identity = message.control::<IdentityProofV2<'_>>().unwrap().unwrap();
        let expected = proof::<H>(&with_identifier(), message.req_sequence.raw);
        assert_eq!(identity.witness.as_bytes(), expected, "{hash:?}");
        for (_, request) in message.requests().unwrap() {
            let witness = request.control::<PopLinkWitnessV2<'_>>().unwrap().unwrap();
            let expected = if pbkdf2_used {
                let parameters = &witness.key_gen_algorithm.parameters;
                let parameters = der(parameters.as_ref().unwrap());
                let parameters = Any::from_der(&parameters).unwrap();
                let parameters = parameters.decode_as::<PBKDF2_params<'_>>(&Config::DER).unwrap();
                assert_eq!(parameters.key_length, Some(H::OUTPUT_LEN as u32));
                let PBKDF2Salt::Specified(salt) = &parameters.salt else { panic!() };
                assert_eq!(salt.as_bytes().len(), 16);
                let key = pbkdf2::<H>(SECRET, salt.as_bytes(), 100, H::OUTPUT_LEN);
                hmac::<H>(&key, random.0.as_bytes())
            } else {
                proof::<H>(SECRET, random.0.as_bytes())
            };
            assert_eq!(witness.witness.as_bytes(), expected, "{hash:?}");
        }
        let secret = secret();
        let only = [hash];
        let verifier = ProofVerifier::new(&secret).with_hashes(&only);
        let proved = verifier.verify(&message).unwrap();
        assert_eq!(proved.identifier(), IDENTIFIER);
        assert!(proved.has_pop_links());
        let numbers: Vec<_> = proved.requests().unwrap().map(|(id, _)| id).collect();
        assert_eq!(numbers.len(), 2);
        assert!(numbers.contains(&BodyPartID(9)));
        let id = proved.identity_proof();
        let found = message.controls::<IdentityProofV2<'_>>().unwrap().next().unwrap();
        assert_eq!(found.0, id);
        // Another hash than this one is refused where it is left out.
        let other = [if hash == ProofHash::SHA256 { ProofHash::SHA512 } else { ProofHash::SHA256 }];
        let verifier = ProofVerifier::new(&secret).with_hashes(&other);
        assert_eq!(verifier.verify(&message).map(drop), Err(CMCError::IdentityProofAlgorithm(id)));
        let refused = verifier.verify_pop_links(&message);
        assert_eq!(refused, Err(CMCError::PopLinkAlgorithm(numbers[0])));
    }
}

#[test]
fn each_hash_is_made_and_verified() {
    each_hash::<SHA224>(ProofHash::SHA224);
    each_hash::<SHA256>(ProofHash::SHA256);
    each_hash::<SHA384>(ProofHash::SHA384);
    each_hash::<SHA512>(ProofHash::SHA512);
    each_hash::<SHA3_512>(ProofHash::SHA3_512);
}

#[test]
fn the_requests_still_prove_possession() {
    let message = whole(&secret(), &HASH, ProofHash::SHA256);
    for (_, request) in read(&message).requests().unwrap() {
        let from_spki = AnyKeyVerifierProvider::from_spki;
        match request {
            TaggedRequest::crm(request) => {
                let key = request.cert_template().public_key.as_ref().unwrap();
                request.verify_pop_signature(&from_spki(key).unwrap()).unwrap();
            }
            request => {
                let request = request.certification_request().unwrap();
                request.verify_proof_of_possession(from_spki).unwrap();
            }
        }
    }
}

/// A secret without an identifier: no Identification control is added, and nothing is hashed after
/// the secret.
#[test]
fn a_secret_without_an_identifier() {
    let secret = SharedSecret::new("", SECRET).unwrap();
    let message = whole(&secret, &HASH, ProofHash::SHA256);
    let message = read(&message);
    assert_eq!(message.control::<Identification<'_>>(), Ok(None));
    let identity = message.control::<IdentityProofV2<'_>>().unwrap().unwrap();
    assert_eq!(identity.witness.as_bytes(), proof::<SHA256>(SECRET, message.req_sequence.raw));
    assert_eq!(ProofVerifier::new(&secret).verify(&message).unwrap().identifier(), "");
}

/// A message that names no secret is verified under the secret alone, whatever the server calls it.
#[test]
fn a_message_that_names_no_secret() {
    let nameless = SharedSecret::new("", SECRET).unwrap();
    let message = whole(&nameless, &HASH, ProofHash::SHA256);
    verify(&message, &secret()).unwrap();
}

#[test]
fn the_order_of_building_is_kept() {
    let request = Key::new().pkcs10(None);
    let request = CertificationRequest::from_der(&request).unwrap();
    let secret = secret();
    let other = SharedSecret::new("client-18", SECRET).unwrap();
    let invalid = |result: Result<BodyPartID, CMCError>| {
        assert!(matches!(result, Err(CMCError::InvalidForCreation(_))), "{result:?}");
    };
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    invalid(builder.add_identity_proof(&secret, ProofHash::SHA256));
    builder.add_certification_request(&request).unwrap();
    builder.add_control(&Identification(UTF8String::new(IDENTIFIER))).unwrap();
    assert_eq!(
        builder.add_identity_proof(&other, ProofHash::SHA256),
        Err(CMCError::IdentificationMismatch)
    );
    builder.add_certification_request(&request).unwrap();
    builder.add_identity_proof(&secret, ProofHash::SHA256).unwrap();
    invalid(builder.add_certification_request(&request));
    invalid(builder.add_other_request(&OTHER, &Null));
    invalid(builder.add_identity_proof(&secret, ProofHash::SHA256));
    invalid(builder.add_control(&Identification(UTF8String::new(IDENTIFIER))));
    let proof = IdentityProofV2 {
        proof_alg_id: AlgorithmIdentifier::new(ID_SHA256),
        mac_alg_id: hmac_identifier(ID_HMAC_WITH_SHA256),
        witness: OctetString::new(&[1; 32]),
    };
    invalid(builder.add_control(&proof));
    let tagged = control(77, &IdentityProofV2::ATTR_TYPE, &der(&proof));
    let tagged =
        bouncycastle_pkix::asn1::decode_from_slice::<TaggedAttribute<'_>>(&tagged, &Config::DER)
            .unwrap();
    invalid(builder.add_tagged_attribute(&tagged));
    // What the proof is not over is still added.
    builder.add_other_control(&OTHER, &Null).unwrap();
    builder.add_other_msg(&OTHER, &Null).unwrap();
    let message = builder.finish().unwrap();
    let message = read(message);
    assert_eq!(message.controls::<Identification<'_>>().unwrap().count(), 1);
    let proved = ProofVerifier::new(&secret).verify_allow_no_pop_links(&message).unwrap();
    assert_eq!(proved.requests().unwrap().count(), 2);
}

/// Scratch space of every length up to enough: an error, after which the builder is as it was, or a
/// proof that verifies.
#[test]
fn an_identity_proof_in_too_little_scratch() {
    let secret = secret();
    let mut made = false;
    for len in 30..260 {
        let mut scratch = vec![0; len];
        let mut builder = PKIDataBuilder::new(&mut scratch);
        builder.add_other_request(&OTHER, &Null).unwrap();
        if len > 50 {
            builder.add_other_msg(&OTHER, &Null).unwrap();
        }
        let added = builder.add_identity_proof(&secret, ProofHash::SHA256);
        let has_proof = added.is_ok();
        if let Err(e) = added {
            assert!(matches!(e, CMCError::ASN1(_)), "{e:?}");
        }
        let Ok(message) = builder.finish() else { continue };
        let message = read(message);
        assert_eq!(message.control_sequence.len(), if has_proof { 2 } else { 0 });
        if has_proof {
            ProofVerifier::new(&secret).verify_allow_no_pop_links(&message).unwrap();
            made = true;
        }
    }
    assert!(made);
}

#[test]
fn the_builder_refuses_part_of_a_link() {
    let (secret, key) = (secret(), Key::new());
    let mut link = [0; POP_LINK_SCRATCH_LEN];
    let link = PopLink::from_rng(&secret, &HASH, &mut rng(), &mut link).unwrap();
    let with = pkcs10(&key, Some(link.witness()));
    let without = pkcs10::<PopLinkWitnessV2<'_>>(&key, None);
    let build = |random: bool, requests: &[&[u8]], crmf: Option<&[u8]>| {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        if random {
            builder.add_control(link.random()).unwrap();
        }
        for request in requests {
            let request = CertificationRequest::from_der(request).unwrap();
            builder.add_certification_request(&request).unwrap();
        }
        if let Some(request) = crmf {
            builder.add_cert_req_msg(&CertReqMsg::from_der(request).unwrap()).unwrap();
        }
        builder.finish().map(drop)
    };
    let missing = |id| Err(CMCError::MissingPopLinkWitness(BodyPartID(id)));
    assert_eq!(build(true, &[&with, &with], None), Ok(()));
    assert_eq!(build(false, &[&without], None), Ok(()));
    assert_eq!(build(true, &[], None), Ok(()));
    assert_eq!(build(false, &[&with], None), Err(CMCError::NoPopLinkRandom));
    assert_eq!(build(true, &[&without], None), missing(2));
    assert_eq!(build(true, &[&with, &without], None), missing(3));
    assert_eq!(build(false, &[&without, &with], None), missing(1));
    let uncovered = crmf(&key, 9, link.witness(), Pop::RAVerified);
    let refused = Err(CMCError::PopLinkWitnessNotCovered(BodyPartID(9)));
    assert_eq!(build(true, &[], Some(&uncovered)), refused);
}

// Verifying.

#[test]
fn another_secret_is_refused() {
    let message = whole(&secret(), &HASH, ProofHash::SHA256);
    for wrong in [&b"a shared secret of the clienT"[..], b"a shared secret of the clien"] {
        let wrong = SharedSecret::new(IDENTIFIER, wrong).unwrap();
        assert_eq!(verify(&message, &wrong), Err(CMCError::IdentityProofRefused));
        let message = read(&message);
        let first = message.requests().unwrap().next().unwrap().0;
        assert_eq!(
            ProofVerifier::new(&wrong).verify_pop_links(&message),
            Err(CMCError::PopLinkWitnessRefused(first))
        );
    }
    let other = SharedSecret::new("client-18", SECRET).unwrap();
    assert_eq!(verify(&message, &other), Err(CMCError::IdentificationMismatch));
    let refused = ProofVerifier::new(&other).verify_pop_links(&read(&message));
    assert_eq!(refused, Err(CMCError::IdentificationMismatch));
}

/// The parts of a message with one link and two requests, for what the builder would refuse.
struct Parts {
    random: Vec<u8>,
    witness: Vec<u8>,
    requests: Vec<Vec<u8>>,
}

impl Parts {
    fn new() -> Self {
        let (secret, key) = (secret(), Key::new());
        let mut link = [0; POP_LINK_SCRATCH_LEN];
        let link = PopLink::from_rng(&secret, &HASH, &mut rng(), &mut link).unwrap();
        let request = |id| tcr(id, &pkcs10(&key, Some(link.witness())));
        Parts {
            random: link.random().0.as_bytes().to_vec(),
            witness: der(link.witness()),
            requests: vec![request(1), request(2)],
        }
    }

    fn witness(&self) -> PopLinkWitnessV2<'_> {
        bouncycastle_pkix::asn1::decode_from_slice(&self.witness, &Config::DER).unwrap()
    }

    /// A message with the right identity proof for `requests`, whatever they are.
    fn message(&self, random: &[u8], requests: &[Vec<u8>]) -> Vec<u8> {
        raw_message(&[typed(20, &PopLinkRandom(OctetString::new(random)))], requests)
            .splice_proof(requests)
    }
}

trait SpliceProof {
    fn splice_proof(self, requests: &[Vec<u8>]) -> Vec<u8>;
}

impl SpliceProof for Vec<u8> {
    fn splice_proof(self, requests: &[Vec<u8>]) -> Vec<u8> {
        let data = read(&self);
        let mut controls: Vec<_> =
            data.control_sequence.iter().flatten().map(|c| der(&c)).collect();
        let witness = proof::<SHA256>(&with_identifier(), data.req_sequence.raw);
        controls.push(typed(21, &Identification(UTF8String::new(IDENTIFIER))));
        controls.push(typed(22, &identity(ID_SHA256, ID_HMAC_WITH_SHA256, &witness)));
        raw_message(&controls, requests)
    }
}

/// Octets under the type of a version 1 witness, which has no encoding here.
fn version_1(witness: &[u8]) -> (OID<'static>, Vec<u8>) {
    (oid::ID_CMC_POP_LINK_WITNESS, der(&OctetString::new(witness)))
}

fn identity<'a>(hash: OID<'a>, mac: OID<'a>, witness: &'a [u8]) -> IdentityProofV2<'a> {
    IdentityProofV2 {
        proof_alg_id: AlgorithmIdentifier::new(hash),
        mac_alg_id: hmac_identifier(mac),
        witness: OctetString::new(witness),
    }
}

#[test]
fn a_changed_req_sequence_is_refused() {
    let parts = Parts::new();
    let good = parts.message(&parts.random, &parts.requests);
    verify(&good, &secret()).unwrap();
    let controls: Vec<_> = read(&good).control_sequence.iter().flatten().map(|c| der(&c)).collect();
    let [first, second] = &parts.requests[..] else { panic!() };
    for requests in [
        vec![first.clone()],
        vec![second.clone(), first.clone()],
        vec![first.clone(), second.clone(), tcr(3, &Key::new().pkcs10(None))],
    ] {
        let changed = raw_message(&controls, &requests);
        assert_eq!(verify(&changed, &secret()), Err(CMCError::IdentityProofRefused));
    }
}

#[test]
fn a_changed_random_is_refused() {
    let parts = Parts::new();
    let refused = Err(CMCError::PopLinkWitnessRefused(BodyPartID(1)));
    let mut random = parts.random.clone();
    random[63] ^= 1;
    assert_eq!(verify(&parts.message(&random, &parts.requests), &secret()), refused);
    assert_eq!(verify(&parts.message(&parts.random[..63], &parts.requests), &secret()), refused);
    let without = raw_message(&[], &parts.requests).splice_proof(&parts.requests);
    assert_eq!(verify(&without, &secret()), Err(CMCError::NoPopLinkRandom));
    // A witness is there, and a caller that does without links does not get past it.
    let secret = secret();
    let verifier = ProofVerifier::new(&secret);
    assert_eq!(
        verifier.verify_allow_no_pop_links(&read(&without)).map(drop),
        Err(CMCError::NoPopLinkRandom)
    );
}

/// "servers MUST verify that each certification request contains a copy of the POP Link Witness".
#[test]
fn every_request_has_the_witness() {
    let parts = Parts::new();
    let secret = secret();
    let bare = Key::new().pkcs10(None);
    let orm = tlv(0xA2, &[&[2, 1, 3], &der(&OTHER), &[5, 0]]);
    for (place, other, id) in [(0, tcr(3, &bare), 3), (1, tcr(3, &bare), 3), (2, orm, 3)] {
        let mut requests = parts.requests.clone();
        requests.insert(place, other);
        let message = parts.message(&parts.random, &requests);
        let missing = Err(CMCError::MissingPopLinkWitness(BodyPartID(id)));
        assert_eq!(verify(&message, &secret), missing);
        let lenient =
            ProofVerifier::new(&secret).verify_allow_no_pop_links(&read(&message)).map(drop);
        assert_eq!(lenient, missing);
    }
    // Another witness in the second request than in the first, which is right.
    let mut wrong = parts.witness();
    let octets = [1; 32];
    wrong.witness = OctetString::new(&octets);
    let requests = [parts.requests[0].clone(), tcr(2, &pkcs10(&Key::new(), Some(&wrong)))];
    let refused = Err(CMCError::PopLinkWitnessRefused(BodyPartID(2)));
    assert_eq!(verify(&parts.message(&parts.random, &requests), &secret), refused);
    // One without octets is no MAC.
    wrong.witness = OctetString::new(&[]);
    let requests = [parts.requests[0].clone(), tcr(2, &pkcs10(&Key::new(), Some(&wrong)))];
    assert_eq!(verify(&parts.message(&parts.random, &requests), &secret), refused);
}

#[test]
fn a_witness_outside_the_signed_part_is_refused() {
    let (parts, key, secret) = (Parts::new(), Key::new(), secret());
    for (pop, covered) in [
        (Pop::OverRequest, true),
        (Pop::None, true),
        (Pop::OverInput, false),
        (Pop::RAVerified, false),
    ] {
        let request = crm(&crmf(&key, 9, &parts.witness(), pop));
        let message = parts.message(&parts.random, &[request]);
        let refused = Err(CMCError::PopLinkWitnessNotCovered(BodyPartID(9)));
        assert_eq!(verify(&message, &secret), if covered { Ok(()) } else { refused });
    }
}

#[test]
fn an_identity_proof_is_there_once_and_over_something() {
    let secret = secret();
    let verifier = ProofVerifier::new(&secret);
    let result = |message: &[u8]| verifier.verify_allow_no_pop_links(&read(message)).map(drop);
    // The MAC of an empty reqSequence is right and says nothing.
    assert_eq!(
        result(&raw_message(&[], &[]).splice_proof(&[])),
        Err(CMCError::NoCertificationRequest)
    );
    assert_eq!(
        verifier.verify_pop_links(&read(&raw_message(&[], &[]))),
        Err(CMCError::NoCertificationRequest)
    );
    let requests = [tcr(1, &Key::new().pkcs10(None))];
    assert_eq!(result(&raw_message(&[], &requests)), Err(CMCError::NoIdentityProof));
    let good = raw_message(&[], &requests).splice_proof(&requests);
    assert_eq!(result(&good), Ok(()));
    let mut controls: Vec<_> =
        read(&good).control_sequence.iter().flatten().map(|c| der(&c)).collect();
    controls.push(typed(30, &identity(ID_SHA256, ID_HMAC_WITH_SHA256, &[1; 32])));
    let twice = raw_message(&controls, &requests);
    assert_eq!(result(&twice), Err(CMCError::RepeatedControl(BodyPartID(30))));
    // A PKIData that was put together and not read has no octets.
    let mut read = read(&good);
    read.req_sequence.raw = &[];
    assert_eq!(
        verifier.verify_allow_no_pop_links(&read).map(drop),
        Err(CMCError::CMS(CMSError::PKIX(PKIXError::NoSignedBytes)))
    );
}

/// The proof is over the octets as they were sent, here with an indefinite length.
#[test]
fn a_proof_over_ber() {
    let secret = secret();
    let request = tcr(1, &Key::new().pkcs10(None));
    let requests = [&[0x30, 0x80][..], &request, &[0, 0]].concat();
    let witness = proof::<SHA256>(SECRET, &requests);
    let controls = typed(2, &identity(ID_SHA256, ID_HMAC_WITH_SHA256, &witness));
    let message = tlv(0x30, &[&tlv(0x30, &[&controls]), &requests, &[0x30, 0], &[0x30, 0]]);
    let message = read(&message);
    assert_eq!(message.req_sequence.raw, requests);
    ProofVerifier::new(&secret).verify_allow_no_pop_links(&message).unwrap();
}

#[test]
fn sha1_is_read_in_version_1_alone_and_on_request() {
    let (secret, key) = (secret(), Key::new());
    let random = [7; 64];
    let build = |link_secret: &[u8], identity_secret: &[u8]| {
        let request =
            [tcr(1, &pkcs10_with(&key, &[version_1(&proof::<SHA1>(link_secret, &random))]))];
        let sequence = tlv(0x30, &[&request[0]]);
        let witness = der(&OctetString::new(&proof::<SHA1>(identity_secret, &sequence)));
        let controls = [
            typed(2, &PopLinkRandom(OctetString::new(&random))),
            typed(3, &Identification(UTF8String::new(IDENTIFIER))),
            control(4, &oid::ID_CMC_IDENTITY_PROOF, &witness),
        ];
        raw_message(&controls, &request)
    };
    let good = build(SECRET, &with_identifier());
    let good = read(&good);
    let verifier = ProofVerifier::new(&secret);
    assert_eq!(
        verifier.verify(&good).map(drop),
        Err(CMCError::IdentityProofAlgorithm(BodyPartID(4)))
    );
    let refused = Err(CMCError::PopLinkAlgorithm(BodyPartID(1)));
    assert_eq!(verifier.verify_pop_links(&good), refused);
    let verifier = ProofVerifier::new(&secret).allow_version_1_with_sha1();
    assert_eq!(verifier.verify(&good).unwrap().identity_proof(), BodyPartID(4));
    let wrong = build(SECRET, SECRET);
    assert_eq!(verifier.verify(&read(&wrong)).map(drop), Err(CMCError::IdentityProofRefused));
    let wrong = build(&with_identifier(), &with_identifier());
    let refused = Err(CMCError::PopLinkWitnessRefused(BodyPartID(1)));
    assert_eq!(verifier.verify(&read(&wrong)).map(drop), refused);

    // A version 2 proof by SHA-1 is refused all the same.
    let request = [tcr(1, &key.pkcs10(None))];
    let sequence = tlv(0x30, &[&request[0]]);
    for (hash, mac) in [
        (ID_SHA1, ID_HMAC_WITH_SHA1),
        (ID_SHA256, ID_HMAC_WITH_SHA1),
        (ID_SHA1, ID_HMAC_WITH_SHA256),
    ] {
        let witness = proof::<SHA1>(SECRET, &sequence);
        let message = raw_message(&[typed(2, &identity(hash, mac, &witness))], &request);
        let result = verifier.verify_allow_no_pop_links(&read(&message)).map(drop);
        assert_eq!(result, Err(CMCError::IdentityProofAlgorithm(BodyPartID(2))));
    }
}

/// The form of Dogtag PKI, and the RFC's: each is refused where the other is expected.
#[test]
fn the_identifier_in_the_link_key_is_a_choice() {
    let secret = secret();
    let theirs = whole(&secret, &HASH.with_identifier_in_key(), ProofHash::SHA256);
    let ours = whole(&secret, &HASH, ProofHash::SHA256);
    let (theirs, ours) = (read(&theirs), read(&ours));
    let random = theirs.control::<PopLinkRandom<'_>>().unwrap().unwrap();
    let (first, request) = theirs.requests().unwrap().next().unwrap();
    let witness = request.control::<PopLinkWitnessV2<'_>>().unwrap().unwrap();
    assert_eq!(
        witness.witness.as_bytes(),
        proof::<SHA256>(&with_identifier(), random.0.as_bytes())
    );
    let verifier = ProofVerifier::new(&secret);
    assert!(verifier.verify(&ours).is_ok());
    let refused = CMCError::PopLinkWitnessRefused(first);
    assert_eq!(verifier.verify(&theirs).map(drop), Err(refused));
    let verifier = verifier.with_identifier_in_pop_link_key();
    assert!(verifier.verify(&theirs).is_ok());
    assert!(matches!(verifier.verify(&ours), Err(CMCError::PopLinkWitnessRefused(_))));
}

const RANDOM: [u8; 64] = [7; 64];
const SALT: [u8; 16] = [3; 16];

/// A message with [`RANDOM`] and one request, whose witness is `mac` by these algorithms.
fn linked(
    key_gen_algorithm: AlgorithmIdentifier<'_>,
    mac_algorithm: AlgorithmIdentifier<'_>,
    mac: &[u8],
) -> Vec<u8> {
    let witness =
        PopLinkWitnessV2 { key_gen_algorithm, mac_algorithm, witness: OctetString::new(mac) };
    let request = tcr(1, &pkcs10(&Key::new(), Some(&witness)));
    raw_message(&[typed(2, &PopLinkRandom(OctetString::new(&RANDOM)))], &[request])
}

fn with_parameters<'a>(algorithm: OID<'a>, parameters: &'a [u8]) -> AlgorithmIdentifier<'a> {
    let parameters = Some(AlgorithmParameters::Unknown(Any::from_der(parameters).unwrap()));
    AlgorithmIdentifier { algorithm, parameters }
}

fn pbkdf2_params<'a>(
    key_length: Option<u32>,
    prf: Option<AlgorithmIdentifier<'a>>,
) -> PBKDF2_params<'a> {
    let salt = PBKDF2Salt::Specified(OctetString::new(&SALT));
    PBKDF2_params { salt, iteration_count: 200, key_length, prf }
}

/// [`linked`] by PBKDF2 with `parameters` under `key` and HMAC-SHA-256.
fn linked_by_pbkdf2(parameters: &PBKDF2_params<'_>, key: &[u8]) -> Vec<u8> {
    let mac = hmac::<SHA256>(key, &RANDOM);
    let parameters = der(parameters);
    linked(with_parameters(ID_PBKDF2, &parameters), hmac_identifier(ID_HMAC_WITH_SHA256), &mac)
}

const LINK_ALGORITHM: Result<(), CMCError> = Err(CMCError::PopLinkAlgorithm(BodyPartID(1)));
const LINK_REFUSED: Result<(), CMCError> = Err(CMCError::PopLinkWitnessRefused(BodyPartID(1)));

#[test]
fn the_parameters_of_pbkdf2() {
    let verify = |secret: &SharedSecret<'_>, key_length, key_len: u32| {
        let parameters = pbkdf2_params(key_length, Some(hmac_identifier(ID_HMAC_WITH_SHA256)));
        let key = pbkdf2::<SHA256>(SECRET, &SALT, 200, key_len as usize);
        let message = linked_by_pbkdf2(&parameters, &key);
        ProofVerifier::new(secret).verify_pop_links(&read(&message))
    };
    for len in [20, 32, 64] {
        assert_eq!(verify(&secret(), Some(len), len), Ok(()));
    }
    for len in [1, 19, 65] {
        assert_eq!(verify(&secret(), Some(len), len), LINK_ALGORITHM);
    }
    // The limit counts what each block of the key takes.
    let strict = |max| secret().with_max_iterations(max);
    let refused = Err(CMCError::TooManyIterations);
    for (len, work) in [(20, 200), (32, 200), (33, 400), (64, 400)] {
        assert_eq!(verify(&strict(work), Some(len), len), Ok(()));
        assert_eq!(verify(&strict(work - 1), Some(len), len), refused);
    }

    // An absent length is the MAC's, here another than the prf's.
    assert_eq!(verify(&secret(), None, 32), Ok(()));
    let parameters = der(&pbkdf2_params(None, Some(hmac_identifier(ID_HMAC_WITH_SHA256))));
    for (len, expected) in [(64, Ok(())), (32, LINK_REFUSED)] {
        let key = pbkdf2::<SHA256>(SECRET, &SALT, 200, len);
        let message = linked(
            with_parameters(ID_PBKDF2, &parameters),
            hmac_identifier(ID_HMAC_WITH_SHA512),
            &hmac::<SHA512>(&key, &RANDOM),
        );
        assert_eq!(ProofVerifier::new(&secret()).verify_pop_links(&read(&message)), expected);
    }

    // A salt from another source is not one.
    let mut parameters = pbkdf2_params(Some(32), Some(hmac_identifier(ID_HMAC_WITH_SHA256)));
    parameters.salt = PBKDF2Salt::OtherSource(AlgorithmIdentifier::new(OTHER));
    for salt in [&b""[..], &SALT] {
        let message = linked_by_pbkdf2(&parameters, &pbkdf2::<SHA256>(SECRET, salt, 200, 32));
        assert_eq!(ProofVerifier::new(&secret()).verify_pop_links(&read(&message)), LINK_ALGORITHM);
    }
}

/// The password is the secret and then the identifier, and the MAC Python's.
#[test]
fn pbkdf2_with_the_identifier_in_the_key() {
    let key = pbkdf2::<SHA256>(&with_identifier(), &SALT, 200, 32);
    assert_eq!(
        hex::encode(hmac::<SHA256>(&key, &RANDOM)),
        "e15ca0f565ddb68b04b1a06b8b1704b2b87785ae00c3204cd5d50d1647bb6c14"
    );
    let parameters = pbkdf2_params(Some(32), Some(hmac_identifier(ID_HMAC_WITH_SHA256)));
    let message = linked_by_pbkdf2(&parameters, &key);
    // The identifier is the message's, and not the server's name for a secret of no name.
    let named = Identification(UTF8String::new(IDENTIFIER));
    let data = read(&message);
    let mut controls: Vec<_> = data.control_sequence.iter().flatten().map(|c| der(&c)).collect();
    controls.push(typed(3, &named));
    let requests = Any::from_der(data.req_sequence.raw).unwrap().contents().to_vec();
    let message = raw_message(&controls, &[requests]);
    let secret = secret();
    let verifier = ProofVerifier::new(&secret);
    assert_eq!(verifier.verify_pop_links(&read(&message)), LINK_REFUSED);
    let verifier = verifier.with_identifier_in_pop_link_key();
    assert_eq!(verifier.verify_pop_links(&read(&message)), Ok(()));
    let made = whole(&secret, &HASH.with_pbkdf2(100).with_identifier_in_key(), ProofHash::SHA256);
    verifier.verify(&read(&made)).unwrap();
}

/// PBKDF2 with HMAC-SHA-1, which an absent `prf` is, against the MAC that Python computes.
#[test]
fn pbkdf2_with_sha1_is_read_on_request() {
    let secret = secret();
    let mac = hex::decode("5c30a0de5784c2dca671cd52c8f529fb1382a22d5aec6c2c5e63cc80fe1e74d4");
    let mac = mac.unwrap();
    for prf in [
        None,
        Some(hmac_identifier(ID_HMAC_WITH_SHA1)),
        Some(AlgorithmIdentifier::new(ID_HMAC_WITH_SHA1)),
    ] {
        let parameters = der(&pbkdf2_params(Some(32), prf));
        let key_gen = with_parameters(ID_PBKDF2, &parameters);
        let message = linked(key_gen.clone(), hmac_identifier(ID_HMAC_WITH_SHA256), &mac);
        let message = read(&message);
        let verifier = ProofVerifier::new(&secret);
        assert_eq!(verifier.verify_pop_links(&message), LINK_ALGORITHM);
        let version_1 = verifier.allow_version_1_with_sha1();
        assert_eq!(version_1.verify_pop_links(&message), LINK_ALGORITHM);
        let verifier = ProofVerifier::new(&secret).allow_pbkdf2_with_sha1();
        assert_eq!(verifier.verify_pop_links(&message), Ok(()));
        // The hashes that are accepted are another choice.
        let verifier = verifier.with_hashes(&[ProofHash::SHA256]);
        assert_eq!(verifier.verify_pop_links(&message), Ok(()));
        let wrong = SharedSecret::new(IDENTIFIER, b"another secret of the client").unwrap();
        let verifier = ProofVerifier::new(&wrong).allow_pbkdf2_with_sha1();
        assert_eq!(verifier.verify_pop_links(&message), LINK_REFUSED);
        // 32 octets are two blocks of SHA-1.
        for (max, expected) in [(400, Ok(())), (399, Err(CMCError::TooManyIterations))] {
            let secret = SharedSecret::new(IDENTIFIER, SECRET).unwrap().with_max_iterations(max);
            let verifier = ProofVerifier::new(&secret).allow_pbkdf2_with_sha1();
            assert_eq!(verifier.verify_pop_links(&message), expected);
        }
        // The MAC of the witness is not SHA-1's.
        let key = pbkdf2::<SHA1>(SECRET, &SALT, 200, 32);
        let message =
            linked(key_gen, hmac_identifier(ID_HMAC_WITH_SHA1), &hmac::<SHA1>(&key, &RANDOM));
        let verifier =
            ProofVerifier::new(&secret).allow_pbkdf2_with_sha1().allow_version_1_with_sha1();
        assert_eq!(verifier.verify_pop_links(&read(&message)), LINK_ALGORITHM);
    }
    // Nor is the version 1 proof accepted by this.
    let request =
        [tcr(1, &pkcs10_with(&Key::new(), &[version_1(&proof::<SHA1>(SECRET, &RANDOM))]))];
    let witness = proof::<SHA1>(SECRET, &tlv(0x30, &[&request[0]]));
    let controls = [
        typed(2, &PopLinkRandom(OctetString::new(&RANDOM))),
        control(3, &oid::ID_CMC_IDENTITY_PROOF, &der(&OctetString::new(&witness))),
    ];
    let message = raw_message(&controls, &request);
    let verifier = ProofVerifier::new(&secret).allow_pbkdf2_with_sha1();
    assert_eq!(verifier.verify_pop_links(&read(&message)), LINK_ALGORITHM);
    assert_eq!(
        verifier.verify(&read(&message)).map(drop),
        Err(CMCError::IdentityProofAlgorithm(BodyPartID(3)))
    );
}

/// The limit is the message's: one witness in every request is computed once, and others add up.
#[test]
fn the_iterations_of_a_message_are_limited() {
    let algorithms = HASH.with_pbkdf2(1000);
    let message = whole(&secret(), &algorithms, ProofHash::SHA256);
    let limited = secret().with_max_iterations(1000);
    verify(&message, &limited).unwrap();

    let (mut a, mut b) = ([0; POP_LINK_SCRATCH_LEN], [0; POP_LINK_SCRATCH_LEN]);
    let fixed = || FixedSeedRNG::new([9]);
    let a = PopLink::from_rng(&secret(), &algorithms, &mut fixed(), &mut a).unwrap();
    let fewer = HASH.with_pbkdf2(999);
    let b = PopLink::from_rng(&secret(), &fewer, &mut fixed(), &mut b).unwrap();
    let requests = [(1, a.witness()), (2, b.witness())]
        .map(|(id, witness)| tcr(id, &pkcs10(&Key::new(), Some(witness))));
    let message = raw_message(&[typed(3, a.random())], &requests);
    let result = |max| {
        let secret = secret().with_max_iterations(max);
        ProofVerifier::new(&secret).verify_pop_links(&read(&message))
    };
    assert_eq!(result(1999), Ok(()));
    assert_eq!(result(1998), Err(CMCError::TooManyIterations));
}

/// A message with one request and an identity proof by these algorithms.
fn identified(
    proof_alg_id: AlgorithmIdentifier<'_>,
    mac_alg_id: AlgorithmIdentifier<'_>,
    mac: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let request = [tlv(0xA2, &[&[2, 1, 1], &der(&OTHER), &[5, 0]])];
    let mac = mac(&tlv(0x30, &[&request[0]]));
    let proof = IdentityProofV2 { proof_alg_id, mac_alg_id, witness: OctetString::new(&mac) };
    raw_message(&[typed(2, &proof)], &request)
}

const IDENTITY_ALGORITHM: Result<(), CMCError> =
    Err(CMCError::IdentityProofAlgorithm(BodyPartID(2)));

/// The start of the right MAC is not the MAC, nor is more than it: by a [`SharedSecret`] and by
/// what the trait does for a [`ProofMAC`] that does not implement `verify`.
#[test]
fn a_part_of_the_mac_is_refused() {
    fn check(secret: &dyn ProofMAC) {
        for (len, whole) in [(0, false), (16, false), (31, false), (32, true), (33, false)] {
            let cut = |mut mac: Vec<u8>| {
                mac.resize(len, 0);
                mac
            };
            let (hash, mac) =
                (AlgorithmIdentifier::new(ID_SHA256), hmac_identifier(ID_HMAC_WITH_SHA256));
            let message = identified(hash.clone(), mac.clone(), |requests| {
                cut(proof::<SHA256>(SECRET, requests))
            });
            let result =
                ProofVerifier::new(secret).verify_allow_no_pop_links(&read(&message)).map(drop);
            assert_eq!(result, if whole { Ok(()) } else { Err(CMCError::IdentityProofRefused) });
            let message = linked(hash, mac, &cut(proof::<SHA256>(SECRET, &RANDOM)));
            let result = ProofVerifier::new(secret).verify_pop_links(&read(&message));
            assert_eq!(result, if whole { Ok(()) } else { LINK_REFUSED });
        }
    }
    check(&secret());
    check(&Making(secret()));
}

/// A right version 1 proof beside a version 2 one is not looked at.
#[test]
fn a_wrong_version_2_proof_is_not_made_good_by_version_1() {
    let secret = secret();
    let verifier = ProofVerifier::new(&secret).allow_version_1_with_sha1();
    let sha1_link = version_1(&proof::<SHA1>(SECRET, &RANDOM));
    for (mac_algorithm, known) in [(ID_HMAC_WITH_SHA256, true), (OTHER, false)] {
        for right in [true, false] {
            let expected = |refused, unknown| match (known, right) {
                (false, _) => unknown,
                (_, true) => Ok(()),
                _ => refused,
            };
            let with = if right { SECRET } else { b"another secret" };
            let mac = proof::<SHA256>(with, &RANDOM);
            let witness = PopLinkWitnessV2 {
                key_gen_algorithm: AlgorithmIdentifier::new(ID_SHA256),
                mac_algorithm: hmac_identifier(mac_algorithm.clone()),
                witness: OctetString::new(&mac),
            };
            let version_2 = (PopLinkWitnessV2::ATTR_TYPE, der(&witness));
            let request = tcr(1, &pkcs10_with(&Key::new(), &[sha1_link.clone(), version_2]));
            let random = typed(2, &PopLinkRandom(OctetString::new(&RANDOM)));
            let message = raw_message(&[random], &[request]);
            let result = verifier.verify_pop_links(&read(&message));
            assert_eq!(result, expected(LINK_REFUSED, LINK_ALGORITHM));

            let request = [tcr(1, &Key::new().pkcs10(None))];
            let sequence = tlv(0x30, &[&request[0]]);
            let sha1 = der(&OctetString::new(&proof::<SHA1>(SECRET, &sequence)));
            let sha1 = control(3, &oid::ID_CMC_IDENTITY_PROOF, &sha1);
            let witness = proof::<SHA256>(with, &sequence);
            let version_2 = typed(2, &identity(ID_SHA256, mac_algorithm.clone(), &witness));
            for controls in [[sha1.clone(), version_2.clone()], [version_2, sha1]] {
                let message = raw_message(&controls, &request);
                let result = verifier.verify_allow_no_pop_links(&read(&message)).map(drop);
                let refused = Err(CMCError::IdentityProofRefused);
                assert_eq!(result, expected(refused, IDENTITY_ALGORITHM));
            }
        }
    }
}

/// SHA-256 for one and SHA-512 for the other, of the key, the HMAC and the HMAC in PBKDF2: each is
/// right, and refused if one of the two is left out.
#[test]
fn the_hashes_accepted_are_those_of_every_part() {
    let (sha256, sha512) = (ID_HMAC_WITH_SHA256, ID_HMAC_WITH_SHA512);
    let both = [ProofHash::SHA256, ProofHash::SHA512];
    let of_256 = |message: &[u8]| hmac::<SHA512>(&SHA256::hash(SECRET), message);
    let of_512 = |message: &[u8]| hmac::<SHA256>(&SHA512::hash(SECRET), message);
    let hash = AlgorithmIdentifier::new;
    let secret = secret();
    for message in [
        identified(hash(ID_SHA256), hmac_identifier(sha512.clone()), of_256),
        identified(hash(ID_SHA512), hmac_identifier(sha256.clone()), of_512),
    ] {
        let result = |hashes: &[ProofHash]| {
            let verifier = ProofVerifier::new(&secret).with_hashes(hashes);
            verifier.verify_allow_no_pop_links(&read(&message)).map(drop)
        };
        assert_eq!(result(&both), Ok(()));
        assert_eq!(result(&both[..1]), IDENTITY_ALGORITHM);
        assert_eq!(result(&both[1..]), IDENTITY_ALGORITHM);
    }
    let prf_512 = pbkdf2_params(Some(32), Some(hmac_identifier(sha512.clone())));
    let prf_256 = der(&pbkdf2_params(Some(32), Some(hmac_identifier(sha256.clone()))));
    let key = pbkdf2::<SHA256>(SECRET, &SALT, 200, 32);
    for message in [
        linked(hash(ID_SHA256), hmac_identifier(sha512.clone()), &of_256(&RANDOM)),
        linked(hash(ID_SHA512), hmac_identifier(sha256), &of_512(&RANDOM)),
        linked_by_pbkdf2(&prf_512, &pbkdf2::<SHA512>(SECRET, &SALT, 200, 32)),
        linked(
            with_parameters(ID_PBKDF2, &prf_256),
            hmac_identifier(sha512),
            &hmac::<SHA512>(&key, &RANDOM),
        ),
    ] {
        let result = |hashes: &[ProofHash]| {
            ProofVerifier::new(&secret).with_hashes(hashes).verify_pop_links(&read(&message))
        };
        assert_eq!(result(&both), Ok(()));
        assert_eq!(result(&both[..1]), LINK_ALGORITHM);
        assert_eq!(result(&both[1..]), LINK_ALGORITHM);
    }
}

/// The parameters of a hash and of an HMAC are NULL or absent.
#[test]
fn other_parameters_are_refused() {
    let secret = secret();
    let odd = |algorithm| with_parameters(algorithm, &[4, 1, 0]);
    let mac = |message: &[u8]| proof::<SHA256>(SECRET, message);
    let key = pbkdf2::<SHA256>(SECRET, &SALT, 200, 32);
    let sha1_key = pbkdf2::<SHA1>(SECRET, &SALT, 200, 32);
    let verifier = ProofVerifier::new(&secret).allow_pbkdf2_with_sha1();
    let plain = |algorithm| AlgorithmIdentifier::new(algorithm);
    for (hash, hmac, right) in [
        (plain(ID_SHA256), plain(ID_HMAC_WITH_SHA256), true),
        (hmac_identifier(ID_SHA256), hmac_identifier(ID_HMAC_WITH_SHA256), true),
        (odd(ID_SHA256), plain(ID_HMAC_WITH_SHA256), false),
        (plain(ID_SHA256), odd(ID_HMAC_WITH_SHA256), false),
    ] {
        let message = identified(hash.clone(), hmac.clone(), mac);
        let result = verifier.verify_allow_no_pop_links(&read(&message)).map(drop);
        assert_eq!(result, if right { Ok(()) } else { IDENTITY_ALGORITHM });
        let message = linked(hash, hmac, &mac(&RANDOM));
        let result = verifier.verify_pop_links(&read(&message));
        assert_eq!(result, if right { Ok(()) } else { LINK_ALGORITHM });
    }
    for (prf, key) in [(ID_HMAC_WITH_SHA256, &key), (ID_HMAC_WITH_SHA1, &sha1_key)] {
        for (prf, right) in [(plain(prf.clone()), true), (odd(prf), false)] {
            let message = linked_by_pbkdf2(&pbkdf2_params(Some(32), Some(prf)), key);
            let result = verifier.verify_pop_links(&read(&message));
            assert_eq!(result, if right { Ok(()) } else { LINK_ALGORITHM });
        }
    }
}

/// Every proof of possession of RFC 4211 that is not a signature, over the controls or not.
#[test]
fn a_witness_beside_each_proof_of_possession() {
    let (parts, key, secret) = (Parts::new(), Key::new(), secret());
    let request = crmf(&key, 9, &parts.witness(), Pop::None);
    let verifier = ProofVerifier::new(&secret);
    for (popo, covered) in [
        // keyEncipherment [2]: subsequentMessage [1] encrCert (0) and challengeResp (1), and
        // thisMessage [0].
        (&[0xA2, 3, 0x81, 1, 0][..], false),
        (&[0xA2, 3, 0x81, 1, 1], true),
        (&[0xA2, 4, 0x80, 2, 0, 1], false),
        // keyAgreement [3]: the same, and dhMAC [2].
        (&[0xA3, 3, 0x81, 1, 0], false),
        (&[0xA3, 3, 0x81, 1, 1], true),
        (&[0xA3, 4, 0x80, 2, 0, 1], false),
        (&[0xA3, 4, 0x82, 2, 0, 1], true),
    ] {
        let message = parts.message(&parts.random, &[crm(&with_popo(&request, popo))]);
        let refused = Err(CMCError::PopLinkWitnessNotCovered(BodyPartID(9)));
        assert_eq!(
            verifier.verify(&read(&message)).map(drop),
            if covered { Ok(()) } else { refused }
        );
    }
}

#[test]
fn a_version_1_witness_in_a_crmf_request() {
    let (key, secret) = (Key::new(), secret());
    let random = typed(2, &PopLinkRandom(OctetString::new(&RANDOM)));
    let strict = ProofVerifier::new(&secret);
    let verifier = ProofVerifier::new(&secret).allow_version_1_with_sha1();
    let request = |secret: &[u8], pop| {
        let witness = proof::<SHA1>(secret, &RANDOM);
        let witness = OctetString::new(&witness);
        crm(&crmf_with(&key, 9, oid::ID_CMC_POP_LINK_WITNESS, &witness, pop))
    };
    let id = BodyPartID(9);
    let uncovered = CMCError::PopLinkWitnessNotCovered(id);
    for (secret, pop, expected) in [
        (SECRET, Pop::OverRequest, Ok(())),
        (SECRET, Pop::OverInput, Err(uncovered)),
        (b"another secret", Pop::OverRequest, Err(CMCError::PopLinkWitnessRefused(id))),
    ] {
        let message = raw_message(std::slice::from_ref(&random), &[request(secret, pop)]);
        assert_eq!(verifier.verify_pop_links(&read(&message)), expected);
        let refused = Err(CMCError::PopLinkAlgorithm(id));
        assert_eq!(strict.verify_pop_links(&read(&message)), refused);
    }
    // The witness is a part of a link, whose random is missing: in either kind of request.
    let sha1 = version_1(&proof::<SHA1>(SECRET, &RANDOM));
    for request in [request(SECRET, Pop::OverRequest), tcr(1, &pkcs10_with(&key, &[sha1]))] {
        let requests = [request];
        let message = raw_message(&[], &requests).splice_proof(&requests);
        for verifier in [&strict, &verifier] {
            assert_eq!(
                verifier.verify_allow_no_pop_links(&read(&message)).map(drop),
                Err(CMCError::NoPopLinkRandom)
            );
        }
    }
}

/// The client SHOULD make it of 512 bits, which is not checked; one of none is as good as absent.
#[test]
fn the_length_of_the_random() {
    let secret = secret();
    for len in [0, 1, 20, 100] {
        let random = vec![7; len];
        let mac = proof::<SHA256>(SECRET, &random);
        let witness = PopLinkWitnessV2 {
            key_gen_algorithm: AlgorithmIdentifier::new(ID_SHA256),
            mac_algorithm: hmac_identifier(ID_HMAC_WITH_SHA256),
            witness: OctetString::new(&mac),
        };
        let random = PopLinkRandom(OctetString::new(&random));
        let request = tcr(1, &pkcs10(&Key::new(), Some(&witness)));
        let message = raw_message(&[typed(2, &random)], &[request]);
        let expected = if len == 0 { Err(CMCError::NoPopLinkRandom) } else { Ok(()) };
        assert_eq!(ProofVerifier::new(&secret).verify_pop_links(&read(&message)), expected);
        let mut scratch = Vec::new();
        let added = PKIDataBuilder::new_vec_backed(&mut scratch).add_control(&random);
        assert_eq!(matches!(added, Err(CMCError::InvalidForCreation(_))), len == 0);
    }
}

/// A proof that is copied into a message is its one proof, and has its identifier before it.
#[test]
fn a_copied_proof_is_the_only_one() {
    let secret = secret();
    let value = OctetString::new(&[1; 20]);
    let version_2 = typed(2, &identity(ID_SHA256, ID_HMAC_WITH_SHA256, &[1; 32]));
    let version_1 = control(2, &oid::ID_CMC_IDENTITY_PROOF, &der(&value));
    let named = typed(3, &Identification(UTF8String::new(IDENTIFIER)));
    fn copy(builder: &mut PKIDataBuilder<'_>, control: &[u8]) -> Result<BodyPartID, CMCError> {
        let control = bouncycastle_pkix::asn1::decode_from_slice(control, &Config::DER).unwrap();
        builder.add_tagged_attribute(&control)
    }
    let invalid = |result: Result<BodyPartID, CMCError>| {
        assert!(matches!(result, Err(CMCError::InvalidForCreation(_))), "{result:?}");
    };
    for proof in [&version_2, &version_1] {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        copy(&mut builder, &named).unwrap();
        copy(&mut builder, proof).unwrap();
        // The requests it was made for.
        builder.add_other_request(&OTHER, &Null).unwrap();
        invalid(builder.add_identity_proof(&secret, ProofHash::SHA256));
        invalid(builder.add_control(&identity(ID_SHA256, ID_HMAC_WITH_SHA256, &[2; 32])));
        invalid(builder.add_control(&Identification(UTF8String::new(IDENTIFIER))));
        invalid(copy(&mut builder, &named));
        invalid(copy(&mut builder, &version_2));
        invalid(copy(&mut builder, &version_1));
        builder.add_other_request(&OTHER, &Null).unwrap();
        let message = builder.finish().unwrap();
        assert_eq!(read(message).control_sequence.len(), 2);
    }
    // One that could not be added is not there.
    let mut scratch = [0; 8];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    assert!(matches!(copy(&mut builder, &version_2), Err(CMCError::ASN1(_))));
    assert!(matches!(copy(&mut builder, &named), Err(CMCError::ASN1(_))));

    // Two identifiers, of which the builder reads back neither as that of the secret.
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_other_request(&OTHER, &Null).unwrap();
    copy(&mut builder, &named).unwrap();
    let again = typed(4, &Identification(UTF8String::new(IDENTIFIER)));
    copy(&mut builder, &again).unwrap();
    assert_eq!(
        builder.add_identity_proof(&secret, ProofHash::SHA256),
        Err(CMCError::RepeatedControl(BodyPartID(4)))
    );
}

#[test]
fn what_cannot_be_made_is_an_error() {
    let mut scratch = [0xFF; POP_LINK_SCRATCH_LEN];
    for algorithms in [HASH, HASH.with_pbkdf2(1000)] {
        let result = PopLink::from_rng(&secret(), &algorithms, &mut FailingRNG, &mut scratch);
        assert!(matches!(result, Err(CMCError::RNG(_))));
    }
    for iterations in [0, 99] {
        let algorithms = HASH.with_pbkdf2(iterations);
        assert!(PopLink::from_rng(&secret(), &algorithms, &mut rng(), &mut scratch).is_err());
    }
}

/// A secret of fewer than 14 octets makes a proof unless the `fips` feature of the digest crate is
/// on, as it is in a workspace build, and its proofs are verified in both
/// (`crypto/fips-tests/tests/pkix_cmc_proof_tests.rs`).
#[test]
fn a_short_secret() {
    for len in [1, 5, 13, 14] {
        let short = SharedSecret::new(IDENTIFIER, &SECRET[..len]).unwrap();
        let made = admit_password(len).is_ok();
        let mut scratch = [0; POP_LINK_SCRATCH_LEN];
        for algorithms in [HASH, HASH.with_pbkdf2(100), HASH.with_identifier_in_key()] {
            let link = PopLink::from_rng(&short, &algorithms, &mut rng(), &mut scratch);
            assert_eq!(link.is_ok(), made);
        }
        let mut scratch = [0; 256];
        let mut builder = PKIDataBuilder::new(&mut scratch);
        builder.add_other_request(&OTHER, &Null).unwrap();
        assert_eq!(builder.add_identity_proof(&short, ProofHash::SHA256).is_ok(), made);
        // The same octets, put in by hand.
        let request = [tlv(0xA2, &[&[2, 1, 1], &der(&OTHER), &[5, 0]])];
        let witness = proof::<SHA256>(&SECRET[..len], &tlv(0x30, &[&request[0]]));
        let proof = typed(2, &identity(ID_SHA256, ID_HMAC_WITH_SHA256, &witness));
        let message = raw_message(&[proof], &request);
        ProofVerifier::new(&short).verify_allow_no_pop_links(&read(&message)).unwrap();
    }
}

// A secret in a device.

/// Has the secret and computes MACs from what it reads in the input, with none of the library's
/// own computation.
struct Device {
    /// What the MACs were asked for.
    asked: RefCell<Vec<usize>>,
    broken: bool,
}

impl ProofMAC for Device {
    fn identifier(&self) -> &str {
        IDENTIFIER
    }

    fn mac_out(
        &self,
        input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        out.fill(0);
        if self.broken || input.mac != ID_HMAC_WITH_SHA256 {
            return Err(ERROR_IN_DEVICE);
        }
        self.asked.borrow_mut().push(input.message.len());
        let octets = [SECRET, input.after_secret].concat();
        let key = match &input.key_derivation {
            ProofKeyDerivation::Hash(hash) if *hash == ID_SHA256 => SHA256::hash(&octets),
            ProofKeyDerivation::PBKDF2 { salt, iterations, prf, key_len }
                if *prf == ID_HMAC_WITH_SHA256 =>
            {
                pbkdf2::<SHA256>(&octets, salt, iterations.get(), *key_len)
            }
            _ => return Err(ERROR_IN_DEVICE),
        };
        let mac = hmac::<SHA256>(&key, input.message);
        out[..mac.len()].copy_from_slice(&mac);
        Ok(mac.len())
    }
}

#[test]
fn a_secret_in_a_device() {
    let device = Device { asked: RefCell::default(), broken: false };
    for algorithms in [HASH, HASH.with_pbkdf2(100)] {
        // The device makes them and the software verifies them, and the other way about.
        let mut link = [0; POP_LINK_SCRATCH_LEN];
        let link = PopLink::from_rng(&device, &algorithms, &mut rng(), &mut link).unwrap();
        let request = pkcs10(&Key::new(), Some(link.witness()));
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_control(link.random()).unwrap();
        builder
            .add_certification_request(&CertificationRequest::from_der(&request).unwrap())
            .unwrap();
        builder.add_identity_proof(&device, ProofHash::SHA256).unwrap();
        verify(builder.finish().unwrap(), &secret()).unwrap();

        let theirs = whole(&secret(), &algorithms, ProofHash::SHA256);
        let theirs = read(&theirs);
        let proved = ProofVerifier::new(&device).verify(&theirs).unwrap();
        assert_eq!(proved.identifier(), IDENTIFIER);
        assert_eq!(device.asked.borrow().last(), Some(&POP_LINK_RANDOM_LEN));
    }
    let wrong = SharedSecret::new(IDENTIFIER, b"a shared secret of another").unwrap();
    let wrong = whole(&wrong, &HASH, ProofHash::SHA256);
    assert_eq!(
        ProofVerifier::new(&device).verify(&read(&wrong)).map(drop),
        Err(CMCError::IdentityProofRefused)
    );
}

/// A [`SharedSecret`] that verifies by making the MAC, as [`ProofMAC::verify`] does unless it is
/// implemented.
struct Making(SharedSecret<'static>);

impl ProofMAC for Making {
    fn identifier(&self) -> &str {
        self.0.identifier()
    }

    fn mac_out(
        &self,
        input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        self.0.mac_out(input, out)
    }
}

/// Asks a secret for its MACs with SHA-1 in place of the hash that makes the key, or of the HMAC's.
struct WithSHA1<'a> {
    secret: SharedSecret<'a>,
    key: bool,
}

impl ProofMAC for WithSHA1<'_> {
    fn identifier(&self) -> &str {
        self.secret.identifier()
    }

    fn mac_out(
        &self,
        input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        let mut input = input.clone();
        if self.key {
            input.key_derivation = ProofKeyDerivation::Hash(ID_SHA1);
        } else {
            input.mac = ID_HMAC_WITH_SHA1;
        }
        self.secret.mac_out(&input, out)
    }
}

/// Neither the key nor the HMAC of a proof is made with SHA-1, whichever of them is asked for.
#[test]
fn sha1_is_made_in_neither_place() {
    for key in [true, false] {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_other_request(&OTHER, &Null).unwrap();
        assert_eq!(
            builder.add_identity_proof(&WithSHA1 { secret: secret(), key }, ProofHash::SHA256),
            Err(CMCError::CMS(CMSError::PKIX(PKIXError::AlgorithmMismatch))),
            "{key}"
        );
    }
}

/// A MAC that is to be put in a message is not SHA-1's.
#[test]
fn sha1_is_not_made() {
    let making = Making(secret());
    let good = whole(&secret(), &HASH, ProofHash::SHA256);
    ProofVerifier::new(&making).verify(&read(&good)).unwrap();
    let request = [tlv(0xA2, &[&[2, 1, 1], &der(&OTHER), &[5, 0]])];
    let witness = proof::<SHA1>(SECRET, &tlv(0x30, &[&request[0]]));
    let proof = control(2, &oid::ID_CMC_IDENTITY_PROOF, &der(&OctetString::new(&witness)));
    let message = raw_message(&[proof], &request);
    let result = ProofVerifier::new(&making)
        .allow_version_1_with_sha1()
        .verify_allow_no_pop_links(&read(&message))
        .map(drop);
    assert_eq!(result, Err(CMCError::CMS(CMSError::PKIX(PKIXError::AlgorithmMismatch))));
    let verifier = secret();
    let verifier = ProofVerifier::new(&verifier).allow_version_1_with_sha1();
    verifier.verify_allow_no_pop_links(&read(&message)).unwrap();
}

/// A device that fails leaves the builder as it was.
#[test]
fn a_device_that_fails() {
    let device = Device { asked: RefCell::default(), broken: true };
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_other_request(&OTHER, &Null).unwrap();
    builder.add_other_msg(&OTHER, &Null).unwrap();
    assert_eq!(builder.add_identity_proof(&device, ProofHash::SHA256), Err(ERROR_IN_DEVICE));
    builder.add_other_request(&OTHER, &Null).unwrap();
    builder.add_identity_proof(&secret(), ProofHash::SHA256).unwrap();
    let message = builder.finish().unwrap();
    let message = read(message);
    assert_eq!(message.other_msg_sequence.len(), 1);
    ProofVerifier::new(&secret()).verify_allow_no_pop_links(&message).unwrap();
}

/// Says of its MACs that they have another length.
struct OfLength(usize);

impl ProofMAC for OfLength {
    fn identifier(&self) -> &str {
        IDENTIFIER
    }

    fn mac_out(
        &self,
        input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        secret().mac_out(input, out)?;
        Ok(self.0)
    }
}

/// Says that it has written a MAC, and has not: what it has written, if `past` the MAC, is after it.
struct WritesNothing {
    past: bool,
}

impl ProofMAC for WritesNothing {
    fn identifier(&self) -> &str {
        IDENTIFIER
    }

    fn mac_out(
        &self,
        _input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        if self.past {
            out[32..].fill(0xA5);
        }
        Ok(32)
    }
}

/// Nothing is made with the zeros that such a device leaves, and a witness of zeros, which needs no
/// secret, is not verified with them.
#[test]
fn a_device_that_gives_no_mac() {
    let no_mac = |error: CMCError| {
        matches!(error, CMCError::CMS(CMSError::PKIX(PKIXError::MAC(MACError::GenericError(_)))))
    };
    for past in [false, true] {
        let device = WritesNothing { past };
        let mut scratch = [0; POP_LINK_SCRATCH_LEN];
        let link = PopLink::from_rng(&device, &HASH, &mut rng(), &mut scratch);
        assert!(no_mac(link.map(drop).unwrap_err()));
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_other_request(&OTHER, &Null).unwrap();
        let made = builder.add_identity_proof(&device, ProofHash::SHA256);
        assert!(no_mac(made.unwrap_err()));

        let zeros = identity(ID_SHA256, ID_HMAC_WITH_SHA256, &[0; 32]);
        let request = [tlv(0xA2, &[&[2, 1, 1], &der(&OTHER), &[5, 0]])];
        let message = raw_message(&[typed(2, &zeros)], &request);
        let verifier = ProofVerifier::new(&device);
        let result = verifier.verify_allow_no_pop_links(&read(&message)).map(drop);
        assert!(no_mac(result.unwrap_err()));
    }
}

/// A MAC that is not whole is an error where it is made and where it is compared, and not a witness
/// that anyone could find.
#[test]
fn a_device_that_gives_part_of_a_mac() {
    let wrong_length = |error: CMCError| {
        matches!(error, CMCError::CMS(CMSError::PKIX(PKIXError::MAC(MACError::InvalidLength(_)))))
    };
    let empty = identity(ID_SHA256, ID_HMAC_WITH_SHA256, &[]);
    let request = [tlv(0xA2, &[&[2, 1, 1], &der(&OTHER), &[5, 0]])];
    let empty = raw_message(&[typed(2, &empty)], &request);
    for len in [0, 1, 16, 31, 33, 48, 64, 65, usize::MAX] {
        let device = OfLength(len);
        let mut scratch = [0; POP_LINK_SCRATCH_LEN];
        for algorithms in [HASH, HASH.with_pbkdf2(100)] {
            let link = PopLink::from_rng(&device, &algorithms, &mut rng(), &mut scratch);
            assert!(wrong_length(link.map(drop).unwrap_err()), "{len}");
        }
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_other_request(&OTHER, &Null).unwrap();
        assert!(wrong_length(builder.add_identity_proof(&device, ProofHash::SHA256).unwrap_err()));
        assert_eq!(read(builder.finish().unwrap()).control_sequence.len(), 0);
        let verifier = ProofVerifier::new(&device);
        let result = verifier.verify_allow_no_pop_links(&read(&empty)).map(drop);
        assert!(wrong_length(result.unwrap_err()));
    }
    let device = OfLength(32);
    PopLink::from_rng(&device, &HASH, &mut rng(), &mut [0; POP_LINK_SCRATCH_LEN]).unwrap();
}

/// What a device is asked for to verify PBKDF2 with HMAC-SHA-1: the `prf` names it.
#[test]
fn a_device_is_told_of_sha1_in_pbkdf2() {
    struct Asked(RefCell<Vec<OID<'static>>>);
    impl ProofMAC for Asked {
        fn identifier(&self) -> &str {
            IDENTIFIER
        }
        fn mac_out(
            &self,
            input: &ProofMACInput<'_>,
            _: &mut [u8; MAX_MAC_LEN],
        ) -> Result<usize, CMCError> {
            // Nor does the library make one that it verifies.
            assert!(secret().mac_out(input, &mut [0; MAX_MAC_LEN]).is_err());
            Err(ERROR_IN_DEVICE)
        }
        fn verify(&self, input: &ProofMACInput<'_>, witness: &[u8]) -> Result<bool, CMCError> {
            let ProofKeyDerivation::PBKDF2 { prf, .. } = &input.key_derivation else { panic!() };
            self.0.borrow_mut().push(prf.clone());
            assert!(matches!(ProofMAC::mac_out(self, input, &mut [0; 64]), Err(ERROR_IN_DEVICE)));
            secret().verify(input, witness)
        }
    }
    let key = pbkdf2::<SHA1>(SECRET, &SALT, 200, 32);
    let message = linked_by_pbkdf2(&pbkdf2_params(Some(32), None), &key);
    let device = Asked(RefCell::default());
    let verifier = ProofVerifier::new(&device).allow_pbkdf2_with_sha1();
    assert_eq!(verifier.verify_pop_links(&read(&message)), Ok(()));
    assert_eq!(*device.0.borrow(), [ID_HMAC_WITH_SHA1]);
}

/// Octets out, MACs in, with no implementation of the trait.
#[test]
fn proofs_made_elsewhere_are_put_in() {
    let random = [7; 64];
    let mac = proof::<SHA256>(SECRET, &random);
    let witness = PopLinkWitnessV2 {
        key_gen_algorithm: AlgorithmIdentifier::new(ID_SHA256),
        mac_algorithm: hmac_identifier(ID_HMAC_WITH_SHA256),
        witness: OctetString::new(&mac),
    };
    let request = pkcs10(&Key::new(), Some(&witness));
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_control(&PopLinkRandom(OctetString::new(&random))).unwrap();
    builder.add_control(&Identification(UTF8String::new(IDENTIFIER))).unwrap();
    builder.add_certification_request(&CertificationRequest::from_der(&request).unwrap()).unwrap();
    let sequence = builder.req_sequence().unwrap();
    let mut out = vec![0xFF; sequence.len() + 1];
    assert_eq!(builder.req_sequence_out(&mut out), Ok(sequence.len()));
    assert_eq!(out, [&sequence[..], &[0]].concat());
    let short = &mut out[..sequence.len() - 1];
    assert!(matches!(builder.req_sequence_out(short), Err(CMCError::ASN1(_))));
    assert!(short.iter().all(|octet| *octet == 0));
    let mac = proof::<SHA256>(&with_identifier(), &sequence);
    builder.add_control(&identity(ID_SHA256, ID_HMAC_WITH_SHA256, &mac)).unwrap();
    // The proof made by hand closes the sequence too.
    assert!(builder.add_other_request(&OTHER, &Null).is_err());
    let message = builder.finish().unwrap();
    assert_eq!(read(message).req_sequence.raw, sequence);
    verify(message, &secret()).unwrap();
}

#[test]
fn what_the_errors_say() {
    let id = BodyPartID(7);
    for (error, number, fail_info, text) in [
        (
            CMCError::NoIdentityProof,
            None,
            CMCFailInfo::BAD_IDENTITY,
            "the message has no identity proof",
        ),
        (
            CMCError::NoCertificationRequest,
            None,
            CMCFailInfo::BAD_REQUEST,
            "the message has no certification request",
        ),
        (
            CMCError::IdentityProofRefused,
            None,
            CMCFailInfo::BAD_IDENTITY,
            "the identity proof is of another shared secret, or the requests were changed",
        ),
        (
            CMCError::IdentityProofAlgorithm(id),
            Some(id),
            CMCFailInfo::BAD_IDENTITY,
            "the algorithm of the identity proof in control 7 is not accepted",
        ),
        (
            CMCError::PopLinkAlgorithm(id),
            Some(id),
            CMCFailInfo::BAD_ALG,
            "the algorithm of the POP link witness of request 7 is not accepted",
        ),
        (
            CMCError::NoPopLinkRandom,
            None,
            CMCFailInfo::POP_FAILED,
            "the message has no POP link random",
        ),
        (
            CMCError::MissingPopLinkWitness(id),
            Some(id),
            CMCFailInfo::POP_FAILED,
            "request 7 has no POP link witness",
        ),
        (
            CMCError::PopLinkWitnessNotCovered(id),
            Some(id),
            CMCFailInfo::POP_FAILED,
            "the proof of possession of request 7 is not over its POP link witness",
        ),
        (
            CMCError::PopLinkWitnessRefused(id),
            Some(id),
            CMCFailInfo::POP_FAILED,
            "the POP link witness of request 7 is of another shared secret or random, or its key \
             was made otherwise",
        ),
    ] {
        assert_eq!(error.body_part_id(), number);
        assert_eq!(error.fail_info(), Some(fail_info));
        assert_eq!(error.to_string(), text);
    }
    assert_eq!(CMCError::IdentificationMismatch.fail_info(), Some(CMCFailInfo::BAD_IDENTITY));
}

#[test]
fn debug_shows_no_secret() {
    let secret = secret();
    let message = whole(&secret, &HASH, ProofHash::SHA256);
    let message = read(&message);
    let verifier = ProofVerifier::new(&secret).with_hashes(&[ProofHash::SHA256]);
    assert_eq!(
        format!("{verifier:?}"),
        "ProofVerifier { hashes: [SHA256], version_1: false, pbkdf2_with_sha1: false, \
         identifier_in_pop_link_key: false, .. }"
    );
    let proved = format!("{:?}", verifier.verify(&message).unwrap());
    assert!(proved.starts_with("ProvedRequest { identifier: \"client-17 \u{e9}\""), "{proved}");
}
