//! RFC 10002 Section 6.7, possession shown by decrypting, both round trips: for RSAKey, ECDH,
//! X25519, X448 and ML-KEM keys, in software and behind a stand-in for a device, over enveloped
//! and authenticated-enveloped data; what either side refuses; and the values against HMAC
//! written out here, Python's `hmac`, OpenSSL and bc-java.
#![cfg(all(
    feature = "mac",
    feature = "ecdsa",
    feature = "ecdh",
    feature = "rsa",
    feature = "mlkem",
    feature = "std"
))]

use super::cmc_cms_common;
use super::scratch_common;

use std::cell::Cell;
use std::process::Command;
use std::slice::from_ref;

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, KeyStrength, MACGenerationKey};
use bouncycastle_core::traits::{HashAlgParams, HashOneShot, KeyPairGenerator};
use bouncycastle_core_test_framework::{FailingRNG, ShortRNG};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::x448::{X448, X448PrivateKey, X448PublicKey};
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey, X25519PublicKey};
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey, RSAKEMPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, Int, Null, OID, OctetString, SequenceOf, SliceReader, decode_from_slice,
    encode_to_vec, oid as new_oid,
};
use bouncycastle_pkix::cmc::{
    BodyPartID, BodyPartReference, CMCError, CMCFailInfo, CMCStatus, CMCStatusInfoV2, Control,
    DecryptedPOP, EncryptedPOP, LraPopWitness, OpenedPopChallenge, OtherInfoV2, OwnRequest,
    PKIData, PKIDataBuilder, PKIResponse, PKIResponseBuilder, POP_LINK_SCRATCH_LEN, POP_VALUE_LEN,
    PopAnswers, PopChallenge, PopLink, PopLinkAlgorithms, PopLinkWitnessV2, ProofHash,
    ProofVerifier, ProvedPossession, SharedSecret, TaggedRequest, TransactionId, oid,
};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder, RecipientIdentifier,
    RecipientInfo, SignerIdentifier, oid as cms_oid,
};
use bouncycastle_pkix::crmf::{
    CertReqMsgBuilder, CertTemplate, POPOPrivKey, ProofOfPossession, SubsequentMessage,
};
use bouncycastle_pkix::operator::aes::{AES_GCMOutputEncryptor, AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::ecdh::ECDHKeyWrapper;
use bouncycastle_pkix::operator::kem::{
    KEM_AESKeyUnwrapper, KEM_AESKeyWrapper, KEMKDF, KEMPrivateKey,
};
use bouncycastle_pkix::operator::key_agree::{
    KeyAgreeKDF, KeyAgreePrivateKey, KeyAgreeRecipientKeyUnwrapper,
};
use bouncycastle_pkix::operator::mac::{ID_HMAC_WITH_SHA1, ID_HMAC_WITH_SHA256};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA256, ID_SHA384, ID_SHA512};
use bouncycastle_pkix::operator::rsa_oaep::{
    KeyTransportPrivateKey, RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper, RSA_OAEPParameters,
};
use bouncycastle_pkix::operator::xdh::{XDH_HKDF, XDHKeyWrapper};
use bouncycastle_pkix::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
use bouncycastle_pkix::pkcs::{
    AttributesBuilder, CertificationRequest, CertificationRequestBuilder, PrivateKeyInfo,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, ExtensionsBuilder, NameBuilder,
    SubjectPublicKeyInfo,
};
use bouncycastle_pqc::mlkem::{MLKEM768PrivateKey, MLKEM768PublicKey};
use bouncycastle_rng::DefaultRNG;

use cmc_cms_common::der;
use scratch_common::ScratchDir;

const ID_HMAC_WITH_SHA512: OID<'static> = new_oid!("1.2.840.113549.2.11");

/// A `PKIData` with a PKCS #10 request without a signature for an X25519 key, and with the key of
/// 32 octets 0x42 over it: the value, its hash, and the proof.
const PYTHON_MESSAGE: &str = concat!(
    "307c30003074a072020101306d30440201003011310f300d06035504030c06636c69656e74302a300506",
    "032b656e0321000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20a00030",
    "0c06082b0601050507060205000317000414b7e239352710e19241442727921c3d3d856559bc30003000",
);
const PYTHON_VALUE: &str = "628e4fcdb6143d741f20f6af608fe6d66ec81d714a668a81f5bdf077e170909e";
const PYTHON_WITNESS: &str = "84aaa5145642a2b104e128afdc2468a3f6a7a1e88ab3f595601f57564059de36";
const PYTHON_PROOF: &str = "5e7d81c40f92d2c22dfc772f5b100a0ac6cd05c361630187d5c6c93aef54a39f";

fn rng() -> DefaultRNG {
    DefaultRNG::default()
}

// The second computation.

fn hmac<H: HashOneShot + HashAlgParams + Default>(key: &[u8], message: &[u8]) -> Vec<u8> {
    assert!(key.len() <= H::BLOCK_LEN);
    let mut block = key.to_vec();
    block.resize(H::BLOCK_LEN, 0);
    let pad = |with: u8, then: &[u8]| {
        let mut input: Vec<u8> = block.iter().map(|octet| octet ^ with).collect();
        input.extend(then);
        H::hash(&input)
    };
    pad(0x5C, &pad(0x36, message))
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let value = parts.concat();
    let mut out = vec![tag];
    match value.len() {
        len @ 0..=0x7F => out.push(len as u8),
        len @ 0x80..=0xFF => out.extend([0x81, len as u8]),
        len => {
            out.push(0x82);
            out.extend((len as u16).to_be_bytes());
        }
    }
    out.extend(value);
    out
}

// Keys that decrypt.

/// A key pair that cannot sign, and a stand-in for the device that holds the private key: it is
/// asked through the decryption traits, and counts how often.
trait Subject {
    fn spki(&self) -> Vec<u8>;
    /// `value` encrypted to the key in `spki`, as a server does it.
    fn encrypt(
        spki: &SubjectPublicKeyInfo<'_>,
        rids: &[RecipientIdentifier<'_>],
        value: &[u8],
        kind: Kind,
    ) -> Vec<u8>;
    fn open<'c, 'a>(
        &self,
        pop: &'c EncryptedPOP<'a>,
        own: OwnRequest<'_, '_>,
    ) -> Result<OpenedPopChallenge<'c, 'a>, CMCError>;
    /// The choice of a CRMF request's proof of possession.
    fn pop() -> ProofOfPossession<'static>;
}

/// The content and its type.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Enveloped,
    AuthEnveloped,
    OtherContent,
    OtherAuthContent,
}

fn subsequent() -> POPOPrivKey<'static> {
    POPOPrivKey::SubsequentMessage(SubsequentMessage::challengeResp)
}

/// A private key that the client has no octets of.
struct Device<K> {
    inside: K,
    asked: Cell<usize>,
}

impl<K> Device<K> {
    fn new(inside: K) -> Self {
        Device { inside, asked: Cell::new(0) }
    }

    fn asked(&self) -> &K {
        self.asked.set(self.asked.get() + 1);
        &self.inside
    }
}

impl<K: KeyTransportPrivateKey> KeyTransportPrivateKey for Device<K> {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn recover_key_out(
        &self,
        parameters: &RSA_OAEPParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.asked().recover_key_out(parameters, encrypted, key)
    }
}

impl<K: KeyAgreePrivateKey> KeyAgreePrivateKey for Device<K> {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        self.asked().derive_kek_out(originator, kdf, kek)
    }
}

impl<K: KEMPrivateKey> KEMPrivateKey for Device<K> {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.kem_algorithm()
    }

    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        self.asked().derive_kek_out(ct, kdf, kek)
    }
}

macro_rules! subject {
    ($name:ident, $sk:ty, $pk:ty, $add:ident, |$key:ident| $wrapper:expr, $unwrapper:ident, $pop:ident) => {
        struct $name {
            spki: Vec<u8>,
            device: Device<$sk>,
        }

        impl $name {
            fn new() -> Self {
                let (pk, sk) = <$sk>::generate(&mut rng()).unwrap();
                Self::of(&pk, sk)
            }

            fn of(pk: &$pk, sk: $sk) -> Self {
                let mut scratch = Vec::new();
                let spki = encode_to_vec(&pk.to_spki_vec_backed(&mut scratch).unwrap()).unwrap();
                $name { spki, device: Device::new(sk) }
            }
        }

        impl Subject for $name {
            fn spki(&self) -> Vec<u8> {
                self.spki.clone()
            }

            fn encrypt(
                spki: &SubjectPublicKeyInfo<'_>,
                rids: &[RecipientIdentifier<'_>],
                value: &[u8],
                kind: Kind,
            ) -> Vec<u8> {
                let $key = <$pk>::from_spki(spki).unwrap();
                let wrapper = $wrapper;
                let (mut rng, mut scratch) = (rng(), Vec::new());
                if matches!(kind, Kind::AuthEnveloped | Kind::OtherAuthContent) {
                    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
                    let mut builder =
                        AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor);
                    if kind == Kind::OtherAuthContent {
                        builder = builder.with_content_type(cms_oid::ID_SIGNED_DATA);
                    }
                    for rid in rids {
                        builder.$add(rid, &wrapper, &mut rng).unwrap();
                    }
                    return builder.finish(value).unwrap();
                }
                let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
                let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor);
                if kind == Kind::OtherContent {
                    builder = builder.with_content_type(cms_oid::ID_SIGNED_DATA);
                }
                for rid in rids {
                    builder.$add(rid, &wrapper, &mut rng).unwrap();
                }
                builder.finish(value).unwrap()
            }

            fn open<'c, 'a>(
                &self,
                pop: &'c EncryptedPOP<'a>,
                own: OwnRequest<'_, '_>,
            ) -> Result<OpenedPopChallenge<'c, 'a>, CMCError> {
                pop.open(own, &$unwrapper::new(&self.device), &mut [0; 8192])
            }

            fn pop() -> ProofOfPossession<'static> {
                ProofOfPossession::$pop(subsequent())
            }
        }
    };
}

subject!(
    RSAKey,
    RSAKEMPrivateKey<RSA2048>,
    RSAKEMPublicKey<RSA2048>,
    add_key_trans_recipient,
    |key| RSA_OAEPKeyWrapper::<RSA2048, SHA256>::new(&key),
    RSA_OAEPKeyUnwrapper,
    KeyEncipherment
);
subject!(
    EC,
    ECCDHPrivateKey<P256>,
    ECCDHPublicKey<P256>,
    add_key_agree_recipient,
    |key| ECDHKeyWrapper::<P256, SHA256, 16>::new(&key),
    KeyAgreeRecipientKeyUnwrapper,
    KeyAgreement
);
subject!(
    X25,
    X25519PrivateKey,
    X25519PublicKey,
    add_key_agree_recipient,
    |key| XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 16>::new(&key),
    KeyAgreeRecipientKeyUnwrapper,
    KeyAgreement
);
subject!(
    X4,
    X448PrivateKey,
    X448PublicKey,
    add_key_agree_recipient,
    |key| XDHKeyWrapper::<X448, XDH_HKDF<SHA512>, 32>::new(&key),
    KeyAgreeRecipientKeyUnwrapper,
    KeyAgreement
);
subject!(
    MLKEMKey,
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
    add_kem_recipient,
    |key| KEM_AESKeyWrapper::<_, SHA256, 32>::new(&key),
    KEM_AESKeyUnwrapper,
    KeyEncipherment
);

fn spki(octets: &[u8]) -> SubjectPublicKeyInfo<'_> {
    decode_from_slice(octets, &Config::DER).unwrap()
}

// Requests.

fn pkcs10(octets: &[u8], cn: &str, identifier: Option<&[u8]>) -> Vec<u8> {
    let (mut name, mut extensions, mut attributes) = (Vec::new(), Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name(cn).finish().unwrap();
    let mut request = CertificationRequestBuilder::new(name, spki(octets));
    if let Some(identifier) = identifier {
        let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions)
            .with_subject_key_identifier(identifier)
            .finish()
            .unwrap();
        request = request.with_extension_request_vec_backed(&extensions, &mut attributes).unwrap();
    }
    request.finish_without_signature().unwrap()
}

fn crmf(octets: &[u8], id: u8, identifier: Option<&[u8]>, pop: ProofOfPossession<'_>) -> Vec<u8> {
    let (mut name, mut extensions) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name("client").finish().unwrap();
    let mut template = CertTemplate::new().with_public_key(spki(octets)).with_subject(name);
    if let Some(identifier) = identifier {
        template.extensions = Some(
            ExtensionsBuilder::new_vec_backed(&mut extensions)
                .with_subject_key_identifier(identifier)
                .finish()
                .unwrap(),
        );
    }
    CertReqMsgBuilder::new(Int::new(&[id]).unwrap(), template).encode(Some(pop)).unwrap()
}

/// A message of the PKCS #10 `requests`, numbered from 1, and the CRMF ones.
fn message(requests: &[&[u8]], crmf: &[&[u8]]) -> Vec<u8> {
    cmc_cms_common::pki_data(requests, crmf)
}

fn read(message: &[u8]) -> PKIData<'_> {
    PKIData::from_der(message).unwrap()
}

/// The one answer in `message` to `challenge`.
fn verify<'r, 'a>(
    challenge: &PopChallenge<'r, 'a>,
    message: &PKIData<'_>,
) -> Result<ProvedPossession<'r, 'a>, CMCError> {
    PopAnswers::read(message)?.verify(challenge)
}

/// The response with the challenge about request `id` of `first`, with `kind` of encryption.
fn respond<S: Subject>(challenge: &PopChallenge<'_, '_>, kind: Kind) -> Vec<u8> {
    let rid = challenge.recipient_identifier().unwrap();
    let cms = S::encrypt(challenge.subject_public_key_info(), &[rid], challenge.value(), kind);
    let cms = ContentInfo::from_ber(&cms, &mut []).unwrap();
    let mut scratch = Vec::new();
    let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
    builder.add_pop_challenge(challenge, &cms).unwrap();
    builder.finish().unwrap().to_vec()
}

fn encrypted(response: &[u8]) -> EncryptedPOP<'_> {
    let response = PKIResponse::from_der(response).unwrap();
    response.control::<EncryptedPOP<'_>>().unwrap().unwrap()
}

fn answer(opened: &OpenedPopChallenge<'_, '_>) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_pop_answers(from_ref(opened)).unwrap();
    builder.finish().unwrap().to_vec()
}

/// An `EncryptedPOP` of these parts, as another server might write it.
fn encrypted_pop(
    request: &[u8],
    cms: &[u8],
    pop: &[u8],
    witness_alg: &[u8],
    witness: &[u8],
) -> Vec<u8> {
    tlv(0x30, &[request, cms, pop, witness_alg, &tlv(0x04, &[witness])])
}

fn hash_id(algorithm: OID<'_>) -> Vec<u8> {
    der(&AlgorithmIdentifier::new(algorithm))
}

fn hmac_id(algorithm: OID<'_>) -> Vec<u8> {
    der(&AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) })
}

fn request_of<'a>(message: &PKIData<'a>, id: u32) -> &'a [u8] {
    message.request_as_received(BodyPartID(id)).unwrap().unwrap().raw
}

// Two round trips.

/// Every form of request and encryption for a key, with the value kept and derived.
fn round_trips<S: Subject>(subject: &S, asked: &Cell<usize>) {
    let octets = subject.spki();
    let server = KeyMaterial::<32>::from_rng_as_type(&mut rng(), 32, KeyType::MACKey).unwrap();
    let server = HMACKey::<SHA256>::from_key_material(&server).unwrap();
    for identifier in [None, Some(b"the key's name".as_slice())] {
        let p10 = pkcs10(&octets, "client", identifier);
        assert!(CertificationRequest::from_der(&p10).unwrap().is_without_signature());
        for first in
            [message(&[&p10], &[]), message(&[], &[&crmf(&octets, 1, identifier, S::pop())])]
        {
            for kind in [Kind::Enveloped, Kind::AuthEnveloped] {
                // The server, which keeps the value or nothing.
                let sent = read(&first);
                let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
                let hash = ProofHash::SHA256;
                let challenge = match kind {
                    Kind::Enveloped => PopChallenge::from_rng(&request, hash, &mut rng()),
                    _ => PopChallenge::derived(&request, hash, &server),
                }
                .unwrap();
                match (identifier, challenge.recipient_identifier().unwrap()) {
                    (Some(name), SignerIdentifier::SubjectKeyIdentifier(rid)) => {
                        assert_eq!(rid.as_bytes(), name)
                    }
                    (None, SignerIdentifier::IssuerAndSerialNumber(rid)) => {
                        assert_eq!(der(&rid), [0x30, 5, 0x30, 0, 2, 1, 1])
                    }
                    (_, other) => panic!("{other:?}"),
                }
                let response = respond::<S>(&challenge, kind);
                let kept = challenge.value().to_vec();

                // The client.
                let read_response = PKIResponse::from_der(&response).unwrap();
                let (_, status) =
                    read_response.controls::<CMCStatusInfoV2<'_>>().unwrap().next().unwrap();
                assert_eq!(status.cmc_status, CMCStatus::FAILED);
                let pop_required = OtherInfoV2::failInfo(CMCFailInfo::POP_REQUIRED);
                assert_eq!(status.other_info, Some(pop_required));
                assert_eq!(status.body_list.iter().count(), 1);
                let pop = encrypted(&response);
                assert_eq!(pop.request.raw, request.raw);
                assert_eq!(pop.witness.as_bytes(), SHA256::hash(&kept));
                let before = asked.get();
                let opened = subject.open(&pop, OwnRequest::SentIn(&sent)).unwrap();
                assert_eq!(asked.get(), before + 1);
                let second = answer(&opened);

                // The server again.
                let second = read(&second);
                let challenge = match kind {
                    Kind::Enveloped => PopChallenge::from_kept_value(&request, hash, &kept),
                    _ => PopChallenge::derived(&request, hash, &server),
                }
                .unwrap();
                assert_eq!(challenge.value(), kept);
                let proved = verify(&challenge, &second).unwrap();
                assert_eq!(proved.body_part_id(), BodyPartID(1));
                let (_, pop) = second.controls::<DecryptedPOP<'_>>().unwrap().next().unwrap();
                assert!(pop.the_pop_matches(&hmac::<SHA256>(&kept, request.raw)));
                assert_eq!(pop.the_pop_alg_id.algorithm, ID_HMAC_WITH_SHA256);
            }
        }
    }
}

#[test]
fn an_rsa_key() {
    let key = RSAKey::new();
    round_trips(&key, &key.device.asked);
}

#[test]
fn an_ec_key() {
    let key = EC::new();
    round_trips(&key, &key.device.asked);
}

#[test]
fn an_x25519_key_and_an_x448_key() {
    let key = X25::new();
    round_trips(&key, &key.device.asked);
    let key = X4::new();
    round_trips(&key, &key.device.asked);
}

#[test]
fn an_ml_kem_key() {
    let key = MLKEMKey::new();
    round_trips(&key, &key.device.asked);
}

#[test]
fn each_hash() {
    fn with<H: HashOneShot + HashAlgParams + Default>(key: &X25, hash: ProofHash) {
        let first = message(&[&pkcs10(&key.spki, "client", None)], &[]);
        let sent = read(&first);
        let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
        for len in [POP_VALUE_LEN, 64] {
            let value: Vec<u8> = (1..=len as u8).collect();
            let challenge = PopChallenge::from_kept_value(&request, hash, &value).unwrap();
            let response = respond::<X25>(&challenge, Kind::Enveloped);
            let pop = encrypted(&response);
            assert_eq!(pop.witness.as_bytes(), H::hash(&value));
            let second = answer(&key.open(&pop, OwnRequest::SentIn(&sent)).unwrap());
            verify(&challenge, &read(&second)).unwrap();
            let (_, pop) = read(&second).controls::<DecryptedPOP<'_>>().unwrap().next().unwrap();
            assert_eq!(pop.the_pop.as_bytes(), hmac::<H>(&value, request.raw));
        }
    }
    let key = X25::new();
    with::<SHA224>(&key, ProofHash::SHA224);
    with::<SHA256>(&key, ProofHash::SHA256);
    with::<SHA384>(&key, ProofHash::SHA384);
    with::<SHA512>(&key, ProofHash::SHA512);
    with::<SHA3_512>(&key, ProofHash::SHA3_512);
}

/// "only the first 64 bytes of the POP Proof Value is used as the secret", while the witness is
/// the hash of all of it. HMAC over SHA-384 and SHA-512 has a block of 128 octets and would take
/// up to that many; they too get 64.
#[test]
fn a_longer_value_of_another_server() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "client", None)], &[]);
    let sent = read(&first);
    let request = request_of(&sent, 1);
    let rid = [SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"any"))];
    let open = |len: usize, hash, mac, witness: fn(&[u8]) -> Vec<u8>| {
        let value: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x5A).collect();
        let cms = X25::encrypt(&spki(&key.spki), &rid, &value, Kind::Enveloped);
        let pop = encrypted_pop(request, &cms, &hmac_id(mac), &hash_id(hash), &witness(&value));
        let pop = encrypted_pop_read(&pop);
        let opened = key.open(&pop, OwnRequest::SentIn(&sent))?;
        let second = answer(&opened);
        let (_, pop) = read(&second).controls::<DecryptedPOP<'_>>().unwrap().next().unwrap();
        Ok::<_, CMCError>((value, pop.the_pop.as_bytes().to_vec()))
    };
    for len in [16, 32, 63, 64, 65, 100, 128, 129, 200, 255] {
        let (value, mac) = open(len, ID_SHA256, ID_HMAC_WITH_SHA256, SHA256::hash).unwrap();
        assert_eq!(mac, hmac::<SHA256>(&value[..len.min(64)], request));
        let (value, mac) = open(len, ID_SHA512, ID_HMAC_WITH_SHA512, SHA512::hash).unwrap();
        assert_eq!(mac, hmac::<SHA512>(&value[..len.min(64)], request));
        // The two need not be of one hash.
        let (value, mac) = open(len, ID_SHA384, ID_HMAC_WITH_SHA256, SHA384::hash).unwrap();
        assert_eq!(mac, hmac::<SHA256>(&value[..len.min(64)], request));
    }
    for len in [1, 15, 256, 300] {
        let refused = open(len, ID_SHA256, ID_HMAC_WITH_SHA256, SHA256::hash);
        assert_eq!(refused.err(), Some(CMCError::ChallengeRefused(BodyPartID(1))), "{len}");
    }
}

fn encrypted_pop_read(octets: &[u8]) -> EncryptedPOP<'_> {
    decode_from_slice(octets, &Config::DER).unwrap()
}

/// The witness, the proof and a derived value of fixed inputs, from Python's `hashlib` and `hmac`.
#[test]
fn the_values_are_what_python_computes() {
    let first = hex::decode(PYTHON_MESSAGE).unwrap();
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let mut key = KeyMaterial::<32>::new();
    key.set_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
    let key = HMACKey::<SHA256>::from_key_material(&key).unwrap();
    let challenge = PopChallenge::derived(&request, ProofHash::SHA256, &key).unwrap();
    assert_eq!(hex::encode(challenge.value()), PYTHON_VALUE);
    let response = respond::<X25>(&challenge, Kind::Enveloped);
    let pop = encrypted(&response);
    assert_eq!(hex::encode(pop.witness.as_bytes()), PYTHON_WITNESS);
    // The identifiers to the octet: the hash's without parameters, and the HMAC's with a NULL.
    let sha256 = [0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
    assert_eq!(der(&pop.witness_alg_id), sha256);
    let hmac_sha256 = [0x30, 12, 6, 8, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 2, 9, 5, 0];
    assert_eq!(der(&pop.the_pop_alg_id), hmac_sha256);
    let proof = hex::decode(PYTHON_PROOF).unwrap();
    verify(&challenge, &read(&raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &[request.raw]))).unwrap();
}

/// A message of `requests` with a `DecryptedPOP` for request `id`.
fn raw_answer(id: u8, proof: &[u8], mac: OID<'_>, requests: &[&[u8]]) -> Vec<u8> {
    raw_message(&[decrypted_pop(90, id, proof, mac)], requests)
}

fn decrypted_pop(number: u8, id: u8, proof: &[u8], mac: OID<'_>) -> Vec<u8> {
    let value = tlv(0x30, &[&[2, 1, id], &hmac_id(mac), &tlv(0x04, &[proof])]);
    tlv(0x30, &[&[2, 1, number], &der(&oid::ID_CMC_DECRYPTED_POP), &tlv(0x31, &[&value])])
}

fn raw_message(controls: &[Vec<u8>], requests: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &[&tlv(0x30, &[&controls.concat()]), &tlv(0x30, requests), &[0x30, 0], &[0x30, 0]])
}

// What the server refuses.

/// A proof for request A with request B in its place, of another key, subject, extension or
/// number: each of them is refused, whoever computed the proof.
#[test]
fn a_proof_is_for_the_request_that_was_challenged() {
    let (key, other) = (X25::new(), X25::new());
    let p10 = pkcs10(&key.spki, "client", None);
    let first = message(&[&p10], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let changed = || Some(CMCError::ChallengedRequestChanged(BodyPartID(1)));
    let proof = hmac::<SHA256>(challenge.value(), request.raw);
    let good = raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &[request.raw]);
    assert_eq!(verify(&challenge, &read(&good)).unwrap().body_part_id(), BodyPartID(1));

    for substitute in [
        pkcs10(&other.spki, "client", None),
        pkcs10(&key.spki, "administrator", None),
        pkcs10(&key.spki, "client", Some(b"another")),
    ] {
        let substitute = message(&[&substitute], &[]);
        let substitute = read(&substitute);
        let b = request_of(&substitute, 1);
        // The client has the value, and makes the proof over either request.
        for over in [request.raw, b] {
            let proof = hmac::<SHA256>(challenge.value(), over);
            let bad = raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &[b]);
            assert_eq!(verify(&challenge, &read(&bad)).err(), changed());
        }
    }
    // The same request under another number, and none.
    let renumbered = message(&[&pkcs10(&other.spki, "x", None), &p10], &[]);
    let renumbered = read(&renumbered);
    let second = request_of(&renumbered, 2);
    for requests in [vec![second], vec![], vec![request_of(&renumbered, 1), second]] {
        let bad = raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &requests);
        assert_eq!(verify(&challenge, &read(&bad)).err(), changed());
    }
    // Beside another request it is still proved, for itself alone.
    let both = raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &[request.raw, second]);
    assert_eq!(verify(&challenge, &read(&both)).unwrap().body_part_id(), BodyPartID(1));
    // Two requests with the number: which one is meant is not chosen.
    let twice = raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &[request.raw, request.raw]);
    let twice = PKIData::from_ber_allow_any_body_part_id(&twice, &Config::DER).unwrap();
    let repeated = CMCError::RepeatedBodyPartID(BodyPartID(1));
    assert_eq!(verify(&challenge, &twice).err(), Some(repeated));
    assert_eq!(
        CMCError::ChallengedRequestChanged(BodyPartID(1)).fail_info(),
        Some(CMCFailInfo::POP_FAILED)
    );
}

#[test]
fn a_proof_that_is_not_one() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "client", None)], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let verify =
        |message: &[u8]| verify(&challenge, &read(message)).map(|proved| proved.body_part_id());
    let refused = || CMCError::DecryptedPOPRefused(BodyPartID(1));
    let proof = hmac::<SHA256>(challenge.value(), request.raw);

    for i in 0..proof.len() {
        let mut bad = proof.clone();
        bad[i] ^= 1;
        let bad = raw_answer(1, &bad, ID_HMAC_WITH_SHA256, &[request.raw]);
        assert_eq!(verify(&bad), Err(refused()));
    }
    // Part of it, none of it, more than it, the witness, a proof made with the witness, and
    // another value's.
    for bad in [
        &proof[..31],
        &proof[..1],
        &[],
        &[&proof[..], &[0]].concat(),
        &SHA256::hash(challenge.value()),
        &hmac::<SHA256>(&SHA256::hash(challenge.value()), request.raw),
        &hmac::<SHA256>(&[7; 32], request.raw),
    ] {
        let bad = raw_answer(1, bad, ID_HMAC_WITH_SHA256, &[request.raw]);
        assert_eq!(verify(&bad), Err(refused()));
    }
    // Under another algorithm than was asked for, if its own MAC or the right one.
    for (proof, mac) in [
        (hmac::<SHA512>(challenge.value(), request.raw), ID_HMAC_WITH_SHA512),
        (hmac::<SHA1>(challenge.value(), request.raw), ID_HMAC_WITH_SHA1),
        (proof.clone(), ID_HMAC_WITH_SHA512),
        (proof.clone(), ID_SHA256),
    ] {
        let bad = raw_answer(1, &proof, mac, &[request.raw]);
        assert_eq!(verify(&bad), Err(refused()));
    }
    assert_eq!(refused().fail_info(), Some(CMCFailInfo::POP_FAILED));

    let none = || CMCError::NoDecryptedPOP(BodyPartID(1));
    assert_eq!(verify(&raw_message(&[], &[request.raw])), Err(none()));
    let for_another = raw_answer(2, &proof, ID_HMAC_WITH_SHA256, &[request.raw]);
    assert_eq!(verify(&for_another), Err(none()));
    assert_eq!(none().fail_info(), Some(CMCFailInfo::POP_REQUIRED));
    // A right one among others, and two for the request, the first of them right.
    let (right, other) = (
        decrypted_pop(90, 1, &proof, ID_HMAC_WITH_SHA256),
        decrypted_pop(91, 2, &[0; 32], ID_HMAC_WITH_SHA256),
    );
    assert_eq!(verify(&raw_message(&[other, right.clone()], &[request.raw])), Ok(BodyPartID(1)));
    let wrong = decrypted_pop(91, 1, &[0; 32], ID_HMAC_WITH_SHA256);
    assert_eq!(
        verify(&raw_message(&[right, wrong], &[request.raw])),
        Err(CMCError::RepeatedControl(BodyPartID(91)))
    );
}

/// One challenge to a request: several requests in a message, each proved by itself.
#[test]
fn several_requests() {
    let (a, b) = (X25::new(), MLKEMKey::new());
    let first = message(&[&pkcs10(&a.spki, "a", None), &pkcs10(&b.spki, "b", Some(b"b"))], &[]);
    let sent = read(&first);
    let requests = [1, 2].map(|id| sent.request_as_received(BodyPartID(id)).unwrap().unwrap());
    let challenges = [&requests[0], &requests[1]]
        .map(|request| PopChallenge::from_rng(request, ProofHash::SHA256, &mut rng()).unwrap());

    let mut scratch = Vec::new();
    let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
    let cms = [
        X25::encrypt(
            challenges[0].subject_public_key_info(),
            &[challenges[0].recipient_identifier().unwrap()],
            challenges[0].value(),
            Kind::Enveloped,
        ),
        MLKEMKey::encrypt(
            challenges[1].subject_public_key_info(),
            &[challenges[1].recipient_identifier().unwrap()],
            challenges[1].value(),
            Kind::AuthEnveloped,
        ),
    ];
    for (challenge, cms) in challenges.iter().zip(&cms) {
        builder
            .add_pop_challenge(challenge, &ContentInfo::from_ber(cms, &mut []).unwrap())
            .unwrap();
    }
    let response = builder.finish().unwrap().to_vec();

    let response = PKIResponse::from_der(&response).unwrap();
    let pops: Vec<_> =
        response.controls::<EncryptedPOP<'_>>().unwrap().map(|(_, pop)| pop).collect();
    let own = OwnRequest::SentIn(&sent);
    let opened = [a.open(&pops[0], own).unwrap(), b.open(&pops[1], own).unwrap()];
    // A key does not open the other's.
    let refused = a.open(&pops[1], own).err();
    assert_eq!(refused, Some(CMCError::ChallengeRefused(BodyPartID(2))));

    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_pop_answers(&opened).unwrap();
    builder.add_control(&TransactionId(Int::new(&[9]).unwrap())).unwrap();
    let second = builder.finish().unwrap().to_vec();
    let second_len = second.len();
    let second = read(&second);
    assert_eq!(second.controls::<DecryptedPOP<'_>>().unwrap().count(), 2);
    for (challenge, id) in challenges.iter().zip([1, 2]) {
        assert_eq!(verify(challenge, &second).unwrap().body_part_id(), BodyPartID(id));
    }
    // With another part before them, whose number is a request's.
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_control(&TransactionId(Int::new(&[9]).unwrap())).unwrap();
    builder.add_pop_answers(&opened).unwrap();
    assert_eq!(builder.finish().err(), Some(CMCError::RepeatedBodyPartID(BodyPartID(1))));
    // In too little space for all of them nothing is added.
    for room in [10, 100, second_len / 2, second_len - 40] {
        let mut short = vec![0; room];
        let mut builder = PKIDataBuilder::new(&mut short);
        assert!(matches!(builder.add_pop_answers(&opened), Err(CMCError::ASN1(_))));
        assert_eq!(builder.finish().unwrap(), [0x30, 8, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0]);
    }

    // An RA tells its CA which it has verified.
    let proved = verify(&challenges[1], &second).unwrap();
    assert!(matches!(proved.request(), TaggedRequest::tcr(_)));
    let ids = [proved.body_part_id()];
    let witness =
        LraPopWitness { pki_data_bodyid: BodyPartID(5), body_ids: SequenceOf::from_slice(&ids) };
    assert_eq!(der(&witness), [0x30, 8, 2, 1, 5, 0x30, 3, 2, 1, 2]);
}

/// The answers in another order than the requests and the challenges, and what is refused before any
/// of them is verified.
#[test]
fn answers_in_any_order() {
    let key = X25::new();
    let p10s = ["a", "b", "c"].map(|name| pkcs10(&key.spki, name, None));
    let first = message(&[&p10s[0], &p10s[1], &p10s[2]], &[]);
    let sent = read(&first);
    let requests: Vec<_> = sent.requests_as_received().unwrap().map(|(_, one)| one).collect();
    let challenges: Vec<_> = requests
        .iter()
        .map(|request| PopChallenge::from_rng(request, ProofHash::SHA256, &mut rng()).unwrap())
        .collect();
    let raws: Vec<_> = requests.iter().map(|request| request.raw).collect();
    let answer = |number: u8, id: u8| {
        let i = usize::from(id) - 1;
        let proof = hmac::<SHA256>(challenges[i].value(), raws[i]);
        decrypted_pop(number, id, &proof, ID_HMAC_WITH_SHA256)
    };
    let orders = [[1, 2, 3], [1, 3, 2], [2, 1, 3], [2, 3, 1], [3, 1, 2], [3, 2, 1]];
    for answered in orders {
        let mut controls: Vec<_> = (90..).zip(answered).map(|(n, id)| answer(n, id)).collect();
        // A transaction identifier among them, whose value has another form.
        let transaction = [&[0x30, 18, 2, 1, 99][..], &[6, 8, 0x2B, 6, 1, 5, 5, 7, 7, 5]];
        controls.insert(1, [&transaction.concat()[..], &[0x31, 3, 2, 1, 5]].concat());
        for sent in orders {
            let message = raw_message(&controls, &sent.map(|id| raws[usize::from(id) - 1]));
            let message = read(&message);
            for asked in orders {
                let mut answers = PopAnswers::read(&message).unwrap();
                for id in asked.into_iter().chain(asked) {
                    let proved = answers.verify(&challenges[usize::from(id) - 1]).unwrap();
                    assert_eq!(proved.body_part_id(), BodyPartID(id.into()));
                }
            }
        }
    }
    // One that is missing leaves the others as they are.
    let message = raw_message(&[answer(90, 3), answer(91, 1)], &raws);
    let message = read(&message);
    let mut answers = PopAnswers::read(&message).unwrap();
    for _ in 0..2 {
        let results = [0, 1, 2].map(|i| answers.verify(&challenges[i]).err());
        assert_eq!(results, [None, Some(CMCError::NoDecryptedPOP(BodyPartID(2))), None]);
    }
    // Two for one request, in whichever order, whoever is asked about.
    for (ids, second) in [([1, 1, 2], 91), ([2, 1, 2], 92)] {
        let controls: Vec<_> = (90..).zip(ids).map(|(n, id)| answer(n, id)).collect();
        let message = raw_message(&controls, &raws);
        let refused = PopAnswers::read(&read(&message)).err();
        assert_eq!(refused, Some(CMCError::RepeatedControl(BodyPartID(second))));
    }
    let of_0 = raw_message(&[decrypted_pop(90, 0, &[0; 32], ID_HMAC_WITH_SHA256)], &raws);
    assert_eq!(PopAnswers::read(&read(&of_0)).err(), Some(CMCError::ReservedBodyPartID));
    let built = PKIData { control_sequence: SequenceOf::from_slice(&[]), ..sent.clone() };
    let refused = PopAnswers::read(&built).err();
    assert!(matches!(refused, Some(CMCError::CMS(CMSError::PKIX(PKIXError::NoSignedBytes)))));
}

/// Of as many answers as may be out of order, two for one request, wherever its number comes among
/// the others.
#[test]
fn a_repeat_among_many_answers() {
    let long = |tag: u8, value: &[u8]| {
        let len = u32::try_from(value.len()).unwrap().to_be_bytes();
        [&[tag, 0x83][..], &len[1..], value].concat()
    };
    let read_with = |repeated: Option<u16>| {
        let mut ids: Vec<u16> = (1..=4096).rev().collect();
        if let Some(id) = repeated {
            // In place of the answer for 1, the last.
            ids[4095] = id;
        }
        let controls: Vec<_> = (5000u16..)
            .zip(ids)
            .map(|(number, id)| {
                let integer = |n: u16| der(&BodyPartID(n.into()));
                let value = [&integer(id)[..], &hmac_id(ID_HMAC_WITH_SHA256), &[4, 1, 0]];
                let value = tlv(0x31, &[&tlv(0x30, &value)]);
                tlv(0x30, &[&integer(number), &der(&oid::ID_CMC_DECRYPTED_POP), &value])
            })
            .collect();
        let empty = [0x30, 0];
        let parts = [&long(0x30, &controls.concat())[..], &empty, &empty, &empty].concat();
        PopAnswers::read(&read(&long(0x30, &parts))).err()
    };
    assert_eq!(read_with(None), None);
    for id in [2, 2047, 2048, 2049, 3000, 4096] {
        assert_eq!(read_with(Some(id)), Some(CMCError::RepeatedControl(BodyPartID(9095))), "{id}");
    }
}

/// Appendix B.4 with an identity proof and a POP link: the answer's message has both again, and
/// ties who asks to who has the key.
#[test]
fn with_an_identity_proof() {
    let key = MLKEMKey::new();
    let secret = SharedSecret::new("client-17", b"a shared secret of the client").unwrap();
    let mut link = [0; POP_LINK_SCRATCH_LEN];
    let algorithms = PopLinkAlgorithms::new(ProofHash::SHA256);
    let link = PopLink::from_rng(&secret, &algorithms, &mut rng(), &mut link).unwrap();
    let (mut name, mut attributes) = (Vec::new(), Vec::new());
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name("client").finish().unwrap();
    let attributes = AttributesBuilder::new_vec_backed(&mut attributes)
        .with_value(PopLinkWitnessV2::ATTR_TYPE, link.witness())
        .finish()
        .unwrap();
    let p10 = CertificationRequestBuilder::new(name, spki(&key.spki)).with_attributes(attributes);
    let p10 = p10.finish_without_signature().unwrap();

    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_certification_request(&CertificationRequest::from_der(&p10).unwrap()).unwrap();
    builder.add_control(link.random()).unwrap();
    builder.add_identity_proof(&secret, ProofHash::SHA256).unwrap();
    let first = builder.finish().unwrap().to_vec();
    let sent = read(&first);
    ProofVerifier::new(&secret).verify(&sent).unwrap();
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let response = respond::<MLKEMKey>(&challenge, Kind::AuthEnveloped);
    let pop = encrypted(&response);
    let opened = [key.open(&pop, OwnRequest::SentIn(&sent)).unwrap()];

    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_pop_answers(&opened).unwrap();
    builder.add_control(link.random()).unwrap();
    builder.add_identity_proof(&secret, ProofHash::SHA256).unwrap();
    assert!(builder.add_pop_answers(&opened).is_err());
    let second = builder.finish().unwrap().to_vec();
    let second = read(&second);
    let proved = ProofVerifier::new(&secret).verify(&second).unwrap();
    assert_eq!(proved.identifier(), "client-17");
    verify(&challenge, &second).unwrap();

    // Without the random the link is half there.
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_pop_answers(&opened).unwrap();
    assert!(builder.finish().is_err());
}

/// A request in BER is challenged, sent back and answered in the octets it came in.
#[test]
fn a_request_in_ber() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "client", None)], &[]);
    let der = request_of(&read(&first), 1).to_vec();
    let ber = [&der[..1], &[0x84, 0, 0, 0, der[1] & 0x7F], &der[2..]].concat();
    assert!(der[1] < 0x80);
    let first = tlv(0x30, &[&[0x30, 0], &tlv(0x30, &[&ber]), &[0x30, 0], &[0x30, 0]]);
    let sent = PKIData::from_ber_with(&first, &Config::BER).unwrap();
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    assert_eq!(request.raw, ber);
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let response = respond::<X25>(&challenge, Kind::Enveloped);
    let response = PKIResponse::from_ber_with(&response, &Config::BER).unwrap();
    let pop = response.control::<EncryptedPOP<'_>>().unwrap().unwrap();
    let second = answer(&key.open(&pop, OwnRequest::SentIn(&sent)).unwrap());
    let second = PKIData::from_ber_with(&second, &Config::BER).unwrap();
    assert_eq!(request_of(&second, 1), ber);
    verify(&challenge, &second).unwrap();

    // The same request in DER has another MAC, and is not the one that was challenged.
    let proof = hmac::<SHA256>(challenge.value(), &ber);
    let changed = raw_answer(1, &proof, ID_HMAC_WITH_SHA256, &[&der]);
    let refused = CMCError::ChallengedRequestChanged(BodyPartID(1));
    assert_eq!(verify(&challenge, &read(&changed)).err(), Some(refused));
}

/// A device that writes the first `written` octets of a MAC and says that it wrote `said`.
struct FaultyMACKey {
    inside: HMACKey<SHA256>,
    written: usize,
    said: usize,
}

impl KeyStrength for FaultyMACKey {
    fn security_strength(&self) -> SecurityStrength {
        self.inside.security_strength()
    }
}

impl MACGenerationKey<32> for FaultyMACKey {
    type Generator<'k> = <HMACKey<SHA256> as MACGenerationKey<32>>::Generator<'k>;

    fn create_generator(&self) -> Self::Generator<'_> {
        self.inside.create_generator()
    }

    fn mac_out(&self, data: &[u8], out: &mut [u8; 32]) -> usize {
        let mac: [u8; 32] = self.inside.mac(data);
        out[..self.written].copy_from_slice(&mac[..self.written]);
        self.said
    }
}

/// A derived value is the same for a request and a key, and another for any other of them.
#[test]
fn a_derived_value() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "a", None), &pkcs10(&key.spki, "a", None)], &[]);
    let sent = read(&first);
    let requests = [1, 2].map(|id| sent.request_as_received(BodyPartID(id)).unwrap().unwrap());
    let server = |octet: u8, len: usize| {
        let mut key = KeyMaterial::<32>::new();
        key.set_bytes_as_type(&vec![octet; len], KeyType::MACKey).unwrap();
        HMACKey::<SHA256>::from_key_material_allow_weak(&key).unwrap()
    };
    let value = |request, key: &HMACKey<SHA256>| {
        PopChallenge::derived(request, ProofHash::SHA256, key).unwrap().value().to_vec()
    };
    let (x, y) = (server(1, 32), server(2, 32));
    assert_eq!(value(&requests[0], &x), hmac::<SHA256>(&[1; 32], requests[0].raw));
    assert_eq!(value(&requests[0], &x), value(&requests[0], &x));
    assert_ne!(value(&requests[0], &x), value(&requests[1], &x));
    assert_ne!(value(&requests[0], &x), value(&requests[0], &y));

    // After a change of key, an answer is verified under the one before it.
    let old = PopChallenge::derived(&requests[0], ProofHash::SHA256, &x).unwrap();
    let response = respond::<X25>(&old, Kind::Enveloped);
    let second = answer(&key.open(&encrypted(&response), OwnRequest::SentIn(&sent)).unwrap());
    let new = PopChallenge::derived(&requests[0], ProofHash::SHA256, &y).unwrap();
    let refused = CMCError::DecryptedPOPRefused(BodyPartID(1));
    assert_eq!(verify(&new, &read(&second)).err(), Some(refused));
    verify(&old, &read(&second)).unwrap();

    // A server that has kept nothing takes the request from the message with the answer: another
    // request in it has another value, and the client did not have that one.
    let stateless = |message: &[u8]| {
        let message = read(message);
        let request = message.request_as_received(BodyPartID(1)).unwrap().unwrap();
        let challenge = PopChallenge::derived(&request, ProofHash::SHA256, &x).unwrap();
        verify(&challenge, &message).map(|proved| proved.body_part_id())
    };
    assert_eq!(stateless(&second), Ok(BodyPartID(1)));
    let b = message(&[&pkcs10(&key.spki, "b", None)], &[]);
    let b = request_of(&read(&b), 1).to_vec();
    let a = hmac::<SHA256>(old.value(), &b);
    let bad = raw_answer(1, &a, ID_HMAC_WITH_SHA256, &[&b]);
    assert_eq!(stateless(&bad), Err(CMCError::DecryptedPOPRefused(BodyPartID(1))));

    // The request that was kept by its octets.
    let kept = decode_from_slice(requests[0].raw, &Config::DER).unwrap();
    let kept = PopChallenge::from_kept_value(&kept, ProofHash::SHA256, old.value()).unwrap();
    verify(&kept, &read(&second)).unwrap();

    // A device that says it has written a MAC and has not, and one that gives a part: the value
    // would be known to anyone, or easier to guess.
    for (written, said) in [(0, 32), (0, 0), (16, 16), (31, 31)] {
        let faulty = FaultyMACKey { inside: server(1, 32), written, said };
        let refused = PopChallenge::derived(&requests[0], ProofHash::SHA256, &faulty).err();
        assert!(matches!(refused, Some(CMCError::InvalidForCreation(_))), "{written} {said}");
    }

    let weak = PopChallenge::derived(&requests[0], ProofHash::SHA256, &server(3, 14));
    assert!(matches!(weak.err(), Some(CMCError::InvalidForCreation(_))));
    PopChallenge::derived(&requests[0], ProofHash::SHA256, &server(3, 16)).unwrap();
}

#[test]
fn what_is_not_challenged() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "a", None)], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    for value in [&[][..], &[1; 31], &[1; 65], &[0; 32], &[0; 64]] {
        let refused = PopChallenge::from_kept_value(&request, ProofHash::SHA256, value);
        assert!(matches!(refused.err(), Some(CMCError::InvalidForCreation(_))));
    }
    // An RNG of no strength, and one that gives less than it is asked for.
    let weak = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut FailingRNG);
    assert!(matches!(weak.err(), Some(CMCError::InvalidForCreation(_))));
    let failed = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut ShortRNG);
    assert!(matches!(failed.err(), Some(CMCError::RNG(_))));
    let drawn =
        PopChallenge::from_rng(&request, ProofHash::SHA256, &mut FixedSeedRNG::new([9; 32]));
    assert_eq!(drawn.unwrap().value(), [9; 32]);

    // An orm request, one that was not decoded, and one number too many.
    let orm = tlv(0xA2, &[&[2, 1, 7], &der(&ID_SHA256), &[5, 0]]);
    let other = raw_message(&[], &[&orm]);
    let other = read(&other).request_as_received(BodyPartID(7)).unwrap().unwrap();
    let refused = PopChallenge::from_rng(&other, ProofHash::SHA256, &mut rng());
    assert!(matches!(refused.err(), Some(CMCError::InvalidForCreation(_))));
    let built = bouncycastle_pkix::asn1::WithRaw { value: request.value.clone(), raw: &[] };
    let refused = PopChallenge::from_rng(&built, ProofHash::SHA256, &mut rng());
    assert!(matches!(refused.err(), Some(CMCError::CMS(CMSError::PKIX(PKIXError::NoSignedBytes)))));
    assert!(sent.request_as_received(BodyPartID(2)).unwrap().is_none());

    // A CRMF request that wants its certificate encrypted instead.
    let encr_cert = POPOPrivKey::SubsequentMessage(SubsequentMessage::encrCert);
    for (pop, taken) in [(subsequent(), true), (encr_cert, false)] {
        let crmf = crmf(&key.spki, 5, None, ProofOfPossession::KeyAgreement(pop));
        let message = raw_message(&[], &[&[&[0xA1], &crmf[1..]].concat()]);
        let request = read(&message).request_as_received(BodyPartID(5)).unwrap().unwrap();
        let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng());
        assert_eq!(challenge.is_ok(), taken);
    }

    // The NULL issuer's serial number is an INTEGER of the fewest octets, and not negative.
    for (id, serial) in [
        (0x7F_u32, &[0x7F][..]),
        (0x80, &[0, 0x80]),
        (0x1234, &[0x12, 0x34]),
        (0xFF_FFFF, &[0, 0xFF, 0xFF, 0xFF]),
        (0xFFFF_FFFF, &[0, 0xFF, 0xFF, 0xFF, 0xFF]),
    ] {
        let p10 = pkcs10(&key.spki, "a", None);
        let tcr = tlv(0xA0, &[&tlv(2, &[serial]), &p10]);
        let message = raw_message(&[], &[&tcr]);
        let request = read(&message).request_as_received(BodyPartID(id)).unwrap().unwrap();
        let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
        let Ok(SignerIdentifier::IssuerAndSerialNumber(rid)) = challenge.recipient_identifier()
        else {
            panic!("by issuer and serial number")
        };
        assert_eq!(der(&rid.serial_number), tlv(2, &[serial]));
    }
}

/// What a server must not send: the value to another as well, under another name or as another
/// type of content.
#[test]
fn the_encrypted_value_is_looked_at() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "a", None)], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let rid = challenge.recipient_identifier().unwrap();
    let other = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"another"));
    let encrypt = |rids: &[RecipientIdentifier<'_>], kind| {
        X25::encrypt(challenge.subject_public_key_info(), rids, challenge.value(), kind)
    };
    let signed = der(&ContentInfo {
        content_type: cms_oid::ID_DATA,
        content: Any::from_der(&[4, 0]).unwrap(),
    });
    let mut scratch = Vec::new();
    let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
    for (cms, name) in [
        (encrypt(&[rid.clone(), other.clone()], Kind::Enveloped), "two"),
        (encrypt(&[rid.clone(), other.clone()], Kind::AuthEnveloped), "two"),
        (encrypt(from_ref(&other), Kind::Enveloped), "another"),
        (encrypt(from_ref(&rid), Kind::OtherContent), "content"),
        (encrypt(from_ref(&rid), Kind::OtherAuthContent), "content"),
        (signed, "not encrypted"),
    ] {
        let cms = ContentInfo::from_ber(&cms, &mut []).unwrap();
        assert!(builder.add_pop_challenge(&challenge, &cms).is_err(), "{name}");
    }
    // Nothing is left of them.
    let cms = encrypt(&[rid], Kind::Enveloped);
    let cms = ContentInfo::from_ber(&cms, &mut []).unwrap();
    assert_eq!(builder.add_pop_challenge(&challenge, &cms), Ok(BodyPartID(2)));
    let response = builder.finish().unwrap().to_vec();
    assert_eq!(response, respond_with(&challenge, &cms));
    let mut short = vec![0; response.len() - 20];
    let mut builder = PKIResponseBuilder::new(&mut short);
    assert!(builder.add_pop_challenge(&challenge, &cms).is_err());
    assert_eq!(builder.finish().unwrap(), [0x30, 6, 0x30, 0, 0x30, 0, 0x30, 0]);
}

fn respond_with(challenge: &PopChallenge<'_, '_>, cms: &ContentInfo<'_>) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
    builder.add_pop_challenge(challenge, cms).unwrap();
    builder.finish().unwrap().to_vec()
}

/// `message` with the contents of its one element `target` there twice.
fn doubled(message: &[u8], target: &[u8]) -> Vec<u8> {
    let mut reader = SliceReader::new(message, &Config::DER);
    let mut out = Vec::new();
    while !reader.is_empty() {
        let any = reader.read::<Any<'_>>().unwrap();
        let (raw, contents) = (any.raw(), any.contents());
        if raw == target {
            out.extend(tlv(raw[0], &[contents, contents]));
        } else if raw.windows(target.len()).any(|window| window == target) {
            out.extend(tlv(raw[0], &[&doubled(contents, target)]));
        } else {
            out.extend(raw);
        }
    }
    out
}

/// Two keys in one key agreement recipient are two who can read the value.
#[test]
fn a_key_agreement_recipient_has_one_key() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "a", None)], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let rid = challenge.recipient_identifier().unwrap();
    for kind in [Kind::Enveloped, Kind::AuthEnveloped] {
        let spki = challenge.subject_public_key_info();
        let cms = X25::encrypt(spki, from_ref(&rid), challenge.value(), kind);
        let info = ContentInfo::from_ber(&cms, &mut []).unwrap();
        let recipient = match kind {
            Kind::Enveloped => info.enveloped_data().unwrap().recipients().next(),
            _ => info.auth_enveloped_data().unwrap().recipients().next(),
        };
        let Some(Ok(RecipientInfo::KeyAgree(recipient))) = recipient else { panic!("one") };
        let two = doubled(&cms, &der(&recipient.recipient_encrypted_keys));
        let info = ContentInfo::from_ber(&two, &mut []).unwrap();
        let mut scratch = Vec::new();
        let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
        assert!(builder.add_pop_challenge(&challenge, &info).is_err());
        let witness = SHA256::hash(challenge.value());
        let (mac, hash) = (hmac_id(ID_HMAC_WITH_SHA256), hash_id(ID_SHA256));
        for (cms, result) in [(&cms, None), (&two, Some(CMCError::ChallengeRefused(BodyPartID(1))))]
        {
            let pop = encrypted_pop(request.raw, cms, &mac, &hash, &witness);
            let pop = encrypted_pop_read(&pop);
            assert_eq!(key.open(&pop, OwnRequest::SentIn(&sent)).err(), result);
        }
    }
}

// What the client refuses.

/// Mallory asks for a certificate for Alice's key and passes the challenge on to Alice, who would
/// prove that the key is Mallory's.
#[test]
fn another_clients_challenge_is_not_answered() {
    let alice = EC::new();
    let p10 = pkcs10(&alice.spki, "alice", None);
    let first = message(&[&p10], &[]);
    let sent = read(&first);
    let mallory = message(&[&pkcs10(&alice.spki, "mallory", None)], &[]);
    let mallory = read(&mallory);
    let request = mallory.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let response = respond::<EC>(&challenge, Kind::Enveloped);
    let pop = encrypted(&response);
    let refused = alice.open(&pop, OwnRequest::SentIn(&sent)).err();
    assert_eq!(refused, Some(CMCError::ChallengeNotForOwnRequest(BodyPartID(1))));
    // Under a number that Alice has not used.
    let relayed = message(&[&pkcs10(&alice.spki, "x", None), &p10], &[]);
    let relayed = read(&relayed);
    let request = relayed.request_as_received(BodyPartID(2)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    let under_2 = respond::<EC>(&challenge, Kind::Enveloped);
    let under_2 = alice.open(&encrypted(&under_2), OwnRequest::SentIn(&sent)).err();
    assert_eq!(under_2, Some(CMCError::ChallengeNotForOwnRequest(BodyPartID(2))));
    // Nothing was decrypted for either.
    assert_eq!(alice.device.asked.get(), 0);
    assert_eq!(refused.unwrap().fail_info(), Some(CMCFailInfo::POP_FAILED));
    // That is for the caller to see, if it has kept no copy.
    alice.open(&pop, OwnRequest::CheckedByCaller).unwrap();
}

/// Whatever is wrong with the encryption or the witness, the client gives one error, and the
/// message it sends is the same.
#[test]
fn every_failure_looks_the_same() {
    fn failures<S: Subject>(key: &S, another: &S) {
        let first = message(&[&pkcs10(&key.spki(), "client", None)], &[]);
        let sent = read(&first);
        let request = request_of(&sent, 1);
        let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"any"));
        let rids = [rid.clone(), rid];
        let value = [7; 32];
        let (own, others) = (key.spki(), another.spki());
        let witness = SHA256::hash(&value);
        let open = |cms: &[u8], witness: &[u8]| {
            let pop = encrypted_pop(
                request,
                cms,
                &hmac_id(ID_HMAC_WITH_SHA256),
                &hash_id(ID_SHA256),
                witness,
            );
            key.open(&encrypted_pop_read(&pop), OwnRequest::SentIn(&sent)).map(|_| ())
        };
        let refused = || CMCError::ChallengeRefused(BodyPartID(1));
        let mut statuses = Vec::new();
        for kind in [Kind::Enveloped, Kind::AuthEnveloped] {
            let cms = S::encrypt(&spki(&own), &rids[..1], &value, kind);
            assert_eq!(open(&cms, &witness), Ok(()));
            let mut bad = vec![
                // Another key's, two recipients, and no recipient.
                (S::encrypt(&spki(&others), &rids[..1], &value, kind), witness.clone()),
                (S::encrypt(&spki(&own), &rids, &value, kind), witness.clone()),
                // A right value of another witness, and a part of the right one.
                (cms.clone(), SHA256::hash(&[8; 32])),
                (cms.clone(), witness[..16].to_vec()),
                (cms.clone(), vec![]),
                // The witness of what is hashed when nothing decrypts.
                (S::encrypt(&spki(&others), &rids[..1], &value, kind), SHA256::hash(&[0; 32])),
                (S::encrypt(&spki(&others), &rids[..1], &value, kind), SHA256::hash(&[0; 48])),
                (S::encrypt(&spki(&others), &rids[..1], &value, kind), SHA256::hash(&[])),
            ];
            // The last octet is of the ciphertext, whose change is one of the padding, or of the
            // tag; and one further in, whose change is of the value.
            for back in [1, 17, 18, 33] {
                let mut changed = cms.clone();
                let at = changed.len() - back;
                changed[at] ^= 1;
                if ContentInfo::from_ber(&changed, &mut []).is_ok() {
                    bad.push((changed, witness.clone()));
                }
            }
            for (cms, witness) in bad {
                let error = open(&cms, &witness).unwrap_err();
                assert_eq!(error, refused());
                statuses.push(pop_failed(&error));
            }
        }
        // Content of another type, and no encryption at all.
        for kind in [Kind::OtherContent, Kind::OtherAuthContent] {
            let typed = S::encrypt(&spki(&own), &rids[..1], &value, kind);
            assert_eq!(open(&typed, &witness), Err(refused()));
        }
        let data = der(&ContentInfo {
            content_type: cms_oid::ID_DATA,
            content: Any::from_der(&tlv(4, &[&value])).unwrap(),
        });
        assert_eq!(open(&data, &witness), Err(refused()));
        statuses.dedup();
        assert_eq!(statuses.len(), 1);
    }
    failures(&RSAKey::new(), &RSAKey::new());
    failures(&EC::new(), &EC::new());
    failures(&MLKEMKey::new(), &MLKEMKey::new());
}

/// The client's message for `error`: "sending a request containing an Extended CMC Status Info ...
/// with CMCFailInfo value of popFailed".
fn pop_failed(error: &CMCError) -> Vec<u8> {
    let ids = [BodyPartReference::BodyPartID(error.body_part_id().unwrap())];
    let info = OtherInfoV2::failInfo(error.fail_info().unwrap());
    let status = CMCStatusInfoV2::new(CMCStatus::FAILED, &ids).with_other_info(info);
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_control(&status).unwrap();
    builder.finish().unwrap().to_vec()
}

/// KMAC and SHAKE, which Appendix B.4 names, SHA-1, and what is no hash or MAC at all.
#[test]
fn other_algorithms_are_refused_before_decryption() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "client", None)], &[]);
    let sent = read(&first);
    let rid = [SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"any"))];
    let cms = X25::encrypt(&spki(&key.spki), &rid, &[7; 32], Kind::Enveloped);
    let shake256 = new_oid!("2.16.840.1.101.3.4.2.12");
    let kmac256 = new_oid!("2.16.840.1.101.3.4.2.20");
    for (mac, hash, witness) in [
        (kmac256, shake256.clone(), vec![0; 64]),
        (ID_HMAC_WITH_SHA256, shake256, vec![0; 64]),
        (ID_HMAC_WITH_SHA1, ID_SHA256, SHA256::hash(&[7; 32])),
        (ID_HMAC_WITH_SHA256, ID_SHA1, SHA1::hash(&[7; 32])),
        (ID_SHA256, ID_SHA256, SHA256::hash(&[7; 32])),
    ] {
        let pop =
            encrypted_pop(request_of(&sent, 1), &cms, &hash_id(mac), &hash_id(hash), &witness);
        let refused = key.open(&encrypted_pop_read(&pop), OwnRequest::SentIn(&sent)).err();
        assert_eq!(refused, Some(CMCError::ChallengeAlgorithm(BodyPartID(1))));
    }
    assert_eq!(key.device.asked.get(), 0);
}

#[test]
fn debug_shows_no_value() {
    let key = X25::new();
    let first = message(&[&pkcs10(&key.spki, "client", None)], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge =
        PopChallenge::from_kept_value(&request, ProofHash::SHA256, &[0xA7; 32]).unwrap();
    let response = respond::<X25>(&challenge, Kind::Enveloped);
    let pop = encrypted(&response);
    let opened = key.open(&pop, OwnRequest::SentIn(&sent)).unwrap();
    let second = answer(&opened);
    let proved = verify(&challenge, &read(&second)).unwrap();
    for text in [format!("{challenge:?}"), format!("{opened:?}"), format!("{proved:?}")] {
        assert!(text.contains("BodyPartID(1)"), "{text}");
        assert!(!text.to_lowercase().contains("a7") && !text.contains("167"), "{text}");
    }
}

// Other implementations.

/// `openssl` with `args` in `dir`; `None` without the program.
fn openssl(dir: &ScratchDir, args: &[&str]) -> Option<Vec<u8>> {
    let named = std::env::var("BC_OPENSSL").ok().filter(|program| !program.is_empty());
    let program = named.unwrap_or_else(|| "openssl".to_string());
    let Ok(output) = Command::new(program).args(args).current_dir(&**dir).output() else {
        eprintln!("openssl not found; skipping");
        return None;
    };
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    Some(output.stdout)
}

/// OpenSSL decrypts the value of a challenge made here, and a value that it encrypted is answered:
/// in DER, and in BER as it streams it.
#[test]
fn openssl_reads_and_writes_the_encrypted_value() {
    let dir = ScratchDir::new("bc-pkix-cmc-pop");
    let new_key = [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "key.pem",
        "-out",
        "cert.pem",
        "-days",
        "2",
        "-subj",
        "/CN=client",
    ];
    if openssl(&dir, &new_key).is_none() {
        return;
    }
    openssl(
        &dir,
        &["pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "key.der"],
    );
    openssl(&dir, &["x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der"]);
    let pkcs8 = std::fs::read(dir.join("key.der")).unwrap();
    let sk =
        ECCDHPrivateKey::<P256>::from_private_key_info(&PrivateKeyInfo::from_der(&pkcs8).unwrap());
    let certificate = std::fs::read(dir.join("cert.der")).unwrap();
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk = ECCDHPublicKey::<P256>::from_spki(certificate.subject_public_key_info()).unwrap();
    let key = EC::of(&pk, sk.unwrap());

    let identifier = certificate.extensions().unwrap().subject_key_identifier().unwrap().unwrap();
    let first = message(&[&pkcs10(&key.spki, "client", Some(identifier.as_bytes()))], &[]);
    let sent = read(&first);
    let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
    let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
    for kind in [Kind::Enveloped, Kind::AuthEnveloped] {
        let response = respond::<EC>(&challenge, kind);
        let pop = encrypted(&response);
        std::fs::write(dir.join("value.cms"), der(&pop.cms)).unwrap();
        let value = openssl(
            &dir,
            &[
                "cms", "-decrypt", "-binary", "-inform", "DER", "-in", "value.cms", "-recip",
                "cert.pem", "-inkey", "key.pem",
            ],
        );
        assert_eq!(value.unwrap(), challenge.value());
    }

    std::fs::write(dir.join("value"), challenge.value()).unwrap();
    for cipher in ["-aes-256-cbc", "-aes-128-gcm"] {
        for stream in [false, true] {
            let mut args = vec![
                "cms", "-encrypt", "-binary", "-outform", "DER", "-in", "value", cipher, "-keyid",
                "-recip", "cert.pem", "-keyopt", "ecdh_kdf_md:sha256",
            ];
            if stream {
                args.push("-stream");
            }
            let cms = openssl(&dir, &args).unwrap();
            let pop = encrypted_pop(
                request.raw,
                &cms,
                &hmac_id(ID_HMAC_WITH_SHA256),
                &hash_id(ID_SHA256),
                &SHA256::hash(challenge.value()),
            );
            let control =
                tlv(0x30, &[&[2, 1, 1], &der(&oid::ID_CMC_ENCRYPTED_POP), &tlv(0x31, &[&pop])]);
            let response = tlv(0x30, &[&tlv(0x30, &[&control]), &[0x30, 0], &[0x30, 0]]);
            let response = PKIResponse::from_ber_with(&response, &Config::BER).unwrap();
            let pop = response.control::<EncryptedPOP<'_>>().unwrap().unwrap();
            let opened = key.open(&pop, OwnRequest::SentIn(&sent)).unwrap();
            verify(&challenge, &read(&answer(&opened))).unwrap();
        }
    }
}

/// bc-java as the client of a challenge made here, and as the server of one answered here
/// (`tests/bc_java/CmcPopInterop.java`), for an X25519 and an ML-KEM-768 key.
#[test]
fn bc_java_answers_and_challenges() {
    fn with<S: Subject>(key: &S, pkcs8: &[u8], classpath: &str) {
        let java = |args: &[&str]| {
            let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmcPopInterop.java");
            let output = Command::new("java").args(["-cp", classpath, source]).args(args).output();
            let output = output.expect("java");
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            hex::decode(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
        };
        let octets = key.spki();
        let first = message(&[&pkcs10(&octets, "client", None)], &[]);
        let sent = read(&first);
        let request = sent.request_as_received(BodyPartID(1)).unwrap().unwrap();
        let challenge = PopChallenge::from_rng(&request, ProofHash::SHA256, &mut rng()).unwrap();
        for kind in [Kind::Enveloped, Kind::AuthEnveloped] {
            let response = respond::<S>(&challenge, kind);
            let second = java(&["answer", &hex::encode(pkcs8), &hex::encode(&response)]);
            verify(&challenge, &read(&second)).unwrap();
        }

        let value = hex::encode(challenge.value());
        let response = java(&["challenge", &hex::encode(&first), &value]);
        let response = PKIResponse::from_ber_with(&response, &Config::BER).unwrap();
        let pop = response.control::<EncryptedPOP<'_>>().unwrap().unwrap();
        let opened = key.open(&pop, OwnRequest::SentIn(&sent)).unwrap();
        verify(&challenge, &read(&answer(&opened))).unwrap();
    }
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let key = X25::new();
    with(&key, &pkcs8(&key.device.inside), &classpath);
    let key = MLKEMKey::new();
    with(&key, &pkcs8(&key.device.inside), &classpath);
}

fn pkcs8(key: &impl ExportablePrivateKey) -> Vec<u8> {
    let mut scratch = [0; 8192];
    encode_to_vec(&key.to_private_key_info(&mut scratch).unwrap()).unwrap()
}
