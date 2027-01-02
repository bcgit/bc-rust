//! RFC 6955 Section 6, possession of an ECDH key shown by a static key agreement: the values against
//! Python's (`hashlib`, `hmac` and the curves' arithmetic written out), for each hash over P-256,
//! P-384 and P-521; both sides in software and behind a stand-in for a device, over the seven
//! curves; what the recipient refuses; in CMC; and bc-java both ways.
#![cfg(all(
    feature = "mac",
    feature = "ecdh",
    feature = "ecdsa",
    feature = "eddsa",
    feature = "std"
))]

use std::cell::Cell;
use std::process::Command;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KeyAgreementError, MACError};
use bouncycastle_core::hex;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{
    HashAlgParams, HashOneShot, KeyPairGenerator, PrivateKey, PublicKey,
};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, BitString, Config, Int, Null, OctetString, encode_to_vec, oid as new_oid,
};
use bouncycastle_pkix::cmc::{PKIData, PKIDataBuilder, TaggedRequest};
use bouncycastle_pkix::crmf::{
    CRMFError, CertReqMsg, CertReqMsgBuilder, CertTemplate, PKMACValue, POPOPrivKey,
    POPOSigningKey, ProofOfPossession,
};
use bouncycastle_pkix::operator::ecdh_pop::{
    DhSigStatic, ECDHPop, ECDHPopMAC, ECDHPopPrivateKey, ECDHPopRecipient, ProvedToRecipient,
};
use bouncycastle_pkix::operator::key_agree::KeyAgreeHash;
use bouncycastle_pkix::operator::mac::MAX_MAC_LEN;
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner, oid};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs::{
    AttributesBuilder, CertificationRequest, CertificationRequestBuilder,
};
use bouncycastle_pkix::x509::algorithms::{NamedCurve, SubjectPublicKey};
use bouncycastle_pkix::x509::oid::ID_EC_PUBLIC_KEY;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateBuilder, ExtensionsBuilder,
    KeyUsage, Name, NameBuilder, SubjectPublicKeyInfo, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

const HASHES: [KeyAgreeHash; 4] =
    [KeyAgreeHash::SHA224, KeyAgreeHash::SHA256, KeyAgreeHash::SHA384, KeyAgreeHash::SHA512];

// The requests for the key whose octets are 0x11 to the recipient whose are 0x22 (the first 0 on
// P-521), "RA" under serial number 7 of "CA". Two of them whole, over P-256 with SHA-256.
const PYTHON_PKCS10: &str = concat!(
    "3081bc30730201003011310f300d06035504030c06636c69656e743059301306072a8648ce3d0201",
    "06082a8648ce3d030107034200040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66",
    "e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794a000",
    "300a06082b0601050507061a03390030363012300d310b300906035504030c024341020107042077",
    "6c66fbcb90bf7d5787d3617181de3cf6573c154cc21c97a22f7a2c24362156",
);
const PYTHON_CRMF: &str = concat!(
    "3081c230750201053070a5133011310f300d06035504030c06636c69656e74a659301306072a8648",
    "ce3d020106082a8648ce3d030107034200040217e617f0b6443928278f96999e69a23a4f2c152bdf",
    "6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e",
    "5794a349a347300a06082b0601050507061a03390030363012300d310b300906035504030c024341",
    "020107042024e8ffc77f157d9d12b2b6d830ce8e4bc663081283b094f526263abe69166d5d",
);

/// For each curve, the MACs of the PKCS #10 and of the CRMF request over each hash in turn.
const PYTHON_P256: [[&str; 2]; 4] = [
    [
        "de928da85532ca0b520f4ab231d221fb84c2419f74c88b4e10d387e3",
        "f5c36e005839cf22800e1b7f06ebf070d5be3376130cd0ac9ea2242e",
    ],
    [
        "776c66fbcb90bf7d5787d3617181de3cf6573c154cc21c97a22f7a2c24362156",
        "24e8ffc77f157d9d12b2b6d830ce8e4bc663081283b094f526263abe69166d5d",
    ],
    [
        concat!(
            "29bdaf56fe58ff1535103fb18441afb050a7ecfe8d6e33649d11b3a75bbbb5d76f6b9418b38fa728",
            "62624f76f558aaa0",
        ),
        concat!(
            "926ed4a560151f2fb54010daabb19b09ef7c82f7b813f8f0a60bed70bbf463b029fc8ca6702fdd53",
            "1612fb17f203e382",
        ),
    ],
    [
        concat!(
            "21ab9d9bbc7d0e2f2a8deef1a32d6ad91ed855ae08620ad2f587f9e79e24f4d526cd571cba469e47",
            "c74e1b9039ce3d0340d365edc9da192e7378b59faa93c4ff",
        ),
        concat!(
            "13cdb7044d6f683f056128f93471870ce87fc674388b6d29da76a080e69f91492cdfdc55f2972bac",
            "5ddfb6357130345f886a4db7e6850b8aa92404d498dbf572",
        ),
    ],
];
const PYTHON_P384: [[&str; 2]; 4] = [
    [
        "a3c5ffdf9ccff5cef8bdd397483717cba44bb988f8ff4307f82aff3a",
        "e9d18c7d0f7f26b4fdb19522fe7687d275d40ce6a8238395c7759dbe",
    ],
    [
        "b70b8d3233d44d4cbc8eaaea6ab09fe40670eeb1b3787cb453204ca3091a2d9a",
        "dd784e392b0696d90351e5bf7ad3214d24f4900e017d06295d5c37c1798a7cb6",
    ],
    [
        concat!(
            "58ee4f99948bedb7a8e99758ce5a05cd68f9cbfb157f1e07b8a81aadc4e9df795fc2af09f0f74f71",
            "844a16870a5c2d9f",
        ),
        concat!(
            "78a238493bb1a87b28bdb66a651f9c555ebe696f3771ce3d7aef1e363a74e92c12233947adbe7dcd",
            "b886afd8ad337966",
        ),
    ],
    [
        concat!(
            "fb689e96a004426e7dc651f00cbcb216de205a6b7efc8c2a490f4ad5a1b20f6e43daab9dfa10bc1f",
            "a3a22087caeb327ce98792906de3bcdaefe86def1aab4a41",
        ),
        concat!(
            "6be707324675fc20e0d636332205b923f144f88995de196ba8842b4908ea2a03d3814b5748da6488",
            "f13e13701e1308d3a5cb6c3c0215e94f50e92236d746d410",
        ),
    ],
];
const PYTHON_P521: [[&str; 2]; 4] = [
    [
        "058335bcacef399b8f8073e482cf057a6cca2c66bd974bf28142e710",
        "5beb6d5ae70a0c58ca2d4f519530327079cd10934a09c97e4a2c7feb",
    ],
    [
        "840b08bf6257f3c0febac36640386af2427c34908ceceb4ae01693604f25dbc3",
        "05380d608cc9af45005f651fb19d15f6a632cf665ab2fbda565ce5576b7c4665",
    ],
    [
        concat!(
            "36dd8cd6395243728485103dc8fb5e9c14630aac2cbdf258403a5cd2c0f60ff3a2e1a18aa270c6c5",
            "c785dacf493f903b",
        ),
        concat!(
            "269c5a493838f0c92d553c571c46b4d3ec63397563af53d9ce0269008d0c4e9b86e681f3bb6bfe30",
            "6b98ba5eda75c156",
        ),
    ],
    [
        concat!(
            "641f6a1a3dee047cd38fa6183a0cb37f86950b717220339e7e576a4f91fe210944c405a7b01e503b",
            "088c3db851d745c388ba5beeb592b2cf26cf46c85fccf734",
        ),
        concat!(
            "0fb88b4cb1f938cd038ca3eaad6ecb78af3298990b7af20ecc7fe10fb8d04523c8d661f4a8746e9b",
            "a7a9b48e5bbcbd57d14cde55d70659da201eac263f689f5d",
        ),
    ],
];

fn rng() -> DefaultRNG {
    DefaultRNG::default()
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

/// `message` with the one place that has `old` having `new`, of the same length.
fn with(message: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let mut at = message.windows(old.len()).enumerate().filter(|(_, window)| *window == old);
    let (Some((at, _)), None) = (at.next(), at.next()) else { panic!("not there once") };
    [&message[..at], new, &message[at + old.len()..]].concat()
}

/// A public key's `SubjectPublicKeyInfo`.
fn spki_of(key: &impl SubjectPublicKey) -> Vec<u8> {
    let mut scratch = [0; 256];
    encode_to_vec(&key.to_spki(&mut scratch).unwrap()).unwrap()
}

fn spki(octets: &[u8]) -> SubjectPublicKeyInfo<'_> {
    SubjectPublicKeyInfo::from_der(octets).unwrap()
}

/// A name with `cn`, or an empty one.
fn name<'s>(cn: &str, scratch: &'s mut Vec<u8>) -> Name<'s> {
    scratch.resize(128, 0);
    let builder = NameBuilder::new(scratch);
    if cn.is_empty() { builder } else { builder.with_common_name(cn) }.finish().unwrap()
}

/// A certificate of `key` by "CA", or whom `names` says.
fn certificate(key: &[u8], names: [&str; 2], serial: u8, usage: Option<u16>) -> Vec<u8> {
    let (_, ca) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng()).unwrap();
    let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), [0; 64]);
    let validity = Validity {
        not_before: Time::from_unix_seconds(1_750_000_000).unwrap(),
        not_after: Time::from_unix_seconds(1_900_000_000).unwrap(),
    };
    let serial = [serial];
    let mut builder = CertificateBuilder::new(
        Int::new(&serial).unwrap(),
        name(names[0], &mut a),
        validity,
        name(names[1], &mut b),
        spki(key),
    );
    if let Some(usage) = usage {
        let extensions = ExtensionsBuilder::new(&mut c).with_key_usage(true, usage).finish();
        builder = builder.with_extensions(extensions.unwrap());
    }
    builder.sign(KeySigner::new(&ca, &mut rng()).unwrap()).unwrap()
}

fn recipient(certificate: &[u8]) -> ECDHPopRecipient<'_> {
    ECDHPopRecipient::from_certificate(&Certificate::from_der(certificate).unwrap()).unwrap()
}

/// The PKCS #10 request of "client" for the key in `key_spki`.
fn pkcs10<K: ECDHPopPrivateKey>(
    key_spki: &[u8],
    key: &K,
    to: &ECDHPopRecipient<'_>,
    hash: KeyAgreeHash,
) -> Result<Vec<u8>, PKIXError> {
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let builder =
        |scratch| CertificationRequestBuilder::new(name("client", scratch), spki(key_spki));
    let made = builder(&mut a).finish_with_ecdh_pop(key, to, hash);
    // Into a buffer, the same, and on any error nothing.
    let mut out = vec![0x55; 1024];
    let len = builder(&mut b).finish_with_ecdh_pop_out(key, to, hash, &mut out);
    assert_eq!(len.as_ref().map(|len| &out[..*len]), made.as_deref());
    assert!(len.is_ok() || out.iter().all(|octet| *octet == 0));
    made
}

/// The CRMF request of "client", numbered 5, for the key in `key_spki`.
fn crmf<K: ECDHPopPrivateKey>(
    key_spki: &[u8],
    key: &K,
    to: &ECDHPopRecipient<'_>,
    hash: KeyAgreeHash,
) -> Result<Vec<u8>, CRMFError> {
    let mut a = Vec::new();
    let template =
        CertTemplate::new().with_subject(name("client", &mut a)).with_public_key(spki(key_spki));
    let builder = CertReqMsgBuilder::new(Int::new(&[5]).unwrap(), template);
    let made = builder.ecdh_pop(key, to, hash);
    let mut out = vec![0x55; 1024];
    let len = builder.ecdh_pop_out(key, to, hash, &mut out);
    assert_eq!(len.as_ref().map(|len| &out[..*len]), made.as_deref());
    assert!(len.is_ok() || out.iter().all(|octet| *octet == 0));
    made
}

fn pop_of(request: &[u8]) -> Result<Option<ECDHPop<'_>>, PKIXError> {
    CertificationRequest::from_ber_with(request, &Config::BER).unwrap().ecdh_pop()
}

/// The check of the PKCS #10 `request` by its recipient.
fn verify<'a, K: ECDHPopPrivateKey>(
    request: &'a [u8],
    to: &ECDHPopRecipient<'_>,
    key: &K,
) -> Result<ProvedToRecipient<'a>, PKIXError> {
    pop_of(request)?.expect("a proof").verify(to, key)
}

/// A pair, and its public key's `SubjectPublicKeyInfo`.
fn pair<C>() -> (Vec<u8>, ECCDHPrivateKey<C>)
where
    C: Curve,
    ECCDHPublicKey<C>: SubjectPublicKey,
    ECCDHPrivateKey<C>: KeyPairGenerator<PublicKey = ECCDHPublicKey<C>, Error = KeyAgreementError>,
{
    let (pk, sk) = ECCDHPrivateKey::<C>::generate(&mut rng()).unwrap();
    (spki_of(&pk), sk)
}

const REFUSED: PKIXError = PKIXError::MAC(MACError::VerificationFailed);

/// A stand-in for a device: it has the key, gives no octets of it, and is given what it is to
/// compute, which it does with HMAC written out.
struct Device<K> {
    inside: K,
    asked: Cell<usize>,
}

impl<K> Device<K> {
    fn new(inside: K) -> Self {
        Device { inside, asked: Cell::new(0) }
    }
}

fn hash_of(hash: KeyAgreeHash, parts: &[&[u8]]) -> Vec<u8> {
    let input = parts.concat();
    match hash {
        KeyAgreeHash::SHA224 => SHA224::hash(&input),
        KeyAgreeHash::SHA256 => SHA256::hash(&input),
        KeyAgreeHash::SHA384 => SHA384::hash(&input),
        KeyAgreeHash::SHA512 => SHA512::hash(&input),
    }
}

/// HMAC written out, for a key no longer than a block.
fn hmac_of(hash: KeyAgreeHash, mut key: Vec<u8>, text: &[u8]) -> Vec<u8> {
    let block = match hash {
        KeyAgreeHash::SHA224 | KeyAgreeHash::SHA256 => SHA256::BLOCK_LEN,
        _ => SHA512::BLOCK_LEN,
    };
    key.resize(block, 0);
    let pad = |with: u8| key.iter().map(|octet| octet ^ with).collect::<Vec<_>>();
    let inner = hash_of(hash, &[&pad(0x36), text]);
    hash_of(hash, &[&pad(0x5C), &inner])
}

impl<C, const Z_LEN: usize, const PK_LEN: usize> ECDHPopPrivateKey for Device<ECCDHPrivateKey<C>>
where
    C: NamedCurve + Curve<FeBytes = [u8; Z_LEN], PkUncompressed = [u8; PK_LEN]>,
{
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn pop_mac_out(
        &self,
        peer: &[u8],
        mac: &ECDHPopMAC<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError> {
        self.asked.set(self.asked.get() + 1);
        let peer = <ECCDHPublicKey<C> as PublicKey<PK_LEN>>::from_bytes(peer)?;
        let zz =
            AgreementKey::<RawSharedSecret, Z_LEN>::agree(&self.inside, &peer, RawSharedSecret)?;
        let key = hash_of(mac.hash, &[mac.leading_info, zz.ref_to_bytes(), mac.trailing_info]);
        let mut text = Vec::new();
        mac.write_text(&mut |piece| text.extend_from_slice(piece))?;
        let whole = hmac_of(mac.hash, key, &text);
        out[..whole.len()].copy_from_slice(&whole);
        Ok(whole.len())
    }
}

/// The MAC in the value of a proof.
fn mac_in(value: &[u8]) -> String {
    let value: DhSigStatic<'_> =
        bouncycastle_pkix::asn1::decode_from_slice(value, &Config::DER).unwrap();
    hex::encode(value.hash_value.as_bytes())
}

fn against_python<C, const SK_LEN: usize, const PK_LEN: usize>(expected: &[[&str; 2]; 4])
where
    C: NamedCurve + Curve<FeBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
    ECCDHPublicKey<C>: SubjectPublicKey,
    ECCDHPrivateKey<C>: PrivateKey<SK_LEN>,
{
    let key = |octet: u8| {
        let mut octets = [octet; SK_LEN];
        if SK_LEN == 66 {
            octets[0] = 0;
        }
        <ECCDHPrivateKey<C> as PrivateKey<SK_LEN>>::from_bytes(&octets).unwrap()
    };
    let (requester, ra) = (key(0x11), key(0x22));
    let octets = spki_of(&requester.pub_key().unwrap());
    let certificate = certificate(&spki_of(&ra.pub_key().unwrap()), ["CA", "RA"], 7, None);
    let to = recipient(&certificate);
    for (hash, expected) in HASHES.into_iter().zip(expected) {
        let request = pkcs10(&octets, &requester, &to, hash).unwrap();
        let read = CertificationRequest::from_der(&request).unwrap();
        assert_eq!(mac_in(read.signature.data()), expected[0], "{hash:?}");
        assert_eq!(read.ecdh_pop().unwrap().unwrap().hash(), hash);
        let other = crmf(&octets, &requester, &to, hash).unwrap();
        let read = CertReqMsg::from_der(&other).unwrap();
        let Some(ProofOfPossession::KeyAgreement(POPOPrivKey::AgreeMAC(mac))) = &read.popo else {
            panic!("another proof")
        };
        assert_eq!(mac_in(mac.value.data()), expected[1], "{hash:?}");
        read.ecdh_pop().unwrap().unwrap().verify(&to, &ra).unwrap();
        if SK_LEN == 32 && hash == KeyAgreeHash::SHA256 {
            assert_eq!(hex::encode(&request), PYTHON_PKCS10);
            assert_eq!(hex::encode(&other), PYTHON_CRMF);
        }
    }
}

#[test]
fn the_values_are_what_python_computes() {
    against_python::<P256, 32, 65>(&PYTHON_P256);
    against_python::<P384, 48, 97>(&PYTHON_P384);
    against_python::<P521, 66, 133>(&PYTHON_P521);
}

/// A shared secret that starts with a zero octet, or two, is hashed whole, at the length of the
/// field: for the key `scalar` and the same recipient, with SHA-256, by Python too.
fn leading_zero<C, const SK_LEN: usize, const PK_LEN: usize>(
    scalar: u16,
    start: &str,
    expected: [&str; 2],
) where
    C: NamedCurve + Curve<FeBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
    ECCDHPublicKey<C>: SubjectPublicKey,
    ECCDHPrivateKey<C>: PrivateKey<SK_LEN>,
{
    let key =
        |octets: &[u8; SK_LEN]| <ECCDHPrivateKey<C> as PrivateKey<SK_LEN>>::from_bytes(octets);
    let mut octets = [0; SK_LEN];
    octets[SK_LEN - 2..].copy_from_slice(&scalar.to_be_bytes());
    let requester = key(&octets).unwrap();
    octets = [0x22; SK_LEN];
    if SK_LEN == 66 {
        octets[0] = 0;
    }
    let ra = key(&octets).unwrap();
    let ra_pk = ra.pub_key().unwrap();
    let zz = AgreementKey::<RawSharedSecret, SK_LEN>::agree(&requester, &ra_pk, RawSharedSecret);
    assert!(hex::encode(zz.unwrap().ref_to_bytes()).starts_with(start));

    let octets = spki_of(&requester.pub_key().unwrap());
    let certificate = certificate(&spki_of(&ra_pk), ["CA", "RA"], 7, None);
    let to = recipient(&certificate);
    let request = pkcs10(&octets, &requester, &to, KeyAgreeHash::SHA256).unwrap();
    let read = CertificationRequest::from_der(&request).unwrap();
    assert_eq!(mac_in(read.signature.data()), expected[0]);
    verify(&request, &to, &ra).unwrap();
    let request = crmf(&octets, &requester, &to, KeyAgreeHash::SHA256).unwrap();
    let read = CertReqMsg::from_der(&request).unwrap();
    let Some(ProofOfPossession::KeyAgreement(POPOPrivKey::AgreeMAC(mac))) = &read.popo else {
        panic!("another proof")
    };
    assert_eq!(mac_in(mac.value.data()), expected[1]);
}

#[test]
fn a_shared_secret_with_leading_zeros() {
    leading_zero::<P256, 32, 65>(
        0x27E,
        "002e",
        [
            "a3e96defad4cf65d816649a5cb4e35150bc7105e1bfcd6d67f361fd391a9b28f",
            "5713ee5ad16ef118e5bf7956ed78f2301d2641202c5cfb0f7c10bb7bae63d0f1",
        ],
    );
    leading_zero::<P384, 48, 97>(
        6,
        "00e6",
        [
            "777e6cf8988f65d8f45124661c5246436d6b5dffabd428a2e695ef7bc01932ab",
            "bd687b85dabfde698ca15f125cdcb5b93d710c2127363d585c97661fdff0cbef",
        ],
    );
    leading_zero::<P521, 66, 133>(
        0x224,
        "000018",
        [
            "65c5b132683e6a619947f3375ac96877293786f923f279427e3daf08c08d0bfd",
            "63dcbd0f025893ad8be3d9a7d2c878b9748eab1d6335ad623764b6bb418237ab",
        ],
    );
}

fn round_trips<C, const Z_LEN: usize, const PK_LEN: usize>()
where
    C: NamedCurve + Curve<FeBytes = [u8; Z_LEN], PkUncompressed = [u8; PK_LEN]>,
    ECCDHPublicKey<C>: SubjectPublicKey,
    ECCDHPrivateKey<C>: KeyPairGenerator<PublicKey = ECCDHPublicKey<C>, Error = KeyAgreementError>,
{
    let ((octets, requester), (ra_octets, ra)) = (pair::<C>(), pair::<C>());
    let certificate = certificate(&ra_octets, ["CA", "RA"], 7, Some(KeyUsage::keyAgreement));
    let to = recipient(&certificate);
    let (requester_device, ra_device) = (Device::new(requester), Device::new(ra));
    for hash in HASHES {
        let request = pkcs10(&octets, &requester_device.inside, &to, hash).unwrap();
        // Nothing is drawn: the device makes the same one.
        assert_eq!(pkcs10(&octets, &requester_device, &to, hash).unwrap(), request);
        let proved = verify(&request, &to, &ra_device.inside).unwrap();
        assert_eq!(proved.subject_public_key_info(), &spki(&octets));
        verify(&request, &to, &ra_device).unwrap();

        let request = crmf(&octets, &requester_device, &to, hash).unwrap();
        let request = CertReqMsg::from_der(&request).unwrap();
        let proof = request.ecdh_pop().unwrap().unwrap();
        assert_eq!(proof.issuer_and_serial(), to.issuer_and_serial());
        proof.verify(&to, &ra_device).unwrap();
        proof.verify(&to, &ra_device.inside).unwrap();
    }
    assert_eq!((requester_device.asked.get(), ra_device.asked.get()), (16, 8));
}

#[test]
fn each_curve_in_software_and_in_a_device() {
    round_trips::<P256, 32, 65>();
    round_trips::<P384, 48, 97>();
    round_trips::<P521, 66, 133>();
    round_trips::<Secp256K1, 32, 65>();
    round_trips::<Bp256r1, 32, 65>();
    round_trips::<Bp384r1, 48, 97>();
    round_trips::<Bp512r1, 64, 129>();
}

/// A key, a recipient's certificate and key, and the request of the first to the second.
struct Scene {
    octets: Vec<u8>,
    key: ECCDHPrivateKey<P256>,
    ra_octets: Vec<u8>,
    certificate: Vec<u8>,
    ra: ECCDHPrivateKey<P256>,
    request: Vec<u8>,
}

fn scene() -> Scene {
    let ((octets, key), (ra_octets, ra)) = (pair::<P256>(), pair::<P256>());
    let certificate = certificate(&ra_octets, ["CA", "RA"], 7, None);
    let request = pkcs10(&octets, &key, &recipient(&certificate), KeyAgreeHash::SHA256).unwrap();
    Scene { octets, key, ra_octets, certificate, ra, request }
}

/// The request info of `request` with the signature algorithm `algorithm` and the value `value`.
fn with_value(request: &[u8], algorithm: &[u8], unused: u8, value: &[u8]) -> Vec<u8> {
    let info = CertificationRequest::from_der(request).unwrap().info_raw();
    tlv(0x30, &[info, algorithm, &tlv(3, &[&[unused], value])])
}

fn algorithm(parameters: Option<AlgorithmParameters<'_>>) -> Vec<u8> {
    let algorithm = oid::ID_ALG_ECDH_POP_STATIC_SHA256_HMAC_SHA256;
    encode_to_vec(&AlgorithmIdentifier { algorithm, parameters }).unwrap()
}

/// The proof is for the whole request, by the requester's key, to the one recipient.
#[test]
fn what_is_not_proved() {
    let Scene { octets, ra_octets, certificate: first, ra, request, .. } = scene();
    let to = recipient(&first);
    verify(&request, &to, &ra).unwrap();

    // Another name, and another key in the request: its own, which is on the curve.
    assert_eq!(verify(&with(&request, b"client", b"clienT"), &to, &ra).err(), Some(REFUSED));
    let (other_octets, other_key) = pair::<P256>();
    let swapped = with(&request, &octets, &other_octets);
    assert_eq!(verify(&swapped, &to, &ra).err(), Some(REFUSED));
    // By somebody who has another key, or none: the recipient's public key as the request's.
    let stolen = pkcs10(&octets, &other_key, &to, KeyAgreeHash::SHA256).unwrap();
    assert_eq!(verify(&stolen, &to, &ra).err(), Some(REFUSED));
    let own = pkcs10(&ra_octets, &other_key, &to, KeyAgreeHash::SHA256).unwrap();
    assert_eq!(verify(&own, &to, &ra).err(), Some(REFUSED));
    // Under another hash's name.
    let id = algorithm(None);
    let mut other_id = id.clone();
    *other_id.last_mut().unwrap() = 27;
    assert_eq!(verify(&with(&request, &id, &other_id), &to, &ra).err(), Some(REFUSED));

    // Each octet of the MAC, a part of it, and more than it.
    let value = CertificationRequest::from_der(&request).unwrap().signature.data().to_vec();
    for at in value.len() - 32..value.len() {
        let mut changed = value.clone();
        changed[at] ^= 1;
        let changed = with_value(&request, &id, 0, &changed);
        assert_eq!(verify(&changed, &to, &ra).err(), Some(REFUSED));
    }
    let named = to.issuer_and_serial();
    let longer = [&value[value.len() - 32..], &[0; 32]].concat();
    for len in [0, 1, 31, 33, 64] {
        let mac = OctetString::new(&longer[..len]);
        let value = DhSigStatic { issuer_and_serial: Some(named.clone()), hash_value: mac };
        let changed = with_value(&request, &id, 0, &encode_to_vec(&value).unwrap());
        assert_eq!(verify(&changed, &to, &ra).err(), Some(REFUSED));
    }

    // Another recipient, by its serial number or its issuer, and one of the same number with
    // another subject, which the key is derived with, or with another key.
    let other = |names, serial| certificate(&ra_octets, names, serial, None);
    let another = PKIXError::PopRecipient("the proof names another");
    for certificate in [other(["CA", "RA"], 8), other(["CB", "RA"], 7)] {
        assert_eq!(
            verify(&request, &recipient(&certificate), &ra).err(),
            Some(another_of(&another))
        );
    }
    let renamed = other(["CA", "RB"], 7);
    assert_eq!(verify(&request, &recipient(&renamed), &ra).err(), Some(REFUSED));
    assert_eq!(verify(&request, &to, &other_key).err(), Some(REFUSED));
    // The requester cannot tell its own proof from the recipient's, nor can anybody else: with its
    // own key and the recipient's public one, the recipient makes one for a key it does not have.
    let forged = {
        let as_requester = certificate(&octets, ["CA", "RA"], 7, None);
        pkcs10(&octets, &ra, &recipient(&as_requester), KeyAgreeHash::SHA256).unwrap()
    };
    assert_eq!(forged, request);
}

fn another_of(error: &PKIXError) -> PKIXError {
    let PKIXError::PopRecipient(why) = error else { panic!("{error:?}") };
    PKIXError::PopRecipient(why)
}

/// Keys that do not go together, each with its own error, before anything is computed.
#[test]
fn keys_that_do_not_go_together() {
    let Scene { octets, key, ra_octets, certificate: first, ra, request } = scene();
    let to = recipient(&first);
    let hash = KeyAgreeHash::SHA256;
    let (k1_octets, k1) = pair::<Secp256K1>();
    let requester = PKIXError::PopRecipient("its key is on another curve than the requester's");
    let private = PKIXError::PopRecipient("the private key is on another curve");
    assert_eq!(pkcs10(&k1_octets, &k1, &to, hash).err(), Some(another_of(&requester)));
    assert_eq!(pkcs10(&octets, &k1, &to, hash).err(), Some(another_of(&private)));
    assert_eq!(crmf(&octets, &k1, &to, hash).err(), Some(CRMFError::PKIX(another_of(&private))));
    let k1_certificate = certificate(&k1_octets, ["CA", "RA"], 7, None);
    let k1_to = recipient(&k1_certificate);
    assert_eq!(verify(&request, &k1_to, &k1).err(), Some(requester));
    assert_eq!(verify(&request, &to, &k1).err(), Some(private));

    // X25519 has no such proof, on either side.
    let (x, _) = X25519PrivateKey::generate(&mut rng()).unwrap();
    let x = spki_of(&x);
    assert_eq!(pkcs10(&x, &key, &to, hash).err(), Some(PKIXError::UnsupportedKeyAlgorithm));
    let x_certificate = certificate(&x, ["CA", "RA"], 7, None);
    let x_certificate = Certificate::from_der(&x_certificate).unwrap();
    let refused = ECDHPopRecipient::from_certificate(&x_certificate);
    assert_eq!(refused.err(), Some(PKIXError::UnsupportedKeyAlgorithm));
    let info = CertificationRequestBuilder::new(name("client", &mut Vec::new()), spki(&x))
        .finish_without_signature()
        .unwrap();
    let value = CertificationRequest::from_der(&request).unwrap().signature.data().to_vec();
    let claimed = with_value(&info, &algorithm(None), 0, &value);
    assert_eq!(verify(&claimed, &to, &ra).err(), Some(PKIXError::UnsupportedKeyAlgorithm));

    // A point that is not on the curve, one of another form and none: refused by the key, whoever
    // it is from.
    let point = &octets[octets.len() - 65..];
    let mut off = point.to_vec();
    off[64] ^= 1;
    let off = with(&request, point, &off);
    assert!(matches!(verify(&off, &to, &ra), Err(PKIXError::Signature(_))));
    let off = with(&request, point, &[0; 65]);
    assert!(matches!(verify(&off, &to, &ra), Err(PKIXError::Signature(_))));
    let point = &ra_octets[ra_octets.len() - 65..];
    let mut bad = point.to_vec();
    bad[1] ^= 1;
    let bad = with(&first, point, &bad);
    let made = pkcs10(&octets, &key, &recipient(&bad), hash);
    assert!(matches!(made, Err(PKIXError::Signature(_))), "{made:?}");
}

/// What does not decode as a proof, and what is another.
#[test]
fn what_is_not_read() {
    let Scene { octets, key, certificate, request, .. } = scene();
    let to = recipient(&certificate);
    let id = algorithm(None);
    let value = CertificationRequest::from_der(&request).unwrap().signature.data().to_vec();
    assert_eq!(with_value(&request, &id, 0, &value), request);

    let null = algorithm(Some(AlgorithmParameters::Null(Null)));
    let read = |request: &[u8]| pop_of(request).map(|pop| pop.is_some());
    assert_eq!(read(&with_value(&request, &null, 0, &value)), Err(PKIXError::AlgorithmMismatch));
    let mut even = value.clone();
    *even.last_mut().unwrap() &= 0xFE;
    let unused = with_value(&request, &id, 1, &even);
    assert_eq!(read(&unused), Err(PKIXError::UnusedBitsInSignature));
    let trailing = with_value(&request, &id, 0, &[&value[..], &[0]].concat());
    assert!(matches!(read(&trailing), Err(PKIXError::ASN1(_))));
    // In BER: the same with a length in two octets, and of indefinite length.
    for ber in [
        [&[0x30, 0x81, value[1]], &value[2..]].concat(),
        [&[0x30, 0x80], &value[2..], &[0, 0]].concat(),
    ] {
        let ber = with_value(&request, &id, 0, &ber);
        assert!(matches!(read(&ber), Err(PKIXError::ASN1(_))));
    }
    // The MAC alone, and a value that does not say for whom it is.
    let mac = &value[value.len() - 32..];
    assert!(matches!(read(&with_value(&request, &id, 0, mac)), Err(PKIXError::ASN1(_))));
    let anonymous = DhSigStatic { issuer_and_serial: None, hash_value: OctetString::new(mac) };
    let anonymous = with_value(&request, &id, 0, &encode_to_vec(&anonymous).unwrap());
    let unnamed = PKIXError::PopRecipient("the proof does not name it");
    assert_eq!(read(&anonymous), Err(unnamed));

    // Static Diffie-Hellman over a finite field (`id-alg 16`), and a request that was built.
    let mut dh = id.clone();
    *dh.last_mut().unwrap() = 16;
    assert_eq!(read(&with_value(&request, &dh, 0, &value)), Ok(false));
    let mut built = CertificationRequest::from_der(&request).unwrap();
    built.certification_request_info.raw = &[];
    assert_eq!(built.ecdh_pop().err(), Some(PKIXError::NoSignedBytes));

    // Nothing that verifies signatures takes one, in a PKCS #10 request or as a CRMF signature.
    let read = CertificationRequest::from_der(&request).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki(&octets)).unwrap();
    assert_eq!(read.verify_signature(&provider), Err(PKIXError::AlgorithmMismatch));
    assert!(read.verify_proof_of_possession(AnyKeyVerifierProvider::from_spki).is_err());
    assert!(!read.is_without_signature());

    let mut scratch = Vec::new();
    let template = CertTemplate::new()
        .with_subject(name("client", &mut scratch))
        .with_public_key(spki(&octets));
    let builder = CertReqMsgBuilder::new(Int::new(&[5]).unwrap(), template);
    let signature = || BitString::new(0, &value).unwrap();
    let alg_id = || AlgorithmIdentifier::new(oid::ID_ALG_ECDH_POP_STATIC_SHA256_HMAC_SHA256);
    let as_signature = ProofOfPossession::Signature(POPOSigningKey {
        poposk_input: None,
        algorithm_identifier: alg_id(),
        signature: signature(),
    });
    let as_signature = builder.encode(Some(as_signature)).unwrap();
    let as_signature = CertReqMsg::from_der(&as_signature).unwrap();
    assert!(as_signature.ecdh_pop().unwrap().is_none());
    assert!(as_signature.verify_pop_signature(&provider).is_err());
    let agree_mac = || POPOPrivKey::AgreeMAC(PKMACValue { alg_id: alg_id(), value: signature() });
    for popo in [
        None,
        Some(ProofOfPossession::KeyAgreement(POPOPrivKey::DH_MAC(signature()))),
        Some(ProofOfPossession::KeyEncipherment(agree_mac())),
    ] {
        let message = builder.encode(popo).unwrap();
        assert!(CertReqMsg::from_der(&message).unwrap().ecdh_pop().unwrap().is_none());
    }

    // The template has to have the subject and the key.
    let message = crmf(&octets, &key, &to, KeyAgreeHash::SHA256).unwrap();
    assert!(CertReqMsg::from_der(&message).unwrap().pop_signature().is_err());
    let mut scratch = Vec::new();
    for template in [
        CertTemplate::new().with_public_key(spki(&octets)),
        CertTemplate::new().with_subject(name("client", &mut scratch)),
    ] {
        let builder = CertReqMsgBuilder::new(Int::new(&[5]).unwrap(), template);
        let made = builder.ecdh_pop(&key, &to, KeyAgreeHash::SHA256);
        assert!(matches!(made, Err(CRMFError::InvalidForCreation(_))));
        let message = builder.encode(Some(ProofOfPossession::KeyAgreement(agree_mac()))).unwrap();
        let read = CertReqMsg::from_der(&message).unwrap().ecdh_pop();
        assert_eq!(read.err(), Some(CRMFError::IncompleteTemplate));
    }
}

/// Whose certificate may be a recipient's.
#[test]
fn the_recipients_certificate() {
    let (octets, _) = pair::<P256>();
    let of = |names, usage| {
        let certificate = certificate(&octets, names, 7, usage);
        let read = Certificate::from_der(&certificate).unwrap();
        ECDHPopRecipient::from_certificate(&read).map(|_| ())
    };
    let names = ["CA", "RA"];
    let (agree, sign) = (KeyUsage::keyAgreement, KeyUsage::digitalSignature);
    for usage in [None, Some(agree), Some(agree | sign)] {
        assert_eq!(of(names, usage), Ok(()));
    }
    let usage = PKIXError::PopRecipient("its key usage is not for a key agreement's MAC");
    for bits in [
        sign,
        KeyUsage::keyEncipherment,
        agree | KeyUsage::encipherOnly,
        agree | KeyUsage::decipherOnly,
    ] {
        assert_eq!(of(names, Some(bits)), Err(another_of(&usage)));
    }
    let empty = PKIXError::PopRecipient("its subject or its issuer is empty");
    assert_eq!(of(["CA", ""], None), Err(another_of(&empty)));

    let certificate = certificate(&octets, names, 7, None);
    let mut built = Certificate::from_der(&certificate).unwrap();
    built.tbs_certificate.raw = &[];
    let refused = ECDHPopRecipient::from_certificate(&built);
    assert_eq!(refused.err(), Some(PKIXError::NoSignedBytes));

    // An empty issuer, and a name in BER, whose octets are not those that the requester and the
    // recipient both have.
    let name = |cn: &[u8; 2]| {
        [&[0x30, 0x0D][..], b"\x31\x0B\x30\x09\x06\x03\x55\x04\x03\x0C\x02", cn].concat()
    };
    let with_name = |old: &[u8], new: &[u8]| {
        let tbs = Certificate::from_der(&certificate).unwrap().tbs_certificate.raw;
        let whole = Any::from_der(tbs).unwrap();
        let at = whole.contents().windows(old.len()).position(|window| window == old).unwrap();
        let (before, after) = (&whole.contents()[..at], &whole.contents()[at + old.len()..]);
        let rest = &Any::from_der(&certificate).unwrap().contents()[tbs.len()..];
        let changed = tlv(0x30, &[&tlv(0x30, &[before, new, after]), rest]);
        let read = Certificate::from_ber_with(&changed, &Config::BER).unwrap();
        ECDHPopRecipient::from_certificate(&read).err()
    };
    assert_eq!(with_name(&name(b"CA"), &name(b"CB")), None);
    assert_eq!(with_name(&name(b"CA"), &[0x30, 0]), Some(empty));
    let why = PKIXError::PopRecipient("its subject or its issuer is not in DER");
    for cn in [b"CA", b"RA"] {
        let long = [&[0x30, 0x81, 0x0D][..], &name(cn)[2..]].concat();
        assert_eq!(with_name(&name(cn), &long), Some(another_of(&why)));
    }
}

/// "The DER-encoded certificationRequestInfo" is what the MAC is over, in whatever encoding the
/// request comes.
#[test]
fn a_request_in_ber() {
    let Scene { certificate, ra, request, .. } = scene();
    let read = CertificationRequest::from_der(&request).unwrap();
    let info = Any::from_der(read.info_raw()).unwrap();
    let indefinite = [&[0x30, 0x80], info.contents(), &[0, 0]].concat();
    let rest = &Any::from_der(&request).unwrap().contents()[read.info_raw().len()..];
    let ber = tlv(0x30, &[&indefinite, rest]);
    let (to, device) = (recipient(&certificate), Device::new(ra));
    verify(&ber, &to, &device.inside).unwrap();
    verify(&ber, &to, &device).unwrap();
    assert_eq!(verify(&with(&ber, b"client", b"clienT"), &to, &device).err(), Some(REFUSED));
}

/// The attributes are a SET under an implicit tag, and are put in order for the MAC.
#[test]
fn attributes_out_of_order() {
    let Scene { octets, key, certificate, ra, .. } = scene();
    let to = recipient(&certificate);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let attributes = AttributesBuilder::new_vec_backed(&mut a)
        .with_value(new_oid!("1.3.6.1.4.1.22554.999.1"), &Null)
        .with_value(new_oid!("1.3.6.1.4.1.22554.999.2"), &Null)
        .finish()
        .unwrap();
    let request = CertificationRequestBuilder::new(name("client", &mut b), spki(&octets))
        .with_attributes(attributes)
        .finish_with_ecdh_pop(&key, &to, KeyAgreeHash::SHA256)
        .unwrap();
    let read = CertificationRequest::from_der(&request).unwrap();
    let attributes: Vec<_> =
        read.info().attributes().map(|one| encode_to_vec(&one.unwrap()).unwrap()).collect();
    let (ordered, reversed) = (attributes.concat(), [&attributes[1][..], &attributes[0]].concat());
    let swapped = with(&request, &ordered, &reversed);
    verify(&request, &to, &ra).unwrap();
    verify(&swapped, &to, &ra).unwrap();
}

/// A key that gives a MAC of another length than its hash's makes no request and proves none.
#[test]
fn a_device_that_gives_a_part() {
    struct Part(ECCDHPrivateKey<P256>, usize);
    impl ECDHPopPrivateKey for Part {
        fn algorithm(&self) -> AlgorithmIdentifier<'static> {
            ECDHPopPrivateKey::algorithm(&self.0)
        }

        fn pop_mac_out(
            &self,
            peer: &[u8],
            mac: &ECDHPopMAC<'_>,
            out: &mut [u8; MAX_MAC_LEN],
        ) -> Result<usize, PKIXError> {
            self.0.pop_mac_out(peer, mac, out).map(|_| self.1)
        }
    }
    let Scene { octets, key, certificate, request, .. } = scene();
    let to = recipient(&certificate);
    let Scene { ra, .. } = scene();
    for len in [0, 31, 33, 65] {
        let wrong = |error: PKIXError| {
            assert!(matches!(error, PKIXError::MAC(MACError::InvalidLength(_))), "{error:?}");
        };
        let key = Part(ECCDHPrivateKey::from_bytes(&key.encode()).unwrap(), len);
        wrong(pkcs10(&octets, &key, &to, KeyAgreeHash::SHA256).unwrap_err());
        let ra = Part(ECCDHPrivateKey::from_bytes(&ra.encode()).unwrap(), len);
        wrong(verify(&request, &to, &ra).unwrap_err());
    }
}

/// What a device that failed unnoticed gives, over the curve: no MAC, or one written in the wrong
/// place, or a shared secret that was never filled or is an octet short. A proof that anybody can
/// make is not accepted for it, and none is made.
#[test]
fn a_faulty_device() {
    #[derive(Clone, Copy, Debug)]
    enum Faulty {
        NoSecret,
        ShortSecret,
        NoMAC,
        PastTheMAC,
    }
    impl ECDHPopPrivateKey for Faulty {
        fn algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier {
                algorithm: ID_EC_PUBLIC_KEY,
                parameters: Some(AlgorithmParameters::OID(P256::OID)),
            }
        }

        fn pop_mac_out(
            &self,
            _peer: &[u8],
            mac: &ECDHPopMAC<'_>,
            out: &mut [u8; MAX_MAC_LEN],
        ) -> Result<usize, PKIXError> {
            let short = KeyMaterial::<32>::from_bytes_as_type(&[7; 31], KeyType::SharedSecret);
            match self {
                Faulty::NoSecret => mac.compute_out(&KeyMaterial::<32>::new(), out),
                Faulty::ShortSecret => mac.compute_out(&short.unwrap(), out),
                Faulty::NoMAC => Ok(32),
                Faulty::PastTheMAC => {
                    out[32..].fill(0xA5);
                    Ok(32)
                }
            }
        }
    }
    let Scene { octets, certificate, request, .. } = scene();
    let to = recipient(&certificate);
    let forged = |mac: &[u8]| {
        let hash_value = OctetString::new(mac);
        let named = Some(to.issuer_and_serial().clone());
        let value = DhSigStatic { issuer_and_serial: named, hash_value };
        with_value(&request, &algorithm(None), 0, &encode_to_vec(&value).unwrap())
    };
    // HMAC under the hash of the two names alone or with the short secret, and zeros.
    let k = |secret: &[u8]| {
        let read = Certificate::from_der(&certificate).unwrap();
        let name = |name: &Name<'_>| encode_to_vec(name).unwrap();
        hash_of(KeyAgreeHash::SHA256, &[&name(read.subject()), secret, &name(read.issuer())])
    };
    let info = CertificationRequest::from_der(&request).unwrap().info_raw();
    let under = |secret| hmac_of(KeyAgreeHash::SHA256, k(secret), info);
    for (device, mac) in [
        (Faulty::NoSecret, under(&[])),
        (Faulty::ShortSecret, under(&[7; 31])),
        (Faulty::NoMAC, vec![0; 32]),
        (Faulty::PastTheMAC, vec![0; 32]),
    ] {
        for error in [
            verify(&forged(&mac), &to, &device).unwrap_err(),
            pkcs10(&octets, &device, &to, KeyAgreeHash::SHA256).unwrap_err(),
        ] {
            let PKIXError::MAC(error) = error else { panic!("{device:?}: {error:?}") };
            assert_ne!(error, MACError::VerificationFailed, "{device:?}");
        }
    }
}

/// A buffer that is too small is left zeroized.
#[test]
fn a_small_buffer() {
    let Scene { octets, key, certificate, request, .. } = scene();
    let to = recipient(&certificate);
    let mut scratch = Vec::new();
    let subject = name("client", &mut scratch);
    for len in 0..=request.len() {
        let mut out = vec![0x55; len];
        let made = CertificationRequestBuilder::new(subject.clone(), spki(&octets))
            .finish_with_ecdh_pop_out(&key, &to, KeyAgreeHash::SHA256, &mut out);
        assert!(matches!(made, Err(PKIXError::ASN1(_))), "{len}: {made:?}");
        assert!(out.iter().all(|octet| *octet == 0));
    }
}

/// Both in one PKI Request of CMC, whose reader keeps what the MACs are over.
#[test]
fn in_cmc() {
    let Scene { octets, key, certificate, ra, request, .. } = scene();
    let to = recipient(&certificate);
    let other = crmf(&octets, &key, &to, KeyAgreeHash::SHA384).unwrap();
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    builder.add_certification_request(&CertificationRequest::from_der(&request).unwrap()).unwrap();
    builder.add_cert_req_msg(&CertReqMsg::from_der(&other).unwrap()).unwrap();
    let message = builder.finish().unwrap().to_vec();
    let message = PKIData::from_der(&message).unwrap();
    let mut proved = 0;
    for request in message.req_sequence.value.iter() {
        let proof = match request.unwrap() {
            TaggedRequest::tcr(request) => request.certification_request.ecdh_pop().unwrap(),
            TaggedRequest::crm(request) => request.ecdh_pop().unwrap(),
            other => panic!("{other:?}"),
        };
        proof.unwrap().verify(&to, &ra).unwrap();
        proved += 1;
    }
    assert_eq!(proved, 2);
}

/// The sizes of the module's documentation.
#[cfg(target_pointer_width = "64")]
#[test]
fn sizes() {
    assert_eq!(size_of::<ECDHPopRecipient<'_>>(), 240);
    assert_eq!(size_of::<ECDHPop<'_>>(), 256);
    assert_eq!(size_of::<ProvedToRecipient<'_>>(), 112);
}

#[test]
fn debug_shows_no_key() {
    let Scene { certificate, request, .. } = scene();
    let proof = pop_of(&request).unwrap().unwrap();
    let shown = format!("{proof:?} {:?}", recipient(&certificate));
    assert!(shown.starts_with("ECDHPop { hash: SHA256, issuer_and_serial: "), "{shown}");
}

/// bc-java checks what is made here, and is checked (`tests/bc_java/EcdhPopInterop.java`).
#[test]
fn bc_java_checks_and_makes() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let java = |args: &[&str]| {
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/EcdhPopInterop.java");
        let output = Command::new("java").args(["-cp", &classpath, source]).args(args).output();
        let output = output.expect("java");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    let pkcs8 = |key: &ECCDHPrivateKey<P256>| {
        let mut scratch = [0; 256];
        hex::encode(encode_to_vec(&key.to_private_key_info(&mut scratch).unwrap()).unwrap())
    };
    let Scene { octets, key, certificate, ra, request, .. } = scene();
    let (to, certificate) = (recipient(&certificate), hex::encode(&certificate));
    let message = crmf(&octets, &key, &to, KeyAgreeHash::SHA256).unwrap();
    for (kind, request) in [("pkcs10", &request), ("crmf", &message)] {
        let request = hex::encode(request);
        assert_eq!(java(&["check", kind, &pkcs8(&ra), &certificate, &request]), "ok");
    }
    let make = |kind| {
        hex::decode(java(&["make", kind, &pkcs8(&key), &hex::encode(&octets), &certificate]))
            .unwrap()
    };
    let proved = make("pkcs10");
    let proved = verify(&proved, &to, &ra).unwrap();
    assert_eq!(proved.subject_public_key_info(), &spki(&octets));
    let made = make("crmf");
    let made = CertReqMsg::from_der(&made).unwrap();
    made.ecdh_pop().unwrap().unwrap().verify(&to, &ra).unwrap();
}
