//! A key agreement recipient whose private key is not the library's: a stand-in for a key
//! held in a device, which is handed the originator's key and the derivation, reads every
//! parameter of it, and gives back the key-encryption key.

#![cfg(feature = "ecdh")]

use std::cell::RefCell;

use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey};
use bouncycastle_pkix::PkixError;
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{
    ContentInfo, EnvelopedDataBuilder, Recipient, RecipientInfo, SignerIdentifier,
};
use bouncycastle_pkix::operator::KeyAgreeKeyWrapper;
use bouncycastle_pkix::operator::aes::{AesInputDecryptorProvider, AesMode, AesOutputEncryptor};
use bouncycastle_pkix::operator::ecdh::EcdhKeyWrapper;
use bouncycastle_pkix::operator::key_agree::{
    KeyAgreeHash, KeyAgreeKdf, KeyAgreePrivateKey, KeyAgreeRecipientKeyUnwrapper,
};
use bouncycastle_pkix::operator::xdh::{Hkdf, XdhKeyWrapper};
use bouncycastle_pkix::x509::AlgorithmIdentifier;
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"enveloped for a key that never leaves the token";
const UKM: &[u8] = b"user keying material";

/// What the token was asked for: the derivation, its hash, its salt and its info.
#[derive(Debug, PartialEq)]
struct Request {
    hkdf: bool,
    hash: KeyAgreeHash,
    salt: Option<Vec<u8>>,
    info: Vec<u8>,
    kek_len: usize,
}

/// The token: `K` is what is inside it, reached only by its own agreement, which rebuilds
/// the derivation from the parameters it read.
struct TokenKey<K> {
    inside: K,
    requests: RefCell<Vec<Request>>,
}

impl<K: KeyAgreePrivateKey> KeyAgreePrivateKey for TokenKey<K> {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn derive_kek_out(
        &self,
        originator: &[u8],
        kdf: &KeyAgreeKdf<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PkixError> {
        let request = match *kdf {
            KeyAgreeKdf::X963 { hash, shared_info } => Request {
                hkdf: false,
                hash,
                salt: None,
                info: shared_info.to_vec(),
                kek_len: kek.capacity(),
            },
            KeyAgreeKdf::Hkdf { hash, salt, info } => Request {
                hkdf: true,
                hash,
                salt: salt.map(<[u8]>::to_vec),
                info: info.to_vec(),
                kek_len: kek.capacity(),
            },
        };
        let rebuilt = if request.hkdf {
            KeyAgreeKdf::Hkdf {
                hash: request.hash,
                salt: request.salt.as_deref(),
                info: &request.info,
            }
        } else {
            KeyAgreeKdf::X963 { hash: request.hash, shared_info: &request.info }
        };
        let result = self.inside.derive_kek_out(originator, &rebuilt, kek);
        self.requests.borrow_mut().push(request);
        result
    }
}

fn message(wrapper: &impl KeyAgreeKeyWrapper) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"));
    let encryptor = AesOutputEncryptor::<16>::new(AesMode::Cbc, &mut rng).unwrap();
    let mut scratch = [0u8; 1024];
    let mut builder = EnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
    builder.add_key_agree_recipient(&rid, wrapper, &encryptor).unwrap();
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, encryptor, &mut message).unwrap();
    message.truncate(len);
    message
}

fn open<K: KeyAgreePrivateKey>(message: &[u8], token: &TokenKey<K>) -> Vec<u8> {
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"));
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key agreement recipient");
    };
    let encrypted_key = recipient.encrypted_key_for(&rid).unwrap().unwrap();
    let mut out = vec![0u8; message.len()];
    let provider = AesInputDecryptorProvider::new();
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(token);
    let len = enveloped
        .decrypt_out(
            &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
            &unwrapper,
            &provider,
            &mut out,
        )
        .unwrap();
    out.truncate(len);
    out
}

/// The DER of an ECC-CMS-SharedInfo ends with suppPubInfo, `[2] { OCTET STRING (4) }` over
/// the key-encryption key's length in bits.
fn ends_with_kek_bits(info: &[u8], bits: u32) -> bool {
    let mut tail = vec![0xa2, 0x06, 0x04, 0x04];
    tail.extend_from_slice(&bits.to_be_bytes());
    info.ends_with(&tail)
}

#[test]
fn an_ec_token_key_opens_a_message() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let wrapper = EcdhKeyWrapper::<P256, SHA384, 32>::new(&pk, &mut rng).unwrap().with_ukm(UKM);
    let token = TokenKey { inside: sk, requests: RefCell::new(Vec::new()) };
    assert_eq!(open(&message(&wrapper), &token), CONTENT);

    let requests = token.requests.borrow();
    let [request] = requests.as_slice() else { panic!("one derivation") };
    assert!(!request.hkdf);
    assert_eq!(request.hash, KeyAgreeHash::Sha384);
    assert_eq!(request.kek_len, 32);
    assert!(ends_with_kek_bits(&request.info, 256));
    // The user keying material is in the SharedInfo, as entityUInfo.
    assert!(request.info.windows(UKM.len()).any(|w| w == UKM));
}

#[test]
fn an_x25519_token_key_opens_a_message() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = X25519PrivateKey::generate(&mut rng).unwrap();
    let token = TokenKey { inside: sk, requests: RefCell::new(Vec::new()) };

    let wrapper = XdhKeyWrapper::<X25519, Hkdf<SHA256>, 16>::new(&pk, &mut rng).unwrap();
    assert_eq!(open(&message(&wrapper.with_ukm(UKM)), &token), CONTENT);
    let wrapper = XdhKeyWrapper::<X25519, Hkdf<SHA256>, 16>::new(&pk, &mut rng).unwrap();
    assert_eq!(open(&message(&wrapper), &token), CONTENT);

    let requests = token.requests.borrow();
    let [with_ukm, without] = requests.as_slice() else { panic!("two derivations") };
    assert!(with_ukm.hkdf && without.hkdf);
    assert_eq!(with_ukm.hash, KeyAgreeHash::Sha256);
    assert_eq!(with_ukm.kek_len, 16);
    // RFC 8418 Section 2.2: the ukm is the salt as well as the entityUInfo.
    assert_eq!(with_ukm.salt.as_deref(), Some(UKM));
    assert!(with_ukm.info.windows(UKM.len()).any(|w| w == UKM));
    assert!(ends_with_kek_bits(&with_ukm.info, 128));
    assert_eq!(without.salt, None);
    assert!(ends_with_kek_bits(&without.info, 128));
}
