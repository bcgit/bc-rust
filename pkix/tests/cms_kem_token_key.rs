//! A KEM recipient whose private key is held as `dyn KEMPrivateKey`: a stand-in for a key
//! in a device, which is handed the ciphertext and the derivation, reads every parameter of
//! it and gives back the key-encryption key; the three ML-KEM keys in one list; and a KEM
//! whose shared secret is not ML-KEM's length.

#![cfg(all(feature = "std", feature = "mlkem"))]

use std::cell::RefCell;

use bouncycastle_core::errors::{KDFError, KEMError, KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::hkdf::HKDF;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{OID, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, CMSError, ContentInfo,
    EnvelopedDataBuilder, EnvelopedDataStreamReader, RecipientIdentifier, StreamInput,
    StreamOutput,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESAlgorithm, AESInputDecryptorProvider, AESKeyLen, AESMode,
    AESOutputEncryptor,
};
use bouncycastle_pkix::operator::kem::{
    HKDFHash, KEM_AESKeyUnwrapper, KEM_AESKeyWrapper, KEMKDF, KEMKDFHash, KEMPrivateKey,
    KEMPublicKey, KEMUnwrapPolicy, MAX_UKM_LEN,
};
use bouncycastle_pkix::operator::{
    AEADDecryptStreamKey, DecryptStreamKey, KEMEncryptedKey, KEMKeyUnwrapper, KEMKeyWrapper,
    OutputAEADEncryptor, OutputEncryptor, oid as operator_oid,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, oid};
use bouncycastle_pkix_derive::oid;
use bouncycastle_pqc::mlkem::{MLKEM512PrivateKey, MLKEM768PrivateKey, MLKEM1024PrivateKey};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"enveloped for a KEM key that never leaves the token";
const UKM: &[u8] = b"context";

/// The trait is dyn-compatible; compiling this is the assertion.
const _: fn(&dyn KEMPrivateKey) = |_| {};

fn rid() -> RecipientIdentifier<'static> {
    RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"))
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// What the token was asked for: the ciphertext's length, and the derivation's hash, info
/// and output length.
#[derive(Debug, PartialEq)]
struct Request {
    ct_len: usize,
    hash: KEMKDFHash,
    info: Vec<u8>,
    kek_len: usize,
}

/// The token: it holds no key, only the way to its device, which is asked with the
/// derivation rebuilt from the parameters the token read.
struct TokenKey<'d> {
    device: &'d dyn KEMPrivateKey,
    requests: RefCell<Vec<Request>>,
}

impl<'d> TokenKey<'d> {
    fn new(device: &'d dyn KEMPrivateKey) -> Self {
        TokenKey { device, requests: RefCell::new(Vec::new()) }
    }
}

impl KEMPrivateKey for TokenKey<'_> {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.device.kem_algorithm()
    }

    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let KEMKDF::HKDF { hash, info } = *kdf;
        let request =
            Request { ct_len: ct.len(), hash, info: info.to_vec(), kek_len: kek.capacity() };
        let rebuilt = KEMKDF::HKDF { hash: request.hash, info: &request.info };
        let result = self.device.derive_kek_out(ct, &rebuilt, kek);
        self.requests.borrow_mut().push(request);
        result
    }
}

fn enveloped(wrapper: &impl KEMKeyWrapper) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_kem_recipient(&rid(), wrapper, &encryptor).unwrap();
    builder.finish(CONTENT, encryptor).unwrap()
}

fn auth_enveloped(wrapper: &impl KEMKeyWrapper) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_kem_recipient(&rid(), wrapper, &encryptor).unwrap();
    builder.finish(CONTENT, encryptor).unwrap()
}

fn enveloped_stream(wrapper: &impl KEMKeyWrapper) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_kem_recipient(&rid(), wrapper, &encryptor).unwrap();
    let key = encryptor.stream_key().unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&encryptor, &key, &mut output).unwrap();
    CONTENT.chunks(7).for_each(|part| output.write_content(&mut writer, part).unwrap());
    output.finish(writer).unwrap();
    output.into_inner()
}

fn auth_enveloped_stream(wrapper: &impl KEMKeyWrapper) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_kem_recipient(&rid(), wrapper, &encryptor).unwrap();
    let key = encryptor.stream_key().unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&encryptor, &key, &mut output).unwrap();
    CONTENT.chunks(7).for_each(|part| output.write_content(&mut writer, part).unwrap());
    output.finish(writer).unwrap();
    output.into_inner()
}

fn open(message: &[u8], sk: &dyn KEMPrivateKey) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.recipient_for(&rid())?;
    enveloped.decrypt(&recipient, &KEM_AESKeyUnwrapper::new(sk), &AESInputDecryptorProvider::new())
}

fn open_auth(message: &[u8], sk: &dyn KEMPrivateKey) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.auth_enveloped_data()?;
    let recipient = enveloped.recipient_for(&rid())?;
    enveloped.decrypt(&recipient, &KEM_AESKeyUnwrapper::new(sk), &AESInputDecryptorProvider::new())
}

fn open_stream(message: &[u8], sk: &dyn KEMPrivateKey) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut reader = EnvelopedDataStreamReader::new_vec_backed(&mut scratch);
    let mut input = StreamInput::new(message, 64);
    input.read_header(&mut reader).unwrap();
    let provider = AESInputDecryptorProvider::new();
    let key = reader.stream_key_for(&rid(), &KEM_AESKeyUnwrapper::new(sk), &provider).unwrap();
    let mut stream = key.decrypt_stream();
    let mut plain = Vec::new();
    while let Some(piece) = input.read_decrypted(&mut reader, &mut stream).unwrap() {
        plain.extend_from_slice(piece);
    }
    plain.extend_from_slice(input.finish_decrypted(&reader, stream).unwrap());
    plain
}

fn open_auth_stream(message: &[u8], sk: &dyn KEMPrivateKey) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut reader = AuthEnvelopedDataStreamReader::new_vec_backed(&mut scratch);
    let mut input = StreamInput::new(message, 64);
    input.read_header(&mut reader).unwrap();
    let provider = AESInputDecryptorProvider::new();
    let key = reader.stream_key_for(&rid(), &KEM_AESKeyUnwrapper::new(sk), &provider).unwrap();
    let mut stream = key.decrypt_stream();
    let mut plain = Vec::new();
    while let Some(piece) = input.read_decrypted(&mut reader, &mut stream).unwrap() {
        plain.extend_from_slice(piece);
    }
    plain.extend_from_slice(input.finish_decrypted(&reader, stream).unwrap());
    plain
}

/// The DER of a `CMSORIforKEMOtherInfo` (RFC 9629 Section 5) for an AES key wrap: the
/// form of RFC 9936 Appendix C's "3010300B0609608648016503040105020110", with the key
/// wrap's last arc, the length and the user keying material as given.
fn other_info(wrap_arc: u8, kek_len: u8, ukm: Option<&[u8]>) -> Vec<u8> {
    let mut body = hex("300B06096086480165030401");
    body.extend_from_slice(&[wrap_arc, 0x02, 0x01, kek_len]);
    if let Some(ukm) = ukm {
        body.extend_from_slice(&[0xA0, ukm.len() as u8 + 2, 0x04, ukm.len() as u8]);
        body.extend_from_slice(ukm);
    }
    let mut info = vec![0x30, body.len() as u8];
    info.extend_from_slice(&body);
    info
}

#[test]
fn a_token_key_opens_each_content_type_whole_and_as_a_stream() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let token = TokenKey::new(&sk);
    let key: &dyn KEMPrivateKey = &token;

    let mut wrap_rng = DefaultRNG::default();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&pk, &mut wrap_rng);
    assert_eq!(open(&enveloped(&wrapper), key).unwrap(), CONTENT);
    assert_eq!(open_stream(&enveloped_stream(&wrapper), key), CONTENT);
    let wrapper = KEM_AESKeyWrapper::<_, SHA384, 24>::new(&pk, &mut wrap_rng).with_ukm(UKM);
    assert_eq!(open_auth(&auth_enveloped(&wrapper), key).unwrap(), CONTENT);
    assert_eq!(open_auth_stream(&auth_enveloped_stream(&wrapper), key), CONTENT);

    // Everything the derivation is made from was read: the hash, the info with the key
    // wrap, kekLength and the user keying material in it, and the length.
    let plain = Request {
        ct_len: 1088,
        hash: KEMKDFHash::SHA256,
        info: other_info(0x2D, 32, None),
        kek_len: 32,
    };
    let with_ukm = Request {
        ct_len: 1088,
        hash: KEMKDFHash::SHA384,
        info: other_info(0x19, 24, Some(UKM)),
        kek_len: 24,
    };
    let requests = token.requests.borrow();
    assert_eq!(requests.len(), 4);
    assert_eq!((&requests[0], &requests[1]), (&plain, &plain));
    assert_eq!((&requests[2], &requests[3]), (&with_ukm, &with_ukm));
}

#[test]
fn one_list_of_trait_objects_holds_each_parameter_set() {
    let mut rng = DefaultRNG::default();
    let mut wrap_rng = DefaultRNG::default();
    let (pk512, sk512) = MLKEM512PrivateKey::generate(&mut rng).unwrap();
    let (pk768, sk768) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let (pk1024, sk1024) = MLKEM1024PrivateKey::generate(&mut rng).unwrap();
    let messages = [
        enveloped(&KEM_AESKeyWrapper::<_, SHA256, 16>::new(&pk512, &mut wrap_rng)),
        enveloped(&KEM_AESKeyWrapper::<_, SHA256, 32>::new(&pk768, &mut wrap_rng)),
        enveloped(&KEM_AESKeyWrapper::<_, SHA512, 32>::new(&pk1024, &mut wrap_rng)),
    ];
    let keys: Vec<Box<dyn KEMPrivateKey>> =
        vec![Box::new(sk512), Box::new(sk768), Box::new(sk1024)];
    let algorithms = [oid::ID_ALG_ML_KEM_512, oid::ID_ALG_ML_KEM_768, oid::ID_ALG_ML_KEM_1024];
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(key.kem_algorithm(), AlgorithmIdentifier::new(algorithms[i].clone()));
        for (j, message) in messages.iter().enumerate() {
            let opened = open(message, key.as_ref());
            if i == j {
                assert_eq!(opened.unwrap(), CONTENT);
            } else {
                assert_eq!(opened, Err(CMSError::PKIX(PKIXError::AlgorithmMismatch)));
            }
        }
    }
}

/// A KEM for the test only, with a shared secret of `SS_LEN` octets: the ciphertext is 16
/// octets from the RNG and the secret those under the key's.
struct ToyKey<const SS_LEN: usize> {
    key: [u8; SS_LEN],
    strength: SecurityStrength,
    /// The length, type and strength of each key-encryption key the private key derived.
    derived: RefCell<Vec<(usize, KeyType, SecurityStrength)>>,
}

const TOY_KEM: OID<'static> = oid!("1.3.6.1.4.1.22554.99.1");
const TOY_CT_LEN: usize = 16;

impl<const SS_LEN: usize> ToyKey<SS_LEN> {
    fn new(strength: SecurityStrength) -> Self {
        ToyKey {
            key: core::array::from_fn(|i| 0x51 ^ (3 * i) as u8),
            strength,
            derived: RefCell::new(Vec::new()),
        }
    }

    fn shared_secret(&self, ct: &[u8]) -> KeyMaterial<SS_LEN> {
        let octets: [u8; SS_LEN] = core::array::from_fn(|i| self.key[i] ^ ct[i % TOY_CT_LEN]);
        let mut secret = KeyMaterial::<SS_LEN>::new();
        do_hazardous_operations(&mut secret, |secret| {
            secret.set_bytes_as_type(&octets, KeyType::SharedSecret)?;
            secret.set_security_strength(self.strength)
        })
        .unwrap();
        secret
    }
}

impl<const SS_LEN: usize> KEMPublicKey for ToyKey<SS_LEN> {
    type SharedSecret = KeyMaterial<SS_LEN>;

    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(TOY_KEM)
    }

    fn ciphertext_len(&self) -> usize {
        TOY_CT_LEN
    }

    fn encaps_out(
        &self,
        rng: &mut dyn RNG,
        ct: &mut [u8],
    ) -> Result<Self::SharedSecret, PKIXError> {
        rng.next_bytes_out(&mut ct[..TOY_CT_LEN]).map_err(KEMError::RNGError)?;
        Ok(self.shared_secret(ct))
    }
}

impl<const SS_LEN: usize> KEMPrivateKey for ToyKey<SS_LEN> {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(TOY_KEM)
    }

    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        if ct.len() != TOY_CT_LEN {
            return Err(KEMError::DecodingError("not a toy ciphertext").into());
        }
        kdf.derive_out(&self.shared_secret(ct), kek)?;
        self.derived.borrow_mut().push((kek.key_len(), kek.key_type(), kek.security_strength()));
        Ok(())
    }
}

fn toy_round_trip<H: HKDFHash, const SS_LEN: usize, const KEK_LEN: usize>(
    key: &ToyKey<SS_LEN>,
) -> (usize, KeyType, SecurityStrength)
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut rng = DefaultRNG::default();
    let wrapper = KEM_AESKeyWrapper::<_, H, KEK_LEN>::new(key, &mut rng).with_ukm(UKM);
    let message = enveloped(&wrapper);
    let private: &dyn KEMPrivateKey = key;
    assert_eq!(open(&message, private).unwrap(), CONTENT);
    key.derived.borrow_mut().pop().unwrap()
}

/// One `dyn KEMPrivateKey` serves secrets of 16, 24 and 32 octets, and the key-encryption
/// key comes back labelled by the derivation: the least of the secret's strength and the
/// hash's, and none where the secret is shorter than HKDF credits.
#[test]
fn the_trait_object_does_not_fix_the_secrets_length() {
    use KeyType::{CryptographicRandom, Unknown};
    use SecurityStrength::{_128bit, _192bit, _256bit};
    let none = SecurityStrength::None;

    let toy16 = ToyKey::<16>::new(_128bit);
    assert_eq!(toy_round_trip::<SHA256, 16, 16>(&toy16), (16, CryptographicRandom, _128bit));
    assert_eq!(toy_round_trip::<SHA256, 16, 32>(&toy16), (32, CryptographicRandom, _128bit));
    assert_eq!(toy_round_trip::<SHA384, 16, 24>(&toy16), (24, Unknown, none));
    assert_eq!(toy_round_trip::<SHA512, 16, 32>(&toy16), (32, Unknown, none));

    let toy24 = ToyKey::<24>::new(_192bit);
    assert_eq!(toy_round_trip::<SHA256, 24, 24>(&toy24), (24, CryptographicRandom, _128bit));
    assert_eq!(toy_round_trip::<SHA384, 24, 24>(&toy24), (24, CryptographicRandom, _192bit));
    assert_eq!(toy_round_trip::<SHA384, 24, 16>(&toy24), (16, CryptographicRandom, _128bit));
    assert_eq!(toy_round_trip::<SHA512, 24, 32>(&toy24), (32, Unknown, none));

    let toy32 = ToyKey::<32>::new(_256bit);
    assert_eq!(toy_round_trip::<SHA256, 32, 32>(&toy32), (32, CryptographicRandom, _128bit));
    assert_eq!(toy_round_trip::<SHA384, 32, 32>(&toy32), (32, CryptographicRandom, _192bit));
    assert_eq!(toy_round_trip::<SHA512, 32, 32>(&toy32), (32, CryptographicRandom, _256bit));
}

/// What a device that does not derive with `KEMKDF::derive_out` gives back.
#[derive(Clone, Copy)]
enum Fill {
    /// The key-encryption key, labelled at what the derivation credits.
    Whole(SecurityStrength),
    /// Nothing: `kek` is left as it came.
    Nothing,
    /// One octet fewer than `kek` holds.
    Short,
}

/// A key whose device runs HKDF itself, from the hash and the info it read, and hands back
/// octets, which the key writes into `kek` and labels.
struct DeviceKey {
    kem: ToyKey<32>,
    fill: Fill,
}

impl KEMPrivateKey for DeviceKey {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(TOY_KEM)
    }

    fn derive_kek_out(
        &self,
        ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        let KEMKDF::HKDF { hash, info } = *kdf;
        assert_eq!(hash, KEMKDFHash::SHA256);
        let mut okm = KeyMaterial::<32>::new();
        let len = kek.capacity();
        HKDF::<SHA256>::extract_and_expand_out(
            &KeyMaterial0::new(),
            &self.kem.shared_secret(ct),
            info,
            len,
            &mut okm,
        )?;
        let octets = okm.ref_to_bytes();
        let (octets, strength) = match self.fill {
            Fill::Whole(strength) => (octets, strength),
            Fill::Nothing => return Ok(()),
            Fill::Short => (&octets[..len - 1], SecurityStrength::_128bit),
        };
        do_hazardous_operations(kek, |kek| {
            // Typed as a key, the octets are credited their whole length.
            kek.set_bytes_as_type(octets, KeyType::SymmetricCipherKey)?;
            assert_eq!(kek.security_strength(), SecurityStrength::from_bits(octets.len() * 8));
            kek.set_security_strength(strength)
        })
        .map_err(KDFError::from)?;
        Ok(())
    }
}

/// A key that derives by its own means opens a message through `&dyn KEMPrivateKey`; one
/// that leaves the key-encryption key unfilled, or short, is refused by the key wrap's key.
/// What is refused leaves the output zeroized, whether or not the key was reached.
#[test]
fn a_key_that_derives_by_its_own_means() {
    let kem = || ToyKey::<32>::new(SecurityStrength::_256bit);
    let mut rng = DefaultRNG::default();
    let sender = kem();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&sender, &mut rng);

    // A 256-bit secret under SHA-256 is credited 128 bits.
    let whole = DeviceKey { kem: kem(), fill: Fill::Whole(SecurityStrength::_128bit) };
    let key: &dyn KEMPrivateKey = &whole;
    assert_eq!(open(&enveloped(&wrapper), key).unwrap(), CONTENT);

    let (mut kemct, mut wrapped) = ([0u8; TOY_CT_LEN], [0u8; 40]);
    assert_eq!(wrapper.wrap_out(&[0xC5; 32], &mut kemct, &mut wrapped), Ok((TOY_CT_LEN, 40)));
    let (kem_id, kdf, wrap) =
        (wrapper.kem_algorithm(), wrapper.kdf_algorithm(), wrapper.wrap_algorithm());
    let encrypted = KEMEncryptedKey {
        kem: &kem_id,
        kemct: &kemct,
        kdf: &kdf,
        kek_len: 32,
        ukm: None,
        wrap: &wrap,
        encrypted_key: &wrapped,
    };
    for fill in [Fill::Nothing, Fill::Short] {
        let device = DeviceKey { kem: kem(), fill };
        let key: &dyn KEMPrivateKey = &device;
        let mut out = [0xA5u8; 40];
        assert_eq!(
            KEM_AESKeyUnwrapper::new(key).unwrap_out(&encrypted, &mut out),
            Err(PKIXError::Cipher(SymmetricCipherError::KeyMaterialError(
                KeyMaterialError::InvalidLength
            )))
        );
        assert_eq!(out, [0u8; 40]);
    }
    let mut out = [0xA5u8; 40];
    let other_length = KEMEncryptedKey { kek_len: 16, ..encrypted };
    assert_eq!(
        KEM_AESKeyUnwrapper::new(key).unwrap_out(&other_length, &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(out, [0u8; 40]);
    let mut out = [0xA5u8; 40];
    assert_eq!(KEM_AESKeyUnwrapper::new(key).unwrap_out(&encrypted, &mut out), Ok(32));
    assert_eq!(out[..32], [0xC5; 32]);
}

/// RFC 9936 Appendix C: "Alice derives the key-encryption key from the shared secret and
/// CMSORIforKEMOtherInfo using HKDF with SHA-256".
#[test]
fn the_derivation_gives_rfc_9936s_key_encryption_key() {
    let secret = hex("7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8");
    let mut shared_secret = KeyMaterial::<32>::new();
    do_hazardous_operations(&mut shared_secret, |ss| {
        ss.set_bytes_as_type(&secret, KeyType::SharedSecret)?;
        ss.set_security_strength(SecurityStrength::_128bit)
    })
    .unwrap();
    let info = hex("3010300B0609608648016503040105020110");
    assert_eq!(info, other_info(0x05, 16, None));
    let kdf = KEMKDF::HKDF { hash: KEMKDFHash::SHA256, info: &info };

    let mut kek = KeyMaterial::<16>::new();
    kdf.derive_out(&shared_secret, &mut kek).unwrap();
    assert_eq!(kek.ref_to_bytes(), hex("CF453A3E2BAE0A78701B8206C185A008"));
    assert_eq!(kek.key_type(), KeyType::CryptographicRandom);
    assert_eq!(kek.security_strength(), SecurityStrength::_128bit);

    // The length is the key's capacity, whatever the info says: HKDF's first 16 octets are
    // the same, and the hash is in the derivation.
    let mut longer = KeyMaterial::<32>::new();
    kdf.derive_out(&shared_secret, &mut longer).unwrap();
    assert_eq!(longer.key_len(), 32);
    assert_eq!(&longer.ref_to_bytes()[..16], kek.ref_to_bytes());
    let mut other = KeyMaterial::<16>::new();
    KEMKDF::HKDF { hash: KEMKDFHash::SHA384, info: &info }
        .derive_out(&shared_secret, &mut other)
        .unwrap();
    assert_ne!(other.ref_to_bytes(), kek.ref_to_bytes());
    let mut sha512 = KeyMaterial::<16>::new();
    KEMKDF::HKDF { hash: KEMKDFHash::SHA512, info: &info }
        .derive_out(&shared_secret, &mut sha512)
        .unwrap();
    assert_ne!(sha512.ref_to_bytes(), kek.ref_to_bytes());
    assert_ne!(sha512.ref_to_bytes(), other.ref_to_bytes());

    // A key with no room is the derivation's to refuse, from the description and from a key.
    let no_room = |result| {
        assert!(matches!(result, Err(PKIXError::KDF(KDFError::InvalidLength(_)))), "{result:?}")
    };
    no_room(kdf.derive_out(&shared_secret, &mut KeyMaterial0::new()));
    let (_, sk) = MLKEM512PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    no_room(sk.derive_kek_out(&[0u8; 768], &kdf, &mut KeyMaterial0::new()));
    // More than HKDF gives: 255 blocks of the hash.
    let mut too_long = KeyMaterial::<{ 255 * 32 + 1 }>::new();
    assert!(matches!(kdf.derive_out(&shared_secret, &mut too_long), Err(PKIXError::KDF(_))));
}

/// What the unwrapper refuses, it refuses before the key is asked for anything; what only
/// the key can refuse comes back as the key's error.
#[test]
fn refusals_come_before_the_key_is_asked() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let token = TokenKey::new(&sk);
    let key: &dyn KEMPrivateKey = &token;
    let mut wrap_rng = DefaultRNG::default();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&pk, &mut wrap_rng);
    let (mut kemct, mut wrapped) = ([0u8; 1088], [0u8; 40]);
    assert_eq!(wrapper.wrap_out(&[0xC5; 32], &mut kemct, &mut wrapped), Ok((1088, 40)));

    let kem = AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_768);
    let kdf = AlgorithmIdentifier::new(operator_oid::ID_ALG_HKDF_WITH_SHA256);
    let wrap = AlgorithmIdentifier::new(operator_oid::ID_AES256_WRAP);
    let encrypted = KEMEncryptedKey {
        kem: &kem,
        kemct: &kemct,
        kdf: &kdf,
        kek_len: 32,
        ukm: None,
        wrap: &wrap,
        encrypted_key: &wrapped,
    };
    let unwrapper = KEM_AESKeyUnwrapper::new(key);
    let mut out = [0u8; 40];
    assert_eq!(unwrapper.unwrap_out(&encrypted, &mut out), Ok(32));
    assert_eq!(out[..32], [0xC5; 32]);
    assert_eq!(token.requests.borrow().len(), 1);
    token.requests.borrow_mut().clear();

    let mismatch = Err(PKIXError::AlgorithmMismatch);
    let refused = Err(PKIXError::NotAcceptedByPolicy);
    let other_kem = AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_1024);
    let other_kdf = AlgorithmIdentifier::new(operator_oid::ID_ALG_HKDF_WITH_SHA384);
    let other_wrap = AlgorithmIdentifier::new(operator_oid::ID_AES128_WRAP);
    let unknown = AlgorithmIdentifier::new(operator_oid::ID_SHA256);
    let with_null = |algorithm| AlgorithmIdentifier {
        algorithm,
        parameters: Some(bouncycastle_pkix::x509::AlgorithmParameters::Null(
            bouncycastle_pkix::asn1::Null,
        )),
    };
    let (null_kem, null_kdf, null_wrap) = (
        with_null(oid::ID_ALG_ML_KEM_768),
        with_null(operator_oid::ID_ALG_HKDF_WITH_SHA256),
        with_null(operator_oid::ID_AES256_WRAP),
    );
    let mut unwrap = |encrypted: KEMEncryptedKey<'_>| unwrapper.unwrap_out(&encrypted, &mut out);
    assert_eq!(unwrap(KEMEncryptedKey { kem: &other_kem, ..encrypted }), mismatch);
    assert_eq!(unwrap(KEMEncryptedKey { kem: &null_kem, ..encrypted }), mismatch);
    assert_eq!(unwrap(KEMEncryptedKey { kdf: &unknown, ..encrypted }), mismatch);
    assert_eq!(unwrap(KEMEncryptedKey { kdf: &null_kdf, ..encrypted }), mismatch);
    assert_eq!(unwrap(KEMEncryptedKey { wrap: &unknown, ..encrypted }), mismatch);
    assert_eq!(unwrap(KEMEncryptedKey { wrap: &null_wrap, ..encrypted }), mismatch);
    // "Implementations MUST confirm that the value provided is consistent with the
    // key-encryption algorithm" (RFC 9629 Section 3), either side of it and the other
    // key wraps' lengths.
    for kek_len in [0, 16, 24, 31, 33, 0x2000] {
        assert_eq!(unwrap(KEMEncryptedKey { kek_len, ..encrypted }), mismatch);
    }
    assert_eq!(unwrap(KEMEncryptedKey { wrap: &other_wrap, ..encrypted }), mismatch);
    // User keying material longer than is taken.
    let long = [0u8; MAX_UKM_LEN + 1];
    assert!(matches!(
        unwrap(KEMEncryptedKey { ukm: Some(&long), ..encrypted }),
        Err(PKIXError::ASN1(_))
    ));

    let kdfs = [operator_oid::ID_ALG_HKDF_WITH_SHA384];
    let by_kdf = KEM_AESKeyUnwrapper::new(key).with_policy(KEMUnwrapPolicy::new().kdfs(&kdfs));
    assert_eq!(by_kdf.unwrap_out(&encrypted, &mut out), refused);
    let wraps = [operator_oid::ID_AES128_WRAP];
    let policy = KEMUnwrapPolicy::new().key_wraps(&wraps);
    let by_wrap = KEM_AESKeyUnwrapper::new(key).with_policy(policy);
    assert_eq!(by_wrap.unwrap_out(&encrypted, &mut out), refused);
    // The policy is asked first: a KEM that is not the key's is refused by it.
    let both = KEMEncryptedKey { kem: &other_kem, ..encrypted };
    assert_eq!(by_kdf.unwrap_out(&both, &mut out), refused);
    assert!(token.requests.borrow().is_empty(), "the key was asked");

    // The derivation the message names is the one the key is handed, when another
    // derivation or key wrap than the sender's is named: the key does not unwrap.
    let unwrapper = KEM_AESKeyUnwrapper::new(key);
    let cipher = |result| assert!(matches!(result, Err(PKIXError::Cipher(_))), "{result:?}");
    cipher(unwrapper.unwrap_out(&KEMEncryptedKey { kdf: &other_kdf, ..encrypted }, &mut out));
    cipher(unwrapper.unwrap_out(&KEMEncryptedKey { ukm: Some(UKM), ..encrypted }, &mut out));
    cipher(unwrapper.unwrap_out(&KEMEncryptedKey { ukm: Some(&[]), ..encrypted }, &mut out));
    // A ciphertext of the length that is not the sender's: no error of the key's (FIPS
    // 203's implicit rejection), and a key that does not unwrap.
    let mut damaged = kemct;
    damaged[100] ^= 1;
    cipher(unwrapper.unwrap_out(&KEMEncryptedKey { kemct: &damaged, ..encrypted }, &mut out));
    // One of another length is the key's to refuse.
    for kemct in [&kemct[..1087], &[0u8; 1089][..], &[][..]] {
        assert_eq!(
            unwrapper.unwrap_out(&KEMEncryptedKey { kemct, ..encrypted }, &mut out),
            Err(PKIXError::KEM(KEMError::DecodingError("not a ciphertext of this parameter set")))
        );
    }
    let requests = token.requests.borrow();
    assert_eq!(requests.len(), 7);
    assert_eq!(requests[0].hash, KEMKDFHash::SHA384);
    assert_eq!(requests[1].info, other_info(0x2D, 32, Some(UKM)));
    assert_eq!(requests[2].info, other_info(0x2D, 32, Some(&[])));
    assert_eq!(requests[3].info, other_info(0x2D, 32, None));
    assert_eq!(requests[4].ct_len, 1087);
}
