//! A recipient's device that returns `Ok` without having written what it was asked for. What
//! follows from the buffer it was handed is known to everybody, so a message made from that
//! alone is refused: it neither verifies as authenticated-data nor opens as enveloped-data.
//! The same senders' messages from a secret that is one are taken, so that it is the device's
//! silence that is refused and not the form of the message.

#![cfg(all(feature = "alloc", feature = "ecdh", feature = "mac", feature = "mlkem"))]

use bouncycastle_core::errors::{KDFError, KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{HashOneShot, RNG};
use bouncycastle_digest::hkdf::HKDF;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, OID, OctetString};
use bouncycastle_pkix::cms::{
    AuthenticatedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder, RecipientIdentifier,
    RecipientKeyUnwrapper,
};
use bouncycastle_pkix::operator::aes::{AESKeyWrap, AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::kem::{
    KEM_AESKeyUnwrapper, KEM_AESKeyWrapper, KEMKDF, KEMKDFHash, KEMPrivateKey, KEMPublicKey,
};
use bouncycastle_pkix::operator::key_agree::{
    KeyAgreeHash, KeyAgreeKDF, KeyAgreePrivateKey, KeyAgreeRecipientKeyUnwrapper,
};
use bouncycastle_pkix::operator::mac::{
    HMACInputVerifierProvider, HMACOutputCalculator, InputMACVerifier, InputMACVerifierProvider,
    MACCalculator, OutputMACCalculator,
};
use bouncycastle_pkix::operator::{
    KEMEncryptedKey, KEMKeyUnwrapper, KEMKeyWrapper, KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper,
    KeyAgreeKeyWrapper, KeyUnwrapper, KeyWrapper, oid as operator_oid,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content anybody can protect";
const UKM: &[u8] = b"user keying material";
const KEK_LEN: usize = 16;

fn rid() -> RecipientIdentifier<'static> {
    RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"))
}

/// What a device hands the derivation, or gives back in place of its result.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Device {
    /// It derives from this shared secret: a device that works.
    Secret(&'static [u8]),
    /// It derives from the key material it made and did not fill.
    Unfilled,
    /// It derives from 32 zero octets, typed as a shared secret.
    ZeroSecret,
    /// It derives from 32 zero octets of the library's own typing.
    ZeroizedSecret,
    /// It leaves the key-encryption key as it came.
    NoKEK,
    /// It gives back a key-encryption key of the right length, all zero and typed as a key.
    ZeroKEK,
}

impl Device {
    /// The secret as the device holds it, for a device that derives.
    fn secret(self) -> Option<KeyMaterial<32>> {
        let mut secret = KeyMaterial::<32>::new();
        let octets: &[u8] = match self {
            Device::Secret(octets) => octets,
            Device::Unfilled => return Some(secret),
            Device::ZeroSecret => &[0; 32],
            Device::ZeroizedSecret => {
                let zeros = KeyMaterial::from_bytes_as_type(&[0; 32], KeyType::SharedSecret);
                return Some(zeros.unwrap());
            }
            Device::NoKEK | Device::ZeroKEK => return None,
        };
        do_hazardous_operations(&mut secret, |s| {
            s.set_bytes_as_type(octets, KeyType::SharedSecret)
        })
        .unwrap();
        Some(secret)
    }

    fn give(self, kek: &mut dyn KeyMaterialTrait) {
        if self == Device::ZeroKEK {
            let zeros = vec![0u8; kek.capacity()];
            do_hazardous_operations(kek, |kek| {
                kek.set_bytes_as_type(&zeros, KeyType::SymmetricCipherKey)
            })
            .unwrap();
        }
    }
}

impl KeyAgreePrivateKey for Device {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(oid::ID_X25519)
    }

    fn derive_kek_out(
        &self,
        _originator: &[u8],
        kdf: &KeyAgreeKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        match self.secret() {
            Some(secret) => kdf.derive_out(&secret, kek),
            None => {
                self.give(kek);
                Ok(())
            }
        }
    }
}

impl KEMPrivateKey for Device {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
    }

    fn derive_kek_out(
        &self,
        _ct: &[u8],
        kdf: &KEMKDF<'_>,
        kek: &mut dyn KeyMaterialTrait,
    ) -> Result<(), PKIXError> {
        match self.secret() {
            Some(secret) => kdf.derive_out(&secret, kek),
            None => {
                self.give(kek);
                Ok(())
            }
        }
    }
}

/// How the sender comes to the key-encryption key.
#[derive(Clone, Copy, Debug)]
enum Sent {
    /// By the scheme's derivation from this secret.
    Derived(&'static [u8]),
    /// It is zeros.
    Zeros,
}

/// `id-aes128-wrap` as an AlgorithmIdentifier.
const AES128_WRAP_DER: [u8; 13] =
    [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05];

fn kek_wrap(octets: &[u8]) -> AESKeyWrap<KEK_LEN> {
    let mut kek = KeyMaterial::<KEK_LEN>::new();
    do_hazardous_operations(&mut kek, |kek| {
        kek.set_bytes_as_type(octets, KeyType::SymmetricCipherKey)
    })
    .unwrap();
    AESKeyWrap::from_key_material_allow_weak(&kek).unwrap()
}

fn hkdf(salt: &[u8], secret: &[u8], info: &[u8]) -> Vec<u8> {
    let material = |octets: &[u8]| {
        let mut key = KeyMaterial::<32>::new();
        do_hazardous_operations(&mut key, |k| k.set_bytes_as_type(octets, KeyType::SharedSecret))
            .unwrap();
        key
    };
    let mut okm = KeyMaterial::<KEK_LEN>::new();
    let (salt, secret) = (material(salt), material(secret));
    if salt.key_len() == 0 {
        HKDF::<SHA256>::extract_and_expand_out(
            &KeyMaterial0::new(),
            &secret,
            info,
            KEK_LEN,
            &mut okm,
        )
    } else {
        let salt =
            KeyMaterial::<32>::from_bytes_as_type(salt.ref_to_bytes(), KeyType::MACKey).unwrap();
        HKDF::<SHA256>::extract_and_expand_out(&salt, &secret, info, KEK_LEN, &mut okm)
    }
    .unwrap();
    okm.ref_to_bytes().to_vec()
}

/// A sender that holds no secret of the recipient's: the originator's key is no key at all.
#[derive(Clone, Copy, Debug)]
struct KeyAgreeSender {
    hkdf: bool,
    ukm: Option<&'static [u8]>,
    kek: Sent,
}

impl KeyAgreeSender {
    /// The DER of the `ECC-CMS-SharedInfo` (RFC 5753 Section 7.2).
    fn shared_info(&self) -> Vec<u8> {
        let mut body = AES128_WRAP_DER.to_vec();
        if let Some(ukm) = self.ukm {
            body.extend_from_slice(&[0xA0, ukm.len() as u8 + 2, 0x04, ukm.len() as u8]);
            body.extend_from_slice(ukm);
        }
        body.extend_from_slice(&[0xA2, 0x06, 0x04, 0x04, 0, 0, 0, 128]);
        let mut info = vec![0x30, body.len() as u8];
        info.extend_from_slice(&body);
        info
    }

    fn kek(&self) -> Vec<u8> {
        match self.kek {
            Sent::Zeros => vec![0; KEK_LEN],
            Sent::Derived(secret) if self.hkdf => {
                hkdf(self.ukm.unwrap_or_default(), secret, &self.shared_info())
            }
            Sent::Derived(secret) => {
                let input = [secret, &[0, 0, 0, 1], &self.shared_info()].concat();
                SHA256::hash(&input)[..KEK_LEN].to_vec()
            }
        }
    }
}

impl KeyAgreeKeyWrapper for KeyAgreeSender {
    fn originator_algorithm(&self) -> AlgorithmIdentifier<'_> {
        AlgorithmIdentifier::new(oid::ID_X25519)
    }

    fn originator_public_key_len(&self) -> usize {
        32
    }

    fn ukm(&self) -> Option<&[u8]> {
        self.ukm
    }

    fn key_encryption_algorithm(&self) -> AlgorithmIdentifier<'_> {
        let algorithm = if self.hkdf {
            operator_oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME
        } else {
            operator_oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME
        };
        let wrap = Any::from_der(&AES128_WRAP_DER).unwrap();
        AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Unknown(wrap)) }
    }

    fn wrapped_len(&self, key_len: usize) -> usize {
        key_len + 8
    }

    fn wrap_out(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        originator: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError> {
        originator[..32].fill(0x42);
        Ok((32, kek_wrap(&self.kek()).wrap_out(rng, key, out)?))
    }
}

/// As [`KeyAgreeSender`], to a KEM's key: the ciphertext is no encapsulation.
#[derive(Clone, Copy, Debug)]
struct KEMSender {
    kek: Sent,
}

impl KEMKeyWrapper for KEMSender {
    fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
    }

    fn kdf_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(operator_oid::ID_ALG_HKDF_WITH_SHA256)
    }

    fn wrap_algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(operator_oid::ID_AES128_WRAP)
    }

    fn kek_len(&self) -> u16 {
        KEK_LEN as u16
    }

    fn ukm(&self) -> Option<&[u8]> {
        None
    }

    fn ciphertext_len(&self) -> usize {
        768
    }

    fn wrapped_len(&self, key_len: usize) -> usize {
        key_len + 8
    }

    fn wrap_out(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        kemct: &mut [u8],
        out: &mut [u8],
    ) -> Result<(usize, usize), PKIXError> {
        kemct[..768].fill(0x42);
        let kek = match self.kek {
            Sent::Zeros => vec![0; KEK_LEN],
            Sent::Derived(secret) => {
                // `CMSORIforKEMOtherInfo` (RFC 9629 Section 5), kekLength 16 and no ukm.
                let info = [&[0x30, 0x10][..], &AES128_WRAP_DER, &[0x02, 0x01, 0x10]].concat();
                hkdf(&[], secret, &info)
            }
        };
        Ok((768, kek_wrap(&kek).wrap_out(rng, key, out)?))
    }
}

fn authenticated<C: OutputMACCalculator<'static>>(
    calculator: C,
    add: impl FnOnce(&mut AuthenticatedDataBuilder<'_, C>, &mut DefaultRNG),
) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator);
    add(&mut builder, &mut DefaultRNG::default());
    builder.finish(CONTENT).unwrap()
}

fn enveloped(
    add: impl FnOnce(&mut EnvelopedDataBuilder<'_, AESOutputEncryptor<16>>, &mut DefaultRNG),
) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor);
    add(&mut builder, &mut rng);
    builder.finish(CONTENT).unwrap()
}

fn verify<U: RecipientKeyUnwrapper<Kind>, Kind>(
    message: &[u8],
    unwrapper: &U,
) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let data = info.authenticated_data()?;
    data.verify(&data.recipient_for(&rid())?, unwrapper).map(|content| content.to_vec())
}

fn open<U: RecipientKeyUnwrapper<Kind>, Kind>(
    message: &[u8],
    unwrapper: &U,
) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let data = info.enveloped_data()?;
    data.decrypt(&data.recipient_for(&rid())?, unwrapper)
}

/// A secret that is one.
const SECRET: &[u8] = &[7; 32];

fn zeroized() -> KeyMaterialError {
    KeyMaterialError::ActingOnZeroizedKey
}

/// Each way of not giving a key, what a sender makes of it, and how it is refused.
fn faults() -> [(Device, Sent, CMSError); 5] {
    let secret = || CMSError::PKIX(PKIXError::KDF(KDFError::KeyMaterialError(zeroized())));
    let kek = |error| CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::from(error)));
    [
        (Device::Unfilled, Sent::Derived(&[]), secret()),
        (Device::ZeroSecret, Sent::Derived(&[0; 32]), secret()),
        (Device::ZeroizedSecret, Sent::Derived(&[0; 32]), secret()),
        (Device::ZeroKEK, Sent::Zeros, kek(zeroized())),
        (Device::NoKEK, Sent::Zeros, kek(KeyMaterialError::InvalidLength)),
    ]
}

#[test]
fn a_key_agreement_device_that_gives_no_secret_opens_nothing() {
    for (hkdf, ukm) in [(false, None), (false, Some(UKM)), (true, None), (true, Some(UKM))] {
        let messages = |kek| {
            let sender = KeyAgreeSender { hkdf, ukm, kek };
            let mac = HMACOutputCalculator::<SHA256>::new(&mut DefaultRNG::default()).unwrap();
            (
                authenticated(mac, |b, rng| {
                    b.add_key_agree_recipient(&rid(), &sender, rng).unwrap();
                }),
                enveloped(|b, rng| {
                    b.add_key_agree_recipient(&rid(), &sender, rng).unwrap();
                }),
            )
        };
        let (data, sealed) = messages(Sent::Derived(SECRET));
        let working = Device::Secret(SECRET);
        let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&working);
        assert_eq!(verify(&data, &unwrapper).unwrap(), CONTENT);
        assert_eq!(open(&sealed, &unwrapper).unwrap(), CONTENT);

        for (device, sent, refusal) in faults() {
            let case = format!("{device:?}, HKDF {hkdf}, ukm {}", ukm.is_some());
            let (data, sealed) = messages(sent);
            let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&device);
            assert_eq!(verify(&data, &unwrapper).as_ref(), Err(&refusal), "{case}");
            assert_eq!(open(&sealed, &unwrapper).as_ref(), Err(&refusal), "{case}");
        }
    }
}

#[test]
fn a_kem_device_that_gives_no_secret_opens_nothing() {
    let messages = |kek| {
        let sender = KEMSender { kek };
        let mac = HMACOutputCalculator::<SHA256>::new(&mut DefaultRNG::default()).unwrap();
        (
            authenticated(mac, |b, rng| b.add_kem_recipient(&rid(), &sender, rng).unwrap()),
            enveloped(|b, rng| b.add_kem_recipient(&rid(), &sender, rng).unwrap()),
        )
    };
    let (data, sealed) = messages(Sent::Derived(SECRET));
    let working = Device::Secret(SECRET);
    let unwrapper = KEM_AESKeyUnwrapper::new(&working);
    assert_eq!(verify(&data, &unwrapper).unwrap(), CONTENT);
    assert_eq!(open(&sealed, &unwrapper).unwrap(), CONTENT);

    for (device, sent, refusal) in faults() {
        let (data, sealed) = messages(sent);
        let unwrapper = KEM_AESKeyUnwrapper::new(&device);
        assert_eq!(verify(&data, &unwrapper).as_ref(), Err(&refusal), "{device:?}");
        assert_eq!(open(&sealed, &unwrapper).as_ref(), Err(&refusal), "{device:?}");
    }
}

/// A device that unwraps, and says it wrote a key of this length. What it wrote is after it, where
/// there is room.
struct Silent(usize);

impl KeyUnwrapper for Silent {
    fn unwrap_out(
        &self,
        _algorithm: &AlgorithmIdentifier<'_>,
        _wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        out.iter_mut().skip(self.0).for_each(|octet| *octet = 0xA5);
        Ok(self.0)
    }
}

struct SilentKEM(usize);

impl KEMKeyUnwrapper for SilentKEM {
    fn unwrap_out(&self, _: &KEMEncryptedKey<'_>, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.iter_mut().skip(self.0).for_each(|octet| *octet = 0xA5);
        Ok(self.0)
    }
}

struct SilentKeyAgree(usize);

impl KeyAgreeKeyUnwrapper for SilentKeyAgree {
    fn unwrap_out(&self, _: &KeyAgreeEncryptedKey<'_>, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.iter_mut().skip(self.0).for_each(|octet| *octet = 0xA5);
        Ok(self.0)
    }
}

/// HMAC with SHA-256 under zeros, which wraps another key, `named`, for the recipient: a device
/// that does not unwrap does not notice. It authenticates the content alone.
struct ZeroKeyMAC {
    taken: Vec<u8>,
    named: &'static [u8],
}

impl ZeroKeyMAC {
    fn new(named: &'static [u8]) -> Self {
        ZeroKeyMAC { taken: Vec::new(), named }
    }
}

impl MACCalculator<'static> for ZeroKeyMAC {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        HMACOutputCalculator::<SHA256>::new(&mut DefaultRNG::default())
            .unwrap()
            .algorithm_identifier()
    }

    fn max_mac_len(&self) -> usize {
        32
    }

    fn do_update(&mut self, data: &[u8]) {
        self.taken.extend_from_slice(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        // RFC 2104: a key of zeros leaves the pads as they are.
        let inner = SHA256::hash(&[&[0x36; 64], self.taken.as_slice()].concat());
        out[..32].copy_from_slice(&SHA256::hash(&[&[0x5C; 64], inner.as_slice()].concat()));
        Ok(32)
    }
}

impl OutputMACCalculator<'static> for ZeroKeyMAC {
    fn key(&self) -> &[u8] {
        self.named
    }

    fn digest_algorithm(&self) -> OID<'static> {
        operator_oid::ID_SHA256
    }
}

/// Whichever kind of recipient the device unwraps for, a content key of zeros, or of no
/// octets, is refused before anything is verified or decrypted with it.
#[test]
fn a_device_that_unwraps_nothing_opens_nothing() {
    let kek = kek_wrap(&[9; KEK_LEN]);
    let agree = KeyAgreeSender { hkdf: false, ukm: None, kek: Sent::Derived(SECRET) };
    let kem = KEMSender { kek: Sent::Derived(SECRET) };
    let by_rid = authenticated(ZeroKeyMAC::new(&[1; 32]), |b, rng| {
        b.add_key_trans_recipient(&rid(), &kek, rng).unwrap();
    });
    let by_kem = authenticated(ZeroKeyMAC::new(&[1; 32]), |b, rng| {
        b.add_kem_recipient(&rid(), &kem, rng).unwrap();
    });
    let by_agreement = authenticated(ZeroKeyMAC::new(&[1; 32]), |b, rng| {
        b.add_key_agree_recipient(&rid(), &agree, rng).unwrap();
    });
    let refusal =
        CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::KeyMaterialError(zeroized())));
    for len in [32, 0] {
        assert_eq!(verify(&by_rid, &Silent(len)).as_ref(), Err(&refusal));
        assert_eq!(verify(&by_kem, &SilentKEM(len)).as_ref(), Err(&refusal));
        assert_eq!(verify(&by_agreement, &SilentKeyAgree(len)).as_ref(), Err(&refusal));
    }
    // A length that is not that of a key that can have been written.
    for len in [41, 64, 65, usize::MAX] {
        let refused = Err(CMSError::UnsupportedRecipient);
        assert_eq!(verify(&by_rid, &Silent(len)), refused, "{len}");
    }
    let sealed = enveloped(|b, rng| b.add_key_trans_recipient(&rid(), &kek, rng).unwrap());
    assert_eq!(open(&sealed, &Silent(16)).as_ref(), Err(&refusal));
    // The MAC is right for a key of zeros, and the provider takes the key it is given.
    let info = ContentInfo::from_ber(&by_rid, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    let mut verifier = HMACInputVerifierProvider::new().get(&data.mac_algorithm, &[0; 32]).unwrap();
    verifier.do_update(CONTENT);
    assert_eq!(verifier.do_verify_final(data.mac.as_bytes()), Ok(()));
}

/// A builder gives no recipient a content key that is none: what it then protects would be
/// under a key that anybody has.
#[test]
fn a_content_key_that_is_none_is_given_to_nobody() {
    let refusal =
        CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::KeyMaterialError(zeroized())));
    let kek = kek_wrap(&[9; KEK_LEN]);
    let agree = KeyAgreeSender { hkdf: false, ukm: None, kek: Sent::Derived(SECRET) };
    let kem = KEMSender { kek: Sent::Derived(SECRET) };
    let mut rng = DefaultRNG::default();
    for key in [&[][..], &[0; 32]] {
        let mut scratch = Vec::new();
        let mut builder =
            AuthenticatedDataBuilder::new_vec_backed(&mut scratch, ZeroKeyMAC::new(key));
        let refused = [
            builder.add_kek_recipient(b"kek", &kek, &mut rng),
            builder.add_key_trans_recipient(&rid(), &kek, &mut rng),
            builder.add_kem_recipient(&rid(), &kem, &mut rng),
            builder.add_key_agree_recipient(&rid(), &agree, &mut rng),
        ];
        for refused in refused {
            assert_eq!(refused.as_ref(), Err(&refusal));
        }
    }
}

/// A public key whose device encapsulates and hands back no secret wraps nothing.
#[test]
fn an_encapsulation_without_a_secret_wraps_nothing() {
    struct NoSecret(Device);
    impl KEMPublicKey for NoSecret {
        type SharedSecret = KeyMaterial<32>;

        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
        }

        fn ciphertext_len(&self) -> usize {
            768
        }

        fn encaps_out(
            &self,
            _rng: &mut dyn RNG,
            _ct: &mut [u8],
        ) -> Result<KeyMaterial<32>, PKIXError> {
            Ok(self.0.secret().unwrap())
        }
    }
    for device in [Device::Unfilled, Device::ZeroSecret, Device::ZeroizedSecret] {
        let pk = NoSecret(device);
        let wrapper = KEM_AESKeyWrapper::<_, SHA256, 16>::new(&pk);
        let mut out = [0xA5; 24];
        assert_eq!(
            wrapper.wrap_out(&mut DefaultRNG::default(), &[1; 16], &mut [0; 768], &mut out),
            Err(PKIXError::KDF(KDFError::KeyMaterialError(zeroized()))),
            "{device:?}"
        );
        assert_eq!(out, [0; 24]);
    }
}

/// Every hash's derivation refuses a secret that is none, and one whose type says that it is none
/// whatever its octets are, and writes no key.
#[test]
fn no_derivation_takes_a_secret_that_is_none() {
    let refusal = || Err(PKIXError::KDF(KDFError::KeyMaterialError(zeroized())));
    let none = [Device::Unfilled, Device::ZeroSecret, Device::ZeroizedSecret];
    let none = none.map(|device| device.secret().unwrap());
    let typed = KeyMaterial::<32>::from_bytes_as_type(&[7; 32], KeyType::Zeroized).unwrap();
    for secret in none.iter().chain([&typed]) {
        for hash in
            [KeyAgreeHash::SHA224, KeyAgreeHash::SHA256, KeyAgreeHash::SHA384, KeyAgreeHash::SHA512]
        {
            let mut kdfs = vec![KeyAgreeKDF::X963 { hash, shared_info: b"info" }];
            if hash != KeyAgreeHash::SHA224 {
                kdfs.push(KeyAgreeKDF::HKDF { hash, salt: None, info: b"info" });
                kdfs.push(KeyAgreeKDF::HKDF { hash, salt: Some(UKM), info: b"info" });
            }
            for kdf in kdfs {
                let mut kek = KeyMaterial::<32>::new();
                assert_eq!(kdf.derive_out(secret, &mut kek), refusal(), "{secret:?}, {kdf:?}");
                assert_eq!(kek.key_len(), 0);
            }
        }
        for hash in [KEMKDFHash::SHA256, KEMKDFHash::SHA384, KEMKDFHash::SHA512] {
            let mut kek = KeyMaterial::<32>::new();
            let kdf = KEMKDF::HKDF { hash, info: b"info" };
            assert_eq!(kdf.derive_out(secret, &mut kek), refusal(), "{secret:?}, {kdf:?}");
            assert_eq!(kek.key_len(), 0);
        }
    }
}
