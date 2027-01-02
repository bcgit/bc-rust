//! HPKE over a KEM key held in a device that reports success without having written the shared
//! secret or the encapsulated key. The key schedule over what it left is one that anybody can
//! compute, so a message sealed that way must not open, and none must be sealed.

use bouncycastle_core::errors::{KEMError, KeyMaterialError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{AEADEncryptionKey, FromKeyMaterial};
use bouncycastle_core::traits::{AlgorithmInfo, KEMDecapsulator, KEMEncapsulator, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::dhkem::{AuthDecapsulatingKey, AuthEncapsulatingKey, hazmat};
use bouncycastle_ec::x25519::{X25519PrivateKey, X25519PublicKey};
use bouncycastle_hybrid::hpke::{
    HPKEAuthRecipient, HPKEAuthSender, HPKEError, HPKEParams, HPKERecipient, HPKESender, PSK,
};
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;

type Params<'p> = HPKEParams<'p, SHA256, AES128Key<GCM>>;

const ENC: [u8; 32] = [9; 32];
const INFO: &[u8] = b"info";
const SECRET: [u8; 32] = [7; 32];

/// What the device leaves for the shared secret when it reports success.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Gives {
    /// [`SECRET`]: a device that works.
    Secret,
    /// The buffer as it came.
    Nothing,
    /// Zeros, typed as a key.
    Zeros,
    /// Sixteen zeros, typed as a key, with other octets after them, outside the length.
    ZerosInLength,
    /// Octets that are not zero, under the type of a key that holds nothing.
    TypedZeroized,
    /// One octet too few.
    Short,
}

impl Gives {
    const NONE: [Gives; 4] =
        [Gives::Nothing, Gives::Zeros, Gives::ZerosInLength, Gives::TypedZeroized];

    fn give(self, ss: &mut KeyMaterial<32>) {
        let (octets, key_type, len) = match self {
            Gives::Nothing => return,
            Gives::Secret => (SECRET, KeyType::CryptographicRandom, 32),
            Gives::Zeros => ([0; 32], KeyType::CryptographicRandom, 32),
            Gives::ZerosInLength => {
                let mut octets = [0; 32];
                octets[16..].fill(0xA5);
                (octets, KeyType::CryptographicRandom, 16)
            }
            Gives::TypedZeroized => (SECRET, KeyType::Zeroized, 32),
            Gives::Short => (SECRET, KeyType::CryptographicRandom, 31),
        };
        do_hazardous_operations(ss, |ss| {
            ss.ref_to_bytes_mut()?.copy_from_slice(&octets);
            ss.set_key_len(len)?;
            ss.set_key_type(key_type)
        })
        .unwrap();
    }
}

/// A key pair in the device, its public half too: what it gives for the shared secret, and for the
/// encapsulated key.
struct Device(Gives, [u8; 32]);

impl AlgorithmInfo for &Device {
    fn alg_name(&self) -> &'static str {
        "device"
    }
    fn max_security_strength(&self) -> SecurityStrength {
        SecurityStrength::_128bit
    }
}

impl KEMDecapsulator<32, 32> for &Device {
    fn decaps_out(&self, _: &[u8; 32], ss: &mut KeyMaterial<32>) -> Result<usize, KEMError> {
        self.0.give(ss);
        Ok(32)
    }
}

impl KEMEncapsulator<32, 32> for &Device {
    fn encaps_out(
        &self,
        _: &mut dyn RNG,
        enc: &mut [u8; 32],
        ss: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        *enc = self.1;
        self.0.give(ss);
        Ok(32)
    }
}

impl DecapsulatingKey<(), 32, 32> for Device {
    type Algorithm = <X25519PrivateKey as DecapsulatingKey<(), 32, 32>>::Algorithm;
    type Decapsulator<'k> = &'k Device;
    fn create_decapsulator(&self, _: ()) -> Result<&Device, KEMError> {
        Ok(self)
    }
}

impl EncapsulatingKey<(), 32, 32> for Device {
    type Algorithm = <X25519PublicKey as EncapsulatingKey<(), 32, 32>>::Algorithm;
    type Encapsulator<'k> = &'k Device;
    fn create_encapsulator(&self, _: ()) -> Result<&Device, KEMError> {
        Ok(self)
    }
}

impl AuthDecapsulatingKey<32, 32> for Device {
    type SenderPublicKey = ();
    fn auth_decaps_out(
        &self,
        enc: &[u8; 32],
        _: &(),
        ss: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        KEMDecapsulator::decaps_out(&self, enc, ss)
    }
}

impl AuthEncapsulatingKey<32, 32> for Device {
    type SenderPrivateKey = ();
    fn auth_encaps_out(
        &self,
        rng: &mut dyn RNG,
        _: &(),
        enc: &mut [u8; 32],
        ss: &mut KeyMaterial<32>,
    ) -> Result<usize, KEMError> {
        KEMEncapsulator::encaps_out(&self, rng, enc, ss)
    }
}

/// RFC 9180 Section 5.1's key schedule over `secret` in the Base (0) or Auth (2) mode, and `pt`
/// sealed as the first message under it, from public values and `secret` alone.
fn sealed_by_anybody(mode: u8, secret: &[u8], pt: &[u8; 6]) -> [u8; 22] {
    // KEM X25519, KDF HKDF-SHA256, AEAD AES-128-GCM.
    let suite = *b"HPKE\x00\x20\x00\x01\x00\x01";
    let extract = |label: &[u8], ikm: &[u8]| {
        let mut out = [0u8; 64];
        hazmat::labeled_extract_out::<SHA256>(&suite, &[], label, &[ikm], &mut out).unwrap();
        out
    };
    let (psk_id_hash, info_hash) = (extract(b"psk_id_hash", b""), extract(b"info_hash", INFO));
    let mut prk = KeyMaterial::<64>::new();
    hazmat::labeled_extract_prk_into::<SHA256>(&suite, secret, b"secret", &[b""], &mut prk)
        .unwrap();
    let context: [&[u8]; 3] = [&[mode], &psk_id_hash[..32], &info_hash[..32]];
    let (mut key, mut nonce) = ([0u8; 16], [0u8; 12]);
    hazmat::labeled_expand::<SHA256>(&suite, &prk, b"key", &context, &mut key).unwrap();
    hazmat::labeled_expand::<SHA256>(&suite, &prk, b"base_nonce", &context, &mut nonce).unwrap();
    let key = KeyMaterial::<16>::from_bytes_as_type(&key, KeyType::SymmetricCipherKey).unwrap();
    let key = AES128Key::<GCM>::from_key_material_allow_weak(&key).unwrap();
    let mut ct = [0u8; 22];
    assert_eq!(key.encrypt_nonce_out(&nonce, b"", pt, &mut ct).unwrap(), 22);
    ct
}

fn refusal(e: KeyMaterialError) -> HPKEError {
    HPKEError::KEMError(KEMError::KeyMaterialError(e))
}

#[test]
fn a_recipient_whose_device_gives_no_secret_opens_nothing() {
    let open = |gives, auth, ct: &[u8]| {
        let (device, mut pt) = (Device(gives, ENC), [0x11; 6]);
        let params = Params::new(INFO);
        let opened = if auth {
            device.auth_open_out(&ENC, &(), params, b"", ct, &mut pt)
        } else {
            device.open_out(&ENC, params, b"", ct, &mut pt)
        };
        (opened, pt)
    };
    for (auth, mode) in [(false, 0), (true, 2)] {
        // The message is the one a working device's key schedule opens.
        let ct = sealed_by_anybody(mode, &SECRET, b"genuin");
        assert_eq!(open(Gives::Secret, auth, &ct), (Ok(6), *b"genuin"));
        for none in Gives::NONE {
            let secret: &[u8] = if none == Gives::TypedZeroized { &SECRET } else { &[0; 32] };
            let ct = sealed_by_anybody(mode, secret, b"forged");
            let zeroized = refusal(KeyMaterialError::ActingOnZeroizedKey);
            assert_eq!(open(none, auth, &ct), (Err(zeroized), [0; 6]), "{none:?}, {auth}");
        }
        let ct = sealed_by_anybody(mode, &SECRET[..31], b"forged");
        let short = refusal(KeyMaterialError::InvalidLength);
        assert_eq!(open(Gives::Short, auth, &ct), (Err(short), [0; 6]), "{auth}");
    }
}

/// The setups of all four modes, each side's, with a device on both.
#[test]
fn no_setup_takes_what_is_no_secret_and_every_one_takes_a_secret() {
    let psk_octets = [0x3C; 32];
    let psk = KeyMaterial::<32>::from_bytes_as_type(&psk_octets, KeyType::CryptographicRandom);
    let psk = psk.unwrap();
    let mut rng = HashDRBG_SHA512::new_from_os();
    for with_psk in [false, true] {
        let params = || match with_psk {
            true => Params::new(INFO).with_psk(PSK::new(&psk, b"id").unwrap()),
            false => Params::new(INFO),
        };
        let cases = Gives::NONE
            .map(|none| (none, KeyMaterialError::ActingOnZeroizedKey))
            .into_iter()
            .chain([(Gives::Short, KeyMaterialError::InvalidLength)]);
        for (gives, e) in cases {
            let (device, e) = (Device(gives, ENC), Some(refusal(e)));
            assert_eq!(device.setup_sender(&mut rng, params()).err(), e, "{gives:?}");
            assert_eq!(device.setup_auth_sender(&mut rng, &(), params()).err(), e, "{gives:?}");
            assert_eq!(device.setup_recipient(&ENC, params()).err(), e, "{gives:?}");
            assert_eq!(device.setup_auth_recipient(&ENC, &(), params()).err(), e, "{gives:?}");
        }

        let no_enc = Device(Gives::Secret, [0; 32]);
        let refused = |e| matches!(e, Some(HPKEError::KEMError(KEMError::GenericError(_))));
        assert!(refused(no_enc.setup_sender(&mut rng, params()).err()));
        assert!(refused(no_enc.setup_auth_sender(&mut rng, &(), params()).err()));

        let works = Device(Gives::Secret, ENC);
        let (mut ct, mut pt) = ([0u8; 22], [0u8; 6]);
        let (enc, _) = works.seal_out(&mut rng, params(), b"aad", b"sealed", &mut ct).unwrap();
        assert_eq!(enc, ENC);
        assert_eq!(works.open_out(&enc, params(), b"aad", &ct, &mut pt), Ok(6));
        assert_eq!(&pt, b"sealed");
        works.auth_seal_out(&mut rng, &(), params(), b"aad", b"authed", &mut ct).unwrap();
        assert_eq!(works.auth_open_out(&ENC, &(), params(), b"aad", &ct, &mut pt), Ok(6));
        assert_eq!(&pt, b"authed");
    }
}
