//! The `keyLength` of a PKCS #12 file's PBMAC1: one that is not the output length of the
//! MAC's hash is refused unless the caller allows it, since the parameters are not under
//! the MAC and HMAC pads a short key with zeros, and the writers here name the output
//! length.
#![cfg(all(feature = "pbe", feature = "ecdsa", feature = "std"))]

use std::num::NonZeroU32;

use bouncycastle_core::errors::MACError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::MACGenerator;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data_root;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::pbkdf2::hazmat::derive_key_allow_weak_out;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, Config, Null, OctetString, encode_to_vec};
use bouncycastle_pkix::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_HMAC_WITH_SHA256, ID_HMAC_WITH_SHA512, ID_PBKDF2, ID_PBMAC1,
    MACHash, MAX_MAC_LEN, MAX_PBMAC1_KEY_LEN, MIN_ITERATIONS, MIN_PBMAC1_KEY_LEN, PBKDF2_params,
    PBKDF2AlgorithmIdentifier, PBKDF2Salt, PBMAC1_params,
};
use bouncycastle_pkix::pkcs12::{
    BagAttributes, PFX, PFX_MACCalculator, PFXBuilder, PFXCredentialStore, PKCS12_PBMAC1,
    PKCS12Error, PKCS12Password, SafeContentsBuilder,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// Of 14 octets or more, which PBMAC1 needs to protect under where `bouncycastle-digest` is
/// built with its `fips` feature.
const PASSWORD: &str = "correct horse battery staple";
const CERTIFICATE: &str = include_str!("../pkcs12_data/certificate.hex");

const NOT_ACCEPTED: PKCS12Error = PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy);
const MAC_FAILED: PKCS12Error = PKCS12Error::PKIX(PKIXError::MAC(MACError::VerificationFailed));

fn password() -> PKCS12Password {
    PKCS12Password::new(PASSWORD).unwrap()
}

fn certificate() -> Vec<u8> {
    let text = CERTIFICATE.trim();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The PRF of a file's PBKDF2: HMAC with SHA-256 or with SHA-512.
#[derive(Clone, Copy)]
enum Prf {
    SHA256,
    SHA512,
}

/// PBKDF2 under `prf` of the password: `len` octets.
fn pbkdf2_under(prf: Prf, salt: &[u8], len: usize) -> Vec<u8> {
    let octets = KeyMaterial::<64>::from_bytes_as_type(PASSWORD.as_bytes(), KeyType::MACKey);
    let (octets, iterations) = (octets.unwrap(), NonZeroU32::new(MIN_ITERATIONS).unwrap());
    let mut dk = KeyMaterial::<MAX_PBMAC1_KEY_LEN>::new();
    match prf {
        Prf::SHA256 => derive_key_allow_weak_out::<SHA256>(&octets, salt, iterations, len, &mut dk),
        Prf::SHA512 => derive_key_allow_weak_out::<SHA512>(&octets, salt, iterations, len, &mut dk),
    }
    .unwrap();
    dk.ref_to_bytes().to_vec()
}

/// PBKDF2 under HMAC with SHA-256 of the password: `len` octets.
fn pbkdf2(salt: &[u8], len: usize) -> Vec<u8> {
    pbkdf2_under(Prf::SHA256, salt, len)
}

/// PBMAC1 with PBKDF2 under `prf`, HMAC with SHA-256 and a derived key of `key_len` octets:
/// what [`PKCS12_PBMAC1`] is at 32 under SHA-256, at a length it does not write.
struct ChosenKeyLength<'s> {
    prf: Prf,
    salt: &'s [u8],
    key_len: usize,
    parameters: &'s [u8],
}

impl<'s> ChosenKeyLength<'s> {
    fn new(prf: Prf, salt: &'s [u8], key_len: usize, parameters: &'s mut Vec<u8>) -> Self {
        let hmac = |algorithm| AlgorithmIdentifier {
            algorithm,
            parameters: Some(AlgorithmParameters::Null(Null)),
        };
        let prf_id = match prf {
            Prf::SHA256 => ID_HMAC_WITH_SHA256,
            Prf::SHA512 => ID_HMAC_WITH_SHA512,
        };
        *parameters = encode_to_vec(&PBMAC1_params {
            key_derivation_func: PBKDF2AlgorithmIdentifier {
                algorithm: ID_PBKDF2,
                parameters: PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(salt)),
                    iteration_count: MIN_ITERATIONS,
                    key_length: Some(key_len as u32),
                    prf: Some(hmac(prf_id)),
                },
            },
            message_auth_scheme: hmac(ID_HMAC_WITH_SHA256),
        })
        .unwrap();
        ChosenKeyLength { prf, salt, key_len, parameters }
    }
}

impl<'s> PFX_MACCalculator<'s> for ChosenKeyLength<'s> {
    fn digest_algorithm(&self) -> AlgorithmIdentifier<'s> {
        let parameters = Any::from_der(self.parameters).unwrap();
        AlgorithmIdentifier {
            algorithm: ID_PBMAC1,
            parameters: Some(AlgorithmParameters::Unknown(parameters)),
        }
    }

    fn mac_salt(&self) -> &'s [u8] {
        self.salt
    }

    fn iterations(&self) -> u32 {
        MIN_ITERATIONS
    }

    fn mac_out(self, auth_safe: &[u8], out: &mut [u8; MAX_MAC_LEN]) -> Result<usize, PKIXError> {
        let mut dk = KeyMaterial::<MAX_PBMAC1_KEY_LEN>::new();
        let key = pbkdf2_under(self.prf, self.salt, self.key_len);
        dk.set_bytes_as_type(&key, KeyType::MACKey).unwrap();
        let key = HMACKey::<SHA256>::from_key_material_allow_weak(&dk)?;
        let mut generator = key.create_generator();
        generator.do_update(auth_safe);
        let mac: [u8; 32] = generator.do_final();
        out[..32].copy_from_slice(&mac);
        Ok(32)
    }
}

/// A file with one certificate, not encrypted, under `mac`.
fn file<'s>(mac: impl PFX_MACCalculator<'s>) -> Vec<u8> {
    let (mut safe, mut scratch) = (Vec::new(), Vec::new());
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_certificate(&certificate(), &BagAttributes::none())
        .finish()
        .unwrap();
    PFXBuilder::new_vec_backed(&mut scratch).with_safe_contents(safe).finish(mac).unwrap()
}

/// A file under PBMAC1 with a key of `key_len` octets, derived under `prf`.
fn file_under(prf: Prf, salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut parameters = Vec::new();
    file(ChosenKeyLength::new(prf, salt, key_len, &mut parameters))
}

/// A file under PBMAC1 with a key of `key_len` octets, derived under HMAC with SHA-256.
fn file_with_key_len(salt: &[u8], key_len: usize) -> Vec<u8> {
    file_under(Prf::SHA256, salt, key_len)
}

/// The store of `der` with a key of any length taken, at the default limit.
fn store_any_key_length(
    der: &[u8],
    password: &PKCS12Password,
) -> Result<PFXCredentialStore, PKCS12Error> {
    PFXCredentialStore::from_ber_allow_any_key_length(der, password, DEFAULT_MAX_ITERATIONS)
}

/// What each constructor of the store that does not take a key of any length makes of
/// `der`.
fn stores(der: &[u8], password: &PKCS12Password) -> [Option<PKCS12Error>; 3] {
    [
        PFXCredentialStore::from_ber(der, password).err(),
        PFXCredentialStore::from_ber_with_max_total_iterations(der, password, 1 << 40).err(),
        PFXCredentialStore::from_ber_allow_no_mac(der, password).err(),
    ]
}

/// The PBKDF2 parameters of `der`'s PBMAC1, as `(keyLength, prf, messageAuthScheme)`.
fn pbmac1_of(der: &[u8]) -> (Option<u32>, String, String) {
    let pfx = PFX::from_ber(der, &mut []).unwrap();
    let algorithm = &pfx.mac_data.as_ref().unwrap().mac.digest_algorithm;
    assert_eq!(algorithm.algorithm, ID_PBMAC1);
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
        panic!("no parameters: {algorithm:?}")
    };
    let parameters = parameters.decode_as::<PBMAC1_params<'_>>(&Config::DER).unwrap();
    let kdf = parameters.key_derivation_func.parameters;
    (
        kdf.key_length,
        kdf.prf.unwrap().algorithm.to_string(),
        parameters.message_auth_scheme.algorithm.to_string(),
    )
}

fn verify(der: &[u8], password: &PKCS12Password) -> Result<(), PKCS12Error> {
    PFX::from_ber(der, &mut []).unwrap().verify_mac(password)
}

fn verify_any_key_length(der: &[u8], password: &PKCS12Password) -> Result<(), PKCS12Error> {
    let pfx = PFX::from_ber(der, &mut []).unwrap();
    pfx.verify_mac_allow_any_key_length(password, DEFAULT_MAX_ITERATIONS)
}

/// `der` with the `keyLength` of its PBKDF2 parameters, which is `from`, made `to`: the
/// INTEGER before the `prf`, HMAC with SHA-256, which is there once.
fn with_key_length(der: &[u8], from: u8, to: u8) -> Vec<u8> {
    let before =
        [0x02, 0x01, from, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09];
    let found: Vec<usize> = (0..der.len()).filter(|&at| der[at..].starts_with(&before)).collect();
    let [at] = found[..] else { panic!("keyLength found at {found:?}") };
    let mut altered = der.to_vec();
    altered[at + 2] = to;
    altered
}

/// The first salt, counting up, under which octet `at` of PBKDF2's output is zero.
fn salt_with_zero_octet(at: usize) -> [u8; 16] {
    (0u32..100_000)
        .map(|n| {
            let mut salt = [0x5Au8; 16];
            salt[..4].copy_from_slice(&n.to_be_bytes());
            salt
        })
        .find(|salt| pbkdf2(salt, at + 1)[at] == 0)
        .expect("a salt in 100 000 that makes one octet zero")
}

/// A file whose `keyLength` has been changed from 32 to 33 is refused, where the 33rd
/// octet PBKDF2 derives is zero: HMAC pads the shorter key with zeros, which makes the two
/// the same key, so the MAC is the one the file has. The same from 32 to 31, where the
/// 32nd is zero.
#[test]
fn a_changed_key_length_that_gives_the_same_hmac_key_is_refused() {
    let password = password();
    for (zero_at, changed) in [(32, 33u8), (31, 31)] {
        let salt = salt_with_zero_octet(zero_at);
        // The key of the changed length is the key of 32 octets, zeros apart.
        let (longer, key) = (pbkdf2(&salt, 33), pbkdf2(&salt, 32));
        assert_eq!(longer[..32], key[..]);
        assert_eq!(longer[zero_at], 0);

        let mut parameters = Vec::new();
        let mac = PKCS12_PBMAC1::<SHA256>::new_vec_backed(
            &password, &salt, MIN_ITERATIONS, &mut parameters,
        );
        let der = file(mac.unwrap());
        assert_eq!(verify(&der, &password), Ok(()));
        let altered = with_key_length(&der, 32, changed);
        assert_eq!(pbmac1_of(&altered).0, Some(u32::from(changed)));

        assert_eq!(verify(&altered, &password), Err(NOT_ACCEPTED), "{changed}");
        assert_eq!(stores(&altered, &password), [const { Some(NOT_ACCEPTED) }; 3], "{changed}");
        // What a caller who allows any length gives up: the changed file verifies.
        assert_eq!(verify_any_key_length(&altered, &password), Ok(()), "{changed}");
        let store = store_any_key_length(&altered, &password);
        assert_eq!(store.unwrap().certificates().count(), 1, "{changed}");
    }
}

/// A `keyLength` below or above the 32 octets HMAC with SHA-256 gives is refused, and
/// verified when any length is allowed, from [`MIN_PBMAC1_KEY_LEN`] to
/// [`MAX_PBMAC1_KEY_LEN`]: under the right password only.
#[test]
fn a_key_length_that_is_not_the_output_length_is_refused_unless_allowed() {
    let password = password();
    let other = PKCS12Password::new("correct horse battery stable").unwrap();
    let salt = [7u8; 16];

    let der = file_with_key_len(&salt, 32);
    assert_eq!(verify(&der, &password), Ok(()));
    assert_eq!(verify(&der, &other), Err(MAC_FAILED));

    // 64 is HMAC's block with SHA-256, and a key above it is hashed.
    for key_len in [MIN_PBMAC1_KEY_LEN, 31, 33, 63, 64, 65, 128, MAX_PBMAC1_KEY_LEN] {
        let der = file_with_key_len(&salt, key_len);
        assert_eq!(pbmac1_of(&der).0, Some(key_len as u32));
        assert_eq!(verify(&der, &password), Err(NOT_ACCEPTED), "{key_len}");
        assert_eq!(stores(&der, &password), [const { Some(NOT_ACCEPTED) }; 3], "{key_len}");
        assert_eq!(verify_any_key_length(&der, &password), Ok(()), "{key_len}");
        assert_eq!(verify_any_key_length(&der, &other), Err(MAC_FAILED), "{key_len}");
        let store = store_any_key_length(&der, &password);
        assert_eq!(store.unwrap().certificates().count(), 1, "{key_len}");
        assert_eq!(store_any_key_length(&der, &other).err(), Some(MAC_FAILED), "{key_len}");
    }
    // Outside those, a key made here and a length put in the place of 256.
    let longest = file_with_key_len(&salt, MAX_PBMAC1_KEY_LEN);
    let outside = [
        (1, file_with_key_len(&salt, 1)),
        (MIN_PBMAC1_KEY_LEN - 1, file_with_key_len(&salt, MIN_PBMAC1_KEY_LEN - 1)),
        (MAX_PBMAC1_KEY_LEN + 1, longer_key_length(&longest, MAX_PBMAC1_KEY_LEN as u16 + 1)),
        (1024, longer_key_length(&longest, 1024)),
    ];
    for (key_len, der) in outside {
        assert_eq!(pbmac1_of(&der).0, Some(key_len as u32));
        assert_eq!(verify(&der, &password), Err(NOT_ACCEPTED), "{key_len}");
        assert_eq!(verify_any_key_length(&der, &password), Err(NOT_ACCEPTED), "{key_len}");
    }
}

/// `der`, a file with a `keyLength` of 256, with it made `to`, which is also of two
/// octets.
fn longer_key_length(der: &[u8], to: u16) -> Vec<u8> {
    let before = [0x02, 0x02, 0x01, 0x00, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7];
    let found: Vec<usize> = (0..der.len()).filter(|&at| der[at..].starts_with(&before)).collect();
    let [at] = found[..] else { panic!("keyLength found at {found:?}") };
    let mut altered = der.to_vec();
    altered[at + 2..at + 4].copy_from_slice(&to.to_be_bytes());
    altered
}

/// A key above [`MAX_MAC_LEN`] is counted at the blocks of PRF output it takes, of 32
/// octets under HMAC with SHA-256 and 64 with SHA-512 whatever the MAC is, against the
/// iterations the caller allows; one up to it is not. The store's limit is the same one.
#[test]
fn a_long_key_is_bounded_by_the_work_of_its_blocks() {
    let password = password();
    let cases = [
        (Prf::SHA256, MAX_PBMAC1_KEY_LEN, 8),
        (Prf::SHA256, MAX_MAC_LEN + 1, 3),
        (Prf::SHA256, MAX_MAC_LEN, 1),
        (Prf::SHA512, MAX_PBMAC1_KEY_LEN, 4),
        (Prf::SHA512, 2 * MAX_MAC_LEN + 1, 3),
        (Prf::SHA512, MAX_MAC_LEN + 1, 2),
        (Prf::SHA512, MAX_MAC_LEN, 1),
    ];
    for (i, (prf, key_len, blocks)) in cases.into_iter().enumerate() {
        let der = file_under(prf, &[7; 16], key_len);
        let pfx = PFX::from_ber(&der, &mut []).unwrap();
        let limit = blocks * MIN_ITERATIONS;
        assert_eq!(pfx.verify_mac_allow_any_key_length(&password, limit), Ok(()), "{i}");
        let under = pfx.verify_mac_allow_any_key_length(&password, limit - 1);
        assert_eq!(under, Err(NOT_ACCEPTED), "{i}");

        let store = PFXCredentialStore::from_ber_allow_any_key_length(&der, &password, limit);
        assert_eq!(store.unwrap().certificates().count(), 1, "{i}");
        let under = PFXCredentialStore::from_ber_allow_any_key_length(&der, &password, limit - 1);
        assert_eq!(under.err(), Some(NOT_ACCEPTED), "{i}");
    }
}

/// Taking a key of any length is not taking a file with no MAC.
#[test]
fn a_file_with_no_mac_is_refused_where_any_key_length_is_allowed() {
    let password = password();
    let (mut safe, mut scratch) = (Vec::new(), Vec::new());
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_certificate(&certificate(), &BagAttributes::none())
        .finish()
        .unwrap();
    let der = PFXBuilder::new_vec_backed(&mut scratch)
        .with_safe_contents(safe)
        .finish_unprotected()
        .unwrap();
    assert_eq!(verify_any_key_length(&der, &password), Err(PKCS12Error::NoMAC));
    assert_eq!(store_any_key_length(&der, &password).err(), Some(PKCS12Error::NoMAC));
    let store = PFXCredentialStore::from_ber_allow_no_mac(&der, &password);
    assert_eq!(store.unwrap().certificates().count(), 1);
}

/// bc-test-data's `asn1/test_key_pbmac1_bcjsse.pfx`, which Bouncy Castle Java wrote before
/// 1.86 under the password "xxxxxx": PBKDF2 under HMAC with SHA-256 for a key of 256
/// octets, and HMAC with SHA-512, whose output is 64.
#[test]
fn a_file_bouncy_castle_java_wrote_with_a_key_of_256_octets() {
    let der = std::fs::read(bc_test_data_root().join("asn1/test_key_pbmac1_bcjsse.pfx")).unwrap();
    assert_eq!(
        pbmac1_of(&der),
        (Some(256), ID_HMAC_WITH_SHA256.to_string(), ID_HMAC_WITH_SHA512.to_string())
    );
    let password = PKCS12Password::new("xxxxxx").unwrap();
    assert_eq!(verify(&der, &password), Err(NOT_ACCEPTED));
    assert_eq!(verify_any_key_length(&der, &password), Ok(()));
    let other = PKCS12Password::new("xxxxxy").unwrap();
    assert_eq!(verify_any_key_length(&der, &other), Err(MAC_FAILED));
}

/// RFC 9879 Appendix A.6, "Invalid PKCS #12 File with Missing Key Length", is refused
/// whatever length is allowed.
#[test]
fn an_absent_key_length_is_refused_whatever_is_allowed() {
    let der = include_bytes!("../pkcs12_data/rfc9879_a6.p12");
    assert_eq!(pbmac1_of(der).0, None);
    let password = PKCS12Password::new("1234").unwrap();
    assert_eq!(verify(der, &password), Err(NOT_ACCEPTED));
    assert_eq!(verify_any_key_length(der, &password), Err(NOT_ACCEPTED));
    assert_eq!(store_any_key_length(der, &password).err(), Some(NOT_ACCEPTED));
}

/// [`PKCS12_PBMAC1`] over each hash names a key of the hash's output length (RFC 9879
/// Section 5), which is what a reader here takes.
#[test]
fn the_writer_names_the_output_length_of_its_hash() {
    fn written<H: MACHash>() -> Option<u32> {
        let password = password();
        let mut parameters = Vec::new();
        let mac = PKCS12_PBMAC1::<H>::new_vec_backed(
            &password, &[9; 16], MIN_ITERATIONS, &mut parameters,
        );
        let der = file(mac.unwrap());
        assert_eq!(verify(&der, &password), Ok(()));
        pbmac1_of(&der).0
    }
    assert_eq!(written::<SHA224>(), Some(28));
    assert_eq!(written::<SHA256>(), Some(32));
    assert_eq!(written::<SHA384>(), Some(48));
    assert_eq!(written::<SHA512>(), Some(64));
    assert_eq!(written::<SHA3_512>(), Some(64));
}
