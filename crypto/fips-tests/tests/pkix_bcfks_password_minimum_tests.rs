//! The password minimum of `bouncycastle-digest`'s `fips` feature as `bouncycastle-pkix`'s
//! BCFKS key stores meet it: a store made elsewhere under a password of fewer than 14
//! octets is still verified and read, and the builder protects nothing under one, neither
//! a store nor an entry, refusing before it draws or derives anything.
//!
//! The octets counted are the password's in UTF-8, as PKCS #12's MAC counts them. The
//! stores read are bc-java's `oldKeyStore` (password "hello world") and `kwpKeyStore`
//! (the same, its secret keys under "secretPwd1" and "secretPwd2"), from `pkix`'s tests.

use bouncycastle_core::errors::{KDFError, KeyMaterialError, RNGError};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{GeneralizedTime, OctetString, oid};
use bouncycastle_pkix::bcfks::{
    BCFKSBuilder, BCFKSDecryptor, BCFKSError, BCFKSProtection, ObjectStore, PbkdKeyData,
    SecretKeyData,
};
use bouncycastle_pkix::pkcs12::PKCS12Password;

const OLD: &[u8] = include_bytes!("../../../pkix/tests/bcfks_data/oldKeyStore.der");
const KWP: &[u8] = include_bytes!("../../../pkix/tests/bcfks_data/kwpKeyStore.der");
const TRUSTED_CERT: &[u8] = include_bytes!("../../../pkix/tests/bcfks_data/trustedCertData.der");

/// A password of the minimum length, the longest under it, and one of 13 characters that
/// is 14 octets of UTF-8.
const FOURTEEN: &str = "a password: 14";
const THIRTEEN: &str = "a password 13";
const THIRTEEN_CHARACTERS: &str = "a pässword 13";

fn password(text: &str) -> PKCS12Password {
    PKCS12Password::new(text).unwrap()
}

fn time() -> GeneralizedTime {
    GeneralizedTime::new(2026, 12, 30, 0, 0, 0, 0).unwrap()
}

/// Whether `result` is the refusal of a password under the minimum.
fn refused<T>(result: &Result<T, BCFKSError>) -> bool {
    matches!(
        result,
        Err(BCFKSError::PKIX(PKIXError::KDF(KDFError::KeyMaterialError(
            KeyMaterialError::SecurityStrength(_)
        ))))
    )
}

/// An RNG that counts its draws.
struct Counted(usize);

impl RNG for Counted {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("no integer is drawn"))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.0 += 1;
        out.fill(self.0 as u8);
        Ok(out.len())
    }

    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("no key is drawn"))
    }

    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

fn quick() -> BCFKSProtection<'static> {
    BCFKSProtection::new().with_pbkdf2_iterations(128)
}

#[test]
fn the_lengths() {
    assert_eq!((THIRTEEN.len(), FOURTEEN.len()), (13, 14));
    assert_eq!((THIRTEEN_CHARACTERS.chars().count(), THIRTEEN_CHARACTERS.len()), (13, 14));
}

/// Stores bc-java made under "hello world", 11 octets, verify and open, and so do their
/// keys, under passwords of 10 octets.
#[test]
fn a_store_under_a_short_password_reads() {
    let store_password = password("hello world");
    let decryptor = BCFKSDecryptor::new(&store_password);
    let mut out = vec![0u8; KWP.len()];
    let mut key_out = [0u8; 512];

    let verified = ObjectStore::from_der(OLD).unwrap().verify_mac(&decryptor).unwrap();
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let key = data.entry("privkey").unwrap().unwrap().private_key().unwrap();
    let info = key.private_key_info_out(&decryptor, &mut key_out).unwrap();
    assert_eq!(info.private_key_algorithm.algorithm, oid!("1.2.840.113549.1.1.1"));

    let verified = ObjectStore::from_der(KWP).unwrap().verify_mac(&decryptor).unwrap();
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let entry_password = password("secretPwd1");
    let key = data.entry("secret1").unwrap().unwrap().secret_key().unwrap();
    let secret = key.secret_key_out(&BCFKSDecryptor::new(&entry_password), &mut key_out).unwrap();
    assert_eq!(secret.key_bytes.as_bytes().len(), 32);
}

/// A store's password under 14 octets is refused under each derivation and cipher, with
/// nothing drawn; one of 14 octets makes a store that reads.
#[test]
fn the_builder_refuses_a_short_store_password() {
    let scrypt = ScryptParams::new(8, 2, 1).unwrap();
    for key_wrap in [false, true] {
        for kind in 0..3 {
            let build = |text: &str| {
                let protection = match kind {
                    0 => quick(),
                    1 => BCFKSProtection::new().with_pbkdf2_sha3_512_iterations(128),
                    _ => BCFKSProtection::new().with_scrypt(scrypt),
                };
                let mut rng = Counted(0);
                let mut scratch = Vec::new();
                let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, time());
                if key_wrap {
                    builder = builder.with_key_wrap();
                }
                let builder = builder.with_certificate("trusted", TRUSTED_CERT);
                let mut out = vec![0xa5u8; builder.finish_out_len()];
                let result = builder.finish_out(&password(text), protection, &mut rng, &mut out);
                if result.is_err() {
                    assert!(out.iter().all(|octet| *octet == 0));
                }
                (result.map(|len| out[..len].to_vec()), rng.0)
            };
            for short in ["", "hello world", THIRTEEN] {
                let (result, draws) = build(short);
                assert!(refused(&result), "{short:?} {kind}: {result:?}");
                assert_eq!(draws, 0, "{short:?} {kind}");
            }
            for long in [FOURTEEN, THIRTEEN_CHARACTERS] {
                let (result, draws) = build(long);
                let der = result.unwrap();
                assert_eq!(draws, if key_wrap { 2 } else { 3 });
                let store_password = password(long);
                let decryptor = BCFKSDecryptor::new(&store_password);
                let verified = ObjectStore::from_der(&der).unwrap().verify_mac(&decryptor).unwrap();
                let mut out = vec![0u8; verified.store_data_out_len()];
                let data = verified.store_data_out(&decryptor, &mut out).unwrap();
                assert_eq!(data.entries().count(), 1);
            }
        }
    }
}

/// An entry's password under 14 octets is refused for each kind of key, with nothing
/// drawn, though the store's is long enough; and the store is not built.
#[test]
fn the_builder_refuses_a_short_entry_password() {
    // The private key of bc-java's old store, to add again.
    let old_password = password("hello world");
    let old_decryptor = BCFKSDecryptor::new(&old_password);
    let verified = ObjectStore::from_der(OLD).unwrap().verify_mac(&old_decryptor).unwrap();
    let mut old_out = vec![0u8; OLD.len()];
    let data = verified.store_data_out(&old_decryptor, &mut old_out).unwrap();
    let old_key = data.entry("privkey").unwrap().unwrap().private_key().unwrap();
    let mut key_out = [0u8; 512];
    let info = old_key.private_key_info_out(&old_decryptor, &mut key_out).unwrap();
    let chain: Vec<&[u8]> = old_key.certificate_chain().iter_der().map(Result::unwrap).collect();

    let secret = SecretKeyData {
        key_algorithm: oid!("2.16.840.1.101.3.4.1"),
        key_bytes: OctetString::new(&[0x42; 32]),
    };
    let pbkd = PbkdKeyData {
        key_algorithm: bouncycastle_pkix::asn1::UTF8String::new("PBKDF2"),
        password: OctetString::new(&[0, b'p', 0, b'w']),
        salt: None,
        iteration_count: None,
        encoded: None,
    };
    let store_password = password(FOURTEEN);
    for key_wrap in [false, true] {
        for kind in 0..3 {
            let build = |text: &str| {
                let entry_password = password(text);
                let mut rng = Counted(0);
                let mut scratch = Vec::new();
                let mut builder =
                    BCFKSBuilder::new_vec_backed(&mut scratch, time()).with_entry_iterations(128);
                if key_wrap {
                    builder = builder.with_key_wrap();
                }
                let builder = match kind {
                    0 => builder.with_private_key("k", &info, &chain, &entry_password, &mut rng),
                    1 => builder.with_secret_key("k", &secret, &entry_password, &mut rng),
                    _ => builder.with_pbkd_key("k", &pbkd, &entry_password, &mut rng),
                };
                let added = rng.0;
                (builder.finish(&store_password, quick(), &mut rng), added, rng.0)
            };
            for short in ["", "secretPwd1", THIRTEEN] {
                let (result, added, draws) = build(short);
                assert!(refused(&result), "{short:?} {kind}: {result:?}");
                assert_eq!((added, draws), (0, 0), "{short:?} {kind}");
            }
            for long in [FOURTEEN, THIRTEEN_CHARACTERS] {
                let (result, added, _) = build(long);
                let der = result.unwrap();
                assert_eq!(added, if key_wrap { 1 } else { 2 });
                let decryptor = BCFKSDecryptor::new(&store_password);
                let verified = ObjectStore::from_der(&der).unwrap().verify_mac(&decryptor).unwrap();
                let mut out = vec![0u8; verified.store_data_out_len()];
                let data = verified.store_data_out(&decryptor, &mut out).unwrap();
                let entry = data.entry("k").unwrap().unwrap();
                let entry_password = password(long);
                let of_entry = BCFKSDecryptor::new(&entry_password);
                let mut read = [0u8; 512];
                match kind {
                    0 => {
                        let key = entry.private_key().unwrap();
                        key.private_key_info_out(&of_entry, &mut read).unwrap();
                    }
                    1 => {
                        let key = entry.secret_key().unwrap();
                        let key = key.secret_key_out(&of_entry, &mut read).unwrap();
                        assert_eq!(key.key_bytes.as_bytes(), [0x42; 32]);
                    }
                    _ => {
                        let key = entry.pbkd_key().unwrap();
                        let key = key.pbkd_key_out(&of_entry, &mut read).unwrap();
                        assert_eq!(key.password.as_bytes(), [0, b'p', 0, b'w']);
                    }
                }
            }
        }
    }
}
