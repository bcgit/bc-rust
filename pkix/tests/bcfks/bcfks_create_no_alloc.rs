//! A BCFKS key store built in buffers of fixed length, which is all the builder has
//! without the `alloc` feature: this runs with the `bcfks` feature alone. The certificate
//! is `trustedCertData` of `bcfks_samples.rs`, and the P-256 key the one bc-java put in
//! `tests/bcfks_data/bc_java_ccm_sha3-512_hmac-sha3-512.txt`.
#![cfg(feature = "bcfks")]

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_pkix::asn1::{GeneralizedTime, OctetString, oid};
use bouncycastle_pkix::bcfks::{
    BCFKSBuilder, BCFKSDecryptor, BCFKSProtection, ObjectStore, SecretKeyData, TYPE_CERTIFICATE,
    TYPE_PRIVATE_KEY, TYPE_SECRET_KEY,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs12::PKCS12Password;

const TRUSTED_CERT: &[u8] = include_bytes!("../bcfks_data/trustedCertData.der");
const KEY: [u8; 32] = [0x42; 32];

/// Of 14 octets and more, which `bouncycastle-digest` with `fips` asks of a password.
const STORE_PASSWORD: &str = "a store password";
const ENTRY_PASSWORD: &str = "an entry password";

fn password(password: &str) -> PKCS12Password {
    PKCS12Password::new(password).unwrap()
}

fn time() -> GeneralizedTime {
    GeneralizedTime::new(2026, 12, 30, 0, 0, 0, 0).unwrap()
}

/// bc-java's P-256 key, as a `PrivateKeyInfo`.
fn ec_key() -> Vec<u8> {
    let printed = include_str!("../bcfks_data/bc_java_ccm_sha3-512_hmac-sha3-512.txt");
    let hex = printed.lines().find_map(|line| line.strip_prefix("ec=")).unwrap();
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

/// An RNG whose octets are a count.
struct Counter(u8);

impl RNG for Counter {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("no integer is drawn"))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        for octet in out.iter_mut() {
            *octet = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(out.len())
    }

    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("no key is drawn"))
    }

    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// A store of a private key, a certificate and a secret key, built in `scratch` and
/// written to `out`: returns its length.
fn build(
    key_wrap: bool,
    protection: BCFKSProtection<'_>,
    scratch: &mut [u8],
    out: &mut [u8],
) -> Result<usize, bouncycastle_pkix::bcfks::BCFKSError> {
    let (ec, mut rng) = (ec_key(), Counter(0));
    let entry_password = password(ENTRY_PASSWORD);
    let secret = SecretKeyData {
        key_algorithm: oid!("2.16.840.1.101.3.4.1"),
        key_bytes: OctetString::new(&KEY),
    };
    let mut builder = BCFKSBuilder::new(scratch, time()).with_entry_iterations(128);
    if key_wrap {
        builder = builder.with_key_wrap();
    }
    let builder = builder
        .with_private_key(
            "key",
            &PrivateKeyInfo::from_der(&ec).unwrap(),
            &[TRUSTED_CERT],
            &entry_password,
            &mut rng,
        )
        .with_certificate("trusted", TRUSTED_CERT)
        .with_secret_key("secret", &secret, &entry_password, &mut rng);
    assert!(builder.finish_out_len() <= out.len());
    builder.finish_out(&password(STORE_PASSWORD), protection, &mut rng, out)
}

/// Reads the store [`build`] wrote, with scrypt, if it has it, in `memory`.
fn assert_reads(der: &[u8], memory: &mut [u8]) {
    let (store_password, entry_password) = (password(STORE_PASSWORD), password(ENTRY_PASSWORD));
    let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory(memory);
    let verified = ObjectStore::from_der(der).unwrap().verify_mac(&decryptor).unwrap();
    let mut out = [0u8; 4096];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    assert_eq!(data.entries().count(), 3);
    let of_entry = BCFKSDecryptor::new(&entry_password);
    let mut key_out = [0u8; 512];

    let entry = data.entry("key").unwrap().unwrap();
    assert_eq!(entry.entry_type, TYPE_PRIVATE_KEY);
    let key = entry.private_key().unwrap();
    assert_eq!(key.certificate_chain().iter_der().next().unwrap().unwrap(), TRUSTED_CERT);
    let info = key.private_key_info_out(&of_entry, &mut key_out).unwrap();
    let mut encoded = [0u8; 256];
    let len = info.encode_out(&mut encoded).unwrap();
    assert_eq!(encoded[..len], ec_key()[..]);

    let entry = data.entry("trusted").unwrap().unwrap();
    assert_eq!(entry.entry_type, TYPE_CERTIFICATE);
    assert_eq!(entry.data.as_bytes(), TRUSTED_CERT);

    let entry = data.entry("secret").unwrap().unwrap();
    assert_eq!(entry.entry_type, TYPE_SECRET_KEY);
    let secret = entry.secret_key().unwrap().secret_key_out(&of_entry, &mut key_out).unwrap();
    assert_eq!(secret.key_bytes.as_bytes(), KEY);
}

#[test]
fn a_store_is_built_in_fixed_buffers() {
    for key_wrap in [false, true] {
        let (mut scratch, mut out) = ([0u8; 2048], [0u8; 8192]);
        let protection = BCFKSProtection::new().with_pbkdf2_iterations(128);
        let len = build(key_wrap, protection, &mut scratch, &mut out).unwrap();
        assert_reads(&out[..len], &mut []);
        let protection = BCFKSProtection::new().with_pbkdf2_sha3_512_iterations(128);
        let len = build(key_wrap, protection.with_hmac_sha3_512(), &mut scratch, &mut out).unwrap();
        assert_reads(&out[..len], &mut []);
    }
}

/// scrypt runs in memory the caller lends, for both of the store's derivations.
#[test]
fn scrypt_runs_in_lent_memory() {
    let params = ScryptParams::new(8, 4, 2).unwrap();
    let mut memory = vec![0xa5u8; params.work_len()];
    let (mut scratch, mut out) = ([0u8; 2048], [0u8; 8192]);
    let protection = BCFKSProtection::new().with_scrypt(params).with_scrypt_memory(&mut memory);
    let len = build(false, protection, &mut scratch, &mut out).unwrap();
    assert!(memory.iter().all(|octet| *octet == 0));
    assert_reads(&out[..len], &mut memory);
}

/// Without the `alloc` feature scrypt has only what it is lent: with nothing lent the
/// build is refused, and nothing is written.
#[cfg(not(feature = "alloc"))]
#[test]
fn scrypt_is_refused_without_memory() {
    use bouncycastle_pkix::PKIXError;
    use bouncycastle_pkix::bcfks::BCFKSError;

    let params = ScryptParams::new(8, 4, 2).unwrap();
    let (mut scratch, mut out) = ([0u8; 2048], [0xa5u8; 8192]);
    let refused = build(false, BCFKSProtection::new().with_scrypt(params), &mut scratch, &mut out)
        .unwrap_err();
    assert_eq!(refused, BCFKSError::PKIX(PKIXError::NotAcceptedByPolicy));
    assert!(out.iter().all(|octet| *octet == 0));
}
