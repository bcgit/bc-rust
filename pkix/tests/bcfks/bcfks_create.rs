//! BCFKS key stores written by `BCFKSBuilder` and read back by the module's reader: every
//! kind of entry under each key derivation, cipher and integrity check, what the builder
//! draws from its RNG, and everything it refuses.
//!
//! The keys and certificates are those bc-java put in
//! `tests/bcfks_data/bc_java_ccm_sha3-512_hmac-sha3-512.txt` (see `bcfks_bc_java.rs`).
#![cfg(all(feature = "bcfks", feature = "std", feature = "ecdsa", feature = "rsa"))]

use std::collections::{HashMap, HashSet, VecDeque};

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::errors::{KDFError, KeyMaterialError, MACError, RNGError};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, ErrorKind, GeneralizedTime, Null, OID, OctetString, SliceReader, UTF8String, oid,
};
use bouncycastle_pkix::bcfks::{
    BCFKSBuilder, BCFKSCredentialStore, BCFKSDecryptor, BCFKSError, BCFKSProtection,
    DEFAULT_MAX_ITERATIONS, DEFAULT_STORE_ITERATIONS, ObjectStore, ObjectStoreIntegrityCheck,
    PbkdKeyData, STORE_SALT_LEN, SecretKeyData, StoreData, TYPE_CERTIFICATE, TYPE_PBKDF_KEY,
    TYPE_PRIVATE_KEY, TYPE_PROTECTED_PRIVATE_KEY, TYPE_PROTECTED_SECRET_KEY, TYPE_SECRET_KEY,
};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, MIN_ITERATIONS, PBKDF2_params,
    PBKDF2Salt,
};
use bouncycastle_pkix::operator::oid::{ID_AES256_CCM, ID_AES256_WRAP_PAD};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, ID_SCRYPT, PBES2_params, scrypt_params};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, AnyPrivateKey, CredentialStore};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs12::PKCS12Password;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate};

/// The passwords are of 14 octets and more, which a build of `bouncycastle-digest` with
/// its `fips` feature asks of a password that protects.
const STORE_PASSWORD: &str = "store pässwörd";
const ENTRY_PASSWORD: &str = "entry pässwörd";

const ECDSA_WITH_SHA512: OID<'static> = oid!("1.2.840.10045.4.3.4");
const ECDSA_WITH_SHA256: OID<'static> = oid!("1.2.840.10045.4.3.2");
const SHA512_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.13");
const AES: OID<'static> = oid!("2.16.840.1.101.3.4.1");

const MAC_FAILED: BCFKSError = BCFKSError::PKIX(PKIXError::MAC(MACError::VerificationFailed));
const NOT_DECRYPTED: BCFKSError =
    BCFKSError::PKIX(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed));
const RNG_FAILED: BCFKSError =
    BCFKSError::PKIX(PKIXError::Cipher(SymmetricCipherError::GenericError("the RNG failed")));

/// The parameters an HMAC's identifier is written with: NULL over SHA-512 (RFC 4231
/// Section 3.1), none over SHA3-512 (RFC 9688 Section 4).
fn hmac_parameters(hmac: &OID<'_>) -> Option<AlgorithmParameters<'static>> {
    (*hmac != ID_HMAC_WITH_SHA3_512).then_some(AlgorithmParameters::Null(Null))
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn password(password: &str) -> PKCS12Password {
    PKCS12Password::new(password).unwrap()
}

fn time(second: u8) -> GeneralizedTime {
    GeneralizedTime::new(2026, 12, 30, 1, 2, second, 0).unwrap()
}

/// Whether a key that protects is refused a password under 14 octets: `bouncycastle-digest`
/// built with its `fips` feature, which another crate of the build turns on and this one
/// cannot name, so the digest crate's rule is asked.
fn short_passwords_are_refused() -> bool {
    match bouncycastle_digest::pbkdf2::admit_password(13) {
        Ok(()) => false,
        Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => true,
        Err(other) => panic!("not the refusal of the password: {other:?}"),
    }
}

fn is_password_refusal(error: &BCFKSError) -> bool {
    matches!(
        error,
        BCFKSError::PKIX(PKIXError::KDF(KDFError::KeyMaterialError(
            KeyMaterialError::SecurityStrength(_)
        )))
    )
}

/// The TLVs of `der`, one after another.
fn tlvs(der: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = SliceReader::new(der, &Config::DER);
    let mut all = Vec::new();
    while !reader.is_empty() {
        all.push(reader.read::<Any<'_>>().unwrap().raw().to_vec());
    }
    all
}

/// What bc-java put in its store: a P-256 key with two certificates, an RSA key with one,
/// a certificate, an AES key and PBKDF2's key.
struct Material {
    ec: Vec<u8>,
    ec_chain: Vec<Vec<u8>>,
    rsa: Vec<u8>,
    rsa_chain: Vec<Vec<u8>>,
    trusted: Vec<u8>,
    aes: Vec<u8>,
    pbe: Vec<u8>,
}

fn material() -> Material {
    let printed = include_str!("../bcfks_data/bc_java_ccm_sha3-512_hmac-sha3-512.txt");
    let java: HashMap<&str, Vec<u8>> = printed
        .lines()
        .map(|line| {
            let (name, hex) = line.split_once('=').unwrap();
            (name, from_hex(hex))
        })
        .collect();
    Material {
        ec: java["ec"].clone(),
        ec_chain: tlvs(&java["ec-chain"]),
        rsa: java["rsa"].clone(),
        rsa_chain: tlvs(&java["rsa-chain"]),
        trusted: java["trusted"].clone(),
        aes: java["aes"].clone(),
        pbe: java["pbe"].clone(),
    }
}

fn refs(chain: &[Vec<u8>]) -> Vec<&[u8]> {
    chain.iter().map(Vec::as_slice).collect()
}

/// An RNG whose octets are a count from `seed`, which counts its draws and fails the one
/// numbered `fail_at`, from 0.
struct Counter {
    next: u8,
    draws: usize,
    fail_at: Option<usize>,
}

impl Counter {
    fn new(seed: u8) -> Self {
        Counter { next: seed, draws: 0, fail_at: None }
    }

    fn failing_at(draw: usize) -> Self {
        Counter { next: 0, draws: 0, fail_at: Some(draw) }
    }
}

impl RNG for Counter {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        let mut out = [0u8; 4];
        self.next_bytes_out(&mut out)?;
        Ok(u32::from_be_bytes(out))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(0);
        let draw = self.draws;
        self.draws += 1;
        if self.fail_at == Some(draw) {
            return Err(RNGError::GenericError("switched off"));
        }
        for octet in out.iter_mut() {
            *octet = self.next;
            self.next = self.next.wrapping_mul(5).wrapping_add(1);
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

fn parameters<'a, T: bouncycastle_pkix::asn1::Decode<'a>>(
    algorithm: &AlgorithmIdentifier<'a>,
) -> T {
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
        panic!("no parameters")
    };
    parameters.decode_as(&Config::DER).unwrap()
}

/// How a store is derived, to build with and to check against.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kdf {
    Sha512(u32),
    Sha3_512(u32),
    Scrypt(u8, u32, u32),
}

impl Kdf {
    fn protection(self) -> BCFKSProtection<'static> {
        match self {
            Kdf::Sha512(iterations) => BCFKSProtection::new().with_pbkdf2_iterations(iterations),
            Kdf::Sha3_512(iterations) => {
                BCFKSProtection::new().with_pbkdf2_sha3_512_iterations(iterations)
            }
            Kdf::Scrypt(log2_n, r, p) => {
                BCFKSProtection::new().with_scrypt(ScryptParams::new(log2_n, r, p).unwrap())
            }
        }
    }

    /// That `function` is this derivation with a salt of `salt_len` octets and a key of
    /// `key_len`; returns the salt.
    fn assert_is(
        self,
        function: &AlgorithmIdentifier<'_>,
        salt_len: usize,
        key_len: u32,
    ) -> Vec<u8> {
        match self {
            Kdf::Sha512(iterations) | Kdf::Sha3_512(iterations) => {
                assert_eq!(function.algorithm, ID_PBKDF2);
                let pbkdf2: PBKDF2_params<'_> = parameters(function);
                let prf = pbkdf2.prf.unwrap();
                let hmac = if matches!(self, Kdf::Sha512(_)) {
                    ID_HMAC_WITH_SHA512
                } else {
                    ID_HMAC_WITH_SHA3_512
                };
                assert_eq!(prf.algorithm, hmac);
                assert_eq!(prf.parameters, hmac_parameters(&hmac));
                assert_eq!(pbkdf2.iteration_count, iterations);
                assert_eq!(pbkdf2.key_length, Some(key_len));
                let PBKDF2Salt::Specified(salt) = pbkdf2.salt else { panic!("no salt") };
                assert_eq!(salt.as_bytes().len(), salt_len);
                salt.as_bytes().to_vec()
            }
            Kdf::Scrypt(log2_n, r, p) => {
                assert_eq!(function.algorithm, ID_SCRYPT);
                let scrypt: scrypt_params<'_> = parameters(function);
                assert_eq!(scrypt.cost_parameter, 1 << log2_n);
                assert_eq!(scrypt.block_size, r);
                assert_eq!(scrypt.parallelization_parameter, p);
                assert_eq!(scrypt.key_length, Some(key_len));
                assert_eq!(scrypt.salt.as_bytes().len(), salt_len);
                scrypt.salt.as_bytes().to_vec()
            }
        }
    }
}

/// That `algorithm` is PBES2 under `kdf` with AES-256 in CCM or as the key wrap with
/// padding; returns the salt and the nonce.
fn assert_pbes2(
    algorithm: &AlgorithmIdentifier<'_>,
    kdf: Kdf,
    salt_len: usize,
    key_wrap: bool,
) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(algorithm.algorithm, ID_PBES2);
    let pbes2: PBES2_params<'_> = parameters(algorithm);
    let salt = kdf.assert_is(&pbes2.key_derivation_func, salt_len, 32);
    if key_wrap {
        assert_eq!(pbes2.encryption_scheme.algorithm, ID_AES256_WRAP_PAD);
        assert_eq!(pbes2.encryption_scheme.parameters, None);
        (salt, Vec::new())
    } else {
        assert_eq!(pbes2.encryption_scheme.algorithm, ID_AES256_CCM);
        // CCMParameters ::= SEQUENCE { aes-nonce OCTET STRING, aes-ICVlen INTEGER }
        let ccm: Vec<u8> = {
            let Some(AlgorithmParameters::Unknown(ccm)) = &pbes2.encryption_scheme.parameters
            else {
                panic!("no CCM parameters")
            };
            ccm.raw().to_vec()
        };
        assert_eq!(ccm[..4], [0x30, 17, 0x04, 12]);
        assert_eq!(ccm[16..], [0x02, 1, 8]);
        (salt, ccm[4..16].to_vec())
    }
}

/// The entries' iterations in these tests, where the default would take minutes.
const ENTRY_ITERATIONS: u32 = 128;
const ENTRY_KDF: Kdf = Kdf::Sha512(ENTRY_ITERATIONS);

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn pbkd_key<'a>(password: &'a [u8], encoded: &'a [u8]) -> PbkdKeyData<'a> {
    PbkdKeyData {
        key_algorithm: UTF8String::new("PBKDF2"),
        password: OctetString::new(password),
        salt: Some(OctetString::new(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])),
        iteration_count: Some(1000),
        encoded: Some(OctetString::new(encoded)),
    }
}

/// A builder holding one entry of each kind the builder encrypts and a certificate: "ec"
/// and "aes" and "pbe" under the entry password, "rsa" under the store's.
fn with_entries<'s>(
    builder: BCFKSBuilder<'s>,
    material: &Material,
    rng: &mut dyn RNG,
) -> BCFKSBuilder<'s> {
    let (store_password, entry_password) = (password(STORE_PASSWORD), password(ENTRY_PASSWORD));
    let pbe_password = utf16("pbe password");
    builder
        .with_entry_iterations(ENTRY_ITERATIONS)
        .with_private_key(
            "ec",
            &PrivateKeyInfo::from_der(&material.ec).unwrap(),
            &refs(&material.ec_chain),
            &entry_password,
            rng,
        )
        .with_private_key(
            "rsa",
            &PrivateKeyInfo::from_der(&material.rsa).unwrap(),
            &refs(&material.rsa_chain),
            &store_password,
            rng,
        )
        .with_certificate("trusted", &material.trusted)
        .with_secret_key(
            "aes",
            &SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) },
            &entry_password,
            rng,
        )
        .with_pbkd_key("pbe", &pbkd_key(&pbe_password, &material.pbe), &entry_password, rng)
}

/// Reads the five entries of [`with_entries`] out of `data`, which were encrypted with
/// `key_wrap` or in CCM, and checks each against `material`. Returns the salts and
/// nonces of the four that are encrypted.
fn assert_entries(
    data: &bouncycastle_pkix::bcfks::ObjectStoreData<'_>,
    material: &Material,
    key_wrap: bool,
    date: &GeneralizedTime,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (store_password, entry_password) = (password(STORE_PASSWORD), password(ENTRY_PASSWORD));
    let (of_store, of_entry) =
        (BCFKSDecryptor::new(&store_password), BCFKSDecryptor::new(&entry_password));
    let mut drawn = Vec::new();
    let mut out = vec![0u8; 4096];
    let entry = |alias: &str, entry_type: u32| {
        let entry = data.entry(alias).unwrap().unwrap_or_else(|| panic!("no {alias}"));
        assert_eq!(entry.entry_type, entry_type, "{alias}");
        assert_eq!(&entry.creation_date, date, "{alias}");
        assert_eq!(&entry.last_modified_date, date, "{alias}");
        assert_eq!(entry.comment, None, "{alias}");
        entry
    };

    for (alias, key, chain, right, wrong) in [
        ("ec", &material.ec, &material.ec_chain, &of_entry, &of_store),
        ("rsa", &material.rsa, &material.rsa_chain, &of_store, &of_entry),
    ] {
        let encrypted = entry(alias, TYPE_PRIVATE_KEY).private_key().unwrap();
        let algorithm = &encrypted.encrypted_private_key_info.encryption_algorithm;
        drawn.push(assert_pbes2(algorithm, ENTRY_KDF, STORE_SALT_LEN, key_wrap));
        let info = encrypted.private_key_info_out(right, &mut out).unwrap();
        let mut encoded = vec![0u8; info.encoded_len().unwrap()];
        info.encode_out(&mut encoded).unwrap();
        assert_eq!(&encoded, key, "{alias}");
        let read: Vec<_> = encrypted.certificate_chain().iter_der().map(Result::unwrap).collect();
        assert_eq!(read, refs(chain), "{alias}");
        let refused = encrypted.private_key_info_out(wrong, &mut out).unwrap_err();
        assert_eq!(refused, NOT_DECRYPTED, "{alias}");
    }

    assert_eq!(entry("trusted", TYPE_CERTIFICATE).data.as_bytes(), material.trusted);

    let aes = entry("aes", TYPE_SECRET_KEY).secret_key().unwrap();
    drawn.push(assert_pbes2(&aes.key_encryption_algorithm, ENTRY_KDF, STORE_SALT_LEN, key_wrap));
    let secret = aes.secret_key_out(&of_entry, &mut out).unwrap();
    assert_eq!(secret.key_algorithm, AES);
    assert_eq!(secret.key_bytes.as_bytes(), material.aes);
    assert_eq!(aes.secret_key_out(&of_store, &mut out).map(|_| ()).unwrap_err(), NOT_DECRYPTED);

    let pbe = entry("pbe", TYPE_PBKDF_KEY).pbkd_key().unwrap();
    let algorithm = &pbe.as_encrypted_secret_key_data().key_encryption_algorithm;
    drawn.push(assert_pbes2(algorithm, ENTRY_KDF, STORE_SALT_LEN, key_wrap));
    let key = pbe.pbkd_key_out(&of_entry, &mut out).unwrap();
    assert_eq!(key.key_algorithm.as_str(), "PBKDF2");
    assert_eq!(key.password.as_bytes(), utf16("pbe password"));
    assert_eq!(key.iteration_count, Some(1000));
    assert_eq!(key.encoded.as_ref().map(|key| key.as_bytes()), Some(&material.pbe[..]));
    drawn
}

/// A store with a MAC, built under `kdf`, read back; returns the store.
fn mac_store_round_trip(kdf: Kdf, key_wrap: bool, sha3_mac: bool, salt_len: usize) -> Vec<u8> {
    let context = format!("{kdf:?} {key_wrap} {sha3_mac} {salt_len}");
    let material = material();
    let mut rng = Counter::new(1);
    let mut scratch = Vec::new();
    let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(1));
    if key_wrap {
        builder = builder.with_key_wrap();
    }
    let builder = with_entries(builder, &material, &mut rng).with_date(time(2));
    let mut protection = kdf.protection().with_salt_len(salt_len);
    if sha3_mac {
        protection = protection.with_hmac_sha3_512();
    }
    let needed = builder.finish_out_len();
    let der = builder.finish(&password(STORE_PASSWORD), protection, &mut rng).expect(&context);
    assert!(der.len() <= needed, "{context}");
    // A salt and, in CCM, a nonce for each of the four keys and for the store, and the
    // MAC's salt.
    assert_eq!(rng.draws, if key_wrap { 6 } else { 11 }, "{context}");

    let store_password = password(STORE_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let store = ObjectStore::from_der(&der).expect(&context);
    let ObjectStoreIntegrityCheck::Mac(check) = &store.integrity_check else { panic!() };
    let mac = if sha3_mac { ID_HMAC_WITH_SHA3_512 } else { ID_HMAC_WITH_SHA512 };
    assert_eq!(check.mac_algorithm.algorithm, mac, "{context}");
    assert_eq!(check.mac_algorithm.parameters, hmac_parameters(&mac));
    assert_eq!(check.mac.as_bytes().len(), 64, "{context}");
    let mac_salt = kdf.assert_is(&check.pbkd_algorithm, salt_len, 64);
    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else { panic!() };
    let (store_salt, _) = assert_pbes2(&encrypted.encryption_algorithm, kdf, salt_len, key_wrap);
    assert_ne!(store_salt, mac_salt, "{context}");

    let verified = store.verify_mac(&decryptor).expect(&context);
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).expect(&context);
    assert_eq!(data.version, 1);
    assert_eq!(data.integrity_algorithm, check.mac_algorithm);
    assert_eq!(data.creation_date, time(1));
    assert_eq!(data.last_modified_date, time(2));
    assert_eq!(data.comment, None);
    let aliases: Vec<_> =
        data.entries().map(|e| e.unwrap().identifier.as_str().to_string()).collect();
    assert_eq!(aliases, ["ec", "rsa", "trusted", "aes", "pbe"], "{context}");
    assert_entries(&data, &material, key_wrap, &time(1));

    // Under another password the MAC refuses, and a signature is not what it has.
    let wrong = password(ENTRY_PASSWORD);
    assert_eq!(store.verify_mac(&BCFKSDecryptor::new(&wrong)).unwrap_err(), MAC_FAILED);
    assert_eq!(store.signature_certificates(), None);

    // The same as a credential store.
    let entry_password = password(ENTRY_PASSWORD);
    let passwords = [("ec", &entry_password), ("rsa", &store_password)];
    let credentials =
        BCFKSCredentialStore::from_verified(&verified, &decryptor, &passwords).expect(&context);
    let mut aliases = credentials.aliases().collect::<Vec<_>>();
    aliases.sort_unstable();
    assert_eq!(aliases, ["ec", "rsa"], "{context}");
    let credential = credentials.credential("ec").unwrap().unwrap();
    assert_eq!(credential.certificates_der(), material.ec_chain.concat());
    assert_eq!(credentials.certificate_der("trusted"), Some(&material.trusted[..]));
    der
}

#[test]
fn stores_under_pbkdf2_read_back() {
    for key_wrap in [false, true] {
        for sha3_mac in [false, true] {
            mac_store_round_trip(Kdf::Sha512(256), key_wrap, sha3_mac, STORE_SALT_LEN);
            mac_store_round_trip(Kdf::Sha3_512(300), key_wrap, sha3_mac, 20);
        }
    }
    // The least and the most a salt may be, and the least work.
    mac_store_round_trip(Kdf::Sha512(MIN_ITERATIONS), false, false, 1);
    mac_store_round_trip(Kdf::Sha3_512(MIN_ITERATIONS), true, true, STORE_SALT_LEN);
}

#[test]
fn stores_under_scrypt_read_back() {
    for key_wrap in [false, true] {
        mac_store_round_trip(Kdf::Scrypt(10, 8, 1), key_wrap, false, 20);
        mac_store_round_trip(Kdf::Scrypt(8, 2, 3), key_wrap, true, STORE_SALT_LEN);
    }
}

/// scrypt in memory the caller lends gives the store it gives in memory it allocates.
#[test]
fn scrypt_runs_in_lent_memory() {
    let params = ScryptParams::new(10, 8, 1).unwrap();
    let build = |memory: Option<&mut [u8]>| {
        let mut scratch = Vec::new();
        let mut rng = Counter::new(9);
        let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
            .with_certificate("trusted", &material().trusted);
        let mut protection = BCFKSProtection::new().with_scrypt(params);
        if let Some(memory) = memory {
            protection = protection.with_scrypt_memory(memory);
        }
        builder.finish(&password(STORE_PASSWORD), protection, &mut rng)
    };
    let allocated = build(None).unwrap();
    let mut memory = vec![0xa5u8; params.work_len()];
    assert_eq!(build(Some(&mut memory)).unwrap(), allocated);
    assert!(memory.iter().all(|octet| *octet == 0));
    // Memory that is too little is refused, not added to.
    let refused = build(Some(&mut memory[1..])).unwrap_err();
    assert!(matches!(refused, BCFKSError::PKIX(PKIXError::KDF(_))), "{refused:?}");
    let store_password = password(STORE_PASSWORD);
    let store = BCFKSCredentialStore::from_der(&allocated, &store_password).unwrap();
    assert_eq!(store.certificate_aliases().collect::<Vec<_>>(), ["trusted"]);
}

/// The builder's defaults are bc-java's, and so are the entries' whatever the store's.
#[test]
fn the_defaults_are_bc_javas() {
    assert_eq!(DEFAULT_STORE_ITERATIONS, 51200);
    assert_eq!(STORE_SALT_LEN, 64);
    let debug = format!("{:?}", BCFKSProtection::default());
    assert!(debug.contains("SHA512") && debug.contains("51200") && debug.contains("64"), "{debug}");
    let debug =
        format!("{:?}", BCFKSProtection::new().with_scrypt(ScryptParams::new(4, 2, 1).unwrap()));
    assert!(debug.contains("scrypt_log2_n: 4"), "{debug}");

    let material = material();
    let mut rng = Counter::new(3);
    let mut scratch = Vec::new();
    let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
    let entry_password = password(ENTRY_PASSWORD);
    let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
        .with_secret_key("aes", &aes, &entry_password, &mut rng);
    let debug = format!("{builder:?}");
    assert!(debug.contains("entries: 1") && debug.contains("error: None"), "{debug}");
    let store_password = password(STORE_PASSWORD);
    let der = builder.finish(&store_password, BCFKSProtection::new(), &mut rng).unwrap();

    let default = Kdf::Sha512(DEFAULT_STORE_ITERATIONS);
    let store = ObjectStore::from_der(&der).unwrap();
    let ObjectStoreIntegrityCheck::Mac(check) = &store.integrity_check else { panic!() };
    assert_eq!(check.mac_algorithm.algorithm, ID_HMAC_WITH_SHA512);
    default.assert_is(&check.pbkd_algorithm, 64, 64);
    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else { panic!() };
    assert_pbes2(&encrypted.encryption_algorithm, default, 64, false);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = store.verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let entry = data.entry("aes").unwrap().unwrap().secret_key().unwrap();
    assert_pbes2(&entry.key_encryption_algorithm, default, 64, false);
    let mut key = [0u8; 128];
    let secret = entry.secret_key_out(&BCFKSDecryptor::new(&entry_password), &mut key).unwrap();
    assert_eq!(secret.key_bytes.as_bytes(), material.aes);
}

/// A store with nothing in it.
#[test]
fn an_empty_store() {
    let store_password = password(STORE_PASSWORD);
    let mut scratch = [0u8; 0];
    let builder = BCFKSBuilder::new(&mut scratch, time(7));
    let mut out = vec![0xa5u8; builder.finish_out_len()];
    let protection = BCFKSProtection::new().with_pbkdf2_iterations(200);
    let len =
        builder.finish_out(&store_password, protection, &mut Counter::new(0), &mut out).unwrap();
    assert!(out[len..].iter().all(|octet| *octet == 0));
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&out[..len]).unwrap().verify_mac(&decryptor).unwrap();
    let mut data_out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut data_out).unwrap();
    assert_eq!(data.entries().count(), 0);
    assert_eq!((&data.creation_date, &data.last_modified_date), (&time(7), &time(7)));
    let store = BCFKSCredentialStore::from_der(&out[..len], &store_password).unwrap();
    assert_eq!(store.aliases().count(), 0);
}

/// A store's entries keep the order they were added in, and the dates and ciphers that
/// were current as each was.
#[test]
fn entries_keep_their_order_dates_and_ciphers() {
    let material = material();
    let entry_password = password(ENTRY_PASSWORD);
    let store_password = password(STORE_PASSWORD);
    let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
    let mut rng = Counter::new(77);
    let mut scratch = Vec::new();
    let der = BCFKSBuilder::new_vec_backed(&mut scratch, time(1))
        .with_entry_iterations(ENTRY_ITERATIONS)
        .with_secret_key("z", &aes, &entry_password, &mut rng)
        .with_date(time(2))
        .with_key_wrap()
        .with_entry_iterations(200)
        .with_secret_key("a", &aes, &entry_password, &mut rng)
        .with_date(time(3))
        .with_ccm()
        .with_secret_key("m", &aes, &entry_password, &mut rng)
        .with_certificate("", &material.trusted)
        .with_date(time(4))
        .finish(&store_password, BCFKSProtection::new().with_pbkdf2_iterations(150), &mut rng)
        .unwrap();
    let decryptor = BCFKSDecryptor::new(&store_password);
    let store = ObjectStore::from_der(&der).unwrap();
    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else { panic!() };
    assert_pbes2(&encrypted.encryption_algorithm, Kdf::Sha512(150), 64, false);
    let verified = store.verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    assert_eq!((&data.creation_date, &data.last_modified_date), (&time(1), &time(4)));
    let entries: Vec<_> = data.entries().map(Result::unwrap).collect();
    let expected = [
        ("z", time(1), Some((ENTRY_ITERATIONS, false))),
        ("a", time(2), Some((200, true))),
        ("m", time(3), Some((200, false))),
        ("", time(3), None),
    ];
    assert_eq!(entries.len(), expected.len());
    for (entry, (alias, date, key)) in entries.iter().zip(expected) {
        assert_eq!(entry.identifier.as_str(), alias);
        assert_eq!((&entry.creation_date, &entry.last_modified_date), (&date, &date), "{alias}");
        if let Some((iterations, key_wrap)) = key {
            let algorithm = entry.secret_key().unwrap().key_encryption_algorithm;
            assert_pbes2(&algorithm, Kdf::Sha512(iterations), 64, key_wrap);
        }
    }
}

/// Keys that were encrypted elsewhere go in as they are, and open as they did.
#[test]
fn protected_keys_are_stored_as_they_are() {
    let material = material();
    let first = mac_store_round_trip(Kdf::Sha512(256), false, false, 64);
    let store_password = password(STORE_PASSWORD);
    let entry_password = password(ENTRY_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&first).unwrap().verify_mac(&decryptor).unwrap();
    let mut first_out = vec![0u8; verified.store_data_out_len()];
    let first_data = verified.store_data_out(&decryptor, &mut first_out).unwrap();
    let ec = first_data.entry("ec").unwrap().unwrap().private_key().unwrap();
    let aes = first_data.entry("aes").unwrap().unwrap().secret_key().unwrap();

    let mut rng = Counter::new(5);
    let mut scratch = Vec::new();
    let der = BCFKSBuilder::new_vec_backed(&mut scratch, time(9))
        .with_protected_private_key("ec", &ec.encrypted_private_key_info, &refs(&material.ec_chain))
        .with_protected_secret_key("aes", &aes)
        .finish(&store_password, BCFKSProtection::new().with_pbkdf2_iterations(128), &mut rng)
        .unwrap();
    // Nothing is drawn for them: the store's two salts and its nonce.
    assert_eq!(rng.draws, 3);
    let verified = ObjectStore::from_der(&der).unwrap().verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let of_entry = BCFKSDecryptor::new(&entry_password);
    let mut key_out = vec![0u8; 1024];

    let entry = data.entry("ec").unwrap().unwrap();
    assert_eq!(entry.entry_type, TYPE_PROTECTED_PRIVATE_KEY);
    let key = entry.private_key().unwrap();
    assert_eq!(key.encrypted_private_key_info, ec.encrypted_private_key_info);
    let chain: Vec<_> = key.certificate_chain().iter_der().map(Result::unwrap).collect();
    assert_eq!(chain, refs(&material.ec_chain));
    let info = key.private_key_info_out(&of_entry, &mut key_out).unwrap();
    let mut encoded = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut encoded).unwrap();
    assert_eq!(encoded, material.ec);

    let entry = data.entry("aes").unwrap().unwrap();
    assert_eq!(entry.entry_type, TYPE_PROTECTED_SECRET_KEY);
    let key = entry.secret_key().unwrap();
    assert_eq!(key.encrypted_key_data.as_bytes(), aes.encrypted_key_data.as_bytes());
    let secret = key.secret_key_out(&of_entry, &mut key_out).unwrap();
    assert_eq!(secret.key_bytes.as_bytes(), material.aes);
}

fn signer_algorithm(algorithm: OID<'static>) -> AlgorithmIdentifier<'static> {
    let rsa = algorithm == SHA512_WITH_RSA_ENCRYPTION;
    let mut identifier = AlgorithmIdentifier::new(algorithm);
    if rsa {
        identifier.parameters = Some(AlgorithmParameters::Null(Null));
    }
    identifier
}

/// A signed store under `kdf` with the entries of [`with_entries`], signed by the EC or
/// the RSA key of `material` and holding `certificates`.
fn signed_store(
    material: &Material,
    rsa: bool,
    certificates: &[&[u8]],
    kdf: Kdf,
    key_wrap: bool,
) -> Vec<u8> {
    let info = PrivateKeyInfo::from_der(if rsa { &material.rsa } else { &material.ec }).unwrap();
    let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
    let algorithm =
        signer_algorithm(if rsa { SHA512_WITH_RSA_ENCRYPTION } else { ECDSA_WITH_SHA512 });
    let mut signing_rng = bouncycastle_rng::DefaultRNG::default();
    let signer = key.signer(&algorithm, &mut signing_rng, &mut []).unwrap();

    let mut rng = Counter::new(21);
    let mut scratch = Vec::new();
    let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(1));
    if key_wrap {
        builder = builder.with_key_wrap();
    }
    let builder = with_entries(builder, material, &mut rng);
    let needed = builder.finish_signed_out_len(&signer, certificates);
    let der = builder.finish_signed(signer, certificates, kdf.protection(), &mut rng).unwrap();
    assert!(der.len() <= needed);
    // No MAC, so no salt for one.
    assert_eq!(rng.draws, if key_wrap { 5 } else { 10 });
    der
}

#[test]
fn signed_stores_read_back() {
    let material = material();
    let none = password("");
    let decryptor = BCFKSDecryptor::new(&none);
    let cases = [
        (false, false, Kdf::Sha512(256), false),
        (false, true, Kdf::Sha3_512(256), true),
        (true, false, Kdf::Scrypt(8, 4, 1), true),
        (true, true, Kdf::Sha512(256), false),
    ];
    for (rsa, with_certificates, kdf, key_wrap) in cases {
        let context = format!("{rsa} {with_certificates} {kdf:?}");
        let chain = if rsa { &material.rsa_chain } else { &material.ec_chain };
        let certificates = if with_certificates { refs(chain) } else { Vec::new() };
        let der = signed_store(&material, rsa, &certificates, kdf, key_wrap);
        let store = ObjectStore::from_der(&der).expect(&context);
        let ObjectStoreIntegrityCheck::Signature(check) = &store.integrity_check else { panic!() };
        let algorithm = if rsa { SHA512_WITH_RSA_ENCRYPTION } else { ECDSA_WITH_SHA512 };
        assert_eq!(check.signature_algorithm, signer_algorithm(algorithm), "{context}");
        assert_eq!(store.verify_mac(&decryptor).unwrap_err(), BCFKSError::IntegrityCheckMismatch);

        if with_certificates {
            let read = store.signature_certificates().expect("certificates");
            let read: Vec<_> = read.iter_der().map(Result::unwrap).collect();
            assert_eq!(read, certificates, "{context}");
            store.verify_signature_with_certificates(|_| true).expect(&context);
        } else {
            assert_eq!(store.signature_certificates(), None, "{context}");
            let refused = store.verify_signature_with_certificates(|_| true).unwrap_err();
            assert_eq!(refused, BCFKSError::NoCertificates, "{context}");
        }

        // The signer's certificate verifies it and the other key's does not.
        let (right, wrong) = if rsa {
            (&material.rsa_chain[0], &material.ec_chain[0])
        } else {
            (&material.ec_chain[0], &material.trusted)
        };
        let wrong = Certificate::from_der(wrong).unwrap();
        let wrong = AnyKeyVerifierProvider::from_certificate(&wrong).unwrap();
        assert!(matches!(store.verify_signature(&wrong), Err(BCFKSError::PKIX(_))), "{context}");
        let right = Certificate::from_der(right).unwrap();
        let right = AnyKeyVerifierProvider::from_certificate(&right).unwrap();
        let verified = store.verify_signature(&right).expect(&context);

        // The data is under no password, as bc-java has it, and names the signature.
        let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else { panic!() };
        assert_pbes2(&encrypted.encryption_algorithm, kdf, 64, key_wrap);
        let mut out = vec![0u8; verified.store_data_out_len()];
        let data = verified.store_data_out(&decryptor, &mut out).expect(&context);
        assert_eq!(data.integrity_algorithm, check.signature_algorithm, "{context}");
        assert_entries(&data, &material, key_wrap, &time(1));

        // A changed octet of what is signed, or of the signature, is refused.
        for at in [40, der.len() - 1] {
            let mut changed = der.clone();
            changed[at] ^= 1;
            let Ok(store) = ObjectStore::from_der(&changed) else { continue };
            assert!(store.verify_signature(&right).is_err(), "{context} {at}");
        }
    }
}

/// With one RNG the builder writes one store, in a fixed scratch as in a `Vec`; with
/// another, another. No salt or nonce of a store is another's.
#[test]
fn what_is_drawn() {
    let material = material();
    let build = |seed: u8| {
        let mut rng = Counter::new(seed);
        let mut scratch = Vec::new();
        let builder =
            with_entries(BCFKSBuilder::new_vec_backed(&mut scratch, time(1)), &material, &mut rng);
        let protection = BCFKSProtection::new().with_pbkdf2_iterations(128);
        builder.finish(&password(STORE_PASSWORD), protection, &mut rng).unwrap()
    };
    let der = build(1);
    assert_eq!(build(1), der);
    assert_ne!(build(2), der);

    // A fixed scratch of the entries' length and the largest key's beside them.
    let mut rng = Counter::new(1);
    let mut scratch = vec![0xa5u8; 8192];
    let builder = with_entries(BCFKSBuilder::new(&mut scratch, time(1)), &material, &mut rng);
    let mut out = vec![0xa5u8; builder.finish_out_len()];
    let protection = BCFKSProtection::new().with_pbkdf2_iterations(128);
    let len =
        builder.finish_out(&password(STORE_PASSWORD), protection, &mut rng, &mut out).unwrap();
    assert_eq!(out[..len], der[..]);
    assert!(out[len..].iter().all(|octet| *octet == 0));
    // No key is left in the scratch. The EC key's scalar follows the 36 octets of its
    // headers, and an RSA key ends with its CRT coefficient.
    let rsa_end = &material.rsa[material.rsa.len() - 24..];
    for secret in [&material.ec[36..60], rsa_end, &material.aes[..24], &material.pbe[..24]] {
        assert!(!scratch.windows(24).any(|window| window == secret));
    }

    let store_password = password(STORE_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let store = ObjectStore::from_der(&der).unwrap();
    let ObjectStoreIntegrityCheck::Mac(check) = &store.integrity_check else { panic!() };
    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else { panic!() };
    let verified = store.verify_mac(&decryptor).unwrap();
    let mut data_out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut data_out).unwrap();
    let mut drawn = assert_entries(&data, &material, false, &time(1));
    drawn.push(assert_pbes2(&encrypted.encryption_algorithm, Kdf::Sha512(128), 64, false));
    let mac_salt = Kdf::Sha512(128).assert_is(&check.pbkd_algorithm, 64, 64);

    // The draws are in the order bc-java makes them: each entry's salt then its nonce,
    // the store's salt and nonce, the MAC's salt.
    let mut rng = Counter::new(1);
    let mut next = |len: usize| {
        let mut octets = vec![0u8; len];
        rng.next_bytes_out(&mut octets).unwrap();
        octets
    };
    for (salt, nonce) in &drawn {
        assert_eq!(salt, &next(64));
        assert_eq!(nonce, &next(12));
    }
    assert_eq!(mac_salt, next(64));
    let mut all: HashSet<Vec<u8>> =
        drawn.into_iter().flat_map(|(salt, nonce)| [salt, nonce]).collect();
    all.insert(mac_salt);
    assert_eq!(all.len(), 11);
}

/// The builder with one certificate in it, and `scratch` to hold it.
fn one_certificate(scratch: &mut Vec<u8>) -> BCFKSBuilder<'_> {
    BCFKSBuilder::new_vec_backed(scratch, time(0)).with_certificate("trusted", &material().trusted)
}

fn finish(
    builder: BCFKSBuilder<'_>,
    protection: BCFKSProtection<'_>,
) -> Result<Vec<u8>, BCFKSError> {
    builder.finish(&password(STORE_PASSWORD), protection, &mut Counter::new(0))
}

fn quick() -> BCFKSProtection<'static> {
    BCFKSProtection::new().with_pbkdf2_iterations(128)
}

#[test]
fn duplicate_aliases_are_refused() {
    let material = material();
    let entry_password = password(ENTRY_PASSWORD);
    let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
    let ec = PrivateKeyInfo::from_der(&material.ec).unwrap();
    let chain = refs(&material.ec_chain);
    let pbe_password = utf16("pbe password");
    let pbe = pbkd_key(&pbe_password, &material.pbe);

    // A store with a protected key of each kind to add again.
    let first = mac_store_round_trip(Kdf::Sha512(256), false, false, 64);
    let store_password = password(STORE_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&first).unwrap().verify_mac(&decryptor).unwrap();
    let mut first_out = vec![0u8; verified.store_data_out_len()];
    let first_data = verified.store_data_out(&decryptor, &mut first_out).unwrap();
    let protected_ec = first_data.entry("ec").unwrap().unwrap().private_key().unwrap();
    let protected_aes = first_data.entry("aes").unwrap().unwrap().secret_key().unwrap();

    for kind in 0..6 {
        let mut rng = Counter::new(0);
        let mut scratch = Vec::new();
        let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
            .with_entry_iterations(ENTRY_ITERATIONS)
            .with_certificate("other", &material.trusted)
            .with_certificate("same", &material.trusted);
        let builder = match kind {
            0 => builder.with_certificate("same", &material.trusted),
            1 => builder.with_private_key("same", &ec, &chain, &entry_password, &mut rng),
            2 => builder.with_secret_key("same", &aes, &entry_password, &mut rng),
            3 => builder.with_pbkd_key("same", &pbe, &entry_password, &mut rng),
            4 => builder.with_protected_private_key(
                "same",
                &protected_ec.encrypted_private_key_info,
                &chain,
            ),
            _ => builder.with_protected_secret_key("same", &protected_aes),
        };
        // Refused before anything is drawn, and the steps after it do nothing.
        assert_eq!(rng.draws, 0, "{kind}");
        let debug = format!("{builder:?}");
        assert!(debug.contains("DuplicateAlias") && debug.contains("entries: 2"), "{debug}");
        let builder = builder.with_certificate("later", &material.trusted);
        assert_eq!(finish(builder, quick()).unwrap_err(), BCFKSError::DuplicateAlias, "{kind}");
    }
    // Aliases are compared as they are: another case is another alias.
    let mut scratch = Vec::new();
    let builder = one_certificate(&mut scratch).with_certificate("Trusted", &material.trusted);
    finish(builder, quick()).unwrap();
}

#[test]
fn certificates_that_are_not_certificates_are_refused() {
    let material = material();
    let entry_password = password(ENTRY_PASSWORD);
    let ec = PrivateKeyInfo::from_der(&material.ec).unwrap();
    let mut trailing = material.trusted.clone();
    trailing.push(0);
    let truncated = &material.trusted[..material.trusted.len() - 1];
    // The same certificate with its outer length in the long form, which is not DER.
    let mut ber = material.trusted.clone();
    assert_eq!(ber[..2], [0x30, 0x82]);
    ber.splice(1..2, [0x83, 0x00]);

    for bad in [&trailing[..], truncated, &ber[..], &material.ec[..], &[][..]] {
        let mut scratch = Vec::new();
        let builder =
            BCFKSBuilder::new_vec_backed(&mut scratch, time(0)).with_certificate("c", bad);
        let refused = finish(builder, quick()).unwrap_err();
        assert!(matches!(refused, BCFKSError::PKIX(_) | BCFKSError::ASN1(_)), "{refused:?}");

        // In a key's chain, wherever it is, before anything is drawn.
        for chain in [vec![bad], vec![&material.ec_chain[0][..], bad]] {
            let mut rng = Counter::new(0);
            let mut scratch = Vec::new();
            let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
                .with_private_key("k", &ec, &chain, &entry_password, &mut rng);
            assert_eq!(rng.draws, 0);
            assert!(finish(builder, quick()).is_err());
        }

        // With a signature.
        let key = AnyPrivateKey::from_private_key_info(&ec).unwrap();
        let mut signing_rng = bouncycastle_rng::DefaultRNG::default();
        let signer =
            key.signer(&signer_algorithm(ECDSA_WITH_SHA512), &mut signing_rng, &mut []).unwrap();
        let mut rng = Counter::new(0);
        let mut scratch = Vec::new();
        let refused =
            one_certificate(&mut scratch).finish_signed(signer, &[bad], quick(), &mut rng);
        assert!(refused.is_err());
        assert_eq!(rng.draws, 0);
    }

    // A private key has a certificate at least.
    let no_certificate = BCFKSError::InvalidForCreation("a private key with no certificate");
    let mut scratch = Vec::new();
    let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0)).with_private_key(
        "k",
        &ec,
        &[],
        &entry_password,
        &mut Counter::new(0),
    );
    assert_eq!(finish(builder, quick()).unwrap_err(), no_certificate);
    let first = mac_store_round_trip(Kdf::Sha512(256), false, false, 64);
    let store_password = password(STORE_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&first).unwrap().verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let protected = data.entry("ec").unwrap().unwrap().private_key().unwrap();
    let mut scratch = Vec::new();
    let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0)).with_protected_private_key(
        "k",
        &protected.encrypted_private_key_info,
        &[],
    );
    assert_eq!(finish(builder, quick()).unwrap_err(), no_certificate);
}

#[test]
fn derivations_out_of_range_are_refused() {
    let too_little =
        BCFKSError::PKIX(PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations"));
    let too_little_scrypt =
        BCFKSError::PKIX(PKIXError::InvalidForCreation("scrypt at less work than MIN_ITERATIONS"));
    let too_much = BCFKSError::InvalidForCreation("a derivation of more work than a reader takes");
    let salt = BCFKSError::InvalidForCreation("a salt of this length");
    let scrypt =
        |log2_n, r, p| BCFKSProtection::new().with_scrypt(ScryptParams::new(log2_n, r, p).unwrap());
    let cases: Vec<(BCFKSProtection<'static>, &BCFKSError)> = vec![
        (BCFKSProtection::new().with_pbkdf2_iterations(MIN_ITERATIONS - 1), &too_little),
        (BCFKSProtection::new().with_pbkdf2_iterations(0), &too_little),
        (BCFKSProtection::new().with_pbkdf2_sha3_512_iterations(99), &too_little),
        (BCFKSProtection::new().with_pbkdf2_iterations(DEFAULT_MAX_ITERATIONS + 1), &too_much),
        (
            BCFKSProtection::new().with_pbkdf2_sha3_512_iterations(DEFAULT_MAX_ITERATIONS + 1),
            &too_much,
        ),
        (quick().with_salt_len(0), &salt),
        (quick().with_salt_len(STORE_SALT_LEN + 1), &salt),
        (quick().with_salt_len(usize::MAX), &salt),
        // N = 2, r = p = 1 is less work than 100 iterations.
        (scrypt(1, 1, 1), &too_little_scrypt),
        // N = 2^20 with r = 8 is 1 GiB, the most; r = 9 is over it.
        (scrypt(20, 9, 1), &too_much),
        // N = 2^14, r = 8, p = 100 is more time than 5,000,000 iterations.
        (scrypt(14, 8, 100), &too_much),
    ];
    for (at, (protection, expected)) in cases.into_iter().enumerate() {
        let mut rng = Counter::new(0);
        let mut scratch = Vec::new();
        let builder = one_certificate(&mut scratch);
        let mut out = vec![0xa5u8; builder.finish_out_len()];
        let refused = builder
            .finish_out(&password(STORE_PASSWORD), protection, &mut rng, &mut out)
            .unwrap_err();
        assert_eq!(&refused, expected, "{at}");
        assert!(out.iter().all(|octet| *octet == 0), "{at}");
    }

    // An entry's iterations likewise, as the entry is added.
    let material = material();
    let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
    for (iterations, over) in [(MIN_ITERATIONS - 1, false), (DEFAULT_MAX_ITERATIONS + 1, true)] {
        let mut rng = Counter::new(0);
        let mut scratch = Vec::new();
        let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
            .with_entry_iterations(iterations)
            .with_secret_key("aes", &aes, &password(ENTRY_PASSWORD), &mut rng);
        let refused = finish(builder, quick()).unwrap_err();
        if over {
            assert_eq!(refused, too_much);
            assert_eq!(rng.draws, 0);
        } else {
            assert_eq!(refused, too_little);
        }
    }
}

/// The limits themselves are taken, and read back.
#[test]
fn scrypt_at_the_memory_limit_is_not_refused_for_it() {
    // r = 8 at N = 2^20 is exactly 1 GiB: not refused as too much, though nothing here
    // lends it that. Memory that is too short is what refuses.
    let params = ScryptParams::new(20, 8, 1).unwrap();
    let mut memory = [0u8; 64];
    let protection = BCFKSProtection::new().with_scrypt(params).with_scrypt_memory(&mut memory);
    let mut scratch = Vec::new();
    let refused = finish(one_certificate(&mut scratch), protection).unwrap_err();
    assert!(matches!(refused, BCFKSError::PKIX(PKIXError::KDF(_))), "{refused:?}");
}

#[test]
fn a_short_buffer_is_refused_and_left_zeroized() {
    let material = material();
    let mut scratch = Vec::new();
    let der = finish(one_certificate(&mut scratch), quick()).unwrap();
    let mut refused_at = 0;
    for len in (0..der.len() + 64).step_by(7) {
        let mut scratch = Vec::new();
        let builder = one_certificate(&mut scratch);
        let mut out = vec![0xa5u8; len];
        let result =
            builder.finish_out(&password(STORE_PASSWORD), quick(), &mut Counter::new(0), &mut out);
        match result {
            Ok(written) => assert_eq!(out[..written], der[..], "{len}"),
            Err(refused) => {
                assert!(
                    matches!(&refused, BCFKSError::ASN1(e) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
                    "{len}: {refused:?}"
                );
                assert!(out.iter().all(|octet| *octet == 0), "{len}");
                refused_at = len;
            }
        }
    }
    // Anything shorter than the store is refused.
    assert!(refused_at >= der.len() - 7, "{refused_at}");

    // A fixed scratch that cannot hold an entry, or a key beside its entry: the step
    // fails, the scratch is zeroized and the build reports it.
    let entry_password = password(ENTRY_PASSWORD);
    let ec = PrivateKeyInfo::from_der(&material.ec).unwrap();
    let mut needed = vec![0u8; 8192];
    let mut rng = Counter::new(0);
    let builder = BCFKSBuilder::new(&mut needed, time(0))
        .with_entry_iterations(ENTRY_ITERATIONS)
        .with_private_key("ec", &ec, &refs(&material.ec_chain), &entry_password, &mut rng);
    let mut out = vec![0u8; builder.finish_out_len()];
    builder.finish_out(&password(STORE_PASSWORD), quick(), &mut rng, &mut out).unwrap();
    let entry_len = needed.iter().rposition(|octet| *octet != 0).unwrap() + 1;
    for len in [0, 100, entry_len - 1, entry_len, entry_len + material.ec.len() - 1] {
        let mut scratch = vec![0xa5u8; len];
        let mut rng = Counter::new(0);
        let builder = BCFKSBuilder::new(&mut scratch, time(0))
            .with_entry_iterations(ENTRY_ITERATIONS)
            .with_private_key("ec", &ec, &refs(&material.ec_chain), &entry_password, &mut rng);
        let refused =
            builder.finish_out(&password(STORE_PASSWORD), quick(), &mut rng, &mut out).unwrap_err();
        assert!(matches!(refused, BCFKSError::ASN1(_)), "{len}: {refused:?}");
        assert!(scratch.iter().all(|octet| *octet == 0), "{len}");
    }
    let mut scratch = vec![0xa5u8; entry_len + material.ec.len()];
    let mut rng = Counter::new(0);
    let builder = BCFKSBuilder::new(&mut scratch, time(0))
        .with_entry_iterations(ENTRY_ITERATIONS)
        .with_private_key("ec", &ec, &refs(&material.ec_chain), &entry_password, &mut rng);
    builder.finish_out(&password(STORE_PASSWORD), quick(), &mut rng, &mut out).unwrap();
    assert_eq!(scratch[..entry_len], needed[..entry_len]);
    assert!(scratch[entry_len..].iter().all(|octet| *octet == 0));
}

/// A failure of any draw is the build's error, and nothing is written.
#[test]
fn a_failing_rng_is_refused() {
    let material = material();
    let build = |fail_at: usize, key_wrap: bool| {
        let mut rng = Counter::failing_at(fail_at);
        let mut scratch = vec![0xa5u8; 4096];
        let mut builder = BCFKSBuilder::new(&mut scratch, time(0));
        if key_wrap {
            builder = builder.with_key_wrap();
        }
        let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
        let builder = builder.with_entry_iterations(ENTRY_ITERATIONS).with_secret_key(
            "aes",
            &aes,
            &password(ENTRY_PASSWORD),
            &mut rng,
        );
        let mut out = vec![0xa5u8; builder.finish_out_len()];
        let result = builder.finish_out(&password(STORE_PASSWORD), quick(), &mut rng, &mut out);
        if result.is_err() {
            assert!(out.iter().all(|octet| *octet == 0), "{fail_at}");
            assert!(scratch.iter().all(|octet| *octet == 0), "{fail_at}");
        }
        result.map(|_| ())
    };
    // The entry's salt and nonce, the store's salt and nonce, the MAC's salt.
    for fail_at in 0..5 {
        let refused = build(fail_at, false).unwrap_err();
        assert!(
            matches!(refused, BCFKSError::PKIX(PKIXError::Cipher(_))),
            "{fail_at}: {refused:?}"
        );
        if fail_at % 2 == 0 {
            assert_eq!(refused, RNG_FAILED, "{fail_at}");
        }
    }
    build(5, false).unwrap();
    // With the key wrap there is no nonce: the three salts.
    for fail_at in 0..3 {
        assert_eq!(build(fail_at, true).unwrap_err(), RNG_FAILED, "{fail_at}");
    }
    build(3, true).unwrap();
}

/// An RNG that reports no error and fills nothing.
struct Short;

impl RNG for Short {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Ok(0)
    }

    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Ok(0)
    }

    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("no key is drawn"))
    }

    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// A salt the RNG did not fill is not used: an entry's, and a store's.
#[test]
fn a_short_draw_is_refused() {
    let material = material();
    let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
    let mut scratch = vec![0u8; 4096];
    let builder = BCFKSBuilder::new(&mut scratch, time(0))
        .with_key_wrap()
        .with_entry_iterations(ENTRY_ITERATIONS)
        .with_secret_key("aes", &aes, &password(ENTRY_PASSWORD), &mut Short);
    let mut out = vec![0u8; builder.finish_out_len()];
    let refused = builder.finish_out(&password(STORE_PASSWORD), quick(), &mut Short, &mut out);
    assert_eq!(refused.unwrap_err(), RNG_FAILED);

    let mut scratch = vec![0u8; 4096];
    let builder = BCFKSBuilder::new(&mut scratch, time(0)).with_key_wrap();
    let mut out = vec![0u8; builder.finish_out_len()];
    let refused = builder.finish_out(&password(STORE_PASSWORD), quick(), &mut Short, &mut out);
    assert_eq!(refused.unwrap_err(), RNG_FAILED);
}

/// A signer of anything but ECDSA or RSA of PKCS #1 v1.5 with SHA-512 is refused, before
/// anything is drawn.
#[test]
fn a_signer_of_another_algorithm_is_refused() {
    let material = material();
    let info = PrivateKeyInfo::from_der(&material.ec).unwrap();
    let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
    let mut signing_rng = bouncycastle_rng::DefaultRNG::default();
    let signer =
        key.signer(&signer_algorithm(ECDSA_WITH_SHA256), &mut signing_rng, &mut []).unwrap();
    let mut rng = Counter::new(0);
    let mut scratch = Vec::new();
    let builder = one_certificate(&mut scratch);
    let mut out = vec![0xa5u8; builder.finish_signed_out_len(&signer, &[])];
    let refused = builder.finish_signed_out(signer, &[], quick(), &mut rng, &mut out).unwrap_err();
    assert_eq!(refused, BCFKSError::PKIX(PKIXError::AlgorithmMismatch));
    assert_eq!(rng.draws, 0);
    assert!(out.iter().all(|octet| *octet == 0));

    // A buffer too short for the signature and its certificates is refused and cleared.
    let signer =
        key.signer(&signer_algorithm(ECDSA_WITH_SHA512), &mut signing_rng, &mut []).unwrap();
    let mut scratch = Vec::new();
    let builder = one_certificate(&mut scratch);
    let certificates = refs(&material.ec_chain);
    let needed = builder.finish_signed_out_len(&signer, &certificates);
    let der = builder.finish_signed(signer, &certificates, quick(), &mut Counter::new(0)).unwrap();
    assert!(der.len() <= needed);
    for len in [0, 8, 500, der.len() - 1] {
        let signer =
            key.signer(&signer_algorithm(ECDSA_WITH_SHA512), &mut signing_rng, &mut []).unwrap();
        let mut scratch = Vec::new();
        let builder = one_certificate(&mut scratch);
        let mut out = vec![0xa5u8; len];
        let refused = builder
            .finish_signed_out(signer, &certificates, quick(), &mut Counter::new(0), &mut out)
            .unwrap_err();
        assert!(matches!(refused, BCFKSError::ASN1(_)), "{len}: {refused:?}");
        assert!(out.iter().all(|octet| *octet == 0), "{len}");
    }
}

/// More entries than the reader compares the aliases of are refused, and as many as it
/// does compare read back.
#[test]
fn many_entries() {
    let first = mac_store_round_trip(Kdf::Sha512(256), true, false, 64);
    let store_password = password(STORE_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&first).unwrap().verify_mac(&decryptor).unwrap();
    let mut first_out = vec![0u8; verified.store_data_out_len()];
    let first_data = verified.store_data_out(&decryptor, &mut first_out).unwrap();
    let aes = first_data.entry("aes").unwrap().unwrap().secret_key().unwrap();

    let build = |count: usize| {
        let mut scratch = Vec::new();
        let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0));
        for at in 0..count {
            builder = builder.with_protected_secret_key(&format!("{at}"), &aes);
        }
        finish(builder, quick())
    };
    let der = build(1000).unwrap();
    let verified = ObjectStore::from_der(&der).unwrap().verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    assert_eq!(data.entries().count(), 1000);
    assert_eq!(data.entries().last().unwrap().unwrap().identifier.as_str(), "999");
    // 16 pairs of aliases are compared for each octet of the data, and n entries have
    // n (n - 1) / 2 pairs: at 32 times an entry's length the two meet.
    let entry_len = verified.store_data_out_len() / 1000;
    assert!((200..300).contains(&entry_len), "{entry_len}");
    assert_eq!(build(32 * entry_len + 400).unwrap_err(), BCFKSError::TooManyEntries);
}

/// A password under 14 octets protects nothing where `bouncycastle-digest` has its `fips`
/// feature, and is refused before anything is drawn or derived; elsewhere it is taken.
#[test]
fn the_password_rule() {
    let material = material();
    let aes = SecretKeyData { key_algorithm: AES, key_bytes: OctetString::new(&material.aes) };
    let ec = PrivateKeyInfo::from_der(&material.ec).unwrap();
    let pbe_password = utf16("pbe password");
    let pbe = pbkd_key(&pbe_password, &material.pbe);
    let refused = short_passwords_are_refused();

    // Thirteen octets, and thirteen characters that are fourteen octets of UTF-8, which
    // is what is counted; the store's password, then each kind of entry's.
    for (text, short) in [("", true), ("thirteen char", true), ("thirteen chär", false)] {
        assert_eq!(text.len() < 14, short);
        let given = password(text);
        for kind in 0..4 {
            let mut rng = Counter::new(0);
            let mut scratch = Vec::new();
            let builder = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
                .with_entry_iterations(ENTRY_ITERATIONS);
            let (builder, store_password, draws) = match kind {
                0 => (builder, &given, 3),
                1 => {
                    let chain = refs(&material.ec_chain);
                    (
                        builder.with_private_key("k", &ec, &chain, &given, &mut rng),
                        &password(STORE_PASSWORD),
                        5,
                    )
                }
                2 => (
                    builder.with_secret_key("k", &aes, &given, &mut rng),
                    &password(STORE_PASSWORD),
                    5,
                ),
                _ => (
                    builder.with_pbkd_key("k", &pbe, &given, &mut rng),
                    &password(STORE_PASSWORD),
                    5,
                ),
            };
            let result = builder.finish(store_password, quick(), &mut rng);
            if refused && short {
                let error = result.unwrap_err();
                assert!(is_password_refusal(&error), "{text:?} {kind}: {error:?}");
                assert_eq!(rng.draws, 0, "{text:?} {kind}");
            } else {
                let der = result.unwrap_or_else(|e| panic!("{text:?} {kind}: {e}"));
                assert_eq!(rng.draws, draws, "{text:?} {kind}");
                // What was written reads under the same password, whatever its length.
                let decryptor = BCFKSDecryptor::new(store_password);
                let verified = ObjectStore::from_der(&der).unwrap().verify_mac(&decryptor).unwrap();
                let mut out = vec![0u8; verified.store_data_out_len()];
                let data = verified.store_data_out(&decryptor, &mut out).unwrap();
                if kind == 2 {
                    let key = data.entry("k").unwrap().unwrap().secret_key().unwrap();
                    let mut key_out = [0u8; 128];
                    let of_entry = BCFKSDecryptor::new(&given);
                    let secret = key.secret_key_out(&of_entry, &mut key_out).unwrap();
                    assert_eq!(secret.key_bytes.as_bytes(), material.aes);
                }
            }
        }
    }

    // A signed store has no password of its own: its entries' are still asked for.
    let key = AnyPrivateKey::from_private_key_info(&ec).unwrap();
    let mut signing_rng = bouncycastle_rng::DefaultRNG::default();
    let signer =
        key.signer(&signer_algorithm(ECDSA_WITH_SHA512), &mut signing_rng, &mut []).unwrap();
    let mut rng = Counter::new(0);
    let mut scratch = Vec::new();
    let short = password("short");
    let result = BCFKSBuilder::new_vec_backed(&mut scratch, time(0))
        .with_entry_iterations(ENTRY_ITERATIONS)
        .with_secret_key("k", &aes, &short, &mut rng)
        .finish_signed(signer, &[], quick(), &mut rng);
    assert_eq!(result.as_ref().is_err_and(is_password_refusal), refused, "{result:?}");
    let signer =
        key.signer(&signer_algorithm(ECDSA_WITH_SHA512), &mut signing_rng, &mut []).unwrap();
    let mut scratch = Vec::new();
    one_certificate(&mut scratch).finish_signed(signer, &[], quick(), &mut rng).unwrap();
}

// ---- The stores of bc-java's `BCFKSStoreTest.java`, written again ----

const OLD: &[u8] = include_bytes!("../bcfks_data/oldKeyStore.der");
const OLD_NO_PW: &[u8] = include_bytes!("../bcfks_data/oldKeyStoreNoPW.der");
const KWP: &[u8] = include_bytes!("../bcfks_data/kwpKeyStore.der");
const LEGACY_SCRYPT: &[u8] = include_bytes!("../bcfks_data/legacyScryptKeyStore.der");
const LEGACY_SCRYPT_SIGNED: &[u8] = include_bytes!("../bcfks_data/legacyScryptSignedKeyStore.der");
const LEGACY_SCRYPT_SIGNED_PUB: &[u8] =
    include_bytes!("../bcfks_data/legacyScryptSignedKeyStorePub.der");

/// An RNG that gives out what it was given, a draw at a time.
struct Replay(VecDeque<Vec<u8>>);

impl RNG for Replay {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("no integer is drawn"))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        let next = self.0.pop_front().expect("a draw that the sample has no value for");
        out.copy_from_slice(&next);
        Ok(out.len())
    }

    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("no key is drawn"))
    }

    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// The derivation `function` names, and its salt.
fn kdf_of(function: &AlgorithmIdentifier<'_>) -> (Kdf, Vec<u8>) {
    if function.algorithm == ID_SCRYPT {
        let scrypt: scrypt_params<'_> = parameters(function);
        let log2_n = scrypt.cost_parameter.trailing_zeros() as u8;
        let kdf = Kdf::Scrypt(log2_n, scrypt.block_size, scrypt.parallelization_parameter);
        (kdf, scrypt.salt.as_bytes().to_vec())
    } else {
        let pbkdf2: PBKDF2_params<'_> = parameters(function);
        let PBKDF2Salt::Specified(salt) = pbkdf2.salt else { panic!("no salt") };
        let kdf = if pbkdf2.prf.unwrap().algorithm == ID_HMAC_WITH_SHA512 {
            Kdf::Sha512(pbkdf2.iteration_count)
        } else {
            Kdf::Sha3_512(pbkdf2.iteration_count)
        };
        (kdf, salt.as_bytes().to_vec())
    }
}

/// The derivation, salt, nonce and cipher of a PBES2 `algorithm`.
fn pbes2_of(algorithm: &AlgorithmIdentifier<'_>) -> (Kdf, Vec<u8>, Option<Vec<u8>>) {
    let pbes2: PBES2_params<'_> = parameters(algorithm);
    let (kdf, salt) = kdf_of(&pbes2.key_derivation_func);
    let key_wrap = pbes2.encryption_scheme.algorithm == ID_AES256_WRAP_PAD;
    let (_, nonce) = assert_pbes2(algorithm, kdf, salt.len(), key_wrap);
    (kdf, salt, (!key_wrap).then_some(nonce))
}

/// `builder` with the cipher and the iterations of an entry under `algorithm`, whose salt
/// and nonce are added to what `rng` gives out.
fn ciphered<'s>(
    builder: BCFKSBuilder<'s>,
    algorithm: &AlgorithmIdentifier<'_>,
    rng: &mut Replay,
) -> BCFKSBuilder<'s> {
    let (kdf, salt, nonce) = pbes2_of(algorithm);
    let Kdf::Sha512(iterations) = kdf else { panic!("{kdf:?}") };
    assert_eq!(salt.len(), STORE_SALT_LEN);
    rng.0.push_back(salt);
    let builder = builder.with_entry_iterations(iterations);
    match nonce {
        Some(nonce) => {
            rng.0.push_back(nonce);
            builder.with_ccm()
        }
        None => builder.with_key_wrap(),
    }
}

/// What a sample holds, and what the builder makes of it.
struct Rebuilt {
    /// The sample's data, decrypted.
    data: Vec<u8>,
    /// The store built from that data with the sample's parameters, dates, salts and
    /// nonces, or the refusal.
    der: Result<Vec<u8>, BCFKSError>,
}

/// Reads `sample`, a store under `store_password` whose keys are under `entry_passwords`
/// or, where it names none, the store's, and builds it again: each entry as it is read,
/// with its dates, its cipher and its iterations, and an RNG that gives the builder the
/// sample's salts and nonces in the order bc-java drew them. A signed sample is signed
/// with `signer_key`, which is not the key bc-java had.
fn rebuilt(
    sample: &[u8],
    store_password: &str,
    entry_passwords: &[(&str, &str)],
    signer_key: Option<&[u8]>,
) -> Rebuilt {
    let store_password = password(store_password);
    let store = ObjectStore::from_der(sample).unwrap();
    let mut memory = vec![0u8; 2 << 20];
    let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory(&mut memory);
    let verified = match &store.integrity_check {
        ObjectStoreIntegrityCheck::Mac(_) => store.verify_mac(&decryptor).unwrap(),
        ObjectStoreIntegrityCheck::Signature(_) => {
            let spki =
                bouncycastle_pkix::x509::SubjectPublicKeyInfo::from_der(LEGACY_SCRYPT_SIGNED_PUB)
                    .unwrap();
            store.verify_signature(&AnyKeyVerifierProvider::from_spki(&spki).unwrap()).unwrap()
        }
    };
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else { panic!() };
    let (store_kdf, store_salt, store_nonce) = pbes2_of(&encrypted.encryption_algorithm);

    let mut rng = Replay(VecDeque::new());
    let mut scratch = Vec::new();
    let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, data.creation_date.clone());
    let mut key_out = vec![0u8; 4096];
    for entry in data.entries().map(Result::unwrap) {
        assert_eq!(entry.creation_date, entry.last_modified_date);
        builder = builder.with_date(entry.creation_date.clone());
        let alias = entry.identifier.as_str();
        let entry_password = entry_passwords.iter().find(|(of, _)| *of == alias);
        let entry_password = entry_password.map(|(_, text)| password(text));
        let entry_password = entry_password.as_ref().unwrap_or(&store_password);
        let of_entry = BCFKSDecryptor::new(entry_password);
        builder = match entry.entry_type {
            TYPE_CERTIFICATE => builder.with_certificate(alias, entry.data.as_bytes()),
            TYPE_PRIVATE_KEY => {
                let key = entry.private_key().unwrap();
                let builder = ciphered(
                    builder,
                    &key.encrypted_private_key_info.encryption_algorithm,
                    &mut rng,
                );
                let chain: Vec<_> =
                    key.certificate_chain().iter_der().map(Result::unwrap).collect();
                let info = key.private_key_info_out(&of_entry, &mut key_out).unwrap();
                builder.with_private_key(alias, &info, &chain, entry_password, &mut rng)
            }
            TYPE_SECRET_KEY => {
                let key = entry.secret_key().unwrap();
                let builder = ciphered(builder, &key.key_encryption_algorithm, &mut rng);
                let secret = key.secret_key_out(&of_entry, &mut key_out).unwrap();
                builder.with_secret_key(alias, &secret, entry_password, &mut rng)
            }
            other => panic!("{alias}: an entry of type {other}"),
        };
    }
    builder = builder.with_date(data.last_modified_date.clone());
    builder = if store_nonce.is_some() { builder.with_ccm() } else { builder.with_key_wrap() };
    let mut protection = store_kdf.protection().with_salt_len(store_salt.len());
    rng.0.push_back(store_salt);
    rng.0.extend(store_nonce);

    let der = match &store.integrity_check {
        ObjectStoreIntegrityCheck::Mac(check) => {
            if check.mac_algorithm.algorithm == ID_HMAC_WITH_SHA3_512 {
                protection = protection.with_hmac_sha3_512();
            }
            let (mac_kdf, mac_salt) = kdf_of(&check.pbkd_algorithm);
            assert_eq!(mac_kdf, store_kdf);
            rng.0.push_back(mac_salt);
            builder.finish(&store_password, protection, &mut rng)
        }
        ObjectStoreIntegrityCheck::Signature(_) => {
            let info = PrivateKeyInfo::from_der(signer_key.unwrap()).unwrap();
            let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
            let mut signing_rng = bouncycastle_rng::DefaultRNG::default();
            let algorithm = signer_algorithm(ECDSA_WITH_SHA512);
            let signer = key.signer(&algorithm, &mut signing_rng, &mut []).unwrap();
            let certificates = store.signature_certificates().unwrap();
            let certificates: Vec<_> = certificates.iter_der().map(Result::unwrap).collect();
            builder.finish_signed(signer, &certificates, protection, &mut rng)
        }
    };
    if der.is_ok() {
        assert!(rng.0.is_empty(), "the builder drew less than bc-java");
    }
    Rebuilt { data: out, der }
}

/// The three samples under PBKDF2, built again from what they hold with bc-java's salts
/// and nonces, are bc-java's octet for octet: one key in CCM under a password and under
/// none, and the keys of `kwpKeyStore`, which are under the key wrap in a store that is
/// in CCM. Their passwords are short of 14 octets, so with `fips` beneath it the builder
/// refuses each instead.
#[test]
fn bc_javas_pbkdf2_samples_are_reproduced_exactly() {
    let secrets = [("secret1", "secretPwd1"), ("secret2", "secretPwd2")];
    let samples: [(&[u8], &str, &[(&str, &str)]); 3] =
        [(OLD, "hello world", &[]), (OLD_NO_PW, "", &[]), (KWP, "hello world", &secrets)];
    for (at, (sample, store_password, entry_passwords)) in samples.into_iter().enumerate() {
        let rebuilt = rebuilt(sample, store_password, entry_passwords, None);
        if short_passwords_are_refused() {
            let refused = rebuilt.der.unwrap_err();
            assert!(is_password_refusal(&refused), "{at}: {refused:?}");
        } else {
            assert_eq!(rebuilt.der.unwrap(), sample, "{at}");
        }
    }
}

/// The two samples under scrypt cannot be reproduced whole. bc-java 1.86 wrote them
/// with p = 1 and derived with p = r = 8, which this builder never does (it derives with
/// the parameters it writes), so the data's encryption and the MAC come out otherwise;
/// and the signed one is under an ECDSA key the test does not have, whose signatures are
/// randomized besides. What can be compared is: the data, which the builder lays out and
/// encrypts each key of exactly as bc-java did; every algorithm identifier, with its salts
/// and nonce; the certificates; and every length.
#[test]
fn bc_javas_scrypt_samples_are_reproduced_but_for_the_legacy_derivation() {
    let material = material();
    let seckey = [("seckey", "hello world")];
    for (sample, store_password, signed) in
        [(LEGACY_SCRYPT, "hello world", false), (LEGACY_SCRYPT_SIGNED, "", true)]
    {
        let rebuilt = rebuilt(sample, store_password, &seckey, signed.then_some(&material.ec[..]));
        if short_passwords_are_refused() {
            let refused = rebuilt.der.unwrap_err();
            assert!(is_password_refusal(&refused), "{signed}: {refused:?}");
            continue;
        }
        let der = rebuilt.der.unwrap();
        let (ours, theirs) =
            (ObjectStore::from_der(&der).unwrap(), ObjectStore::from_der(sample).unwrap());
        let (StoreData::Encrypted(our_data), StoreData::Encrypted(their_data)) =
            (ours.store_data().unwrap(), theirs.store_data().unwrap())
        else {
            panic!()
        };
        assert_eq!(our_data.encryption_algorithm, their_data.encryption_algorithm);
        assert_eq!(
            our_data.encrypted_content.as_bytes().len(),
            their_data.encrypted_content.as_bytes().len()
        );
        assert_ne!(our_data.encrypted_content, their_data.encrypted_content);

        // What this builder wrote is derived as it says, and holds the sample's data.
        let store_password = password(store_password);
        let decryptor = BCFKSDecryptor::new(&store_password);
        let verified = match (&ours.integrity_check, &theirs.integrity_check) {
            (ObjectStoreIntegrityCheck::Mac(our), ObjectStoreIntegrityCheck::Mac(their)) => {
                assert_eq!(der.len(), sample.len());
                assert_eq!(our.mac_algorithm, their.mac_algorithm);
                assert_eq!(our.pbkd_algorithm, their.pbkd_algorithm);
                assert_ne!(our.mac, their.mac);
                ours.verify_mac(&decryptor).unwrap()
            }
            (
                ObjectStoreIntegrityCheck::Signature(our),
                ObjectStoreIntegrityCheck::Signature(their),
            ) => {
                assert_eq!(our.signature_algorithm, their.signature_algorithm);
                assert_eq!(ours.signature_certificates(), theirs.signature_certificates());
                assert_eq!(ours.signature_certificates().unwrap().len(), 1);
                let certificate = Certificate::from_der(&material.ec_chain[0]).unwrap();
                let provider = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
                ours.verify_signature(&provider).unwrap()
            }
            _ => panic!("another integrity check"),
        };
        let mut out = vec![0u8; verified.store_data_out_len()];
        assert_eq!(out.len(), rebuilt.data.len());
        verified.store_data_out(&decryptor, &mut out).unwrap();
        assert_eq!(out, rebuilt.data);
    }
}

#[test]
fn errors_display() {
    let error = BCFKSError::InvalidForCreation("a salt of this length");
    assert_eq!(error.to_string(), "not valid in a new store: a salt of this length");
}
