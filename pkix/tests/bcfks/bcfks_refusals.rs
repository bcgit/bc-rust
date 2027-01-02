//! What a BCFKS reader refuses: stores that were tampered with, derivations over its
//! limits, which are refused before anything is derived, and data its checks do not pass.
//! The samples are those of `bcfks_samples.rs`; the rest are made here from the module's
//! structures.
#![cfg(all(feature = "bcfks", feature = "std"))]

use bouncycastle_core::errors::{MACError, SymmetricCipherError};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, BitString, Config, Encode, ErrorKind, GeneralizedTime, OID, OctetString, SequenceOf,
    SliceReader, UTF8String, encode_to_vec, oid,
};
use bouncycastle_pkix::bcfks::{
    BCFKSDecryptor, BCFKSError, DEFAULT_MAX_ITERATIONS, DEFAULT_MAX_TOTAL_ITERATIONS,
    EncryptedObjectStoreData, ObjectData, ObjectStore, ObjectStoreData, ObjectStoreIntegrityCheck,
    PbkdMacIntegrityCheck, SignatureCheck, StoreData, TYPE_CERTIFICATE, TYPE_PBKDF_KEY,
};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA1, ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, PBKDF2_params,
    PBKDF2Salt,
};
use bouncycastle_pkix::operator::oid::ID_AES256_CCM;
use bouncycastle_pkix::operator::pbe::{ID_PBES2, ID_SCRYPT, PBES2_params, scrypt_params};
use bouncycastle_pkix::operator::{ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN};
use bouncycastle_pkix::pkcs12::PKCS12Password;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};

const LEGACY_SCRYPT: &[u8] = include_bytes!("../bcfks_data/legacyScryptKeyStore.der");
const LEGACY_SCRYPT_SIGNED: &[u8] = include_bytes!("../bcfks_data/legacyScryptSignedKeyStore.der");
const KWP: &[u8] = include_bytes!("../bcfks_data/kwpKeyStore.der");
const OLD: &[u8] = include_bytes!("../bcfks_data/oldKeyStore.der");

const ECDSA_WITH_SHA512: OID<'static> = oid!("1.2.840.10045.4.3.4");
const ECDSA_WITH_SHA256: OID<'static> = oid!("1.2.840.10045.4.3.2");
const ID_HMAC_WITH_SHA256: OID<'static> = oid!("1.2.840.113549.2.9");

const MAC_FAILED: BCFKSError = BCFKSError::PKIX(PKIXError::MAC(MACError::VerificationFailed));
const NOT_ACCEPTED: BCFKSError = BCFKSError::PKIX(PKIXError::NotAcceptedByPolicy);
const MISMATCH: BCFKSError = BCFKSError::PKIX(PKIXError::AlgorithmMismatch);
const NOT_DECRYPTED: BCFKSError =
    BCFKSError::PKIX(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed));

fn password(password: &str) -> PKCS12Password {
    PKCS12Password::new(password).unwrap()
}

/// A provider whose verifiers accept every signature: for a store whose integrity is not
/// what is being tested.
struct AcceptAll;

struct Accepting;

impl ContentVerifier for Accepting {
    fn do_update(&mut self, _data: &[u8]) {}

    fn do_verify_final(self) -> Result<(), PKIXError> {
        Ok(())
    }
}

impl ContentVerifierProvider for AcceptAll {
    type Verifier<'p> = Accepting;

    fn verifier<'p>(
        &'p self,
        _algorithm: &AlgorithmIdentifier<'_>,
        _value: &'p [u8],
    ) -> Result<Accepting, PKIXError> {
        Ok(Accepting)
    }

    fn content_digest_out(
        &self,
        _digest_algorithm: &AlgorithmIdentifier<'_>,
        _content: &[u8],
        _out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Err(PKIXError::AlgorithmMismatch)
    }
}

// ---- Stores that were tampered with ----

/// Every octet of a store, changed in one bit, is refused by the decoding or by the MAC,
/// and so is every prefix of it by the decoding.
#[test]
fn a_changed_or_truncated_store_is_refused() {
    let store_password = password("hello world");
    let mut refused_by_mac = 0;
    for at in 0..OLD.len() {
        let mut changed = OLD.to_vec();
        changed[at] ^= 1;
        let Ok(store) = ObjectStore::from_der(&changed) else { continue };
        let decryptor = BCFKSDecryptor::new(&store_password);
        let refused = store.verify_mac(&decryptor).expect_err("a changed store verified");
        refused_by_mac += usize::from(refused == MAC_FAILED);
    }
    // All of the encrypted data, the MAC and the salts among them.
    assert!(refused_by_mac > 1400, "{refused_by_mac}");
    for len in 0..OLD.len() {
        assert!(ObjectStore::from_der(&OLD[..len]).is_err(), "{len}");
    }
    // The MAC is the last 64 octets.
    let store = ObjectStore::from_der(OLD).unwrap();
    let ObjectStoreIntegrityCheck::Mac(check) = &store.integrity_check else { panic!() };
    assert_eq!(check.mac.as_bytes(), &OLD[OLD.len() - 64..]);
}

/// A changed octet of the encrypted data, in a store whose integrity check does not see
/// it, is refused by the decryption, and nothing is left in the buffer.
#[test]
fn changed_ciphertext_does_not_decrypt() {
    let none = password("");
    let store = ObjectStore::from_der(LEGACY_SCRYPT_SIGNED).unwrap();
    let verified = store.verify_signature(&AcceptAll).unwrap();
    let mut out = vec![0xa5u8; verified.store_data_out_len()];
    assert_eq!(verified.store_data_out(&BCFKSDecryptor::new(&none), &mut out).unwrap().version, 1);

    // The encrypted content begins after the PBES2 parameters, at offset 100.
    for at in [100, 250, 410] {
        let mut changed = LEGACY_SCRYPT_SIGNED.to_vec();
        changed[at] ^= 0x80;
        let store = ObjectStore::from_der(&changed).unwrap();
        let verified = store.verify_signature(&AcceptAll).unwrap();
        out.fill(0xa5);
        let refused = verified.store_data_out(&BCFKSDecryptor::new(&none), &mut out).unwrap_err();
        assert_eq!(refused, NOT_DECRYPTED, "{at}");
        assert!(out.iter().all(|octet| *octet == 0), "{at}");
    }
    // Under another password it is the same refusal.
    let wrong = password("hello world");
    let refused = verified.store_data_out(&BCFKSDecryptor::new(&wrong), &mut out).unwrap_err();
    assert_eq!(refused, NOT_DECRYPTED);
    assert!(out.iter().all(|octet| *octet == 0));
}

/// A buffer shorter than the data is refused and left zeroized.
#[test]
fn a_short_buffer_is_refused() {
    let store_password = password("hello world");
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(OLD).unwrap().verify_mac(&decryptor).unwrap();
    let mut out = vec![0xa5u8; verified.store_data_out_len() - 16];
    let refused = verified.store_data_out(&decryptor, &mut out).unwrap_err();
    assert!(matches!(refused, BCFKSError::ASN1(_) | BCFKSError::PKIX(_)), "{refused:?}");
    assert!(out.iter().all(|octet| *octet == 0));
}

// ---- Limits ----

/// The defaults are bc-java's bound on a count and 64 derivations at it.
#[test]
fn default_limits() {
    assert_eq!(DEFAULT_MAX_ITERATIONS, 5_000_000);
    assert_eq!(DEFAULT_MAX_TOTAL_ITERATIONS, 320_000_000);
}

/// `kwpKeyStore`'s MAC key and store key take 51200 iterations of PBKDF2 each: a limit of
/// that many accepts them, and one less refuses the store before anything is derived.
#[test]
fn pbkdf2_iterations_at_and_over_the_limit() {
    let store_password = password("hello world");
    let store = ObjectStore::from_der(KWP).unwrap();
    let at = BCFKSDecryptor::new(&store_password).with_max_iterations(51200);
    let verified = store.verify_mac(&at).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    assert_eq!(verified.store_data_out(&at, &mut out).unwrap().entries().count(), 4);

    let under = BCFKSDecryptor::new(&store_password).with_max_iterations(51199);
    assert_eq!(store.verify_mac(&under).unwrap_err(), NOT_ACCEPTED);
    out.fill(0xa5);
    assert_eq!(verified.store_data_out(&under, &mut out).unwrap_err(), NOT_ACCEPTED);
    assert!(out.iter().all(|octet| *octet == 0));
}

/// The derivations of one decryptor are counted together: `kwpKeyStore`'s MAC and data
/// take 102400 iterations, and each of its keys 51200 more.
#[test]
fn total_iterations_at_and_over_the_limit() {
    let store_password = password("hello world");
    let store = ObjectStore::from_der(KWP).unwrap();
    let mut out = vec![0u8; KWP.len()];
    let mut key_out = [0u8; 512];

    let decryptor = BCFKSDecryptor::new(&store_password).with_max_total_iterations(153_600);
    let verified = store.verify_mac(&decryptor).unwrap();
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let key = data.entry("privkey").unwrap().unwrap().private_key().unwrap();
    key.private_key_info_out(&decryptor, &mut key_out).unwrap();
    // Nothing is left for a second key.
    key_out.fill(0xa5);
    assert_eq!(key.private_key_info_out(&decryptor, &mut key_out).unwrap_err(), NOT_ACCEPTED);
    assert_eq!(key_out, [0u8; 512]);

    // A key under another password is counted against the same total.
    let decryptor = BCFKSDecryptor::new(&store_password).with_max_total_iterations(153_600);
    let verified = store.verify_mac(&decryptor).unwrap();
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let (first, second) = (password("secretPwd1"), password("secretPwd2"));
    let secret = data.entry("secret1").unwrap().unwrap().secret_key().unwrap();
    assert_eq!(
        format!("{:?}", decryptor.under(&first)).matches("total_iterations: 51200").count(),
        1
    );
    let key = secret.secret_key_out(&decryptor.under(&first), &mut key_out).unwrap();
    assert_eq!(key.key_bytes.as_bytes().len(), 32);
    let secret = data.entry("secret2").unwrap().unwrap().secret_key().unwrap();
    key_out.fill(0xa5);
    let refused = secret.secret_key_out(&decryptor.under(&second), &mut key_out).map(|_| ());
    assert_eq!(refused, Err(NOT_ACCEPTED));
    assert_eq!(key_out, [0u8; 512]);
    // A decryptor of its own has a total of its own.
    let key = secret.secret_key_out(&BCFKSDecryptor::new(&second), &mut key_out).unwrap();
    assert_eq!(key.key_bytes.as_bytes().len(), 16);

    let decryptor = BCFKSDecryptor::new(&store_password).with_max_total_iterations(102_399);
    let verified = store.verify_mac(&decryptor).unwrap();
    out.fill(0xa5);
    assert_eq!(verified.store_data_out(&decryptor, &mut out).unwrap_err(), NOT_ACCEPTED);
    assert!(out.iter().all(|octet| *octet == 0));

    let decryptor = BCFKSDecryptor::new(&store_password).with_max_total_iterations(51_199);
    assert_eq!(store.verify_mac(&decryptor).unwrap_err(), NOT_ACCEPTED);
}

/// `legacyScryptKeyStore` has N = 1024 and r = 8, which is 1 MiB for scrypt's N blocks,
/// and p = 1, read as 8: 517 * 8 units of work as encoded and eight times that as it was
/// derived.
#[test]
fn scrypt_memory_and_work_at_and_over_the_limit() {
    let store_password = password("hello world");
    let store = ObjectStore::from_der(LEGACY_SCRYPT).unwrap();
    let decryptor = BCFKSDecryptor::new(&store_password)
        .with_scrypt_memory_limit(1 << 20)
        .with_max_iterations(33_088);
    store.verify_mac(&decryptor).unwrap();

    let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory_limit((1 << 20) - 1);
    assert_eq!(store.verify_mac(&decryptor).unwrap_err(), NOT_ACCEPTED);

    // The reading as encoded does not verify, and the one that would is over the limit:
    // that is the refusal, not a MAC that failed.
    for limit in [33_087, 4136, 4135] {
        let decryptor = BCFKSDecryptor::new(&store_password).with_max_iterations(limit);
        assert_eq!(store.verify_mac(&decryptor).unwrap_err(), NOT_ACCEPTED, "{limit}");
    }
    // Within the limits a wrong password is a MAC that failed, under both readings.
    let wrong = password("hello World");
    assert_eq!(store.verify_mac(&BCFKSDecryptor::new(&wrong)).unwrap_err(), MAC_FAILED);

    // Both readings are counted against the total: 4136 and 33088.
    let decryptor = BCFKSDecryptor::new(&store_password).with_max_total_iterations(37_224);
    store.verify_mac(&decryptor).unwrap();
    let decryptor = BCFKSDecryptor::new(&store_password).with_max_total_iterations(37_223);
    assert_eq!(store.verify_mac(&decryptor).unwrap_err(), NOT_ACCEPTED);

    // Memory that was lent is the bound too.
    let mut memory = vec![0u8; 1 << 20];
    let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory(&mut memory);
    assert_eq!(store.verify_mac(&decryptor).unwrap_err(), NOT_ACCEPTED);
}

// ---- Stores made here ----

fn with_parameters<'a>(algorithm: OID<'a>, parameters: &'a [u8]) -> AlgorithmIdentifier<'a> {
    let parameters = SliceReader::new(parameters, &Config::DER).read::<Any<'a>>().unwrap();
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Unknown(parameters)) }
}

fn pbkdf2(iterations: u32, key_length: Option<u32>, prf: Option<OID<'static>>) -> Vec<u8> {
    let null = [0x05, 0x00];
    encode_to_vec(&PBKDF2_params {
        salt: PBKDF2Salt::Specified(OctetString::new(&[7; 16])),
        iteration_count: iterations,
        key_length,
        prf: prf.map(|prf| with_parameters(prf, &null)),
    })
    .unwrap()
}

fn scrypt(n: u64, r: u32, p: u32, key_length: Option<u32>) -> Vec<u8> {
    encode_to_vec(&scrypt_params {
        salt: OctetString::new(&[7; 16]),
        cost_parameter: n,
        block_size: r,
        parallelization_parameter: p,
        key_length,
    })
    .unwrap()
}

/// What verifying the MAC of a store with `mac` and `kdf` gives, under the default limits:
/// the MAC itself is 64 octets of nothing, so a derivation that is accepted ends in
/// [`MAC_FAILED`].
fn mac_check(mac: OID<'static>, kdf: AlgorithmIdentifier<'_>) -> BCFKSError {
    let store_password = password("hello world");
    mac_check_with(mac, kdf, &BCFKSDecryptor::new(&store_password))
}

/// As [`mac_check`], under `decryptor`.
fn mac_check_with(
    mac: OID<'static>,
    kdf: AlgorithmIdentifier<'_>,
    decryptor: &BCFKSDecryptor<'_>,
) -> BCFKSError {
    let null = [0x05, 0x00];
    let store = ObjectStore {
        store_data: SliceReader::new(&OLD[4..], &Config::DER).read().unwrap(),
        integrity_check: ObjectStoreIntegrityCheck::Mac(PbkdMacIntegrityCheck {
            mac_algorithm: with_parameters(mac, &null),
            pbkd_algorithm: kdf,
            mac: OctetString::new(&[0; 64]),
        }),
    };
    let der = encode_to_vec(&store).unwrap();
    ObjectStore::from_der(&der).unwrap().verify_mac(decryptor).unwrap_err()
}

/// Derivations that could not finish are refused: 2^32 - 1 iterations of PBKDF2, for a
/// MAC key and for a store's key, and scrypt with N = 2^30, which also leaves the memory
/// it was lent untouched.
#[test]
fn work_that_cannot_be_done_is_refused_before_it_is_begun() {
    let sha512 = || Some(ID_HMAC_WITH_SHA512);
    assert_eq!(pbkdf2_mac_check(u32::MAX, Some(64), sha512()), NOT_ACCEPTED);
    assert_eq!(scrypt_mac_check(1 << 30, 8, 8, Some(64)), NOT_ACCEPTED);
    assert_eq!(scrypt_mac_check(1 << 30, 8, 1, Some(64)), NOT_ACCEPTED);

    let store_password = password("hello world");
    let mut memory = vec![0xa5u8; 1 << 20];
    for (n, r, p) in [(1u64 << 30, 8, 8), (1 << 30, 1, 1), (1 << 20, 8, 2), (1 << 10, 8, 8)] {
        let parameters = scrypt(n, r, p, Some(64));
        let kdf = with_parameters(ID_SCRYPT, &parameters);
        let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory(&mut memory);
        let refused = mac_check_with(ID_HMAC_WITH_SHA512, kdf, &decryptor);
        assert_eq!(refused, NOT_ACCEPTED, "{n} {r} {p}");
        assert!(memory.iter().all(|octet| *octet == 0xa5), "{n} {r} {p}");
    }

    // The same of the key a store's data is under, with nothing left in the buffer.
    let kdf = pbkdf2(u32::MAX, Some(32), sha512());
    let ccm = [0x30, 0x11, 0x04, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x02, 0x01, 0x08];
    let parameters = encode_to_vec(&PBES2_params {
        key_derivation_func: with_parameters(ID_PBKDF2, &kdf),
        encryption_scheme: with_parameters(ID_AES256_CCM, &ccm),
    })
    .unwrap();
    let data = EncryptedObjectStoreData {
        encryption_algorithm: with_parameters(ID_PBES2, &parameters),
        encrypted_content: OctetString::new(&[0x5a; 64]),
    };
    let der = signed(&data, AlgorithmIdentifier::new(ECDSA_WITH_SHA512));
    let verified = ObjectStore::from_der(&der).unwrap().verify_signature(&AcceptAll).unwrap();
    let mut out = [0xa5u8; 64];
    let refused = verified.store_data_out(&BCFKSDecryptor::new(&store_password), &mut out);
    assert_eq!(refused.map(|_| ()), Err(NOT_ACCEPTED));
    assert_eq!(out, [0u8; 64]);
}

fn pbkdf2_mac_check(
    iterations: u32,
    key_length: Option<u32>,
    prf: Option<OID<'static>>,
) -> BCFKSError {
    let parameters = pbkdf2(iterations, key_length, prf);
    mac_check(ID_HMAC_WITH_SHA512, with_parameters(ID_PBKDF2, &parameters))
}

fn scrypt_mac_check(n: u64, r: u32, p: u32, key_length: Option<u32>) -> BCFKSError {
    let parameters = scrypt(n, r, p, key_length);
    mac_check(ID_HMAC_WITH_SHA3_512, with_parameters(ID_SCRYPT, &parameters))
}

/// The MACs and derivations a store may name, and the bounds on a derivation's
/// parameters, each at the bound and one past it.
#[test]
fn mac_algorithms_and_parameters() {
    let sha512 = || Some(ID_HMAC_WITH_SHA512);
    assert_eq!(pbkdf2_mac_check(1024, Some(64), sha512()), MAC_FAILED);
    assert_eq!(pbkdf2_mac_check(1024, Some(64), Some(ID_HMAC_WITH_SHA3_512)), MAC_FAILED);
    // Another PRF, and the default one, which is HMAC with SHA-1, by name or not.
    assert_eq!(pbkdf2_mac_check(1024, Some(64), Some(ID_HMAC_WITH_SHA256)), MISMATCH);
    assert_eq!(pbkdf2_mac_check(1024, Some(64), Some(ID_HMAC_WITH_SHA1)), MISMATCH);
    assert_eq!(pbkdf2_mac_check(1024, Some(64), None), MISMATCH);
    // The count: at least 100, at most 5,000,000.
    assert_eq!(pbkdf2_mac_check(100, Some(64), sha512()), MAC_FAILED);
    assert_eq!(pbkdf2_mac_check(99, Some(64), sha512()), NOT_ACCEPTED);
    assert_eq!(pbkdf2_mac_check(5_000_001, Some(64), sha512()), NOT_ACCEPTED);
    // The key: named, and of the MAC's 64 octets. The derivation is not under the MAC, and
    // a key of 63 or 65 is the same HMAC key whenever the octet that differs is zero.
    assert_eq!(pbkdf2_mac_check(1024, None, sha512()), MISMATCH);
    for key_length in [1, 19, 20, 32, 63, 65, 128] {
        assert_eq!(pbkdf2_mac_check(1024, Some(key_length), sha512()), NOT_ACCEPTED);
        assert_eq!(scrypt_mac_check(16, 8, 8, Some(key_length)), NOT_ACCEPTED);
    }

    // Another MAC, and another derivation.
    let parameters = pbkdf2(1024, Some(32), sha512());
    let refused = mac_check(ID_HMAC_WITH_SHA256, with_parameters(ID_PBKDF2, &parameters));
    assert_eq!(refused, MISMATCH);
    let refused = mac_check(ID_HMAC_WITH_SHA512, with_parameters(ID_PBES2, &parameters));
    assert_eq!(refused, MISMATCH);
    let refused = mac_check(ID_HMAC_WITH_SHA512, AlgorithmIdentifier::new(ID_PBKDF2));
    assert_eq!(refused, MISMATCH);

    // scrypt: a block size of at most 1024, N a power of two, and work of at least 100.
    assert_eq!(scrypt_mac_check(16, 8, 8, Some(64)), MAC_FAILED);
    // A block size of 1024 is 6 * 1024 * 1024 units of work with as many blocks.
    let store_password = password("hello world");
    for (r, refusal) in [(1024, MAC_FAILED), (1025, NOT_ACCEPTED)] {
        let parameters = scrypt(2, r, r, Some(64));
        let kdf = with_parameters(ID_SCRYPT, &parameters);
        let decryptor = BCFKSDecryptor::new(&store_password).with_max_iterations(7_000_000);
        assert_eq!(mac_check_with(ID_HMAC_WITH_SHA512, kdf, &decryptor), refusal, "{r}");
    }
    assert!(matches!(scrypt_mac_check(15, 8, 8, Some(64)), BCFKSError::PKIX(_)));
    assert_ne!(scrypt_mac_check(15, 8, 8, Some(64)), MAC_FAILED);
    assert_eq!(scrypt_mac_check(2, 4, 4, Some(64)), NOT_ACCEPTED);
    assert_eq!(scrypt_mac_check(16, 8, 8, None), MISMATCH);
}

fn time() -> GeneralizedTime {
    GeneralizedTime::new(2026, 12, 28, 0, 0, 0, 0).unwrap()
}

fn entry<'a>(entry_type: u32, alias: &'a str) -> ObjectData<'a> {
    ObjectData {
        entry_type,
        identifier: UTF8String::new(alias),
        creation_date: time(),
        last_modified_date: time(),
        data: OctetString::new(&[]),
        comment: None,
    }
}

/// A signed store over `store_data`, an encoding, with `signature_algorithm`.
fn signed(store_data: &impl Encode, signature_algorithm: AlgorithmIdentifier<'_>) -> Vec<u8> {
    let store_data = encode_to_vec(store_data).unwrap();
    encode_to_vec(&ObjectStore {
        store_data: SliceReader::new(&store_data, &Config::DER).read().unwrap(),
        integrity_check: ObjectStoreIntegrityCheck::Signature(SignatureCheck {
            signature_algorithm,
            certificates: None,
            signature_value: BitString::new(0, &[0; 8]).unwrap(),
        }),
    })
    .unwrap()
}

/// What reading the data of a store that is not encrypted gives: its entry count.
fn plain(
    version: u32,
    integrity_algorithm: AlgorithmIdentifier<'_>,
    entries: &[ObjectData<'_>],
) -> Result<usize, BCFKSError> {
    let data = ObjectStoreData {
        version,
        integrity_algorithm,
        creation_date: time(),
        last_modified_date: time(),
        object_data_sequence: SequenceOf::from_slice(entries),
        comment: Some(UTF8String::new("made here")),
    };
    let der = signed(&data, AlgorithmIdentifier::new(ECDSA_WITH_SHA512));
    let verified = ObjectStore::from_der(&der).unwrap().verify_signature(&AcceptAll).unwrap();
    let none = password("");
    let mut out = vec![0xa5u8; verified.store_data_out_len()];
    let read = verified.store_data_out(&BCFKSDecryptor::new(&none), &mut out);
    let read = read.map(|data| {
        assert_eq!(data.comment.as_ref().map(|comment| comment.as_str()), Some("made here"));
        data.entries().count()
    });
    if read.is_err() {
        assert!(out.iter().all(|octet| *octet == 0));
        // A buffer one octet short is refused whatever the data.
        let mut short = vec![0u8; out.len() - 1];
        let refused = verified.store_data_out(&BCFKSDecryptor::new(&none), &mut short);
        let required = out.len();
        assert!(
            matches!(&refused, Err(BCFKSError::ASN1(e)) if *e.kind() == ErrorKind::InsufficientSize { required }),
            "{refused:?}"
        );
    }
    read
}

/// What is checked of a store's data once it is open: the version, the integrity
/// algorithm, the entry types and the aliases.
#[test]
fn store_data_checks() {
    let ecdsa = || AlgorithmIdentifier::new(ECDSA_WITH_SHA512);
    let entries = [entry(TYPE_CERTIFICATE, "a"), entry(TYPE_PBKDF_KEY, "b"), entry(3, "A")];
    assert_eq!(plain(1, ecdsa(), &entries), Ok(3));
    assert_eq!(plain(1, ecdsa(), &[]), Ok(0));
    assert_eq!(plain(0, ecdsa(), &entries), Err(BCFKSError::UnsupportedVersion));
    assert_eq!(plain(2, ecdsa(), &entries), Err(BCFKSError::UnsupportedVersion));

    // The same algorithm with NULL parameters is not the one that was verified.
    let null = [0x05, 0x00];
    let other = with_parameters(ECDSA_WITH_SHA512, &null);
    assert_eq!(plain(1, other, &entries), Err(BCFKSError::IntegrityAlgorithmMismatch));
    let other = AlgorithmIdentifier::new(ECDSA_WITH_SHA256);
    assert_eq!(plain(1, other, &entries), Err(BCFKSError::IntegrityAlgorithmMismatch));

    for at in 0..3 {
        let mut unknown = entries.clone();
        unknown[at].entry_type = 6;
        assert_eq!(plain(1, ecdsa(), &unknown), Err(BCFKSError::UnknownEntryType), "{at}");
    }
    for (first, second) in [(0, 1), (0, 2), (1, 2)] {
        let mut duplicate = entries.clone();
        duplicate[second].identifier = duplicate[first].identifier.clone();
        assert_eq!(plain(1, ecdsa(), &duplicate), Err(BCFKSError::DuplicateAlias));
    }
}

/// A store that is not encrypted gives none of its entries before its integrity check
/// has passed, and after it only what passes the checks: one of version 7 with an alias
/// twice and an entry of type 9 decodes, and that is all.
#[test]
fn a_plain_store_is_not_read_unverified() {
    let entries = [entry(TYPE_CERTIFICATE, "a"), entry(9, "a")];
    let data = ObjectStoreData {
        version: 7,
        integrity_algorithm: AlgorithmIdentifier::new(ECDSA_WITH_SHA512),
        creation_date: time(),
        last_modified_date: time(),
        object_data_sequence: SequenceOf::from_slice(&entries),
        comment: None,
    };
    let der = signed(&data, AlgorithmIdentifier::new(ECDSA_WITH_SHA512));
    let store = ObjectStore::from_der(&der).unwrap();
    // The form, and nothing of the data.
    assert_eq!(store.store_data().unwrap(), StoreData::Plain);
    assert_eq!(
        plain(7, AlgorithmIdentifier::new(ECDSA_WITH_SHA512), &entries),
        Err(BCFKSError::UnsupportedVersion)
    );
    assert_eq!(
        plain(1, AlgorithmIdentifier::new(ECDSA_WITH_SHA512), &entries),
        Err(BCFKSError::DuplicateAlias)
    );
}

/// The aliases are compared pair by pair, 16 pairs to an octet of the store's data at
/// most: the first count of small entries that needs more is refused, and one fewer read.
#[test]
fn too_many_entries() {
    let aliases: Vec<String> = (0..2000).map(|i| format!("{i:04}")).collect();
    let entries: Vec<ObjectData<'_>> = aliases.iter().map(|alias| entry(2, alias)).collect();
    let ecdsa = || AlgorithmIdentifier::new(ECDSA_WITH_SHA512);
    let data_len = |count: usize| {
        let data = ObjectStoreData {
            version: 1,
            integrity_algorithm: ecdsa(),
            creation_date: time(),
            last_modified_date: time(),
            object_data_sequence: SequenceOf::from_slice(&entries[..count]),
            comment: Some(UTF8String::new("made here")),
        };
        encode_to_vec(&data).unwrap().len()
    };
    let over = |count: usize| count * (count - 1) / 2 > 16 * data_len(count);
    let first = (2..2000).find(|count| over(*count)).expect("a count that is over");
    assert!(first > 1000, "{first}");
    assert_eq!(plain(1, ecdsa(), &entries[..first - 1]), Ok(first - 1));
    assert_eq!(plain(1, ecdsa(), &entries[..first]), Err(BCFKSError::TooManyEntries));
    // A duplicate found within the bound is reported as one.
    let mut duplicate = entries[..first].to_vec();
    duplicate[1].identifier = duplicate[0].identifier.clone();
    assert_eq!(plain(1, ecdsa(), &duplicate), Err(BCFKSError::DuplicateAlias));
}

/// The signature of a store is ECDSA's or RSA's with SHA-512, a whole number of octets,
/// and is not asked of a store with a MAC.
#[test]
fn signature_checks() {
    let data = EncryptedObjectStoreData {
        encryption_algorithm: AlgorithmIdentifier::new(ID_PBES2),
        encrypted_content: OctetString::new(&[0; 32]),
    };
    let verify =
        |der: &[u8]| ObjectStore::from_der(der).unwrap().verify_signature(&AcceptAll).map(|_| ());
    for algorithm in [ECDSA_WITH_SHA512, oid!("1.2.840.113549.1.1.13")] {
        let der = signed(&data, AlgorithmIdentifier::new(algorithm));
        assert_eq!(verify(&der), Ok(()));
    }
    // SHA-256, and the SHA3-512 and DSA forms bc-java also writes.
    for algorithm in [
        ECDSA_WITH_SHA256,
        oid!("2.16.840.1.101.3.4.3.12"),
        oid!("2.16.840.1.101.3.4.3.16"),
        oid!("2.16.840.1.101.3.4.3.4"),
        oid!("2.16.840.1.101.3.4.3.8"),
    ] {
        let der = signed(&data, AlgorithmIdentifier::new(algorithm));
        assert_eq!(verify(&der), Err(MISMATCH));
    }

    let mut der = signed(&data, AlgorithmIdentifier::new(ECDSA_WITH_SHA512));
    // The BIT STRING's count of unused bits, before its eight octets.
    let at = der.len() - 9;
    assert_eq!(der[at - 2..=at], [0x03, 0x09, 0x00]);
    der[at] = 1;
    let refused = BCFKSError::PKIX(PKIXError::UnusedBitsInSignature);
    assert_eq!(verify(&der), Err(refused));

    assert_eq!(verify(OLD), Err(BCFKSError::IntegrityCheckMismatch));
    let store_password = password("");
    let der = signed(&data, AlgorithmIdentifier::new(ECDSA_WITH_SHA512));
    let store = ObjectStore::from_der(&der).unwrap();
    let refused = store.verify_mac(&BCFKSDecryptor::new(&store_password)).map(|_| ());
    assert_eq!(refused, Err(BCFKSError::IntegrityCheckMismatch));
}

/// A store's data is encrypted under PBES2 with AES-256 in CCM or as the key wrap with
/// padding, and nothing else.
#[test]
fn store_encryption_checks() {
    let kdf = pbkdf2(1024, Some(32), Some(ID_HMAC_WITH_SHA512));
    let ccm = [0x30, 0x11, 0x04, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x02, 0x01, 0x08];
    let open = |algorithm: AlgorithmIdentifier<'_>| {
        let data = EncryptedObjectStoreData {
            encryption_algorithm: algorithm,
            encrypted_content: OctetString::new(&[0x5a; 64]),
        };
        let der = signed(&data, AlgorithmIdentifier::new(ECDSA_WITH_SHA512));
        let verified = ObjectStore::from_der(&der).unwrap().verify_signature(&AcceptAll).unwrap();
        let none = password("");
        let mut out = [0xa5u8; 64];
        let refused = verified.store_data_out(&BCFKSDecryptor::new(&none), &mut out).unwrap_err();
        assert_eq!(out, [0u8; 64]);
        refused
    };
    let pbes2_under = |kdf: &[u8], scheme: OID<'static>, scheme_parameters: &[u8]| {
        encode_to_vec(&PBES2_params {
            key_derivation_func: with_parameters(ID_PBKDF2, kdf),
            encryption_scheme: with_parameters(scheme, scheme_parameters),
        })
        .unwrap()
    };
    let pbes2 = |scheme, scheme_parameters: &[u8]| pbes2_under(&kdf, scheme, scheme_parameters);
    // What is accepted gets as far as the decryption.
    let parameters = pbes2(ID_AES256_CCM, &ccm);
    assert_eq!(open(with_parameters(ID_PBES2, &parameters)), NOT_DECRYPTED);
    // AES-256 in GCM and AES-128 in CCM, each with those parameters.
    for scheme in [oid!("2.16.840.1.101.3.4.1.46"), oid!("2.16.840.1.101.3.4.1.7")] {
        let parameters = pbes2(scheme, &ccm);
        assert_eq!(open(with_parameters(ID_PBES2, &parameters)), MISMATCH);
    }
    // PBKDF2 under another PRF: HMAC with SHA-1, which an absent one is, and with SHA-256.
    for prf in [None, Some(ID_HMAC_WITH_SHA1), Some(ID_HMAC_WITH_SHA256)] {
        let parameters = pbes2_under(&pbkdf2(1024, Some(32), prf), ID_AES256_CCM, &ccm);
        assert_eq!(open(with_parameters(ID_PBES2, &parameters)), MISMATCH);
    }
    // PBES2's parameters under another name, and none.
    assert_eq!(open(with_parameters(ID_PBKDF2, &parameters)), MISMATCH);
    assert_eq!(open(AlgorithmIdentifier::new(ID_PBES2)), MISMATCH);
}

/// The errors say what they are, and name the error under them.
#[test]
fn errors_display() {
    use std::error::Error;
    let all = [
        BCFKSError::UnsupportedVersion,
        BCFKSError::IntegrityCheckMismatch,
        BCFKSError::IntegrityAlgorithmMismatch,
        BCFKSError::NoCertificates,
        BCFKSError::CertificatesNotAccepted,
        BCFKSError::UnknownEntryType,
        BCFKSError::DuplicateAlias,
        BCFKSError::TooManyEntries,
        BCFKSError::TypeMismatch,
    ];
    let mut texts: Vec<String> = all.iter().map(ToString::to_string).collect();
    assert!(all.iter().all(|error| error.source().is_none()));
    assert!(texts.iter().all(|text| text.len() > 10));
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), 9);

    let asn1 = ObjectStore::from_der(&[]).unwrap_err();
    let error = BCFKSError::from(asn1.clone());
    assert_eq!(error.to_string(), format!("ASN.1: {asn1}"));
    assert!(error.source().is_some());
    // An operator's ASN.1 error is the module's own.
    assert_eq!(BCFKSError::from(PKIXError::ASN1(asn1)), error);
    assert_eq!(MAC_FAILED.to_string(), PKIXError::MAC(MACError::VerificationFailed).to_string());
    assert!(MAC_FAILED.source().is_some());
}
