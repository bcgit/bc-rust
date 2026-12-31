//! PBES2 beyond PBKDF2 over SHA-2 and AES in CBC: HMAC with SHA3-512 as PBKDF2's
//! pseudorandom function; scrypt as the key derivation function, with RFC 7914's example, a
//! key OpenSSL encrypted and the limits a decryptor keeps; and AES in CCM and as the key
//! wrap with padding, with keys bc-java encrypted and what a decryptor refuses.
#![cfg(all(feature = "alloc", feature = "pbe"))]

use bouncycastle_core::errors::{KDFError, SymmetricCipherError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::scrypt::hazmat::derive_key_allow_weak_out;
use bouncycastle_digest::scrypt::{Scrypt, ScryptParams};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, Error, OctetString, decode_from_slice, encode_to_slice,
};
use bouncycastle_pkix::operator::aes::{AESAlgorithm, AESKeyLen};
use bouncycastle_pkix::operator::mac::MIN_ITERATIONS;
use bouncycastle_pkix::operator::mac::{ID_HMAC_WITH_SHA3_512, PBKDF2_params};
use bouncycastle_pkix::operator::oid::{
    ID_AES128_CBC, ID_AES192_CBC, ID_AES256_CBC, ID_AES256_CCM, ID_AES256_WRAP_PAD,
};
use bouncycastle_pkix::operator::pbe::{
    DEFAULT_SCRYPT_MEMORY_LIMIT, ID_PBES2, ID_SCRYPT, MAX_SCRYPT_BLOCK_SIZE, PBES2_params,
    PBES2Decryptor, PBES2Encryptor, PBES2ScryptEncryptor, scrypt_params,
};
use bouncycastle_pkix::operator::{Password, PasswordEncryptor};
use bouncycastle_pkix::pem;
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;

/// `openssl pkcs8 -topk8 -nocrypt -outform DER` of a P-256 key.
const PLAIN: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

/// `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmac-sha3-512 -iter 2048`, OpenSSL 3.5.10,
/// password "pw", of that key.
const OPENSSL_SHA3_512: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBBP5nne6hruFxzBSIlw
UVRzAgIIADANBglghkgBZQMEAhAFADAdBglghkgBZQMEASoEEK/W/hq93z5qvIUX
OPFSgdIEgZCF4W4a4vV5QApz41j/ZumDmNpJNuTaYAzUsmCgg/9SGohRWGuX/U+H
k1CCsavL8Fe4bJwMhorIo81OuK0Oyv3+WC5OQx60CeVehFdWr4zd2z4XuyXED3Ti
kXwzndF+CcAxhn0ZJoH/xnv0E/fDu1xzrKazThL39pNLJb0yZnH65LsxJhCht1Rn
har29zlirRE=
-----END ENCRYPTED PRIVATE KEY-----
";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `openssl pkcs8 -topk8 -scrypt -scrypt_N 1024 -scrypt_r 8 -scrypt_p 2`, OpenSSL 3.5.10,
/// password "pw", of that key: AES-256 in CBC, and no `keyLength`.
const OPENSSL_SCRYPT: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBC3ugzYNaVPTmwK+uXv
7mkAAgIEAAIBCAIBAjAdBglghkgBZQMEASoEEPV9OJNdIDMN2AANcAWgoXAEgZAM
vts0ayFOfjLszI4reXKK8Yo4ieoR74LqQBi4nDH+NgLlt+vzl3FTUtHdUz0nYrWg
wMrmFtMtVaGpfGrfZIEuQxEX1MmTtTxhlIykLvU4AdiWgagirGBjmtcWzyIm2mXC
c0Q5xBjlQxZTeR/6nUWzwUzHyh5RSAXq+jl85699aQOzRtqyUxU1qazq1+RLZUQ=
-----END ENCRYPTED PRIVATE KEY-----
";

/// What [`OPENSSL_SCRYPT`] asks of a reader: `(N / 2 + 5) * r * p` iterations,
/// `128 * r * (N + p + 1)` octets of working memory, and `128 * r * N` of them for its `N`
/// blocks, which a decryptor's limit is on.
const OPENSSL_SCRYPT_WORK: u32 = (1024 / 2 + 5) * 8 * 2;
const OPENSSL_SCRYPT_WORK_LEN: usize = 128 * 8 * (1024 + 2 + 1);
const OPENSSL_SCRYPT_N_BLOCKS_LEN: usize = 128 * 8 * 1024;

/// RFC 7914 Section 13, "Test Vectors for PKCS#8": "The password is "Rabbit" (without the
/// quotes) with N=1048576, r=8, and p=1. The salt is "Mouse" and the encryption algorithm
/// used is aes256-CBC."
const RFC_7914_SECTION_13: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHiME0GCSqGSIb3DQEFDTBAMB8GCSsGAQQB2kcECzASBAVNb3VzZQIDEAAAAgEI
AgEBMB0GCWCGSAFlAwQBKgQQyYmguHMsOwzGMPoyObk/JgSBkJb47EWd5iAqJlyy
+ni5ftd6gZgOPaLQClL7mEZc2KQay0VhjZm/7MbBUNbqOAXNM6OGebXxVp6sHUAL
iBGY/Dls7B1TsWeGObE0sS1MXEpuREuloZjcsNVcNXWPlLdZtkSH6uwWzR0PyG/Z
+ZXfNodZtd/voKlvLOw5B3opGIFaLkbtLZQwMiGtl42AS89lZg==
-----END ENCRYPTED PRIVATE KEY-----
";

/// "The derived key is: E2 77 EA 2C AC B2 3E DA-FC 03 9D 22 9B 79 DC 13 EC ED B6 01 D9 9B
/// 18 2A-9F ED BA 1E 2B FB 4F 58."
const RFC_7914_SECTION_13_KEY: &str =
    "e277ea2cacb23edafc039d229b79dc13ecedb601d99b182a9fedba1e2bfb4f58";

/// `java -cp bcprov.jar:bcutil.jar tests/bc_java/Pbes2Interop.java make ccm sha3-512 pw
/// <PLAIN>` with the jars of bc-java 1.88-SNAPSHOT (6750ab22e0): PBKDF2 under HMAC with
/// SHA3-512 at 2048 iterations, and AES-256 in CCM from its "AES/CCM/NoPadding" cipher, whose
/// parameters are a nonce of 12 octets and an ICV of 8.
const BC_JAVA_CCM: &str = "\
    3081fb306406092a864886f70d01050d3057303506092a864886f70d01050c30280410ba7cdd78a7179c6f0ea14a0d99\
    7acee302020800020120300d06096086480165030402100500301e060960864801650304012f3011040c98a8fef2da21\
    208b4c0c9081020108048192a7a5f18cdac1570d7890a26d8691c1009b6c41796e8c47c3d89226d42581239adea8daf4\
    bc409c4f5fb319f981fea836ce016bc4e30d226d68b3a194b74868c22f731f254b106f1ded10231ed1df9fb34a6e3337\
    8589764499dc84b99c0228529c8e23e9bce6302bb6912dacccc5dd0458ae2c4bafd52f08857580cade5f8a09970937a0\
    e395c07642ff740f5f0484f89fbe";

/// `... Pbes2Interop.java make kwp scrypt pw <PLAIN>`, likewise: scrypt with `N = 1024`,
/// `r = 8` and `p = 2`, and AES-256 as the key wrap with padding from its "AESKWP" cipher, with no
/// parameters.
const BC_JAVA_KWP: &str = "\
    3081e5304806092a864886f70d01050d303b302c06092b06010401da47040b301f04107facbbf6d76d701fd7f932f7a6\
    490c3602020400020108020102020120300b06096086480165030401300481989fd25b435b4852613adbc70602c2bf53\
    df42b0c977fff0bb85f01d4b5eecfe821d2c3bb0cc1c87b9ff2e02e66b873f509b64d12e3ee06fa004a3fa1963db478b\
    10c46762a813409a0bd8c2e47643fa86efbd444346cc07860e2844ecffb3a7a9bd40cb35f7b05e74045167848e6e9f26\
    99dda4db44cbf18c46248ebc8058b87fae196417b405aad2e0aac92d89a4294a8ccb6d6c61778fbe";

fn password(text: &[u8]) -> Password {
    Password::from_bytes(text).unwrap()
}

/// The password of what is encrypted here: of 14 octets or more, which an encryptor needs
/// where `bouncycastle-digest` is built with its `fips` feature. What OpenSSL and bc-java
/// encrypted is under "pw", which a decryptor takes in every build.
const OURS: &[u8] = b"correct horse battery staple";

/// The PBES2 parameters `encrypted` names.
fn parameters<'a>(encrypted: &EncryptedPrivateKeyInfo<'a>) -> PBES2_params<'a> {
    let Some(AlgorithmParameters::Unknown(parameters)) = &encrypted.encryption_algorithm.parameters
    else {
        panic!()
    };
    parameters.decode_as(&Config::DER).unwrap()
}

/// The parameters of PBKDF2 in `parameters`.
fn pbkdf2_params<'a>(parameters: &PBES2_params<'a>) -> PBKDF2_params<'a> {
    let Some(AlgorithmParameters::Unknown(kdf)) = &parameters.key_derivation_func.parameters else {
        panic!()
    };
    kdf.decode_as(&Config::DER).unwrap()
}

/// PBKDF2 under HMAC with SHA3-512: a key OpenSSL encrypted decrypts, and one encrypted here
/// names the function with NULL parameters and decrypts.
#[test]
fn pbkdf2_under_hmac_with_sha3_512() {
    let plain = hex(PLAIN);
    let pw = password(b"pw");
    let der = pem::parse(OPENSSL_SHA3_512.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let prf = pbkdf2_params(&parameters(&encrypted)).prf.unwrap();
    assert_eq!(prf.algorithm, ID_HMAC_WITH_SHA3_512);
    let mut out = [0xAAu8; 256];
    let len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out).unwrap();
    assert_eq!(&out[..len], plain);
    let wrong = password(b"pW");
    assert!(matches!(
        encrypted.decrypt_out(&PBES2Decryptor::new(&wrong), &mut out),
        Err(PKIXError::Cipher(_))
    ));
    assert_eq!(out, [0u8; 256]);

    let pw = password(OURS);
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 160];
    let encryptor =
        PBES2Encryptor::<SHA3_512, 32>::new(&pw, &[7; 16], 1000, &mut rng, &mut scratch).unwrap();
    let mut written = [0u8; 512];
    let key = PrivateKeyInfo::from_der(&plain).unwrap();
    let written_len = key.encrypt_out(encryptor, &mut written).unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&written[..written_len]).unwrap();
    let prf = pbkdf2_params(&parameters(&encrypted)).prf.unwrap();
    assert_eq!(prf.algorithm, ID_HMAC_WITH_SHA3_512);
    // RFC 9688 Section 4: "the parameters field MUST be absent, not NULL but absent".
    assert!(prf.parameters.is_none());
    let len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out).unwrap();
    assert_eq!(&out[..len], plain);
}

/// The `scrypt-params` of RFC 7914 Section 13's example: the salt "Mouse", N = 1048576,
/// r = 8 and p = 1, with no `keyLength`.
const RFC_7914_PARAMS: &str = "301204054d6f7573650203100000020108020101";

fn decode(der: &[u8]) -> Result<scrypt_params<'_>, Error> {
    decode_from_slice(der, &Config::DER)
}

#[test]
fn scrypt_params_are_read_and_written_as_der() {
    let der = hex(RFC_7914_PARAMS);
    let parameters = decode(&der).unwrap();
    let expected = scrypt_params {
        salt: OctetString::new(b"Mouse"),
        cost_parameter: 1_048_576,
        block_size: 8,
        parallelization_parameter: 1,
        key_length: None,
    };
    assert_eq!(parameters, expected);
    let mut out = [0u8; 32];
    assert_eq!(encode_to_slice(&parameters, &mut out).unwrap(), der);

    // With a keyLength, and back.
    let with_length = scrypt_params { key_length: Some(32), ..expected };
    let encoded = encode_to_slice(&with_length, &mut out).unwrap().to_vec();
    assert_eq!(encoded, hex("301504054d6f7573650203100000020108020101020120"));
    assert_eq!(decode(&encoded).unwrap(), with_length);

    // "INTEGER (1..MAX)": zero is outside each field's range, and so is a negative value.
    for zeroed in [
        "301204054d6f757365020100020108020101",
        "301404054d6f7573650203100000020100020101",
        "301404054d6f7573650203100000020108020100",
        "301704054d6f7573650203100000020108020101020100",
        "301204054d6f7573650201ff020108020101",
    ] {
        assert!(decode(&hex(zeroed)).is_err(), "{zeroed}");
    }
    // An INTEGER that is not minimal is not DER, and a field left out is not the type.
    assert!(decode(&hex("301304054d6f757365020400100000020108020101")).is_err());
    assert!(decode(&hex("300f04054d6f7573650203100000020108")).is_err());
}

/// The parameters of scrypt in `parameters`.
fn scrypt_params_of<'a>(parameters: &PBES2_params<'a>) -> scrypt_params<'a> {
    assert_eq!(parameters.key_derivation_func.algorithm, ID_SCRYPT);
    let Some(AlgorithmParameters::Unknown(kdf)) = &parameters.key_derivation_func.parameters else {
        panic!()
    };
    kdf.decode_as(&Config::DER).unwrap()
}

/// `encrypted` under `decryptor`, into a buffer that must be left zero when it is refused.
fn decrypt(
    encrypted: &EncryptedPrivateKeyInfo<'_>,
    decryptor: &PBES2Decryptor<'_>,
) -> Result<Vec<u8>, PKIXError> {
    let mut out = [0xAAu8; 256];
    let result = encrypted.decrypt_out(decryptor, &mut out);
    if result.is_err() {
        assert_eq!(out, [0u8; 256]);
    }
    result.map(|len| out[..len].to_vec())
}

/// The key OpenSSL encrypted under scrypt, with one change to scrypt's parameters, under
/// `decryptor`.
fn with_scrypt(
    change: impl FnOnce(&mut scrypt_params<'_>),
    decryptor: &PBES2Decryptor<'_>,
) -> Result<Vec<u8>, PKIXError> {
    let der = pem::parse(OPENSSL_SCRYPT.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let mut parameters = parameters(&encrypted);
    let mut kdf = scrypt_params_of(&parameters);
    change(&mut kdf);
    let mut kdf_der = [0u8; 96];
    let kdf_der = encode_to_slice(&kdf, &mut kdf_der).unwrap();
    parameters.key_derivation_func.parameters =
        Some(AlgorithmParameters::Unknown(Any::from_der(kdf_der).unwrap()));
    let mut encoded = [0u8; 160];
    let encoded = encode_to_slice(&parameters, &mut encoded).unwrap();
    let changed = EncryptedPrivateKeyInfo {
        encryption_algorithm: AlgorithmIdentifier {
            algorithm: ID_PBES2,
            parameters: Some(AlgorithmParameters::Unknown(Any::from_der(encoded).unwrap())),
        },
        encrypted_data: encrypted.encrypted_data.clone(),
    };
    decrypt(&changed, decryptor)
}

/// RFC 7914 Section 13: scrypt derives the key the section states, and the example
/// decrypts to a private key. It needs 1 GiB of working memory and four times the default
/// work, and a minute or more unoptimised.
#[test]
#[ignore]
fn rfc_7914_section_13_decrypts() {
    let der = pem::parse(RFC_7914_SECTION_13.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let parameters = parameters(&encrypted);
    assert_eq!(parameters.encryption_scheme.algorithm, ID_AES256_CBC);
    let kdf = scrypt_params_of(&parameters);
    assert_eq!(kdf.salt.as_bytes(), b"Mouse");
    assert_eq!(
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter, kdf.key_length),
        (1_048_576, 8, 1, None)
    );

    let params = ScryptParams::new(20, 8, 1).unwrap();
    let rabbit = KeyMaterial::<16>::from_bytes_as_type(b"Rabbit", KeyType::MACKey).unwrap();
    let mut dk = KeyMaterial::<32>::new();
    // A password of six octets, which only the form that reads takes in every build.
    let scrypt = Scrypt::new(params).with_max_work_len(params.work_len());
    derive_key_allow_weak_out(&scrypt, &rabbit, b"Mouse", 32, &mut dk).unwrap();
    assert_eq!(dk.ref_to_bytes(), hex(RFC_7914_SECTION_13_KEY));

    let pw = password(b"Rabbit");
    // The defaults refuse it on the work alone: its N blocks are the 1 GiB the default
    // memory allows, as bc-java's is, and one octet less does not.
    let policy = Err(PKIXError::NotAcceptedByPolicy);
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&pw)), policy);
    let work = (1_048_576 / 2 + 5) * 8;
    const { assert!(128 * 8 * 1_048_576 == DEFAULT_SCRYPT_MEMORY_LIMIT) };
    let decryptor = PBES2Decryptor::new(&pw)
        .with_max_iterations(work)
        .with_scrypt_memory_limit(DEFAULT_SCRYPT_MEMORY_LIMIT - 1);
    assert_eq!(decrypt(&encrypted, &decryptor), policy);

    let decryptor = PBES2Decryptor::new(&pw).with_max_iterations(work);
    let plain = decrypt(&encrypted, &decryptor).unwrap();
    PrivateKeyInfo::from_der(&plain).unwrap();
}

/// A key OpenSSL encrypted under scrypt decrypts, in memory that is allocated and in
/// memory that is lent, which is left wiped.
#[test]
fn a_key_openssl_encrypted_under_scrypt_decrypts() {
    let der = pem::parse(OPENSSL_SCRYPT.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let kdf = scrypt_params_of(&parameters(&encrypted));
    assert_eq!(
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter, kdf.key_length),
        (1024, 8, 2, None)
    );
    let pw = password(b"pw");
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&pw)).unwrap(), hex(PLAIN));

    let mut memory = vec![0x5Au8; OPENSSL_SCRYPT_WORK_LEN];
    {
        let decryptor = PBES2Decryptor::new(&pw).with_scrypt_memory(&mut memory);
        // The one decryptor and its memory serve more than one decryption.
        assert_eq!(decrypt(&encrypted, &decryptor).unwrap(), hex(PLAIN));
        assert_eq!(decrypt(&encrypted, &decryptor).unwrap(), hex(PLAIN));
    }
    assert!(memory.iter().all(|b| *b == 0));

    let wrong = password(b"pW");
    assert!(matches!(decrypt(&encrypted, &PBES2Decryptor::new(&wrong)), Err(PKIXError::Cipher(_))));
}

/// scrypt is refused, before anything is derived, where it is more work than the
/// decryptor's iterations or needs more memory than its limit or than it was lent.
#[test]
fn a_decryptor_bounds_the_work_and_memory_of_scrypt() {
    let pw = password(b"pw");
    let plain = Ok(hex(PLAIN));
    let policy = Err(PKIXError::NotAcceptedByPolicy);
    let unchanged = |_: &mut scrypt_params<'_>| ();

    // The work, at the limit and one under it.
    let at = PBES2Decryptor::new(&pw).with_max_iterations(OPENSSL_SCRYPT_WORK);
    assert_eq!(with_scrypt(unchanged, &at), plain);
    let under = PBES2Decryptor::new(&pw).with_max_iterations(OPENSSL_SCRYPT_WORK - 1);
    assert_eq!(with_scrypt(unchanged, &under), policy);

    // The memory, likewise, as a limit and as what was lent.
    let at = PBES2Decryptor::new(&pw).with_scrypt_memory_limit(OPENSSL_SCRYPT_N_BLOCKS_LEN);
    assert_eq!(with_scrypt(unchanged, &at), plain);
    let under = PBES2Decryptor::new(&pw).with_scrypt_memory_limit(OPENSSL_SCRYPT_N_BLOCKS_LEN - 1);
    assert_eq!(with_scrypt(unchanged, &under), policy);
    // The p blocks, bounded as the N blocks are: p = N + 1 is over where N is at the limit,
    // whatever work is allowed.
    let many = |kdf: &mut scrypt_params<'_>| kdf.parallelization_parameter = 1025;
    let at = at.with_max_iterations(u32::MAX);
    assert_eq!(with_scrypt(many, &at), policy);
    let wider = PBES2Decryptor::new(&pw)
        .with_max_iterations(u32::MAX)
        .with_scrypt_memory_limit(OPENSSL_SCRYPT_N_BLOCKS_LEN + 128 * 8);
    assert_ne!(with_scrypt(many, &wider), policy);
    let mut memory = vec![0x5Au8; OPENSSL_SCRYPT_WORK_LEN - 1];
    {
        let short = PBES2Decryptor::new(&pw).with_scrypt_memory(&mut memory);
        assert_eq!(with_scrypt(unchanged, &short), policy);
    }
    assert!(memory.iter().all(|b| *b == 0x5A), "refused, nothing was derived in it");
    // What was lent does not raise the limit.
    let mut memory = vec![0u8; OPENSSL_SCRYPT_WORK_LEN];
    let limited = PBES2Decryptor::new(&pw)
        .with_scrypt_memory(&mut memory)
        .with_scrypt_memory_limit(OPENSSL_SCRYPT_N_BLOCKS_LEN - 1);
    assert_eq!(with_scrypt(unchanged, &limited), policy);

    // A small N is counted by the octets scrypt's two PBKDF2 steps cover: N = 2 is six
    // iterations for each r * p, at a limit and at the default one, in 26 MB.
    let small = |p: u32| {
        move |kdf: &mut scrypt_params<'_>| {
            (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter) = (2, 1, p);
        }
    };
    let at = PBES2Decryptor::new(&pw).with_max_iterations(600);
    assert_ne!(with_scrypt(small(100), &at), policy);
    let under = PBES2Decryptor::new(&pw).with_max_iterations(599);
    assert_eq!(with_scrypt(small(100), &under), policy);
    let default = PBES2Decryptor::new(&pw);
    const { assert!(128 * (2 + 200_000 + 1) < DEFAULT_SCRYPT_MEMORY_LIMIT) };
    assert_eq!(with_scrypt(small(200_000), &default), policy);

    // Each of these would not return, or would not find its memory, if it were derived
    // before it was refused. 2^35 iterations' work within the default memory:
    let hours = |kdf: &mut scrypt_params<'_>| {
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter) = (1 << 20, 1, 1 << 16);
    };
    const { assert!(128 * ((1usize << 20) + (1 << 16) + 1) < DEFAULT_SCRYPT_MEMORY_LIMIT) };
    assert_eq!(with_scrypt(hours, &default), policy);
    // Work the widest limit allows, which the memory alone refuses: 64 GiB for p and
    // 256 GiB for N.
    let unbounded = PBES2Decryptor::new(&pw).with_max_iterations(u32::MAX);
    let wide = |kdf: &mut scrypt_params<'_>| {
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter) = (2, 1, 1 << 29);
    };
    const { assert!(6u64 << 29 <= u32::MAX as u64) };
    assert_eq!(with_scrypt(wide, &unbounded), policy);
    let deep = |kdf: &mut scrypt_params<'_>| {
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter) = (1 << 28, 8, 2);
    };
    const { assert!(((1u64 << 27) + 5) * 16 <= u32::MAX as u64) };
    assert_eq!(with_scrypt(deep, &unbounded), policy);
    // More work than any limit is, the largest values the structure holds among them.
    let long = |kdf: &mut scrypt_params<'_>| kdf.cost_parameter = 1 << 40;
    assert_eq!(with_scrypt(long, &unbounded), policy);
    let longest = |kdf: &mut scrypt_params<'_>| {
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter) =
            (1 << 63, u32::MAX, u32::MAX);
    };
    assert_eq!(with_scrypt(longest, &unbounded), policy);
    assert_eq!(with_scrypt(longest, &default), policy);

    // A block size above the largest that is read, in 513 KiB and 6150 iterations' work.
    let block = |r: u32| {
        move |kdf: &mut scrypt_params<'_>| {
            (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter) = (2, r, 1);
        }
    };
    assert_ne!(with_scrypt(block(MAX_SCRYPT_BLOCK_SIZE), &default), policy);
    assert_eq!(with_scrypt(block(MAX_SCRYPT_BLOCK_SIZE + 1), &unbounded), policy);
}

/// Parameters scrypt does not have, and a `keyLength` that is not the cipher's.
#[test]
fn scrypt_parameters_a_decryptor_refuses() {
    let pw = password(b"pw");
    let decryptor = PBES2Decryptor::new(&pw);
    let mismatch = Err(PKIXError::AlgorithmMismatch);
    // RFC 7914 Section 2: N "must be larger than 1, a power of 2, and less than
    // 2^(128 * r / 8)".
    assert_eq!(with_scrypt(|kdf| kdf.cost_parameter = 1, &decryptor), mismatch);
    assert_eq!(with_scrypt(|kdf| kdf.cost_parameter = 1000, &decryptor), mismatch);
    let n_for_r = |kdf: &mut scrypt_params<'_>| (kdf.cost_parameter, kdf.block_size) = (1 << 16, 1);
    assert!(matches!(
        with_scrypt(n_for_r, &decryptor),
        Err(PKIXError::KDF(KDFError::InvalidLength(_)))
    ));
    assert_eq!(with_scrypt(|kdf| kdf.key_length = Some(16), &decryptor), mismatch);
    assert_eq!(with_scrypt(|kdf| kdf.key_length = Some(32), &decryptor), Ok(hex(PLAIN)));
    // Other parameters derive another key: a padding failure (or, rarely, garbage).
    let result = with_scrypt(|kdf| kdf.parallelization_parameter = 1, &decryptor);
    assert!(matches!(result, Err(PKIXError::Cipher(_)) | Ok(_)));
    assert_ne!(result, Ok(hex(PLAIN)));
}

fn scrypt_round_trip<const KEY_LEN: usize>(
    cipher: bouncycastle_pkix::asn1::OID<'static>,
    vec_backed: bool,
) where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    let plain = hex(PLAIN);
    let pw = password(OURS);
    let mut rng = DefaultRNG::default();
    let params = ScryptParams::new(7, 4, 3).unwrap();
    let (mut scratch, mut grown) = ([0u8; 160], Vec::new());
    let mut work = vec![0x5Au8; params.work_len()];
    let encryptor = if vec_backed {
        PBES2ScryptEncryptor::<KEY_LEN>::new_vec_backed(&pw, &[7; 16], params, &mut rng, &mut grown)
    } else {
        PBES2ScryptEncryptor::<KEY_LEN>::new(
            &pw, &[7; 16], params, &mut work, &mut rng, &mut scratch,
        )
    }
    .unwrap();
    assert_eq!(encryptor.encrypted_len(plain.len()), 144);
    let key = PrivateKeyInfo::from_der(&plain).unwrap();
    let mut out = [0xAAu8; 512];
    let len = key.encrypt_out(encryptor, &mut out).unwrap();
    assert!(vec_backed || work.iter().all(|b| *b == 0), "the working memory is wiped");

    let encrypted = EncryptedPrivateKeyInfo::from_der(&out[..len]).unwrap();
    let parameters = parameters(&encrypted);
    assert_eq!(parameters.encryption_scheme.algorithm, cipher);
    let kdf = scrypt_params_of(&parameters);
    assert_eq!(kdf.salt.as_bytes(), [7; 16]);
    assert_eq!(
        (kdf.cost_parameter, kdf.block_size, kdf.parallelization_parameter, kdf.key_length),
        (128, 4, 3, Some(KEY_LEN as u32))
    );
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&pw)).unwrap(), plain);
    // Another password derives another key: a padding failure (or, rarely, garbage).
    let wrong = password(b"pW");
    let result = decrypt(&encrypted, &PBES2Decryptor::new(&wrong));
    assert!(matches!(result, Err(PKIXError::Cipher(_)) | Ok(_)));
    assert_ne!(result, Ok(plain));
}

/// What is encrypted under scrypt names it with its parameters and the key's length, and
/// decrypts, at each AES key length and from each constructor.
#[test]
fn what_is_encrypted_under_scrypt_decrypts() {
    for vec_backed in [false, true] {
        scrypt_round_trip::<16>(ID_AES128_CBC, vec_backed);
        scrypt_round_trip::<24>(ID_AES192_CBC, vec_backed);
        scrypt_round_trip::<32>(ID_AES256_CBC, vec_backed);
    }
}

/// An encryptor is not made under scrypt at less work than the fewest iterations PBKDF2 is
/// written with, nor in working memory that is too short.
#[test]
fn what_a_scrypt_encryptor_refuses() {
    let pw = password(OURS);
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 160];
    // (N / 2 + 5) * r * p is 91, and MIN_ITERATIONS 100.
    let slight = ScryptParams::new(4, 7, 1).unwrap();
    let mut work = vec![0u8; slight.work_len()];
    assert_eq!(
        PBES2ScryptEncryptor::<32>::new(&pw, &[7; 16], slight, &mut work, &mut rng, &mut scratch)
            .err(),
        Some(PKIXError::InvalidForCreation("scrypt at less work than MIN_ITERATIONS"))
    );
    assert_eq!(
        PBES2ScryptEncryptor::<32>::new_vec_backed(
            &pw,
            &[7; 16],
            slight,
            &mut rng,
            &mut Vec::new()
        )
        .err(),
        Some(PKIXError::InvalidForCreation("scrypt at less work than MIN_ITERATIONS"))
    );
    // A block size above the largest that is read is not written either.
    let blocky = ScryptParams::new(1, MAX_SCRYPT_BLOCK_SIZE + 1, 1).unwrap();
    let mut work = vec![0u8; blocky.work_len()];
    assert_eq!(
        PBES2ScryptEncryptor::<32>::new(&pw, &[7; 16], blocky, &mut work, &mut rng, &mut scratch)
            .err(),
        Some(PKIXError::InvalidForCreation("scrypt at r above MAX_SCRYPT_BLOCK_SIZE"))
    );
    // And here 104.
    let enough = ScryptParams::new(4, 8, 1).unwrap();
    let mut work = vec![0u8; enough.work_len()];
    assert!(
        PBES2ScryptEncryptor::<32>::new(&pw, &[7; 16], enough, &mut work, &mut rng, &mut scratch)
            .is_ok()
    );
    let short = &mut work[..enough.work_len() - 1];
    assert!(matches!(
        PBES2ScryptEncryptor::<32>::new(&pw, &[7; 16], enough, short, &mut rng, &mut scratch).err(),
        Some(PKIXError::KDF(KDFError::InvalidLength(_)))
    ));
    assert!(matches!(
        PBES2ScryptEncryptor::<32>::new(&pw, &[7; 16], enough, &mut work, &mut rng, &mut [0u8; 8])
            .err(),
        Some(PKIXError::ASN1(_))
    ));
}

const NOT_OPENED: PKIXError = PKIXError::Cipher(SymmetricCipherError::DecryptionFailed);

/// The cipher beside CBC, and what derives its key.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cipher {
    Ccm,
    Kwp,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kdf {
    Sha256,
    Sha512,
    Sha3_512,
    Scrypt,
}

const CIPHERS: [Cipher; 2] = [Cipher::Ccm, Cipher::Kwp];
const KDFS: [Kdf; 4] = [Kdf::Sha256, Kdf::Sha512, Kdf::Sha3_512, Kdf::Scrypt];

/// The `EncryptedPrivateKeyInfo` of `plain` under `encryptor`, whose ciphertext is as long
/// as the encryptor said it would be.
fn encrypted_by<'s>(encryptor: impl PasswordEncryptor<'s>, plain: &[u8]) -> Vec<u8> {
    let len = encryptor.encrypted_len(plain.len());
    let key = PrivateKeyInfo::from_der(plain).unwrap();
    let mut out = [0xAAu8; 512];
    let written = key.encrypt_out(encryptor, &mut out).unwrap();
    assert!(out[written..].iter().all(|b| *b == 0));
    let encrypted = EncryptedPrivateKeyInfo::from_der(&out[..written]).unwrap();
    assert_eq!(encrypted.encrypted_data.as_bytes().len(), len);
    out[..written].to_vec()
}

/// `plain` under [`OURS`] with `cipher` and `kdf`, at the least work that is written, from the
/// constructor that takes a `Vec` or the one that takes a buffer.
fn encrypt<const N: usize>(cipher: Cipher, kdf: Kdf, vec_backed: bool, plain: &[u8]) -> Vec<u8>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    fn pbkdf2<H: bouncycastle_pkix::operator::mac::MACHash, const N: usize>(
        cipher: Cipher,
        vec_backed: bool,
        plain: &[u8],
    ) -> Vec<u8>
    where
        AESAlgorithm<N>: AESKeyLen<N>,
    {
        let (pw, salt, n) = (password(OURS), [7u8; 16], MIN_ITERATIONS);
        let mut rng = DefaultRNG::default();
        let (mut scratch, mut grown) = ([0u8; 160], Vec::new());
        let encryptor = match (cipher, vec_backed) {
            (Cipher::Ccm, false) => {
                PBES2Encryptor::<H, N>::new_ccm(&pw, &salt, n, &mut rng, &mut scratch)
            }
            (Cipher::Ccm, true) => {
                PBES2Encryptor::<H, N>::new_ccm_vec_backed(&pw, &salt, n, &mut rng, &mut grown)
            }
            (Cipher::Kwp, false) => PBES2Encryptor::<H, N>::new_kwp(&pw, &salt, n, &mut scratch),
            (Cipher::Kwp, true) => {
                PBES2Encryptor::<H, N>::new_kwp_vec_backed(&pw, &salt, n, &mut grown)
            }
        };
        encrypted_by(encryptor.unwrap(), plain)
    }
    match kdf {
        Kdf::Sha256 => pbkdf2::<SHA256, N>(cipher, vec_backed, plain),
        Kdf::Sha512 => pbkdf2::<SHA512, N>(cipher, vec_backed, plain),
        Kdf::Sha3_512 => pbkdf2::<SHA3_512, N>(cipher, vec_backed, plain),
        Kdf::Scrypt => {
            let (pw, salt) = (password(OURS), [7u8; 16]);
            let params = ScryptParams::new(7, 4, 3).unwrap();
            let mut rng = DefaultRNG::default();
            let (mut scratch, mut grown) = ([0u8; 160], Vec::new());
            let mut work = vec![0u8; params.work_len()];
            let (work, rng) = (&mut work[..], &mut rng);
            type Scrypt<'s, const N: usize> = PBES2ScryptEncryptor<'s, N>;
            let encryptor = match (cipher, vec_backed) {
                (Cipher::Ccm, false) => {
                    Scrypt::<N>::new_ccm(&pw, &salt, params, work, rng, &mut scratch)
                }
                (Cipher::Ccm, true) => {
                    Scrypt::<N>::new_ccm_vec_backed(&pw, &salt, params, rng, &mut grown)
                }
                (Cipher::Kwp, false) => {
                    Scrypt::<N>::new_kwp(&pw, &salt, params, work, &mut scratch)
                }
                (Cipher::Kwp, true) => {
                    Scrypt::<N>::new_kwp_vec_backed(&pw, &salt, params, &mut grown)
                }
            };
            encrypted_by(encryptor.unwrap(), plain)
        }
    }
}

/// The octets of the `encryptionScheme`'s parameters in `der`, if it has any.
fn scheme_parameters(der: &[u8]) -> Option<Vec<u8>> {
    let encrypted = EncryptedPrivateKeyInfo::from_der(der).unwrap();
    match parameters(&encrypted).encryption_scheme.parameters {
        Some(AlgorithmParameters::Unknown(any)) => Some(any.raw().to_vec()),
        None => None,
        other => panic!("{other:?}"),
    }
}

fn round_trip<const N: usize>(cipher: Cipher, kdf: Kdf, vec_backed: bool)
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    let plain = hex(PLAIN);
    let pw = password(OURS);
    let der = encrypt::<N>(cipher, kdf, vec_backed, &plain);
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let parameters = parameters(&encrypted);
    let scheme = &parameters.encryption_scheme;
    let (aes, mode) = match cipher {
        Cipher::Ccm => (<AESAlgorithm<N> as AESKeyLen<N>>::CCM, "CCM"),
        Cipher::Kwp => (<AESAlgorithm<N> as AESKeyLen<N>>::WRAP_PAD, "KWP"),
    };
    assert_eq!(scheme.algorithm, aes, "{mode} {kdf:?} {N}");
    let ciphertext_len = encrypted.encrypted_data.as_bytes().len();
    match cipher {
        Cipher::Ccm => {
            // CCMParameters with a nonce of 12 octets and an ICV of 8, after the ciphertext.
            let ccm = scheme_parameters(&der).unwrap();
            assert_eq!((&ccm[..4], &ccm[16..]), (&[0x30, 17, 4, 12][..], &[2, 1, 8][..]));
            assert_eq!(ciphertext_len, plain.len() + 8);
        }
        Cipher::Kwp => {
            // No parameters, and the plaintext padded to eight octets after eight more.
            assert_eq!(scheme_parameters(&der), None);
            assert_eq!(ciphertext_len, plain.len().div_ceil(8) * 8 + 8);
        }
    }
    let key_length = match kdf {
        Kdf::Scrypt => scrypt_params_of(&parameters).key_length,
        _ => pbkdf2_params(&parameters).key_length,
    };
    assert_eq!(key_length, Some(N as u32));
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&pw)).unwrap(), plain);
    let wrong = password(b"pW");
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&wrong)), Err(NOT_OPENED));
}

/// What is encrypted in CCM and under the key wrap with padding names the cipher with its
/// parameters, and decrypts under the password and not under another: from each key
/// derivation, at each AES key length and from each constructor.
#[test]
fn what_is_encrypted_in_ccm_and_under_the_key_wrap_decrypts() {
    for cipher in CIPHERS {
        for kdf in KDFS {
            for vec_backed in [false, true] {
                round_trip::<16>(cipher, kdf, vec_backed);
                round_trip::<24>(cipher, kdf, vec_backed);
                round_trip::<32>(cipher, kdf, vec_backed);
            }
        }
    }
}

/// A plaintext of any length the cipher takes decrypts to itself: the key wrap pads it and
/// removes the padding.
#[test]
fn plaintexts_of_every_length_decrypt() {
    let pw = password(OURS);
    let mut rng = DefaultRNG::default();
    let content = [0x5Au8; 40];
    for len in 1..=content.len() {
        for cipher in CIPHERS {
            let mut scratch = [0u8; 160];
            let encryptor = match cipher {
                Cipher::Ccm => PBES2Encryptor::<SHA256, 32>::new_ccm(
                    &pw, &[7; 16], 100, &mut rng, &mut scratch,
                ),
                Cipher::Kwp => {
                    PBES2Encryptor::<SHA256, 32>::new_kwp(&pw, &[7; 16], 100, &mut scratch)
                }
            }
            .unwrap();
            let algorithm = encryptor.algorithm_identifier();
            let mut ciphertext = [0xAAu8; 64];
            let written = encryptor.encrypt_out(&content[..len], &mut ciphertext).unwrap();
            let mut out = [0xAAu8; 64];
            let decryptor = PBES2Decryptor::new(&pw);
            use bouncycastle_pkix::operator::PasswordDecryptor;
            let read = decryptor.decrypt_out(&algorithm, &ciphertext[..written], &mut out).unwrap();
            assert_eq!(out[..read], content[..len], "{cipher:?} {len}");
        }
    }
    // Neither the key wrap nor a `PrivateKeyInfo` has an empty plaintext.
    let mut scratch = [0u8; 160];
    let kwp = PBES2Encryptor::<SHA256, 32>::new_kwp(&pw, &[7; 16], 100, &mut scratch).unwrap();
    let mut ciphertext = [0xAAu8; 64];
    assert!(matches!(kwp.encrypt_out(&[], &mut ciphertext), Err(PKIXError::Cipher(_))));
    assert_eq!(ciphertext, [0u8; 64]);
}

/// Keys bc-java encrypted in CCM and under the key wrap with padding decrypt.
#[test]
fn keys_bc_java_encrypted_decrypt() {
    let pw = password(b"pw");
    let wrong = password(b"pW");
    let ccm = hex(&BC_JAVA_CCM.replace(char::is_whitespace, ""));
    let encrypted = EncryptedPrivateKeyInfo::from_der(&ccm).unwrap();
    let parameters = parameters(&encrypted);
    assert_eq!(parameters.encryption_scheme.algorithm, ID_AES256_CCM);
    let ccm_parameters = scheme_parameters(&ccm).unwrap();
    assert_eq!(
        (&ccm_parameters[..4], &ccm_parameters[16..]),
        (&[0x30, 17, 4, 12][..], &[2, 1, 8][..])
    );
    assert_eq!(pbkdf2_params(&parameters).prf.unwrap().algorithm, ID_HMAC_WITH_SHA3_512);
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&pw)).unwrap(), hex(PLAIN));
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&wrong)), Err(NOT_OPENED));

    let kwp = hex(&BC_JAVA_KWP.replace(char::is_whitespace, ""));
    let encrypted = EncryptedPrivateKeyInfo::from_der(&kwp).unwrap();
    let parameters = self::parameters(&encrypted);
    assert_eq!(parameters.encryption_scheme.algorithm, ID_AES256_WRAP_PAD);
    assert_eq!(scheme_parameters(&kwp), None);
    assert_eq!(scrypt_params_of(&parameters).cost_parameter, 1024);
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&pw)).unwrap(), hex(PLAIN));
    assert_eq!(decrypt(&encrypted, &PBES2Decryptor::new(&wrong)), Err(NOT_OPENED));
}

/// A ciphertext with any bit changed, or cut short, or lengthened, does not open, and is
/// reported as a wrong password is.
#[test]
fn a_damaged_ciphertext_is_refused_as_a_wrong_password_is() {
    let plain = hex(PLAIN);
    let pw = password(OURS);
    let decryptor = PBES2Decryptor::new(&pw);
    for cipher in CIPHERS {
        for kdf in KDFS {
            let der = encrypt::<32>(cipher, kdf, false, &plain);
            let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
            let ciphertext = encrypted.encrypted_data.as_bytes().to_vec();
            let with = |ciphertext: &[u8]| {
                let changed = EncryptedPrivateKeyInfo {
                    encryption_algorithm: encrypted.encryption_algorithm.clone(),
                    encrypted_data: OctetString::new(ciphertext),
                };
                decrypt(&changed, &decryptor)
            };
            assert_eq!(with(&ciphertext), Ok(plain.clone()));
            // A bit of every octet for PBKDF2 under HMAC with SHA-256, which is fastest,
            // and of the first, a middle and the last octet for the others.
            let all: Vec<usize> = (0..ciphertext.len()).collect();
            let some = vec![0, ciphertext.len() / 2, ciphertext.len() - 1];
            for i in if kdf == Kdf::Sha256 { all } else { some } {
                let mut changed = ciphertext.clone();
                changed[i] ^= 1 << (i % 8);
                assert_eq!(with(&changed), Err(NOT_OPENED), "{cipher:?} {kdf:?} {i}");
            }
            let invalid_length = |result: Result<Vec<u8>, PKIXError>| {
                matches!(
                    result,
                    Err(PKIXError::Cipher(SymmetricCipherError::InvalidInputLength(_)))
                )
            };
            let len = ciphertext.len();
            let mut longer = ciphertext.clone();
            longer.extend([0u8; 8]);
            match cipher {
                // Whatever is left is taken for a ciphertext and its tag, or is too short
                // for a tag.
                Cipher::Ccm => {
                    for cut in [len - 1, len - 8, 9, 8, 7, 1, 0] {
                        assert_eq!(with(&ciphertext[..cut]), Err(NOT_OPENED), "{kdf:?} {cut}");
                    }
                    assert_eq!(with(&longer[..len + 1]), Err(NOT_OPENED));
                    assert_eq!(with(&longer), Err(NOT_OPENED));
                }
                // A whole number of semiblocks, and two at least, is unwrapped and fails
                // its check; anything else is not a wrapped value's length, which the
                // password has no part in.
                Cipher::Kwp => {
                    for cut in [len - 8, 24, 16] {
                        assert_eq!(with(&ciphertext[..cut]), Err(NOT_OPENED), "{kdf:?} {cut}");
                    }
                    assert_eq!(with(&longer), Err(NOT_OPENED));
                    for cut in [len - 1, 15, 8, 1, 0] {
                        assert!(invalid_length(with(&ciphertext[..cut])), "{kdf:?} {cut}");
                    }
                    assert!(invalid_length(with(&longer[..len + 1])));
                }
            }
        }
    }
}

/// A value of `tag` holding `contents`, in the definite form.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        len if len < 128 => out.push(len as u8),
        len if len < 256 => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend(contents);
    out
}

/// `der`, an `EncryptedPrivateKeyInfo` under PBES2, with the octets `scheme` for its
/// `encryptionScheme` and `ciphertext` for what it encrypts, under `decryptor`. The
/// structure is read as BER, since `scheme` may not be DER.
fn with_scheme(
    der: &[u8],
    scheme: &[u8],
    ciphertext: &[u8],
    decryptor: &PBES2Decryptor<'_>,
) -> Result<Vec<u8>, PKIXError> {
    let encrypted = EncryptedPrivateKeyInfo::from_der(der).unwrap();
    let kdf = parameters(&encrypted).key_derivation_func;
    let mut kdf_der = [0u8; 128];
    let kdf_der = encode_to_slice(&kdf, &mut kdf_der).unwrap();
    let pbes2 = tlv(0x30, &[kdf_der, scheme].concat());
    let mut id = [0u8; 16];
    let id = encode_to_slice(&ID_PBES2, &mut id).unwrap();
    let algorithm = tlv(0x30, &[id, &pbes2[..]].concat());
    let changed = tlv(0x30, &[algorithm, tlv(0x04, ciphertext)].concat());
    let changed: EncryptedPrivateKeyInfo<'_> = decode_from_slice(&changed, &Config::BER).unwrap();
    decrypt(&changed, decryptor)
}

/// `id-aes256-CCM` with `parameters`.
fn ccm_scheme(parameters: &[u8]) -> Vec<u8> {
    let mut id = [0u8; 16];
    let id = encode_to_slice(&ID_AES256_CCM, &mut id).unwrap();
    tlv(0x30, &[id, parameters].concat())
}

/// CCM is read with a nonce of 12 octets and an ICV of 8, of 12, which RFC 5084 Section 3.1
/// has for an absent `aes-ICVlen`, or of 16: a key under each, encrypted with the library's
/// CCM under the key the first was derived with, decrypts, and not as another's.
#[test]
fn ccm_is_read_at_three_icv_lengths() {
    use bouncycastle_core::symmetric_key::{AEADDeclaredEncryptionKey, FromKeyMaterial};
    use bouncycastle_digest::pbkdf2::PBKDF2;
    use bouncycastle_symmetric::aes::AES256Key;
    use bouncycastle_symmetric::modes::CCM;
    use std::num::NonZeroU32;

    let plain = hex(PLAIN);
    let pw = password(OURS);
    let decryptor = PBES2Decryptor::new(&pw);
    let der = encrypt::<32>(Cipher::Ccm, Kdf::Sha256, false, &plain);
    let octets = KeyMaterial::<32>::from_bytes_as_type(OURS, KeyType::MACKey).unwrap();
    let mut dk = KeyMaterial::<32>::new();
    let iterations = NonZeroU32::new(MIN_ITERATIONS).unwrap();
    PBKDF2::<SHA256>::derive_key_out(&octets, &[7; 16], iterations, 32, &mut dk).unwrap();
    let key = KeyMaterial::<32>::from_bytes_as_type(dk.ref_to_bytes(), KeyType::SymmetricCipherKey)
        .unwrap();
    let nonce = [0x4Eu8; 12];

    fn sealed<const TAG_LEN: usize>(
        key: &KeyMaterial<32>,
        nonce: &[u8; 12],
        plain: &[u8],
    ) -> Vec<u8> {
        let key = AES256Key::<CCM<12, TAG_LEN>>::from_key_material_allow_weak(key).unwrap();
        let mut out = vec![0u8; plain.len() + TAG_LEN];
        let len = key.encrypt_nonce_out(nonce, &[], plain, &mut out).unwrap();
        assert_eq!(len, out.len());
        out
    }
    let octets = tlv(0x04, &nonce);
    let icv = |len: u8| ccm_scheme(&tlv(0x30, &[&octets[..], &[2, 1, len]].concat()));
    let absent = ccm_scheme(&tlv(0x30, &octets));
    let (eight, twelve, sixteen) = (
        sealed::<8>(&key, &nonce, &plain),
        sealed::<12>(&key, &nonce, &plain),
        sealed::<16>(&key, &nonce, &plain),
    );

    assert_eq!(with_scheme(&der, &icv(8), &eight, &decryptor), Ok(plain.clone()));
    assert_eq!(with_scheme(&der, &absent, &twelve, &decryptor), Ok(plain.clone()));
    assert_eq!(with_scheme(&der, &icv(16), &sixteen, &decryptor), Ok(plain.clone()));
    // The parameters are read as BER, as the key derivation's are: the default written
    // out, which Bouncy Castle reads as well, a length in the long form and the indefinite
    // form.
    assert_eq!(with_scheme(&der, &icv(12), &twelve, &decryptor), Ok(plain.clone()));
    let long_form = [&[0x04, 0x81, 12][..], &nonce, &[2, 1, 8]].concat();
    let long_form = ccm_scheme(&tlv(0x30, &long_form));
    assert_eq!(with_scheme(&der, &long_form, &eight, &decryptor), Ok(plain.clone()));
    let indefinite = ccm_scheme(&[&[0x30, 0x80][..], &octets, &[2, 1, 8, 0, 0]].concat());
    assert_eq!(with_scheme(&der, &indefinite, &eight, &decryptor), Ok(plain.clone()));
    // The ICV's length is in what the tag is computed over.
    assert_eq!(with_scheme(&der, &icv(8), &twelve, &decryptor), Err(NOT_OPENED));
    assert_eq!(with_scheme(&der, &absent, &sixteen, &decryptor), Err(NOT_OPENED));
    assert_eq!(with_scheme(&der, &icv(16), &twelve, &decryptor), Err(NOT_OPENED));
    assert_eq!(with_scheme(&der, &absent, &eight, &decryptor), Err(NOT_OPENED));
}

/// The other lengths RFC 5084 allows, lengths it does not, parameters that are malformed or
/// are not there, and parameters where the key wrap has none: each is refused before the
/// key is derived, which at this iteration count would not return.
#[test]
fn schemes_a_decryptor_refuses() {
    let plain = hex(PLAIN);
    let pw = password(OURS);
    let der = encrypt::<32>(Cipher::Ccm, Kdf::Sha512, false, &plain);
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let ciphertext = encrypted.encrypted_data.as_bytes();
    let written = scheme_parameters(&der).unwrap();
    let nonce = &written[4..16];

    // PBKDF2 with the count at its greatest, under a decryptor that would accept it.
    let mut kdf = pbkdf2_params(&parameters(&encrypted));
    kdf.iteration_count = u32::MAX;
    let mut kdf_der = [0u8; 96];
    let kdf_der = encode_to_slice(&kdf, &mut kdf_der).unwrap();
    let mut pbes2 = parameters(&encrypted);
    pbes2.key_derivation_func.parameters =
        Some(AlgorithmParameters::Unknown(Any::from_der(kdf_der).unwrap()));
    let mut pbes2_der = [0u8; 160];
    let pbes2_der = encode_to_slice(&pbes2, &mut pbes2_der).unwrap();
    let endless = EncryptedPrivateKeyInfo {
        encryption_algorithm: AlgorithmIdentifier {
            algorithm: ID_PBES2,
            parameters: Some(AlgorithmParameters::Unknown(Any::from_der(pbes2_der).unwrap())),
        },
        encrypted_data: encrypted.encrypted_data.clone(),
    };
    let mut endless_der = [0u8; 512];
    let endless_der = encode_to_slice(&endless, &mut endless_der).unwrap();
    let unbounded = PBES2Decryptor::new(&pw).with_max_iterations(u32::MAX);
    let refused = |scheme: &[u8]| with_scheme(endless_der, scheme, ciphertext, &unbounded);
    let mismatch = Err(PKIXError::AlgorithmMismatch);
    // The count alone is refused by a decryptor with the default limit.
    assert_eq!(decrypt(&endless, &PBES2Decryptor::new(&pw)), Err(PKIXError::NotAcceptedByPolicy));

    let ccm = |nonce: &[u8], icv: &[u8]| ccm_scheme(&tlv(0x30, &[&tlv(0x04, nonce), icv].concat()));
    // As written, it is read: the scheme is what the others differ from.
    assert_eq!(
        with_scheme(&der, &ccm(nonce, &[2, 1, 8]), ciphertext, &PBES2Decryptor::new(&pw)),
        Ok(plain)
    );
    // RFC 5084 Section 3.1: "aes-nonce OCTET STRING (SIZE(7..13))", of which 12 is read.
    for len in [0, 6, 7, 8, 11, 13, 14, 16] {
        assert_eq!(refused(&ccm(&[0x4E; 16][..len], &[2, 1, 8])), mismatch, "nonce of {len}");
    }
    // "AES-CCM-ICVlen ::= INTEGER (4 | 6 | 8 | 10 | 12 | 14 | 16)", of which 8, 12 and 16
    // are read.
    for len in [0u8, 4, 5, 6, 7, 9, 10, 11, 13, 14, 15, 17, 32, 127] {
        assert_eq!(refused(&ccm(nonce, &[2, 1, len])), mismatch, "ICV of {len}");
    }
    assert_eq!(refused(&ccm(nonce, &[2, 2, 0, 128])), mismatch);
    assert_eq!(refused(&ccm(nonce, &[2, 1, 0xF8])), mismatch);
    // An integer that is not minimal, and a nonce in segments.
    assert_eq!(refused(&ccm(nonce, &[2, 2, 0, 8])), mismatch);
    let segments = tlv(0x24, &[tlv(0x04, &nonce[..6]), tlv(0x04, &nonce[6..])].concat());
    assert_eq!(refused(&ccm_scheme(&tlv(0x30, &[&segments[..], &[2, 1, 8]].concat()))), mismatch);
    // Something after the ICV, the nonce alone, NULL, and nothing.
    assert_eq!(refused(&ccm(nonce, &[2, 1, 8, 5, 0])), mismatch);
    assert_eq!(refused(&ccm_scheme(&tlv(0x04, nonce))), mismatch);
    assert_eq!(refused(&ccm_scheme(&[5, 0])), mismatch);
    assert_eq!(refused(&ccm_scheme(&[])), mismatch);

    // RFC 5649 Section 5: "the AlgorithmIdentifier parameter field MUST be absent".
    let mut id = [0u8; 16];
    let id = encode_to_slice(&ID_AES256_WRAP_PAD, &mut id).unwrap();
    assert_eq!(refused(&tlv(0x30, &[id, &[5, 0]].concat())), mismatch);
    assert_eq!(refused(&tlv(0x30, &[id, &tlv(0x04, &[0; 8])].concat())), mismatch);
    // And a cipher that is neither: AES-256 in GCM.
    let mut gcm = id.to_vec();
    *gcm.last_mut().unwrap() = 46;
    assert_eq!(refused(&tlv(0x30, &[&gcm[..], &tlv(0x30, &tlv(0x04, nonce))].concat())), mismatch);
}
