//! `EncryptedPrivateKeyInfo` under PBES2: a key OpenSSL encrypted, the round trip, and what
//! a decryptor refuses.
#![cfg(all(feature = "alloc", feature = "pbe"))]

use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, encode_to_slice};
use bouncycastle_pkix::operator::mac::{ID_HMAC_WITH_SHA1, PBKDF2_params};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, PBES2_params, PBES2Decryptor, PBES2Encryptor};
use bouncycastle_pkix::operator::{Password, PasswordEncryptor};
use bouncycastle_pkix::pem;
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;

/// `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 2048`, OpenSSL 3.0.13,
/// password "pw", of the P-256 key below.
const OPENSSL_ENCRYPTED: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAjA7c1sqZ4QBAICCAAw
DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEF5JroNeBkYIB0yh1aPOv2EEgZD0
aEyuWI3nzSrnhcNuQA0t4Gw4CucuAKNw4m4WtQah1EDatkjV06jq9Est+is9fVp5
JczYZmrMf+9MqiT1iu+Bi/6JvoXdyDeI0VSs470bklYXmdXyMiQHYRi0si6tRsLD
AIGJYKPTF6yNdCnAJ73GWtateyCCc9dkBleeRxm3OhrKB9kM7KT+64uQIUOrvR0=
-----END ENCRYPTED PRIVATE KEY-----
";

/// The same key under PBKDF2 with HMAC over SHA-1, which both leave out as the default:
/// `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA1 -iter 2048`, OpenSSL 3.0.13, and
/// bc-java's `JceOpenSSLPKCS8EncryptorBuilder(AES_256_CBC)` with the default it had before
/// 1.88; password "pw".
const OPENSSL_SHA1: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHeMEkGCSqGSIb3DQEFDTA8MBsGCSqGSIb3DQEFDDAOBAiwTT1zbq/slwICCAAw
HQYJYIZIAWUDBAEqBBAwmAFZVyAYbGweG+AZOwEpBIGQx8k9CqmF4U9BgmcTtNyW
a+XSP+yK8QCThZgo9p7B8uqwEcdG6ItjbJzHHiW/9ywxGABq2en41I0xpof887iT
1sp2cQSl2wcxWPmZXDbn1KrkSOC/8v/yd4yrCwGHG++0pPnBnpAioLwSAW7OK1F7
xhFF4/L/tptR9jPHBhnx8OfuUj/MTy14zSTb4xl3A34D
-----END ENCRYPTED PRIVATE KEY-----
";
const BC_JAVA_SHA1: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH6MFUGCSqGSIb3DQEFDTBIMCcGCSqGSIb3DQEFDDAaBBQZ13oSNZS8PW/gAUu+
fqsZ9IaR5AICCAAwHQYJYIZIAWUDBAEqBBC8HFFBjXxxHGz8B6Nn1Z6EBIGgxp3v
V6lQAtYCs6IJQIU5kMkthUV+F2+oz0HUmTiioPE7FbB8HVp+aOFrHqMq6f3mBCht
0322bnQ/VJ2k57UlrQ1Q2miUJKFFqaBJ3KlQz0J8aGords4kwJZcV4DoBb3YTC3d
K736I3Hix1rmFtZKxDAZN/O4kFOO1WNEzpJuYlHC+OzZ6enPG8nxlIaGwcPAGcdV
A7OXMmb5A9ezg3jh7g==
-----END ENCRYPTED PRIVATE KEY-----
";

/// `openssl pkcs8 -topk8 -nocrypt -outform DER` of the same key.
const PLAIN: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

fn password(text: &[u8]) -> Password {
    Password::from_bytes(text).unwrap()
}

fn plain() -> Vec<u8> {
    (0..PLAIN.len()).step_by(2).map(|i| u8::from_str_radix(&PLAIN[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn a_key_openssl_encrypted_decrypts() {
    let der = pem::parse(OPENSSL_ENCRYPTED.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    assert_eq!(encrypted.encryption_algorithm.algorithm, ID_PBES2);
    let mut out = [0xAAu8; 256];
    let pw = password(b"pw");
    let len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out).unwrap();
    assert_eq!(&out[..len], plain());
    PrivateKeyInfo::from_der(&out[..len]).unwrap();

    // Another password: a padding failure, and nothing left in the buffer.
    let wrong = password(b"pW");
    let mut out = [0xAAu8; 256];
    assert!(matches!(
        encrypted.decrypt_out(&PBES2Decryptor::new(&wrong), &mut out),
        Err(PKIXError::Cipher(_))
    ));
    assert_eq!(out, [0u8; 256]);

    // More iterations than the decryptor allows, and exactly as many.
    let limited = PBES2Decryptor::new(&pw).with_max_iterations(2047);
    assert_eq!(encrypted.decrypt_out(&limited, &mut out), Err(PKIXError::NotAcceptedByPolicy));
    let limited = PBES2Decryptor::new(&pw).with_max_iterations(2048);
    assert_eq!(encrypted.decrypt_out(&limited, &mut out), Ok(len));

    // An output shorter than the ciphertext.
    let mut short = [0xAAu8; 100];
    assert!(encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut short).is_err());
    assert_eq!(short, [0u8; 100]);
}

fn round_trip<const KEY_LEN: usize>(expected_oid: &str)
where
    bouncycastle_pkix::operator::aes::AESAlgorithm<KEY_LEN>:
        bouncycastle_pkix::operator::aes::AESKeyLen<KEY_LEN>,
{
    let plain = plain();
    let key = PrivateKeyInfo::from_der(&plain).unwrap();
    let pw = password(b"correct horse battery staple");
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 160];
    let encryptor =
        PBES2Encryptor::<SHA512, KEY_LEN>::new(&pw, &[7; 16], 1000, &mut rng, &mut scratch)
            .unwrap();
    assert_eq!(encryptor.encrypted_len(plain.len()), 144);
    let mut out = [0xAAu8; 512];
    let len = key.encrypt_out(encryptor, &mut out).unwrap();
    // The working space behind the result is cleared.
    assert!(out[len..].iter().all(|b| *b == 0));

    let encrypted = EncryptedPrivateKeyInfo::from_der(&out[..len]).unwrap();
    let Some(AlgorithmParameters::Unknown(parameters)) = &encrypted.encryption_algorithm.parameters
    else {
        panic!()
    };
    let parameters: PBES2_params<'_> = parameters.decode_as(&Config::DER).unwrap();
    assert_eq!(parameters.encryption_scheme.algorithm.to_string(), expected_oid);
    let kdf = pbkdf2_params(&parameters);
    assert_eq!(kdf.key_length, Some(KEY_LEN as u32));
    assert_eq!(kdf.iteration_count, 1000);
    let mut back = [0u8; 256];
    let back_len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut back).unwrap();
    assert_eq!(&back[..back_len], plain);

    // In BER, with its lengths in the long form, it is read under a configuration that
    // allows that and not as DER.
    let header = if out[1] < 0x80 { 2 } else { 2 + usize::from(out[1] & 0x7F) };
    let content_len = u32::try_from(len - header).unwrap().to_be_bytes();
    let long = [&[0x30, 0x84][..], &content_len, &out[header..len]].concat();
    assert!(EncryptedPrivateKeyInfo::from_der(&long).is_err());
    let read = EncryptedPrivateKeyInfo::from_ber_with(&long, &Config::BER).unwrap();
    let back_len = read.decrypt_out(&PBES2Decryptor::new(&pw), &mut back).unwrap();
    assert_eq!(&back[..back_len], plain);

    // The length `encrypt_out` needs is what it wrote and the plaintext beside it, and no
    // less serves; `encrypt` sizes the buffer itself.
    fn vec_backed<'s, const KEY_LEN: usize>(
        pw: &Password,
        rng: &mut DefaultRNG,
        params: &'s mut Vec<u8>,
    ) -> PBES2Encryptor<'s, SHA512, KEY_LEN>
    where
        bouncycastle_pkix::operator::aes::AESAlgorithm<KEY_LEN>:
            bouncycastle_pkix::operator::aes::AESKeyLen<KEY_LEN>,
    {
        PBES2Encryptor::new_vec_backed(pw, &[7; 16], 1000, rng, params).unwrap()
    }
    let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new());
    let first = vec_backed::<KEY_LEN>(&pw, &mut rng, &mut a);
    let needed = key.encrypt_out_len(&first).unwrap();
    assert_eq!(needed, len + plain.len());
    let mut exact = vec![0xAAu8; needed];
    assert_eq!(key.encrypt_out(first, &mut exact), Ok(len));
    let mut short = vec![0xAAu8; needed - 1];
    assert!(key.encrypt_out(vec_backed::<KEY_LEN>(&pw, &mut rng, &mut b), &mut short).is_err());
    assert!(short.iter().all(|b| *b == 0));

    let der = key.encrypt(vec_backed::<KEY_LEN>(&pw, &mut rng, &mut c)).unwrap();
    assert_eq!(der.len(), len);
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let back_len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut back).unwrap();
    assert_eq!(&back[..back_len], plain);
}

#[test]
fn a_key_round_trips_at_each_aes_key_length() {
    round_trip::<16>("2.16.840.1.101.3.4.1.2");
    round_trip::<24>("2.16.840.1.101.3.4.1.22");
    round_trip::<32>("2.16.840.1.101.3.4.1.42");
}

#[test]
fn two_encryptions_differ_and_small_buffers_are_refused() {
    let plain = plain();
    let key = PrivateKeyInfo::from_der(&plain).unwrap();
    let pw = password(b"correct horse battery staple");
    let mut rng = DefaultRNG::default();
    let encrypt = |rng: &mut DefaultRNG, out: &mut [u8]| {
        let mut scratch = [0u8; 160];
        let encryptor =
            PBES2Encryptor::<SHA256, 32>::new(&pw, &[7; 16], 100, rng, &mut scratch).unwrap();
        key.encrypt_out(encryptor, out)
    };
    let (mut a, mut b) = ([0u8; 512], [0u8; 512]);
    let len = encrypt(&mut rng, &mut a).unwrap();
    assert_eq!(encrypt(&mut rng, &mut b), Ok(len));
    assert_ne!(a, b, "a fresh IV each time");

    // The result and the working space: one octet short of both is refused and cleared.
    let needed = len + plain.len();
    let mut exact = vec![0xAAu8; needed];
    assert_eq!(encrypt(&mut rng, &mut exact), Ok(len));
    let mut short = vec![0xAAu8; needed - 1];
    assert!(matches!(encrypt(&mut rng, &mut short), Err(PKIXError::ASN1(_))));
    assert!(short.iter().all(|b| *b == 0));

    // A scratch too small for the parameters.
    let mut scratch = [0u8; 40];
    assert!(matches!(
        PBES2Encryptor::<SHA256, 32>::new(&pw, &[7; 16], 100, &mut rng, &mut scratch),
        Err(PKIXError::ASN1(_))
    ));

    // Fewer than MIN_ITERATIONS (100), which the MAC calculators refuse as well.
    let mut scratch = [0u8; 128];
    assert!(matches!(
        PBES2Encryptor::<SHA256, 32>::new(&pw, &[7; 16], 99, &mut rng, &mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    // Zero is fewer, and is refused the same way.
    assert_eq!(
        PBES2Encryptor::<SHA256, 32>::new(&pw, &[7; 16], 0, &mut rng, &mut scratch).err(),
        Some(PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations"))
    );
}

/// The parameters of PBKDF2 in `parameters`.
fn pbkdf2_params<'a>(parameters: &PBES2_params<'a>) -> PBKDF2_params<'a> {
    let Some(AlgorithmParameters::Unknown(kdf)) = &parameters.key_derivation_func.parameters else {
        panic!()
    };
    kdf.decode_as(&Config::DER).unwrap()
}

/// The OpenSSL key's algorithm with one change to PBKDF2's parameters.
fn with_kdf(change: impl FnOnce(&mut PBKDF2_params<'_>)) -> Result<usize, PKIXError> {
    with_parameters(|p, encoded| {
        let mut kdf = pbkdf2_params(p);
        change(&mut kdf);
        let len = encode_to_slice(&kdf, &mut *encoded).unwrap().len();
        let encoded: &[u8] = encoded;
        p.key_derivation_func.parameters = Some(AlgorithmParameters::Unknown(
            bouncycastle_pkix::asn1::Any::from_der(&encoded[..len]).unwrap(),
        ));
    })
}

/// The OpenSSL key's algorithm with one change to its parameters, which has a buffer to
/// encode a part of them into.
fn with_parameters(
    change: impl for<'p> FnOnce(&mut PBES2_params<'p>, &'p mut [u8; 96]),
) -> Result<usize, PKIXError> {
    let mut part = [0u8; 96];
    let der = pem::parse(OPENSSL_ENCRYPTED.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let Some(AlgorithmParameters::Unknown(parameters)) = &encrypted.encryption_algorithm.parameters
    else {
        panic!()
    };
    let mut parameters: PBES2_params<'_> = parameters.decode_as(&Config::DER).unwrap();
    change(&mut parameters, &mut part);
    let mut encoded = [0u8; 160];
    let encoded = encode_to_slice(&parameters, &mut encoded).unwrap();
    let algorithm = AlgorithmIdentifier {
        algorithm: ID_PBES2,
        parameters: Some(AlgorithmParameters::Unknown(
            bouncycastle_pkix::asn1::Any::from_der(encoded).unwrap(),
        )),
    };
    let changed = EncryptedPrivateKeyInfo {
        encryption_algorithm: algorithm,
        encrypted_data: encrypted.encrypted_data.clone(),
    };
    let pw = password(b"pw");
    let mut out = [0u8; 256];
    changed.decrypt_out(&PBES2Decryptor::new(&pw), &mut out)
}

/// The same from bc-java under the password "pässwörd", of which it takes the low 8 bits of
/// each character where the PRF is HMAC with SHA-1.
const BC_JAVA_SHA1_LATIN: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH6MFUGCSqGSIb3DQEFDTBIMCcGCSqGSIb3DQEFDDAaBBTMVlcTDUBJHq8sv5fj
X2b1Hb2JEQICCAAwHQYJYIZIAWUDBAEqBBB71yy17fbqXedYZByWILmDBIGgWQYh
6TQyrFu//1DFMzVmLL6DVuRcwawoPMYPM8R0uqvaAaSIzAcA35U/tQgyd3kfmGve
/J6cb+tASdzjSFGochl9AIxgfZfavLXBFsNZYPKn7VgocsuarbmnNiUbYiWPe0kj
XmAH+kracD4Euencd64/VIjGPKa9hv9WGLrJCONcKR5hDgo1NkGjimYsE+eDfnrY
bG5eH8rtph2XktUSzA==
-----END ENCRYPTED PRIVATE KEY-----
";

#[test]
fn a_bc_java_password_under_sha1_is_latin_1() {
    let der = pem::parse(BC_JAVA_SHA1_LATIN.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let mut out = [0u8; 256];
    let text = Password::new("pässwörd").unwrap();
    assert!(encrypted.decrypt_out(&PBES2Decryptor::new(&text), &mut out).is_err());
    let latin_1 = password(b"p\xe4ssw\xf6rd");
    let len = encrypted.decrypt_out(&PBES2Decryptor::new(&latin_1), &mut out).unwrap();
    assert!(out[..len].windows(32).any(|w| w == &plain()[36..68]));
}

/// An absent `prf` is HMAC with SHA-1, and it may be named, with NULL parameters or none.
#[test]
fn hmac_with_sha1_is_read() {
    let der = pem::parse(BC_JAVA_SHA1.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let (pw, mut out) = (password(b"pw"), [0u8; 256]);
    let len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out).unwrap();
    PrivateKeyInfo::from_der(&out[..len]).unwrap();
    // bc-java names the curve in the ECPrivateKey as well, so it is the scalar that is compared.
    let scalar = &plain()[36..68];
    assert!(out[..len].windows(32).any(|w| w == scalar));

    let der = pem::parse(OPENSSL_SHA1.as_bytes()).unwrap().decode().unwrap();
    let encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let Some(AlgorithmParameters::Unknown(any)) = &encrypted.encryption_algorithm.parameters else {
        panic!()
    };
    let null = Some(AlgorithmParameters::Null(Default::default()));
    let named = |parameters| Some(AlgorithmIdentifier { algorithm: ID_HMAC_WITH_SHA1, parameters });
    for prf in [None, named(None), named(null)] {
        let mut parameters: PBES2_params<'_> = any.decode_as(&Config::DER).unwrap();
        let mut kdf = pbkdf2_params(&parameters);
        assert!(kdf.prf.is_none());
        kdf.prf = prf.clone();
        let (mut kdf_der, mut pbes2_der) = ([0u8; 96], [0u8; 160]);
        let kdf_der = encode_to_slice(&kdf, &mut kdf_der).unwrap();
        parameters.key_derivation_func.parameters = Some(AlgorithmParameters::Unknown(
            bouncycastle_pkix::asn1::Any::from_der(kdf_der).unwrap(),
        ));
        let pbes2_der = encode_to_slice(&parameters, &mut pbes2_der).unwrap();
        let encrypted = EncryptedPrivateKeyInfo {
            encryption_algorithm: AlgorithmIdentifier {
                algorithm: ID_PBES2,
                parameters: Some(AlgorithmParameters::Unknown(
                    bouncycastle_pkix::asn1::Any::from_der(pbes2_der).unwrap(),
                )),
            },
            encrypted_data: encrypted.encrypted_data.clone(),
        };
        let len = encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out);
        assert_eq!(len, Ok(138), "{prf:?}");
        assert_eq!(out[..138], plain());
        let limited = PBES2Decryptor::new(&pw).with_max_iterations(2047);
        assert_eq!(encrypted.decrypt_out(&limited, &mut out), Err(PKIXError::NotAcceptedByPolicy));
    }
}

#[test]
fn parameters_a_decryptor_refuses() {
    use bouncycastle_pkix::asn1::oid;
    assert_eq!(with_parameters(|_, _| ()), Ok(138));
    let mismatch = Err(PKIXError::AlgorithmMismatch);
    // A keyLength that is not the cipher's; an absent one is the cipher's.
    assert_eq!(with_kdf(|kdf| kdf.key_length = Some(16)), mismatch);
    assert_eq!(with_kdf(|kdf| kdf.key_length = None), Ok(138));
    // HMAC with SHA-1 by name has no parameters, or NULL.
    let sha1 = |parameters| AlgorithmIdentifier { algorithm: ID_HMAC_WITH_SHA1, parameters };
    let curve = AlgorithmParameters::OID(oid!("1.2.840.10045.3.1.7"));
    assert_eq!(with_kdf(|kdf| kdf.prf = Some(sha1(Some(curve)))), mismatch);
    // HMAC with MD5.
    let md5 = AlgorithmIdentifier::new(oid!("1.3.6.1.5.5.8.1.1"));
    assert_eq!(with_kdf(|kdf| kdf.prf = Some(md5)), mismatch);
    // Another KDF, another cipher (AES-256 in CFB), another scheme altogether.
    assert_eq!(
        with_parameters(|p, _| p.key_derivation_func.algorithm = oid!("1.2.840.113549.1.5.99")),
        mismatch
    );
    assert_eq!(
        with_parameters(|p, _| p.encryption_scheme.algorithm = oid!("2.16.840.1.101.3.4.1.44")),
        mismatch
    );
    // Another count derives another key: a padding failure (or, rarely, garbage).
    let result = with_kdf(|kdf| kdf.iteration_count = 2047);
    assert!(matches!(result, Err(PKIXError::Cipher(_)) | Ok(_)));

    let der = pem::parse(OPENSSL_ENCRYPTED.as_bytes()).unwrap().decode().unwrap();
    let mut encrypted = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    encrypted.encryption_algorithm.algorithm = oid!("1.2.840.113549.1.5.3");
    let pw = password(b"pw");
    let mut out = [0u8; 256];
    assert_eq!(encrypted.decrypt_out(&PBES2Decryptor::new(&pw), &mut out), mismatch);
}
