//! The password minimum of `bouncycastle-digest`'s `fips` feature as `bouncycastle-pkix` meets
//! it, which has no `fips` feature and is built over the digest crate with it here: what
//! exists under a password of fewer than 14 octets is still decrypted and verified, nothing new
//! is protected under one, and a password of 14 octets does both.
//!
//! The fixtures are those of `pkix`'s own tests: OpenSSL's `EncryptedPrivateKeyInfo` under
//! PBKDF2 and under scrypt (password "pw"), its CMS password recipient and the hand-assembled
//! AES key wrap one (password "secret"), RFC 9879 Appendix A.1's PKCS #12 file under
//! PBMAC1 (password "1234"), OpenSSL's PKCS #12 files under the MAC of RFC 7292 (password "pw")
//! and the known answer of `id-PasswordBasedMac` (password "password").
//!
//! The two MACs that are not PBKDF2's, `id-PasswordBasedMac` and RFC 7292's, are held to the
//! same minimum when they are computed, through `bouncycastle_digest::pbkdf2::admit_password`.

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::cms::{CMSError, ContentInfo};
use bouncycastle_pkix::operator::mac::{
    MACCalculator, MACVerifierProvider, PBMAC1Calculator, PasswordBasedMACCalculator,
    PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::pbe::{
    PBES2Decryptor, PBES2Encryptor, PBES2ScryptEncryptor, PBKDF2_AESKeyWrapper,
    PBKDF2_PWRI_KEKKeyWrapper, PBKDF2KeyUnwrapper,
};
use bouncycastle_pkix::operator::{ContentVerifier, Password, PasswordEncryptor};
use bouncycastle_pkix::pem;
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_pkix::pkcs12::{
    BagAttributes, BagValue, PFX, PFXBuilder, PKCS12_MAC, PKCS12_PBMAC1, PKCS12Error,
    PKCS12Password, SafeContents, SafeContentsBuilder, SafeContentsInfo,
};
use bouncycastle_rng::DefaultRNG;

/// `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 2048`, password "pw", of
/// [`PLAIN`].
const OPENSSL_PBKDF2: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAjA7c1sqZ4QBAICCAAw
DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEF5JroNeBkYIB0yh1aPOv2EEgZD0
aEyuWI3nzSrnhcNuQA0t4Gw4CucuAKNw4m4WtQah1EDatkjV06jq9Est+is9fVp5
JczYZmrMf+9MqiT1iu+Bi/6JvoXdyDeI0VSs470bklYXmdXyMiQHYRi0si6tRsLD
AIGJYKPTF6yNdCnAJ73GWtateyCCc9dkBleeRxm3OhrKB9kM7KT+64uQIUOrvR0=
-----END ENCRYPTED PRIVATE KEY-----
";

/// `openssl pkcs8 -topk8 -scrypt -scrypt_N 1024 -scrypt_r 8 -scrypt_p 2`, password "pw", of
/// [`PLAIN`].
const OPENSSL_SCRYPT: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHsMFcGCSqGSIb3DQEFDTBKMCkGCSsGAQQB2kcECzAcBBC3ugzYNaVPTmwK+uXv
7mkAAgIEAAIBCAIBAjAdBglghkgBZQMEASoEEPV9OJNdIDMN2AANcAWgoXAEgZAM
vts0ayFOfjLszI4reXKK8Yo4ieoR74LqQBi4nDH+NgLlt+vzl3FTUtHdUz0nYrWg
wMrmFtMtVaGpfGrfZIEuQxEX1MmTtTxhlIykLvU4AdiWgagirGBjmtcWzyIm2mXC
c0Q5xBjlQxZTeR/6nUWzwUzHyh5RSAXq+jl85699aQOzRtqyUxU1qazq1+RLZUQ=
-----END ENCRYPTED PRIVATE KEY-----
";

const PLAIN: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

/// `openssl cms -encrypt -aes-128-cbc -pwri_password secret` over [`CONTENT`]: `id-alg-PWRI-KEK`.
const OPENSSL_PWRI_KEK: &str = concat!(
    "3081e606092a864886f70d010703a081d83081d50201033172a370020100a01b06092a864886f70d01050c30",
    "0e0408f0373eee5843a9bf02020800302c060b2a864886f70d0109100309301d060960864801650304010204",
    "1022c9435b1b7d264fb11c3368fc409a3304206b4821bf9f33dba41d8f9a885bbb007135a23a3ab538e86307",
    "3517c137b1d315305c06092a864886f70d010701301d060960864801650304010204105340850257867c0574",
    "85471fd204f75c803095b83e93041a09e5b2b2e570fd770f8aa498a49cc88c575d9fdee6d51c9024529804b6",
    "8e66cb60af8855d0e93c5a97a8",
);

/// The same content for a password recipient under the AES key wrap, its key from PBKDF2 with
/// HMAC with SHA-256 and "secret".
const KEY_WRAP: &str = concat!(
    "3081cb06092a864886f70d010703a081bd3081ba0201033157a355020100a02906092a864886f70d01050c30",
    "1c0408000102030405060702020800300c06082a864886f70d02090500300b06096086480165030401050418",
    "2b2b3566fe0779c9f0affbaa2454eb765f88da572b33fa86305c06092a864886f70d010701301d0609608648",
    "0165030401020410202122232425262728292a2b2c2d2e2f8030a8f08eb8350164b0c4b369dcda57ca03831a",
    "1027d481189a873cb3d51d10e4986f02de96a7ef8c92e56638409559bf1f",
);

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// A password of the minimum length, and the longest one under it.
const FOURTEEN: &[u8] = b"a password: 14";
const THIRTEEN: &[u8] = b"a password 13";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn password(text: &[u8]) -> Password {
    Password::from_bytes(text).unwrap()
}

/// Whether `result` is the refusal of a password under the minimum.
fn refused<T>(result: Result<T, PKIXError>) -> bool {
    matches!(
        result,
        Err(PKIXError::KDF(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))))
    )
}

fn decrypted(encrypted: &[u8], pw: &[u8]) -> Result<Vec<u8>, PKIXError> {
    let encrypted = EncryptedPrivateKeyInfo::from_der(encrypted)?;
    let mut out = [0u8; 256];
    let len = encrypted.decrypt_out(&PBES2Decryptor::new(&password(pw)), &mut out)?;
    Ok(out[..len].to_vec())
}

fn encrypted<'s>(encryptor: impl PasswordEncryptor<'s>) -> Vec<u8> {
    let plain = hex(PLAIN);
    let mut out = [0u8; 512];
    let len = PrivateKeyInfo::from_der(&plain).unwrap().encrypt_out(encryptor, &mut out).unwrap();
    out[..len].to_vec()
}

#[test]
fn the_lengths() {
    assert_eq!((THIRTEEN.len(), FOURTEEN.len()), (13, 14));
}

/// PBES2 under PBKDF2: a key under "pw" decrypts; an encryptor refuses "pw" and 13 octets,
/// and what it encrypts under 14 decrypts.
#[test]
fn pbes2_under_pbkdf2_reads_a_short_password_and_protects_under_none() {
    let der = pem::parse(OPENSSL_PBKDF2.as_bytes()).unwrap().decode().unwrap();
    assert_eq!(decrypted(&der, b"pw").unwrap(), hex(PLAIN));
    assert!(matches!(decrypted(&der, b"pW"), Err(PKIXError::Cipher(_))));

    let mut rng = DefaultRNG::default();
    for short in [&b"pw"[..], THIRTEEN] {
        let mut scratch = [0u8; 160];
        let pw = password(short);
        assert!(refused(PBES2Encryptor::<SHA256, 32>::new(
            &pw, &[7; 16], 1000, &mut rng, &mut scratch
        )));
        assert!(refused(PBES2Encryptor::<SHA256, 32>::new_kwp(&pw, &[7; 16], 1000, &mut scratch)));
    }
    let mut scratch = [0u8; 160];
    let pw = password(FOURTEEN);
    let encryptor =
        PBES2Encryptor::<SHA256, 32>::new(&pw, &[7; 16], 1000, &mut rng, &mut scratch).unwrap();
    assert_eq!(decrypted(&encrypted(encryptor), FOURTEEN).unwrap(), hex(PLAIN));
}

/// The same under scrypt, in memory that is allocated and in memory that is lent.
#[test]
fn pbes2_under_scrypt_reads_a_short_password_and_protects_under_none() {
    let der = pem::parse(OPENSSL_SCRYPT.as_bytes()).unwrap().decode().unwrap();
    assert_eq!(decrypted(&der, b"pw").unwrap(), hex(PLAIN));
    let encrypted_key = EncryptedPrivateKeyInfo::from_der(&der).unwrap();
    let mut memory = vec![0u8; 128 * 8 * (1024 + 2 + 1)];
    let mut out = [0u8; 256];
    let pw = password(b"pw");
    let lent = PBES2Decryptor::new(&pw).with_scrypt_memory(&mut memory);
    let len = encrypted_key.decrypt_out(&lent, &mut out).unwrap();
    assert_eq!(out[..len], hex(PLAIN));

    let mut rng = DefaultRNG::default();
    let params = ScryptParams::new(10, 8, 2).unwrap();
    let mut work = vec![0u8; params.work_len()];
    for short in [&b"pw"[..], THIRTEEN] {
        let (mut scratch, mut vec) = ([0u8; 160], Vec::new());
        let pw = password(short);
        assert!(refused(PBES2ScryptEncryptor::<32>::new(
            &pw, &[7; 16], params, &mut work, &mut rng, &mut scratch
        )));
        assert!(refused(PBES2ScryptEncryptor::<32>::new_vec_backed(
            &pw, &[7; 16], params, &mut rng, &mut vec
        )));
    }
    let mut scratch = Vec::new();
    let pw = password(FOURTEEN);
    let encryptor =
        PBES2ScryptEncryptor::<32>::new_vec_backed(&pw, &[7; 16], params, &mut rng, &mut scratch)
            .unwrap();
    assert_eq!(decrypted(&encrypted(encryptor), FOURTEEN).unwrap(), hex(PLAIN));
}

fn opened(message: &str, pw: &[u8]) -> Result<Vec<u8>, CMSError> {
    let message = hex(message);
    let mut scratch = [0u8; 512];
    let info = ContentInfo::from_ber(&message, &mut scratch)?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.password_recipients().next().expect("a password recipient")?;
    let pw = password(pw);
    let mut out = vec![0u8; message.len()];
    let len = enveloped.decrypt_out(&recipient, &PBKDF2KeyUnwrapper::new(&pw), &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// A CMS password recipient of each form: a message under "secret" opens; a wrapper refuses
/// "secret" and 13 octets, and is made under 14.
#[test]
fn a_cms_password_recipient_reads_a_short_password_and_protects_under_none() {
    for message in [OPENSSL_PWRI_KEK, KEY_WRAP] {
        assert_eq!(opened(message, b"secret").unwrap(), CONTENT);
        assert!(opened(message, b"Secret").is_err());
    }
    for short in [&b"secret"[..], THIRTEEN] {
        let pw = password(short);
        let mut scratch = [0u8; 128];
        assert!(refused(PBKDF2_AESKeyWrapper::<SHA256, 16>::new(
            &pw, &[7; 16], 1000, &mut scratch
        )));
        assert!(refused(PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(
            &pw, &[7; 16], 1000, &mut scratch
        )));
    }
    let pw = password(FOURTEEN);
    let mut scratch = [0u8; 128];
    PBKDF2_AESKeyWrapper::<SHA256, 16>::new(&pw, &[7; 16], 1000, &mut scratch).unwrap();
    PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(&pw, &[7; 16], 1000, &mut scratch).unwrap();
}

/// PBMAC1, alone and as a PKCS #12 file's: RFC 9879's file verifies under "1234"; a calculator
/// refuses "1234" and 13 octets, and what it gives under 14 verifies.
#[test]
fn pbmac1_verifies_under_a_short_password_and_is_computed_under_none() {
    let der = include_bytes!("../../../pkix/tests/pkcs12_data/rfc9879_a1.p12");
    let pfx = PFX::from_ber(der, &mut []).unwrap();
    pfx.verify_mac(&PKCS12Password::new("1234").unwrap()).unwrap();
    assert!(pfx.verify_mac(&PKCS12Password::new("1235").unwrap()).is_err());

    for short in ["1234", "a password 13"] {
        let mut scratch = [0u8; 128];
        let pw = password(short.as_bytes());
        assert!(refused(
            PBMAC1Calculator::<SHA256>::new(&pw, &[7; 16], 1000, &mut scratch).map(|_| ())
        ));
        let pw = PKCS12Password::new(short).unwrap();
        let made = PKCS12_PBMAC1::<SHA256>::new(&pw, &[7; 16], 1000, &mut scratch).map(|_| ());
        let Err(PKCS12Error::PKIX(e)) = made else { panic!("{made:?}") };
        assert!(refused::<()>(Err(e)));
    }

    let pw = password(FOURTEEN);
    let mut scratch = [0u8; 128];
    let mut calculator =
        PBMAC1Calculator::<SHA256>::new(&pw, &[7; 16], 1000, &mut scratch).unwrap();
    let algorithm = calculator.algorithm_identifier();
    calculator.do_update(b"to be authenticated");
    let mut mac = [0u8; 32];
    assert_eq!(calculator.do_final_out(&mut mac).unwrap(), 32);
    let provider = PasswordMACVerifierProvider::new(&pw);
    let mut verifier = provider.verifier(&algorithm, &mac).unwrap();
    verifier.do_update(b"to be authenticated");
    verifier.do_verify_final().unwrap();
    let mut scratch = [0u8; 128];
    PKCS12_PBMAC1::<SHA256>::new(
        &PKCS12Password::new("a password: 14").unwrap(),
        &[7; 16],
        1000,
        &mut scratch,
    )
    .unwrap();
}

fn verified(
    pw: &Password,
    algorithm: &bouncycastle_pkix::x509::AlgorithmIdentifier<'_>,
    mac: &[u8],
) -> Result<(), PKIXError> {
    let provider = PasswordMACVerifierProvider::new(pw);
    let mut verifier = provider.verifier(algorithm, mac)?;
    verifier.do_update(b"to be authenticated");
    verifier.do_verify_final()
}

/// `id-PasswordBasedMac` (RFC 4211 Section 4.4): the known answer of `pkix`'s
/// `operator_password` tests under "password" verifies; a calculator refuses "password" and 13
/// octets, and what it gives under 14 verifies.
#[test]
fn password_based_mac_verifies_under_a_short_password_and_is_computed_under_none() {
    // HMAC with SHA-256 of the message under SHA-256 applied 100 times to "password" and
    // sixteen octets of 7.
    const MAC: [u8; 32] = [
        0xAA, 0x75, 0x6D, 0x9C, 0xBC, 0x9B, 0xBB, 0x10, 0x32, 0x4E, 0x2C, 0x85, 0x77, 0xD5, 0x6B,
        0x3A, 0x2C, 0x48, 0x24, 0x29, 0x37, 0x8E, 0x60, 0x2E, 0x3E, 0xFF, 0x37, 0xF4, 0x93, 0xAA,
        0xBC, 0x7D,
    ];
    let long = password(FOURTEEN);
    let mut scratch = [0u8; 128];
    let mut calculator =
        PasswordBasedMACCalculator::<SHA256>::new(&long, &[7; 16], 100, &mut scratch).unwrap();
    let algorithm = calculator.algorithm_identifier();
    calculator.do_update(b"to be authenticated");
    let mut mac = [0u8; 32];
    assert_eq!(calculator.do_final_out(&mut mac).unwrap(), 32);
    assert_eq!(verified(&long, &algorithm, &mac), Ok(()));
    assert_ne!(mac, MAC);

    assert_eq!(verified(&password(b"password"), &algorithm, &MAC), Ok(()));
    assert!(matches!(verified(&password(b"passwore"), &algorithm, &MAC), Err(PKIXError::MAC(_))));
    // A verifier takes 13 octets too, and finds the MAC to be another password's.
    assert!(matches!(verified(&password(THIRTEEN), &algorithm, &mac), Err(PKIXError::MAC(_))));

    for short in [&b""[..], b"password", THIRTEEN] {
        let pw = password(short);
        let (mut scratch, mut vec) = ([0u8; 128], Vec::new());
        assert!(refused(
            PasswordBasedMACCalculator::<SHA256>::new(&pw, &[7; 16], 100, &mut scratch).map(|_| ())
        ));
        assert!(refused(
            PasswordBasedMACCalculator::<SHA256>::new_vec_backed(&pw, &[7; 16], 100, &mut vec)
                .map(|_| ())
        ));
    }
}

/// Whether `made` is the refusal of a password under the minimum, as the PKCS #12 module
/// reports an operator's.
fn pkcs12_refused<T>(made: Result<T, PKCS12Error>) -> bool {
    match made {
        Err(PKCS12Error::PKIX(e)) => refused::<()>(Err(e)),
        _ => false,
    }
}

/// The MAC of RFC 7292, keyed by Appendix B's derivation: OpenSSL's files under "pw" verify,
/// over SHA-256 and over SHA-1, and the second, whose parts are under
/// `pbeWithSHAAnd3-KeyTripleDES-CBC` and the same derivation, is decrypted; a calculator
/// refuses "pw" and 13 octets, and the file it writes under 14 verifies.
#[test]
fn the_pkcs12_mac_verifies_under_a_short_password_and_is_computed_under_none() {
    let pw = PKCS12Password::new("pw").unwrap();
    let default = include_bytes!("../../../pkix/tests/pkcs12_data/openssl_default.p12");
    let pfx = PFX::from_ber(default, &mut []).unwrap();
    pfx.verify_mac(&pw).unwrap();
    assert!(pfx.verify_mac(&PKCS12Password::new("pW").unwrap()).is_err());

    let legacy = include_bytes!("../../../pkix/tests/pkcs12_data/openssl_legacy.p12");
    let pfx = PFX::from_ber(legacy, &mut []).unwrap();
    pfx.verify_mac(&pw).unwrap();
    let (mut encrypted_parts, mut keys) = (0, 0);
    for info in pfx.authenticated_safe().unwrap().iter() {
        let mut opened = vec![0u8; legacy.len()];
        let safe = match info.unwrap() {
            SafeContentsInfo::Plain(safe) => safe,
            SafeContentsInfo::Encrypted(encrypted) => {
                encrypted_parts += 1;
                let len =
                    SafeContents::decrypt_out(&encrypted, &pw.decryptor(), &mut opened).unwrap();
                SafeContents::from_ber(&opened[..len], &mut []).unwrap()
            }
            SafeContentsInfo::Other(info) => panic!("{info:?}"),
        };
        for bag in safe.iter() {
            if let BagValue::ShroudedKey(encrypted) = bag.unwrap().value().unwrap() {
                let mut out = [0u8; 512];
                let len = encrypted.decrypt_out(&pw.decryptor(), &mut out).unwrap();
                PrivateKeyInfo::from_der(&out[..len]).unwrap();
                keys += 1;
            }
        }
    }
    assert_eq!((encrypted_parts, keys), (1, 1));

    // The minimum is of the password's octets of UTF-8, as PBMAC1's is: "pässwörd" is 10 of
    // those, and 18 as the BMPString the derivation takes.
    for short in ["", "pw", "a password 13", "p\u{E4}ssw\u{F6}rd"] {
        let short = PKCS12Password::new(short).unwrap();
        assert!(pkcs12_refused(PKCS12_MAC::<SHA256>::new(&short, &[7; 16], 1000)));
    }

    let fourteen = PKCS12Password::new("a password: 14").unwrap();
    let (mut safe, mut scratch) = (Vec::new(), Vec::new());
    let safe = SafeContentsBuilder::new_vec_backed(&mut safe)
        .with_secret(
            bouncycastle_pkix::cms::oid::ID_DATA,
            &[0x04, 0x02, 0xAB, 0xCD],
            &BagAttributes::none(),
        )
        .finish()
        .unwrap();
    let mac = PKCS12_MAC::<SHA256>::new(&fourteen, &[7; 16], 1000).unwrap();
    let der =
        PFXBuilder::new_vec_backed(&mut scratch).with_safe_contents(safe).finish(mac).unwrap();
    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    pfx.verify_mac(&fourteen).unwrap();
    // 13 octets verify nothing, and are not refused as a password.
    let thirteen = PKCS12Password::new("a password 13").unwrap();
    assert_eq!(
        pfx.verify_mac(&thirteen).unwrap_err(),
        PKCS12Error::PKIX(PKIXError::MAC(bouncycastle_core::errors::MACError::VerificationFailed))
    );
}
