//! CMS enveloped-data with an RSAES-OAEP key-transport recipient (RFC 3560): messages
//! OpenSSL 3.0 wrote to a test certificate open, messages built here open here and with
//! OpenSSL, and what must be refused is.
//!
//! The OpenSSL messages are from `openssl cms -encrypt -binary -recip rsa.pem -keyopt
//! rsa_padding_mode:oaep` over [`CONTENT`], with `-keyopt rsa_oaep_md:..` and
//! `rsa_mgf1_md:..` as each constant says.
#![cfg(all(feature = "aes", feature = "rsa"))]

use super::scratch_common;

use std::process::Command;

use bouncycastle_core::errors::{KeyMaterialError, KeyTransportError, SymmetricCipherError};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_modexp::rsa::{RSA2048, RSA3072, RSAKEMPrivateKey, RSAKEMPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Asn1, Config, Error, ErrorKind, Int, decode_from_slice};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder, RecipientInfo,
    SignerIdentifier,
};
use bouncycastle_pkix::operator::aes::{AES_GCMOutputEncryptor, AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::rsa_oaep::{
    KeyTransportPrivateKey, OAEPHashAlgorithm, RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper,
    RSA_OAEPParameters, RSA_OAEPPolicy,
};
use bouncycastle_pkix::operator::{KeyUnwrapper, KeyWrapper, oid as operator_oid};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate, oid};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// The recipient's certificate: an RSA-2048 key under `rsaEncryption`.
const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIDEzCCAfugAwIBAgIUUnhrCkN/cVZtQX1MobciIdJy9ZQwDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOT0FFUCByZWNpcGllbnQwHhcNMjYxMjEwMTQyNzEzWhcN
MzYxMjA3MTQyNzEzWjAZMRcwFQYDVQQDDA5PQUVQIHJlY2lwaWVudDCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAMwwqAj1I5FMzz1JyDtsoC1f9q6zOLgB
PxA6IWV8EHNzlAk2Ti0W7LrlGPN6s70bMr/tHkGAyDYxG0VCamE/PRrNmOR3HRhT
A6vfUQtpPwmLOa4Axx0cV6VDae4TXJTRr+vrlMUkIl8vJ1QSZVRkqaFaNliR11Dy
ezjJcCATFhyTuhphX4qaQXz+kgTF9jppRNwpX1yC2g3ACLHgJa2t0tYao4jtpXV8
W1LlisbeDlnaPXzM4q6lgQVeEWmPvuly+FyRKjbScruhFBoopHEtoJjwx+cWnygD
Rpqjcl2CMKO2TrnBVhvwHFAPKoXq3yWcKSMTq9L7flVxHMNF12u3pmcCAwEAAaNT
MFEwHQYDVR0OBBYEFIiqe6LNvYj09G77fUYHIcLdHq70MB8GA1UdIwQYMBaAFIiq
e6LNvYj09G77fUYHIcLdHq70MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL
BQADggEBALy/5tXMJ8uIkZ8/OiQCpIpG9yaclyhv1m8TbTvm+aR1LgX+5AOrA/tt
cn9ldNtOn0QErSYVm6LxfSiJ5PLhJtKK5W5lp/MeWja/SmakPvZJ/dsdTUOna5Ad
Axy+UWFTNAuB0jvjGWEPjjKoCNlPuwRSJgeoAauLbz0L+b4cemasAbxLxyhBjbVF
YSHBoSwexNVhfmGNetynhofE3LY4S+/s6wiSGQaQHU3rZNByuj1Q/toLYT+Lq0fQ
eL8LPH2CaVWrtszGjjNKhBu2QhmOXfxX5FnbtMChVgbpCu14wqX2LItCTrvwvqT3
yZP9sEPRcthtqTYRHaDjdKrBOFT8U/8=
-----END CERTIFICATE-----
";

/// The recipient's private key, made for this test and used for nothing else.
const PRIVATE_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDMMKgI9SORTM89
Scg7bKAtX/auszi4AT8QOiFlfBBzc5QJNk4tFuy65RjzerO9GzK/7R5BgMg2MRtF
QmphPz0azZjkdx0YUwOr31ELaT8JizmuAMcdHFelQ2nuE1yU0a/r65TFJCJfLydU
EmVUZKmhWjZYkddQ8ns4yXAgExYck7oaYV+KmkF8/pIExfY6aUTcKV9cgtoNwAix
4CWtrdLWGqOI7aV1fFtS5YrG3g5Z2j18zOKupYEFXhFpj77pcvhckSo20nK7oRQa
KKRxLaCY8MfnFp8oA0aao3JdgjCjtk65wVYb8BxQDyqF6t8lnCkjE6vS+35VcRzD
Rddrt6ZnAgMBAAECggEAAzY1VJRHJcorRY/AO4hI4BevBUIk4dz7J84cHg+wXBfr
FGpSpKBOOWgzHAqMvaxbTv/WMv7zCbaQLhgr4eKhJTFSimm861ff23Kc8c88X+gi
BoNVFJno/Ny3ScKI+UQg77lI0u2gzlEXe1m/CEhCSn2qFBiRoUzcpe+iIEBCwj0O
BUNV8FFPDWD4xCr+O6tUtQpgRszcguVy/ZZ6ccncbvywNSJhc2fKqXjd+UwOd2i/
SYNtYy1c+YpVYoUmSVuDRosV3kCDbX3X1cCpfg2kXZ3rJnzMG3RHszud42Z+3SXd
EW47dF8JJqaYc1TexAB2/wkwbNZjll+8nZnF0yMrUQKBgQD3W877EYhFTtyP+mdH
3KejfsefvoKcKmWfqjfti2PCONxrXSci81se3Al7O/IfUmSfJfNS+kNFNWxKkjv7
GzZeSzEQyn+9M3EIE9BOTIiRLF6uoSglEwOhTxK/sdAaTzsvCaSIpZzmM2iGiadu
6DM5Av53aHPcMK0WUjfrSZWeHwKBgQDTUsfGCroTlSZO7w4P6fKEXp84RDh2COtp
U4083M/iSfFM51YAFmyGD2ZaAPiP7uDJH2hERPXTBI3ZHvIQA/dUbF587G3M5M71
6IkVfiDW6QhsbGYkvli0OJMTJ+xJMcf1vbJU4v7CxOWssgaXFs1/N3AiqaxgrdN2
h+t4LldeuQKBgGYTr/2yBX88hQ6xcg+YwmFY/z4v2yxg3qEeGIhhvmA3INb5kR3+
OTsp6Iu/eDJuyPFYMuqqNjqISlEXucLtPul4tB3Owxor8Vg4/Pxi3vSxz7zW6n8q
MpRN0lnjIhLJYY4Ot6RgW7gvvNHQWpUNI55CWwqhwzY5rCQK9+KT8jdXAoGBALiO
j1Jyg9geZnqBZPKZCuh4Cu4FBppvZ8lw4uTIo/WpRkg3sXAaJWVfhbANMQfjRAXi
nBkjcN1+GLQKxrUeAZ+FlW/cvHg5TFaPY0mWAfAvTOAEO6DTbHzY+/m64C18gHop
1dk09fH8K+oLAJ5rl8UHEbP0I0u8A/Z89jTbpAphAoGBAJSKjtmPnEervPwTuzxD
R0gLtM/IfRsrPpA7X5zCuyOmC6vbBFQY5taA/LdjxH8Z1nwDlBt0Lz7bSaZ/I8cp
m7zLRu+U5mE/Con6qqiA5CIPMtahZtOCyadAg/mPz7AuSFPen7Kcl2EpGKj/QbWk
VmCrw9yXQ6cP04WYO6iI2nvr
-----END PRIVATE KEY-----
";

/// AES-128-CBC content, the key under OAEP with SHA-256 and MGF1 with SHA-256.
const OPENSSL_SHA256: &str = "\
-----BEGIN CMS-----
MIIB8AYJKoZIhvcNAQcDoIIB4TCCAd0CAQAxggF4MIIBdAIBADAxMBkxFzAVBgNV
BAMMDk9BRVAgcmVjaXBpZW50AhRSeGsKQ39xVm1BfUyhtyIh0nL1lDA4BgkqhkiG
9w0BAQcwK6ANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDALBglghkgBZQME
AgEEggEAf+qZbBZyUCQikZvDPYdd6sIeU57tlRG8RebSawgEmwr0kAXaExs9l7hT
Fu/+VrxQeZ9nbi0jacVTyWZpFoR4iNvtxvHQmjrZGAeV9SiAbww3H6JDuyIZ4uM6
wECB8jPy784f82ozMuMdqTjRM5O4LfyzTB/MMeH7t9vlIbEWnyozowJfuiUTALE3
wVazKtdKZz14b4BJ3eLrWFNgd4PC68UVsTIEiN6UWFDbdRcKqima/bwjhy4rdhTo
xvjTWuV3RxO++e10/JQ4IVtx6GAGGwhDII9XrEvELCVjtmxQ9FWvAhWJgdbSGPKt
EHcjwQEIgfkPmXKHXwOX6FKayJvEWjBcBgkqhkiG9w0BBwEwHQYJYIZIAWUDBAEC
BBC99k6pEeJFh+1dY+WW849FgDBaYxrLwJ6eTc8FAT0Y9opeo/0QEmaZIS0RCulX
8MW3FOAn4kfMlsOa+/3yosAWplM=
-----END CMS-----
";

/// The defaults, SHA-1 and MGF1 with SHA-1: the parameters are an empty SEQUENCE.
const OPENSSL_SHA1: &str = "\
-----BEGIN CMS-----
MIIBxQYJKoZIhvcNAQcDoIIBtjCCAbICAQAxggFNMIIBSQIBADAxMBkxFzAVBgNV
BAMMDk9BRVAgcmVjaXBpZW50AhRSeGsKQ39xVm1BfUyhtyIh0nL1lDANBgkqhkiG
9w0BAQcwAASCAQAW0iaa5JB32w70qyIKUS/F9TshW6yw8a6VQmqmf4CtbRptloaG
CljqhtlV+lyF5qB3H1F9/kykdaRhv4S7b5TL4I7Acor6IY0WNltfFZvNkyoOuiCb
9twuiW1BlrBiVH4irx1UvEAhxZ+91rOKgwJEEXuIeS5ho5NGvHKfFrvCv8642Xs1
eoJ2CKAQPDji6PWfW61SBS3hLNaaP592b/Fmdk6mT2O/fVxuc5e/qHGNk6Y8lqRS
GbUKL8BWAW3d7m7LVdBXOqQDntzOm+mu0liM7vDKD11oaDwTVriROS6J0br1X1kM
dHth2JWKwMuIZ714qdiITh1V6zsHfA9iqr18MFwGCSqGSIb3DQEHATAdBglghkgB
ZQMEAQIEEBugu1ubgnW3EDPBLKgjn/yAMAJQicPZTvCkJVagaH5+CffCcG3A3wty
FW31Xu4SPCpI995SlAjwQ2mQzIyeT+9wlQ==
-----END CMS-----
";

/// AES-256-CBC content, the key under OAEP with SHA-384 and MGF1 with SHA-256.
const OPENSSL_SHA384_MGF1_SHA256: &str = "\
-----BEGIN CMS-----
MIIB8AYJKoZIhvcNAQcDoIIB4TCCAd0CAQAxggF4MIIBdAIBADAxMBkxFzAVBgNV
BAMMDk9BRVAgcmVjaXBpZW50AhRSeGsKQ39xVm1BfUyhtyIh0nL1lDA4BgkqhkiG
9w0BAQcwK6ANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQME
AgEEggEAr14E7nH+LjlQEzd/nX0TjlFZELNR49ktEaFMsnzaTJH673eD/yuVbbzM
eRBaiviMFw/967TTpdZcVpRzJkY4E/sMQmznW3e5y2QiNBLHv7t7UQof0GqaTnCX
tScVVmfI8urXLCiQ2/deqBzhoMRhnGk5tTTQNzAX6zf7Ja/MiHKu2enbW68RxL4c
BQj/tgGwkNzVPHfQ7pnG1GMW3sg1LDeYpnQWGJWPNa8chWfUqwZ7CSu9MDegcKEb
vLMY6w//j9pIrajyHUwsWccXH50mLakJO4c/LI/JmrUsUzyz/q7xPk7/lVpsuf/w
HgoXPzGczmIWJHMtcUiSwrpidtsITTBcBgkqhkiG9w0BBwEwHQYJYIZIAWUDBAEq
BBAgv0DLx/wqsahFhqeITnf9gDAKajBRuMTR5v5aqBRrhfixWYywR2TIcJt9H8ba
6nEpMlbeab4ckEmA2OHKkM1psHQ=
-----END CMS-----
";

/// Authenticated-enveloped-data, `-aes-256-gcm`, the key under OAEP with SHA-256.
const OPENSSL_GCM256: &str = "\
-----BEGIN CMS-----
MIICAQYLKoZIhvcNAQkQARegggHwMIIB7AIBADGCAXgwggF0AgEAMDEwGTEXMBUG
A1UEAwwOT0FFUCByZWNpcGllbnQCFFJ4awpDf3FWbUF9TKG3IiHScvWUMDgGCSqG
SIb3DQEBBzAroA0wCwYJYIZIAWUDBAIBoRowGAYJKoZIhvcNAQEIMAsGCWCGSAFl
AwQCAQSCAQCa5JculUll+4Bjq4hcx9NM9wUDwwbQEAf6XeFuVchms5PTmQqWSBX/
8EQYIVPd/AIE2k4l8Jppwoy/TkkoOrYFGdn/6+LXzMV4bgl+TSauiHp48XefU+Lk
V4rNc7bTIxW38cN/KmjcElv4//mwlKD8a5np23AwJyogoAm0ykqoTP2L2hzNHdcy
LxF+d30EH9pq8PmqqmM72gqpvS5QuDxSsgU8AvYJUKHabW7qJs6Dy/siou024eR7
yHZgsU47aNScBtdl7b62WlnaIVlmST5KVFowPRr/eLiErg1Fcfd1OR2Fh1YU8DDA
WlQqwPhlwzJC9gqYhoK7nti2hXIJmChKMFkGCSqGSIb3DQEHATAeBglghkgBZQME
AS4wEQQMLDzlB3jyweOTG2biAgEQgCwAEqhy91d9Uvrtw3rrF3bBKLoXBBXAObgz
B0dxgXooJF/vlij1Qsjefm3RDQQQdC1PRS4h9svNU9wPOF5K1w==
-----END CMS-----
";

/// Authenticated-enveloped-data, `-aes-128-gcm`, the key under OAEP with its defaults.
const OPENSSL_GCM128: &str = "\
-----BEGIN CMS-----
MIIB1gYLKoZIhvcNAQkQARegggHFMIIBwQIBADGCAU0wggFJAgEAMDEwGTEXMBUG
A1UEAwwOT0FFUCByZWNpcGllbnQCFFJ4awpDf3FWbUF9TKG3IiHScvWUMA0GCSqG
SIb3DQEBBzAABIIBAEw7na2FGBuUvmjuvh9VOwtdFyjeGCfZpICi15mqiShDyNmL
Z6XAV/tFyBAJO7Sz23mzYUsBIr5HgVJsE/1WTS+Bip5OBSduNl1AchHi8fQJrPl9
IPkOJgg+PVYGNYi6TSQk+8uuVRx3z9es9CkBnqiXjvP2uSLEOC4uFTSga/YWoAKs
H2jxiPJRlF5aApHGQWYhVyQTOP05cKZOeVzYYAc38/uROK5qpsv2QsGmZn577JZ8
N8i/eOZoj2zPc0C0SB7n5BOlTL76wa2DZ8VNeyy2463aRW3tN7vAUUXItpmVpwGr
3MDheXNSypVTvQHU9Gm8VqCRDHAq96d3RC3MRm4wWQYJKoZIhvcNAQcBMB4GCWCG
SAFlAwQBBjARBAyChNTzh/GVbZTnnigCARCALAukvw4RMSxNJdGz9HbA2tdI/PUD
HXu+WvnUMBLVHj+6ycA49yKxLtP9pv6pBBC/TaZmYLZjybG35zHDgOpi
-----END CMS-----
";

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// `RSAPrivateKey` (RFC 8017 Appendix A.1.2), two-prime.
#[derive(Asn1)]
struct RsaPrivateKey<'a> {
    version: Int<'a>,
    modulus: Int<'a>,
    public_exponent: Int<'a>,
    private_exponent: Int<'a>,
    prime1: Int<'a>,
    prime2: Int<'a>,
    exponent1: Int<'a>,
    exponent2: Int<'a>,
    coefficient: Int<'a>,
}

fn private_key() -> RSAKEMPrivateKey<RSA2048> {
    let pkcs8 = der(PRIVATE_KEY, label::PRIVATE_KEY);
    let info = PrivateKeyInfo::from_der(&pkcs8).unwrap();
    assert_eq!(info.private_key_algorithm.algorithm, oid::RSA_ENCRYPTION);
    let key: RsaPrivateKey<'_> =
        decode_from_slice(info.private_key.as_bytes(), &Config::DER).unwrap();
    let _ = (&key.version, &key.modulus, &key.private_exponent);
    RSAKEMPrivateKey::from_be_crt(
        key.prime1.unsigned_bytes().unwrap(),
        key.prime2.unsigned_bytes().unwrap(),
        key.exponent1.unsigned_bytes().unwrap(),
        key.exponent2.unsigned_bytes().unwrap(),
        key.coefficient.unsigned_bytes().unwrap(),
        key.public_exponent.unsigned_bytes().unwrap(),
    )
    .unwrap()
}

/// Opens `message` as its first recipient with `unwrapper`.
fn open<U: KeyUnwrapper>(message: &[u8], unwrapper: &U) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.recipients().next().unwrap()?;
    let mut out = vec![0u8; message.len()];
    let len = enveloped.decrypt_out(&recipient.clone().into(), unwrapper, &mut out)?;
    out.truncate(len);
    Ok(out)
}

#[test]
fn openssl_messages_open() {
    let sk = private_key();
    let sha256 = der(OPENSSL_SHA256, label::CMS);
    assert_eq!(open(&sha256, &RSA_OAEPKeyUnwrapper::new(&sk)).unwrap(), CONTENT);
    let sha1 = der(OPENSSL_SHA1, label::CMS);
    assert_eq!(open(&sha1, &RSA_OAEPKeyUnwrapper::new(&sk)).unwrap(), CONTENT);
    let mixed = der(OPENSSL_SHA384_MGF1_SHA256, label::CMS);
    let unwrapper = RSA_OAEPKeyUnwrapper::new(&sk);
    assert_eq!(open(&mixed, &unwrapper).unwrap(), CONTENT);

    // The recipient is named by the certificate's issuer and serial number, version 0.
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let info = ContentInfo::from_ber(&sha256, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let RecipientInfo::KeyTrans(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key-transport recipient");
    };
    assert_eq!(recipient.version, 0);
    assert_eq!(recipient.rid, SignerIdentifier::from_certificate(&certificate));
    assert_eq!(recipient.key_encryption_algorithm.algorithm, oid::ID_RSAES_OAEP);

    // An unwrapper whose policy leaves out a hash the message names refuses, before any
    // key work.
    let (sha1_only, sha2) =
        ([operator_oid::ID_SHA1], [operator_oid::ID_SHA256, operator_oid::ID_SHA384]);
    let by_hash = RSA_OAEPKeyUnwrapper::new(&sk).with_policy(RSA_OAEPPolicy::new().hashes(&sha2));
    let by_mgf1 = RSA_OAEPKeyUnwrapper::new(&sk)
        .with_policy(RSA_OAEPPolicy::default().mgf1_hashes(&sha1_only));
    assert_eq!(open(&sha256, &by_hash).unwrap(), CONTENT);
    assert_eq!(open(&mixed, &by_hash).unwrap(), CONTENT);
    assert_eq!(open(&sha1, &by_mgf1).unwrap(), CONTENT);
    for refused in [open(&sha1, &by_hash), open(&sha256, &by_mgf1), open(&mixed, &by_mgf1)] {
        assert_eq!(refused, Err(CMSError::PKIX(PKIXError::NotAcceptedByPolicy)));
    }
}

/// What is not RSAES-OAEP with parameters, MGF1 over one of the five hashes and the empty P
/// is a mismatch; the defaults written out are the defaults.
#[test]
fn identifiers_the_unwrapper_refuses_and_takes() {
    let sk = private_key();
    let unwrapper = RSA_OAEPKeyUnwrapper::new(&sk);
    let message = der(OPENSSL_SHA1, label::CMS);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let RecipientInfo::KeyTrans(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key-transport recipient");
    };
    let wrapped = recipient.encrypted_key.as_bytes();
    let mut out = [0u8; 256];
    let with = |params: &[u8]| {
        let any = bouncycastle_pkix::asn1::Any::from_der(params).unwrap();
        let algorithm = AlgorithmIdentifier {
            algorithm: oid::ID_RSAES_OAEP,
            parameters: Some(AlgorithmParameters::Unknown(any)),
        };
        let mut out = [0u8; 256];
        unwrapper.unwrap_out(&algorithm, wrapped, &mut out)
    };
    let sha1 = [0x30, 0x07, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];
    let mgf1 = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
    let p_specified = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x09];
    let seq = |tag: u8, parts: &[&[u8]]| {
        let body = parts.concat();
        [&[tag, body.len() as u8][..], &body].concat()
    };
    // SEQUENCE { [0] sha1, [1] { id-mgf1, sha1 }, [2] { id-pSpecified, ''H } }.
    let mgf = seq(0x30, &[&mgf1, &sha1]);
    let p_empty = seq(0x30, &[&p_specified, &[0x04, 0x00]]);
    let written_out =
        seq(0x30, &[&seq(0xA0, &[&sha1]), &seq(0xA1, &[&mgf]), &seq(0xA2, &[&p_empty])]);
    assert_eq!(with(&written_out), Ok(16));
    assert_eq!(with(&[0x30, 0x00]), Ok(16));

    let mismatch = Err(PKIXError::AlgorithmMismatch);
    // A P that is not empty, a mask generation function that is not MGF1, and hashes that
    // are not among the five (id-mgf1 standing in for one).
    let p_set = seq(0x30, &[&p_specified, &[0x04, 0x01, 0x00]]);
    assert_eq!(with(&seq(0x30, &[&seq(0xA2, &[&p_set])])), mismatch);
    let not_mgf1 = seq(0x30, &[&p_specified, &sha1]);
    assert_eq!(with(&seq(0x30, &[&seq(0xA1, &[&not_mgf1])])), mismatch);
    let not_a_hash = seq(0x30, &[&mgf1]);
    assert_eq!(with(&seq(0x30, &[&seq(0xA0, &[&not_a_hash])])), mismatch);
    let mgf_not_a_hash = seq(0x30, &[&mgf1, &not_a_hash]);
    assert_eq!(with(&seq(0x30, &[&seq(0xA1, &[&mgf_not_a_hash])])), mismatch);
    // No parameters, and another algorithm.
    let bare = AlgorithmIdentifier::new(oid::ID_RSAES_OAEP);
    assert_eq!(unwrapper.unwrap_out(&bare, wrapped, &mut out), mismatch);
    let other = AlgorithmIdentifier {
        algorithm: oid::RSA_ENCRYPTION,
        parameters: recipient.key_encryption_algorithm.parameters.clone(),
    };
    assert_eq!(unwrapper.unwrap_out(&other, wrapped, &mut out), mismatch);
}

/// A message to the test certificate under `H` and MGF1 with `M`.
fn build<W: KeyWrapper>(certificate: &Certificate<'_>, wrapper: &W) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 1024];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let rid = SignerIdentifier::from_certificate(certificate);
    builder.add_key_trans_recipient(&rid, wrapper, &mut rng).unwrap();
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    message.truncate(len);
    message
}

#[test]
fn messages_built_here_open_here_and_with_openssl() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk: RSAKEMPublicKey<RSA2048> = certificate.public_key().unwrap();
    // The key is of one size.
    assert!(certificate.public_key::<RSAKEMPublicKey<RSA3072>>().is_err());
    let sk = private_key();

    let sha256 = build(&certificate, &RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk));
    let sha1 = build(&certificate, &RSA_OAEPKeyWrapper::<_, SHA1>::new(&pk));
    let mixed = build(&certificate, &RSA_OAEPKeyWrapper::<_, SHA384, SHA256>::new(&pk));
    assert_eq!(open(&sha256, &RSA_OAEPKeyUnwrapper::new(&sk)).unwrap(), CONTENT);
    assert_eq!(open(&sha1, &RSA_OAEPKeyUnwrapper::new(&sk)).unwrap(), CONTENT);
    let unwrapper = RSA_OAEPKeyUnwrapper::new(&sk);
    assert_eq!(open(&mixed, &unwrapper).unwrap(), CONTENT);

    // A ciphertext that is not one for this key is the one error.
    let mut damaged = sha256.clone();
    let info = ContentInfo::from_ber(&sha256, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let RecipientInfo::KeyTrans(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key-transport recipient");
    };
    let encrypted_key = recipient.encrypted_key.as_bytes();
    assert_eq!(encrypted_key.len(), 256);
    let at = sha256.windows(encrypted_key.len()).position(|w| w == encrypted_key).unwrap();
    damaged[at + 100] ^= 1;
    assert_eq!(
        open(&damaged, &RSA_OAEPKeyUnwrapper::new(&sk)),
        Err(CMSError::PKIX(PKIXError::KeyTransport(KeyTransportError::DecryptionFailed)))
    );

    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = scratch_common::ScratchDir::new("bc-cms-oaep");
    std::fs::write(dir.join("rsa.pem"), CERTIFICATE).unwrap();
    std::fs::write(dir.join("rsa.key"), PRIVATE_KEY).unwrap();
    let mut results = Vec::new();
    for (name, message) in [("sha256", &sha256), ("sha1", &sha1), ("mixed", &mixed)] {
        let path = dir.join(name);
        std::fs::write(&path, message).unwrap();
        let decrypted = Command::new("openssl")
            .args(["cms", "-decrypt", "-inform", "DER", "-in"])
            .arg(&path)
            .arg("-recip")
            .arg(dir.join("rsa.pem"))
            .arg("-inkey")
            .arg(dir.join("rsa.key"))
            .output()
            .unwrap();
        results.push((name, decrypted));
    }
    for (name, decrypted) in results {
        assert!(
            decrypted.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&decrypted.stderr)
        );
        assert_eq!(decrypted.stdout, CONTENT, "{name}");
    }
}

/// A `SubjectPublicKeyInfo` whose modulus a small prime divides is no key, of signatures or of
/// key establishment (SP 800-89 Section 5.3.3, test 5): `2^2048 - 1` is of full length, odd and
/// divisible by 3.
#[test]
fn a_modulus_with_a_small_factor_is_refused_at_decode() {
    use bouncycastle_core::errors::SignatureError;
    use bouncycastle_modexp::rsa::RSAPublicKey;
    use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
    use bouncycastle_pkix::asn1::BitString;
    use bouncycastle_pkix::x509::SubjectPublicKeyInfo;
    use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;

    // The largest modulus with no prime factor below 1024, which both key types decode.
    let mut n = [u64::MAX; 32];
    let signing = loop {
        match RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::new(&n, 65537) {
            Ok(key) => break key,
            Err(_) => n[0] -= 2,
        }
    };
    let mut scratch = Vec::new();
    let spki = signing.to_spki_vec_backed(&mut scratch).unwrap();
    assert_eq!(spki.algorithm.algorithm, oid::RSA_ENCRYPTION);
    assert_eq!(RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::from_spki(&spki), Ok(signing));
    assert!(RSAKEMPublicKey::<RSA2048>::from_spki(&spki).is_ok());

    // The same `RSAPublicKey` with the modulus's last two bytes set, ahead of the INTEGER `e`
    // of five bytes: `2^2048 - 1`.
    let mut key = spki.subject_public_key.data().to_vec();
    let end = key.len() - 5;
    key[end - 2..end].fill(0xFF);
    let spki = SubjectPublicKeyInfo {
        algorithm: spki.algorithm,
        subject_public_key: BitString::new(0, &key).unwrap(),
    };
    let refused =
        Err(PKIXError::Signature(SignatureError::DecodingError("the modulus has a small factor")));
    assert_eq!(RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::from_spki(&spki), refused);
    assert_eq!(RSAKEMPublicKey::<RSA2048>::from_spki(&spki).err(), refused.err());
}

/// A sound modulus under `e = 17` is a signature key and no key-establishment key, whose
/// exponent is at least 65537 (SP 800-56B Rev. 2 Section 6.2.1).
#[test]
fn a_small_exponent_is_no_key_establishment_key() {
    use bouncycastle_core::errors::SignatureError;
    use bouncycastle_modexp::rsa::RSAPublicKey;
    use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
    use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;

    // The largest modulus with no prime factor below 1024.
    let mut n = [u64::MAX; 32];
    let signing = loop {
        match RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::new(&n, 17) {
            Ok(key) => break key,
            Err(_) => n[0] -= 2,
        }
    };
    let mut scratch = Vec::new();
    let spki = signing.to_spki_vec_backed(&mut scratch).unwrap();
    assert_eq!(RSAPublicKey::<RSA2048_PKCS1_v1_5_SHA256>::from_spki(&spki), Ok(signing));
    assert_eq!(
        RSAKEMPublicKey::<RSA2048>::from_spki(&spki).err(),
        Some(PKIXError::Signature(SignatureError::DecodingError(
            "not an RSA key-establishment key"
        )))
    );
}

/// The parameters an encryptor writes: each field left out at its default (RFC 4055
/// Section 4.1), so SHA-1 with MGF1 over SHA-1 is the empty SEQUENCE.
#[test]
fn the_identifier_omits_defaults() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk: RSAKEMPublicKey<RSA2048> = certificate.public_key().unwrap();
    let params = |identifier: bouncycastle_pkix::x509::AlgorithmIdentifier<'static>| {
        assert_eq!(identifier.algorithm, oid::ID_RSAES_OAEP);
        let Some(AlgorithmParameters::Unknown(any)) = identifier.parameters else {
            panic!("RSAES-OAEP-params");
        };
        any.raw().to_vec()
    };
    let sha1 = RSA_OAEPKeyWrapper::<_, SHA1>::new(&pk).algorithm_identifier();
    assert_eq!(params(sha1), [0x30, 0x00]);
    let sha256 = RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk).algorithm_identifier();
    // SEQUENCE { [0] { sha256, NULL }, [1] { id-mgf1, { sha256, NULL } } }.
    let sha256_id = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00];
    let mgf1 = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
    let mut expected = vec![0x30, 0x2F, 0xA0, 0x0F, 0x30, 0x0D];
    expected.extend_from_slice(&sha256_id);
    expected.extend_from_slice(&[0xA1, 0x1C, 0x30, 0x1A]);
    expected.extend_from_slice(&mgf1);
    expected.extend_from_slice(&[0x30, 0x0D]);
    expected.extend_from_slice(&sha256_id);
    assert_eq!(params(sha256), expected);
    // Only the MGF1 hash at its default.
    let mixed = RSA_OAEPKeyWrapper::<_, SHA256, SHA1>::new(&pk).algorithm_identifier();
    let mut expected = vec![0x30, 0x11, 0xA0, 0x0F, 0x30, 0x0D];
    expected.extend_from_slice(&sha256_id);
    assert_eq!(params(mixed), expected);
}

fn open_auth(message: &[u8], sk: &RSAKEMPrivateKey<RSA2048>) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.auth_enveloped_data()?;
    let recipient = enveloped.recipients().next().unwrap()?;
    let mut out = vec![0u8; message.len()];
    let unwrapper = RSA_OAEPKeyUnwrapper::new(sk);
    let len = enveloped.decrypt_out(&recipient.clone().into(), &unwrapper, &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// Authenticated-enveloped-data (RFC 5083) under AES-GCM with a key-transport recipient:
/// OpenSSL's messages open here, and OpenSSL opens one built here.
#[test]
fn auth_enveloped_data_interoperates_with_openssl() {
    let sk = private_key();
    assert_eq!(open_auth(&der(OPENSSL_GCM256, label::CMS), &sk).unwrap(), CONTENT);
    assert_eq!(open_auth(&der(OPENSSL_GCM128, label::CMS), &sk).unwrap(), CONTENT);

    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk: RSAKEMPublicKey<RSA2048> = certificate.public_key().unwrap();
    let rid = SignerIdentifier::from_certificate(&certificate);
    let mut rng = DefaultRNG::default();
    let wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk);
    let mut built = Vec::new();
    for with_attributes in [false, true] {
        let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
        let mut scratch = vec![0u8; 1024];
        let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
        if with_attributes {
            builder = builder.with_content_type_attribute();
        }
        builder.add_key_trans_recipient(&rid, &wrapper, &mut rng).unwrap();
        let mut message = vec![0u8; 1024];
        let len = builder.finish_out(CONTENT, &mut message).unwrap();
        message.truncate(len);
        assert_eq!(open_auth(&message, &sk).unwrap(), CONTENT);
        built.push(message);
    }

    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = scratch_common::ScratchDir::new("bc-cms-gcm");
    std::fs::write(dir.join("rsa.pem"), CERTIFICATE).unwrap();
    std::fs::write(dir.join("rsa.key"), PRIVATE_KEY).unwrap();
    let mut results = Vec::new();
    // Only the message without authenticated attributes: OpenSSL 3.0 does not read the
    // `[1]` RFC 5083 gives authAttrs ("wrong tag", at its mac field).
    for (i, message) in built.iter().take(1).enumerate() {
        let path = dir.join(format!("message-{i}"));
        std::fs::write(&path, message).unwrap();
        let decrypted = Command::new("openssl")
            .args(["cms", "-decrypt", "-inform", "DER", "-in"])
            .arg(&path)
            .arg("-recip")
            .arg(dir.join("rsa.pem"))
            .arg("-inkey")
            .arg(dir.join("rsa.key"))
            .output()
            .unwrap();
        results.push(decrypted);
    }
    for (i, decrypted) in results.iter().enumerate() {
        assert!(decrypted.status.success(), "{i}: {}", String::from_utf8_lossy(&decrypted.stderr));
        assert_eq!(decrypted.stdout, CONTENT, "{i}");
    }
}

/// A stand-in for a key held in a device: what is inside it is reached only by its own
/// decryption, which is handed the functions as data.
struct TokenKey {
    inside: RSAKEMPrivateKey<RSA2048>,
    algorithm: AlgorithmIdentifier<'static>,
    requests: std::cell::RefCell<Vec<RSA_OAEPParameters>>,
}

impl KeyTransportPrivateKey for TokenKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.algorithm.clone()
    }

    fn recover_key_out(
        &self,
        parameters: &RSA_OAEPParameters,
        encrypted: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.requests.borrow_mut().push(*parameters);
        self.inside.recover_key_out(parameters, encrypted, key)
    }
}

#[test]
fn a_key_held_elsewhere_is_handed_the_functions_the_message_names() {
    let sk = private_key();
    let pk = sk.pub_key().unwrap();
    let token = TokenKey { algorithm: sk.algorithm(), inside: sk, requests: Default::default() };
    assert_eq!(token.algorithm().algorithm, oid::RSA_ENCRYPTION);
    let mut rng = bouncycastle_rng::DefaultRNG::default();
    let key = [0x5A; 32];
    let mut wrapped = [0u8; 256];
    let mut out = [0u8; 64];

    let wrapper = RSA_OAEPKeyWrapper::<_, SHA256, SHA1>::new(&pk);
    let len = wrapper.wrap_out(&mut rng, &key, &mut wrapped).unwrap();
    let unwrapper = RSA_OAEPKeyUnwrapper::new(&token);
    let n = unwrapper.unwrap_out(&wrapper.algorithm_identifier(), &wrapped[..len], &mut out);
    assert_eq!(n, Ok(32));
    assert_eq!(out[..32], key);
    let wrapper = RSA_OAEPKeyWrapper::<_, SHA384>::new(&pk);
    let len = wrapper.wrap_out(&mut rng, &key, &mut wrapped).unwrap();
    let algorithm = wrapper.algorithm_identifier();
    assert_eq!(unwrapper.unwrap_out(&algorithm, &wrapped[..len], &mut out), Ok(32));
    // As a trait object, and a ciphertext that is not one.
    let dynamic: &dyn KeyTransportPrivateKey = &token;
    let unwrapper = RSA_OAEPKeyUnwrapper::new(dynamic);
    assert_eq!(unwrapper.unwrap_out(&algorithm, &wrapped[..len], &mut out), Ok(32));
    wrapped[9] ^= 1;
    assert_eq!(
        unwrapper.unwrap_out(&algorithm, &wrapped[..len], &mut out),
        Err(PKIXError::KeyTransport(KeyTransportError::DecryptionFailed))
    );
    assert_eq!(
        unwrapper.unwrap_out(&algorithm, &wrapped[..len - 1], &mut out),
        Err(PKIXError::KeyTransport(KeyTransportError::DecryptionFailed))
    );
    let sha384 = RSA_OAEPParameters {
        hash: OAEPHashAlgorithm::SHA384,
        mgf1_hash: OAEPHashAlgorithm::SHA384,
    };
    assert_eq!(
        *token.requests.borrow(),
        [
            RSA_OAEPParameters {
                hash: OAEPHashAlgorithm::SHA256,
                mgf1_hash: OAEPHashAlgorithm::SHA1
            },
            sha384,
            sha384,
            sha384,
            sha384
        ]
    );

    // What the policy refuses, and a key that is not an rsaEncryption key, is not asked.
    token.requests.borrow_mut().clear();
    let sha256 = [operator_oid::ID_SHA256];
    let limited =
        RSA_OAEPKeyUnwrapper::new(&token).with_policy(RSA_OAEPPolicy::new().hashes(&sha256));
    assert_eq!(
        limited.unwrap_out(&algorithm, &wrapped[..len], &mut out),
        Err(PKIXError::NotAcceptedByPolicy)
    );
    let pss = TokenKey {
        inside: private_key(),
        algorithm: AlgorithmIdentifier::new(oid::ID_RSASSA_PSS),
        requests: Default::default(),
    };
    out.fill(0xA5);
    assert_eq!(
        RSA_OAEPKeyUnwrapper::new(&pss).unwrap_out(&algorithm, &wrapped[..len], &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(out, [0; 64], "nothing stale is left after a refusal");
    // The key's algorithm is looked at before the policy.
    assert_eq!(
        RSA_OAEPKeyUnwrapper::new(&pss)
            .with_policy(RSA_OAEPPolicy::new().hashes(&sha256))
            .unwrap_out(&algorithm, &wrapped[..len], &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
    out.fill(0xA5);
    wrapped[9] ^= 1;
    let good = RSA_OAEPKeyUnwrapper::new(&token);
    assert_eq!(good.unwrap_out(&algorithm, &wrapped[..len], &mut out), Ok(32));
    assert_eq!(out[32..], [0; 32]);
    token.requests.borrow_mut().clear();
    assert!(token.requests.borrow().is_empty() && pss.requests.borrow().is_empty());
    for hash in [
        OAEPHashAlgorithm::SHA1,
        OAEPHashAlgorithm::SHA224,
        OAEPHashAlgorithm::SHA256,
        OAEPHashAlgorithm::SHA384,
        OAEPHashAlgorithm::SHA512,
    ] {
        assert_eq!(
            hash.oid().as_bytes().len(),
            if hash == OAEPHashAlgorithm::SHA1 { 5 } else { 9 }
        );
    }
    assert_eq!(OAEPHashAlgorithm::SHA512.oid(), operator_oid::ID_SHA512);
    assert_eq!(OAEPHashAlgorithm::SHA224.oid(), operator_oid::ID_SHA224);
    assert_eq!(OAEPHashAlgorithm::SHA1.oid(), operator_oid::ID_SHA1);
}

/// A device that says it wrote a key of this many octets, and writes only after them.
struct SilentKey(usize);

impl KeyTransportPrivateKey for SilentKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        private_key().algorithm()
    }

    fn recover_key_out(
        &self,
        _: &RSA_OAEPParameters,
        _: &[u8],
        key: &mut [u8],
    ) -> Result<usize, PKIXError> {
        key.iter_mut().skip(self.0).for_each(|octet| *octet = 0xA5);
        Ok(self.0)
    }
}

/// The unwrapper called on its own, with no message's reader behind it to look at the key.
#[test]
fn a_device_that_recovers_no_key_unwraps_nothing() {
    let pk = private_key().pub_key().unwrap();
    let algorithm = RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk).algorithm_identifier();
    for len in [0, 32, 64, 65, usize::MAX] {
        let refusal = match len {
            0..=64 => PKIXError::Cipher(SymmetricCipherError::KeyMaterialError(
                KeyMaterialError::ActingOnZeroizedKey,
            )),
            required => Error::new(ErrorKind::InsufficientSize { required }, 0).into(),
        };
        let mut out = [0x11; 64];
        let device = SilentKey(len);
        let unwrapped =
            RSA_OAEPKeyUnwrapper::new(&device).unwrap_out(&algorithm, &[1; 256], &mut out);
        assert_eq!(unwrapped, Err(refusal), "{len}");
        assert_eq!(out, [0; 64], "{len}");
    }
}
