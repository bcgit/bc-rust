//! CMS key agreement recipients (RFC 5652 Section 6.2.2) over ephemeral-static ECDH (RFC
//! 5753 Section 3.1): OpenSSL 3.0's messages to a P-256 certificate open here, OpenSSL
//! opens the ones built here, messages round-trip on other curves, hashes and key wraps,
//! and what the unwrapper does not support or its policy does not accept is refused.
#![cfg(feature = "ecdh")]

use std::process::Command;

use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::{Bp256r1, P256, P384, P521};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Null, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder,
    KeyAgreeRecipientIdentifier, OriginatorIdentifierOrKey, Recipient, RecipientInfo,
    SignerIdentifier,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESAlgorithm, AESKeyLen, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::ecdh::{ECDH_KDFHash, ECDHKeyWrapper};
use bouncycastle_pkix::operator::key_agree::{KeyAgreeRecipientKeyUnwrapper, KeyAgreeUnwrapPolicy};
use bouncycastle_pkix::operator::{
    KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper, KeyAgreeKeyWrapper, oid as operator_oid,
};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::algorithms::NamedCurve;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate, oid};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// The recipient's certificate, from `openssl req -x509` over a P-256 key.
const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIBhjCCAS2gAwIBAgIUS4PLpqs7wlChVGMvHYPklxJzl7swCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwORUNESCByZWNpcGllbnQwHhcNMjYxMjEwMTUxNTAzWhcNMzYx
MjA3MTUxNTAzWjAZMRcwFQYDVQQDDA5FQ0RIIHJlY2lwaWVudDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABBl3nHrAl/WtdIXdU3g5hV/BKn3bFOTHWs0C+EVjRX1p
axmPFncL7DXiHcF6SS/vTO7a2flXP4oXQjlMA0gvIRijUzBRMB0GA1UdDgQWBBR6
qDp54dL0wfE6MvIKeFpcb9ggoTAfBgNVHSMEGDAWgBR6qDp54dL0wfE6MvIKeFpc
b9ggoTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIGtOaemZkOXT
+3YM/KwH5D6mJEQGt8sXOGkV93Quhw/OAiB2LC5cNMCaXXZA06WDTxxXHODyybgR
nOVgtuCqpzIdDA==
-----END CERTIFICATE-----
";

/// Its private key, PKCS #8 as OpenSSL wrote it, for OpenSSL to read back.
const PRIVATE_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4xvVUcMx5WrC4sck
AZFhMl1ScTc9hIgccef+TFWUrs6hRANCAAQZd5x6wJf1rXSF3VN4OYVfwSp92xTk
x1rNAvhFY0V9aWsZjxZ3C+w14h3Bekkv70zu2tn5Vz+KF0I5TANILyEY
-----END PRIVATE KEY-----
";

/// The private key's scalar (`openssl ec -text`).
const PRIVATE_SCALAR: &str = "e31bd551c331e56ac2e2c724019161325d5271373d84881c71e7fe4c5594aece";

/// `openssl cms -encrypt -aes-128-cbc -keyopt ecdh_kdf_md:sha256`.
const OPENSSL_SHA256: &str = "\
-----BEGIN CMS-----
MIIBOAYJKoZIhvcNAQcDoIIBKTCCASUCAQIxgcGhgb4CAQOgUaFPMAkGByqGSM49
AgEDQgAEYHUjnqrnk2ZQOvPhRjQgzJ/Qt3wDVn8WHf2jewdQxvI/77VYN6+UUpy4
csvP5FMeqzsJIiqdszcQqK/WWbd3vzAVBgYrgQQBCwEwCwYJYIZIAWUDBAEFME8w
TTAxMBkxFzAVBgNVBAMMDkVDREggcmVjaXBpZW50AhRLg8umqzvCUKFUYy8dg+SX
EnOXuwQY2GdJFEa0HbeZpWLsFik3SeypPQtvzi91MFwGCSqGSIb3DQEHATAdBglg
hkgBZQMEAQIEEKvivMBjAaSWmaiB25nHPLOAMHOrf/h22WwmZ3tpDM/Rz4ZKvhif
6j3heNu82ypA5W3vd2z3dej3vYhybX8iDuotPQ==
-----END CMS-----
";

/// `-aes-256-cbc -keyopt ecdh_kdf_md:sha384 -keyopt ecdh_cofactor_mode:1`.
const OPENSSL_SHA384_COFACTOR: &str = "\
-----BEGIN CMS-----
MIIBSAYJKoZIhvcNAQcDoIIBOTCCATUCAQIxgdGhgc4CAQOgUaFPMAkGByqGSM49
AgEDQgAEG8qaEr1GKYGuonWZ0idVQ9YR2RNlZsRaS910/phWLa5vQIn373SmO+Fh
lMQEeUz0VP0JzuWVXm7dAt21EYqBuDAVBgYrgQQBDgIwCwYJYIZIAWUDBAEtMF8w
XTAxMBkxFzAVBgNVBAMMDkVDREggcmVjaXBpZW50AhRLg8umqzvCUKFUYy8dg+SX
EnOXuwQoLEW+pZG9JOewUtZZpTcWb5+IOpprufAFV34FPviNsOTeYnWASHuxWDBc
BgkqhkiG9w0BBwEwHQYJYIZIAWUDBAEqBBDCSKt5tbmBDQVShDUUDpNDgDAsZ6aZ
EXCxTznklhOGAG5CT0+gxeYd4TthET++70qirI/JVxhsRYgqwwjypLAYCMs=
-----END CMS-----
";

/// `-aes-128-cbc`, with OpenSSL's default KDF hash, SHA-1.
const OPENSSL_SHA1: &str = "\
-----BEGIN CMS-----
MIIBOwYJKoZIhvcNAQcDoIIBLDCCASgCAQIxgcShgcECAQOgUaFPMAkGByqGSM49
AgEDQgAEriiumSDdRmviYhasebmRzQEShdMm/BzGhZShtWak4bpIfy9luHIe5xqm
RS+V7JEzXe/rX7uYKw8qOvAMSvcg9jAYBgkrgQUQhkg/AAIwCwYJYIZIAWUDBAEF
ME8wTTAxMBkxFzAVBgNVBAMMDkVDREggcmVjaXBpZW50AhRLg8umqzvCUKFUYy8d
g+SXEnOXuwQYF+ouh4cB+t+tbkxaDV2UKeZdWtbB/n8DMFwGCSqGSIb3DQEHATAd
BglghkgBZQMEAQIEEEs+WATh3yCL1vIWgqvAq3CAMInW+FG1UncxFGPiOxM9YXld
gRJwskoUxHhTbLzXJLugjERk2IgAxEAdsq0k9z5nUQ==
-----END CMS-----
";

/// `-aes-256-gcm -keyopt ecdh_kdf_md:sha512`: authenticated-enveloped-data.
const OPENSSL_GCM: &str = "\
-----BEGIN CMS-----
MIIBWQYLKoZIhvcNAQkQARegggFIMIIBRAIBADGB0aGBzgIBA6BRoU8wCQYHKoZI
zj0CAQNCAAQehE4zef1n0fYieMCOfLOix3WsgR2KzBbkTIowlIH+tWIcTrvEVf6y
3oMjUrOw+8iqQrvv3aG9nLcRmkqIAI8KMBUGBiuBBAELAzALBglghkgBZQMEAS0w
XzBdMDEwGTEXMBUGA1UEAwwORUNESCByZWNpcGllbnQCFEuDy6arO8JQoVRjLx2D
5JcSc5e7BCjSla3GWCMs/xhWnu39QE0+r/3trj1htQNnELAiLVaiD4QJKTqlyLD0
MFkGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMLSBw//73i0xtyzFCAgEQgCwg
SiSW8eXtGlW49CDB1etC/RkjBBNVPx6ijtEZKUUJCUShvscxh2HDl5XntAQQq6b9
ZED05dSzeToleF95UQ==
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

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn private_key() -> ECCDHPrivateKey<P256> {
    <ECCDHPrivateKey<P256> as PrivateKey<32>>::from_bytes(&hex(PRIVATE_SCALAR)).unwrap()
}

/// Opens enveloped-data as the one key agreement recipient named by `rid`.
fn open<U: KeyAgreeKeyUnwrapper>(
    message: &[u8],
    rid: &SignerIdentifier<'_>,
    unwrapper: &U,
) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap()? else {
        panic!("a key agreement recipient");
    };
    let encrypted_key = recipient.encrypted_key_for(rid)?.expect("the recipient's key");
    let mut out = vec![0xAA; message.len()];
    let len = enveloped.decrypt_out(
        &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
        unwrapper,
        &mut out,
    );
    if len.is_err() {
        assert!(out.iter().all(|b| *b == 0));
    }
    out.truncate(len?);
    Ok(out)
}

#[test]
fn openssl_messages_open() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let rid = SignerIdentifier::from_certificate(&certificate);
    let sk = private_key();
    // The certificate's key is the private key's.
    let pk: ECCDHPublicKey<P256> = certificate.public_key().unwrap();
    assert_eq!(pk, sk.pub_key().unwrap());
    assert!(certificate.public_key::<ECCDHPublicKey<P384>>().is_err());
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);

    let message = der(OPENSSL_SHA256, label::CMS);
    assert_eq!(open(&message, &rid, &unwrapper).unwrap(), CONTENT);
    // What OpenSSL wrote: version 3, an originator key without parameters, no ukm, the
    // standard scheme with the key wrap as its parameters, the certificate by its issuer.
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.version, 2);
    let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key agreement recipient");
    };
    assert_eq!(recipient.version, 3);
    assert!(recipient.ukm.is_none());
    let OriginatorIdentifierOrKey::OriginatorKey(originator) = &recipient.originator else {
        panic!("an originator key");
    };
    assert_eq!(originator.algorithm, AlgorithmIdentifier::new(oid::ID_EC_PUBLIC_KEY));
    assert_eq!(originator.public_key.data().len(), 65);
    assert_eq!(
        recipient.key_encryption_algorithm.algorithm,
        operator_oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME
    );
    let key = recipient.recipient_encrypted_keys.iter().next().unwrap().unwrap();
    assert!(matches!(key.rid, KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(_)));
    // AES-128 under the AES-128 key wrap.
    assert_eq!(key.encrypted_key.as_bytes().len(), 24);
    // Another certificate's identifier names no key here.
    let other = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"another"));
    assert!(recipient.encrypted_key_for(&other).unwrap().is_none());

    // The cofactor scheme, SHA-384 and the AES-256 key wrap.
    let message = der(OPENSSL_SHA384_COFACTOR, label::CMS);
    assert_eq!(open(&message, &rid, &unwrapper).unwrap(), CONTENT);

    // The SHA-1 scheme is not supported.
    let message = der(OPENSSL_SHA1, label::CMS);
    assert_eq!(
        open(&message, &rid, &unwrapper).err(),
        Some(CMSError::PKIX(PKIXError::AlgorithmMismatch))
    );

    // A policy: the scheme and the key wrap are each held to its list.
    let message = der(OPENSSL_SHA256, label::CMS);
    let sha256 = [operator_oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME];
    let sha384 = [operator_oid::DH_SINGLE_PASS_COFACTOR_DH_SHA384KDF_SCHEME];
    let (aes128, aes256) = ([operator_oid::ID_AES128_WRAP], [operator_oid::ID_AES256_WRAP]);
    let with =
        |policy| open(&message, &rid, &KeyAgreeRecipientKeyUnwrapper::new(&sk).with_policy(policy));
    let refused = Some(CMSError::PKIX(PKIXError::NotAcceptedByPolicy));
    assert_eq!(with(KeyAgreeUnwrapPolicy::default()).unwrap(), CONTENT);
    assert_eq!(
        with(KeyAgreeUnwrapPolicy::new().schemes(&sha256).key_wraps(&aes128)).unwrap(),
        CONTENT
    );
    assert_eq!(with(KeyAgreeUnwrapPolicy::new().schemes(&sha384)).err(), refused);
    assert_eq!(with(KeyAgreeUnwrapPolicy::new().key_wraps(&aes256)).err(), refused);

    // Another key on the curve agrees on another secret: the key wrap's check fails.
    let mut rng = DefaultRNG::default();
    let (_, other) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    assert!(matches!(
        open(&message, &rid, &KeyAgreeRecipientKeyUnwrapper::new(&other)),
        Err(CMSError::PKIX(PKIXError::Cipher(_)))
    ));

    // Authenticated-enveloped-data, SHA-512 and AES-256-GCM.
    let message = der(OPENSSL_GCM, label::CMS);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
    let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key agreement recipient");
    };
    let encrypted_key = recipient.encrypted_key_for(&rid).unwrap().unwrap();
    let mut out = [0u8; 64];
    let len = enveloped
        .decrypt_out(
            &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
            &unwrapper,
            &mut out,
        )
        .unwrap();
    assert_eq!(&out[..len], CONTENT);
}

/// Messages built here to the certificate, with and without user keying material, by the
/// certificate's issuer and serial number and by its key identifier; OpenSSL opens each.
#[test]
fn messages_built_here_open_here_and_with_openssl() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk: ECCDHPublicKey<P256> = certificate.public_key().unwrap();
    let sk = private_key();
    let by_issuer = SignerIdentifier::from_certificate(&certificate);
    let by_key = SignerIdentifier::from_certificate_key_identifier(&certificate).unwrap().unwrap();
    let mut rng = DefaultRNG::default();
    let mut built = Vec::new();

    for (rid, ukm) in [(&by_issuer, None), (&by_issuer, Some(&b"ukm"[..])), (&by_key, None)] {
        let wrapper = ECDHKeyWrapper::<P256, SHA256, 16>::new(&pk);
        let wrapper = match ukm {
            Some(ukm) => wrapper.with_ukm(ukm),
            None => wrapper,
        };
        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut scratch = [0u8; 512];
        let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
        builder.add_key_agree_recipient(rid, &wrapper, &mut rng).unwrap();
        let mut message = vec![0u8; 512];
        let len = builder.finish_out(CONTENT, &mut message).unwrap();
        message.truncate(len);
        assert_eq!(open(&message, rid, &KeyAgreeRecipientKeyUnwrapper::new(&sk)).unwrap(), CONTENT);

        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        // "any RecipientInfo structures are a version other than 0": 2.
        assert_eq!(enveloped.version, 2);
        let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap()
        else {
            panic!("a key agreement recipient");
        };
        assert_eq!(recipient.version, 3);
        assert_eq!(recipient.ukm.as_ref().map(|ukm| ukm.as_bytes()), ukm);
        built.push(message);
    }

    // Authenticated-enveloped-data to the same recipient.
    let wrapper = ECDHKeyWrapper::<P256, SHA384, 32>::new(&pk);
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_key_agree_recipient(&by_issuer, &wrapper, &mut rng).unwrap();
    let mut message = vec![0u8; 512];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    message.truncate(len);
    built.push(message);

    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-cms-ecdh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ec.pem"), CERTIFICATE).unwrap();
    std::fs::write(dir.join("ec.key"), PRIVATE_KEY).unwrap();
    let mut results = Vec::new();
    for (i, message) in built.iter().enumerate() {
        let path = dir.join(format!("message-{i}"));
        std::fs::write(&path, message).unwrap();
        let decrypted = Command::new("openssl")
            .args(["cms", "-decrypt", "-inform", "DER", "-in"])
            .arg(&path)
            .arg("-recip")
            .arg(dir.join("ec.pem"))
            .arg("-inkey")
            .arg(dir.join("ec.key"))
            .output()
            .unwrap();
        results.push(decrypted);
    }
    let _ = std::fs::remove_dir_all(&dir);
    for (i, decrypted) in results.iter().enumerate() {
        assert!(decrypted.status.success(), "{i}: {}", String::from_utf8_lossy(&decrypted.stderr));
        assert_eq!(decrypted.stdout, CONTENT, "{i}");
    }
}

fn round_trip<C, H, const KEK_LEN: usize, const Z_LEN: usize, const PK_LEN: usize>()
where
    C: NamedCurve + Curve<FeBytes = [u8; Z_LEN], PkUncompressed = [u8; PK_LEN]>,
    H: ECDH_KDFHash,
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECCDHPrivateKey::<C>::generate(&mut rng).unwrap();
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"));
    let wrapper = ECDHKeyWrapper::<C, H, KEK_LEN>::new(&pk);
    let wrapper = wrapper.with_ukm(b"user keying material");
    assert_eq!(wrapper.originator_public_key_len(), PK_LEN);
    assert_eq!(wrapper.key_encryption_algorithm().algorithm, H::STD_DH);
    assert_eq!(wrapper.wrapped_len(32), 40);
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 1024];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_key_agree_recipient(&rid, &wrapper, &mut rng).unwrap();
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    message.truncate(len);
    assert_eq!(open(&message, &rid, &KeyAgreeRecipientKeyUnwrapper::new(&sk)).unwrap(), CONTENT);
}

#[test]
fn messages_round_trip_on_other_curves_hashes_and_key_wraps() {
    round_trip::<P256, SHA224, 16, 32, 65>();
    round_trip::<P256, SHA512, 32, 32, 65>();
    round_trip::<P384, SHA384, 24, 48, 97>();
    round_trip::<P521, SHA512, 32, 66, 133>();
    round_trip::<Bp256r1, SHA256, 16, 32, 65>();
}

/// The fields the unwrapper is given, one at a time not what it takes.
#[test]
fn what_the_unwrapper_refuses() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let wrapper = ECDHKeyWrapper::<P256, SHA256, 16>::new(&pk);
    let key = [0x42u8; 16];
    let (mut originator, mut wrapped) = ([0u8; 65], [0u8; 24]);
    assert_eq!(wrapper.wrap_out(&mut rng, &key, &mut originator, &mut wrapped), Ok((65, 24)));
    let originator_algorithm = wrapper.originator_algorithm();
    let key_encryption_algorithm = wrapper.key_encryption_algorithm();
    let good = KeyAgreeEncryptedKey {
        originator_algorithm: &originator_algorithm,
        originator_public_key: &originator,
        ukm: None,
        key_encryption_algorithm: &key_encryption_algorithm,
        encrypted_key: &wrapped,
    };
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
    let unwrap = |encrypted: &KeyAgreeEncryptedKey<'_>| {
        let mut out = [0u8; 24];
        unwrapper.unwrap_out(encrypted, &mut out).map(|len| out[..len].to_vec())
    };
    assert_eq!(unwrap(&good).unwrap(), key);
    let mismatch = Err(PKIXError::AlgorithmMismatch);

    // The originator's key: its curve named, NULL as the legacy form has it, another
    // curve, another algorithm.
    let with_originator = |algorithm, parameters| {
        let originator_algorithm = AlgorithmIdentifier { algorithm, parameters };
        unwrap(&KeyAgreeEncryptedKey { originator_algorithm: &originator_algorithm, ..good })
    };
    let curve = |curve| Some(AlgorithmParameters::OID(curve));
    assert_eq!(with_originator(oid::ID_EC_PUBLIC_KEY, curve(oid::SECP256R1)).unwrap(), key);
    let null = Some(AlgorithmParameters::Null(Null));
    assert_eq!(with_originator(oid::ID_EC_PUBLIC_KEY, null).unwrap(), key);
    assert_eq!(with_originator(oid::ID_EC_PUBLIC_KEY, curve(oid::SECP384R1)), mismatch);
    assert_eq!(with_originator(oid::RSA_ENCRYPTION, None), mismatch);

    // A point that is not on the curve, and one of another length.
    let mut point = originator.to_vec();
    point[64] ^= 1;
    assert!(unwrap(&KeyAgreeEncryptedKey { originator_public_key: &point, ..good }).is_err());
    assert!(unwrap(&KeyAgreeEncryptedKey { originator_public_key: &point[..64], ..good }).is_err());

    // The scheme: without its key wrap, with a key wrap that has parameters, with a key
    // wrap that is not one, and not a scheme.
    let with_scheme = |algorithm, parameters: Option<&[u8]>| {
        let parameters = parameters.map(|der| {
            AlgorithmParameters::Unknown(bouncycastle_pkix::asn1::Any::from_der(der).unwrap())
        });
        let key_encryption_algorithm = AlgorithmIdentifier { algorithm, parameters };
        unwrap(&KeyAgreeEncryptedKey {
            key_encryption_algorithm: &key_encryption_algorithm,
            ..good
        })
    };
    const SCHEME: bouncycastle_pkix::asn1::OID<'static> =
        operator_oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME;
    // id-aes128-wrap, 2.16.840.1.101.3.4.1.5.
    let aes128_wrap = [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 5];
    assert_eq!(with_scheme(SCHEME, Some(&aes128_wrap)).unwrap(), key);
    assert_eq!(with_scheme(SCHEME, None), mismatch);
    let mut with_null = aes128_wrap.to_vec();
    with_null[1] += 2;
    with_null.extend([0x05, 0x00]);
    assert_eq!(with_scheme(SCHEME, Some(&with_null)), mismatch);
    let mut aes128_cbc = aes128_wrap;
    aes128_cbc[12] = 2;
    assert_eq!(with_scheme(SCHEME, Some(&aes128_cbc)), mismatch);
    assert_eq!(with_scheme(operator_oid::ID_AES128_WRAP, Some(&aes128_wrap)), mismatch);
    // Another hash or key wrap than the sender's derives another key.
    let sha384 = operator_oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME;
    assert!(matches!(with_scheme(sha384, Some(&aes128_wrap)), Err(PKIXError::Cipher(_))));
    let mut aes256_wrap = aes128_wrap;
    aes256_wrap[12] = 45;
    assert!(matches!(with_scheme(SCHEME, Some(&aes256_wrap)), Err(PKIXError::Cipher(_))));

    // User keying material the sender did not use, and more than is taken.
    assert!(matches!(
        unwrap(&KeyAgreeEncryptedKey { ukm: Some(b"ukm"), ..good }),
        Err(PKIXError::Cipher(_))
    ));
    let long = [0u8; 257];
    assert!(matches!(
        unwrap(&KeyAgreeEncryptedKey { ukm: Some(&long), ..good }),
        Err(PKIXError::ASN1(_))
    ));
    let wrapper = ECDHKeyWrapper::<P256, SHA256, 16>::new(&pk);
    let wrapper = wrapper.with_ukm(&long);
    let mut originator = [0xAA; 65];
    wrapped.fill(0xAA);
    let refused = wrapper.wrap_out(&mut rng, &key, &mut originator, &mut wrapped);
    assert!(matches!(refused, Err(PKIXError::ASN1(_))));
    assert!(originator.iter().chain(wrapped.iter()).all(|b| *b == 0));

    // An originator buffer shorter than the point is refused, and both are left zero; a
    // longer one has the point at its front and zeros after it.
    let wrapper = ECDHKeyWrapper::<P256, SHA256, 16>::new(&pk);
    let mut short = [0xAA; 64];
    wrapped.fill(0xAA);
    let refused = wrapper.wrap_out(&mut rng, &key, &mut short, &mut wrapped);
    assert!(matches!(refused, Err(PKIXError::ASN1(_))));
    assert!(short.iter().chain(wrapped.iter()).all(|b| *b == 0));
    let mut long = [0xAA; 80];
    let (originator_len, _) = wrapper.wrap_out(&mut rng, &key, &mut long, &mut wrapped).unwrap();
    assert_eq!((originator_len, long[0]), (65, 0x04));
    assert_eq!(long[65..], [0u8; 15]);
}

/// A recipient information the message's opener does not take: a version that is not 3,
/// and an originator named by a certificate.
#[test]
fn recipient_informations_that_are_refused() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let rid = SignerIdentifier::from_certificate(&certificate);
    let sk = private_key();
    let message = der(OPENSSL_SHA256, label::CMS);
    // The recipient information's version is the first INTEGER 3 in the message.
    let at = message.windows(3).position(|w| w == [0x02, 0x01, 0x03]).unwrap() + 2;
    let mut altered = message.clone();
    altered[at] = 4;
    assert!(matches!(
        open(&altered, &rid, &KeyAgreeRecipientKeyUnwrapper::new(&sk)),
        Err(CMSError::ASN1(_))
    ));

    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let RecipientInfo::KeyAgree(mut recipient) = enveloped.recipients().next().unwrap().unwrap()
    else {
        panic!("a key agreement recipient");
    };
    let encrypted_key = recipient.encrypted_key_for(&rid).unwrap().unwrap();
    recipient.originator =
        OriginatorIdentifierOrKey::SubjectKeyIdentifier(OctetString::new(b"originator"));
    let mut out = [0xAAu8; 64];
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
    assert_eq!(
        enveloped.decrypt_out(
            &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
            &unwrapper,
            &mut out
        ),
        Err(CMSError::UnsupportedRecipient)
    );
    assert!(out.iter().all(|b| *b == 0));
}
