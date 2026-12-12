//! CMS key agreement recipients over ephemeral-static X25519 and X448 (RFC 8418): the
//! unwrapper recovers keys that the Python `cryptography` package derived and wrapped
//! (`X963KDF`, `HKDF` and `aes_key_wrap` over a hand-built `ECC-CMS-SharedInfo`), messages
//! round-trip under each derivation, and what is not supported or accepted is refused.
//! OpenSSL 3.0 has no X25519 or X448 key agreement in CMS to check against; bc-java has,
//! for the HKDF schemes: messages it built open here, and with `BC_JAVA_CLASSPATH` set to
//! its provider, util and pkix jars it opens the ones built here
//! (`tests/bc_java/CmsXdhInterop.java`).

use std::process::Command;

use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::x448::{X448, X448PrivateKey, X448PublicKey};
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey, X25519PublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, Null, OID, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder,
    OriginatorIdentifierOrKey, Recipient, RecipientInfo, SignerIdentifier,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESAlgorithm, AESInputDecryptorProvider, AESKeyLen, AESMode,
    AESOutputEncryptor,
};
use bouncycastle_pkix::operator::key_agree::{KeyAgreeRecipientKeyUnwrapper, KeyAgreeUnwrapPolicy};
use bouncycastle_pkix::operator::xdh::{XDH_HKDF, XDH_KDF, XDH_X963, XDHAlgorithm, XDHKeyWrapper};
use bouncycastle_pkix::operator::{
    KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper, KeyAgreeKeyWrapper, oid as operator_oid,
};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate, oid};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// A certificate for an X25519 key (`openssl x509 -new -force_pubkey`, RFC 8410).
const X25519_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIHiMIGVAhQ8QdKquLkdYdZsjWRO23fP2xyuLDAFBgMrZXAwDTELMAkGA1UEAwwC
Q0EwHhcNMjYxMjEwMTU0MDQyWhcNMzYxMjA3MTU0MDQyWjAbMRkwFwYDVQQDDBB4
MjU1MTkgcmVjaXBpZW50MCowBQYDK2VuAyEADwb7hnNTcnVbE+XvCdj2paPUFaz6
epC0LTu4hi8+lX8wBQYDK2VwA0EAn3KXMZkNgHrgZIQys5ey0TnzvJmXcCl+jduj
sfinCtx5AwkEs/tKYeLw4oNWfCepP6j1A7wD4hCxsLZdvRpADw==
-----END CERTIFICATE-----
";

/// Its private key (`openssl pkey -text`).
const X25519_PRIVATE_KEY: &str = "d81b7a25c292a5ba1b08d5c438e4f0fbca89a802dfe263f35518ea16e79c9475";

/// A certificate for an X448 key.
const X448_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIH4MIGrAhQieEPebMDW9BekxYAFrss93Y3uaDAFBgMrZXAwDTELMAkGA1UEAwwC
Q0EwHhcNMjYxMjEwMTU0MDQyWhcNMzYxMjA3MTU0MDQyWjAZMRcwFQYDVQQDDA54
NDQ4IHJlY2lwaWVudDBCMAUGAytlbwM5AHGeA2k2MyWFkQDSw+czM78IlVkGo2A3
ZdYuZPsMgLqzF8F8beqzw9JAbrTYzBFfryH7S7sm++pPMAUGAytlcANBAK6mNsjW
M9FRDx4rVlxKPsAxASCLyolMgqytuHluepCOO15khAvffSezuRvSSqDr4SrYusD1
lPm6zbZd7yKblwo=
-----END CERTIFICATE-----
";

/// Its private key.
const X448_PRIVATE_KEY: &str = "fc7fe584eb7bf2228fd73bf74fb3e9ec9422a23df08f2df8533d8701126fe91f615326c3b15baf8686b94b49c2a6a3417b50a17b3aea9fe0";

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

/// One recipient's values from the Python derivation: the content-encryption key is the
/// octets 0x40, 0x41, ... at the key wrap's length.
struct Vector {
    kdf: &'static str,
    hash: &'static str,
    kek_len: usize,
    ukm: Option<&'static [u8]>,
    sk: &'static str,
    originator: &'static str,
    wrapped: &'static str,
}

const X25519_VECTORS: &[Vector] = &[
    Vector {
        kdf: "x963",
        hash: "sha256",
        kek_len: 16,
        ukm: None,
        sk: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        originator: "61809d5fdf3553fb134e6563ad0aa24df0a8b737722126ed331d85425cf98e6e",
        wrapped: "2e5f0d43e723440b3b58384b0a4b6349215d8a1e808f6fde",
    },
    Vector {
        kdf: "x963",
        hash: "sha512",
        kek_len: 32,
        ukm: Some(b"ukm for x9.63"),
        sk: "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
        originator: "e3b37b6a7c31a6816bfa999fc547760d6799ebdf667fd891cdde7e775e11ef2c",
        wrapped: "8c866538e551ba6fc45d21faaf405dc91f86a8365b328731541649391ac6326a18bf96fd19035596",
    },
    Vector {
        kdf: "hkdf",
        hash: "sha256",
        kek_len: 16,
        ukm: None,
        sk: "0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e",
        originator: "e6f8dc8896bb76467e2f3079dcb1e70440306d6a5bdc1ed0751ed8122a7f2c28",
        wrapped: "cad2e13cb2b297774f567cd6f909a669170f4fe47d49c8ce",
    },
    Vector {
        kdf: "hkdf",
        hash: "sha384",
        kek_len: 24,
        ukm: Some(b"ukm is the salt"),
        sk: "161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435",
        originator: "61eeb8c92011a96aeec98702456ed9310bdc82927f417c7a6d7af67c44396160",
        wrapped: "57afe9fd0b57576ffc10fd2e965cd9454fa0b4d3d1a0143ebef97b38648afc0e",
    },
];

const X448_VECTORS: &[Vector] = &[
    Vector {
        kdf: "x963",
        hash: "sha384",
        kek_len: 32,
        ukm: Some(b"u"),
        sk: "1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f5051525354",
        originator: "96875cf38469ac27fee72658fde70fc3ac136a12f364055e9dfdf5dad2007212bf5ad3adc9d35e7ebec89f423c0aeae7a9d7475c83f5035f",
        wrapped: "45bb256b51f60f0e2771709f8ef7598cf0ffdebd603d79e21166679c0e35b1e34344b84859828c4c",
    },
    Vector {
        kdf: "hkdf",
        hash: "sha512",
        kek_len: 32,
        ukm: None,
        sk: "2425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b",
        originator: "60767bd384ac72aa087b495e21e49330ad692a388b6614e72b89c720d3ca9b874059beca90572a674ad03ae3e716e220197e16cf5836d7b4",
        wrapped: "b3fb6a04107bf6c7eb722753ae97c0cd442d3b57ca384c90c2947137f43ecdad775978df0632462f",
    },
];

fn scheme(vector: &Vector) -> OID<'static> {
    match (vector.kdf, vector.hash) {
        ("x963", "sha256") => operator_oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME,
        ("x963", "sha384") => operator_oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME,
        ("x963", "sha512") => operator_oid::DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME,
        ("hkdf", "sha256") => operator_oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME,
        ("hkdf", "sha384") => operator_oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA384_SCHEME,
        ("hkdf", "sha512") => operator_oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA512_SCHEME,
        other => panic!("{other:?}"),
    }
}

/// The DER of an AES key wrap's identifier, without parameters: `{ aes 5 | 25 | 45 }`.
fn wrap_identifier(kek_len: usize) -> [u8; 13] {
    let arc = match kek_len {
        16 => 5,
        24 => 25,
        _ => 45,
    };
    [0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, arc]
}

fn unwrap_vector<A: XDHAlgorithm>(
    vector: &Vector,
    sk: &A::PrivateKey,
) -> Result<Vec<u8>, PKIXError> {
    let originator_algorithm = AlgorithmIdentifier::new(A::ALGORITHM);
    let wrap = wrap_identifier(vector.kek_len);
    let key_encryption_algorithm = AlgorithmIdentifier {
        algorithm: scheme(vector),
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(&wrap).unwrap())),
    };
    let (originator, wrapped) = (hex(vector.originator), hex(vector.wrapped));
    let encrypted = KeyAgreeEncryptedKey {
        originator_algorithm: &originator_algorithm,
        originator_public_key: &originator,
        ukm: vector.ukm,
        key_encryption_algorithm: &key_encryption_algorithm,
        encrypted_key: &wrapped,
    };
    let mut out = [0u8; 40];
    let len = KeyAgreeRecipientKeyUnwrapper::new(sk).unwrap_out(&encrypted, &mut out)?;
    Ok(out[..len].to_vec())
}

/// RFC 8418 Sections 2.1 and 2.2 against an independent implementation: both derivations,
/// with and without user keying material (the HKDF salt, when present), on both curves.
#[test]
fn keys_wrapped_by_another_implementation_unwrap() {
    let cek: Vec<u8> = (0x40..0x60).collect();
    for vector in X25519_VECTORS {
        let sk = <X25519PrivateKey as PrivateKey<32>>::from_bytes(&hex(vector.sk)).unwrap();
        let key = unwrap_vector::<X25519>(vector, &sk).unwrap();
        assert_eq!(key, cek[..vector.kek_len], "{} {}", vector.kdf, vector.hash);
        // The ukm is part of the derivation under either KDF.
        let altered = Vector { ukm: Some(b"another"), ..*vector };
        assert!(matches!(unwrap_vector::<X25519>(&altered, &sk), Err(PKIXError::Cipher(_))));
    }
    for vector in X448_VECTORS {
        let sk = <X448PrivateKey as PrivateKey<56>>::from_bytes(&hex(vector.sk)).unwrap();
        let key = unwrap_vector::<X448>(vector, &sk).unwrap();
        assert_eq!(key, cek[..vector.kek_len], "{} {}", vector.kdf, vector.hash);
    }
    assert_eq!((X25519_VECTORS.len(), X448_VECTORS.len()), (4, 2));
}

impl Clone for Vector {
    fn clone(&self) -> Self {
        *self
    }
}
impl Copy for Vector {}

fn round_trip<A: XDHAlgorithm, D: XDH_KDF, const KEK_LEN: usize>(public_key_len: usize)
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut rng = DefaultRNG::default();
    let (pk, sk) = A::generate(&mut rng).unwrap();
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"));
    for ukm in [None, Some(&b"user keying material"[..])] {
        let wrapper = XDHKeyWrapper::<A, D, KEK_LEN>::new(&pk, &mut rng).unwrap();
        let wrapper = match ukm {
            Some(ukm) => wrapper.with_ukm(ukm),
            None => wrapper,
        };
        assert_eq!(wrapper.originator_algorithm(), AlgorithmIdentifier::new(A::ALGORITHM));
        assert_eq!(wrapper.originator_public_key().len(), public_key_len);
        assert_eq!(wrapper.key_encryption_algorithm().algorithm, D::SCHEME);
        assert_eq!(wrapper.wrapped_len(32), 40);
        let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
        let mut scratch = [0u8; 512];
        let mut builder = EnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
        builder.add_key_agree_recipient(&rid, &wrapper, &encryptor).unwrap();
        let mut message = [0u8; 512];
        let len = builder.finish_out(CONTENT, encryptor, &mut message).unwrap();

        let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap()
        else {
            panic!("a key agreement recipient");
        };
        // RFC 8418 Section 3.2: version 3, an originator key, the ukm as given.
        assert_eq!(recipient.version, 3);
        assert_eq!(recipient.ukm.as_ref().map(|ukm| ukm.as_bytes()), ukm);
        let OriginatorIdentifierOrKey::OriginatorKey(originator) = &recipient.originator else {
            panic!("an originator key");
        };
        assert_eq!(originator.algorithm, AlgorithmIdentifier::new(A::ALGORITHM));
        assert_eq!(originator.public_key.data().len(), public_key_len);
        let encrypted_key = recipient.encrypted_key_for(&rid).unwrap().unwrap();
        let mut out = [0u8; 512];
        let provider = AESInputDecryptorProvider::new();
        let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
        let len = enveloped
            .decrypt_out(
                &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
                &unwrapper,
                &provider,
                &mut out,
            )
            .unwrap();
        assert_eq!(&out[..len], CONTENT);
    }
}

#[test]
fn messages_round_trip_under_each_derivation() {
    round_trip::<X25519, XDH_X963<SHA256>, 16>(32);
    round_trip::<X25519, XDH_X963<SHA384>, 24>(32);
    round_trip::<X25519, XDH_X963<SHA512>, 32>(32);
    round_trip::<X25519, XDH_HKDF<SHA256>, 16>(32);
    round_trip::<X25519, XDH_HKDF<SHA384>, 24>(32);
    round_trip::<X25519, XDH_HKDF<SHA512>, 32>(32);
    round_trip::<X448, XDH_X963<SHA512>, 32>(56);
    round_trip::<X448, XDH_HKDF<SHA512>, 32>(56);
}

/// The recipient's key from an RFC 8410 certificate, and authenticated-enveloped-data to
/// it.
#[test]
fn certificates_give_the_keys() {
    let certificate = der(X25519_CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk: X25519PublicKey = certificate.public_key().unwrap();
    let sk = <X25519PrivateKey as PrivateKey<32>>::from_bytes(&hex(X25519_PRIVATE_KEY)).unwrap();
    assert_eq!(pk, sk.pub_key().unwrap());
    assert_eq!(certificate.public_key::<X448PublicKey>().err(), Some(PKIXError::AlgorithmMismatch));

    let rid = SignerIdentifier::from_certificate(&certificate);
    let mut rng = DefaultRNG::default();
    let wrapper = XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 16>::new(&pk, &mut rng).unwrap();
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
    builder.add_key_agree_recipient(&rid, &wrapper, &encryptor).unwrap();
    let mut message = [0u8; 512];
    let len = builder.finish_out(CONTENT, encryptor, &mut message).unwrap();
    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
    let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key agreement recipient");
    };
    let encrypted_key = recipient.encrypted_key_for(&rid).unwrap().unwrap();
    let mut out = [0u8; 64];
    let provider = AESInputDecryptorProvider::new();
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
    let opened: Result<usize, CMSError> = enveloped.decrypt_out(
        &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
        &unwrapper,
        &provider,
        &mut out,
    );
    assert_eq!(&out[..opened.unwrap()], CONTENT);

    let certificate = der(X448_CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pk: X448PublicKey = certificate.public_key().unwrap();
    let sk = <X448PrivateKey as PrivateKey<56>>::from_bytes(&hex(X448_PRIVATE_KEY)).unwrap();
    assert_eq!(pk, sk.pub_key().unwrap());
    assert!(certificate.public_key::<X25519PublicKey>().is_err());
}

#[test]
fn what_the_unwrapper_refuses() {
    let vector = &X25519_VECTORS[0];
    let sk = <X25519PrivateKey as PrivateKey<32>>::from_bytes(&hex(vector.sk)).unwrap();
    let originator_algorithm = AlgorithmIdentifier::new(oid::ID_X25519);
    let wrap = wrap_identifier(16);
    let key_encryption_algorithm = AlgorithmIdentifier {
        algorithm: scheme(vector),
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(&wrap).unwrap())),
    };
    let (originator, wrapped) = (hex(vector.originator), hex(vector.wrapped));
    let good = KeyAgreeEncryptedKey {
        originator_algorithm: &originator_algorithm,
        originator_public_key: &originator,
        ukm: None,
        key_encryption_algorithm: &key_encryption_algorithm,
        encrypted_key: &wrapped,
    };
    let unwrap_with = |unwrapper: &KeyAgreeRecipientKeyUnwrapper<'_, '_, X25519PrivateKey>,
                       encrypted: &KeyAgreeEncryptedKey<'_>| {
        let mut out = [0u8; 24];
        unwrapper.unwrap_out(encrypted, &mut out).map(|len| out[..len].to_vec())
    };
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
    let unwrap = |encrypted: &KeyAgreeEncryptedKey<'_>| unwrap_with(&unwrapper, encrypted);
    assert_eq!(unwrap(&good).unwrap().len(), 16);
    let mismatch = Err(PKIXError::AlgorithmMismatch);

    // The originator's key: another algorithm, parameters where none may be, another
    // length, and the point of order one, whose shared secret is all zero.
    for (algorithm, parameters) in [
        (oid::ID_X448, None),
        (oid::ID_EC_PUBLIC_KEY, None),
        (oid::ID_X25519, Some(AlgorithmParameters::Null(Null))),
    ] {
        let originator_algorithm = AlgorithmIdentifier { algorithm, parameters };
        let encrypted =
            KeyAgreeEncryptedKey { originator_algorithm: &originator_algorithm, ..good };
        assert_eq!(unwrap(&encrypted), mismatch);
    }
    assert!(
        unwrap(&KeyAgreeEncryptedKey { originator_public_key: &originator[..31], ..good }).is_err()
    );
    let mut low_order = [0u8; 32];
    low_order[0] = 1;
    for point in [[0u8; 32], low_order] {
        assert!(matches!(
            unwrap(&KeyAgreeEncryptedKey { originator_public_key: &point, ..good }),
            Err(PKIXError::KeyAgreement(_))
        ));
    }

    // The scheme: one of RFC 5753's that RFC 8418 does not list, and one with no key wrap.
    for algorithm in [
        operator_oid::DH_SINGLE_PASS_STD_DH_SHA224KDF_SCHEME,
        operator_oid::DH_SINGLE_PASS_COFACTOR_DH_SHA256KDF_SCHEME,
    ] {
        let parameters = Some(AlgorithmParameters::Unknown(Any::from_der(&wrap).unwrap()));
        let key_encryption_algorithm = AlgorithmIdentifier { algorithm, parameters };
        let encrypted =
            KeyAgreeEncryptedKey { key_encryption_algorithm: &key_encryption_algorithm, ..good };
        assert_eq!(unwrap(&encrypted), mismatch);
    }
    let bare = AlgorithmIdentifier::new(scheme(vector));
    assert_eq!(unwrap(&KeyAgreeEncryptedKey { key_encryption_algorithm: &bare, ..good }), mismatch);
    // The other derivation over the same hash gives another key.
    let parameters = Some(AlgorithmParameters::Unknown(Any::from_der(&wrap).unwrap()));
    let hkdf = AlgorithmIdentifier {
        algorithm: operator_oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME,
        parameters,
    };
    assert!(matches!(
        unwrap(&KeyAgreeEncryptedKey { key_encryption_algorithm: &hkdf, ..good }),
        Err(PKIXError::Cipher(_))
    ));

    // The policy.
    let x963 = [operator_oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME];
    let hkdf = [operator_oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME];
    let aes256 = [operator_oid::ID_AES256_WRAP];
    let with =
        |policy| unwrap_with(&KeyAgreeRecipientKeyUnwrapper::new(&sk).with_policy(policy), &good);
    assert!(with(KeyAgreeUnwrapPolicy::new().schemes(&x963)).is_ok());
    assert_eq!(
        with(KeyAgreeUnwrapPolicy::new().schemes(&hkdf)),
        Err(PKIXError::NotAcceptedByPolicy)
    );
    assert_eq!(
        with(KeyAgreeUnwrapPolicy::new().key_wraps(&aes256)),
        Err(PKIXError::NotAcceptedByPolicy)
    );

    // User keying material longer than is taken.
    let long = [0u8; 257];
    assert!(matches!(
        unwrap(&KeyAgreeEncryptedKey { ukm: Some(&long), ..good }),
        Err(PKIXError::ASN1(_))
    ));
    // An empty ukm is no salt to HKDF, and is still in the SharedInfo.
    let mut rng = DefaultRNG::default();
    let (pk, sk) = X25519PrivateKey::generate(&mut rng).unwrap();
    let wrapper = XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 16>::new(&pk, &mut rng).unwrap();
    let wrapper = wrapper.with_ukm(b"");
    let mut wrapped = [0u8; 24];
    assert_eq!(wrapper.wrap_out(&[7u8; 16], &mut wrapped), Ok(24));
    let originator_algorithm = wrapper.originator_algorithm();
    let key_encryption_algorithm = wrapper.key_encryption_algorithm();
    let encrypted = KeyAgreeEncryptedKey {
        originator_algorithm: &originator_algorithm,
        originator_public_key: wrapper.originator_public_key(),
        ukm: Some(b""),
        key_encryption_algorithm: &key_encryption_algorithm,
        encrypted_key: &wrapped,
    };
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
    assert_eq!(unwrap_with(&unwrapper, &encrypted).unwrap(), [7u8; 16]);
    assert!(unwrap_with(&unwrapper, &KeyAgreeEncryptedKey { ukm: None, ..encrypted }).is_err());
}

/// Enveloped-data from bc-java 1.88-SNAPSHOT (`CmsXdhInterop.java make`), each to a fresh
/// recipient: the name, the recipient's private key and the message. bc-java runs the
/// X9.63 schemes over EC keys only, so these are the HKDF ones.
const BC_JAVA_MESSAGES: &[(&str, &str, &str)] = &[
    (
        "X25519-hkdf-sha256-noukm",
        "c89322c8a86084d156a94172b57dee362066103e55c8a40831c2d25c7fdf1751",
        "\
         3081ee06092a864886f70d010703a081e03081dd020102317aa178020103a02ca12a300506032b656e032100\
         55d330f26cecc1d330789eaabb48cd9574be73900e43a45b2235b639d108bf2e301a060b2a864886f70d0109\
         100313300b060960864801650304010530293027a00b0409726563697069656e7404188cf71f3f938cfcede6\
         d0c71ad051358cf609cc38d0d3900f305c06092a864886f70d010701301d0609608648016503040102041000\
         9cc0039ad11b1a2c175d0c597df59b80305aa169a5d389a93d988b719f6c8a1189ff55369d1b8ccaa3186dc9\
         61f2bdfd4dfc9d9dac196b1492db0c2c93f1af0a0e\
         ",
    ),
    (
        "X25519-hkdf-sha384-ukm",
        "c845d192ff522ca8e70d53d4cd9e36aaf5cabd5e65d4833287807a9e982f307a",
        "\
         3081fa06092a864886f70d010703a081ec3081e9020102318185a18182020103a02ca12a300506032b656e03\
         210077b44e38028939a1c53f8e26223f641aa315c58d83c7692d008df4f251abc07aa1080406cafed1ea0529\
         301a060b2a864886f70d0109100314300b060960864801650304012d30293027a00b0409726563697069656e\
         740418e337645c3308b8aa334a2c6ca50cb92f6580b3d522b2a95d305c06092a864886f70d010701301d0609\
         6086480165030401020410a85247555681a3a05f3c86ba9304975980304154d1c78980a8d37fe2762dd2471e\
         6bf89309939c7d8150e13645e91315433de29c67957c3a7d78ef6bca97ee5e5e4d\
         ",
    ),
    (
        "X448-hkdf-sha512-noukm",
        "c455292f382dbd151ea598c741dc84c86bc6de4dfa6e8f4046ca7362343cd850ea9244cc687f9e19350cc6d4de16715cac0a2f703e6181c5",
        "\
         3082010806092a864886f70d010703a081fa3081f7020102318193a18190020103a044a142300506032b656f\
         033900b476e38f43a3b91ba2715af465a2aa5e1eec3952581b2d95cb9c99ce0458f25e75fcca385dd8c6c6b3\
         b37f5f0fe3e9249e04a282873ef170301a060b2a864886f70d0109100315300b060960864801650304012d30\
         293027a00b0409726563697069656e7404183c029031f796eead2d30fb91910b4c7456e4abe0a69d2e2d305c\
         06092a864886f70d010701301d060960864801650304010204101c90c8749de77727fb6eaf03f71e09208030\
         e675572fbcfe3d5f0499ab84d1c89b018becd953127d3af238c9a20bc399ab2093ab66c522809721ead5959e\
         4c13975f\
         ",
    ),
    (
        "X448-hkdf-sha256-ukm",
        "c073d8dd676824200cdc91962b84ebc8f7a337709e750d904dd96f1ee90151df7dd7a721be6547b0158a6fd4a8b96a949706ee8e41966595",
        "\
         3082011406092a864886f70d010703a08201053082010102010231819da1819a020103a044a142300506032b\
         656f033900fadd0c0371e44bcaaf811f5ac141872541fa4847b85e8b87afdb24686db653bdc9f259761ab455\
         cb1d57c8856ea77f177e408fec8ece1929a1080406cafed1ea0529301a060b2a864886f70d0109100313300b\
         060960864801650304011930293027a00b0409726563697069656e7404185e5529a030e075fb073efa7ae617\
         5aada7d3b2120f117838305c06092a864886f70d010701301d060960864801650304010204109e2b7872a558\
         29c03eeca66affd6408980305f1d58239ba599f006469d793db588c7afb9525eea0ce149328f9e98848a3be8\
         8e488d39945806060b5b32145fc16fc6\
         ",
    ),
];

fn open_as<A: XDHAlgorithm>(message: &[u8], sk: &A::PrivateKey) -> Vec<u8> {
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"));
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let RecipientInfo::KeyAgree(recipient) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a key agreement recipient");
    };
    let encrypted_key = recipient.encrypted_key_for(&rid).unwrap().unwrap();
    let mut out = vec![0u8; message.len()];
    let provider = AESInputDecryptorProvider::new();
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(sk);
    let len = enveloped
        .decrypt_out(
            &Recipient::key_agree(recipient.clone(), encrypted_key.clone()),
            &unwrapper,
            &provider,
            &mut out,
        )
        .unwrap();
    out.truncate(len);
    out
}

#[test]
fn bc_java_messages_open() {
    for (name, sk, message) in BC_JAVA_MESSAGES {
        let message = hex(message);
        let content = if name.starts_with("X25519") {
            let sk = <X25519PrivateKey as PrivateKey<32>>::from_bytes(&hex(sk)).unwrap();
            open_as::<X25519>(&message, &sk)
        } else {
            let sk = <X448PrivateKey as PrivateKey<56>>::from_bytes(&hex(sk)).unwrap();
            open_as::<X448>(&message, &sk)
        };
        assert_eq!(content, CONTENT, "{name}");
    }
    assert_eq!(BC_JAVA_MESSAGES.len(), 4);
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A message to `pk` under `D`, with or without user keying material.
fn build<A: XDHAlgorithm, D: XDH_KDF, const KEK_LEN: usize>(
    pk: &A::PublicKey,
    ukm: Option<&[u8]>,
) -> Vec<u8>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let mut rng = DefaultRNG::default();
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"recipient"));
    let wrapper = XDHKeyWrapper::<A, D, KEK_LEN>::new(pk, &mut rng).unwrap();
    let wrapper = match ukm {
        Some(ukm) => wrapper.with_ukm(ukm),
        None => wrapper,
    };
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
    builder.add_key_agree_recipient(&rid, &wrapper, &encryptor).unwrap();
    let mut message = vec![0u8; 512];
    let len = builder.finish_out(CONTENT, encryptor, &mut message).unwrap();
    message.truncate(len);
    message
}

/// bc-java opens messages built here, when `BC_JAVA_CLASSPATH` names its jars and `java`
/// (11 or later, which runs a source file) is on the path.
#[test]
fn messages_built_here_open_with_bc_java() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let mut rng = DefaultRNG::default();
    let (pk1, sk1) = X25519PrivateKey::generate(&mut rng).unwrap();
    let (pk4, sk4) = X448PrivateKey::generate(&mut rng).unwrap();
    let (sk1, sk4) = (to_hex(&sk1.encode()), to_hex(&sk4.encode()));
    let ukm = Some(&b"user keying material"[..]);
    let cases = [
        ("X25519", &sk1, build::<X25519, XDH_HKDF<SHA256>, 16>(&pk1, None)),
        ("X25519", &sk1, build::<X25519, XDH_HKDF<SHA384>, 24>(&pk1, ukm)),
        ("X25519", &sk1, build::<X25519, XDH_HKDF<SHA512>, 32>(&pk1, ukm)),
        ("X448", &sk4, build::<X448, XDH_HKDF<SHA512>, 32>(&pk4, None)),
        ("X448", &sk4, build::<X448, XDH_HKDF<SHA256>, 16>(&pk4, ukm)),
    ];
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmsXdhInterop.java");
    for (i, (curve, sk, message)) in cases.iter().enumerate() {
        let opened = Command::new("java")
            .args(["-cp", &classpath, source, "open", curve, sk, &to_hex(message)])
            .output()
            .expect("java");
        assert!(opened.status.success(), "{i}: {}", String::from_utf8_lossy(&opened.stderr));
        assert_eq!(String::from_utf8_lossy(&opened.stdout).trim(), to_hex(CONTENT), "{i}");
    }
}
