//! Ed25519 and Ed448 in certificates, private keys and CMS (RFC 8410, RFC 8419): RFC 8410's
//! own examples, keys and self-signed certificates OpenSSL 3.0 made (`eddsa_data`,
//! `openssl genpkey` and `openssl req -x509`), and what is written here and refused.
#![cfg(all(feature = "eddsa", feature = "std"))]

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_ec::ed448::{Ed448, Ed448PrivateKey, Ed448PublicKey};
use bouncycastle_ec::ed25519::{Ed25519, Ed25519PrivateKey, Ed25519PublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, ErrorKind, Int, Null, OID, OctetString, decode_from_slice, encode_to_slice,
    oid as asn1_oid,
};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignedDataBuilder, SignerIdentifier, oid};
use bouncycastle_pkix::operator::eddsa::{
    EdDSAPublicKey, OneShotKeyVerifierProvider, shake256_512_as, shake256_len_512,
};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, ContentSigner, ContentVerifier, ContentVerifierProvider,
    MAX_DIGEST_LEN, OnePassVerifierProvider, OneShotKeySigner, PKIXSignatureAlgorithm, WithDigest,
    digest_identifier,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateBuilder, NameBuilder,
    SubjectPublicKeyInfo, Time, Validity, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/eddsa_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn spki_of(der: &[u8]) -> SubjectPublicKeyInfo<'_> {
    decode_from_slice(der, &Config::DER).unwrap()
}

/// RFC 8410 Section 4's public key.
const RFC_PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----";

/// Section 7's private key, and the same key with an attribute and its public key.
const RFC_PRIVATE: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----";
const RFC_PRIVATE_V2: &str = "-----BEGIN PRIVATE KEY-----
MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB
Z9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PRIVATE KEY-----";

/// Section 10.2's certificate, an X25519 key certified under an Ed25519 key.
const RFC_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIBLDCB36ADAgECAghWAUdKKo3DMDAFBgMrZXAwGTEXMBUGA1UEAwwOSUVURiBUZX
N0IERlbW8wHhcNMTYwODAxMTIxOTI0WhcNNDAxMjMxMjM1OTU5WjAZMRcwFQYDVQQD
DA5JRVRGIFRlc3QgRGVtbzAqMAUGAytlbgMhAIUg8AmJMKdUdIt93LQ+91oNvzoNJj
ga9OukqY6qm05qo0UwQzAPBgNVHRMBAf8EBTADAQEAMA4GA1UdDwEBAAQEAwIDCDAg
BgNVHQ4BAQAEFgQUmx9e7e0EM4Xk97xiPFl1uQvIuzswBQYDK2VwA0EAryMB/t3J5v
/BzKc9dNZIpDmAgs3babFOTQbs+BolzlDUwsPrdGxO3YNGhW7Ibz3OGhhlxXrCe1Cg
w1AH9efZBw==
-----END CERTIFICATE-----";

#[test]
fn the_examples_of_rfc_8410() {
    let public_der = common::pem_block(RFC_PUBLIC, "PUBLIC KEY");
    let public = Ed25519PublicKey::from_spki(&spki_of(&public_der)).unwrap();
    let mut scratch = [0u8; 32];
    let written = public.to_spki(&mut scratch).unwrap();
    assert_eq!(written, spki_of(&public_der));

    let v1 = common::pem_block(RFC_PRIVATE, "PRIVATE KEY");
    let key: Ed25519PrivateKey = PrivateKeyInfo::from_der(&v1).unwrap().key().unwrap();
    assert_eq!(key.pub_key().unwrap(), public);
    // Written as it was read.
    let mut scratch = [0u8; 34];
    let info = key.to_private_key_info(&mut scratch).unwrap();
    let mut out = [0u8; 48];
    let len = info.encode_out(&mut out).unwrap();
    assert_eq!(&out[..len], &v1[..]);

    let v2 = common::pem_block(RFC_PRIVATE_V2, "PRIVATE KEY");
    let with_public: Ed25519PrivateKey = PrivateKeyInfo::from_der(&v2).unwrap().key().unwrap();
    assert_eq!(with_public, key);

    // The certificate is signed by the key above.
    let der = common::pem_block(RFC_CERTIFICATE, "CERTIFICATE");
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, AlgorithmIdentifier::new(x509_oid::ID_ED25519));
    certificate.verify_signature(&OneShotKeyVerifierProvider::new(&public)).unwrap();
}

/// OpenSSL's key is read with the public key OpenSSL gives for it and written as it was
/// read, and its self-signed certificate verifies under the key, by its type and by what the
/// certificate says of it, and not once a bit of the signature or of what is signed changes.
fn a_key_openssl_made<K>(name: &str)
where
    K: ExportablePrivateKey + PartialEq + core::fmt::Debug,
    K: KeyPairGenerator<Error = SignatureError>,
    <K as KeyPairGenerator>::PublicKey:
        SubjectPublicKey + EdDSAPublicKey + PartialEq + core::fmt::Debug,
{
    let (key_der, public_der) = (data(name), data(&format!("{name}-pub")));
    let key: K = PrivateKeyInfo::from_der(&key_der).unwrap().key().unwrap();
    let public = <K as KeyPairGenerator>::PublicKey::from_spki(&spki_of(&public_der)).unwrap();
    assert_eq!(key.pub_key().unwrap(), public);
    let mut scratch = vec![0xA5u8; K::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = key.to_private_key_info(&mut scratch).unwrap();
    let mut out = vec![0u8; key_der.len()];
    assert_eq!(info.encode_out(&mut out).unwrap(), key_der.len());
    assert_eq!(out, key_der);

    let der = data(&format!("{name}-cert"));
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.tbs().subject_public_key_info, spki_of(&public_der));
    certificate.verify_signature(&OneShotKeyVerifierProvider::new(&public)).unwrap();
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    certificate.verify_signature(&any).unwrap();

    let mut bad_signature = der.clone();
    *bad_signature.last_mut().unwrap() ^= 0x01;
    let mut bad_tbs = der.clone();
    let name_at = der.windows(4).position(|w| w == b"test").expect("the name");
    bad_tbs[name_at] ^= 0x01;
    for bad in [bad_signature, bad_tbs] {
        let certificate = Certificate::from_der(&bad).unwrap();
        for result in [
            certificate.verify_signature(&OneShotKeyVerifierProvider::new(&public)),
            certificate.verify_signature(&any),
        ] {
            let failed = SignatureError::SignatureVerificationFailed;
            assert_eq!(result, Err(PKIXError::Signature(failed)));
        }
    }
}

#[test]
fn keys_and_certificates_openssl_made() {
    a_key_openssl_made::<Ed25519PrivateKey>("ed25519");
    a_key_openssl_made::<Ed448PrivateKey>("ed448");
}

/// Has `openssl verify` accept `der` as its own issuer, if OpenSSL is installed.
fn openssl_verifies(der: &[u8], tag: usize) {
    use std::process::Command;
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-x509-eddsa-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (der_path, pem_path) = (dir.join("self.der"), dir.join("self.pem"));
    std::fs::write(&der_path, der).unwrap();
    let pem = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-in"])
        .arg(&der_path)
        .arg("-out")
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(pem.status.success(), "{}", String::from_utf8_lossy(&pem.stderr));
    let verify = Command::new("openssl")
        .args(["verify", "-check_ss_sig", "-CAfile"])
        .arg(&pem_path)
        .arg(&pem_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
}

/// A certificate and a signed-data message made with `sk`, each verified by the key's type
/// and by what the certificate says of it, and the certificate by OpenSSL; `H` is the content digest RFC 8419 gives the
/// algorithm.
fn made_here<A, SK, PK, H, const SIG_LEN: usize>(pk: &PK, sk: &SK)
where
    A: PKIXSignatureAlgorithm<SIG_LEN, Digest = H>,
    SK: DeterministicOneShotSigningKey<A, SIG_LEN>,
    PK: SubjectPublicKey + EdDSAPublicKey,
    H: bouncycastle_core::traits::HashOneShot
        + bouncycastle_core::traits::HashAlgParams
        + bouncycastle_core::traits::AlgorithmOID,
{
    let mut spki_scratch = vec![0u8; PK::SPKI_SCRATCH_LEN];
    let mut name_scratch = [0u8; 64];
    let name = NameBuilder::new(&mut name_scratch).with_common_name("made here").finish().unwrap();
    let validity = Validity::new(
        Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
    );
    let builder = |spki| {
        CertificateBuilder::self_signed(
            Int::new(&[0x01]).unwrap(),
            name.clone(),
            validity.clone(),
            spki,
        )
    };
    let mut gathered = [0u8; 512];
    let der = builder(pk.to_spki(&mut spki_scratch).unwrap())
        .sign(OneShotKeySigner::<A, _, SIG_LEN>::new(sk, &mut gathered))
        .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    // Gathered in a `Vec` that starts empty: the same certificate, EdDSA drawing nothing.
    let (mut grown, mut spki_grown) = (Vec::new(), vec![0u8; PK::SPKI_SCRATCH_LEN]);
    let by_vec = builder(pk.to_spki(&mut spki_grown).unwrap())
        .sign(OneShotKeySigner::<A, _, SIG_LEN>::new_vec_backed(sk, &mut grown))
        .unwrap();
    assert_eq!(by_vec, der);
    assert_eq!(grown, certificate.tbs_raw());
    assert_eq!(certificate.signature_algorithm, AlgorithmIdentifier::new(PK::ALGORITHM));
    assert_eq!(certificate.signature_value.data().len(), SIG_LEN);
    certificate.verify_signature(&OneShotKeyVerifierProvider::new(pk)).unwrap();
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    certificate.verify_signature(&any).unwrap();
    // Not with the value after what is signed, which the algorithm cannot do.
    assert!(matches!(
        any.one_pass_verifier(&certificate.signature_algorithm),
        Err(PKIXError::AlgorithmMismatch)
    ));
    openssl_verifies(&der, SIG_LEN);

    // A scratch that does not hold what is signed is reported with what was needed.
    let mut short = [0u8; 16];
    let mut spki_again = vec![0u8; PK::SPKI_SCRATCH_LEN];
    let Err(PKIXError::ASN1(error)) = builder(pk.to_spki(&mut spki_again).unwrap())
        .sign(OneShotKeySigner::<A, _, SIG_LEN>::new(sk, &mut short))
    else {
        panic!("a short scratch")
    };
    let ErrorKind::InsufficientSize { required } = error.kind() else { panic!("{error:?}") };
    assert_eq!(*required, certificate.tbs_raw().len());

    // Signed data: the digest is the algorithm's, and the attributes are what is signed.
    let content = b"signed with an Edwards curve";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xED; 20]));
    let mut scratch = [0u8; 1024];
    let mut signed = SignedDataBuilder::<1>::new_bounded(content, &mut scratch);
    signed.add_signer(&sid, OneShotKeySigner::<A, _, SIG_LEN>::new(sk, &mut gathered)).unwrap();
    let mut out = [0u8; 1024];
    let len = signed.finish_out(&mut out).unwrap();
    let message = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert_eq!(signer.digest_algorithm, A::digest_algorithm_identifier().unwrap());
    assert_eq!(signer.signature_algorithm, AlgorithmIdentifier::new(PK::ALGORITHM));
    message.verify_signer(&signer, &OneShotKeyVerifierProvider::new(pk)).unwrap();
    message.verify_signer(&signer, &any).unwrap();
    assert_eq!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, content, &OneShotKeyVerifierProvider::new(pk)),
        Err(CMSError::DigestAlgorithmMismatch)
    );

    // The digest named by its own identifier with no parameters, which RFC 8419 Section
    // 3.2 gives a signer without signed attributes, is read too.
    let mut signed = SignedDataBuilder::<1>::new_bounded(content, &mut scratch);
    let plain = WithDigest::<H, _>::new(OneShotKeySigner::<A, _, SIG_LEN>::new(sk, &mut gathered));
    signed.add_signer(&sid, plain).unwrap();
    let mut out = [0u8; 1024];
    let len = signed.finish_out(&mut out).unwrap();
    let message = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert_eq!(signer.digest_algorithm, digest_identifier::<H>().unwrap());
    signer.verify::<H, _>(&oid::ID_DATA, content, &OneShotKeyVerifierProvider::new(pk)).unwrap();
    message.verify_signer(&signer, &OneShotKeyVerifierProvider::new(pk)).unwrap();
    message.verify_signer(&signer, &any).unwrap();

    let mut bad = out[..len].to_vec();
    *bad.last_mut().unwrap() ^= 0x01;
    let message = ContentInfo::from_ber(&bad, &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert!(matches!(message.verify_signer(&signer, &any), Err(CMSError::Signature(_))));
}

#[test]
fn certificates_and_signed_data_made_here() {
    let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    made_here::<Ed25519, _, _, SHA512, 64>(&pk, &sk);
    let (pk, sk) = Ed448PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    made_here::<Ed448, _, _, SHAKE256, 114>(&pk, &sk);
}

/// The signer is the key's one-shot, and the provider serves the key's own identifier with
/// no parameters and a value of the signature's length.
#[test]
fn what_the_signer_writes_and_the_provider_serves() {
    let (pk, sk) = Ed448PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let mut gathered = [0u8; 64];
    let mut signer = OneShotKeySigner::<Ed448, _, 114>::new(&sk, &mut gathered);
    assert_eq!(signer.max_signature_value_len(), 114);
    signer.do_update(b"in two ");
    signer.do_update(b"pieces");
    let mut value = [0u8; 114];
    assert_eq!(signer.do_final_out(&mut value).unwrap(), 114);
    assert_eq!(value, sk.sign_deterministic(b"in two pieces", &[]).unwrap());
    pk.verify(b"in two pieces", &[], &value).unwrap();

    let provider = OneShotKeyVerifierProvider::new(&pk);
    let ed448 = AlgorithmIdentifier::new(x509_oid::ID_ED448);
    let mut verifier = provider.verifier(&ed448, &value).unwrap();
    verifier.do_update(b"in two pieces");
    verifier.do_verify_final().unwrap();

    let with_null = AlgorithmIdentifier {
        algorithm: x509_oid::ID_ED448,
        parameters: Some(AlgorithmParameters::Null(Null)),
    };
    for other in [AlgorithmIdentifier::new(x509_oid::ID_ED25519), with_null] {
        assert!(matches!(provider.verifier(&other, &value), Err(PKIXError::AlgorithmMismatch)));
    }
    assert!(matches!(
        provider.verifier(&ed448, &value[1..]),
        Err(PKIXError::Signature(SignatureError::DecodingError(_)))
    ));

    // A key of the other curve is not read as this one, and an unfilled key is not written.
    let key_der = data("ed25519");
    let info = PrivateKeyInfo::from_der(&key_der).unwrap();
    assert_eq!(info.key::<Ed448PrivateKey>(), Err(PKIXError::AlgorithmMismatch));
    let public_der = data("ed25519-pub");
    assert_eq!(Ed448PublicKey::from_spki(&spki_of(&public_der)), Err(PKIXError::AlgorithmMismatch));
    let mut scratch = [0xA5u8; 64];
    assert!(matches!(
        Ed25519PrivateKey::zeroized().to_private_key_info(&mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    assert_eq!(scratch, [0u8; 64]);

    // A public key in the PrivateKeyInfo that is another key's.
    let (stranger, _) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let mut spki = [0u8; 32];
    let stranger = stranger.to_spki(&mut spki).unwrap();
    let info = info.with_public_key(stranger.subject_public_key.clone());
    assert!(matches!(
        info.key::<Ed25519PrivateKey>(),
        Err(PKIXError::Signature(SignatureError::DecodingError(_)))
    ));
}

/// "When signing with Ed448, the digestAlgorithm MUST be id-shake256-len, the algorithm
/// parameters field MUST be present, and the parameter MUST contain 512" (RFC 8419 Section
/// 3.1); `id-shake256` is read with absent parameters only (Section 2.3).
#[test]
fn ed448s_digest_is_shake256_at_512_bits_by_either_name() {
    let content = b"what is digested";
    let mut expected = [0u8; MAX_DIGEST_LEN];
    assert_eq!(SHAKE256::hash_out(content, &mut expected), 64);

    let named = Ed448::digest_algorithm_identifier().unwrap();
    assert_eq!(named, shake256_len_512());
    let mut der = [0u8; 32];
    let encoded = encode_to_slice(&named, &mut der).unwrap();
    // SEQUENCE { OID 2.16.840.1.101.3.4.2.18, INTEGER 512 }
    assert_eq!(
        *encoded,
        [
            0x30, 0x0f, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x12, 0x02,
            0x02, 0x02, 0x00
        ]
    );

    let with = |oid: OID<'static>, parameters: Option<&'static [u8]>| {
        let mut identifier = AlgorithmIdentifier::new(oid);
        identifier.parameters =
            parameters.map(|der| AlgorithmParameters::Unknown(Any::from_der(der).unwrap()));
        identifier
    };
    let shake256 = asn1_oid!("2.16.840.1.101.3.4.2.12");
    let shake256_len = asn1_oid!("2.16.840.1.101.3.4.2.18");
    for accepted in [named, with(shake256.clone(), None)] {
        let mut out = [0u8; MAX_DIGEST_LEN];
        assert_eq!(shake256_512_as(&accepted, content, &mut out), Ok(64));
        assert_eq!(out, expected);
    }
    let mut null = AlgorithmIdentifier::new(shake256.clone());
    null.parameters = Some(AlgorithmParameters::Null(Null));
    for refused in [
        null,
        with(shake256.clone(), Some(&[0x02, 0x02, 0x02, 0x00])),
        with(shake256_len.clone(), None),
        with(shake256_len.clone(), Some(&[0x02, 0x02, 0x01, 0x00])),
        with(shake256_len.clone(), Some(&[0x04, 0x02, 0x02, 0x00])),
        with(asn1_oid!("2.16.840.1.101.3.4.2.11"), None),
        digest_identifier::<SHA512>().unwrap(),
    ] {
        let mut out = [0u8; MAX_DIGEST_LEN];
        assert_eq!(
            shake256_512_as(&refused, content, &mut out),
            Err(PKIXError::AlgorithmMismatch),
            "{refused:?}"
        );
    }
}

/// A public key beside an Ed448 key that is another key's, and a scratch too short for
/// the key.
#[test]
fn an_ed448_key_with_another_keys_public_key_is_refused() {
    let mut rng = DefaultRNG::default();
    let (own, sk) = Ed448PrivateKey::generate(&mut rng).unwrap();
    let (stranger, _) = Ed448PrivateKey::generate(&mut rng).unwrap();
    let (mut scratch, mut spki, mut own_spki) = ([0u8; 59], [0u8; 57], [0u8; 57]);
    let Err(PKIXError::ASN1(error)) = sk.to_private_key_info(&mut scratch[..58]) else {
        panic!("a short scratch")
    };
    assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: 59 });
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    let own = own.to_spki(&mut own_spki).unwrap().subject_public_key.clone();
    assert_eq!(info.clone().with_public_key(own).key::<Ed448PrivateKey>().unwrap(), sk);
    let stranger = stranger.to_spki(&mut spki).unwrap().subject_public_key.clone();
    assert!(matches!(
        info.with_public_key(stranger).key::<Ed448PrivateKey>(),
        Err(PKIXError::Signature(SignatureError::DecodingError(_)))
    ));
}

/// The one-shot signer gathers what it is given: pieces that fit and then one that does
/// not are reported with all that was given, and a short output is refused.
#[test]
fn the_one_shot_signer_gathers_what_is_signed() {
    let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    fn signer<'k, 'b>(
        sk: &'k Ed25519PrivateKey,
        scratch: &'b mut [u8],
    ) -> OneShotKeySigner<'k, 'b, Ed25519, Ed25519PrivateKey, 64> {
        OneShotKeySigner::new(sk, scratch)
    }
    let mut out = [0u8; 64];

    let mut scratch = [0u8; 8];
    let mut gathering = signer(&sk, &mut scratch);
    gathering.do_update(b"abcde");
    gathering.do_update(b"fgh");
    assert_eq!(gathering.do_final_out(&mut out), Ok(64));
    pk.verify(b"abcdefgh", (), &out).unwrap();

    let mut gathering = signer(&sk, &mut scratch);
    gathering.do_update(b"abcde");
    gathering.do_update(b"fghi");
    gathering.do_update(b"j");
    let mut untouched = [0xA5u8; 64];
    let Err(PKIXError::ASN1(error)) = gathering.do_final_out(&mut untouched) else {
        panic!("more than the scratch holds")
    };
    assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: 10 });
    assert_eq!(untouched, [0xA5u8; 64]);

    let mut gathering = signer(&sk, &mut scratch);
    gathering.do_update(b"abc");
    assert!(gathering.do_final_out(&mut untouched[..63]).is_err());
    assert_eq!(untouched, [0xA5u8; 64]);
}

/// A signed-data message over `content` with one signer that has no signed attributes.
fn without_signed_attributes(
    digest: &AlgorithmIdentifier<'_>,
    signature_algorithm: OID<'static>,
    signature: &[u8],
    content: &[u8],
) -> Vec<u8> {
    use common::{seq, tlv};
    let der = |identifier: &AlgorithmIdentifier<'_>| {
        let mut out = [0u8; 32];
        encode_to_slice(identifier, &mut out).unwrap().to_vec()
    };
    let oid_tlv = |oid: &OID<'_>| tlv(0x06, oid.as_bytes());
    let cn = seq(&[&oid_tlv(&x509_oid::ID_AT_COMMON_NAME), &tlv(0x0C, b"CA")]);
    let sid = seq(&[&seq(&[&tlv(0x31, &cn)]), &tlv(0x02, &[0x07])]);
    let signer = seq(&[
        &tlv(0x02, &[1]),
        &sid,
        &der(digest),
        &der(&AlgorithmIdentifier::new(signature_algorithm)),
        &tlv(0x04, signature),
    ]);
    let encap = seq(&[&oid_tlv(&oid::ID_DATA), &tlv(0xA0, &tlv(0x04, content))]);
    let signed = seq(&[&tlv(0x02, &[1]), &tlv(0x31, &der(digest)), &encap, &tlv(0x31, &signer)]);
    seq(&[&oid_tlv(&oid::ID_SIGNED_DATA), &tlv(0xA0, &signed)])
}

/// RFC 8419 Section 3.2, of a signer without signed attributes: "When signing with
/// Ed25519, the digestAlgorithm MUST be id-sha512, and the algorithm parameters field MUST
/// be absent. When signing with Ed448, the digestAlgorithm MUST be id-shake256, and the
/// algorithm parameters field MUST be absent." The signature is over the content, and a
/// signer naming another digest is refused. NULL parameters are read as absent for SHA-512,
/// as `digest_as` reads them for any digest it is given, and refused for SHAKE256.
#[test]
fn a_signer_without_signed_attributes_names_the_algorithms_digest() {
    const CONTENT: &[u8] = b"EdDSA over the content";
    fn check<P: ContentVerifierProvider>(
        provider: &P,
        algorithm: OID<'static>,
        signature: &[u8],
        own: AlgorithmIdentifier<'static>,
        other: AlgorithmIdentifier<'static>,
        with_null_parameters: Result<(), CMSError>,
    ) {
        let named = own.clone();
        let mut with_null = own.clone();
        with_null.parameters = Some(AlgorithmParameters::Null(Null));
        for (digest, expected) in [
            (own, Ok(())),
            (other, Err(CMSError::DigestAlgorithmMismatch)),
            (with_null, with_null_parameters),
        ] {
            let der = without_signed_attributes(&digest, algorithm.clone(), signature, CONTENT);
            let message = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
            let signer = message.signers().next().unwrap().unwrap();
            assert!(signer.signed_attrs.is_none());
            assert_eq!(signer.digest_algorithm, digest);
            assert_eq!(message.verify_signer(&signer, provider), expected, "{digest:?}");
        }
        // Over the content: another content is another message.
        let der = without_signed_attributes(&named, algorithm, signature, b"other");
        let message = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
        let signer = message.signers().next().unwrap().unwrap();
        let refused = message.verify_signer(&signer, provider);
        assert!(matches!(refused, Err(CMSError::Signature(_))), "{refused:?}");
    }

    let (sha512, shake256) =
        (digest_identifier::<SHA512>().unwrap(), digest_identifier::<SHAKE256>().unwrap());
    assert!(shake256.parameters.is_none());
    let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let signature = sk.sign_deterministic(CONTENT, ()).unwrap();
    let provider = OneShotKeyVerifierProvider::new(&pk);
    check(&provider, x509_oid::ID_ED25519, &signature, sha512.clone(), shake256.clone(), Ok(()));
    let (pk, sk) = Ed448PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let signature = sk.sign_deterministic(CONTENT, &[]).unwrap();
    let provider = OneShotKeyVerifierProvider::new(&pk);
    let refused = Err(CMSError::DigestAlgorithmMismatch);
    check(&provider, x509_oid::ID_ED448, &signature, shake256, sha512, refused);
}
