//! RSASSA-PSS certificates: the three RSA-2048 PSS test CAs of bc-test-data/tls/credentials
//! (SHA-256, SHA-384 and SHA-512, each an `id-RSASSA-PSS` key limited to its parameters) and
//! the certificates they issued verify with the key read from the CA; the
//! `RSASSA-PSS-params` written here are the DER RFC 4055 gives, assembled in the test from
//! its arcs; certificates signed here verify, here and under OpenSSL (when installed); and
//! the encodings a verifier must take, and must not, are taken and refused.
#![cfg(feature = "rsa")]

#[path = "x509_common/mod.rs"]
mod common;

use std::process::Command;

use bouncycastle_core::signature_key::VerifyingKey;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_modexp::rsa::rsa_2048::SIG_LEN;
use bouncycastle_modexp::rsa::{
    Conventional, MGF1, NoSalt, PSSHash, RSA2048, RSAPrivateComponents, RSAPrivateKey,
    RSAPublicKey, RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, Int, Null, UTF8String};
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::operator::algorithms::RSA_PSSHash;
use bouncycastle_pkix::operator::{
    ContentSigner, ContentVerifier, ContentVerifierProvider, DeterministicKeySigner, KeySigner,
    KeyVerifierProvider,
};
use bouncycastle_pkix::x509::algorithms::{
    rsa_pss_public_key_from_spki, rsa_pss_subject_public_key_info, rsa_public_components_from_spki,
    rsa_public_key_out, rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, AttributeTypeAndValue, AttributeValue,
    BasicConstraints, Certificate, Extensions, Name, SubjectPublicKeyInfo, TBSCertificate, Time,
    Validity, oid, sign_tbs_certificate_out,
};
use bouncycastle_rng::DefaultRNG;

type Pss<H, P = Conventional> = RSASSA_PSS<RSA2048, H, P>;

// The identifiers as TLVs, from the arcs of RFC 4055 Sections 2.1 and 2.2.
const SHA1_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];
const SHA224_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04];
const SHA256_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const MGF1_OID: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
const NULL: &[u8] = &[0x05, 0x00];

/// `RSASSA-PSS-params` with each field given or left out; the hash identifiers carry `null`.
fn params(
    hash: Option<&[u8]>,
    mgf1_hash: Option<&[u8]>,
    salt_len: Option<u8>,
    trailer: Option<u8>,
    null: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    if let Some(hash) = hash {
        fields.push(common::tlv(0xA0, &common::seq(&[hash, null])));
    }
    if let Some(mgf1_hash) = mgf1_hash {
        let mgf = common::seq(&[MGF1_OID, &common::seq(&[mgf1_hash, null])]);
        fields.push(common::tlv(0xA1, &mgf));
    }
    if let Some(salt_len) = salt_len {
        fields.push(common::tlv(0xA2, &common::tlv(0x02, &[salt_len])));
    }
    if let Some(trailer) = trailer {
        fields.push(common::tlv(0xA3, &common::tlv(0x02, &[trailer])));
    }
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    common::seq(&fields)
}

fn pss_identifier(params: &[u8]) -> AlgorithmIdentifier<'_> {
    AlgorithmIdentifier {
        algorithm: oid::ID_RSASSA_PSS,
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(params).unwrap())),
    }
}

fn written_params<A: PKIXSignatureAlgorithm<SIG_LEN>>() -> Vec<u8> {
    let identifier = A::algorithm_identifier();
    assert_eq!(identifier.algorithm, oid::ID_RSASSA_PSS);
    match identifier.parameters {
        Some(AlgorithmParameters::Unknown(any)) => any.raw().to_vec(),
        other => panic!("not RSASSA-PSS-params: {other:?}"),
    }
}

/// RFC 4055 Section 3.1: the hash identifiers are Section 2.1's, with NULL; a field with
/// its default (SHA-1, MGF1 with SHA-1, 20) is left out, and the trailer field always.
#[test]
fn the_parameters_written_are_the_der_of_rfc_4055() {
    let conventional = |oid, len| params(Some(oid), Some(oid), Some(len), None, NULL);
    assert_eq!(written_params::<Pss<SHA224>>(), conventional(SHA224_OID, 28));
    assert_eq!(written_params::<Pss<SHA256>>(), conventional(SHA256_OID, 32));
    assert_eq!(written_params::<Pss<SHA384>>(), conventional(SHA384_OID, 48));
    assert_eq!(written_params::<Pss<SHA512>>(), conventional(SHA512_OID, 64));
    // The whole of the SHA-256 form, octet by octet.
    assert_eq!(
        written_params::<Pss<SHA256>>(),
        common::hex(
            "3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108\
             300d06096086480165030402010500a203020120"
        )
    );

    assert_eq!(
        written_params::<Pss<SHA256, MGF1<SHA512, 20>>>(),
        params(Some(SHA256_OID), Some(SHA512_OID), None, None, NULL)
    );
    assert_eq!(
        written_params::<Pss<SHA384, MGF1<SHA1, 48>>>(),
        params(Some(SHA384_OID), None, Some(48), None, NULL)
    );
    assert_eq!(
        written_params::<Pss<SHA1, MGF1<SHA256, 20>>>(),
        params(None, Some(SHA256_OID), None, None, NULL)
    );
    assert_eq!(written_params::<Pss<SHA1, MGF1<SHA1, 20>>>(), [0x30, 0x00]);
    assert_eq!(
        written_params::<Pss<SHA256, NoSalt<SHA256>>>(),
        params(Some(SHA256_OID), Some(SHA256_OID), Some(0), None, NULL)
    );
    assert_eq!(
        written_params::<Pss<SHA1, NoSalt<SHA1>>>(),
        params(None, None, Some(0), None, NULL)
    );
}

fn certificate_der(file: &str) -> Option<Vec<u8>> {
    Some(common::pem_block(&common::tls_credentials_pem(file)?, "CERTIFICATE"))
}

fn check_chain<H>(bits: &str, hash_oid: &[u8], salt_len: u8)
where
    H: RSA_PSSHash + PSSHash,
    RSAPublicKey<Pss<H>>: VerifyingKey<Pss<H>, SIG_LEN>,
    Pss<H>: PKIXSignatureAlgorithm<SIG_LEN>,
{
    let Some(ca_der) = certificate_der(&format!("x509-ca-rsa_pss_{bits}.pem")) else { return };
    let ca = Certificate::from_der(&ca_der).unwrap();
    // The CA writes its hash identifiers without NULL, which a verifier takes as well.
    let expected = params(Some(hash_oid), Some(hash_oid), Some(salt_len), None, &[]);
    assert_eq!(ca.signature_algorithm, pss_identifier(&expected));
    let spki = &ca.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm, pss_identifier(&expected));

    let pk: RSAPublicKey<Pss<H>> = rsa_pss_public_key_from_spki(spki).unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    ca.verify_signature(&provider).unwrap();
    for role in ["server", "client"] {
        let file = format!("x509-{role}-rsa_pss_{bits}.pem");
        let der = certificate_der(&file).unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        cert.verify_signature(&provider).unwrap_or_else(|e| panic!("{file}: {e:?}"));

        let mut bad = der.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        let cert = Certificate::from_der(&bad).unwrap();
        assert!(matches!(cert.verify_signature(&provider), Err(PKIXError::Signature(_))));
        let mut bad = der.clone();
        let at = bad.windows(cert.tbs_raw().len()).position(|w| w == cert.tbs_raw()).unwrap();
        bad[at + cert.tbs_raw().len() - 1] ^= 0x01;
        let cert = Certificate::from_der(&bad).unwrap();
        assert!(matches!(cert.verify_signature(&provider), Err(PKIXError::Signature(_))));
    }

    // It is not an rsaEncryption key.
    assert_eq!(rsa_public_components_from_spki::<RSA2048>(spki), Err(PKIXError::AlgorithmMismatch));
}

#[test]
fn the_pss_test_cas_verify_themselves_and_what_they_issued() {
    check_chain::<SHA256>("256", SHA256_OID, 32);
    check_chain::<SHA384>("384", SHA384_OID, 48);
    check_chain::<SHA512>("512", SHA512_OID, 64);
}

/// RFC 4055 Section 3.3, a key with parameters: the signature's "MUST match the parameters
/// in the key structure algorithm identifier except the saltLength field", which "MUST be
/// greater or equal to that in the key parameters field".
#[test]
fn a_key_with_parameters_is_the_key_of_those_parameters_only() {
    let Some(ca_der) = certificate_der("x509-ca-rsa_pss_256.pem") else { return };
    let ca = Certificate::from_der(&ca_der).unwrap();
    // SHA-256, MGF1 with SHA-256, a salt of at least 32.
    let spki = &ca.tbs().subject_public_key_info;
    rsa_pss_public_key_from_spki::<RSA2048, SHA256, Conventional>(spki).unwrap();
    rsa_pss_public_key_from_spki::<RSA2048, SHA256, MGF1<SHA256, 32>>(spki).unwrap();
    let longer = rsa_pss_public_key_from_spki::<RSA2048, SHA256, MGF1<SHA256, 33>>(spki).unwrap();
    // That key is not the one the certificate's signature names.
    assert_eq!(
        ca.verify_signature(&KeyVerifierProvider::new(&longer)),
        Err(PKIXError::AlgorithmMismatch)
    );

    assert_eq!(
        rsa_pss_public_key_from_spki::<RSA2048, SHA256, MGF1<SHA256, 31>>(spki).err(),
        Some(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(
        rsa_pss_public_key_from_spki::<RSA2048, SHA256, NoSalt<SHA256>>(spki).err(),
        Some(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(
        rsa_pss_public_key_from_spki::<RSA2048, SHA384, Conventional>(spki).err(),
        Some(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(
        rsa_pss_public_key_from_spki::<RSA2048, SHA256, MGF1<SHA384, 32>>(spki).err(),
        Some(PKIXError::AlgorithmMismatch)
    );

    // Without parameters the key is not limited; under another algorithm it is not a PSS key.
    let unlimited = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid::ID_RSASSA_PSS),
        ..spki.clone()
    };
    rsa_pss_public_key_from_spki::<RSA2048, SHA384, Conventional>(&unlimited).unwrap();
    rsa_pss_public_key_from_spki::<RSA2048, SHA1, NoSalt<SHA1>>(&unlimited).unwrap();
    let rsa_encryption = rsa_subject_public_key_info(spki.subject_public_key.data()).unwrap();
    assert_eq!(
        rsa_pss_public_key_from_spki::<RSA2048, SHA256, Conventional>(&rsa_encryption).err(),
        Some(PKIXError::AlgorithmMismatch)
    );
    let null = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier {
            algorithm: oid::ID_RSASSA_PSS,
            parameters: Some(AlgorithmParameters::Null(Null)),
        },
        ..spki.clone()
    };
    assert_eq!(
        rsa_pss_public_key_from_spki::<RSA2048, SHA256, Conventional>(&null).err(),
        Some(PKIXError::AlgorithmMismatch)
    );
}

fn key_pair() -> RSAPrivateComponents<RSA2048> {
    let (_, sk) = RSAPrivateKey::<Pss<SHA256>>::generate(&mut DefaultRNG::default()).unwrap();
    sk.components().clone()
}

/// A self-signed CA certificate over `spki`, signed by `signer`.
fn self_signed<S: ContentSigner>(spki: SubjectPublicKeyInfo<'_>, signer: S) -> Vec<u8> {
    let cn = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("Example RSA-PSS Root CA")),
    }];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let mut bc_scratch = [0u8; 16];
    let extensions = [BasicConstraints::ca().to_extension(true, &mut bc_scratch).unwrap()];
    let mut ext_scratch = [0u8; 32];
    let tbs = TBSCertificate::new(
        Int::new(&[0x4A, 0x6F]).unwrap(),
        signer.algorithm_identifier(),
        name.clone(),
        Validity {
            not_before: Time::new(2026, 12, 10, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 12, 10, 0, 0, 0).unwrap(),
        },
        name,
        spki,
    )
    .with_extensions(Extensions::from_slice(&extensions, &mut ext_scratch).unwrap());
    let mut der = vec![0u8; 2048];
    let len = sign_tbs_certificate_out(&tbs, signer, &mut der).unwrap();
    der.truncate(len);
    der
}

/// What `openssl x509 -text` prints for `der`, after `openssl verify` has accepted it as its
/// own issuer; `None` if OpenSSL is not installed.
fn openssl_verifies(der: &[u8], tag: &str) -> Option<String> {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("bc-x509-pss-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let der_path = dir.join("self.der");
    let pem_path = dir.join("self.pem");
    std::fs::write(&der_path, der).unwrap();
    let text = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-text", "-in"])
        .arg(&der_path)
        .arg("-out")
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(text.status.success(), "{}", String::from_utf8_lossy(&text.stderr));
    let text = std::fs::read_to_string(&pem_path).unwrap();
    let verify = Command::new("openssl")
        .args(["verify", "-check_ss_sig", "-CAfile"])
        .arg(&pem_path)
        .arg(&pem_path)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
    Some(text)
}

#[test]
fn certificates_signed_here_verify_and_openssl_agrees() {
    let components = key_pair();
    let mut pk_der = [0u8; SIG_LEN + 20];
    let pk_len = rsa_public_key_out(
        components.key::<Pss<SHA256>>().pub_key().unwrap().components(),
        &mut pk_der,
    )
    .unwrap();
    let pk_der = &pk_der[..pk_len];
    let mut rng = DefaultRNG::default();

    // SHA-256 with a key under rsaEncryption.
    let sk = components.key::<Pss<SHA256>>();
    let der = self_signed(
        rsa_subject_public_key_info(pk_der).unwrap(),
        KeySigner::new(&sk, &mut rng).unwrap(),
    );
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.signature_algorithm, Pss::<SHA256>::algorithm_identifier());
    assert_eq!(cert.signature_value.data().len(), SIG_LEN);
    let pk: RSAPublicKey<Pss<SHA256>> =
        rsa_public_components_from_spki(&cert.tbs().subject_public_key_info).unwrap().into_key();
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    if let Some(text) = openssl_verifies(&der, "256") {
        assert!(text.contains("Signature Algorithm: rsassaPss"), "{text}");
        assert!(text.contains("Hash Algorithm: sha256"), "{text}");
        assert!(text.contains("Mask Algorithm: mgf1 with sha256"), "{text}");
        assert!(text.contains("Salt Length: 0x20"), "{text}");
        assert!(text.contains("Public Key Algorithm: rsaEncryption"), "{text}");
    }

    // SHA-384 with a key limited to it, MGF1 with SHA-256 and a 20-octet salt.
    type Spelled = MGF1<SHA256, 20>;
    let sk = components.key::<Pss<SHA384, Spelled>>();
    let der = self_signed(
        rsa_pss_subject_public_key_info::<SHA384, Spelled>(pk_der).unwrap(),
        KeySigner::new(&sk, &mut rng).unwrap(),
    );
    let cert = Certificate::from_der(&der).unwrap();
    let spki = &cert.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm, cert.signature_algorithm);
    let pk = rsa_pss_public_key_from_spki::<RSA2048, SHA384, Spelled>(spki).unwrap();
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    if let Some(text) = openssl_verifies(&der, "384") {
        assert!(text.contains("Public Key Algorithm: rsassaPss"), "{text}");
        assert!(text.contains("Hash Algorithm: sha384"), "{text}");
        assert!(text.contains("Mask Algorithm: mgf1 with sha256"), "{text}");
        assert!(text.contains("Salt Length: 0x14 (default)"), "{text}");
    }

    // No salt: the deterministic role, and the same certificate twice.
    let sk = components.key::<Pss<SHA512, NoSalt<SHA512>>>();
    let sign = || {
        self_signed(
            rsa_subject_public_key_info(pk_der).unwrap(),
            DeterministicKeySigner::new(&sk).unwrap(),
        )
    };
    let der = sign();
    assert_eq!(der, sign());
    let cert = Certificate::from_der(&der).unwrap();
    let pk = sk.pub_key().unwrap();
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    if let Some(text) = openssl_verifies(&der, "512") {
        assert!(text.contains("Hash Algorithm: sha512"), "{text}");
        assert!(text.contains("Salt Length: 0x0"), "{text}");
    }
}

/// RFC 8692 Section 4.1.1: "the encoding MUST omit the parameters field".
#[test]
fn the_shake_forms_are_their_own_identifiers_without_parameters() {
    let components = key_pair();
    let mut pk_der = [0u8; SIG_LEN + 20];
    let pk_len = rsa_public_key_out(
        components.key::<Pss<SHAKE128>>().pub_key().unwrap().components(),
        &mut pk_der,
    )
    .unwrap();
    let pk_der = &pk_der[..pk_len];
    let mut rng = DefaultRNG::default();

    let sk128 = components.key::<Pss<SHAKE128>>();
    let sk256 = components.key::<Pss<SHAKE256>>();
    let der128 = self_signed(
        rsa_subject_public_key_info(pk_der).unwrap(),
        KeySigner::new(&sk128, &mut rng).unwrap(),
    );
    let der256 = self_signed(
        rsa_subject_public_key_info(pk_der).unwrap(),
        KeySigner::new(&sk256, &mut rng).unwrap(),
    );
    let cert128 = Certificate::from_der(&der128).unwrap();
    let cert256 = Certificate::from_der(&der256).unwrap();
    assert_eq!(cert128.signature_algorithm, AlgorithmIdentifier::new(oid::ID_RSASSA_PSS_SHAKE128));
    assert_eq!(cert256.signature_algorithm, AlgorithmIdentifier::new(oid::ID_RSASSA_PSS_SHAKE256));
    let pk128 = sk128.pub_key().unwrap();
    let pk256 = sk256.pub_key().unwrap();
    cert128.verify_signature(&KeyVerifierProvider::new(&pk128)).unwrap();
    cert256.verify_signature(&KeyVerifierProvider::new(&pk256)).unwrap();
    // Each key serves its own identifier only, and not with parameters.
    assert_eq!(
        cert128.verify_signature(&KeyVerifierProvider::new(&pk256)),
        Err(PKIXError::AlgorithmMismatch)
    );
    assert_eq!(
        cert256.verify_signature(&KeyVerifierProvider::new(&pk128)),
        Err(PKIXError::AlgorithmMismatch)
    );
    let with_null = AlgorithmIdentifier {
        algorithm: oid::ID_RSASSA_PSS_SHAKE128,
        parameters: Some(AlgorithmParameters::Null(Null)),
    };
    assert!(matches!(
        KeyVerifierProvider::new(&pk128).verifier(&with_null, &[]),
        Err(PKIXError::AlgorithmMismatch)
    ));
}

/// Whether `provider` takes `params` as its identifier, and then verifies `cert`.
fn serves<P: ContentVerifierProvider>(
    provider: &P,
    params: Option<&[u8]>,
    cert: &Certificate<'_>,
) -> bool {
    let algorithm = match params {
        Some(params) => pss_identifier(params),
        None => AlgorithmIdentifier::new(oid::ID_RSASSA_PSS),
    };
    match provider.verifier(&algorithm, cert.signature_value.data()) {
        Ok(mut verifier) => {
            verifier.do_update(cert.tbs_raw());
            verifier.do_verify_final().unwrap();
            true
        }
        Err(e) => {
            assert_eq!(e, PKIXError::AlgorithmMismatch);
            false
        }
    }
}

/// RFC 4055 Sections 2.1 and 3.1: a hash identifier's parameters NULL or absent, a default
/// absent or written out, and a trailer field absent or 1 are all the same parameters; the
/// functions, the salt length and the trailer field themselves are not negotiable.
#[test]
fn a_verifier_takes_every_encoding_of_its_parameters_and_no_others() {
    let components = key_pair();
    let mut pk_der = [0u8; SIG_LEN + 20];
    let pk_len = rsa_public_key_out(
        components.key::<Pss<SHA256>>().pub_key().unwrap().components(),
        &mut pk_der,
    )
    .unwrap();
    let spki = || rsa_subject_public_key_info(&pk_der[..pk_len]).unwrap();
    let mut rng = DefaultRNG::default();

    let sk = components.key::<Pss<SHA256>>();
    let der = self_signed(spki(), KeySigner::new(&sk, &mut rng).unwrap());
    let cert = Certificate::from_der(&der).unwrap();
    let pk = sk.pub_key().unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    let sha256 = Some(SHA256_OID);
    for (taken, encoding) in [
        (true, params(sha256, sha256, Some(32), None, NULL)),
        (true, params(sha256, sha256, Some(32), None, &[])),
        (true, params(sha256, sha256, Some(32), Some(1), NULL)),
        (false, params(sha256, sha256, Some(32), Some(2), NULL)),
        (false, params(sha256, sha256, Some(31), None, NULL)),
        (false, params(sha256, sha256, Some(33), None, NULL)),
        (false, params(sha256, sha256, None, None, NULL)),
        (false, params(sha256, None, Some(32), None, NULL)),
        (false, params(sha256, Some(SHA384_OID), Some(32), None, NULL)),
        (false, params(Some(SHA384_OID), sha256, Some(32), None, NULL)),
        (false, params(None, sha256, Some(32), None, NULL)),
        (false, vec![0x30, 0x00]),
        // The hash identifier's parameters are NULL or absent, nothing else.
        (false, params(sha256, sha256, Some(32), None, SHA256_OID)),
        // A salt length that is not a length.
        (false, common::seq(&[&common::tlv(0xA2, &common::tlv(0x02, &[0xFF]))])),
    ] {
        assert_eq!(serves(&provider, Some(&encoding), &cert), taken, "{encoding:02x?}");
    }
    // "The parameters MUST be present" on a signature, and are not NULL.
    assert!(!serves(&provider, None, &cert));
    let null = AlgorithmIdentifier {
        algorithm: oid::ID_RSASSA_PSS,
        parameters: Some(AlgorithmParameters::Null(Null)),
    };
    assert!(matches!(provider.verifier(&null, &[]), Err(PKIXError::AlgorithmMismatch)));
    // Another mask generation function, here the PSS identifier where id-mgf1 belongs.
    let pss_oid: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
    let other_mgf = common::seq(&[
        &common::tlv(0xA0, &common::seq(&[SHA256_OID, NULL])),
        &common::tlv(0xA1, &common::seq(&[pss_oid, &common::seq(&[SHA256_OID, NULL])])),
        &common::tlv(0xA2, &common::tlv(0x02, &[32])),
    ]);
    assert!(!serves(&provider, Some(&other_mgf), &cert));

    // The all-default parameters, SHA-1 with a 20-octet salt: a SHA-1 key verifies and does
    // not sign, so the identifier alone is asked about.
    let sha1 = components
        .key::<Pss<SHA256>>()
        .pub_key()
        .unwrap()
        .components()
        .key::<Pss<SHA1, MGF1<SHA1, 20>>>();
    let provider = KeyVerifierProvider::new(&sha1);
    let sha1_oid = Some(SHA1_OID);
    for (taken, encoding) in [
        (true, vec![0x30, 0x00]),
        (true, params(sha1_oid, sha1_oid, Some(20), Some(1), NULL)),
        (true, params(sha1_oid, None, None, None, &[])),
        (true, params(None, sha1_oid, None, None, NULL)),
        (true, params(None, None, Some(20), None, NULL)),
        (false, params(None, None, Some(21), None, NULL)),
        (false, params(sha256, None, None, None, NULL)),
        (false, params(None, sha256, None, None, NULL)),
    ] {
        let algorithm = pss_identifier(&encoding);
        assert_eq!(provider.verifier(&algorithm, &[]).is_ok(), taken, "{encoding:02x?}");
    }
}
