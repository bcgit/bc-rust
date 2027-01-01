//! Interoperation with bc-java over SLH-DSA keys, certificates and signed-data, both
//! ways, when `BC_JAVA_CLASSPATH` names its provider, util and pkix jars and `java` (11 or
//! later, which runs a source file) is on the path (`tests/bc_java/SlhDsaInterop.java`).
#![cfg(all(feature = "slhdsa", feature = "std"))]

use std::process::{Command, Output};

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot, KeyPairGenerator};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder, SignerIdentifier};
use bouncycastle_pkix::operator::algorithms::SLHDSAParameterSet;
use bouncycastle_pkix::operator::slhdsa::SLHDSAKeyVerifierProvider;
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, RandomizedOneShotKeySigner, digest_identifier,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, NameBuilder, Time, Validity,
};
use bouncycastle_pqc::slhdsa::{
    PrivateKeyLen, PublicKeyLen, SLHDSA, SLHDSA_SHA2_128fParams, SLHDSA_SHAKE_192fParams,
    SLHDSAPrivateKey, SLHDSAPublicKey, SignatureLen,
};
use bouncycastle_rng::DefaultRNG;

const BC_JAVA_CONTENT: &[u8] = b"signed by bc-java";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `SlhDsaInterop.java` with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/SlhDsaInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

/// The lines bc-java printed, having succeeded.
fn lines(output: &Output) -> Vec<String> {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout.clone()).unwrap().lines().map(str::to_owned).collect()
}

/// bc-java verifies a certificate and a signed-data message made here, names the digest
/// RFC 9814 Section 4 gives the parameter set, and signs with the private key written
/// here; and a certificate, a message and a private key it made are read and verified
/// here, the key being the certificate's.
fn both_ways<P, D, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    name: &str,
    digest_oid: &str,
) where
    P: SLHDSAParameterSet<
            PkEncoded = [u8; PK_LEN],
            SkEncoded = [u8; SK_LEN],
            SigEncoded = [u8; SIG_LEN],
            ContentDigest = D,
        > + PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + SignatureLen<SIG_LEN>,
    D: HashOneShot + HashAlgParams + AlgorithmOID,
    SLHDSAPrivateKey<P>: KeyPairGenerator<PublicKey = SLHDSAPublicKey<P>, Error = SignatureError>
        + OneShotSigningKey<SLHDSA<P>, SIG_LEN>,
    SLHDSAPublicKey<P>: OneShotVerifyingKey<SLHDSA<P>, SIG_LEN>,
{
    let mut rng = DefaultRNG::default();
    let (pk, sk) = SLHDSAPrivateKey::<P>::generate(&mut rng).unwrap();
    let (mut name_scratch, mut spki_scratch, mut gathered) =
        ([0u8; 64], vec![0u8; PK_LEN], [0u8; 512]);
    let subject = NameBuilder::new(&mut name_scratch).with_common_name("bc-rust").finish().unwrap();
    let validity = Validity::new(
        Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
    );
    let certificate_der = CertificateBuilder::self_signed(
        Int::new(&[0x01]).unwrap(),
        subject,
        validity,
        pk.to_spki(&mut spki_scratch).unwrap(),
    )
    .sign(RandomizedOneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(&sk, &mut rng, &mut gathered))
    .unwrap();
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    let mut scratch = vec![0u8; 2 * SIG_LEN + 2048];
    let mut signed = SignedDataBuilder::<1>::new_bounded(b"signed by bc-rust", &mut scratch);
    let signer =
        RandomizedOneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(&sk, &mut rng, &mut gathered);
    signed.add_signer(&sid, signer).unwrap();
    let mut message = vec![0u8; 2 * SIG_LEN + 2048];
    let len = signed.finish_out(&mut message).unwrap();
    let (mut key_scratch, mut key_der) = (vec![0u8; SK_LEN], vec![0u8; SK_LEN + 32]);
    let key_len =
        sk.to_private_key_info(&mut key_scratch).unwrap().encode_out(&mut key_der).unwrap();

    let args = [
        "verify",
        &to_hex(&certificate_der),
        &to_hex(&message[..len]),
        &to_hex(&key_der[..key_len]),
    ];
    let Some(output) = bc_java(&args) else { return };
    let printed = lines(&output);
    assert_eq!(printed[0], "valid");
    assert_eq!(printed[1], format!("digest={digest_oid}"));
    pk.verify(BC_JAVA_CONTENT, &[], &from_hex(&printed[2])).unwrap();
    // Not with a bit of the signature changed.
    message[len - 1] ^= 0x01;
    let args = [
        "verify",
        &to_hex(&certificate_der),
        &to_hex(&message[..len]),
        &to_hex(&key_der[..key_len]),
    ];
    assert!(!bc_java(&args).unwrap().status.success());

    let printed = lines(&bc_java(&["make", name]).unwrap());
    let (certificate_der, message, key_der) =
        (from_hex(&printed[0]), from_hex(&printed[1]), from_hex(&printed[2]));
    let certificate = Certificate::from_der(&certificate_der).unwrap();
    let algorithm = AlgorithmIdentifier::new(P::ALGORITHM);
    assert_eq!(certificate.signature_algorithm, algorithm);
    let pk: SLHDSAPublicKey<P> = certificate.public_key().unwrap();
    let provider = SLHDSAKeyVerifierProvider::new(&pk);
    certificate.verify_signature(&provider).unwrap();
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    certificate.verify_signature(&any).unwrap();
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.content().unwrap(), BC_JAVA_CONTENT);
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.signature_algorithm, algorithm);
    assert_eq!(signer.digest_algorithm, digest_identifier::<D>().unwrap());
    signed.verify_signer(&signer, &provider).unwrap();
    signed.verify_signer(&signer, &any).unwrap();
    let sk: SLHDSAPrivateKey<P> = PrivateKeyInfo::from_der(&key_der).unwrap().key().unwrap();
    assert_eq!(sk.pub_key().unwrap(), pk);
}

#[test]
fn slh_dsa_sha2_128f() {
    both_ways::<SLHDSA_SHA2_128fParams, SHA256, 32, 64, 17088>(
        "SLH-DSA-SHA2-128F", "2.16.840.1.101.3.4.2.1",
    );
}

#[test]
fn slh_dsa_shake_192f() {
    both_ways::<SLHDSA_SHAKE_192fParams, SHAKE256, 48, 96, 35664>(
        "SLH-DSA-SHAKE-192F",
        "2.16.840.1.101.3.4.2.12",
    );
}
