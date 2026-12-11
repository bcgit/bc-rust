//! Creates a self-signed ML-DSA-65 CA certificate and an RSA-2048 end-entity certificate
//! it issues, writes their DER to the paths given as the first and second arguments
//! (defaults `ca.der` and `ee.der`), then reads them back and verifies each signature.
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example x509_certificate_chain -- ca.der ee.der
//! openssl x509 -inform DER -in ca.der -noout -text   # OpenSSL 3.5 or later reads ML-DSA
//! cargo run -p bouncycastle-pkix --example x509_verify_by_oid -- ee.der ca.der
//! ```
//!
//! Both are signed by the CA's key, so both follow RFC 9881: `id-ml-dsa-65` with absent
//! parameters as the signature algorithm, the raw signature as the `signatureValue`, and an
//! empty context string; the CA's `subjectPublicKey` is its FIPS 204 public key. The
//! end-entity key follows RFC 4055 Section 1.2: `rsaEncryption` with NULL parameters and
//! the DER `RSAPublicKey`. The CA's extensions are what RFC 5280 asks of a CA certificate:
//! basicConstraints `cA TRUE` and keyUsage `keyCertSign | cRLSign`, both critical.

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_modexp::rsa::RSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    BasicConstraints, Certificate, CertificateBuilder, ExtensionsBuilder, KeyUsage, NameBuilder,
    Time, Validity,
};
use bouncycastle_pqc::mldsa::{MLDSA65PrivateKey, MLDSA65PublicKey};
use bouncycastle_rng::DefaultRNG;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let ca_path = &args.next().unwrap_or_else(|| "ca.der".to_owned());
    let ee_path = &args.next().unwrap_or_else(|| "ee.der".to_owned());
    let mut rng = DefaultRNG::default();

    // --- The CA -------------------------------------------------------------------------

    // The CA's key pair. The public key goes into its certificate; the private key signs
    // both certificates.
    let (ca_pk, ca_sk) = MLDSA65PrivateKey::generate(&mut rng)?;
    let mut ca_spki_scratch = Vec::new();

    // The distinguished name, one attribute per relative distinguished name, as a CA would
    // usually write it: O and CN. The name is encoded into a buffer the caller owns.
    let mut ca_name_scratch = Vec::new();
    let ca_name = NameBuilder::new_vec_backed(&mut ca_name_scratch)
        .with_organization("Example Pty Ltd")
        .with_common_name("Example ML-DSA-65 Root CA")
        .finish()?;

    // The two extensions a CA certificate carries.
    let mut ca_extensions_scratch = Vec::new();
    let ca_extensions = ExtensionsBuilder::new_vec_backed(&mut ca_extensions_scratch)
        .with_basic_constraints(true, BasicConstraints::ca())
        .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
        .finish()?;

    // What the CA decides, signed with a signer over its key (a key held in a device would
    // implement ContentSigner itself). The signature algorithm is the signer's.
    let ca_der = CertificateBuilder::self_signed(
        Int::new(&[0x4A, 0x6F])?,
        ca_name.clone(),
        Validity::new(Time::new(2026, 11, 15, 0, 0, 0)?, Time::new(2036, 11, 15, 0, 0, 0)?),
        ca_pk.to_spki_vec_backed(&mut ca_spki_scratch)?,
    )
    .with_extensions(ca_extensions)
    .sign(KeySigner::new(&ca_sk, &mut rng)?)?;
    std::fs::write(ca_path, &ca_der)?;

    // --- The end entity -----------------------------------------------------------------

    // The subject's key pair (FIPS 186-5 key generation; slow in a debug build). Only the
    // public key reaches the CA, which signs the certificate with its own.
    let (ee_pk, _ee_sk) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng)?;
    let mut ee_spki_scratch = Vec::new();
    let mut ee_name_scratch = Vec::new();
    let ee_name = NameBuilder::new_vec_backed(&mut ee_name_scratch)
        .with_organization("Example Pty Ltd")
        .with_common_name("Example RSA Signer")
        .finish()?;
    let mut ee_extensions_scratch = Vec::new();
    let ee_extensions = ExtensionsBuilder::new_vec_backed(&mut ee_extensions_scratch)
        .with_basic_constraints(true, BasicConstraints::end_entity())
        .with_key_usage(true, KeyUsage::digitalSignature)
        .finish()?;
    let ee_der = CertificateBuilder::new(
        Int::new(&[0x4A, 0x70])?,
        ca_name,
        Validity::new(Time::new(2026, 12, 10, 0, 0, 0)?, Time::new(2027, 12, 10, 0, 0, 0)?),
        ee_name,
        ee_pk.to_spki_vec_backed(&mut ee_spki_scratch)?,
    )
    .with_extensions(ee_extensions)
    .sign(KeySigner::new(&ca_sk, &mut rng)?)?;
    std::fs::write(ee_path, &ee_der)?;

    // --- Reading back -------------------------------------------------------------------

    // Both verify with the key from the CA's subjectPublicKeyInfo. A real relying party
    // takes that key from a certificate it already trusts, not one it just read.
    let ca = Certificate::from_der(&ca_der)?;
    let ee = Certificate::from_der(&ee_der)?;
    let ca_key: MLDSA65PublicKey = ca.public_key()?;
    ca.verify_signature(&KeyVerifierProvider::new(&ca_key))?;
    ee.verify_signature(&KeyVerifierProvider::new(&ca_key))?;

    for (path, der, certificate) in [(ca_path, &ca_der, &ca), (ee_path, &ee_der, &ee)] {
        println!("wrote {path}: {} bytes", der.len());
        println!("  signature algorithm: {}", certificate.signature_algorithm.algorithm);
        println!("  serial number:       {:02X?}", certificate.tbs().serial_number.as_bytes());
        let (y, m, d, ..) = certificate.tbs().validity.not_after.fields();
        println!("  not after:           {y:04}-{m:02}-{d:02}");
        let extensions = certificate.extensions().expect("a v3 certificate");
        let bc = extensions.basic_constraints()?.expect("basicConstraints");
        println!("  cA:                  {}", bc.is_ca());
        let ku = extensions.key_usage()?.expect("keyUsage");
        println!("  keyCertSign:         {}", ku.has(KeyUsage::keyCertSign));
        println!("  signature:           verified with the CA's key");
    }
    Ok(())
}
