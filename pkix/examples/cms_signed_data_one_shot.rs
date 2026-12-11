//! Creates a CMS signed-data message in one call, `sign_data`: one signer, an RSA-2048 key
//! under RSASSA-PKCS1-v1_5 and SHA-256, with its self-signed certificate inside the message
//! (`cms_signed_data_round_trip` has the builder, for several signers). Writes the DER
//! to the path given as the first argument (default `signed.der`) and the certificate beside
//! it as `<path>.cert.der`, then parses the file back and verifies the signer with the key
//! from the message's certificate.
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example cms_signed_data_one_shot -- signed.der
//! openssl x509 -inform DER -in signed.der.cert.der -out signer.pem
//! openssl cms -verify -inform DER -in signed.der -CAfile signer.pem -purpose any
//! ```
//!
//! The signer follows RFC 5754: `sha256WithRSAEncryption` with NULL parameters as the
//! signature algorithm (Section 3.2) and `id-sha256` as the digest algorithm (Section 2.2),
//! with the content-type and message-digest attributes signed.
//!
//! Taking the key from the message's own certificate proves only that the message is
//! consistent with itself; a real relying party trusts the certificate first (RFC 5652
//! Section 5.6).

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
use bouncycastle_modexp::rsa::{RSAPrivateKey, RSAPublicKey};
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::cms::{ContentInfo, SignerIdentifier, sign_data};
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

/// The signature algorithm; the key types carry it.
type Alg = RSA2048_PKCS1_v1_5_SHA256;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = &std::env::args().nth(1).unwrap_or_else(|| "signed.der".to_owned());
    let mut rng = DefaultRNG::default();

    // --- Creating ---------------------------------------------------------------------

    // The signer: an RSA-2048 key pair (slow to generate in a debug build) and a
    // self-signed certificate for it, made with the `x509` module.
    let (pk, sk) = RSAPrivateKey::<Alg>::generate(&mut rng)?;
    let mut spki_scratch = Vec::new();
    let mut name_scratch = Vec::new();
    let name = NameBuilder::new_vec_backed(&mut name_scratch)
        .with_common_name("Example RSA CMS Signer")
        .finish()?;
    let cert_der = CertificateBuilder::self_signed(
        Int::new(&[0x10, 0x01])?,
        name,
        Validity::new(Time::new(2026, 12, 10, 0, 0, 0)?, Time::new(2027, 12, 10, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .sign(DeterministicKeySigner::new(&sk)?)?;
    let certificate = Certificate::from_der(&cert_der)?;

    // The signed-data: one signer, a ContentSigner over the key (the deterministic one,
    // since RSASSA-PKCS1-v1_5 draws nothing), named by its certificate's issuer and serial
    // number, with the certificate carried in the message. The signer supplies the
    // signature algorithm and the digest, SHA-256.
    let sid = SignerIdentifier::from_certificate(&certificate);
    let signer = DeterministicKeySigner::new(&sk)?;
    let message = sign_data(CONTENT, &sid, Some(&certificate), signer)?;
    std::fs::write(path, &message)?;
    std::fs::write(format!("{path}.cert.der"), cert_der)?;
    println!("wrote {path}: {} bytes", message.len());

    // --- Parsing ------------------------------------------------------------------------

    let bytes = std::fs::read(path)?;
    let info = ContentInfo::from_ber(&bytes, &mut [])?;
    let signed = info.signed_data()?;
    let content = signed.content().ok_or("the content is not in the message")?;
    println!("content:             {:?}", String::from_utf8_lossy(content));
    println!("certificates:        {}", signed.certificates().count());

    for signer in signed.signers() {
        let signer = signer?;
        println!("  digest algorithm:  {}", signer.digest_algorithm.algorithm);
        println!("  signature:         {}", signer.signature_algorithm.algorithm);

        // The key comes from the certificate the message carries for this signer, as the
        // type this verifier expects: a key of another algorithm is refused here.
        // (`cms_signed_data_round_trip` takes the algorithm from the certificate.)
        let found = signed.find_certificate(&signer.sid)?.ok_or("no certificate for the signer")?;
        let key: RSAPublicKey<Alg> = found.public_key()?;
        signed.verify_signer(&signer, &KeyVerifierProvider::new(&key))?;
        println!("  verified:          yes, with the key from the message's certificate");
    }
    Ok(())
}
