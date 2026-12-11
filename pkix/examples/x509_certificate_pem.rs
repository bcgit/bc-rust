//! Issues a self-signed ECDSA P-256 certificate and writes it as a PEM object (RFC 7468),
//! then reads the PEM back and verifies the certificate.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example x509_certificate_pem
//! ```

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
    let mut spki_scratch = Vec::new();

    let mut name_scratch = Vec::new();
    let name =
        NameBuilder::new_vec_backed(&mut name_scratch).with_common_name("Example CA").finish()?;

    // The certificate, as DER.
    let der = CertificateBuilder::self_signed(
        Int::new(&[0x01])?,
        name,
        Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .sign(KeySigner::new(&sk, &mut rng)?)?;

    // The same, as a PEM object.
    let text = pem::encode(label::CERTIFICATE, &der)?;
    print!("{text}");

    // And back: the block is found by its label, decoded, and the certificate verified.
    let block = pem::parse(text.as_bytes())?;
    assert_eq!(block.label(), label::CERTIFICATE);
    let decoded = block.decode()?;
    let certificate = Certificate::from_der(&decoded)?;
    certificate.verify_signature(&KeyVerifierProvider::new(&pk))?;
    println!("read back and verified");
    Ok(())
}
