//! Verifies a DER certificate's signature with the issuer's public key, the algorithms read
//! from the certificates rather than named by the caller: the issuer's
//! `subjectPublicKeyInfo` gives the key, and the `signatureAlgorithm` the signature it
//! must verify.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example x509_verify_by_oid -- cert.der [issuer.der]
//! ```
//!
//! Without an issuer the certificate is taken as self-signed and its own key is used, which
//! proves only that the certificate is consistent with itself: a relying party takes the
//! issuer key from a certificate it already trusts.

use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::x509::Certificate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let cert_path = args.next().ok_or("usage: x509_verify_by_oid cert.der [issuer.der]")?;
    let cert_der = std::fs::read(&cert_path)?;
    let issuer_der = args.next().map(std::fs::read).transpose()?;

    let certificate = Certificate::from_der(&cert_der)?;
    let issuer = issuer_der.as_deref().map(Certificate::from_der).transpose()?;
    let issuer = issuer.as_ref().unwrap_or(&certificate);

    let issuer_key = &issuer.tbs().subject_public_key_info.algorithm;
    println!("certificate:         {cert_path}");
    println!("signature algorithm: {}", certificate.signature_algorithm.algorithm);
    println!("issuer key:          {}", issuer_key.algorithm);

    // The provider holds a key of whichever type the issuer's key is; a key the library
    // has no type for is refused here, and a signature algorithm the key does not make at
    // verification.
    let provider = AnyKeyVerifierProvider::from_certificate(issuer)?;
    certificate.verify_signature(&provider)?;
    println!("signature:           verified");
    Ok(())
}
