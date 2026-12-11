//! Creates a CMS signed-data message carrying two signers, an
//! ML-DSA-65 key whose self-signed certificate travels inside the message and an ECDSA P-256
//! key named by a subject key identifier, writes the DER to the path given as the first
//! argument (default `signed.der`), then parses the file back as a relying party would: for
//! each signer, finds the key (from the message's certificate, whatever its algorithm, or a
//! key the application holds) and verifies the signer over the
//! encapsulated content.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example cms_signed_data_round_trip -- signed.der
//! openssl asn1parse -inform DER -in signed.der      # the structure, with any OpenSSL
//! ```
//!
//! Taking the key from the message's own certificate proves only that the message is
//! consistent with itself; a real relying party trusts the certificate first (RFC 5652
//! Section 5.6).

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{Int, OctetString};
use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder, SignerIdentifier};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    BasicConstraints, Certificate, CertificateBuilder, ExtensionsBuilder, KeyUsage, NameBuilder,
    Time, Validity,
};
use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = &std::env::args().nth(1).unwrap_or_else(|| "signed.der".to_owned());
    let mut rng = DefaultRNG::default();

    // --- Creating ---------------------------------------------------------------------

    // The signer: an ML-DSA-65 key pair and a self-signed certificate for it, made with the
    // `x509` module (RFC 9881 conventions).
    let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng)?;
    let mut spki_scratch = Vec::new();
    let mut name_scratch = Vec::new();
    let name = NameBuilder::new_vec_backed(&mut name_scratch)
        .with_common_name("Example CMS Signer")
        .finish()?;
    let mut extensions_scratch = Vec::new();
    let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions_scratch)
        .with_basic_constraints(true, BasicConstraints::end_entity())
        .with_key_usage(true, KeyUsage::digitalSignature)
        .finish()?;
    let cert_der = CertificateBuilder::self_signed(
        Int::new(&[0x10, 0x01])?,
        name,
        Validity::new(Time::new(2026, 11, 15, 0, 0, 0)?, Time::new(2027, 11, 15, 0, 0, 0)?),
        pk.to_spki_vec_backed(&mut spki_scratch)?,
    )
    .with_extensions(extensions)
    .sign(KeySigner::new(&sk, &mut rng)?)?;
    let certificate = Certificate::from_der(&cert_der)?;

    // A second signer: an ECDSA P-256 key the recipient already knows, named by a subject
    // key identifier, so no certificate travels for it.
    let (ec_pk, ec_sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
    let ec_key_id = [0x5A; 20];

    // The signed-data: both signers, each a ContentSigner over its key (a key in a device
    // would implement ContentSigner itself), each with the content-type and message-digest
    // attributes signed (SHA-512 for ML-DSA-65 per RFC 9882 Section 3.3, SHA-256 for ECDSA
    // P-256), and the ML-DSA certificate carried in the message.
    let ml_sid = SignerIdentifier::from_certificate(&certificate);
    let ec_sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&ec_key_id));
    let certificates = [certificate];
    let mut scratch = Vec::new();
    let mut builder =
        SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch).with_certificates(&certificates);
    builder.add_signer(&ml_sid, KeySigner::new(&sk, &mut rng)?)?;
    builder.add_signer(&ec_sid, KeySigner::new(&ec_sk, &mut rng)?)?;
    let message = builder.finish()?;
    std::fs::write(path, &message)?;
    println!("wrote {path}: {} bytes", message.len());

    // --- Parsing ------------------------------------------------------------------------

    let bytes = std::fs::read(path)?;
    let info = ContentInfo::from_ber(&bytes, &mut [])?;
    println!("content type:        {}", info.content_type);
    let signed = info.signed_data()?;
    println!("version:             {}", signed.version);
    let content = signed.content().ok_or("the content is not in the message")?;
    println!("content:             {:?}", String::from_utf8_lossy(content));
    println!("certificates:        {}", signed.certificates().count());

    for signer in signed.signers() {
        let signer = signer?;
        let who = match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(ias) => {
                format!("issuer and serial {:02X?}", ias.serial_number.as_bytes())
            }
            SignerIdentifier::SubjectKeyIdentifier(ski) => {
                format!("key identifier {:02X?}", ski.as_bytes())
            }
        };
        println!("signer:              {who}");
        println!("  digest algorithm:  {}", signer.digest_algorithm.algorithm);
        println!("  signature:         {}", signer.signature_algorithm.algorithm);
        if let Some(attributes) = &signer.signed_attrs {
            println!("  content-type attr: {}", attributes.content_type()?);
            let digest = attributes.message_digest()?;
            println!("  message digest:    {} bytes", digest.as_bytes().len());
        }

        // The key: from the certificate the message carries when it carries one; for the
        // ECDSA signer, the one the application holds for that key identifier.
        if let Some(found) = signed.find_certificate(&signer.sid)? {
            // The key's type is read from the certificate at run time. A relying party
            // that expects one algorithm names it: `let key: MLDSA65PublicKey =
            // found.public_key()?`, verified through `KeyVerifierProvider::new(&key)`.
            let provider = AnyKeyVerifierProvider::from_certificate(&found)?;
            signed.verify_signer(&signer, &provider)?;
            println!("  verified:          yes, with the key from the message's certificate");
        } else if signer.sid == ec_sid {
            signed.verify_signer(&signer, &KeyVerifierProvider::new(&ec_pk))?;
            println!("  verified:          yes, with the application's ECDSA key");
        } else {
            println!("  verified:          no, an unknown signer");
        }
    }
    Ok(())
}
