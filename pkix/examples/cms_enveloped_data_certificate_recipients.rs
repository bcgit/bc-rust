//! Creates a CMS enveloped-data message (RFC 5652 Section 6) to two recipients'
//! certificates and opens it as each. The content is encrypted with AES-256 in CBC mode
//! under a fresh content key, which reaches one recipient by key transport, encrypted to
//! the certificate's RSA public key with RSAES-OAEP over SHA-256 (RFC 3560), and the other
//! through a KEM (RFC 9629): ML-KEM-768 encapsulates to the certificate's public key, HKDF
//! with SHA-256 derives a key-encryption key from the shared secret, and AES-Wrap-256
//! wraps the content key under it (RFC 9936). The DER is written to the path given as the
//! first argument (default `enveloped.der`).
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example cms_enveloped_data_certificate_recipients -- enveloped.der
//! openssl asn1parse -inform DER -in enveloped.der      # the structure, with any OpenSSL
//! ```

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey, RSAKEMPublicKey};
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::cms::{ContentInfo, EnvelopedDataBuilder, RecipientIdentifier};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::operator::aes::{AESInputDecryptorProvider, AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::kem::{KEM_AESKeyUnwrapper, KEM_AESKeyWrapper};
use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, NameBuilder, SubjectPublicKeyInfo, Time, Validity,
};
use bouncycastle_pqc::mlkem::{MLKEM768PrivateKey, MLKEM768PublicKey};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// A certificate for `spki` under `common_name`, issued by the example CA, as a recipient
/// would publish.
fn issue(
    serial: u8,
    common_name: &str,
    spki: SubjectPublicKeyInfo<'_>,
    ca_sk: &ECDSAPrivateKey<P256, SHA256>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (mut ca_scratch, mut subject_scratch) = (Vec::new(), Vec::new());
    let der = CertificateBuilder::new(
        Int::new(&[0x20, serial])?,
        NameBuilder::new_vec_backed(&mut ca_scratch).with_common_name("Example CA").finish()?,
        Validity::new(Time::new(2026, 12, 1, 0, 0, 0)?, Time::new(2027, 12, 1, 0, 0, 0)?),
        NameBuilder::new_vec_backed(&mut subject_scratch).with_common_name(common_name).finish()?,
        spki,
    )
    .sign(KeySigner::new(ca_sk, &mut DefaultRNG::default())?)?;
    Ok(der)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = &std::env::args().nth(1).unwrap_or_else(|| "enveloped.der".to_owned());
    let mut rng = DefaultRNG::default();

    // The recipients: an RSA-2048 key pair for key establishment (slow to generate in a
    // debug build) and an ML-KEM-768 key pair, each with a certificate from a CA (an ECDSA
    // P-256 key here).
    let (_, ca_sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
    let (rsa_pk, rsa_sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng)?;
    let (kem_pk, kem_sk) = MLKEM768PrivateKey::generate(&mut rng)?;
    let mut rsa_spki = Vec::new();
    let mut kem_spki = Vec::new();
    let rsa_der =
        issue(1, "Example RSA Recipient", rsa_pk.to_spki_vec_backed(&mut rsa_spki)?, &ca_sk)?;
    let kem_der =
        issue(2, "Example ML-KEM Recipient", kem_pk.to_spki_vec_backed(&mut kem_spki)?, &ca_sk)?;
    let rsa_certificate = Certificate::from_der(&rsa_der)?;
    let kem_certificate = Certificate::from_der(&kem_der)?;

    // --- Creating ---------------------------------------------------------------------

    // The sender has only the certificates: each key is read from its certificate, and
    // each recipient is named by its certificate's issuer and serial number.
    let rsa_pk: RSAKEMPublicKey<RSA2048> = rsa_certificate.public_key()?;
    let kem_pk: MLKEM768PublicKey = kem_certificate.public_key()?;
    let rsa_rid = RecipientIdentifier::from_certificate(&rsa_certificate);
    let kem_rid = RecipientIdentifier::from_certificate(&kem_certificate);

    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng)?;
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
    // A wrapper draws from the RNG it is made with, and holds it while it lives.
    let rsa_wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&rsa_pk, &mut rng);
    builder.add_key_trans_recipient(&rsa_rid, &rsa_wrapper, &encryptor)?;
    let kem_wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk, &mut rng);
    builder.add_kem_recipient(&kem_rid, &kem_wrapper, &encryptor)?;
    let message = builder.finish(CONTENT, encryptor)?;
    std::fs::write(path, &message)?;
    println!("wrote {path}: {} bytes", message.len());

    // --- Opening ------------------------------------------------------------------------

    let bytes = std::fs::read(path)?;
    let info = ContentInfo::from_ber(&bytes, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let algorithm = enveloped.content_encryption_algorithm();
    println!("content encryption:  {}", algorithm.algorithm);

    // Each recipient finds the entry that names its certificate and opens the message
    // with its private key: the same two calls whatever the recipient's kind, the
    // key-encryption algorithms being the ones the entry names.
    let provider = AESInputDecryptorProvider::new();

    let recipient = enveloped.recipient_for(&rsa_rid)?;
    let by_rsa = enveloped.decrypt(&recipient, &RSA_OAEPKeyUnwrapper::new(&rsa_sk), &provider)?;

    let recipient = enveloped.recipient_for(&kem_rid)?;
    let by_kem = enveloped.decrypt(&recipient, &KEM_AESKeyUnwrapper::new(&kem_sk), &provider)?;
    assert_eq!(by_rsa, CONTENT);
    assert_eq!(by_kem, CONTENT);
    println!("opened by each:      {:?}", String::from_utf8_lossy(&by_rsa));
    Ok(())
}
