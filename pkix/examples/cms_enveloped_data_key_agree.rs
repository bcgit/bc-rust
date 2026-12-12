//! CMS enveloped-data for two key agreement recipients (RFC 5652 Section 6.2.2), one message
//! each of them opens: ephemeral-static ECDH on P-256 with the X9.63 KDF over SHA-256
//! (RFC 5753 Section 3.1), and ephemeral-static X25519 with HKDF over SHA-256, the user
//! keying material as its salt (RFC 8418). For each the sender generates an ephemeral key,
//! derives a key-encryption key and wraps the AES-256 content-encryption key under it; the
//! recipient reverses that with its private key, taking the scheme and the key wrap from
//! the message.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example cms_enveloped_data_key_agree
//! ```

use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey};
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{ContentInfo, EnvelopedDataBuilder, RecipientIdentifier};
use bouncycastle_pkix::operator::aes::{AESInputDecryptorProvider, AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::ecdh::ECDHKeyWrapper;
use bouncycastle_pkix::operator::key_agree::KeyAgreeRecipientKeyUnwrapper;
use bouncycastle_pkix::operator::xdh::{XDH_HKDF, XDHKeyWrapper};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();

    // The recipients' key pairs. The message names each recipient's certificate, here by
    // its key identifier; `RecipientIdentifier::from_certificate` names one by issuer and
    // serial number, and `certificate.public_key()` gives the key.
    let (p256_pk, p256_sk) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
    let (x25519_pk, x25519_sk) = X25519PrivateKey::generate(&mut rng)?;
    let p256_rid = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"p256-key-1"));
    let x25519_rid = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"x25519-key-1"));

    // The sender: a wrapper to each recipient's key, with user keying material that is
    // unique to the message (RFC 5753 recommends it; RFC 8418's HKDF takes it as the salt).
    let mut ukm = [0u8; 16];
    rng.next_bytes_out(&mut ukm)?;
    let p256_wrapper = ECDHKeyWrapper::<_, SHA256, 32>::new(&p256_pk, &mut rng)?.with_ukm(&ukm);
    let x25519_wrapper =
        XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 32>::new(&x25519_pk, &mut rng)?.with_ukm(&ukm);

    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng)?;
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_key_agree_recipient(&p256_rid, &p256_wrapper, &encryptor)?;
    builder.add_key_agree_recipient(&x25519_rid, &x25519_wrapper, &encryptor)?;
    let message = builder.finish(CONTENT, encryptor)?;
    println!("enveloped-data: {} octets", message.len());

    // Each recipient: its entry among the message's, then the content.
    let info = ContentInfo::from_ber(&message, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let provider = AESInputDecryptorProvider::new();

    let recipient = enveloped.recipient_for(&p256_rid)?;
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&p256_sk);
    let by_p256 = enveloped.decrypt(&recipient, &unwrapper, &provider)?;

    let recipient = enveloped.recipient_for(&x25519_rid)?;
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&x25519_sk);
    let by_x25519 = enveloped.decrypt(&recipient, &unwrapper, &provider)?;
    assert_eq!(by_p256, CONTENT);
    assert_eq!(by_x25519, CONTENT);
    println!("opened by each: {}", String::from_utf8_lossy(&by_p256));
    Ok(())
}
