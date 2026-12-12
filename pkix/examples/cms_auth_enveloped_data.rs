//! CMS authenticated-enveloped-data (RFC 5083): content encrypted and authenticated under
//! AES-256-GCM (RFC 5084) for a recipient who holds a key-encryption key, then opened.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example cms_auth_enveloped_data
//! ```

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::cms::{AuthEnvelopedDataBuilder, ContentInfo};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap,
};
use bouncycastle_rng::DefaultRNG;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DefaultRNG::default();
    let content = b"The quick brown fox jumps over the lazy dog.";

    // The key-encryption key both sides hold, and the name the message gives it.
    let kek = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)?;
    let key_wrap = AESKeyWrap::<32>::from_key_material(&kek)?;

    // The sender: a fresh AES-256-GCM key and nonce, wrapped for the recipient. The
    // content-type attribute is authenticated with the content.
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng)?;
    let mut scratch = Vec::new();
    let mut builder =
        AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch).with_content_type_attribute();
    builder.add_kek_recipient(b"kek-2026", &key_wrap, &encryptor)?;
    let message = builder.finish(content, encryptor)?;
    println!("authenticated-enveloped-data: {} octets", message.len());

    // The recipient: nothing is written out unless the tag verifies.
    let info = ContentInfo::from_ber(&message, &mut [])?;
    let enveloped = info.auth_enveloped_data()?;
    let recipient = enveloped.recipient_for_kek(b"kek-2026")?;
    let opened = enveloped.decrypt(&recipient, &key_wrap, &AESInputDecryptorProvider::new())?;
    assert_eq!(opened, content);
    println!("opened: {}", String::from_utf8_lossy(&opened));
    Ok(())
}
