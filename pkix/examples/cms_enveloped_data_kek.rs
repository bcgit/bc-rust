//! Creates a CMS enveloped-data message (RFC 5652 Section 6) whose content is encrypted with
//! AES-128 in CBC mode under a fresh content key, the content key wrapped for one recipient
//! under a 128-bit key-encryption key with the AES key wrap (RFC 3565), writes the DER to
//! the path given as the first argument (default `enveloped.der`), then opens it again as
//! the recipient would.
//!
//! ```text
//! cargo run -p bouncycastle-pkix --example cms_enveloped_data_kek -- enveloped.der
//! openssl cms -decrypt -inform DER -in enveloped.der \
//!     -secretkey 000102030405060708090a0b0c0d0e0f -secretkeyid 6b656b2d31
//! ```

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::cms::{ContentInfo, EnvelopedDataBuilder, RecipientInfo};
use bouncycastle_pkix::operator::aes::{
    AesInputDecryptorProvider, AesKeyWrap, AesMode, AesOutputEncryptor,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// The key-encryption key both sides hold, and the identifier the message names it by.
const KEK: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const KEK_ID: &[u8] = b"kek-1";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = &std::env::args().nth(1).unwrap_or_else(|| "enveloped.der".to_owned());
    let mut rng = DefaultRNG::default();

    // The key wrap over the shared key-encryption key.
    let kek = KeyMaterial::<16>::from_bytes_as_type(&KEK, KeyType::SymmetricCipherKey)?;
    let wrap = AesKeyWrap::<16>::from_key_material(&kek)?;

    // --- Creating ---------------------------------------------------------------------

    // The content encryptor draws a 128-bit content key and an IV; the key length is the
    // type's, the mode is chosen here.
    let encryptor = AesOutputEncryptor::<16>::new(AesMode::Cbc, &mut rng)?;

    // One recipient: the content key wrapped under the key-encryption key, named `kek-1`.
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_kek_recipient(KEK_ID, &wrap, &encryptor)?;
    let message = builder.finish(CONTENT, encryptor)?;
    std::fs::write(path, &message)?;
    println!("wrote {path}: {} bytes", message.len());

    // --- Opening ------------------------------------------------------------------------

    let bytes = std::fs::read(path)?;
    let info = ContentInfo::from_ber(&bytes, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let algorithm = enveloped.content_encryption_algorithm();
    println!("content encryption:  {}", algorithm.algorithm);

    // The recipient finds its entry by the key identifier, unwraps the content key with its
    // key-encryption key, and decrypts; the provider reads the cipher, mode and IV from the
    // message's algorithm identifier.
    let recipient = enveloped.recipient_for_kek(KEK_ID)?;
    if let RecipientInfo::Kek(kek_recipient) = recipient.info() {
        println!("key encryption:      {}", kek_recipient.key_encryption_algorithm.algorithm);
    }
    let content = enveloped.decrypt(&recipient, &wrap, &AesInputDecryptorProvider::new())?;
    println!("content:             {:?}", String::from_utf8_lossy(&content));
    assert_eq!(content, CONTENT);
    Ok(())
}
