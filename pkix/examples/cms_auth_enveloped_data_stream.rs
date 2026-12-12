//! CMS authenticated-enveloped-data (RFC 5083) for content too large for one buffer: a
//! file is encrypted to a file and back under AES-256-GCM, 64 KiB at a time, for a
//! recipient who holds a key-encryption key. Memory use does not depend on the file's
//! size.
//!
//! ```text
//! cargo run --release -p bouncycastle-pkix --example cms_auth_enveloped_data_stream
//! ```

mod common;

use std::error::Error;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, StreamInput, StreamOutput,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap,
};
use bouncycastle_pkix::operator::{AEADDecryptStreamKey, OutputAEADEncryptor};
use bouncycastle_rng::DefaultRNG;

/// How much content is handled at a time.
const PIECE: usize = 64 * 1024;

/// Encrypts what `content` yields for the holder of `key_wrap`'s key, named `key_id`.
fn encrypt(
    mut content: impl Read,
    message: impl Write,
    key_id: &[u8],
    key_wrap: &AESKeyWrap<32>,
) -> Result<(), Box<dyn Error>> {
    let mut rng = DefaultRNG::default();
    // The content-encryption key and nonce are drawn here, and the key is wrapped for
    // the recipient as it is added.
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng)?;
    let mut scratch = Vec::new();
    let mut builder =
        AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch).with_content_type_attribute();
    builder.add_kek_recipient(key_id, key_wrap, &encryptor)?;

    // The cipher worker borrows its key, so the key is held here beside the writer.
    let key = encryptor.stream_key()?;

    // The writer does no I/O: the output sends on what it produces. First everything
    // before the content: recipients, algorithm, and the start of the content.
    let mut output = StreamOutput::new(message);
    let mut writer = builder.start_stream(&encryptor, &key, &mut output)?;

    // The content, each piece encrypted into one segment of the message.
    let mut piece = vec![0u8; PIECE];
    loop {
        let read = content.read(&mut piece)?;
        if read == 0 {
            break;
        }
        output.write_content(&mut writer, &piece[..read])?;
    }

    // The authenticated attributes and the tag.
    Ok(output.finish(writer)?)
}

/// Decrypts what `message` yields into `plaintext` with `key_wrap`'s key. The plaintext is
/// the message's only if this returns `Ok`: on an error the caller discards it.
fn decrypt(
    message: impl Read,
    mut plaintext: impl Write,
    key_id: &[u8],
    key_wrap: &AESKeyWrap<32>,
) -> Result<(), Box<dyn Error>> {
    // The reader does no I/O: the input reads the message for it, a piece at a time.
    // The scratch grows to hold the recipients and the attributes, not the content; a
    // slice in its place bounds them, for a message from elsewhere.
    let mut scratch = Vec::new();
    let mut reader = AuthEnvelopedDataStreamReader::new_vec_backed(&mut scratch);
    let mut input = StreamInput::new(message, PIECE);

    // Up to the content: the header names the recipients and the content cipher.
    input.read_header(&mut reader)?;
    let key = reader.stream_key_for_kek(key_id, key_wrap, &AESInputDecryptorProvider::new())?;
    let mut stream = key.decrypt_stream();

    // The content, decrypted as it arrives. Nothing here is authenticated yet.
    while let Some(piece) = input.read_decrypted(&mut reader, &mut stream)? {
        plaintext.write_all(piece)?;
    }

    // The tag, over the attributes that followed the content and the content itself.
    plaintext.write_all(input.finish_decrypted(&reader, stream)?)?;
    Ok(plaintext.flush()?)
}

fn main() -> Result<(), Box<dyn Error>> {
    common::in_temp_dir("bc-pkix-stream", run)
}

fn run(dir: &Path) -> Result<(), Box<dyn Error>> {
    let (plain, message, opened) = (dir.join("plain"), dir.join("message"), dir.join("opened"));

    common::write_content(&plain)?;

    // The key-encryption key both sides hold, and the name the message gives it.
    let kek = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey)?;
    let key_wrap = AESKeyWrap::<32>::from_key_material(&kek)?;

    encrypt(File::open(&plain)?, BufWriter::new(File::create(&message)?), b"kek-1", &key_wrap)?;
    println!("{} octets of content", std::fs::metadata(&plain)?.len());
    println!("{} octets of message", std::fs::metadata(&message)?.len());

    // The plaintext goes to a file of its own, kept only once the tag has verified.
    let unverified = dir.join("opened.unverified");
    match decrypt(
        File::open(&message)?,
        BufWriter::new(File::create(&unverified)?),
        b"kek-1",
        &key_wrap,
    ) {
        Ok(()) => std::fs::rename(&unverified, &opened)?,
        Err(e) => {
            std::fs::remove_file(&unverified)?;
            return Err(e);
        }
    }
    assert_eq!(std::fs::read(&opened)?, std::fs::read(&plain)?);
    println!("opened and verified");

    // One changed octet in the middle of the message: nothing is kept.
    let mut changed = std::fs::read(&message)?;
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    let refused = decrypt(&changed[..], io::sink(), b"kek-1", &key_wrap);
    println!("a changed message: {}", refused.expect_err("the tag does not verify"));
    Ok(())
}
