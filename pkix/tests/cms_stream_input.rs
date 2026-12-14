//! `StreamInput` over the three stream readers: what it hands on is what a reader stepped
//! by hand finds, however the source delivers the message and whatever the capacity.

#![cfg(all(feature = "std", feature = "aes", feature = "ecdsa"))]

use std::io::{self, Read};

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, CMSError, EnvelopedDataBuilder,
    EnvelopedDataStreamReader, SignedDataBuilder, SignedDataStreamReader, SignerIdentifier,
    StreamInput,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{
    AEADDecryptStreamKey, DecryptStreamKey, KeySigner, OutputEncryptor,
};
use bouncycastle_rng::DefaultRNG;

/// A source that gives `feed` octets a call.
struct Trickle<'a>(&'a [u8], usize);

impl Read for Trickle<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let len = self.1.min(out.len()).min(self.0.len());
        let (now, later) = self.0.split_at(len);
        out[..len].copy_from_slice(now);
        self.0 = later;
        Ok(len)
    }
}

fn content() -> Vec<u8> {
    (0..5000u32).map(|i| (i * 7 + i / 255) as u8).collect()
}

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// Every delivery and capacity the readers are tried at.
fn deliveries() -> impl Iterator<Item = (usize, usize)> {
    [1, 3, 64, 100_000].into_iter().flat_map(|feed| [1, 16, 4096].map(|capacity| (feed, capacity)))
}

#[test]
fn authenticated_enveloped_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut scratch = vec![0u8; 8192];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    let mut message = vec![0u8; content.len() + 512];
    let len = builder.finish_out(&content, &mut message).unwrap();
    message.truncate(len);

    let read = |message: &[u8], feed, capacity| -> io::Result<Vec<u8>> {
        let mut scratch = [0u8; 512];
        let mut reader = AuthEnvelopedDataStreamReader::new(&mut scratch);
        let mut input = StreamInput::new(Trickle(message, feed), capacity);
        input.read_header(&mut reader)?;
        let key = {
            let header = reader.header().unwrap();
            let recipient = header.recipients().next().unwrap().unwrap();
            header
                .stream_key(
                    &recipient.clone().into(),
                    &key_wrap(),
                    &AESInputDecryptorProvider::new(),
                )
                .unwrap()
        };
        let mut stream = key.decrypt_stream();
        let mut plain = Vec::new();
        while let Some(piece) = input.read_decrypted(&mut reader, &mut stream)? {
            assert!(!piece.is_empty());
            plain.extend_from_slice(piece);
        }
        plain.extend_from_slice(input.finish_decrypted(&reader, stream)?);
        Ok(plain)
    };
    for (feed, capacity) in deliveries() {
        assert_eq!(read(&message, feed, capacity).unwrap(), content, "{feed} {capacity}");
    }

    // A message cut short is the source ending early, wherever it is cut.
    for cut in [0, 1, 20, message.len() / 2, message.len() - 1] {
        assert!(read(&message[..cut], 64, 64).is_err(), "{cut}");
    }
    // A changed tag, the last octets of the content's encoding, is refused at the finish,
    // as the reader's error, and a changed content likewise.
    for at in [message.len() - 1, message.len() / 2] {
        let mut changed = message.clone();
        changed[at] ^= 1;
        let error = read(&changed, 64, 64).unwrap_err();
        assert!(error.get_ref().is_some_and(|e| e.is::<CMSError>()), "{at} {error:?}");
    }
    // What the reader refuses is its error, as the source of the I/O error.
    let error = read(&[0x04, 0x00], 64, 64).unwrap_err();
    assert!(error.get_ref().is_some_and(|e| e.is::<CMSError>()), "{error:?}");
}

#[test]
fn enveloped_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 8192];
    let mut message = vec![0u8; 512 + encryptor.encrypted_len(content.len())];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    let len = builder.finish_out(&content, &mut message).unwrap();
    message.truncate(len);

    for (feed, capacity) in deliveries() {
        let mut scratch = [0u8; 512];
        let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
        let mut input = StreamInput::new(Trickle(&message, feed), capacity);
        input.read_header(&mut reader).unwrap();
        let key = {
            let header = reader.header().unwrap();
            let recipient = header.recipients().next().unwrap().unwrap();
            header
                .stream_key(
                    &recipient.clone().into(),
                    &key_wrap(),
                    &AESInputDecryptorProvider::new(),
                )
                .unwrap()
        };
        // The content before the header is refused, and nothing of the input is shown.
        let mut early = key.decrypt_stream();
        let mut unread = StreamInput::new(Trickle(&message, feed), capacity);
        let mut other_scratch = [0u8; 512];
        let mut other = EnvelopedDataStreamReader::new(&mut other_scratch);
        assert!(unread.read_decrypted(&mut other, &mut early).is_err());
        assert_eq!(format!("{unread:?}"), "StreamInput { eof: false, .. }");

        let mut stream = key.decrypt_stream();
        let mut plain = Vec::new();
        while let Some(piece) = input.read_decrypted(&mut reader, &mut stream).unwrap() {
            // A piece that completes no block is not handed on empty.
            assert!(!piece.is_empty());
            plain.extend_from_slice(piece);
        }
        // The end is the end however often it is asked for.
        assert!(input.read_decrypted(&mut reader, &mut stream).unwrap().is_none());
        plain.extend_from_slice(input.finish_decrypted(&reader, stream).unwrap());
        assert_eq!(plain, content, "{feed} {capacity}");
    }
}

#[test]
fn signed_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"signer"));
    let mut scratch = vec![0u8; 4096];
    let mut builder = SignedDataBuilder::<1>::new_bounded(&content, &mut scratch);
    builder.add_signer(&sid, KeySigner::new(&sk, &mut rng).unwrap()).unwrap();
    let mut message = vec![0u8; content.len() + 1024];
    let len = builder.finish_out(&mut message).unwrap();
    message.truncate(len);

    for (feed, capacity) in deliveries() {
        let mut scratch = vec![0u8; 4096];
        let mut reader = SignedDataStreamReader::new(&mut scratch);
        let mut input = StreamInput::new(Trickle(&message, feed), capacity);
        input.read_header(&mut reader).unwrap();
        let mut read = Vec::new();
        while let Some(piece) = input.read_content(&mut reader).unwrap() {
            read.extend_from_slice(piece);
        }
        assert_eq!(read, content, "{feed} {capacity}");
        assert_eq!(reader.trailer().unwrap().signers().count(), 1);
    }
}
