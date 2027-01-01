//! `StreamOutput` over the stream writers: what reaches the destination is what a writer
//! driven by hand produces, whatever the piece size.

#![cfg(all(feature = "std", feature = "aes", feature = "ecdsa"))]

use std::io::{self, Write};

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{Hash, KeyPairGenerator};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Int, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamWriter, CMSError, EnvelopedDataBuilder,
    EnvelopedDataStreamWriter, SEGMENT_OVERHEAD, SignedDataStreamBuilder, SignerIdentifier,
    StreamOutput,
};
use bouncycastle_pkix::operator::DeterministicKeySigner;
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

fn content() -> Vec<u8> {
    (0..5000u32).map(|i| (i * 7 + i / 255) as u8).collect()
}

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// A builder whose encryptor has the same key and IV at every call.
fn enveloped<'s>(scratch: &'s mut [u8]) -> EnvelopedDataBuilder<'s, AESOutputEncryptor<16>> {
    let mut rng = FixedSeedRNG::new([0x42u8; 64]);
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(scratch, encryptor);
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    builder
}

/// A builder whose encryptor has the same key and nonce at every call.
fn auth_enveloped<'s>(
    scratch: &'s mut [u8],
) -> AuthEnvelopedDataBuilder<'s, AES_GCMOutputEncryptor<16>> {
    let mut rng = FixedSeedRNG::new([0x42u8; 64]);
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder =
        AuthEnvelopedDataBuilder::new(scratch, encryptor).with_content_type_attribute();
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    builder
}

const PIECES: [usize; 5] = [1, 15, 16, 1000, 100_000];

/// A destination that takes `room` octets and then fails, counting its flushes.
struct Limited {
    taken: Vec<u8>,
    room: usize,
    flushes: usize,
}

impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.taken.len() + bytes.len() > self.room {
            return Err(io::Error::other("full"));
        }
        self.taken.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn enveloped_data() {
    let content = content();
    for piece in PIECES {
        let (mut a, mut b) = ([0u8; 512], [0u8; 512]);

        let mut by_hand = Vec::new();
        let mut out = vec![0u8; 512 + piece + 16 + SEGMENT_OVERHEAD];
        let builder = enveloped(&mut a);
        let mut key = None;
        let (len, mut writer, mut stream) = builder.start_stream_out(&mut key, &mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);
        for part in content.chunks(piece) {
            let len = writer.update_out(&mut stream, part, &mut out).unwrap();
            by_hand.extend_from_slice(&out[..len]);
        }
        let len = writer.finish_out(stream, &mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);

        let mut output =
            StreamOutput::new(Limited { taken: Vec::new(), room: usize::MAX, flushes: 0 });
        let builder = enveloped(&mut b);
        let mut key = None;
        let mut writer = builder.start_stream(&mut key, &mut output).unwrap();
        for part in content.chunks(piece) {
            output.write_content(&mut writer, part).unwrap();
        }
        output.finish(writer).unwrap();
        let sent = output.into_inner();
        assert_eq!(sent.taken, by_hand, "{piece}");
        assert_eq!(sent.flushes, 1);
    }
}

#[test]
fn authenticated_enveloped_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let mut whole = Vec::new();
    for piece in PIECES {
        let (mut a, mut b) = ([0u8; 512], [0u8; 512]);
        let mut by_hand = Vec::new();
        let mut out = vec![0u8; 512 + piece + SEGMENT_OVERHEAD];
        let builder = auth_enveloped(&mut a);
        let mut key = None;
        let (len, mut writer, mut stream) = builder.start_stream_out(&mut key, &mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);
        for part in content.chunks(piece) {
            let len = writer.update_out(&mut stream, part, &mut out).unwrap();
            by_hand.extend_from_slice(&out[..len]);
        }
        let len = writer.finish_out(stream, &mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);

        let mut output = StreamOutput::new(Vec::new());
        let builder = auth_enveloped(&mut b);
        let mut key = None;
        let mut writer = builder.start_stream(&mut key, &mut output).unwrap();
        for part in content.chunks(piece) {
            output.write_content(&mut writer, part).unwrap();
        }
        output.finish(writer).unwrap();
        whole = output.into_inner();
        assert_eq!(whole, by_hand, "{piece}");
    }

    // A destination that fails is the error, wherever in the message it fails.
    for room in [0, 100, whole.len() - 1] {
        let mut scratch = [0u8; 512];
        let mut output = StreamOutput::new(Limited { taken: Vec::new(), room, flushes: 0 });
        let builder = auth_enveloped(&mut scratch);
        let mut key = None;
        let sent = builder.start_stream(&mut key, &mut output).and_then(|mut writer| {
            output.write_content(&mut writer, &content)?;
            output.finish(writer)
        });
        assert_eq!(sent.unwrap_err().to_string(), "full", "{room}");
        assert_eq!(output.into_inner().flushes, 0);
    }

    // What a builder refuses is its error, as the source of the I/O error, and nothing
    // is sent.
    let mut scratch = [0u8; 512];
    let mut output = StreamOutput::new(Vec::new());
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let none = AuthEnvelopedDataBuilder::new(&mut scratch, encryptor);
    // The place holds another message's cipher, which goes though this one does not start.
    let other = || {
        use bouncycastle_pkix::operator::OutputAEADEncryptor as _;
        AES_GCMOutputEncryptor::<16>::new(&mut DefaultRNG::default()).unwrap().stream_key().ok()
    };
    let mut key = other();
    let refused: io::Result<AuthEnvelopedDataStreamWriter> = output.start_with(512, |out| {
        none.start_stream_out(&mut key, out).map(|(len, writer, _)| (len, writer))
    });
    let error = refused.err().unwrap();
    assert!(error.get_ref().is_some_and(|e| e.is::<CMSError>()), "{error:?}");
    assert!(key.is_none());
    let mut key = other();
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let none = AuthEnvelopedDataBuilder::new(&mut scratch, encryptor);
    assert!(none.start_stream(&mut key, &mut output).is_err());
    assert!(key.is_none());
    // A buffer too small for what is written is the writer's refusal too.
    let small: io::Result<EnvelopedDataStreamWriter> = output.start_with(4, |out| {
        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
        builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
        builder.start_stream_out(&mut None, out).map(|(len, writer, _)| (len, writer))
    });
    assert!(small.err().unwrap().get_ref().is_some_and(|e| e.is::<CMSError>()));
    assert!(output.into_inner().is_empty());
}

/// The signed-data writer has no cipher, so each of its `_out` methods goes through
/// `write_with`.
#[test]
fn signed_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"signer"));
    let signer = || DeterministicKeySigner::new(&sk).unwrap();
    let mut hash = SHA256::new();
    hash.do_update(&content);
    let mut digest = [0u8; 32];
    hash.do_final_out(&mut digest);
    // With and without certificates: 40 of them are more than any fixed allowance.
    let mut name_scratch = [0u8; 64];
    let name = NameBuilder::new(&mut name_scratch).with_common_name("Signer").finish().unwrap();
    let (pk, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut spki_scratch = [0u8; ECDSAPublicKey::<P256, SHA256>::SPKI_SCRATCH_LEN];
    let der = CertificateBuilder::self_signed(
        Int::new(&[1]).unwrap(),
        name,
        Validity::new(
            Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            Time::new(2027, 1, 1, 0, 0, 0).unwrap(),
        ),
        pk.to_spki(&mut spki_scratch).unwrap(),
    )
    .sign(signer())
    .unwrap();
    let certificates = vec![Certificate::from_der(&der).unwrap(); 40];
    for (piece, carried) in
        PIECES.into_iter().zip([&certificates[..0], &certificates[..]].into_iter().cycle())
    {
        let builder = || {
            let mut builder = SignedDataStreamBuilder::new().with_certificates(carried);
            builder.add_signer(&sid, &signer()).unwrap();
            builder
        };
        let mut by_hand = Vec::new();
        let mut out = vec![0u8; 512 + piece + SEGMENT_OVERHEAD + 40 * der.len()];
        let (len, mut writer) = builder().start_stream_out(&mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);
        for part in content.chunks(piece) {
            let len = writer.update_out(part, &mut out).unwrap();
            by_hand.extend_from_slice(&out[..len]);
        }
        let len = writer.signer_out(&sid, signer(), &digest, &mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);
        let len = writer.finish_out(&mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);

        let mut output = StreamOutput::new(Vec::new());
        let mut writer = builder().start_stream(&mut output).unwrap();
        for part in content.chunks(piece) {
            output.write_signed_content(&mut writer, part).unwrap();
        }
        output.write_signer(&mut writer, &sid, signer()).unwrap();
        output.finish_signed(writer).unwrap();
        assert_eq!(output.into_inner(), by_hand, "{piece}");

        // A message that ends without a signer: the finish writes the certificates.
        let (len, writer) = builder().start_stream_out(&mut out).unwrap();
        let mut by_hand = out[..len].to_vec();
        let len = writer.finish_out(&mut out).unwrap();
        by_hand.extend_from_slice(&out[..len]);
        let mut output = StreamOutput::new(Vec::new());
        let writer = builder().start_stream(&mut output).unwrap();
        output.finish_signed(writer).unwrap();
        assert_eq!(output.into_inner(), by_hand, "{piece}");
    }
}

/// The buffer `start_stream` sizes holds as many recipients as the builder does, with
/// long key identifiers, and a builder's refusal is still its error.
#[test]
fn start_stream_sizes_its_own_buffer() {
    let mut rng = DefaultRNG::default();
    let id = [0x5A; 200];
    let (mut a, mut b, mut c) = (vec![0u8; 8192], vec![0u8; 8192], [0u8; 64]);

    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut a, encryptor);
    let mut key = None;
    for _ in 0..8 {
        builder.add_kek_recipient(&id, &key_wrap(), &mut rng).unwrap();
    }
    let mut output = StreamOutput::new(Vec::new());
    builder.start_stream(&mut key, &mut output).unwrap();
    assert!(output.into_inner().len() > 8 * 200);
    let mut output = StreamOutput::new(Vec::new());
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut unused = None;
    let none = EnvelopedDataBuilder::new(&mut c, encryptor).start_stream(&mut unused, &mut output);
    assert!(none.err().unwrap().get_ref().is_some_and(|e| e.is::<CMSError>()));

    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::new(&mut b, encryptor);
    let mut key = None;
    for _ in 0..8 {
        builder.add_kek_recipient(&id, &key_wrap(), &mut rng).unwrap();
    }
    let mut output = StreamOutput::new(Vec::new());
    builder.start_stream(&mut key, &mut output).unwrap();
    assert!(output.into_inner().len() > 8 * 200);
    let mut output = StreamOutput::new(Vec::new());
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut unused = None;
    let none =
        AuthEnvelopedDataBuilder::new(&mut c, encryptor).start_stream(&mut unused, &mut output);
    assert!(none.err().unwrap().get_ref().is_some_and(|e| e.is::<CMSError>()));
}

#[test]
fn debug_shows_nothing_of_what_was_written() {
    let mut output = StreamOutput::new(Vec::new());
    output
        .write_with(8, |out| {
            out[..4].copy_from_slice(b"KEY!");
            Ok::<_, CMSError>(4)
        })
        .unwrap();
    assert_eq!(format!("{output:?}"), "StreamOutput { .. }");
}
