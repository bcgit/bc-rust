//! Enveloped-data written and read a piece at a time: round trips at sizes and piece
//! lengths that cross every boundary, against the whole-buffer API, and against OpenSSL in
//! both directions when it is installed.

#![cfg(all(feature = "alloc", feature = "aes"))]

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_pkix::asn1::{ErrorKind, OctetString};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, EnvelopedDataBuilder, EnvelopedDataStreamReader,
    EnvelopedDataStreamWriter, RecipientIdentifier, SEGMENT_OVERHEAD, StreamEvent,
};
use bouncycastle_pkix::operator::aes::{
    AESAlgorithm, AESKeyLen, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{
    DecryptStream, DecryptStreamKey, EncryptStream, MAX_STREAM_FINAL_LEN,
};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::KW;

const KEK_HEX: &str = "000102030405060708090a0b0c0d0e0f";

fn key_wrap() -> AESKeyWrap<16> {
    let bytes: Vec<u8> = (0u8..16).collect();
    let kek = KeyMaterial::<16>::from_bytes_as_type(&bytes, AES128Key::<KW>::KEY_TYPE).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// A message over `content`, given to the writer `piece` octets at a time.
fn write<const KEY_LEN: usize>(mode: AESMode, content: &[u8], piece: usize) -> Vec<u8>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<KEY_LEN>::new(mode, &mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();

    let mut message = Vec::new();
    let mut out = vec![0u8; 512 + piece + SEGMENT_OVERHEAD + 16];
    let mut key = None;
    let (len, mut writer, mut stream) = builder.start_stream_out(&mut key, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    for part in content.chunks(piece) {
        assert!(out.len() >= SEGMENT_OVERHEAD + stream.update_out_len(part.len()));
        let len = writer.update_out(&mut stream, part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let len = writer.finish_out(stream, &mut out[..EnvelopedDataStreamWriter::FINISH_LEN]).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// Reads `message` with the input arriving `feed` octets at a time, and returns the
/// content.
fn read(message: &[u8], feed: usize) -> Result<Vec<u8>, CMSError> {
    let mut scratch = [0u8; 512];
    let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
    let (mut buffer, mut fed) = (Vec::new(), 0);
    // The caller's side of a step: more input after a NeedMore, what was consumed dropped.
    let mut more = |buffer: &mut Vec<u8>, at_least: usize| {
        while buffer.len() < at_least && fed < message.len() {
            let end = (fed + feed).min(message.len());
            buffer.extend_from_slice(&message[fed..end]);
            fed = end;
        }
        fed == message.len()
    };
    let mut eof = more(&mut buffer, 1);
    loop {
        let step = reader.step(&buffer, eof)?;
        let event = match step.event {
            StreamEvent::NeedMore { at_least } => Some(at_least),
            StreamEvent::Header => None,
            other => panic!("before the header: {other:?}"),
        };
        buffer.drain(..step.consumed);
        match event {
            Some(at_least) => {
                assert!(!eof, "more is wanted than there is");
                let wanted = at_least.max(buffer.len() + 1);
                eof = more(&mut buffer, wanted);
            }
            None => break,
        }
    }
    let key = {
        let header = reader.header()?;
        assert_eq!(header.version, 2);
        assert_eq!(header.recipient_for_kek(b"kek-2").unwrap_err(), CMSError::NoRecipient);
        let named = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"kek-1"));
        assert_eq!(header.recipient_for(&named).unwrap_err(), CMSError::NoRecipient);
        let recipient = header.recipient_for_kek(b"kek-1")?;
        header.stream_key(&recipient, &key_wrap())?
    };
    let mut stream = key.decrypt_stream();
    let mut plain = Vec::new();
    let mut out = Vec::new();
    loop {
        let step = reader.step(&buffer, eof)?;
        let consumed = step.consumed;
        let need = match step.event {
            StreamEvent::NeedMore { at_least } => Some(at_least),
            StreamEvent::Content(piece) => {
                out.resize(stream.update_out_len(piece.len()), 0);
                let len = stream.update_out(piece, &mut out)?;
                plain.extend_from_slice(&out[..len]);
                None
            }
            StreamEvent::End => {
                buffer.drain(..consumed);
                assert!(buffer.is_empty() && eof);
                break;
            }
            StreamEvent::Header => panic!("a second header"),
        };
        buffer.drain(..consumed);
        if let Some(at_least) = need {
            assert!(!eof || buffer.len() >= at_least, "more is wanted than there is");
            let wanted = at_least.max(buffer.len() + 1);
            eof = more(&mut buffer, wanted);
        }
    }
    let mut last = [0u8; MAX_STREAM_FINAL_LEN];
    let len = stream.finish_out(&mut last)?;
    plain.extend_from_slice(&last[..len]);
    Ok(plain)
}

#[test]
fn messages_round_trip_at_every_boundary() {
    for len in [0, 1, 15, 16, 17, 127, 128, 129, 1000, 65_536, 70_001] {
        let content = content(len);
        for (piece, feed) in [(1, 1), (7, 3), (16, 16), (100, 4096), (65_536, 70_000)] {
            if len > 2000 && piece < 16 {
                continue;
            }
            for mode in [AESMode::CBC, AESMode::CFB, AESMode::CFB8] {
                let message = write::<16>(mode, &content, piece);
                assert_eq!(read(&message, feed).unwrap(), content, "{len} {piece} {feed} {mode:?}");
            }
        }
    }
    let content = content(3000);
    assert_eq!(read(&write::<24>(AESMode::CBC, &content, 500), 64).unwrap(), content);
    assert_eq!(read(&write::<32>(AESMode::CFB, &content, 500), 64).unwrap(), content);
}

#[test]
fn a_megabyte_is_written_and_read_in_kilobytes() {
    let content = content(1 << 20);
    let message = write::<32>(AESMode::CBC, &content, 1024);
    assert_eq!(read(&message, 1024).unwrap(), content);
}

/// What the whole-buffer builder writes, DER with the content in one piece, is read as a
/// stream.
#[test]
fn a_der_message_is_read_as_a_stream() {
    let content = content(5000);
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 8192];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    let mut message = vec![0u8; 8192];
    let len = builder.finish_out(&content, &mut message).unwrap();
    message.truncate(len);
    for feed in [1, 17, 8192] {
        assert_eq!(read(&message, feed).unwrap(), content);
    }
}

/// The content type is read as a value: its length may be in BER's long form.
#[test]
fn a_content_type_with_a_long_form_length_is_read() {
    let content = content(100);
    let message = write::<16>(AESMode::CBC, &content, 40);
    assert_eq!(message[..4], [0x30, 0x80, 0x06, 0x09]);
    let long_form = [&message[..3], &[0x81, 0x09], &message[4..]].concat();
    assert_eq!(read(&long_form, 16).unwrap(), content);
}

#[test]
fn what_is_not_a_message_is_refused() {
    let content = content(100);
    let message = write::<16>(AESMode::CBC, &content, 32);

    // Cut short anywhere, the message is truncated, never complete.
    for cut in [1, 10, message.len() / 2, message.len() - 2, message.len() - 1] {
        let error = read(&message[..cut], 16).unwrap_err();
        let CMSError::ASN1(error) = error else { panic!("{cut}: {error:?}") };
        assert_eq!(*error.kind(), ErrorKind::Truncated, "{cut}");
    }
    // Another content type.
    let mut other = message.clone();
    let position = other.windows(2).position(|w| w == [0x07, 0x03]).unwrap();
    other[position + 1] = 0x02;
    assert!(matches!(read(&other, 16), Err(CMSError::NotEnvelopedData)));

    // A header longer than the scratch.
    let mut scratch = [0u8; 40];
    let mut reader = EnvelopedDataStreamReader::new(&mut scratch);
    let error = reader.step(&message, true).unwrap_err();
    let CMSError::ASN1(error) = error else { panic!("{error:?}") };
    assert!(matches!(error.kind(), ErrorKind::InsufficientSize { .. }));

    // A segment that is not an OCTET STRING. The content's [0] is found from the end, where
    // the lengths are fixed: before it lie the wrapped key and the IV, in which any two octets
    // may turn up. After it, three segments of 32 octets and one of 16, each with a header of
    // two, and the ten octets that end the five indefinite lengths.
    let mut bad = message.clone();
    let position = bad.len() - 10 - 18 - 3 * 34 - 2;
    assert_eq!(bad[position..position + 3], [0xa0, 0x80, 0x04]);
    bad[position + 2] = 0x0c;
    assert!(read(&bad, 4096).is_err());

    // A changed ciphertext is the cipher's to refuse, at the padding. The content's 100 octets
    // end in a block of 4 with 12 octets of padding, each 0x0c, the last segment; a bit changed
    // in the last octet of the block before it is, in CBC, that bit changed in the last octet
    // of the padding, 0x0d, which the eleven before it do not match whatever the key. (A change
    // to the last block itself leaves 16 octets that no one chose, which are sometimes padding.)
    let mut changed = message.clone();
    let segment = changed.len() - 10 - 18;
    assert_eq!(changed[segment..segment + 2], [0x04, 0x10]);
    assert_eq!(changed[segment + 18..], [0u8; 10]);
    changed[segment - 1] ^= 1;
    assert!(read(&changed, 4096).is_err());

    // The writer's buffers.
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    let mut small = [0xffu8; 20];
    // The place holds another message's cipher, which goes whether or not this one starts.
    use bouncycastle_pkix::operator::OutputEncryptor as _;
    let mut key = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap().stream_key().ok();
    assert!(key.is_some());
    assert!(builder.start_stream_out(&mut key, &mut small).is_err());
    assert_eq!(small, [0u8; 20]);
    assert!(key.is_none());
    let mut scratch = [0u8; 512];
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let mut out = [0u8; 512];
    assert!(builder.start_stream_out(&mut None, &mut out).is_err(), "no recipient");
}

/// A place that held one message's cipher serves the next: each message is encrypted with
/// its own builder's, and opens.
#[test]
fn one_place_serves_one_message_after_another() {
    let mut rng = DefaultRNG::default();
    let content = content(100);
    let mut key = None;
    for _ in 0..2 {
        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut scratch = [0u8; 512];
        let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
        builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
        let mut out = vec![0u8; 1024];
        let (len, mut writer, mut stream) = builder.start_stream_out(&mut key, &mut out).unwrap();
        let mut message = out[..len].to_vec();
        let len = writer.update_out(&mut stream, &content, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
        let len = writer.finish_out(stream, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
        assert_eq!(read(&message, 64).unwrap(), content);
    }
}

fn openssl(args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().ok()?;
    let _ = writer.join();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(output.stdout)
}

/// OpenSSL opens what the stream writer wrote, and the stream reader opens what OpenSSL
/// wrote with `-stream`, its content in segments. Skipped without `openssl` on the path.
#[test]
fn openssl_reads_and_writes_the_same_streams() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping");
        return;
    }
    let content = content(100_000);
    let secret = ["-secretkey", KEK_HEX, "-secretkeyid", "6b656b2d31"];

    let message = write::<32>(AESMode::CBC, &content, 4096);
    let mut args = vec!["cms", "-decrypt", "-binary", "-inform", "DER"];
    args.extend_from_slice(&secret);
    assert_eq!(openssl(&args, &message).unwrap(), content);

    for (flag, stream) in [("-aes-128-cbc", "-stream"), ("-aes-256-cbc", "-noindef")] {
        let mut args = vec!["cms", "-encrypt", "-binary", "-outform", "DER", flag, stream];
        args.extend_from_slice(&secret);
        let message = openssl(&args, &content).unwrap();
        // A stream has its content in segments, which the whole-buffer reader needs its
        // scratch for.
        assert_eq!(ContentInfo::from_ber(&message, &mut []).is_ok(), stream == "-noindef");
        let mut scratch = Vec::new();
        ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap().enveloped_data().unwrap();
        assert_eq!(read(&message, 1000).unwrap(), content, "{flag} {stream}");
    }
}

/// `message` read whole, through a scratch, and opened as its first recipient.
fn whole(message: &[u8]) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(message, &mut scratch)?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.recipients().next().unwrap()?;
    let mut out = vec![0u8; message.len()];
    let len = enveloped.decrypt_out(&recipient.clone().into(), &key_wrap(), &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// What the stream writer writes, BER with the encrypted content in segments under its
/// IMPLICIT tag, is read whole through the scratch.
#[test]
fn a_stream_is_read_whole() {
    for (len, piece) in [(0, 16), (1, 1), (1000, 7), (70_001, 4096)] {
        let content = content(len);
        let message = write::<16>(AESMode::CBC, &content, piece);
        let Err(CMSError::ASN1(e)) = ContentInfo::from_ber(&message, &mut []) else {
            panic!("read with no scratch")
        };
        assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }), "{e:?}");
        assert_eq!(whole(&message).unwrap(), content, "{len}");
    }
}
