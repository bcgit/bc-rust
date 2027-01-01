//! Authenticated-enveloped-data written and read a piece at a time: round trips with and
//! without authenticated attributes, what is refused, OpenSSL in both directions when it
//! is installed, and bc-java: messages it wrote with attributes are embedded, and with
//! `BC_JAVA_CLASSPATH` set to its provider, util and pkix jars it reads the ones written
//! here (`tests/bc_java/CmsAuthEnvelopedStreamInterop.java`).

#![cfg(all(feature = "alloc", feature = "aes"))]

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_pkix::asn1::{ErrorKind, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, AuthEnvelopedDataStreamWriter,
    CMSError, ContentInfo, RecipientIdentifier, SEGMENT_OVERHEAD, StreamEvent, oid,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESAlgorithm, AESKeyLen, AESKeyWrap,
};
use bouncycastle_pkix::operator::{AEADDecryptStream, AEADDecryptStreamKey, MAX_STREAM_FINAL_LEN};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::KW;

const KEK_HEX: &str = "000102030405060708090a0b0c0d0e0f";

fn key_wrap() -> AESKeyWrap<16> {
    let bytes: Vec<u8> = (0u8..16).collect();
    let key_type = <AES128Key<KW> as FromKeyMaterial<16>>::KEY_TYPE;
    let kek = KeyMaterial::<16>::from_bytes_as_type(&bytes, key_type).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 5 + i / 253) as u8).collect()
}

fn write<const KEY_LEN: usize>(content: &[u8], piece: usize, attributes: bool) -> Vec<u8>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<KEY_LEN>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    if attributes {
        builder = builder.with_content_type_attribute();
    }
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();

    let mut key = None;
    let mut message = Vec::new();
    let mut out = vec![0u8; 512 + piece + SEGMENT_OVERHEAD];
    let (len, mut writer, mut stream) = builder.start_stream_out(&mut key, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    for part in content.chunks(piece) {
        let len = writer.update_out(&mut stream, part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let finish = &mut out[..AuthEnvelopedDataStreamWriter::FINISH_LEN];
    let len = writer.finish_out(stream, finish).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// Steps `reader` over `message`, `feed` octets arriving at a time, as far as `until`
/// (the header or the end), handing the content to `on_content`. Returns where it got to.
fn drive(
    reader: &mut AuthEnvelopedDataStreamReader<'_>,
    message: &[u8],
    feed: usize,
    from: usize,
    until_header: bool,
    mut on_content: impl FnMut(&[u8]) -> Result<(), CMSError>,
) -> Result<usize, CMSError> {
    let mut start = from;
    let mut end = (start + feed).min(message.len());
    loop {
        let step = reader.step(&message[start..end], end == message.len())?;
        start += step.consumed;
        match step.event {
            StreamEvent::NeedMore { at_least } => {
                assert!(end < message.len(), "more is wanted than there is");
                end = (start + at_least.max(end - start + feed)).min(message.len());
            }
            StreamEvent::Header if until_header => return Ok(start),
            StreamEvent::Header => panic!("a second header"),
            StreamEvent::Content(piece) => on_content(piece)?,
            StreamEvent::End => return Ok(start),
        }
    }
}

/// Reads `message`, `feed` octets arriving at a time, in one pass.
fn read(message: &[u8], feed: usize) -> Result<Vec<u8>, CMSError> {
    read_into(message, feed, MAX_STREAM_FINAL_LEN)
}

/// [`read`] with `last_len` octets for the end of the content.
fn read_into(message: &[u8], feed: usize, last_len: usize) -> Result<Vec<u8>, CMSError> {
    let mut scratch = [0u8; 512];
    let mut reader = AuthEnvelopedDataStreamReader::new(&mut scratch);
    let at = drive(&mut reader, message, feed, 0, true, |_| Ok(()))?;
    let key = {
        let header = reader.header()?;
        assert_eq!(header.version, 0);
        assert_eq!(header.content_type, oid::ID_DATA);
        assert_eq!(header.recipient_for_kek(b"kek-2").unwrap_err(), CMSError::NoRecipient);
        let named = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"kek-1"));
        assert_eq!(header.recipient_for(&named).unwrap_err(), CMSError::NoRecipient);
        let recipient = header.recipient_for_kek(b"kek-1")?;
        header.stream_key(&recipient, &key_wrap())?
    };
    let mut stream = key.decrypt_stream();
    let mut plain = Vec::new();
    let mut out = Vec::new();
    let at = drive(&mut reader, message, feed, at, false, |piece| {
        out.resize(stream.update_out_len(piece.len()), 0);
        let len = stream.update_out(piece, &mut out)?;
        plain.extend_from_slice(&out[..len]);
        Ok(())
    })?;
    assert_eq!(at, message.len());
    let mut last = vec![0xAAu8; last_len];
    let len = reader.finish_out(stream, &mut last)?;
    assert!(last[len..].iter().all(|b| *b == 0));
    plain.extend_from_slice(&last[..len]);
    Ok(plain)
}

#[test]
fn messages_round_trip_with_and_without_attributes() {
    for len in [0, 1, 15, 16, 17, 1000, 70_001] {
        let content = content(len);
        for (piece, feed) in [(1, 1), (7, 3), (16, 16), (100, 4096), (65_536, 70_000)] {
            if len > 2000 && piece < 16 {
                continue;
            }
            let message = write::<16>(&content, piece, false);
            assert_eq!(read(&message, feed).unwrap(), content, "{len} {piece} {feed}");
            let message = write::<32>(&content, piece, true);
            assert_eq!(read(&message, feed).unwrap(), content, "{len} {piece} {feed}");
        }
    }
    let content = content(1 << 20);
    assert_eq!(read(&write::<24>(&content, 1024, true), 1024).unwrap(), content);
}

/// The attributes are authenticated as their DER encoding, so a message that has them in
/// another is authenticated over their DER form, which is written after the end of the
/// content when the message is read a piece at a time.
#[test]
fn attributes_that_are_not_der_are_authenticated_in_their_der_form() {
    let content = content(300);
    let message = write::<16>(&content, 64, true);
    // authAttrs [1], 26 octets of them: its length in the long form.
    let at = message.windows(2).rposition(|w| w == [0xa1, 0x1a]).unwrap();
    let mut long = message.clone();
    long.splice(at + 1..at + 2, [0x81, 0x1a]);
    // The one attribute's length in the long form, and the [1]'s an octet more.
    assert_eq!(message[at + 2..at + 4], [0x30, 0x18]);
    let mut inner = message.clone();
    inner.splice(at + 1..at + 4, [0x1b, 0x30, 0x81, 0x18]);
    for changed in [long, inner] {
        let short = read(&changed, 64).unwrap_err();
        assert!(
            matches!(short, CMSError::ASN1(e) if matches!(e.kind(), ErrorKind::InsufficientSize { .. }))
        );
        assert_eq!(read_into(&changed, 64, MAX_STREAM_FINAL_LEN + 40).unwrap(), content);
        assert_eq!(whole(&changed).unwrap(), content);
        // And with the content type they state changed, neither way.
        let mut other = changed.clone();
        let stated = other.len() - 22;
        other[stated] ^= 1;
        assert!(read_into(&other, 64, MAX_STREAM_FINAL_LEN + 40).is_err());
        assert!(whole(&other).is_err());
    }
    assert_eq!(read(&message, 64).unwrap(), content);
    assert_eq!(whole(&message).unwrap(), content);
}

/// The content type is read as a value: its length may be in BER's long form.
#[test]
fn a_content_type_with_a_long_form_length_is_read() {
    let content = content(100);
    let message = write::<16>(&content, 40, true);
    assert_eq!(message[..4], [0x30, 0x80, 0x06, 0x0b]);
    let long_form = [&message[..3], &[0x81][..], &message[3..]].concat();
    assert_eq!(read(&long_form, 16).unwrap(), content);
}

#[test]
fn what_was_changed_is_refused() {
    let content = content(300);
    for attributes in [false, true] {
        let message = write::<16>(&content, 64, attributes);
        assert_eq!(read(&message, 64).unwrap(), content);

        // The tag is the last OCTET STRING, before three end-of-contents.
        let mut changed = message.clone();
        let tag = changed.len() - 7;
        changed[tag] ^= 1;
        assert!(matches!(read(&changed, 64), Err(CMSError::PKIX(_))));

        // A ciphertext octet: the first segment follows the content's [0].
        let mut changed = message.clone();
        let mut at = changed.windows(2).position(|w| w == [0xa0, 0x80]).unwrap() + 2;
        at += changed[at..].windows(2).position(|w| w == [0xa0, 0x80]).unwrap() + 4;
        changed[at] ^= 1;
        assert!(matches!(read(&changed, 64), Err(CMSError::PKIX(_))));

        // Cut short.
        for cut in [message.len() - 1, message.len() - 8, message.len() / 2] {
            assert!(matches!(read(&message[..cut], 64), Err(CMSError::ASN1(_))), "{cut}");
        }
    }

    // An attribute octet: the content type's last arc.
    let message = write::<16>(&content, 64, true);
    let mut changed = message.clone();
    let at = changed.len() - 16 - 2 - 6 - 1;
    assert_eq!(changed[at], 0x01, "id-data's last arc");
    changed[at] = 0x02;
    assert!(matches!(read(&changed, 64), Err(CMSError::ContentTypeMismatch)));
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

/// OpenSSL opens what the stream writer wrote without attributes (it does not read
/// them), and the stream reader opens what OpenSSL wrote with `-stream`. Skipped without
/// `openssl` on the path.
#[test]
fn openssl_reads_and_writes_the_same_streams() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping");
        return;
    }
    let content = content(100_000);
    let secret = ["-secretkey", KEK_HEX, "-secretkeyid", "6b656b2d31"];

    let message = write::<32>(&content, 4096, false);
    let mut args = vec!["cms", "-decrypt", "-binary", "-inform", "DER"];
    args.extend_from_slice(&secret);
    assert_eq!(openssl(&args, &message).unwrap(), content);

    for (flag, stream) in [("-aes-128-gcm", "-stream"), ("-aes-256-gcm", "-noindef")] {
        let mut args = vec!["cms", "-encrypt", "-binary", "-outform", "DER", flag, stream];
        args.extend_from_slice(&secret);
        let message = openssl(&args, &content).unwrap();
        // A stream has its content in segments, which the whole-buffer reader needs its
        // scratch for.
        assert_eq!(ContentInfo::from_ber(&message, &mut []).is_ok(), stream == "-noindef");
        assert_eq!(whole(&message).unwrap(), content, "{flag} {stream}");
        assert_eq!(read(&message, 1000).unwrap(), content, "{flag} {stream}");
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// What `CmsAuthEnvelopedStreamInterop.java make` printed: the same 200 octets under
/// AES-128-GCM with a content-type attribute, as DER and as bc-java streams it.
const BC_JAVA_MESSAGES: [&str; 2] = [
    "\
     30820176060b2a864886f70d0109100117a0820165308201610201003135a233020104300704056b656b2d31\
     300b06096086480165030401050418d8843ba42f603ed79852f0659115c6544ad4133fd1d000bd3081f60609\
     2a864886f70d010701301e06096086480165030401063011040cb79af3f8b543e67edbf216950201108081c8\
     5489fddd0d8d84fae02e3b582fa5681f78dadebf4465fba1f103b31981fa7bf927df40d1f44f8a9e5429ee51\
     430a705eafaa02cb10f49b244e1eced66d6f7ff08efc96166fcd147354bb090fe45e3125c36cd741d9193b1a\
     7dc44c611eefe07d4519d161670cb4f26e8d13ba94a1cc4d87a3852339cc178a8f4985a767075e01fd4efb6e\
     cde2a27b29d2686f9c8f8415ae7a6db5c0cbf19fcd5672709814cd22678c8b8db995ef7267e82cad635bf72b\
     3059331c032aada3e1d643c6ab234807050c3c1ecdc276a8a11a301806092a864886f70d010903310b06092a\
     864886f70d01070104105337ef24fd99723e4cfed2df04aa69c4\
    ",
    "\
     3080060b2a864886f70d0109100117a08030800201003135a233020104300704056b656b2d31300b06096086\
     480165030401050418a8c76c552b6b3bdc1faa55a1b1487fa6a57f178879945ada308006092a864886f70d01\
     0701301e06096086480165030401063011040cfb4898ca4f0d69847fe2c07f020110a08004409cc77d6d25d8\
     53b84926044267f6fb8d268cfc51771260c3533a376a289171319064329846b551c8e95552e3885ea7cad598\
     7cb27116b3abfa70a01a10130a760440dd0e60ebac043380e3fe6d9d274e28118e457bbd267da8a159c6d6dd\
     ba54bdf9added90211c0f4c7d3c3a5fc7b0a18e89a9170af8bf32259e313d24b93a137700440b4a14d4a2ebd\
     d9ea4d61efab6159ff315f1d197918a35d0c88f0cef4eb4022561d863b353ced43da4dc499da059fb6ca22d4\
     96ccf795efe795a302b08ce11386040820b0492db48ba7c300000000a11a301806092a864886f70d01090331\
     0b06092a864886f70d010701041075bc1e7a8c2c6867e942edc5d2a6fa6c000000000000\
    ",
];

/// bc-java's messages with authenticated attributes are read in one pass.
#[test]
fn bc_java_messages_with_attributes_are_read() {
    for (i, message) in BC_JAVA_MESSAGES.iter().enumerate() {
        let message = unhex(message);
        // The second has its content in segments.
        assert_eq!(ContentInfo::from_ber(&message, &mut []).is_ok(), i == 0);
        assert_eq!(whole(&message).unwrap(), content(200), "{i}");
        for feed in [1, 50, 4096] {
            assert_eq!(read(&message, feed).unwrap(), content(200), "{i} {feed}");
        }
        let mut changed = message.clone();
        // An octet of the attributes, which precede the 16-octet tag.
        let last = changed.len() - 30;
        changed[last] ^= 1;
        assert!(read(&changed, 50).is_err(), "{i}");
    }
}

/// bc-java reads a message written here with attributes, when `BC_JAVA_CLASSPATH` names
/// its jars and `java` (11 or later, which runs a source file) is on the path.
#[test]
fn messages_written_here_are_read_by_bc_java() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let source =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmsAuthEnvelopedStreamInterop.java");
    let content = content(5000);
    for attributes in [true, false] {
        let message = write::<16>(&content, 700, attributes);
        let hex: String = message.iter().map(|b| format!("{b:02x}")).collect();
        let output = Command::new("java")
            .args([
                "-cp",
                &classpath,
                source,
                "open",
                &hex,
                if attributes { "attrs" } else { "none" },
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(unhex(String::from_utf8_lossy(&output.stdout).trim()), content);
    }
}

/// `message` read whole, through a scratch, and opened as its first recipient.
fn whole(message: &[u8]) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(message, &mut scratch)?;
    let enveloped = info.auth_enveloped_data()?;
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
        let message = write::<16>(&content, piece, len % 2 == 1);
        let Err(CMSError::ASN1(e)) = ContentInfo::from_ber(&message, &mut []) else {
            panic!("read with no scratch")
        };
        assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }), "{e:?}");
        assert_eq!(whole(&message).unwrap(), content, "{len}");
    }
}

/// The tag is in the reader before the message's last end-of-contents octets are: a
/// message cut inside them has not ended, and its tag is not checked.
#[test]
fn the_tag_is_not_checked_before_the_end() {
    let content = content(300);
    let message = write::<16>(&content, 100, true);
    for cut in [message.len() - 1, message.len() - 3] {
        let mut scratch = [0u8; 512];
        let mut reader = AuthEnvelopedDataStreamReader::new(&mut scratch);
        let at = drive(&mut reader, &message, 4096, 0, true, |_| Ok(())).unwrap();
        let key = {
            let header = reader.header().unwrap();
            let recipient = header.recipient_for_kek(b"kek-1").unwrap();
            header.stream_key(&recipient, &key_wrap()).unwrap()
        };
        let mut stream = key.decrypt_stream();
        let mut out = Vec::new();
        let mut at = at;
        loop {
            let step = reader.step(&message[at..cut], false).unwrap();
            at += step.consumed;
            match step.event {
                StreamEvent::Content(piece) => {
                    out.resize(stream.update_out_len(piece.len()), 0);
                    stream.update_out(piece, &mut out).unwrap();
                }
                StreamEvent::NeedMore { .. } if at + 2 > cut => break,
                StreamEvent::End => panic!("the message has not ended"),
                _ => {}
            }
        }
        let truncated = |error: CMSError| match error {
            CMSError::ASN1(error) => assert_eq!(error.kind(), &ErrorKind::Truncated),
            other => panic!("{other:?}"),
        };
        truncated(reader.auth_attrs().map(|_| ()).unwrap_err());
        let mut last = [0xAAu8; MAX_STREAM_FINAL_LEN];
        truncated(reader.finish_out(stream, &mut last).unwrap_err());
        assert_eq!(last, [0u8; MAX_STREAM_FINAL_LEN]);
    }
}
