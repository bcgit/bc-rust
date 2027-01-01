//! Signed-data written and read a piece at a time: round trips with the content inside and
//! outside the message, two signers, what is refused, and OpenSSL in both directions when
//! it is installed.

#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use super::scratch_common;

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_core::traits::{Hash, HashOneShot, KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512_256};
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{P256, P384};
use bouncycastle_pkix::asn1::{ErrorKind, Int, OID, OctetString, UTF8String, oid};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, SEGMENT_OVERHEAD, SignedDataStreamBuilder, SignedDataStreamReader,
    SignedDataStreamWriter, SignerIdentifier, StreamEvent, oid as cms_oid,
};
use bouncycastle_pkix::operator::{
    KeySigner, KeyVerifierProvider, PKIXSignatureAlgorithm, WithDigest,
};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, Certificate, Name, TBSCertificate, Time, Validity,
    Version, oid as x509_oid, sign_tbs_certificate_out,
};
use bouncycastle_rng::DefaultRNG;

const SHA256_OID: OID<'static> = oid!("2.16.840.1.101.3.4.2.1");
const SHA384_OID: OID<'static> = oid!("2.16.840.1.101.3.4.2.2");

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 3 + i / 255) as u8).collect()
}

fn sha256(content: &[u8]) -> Vec<u8> {
    let mut hash = SHA256::new();
    content.chunks(1000).for_each(|part| hash.do_update(part));
    let mut digest = vec![0u8; 32];
    hash.do_final_out(&mut digest);
    digest
}

/// A self-signed P-256 certificate's DER, for `sk`.
fn certificate(pk: &ECDSAPublicKey<P256, SHA256>, sk: &ECDSAPrivateKey<P256, SHA256>) -> Vec<u8> {
    let point = pk.encode();
    let cn = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("CMS stream signer")),
    }];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let tbs = TBSCertificate {
        version: Version::V3,
        serial_number: Int::new(&[0x42]).unwrap(),
        signature: ECDSA::<P256, SHA256>::algorithm_identifier(),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        },
        subject: name,
        subject_public_key_info: ec_subject_public_key_info::<P256>(&point).unwrap(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let mut der = vec![0u8; 1024];
    let signer = KeySigner::new(sk, &mut DefaultRNG::default()).unwrap();
    let len = sign_tbs_certificate_out(&tbs, signer, &mut der).unwrap();
    der.truncate(len);
    der
}

/// A message over `content`, written `piece` octets at a time, signed by `sk` named by
/// `certificate`, which it carries.
fn write(
    content: &[u8],
    piece: usize,
    detached: bool,
    certificate: &Certificate<'_>,
    sk: &ECDSAPrivateKey<P256, SHA256>,
) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let sid = SignerIdentifier::from_certificate(certificate);
    let certificates = [certificate.clone()];
    let mut builder = SignedDataStreamBuilder::<2>::new_bounded().with_certificates(&certificates);
    if detached {
        builder = builder.detached();
    }
    let signer = KeySigner::new(sk, &mut rng).unwrap();
    builder.add_signer(&sid, &signer).unwrap();

    let mut message = Vec::new();
    let mut out = vec![0u8; 2048 + piece + SEGMENT_OVERHEAD];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let mut hash = SHA256::new();
    for part in content.chunks(piece) {
        hash.do_update(part);
        if detached {
            assert!(matches!(writer.update_out(part, &mut out), Err(CMSError::ContentNotDetached)));
        } else {
            let len = writer.update_out(part, &mut out).unwrap();
            message.extend_from_slice(&out[..len]);
        }
    }
    let mut digest = [0u8; 32];
    hash.do_final_out(&mut digest);
    let len = writer.signer_out(&sid, signer, &digest, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    assert!(matches!(writer.update_out(b"more", &mut out), Err(CMSError::ContentNotDetached)));
    let len = writer.finish_out(&mut out[..SignedDataStreamWriter::FINISH_LEN]).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// Reads `message`, `feed` octets arriving at a time, digesting the content it carries,
/// or `external` if it carries none, and verifies its one signer with the certificate in
/// it. Returns the content read.
fn read(message: &[u8], feed: usize, external: &[u8]) -> Result<Vec<u8>, CMSError> {
    let mut scratch = vec![0u8; 4096];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut content = Vec::new();
    let mut hash = SHA256::new();
    let mut seen_header = false;
    let (mut start, mut end) = (0, feed.min(message.len()));
    loop {
        let step = reader.step(&message[start..end], end == message.len())?;
        start += step.consumed;
        match step.event {
            StreamEvent::NeedMore { at_least } => {
                assert!(end < message.len(), "more is wanted than there is");
                end = (start + at_least.max(end - start + feed)).min(message.len());
            }
            StreamEvent::Header => {
                let header = reader.header()?;
                let algorithms: Vec<_> = header.digest_algorithms.iter().collect();
                assert_eq!(algorithms.len(), 1);
                assert_eq!(algorithms[0].as_ref().unwrap().algorithm, SHA256_OID);
                assert_eq!(header.e_content_type, cms_oid::ID_DATA);
                seen_header = true;
            }
            StreamEvent::Content(piece) => {
                assert!(seen_header);
                hash.do_update(piece);
                content.extend_from_slice(piece);
            }
            StreamEvent::End => break,
        }
    }
    assert_eq!(start, message.len());
    if content.is_empty() {
        hash.do_update(external);
    }
    let mut digest = [0u8; 32];
    hash.do_final_out(&mut digest);

    let trailer = reader.trailer()?;
    let signer = trailer.signers().next().unwrap()?;
    let certificate = trailer.find_certificate(&signer.sid)?.expect("the signer's certificate");
    let other = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"nobody"));
    assert!(trailer.find_certificate(&other)?.is_none());
    let key: ECDSAPublicKey<P256, SHA256> = certificate.public_key().unwrap();
    let digest_algorithm = SHA256_OID;
    signer.verify_digest(
        &cms_oid::ID_DATA,
        &digest_algorithm,
        &digest,
        &KeyVerifierProvider::new(&key),
    )?;
    Ok(content)
}

#[test]
fn messages_round_trip_with_the_content_inside_and_outside() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    for len in [1, 15, 16, 1000, 70_001] {
        let content = content(len);
        for (piece, feed) in [(1, 1), (7, 3), (100, 4096), (65_536, 70_000)] {
            if len > 2000 && piece < 16 {
                continue;
            }
            let message = write(&content, piece, false, &certificate, &sk);
            assert_eq!(read(&message, feed, &[]).unwrap(), content, "{len} {piece} {feed}");
            let message = write(&content, piece, true, &certificate, &sk);
            assert!(message.len() < 1024, "the content is not in it");
            assert_eq!(read(&message, feed, &content).unwrap(), [0u8; 0]);
            assert!(matches!(
                read(&message, feed, b"other content"),
                Err(CMSError::MessageDigestMismatch)
            ));
        }
    }
    let content = content(1 << 20);
    let message = write(&content, 1024, false, &certificate, &sk);
    assert_eq!(read(&message, 1024, &[]).unwrap(), content);
}

/// The content type is read as a value: its length may be in BER's long form.
#[test]
fn a_content_type_with_a_long_form_length_is_read() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let content = content(100);
    let message = write(&content, 40, false, &certificate, &sk);
    assert_eq!(message[..4], [0x30, 0x80, 0x06, 0x09]);
    let long_form = [&message[..3], &[0x81][..], &message[3..]].concat();
    assert_eq!(read(&long_form, 16, &[]).unwrap(), content);
}

#[test]
fn what_was_changed_is_refused() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let content = content(500);
    let message = write(&content, 100, false, &certificate, &sk);

    // A content octet: the first segment follows `a0 80 24 80`.
    let mut changed = message.clone();
    let at = changed.windows(4).position(|w| w == [0xa0, 0x80, 0x24, 0x80]).unwrap() + 4 + 2;
    changed[at] ^= 1;
    assert!(matches!(read(&changed, 64, &[]), Err(CMSError::MessageDigestMismatch)));

    // The signature's last octet, before four end-of-contents.
    let mut changed = message.clone();
    let at = changed.len() - 9;
    changed[at] ^= 1;
    assert!(read(&changed, 64, &[]).is_err());

    for cut in [message.len() - 1, message.len() - 9, message.len() / 2, 5] {
        assert!(matches!(read(&message[..cut], 64, &[]), Err(CMSError::ASN1(_))), "{cut}");
    }

    // Another content type.
    let mut other = message.clone();
    let at = other.windows(2).position(|w| w == [0x07, 0x02]).unwrap();
    other[at + 1] = 0x03;
    assert!(matches!(read(&other, 64, &[]), Err(CMSError::NotSignedData)));

    // A trailer longer than the scratch.
    let mut scratch = [0u8; 256];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut at = 0;
    let refused = loop {
        match reader.step(&message[at..], true) {
            Ok(step) => {
                assert_ne!(step.event, StreamEvent::End);
                at += step.consumed;
            }
            Err(e) => break e,
        }
    };
    assert!(matches!(refused, CMSError::ASN1(_)), "{refused:?}");

    // Another digest algorithm than the signer's, and another digest.
    let mut scratch = vec![0u8; 4096];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut at = 0;
    loop {
        let step = reader.step(&message[at..], true).unwrap();
        at += step.consumed;
        if step.event == StreamEvent::End {
            break;
        }
    }
    let trailer = reader.trailer().unwrap();
    let signer = trailer.signers().next().unwrap().unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    let sha256_oid = SHA256_OID;
    let sha384_oid = SHA384_OID;
    let digest = sha256(&content);
    signer.verify_digest(&cms_oid::ID_DATA, &sha256_oid, &digest, &provider).unwrap();
    assert!(matches!(
        signer.verify_digest(&cms_oid::ID_DATA, &sha384_oid, &digest, &provider),
        Err(CMSError::DigestAlgorithmMismatch)
    ));
    assert!(matches!(
        signer.verify_digest(&cms_oid::ID_DATA, &sha256_oid, &digest[..31], &provider),
        Err(CMSError::MessageDigestMismatch)
    ));
    assert!(matches!(
        signer.verify_digest(&cms_oid::ID_ENVELOPED_DATA, &sha256_oid, &digest, &provider),
        Err(CMSError::ContentTypeMismatch)
    ));
}

#[test]
fn two_signers_with_two_digests() {
    let mut rng = DefaultRNG::default();
    let (pk1, sk1) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (pk2, sk2) = ECDSAPrivateKey::<P384, SHA384>::generate(&mut rng).unwrap();
    let sid1 = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[1; 20]));
    let sid2 = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[2; 20]));
    let signer1 = KeySigner::new(&sk1, &mut rng).unwrap();
    let signer2 = KeySigner::new(&sk2, &mut DefaultRNG::default()).unwrap();
    let mut builder = SignedDataStreamBuilder::<2>::new_bounded();
    builder.add_signer(&sid1, &signer1).unwrap();
    builder.add_signer(&sid2, &signer2).unwrap();
    builder.add_signer(&sid1, &signer1).unwrap();

    let content = content(5000);
    let (mut h1, mut h2) = (SHA256::new(), SHA384::new());
    let mut message = Vec::new();
    let mut out = vec![0u8; 2048];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    for part in content.chunks(999) {
        h1.do_update(part);
        h2.do_update(part);
        let len = writer.update_out(part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let (mut d1, mut d2) = ([0u8; 32], [0u8; 48]);
    h1.do_final_out(&mut d1);
    h2.do_final_out(&mut d2);
    let len = writer.signer_out(&sid1, signer1, &d1, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.signer_out(&sid2, signer2, &d2, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);

    let mut scratch = vec![0u8; 2048];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut at = 0;
    loop {
        let step = reader.step(&message[at..], true).unwrap();
        at += step.consumed;
        match step.event {
            StreamEvent::Header => {
                let header = reader.header().unwrap();
                assert_eq!(header.version, 3);
                assert_eq!(header.digest_algorithms.iter().count(), 2);
            }
            StreamEvent::End => break,
            _ => {}
        }
    }
    let trailer = reader.trailer().unwrap();
    assert!(trailer.certificates.is_none());
    let sha256_oid = SHA256_OID;
    let sha384_oid = SHA384_OID;
    let mut verified = 0;
    for signer in trailer.signers() {
        let signer = signer.unwrap();
        if signer.sid == sid1 {
            let provider = KeyVerifierProvider::new(&pk1);
            signer.verify_digest(&cms_oid::ID_DATA, &sha256_oid, &d1, &provider).unwrap();
        } else {
            let provider = KeyVerifierProvider::new(&pk2);
            signer.verify_digest(&cms_oid::ID_DATA, &sha384_oid, &d2, &provider).unwrap();
        }
        verified += 1;
    }
    assert_eq!(verified, 2);
}

fn openssl(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().unwrap();
    let _ = writer.join();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output.stdout
}

/// OpenSSL verifies what the stream writer wrote, with the content inside and outside,
/// and the stream reader verifies what OpenSSL signed with `-stream`. Skipped without
/// `openssl` on the path.
#[test]
fn openssl_reads_and_writes_the_same_streams() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping");
        return;
    }
    let dir = scratch_common::ScratchDir::new("bc-pkix-cms-stream");
    let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let content = content(100_000);
    std::fs::write(path("content"), &content).unwrap();

    // Ours to OpenSSL.
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let message = write(&content, 4096, false, &certificate, &sk);
    let verify = ["cms", "-verify", "-noverify", "-binary", "-inform", "DER"];
    assert_eq!(openssl(&verify, &message), content);
    let message = write(&content, 4096, true, &certificate, &sk);
    let mut args = verify.to_vec();
    let content_path = path("content");
    args.extend_from_slice(&["-content", &content_path]);
    assert_eq!(openssl(&args, &message), content);

    // OpenSSL to ours.
    let (key, cert) = (path("key.pem"), path("cert.pem"));
    openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &cert,
            "-subj",
            "/CN=stream",
            "-days",
            "2",
        ],
        &[],
    );
    let sign = [
        "cms", "-sign", "-binary", "-outform", "DER", "-md", "sha256", "-signer", &cert, "-inkey",
        &key,
    ];
    for (flags, external) in [
        (&["-nodetach", "-stream"][..], false),
        (&["-nodetach", "-noindef"][..], false),
        (&[][..], true),
    ] {
        let mut args = sign.to_vec();
        args.extend_from_slice(flags);
        let message = openssl(&args, &content);
        // A stream has its content in segments, which the whole-buffer reader needs its
        // scratch for.
        assert_eq!(ContentInfo::from_ber(&message, &mut []).is_ok(), !flags.contains(&"-stream"));
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        assert_eq!(signed.content(), (!external).then_some(&content[..]), "{flags:?}");
        let read = read(&message, 1000, &content).unwrap();
        assert_eq!(read, if external { Vec::new() } else { content.clone() }, "{flags:?}");
    }
}

/// Reads `message` to its end, giving `detached` to the reader's digests once the header
/// is in when there is any.
fn read_to_end<'s>(
    message: &[u8],
    detached: Option<&[u8]>,
    scratch: &'s mut [u8],
) -> SignedDataStreamReader<'s> {
    let mut reader = SignedDataStreamReader::new(scratch);
    let mut at = 0;
    loop {
        let step = reader.step(&message[at..], true).unwrap();
        at += step.consumed;
        match step.event {
            StreamEvent::Header => {
                if let Some(content) = detached {
                    content.chunks(777).for_each(|part| reader.digest_content(part));
                }
            }
            StreamEvent::End => return reader,
            _ => {}
        }
    }
}

/// The writer signs and the reader verifies over digests they keep of the content as it
/// passes, under each signer's algorithm; a digest neither keeps is the caller's to give,
/// a provider still refuses a digest it does not accept, and changed content is refused.
#[test]
fn the_writer_and_the_reader_digest_the_content() {
    let mut rng = DefaultRNG::default();
    let (pk1, sk1) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (pk2, sk2) = ECDSAPrivateKey::<P384, SHA384>::generate(&mut rng).unwrap();
    let sids: [[u8; 20]; 4] = [[1; 20], [2; 20], [3; 20], [4; 20]];
    let sid = |i: usize| SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&sids[i]));
    let plain = || KeySigner::new(&sk1, &mut DefaultRNG::default()).unwrap();
    let other = || KeySigner::new(&sk2, &mut DefaultRNG::default()).unwrap();
    let sha3 = || WithDigest::<SHA3_256, _>::new(plain());
    // SHA-512/256 is a digest neither the writer nor the reader keeps.
    let unkept = || WithDigest::<SHA512_256, _>::new(plain());

    let mut builder = SignedDataStreamBuilder::<4>::new_bounded();
    builder.add_signer(&sid(0), &plain()).unwrap();
    builder.add_signer(&sid(1), &other()).unwrap();
    builder.add_signer(&sid(2), &sha3()).unwrap();
    builder.add_signer(&sid(3), &unkept()).unwrap();

    let content = content(5000);
    let mut message = Vec::new();
    let mut out = vec![0u8; 2048];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let content_at = message.len();
    for part in content.chunks(999) {
        let len = writer.update_out(part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let len = writer.signer_over_content_out(&sid(0), plain(), &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.signer_over_content_out(&sid(1), other(), &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.signer_over_content_out(&sid(2), sha3(), &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let refused = writer.signer_over_content_out(&sid(3), unkept(), &mut out);
    assert_eq!(refused, Err(CMSError::NoContentDigest));
    let by_hand = SHA512_256::hash(&content);
    let len = writer.signer_out(&sid(3), unkept(), &by_hand, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);

    let p1 = KeyVerifierProvider::new(&pk1);
    let p2 = KeyVerifierProvider::new(&pk2);
    let p1_sha3 = WithDigest::<SHA3_256, _>::new(KeyVerifierProvider::new(&pk1));
    let p1_unkept = WithDigest::<SHA512_256, _>::new(KeyVerifierProvider::new(&pk1));
    let mut scratch = vec![0u8; 4096];
    let reader = read_to_end(&message, None, &mut scratch);
    let trailer = reader.trailer().unwrap();
    let signers: Vec<_> = trailer.signers().map(|signer| signer.unwrap()).collect();
    let signer = |i: usize| signers.iter().find(|signer| signer.sid == sid(i)).unwrap();

    reader.verify_signer(signer(0), &p1).unwrap();
    reader.verify_signer(signer(1), &p2).unwrap();
    reader.verify_signer(signer(2), &p1_sha3).unwrap();
    // The digest is kept, and the provider does not accept it for its key.
    let refused = reader.verify_signer(signer(2), &p1);
    assert_eq!(refused, Err(CMSError::DigestAlgorithmMismatch));
    let refused = reader.verify_signer(signer(0), &p1_sha3);
    assert_eq!(refused, Err(CMSError::DigestAlgorithmMismatch));
    // Another signer's key, of another algorithm and of the same.
    let refused = reader.verify_signer(signer(0), &p2);
    assert_eq!(refused, Err(CMSError::SignatureAlgorithmMismatch));
    let (stranger, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let refused = reader.verify_signer(signer(0), &KeyVerifierProvider::new(&stranger));
    assert!(matches!(refused, Err(CMSError::Signature(_))), "{refused:?}");
    // A digest that is not kept: the caller's.
    let refused = reader.verify_signer(signer(3), &p1_unkept);
    assert_eq!(refused, Err(CMSError::NoContentDigest));
    let sha512_256 = oid!("2.16.840.1.101.3.4.2.6");
    signer(3).verify_digest(&cms_oid::ID_DATA, &sha512_256, &by_hand, &p1_unkept).unwrap();

    // One octet of the content changed: every kept digest is another.
    let mut changed = message.clone();
    changed[content_at + 100] ^= 1;
    let mut scratch = vec![0u8; 4096];
    let reader = read_to_end(&changed, None, &mut scratch);
    let trailer = reader.trailer().unwrap();
    for signer in trailer.signers() {
        let signer = signer.unwrap();
        let provider = if signer.sid == sid(0) { &p1 } else { continue };
        assert_eq!(reader.verify_signer(&signer, provider), Err(CMSError::MessageDigestMismatch));
    }
}

/// An Ed448 signer's digest, SHAKE256 at 512 bits named `id-shake256-len` (RFC 8419 Section
/// 3.1), is one the writer and the reader keep, and an Ed25519 signer's is SHA-512.
#[cfg(feature = "eddsa")]
#[test]
fn edwards_curve_signers_stream() {
    use bouncycastle_ec::ed448::{Ed448, Ed448PrivateKey};
    use bouncycastle_ec::ed25519::{Ed25519, Ed25519PrivateKey};
    use bouncycastle_pkix::operator::eddsa::{OneShotKeyVerifierProvider, shake256_len_512};
    use bouncycastle_pkix::operator::{ContentSigner, OneShotKeySigner};

    let mut rng = DefaultRNG::default();
    let (pk448, sk448) = Ed448PrivateKey::generate(&mut rng).unwrap();
    let (pk25519, sk25519) = Ed25519PrivateKey::generate(&mut rng).unwrap();
    let sids: [[u8; 20]; 2] = [[1; 20], [2; 20]];
    let sid = |i: usize| SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&sids[i]));
    let (mut gathered448, mut gathered25519) = ([0u8; 512], [0u8; 512]);

    let mut builder = SignedDataStreamBuilder::<2>::new_bounded();
    let ed448 = OneShotKeySigner::<Ed448, _, 114>::new(&sk448, &mut gathered448);
    assert_eq!(ed448.digest_algorithm_identifier().unwrap(), shake256_len_512());
    builder.add_signer(&sid(0), &ed448).unwrap();
    let ed25519 = OneShotKeySigner::<Ed25519, _, 64>::new(&sk25519, &mut gathered25519);
    builder.add_signer(&sid(1), &ed25519).unwrap();

    let content = content(3000);
    let mut message = Vec::new();
    let mut out = vec![0u8; 2048];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let content_at = message.len();
    for part in content.chunks(777) {
        let len = writer.update_out(part, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
    }
    let len = writer.signer_over_content_out(&sid(0), ed448, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.signer_over_content_out(&sid(1), ed25519, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);

    let (p448, p25519) =
        (OneShotKeyVerifierProvider::new(&pk448), OneShotKeyVerifierProvider::new(&pk25519));
    let mut scratch = vec![0u8; 4096];
    let reader = read_to_end(&message, None, &mut scratch);
    let trailer = reader.trailer().unwrap();
    let signers: Vec<_> = trailer.signers().map(|signer| signer.unwrap()).collect();
    let signer = |i: usize| signers.iter().find(|signer| signer.sid == sid(i)).unwrap();
    assert_eq!(signer(0).digest_algorithm, shake256_len_512());
    reader.verify_signer(signer(0), &p448).unwrap();
    reader.verify_signer(signer(1), &p25519).unwrap();
    assert_eq!(reader.verify_signer(signer(1), &p448), Err(CMSError::SignatureAlgorithmMismatch));

    let mut changed = message.clone();
    changed[content_at + 100] ^= 1;
    let mut scratch = vec![0u8; 4096];
    let reader = read_to_end(&changed, None, &mut scratch);
    let trailer = reader.trailer().unwrap();
    let signer = trailer.signers().map(|s| s.unwrap()).find(|s| s.sid == sid(0)).unwrap();
    assert_eq!(reader.verify_signer(&signer, &p448), Err(CMSError::MessageDigestMismatch));
}

/// A detached message's content is given to the writer's and the reader's digests by the
/// caller; without it the digest is that of no content.
#[test]
fn detached_content_is_digested_when_given() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[7; 20]));
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let content = content(3000);

    let mut builder = SignedDataStreamBuilder::new().detached();
    builder.add_signer(&sid, &signer()).unwrap();
    let mut message = Vec::new();
    let mut out = vec![0u8; 1024];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    content.chunks(500).for_each(|part| writer.digest_content(part));
    let len = writer.signer_over_content_out(&sid, signer(), &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);

    let provider = KeyVerifierProvider::new(&pk);
    let mut scratch = vec![0u8; 1024];
    let reader = read_to_end(&message, Some(&content), &mut scratch);
    let trailer = reader.trailer().unwrap();
    let info = trailer.signers().next().unwrap().unwrap();
    reader.verify_signer(&info, &provider).unwrap();

    let mut scratch = vec![0u8; 1024];
    let reader = read_to_end(&message, None, &mut scratch);
    let trailer = reader.trailer().unwrap();
    let info = trailer.signers().next().unwrap().unwrap();
    assert_eq!(reader.verify_signer(&info, &provider), Err(CMSError::MessageDigestMismatch));
}

/// What the stream writer writes, BER with the content in segments, is read whole through
/// the scratch, and its signer verifies there.
#[test]
fn a_stream_is_read_whole() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    for (len, piece) in [(0, 16), (1, 1), (1000, 7), (70_001, 4096)] {
        let content = content(len);
        let message = write(&content, piece, false, &certificate, &sk);
        let Err(CMSError::ASN1(e)) = ContentInfo::from_ber(&message, &mut []) else {
            panic!("read with no scratch")
        };
        assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }), "{e:?}");

        let mut scratch = vec![0u8; bouncycastle_pkix::asn1::definite_len(message.len())];
        let info = ContentInfo::from_ber(&message, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        assert_eq!(signed.content(), Some(&content[..]), "{len}");
        let signer = signed.signers().next().unwrap().unwrap();
        signed.verify_signer(&signer, &KeyVerifierProvider::new(&pk)).unwrap();

        // A changed octet of the content is seen by the signature.
        if piece < 16 || len < 16 {
            continue;
        }
        let at = message.windows(16).position(|w| w == &content[..16]).unwrap();
        let mut changed = message.clone();
        changed[at] ^= 1;
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&changed, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        assert_eq!(
            signed.verify_signer(&signer, &KeyVerifierProvider::new(&pk)),
            Err(CMSError::MessageDigestMismatch)
        );
    }
}

/// The trailer is in the reader before the message's last end-of-contents octets are: a
/// message cut inside them has not ended, and nothing of its trailer is given or verified
/// until it has. A reader that has refused a message refuses every step after.
#[test]
fn nothing_is_verified_before_the_end_or_read_after_a_refusal() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let message = write(&content(500), 100, false, &certificate, &sk);
    let provider = KeyVerifierProvider::new(&pk);
    let truncated = |result: Result<(), CMSError>| match result {
        Err(CMSError::ASN1(error)) => assert_eq!(error.kind(), &ErrorKind::Truncated),
        other => panic!("{other:?}"),
    };

    let mut whole_scratch = vec![0u8; 4096];
    let whole = read_to_end(&message, None, &mut whole_scratch);
    let trailer = whole.trailer().unwrap();
    let signer = trailer.signers().next().unwrap().unwrap();
    whole.verify_signer(&signer, &provider).unwrap();

    for cut in [message.len() - 1, message.len() - 3] {
        let mut scratch = vec![0u8; 4096];
        let mut reader = SignedDataStreamReader::new(&mut scratch);
        let mut at = 0;
        loop {
            let step = reader.step(&message[at..cut], false).unwrap();
            at += step.consumed;
            assert_ne!(step.event, StreamEvent::End);
            if matches!(step.event, StreamEvent::NeedMore { .. }) && at + 2 > cut {
                break;
            }
        }
        truncated(reader.trailer().map(|_| ()));
        truncated(reader.verify_signer(&signer, &provider));
        // The rest arrives.
        loop {
            let step = reader.step(&message[at..], true).unwrap();
            at += step.consumed;
            if step.event == StreamEvent::End {
                break;
            }
        }
        reader.verify_signer(&signer, &provider).unwrap();
        assert_eq!(reader.trailer().unwrap().signers().count(), 1);
    }

    // Another content type, a header that does not decode and a trailer longer than the
    // scratch: the step after the refusal is refused, and does not go on from where the
    // first stopped.
    let mut version = message.clone();
    assert_eq!(version[17..20], [0x02, 0x01, 0x01]);
    version[17] = 0x04;
    let mut other = message.clone();
    let at = other.windows(2).position(|w| w == [0x07, 0x02]).unwrap();
    other[at + 1] = 0x03;
    for (message, scratch_len) in [(&other, 4096), (&version, 4096), (&message, 256)] {
        let mut scratch = vec![0u8; scratch_len];
        let mut reader = SignedDataStreamReader::new(&mut scratch);
        let mut at = 0;
        let refused = loop {
            match reader.step(&message[at..], true) {
                Ok(step) => at += step.consumed,
                Err(e) => break e,
            }
        };
        for from in [at, at + 1, 0] {
            let again = reader.step(&message[from..], true).unwrap_err();
            match &refused {
                CMSError::ASN1(_) => assert_eq!(again, refused),
                _ => {
                    let CMSError::ASN1(error) = again else { panic!("{again:?}") };
                    assert_eq!(error.kind(), &ErrorKind::ConstraintViolated);
                }
            }
        }
    }
}
