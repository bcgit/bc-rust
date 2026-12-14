//! A content type other than `id-data` from the four builders (`with_content_type`), each
//! in one buffer and as a stream: the label in enveloped-data, the label and the
//! content-type attribute RFC 5083 Section 2.1 then requires in
//! authenticated-enveloped-data, and `eContentType`, the signers' content-type attribute
//! and version 3 in signed-data; a signed-data inside an authenticated-enveloped-data; and
//! OpenSSL and bc-java reading them (OpenSSL 3.0 reads no authenticated-enveloped-data
//! that has authenticated attributes, so bc-java alone reads that one).
#![cfg(all(feature = "ecdsa", feature = "aes", feature = "std"))]

#[path = "cms_signer_common/mod.rs"]
mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::asn1::{Any, Config, ErrorKind, OID, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamWriter, CMSError, ContentInfo,
    EnvelopedDataBuilder, EnvelopedDataStreamWriter, SEGMENT_OVERHEAD, SignedData,
    SignedDataBuilder, SignedDataStreamBuilder, SignedDataStreamWriter, SignerAttributes,
    SignerIdentifier, oid as cms_oid,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{
    AEADEncryptStreamKey, EncryptStreamKey, KeySigner, KeyVerifierProvider, OutputAEADEncryptor,
    OutputEncryptor,
};
use bouncycastle_pkix::x509::{CRLBuilder, Certificate, CertificateList, Time};
use bouncycastle_rng::DefaultRNG;
use common::{CONTENT, ec_certificate, ec_key};

/// The key-encryption key, which `CmsAuthEnvelopedStreamInterop.java` has too.
const KEK_HEX: &str = "000102030405060708090a0b0c0d0e0f";
/// A type that is not `id-data`, and one too long for the authenticated attributes.
const TYPE: OID<'static> = cms_oid::ID_SIGNED_DATA;
const LONG_TYPE: &[u8] = &[0x2a; 60];

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(
        &bouncycastle_core::hex::decode(KEK_HEX).unwrap(),
        KeyType::SymmetricCipherKey,
    )
    .unwrap();
    AESKeyWrap::from_key_material(&kek).unwrap()
}

/// An enveloped-data over `CONTENT`, in one buffer or as a stream.
fn enveloped(content_type: Option<OID<'_>>, stream: bool) -> Vec<u8> {
    let encryptor =
        AESOutputEncryptor::<16>::new(AESMode::CBC, &mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
    if let Some(content_type) = content_type {
        builder = builder.with_content_type(content_type);
    }
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &encryptor).unwrap();
    let mut out = vec![0u8; 1024];
    if !stream {
        let len = builder.finish_out(CONTENT, encryptor, &mut out).unwrap();
        out.truncate(len);
        return out;
    }
    let mut message = Vec::new();
    let (len, mut writer) = builder.start_stream_out(&encryptor, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let key = encryptor.stream_key().unwrap();
    let mut cipher = key.encrypt_stream();
    let len = writer.update_out(&mut cipher, CONTENT, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(cipher, &mut out[..EnvelopedDataStreamWriter::FINISH_LEN]).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// An authenticated-enveloped-data over `content`, in one buffer or as a stream.
fn auth_enveloped(
    content: &[u8],
    content_type: Option<OID<'_>>,
    attribute: bool,
    stream: bool,
) -> Result<Vec<u8>, CMSError> {
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
    if let Some(content_type) = content_type {
        builder = builder.with_content_type(content_type);
    }
    if attribute {
        builder = builder.with_content_type_attribute();
    }
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &encryptor).unwrap();
    let mut out = vec![0u8; 1024 + 2 * content.len()];
    if !stream {
        let len = builder.finish_out(content, encryptor, &mut out)?;
        out.truncate(len);
        return Ok(out);
    }
    let key = encryptor.stream_key().unwrap();
    let mut cipher = key.encrypt_stream();
    let mut message = Vec::new();
    let (len, mut writer) = builder.start_stream_out(&encryptor, &mut cipher, &mut out)?;
    message.extend_from_slice(&out[..len]);
    assert!(out.len() >= content.len() + SEGMENT_OVERHEAD);
    let len = writer.update_out(&mut cipher, content, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let finish = &mut out[..AuthEnvelopedDataStreamWriter::FINISH_LEN];
    let len = writer.finish_out(cipher, finish).unwrap();
    message.extend_from_slice(&out[..len]);
    Ok(message)
}

fn open_auth_enveloped(message: &[u8]) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(message, &mut scratch)?;
    let enveloped = info.auth_enveloped_data()?;
    let recipient = enveloped.recipients().next().unwrap()?;
    let mut out = vec![0u8; message.len()];
    let provider = AESInputDecryptorProvider::new();
    let len = enveloped.decrypt_out(&recipient.clone().into(), &key_wrap(), &provider, &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// `openssl` with `args` and `input`: its output if it succeeded, `None` without it.
fn openssl(args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping");
        return None;
    }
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
    Some(output.stdout)
}

const SECRET: [&str; 8] =
    ["cms", "-decrypt", "-binary", "-inform", "DER", "-secretkey", KEK_HEX, "-secretkeyid"];

#[test]
fn enveloped_data_is_labelled_with_the_type() {
    for stream in [false, true] {
        let default = enveloped(None, stream);
        let labelled = enveloped(Some(TYPE), stream);
        let read = |message: &[u8]| {
            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
            let enveloped = info.enveloped_data().unwrap();
            let recipient = enveloped.recipients().next().unwrap().unwrap();
            let mut out = vec![0u8; message.len()];
            let provider = AESInputDecryptorProvider::new();
            let len = enveloped
                .decrypt_out(&recipient.clone().into(), &key_wrap(), &provider, &mut out)
                .unwrap();
            assert_eq!(&out[..len], CONTENT);
            (enveloped.version, enveloped.encrypted_content_info.content_type.as_bytes().to_vec())
        };
        // RFC 5652 Section 6.1: the version is the recipients' and the originator's.
        let (version, content_type) = read(&default);
        assert_eq!(content_type, cms_oid::ID_DATA.as_bytes());
        assert_eq!(read(&labelled), (version, TYPE.as_bytes().to_vec()));
        assert_eq!(labelled.len(), default.len());

        let mut args = SECRET.to_vec();
        args.push("6b656b2d31");
        if let Some(content) = openssl(&args, &labelled) {
            assert_eq!(content, CONTENT);
        }
    }
}

#[test]
fn authenticated_enveloped_data_states_a_type_that_is_not_id_data() {
    for stream in [false, true] {
        let (data, other) = (cms_oid::ID_DATA.as_bytes().to_vec(), TYPE.as_bytes().to_vec());
        let read = |message: &[u8]| {
            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
            let enveloped = info.auth_enveloped_data().unwrap();
            let stated = enveloped
                .auth_attrs
                .as_ref()
                .map(|attributes| attributes.content_type().unwrap().as_bytes().to_vec());
            (enveloped.auth_encrypted_content_info.content_type.as_bytes().to_vec(), stated)
        };
        // id-data: the attribute is the caller's choice.
        let default = auth_enveloped(CONTENT, None, false, stream).unwrap();
        assert_eq!(read(&default), (data.clone(), None));
        let chosen = auth_enveloped(CONTENT, None, true, stream).unwrap();
        assert_eq!(read(&chosen), (data.clone(), Some(data.clone())));
        let same = auth_enveloped(CONTENT, Some(cms_oid::ID_DATA), false, stream).unwrap();
        assert_eq!(read(&same), (data.clone(), None));

        // Another type: "The authAttrs MUST be present".
        for attribute in [false, true] {
            let labelled = auth_enveloped(CONTENT, Some(TYPE), attribute, stream).unwrap();
            assert_eq!(read(&labelled), (other.clone(), Some(other.clone())));
            assert_eq!(open_auth_enveloped(&labelled).unwrap(), CONTENT);
            // id-signedData is 1.2.840.113549.1.7.2 and id-data ...7.1: the label and
            // the attribute are its two occurrences after the outer content type.
            let der = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
            let at: Vec<usize> = labelled
                .windows(der.len())
                .enumerate()
                .filter_map(|(i, w)| (w == der).then_some(i + der.len() - 1))
                .collect();
            assert_eq!(at.len(), 2);
            // The label made id-data, which the attribute contradicts.
            let mut relabelled = labelled.clone();
            relabelled[at[0]] = 0x01;
            assert_eq!(open_auth_enveloped(&relabelled), Err(CMSError::ContentTypeMismatch));
            // The attribute too: it is under the tag.
            relabelled[at[1]] = 0x01;
            assert!(open_auth_enveloped(&relabelled).is_err());
            let mut restated = labelled.clone();
            restated[at[1]] = 0x01;
            assert!(open_auth_enveloped(&restated).is_err());
        }

        // A type of more than 45 content octets is refused as such, not as a buffer
        // the caller could lengthen, from 46 on; one of 45 is written.
        for len in [46, LONG_TYPE.len()] {
            let long = OID::new(&LONG_TYPE[..len]).unwrap();
            let refused = auth_enveloped(CONTENT, Some(long), false, stream);
            assert!(
                matches!(&refused, Err(CMSError::ASN1(e)) if *e.kind() == ErrorKind::ConstraintViolated),
                "{len} octets: {refused:?}"
            );
        }
        let longest = OID::new(&LONG_TYPE[..45]).unwrap();
        let written = auth_enveloped(CONTENT, Some(longest), false, stream).unwrap();
        let longest = LONG_TYPE[..45].to_vec();
        assert_eq!(read(&written), (longest.clone(), Some(longest)));
    }
}

/// A signed-data of the type, with one signer, in one buffer or as a stream.
fn signed(content_type: Option<OID<'_>>, key_identifier: bool, stream: bool) -> (Vec<u8>, i64) {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let sid = if key_identifier {
        SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"content-type-key"))
    } else {
        SignerIdentifier::from_certificate(&certificate)
    };
    let message = if stream {
        let mut builder = SignedDataStreamBuilder::<1>::new_bounded();
        if let Some(content_type) = content_type.clone() {
            builder = builder.with_content_type(content_type);
        }
        builder.add_signer(&sid, &signer()).unwrap();
        let mut out = vec![0u8; 4096];
        let mut message = Vec::new();
        let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
        message.extend_from_slice(&out[..len]);
        let len = writer.update_out(CONTENT, &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
        let len = writer.signer_over_content_out(&sid, signer(), &mut out).unwrap();
        message.extend_from_slice(&out[..len]);
        let len = writer.finish_out(&mut out[..SignedDataStreamWriter::FINISH_LEN]).unwrap();
        message.extend_from_slice(&out[..len]);
        message
    } else {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
        if let Some(content_type) = content_type.clone() {
            builder = builder.with_content_type(content_type);
        }
        builder.add_signer(&sid, signer()).unwrap();
        builder.finish().unwrap()
    };

    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
    let signed = info.signed_data().unwrap();
    let expected = content_type.unwrap_or(cms_oid::ID_DATA);
    assert_eq!(signed.encap_content_info.e_content_type, expected);
    let signer_info = signed.signers().next().unwrap().unwrap();
    // RFC 5652 Section 11.1: the attribute "MUST match the encapContentInfo eContentType".
    assert_eq!(signer_info.signed_attrs.as_ref().unwrap().content_type().unwrap(), expected);
    // Section 5.1 gives the type no say in a SignerInfo's version.
    assert_eq!(signer_info.version, if key_identifier { 3 } else { 1 });
    signed.verify_signer(&signer_info, &KeyVerifierProvider::new(&pk)).unwrap();
    let version = signed.version;
    (message, version.into())
}

#[test]
fn signed_data_of_another_type_is_version_3_and_its_signers_name_the_type() {
    for stream in [false, true] {
        assert_eq!(signed(None, false, stream).1, 1);
        assert_eq!(signed(Some(cms_oid::ID_DATA), false, stream).1, 1);
        assert_eq!(signed(None, true, stream).1, 3);
        let (message, version) = signed(Some(TYPE), false, stream);
        assert_eq!(version, 3);
        assert_eq!(signed(Some(TYPE), true, stream).1, 3);

        let print = ["cms", "-cmsout", "-print", "-noout", "-inform", "DER"];
        if let Some(text) = openssl(&print, &message) {
            let text = String::from_utf8_lossy(&text);
            assert!(text.contains("eContentType: pkcs7-signedData"), "{text}");
        }
    }
}

#[test]
fn the_type_goes_with_a_detached_message_crls_and_attributes() {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    let this_update = Time::new(2026, 12, 1, 0, 0, 0).unwrap();
    let crl =
        CRLBuilder::new(certificate.tbs().subject.clone(), this_update).sign(signer()).unwrap();
    let crls = [CertificateList::from_der(&crl).unwrap()];
    let attributes = SignerAttributes::new()
        .with_signing_time(Time::new(2026, 12, 14, 9, 0, 0).unwrap())
        .with_signing_certificate(&certificate);

    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch)
        .with_content_type(TYPE)
        .with_crls(&crls)
        .detached();
    builder.add_signer_with_attributes(&sid, signer(), &attributes).unwrap();
    let message = builder.finish().unwrap();

    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.version, 3);
    assert_eq!(signed.encap_content_info.e_content_type, TYPE);
    assert_eq!(signed.content(), None);
    assert_eq!(signed.crls().count(), 1);
    let signer_info = signed.signers().next().unwrap().unwrap();
    let signed_attrs = signer_info.signed_attrs.as_ref().unwrap();
    assert_eq!(signed_attrs.content_type().unwrap(), TYPE);
    assert!(signed_attrs.signing_time().unwrap().is_some());
    signed.verify_signer_detached(&signer_info, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();
}

/// RFC 5652 Section 11.1: a message is written only with the type every signer signed.
#[test]
fn a_message_ends_with_the_type_its_signers_signed() {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    let refused = |result: Result<Vec<u8>, CMSError>| {
        assert!(
            matches!(&result, Err(CMSError::ASN1(e)) if *e.kind() == ErrorKind::ConstraintViolated),
            "{result:?}"
        );
    };
    // What is written verifies, each signer under the message's type.
    let verifies = |message: &[u8], expected: OID<'_>, signers: usize| {
        let info = ContentInfo::from_ber(message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        assert_eq!(signed.encap_content_info.e_content_type, expected);
        assert_eq!(signed.signers().count(), signers);
        for signer_info in signed.signers() {
            let signer_info = signer_info.unwrap();
            assert_eq!(
                signer_info.signed_attrs.as_ref().unwrap().content_type().unwrap(),
                expected
            );
            signed.verify_signer(&signer_info, &KeyVerifierProvider::new(&pk)).unwrap();
        }
    };

    // A signer has signed id-data: the message cannot then be given another type,
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    builder.add_signer(&sid, signer()).unwrap();
    refused(builder.with_content_type(TYPE).finish());
    // however often it is given,
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    builder.add_signer(&sid, signer()).unwrap();
    refused(builder.with_content_type(TYPE).with_content_type(TYPE).finish());
    // but it can be given back the one that was signed.
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    builder.add_signer(&sid, signer()).unwrap();
    let message = builder.with_content_type(TYPE).with_content_type(cms_oid::ID_DATA).finish();
    verifies(&message.unwrap(), cms_oid::ID_DATA, 1);
    // The same type again changes nothing.
    let mut scratch = Vec::new();
    let mut builder =
        SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch).with_content_type(TYPE);
    builder.add_signer(&sid, signer()).unwrap();
    verifies(&builder.with_content_type(TYPE).finish().unwrap(), TYPE, 1);

    // Signers that signed different types are refused, whichever the message ends with.
    for last in [TYPE, cms_oid::ID_DATA] {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
        builder.add_signer(&sid, signer()).unwrap();
        let mut builder = builder.with_content_type(TYPE);
        builder.add_signer(&sid, signer()).unwrap();
        refused(builder.with_content_type(last).finish());
    }
    // Two that signed the same type are written.
    let mut scratch = Vec::new();
    let mut builder =
        SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch).with_content_type(TYPE);
    builder.add_signer(&sid, signer()).unwrap();
    builder.add_signer(&sid, signer()).unwrap();
    verifies(&builder.finish().unwrap(), TYPE, 2);
}

/// Sign, then encrypt: the `SignedData` itself, the content of the signed message's
/// `ContentInfo`, is the content of an authenticated-enveloped-data labelled
/// id-signedData, and comes out as it went in.
#[test]
fn a_signed_data_is_enveloped_as_its_own_type() {
    let (signed_message, _) = signed(None, false, false);
    let info = ContentInfo::from_ber(&signed_message, &mut []).unwrap();
    let inner = info.content.raw();

    for stream in [false, true] {
        let message = auth_enveloped(inner, Some(cms_oid::ID_SIGNED_DATA), false, stream).unwrap();
        let mut scratch = Vec::new();
        let outer = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
        let enveloped = outer.auth_enveloped_data().unwrap();
        assert_eq!(enveloped.auth_encrypted_content_info.content_type, cms_oid::ID_SIGNED_DATA);
        let opened = open_auth_enveloped(&message).unwrap();
        assert_eq!(opened, inner);

        let signed: SignedData<'_> =
            Any::from_der(&opened).unwrap().decode_as(&Config::BER).unwrap();
        assert_eq!(signed.content(), Some(CONTENT));
        assert_eq!(signed.signers().count(), 1);
    }
}

/// bc-java reads the authenticated-enveloped-data labelled with another type, whose
/// attributes it requires, and verifies the signed-data of another type, reporting the
/// type; when `BC_JAVA_CLASSPATH` names its jars.
#[test]
fn bc_java_reads_the_types() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let java = |source: &str, args: &[&str]| {
        let source = format!("{}/tests/bc_java/{source}", env!("CARGO_MANIFEST_DIR"));
        let output =
            Command::new("java").args(["-cp", &classpath, &source]).args(args).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let to_hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

    for stream in [false, true] {
        let message = auth_enveloped(CONTENT, Some(TYPE), false, stream).unwrap();
        let opened =
            java("CmsAuthEnvelopedStreamInterop.java", &["open", &to_hex(&message), "attrs"]);
        assert_eq!(opened.trim(), to_hex(CONTENT));
    }

    let (pk, sk) = ec_key();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    let mut scratch = Vec::new();
    let mut builder =
        SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch).with_content_type(TYPE);
    builder.add_signer(&sid, KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap()).unwrap();
    let message = builder.finish().unwrap();
    let text = java("CmsSignedInterop.java", &["verify", &to_hex(&der), &to_hex(&message)]);
    eprintln!("bc-java:\n{text}");
    assert_eq!(text.lines().collect::<Vec<_>>(), ["valid", "contentType=1.2.840.113549.1.7.2"]);
}
