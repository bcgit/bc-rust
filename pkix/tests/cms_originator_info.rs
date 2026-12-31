//! `originatorInfo` written by the enveloped-data, authenticated-enveloped-data and
//! authenticated-data builders, whole and as a stream: the certificates and CRLs come back in the order they
//! were given, the version follows RFC 5652 Section 6.1, and OpenSSL and (with
//! `BC_JAVA_CLASSPATH`) bc-java read the messages.

#![cfg(all(feature = "aes", feature = "ecdsa"))]

#[path = "cms_common/mod.rs"]
mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Int, UTF8String};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, AuthEnvelopedDataStreamWriter,
    ContentInfo, EnvelopedDataBuilder, EnvelopedDataStreamReader, EnvelopedDataStreamWriter,
    OriginatorInfo, SEGMENT_OVERHEAD, StreamEvent,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{KeySigner, PKIXSignatureAlgorithm};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, Certificate, CertificateList, Name, TBSCertificate,
    Time, Validity, Version, oid as x509_oid, sign_tbs_certificate_out,
};
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::KW;
use common::{PKCS7_WITH_CRL, hex};

const CONTENT: &[u8] = b"content with an originator";
const KEK_HEX: &str = "000102030405060708090a0b0c0d0e0f";

fn key_wrap() -> AESKeyWrap<16> {
    let key_type = <AES128Key<KW> as FromKeyMaterial<16>>::KEY_TYPE;
    let kek = KeyMaterial::<16>::from_bytes_as_type(&hex(KEK_HEX), key_type).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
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

/// A certificate and its CRL that OpenSSL wrote, and a certificate made here.
struct Fixtures {
    with_crl: Vec<u8>,
    made: Vec<u8>,
}

impl Fixtures {
    fn new() -> Self {
        let (pk, sk) =
            ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
        Fixtures { with_crl: hex(PKCS7_WITH_CRL), made: certificate(&pk, &sk) }
    }

    fn values(&self) -> ([Certificate<'_>; 2], CertificateList<'_>) {
        let with_crl =
            ContentInfo::from_ber(&self.with_crl, &mut []).unwrap().signed_data().unwrap();
        let ca = with_crl.certificates().next().unwrap().unwrap();
        let made = Certificate::from_der(&self.made).unwrap();
        ([ca, made], with_crl.crls().next().unwrap().unwrap())
    }
}

fn enveloped(
    certificates: &[Certificate<'_>],
    crls: &[CertificateList<'_>],
    stream: bool,
) -> Vec<u8> {
    let encryptor =
        AESOutputEncryptor::<16>::new(AESMode::CBC, &mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor)
        .with_originator_certificates(certificates)
        .with_originator_crls(crls);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut DefaultRNG::default()).unwrap();
    let mut out = vec![0u8; 8192];
    if !stream {
        let len = builder.finish_out(CONTENT, &mut out).unwrap();
        out.truncate(len);
        return out;
    }
    let mut message = Vec::new();
    let mut key = None;
    let (len, mut writer, mut worker) = builder.start_stream_out(&mut key, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.update_out(&mut worker, CONTENT, &mut out).unwrap();
    assert!(len <= CONTENT.len() + SEGMENT_OVERHEAD);
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(worker, &mut out[..EnvelopedDataStreamWriter::FINISH_LEN]).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

fn auth_enveloped(
    certificates: &[Certificate<'_>],
    crls: &[CertificateList<'_>],
    stream: bool,
    attributes: bool,
) -> Vec<u8> {
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor)
        .with_originator_certificates(certificates)
        .with_originator_crls(crls);
    if attributes {
        builder = builder.with_content_type_attribute();
    }
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut DefaultRNG::default()).unwrap();
    let mut out = vec![0u8; 8192];
    if !stream {
        let len = builder.finish_out(CONTENT, &mut out).unwrap();
        out.truncate(len);
        return out;
    }
    let mut message = Vec::new();
    let mut key = None;
    let (len, mut writer, mut worker) = builder.start_stream_out(&mut key, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.update_out(&mut worker, CONTENT, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let finish = &mut out[..AuthEnvelopedDataStreamWriter::FINISH_LEN];
    let len = writer.finish_out(worker, finish).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

#[cfg(feature = "mac")]
fn authenticated(
    certificates: &[Certificate<'_>],
    crls: &[CertificateList<'_>],
    stream: bool,
) -> Vec<u8> {
    use bouncycastle_pkix::operator::mac::HMACOutputCalculator;
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 512];
    let mut builder = bouncycastle_pkix::cms::AuthenticatedDataBuilder::<_, 1>::new_bounded(
        &mut scratch, calculator,
    )
    .with_originator_certificates(certificates)
    .with_originator_crls(crls);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut DefaultRNG::default()).unwrap();
    let mut out = vec![0u8; 8192];
    if !stream {
        let len = builder.finish_out(CONTENT, &mut out).unwrap();
        out.truncate(len);
        return out;
    }
    let mut message = Vec::new();
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.update_out(CONTENT, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    message
}

/// Checks that `originator` has `certificates` and `crls` as given, in order.
fn check(
    originator: Option<&OriginatorInfo<'_>>,
    certificates: &[Certificate<'_>],
    crls: &[CertificateList<'_>],
) {
    if certificates.is_empty() && crls.is_empty() {
        assert!(originator.is_none());
        return;
    }
    let originator = originator.expect("an originatorInfo");
    assert_eq!(originator.certs.is_some(), !certificates.is_empty());
    assert_eq!(originator.crls.is_some(), !crls.is_empty());
    let read: Vec<_> = originator.certificates().map(Result::unwrap).collect();
    assert_eq!(read, certificates);
    let read: Vec<_> = originator.crls().map(Result::unwrap).collect();
    assert_eq!(read.len(), crls.len());
    for (read, given) in read.iter().zip(crls) {
        assert_eq!(read.tbs().issuer, given.tbs().issuer);
    }
}

/// The header of a stream, read with everything at once.
macro_rules! stream_header {
    ($reader:ty, $message:expr, |$header:ident| $body:expr) => {{
        let mut scratch = vec![0u8; 8192];
        let mut reader = <$reader>::new(&mut scratch);
        let step = reader.step($message, true).unwrap();
        assert_eq!(step.event, StreamEvent::Header);
        let $header = reader.header().unwrap();
        $body
    }};
}

#[test]
fn the_originator_is_written_in_the_order_given() {
    let fixtures = Fixtures::new();
    let ([ca, signer], crl) = fixtures.values();
    let both = [ca.clone(), signer.clone()];
    let reversed = [signer, ca];
    let crl = [crl];
    let cases: [(&[Certificate<'_>], &[CertificateList<'_>]); 5] =
        [(&both, &crl), (&reversed, &crl), (&reversed, &[]), (&[], &crl), (&[], &[])];
    for (certificates, crls) in cases {
        let message = enveloped(certificates, crls, false);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let data = info.enveloped_data().unwrap();
        // "IF (originatorInfo is absent) AND ... (all RecipientInfo structures are
        // version 0) THEN version is 0 ELSE version is 2": a KEK recipient is version 4.
        assert_eq!(data.version, 2);
        check(data.originator_info.as_ref(), certificates, crls);
        let recipient = data.recipients().next().unwrap().unwrap();
        let mut out = vec![0u8; message.len()];
        let len = data.decrypt_out(&recipient.clone().into(), &key_wrap(), &mut out).unwrap();
        assert_eq!(&out[..len], CONTENT);

        let message = enveloped(certificates, crls, true);
        stream_header!(EnvelopedDataStreamReader<'_>, &message, |header| {
            assert_eq!(header.version, 2);
            check(header.originator_info.as_ref(), certificates, crls);
        });

        let message = auth_enveloped(certificates, crls, false, true);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let data = info.auth_enveloped_data().unwrap();
        // RFC 5083 Section 2.1: "It MUST be set to 0."
        assert_eq!(data.version, 0);
        check(data.originator_info.as_ref(), certificates, crls);
        let recipient = data.recipients().next().unwrap().unwrap();
        let mut out = vec![0u8; message.len()];
        let len = data.decrypt_out(&recipient.clone().into(), &key_wrap(), &mut out).unwrap();
        assert_eq!(&out[..len], CONTENT);

        let message = auth_enveloped(certificates, crls, true, true);
        stream_header!(AuthEnvelopedDataStreamReader<'_>, &message, |header| {
            check(header.originator_info.as_ref(), certificates, crls);
        });

        #[cfg(feature = "mac")]
        {
            let message = authenticated(certificates, crls, false);
            let info = ContentInfo::from_ber(&message, &mut []).unwrap();
            let data = info.authenticated_data().unwrap();
            // RFC 5652 Section 9.1: version 0 unless the originator has a version 2
            // attribute certificate, or a certificate or CRL of another format.
            assert_eq!(data.version, 0);
            check(data.originator_info.as_ref(), certificates, crls);
            let recipient = data.recipients().next().unwrap().unwrap();
            assert_eq!(data.verify(&recipient.into(), &key_wrap()).unwrap(), CONTENT);

            let message = authenticated(certificates, crls, true);
            stream_header!(
                bouncycastle_pkix::cms::AuthenticatedDataStreamReader<'_>,
                &message,
                |header| {
                    assert_eq!(header.version, 0);
                    check(header.originator_info.as_ref(), certificates, crls);
                }
            );
        }
    }
}

fn run(program: &str, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(program)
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

/// OpenSSL decrypts each form with an originator in it, and prints the originator's
/// certificates. Skipped without `openssl` on the path.
#[test]
fn openssl_reads_the_messages() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping");
        return;
    }
    let fixtures = Fixtures::new();
    let ([ca, signer], crl) = fixtures.values();
    let (certificates, crls) = ([signer, ca], [crl]);
    let decrypt = [
        "cms", "-decrypt", "-binary", "-inform", "DER", "-secretkey", KEK_HEX, "-secretkeyid",
        "6b656b2d31",
    ];
    let print = ["cms", "-cmsout", "-print", "-noout", "-inform", "DER"];
    for stream in [false, true] {
        let message = enveloped(&certificates, &crls, stream);
        assert_eq!(run("openssl", &decrypt, &message), CONTENT, "stream: {stream}");
        let printed = String::from_utf8(run("openssl", &print, &message)).unwrap();
        assert!(printed.contains("originatorInfo:"), "{printed}");
        assert_eq!(printed.matches("cert_info:").count(), 2, "{printed}");
        assert_eq!(printed.matches("lastUpdate:").count(), 1, "{printed}");
    }
    // OpenSSL does not read authenticated attributes it did not write.
    for stream in [false, true] {
        let message = auth_enveloped(&certificates, &crls, stream, false);
        assert_eq!(run("openssl", &decrypt, &message), CONTENT, "stream: {stream}");
        let printed = String::from_utf8(run("openssl", &print, &message)).unwrap();
        assert_eq!(printed.matches("cert_info:").count(), 2, "{printed}");
    }
}

/// bc-java reads the stream with an originator, when `BC_JAVA_CLASSPATH` names its jars
/// and `java` (11 or later, which runs a source file) is on the path.
#[test]
fn bc_java_reads_the_originator() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let fixtures = Fixtures::new();
    let ([ca, signer], crl) = fixtures.values();
    let source =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmsAuthEnvelopedStreamInterop.java");
    for stream in [false, true] {
        let message =
            auth_enveloped(&[signer.clone(), ca.clone()], std::slice::from_ref(&crl), stream, true);
        let message: String = message.iter().map(|b| format!("{b:02x}")).collect();
        let args = ["-cp", &classpath, source, "open", &message, "attrs", "2", "1"];
        let output = String::from_utf8(run("java", &args, &[])).unwrap();
        assert_eq!(hex(output.trim()), CONTENT);
    }
}
