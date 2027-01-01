//! Authenticated-data against bc-java's `org.bouncycastle.cms`, both ways, under HMAC
//! with SHA-256, SHA-384 and SHA-512 for a KEK, a password and an RSAES-OAEP recipient,
//! with and without authenticated attributes, whole and as a stream.
//!
//! `cms_authenticated_data/bc_java_1.88.txt` is what bc-java's
//! `tests/bc_java/CmsAuthenticatedInterop.java make` printed over the 1.88-SNAPSHOT jars
//! built on 2026-12-29 from bc-java c8f80caabc, with the RSA key it made
//! for the purpose, and `bc_java_1.88_hmac_sha1.txt` what `make-sha1` printed: messages
//! under HMAC with SHA-1, which is verified here and not written. The live checks run with `BC_JAVA_CLASSPATH` naming bc-java's
//! provider, util and pkix jars and `java` (11 or later) on the path.
#![cfg(all(feature = "std", feature = "aes", feature = "pbe", feature = "rsa"))]

use std::process::Command;

use bouncycastle_core::errors::MACError;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Asn1, Config, Int, OctetString, decode_from_slice};
use bouncycastle_pkix::cms::{
    AuthenticatedAttributes, AuthenticatedDataBuilder, AuthenticatedDataStreamReader, CMSError,
    ContentInfo, RecipientIdentifier, StreamEvent, oid as cms_oid,
};
use bouncycastle_pkix::operator::aes::AESKeyWrap;
use bouncycastle_pkix::operator::mac::{
    HMACInputVerifier, HMACInputVerifierProvider, HMACOutputCalculator, ID_HMAC_SHA1,
    ID_HMAC_WITH_SHA1, ID_HMAC_WITH_SHA256, ID_HMAC_WITH_SHA384, ID_HMAC_WITH_SHA512,
    InputMACVerifier, InputMACVerifierProvider, MACHash,
};
use bouncycastle_pkix::operator::pbe::{PBKDF2_PWRI_KEK_AES256KeyWrapper, PBKDF2KeyUnwrapper};
use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};
use bouncycastle_pkix::operator::{AcceptAsRead, Password, oid as operator_oid};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_rng::DefaultRNG;

/// What `CmsAuthenticatedInterop.java` has too.
const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";
const PASSWORD: &str = "correct horse battery staple";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(text: &str) -> Vec<u8> {
    bouncycastle_core::hex::decode(text.trim()).expect("hex")
}

fn key_wrap() -> AESKeyWrap<16> {
    let bytes: Vec<u8> = (0u8..16).collect();
    let kek = KeyMaterial::<16>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// `RSAPrivateKey` (RFC 8017 Appendix A.1.2), two-prime.
#[derive(Asn1)]
struct RsaPrivateKey<'a> {
    version: Int<'a>,
    modulus: Int<'a>,
    public_exponent: Int<'a>,
    private_exponent: Int<'a>,
    prime1: Int<'a>,
    prime2: Int<'a>,
    exponent1: Int<'a>,
    exponent2: Int<'a>,
    coefficient: Int<'a>,
}

fn private_key(pkcs8: &[u8]) -> RSAKEMPrivateKey<RSA2048> {
    let info = PrivateKeyInfo::from_der(pkcs8).unwrap();
    let key: RsaPrivateKey<'_> =
        decode_from_slice(info.private_key.as_bytes(), &Config::DER).unwrap();
    let _ = (&key.version, &key.modulus, &key.private_exponent);
    RSAKEMPrivateKey::from_be_crt(
        key.prime1.unsigned_bytes().unwrap(),
        key.prime2.unsigned_bytes().unwrap(),
        key.exponent1.unsigned_bytes().unwrap(),
        key.exponent2.unsigned_bytes().unwrap(),
        key.coefficient.unsigned_bytes().unwrap(),
        key.public_exponent.unsigned_bytes().unwrap(),
    )
    .unwrap()
}

/// `CmsAuthenticatedInterop.java` with `args`: what it printed, or `None` without a class
/// path.
fn bc_java(args: &[&str]) -> Option<String> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmsAuthenticatedInterop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap())
}

/// Reads `message` a piece at a time as the recipient `verifier_of` finds.
fn read_stream<V: InputMACVerifier>(
    message: &[u8],
    verifier_of: impl FnOnce(&AuthenticatedDataStreamReader<'_>) -> Result<V, CMSError>,
) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let mut reader = AuthenticatedDataStreamReader::new_vec_backed(&mut scratch);
    let step = reader.step(message, true)?;
    assert_eq!(step.event, StreamEvent::Header);
    let mut at = step.consumed;
    let mut verifier = verifier_of(&reader)?;
    let mut content = Vec::new();
    loop {
        let step = reader.step(&message[at..], true)?;
        at += step.consumed;
        match step.event {
            StreamEvent::Content(piece) => {
                reader.update(&mut verifier, piece);
                content.extend_from_slice(piece);
            }
            StreamEvent::End => break,
            other => panic!("{other:?}"),
        }
    }
    reader.finish(verifier)?;
    Ok(content)
}

/// Verifies every message of `printed`, the output of `make`, as each of its recipients,
/// whole and as a stream. Returns the number of messages.
fn check_made(printed: &str) -> usize {
    let mut lines = printed.lines();
    let key = lines.next().unwrap().strip_prefix("key ").unwrap();
    let sk = private_key(&hex(key));
    let password = Password::new(PASSWORD).unwrap();
    let other = Password::new("another password altogether").unwrap();
    let by_key = RSA_OAEPKeyUnwrapper::new(&sk);
    let rsa = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"rsa-1"));
    let mut count = 0;
    for line in lines {
        let fields: Vec<&str> = line.split(' ').collect();
        let [form, mac, shape, message] = fields[..] else { panic!("{line}") };
        let message = hex(message);
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
        assert_eq!(info.content_type, cms_oid::ID_CT_AUTH_DATA);
        let data = info.authenticated_data().unwrap();
        assert_eq!(data.version, 0, "{form} {mac} {shape}");
        let expected = match mac {
            "1.2.840.113549.2.9" => ID_HMAC_WITH_SHA256,
            "1.2.840.113549.2.10" => ID_HMAC_WITH_SHA384,
            "1.2.840.113549.2.11" => ID_HMAC_WITH_SHA512,
            _ => panic!("{mac}"),
        };
        assert_eq!(data.mac_algorithm.algorithm, expected);
        assert_eq!(data.auth_attrs.is_some(), shape == "attrs");
        assert_eq!(data.digest_algorithm.is_some(), shape == "attrs");
        assert_eq!(data.recipients().count(), 3);

        let by_kek = data.recipient_for_kek(b"kek-1").unwrap();
        assert_eq!(data.verify(&by_kek, &key_wrap()).unwrap(), CONTENT);
        let by_password = data.password_recipients().next().unwrap().unwrap();
        assert_eq!(
            data.verify(&by_password, &PBKDF2KeyUnwrapper::new(&password)).unwrap(),
            CONTENT
        );
        assert!(data.verify(&by_password, &PBKDF2KeyUnwrapper::new(&other)).is_err());
        let by_rsa = data.recipient_for(&rsa).unwrap();
        assert_eq!(data.verify(&by_rsa, &by_key).unwrap(), CONTENT);

        // A changed octet of the content is refused.
        let at = message.windows(8).position(|w| w == &CONTENT[..8]).unwrap();
        let mut altered = message.clone();
        altered[at] ^= 1;
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&altered, &mut scratch).unwrap();
        let data = info.authenticated_data().unwrap();
        let by_kek = data.recipient_for_kek(b"kek-1").unwrap();
        assert!(data.verify(&by_kek, &key_wrap()).is_err());

        let by_kek = |r: &AuthenticatedDataStreamReader<'_>| {
            let header = r.header()?;
            header.verifier(&header.recipient_for_kek(b"kek-1")?, &key_wrap())
        };
        assert_eq!(read_stream(&message, by_kek).unwrap(), CONTENT);
        let read = read_stream(&message, |r| {
            let header = r.header()?;
            let recipient = header.password_recipients().next().unwrap()?;
            header.verifier(&recipient, &PBKDF2KeyUnwrapper::new(&password))
        });
        assert_eq!(read.unwrap(), CONTENT);
        let read = read_stream(&message, |r| {
            let header = r.header()?;
            header.verifier(&header.recipient_for(&rsa)?, &by_key)
        });
        assert_eq!(read.unwrap(), CONTENT);
        assert!(read_stream(&altered, by_kek).is_err());
        count += 1;
    }
    count
}

/// A provider of the caller's: the verifiers of one that allows HMAC with SHA-1, without
/// its answer that SHA-1 is then taken as the content digest.
struct ServingWithoutTheDigest;

impl InputMACVerifierProvider for ServingWithoutTheDigest {
    type Verifier = HMACInputVerifier;

    fn get(
        &self,
        algorithm: &bouncycastle_pkix::x509::AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<HMACInputVerifier, PKIXError> {
        HMACInputVerifierProvider::new().allow_hmac_with_sha1().get(algorithm, key)
    }
}

/// Verifies every message of `printed`, the output of `make-sha1`, as the password
/// recipient and, where there is one, the KEK's, whole and as a stream, with a provider
/// that allows HMAC with SHA-1; an altered copy of each is refused, and so is each as it
/// is by a provider that does not allow it. Returns the number of messages.
fn check_made_under_sha1(printed: &str) -> usize {
    let allowing = HMACInputVerifierProvider::new().allow_hmac_with_sha1();
    let not_served = CMSError::PKIX(PKIXError::AlgorithmMismatch);
    let password = Password::new(PASSWORD).unwrap();
    let by_password = PBKDF2KeyUnwrapper::new(&password);
    let mut count = 0;
    for line in printed.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let [form, mac, shape, message] = fields[..] else { panic!("{line}") };
        let message = hex(message);
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
        let data = info.authenticated_data().unwrap();
        // RFC 3370 Section 6.1's name with a key of 20 octets, RFC 8018's with one of 32.
        let (expected, recipients) = match mac {
            "1.3.6.1.5.5.8.1.2" => (ID_HMAC_SHA1, 1),
            "1.2.840.113549.2.7" => (ID_HMAC_WITH_SHA1, 2),
            _ => panic!("{mac}"),
        };
        assert_eq!(data.mac_algorithm.algorithm, expected, "{form} {shape}");
        assert_eq!(data.mac.as_bytes().len(), 20);
        assert_eq!(data.recipients().count(), recipients);
        assert_eq!(data.auth_attrs.is_some(), shape == "attrs");
        if let Some(digest) = &data.digest_algorithm {
            assert_eq!(digest.algorithm, operator_oid::ID_SHA1);
        }
        let recipient = data.password_recipients().next().unwrap().unwrap();
        assert_eq!(data.verify_with(&recipient, &by_password, &allowing).unwrap(), CONTENT);
        let as_read = AcceptAsRead::new(allowing);
        assert_eq!(data.verify_with(&recipient, &by_password, &as_read).unwrap(), CONTENT);
        if recipients == 2 {
            let by_kek = data.recipient_for_kek(b"kek-1").unwrap();
            assert_eq!(data.verify_with(&by_kek, &key_wrap(), &allowing).unwrap(), CONTENT);
            assert_eq!(data.verify(&by_kek, &key_wrap()).unwrap_err(), not_served);
        }
        fn by_password_with<P: InputMACVerifierProvider>(
            provider: P,
        ) -> impl Fn(&AuthenticatedDataStreamReader<'_>) -> Result<P::Verifier, CMSError> {
            move |r| {
                let password = Password::new(PASSWORD).unwrap();
                let header = r.header()?;
                let recipient = header.password_recipients().next().unwrap()?;
                header.verifier_with(&recipient, &PBKDF2KeyUnwrapper::new(&password), &provider)
            }
        }
        let stream = by_password_with(allowing);
        assert_eq!(read_stream(&message, &stream).unwrap(), CONTENT);
        assert_eq!(read_stream(&message, by_password_with(as_read)).unwrap(), CONTENT);

        // Without the allowance HMAC with SHA-1 is a MAC that is not served, whole and
        // as a stream, and as read or not.
        let default = HMACInputVerifierProvider::default();
        assert_eq!(data.verify(&recipient, &by_password).unwrap_err(), not_served);
        let refused = data.verify_with(&recipient, &by_password, &default);
        assert_eq!(refused.unwrap_err(), not_served);
        let refused = data.verify_with(&recipient, &by_password, &AcceptAsRead::new(default));
        assert_eq!(refused.unwrap_err(), not_served);
        assert_eq!(read_stream(&message, by_password_with(default)).unwrap_err(), not_served);
        let as_read = by_password_with(AcceptAsRead::new(default));
        assert_eq!(read_stream(&message, as_read).unwrap_err(), not_served);
        let plain = |r: &AuthenticatedDataStreamReader<'_>| {
            let header = r.header()?;
            let recipient = header.password_recipients().next().unwrap()?;
            header.verifier(&recipient, &PBKDF2KeyUnwrapper::new(&password))
        };
        assert_eq!(read_stream(&message, plain).unwrap_err(), not_served);

        // A provider of the caller's that serves HMAC with SHA-1 and does not take SHA-1
        // as the content digest beside it: a message with attributes is refused by both
        // readers as one whose MAC is not served, and one without verifies.
        let own = ServingWithoutTheDigest;
        let whole = data.verify_with(&recipient, &by_password, &own).map(<[u8]>::to_vec);
        let streamed = read_stream(&message, by_password_with(own));
        if shape == "attrs" {
            assert_eq!(whole.unwrap_err(), not_served, "{form} {mac}");
            assert_eq!(streamed.unwrap_err(), not_served, "{form} {mac}");
        } else {
            assert_eq!(whole.unwrap(), CONTENT);
            assert_eq!(streamed.unwrap(), CONTENT);
        }

        // A changed octet of the content, and of the MAC.
        let at = message.windows(8).position(|w| w == &CONTENT[..8]).unwrap();
        let mac_at = message.windows(20).rposition(|w| w == data.mac.as_bytes()).unwrap();
        for at in [at, mac_at + 19] {
            let mut altered = message.clone();
            altered[at] ^= 1;
            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(&altered, &mut scratch).unwrap();
            let data = info.authenticated_data().unwrap();
            let recipient = data.password_recipients().next().unwrap().unwrap();
            let refused =
                data.verify_with(&recipient, &PBKDF2KeyUnwrapper::new(&password), &allowing);
            let expected = if shape == "attrs" && at != mac_at + 19 {
                CMSError::MessageDigestMismatch
            } else {
                CMSError::PKIX(PKIXError::MAC(MACError::VerificationFailed))
            };
            assert_eq!(refused.unwrap_err(), expected, "{form} {mac} {shape}");
            assert_eq!(read_stream(&altered, &stream).unwrap_err(), expected);
        }
        count += 1;
    }
    count
}

/// The messages bc-java 1.88 wrote under HMAC with SHA-1 verify here, and the ones the
/// bc-java on the class path writes now.
#[test]
fn bc_java_messages_under_hmac_with_sha1_verify() {
    let printed = include_str!("../cms_authenticated_data/bc_java_1.88_hmac_sha1.txt");
    assert_eq!(check_made_under_sha1(printed), 8);
    let Some(printed) = bc_java(&["make-sha1", PASSWORD]) else { return };
    assert_eq!(check_made_under_sha1(&printed), 8);
}

/// The messages bc-java 1.88 wrote verify here.
#[test]
fn bc_java_messages_verify() {
    let printed = include_str!("../cms_authenticated_data/bc_java_1.88.txt");
    assert_eq!(check_made(printed), 12);
}

/// The messages the bc-java on the class path writes verify here.
#[test]
fn messages_bc_java_writes_now_verify() {
    let Some(printed) = bc_java(&["make", PASSWORD]) else { return };
    assert_eq!(check_made(&printed), 12);
}

/// Messages built here, whole and as streams, for the three recipients.
fn build<H: MACHash>(sk: &RSAKEMPrivateKey<RSA2048>, attributes: bool) -> [Vec<u8>; 2] {
    let mut rng = DefaultRNG::default();
    let password = Password::new(PASSWORD).unwrap();
    let pk = sk.pub_key().unwrap();
    [false, true].map(|stream| {
        let calculator = HMACOutputCalculator::<H>::new(&mut rng).unwrap();
        let (mut scratch, mut parameters) = (Vec::new(), [0u8; 64]);
        let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator);
        if attributes {
            builder = builder.with_attributes(AuthenticatedAttributes::new());
        }
        builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
        let wrapper = PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(
            &password, &[3; 16], 10_000, &mut parameters,
        )
        .unwrap();
        builder.add_password_recipient(&wrapper, &mut rng).unwrap();
        let rid = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"rsa-1"));
        let wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&pk);
        builder.add_key_trans_recipient(&rid, &wrapper, &mut rng).unwrap();
        if !stream {
            return builder.finish(CONTENT).unwrap();
        }
        let mut out = vec![0u8; 2048];
        let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
        let mut message = out[..len].to_vec();
        for piece in CONTENT.chunks(16) {
            let len = writer.update_out(piece, &mut out).unwrap();
            message.extend_from_slice(&out[..len]);
        }
        let len = writer.finish_out(&mut out).unwrap();
        message.extend_from_slice(&out[..len]);
        message
    })
}

/// bc-java opens what is built here as each recipient, whole and as a stream, and
/// computes the MAC each message carries.
#[test]
fn bc_java_verifies_what_is_built_here() {
    let printed = include_str!("../cms_authenticated_data/bc_java_1.88.txt");
    let key = printed.lines().next().unwrap().strip_prefix("key ").unwrap();
    let sk = private_key(&hex(key));
    for attributes in [false, true] {
        let messages: Vec<String> = [
            build::<SHA256>(&sk, attributes),
            build::<SHA384>(&sk, attributes),
            build::<SHA512>(&sk, attributes),
        ]
        .iter()
        .flatten()
        .map(|message| to_hex(message))
        .collect();
        let shape = if attributes { "attrs" } else { "none" };
        let mut args = vec!["open", PASSWORD, key, shape];
        args.extend(messages.iter().map(String::as_str));
        let Some(printed) = bc_java(&args) else { return };
        let opened: Vec<Vec<u8>> = printed.lines().map(hex).collect();
        assert_eq!(opened, vec![CONTENT.to_vec(); 6]);
    }
}
