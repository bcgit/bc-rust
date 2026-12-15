//! CMS enveloped-data (RFC 5652 Section 6) with AES content encryption in CBC, CFB and CFB8
//! and a key-encryption-key recipient under the AES key wrap (RFC 3565): messages built here
//! open again, messages OpenSSL 3.0 wrote open, and what must be refused is.
//!
//! The OpenSSL messages are from
//! `openssl cms -encrypt -binary -outform DER -<cipher> -secretkey 000102..0f -secretkeyid
//! 6b656b2d31` over [`CONTENT`].
#![cfg(all(feature = "alloc", feature = "aes"))]

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, OctetString};
use bouncycastle_pkix::cms::{
    CMSError, CertificateChoices, ContentInfo, EnvelopedDataBuilder, RecipientInfo,
    RevocationInfoChoice, SignerIdentifier, oid,
};
use bouncycastle_pkix::operator::OutputEncryptor;
use bouncycastle_pkix::operator::aes::{
    AESAlgorithm, AESInputDecryptorProvider, AESKeyLen, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::oid as operator_oid;
use bouncycastle_pkix::x509::AlgorithmParameters;
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::KW;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

const OPENSSL_AES_128_CBC: &str = concat!(
    "3081a906092a864886f70d010703a0819b3081980201023135a233020104300704056b656b2d31300b060960",
    "8648016503040105041891c6bba107f16daf964e0b440e78220c5f4851dc1cb4ecdb305c06092a864886f70d",
    "010701301d060960864801650304010204102b623d83fc2a5bf9a586b7b393a9058180300785b2cc858153b4",
    "7f78c2b775ec32387c46dba3df50ce1473e0f0831c69101f4aa43cc10f7cc397051ea78868ea6b22",
);
const OPENSSL_AES_256_CBC: &str = concat!(
    "3081b906092a864886f70d010703a081ab3081a80201023145a243020104300704056b656b2d31300b060960",
    "864801650304010504283090bb677699e3d0333d9a1d9f272662d75239d499a1448529be486654f6d9b59d63",
    "ba4d0ab43188305c06092a864886f70d010701301d060960864801650304012a0410cc0b82a2fddd45470c7e",
    "4ee042d1c5c38030c8766e12de8d15a63e22d8489c6683f1d7a57a654b37f21e6f09d4208df71bf09a059897",
    "7e43a889bbd403fa2bed3bf0",
);
const OPENSSL_AES_128_CFB: &str = concat!(
    "3081a506092a864886f70d010703a081973081940201023135a233020104300704056b656b2d31300b060960",
    "86480165030401050418081caab968ea1005080c680409d264e0761d450d0a6edf44305806092a864886f70d",
    "010701301d060960864801650304010404108398ea87a60bf0b095bb4f524054a89d802c34e197648f2f63e8",
    "34a5d612f9963301456cdd6fa7a4d633f0a82201587c076a8d2616642f8734d4b276ea5a",
);
const OPENSSL_AES_192_CFB: &str = concat!(
    "3081ad06092a864886f70d010703a0819f30819c020102313da23b020104300704056b656b2d31300b060960",
    "86480165030401050420df7f5a35809cfc867f541ea4fdd35511f816e2acabde789cc6350eebb8eada333058",
    "06092a864886f70d010701301d06096086480165030401180410162e38a36248777a1df7c5231c064e90802c",
    "810e75770085e9dab77157884f8918e75121ea99970cb13bf5b96987f39809799a60c30aec304df3211b8104",
);
const OPENSSL_AES_128_CFB8: &str = concat!(
    "3081a506092a864886f70d010703a081973081940201023135a233020104300704056b656b2d31300b060960",
    "8648016503040105041818c68c985310d4b8df626aab67f5c7d61b3681ff692fdc6a305806092a864886f70d",
    "010701301d060960864801650304010404102274f2e67b20eb60a284c89ec79c429b802c1ba118fbfa08be6c",
    "0953db435520b7bda8f11b8cc7b5e714b9c9ac4ed0fd8c4c2588c615d891bdff0b0961fb",
);

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The key wrap under the 16-octet key `first, first + 1, ..`.
fn key_wrap(first: u8) -> AESKeyWrap<16> {
    let bytes: Vec<u8> = (first..first + 16).collect();
    let key_type = <AES128Key<KW> as FromKeyMaterial<16>>::KEY_TYPE;
    let kek = KeyMaterial::<16>::from_bytes_as_type(&bytes, key_type).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// Opens `message` as its first recipient.
fn open(
    message: &[u8],
    wrap: &AESKeyWrap<16>,
    provider: &AESInputDecryptorProvider,
) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.recipients().next().unwrap()?;
    let mut out = vec![0xFFu8; message.len()];
    let len = enveloped.decrypt_with_out(&recipient.clone().into(), wrap, provider, &mut out)?;
    out.truncate(len);
    Ok(out)
}

#[test]
fn openssl_messages_open() {
    let wrap = key_wrap(0);
    let read_as_128 = AESInputDecryptorProvider::new();
    for message in
        [OPENSSL_AES_128_CBC, OPENSSL_AES_256_CBC, OPENSSL_AES_128_CFB, OPENSSL_AES_192_CFB]
    {
        assert_eq!(open(&hex(message), &wrap, &read_as_128).unwrap(), CONTENT);
    }
    // OpenSSL names its CFB8 `id-aes128-CFB` with a bare IV, as it names its CFB: only the
    // reader can say which it is, and the other reading gives other bytes.
    let cfb8 = hex(OPENSSL_AES_128_CFB8);
    let read_as_8 = AESInputDecryptorProvider::bare_iv_as_cfb8();
    assert_eq!(open(&cfb8, &wrap, &read_as_8).unwrap(), CONTENT);
    assert_ne!(open(&cfb8, &wrap, &read_as_128).unwrap(), CONTENT);

    let info = ContentInfo::from_ber(&cfb8, &mut []).unwrap();
    assert_eq!(info.content_type, oid::ID_ENVELOPED_DATA);
    assert!(matches!(info.signed_data(), Err(CMSError::NotSignedData)));
    let enveloped = info.enveloped_data().unwrap();
    // A kekri recipient is version 4, so the envelope is version 2 (Section 6.1).
    assert_eq!(enveloped.version, 2);
    assert_eq!(enveloped.encrypted_content_info.content_type, oid::ID_DATA);
    let RecipientInfo::KEK(kek) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a kekri recipient");
    };
    assert_eq!(kek.version, 4);
    assert_eq!(kek.kekid.key_identifier.as_bytes(), b"kek-1");
    assert_eq!(kek.key_encryption_algorithm.algorithm, operator_oid::ID_AES128_WRAP);
    assert_eq!(kek.key_encryption_algorithm.parameters, None);
}

/// One message in `mode` under a `KEY_LEN`-octet content key, built, checked and opened.
fn round_trip<const KEY_LEN: usize>(mode: AESMode, content: &[u8])
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    let mut rng = DefaultRNG::default();
    let wrap = key_wrap(0);
    let encryptor = AESOutputEncryptor::<KEY_LEN>::new(mode, &mut rng).unwrap();
    assert_eq!(encryptor.key().len(), KEY_LEN);
    let padded = content.len() / 16 * 16 + 16;
    let expected_len = if mode == AESMode::CBC { padded } else { content.len() };
    assert_eq!(encryptor.encrypted_len(content.len()), expected_len);
    let cek = encryptor.key().to_vec();

    let mut scratch = vec![0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &wrap, &mut rng).unwrap();
    let mut message = vec![0u8; 512];
    let len = builder.finish_out(content, &mut message).unwrap();
    let message = &message[..len];

    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.version, 2);
    let algorithm = &enveloped.encrypted_content_info.content_encryption_algorithm;
    let expected_oid = match mode {
        AESMode::CBC => <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::CBC,
        AESMode::CFB | AESMode::CFB8 => <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::CFB,
    };
    assert_eq!(algorithm.algorithm, expected_oid);
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
        panic!("parameters");
    };
    match mode {
        // RFC 3565 Section 4.1: "the parameters field MUST contain a AES-IV", 16 octets.
        AESMode::CBC => {
            let iv: OctetString<'_> = parameters.decode_as(&Config::DER).unwrap();
            assert_eq!(iv.as_bytes().len(), 16);
        }
        // NIST's CFBParameters: SEQUENCE { OCTET STRING (16), INTEGER numberOfBits }.
        AESMode::CFB => assert_eq!(&parameters.raw()[20..], &[0x02, 0x02, 0x00, 0x80]),
        AESMode::CFB8 => assert_eq!(&parameters.raw()[20..], &[0x02, 0x01, 0x08]),
    }
    let ciphertext = enveloped.encrypted_content_info.encrypted_content.as_ref().unwrap();
    assert_eq!(ciphertext.as_bytes().len(), expected_len);
    // The content key is not in the message in the clear, and the content is not either.
    assert!(!message.windows(KEY_LEN).any(|w| w == cek));
    if content.len() >= 16 {
        assert!(!message.windows(16).any(|w| w == &content[..16]));
    }

    assert_eq!(open(message, &wrap, &AESInputDecryptorProvider::new()).unwrap(), content);
    // Another key-encryption key does not unwrap the content key.
    let error = open(message, &key_wrap(1), &AESInputDecryptorProvider::new()).unwrap_err();
    assert!(matches!(error, CMSError::PKIX(PKIXError::Cipher(_))), "{error:?}");
}

#[test]
fn every_mode_and_key_length_round_trips() {
    for mode in [AESMode::CBC, AESMode::CFB, AESMode::CFB8] {
        for content in [&b""[..], &CONTENT[..15], &CONTENT[..16], &CONTENT[..17], CONTENT] {
            round_trip::<16>(mode, content);
            round_trip::<24>(mode, content);
            round_trip::<32>(mode, content);
        }
    }
}

/// With the bare IV OpenSSL and Bouncy Castle Java write, CFB is read back as the reader
/// takes it.
#[test]
fn a_bare_iv_is_written_on_request() {
    let mut rng = DefaultRNG::default();
    let wrap = key_wrap(0);
    for (mode, provider) in [
        (AESMode::CFB, AESInputDecryptorProvider::new()),
        (AESMode::CFB8, AESInputDecryptorProvider::bare_iv_as_cfb8()),
    ] {
        let encryptor =
            AESOutputEncryptor::<16>::new(mode, &mut rng).unwrap().with_bare_iv().unwrap();
        let mut scratch = vec![0u8; 512];
        let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
        builder.add_kek_recipient(b"kek-1", &wrap, &mut rng).unwrap();
        let mut message = vec![0u8; 512];
        let len = builder.finish_out(CONTENT, &mut message).unwrap();
        let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        let algorithm = &enveloped.encrypted_content_info.content_encryption_algorithm;
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            panic!("parameters");
        };
        assert_eq!(&parameters.raw()[..2], &[0x04, 0x10]);
        assert_eq!(open(&message[..len], &wrap, &provider).unwrap(), CONTENT);
    }
}

#[test]
fn two_recipients_are_in_der_order_and_each_opens() {
    let mut rng = DefaultRNG::default();
    let (first, second) = (key_wrap(0), key_wrap(100));
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 1024];
    let mut builder = EnvelopedDataBuilder::<_, 2>::new_bounded(&mut scratch, encryptor);
    // Added out of DER order: the identifiers sort the other way.
    builder.add_kek_recipient(b"kek-2", &second, &mut rng).unwrap();
    builder.add_kek_recipient(b"kek-1", &first, &mut rng).unwrap();
    // A third does not fit.
    assert!(builder.add_kek_recipient(b"kek-3", &first, &mut rng).is_err());
    let mut message = vec![0u8; 1024];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();

    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let recipients: Vec<_> = enveloped.recipients().map(|r| r.unwrap()).collect();
    let identifiers: Vec<&[u8]> = recipients
        .iter()
        .map(|r| match r {
            RecipientInfo::KEK(kek) => kek.kekid.key_identifier.as_bytes(),
            _ => panic!("a kekri recipient"),
        })
        .collect();
    assert_eq!(identifiers, [&b"kek-1"[..], b"kek-2"]);
    for (recipient, wrap) in recipients.iter().zip([&first, &second]) {
        let mut out = vec![0u8; len];
        let n = enveloped.decrypt_out(&recipient.clone().into(), wrap, &mut out).unwrap();
        assert_eq!(&out[..n], CONTENT);
    }
    // The first recipient's key does not open the second's entry, and the output is wiped.
    let mut out = vec![0xFFu8; len];
    assert!(enveloped.decrypt_out(&recipients[1].clone().into(), &first, &mut out).is_err());
    assert!(out.iter().all(|b| *b == 0));
}

#[test]
fn a_key_trans_recipient_takes_its_version_from_the_identifier() {
    let mut rng = DefaultRNG::default();
    // The key wrap stands in for a public-key wrapper: the structure is what is checked.
    let wrap = key_wrap(0);
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let rid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5A; 20]));
    builder.add_key_trans_recipient(&rid, &wrap, &mut rng).unwrap();
    let mut message = vec![0u8; 512];
    let len = builder.finish_out(CONTENT, &mut message).unwrap();
    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    // "If the RecipientIdentifier is subjectKeyIdentifier, then the version MUST be 2", and
    // the envelope's is then 2 as well.
    assert_eq!(enveloped.version, 2);
    let RecipientInfo::KeyTrans(ktri) = enveloped.recipients().next().unwrap().unwrap() else {
        panic!("a ktri recipient");
    };
    assert_eq!((ktri.version, &ktri.rid), (2, &rid));
    assert_eq!(open(&message[..len], &wrap, &AESInputDecryptorProvider::new()).unwrap(), CONTENT);
}

#[test]
fn what_cannot_be_built_or_opened_is_refused() {
    let mut rng = DefaultRNG::default();
    let wrap = key_wrap(0);
    // No recipient: "There MUST be at least one element in the collection."
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 512];
    let builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let mut out = vec![0xFFu8; 512];
    assert!(builder.finish_out(CONTENT, &mut out).is_err());
    assert!(out.iter().all(|b| *b == 0));

    // A corrupted last block is a padding error or other content, never the content.
    let mut message = hex(OPENSSL_AES_128_CBC);
    let last = message.len() - 1;
    message[last] ^= 0x01;
    let opened = open(&message, &wrap, &AESInputDecryptorProvider::new());
    assert!(opened.map_or(true, |content| content != CONTENT));

    // A content-encryption algorithm the provider does not serve: the CBC identifier's last
    // arc made 3, id-aes128-OFB.
    let mut message = hex(OPENSSL_AES_128_CBC);
    let cbc = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
    let at = message.windows(11).position(|w| w == cbc).unwrap();
    message[at + 10] = 0x03;
    let error = open(&message, &wrap, &AESInputDecryptorProvider::new()).unwrap_err();
    assert!(matches!(error, CMSError::PKIX(PKIXError::AlgorithmMismatch)), "{error:?}");

    // A key-encryption algorithm that is not the unwrapper's: id-aes128-wrap made
    // id-aes192-wrap.
    let mut message = hex(OPENSSL_AES_128_CBC);
    let wrap_oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05];
    let at = message.windows(11).position(|w| w == wrap_oid).unwrap();
    message[at + 10] = 0x19;
    let error = open(&message, &wrap, &AESInputDecryptorProvider::new()).unwrap_err();
    assert!(matches!(error, CMSError::PKIX(PKIXError::AlgorithmMismatch)), "{error:?}");
}

/// An originator's certificates and CRLs are read in the order the message has them.
#[test]
fn originator_info_keeps_its_order() {
    let mut rng = DefaultRNG::default();
    let wrap = key_wrap(0);
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 512];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &wrap, &mut rng).unwrap();
    let mut built = vec![0u8; 512];
    let len = builder.finish_out(b"in order", &mut built).unwrap();
    let (message, elements) = common::with_unsorted_originator_info(&built[..len]);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let originator = enveloped.originator_info.as_ref().unwrap();
    let certs = originator.certs.as_ref().unwrap();
    let crls = originator.crls.as_ref().unwrap();
    assert_eq!((certs.len(), crls.len()), (2, 2));
    for (read, given) in certs.iter().zip(&elements) {
        let Ok(CertificateChoices::Unknown(read)) = read else { panic!("{read:?}") };
        assert_eq!(read.raw(), given);
    }
    for (read, given) in crls.iter().zip(&elements) {
        let Ok(RevocationInfoChoice::Unknown(read)) = read else { panic!("{read:?}") };
        assert_eq!(read.raw(), given);
    }
    assert_eq!(open(&message, &wrap, &AESInputDecryptorProvider::new()).unwrap(), b"in order");
}

/// `decrypt_out` and `decrypt` are the `_with` forms over `AESInputDecryptorProvider::new()`,
/// in what they return and what they refuse, and a `_with` form uses the provider given.
#[test]
fn the_plain_forms_open_with_the_aes_provider() {
    let wrap = key_wrap(0);
    let provider = AESInputDecryptorProvider::new();
    for message in [OPENSSL_AES_128_CBC, OPENSSL_AES_128_CFB] {
        let message = hex(message);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        let recipient = enveloped.recipients().next().unwrap().unwrap().into();
        let (mut plain, mut with) = (vec![0xFFu8; message.len()], vec![0xFFu8; message.len()]);
        let len = enveloped.decrypt_out(&recipient, &wrap, &mut plain).unwrap();
        assert_eq!(enveloped.decrypt_with_out(&recipient, &wrap, &provider, &mut with), Ok(len));
        assert_eq!(&plain[..len], CONTENT);
        assert_eq!(plain[..len], with[..len]);
        assert_eq!(enveloped.decrypt(&recipient, &wrap).unwrap(), CONTENT);
        assert_eq!(enveloped.decrypt_with(&recipient, &wrap, &provider).unwrap(), CONTENT);

        let other = key_wrap(1);
        let mut out = vec![0xFFu8; message.len()];
        let refused = enveloped.decrypt_with_out(&recipient, &other, &provider, &mut out);
        let refused = refused.unwrap_err();
        out.fill(0xFF);
        assert_eq!(enveloped.decrypt_out(&recipient, &other, &mut out), Err(refused));
        assert!(out.iter().all(|b| *b == 0));
        let refused = enveloped.decrypt_with(&recipient, &other, &provider).unwrap_err();
        assert_eq!(enveloped.decrypt(&recipient, &other), Err(refused));
    }

    // A message only another provider reads: the plain forms do not open it.
    let message = hex(OPENSSL_AES_128_CFB8);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let recipient = enveloped.recipients().next().unwrap().unwrap().into();
    let read_as_8 = AESInputDecryptorProvider::bare_iv_as_cfb8();
    assert_eq!(enveloped.decrypt_with(&recipient, &wrap, &read_as_8).unwrap(), CONTENT);
    let mut out = vec![0u8; message.len()];
    let len = enveloped.decrypt_with_out(&recipient, &wrap, &read_as_8, &mut out).unwrap();
    assert_eq!(&out[..len], CONTENT);
    assert_ne!(enveloped.decrypt(&recipient, &wrap).unwrap(), CONTENT);
    let len = enveloped.decrypt_out(&recipient, &wrap, &mut out).unwrap();
    assert_ne!(&out[..len], CONTENT);
}
