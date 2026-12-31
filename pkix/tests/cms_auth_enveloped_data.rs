//! CMS authenticated-enveloped-data (RFC 5083) under AES-GCM (RFC 5084), with a
//! key-encryption-key recipient: messages built here open here, with and without
//! authenticated attributes, and anything altered is refused with nothing released.
//! `cms_rsa_oaep.rs` has the OpenSSL cross-checks and `cms_ml_kem.rs` RFC 9936's message.
#![cfg(all(feature = "alloc", feature = "aes"))]

#[path = "cms_common/mod.rs"]
mod common;

#[path = "ber_common/mod.rs"]
mod ber_common;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::Any;
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, CertificateChoices, ContentInfo, EnvelopedDataBuilder,
    RevocationInfoChoice, oid as cms_oid,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESAlgorithm, AESInputDecryptorProvider, AESKeyLen, AESKeyWrap,
    AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{
    AcceptAsRead, InputAEADDecryptor, InputAEADDecryptorProvider, OutputAEADEncryptor, oid,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::from_key_material(&kek).unwrap()
}

fn build<const KEY_LEN: usize>(content: &[u8], with_attributes: bool) -> Vec<u8>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<KEY_LEN>::new(&mut rng).unwrap();
    let mut scratch = vec![0u8; 256 + content.len()];
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    if with_attributes {
        builder = builder.with_content_type_attribute();
    }
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    let mut message = vec![0u8; 256 + content.len()];
    let len = builder.finish_out(content, &mut message).unwrap();
    message.truncate(len);
    message
}

/// Opens `message`; the buffer comes back with the result, to see what an error left.
fn open(message: &[u8]) -> (Result<usize, CMSError>, Vec<u8>) {
    let mut out = vec![0xAA; message.len()];
    let result = (|| {
        let info = ContentInfo::from_ber(message, &mut [])?;
        let enveloped = info.auth_enveloped_data()?;
        let recipient = enveloped.recipients().next().unwrap()?;
        enveloped.decrypt_out(&recipient.clone().into(), &key_wrap(), &mut out)
    })();
    (result, out)
}

fn opened(message: &[u8]) -> Vec<u8> {
    let (result, mut out) = open(message);
    out.truncate(result.unwrap());
    out
}

#[test]
fn messages_round_trip_at_each_key_length() {
    assert_eq!(opened(&build::<16>(CONTENT, false)), CONTENT);
    assert_eq!(opened(&build::<24>(CONTENT, false)), CONTENT);
    assert_eq!(opened(&build::<32>(CONTENT, false)), CONTENT);
    assert_eq!(opened(&build::<32>(CONTENT, true)), CONTENT);
    assert_eq!(opened(&build::<16>(b"", false)), b"");
    let long = vec![0x5A; 5000];
    assert_eq!(opened(&build::<32>(&long, true)), long);

    let message = build::<32>(CONTENT, false);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    assert_eq!(info.content_type, cms_oid::ID_CT_AUTH_ENVELOPED_DATA);
    assert_eq!(info.enveloped_data().err(), Some(CMSError::NotEnvelopedData));
    let enveloped = info.auth_enveloped_data().unwrap();
    // "It MUST be set to 0", whatever the recipients.
    assert_eq!(enveloped.version, 0);
    assert!(enveloped.auth_attrs.is_none());
    assert_eq!(enveloped.mac.as_bytes().len(), 16);
    let content = &enveloped.auth_encrypted_content_info;
    assert_eq!(content.content_type, cms_oid::ID_DATA);
    assert_eq!(content.content_encryption_algorithm.algorithm, oid::ID_AES256_GCM);
    // GCM adds nothing to the content's length.
    assert_eq!(content.encrypted_content.as_ref().unwrap().as_bytes().len(), CONTENT.len());

    let message = build::<16>(CONTENT, true);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
    let attributes = enveloped.auth_attrs.as_ref().unwrap();
    assert_eq!(attributes.len(), 1);
    assert_eq!(attributes.content_type().unwrap(), cms_oid::ID_DATA);

    // An enveloped-data is not an authenticated one.
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 256];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    let mut plain = [0u8; 256];
    let len = builder.finish_out(CONTENT, &mut plain).unwrap();
    let info = ContentInfo::from_ber(&plain[..len], &mut []).unwrap();
    assert_eq!(info.auth_enveloped_data().err(), Some(CMSError::NotAuthEnvelopedData));
}

/// Every octet after the recipients is under the tag or is the tag: altering one that
/// leaves the structure decodable fails the check, and the buffer comes back zeroed.
#[test]
fn an_altered_message_is_refused_and_nothing_is_released() {
    for with_attributes in [false, true] {
        let message = build::<32>(CONTENT, with_attributes);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.auth_enveloped_data().unwrap();
        let content = enveloped.auth_encrypted_content_info.encrypted_content.as_ref().unwrap();
        let position = |part: &[u8]| message.windows(part.len()).position(|w| w == part).unwrap();
        let mut targets = vec![
            position(content.as_bytes()),
            position(content.as_bytes()) + CONTENT.len() - 1,
            position(enveloped.mac.as_bytes()),
            position(enveloped.mac.as_bytes()) + 15,
        ];
        if let Some(attributes) = &enveloped.auth_attrs {
            // The last octet of the attribute's type, after the SEQUENCE header and the
            // OBJECT IDENTIFIER's: it is then no content-type attribute, only altered AAD.
            targets.push(position(attributes.contents()) + 2 + 10);
        }
        for at in targets {
            let mut altered = message.clone();
            altered[at] ^= 1;
            let (result, out) = open(&altered);
            assert_eq!(
                result,
                Err(CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::AEADTagCheckFailed))),
                "{with_attributes} {at}"
            );
            assert!(out.iter().all(|b| *b == 0), "{with_attributes} {at}");
        }
    }

    // A content-type attribute that is not the content's type is refused as that, the
    // last octet of the attributes being the type's last arc.
    let message = build::<16>(CONTENT, true);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
    let attributes = enveloped.auth_attrs.as_ref().unwrap().contents();
    let at = message.windows(attributes.len()).position(|w| w == attributes).unwrap();
    let mut altered = message.clone();
    altered[at + attributes.len() - 1] ^= 3;
    let (result, out) = open(&altered);
    assert_eq!(result, Err(CMSError::ContentTypeMismatch));
    assert!(out.iter().all(|b| *b == 0));
}

/// An encryptor that authenticates `aad` whatever it is given: a sender that takes the
/// attributes as it wrote them.
struct Authenticating<'a> {
    inner: AES_GCMOutputEncryptor<32>,
    aad: &'a [u8],
}

impl OutputAEADEncryptor for Authenticating<'_> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'_> {
        self.inner.algorithm_identifier()
    }

    fn key(&self) -> &[u8] {
        self.inner.key()
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        self.inner.encrypted_len(plaintext_len)
    }

    fn mac_len(&self) -> usize {
        self.inner.mac_len()
    }

    fn encrypt_out(
        self,
        _aad: &[&[u8]],
        plaintext: &[u8],
        out: &mut [u8],
        mac: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.inner.encrypt_out(&[self.aad], plaintext, out, mac)
    }

    type StreamKey = <AES_GCMOutputEncryptor<32> as OutputAEADEncryptor>::StreamKey;

    fn stream_key(&self) -> Result<Self::StreamKey, PKIXError> {
        self.inner.stream_key()
    }
}

/// Attributes that are not DER, in the length they are under or within, open over their DER
/// form, and authenticated as they were written only for a provider that accepts that.
#[test]
fn attributes_authenticated_as_written_need_a_provider_that_accepts_it() {
    /// `authAttrs` in a message without originator information.
    const AUTH_ATTRS: [usize; 3] = [1, 0, 3];

    // The content-type attribute.
    let der = {
        let message = build::<32>(CONTENT, true);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.auth_enveloped_data().unwrap();
        enveloped.auth_attrs.as_ref().unwrap().contents().to_vec()
    };
    assert_eq!((der.len(), der[0], der[1]), (26, 0x30, 24));
    let long = [&[0x81, 26][..], &der].concat();
    let indefinite = [&[0x80][..], &der, &[0, 0]].concat();
    let within = [&[27, 0x30, 0x81, 24][..], &der[2..]].concat();

    for (form, contents_are_der) in [(&long, true), (&indefinite, true), (&within, false)] {
        // A message with the attributes so written and its tag over `aad`.
        let message = |aad: &[u8]| {
            let mut rng = DefaultRNG::default();
            let inner = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
            let mut scratch = [0u8; 512];
            let encryptor = Authenticating { inner, aad };
            let mut builder =
                AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor)
                    .with_content_type_attribute();
            builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
            let mut message = [0u8; 512];
            let len = builder.finish_out(CONTENT, &mut message).unwrap();
            ber_common::replace_member(&message[..len], &AUTH_ATTRS, &|_| {
                [&[0xA1][..], form].concat()
            })
        };
        let open = |message: &[u8], as_read: bool| {
            let info = ContentInfo::from_ber(message, &mut []).unwrap();
            let enveloped = info.auth_enveloped_data().unwrap();
            let attributes = enveloped.auth_attrs.as_ref().unwrap();
            assert_eq!(attributes.is_der_form(), contents_are_der);
            let recipient = enveloped.recipients().next().unwrap().unwrap().into();
            // Room for the DER form only where it has to be written.
            let room = if contents_are_der { 0 } else { 2 + der.len() };
            let mut out = vec![0xAA; CONTENT.len() + room];
            let provider = AESInputDecryptorProvider::new();
            let result = if as_read {
                let provider = AcceptAsRead::new(provider);
                enveloped.decrypt_with_out(&recipient, &key_wrap(), &provider, &mut out)
            } else {
                enveloped.decrypt_with_out(&recipient, &key_wrap(), &provider, &mut out)
            };
            match result {
                Ok(len) => {
                    assert_eq!(&out[..len], CONTENT);
                    true
                }
                Err(error) => {
                    let failed = SymmetricCipherError::AEADTagCheckFailed;
                    assert_eq!(error, CMSError::PKIX(PKIXError::Cipher(failed)));
                    assert!(out.iter().all(|b| *b == 0));
                    false
                }
            }
        };
        let over_der = message(&[&[0x31, 26][..], &der].concat());
        assert!(open(&over_der, false));
        assert!(open(&over_der, true));

        let as_written = message(&[&[0x31][..], form].concat());
        assert!(!open(&as_written, false));
        assert!(open(&as_written, true));

        // Over neither, and with an octet of the tag or of the encrypted content changed.
        let neither = message(b"neither");
        assert!(!open(&neither, false));
        assert!(!open(&neither, true));
        let content_at = {
            let info = ContentInfo::from_ber(&as_written, &mut []).unwrap();
            let enveloped = info.auth_enveloped_data().unwrap();
            let content = enveloped.auth_encrypted_content_info.encrypted_content.unwrap();
            let content = content.as_bytes();
            as_written.windows(content.len()).position(|w| w == content).unwrap()
        };
        for at in [as_written.len() - 1, content_at] {
            let mut altered = as_written.clone();
            altered[at] ^= 1;
            assert!(!open(&altered, false));
            assert!(!open(&altered, true));
        }
    }
}

/// What the provider takes as `id-aes*-GCM`: `GCMParameters` with a 12-octet nonce and a
/// tag length of 12 to 16 that the tag has.
#[test]
fn the_provider_reads_gcm_parameters() {
    let provider = AESInputDecryptorProvider::new();
    let key = [0x11u8; 16];
    let get = |algorithm: bouncycastle_pkix::asn1::OID<'static>, params: &[u8]| {
        let algorithm = AlgorithmIdentifier {
            algorithm,
            parameters: Some(AlgorithmParameters::Unknown(Any::from_der(params).unwrap())),
        };
        InputAEADDecryptorProvider::get(&provider, &algorithm, &key).map(|_| ())
    };
    let nonce = [0x04, 0x0C, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let params = |tail: &[u8]| {
        let body = [&nonce[..], tail].concat();
        [&[0x30, body.len() as u8][..], &body].concat()
    };
    let mismatch = Err(PKIXError::AlgorithmMismatch);
    // The tag length at its default of 12, and each length to 16.
    assert_eq!(get(oid::ID_AES128_GCM, &params(&[])), Ok(()));
    for icv_len in 13..=16 {
        assert_eq!(get(oid::ID_AES128_GCM, &params(&[0x02, 0x01, icv_len])), Ok(()));
    }
    assert_eq!(get(oid::ID_AES128_GCM, &params(&[0x02, 0x01, 11])), mismatch);
    assert_eq!(get(oid::ID_AES128_GCM, &params(&[0x02, 0x01, 17])), mismatch);
    // A recipient's own least tag length: nothing shorter, the default length included, and
    // the provider's other reading of CFB kept with it.
    for (least, provider) in [
        (12, AESInputDecryptorProvider::new().with_min_gcm_tag_len(12).unwrap()),
        (14, AESInputDecryptorProvider::new().with_min_gcm_tag_len(14).unwrap()),
        (16, AESInputDecryptorProvider::bare_iv_as_cfb8().with_min_gcm_tag_len(16).unwrap()),
        // The last call is the one kept.
        (
            13,
            AESInputDecryptorProvider::new()
                .with_min_gcm_tag_len(16)
                .and_then(|provider| provider.with_min_gcm_tag_len(13))
                .unwrap(),
        ),
    ] {
        let get = |params: &[u8]| {
            let algorithm = AlgorithmIdentifier {
                algorithm: oid::ID_AES128_GCM,
                parameters: Some(AlgorithmParameters::Unknown(Any::from_der(params).unwrap())),
            };
            let one_shot = InputAEADDecryptorProvider::get(&provider, &algorithm, &key).map(drop);
            let stream =
                InputAEADDecryptorProvider::stream_key(&provider, &algorithm, &key).map(drop);
            assert_eq!(one_shot, stream);
            one_shot
        };
        let expected =
            |icv_len| if icv_len >= least { Ok(()) } else { Err(PKIXError::NotAcceptedByPolicy) };
        assert_eq!(get(&params(&[])), expected(12), "{least}");
        for icv_len in 13..=16 {
            assert_eq!(get(&params(&[0x02, 0x01, icv_len])), expected(icv_len), "{least}");
        }
        assert_eq!(get(&params(&[0x02, 0x01, 17])), Err(PKIXError::AlgorithmMismatch));
    }
    // A least length is one `aes-ICVlen` can state.
    for octets in [0, 8, 11, 17, usize::MAX] {
        assert!(matches!(
            AESInputDecryptorProvider::new().with_min_gcm_tag_len(octets),
            Err(PKIXError::InvalidForCreation(_))
        ));
    }
    // A nonce of another length, parameters of another shape, another algorithm.
    assert_eq!(get(oid::ID_AES128_GCM, &[0x30, 0x03, 0x04, 0x01, 0x00]), mismatch);
    assert_eq!(get(oid::ID_AES128_GCM, &nonce), mismatch);
    assert_eq!(get(oid::ID_AES128_CBC, &params(&[])), mismatch);
    let bare = AlgorithmIdentifier::new(oid::ID_AES128_GCM);
    assert!(InputAEADDecryptorProvider::get(&provider, &bare, &key).is_err());
    // A key of another length than the identifier's.
    assert!(matches!(get(oid::ID_AES256_GCM, &params(&[])), Err(PKIXError::Cipher(_))));
    assert!(matches!(get(oid::ID_AES192_GCM, &params(&[])), Err(PKIXError::Cipher(_))));

    // A tag that is not the length the parameters state.
    let default_tag = params(&[]);
    let algorithm = AlgorithmIdentifier {
        algorithm: oid::ID_AES128_GCM,
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(&default_tag).unwrap())),
    };
    let decryptor = InputAEADDecryptorProvider::get(&provider, &algorithm, &key).unwrap();
    let mut out = [0u8; 4];
    assert_eq!(
        decryptor.decrypt_out(&[], &[0; 4], &[0; 16], &mut out),
        Err(PKIXError::AlgorithmMismatch)
    );
}

/// A truncated tag: GCM with a 12-octet tag is the first 12 octets of the whole one, so a
/// message rewritten to carry them and say so opens.
#[test]
fn a_twelve_octet_tag_is_taken() {
    let mut rng = DefaultRNG::default();
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    assert_eq!(encryptor.mac_len(), 16);
    assert_eq!(encryptor.encrypted_len(100), 100);
    let key = encryptor.key().to_vec();
    let identifier = encryptor.algorithm_identifier();
    assert_eq!(identifier.algorithm, oid::ID_AES128_GCM);
    let Some(AlgorithmParameters::Unknown(params)) = identifier.parameters else {
        panic!("GCMParameters");
    };
    // SEQUENCE { OCTET STRING (12), INTEGER 16 }.
    let params = params.raw().to_vec();
    assert_eq!((params[0], params[1], params[2], params[3]), (0x30, 17, 0x04, 12));
    assert_eq!(&params[16..], [0x02, 0x01, 16]);
    let (mut ciphertext, mut mac) = ([0u8; 44], [0u8; 16]);
    let aad: [&[u8]; 2] = [b"split ", b"aad"];
    assert_eq!(encryptor.encrypt_out(&aad, CONTENT, &mut ciphertext, &mut mac), Ok(44));

    let provider = AESInputDecryptorProvider::new();
    let open = |params: &[u8], aad: &[&[u8]], mac: &[u8]| {
        let algorithm = AlgorithmIdentifier {
            algorithm: oid::ID_AES128_GCM,
            parameters: Some(AlgorithmParameters::Unknown(Any::from_der(params).unwrap())),
        };
        let decryptor = InputAEADDecryptorProvider::get(&provider, &algorithm, &key)?;
        let mut out = [0u8; 44];
        decryptor.decrypt_out(aad, &ciphertext, mac, &mut out).map(|len| out[..len].to_vec())
    };
    // The parts of the AAD are one string, however it is split.
    assert_eq!(open(&params, &[b"split aad"], &mac).unwrap(), CONTENT);
    assert!(open(&params, &[b"split"], &mac).is_err());
    // The default tag length, with the first twelve octets.
    let mut twelve = params[..16].to_vec();
    twelve[1] = 14;
    assert_eq!(open(&twelve, &aad, &mac[..12]).unwrap(), CONTENT);
    let mut wrong = mac;
    wrong[11] ^= 1;
    assert!(open(&twelve, &aad, &wrong[..12]).is_err());
    // A recipient that asks for the whole tag does not take the message so rewritten.
    let whole = AESInputDecryptorProvider::new().with_min_gcm_tag_len(16).unwrap();
    let cut = AlgorithmIdentifier {
        algorithm: oid::ID_AES128_GCM,
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(&twelve).unwrap())),
    };
    let refused = InputAEADDecryptorProvider::get(&whole, &cut, &key).map(drop);
    assert_eq!(refused, Err(PKIXError::NotAcceptedByPolicy));
    let sent = AlgorithmIdentifier {
        algorithm: oid::ID_AES128_GCM,
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(&params).unwrap())),
    };
    let decryptor = InputAEADDecryptorProvider::get(&whole, &sent, &key).unwrap();
    let mut out = [0u8; 44];
    assert_eq!(decryptor.decrypt_out(&aad, &ciphertext, &mac, &mut out), Ok(44));

    // Buffers too short for the ciphertext or the tag.
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    assert!(encryptor.encrypt_out(&[], CONTENT, &mut ciphertext[..43], &mut mac).is_err());
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    assert!(encryptor.encrypt_out(&[], CONTENT, &mut ciphertext, &mut mac[..15]).is_err());
}

#[test]
fn the_builder_refuses_what_it_cannot_write() {
    let mut rng = DefaultRNG::default();
    // No recipient.
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 256];
    let builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    let mut out = [0xAAu8; 256];
    assert!(matches!(builder.finish_out(CONTENT, &mut out), Err(CMSError::ASN1(_))));
    assert!(out.iter().all(|b| *b == 0));
    // More recipients than the builder holds, a scratch too small for the content, and an
    // output too small for the message.
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    assert!(builder.add_kek_recipient(b"kek-2", &key_wrap(), &mut rng).is_err());
    let mut small = [0u8; 64];
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut small, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    assert!(matches!(builder.finish_out(CONTENT, &mut out), Err(CMSError::ASN1(_))));
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    assert!(matches!(builder.finish_out(CONTENT, &mut out[..100]), Err(CMSError::ASN1(_))));
}

/// An originator's certificates and CRLs are read in the order the message has them.
#[test]
fn originator_info_keeps_its_order() {
    let (message, elements) =
        common::with_unsorted_originator_info(&build::<16>(b"in order", false));
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.auth_enveloped_data().unwrap();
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
    assert_eq!(opened(&message), b"in order");
}

/// `decrypt_out` and `decrypt` are the `_with` forms over `AESInputDecryptorProvider::new()`,
/// in what they return and what they refuse.
#[test]
fn the_plain_forms_open_with_the_aes_provider() {
    let provider = AESInputDecryptorProvider::new();
    for with_attributes in [false, true] {
        let mut message = build::<16>(CONTENT, with_attributes);
        for altered in [false, true] {
            if altered {
                *message.last_mut().unwrap() ^= 1;
            }
            let info = ContentInfo::from_ber(&message, &mut []).unwrap();
            let enveloped = info.auth_enveloped_data().unwrap();
            let recipient = enveloped.recipients().next().unwrap().unwrap().into();
            let (mut plain, mut with) = (vec![0xAAu8; message.len()], vec![0xAAu8; message.len()]);
            let opened = enveloped.decrypt_out(&recipient, &key_wrap(), &mut plain);
            assert_eq!(
                enveloped.decrypt_with_out(&recipient, &key_wrap(), &provider, &mut with),
                opened
            );
            assert_eq!(plain, with);
            assert_eq!(opened.is_ok(), !altered);
            assert_eq!(
                enveloped.decrypt(&recipient, &key_wrap()),
                enveloped.decrypt_with(&recipient, &key_wrap(), &provider)
            );
            match opened {
                Ok(len) => {
                    assert_eq!(&plain[..len], CONTENT);
                    assert_eq!(enveloped.decrypt(&recipient, &key_wrap()).unwrap(), CONTENT);
                }
                Err(_) => assert!(plain.iter().all(|b| *b == 0)),
            }
        }
    }
}
