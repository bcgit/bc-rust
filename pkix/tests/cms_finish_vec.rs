//! The builders' `finish`, which returns a `Vec`, against their `finish_out`.

#![cfg(all(feature = "alloc", feature = "aes", feature = "ecdsa"))]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{Int, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder, SignedDataBuilder,
    SignerIdentifier, sign_data, sign_data_out,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_rng::DefaultRNG;

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// With deterministic signers the message is the one `finish_out` writes: no, one and
/// two signers, with and without a certificate, over content short and long.
#[test]
fn signed_data() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut spki_scratch = [0u8; 128];
    let mut name_scratch = [0u8; 64];
    let name = NameBuilder::new(&mut name_scratch).with_common_name("Signer").finish().unwrap();
    let der = CertificateBuilder::self_signed(
        Int::new(&[1]).unwrap(),
        name,
        Validity::new(
            Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            Time::new(2027, 1, 1, 0, 0, 0).unwrap(),
        ),
        pk.to_spki(&mut spki_scratch).unwrap(),
    )
    .sign(DeterministicKeySigner::new(&sk).unwrap())
    .unwrap();
    let certificates = [Certificate::from_der(&der).unwrap()];
    let by_certificate = SignerIdentifier::from_certificate(&certificates[0]);
    let by_key = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"key"));

    for content in [&b""[..], b"content", &[0x5A; 70_000]] {
        // The one-shot, with the signer named each way and the certificate carried or not.
        for (sid, certificate) in [(&by_certificate, Some(&certificates[0])), (&by_key, None)] {
            let signer = || DeterministicKeySigner::new(&sk).unwrap();
            let message = sign_data(content, sid, certificate, signer()).unwrap();
            let mut out = vec![0u8; content.len() + 4096];
            let len = sign_data_out(content, sid, certificate, signer(), &mut out).unwrap();
            assert_eq!(message, out[..len]);
        }
        for signers in 0..=2 {
            for carried in [&certificates[..], &[]] {
                let build = |scratch| {
                    let mut builder =
                        SignedDataBuilder::new(content, scratch).with_certificates(carried);
                    for sid in [&by_certificate, &by_key].into_iter().take(signers) {
                        builder.add_signer(sid, DeterministicKeySigner::new(&sk).unwrap()).unwrap();
                    }
                    builder
                };
                let (mut a, mut b) = (vec![0u8; 2048], vec![0u8; 2048]);
                let message = build(&mut a).finish().unwrap();
                let mut out = vec![0u8; content.len() + 4096];
                let len = build(&mut b).finish_out(&mut out).unwrap();
                assert_eq!(message, out[..len], "{} {signers}", content.len());
                let info = ContentInfo::from_ber(&message, &mut []).unwrap();
                let signed = info.signed_data().unwrap();
                for signer in signed.signers() {
                    signed.verify_signer(&signer.unwrap(), &KeyVerifierProvider::new(&pk)).unwrap();
                }
            }
        }
    }
}

/// The message is as long as `finish_out`'s over the same content (the key and IV are
/// drawn, so its octets differ) and opens to the content; no recipient is still refused.
#[test]
fn enveloped_and_authenticated_enveloped_data() {
    let mut rng = DefaultRNG::default();
    for len in [0, 1, 16, 5000] {
        let content = vec![0xC3u8; len];
        let (mut a, mut b) = (vec![0u8; 8192], vec![0u8; 8192]);
        let mut out = vec![0u8; 8192];

        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut builder = EnvelopedDataBuilder::new(&mut a);
        builder.add_kek_recipient(b"kek", &key_wrap(), &encryptor).unwrap();
        let message = builder.finish(&content, encryptor).unwrap();
        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut builder = EnvelopedDataBuilder::new(&mut b);
        builder.add_kek_recipient(b"kek", &key_wrap(), &encryptor).unwrap();
        assert_eq!(message.len(), builder.finish_out(&content, encryptor, &mut out).unwrap());
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        let recipient = enveloped.recipients().next().unwrap().unwrap();
        let provider = AESInputDecryptorProvider::new();
        let opened = enveloped
            .decrypt_out(&recipient.clone().into(), &key_wrap(), &provider, &mut out)
            .unwrap();
        assert_eq!(out[..opened], content);
        let recipient = recipient.into();
        assert_eq!(enveloped.decrypt(&recipient, &key_wrap(), &provider).unwrap(), content);

        let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
        let mut builder = AuthEnvelopedDataBuilder::new(&mut a).with_content_type_attribute();
        builder.add_kek_recipient(b"kek", &key_wrap(), &encryptor).unwrap();
        let message = builder.finish(&content, encryptor).unwrap();
        let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
        let mut builder = AuthEnvelopedDataBuilder::new(&mut b).with_content_type_attribute();
        builder.add_kek_recipient(b"kek", &key_wrap(), &encryptor).unwrap();
        assert_eq!(message.len(), builder.finish_out(&content, encryptor, &mut out).unwrap());
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.auth_enveloped_data().unwrap();
        let recipient = enveloped.recipients().next().unwrap().unwrap();
        let opened = enveloped
            .decrypt_out(&recipient.clone().into(), &key_wrap(), &provider, &mut out)
            .unwrap();
        assert_eq!(out[..opened], content);
        let recipient = recipient.into();
        assert_eq!(enveloped.decrypt(&recipient, &key_wrap(), &provider).unwrap(), content);
    }

    let mut scratch = [0u8; 64];
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let none = EnvelopedDataBuilder::new(&mut scratch).finish(b"content", encryptor);
    assert!(matches!(none, Err(CMSError::ASN1(_))), "{none:?}");
}
