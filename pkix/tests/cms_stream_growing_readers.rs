//! The stream readers over a scratch that grows, and the content cipher taken from a
//! reader by the recipient's name: each message is written through `StreamOutput` and
//! read through `StreamInput`.

#![cfg(all(feature = "std", feature = "kem", feature = "ecdsa", feature = "mldsa"))]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{Int, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, AuthEnvelopedDataStreamReader, CMSError, EnvelopedDataBuilder,
    EnvelopedDataStreamReader, RecipientIdentifier, SignedDataStreamBuilder,
    SignedDataStreamReader, SignerIdentifier, StreamInput, StreamOutput,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::kem::{KEM_AESKeyUnwrapper, KEM_AESKeyWrapper};
use bouncycastle_pkix::operator::{
    AEADDecryptStreamKey, AnyKeyVerifierProvider, DecryptStreamKey, KeySigner, OutputAEADEncryptor,
    OutputEncryptor,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_rng::DefaultRNG;

const KEK_ID: &[u8] = b"kek-1";

fn content() -> Vec<u8> {
    (0..20_000usize).map(|i| (i * 7 + i / 251) as u8).collect()
}

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[0x24; 16], KeyType::SymmetricCipherKey);
    AESKeyWrap::from_key_material(&kek.unwrap()).unwrap()
}

fn kem_rid() -> RecipientIdentifier<'static> {
    RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"ml-kem-recipient"))
}

/// The scratches a growing reader is given: empty, too short, and with room already.
fn scratches() -> [Vec<u8>; 3] {
    [Vec::new(), vec![0xFF; 7], vec![0xFF; 8192]]
}

#[test]
fn enveloped_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let (kem_pk, kem_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk, &mut rng);
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
    builder.add_kek_recipient(KEK_ID, &key_wrap(), &encryptor).unwrap();
    builder.add_kem_recipient(&kem_rid(), &wrapper, &encryptor).unwrap();
    let key = encryptor.stream_key().unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&encryptor, &key, &mut output).unwrap();
    content.chunks(3000).for_each(|part| output.write_content(&mut writer, part).unwrap());
    output.finish(writer).unwrap();
    let message = output.into_inner();

    let provider = AESInputDecryptorProvider::new();
    // The recipients are more than a kilobyte, which a short slice refuses.
    let mut short = [0u8; 256];
    let mut reader = EnvelopedDataStreamReader::new(&mut short);
    let refused = StreamInput::new(&message[..], 4096).read_header(&mut reader);
    assert!(refused.unwrap_err().get_ref().is_some_and(|e| e.is::<CMSError>()));

    for mut scratch in scratches() {
        for by_kem in [false, true] {
            let mut reader = EnvelopedDataStreamReader::new_vec_backed(&mut scratch);
            let mut input = StreamInput::new(&message[..], 4096);
            input.read_header(&mut reader).unwrap();
            let none = reader.stream_key_for_kek(b"another", &key_wrap(), &provider);
            assert_eq!(none.err(), Some(CMSError::NoRecipient));
            let key = if by_kem {
                let unwrapper = KEM_AESKeyUnwrapper::new(&kem_sk);
                reader.stream_key_for(&kem_rid(), &unwrapper, &provider).unwrap()
            } else {
                reader.stream_key_for_kek(KEK_ID, &key_wrap(), &provider).unwrap()
            };
            let mut stream = key.decrypt_stream();
            let mut plain = Vec::new();
            while let Some(piece) = input.read_decrypted(&mut reader, &mut stream).unwrap() {
                plain.extend_from_slice(piece);
            }
            plain.extend_from_slice(input.finish_decrypted(&reader, stream).unwrap());
            assert_eq!(plain, content);
        }
    }
}

#[test]
fn authenticated_enveloped_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let (kem_pk, kem_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk, &mut rng);
    let mut scratch = Vec::new();
    let mut builder =
        AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch).with_content_type_attribute();
    builder.add_kek_recipient(KEK_ID, &key_wrap(), &encryptor).unwrap();
    builder.add_kem_recipient(&kem_rid(), &wrapper, &encryptor).unwrap();
    let key = encryptor.stream_key().unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&encryptor, &key, &mut output).unwrap();
    content.chunks(3000).for_each(|part| output.write_content(&mut writer, part).unwrap());
    output.finish(writer).unwrap();
    let message = output.into_inner();

    let provider = AESInputDecryptorProvider::new();
    for mut scratch in scratches() {
        for by_kem in [false, true] {
            let mut reader = AuthEnvelopedDataStreamReader::new_vec_backed(&mut scratch);
            let mut input = StreamInput::new(&message[..], 4096);
            input.read_header(&mut reader).unwrap();
            let named = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(KEK_ID));
            let none = reader.stream_key_for(&named, &key_wrap(), &provider);
            assert_eq!(none.err(), Some(CMSError::NoRecipient));
            let key = if by_kem {
                let unwrapper = KEM_AESKeyUnwrapper::new(&kem_sk);
                reader.stream_key_for(&kem_rid(), &unwrapper, &provider).unwrap()
            } else {
                reader.stream_key_for_kek(KEK_ID, &key_wrap(), &provider).unwrap()
            };
            let mut stream = key.decrypt_stream();
            let mut plain = Vec::new();
            while let Some(piece) = input.read_decrypted(&mut reader, &mut stream).unwrap() {
                plain.extend_from_slice(piece);
            }
            plain.extend_from_slice(input.finish_decrypted(&reader, stream).unwrap());
            assert_eq!(plain, content);
        }
    }
}

#[test]
fn signed_data() {
    let content = content();
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (mut spki, mut name) = (Vec::new(), Vec::new());
    // A subject long enough that the certificate is more than a short slice holds.
    let name = NameBuilder::new_vec_backed(&mut name)
        .with_organization(&"Example ".repeat(7))
        .with_common_name(&"Signer ".repeat(9))
        .finish()
        .unwrap();
    let der = CertificateBuilder::self_signed(
        Int::new(&[0x07]).unwrap(),
        name,
        Validity::new(
            Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        ),
        pk.to_spki_vec_backed(&mut spki).unwrap(),
    )
    .sign(KeySigner::new(&sk, &mut rng).unwrap())
    .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let certificates = [certificate.clone()];
    let mut builder = SignedDataStreamBuilder::new().with_certificates(&certificates);
    builder.add_signer(&sid, &signer()).unwrap();
    let mut output = StreamOutput::new(Vec::new());
    let mut writer = builder.start_stream(&mut output).unwrap();
    content.chunks(3000).for_each(|part| output.write_signed_content(&mut writer, part).unwrap());
    output.write_signer(&mut writer, &sid, signer()).unwrap();
    output.finish_signed(writer).unwrap();
    let message = output.into_inner();

    let mut short = [0u8; 256];
    let mut reader = SignedDataStreamReader::new(&mut short);
    let mut input = StreamInput::new(&message[..], 4096);
    input.read_header(&mut reader).unwrap();
    let refused = loop {
        match input.read_content(&mut reader) {
            Ok(Some(_)) => {}
            other => break other.map(|_| ()),
        }
    };
    assert!(refused.unwrap_err().get_ref().is_some_and(|e| e.is::<CMSError>()));

    for mut scratch in scratches() {
        let mut reader = SignedDataStreamReader::new_vec_backed(&mut scratch);
        let mut input = StreamInput::new(&message[..], 4096);
        input.read_header(&mut reader).unwrap();
        let mut read = Vec::new();
        while let Some(piece) = input.read_content(&mut reader).unwrap() {
            read.extend_from_slice(piece);
        }
        assert_eq!(read, content);
        let trailer = reader.trailer().unwrap();
        let info = trailer.signers().next().unwrap().unwrap();
        let found = trailer.find_certificate(&info.sid).unwrap().unwrap();
        let provider = AnyKeyVerifierProvider::from_certificate(&found).unwrap();
        reader.verify_signer(&info, &provider).unwrap();
    }
}
