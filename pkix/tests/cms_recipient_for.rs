//! `recipient_for`, `recipient_for_kek` and the one `decrypt_out`: each kind of recipient
//! of one message found and opened with its own unwrapper, and refused with another's.

#![cfg(all(
    feature = "alloc",
    feature = "aes",
    feature = "ecdh",
    feature = "mlkem",
    feature = "rsa"
))]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey};
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder, Recipient,
    RecipientIdentifier, RecipientInfo,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::ecdh::ECDHKeyWrapper;
use bouncycastle_pkix::operator::kem::{KEM_AESKeyUnwrapper, KEM_AESKeyWrapper};
use bouncycastle_pkix::operator::key_agree::KeyAgreeRecipientKeyUnwrapper;
use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"one message, four recipients";

fn rid(name: &'static [u8]) -> RecipientIdentifier<'static> {
    RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(name))
}

fn kek() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

fn unsupported(result: Result<usize, CMSError>) {
    assert!(matches!(result, Err(CMSError::UnsupportedRecipient)), "{result:?}");
}

#[test]
fn each_kind_is_found_and_opened_by_its_own_unwrapper() {
    let mut rng = DefaultRNG::default();
    let (rsa_pk, rsa_sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
    let (kem_pk, kem_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let (ec_pk, ec_sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let (mut rsa_rng, mut kem_rng) = (DefaultRNG::default(), DefaultRNG::default());
    let rsa_wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&rsa_pk, &mut rsa_rng);
    let kem_wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk, &mut kem_rng);
    let ec_wrapper = ECDHKeyWrapper::<P256, SHA256, 32>::new(&ec_pk, &mut rng).unwrap();

    let mut scratch = vec![0u8; 8192];
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut scratch);
    builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &encryptor).unwrap();
    builder.add_kem_recipient(&rid(b"kem"), &kem_wrapper, &encryptor).unwrap();
    builder.add_key_agree_recipient(&rid(b"ecdh"), &ec_wrapper, &encryptor).unwrap();
    builder.add_kek_recipient(b"kek", &kek(), &encryptor).unwrap();
    let enveloped_der = builder.finish(CONTENT, encryptor).unwrap();

    let encryptor = AES_GCMOutputEncryptor::<32>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::new(&mut scratch);
    builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &encryptor).unwrap();
    builder.add_kem_recipient(&rid(b"kem"), &kem_wrapper, &encryptor).unwrap();
    builder.add_key_agree_recipient(&rid(b"ecdh"), &ec_wrapper, &encryptor).unwrap();
    builder.add_kek_recipient(b"kek", &kek(), &encryptor).unwrap();
    let auth_der = builder.finish(CONTENT, encryptor).unwrap();

    let rsa = RSA_OAEPKeyUnwrapper::new(&rsa_sk);
    let kem = KEM_AESKeyUnwrapper::new(&kem_sk);
    let ecdh = KeyAgreeRecipientKeyUnwrapper::new(&ec_sk);
    let provider = AESInputDecryptorProvider::new();
    let mut out = [0u8; 256];

    let info = ContentInfo::from_ber(&enveloped_der, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    let by_rsa = enveloped.recipient_for(&rid(b"rsa")).unwrap();
    let by_kem = enveloped.recipient_for(&rid(b"kem")).unwrap();
    let by_ecdh = enveloped.recipient_for(&rid(b"ecdh")).unwrap();
    let by_kek = enveloped.recipient_for_kek(b"kek").unwrap();
    assert!(matches!(by_rsa.info(), RecipientInfo::KeyTrans(_)));
    assert!(by_kem.info().kem().unwrap().is_some());
    assert!(matches!(by_ecdh.info(), RecipientInfo::KeyAgree(_)));
    assert!(matches!(by_kek.info(), RecipientInfo::KEK(_)));
    // A name nobody has, a key identifier that is a certificate's, and the other way.
    assert_eq!(enveloped.recipient_for(&rid(b"other")).unwrap_err(), CMSError::NoRecipient);
    assert_eq!(enveloped.recipient_for(&rid(b"kek")).unwrap_err(), CMSError::NoRecipient);
    assert_eq!(enveloped.recipient_for_kek(b"rsa").unwrap_err(), CMSError::NoRecipient);
    assert_eq!(enveloped.recipient_for_kek(b"ke").unwrap_err(), CMSError::NoRecipient);

    let n = enveloped.decrypt_out(&by_rsa, &rsa, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    let n = enveloped.decrypt_out(&by_kem, &kem, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    let n = enveloped.decrypt_out(&by_ecdh, &ecdh, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    let n = enveloped.decrypt_out(&by_kek, &kek(), &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);

    // An unwrapper of another kind is refused, with nothing left in `out`.
    out.fill(0xEE);
    unsupported(enveloped.decrypt_out(&by_rsa, &kem, &provider, &mut out));
    assert!(out.iter().all(|&b| b == 0));
    unsupported(enveloped.decrypt_out(&by_rsa, &ecdh, &provider, &mut out));
    unsupported(enveloped.decrypt_out(&by_kem, &rsa, &provider, &mut out));
    unsupported(enveloped.decrypt_out(&by_kem, &ecdh, &provider, &mut out));
    unsupported(enveloped.decrypt_out(&by_ecdh, &rsa, &provider, &mut out));
    unsupported(enveloped.decrypt_out(&by_ecdh, &kem, &provider, &mut out));
    unsupported(enveloped.decrypt_out(&by_kek, &kem, &provider, &mut out));

    // The same through the form that returns the content, refusals included.
    assert_eq!(enveloped.decrypt(&by_kem, &kem, &provider).unwrap(), CONTENT);
    let refused = enveloped.decrypt(&by_kem, &rsa, &provider);
    assert!(matches!(refused, Err(CMSError::UnsupportedRecipient)), "{refused:?}");

    // A key agreement entry walked to by hand opens once its key is chosen, not before.
    let RecipientInfo::KeyAgree(key_agree) = by_ecdh.info().clone() else { unreachable!() };
    unsupported(enveloped.decrypt_out(&by_ecdh.info().clone().into(), &ecdh, &provider, &mut out));
    let key = key_agree.encrypted_key_for(&rid(b"ecdh")).unwrap().unwrap();
    let chosen = Recipient::key_agree(key_agree, key);
    let n = enveloped.decrypt_out(&chosen, &ecdh, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);

    let info = ContentInfo::from_ber(&auth_der, &mut []).unwrap();
    let auth = info.auth_enveloped_data().unwrap();
    let by_rsa = auth.recipient_for(&rid(b"rsa")).unwrap();
    let by_kem = auth.recipient_for(&rid(b"kem")).unwrap();
    let by_ecdh = auth.recipient_for(&rid(b"ecdh")).unwrap();
    let by_kek = auth.recipient_for_kek(b"kek").unwrap();
    assert_eq!(auth.recipient_for(&rid(b"other")).unwrap_err(), CMSError::NoRecipient);
    assert_eq!(auth.recipient_for_kek(b"other").unwrap_err(), CMSError::NoRecipient);
    let n = auth.decrypt_out(&by_rsa, &rsa, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    let n = auth.decrypt_out(&by_kem, &kem, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    let n = auth.decrypt_out(&by_ecdh, &ecdh, &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    let n = auth.decrypt_out(&by_kek, &kek(), &provider, &mut out).unwrap();
    assert_eq!(&out[..n], CONTENT);
    unsupported(auth.decrypt_out(&by_kem, &rsa, &provider, &mut out));
    assert_eq!(auth.decrypt(&by_ecdh, &ecdh, &provider).unwrap(), CONTENT);
    let refused = auth.decrypt(&by_ecdh, &kem, &provider);
    assert!(matches!(refused, Err(CMSError::UnsupportedRecipient)), "{refused:?}");
    unsupported(auth.decrypt_out(&by_ecdh, &kem, &provider, &mut out));
}
