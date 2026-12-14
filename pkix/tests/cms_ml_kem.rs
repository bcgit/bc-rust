//! CMS KEM recipients (RFC 9629) with ML-KEM (RFC 9936): the recipient information of RFC
//! 9936 Appendix C yields the content-encryption key the appendix states, enveloped-data
//! messages built here open here, and what must be refused is.

use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, Int, UTF8String, decode_from_slice};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, EnvelopedDataBuilder, RecipientInfo, SignerIdentifier, oid as cms_oid,
};
use bouncycastle_pkix::operator::aes::{
    AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::kem::{
    KEM_AESKeyUnwrapper, KEM_AESKeyWrapper, KEMPublicKey, KEMUnwrapPolicy, MAX_UKM_LEN,
};
use bouncycastle_pkix::operator::{
    KEMEncryptedKey, KEMKeyUnwrapper, KEMKeyWrapper, KeySigner, oid as operator_oid,
};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::algorithms::ml_kem_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AttributeTypeAndValue, AttributeValue, Certificate, CertificateBuilder,
    Name, SubjectPublicKeyInfo, Time, Validity, oid,
};
use bouncycastle_pqc::mlkem::{
    MLKEM512, MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM768, MLKEM768PrivateKey,
    MLKEM768PublicKey, MLKEM1024, MLKEM1024PrivateKey, MLKEM1024PublicKey,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// RFC 9936 Appendix C.1: "Bob's ML-KEM-512 public key".
const RFC9936_PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MIIDMjALBglghkgBZQMEBAEDggMhADmVgV5ZfRBDVc8pqlMzyTJRhp1bzb5IcST2
Ari2pmwWxHYWSK12XPXYAGtRXpBafwrAdrDGLvoygVPnylcBaZ8TBfHmvG+QsOSb
aTUSts6ZKouAFt38GmYsfj+WGcvYad13GvMIlszVkYrGy3dGbF53mZbWf/mqvJdQ
Pyx7fi0ADYZFD7GAfKTKvaRlgloxx4mht6SRqzhydl0yDQtxkg+iE8lAk0Frg7gS
Tmn2XmLLUADcw3qpoP/3OXDEdy81fSQYnKb1MFVowOI3ajdipoxgXlY8XSCVcuD8
dTLKKUcpU1VntfxBPF6HktJGRTbMgI+YrddGZPFBVm+QFqkKVBgpqYoEZM5BqLtE
wtT6PCwglGByjvFKGnxMm5jRIgO0zDUpFgqasteDj3/2tTrgWqMafWRrevpsRZMl
JqPDdVYZvplMIRwqMcBbNEeDbLIVC+GCna5rBMVTXP9Ubjkrp5dBFyD5JPSQpaxU
lfITVtVQt4KmTBaItrZVvMeEIZekNML2Vjtbfwmni8xIgjJ4NWHRb0y6tnVUAAUH
gVcMZmBLgXrRJSKUc26LAYYaS1p0UZuLb+UUiaUHI5Llh2JscTd2V10zgGocjicy
r5fCaA9RZmMxxOuLvAQxxPloMtrxs8RVKPuhU/bHixwZhwKUfM0zdyekb7U7oR3l
y0GRNGhZUWy2rXJADzzyCbI2rvNaWArIfrPjD6/WaXPKin3SZ1r0H3oXthQzzRr4
D3cIhp9mVIhJeYCxrBCgzctjagDthoGzXkKRJMqANQcluF+DperDpKPMFgCQPmUp
NWC5szblrw1SnawaBIEZMCy3qbzBELlIUb8CEX8ZncSFqFK3Rz8JuDGmgx1bVMC3
kNIlz2u5LZRiomzbM92lEjx6rw4moLg2Ve6ii/OoB0clAY/WuuS2Ac9huqtxp6PT
UZejQ+dLSicsEl1UCJZCbYW3lY07OKa6mH7DciXHtEzbEt3kU5tKsII2NoPwS/eg
nMXEHf6DChsWLgsyQzQ2LwhKFEZ3IzRLrdAA+NjFN8SPmY8FMHzr0e3guBw7xZoG
WhttY7Js
-----END PUBLIC KEY-----
";

/// RFC 9936 Appendix C.2: "Bob's ML-KEM-512 private key", in the seed form.
const RFC9936_PRIVATE_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
-----END PRIVATE KEY-----
";

/// RFC 9936 Appendix C.1: the authenticated-enveloped-data Alice sends.
const RFC9936_MESSAGE: &str = "\
-----BEGIN CMS-----
MIID4gYLKoZIhvcNAQkQARegggPRMIIDzQIBADGCA3ikggN0BgsqhkiG9w0BCRAN
AzCCA2MCAQCAFFmXiMN67UAO5AXRsqM2arF9gkpRMAsGCWCGSAFlAwQEAQSCAwA+
pA/GygkOLIr3bicnqzjgZS2VFZhv4YaCf+hOWW5CG4X9RZzHiZc3LJ3jHRkbOcHV
o+tt21aq3t52XMOQ/bvC+IyxdWgdQgG4HM38sk/vE68vWhq8+NivOE8CoBCm6Rnx
mHpemxwOLT8H9YqfpTnOhswUmRChaSwMpM4Ozk7u0uZpnLl2MyRS3koutcph97CB
Mww0eY73EqJOWcM86h8fnm1PvzdDo4RnQwARM29i2HB5K4Zr780dGzZb7RlSZz06
Wwwgs4a079HPY/03a9R8zEasTdjsZrBHxMlaz/HP0CikGbAC/aG2F8umHS6Rz+j/
+8uP/U1fatixWMIZ423FFAXcDAsjSXmsZY5yvd8bZ3O5ayrj5NB76GBIBAwBZ0Nv
qDnnUpsAzJq1Wi8l22PMn1V1lOaRwR5VPUo+vHYPXxnl/hRIOLTH0VkdqbXUZ0lP
2crFLMVQQGA5nb23IpjrmkwBewB4b9x9nXqletu4thw03h4oiyq3KBcdzhQ80WlT
+YTBrtVZ5WuqDOZY0yzOQvRAdQTNelea0O+bdxNeqjm2+To6LlmXgH8GNhyD9OZ/
jj+c9oMWARUU9dhaGBzq1xTNSUDk66wB1mUo2jL4nOoEKOjrytz4qhiMn2LoWxlX
ZVt/4rjXlzt6cia2bZO/eyMvPc9lPIS07PGpkg2xlJrXULVGpVUqIOVJCXGbjAwH
BW/LfldK0qMuyVAB3ehEgb530DntW/dCYuzzmB8bANM2apwuBhxH4kGgYcYklWDS
uERqSAw4woupidn2itxLuvKiC0fkkjEoxyNC1Zf9olneC4PCBW1rd+eZsxkySqUL
HWWcKlYCm3RTxfO6UkPZ+nSdkXxA2dEB5FO8ixDkKnwIkyPAJveD4QC5+m5wFEJN
pvo3kryVfughnQFrdz8o/tzJYqSFq6/+wCMoGXHimqaJg57P0mGekih80jDbJqJQ
fMUA6xx6UpO1/pF64pvxrTUBJPijEWNSFLQR259n07hb1xUBhTfqRbQfQbTGYFEw
DQYLKoZIhvcNAQkQAxwCARAwCwYJYIZIAWUDBAEFBBjAUOQ5L5wU3QrCIgID8xfX
AflPndknePUwOgYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBBjARBAxcpXRouBvwO42n
GGwCARCADZTIaJqZ0sOOGS+muggEEFzxeGxXx0ArVPyTwwpKRTM=
-----END CMS-----
";

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The appendix's message is authenticated-enveloped-data, which is not opened here; its
/// one recipient information is the `[4]` at offset 32, and unwrapping it must give the
/// content-encryption key the appendix states.
#[test]
fn rfc9936_appendix_c_recipient_unwraps() {
    let spki = der(RFC9936_PUBLIC_KEY, label::PUBLIC_KEY);
    let spki: SubjectPublicKeyInfo<'_> = decode_from_slice(&spki, &Config::DER).unwrap();
    let pk: MLKEM512PublicKey = spki.public_key().unwrap();
    // The key is of one parameter set.
    assert_eq!(spki.public_key::<MLKEM768PublicKey>().err(), Some(PKIXError::AlgorithmMismatch));

    // `ML-KEM-512-PrivateKey ::= CHOICE { seed [0] OCTET STRING (SIZE (64)), .. }`.
    let pkcs8 = der(RFC9936_PRIVATE_KEY, label::PRIVATE_KEY);
    let info = PrivateKeyInfo::from_der(&pkcs8).unwrap();
    assert_eq!(info.private_key_algorithm, AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512));
    let seed = info.private_key.as_bytes();
    assert_eq!((seed[0], seed[1], seed.len()), (0x80, 0x40, 66));
    let seed = KeyMaterial::<64>::from_bytes_as_type(&seed[2..], KeyType::Seed).unwrap();
    let (derived_pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
    assert_eq!(derived_pk, pk);

    let message = der(RFC9936_MESSAGE, label::CMS);
    let recipient: RecipientInfo<'_> =
        decode_from_slice(&message[32..32 + 888], &Config::DER).unwrap();
    let RecipientInfo::Other(other) = &recipient else { panic!("an ori recipient") };
    assert_eq!(other.ori_type, cms_oid::ID_ORI_KEM);
    let info = recipient.kem().unwrap().unwrap();
    assert_eq!(info.version, 0);
    let key_identifier = hex("599788C37AED400EE405D1B2A3366AB17D824A51");
    let SignerIdentifier::SubjectKeyIdentifier(rid) = &info.rid else { panic!("a key identifier") };
    assert_eq!(rid.as_bytes(), key_identifier);
    assert_eq!(info.kem, AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512));
    assert_eq!(info.kemct.as_bytes().len(), 768);
    assert_eq!(info.kdf, AlgorithmIdentifier::new(operator_oid::ID_ALG_HKDF_WITH_SHA256));
    assert_eq!(info.kek_length, 16);
    assert!(info.ukm.is_none());
    assert_eq!(info.wrap, AlgorithmIdentifier::new(operator_oid::ID_AES128_WRAP));

    let encrypted = KEMEncryptedKey {
        kem: &info.kem,
        kemct: info.kemct.as_bytes(),
        kdf: &info.kdf,
        kek_len: info.kek_length,
        ukm: None,
        wrap: &info.wrap,
        encrypted_key: info.encrypted_key.as_bytes(),
    };
    let mut key = [0u8; 24];
    let unwrapper = KEM_AESKeyUnwrapper::new(&sk);
    let len = unwrapper.unwrap_out(&encrypted, &mut key).unwrap();
    // "Alice randomly generates a 128-bit content-encryption key".
    assert_eq!(&key[..len], hex("C5153005588269A0A59F3C01943FDD56"));

    // The appendix's shared secret, from the ciphertext.
    let kemct: &[u8; 768] = info.kemct.as_bytes().try_into().unwrap();
    let shared_secret = DecapsulatingKey::decaps(&sk, kemct, ()).unwrap();
    assert_eq!(
        bouncycastle_core::key_material::KeyMaterialTrait::ref_to_bytes(&shared_secret),
        hex("7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8")
    );

    // An unwrapper whose policy leaves out the KDF or the key wrap refuses before any key
    // work, and so does one for another KEM or a kekLength that is not the key wrap's.
    let mismatch = Err(PKIXError::AlgorithmMismatch);
    let refused = Err(PKIXError::NotAcceptedByPolicy);
    let kdfs = [operator_oid::ID_ALG_HKDF_WITH_SHA384];
    let other_kdf = KEM_AESKeyUnwrapper::new(&sk).with_policy(KEMUnwrapPolicy::new().kdfs(&kdfs));
    assert_eq!(other_kdf.unwrap_out(&encrypted, &mut key), refused);
    let wraps = [operator_oid::ID_AES256_WRAP];
    let policy = KEMUnwrapPolicy::new().key_wraps(&wraps);
    let other_wrap = KEM_AESKeyUnwrapper::new(&sk).with_policy(policy);
    assert_eq!(other_wrap.unwrap_out(&encrypted, &mut key), refused);
    let (_, other_sk) = MLKEM768PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let other_kem = KEM_AESKeyUnwrapper::new(&other_sk);
    assert_eq!(other_kem.unwrap_out(&encrypted, &mut key), mismatch);
    let other_len = KEMEncryptedKey { kek_len: 32, ..encrypted };
    assert_eq!(unwrapper.unwrap_out(&other_len, &mut key), mismatch);
    // Parameters on an identifier that has none.
    let with_null = AlgorithmIdentifier {
        algorithm: operator_oid::ID_ALG_HKDF_WITH_SHA256,
        parameters: Some(bouncycastle_pkix::x509::AlgorithmParameters::Null(
            bouncycastle_pkix::asn1::Null,
        )),
    };
    let null_kdf = KEMEncryptedKey { kdf: &with_null, ..encrypted };
    assert_eq!(unwrapper.unwrap_out(&null_kdf, &mut key), mismatch);

    // User keying material the sender did not use, or a ciphertext that is not the
    // sender's, gives another key-encryption key: the key does not unwrap.
    let with_ukm = KEMEncryptedKey { ukm: Some(b"ukm"), ..encrypted };
    assert!(matches!(unwrapper.unwrap_out(&with_ukm, &mut key), Err(PKIXError::Cipher(_))));
    let mut kemct = info.kemct.as_bytes().to_vec();
    kemct[100] ^= 1;
    let damaged = KEMEncryptedKey { kemct: &kemct, ..encrypted };
    assert!(matches!(unwrapper.unwrap_out(&damaged, &mut key), Err(PKIXError::Cipher(_))));
    let short = KEMEncryptedKey { kemct: &kemct[..767], ..encrypted };
    assert!(matches!(unwrapper.unwrap_out(&short, &mut key), Err(PKIXError::KEM(_))));
}

/// The key-encryption key of the appendix: HKDF with SHA-256 over the shared secret with
/// the info "3010300B0609608648016503040105020110" gives "CF453A3E2BAE0A78701B8206C185A008",
/// under which the stated content-encryption key wraps to the stated encrypted key. A
/// wrapper to a key whose encapsulation is the appendix's must therefore write it.
#[test]
fn rfc9936_appendix_c_wrapper_writes_the_encrypted_key() {
    struct Fixed;
    impl KEMPublicKey for Fixed {
        type SharedSecret = KeyMaterial<32>;
        fn kem_algorithm(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512)
        }
        fn ciphertext_len(&self) -> usize {
            4
        }
        fn encaps_out(
            &self,
            _rng: &mut dyn bouncycastle_core::traits::RNG,
            ct: &mut [u8],
        ) -> Result<Self::SharedSecret, PKIXError> {
            ct[..4].copy_from_slice(b"kemc");
            let secret = hex("7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8");
            Ok(KeyMaterial::from_bytes_as_type(&secret, KeyType::CryptographicRandom).unwrap())
        }
    }
    let mut rng = DefaultRNG::default();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 16>::new(&Fixed, &mut rng);
    assert_eq!(wrapper.kek_len(), 16);
    assert_eq!(wrapper.wrapped_len(16), 24);
    assert_eq!(wrapper.kdf_algorithm().algorithm, operator_oid::ID_ALG_HKDF_WITH_SHA256);
    assert_eq!(wrapper.wrap_algorithm().algorithm, operator_oid::ID_AES128_WRAP);
    let (mut kemct, mut wrapped) = ([0u8; 4], [0u8; 24]);
    let cek = hex("C5153005588269A0A59F3C01943FDD56");
    assert_eq!(wrapper.wrap_out(&cek, &mut kemct, &mut wrapped), Ok((4, 24)));
    assert_eq!(&kemct, b"kemc");
    assert_eq!(wrapped.to_vec(), hex("C050E4392F9C14DD0AC2220203F317D701F94F9DD92778F5"));
    // The key-encryption key itself, by the key wrap under it.
    let kek = hex("CF453A3E2BAE0A78701B8206C185A008");
    let kek = KeyMaterial::<16>::from_bytes_as_type(&kek, KeyType::SymmetricCipherKey).unwrap();
    let mut again = [0u8; 24];
    use bouncycastle_pkix::operator::KeyWrapper;
    AESKeyWrap::<16>::from_key_material(&kek).unwrap().wrap_out(&cek, &mut again).unwrap();
    assert_eq!(again, wrapped);

    // A buffer too short for the encrypted key, and user keying material too long.
    assert!(matches!(
        wrapper.wrap_out(&cek, &mut kemct, &mut wrapped[..23]),
        Err(PKIXError::ASN1(_))
    ));
    let long = [0u8; MAX_UKM_LEN + 1];
    let wrapper = wrapper.with_ukm(&long);
    assert!(matches!(wrapper.wrap_out(&cek, &mut kemct, &mut wrapped), Err(PKIXError::ASN1(_))));
    let wrapper = wrapper.with_ukm(&long[..MAX_UKM_LEN]);
    assert_eq!(wrapper.wrap_out(&cek, &mut kemct, &mut wrapped), Ok((4, 24)));
}

/// An enveloped-data to `pk` under `rid`, with AES-256-CBC content.
fn envelope<W: KEMKeyWrapper>(rid: &SignerIdentifier<'_>, wrapper: &W) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<32>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 4096];
    let mut builder = EnvelopedDataBuilder::<1>::new_bounded(&mut scratch);
    builder.add_kem_recipient(rid, wrapper, &encryptor).unwrap();
    let mut message = vec![0u8; 4096];
    let len = builder.finish_out(CONTENT, encryptor, &mut message).unwrap();
    message.truncate(len);
    message
}

fn open<U: KEMKeyUnwrapper>(message: &[u8], unwrapper: &U) -> Result<Vec<u8>, CMSError> {
    let info = ContentInfo::from_ber(message, &mut [])?;
    let enveloped = info.enveloped_data()?;
    let recipient = enveloped.recipients().next().unwrap()?;
    let mut out = vec![0u8; message.len()];
    let provider = AESInputDecryptorProvider::new();
    let len = enveloped.decrypt_out(&recipient.clone().into(), unwrapper, &provider, &mut out)?;
    out.truncate(len);
    Ok(out)
}

#[test]
fn enveloped_data_round_trips_at_each_parameter_set() {
    let mut rng = DefaultRNG::default();
    let mut wrap_rng = DefaultRNG::default();
    let rid = SignerIdentifier::SubjectKeyIdentifier(bouncycastle_pkix::asn1::OctetString::new(
        b"recipient key",
    ));

    let (pk, sk) = MLKEM512PrivateKey::generate(&mut rng).unwrap();
    let message = envelope(&rid, &KEM_AESKeyWrapper::<_, SHA256, 16>::new(&pk, &mut wrap_rng));
    assert_eq!(open(&message, &KEM_AESKeyUnwrapper::new(&sk)).unwrap(), CONTENT);

    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let message = envelope(&rid, &KEM_AESKeyWrapper::<_, SHA384, 32>::new(&pk, &mut wrap_rng));
    assert_eq!(open(&message, &KEM_AESKeyUnwrapper::new(&sk)).unwrap(), CONTENT);

    let (pk, sk) = MLKEM1024PrivateKey::generate(&mut rng).unwrap();
    let wrapper = KEM_AESKeyWrapper::<_, SHA512, 32>::new(&pk, &mut wrap_rng).with_ukm(b"context");
    let message = envelope(&rid, &wrapper);
    let unwrapper = KEM_AESKeyUnwrapper::new(&sk);
    assert_eq!(open(&message, &unwrapper).unwrap(), CONTENT);

    // RFC 5652 Section 6.1: version 3 when "any RecipientInfo structures include ori".
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.version, 3);
    let recipient = enveloped.recipients().next().unwrap().unwrap();
    let kem = recipient.kem().unwrap().unwrap();
    assert_eq!(kem.rid, rid);
    assert_eq!(kem.kem, AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_1024));
    assert_eq!(kem.kemct.as_bytes().len(), 1568);
    assert_eq!(kem.kek_length, 32);
    assert_eq!(kem.ukm.as_ref().map(|ukm| ukm.as_bytes()), Some(&b"context"[..]));
    assert_eq!(kem.encrypted_key.as_bytes().len(), 40);

    // Two messages to one key carry different ciphertexts.
    let again = envelope(&rid, &wrapper);
    let info = ContentInfo::from_ber(&again, &mut []).unwrap();
    let recipient = info.enveloped_data().unwrap().recipients().next().unwrap().unwrap();
    assert_ne!(recipient.kem().unwrap().unwrap().kemct, kem.kemct);

    // Another key of the parameter set decapsulates to another secret (FIPS 203's implicit
    // rejection), so the key does not unwrap; the key-transport form of opening does not
    // take a KEM recipient.
    let (_, other) = MLKEM1024PrivateKey::generate(&mut rng).unwrap();
    assert!(matches!(
        open(&message, &KEM_AESKeyUnwrapper::new(&other)),
        Err(CMSError::PKIX(PKIXError::Cipher(_)))
    ));
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    let key_wrap = AESKeyWrap::<16>::from_key_material(&kek).unwrap();
    let mut out = vec![0u8; message.len()];
    let provider = AESInputDecryptorProvider::new();
    assert_eq!(
        enveloped.decrypt_out(&recipient.clone().into(), &key_wrap, &provider, &mut out),
        Err(CMSError::UnsupportedRecipient)
    );
}

/// The recipient named by a certificate that carries its ML-KEM key (RFC 9935), beside a
/// key-encryption-key recipient of the same message.
#[test]
fn a_certificate_recipient_beside_a_kek_recipient() {
    let mut rng = DefaultRNG::default();
    let (recipient_pk, recipient_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let (_, ca_sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let cn = |text: &'static str| {
        [AttributeTypeAndValue {
            r#type: oid::ID_AT_COMMON_NAME,
            value: AttributeValue::UTF8String(UTF8String::new(text)),
        }]
    };
    let (ca_cn, recipient_cn) = (cn("KEM CA"), cn("KEM recipient"));
    let (mut ca_scratch, mut recipient_scratch) = ([0u8; 64], [0u8; 64]);
    let encoded = recipient_pk.encode();
    let mut cert_der = vec![0u8; 4096];
    let cert_len = CertificateBuilder::new(
        Int::new(&[0x30, 0x01]).unwrap(),
        Name::from_rdns(&[&ca_cn], &mut ca_scratch).unwrap(),
        Validity {
            not_before: Time::new(2026, 12, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2027, 12, 1, 0, 0, 0).unwrap(),
        },
        Name::from_rdns(&[&recipient_cn], &mut recipient_scratch).unwrap(),
        ml_kem_subject_public_key_info::<MLKEM768>(&encoded).unwrap(),
    )
    .sign_out(KeySigner::new(&ca_sk, &mut rng).unwrap(), &mut cert_der)
    .unwrap();
    let certificate = Certificate::from_der(&cert_der[..cert_len]).unwrap();
    let pk: MLKEM768PublicKey = certificate.public_key().unwrap();
    assert_eq!(pk, recipient_pk);
    // The other parameter sets' identifiers are their own.
    let spki = ml_kem_subject_public_key_info::<MLKEM512>(&encoded).unwrap();
    assert_eq!(spki.algorithm, AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_512));
    let spki = ml_kem_subject_public_key_info::<MLKEM1024>(&encoded).unwrap();
    assert_eq!(spki.algorithm, AlgorithmIdentifier::new(oid::ID_ALG_ML_KEM_1024));
    assert!(spki.public_key::<MLKEM1024PublicKey>().is_err());

    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    let key_wrap = AESKeyWrap::<16>::from_key_material(&kek).unwrap();
    let mut wrap_rng = DefaultRNG::default();
    let wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&pk, &mut wrap_rng);
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = vec![0u8; 4096];
    let mut builder = EnvelopedDataBuilder::<2>::new_bounded(&mut scratch);
    let rid = SignerIdentifier::from_certificate(&certificate);
    builder.add_kem_recipient(&rid, &wrapper, &encryptor).unwrap();
    builder.add_kek_recipient(b"kek-1", &key_wrap, &encryptor).unwrap();
    let mut message = vec![0u8; 4096];
    let len = builder.finish_out(CONTENT, encryptor, &mut message).unwrap();

    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let enveloped = info.enveloped_data().unwrap();
    assert_eq!(enveloped.version, 3);
    let provider = AESInputDecryptorProvider::new();
    let unwrapper = KEM_AESKeyUnwrapper::new(&recipient_sk);
    let (mut as_kem, mut as_kek) = (0, 0);
    for recipient in enveloped.recipients() {
        let recipient = recipient.unwrap();
        let mut out = vec![0u8; len];
        match recipient.kem().unwrap() {
            Some(kem) => {
                assert_eq!(kem.rid, rid);
                let n = enveloped
                    .decrypt_out(&recipient.clone().into(), &unwrapper, &provider, &mut out)
                    .unwrap();
                assert_eq!(&out[..n], CONTENT);
                as_kem += 1;
            }
            None => {
                let n = enveloped
                    .decrypt_out(&recipient.clone().into(), &key_wrap, &provider, &mut out)
                    .unwrap();
                assert_eq!(&out[..n], CONTENT);
                // The KEM form of opening takes only a KEM recipient.
                assert_eq!(
                    enveloped.decrypt_out(
                        &recipient.clone().into(),
                        &unwrapper,
                        &provider,
                        &mut out
                    ),
                    Err(CMSError::UnsupportedRecipient)
                );
                as_kek += 1;
            }
        }
    }
    assert_eq!((as_kem, as_kek), (1, 1));
}

/// The unwrapper reads the derivation and the key wrap from the message, so it opens what
/// each wrapper writes, and a policy narrows it.
#[test]
fn the_unwrapper_follows_the_message() {
    let mut rng = DefaultRNG::default();
    let mut wrap_rng = DefaultRNG::default();
    let rid = SignerIdentifier::SubjectKeyIdentifier(bouncycastle_pkix::asn1::OctetString::new(
        b"recipient key",
    ));
    let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let unwrapper = KEM_AESKeyUnwrapper::new(&sk);
    let sha256_128 = envelope(&rid, &KEM_AESKeyWrapper::<_, SHA256, 16>::new(&pk, &mut wrap_rng));
    let sha384_192 = envelope(&rid, &KEM_AESKeyWrapper::<_, SHA384, 24>::new(&pk, &mut wrap_rng));
    let sha512_256 = envelope(&rid, &KEM_AESKeyWrapper::<_, SHA512, 32>::new(&pk, &mut wrap_rng));
    let sha256_256 = envelope(&rid, &KEM_AESKeyWrapper::<_, SHA256, 32>::new(&pk, &mut wrap_rng));
    for message in [&sha256_128, &sha384_192, &sha512_256, &sha256_256] {
        assert_eq!(open(message, &unwrapper).unwrap(), CONTENT);
    }

    let refused = Err(CMSError::PKIX(PKIXError::NotAcceptedByPolicy));
    let kdfs = [operator_oid::ID_ALG_HKDF_WITH_SHA256];
    let by_kdf = KEM_AESKeyUnwrapper::new(&sk).with_policy(KEMUnwrapPolicy::new().kdfs(&kdfs));
    assert_eq!(open(&sha256_128, &by_kdf).unwrap(), CONTENT);
    assert_eq!(open(&sha256_256, &by_kdf).unwrap(), CONTENT);
    assert_eq!(open(&sha384_192, &by_kdf), refused);
    let wraps = [operator_oid::ID_AES256_WRAP];
    let policy = KEMUnwrapPolicy::default().key_wraps(&wraps);
    let by_wrap = KEM_AESKeyUnwrapper::new(&sk).with_policy(policy);
    assert_eq!(open(&sha512_256, &by_wrap).unwrap(), CONTENT);
    assert_eq!(open(&sha256_128, &by_wrap), refused);
    let both = KEM_AESKeyUnwrapper::new(&sk).with_policy(policy.kdfs(&kdfs));
    assert_eq!(open(&sha256_256, &both).unwrap(), CONTENT);
    assert_eq!(open(&sha512_256, &both), refused);

    // Another KEM's key, a kekLength that is not the key wrap's, and algorithms it does not
    // have are mismatches; RFC 9936 Appendix C's recipient unwraps.
    let (_, other) = MLKEM512PrivateKey::generate(&mut rng).unwrap();
    let mismatch = Err(CMSError::PKIX(PKIXError::AlgorithmMismatch));
    assert_eq!(open(&sha256_128, &KEM_AESKeyUnwrapper::new(&other)), mismatch);

    let info = ContentInfo::from_ber(&sha256_128, &mut []).unwrap();
    let recipient = info.enveloped_data().unwrap().recipients().next().unwrap().unwrap();
    let kem = recipient.kem().unwrap().unwrap();
    let encrypted = KEMEncryptedKey {
        kem: &kem.kem,
        kemct: kem.kemct.as_bytes(),
        kdf: &kem.kdf,
        kek_len: kem.kek_length,
        ukm: None,
        wrap: &kem.wrap,
        encrypted_key: kem.encrypted_key.as_bytes(),
    };
    let mut key = [0u8; 40];
    assert_eq!(unwrapper.unwrap_out(&encrypted, &mut key), Ok(32));
    let mismatch = Err(PKIXError::AlgorithmMismatch);
    let other_len = KEMEncryptedKey { kek_len: 32, ..encrypted };
    assert_eq!(unwrapper.unwrap_out(&other_len, &mut key), mismatch);
    let unknown = AlgorithmIdentifier::new(operator_oid::ID_SHA256);
    let other_kdf = KEMEncryptedKey { kdf: &unknown, ..encrypted };
    assert_eq!(unwrapper.unwrap_out(&other_kdf, &mut key), mismatch);
    let other_wrap = KEMEncryptedKey { wrap: &unknown, ..encrypted };
    assert_eq!(unwrapper.unwrap_out(&other_wrap, &mut key), mismatch);
    // The policy is asked before the algorithm is looked for.
    assert_eq!(by_kdf.unwrap_out(&other_kdf, &mut key), Err(PKIXError::NotAcceptedByPolicy));
}

/// RFC 9936 Appendix C.2: Bob opens the authenticated-enveloped-data, "revealing the
/// plaintext content: Hello, world!".
#[test]
fn rfc9936_appendix_c_message_opens() {
    let pkcs8 = der(RFC9936_PRIVATE_KEY, label::PRIVATE_KEY);
    let info = PrivateKeyInfo::from_der(&pkcs8).unwrap();
    let seed = &info.private_key.as_bytes()[2..];
    let seed = KeyMaterial::<64>::from_bytes_as_type(seed, KeyType::Seed).unwrap();
    let (_, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();

    let message = der(RFC9936_MESSAGE, label::CMS);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    assert_eq!(info.enveloped_data().err(), Some(CMSError::NotEnvelopedData));
    let enveloped = info.auth_enveloped_data().unwrap();
    assert_eq!(enveloped.version, 0);
    assert!(enveloped.auth_attrs.is_none());
    assert_eq!(enveloped.mac.as_bytes(), hex("5CF1786C57C7402B54FC93C30A4A4533"));
    let content = &enveloped.auth_encrypted_content_info;
    assert_eq!(content.content_encryption_algorithm.algorithm, operator_oid::ID_AES128_GCM);
    let recipient = enveloped.recipients().next().unwrap().unwrap();
    let mut out = [0u8; 64];
    let provider = AESInputDecryptorProvider::new();
    let unwrapper = KEM_AESKeyUnwrapper::new(&sk);
    let len =
        enveloped.decrypt_out(&recipient.clone().into(), &unwrapper, &provider, &mut out).unwrap();
    assert_eq!(&out[..len], b"Hello, world!");
}

/// A key-encryption key that claims less than its length, as one derived from ML-KEM-768
/// for AES-Wrap-256 does, is refused by the strict constructor and taken by the weak one at
/// the strength it has, wrapping as the same octets at full strength do.
#[test]
fn a_kek_weaker_than_its_length_wraps_at_its_own_strength() {
    use bouncycastle_core::key_material::KeyMaterialTrait;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::symmetric_key::KeyStrength;
    use bouncycastle_pkix::operator::KeyWrapper;

    let full = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::SymmetricCipherKey);
    let full = full.unwrap();
    let mut weak = full.clone();
    weak.set_security_strength(SecurityStrength::_192bit).unwrap();

    assert!(AESKeyWrap::<32>::from_key_material(&weak).is_err());
    let strict = AESKeyWrap::<32>::from_key_material(&full).unwrap();
    assert_eq!(strict.security_strength(), SecurityStrength::_256bit);
    let wrap = AESKeyWrap::<32>::from_key_material_allow_weak(&weak).unwrap();
    assert_eq!(wrap.security_strength(), SecurityStrength::_192bit);

    let (mut by_weak, mut by_full) = ([0u8; 24], [0u8; 24]);
    wrap.wrap_out(&[0xC5; 16], &mut by_weak).unwrap();
    strict.wrap_out(&[0xC5; 16], &mut by_full).unwrap();
    assert_eq!(by_weak, by_full);
}
