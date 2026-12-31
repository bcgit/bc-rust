//! CMS authenticated-data (RFC 5652 Section 9) under HMAC: messages built here verify
//! here for every kind of recipient and each MAC algorithm, with and without authenticated
//! attributes, carried and detached, as DER and as BER, and anything altered is refused.
//! `cms_authenticated_data_stream.rs` has the stream forms and
//! `cms_authenticated_data_bc_java.rs` the cross-check with bc-java.
#![cfg(all(
    feature = "alloc",
    feature = "aes",
    feature = "ecdh",
    feature = "mlkem",
    feature = "pbe",
    feature = "rsa"
))]

#[path = "ber_common/mod.rs"]
mod ber_common;
#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::errors::{MACError, SymmetricCipherError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{HashOneShot, KeyPairGenerator};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{ErrorKind, OctetString};
use bouncycastle_pkix::cms::{
    AuthenticatedAttributes, AuthenticatedData, AuthenticatedDataBuilder, CMSError, ContentInfo,
    EncodedAttribute, EnvelopedDataBuilder, RecipientIdentifier, RecipientKeyUnwrapper,
    oid as cms_oid,
};
use bouncycastle_pkix::operator::aes::{AESKeyWrap, AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::ecdh::ECDHKeyWrapper;
use bouncycastle_pkix::operator::kem::{KEM_AESKeyUnwrapper, KEM_AESKeyWrapper};
use bouncycastle_pkix::operator::key_agree::KeyAgreeRecipientKeyUnwrapper;
use bouncycastle_pkix::operator::mac::{
    HMACInputVerifierProvider, HMACOutputCalculator, ID_HMAC_SHA1, ID_HMAC_WITH_SHA1,
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA224, ID_HMAC_WITH_SHA256, ID_HMAC_WITH_SHA384,
    ID_HMAC_WITH_SHA512, InputMACVerifier, InputMACVerifierProvider, MACCalculator, MACHash,
    OutputMACCalculator,
};
use bouncycastle_pkix::operator::pbe::{
    PBKDF2_AES256KeyWrapper, PBKDF2_PWRI_KEK_AES256KeyWrapper, PBKDF2KeyUnwrapper,
};
use bouncycastle_pkix::operator::rsa_oaep::{RSA_OAEPKeyUnwrapper, RSA_OAEPKeyWrapper};
use bouncycastle_pkix::operator::{AcceptAsRead, Password, oid};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_rng::DefaultRNG;
use common::{seq, set, tlv};

const CONTENT: &[u8] = b"The quick brown fox jumps over the lazy dog.";

/// Of 14 octets or more, which a wrapper needs where `bouncycastle-digest` is built with
/// its `fips` feature.
const PASSWORD: &str = "correct horse battery staple";
const OTHER_PASSWORD: &str = "incorrect horse battery staple";

fn rid(name: &'static [u8]) -> RecipientIdentifier<'static> {
    RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(name))
}

fn kek() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

fn other_kek() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[8; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

/// How a message is made.
#[derive(Clone, Default)]
struct Shape<'a> {
    attributes: Option<&'a AuthenticatedAttributes<'a>>,
    detached: bool,
    content_type: Option<bouncycastle_pkix::asn1::OID<'static>>,
}

/// A message to the one KEK recipient, and its MAC key.
fn build<H: MACHash>(content: &[u8], shape: Shape<'_>) -> (Vec<u8>, Vec<u8>) {
    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<H>::new(&mut rng).unwrap();
    let key = calculator.key().to_vec();
    let mut scratch = Vec::new();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator);
    if let Some(attributes) = shape.attributes {
        builder = builder.with_attributes(attributes.clone());
    }
    if let Some(content_type) = shape.content_type {
        builder = builder.with_content_type(content_type);
    }
    if shape.detached {
        builder = builder.detached();
    }
    builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
    (builder.finish(content).unwrap(), key)
}

fn with_attributes() -> Shape<'static> {
    const ATTRIBUTES: AuthenticatedAttributes<'static> = AuthenticatedAttributes::new();
    Shape { attributes: Some(&ATTRIBUTES), ..Shape::default() }
}

/// Verifies `message` as the KEK recipient.
fn verify(message: &[u8]) -> Result<Vec<u8>, CMSError> {
    verify_as(message, &kek())
}

fn verify_as<U: RecipientKeyUnwrapper<Kind>, Kind>(
    message: &[u8],
    unwrapper: &U,
) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(message, &mut scratch)?;
    let data = info.authenticated_data()?;
    let recipient = data.recipients().next().unwrap()?;
    Ok(data.verify(&recipient.into(), unwrapper)?.to_vec())
}

fn mac_failed<T: core::fmt::Debug>(result: Result<T, CMSError>) {
    assert!(
        matches!(result, Err(CMSError::PKIX(PKIXError::MAC(MACError::VerificationFailed)))),
        "{result:?}"
    );
}

fn constraint_violated<T: core::fmt::Debug>(result: Result<T, CMSError>) {
    match result {
        Err(CMSError::ASN1(e)) => assert_eq!(*e.kind(), ErrorKind::ConstraintViolated),
        other => panic!("{other:?}"),
    }
}

/// HMAC-SHA-256 of `data` under `key`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let material = KeyMaterial::<64>::from_bytes_as_type(key, KeyType::MACKey).unwrap();
    HMACKey::<SHA256>::from_key_material(&material).unwrap().mac(data)
}

/// The members of `AuthenticatedData` in a message without `originatorInfo` and with
/// authenticated attributes, by place.
mod place {
    pub const VERSION: usize = 0;
    pub const MAC_ALGORITHM: usize = 2;
    pub const DIGEST_ALGORITHM: usize = 3;
    pub const ENCAP_CONTENT_INFO: usize = 4;
    pub const AUTH_ATTRS: usize = 5;
    pub const MAC: usize = 6;
}

/// `message` with the member of `AuthenticatedData` at `place` replaced by what `new`
/// makes of it.
fn replace(message: &[u8], place: usize, new: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    ber_common::replace_member(message, &[1, 0, place], new)
}

/// `message`, which has authenticated attributes, with `attributes` in their place, a SET,
/// and the MAC of `authenticated` under `key`.
fn with_attributes_and_mac(
    message: &[u8],
    key: &[u8],
    attributes: &[u8],
    authenticated: &[u8],
) -> Vec<u8> {
    let message = replace(message, place::AUTH_ATTRS, &|_| {
        let mut field = attributes.to_vec();
        field[0] = 0xa2;
        field
    });
    let mac = hmac_sha256(key, authenticated);
    replace(&message, place::MAC, &|_| tlv(0x04, &mac))
}

/// `message` in BER that is not DER, but for the recipients, whose unwrappers read DER:
/// indefinite lengths around them, the content in two segments, and the attributes as
/// [`ber_common::ber_of`] has them.
fn ber_around_the_recipients(message: &[u8]) -> Vec<u8> {
    let (_, content_info, _) = common::split(message);
    let (_, content_type, rest) = common::split(content_info);
    let (_, explicit, _) = common::split(rest);
    let (_, mut members, _) = common::split(explicit);
    let mut out =
        [&[0x30, 0x80][..], &common::oid(content_type), &[0xa0, 0x80, 0x30, 0x80]].concat();
    let mut sequences = 0;
    while !members.is_empty() {
        let (tag, contents, after) = common::split(members);
        let member = &members[..members.len() - after.len()];
        sequences += usize::from(tag == 0x30);
        if tag == 0x30 && sequences == 2 {
            // EncapsulatedContentInfo, after macAlgorithm.
            let (_, e_content_type, e_content) = common::split(contents);
            out.extend([0x30, 0x80]);
            out.extend(common::oid(e_content_type));
            if !e_content.is_empty() {
                let (_, octets, _) = common::split(e_content);
                let (_, content, _) = common::split(octets);
                let (front, back) = content.split_at(content.len() / 2);
                out.extend([0xa0, 0x80, 0x24, 0x80]);
                out.extend(tlv(0x04, front));
                out.extend(tlv(0x04, back));
                out.extend([0, 0, 0, 0]);
            }
            out.extend([0, 0]);
        } else if tag == 0xa2 {
            out.extend(ber_common::ber_of(member));
        } else {
            out.extend_from_slice(member);
        }
        members = after;
    }
    out.extend([0; 6]);
    out
}

/// The authenticated attributes of `message`, each as encoded.
fn attributes_of(message: &[u8]) -> Vec<Vec<u8>> {
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    let mut rest = data.auth_attrs.as_ref().unwrap().contents();
    let mut attributes = Vec::new();
    while !rest.is_empty() {
        let (tag, contents, after) = common::split(rest);
        attributes.push(tlv(tag, contents));
        rest = after;
    }
    attributes
}

#[test]
fn every_kind_of_recipient_verifies_under_each_mac() {
    fn round_trip<H: MACHash>(hmac_id: &bouncycastle_pkix::asn1::OID<'_>, key_len: usize) {
        let mut rng = DefaultRNG::default();
        let (rsa_pk, rsa_sk) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
        let (kem_pk, kem_sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
        let (ec_pk, ec_sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
        let rsa_wrapper = RSA_OAEPKeyWrapper::<_, SHA256>::new(&rsa_pk);
        let kem_wrapper = KEM_AESKeyWrapper::<_, SHA256, 32>::new(&kem_pk);
        let ec_wrapper = ECDHKeyWrapper::<P256, SHA256, 32>::new(&ec_pk);
        let password = Password::new(PASSWORD).unwrap();
        let (mut pwri_parameters, mut wrap_parameters) = ([0u8; 64], [0u8; 64]);
        let pwri = PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(
            &password, &[0x5A; 16], 1000, &mut pwri_parameters,
        )
        .unwrap();
        let wrap = PBKDF2_AES256KeyWrapper::<SHA256>::new(
            &password, &[0xA5; 16], 1000, &mut wrap_parameters,
        )
        .unwrap();
        let rsa = RSA_OAEPKeyUnwrapper::new(&rsa_sk);
        let kem = KEM_AESKeyUnwrapper::new(&kem_sk);
        let ecdh = KeyAgreeRecipientKeyUnwrapper::new(&ec_sk);
        let by_password = PBKDF2KeyUnwrapper::new(&password);

        let attributes = AuthenticatedAttributes::new();
        for (attributes, detached) in
            [(None, false), (Some(&attributes), false), (None, true), (Some(&attributes), true)]
        {
            let calculator = HMACOutputCalculator::<H>::new(&mut rng).unwrap();
            assert_eq!(calculator.key().len(), key_len);
            assert_eq!(HMACOutputCalculator::<H>::KEY_LEN, key_len);
            let mut scratch = vec![0u8; 8192];
            let mut builder = AuthenticatedDataBuilder::new(&mut scratch, calculator);
            if let Some(attributes) = attributes {
                builder = builder.with_attributes(attributes.clone());
            }
            if detached {
                builder = builder.detached();
            }
            builder.add_key_trans_recipient(&rid(b"rsa"), &rsa_wrapper, &mut rng).unwrap();
            builder.add_kem_recipient(&rid(b"kem"), &kem_wrapper, &mut rng).unwrap();
            builder.add_key_agree_recipient(&rid(b"ecdh"), &ec_wrapper, &mut rng).unwrap();
            builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
            builder.add_password_recipient(&pwri, &mut rng).unwrap();
            // The AES key wrap takes each MAC key, 32, 48 or 64 octets.
            builder.add_password_recipient(&wrap, &mut rng).unwrap();
            let recipients = 6;
            let mut der = vec![0u8; 8192];
            let len = builder.finish_out(CONTENT, &mut der).unwrap();
            der.truncate(len);
            let ber = ber_around_the_recipients(&der);

            for message in [&der, &ber] {
                let mut read_in = Vec::new();
                let info = ContentInfo::from_ber_vec_backed(message, &mut read_in).unwrap();
                assert_eq!(info.content_type, cms_oid::ID_CT_AUTH_DATA);
                let data = info.authenticated_data().unwrap();
                assert_eq!(data.version, 0);
                assert_eq!(data.mac_algorithm.algorithm, *hmac_id);
                assert_eq!(data.auth_attrs.is_some(), attributes.is_some());
                assert_eq!(data.digest_algorithm.is_some(), attributes.is_some());
                assert_eq!(data.content().is_some(), !detached);
                assert!(data.unauth_attrs.is_none());
                assert_eq!(data.recipients().count(), recipients);
                let by_rsa = data.recipient_for(&rid(b"rsa")).unwrap();
                let by_kem = data.recipient_for(&rid(b"kem")).unwrap();
                let by_ecdh = data.recipient_for(&rid(b"ecdh")).unwrap();
                let by_kek = data.recipient_for_kek(b"kek").unwrap();
                let passwords: Vec<_> = data.password_recipients().map(Result::unwrap).collect();
                assert_eq!(passwords.len(), recipients - 4);
                assert_eq!(data.recipient_for(&rid(b"kek")).unwrap_err(), CMSError::NoRecipient);
                assert_eq!(data.recipient_for_kek(b"rsa").unwrap_err(), CMSError::NoRecipient);
                if detached {
                    data.verify_detached(CONTENT, &by_rsa, &rsa).unwrap();
                    data.verify_detached(CONTENT, &by_kem, &kem).unwrap();
                    data.verify_detached(CONTENT, &by_ecdh, &ecdh).unwrap();
                    data.verify_detached(CONTENT, &by_kek, &kek()).unwrap();
                    for recipient in &passwords {
                        data.verify_detached(CONTENT, recipient, &by_password).unwrap();
                    }
                    assert_eq!(
                        data.verify(&by_kek, &kek()).unwrap_err(),
                        CMSError::NoEncapsulatedContent
                    );
                } else {
                    assert_eq!(data.verify(&by_rsa, &rsa).unwrap(), CONTENT);
                    assert_eq!(data.verify(&by_kem, &kem).unwrap(), CONTENT);
                    assert_eq!(data.verify(&by_ecdh, &ecdh).unwrap(), CONTENT);
                    assert_eq!(data.verify(&by_kek, &kek()).unwrap(), CONTENT);
                    for recipient in &passwords {
                        assert_eq!(data.verify(recipient, &by_password).unwrap(), CONTENT);
                    }
                    assert_eq!(
                        data.verify_detached(CONTENT, &by_kek, &kek()).unwrap_err(),
                        CMSError::ContentNotDetached
                    );
                }
                // An unwrapper of another kind.
                let refused = data.verify_detached(CONTENT, &by_rsa, &kem);
                let wanted = if detached {
                    CMSError::UnsupportedRecipient
                } else {
                    CMSError::ContentNotDetached
                };
                assert_eq!(refused.unwrap_err(), wanted);
            }
        }
    }
    round_trip::<SHA224>(&ID_HMAC_WITH_SHA224, 32);
    round_trip::<SHA256>(&ID_HMAC_WITH_SHA256, 32);
    round_trip::<SHA384>(&ID_HMAC_WITH_SHA384, 48);
    round_trip::<SHA512>(&ID_HMAC_WITH_SHA512, 64);
    round_trip::<SHA3_512>(&ID_HMAC_WITH_SHA3_512, 64);
}

/// What a builder writes, field by field.
#[test]
fn a_message_has_the_fields_section_9_1_gives_it() {
    // Without attributes: no digestAlgorithm, and the MAC is over the content.
    let (message, key) = build::<SHA256>(CONTENT, Shape::default());
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    assert_eq!(info.signed_data().err(), Some(CMSError::NotSignedData));
    let data = info.authenticated_data().unwrap();
    assert_eq!(data.version, 0);
    assert!(data.originator_info.is_none());
    // RFC 4231 Section 3.1: "the 'parameter' component SHOULD be present but have type NULL".
    assert_eq!(data.mac_algorithm.algorithm, ID_HMAC_WITH_SHA256);
    assert!(matches!(data.mac_algorithm.parameters, Some(AlgorithmParameters::Null(_))));
    assert!(data.digest_algorithm.is_none() && data.auth_attrs.is_none());
    assert_eq!(data.encap_content_info.e_content_type, cms_oid::ID_DATA);
    assert_eq!(data.content(), Some(CONTENT));
    assert_eq!(data.mac.as_bytes(), hmac_sha256(&key, CONTENT));
    assert_eq!(key.len(), 32);

    // With them: the digest algorithm with absent parameters (RFC 5754 Section 2), the
    // three attributes in DER order, and the MAC over them under the SET tag.
    let (message, key) = build::<SHA256>(CONTENT, with_attributes());
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    assert_eq!(data.digest_algorithm, Some(AlgorithmIdentifier::new(oid::ID_SHA256)));
    let attributes = data.auth_attrs.as_ref().unwrap();
    assert!(attributes.is_der_form());
    assert_eq!(attributes.len(), 3);
    assert_eq!(attributes.content_type().unwrap(), cms_oid::ID_DATA);
    assert_eq!(attributes.message_digest().unwrap().as_bytes(), SHA256::hash(CONTENT));
    assert!(attributes.get(&cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION).unwrap().is_some());
    let mut der = vec![0u8; 512];
    let len = attributes.der_for_signature(&mut der).unwrap();
    assert_eq!(der[0], 0x31);
    assert_eq!(data.mac.as_bytes(), hmac_sha256(&key, &der[..len]));

    // Over SHA3-512 the MAC algorithm has no parameters (RFC 9688 Section 4).
    let (message, _) = build::<SHA3_512>(CONTENT, with_attributes());
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    assert_eq!(data.mac_algorithm, AlgorithmIdentifier::new(ID_HMAC_WITH_SHA3_512));
    assert_eq!(data.digest_algorithm, Some(AlgorithmIdentifier::new(oid::ID_SHA3_512)));
    assert_eq!(data.mac.as_bytes().len(), 64);
    assert_eq!(verify(&message).unwrap(), CONTENT);

    // The other content types are not this one.
    let mut rng = DefaultRNG::default();
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = [0u8; 256];
    let mut builder = EnvelopedDataBuilder::<_, 1>::new_bounded(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
    let enveloped = builder.finish(CONTENT).unwrap();
    let info = ContentInfo::from_ber(&enveloped, &mut []).unwrap();
    assert_eq!(info.authenticated_data().err(), Some(CMSError::NotAuthenticatedData));
    assert_eq!(CMSError::NotAuthenticatedData.to_string(), "not authenticated-data");
}

#[test]
fn content_of_every_length_and_bare_values_verify() {
    for shape in [Shape::default(), with_attributes()] {
        assert_eq!(verify(&build::<SHA256>(b"", shape.clone()).0).unwrap(), b"");
        let long = vec![0x5A; 70_000];
        let (message, _) = build::<SHA512>(&long, shape.clone());
        assert_eq!(verify(&message).unwrap(), long);

        // The AuthenticatedData without its ContentInfo, as DER and as BER with the
        // content in segments.
        let (message, _) = build::<SHA256>(CONTENT, shape.clone());
        let (_, content_info, _) = common::split(&message);
        let (_, _, explicit) = common::split(content_info);
        let (_, bare, _) = common::split(explicit);
        let data = AuthenticatedData::from_ber(bare, &mut []).unwrap();
        let recipient = data.recipients().next().unwrap().unwrap();
        assert_eq!(data.verify(&recipient.into(), &kek()).unwrap(), CONTENT);
        let segmented = ber_common::replace_member(
            bare,
            &[shape.attributes.map_or(3, |_| 4), 1, 0],
            &|octets| {
                let (_, contents, _) = common::split(octets);
                let (front, back) = contents.split_at(7);
                [&[0x24, 0x80][..], &tlv(0x04, front), &tlv(0x04, back), &[0, 0]].concat()
            },
        );
        let mut short = [0u8; 16];
        assert!(AuthenticatedData::from_ber(&segmented, &mut short).is_err());
        let mut scratch = Vec::new();
        let data = AuthenticatedData::from_ber_vec_backed(&segmented, &mut scratch).unwrap();
        let recipient = data.recipients().next().unwrap().unwrap();
        assert_eq!(data.verify(&recipient.into(), &kek()).unwrap(), CONTENT);
    }
}

#[test]
fn an_altered_message_is_refused() {
    // Without attributes the MAC is over the content.
    let (message, _) = build::<SHA256>(CONTENT, Shape::default());
    let at = message.windows(CONTENT.len()).position(|w| w == CONTENT).unwrap();
    let mut altered = message.clone();
    altered[at] ^= 1;
    mac_failed(verify(&altered));
    let mut altered = message.clone();
    *altered.last_mut().unwrap() ^= 1;
    mac_failed(verify(&altered));
    // A MAC cut short is not a MAC.
    let cut = replace(&message, 4, &|mac| tlv(0x04, &mac[2..18]));
    mac_failed(verify(&cut));
    let empty = replace(&message, 4, &|_| tlv(0x04, &[]));
    mac_failed(verify(&empty));

    // With them it is over the attributes, which hold the content's digest.
    let (message, _) = build::<SHA256>(CONTENT, with_attributes());
    let at = message.windows(CONTENT.len()).position(|w| w == CONTENT).unwrap();
    let mut altered = message.clone();
    altered[at] ^= 1;
    assert_eq!(verify(&altered).unwrap_err(), CMSError::MessageDigestMismatch);
    let mut altered = message.clone();
    *altered.last_mut().unwrap() ^= 1;
    mac_failed(verify(&altered));
    // Any octet of the attributes: the digest's last octet is the message digest's, and
    // an attribute of the caller's is under the MAC alone.
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let digest = info.authenticated_data().unwrap().auth_attrs.unwrap().message_digest().unwrap();
    let digest = digest.as_bytes().to_vec();
    let at = message.windows(32).position(|w| w == digest).unwrap();
    let mut altered = message.clone();
    altered[at + 31] ^= 1;
    assert_eq!(verify(&altered).unwrap_err(), CMSError::MessageDigestMismatch);

    let value = tlv(0x0c, b"a note");
    let extra = [EncodedAttribute::new(cms_oid::ID_SIGNING_TIME, &value)];
    let attributes = AuthenticatedAttributes::new().with_authenticated(&extra);
    let shape = Shape { attributes: Some(&attributes), ..Shape::default() };
    let (message, _) = build::<SHA256>(CONTENT, shape);
    assert_eq!(verify(&message).unwrap(), CONTENT);
    let at = message.windows(6).position(|w| w == b"a note").unwrap();
    let mut altered = message.clone();
    altered[at] ^= 1;
    mac_failed(verify(&altered));

    // Detached: other content than was authenticated.
    for shape in [Shape::default(), with_attributes()] {
        let (message, _) = build::<SHA384>(CONTENT, Shape { detached: true, ..shape.clone() });
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let data = info.authenticated_data().unwrap();
        let recipient = data.recipient_for_kek(b"kek").unwrap();
        data.verify_detached(CONTENT, &recipient, &kek()).unwrap();
        let refused = data.verify_detached(b"other content", &recipient, &kek());
        if shape.attributes.is_some() {
            assert_eq!(refused.unwrap_err(), CMSError::MessageDigestMismatch);
        } else {
            mac_failed(refused);
        }
    }
}

#[test]
fn a_wrong_key_or_password_is_refused() {
    for shape in [Shape::default(), with_attributes()] {
        let (message, _) = build::<SHA256>(CONTENT, shape);
        // The AES key wrap's integrity check (RFC 3394 Section 2.2.3).
        let refused = verify_as(&message, &other_kek());
        assert!(matches!(refused, Err(CMSError::PKIX(PKIXError::Cipher(_)))), "{refused:?}");
    }

    let mut rng = DefaultRNG::default();
    let password = Password::new(PASSWORD).unwrap();
    let other = Password::new(OTHER_PASSWORD).unwrap();
    for pwri in [true, false] {
        let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
        let (mut parameters, mut scratch) = ([0u8; 64], [0u8; 512]);
        let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator);
        if pwri {
            let wrapper = PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(
                &password, &[1; 16], 1000, &mut parameters,
            )
            .unwrap();
            builder.add_password_recipient(&wrapper, &mut rng).unwrap();
        } else {
            let wrapper =
                PBKDF2_AES256KeyWrapper::<SHA256>::new(&password, &[1; 16], 1000, &mut parameters)
                    .unwrap();
            builder.add_password_recipient(&wrapper, &mut rng).unwrap();
        }
        let message = builder.finish(CONTENT).unwrap();
        assert_eq!(verify_as(&message, &PBKDF2KeyUnwrapper::new(&password)).unwrap(), CONTENT);
        let refused = verify_as(&message, &PBKDF2KeyUnwrapper::new(&other));
        assert_eq!(
            refused.unwrap_err(),
            CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed))
        );
    }
}

/// RFC 5652 Section 9.3: "the content-type attribute value MUST match the
/// AuthenticatedData encapContentInfo eContentType value", and Section 9.1: "The authAttrs
/// structure is optional, but it MUST be present if the content type of the
/// EncapsulatedContentInfo value being authenticated is not id-data."
#[test]
fn the_content_type_is_the_attributes_or_id_data() {
    let other_type = |info: &[u8]| {
        let (_, contents, _) = common::split(info);
        let (_, _, content) = common::split(contents);
        seq(&[&common::oid(&[0x2a, 0x03, 0x04]), content])
    };
    // The MAC still verifies: nothing but the attribute holds the type.
    let (message, _) = build::<SHA256>(CONTENT, with_attributes());
    let altered = replace(&message, place::ENCAP_CONTENT_INFO, &other_type);
    assert_eq!(verify(&altered).unwrap_err(), CMSError::ContentTypeMismatch);
    let (message, _) = build::<SHA256>(CONTENT, Shape::default());
    let altered = replace(&message, 3, &other_type);
    assert_eq!(verify(&altered).unwrap_err(), CMSError::NoAuthenticatedAttributes);

    // A builder gives content of another type the attributes without being asked.
    let content_type = bouncycastle_pkix::asn1::oid!("1.3.6.1.5.5.7.12.2");
    let shape = Shape { content_type: Some(content_type.clone()), ..Shape::default() };
    let (message, _) = build::<SHA256>(CONTENT, shape);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    assert_eq!(data.encap_content_info.e_content_type, content_type);
    let attributes = data.auth_attrs.as_ref().unwrap();
    assert_eq!(attributes.content_type().unwrap(), content_type);
    assert_eq!(attributes.len(), 3);
    assert_eq!(verify(&message).unwrap(), CONTENT);
}

/// Attributes that lack what Section 9.2 requires of them, authenticated all the same.
#[test]
fn attributes_without_the_two_that_are_required_are_refused() {
    let (message, key) = build::<SHA256>(CONTENT, with_attributes());
    let attributes = attributes_of(&message);
    let type_of = |attribute: &[u8]| common::split(common::split(attribute).1).1.to_vec();
    let is = |attribute: &[u8], id: &[u8]| type_of(attribute) == id;
    const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    let crafted = |keep: &dyn Fn(&[u8]) -> bool, twice: Option<&[u8]>| {
        let mut parts: Vec<&[u8]> =
            attributes.iter().map(Vec::as_slice).filter(|a| keep(a)).collect();
        if let Some(id) = twice {
            let again = attributes.iter().find(|a| is(a, id)).unwrap();
            let at = parts.iter().position(|a| is(a, id)).unwrap();
            parts.insert(at, again);
        }
        let set = set(&parts);
        with_attributes_and_mac(&message, &key, &set, &set)
    };
    // As they are, the crafting changes nothing.
    assert_eq!(verify(&crafted(&|_| true, None)).unwrap(), CONTENT);
    assert_eq!(
        verify(&crafted(&|a| !is(a, MESSAGE_DIGEST), None)).unwrap_err(),
        CMSError::MissingAttribute("message-digest")
    );
    assert_eq!(
        verify(&crafted(&|a| !is(a, CONTENT_TYPE), None)).unwrap_err(),
        CMSError::MissingAttribute("content-type")
    );
    assert_eq!(
        verify(&crafted(&|_| true, Some(MESSAGE_DIGEST))).unwrap_err(),
        CMSError::RepeatedAttribute("message-digest")
    );
    assert_eq!(
        verify(&crafted(&|_| true, Some(CONTENT_TYPE))).unwrap_err(),
        CMSError::RepeatedAttribute("content-type")
    );
    // Without the algorithm protection, which is optional.
    let only_two = crafted(&|a| is(a, MESSAGE_DIGEST) || is(a, CONTENT_TYPE), None);
    assert_eq!(verify(&only_two).unwrap(), CONTENT);
    // A changed attribute under the old MAC.
    let all = set(&attributes.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let stale = with_attributes_and_mac(&only_two, &key, &all, b"something else");
    mac_failed(verify(&stale));

    // A message-digest attribute that is the front of the digest, or empty, under a MAC
    // of its own: the whole digest is compared.
    let digest = SHA256::hash(CONTENT);
    for len in [0, 1, 31] {
        let shortened: Vec<Vec<u8>> = attributes
            .iter()
            .map(|a| {
                if is(a, MESSAGE_DIGEST) {
                    seq(&[&common::oid(MESSAGE_DIGEST), &set(&[&tlv(0x04, &digest[..len])])])
                } else {
                    a.clone()
                }
            })
            .collect();
        let short = set(&shortened.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let short = with_attributes_and_mac(&message, &key, &short, &short);
        assert_eq!(verify(&short).unwrap_err(), CMSError::MessageDigestMismatch, "{len}");
    }
}

/// RFC 6211 Section 3.2: the attribute's algorithms are the message's.
#[test]
fn the_algorithm_protection_attribute_is_checked() {
    let (message, key) = build::<SHA256>(CONTENT, with_attributes());
    // The digest algorithm changed in the message: the attribute still names SHA-256.
    let sha512 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    let altered = replace(&message, place::DIGEST_ALGORITHM, &|_| tlv(0xa1, &common::oid(&sha512)));
    assert_eq!(verify(&altered).unwrap_err(), CMSError::AlgorithmProtectionMismatch);
    // The MAC algorithm changed: HMAC with SHA-512.
    let hmac_sha512 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
    let altered =
        replace(&message, place::MAC_ALGORITHM, &|_| seq(&[&common::oid(&hmac_sha512), &[5, 0]]));
    assert_eq!(verify(&altered).unwrap_err(), CMSError::AlgorithmProtectionMismatch);
    // "modulo encoding": the parameters absent where the attribute has NULL.
    let hmac_sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
    let altered = replace(&message, place::MAC_ALGORITHM, &|_| seq(&[&common::oid(&hmac_sha256)]));
    assert_eq!(verify(&altered).unwrap(), CONTENT);

    // An attribute that names a signature algorithm, or both, or neither, and two of them.
    let attributes = attributes_of(&message);
    const PROTECTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x34];
    let others: Vec<&[u8]> = attributes
        .iter()
        .map(Vec::as_slice)
        .filter(|a| common::split(common::split(a).1).1 != PROTECTION)
        .collect();
    let sha256 = seq(&[&common::oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])]);
    let mac = tlv(0xa2, &[&common::oid(&hmac_sha256)[..], &[5, 0]].concat());
    let signature = tlv(0xa1, &common::oid(&hmac_sha256));
    let protection = |fields: &[&[u8]]| seq(&[&common::oid(PROTECTION), &set(&[&seq(fields)])]);
    let with = |protections: &[Vec<u8>]| {
        let mut parts = others.clone();
        parts.extend(protections.iter().map(Vec::as_slice));
        let set = set(&parts);
        with_attributes_and_mac(&message, &key, &set, &set)
    };
    let mismatch = |message: Vec<u8>| {
        // Not in DER order as crafted, so over the DER form the MAC does not verify
        // either; the attribute is refused first.
        assert_eq!(verify(&message).unwrap_err(), CMSError::AlgorithmProtectionMismatch);
    };
    mismatch(with(&[protection(&[&sha256, &signature])]));
    mismatch(with(&[protection(&[&sha256, &signature, &mac])]));
    mismatch(with(&[protection(&[&sha256])]));
    mismatch(with(&[protection(&[&sha256, &mac]), protection(&[&sha256, &mac])]));

    // Left out when the caller says so.
    let attributes = AuthenticatedAttributes::new().without_algorithm_protection();
    let shape = Shape { attributes: Some(&attributes), ..Shape::default() };
    let (message, _) = build::<SHA256>(CONTENT, shape);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    let read = data.auth_attrs.as_ref().unwrap();
    assert_eq!(read.len(), 2);
    assert!(read.get(&cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION).unwrap().is_none());
    assert_eq!(verify(&message).unwrap(), CONTENT);
}

/// Section 9.1's rules among the fields: the version from `originatorInfo`, and
/// `digestAlgorithm` and `authAttrs` together or not at all.
/// The version is read as written, as an enveloped-data's is, and an originator's
/// certificate that is not understood does not stop a recipient; `digestAlgorithm` and
/// `authAttrs` go together.
#[test]
fn the_version_is_as_written_and_the_attributes_have_their_digest_algorithm() {
    let read = |message: &[u8]| {
        let info = ContentInfo::from_ber(message, &mut [])?;
        info.authenticated_data().map(|data| data.version)
    };
    let (message, _) = build::<SHA256>(CONTENT, with_attributes());
    assert_eq!(read(&message), Ok(0));
    for version in [1u8, 2, 3, 4] {
        let altered = replace(&message, place::VERSION, &|_| vec![0x02, 0x01, version]);
        assert_eq!(read(&altered), Ok(version));
        // Nothing authenticates the version.
        assert_eq!(verify(&altered).unwrap(), CONTENT);
    }

    // With an originatorInfo after the version: certificates and CRLs of each form, and
    // a certificate that is none.
    let other_certificate = tlv(0xa3, &common::oid(&[0x2a, 0x03]));
    let v2_attribute_certificate = tlv(0xa2, &[0x30, 0x00]);
    let v1_attribute_certificate = tlv(0xa1, &[0x30, 0x00]);
    let not_a_certificate = seq(&[&[0x02, 0x01, 0x00]]);
    let other_crl = tlv(0xa1, &common::oid(&[0x2a, 0x03]));
    let with_originator = |version: u8, certs: &[&[u8]], crls: &[&[u8]]| {
        let mut fields = Vec::new();
        if !certs.is_empty() {
            fields.push(tlv(0xa0, &certs.concat()));
        }
        if !crls.is_empty() {
            fields.push(tlv(0xa1, &crls.concat()));
        }
        let info = tlv(0xa0, &fields.concat());
        replace(&message, place::VERSION, &|_| [&[0x02, 0x01, version][..], &info].concat())
    };
    let cases: [(&[&[u8]], &[&[u8]]); 7] = [
        (&[], &[]),
        (&[&v1_attribute_certificate], &[]),
        (&[&v2_attribute_certificate], &[]),
        (&[&other_certificate], &[]),
        (&[&v2_attribute_certificate, &other_certificate], &[]),
        (&[&v2_attribute_certificate], &[&other_crl]),
        (&[&not_a_certificate], &[]),
    ];
    for (certs, crls) in cases {
        for version in [0, 1, 3] {
            let message = with_originator(version, certs, crls);
            assert_eq!(read(&message), Ok(version));
            // The originator's certificates are not under the MAC.
            assert_eq!(verify(&message).unwrap(), CONTENT);
        }
    }
    let unreadable = with_originator(0, &[&not_a_certificate], &[]);
    let info = ContentInfo::from_ber(&unreadable, &mut []);
    let data = info.unwrap().authenticated_data().unwrap();
    let certificates = data.originator_info.as_ref().unwrap().certs.as_ref().unwrap();
    assert!(certificates.iter().next().unwrap().is_err());

    // "If the digestAlgorithm field is present, then the authAttrs field MUST also be
    // present", and "If the authAttrs field is present, then the digestAlgorithm field
    // MUST also be present".
    let without_attributes = replace(&message, place::AUTH_ATTRS, &|_| Vec::new());
    constraint_violated(read(&without_attributes));
    let without_digest_algorithm = replace(&message, place::DIGEST_ALGORITHM, &|_| Vec::new());
    constraint_violated(read(&without_digest_algorithm));

    // A value put together with one and not the other is not verified either.
    for attributes in [true, false] {
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let mut data = info.authenticated_data().unwrap();
        if attributes {
            data.digest_algorithm = None;
        } else {
            data.auth_attrs = None;
        }
        let recipient = data.recipients().next().unwrap().unwrap().into();
        constraint_violated(data.verify(&recipient, &kek()));
    }
}

#[test]
fn a_mac_or_digest_algorithm_that_is_not_served_is_refused() {
    let mismatch = |message: &[u8]| {
        assert_eq!(verify(message).unwrap_err(), CMSError::PKIX(PKIXError::AlgorithmMismatch));
    };
    let (message, _) = build::<SHA256>(CONTENT, Shape::default());
    // HMAC with MD5 (1.3.6.1.5.5.8.1.1), and HMAC with SHA-256 and with SHA-1 with
    // parameters that are neither absent nor NULL.
    let hmac_md5 = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x01, 0x01];
    let hmac_sha1 = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x01, 0x02];
    let rsadsi_hmac_sha1 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
    let hmac_sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
    let named = |id: &[u8], parameters: &[u8]| {
        replace(&message, place::MAC_ALGORITHM, &|_| seq(&[&common::oid(id), parameters]))
    };
    mismatch(&named(&hmac_md5, &[]));
    mismatch(&named(&hmac_sha256, &[0x04, 0x01, 0x00]));
    mismatch(&named(&hmac_sha1, &[0x04, 0x01, 0x00]));
    mismatch(&named(&rsadsi_hmac_sha1, &[0x30, 0x00]));
    // HMAC with SHA-1 is not served unless it is allowed, and is then verified under
    // either name with absent or NULL parameters (RFC 3370 Section 6.1): the MAC of
    // another HMAC is not its MAC.
    let allowing = HMACInputVerifierProvider::new().allow_hmac_with_sha1();
    let verify_allowing = |message: &[u8], as_read: bool| {
        let info = ContentInfo::from_ber(message, &mut [])?;
        let data = info.authenticated_data()?;
        let recipient = data.recipients().next().unwrap()?.into();
        if as_read {
            let provider = AcceptAsRead::new(allowing);
            data.verify_with(&recipient, &kek(), &provider).map(<[u8]>::to_vec)
        } else {
            data.verify_with(&recipient, &kek(), &allowing).map(<[u8]>::to_vec)
        }
    };
    for id in [&hmac_sha1, &rsadsi_hmac_sha1] {
        for parameters in [&[][..], &[5, 0]] {
            let message = named(id, parameters);
            mismatch(&message);
            mac_failed(verify_allowing(&message, false));
            mac_failed(verify_allowing(&message, true));
        }
        assert_eq!(
            verify_allowing(&named(id, &[0x30, 0x00]), false).unwrap_err(),
            CMSError::PKIX(PKIXError::AlgorithmMismatch)
        );
    }
    let sha1_named = |provider: &HMACInputVerifierProvider| {
        let id = AlgorithmIdentifier::new(ID_HMAC_SHA1);
        let hmac_sha256 = AlgorithmIdentifier::new(ID_HMAC_WITH_SHA256);
        let as_read = AcceptAsRead::new(*provider);
        assert_eq!(
            as_read.accepts_sha1_content_digest(&id),
            provider.accepts_sha1_content_digest(&id)
        );
        assert!(!provider.accepts_sha1_content_digest(&hmac_sha256));
        assert!(!as_read.accepts_sha1_content_digest(&hmac_sha256));
        (provider.accepts_sha1_content_digest(&id), provider.get(&id, &[7; 20]).is_ok())
    };
    assert_eq!(sha1_named(&HMACInputVerifierProvider::new()), (false, false));
    assert_eq!(sha1_named(&HMACInputVerifierProvider::default()), (false, false));
    assert_eq!(sha1_named(&allowing), (true, true));
    // The digest of a message with attributes: SHA-1, SHAKE256 and an unknown one, and
    // SHA-256 with parameters.
    let (message, _) = build::<SHA256>(CONTENT, with_attributes().without_protection());
    assert_eq!(verify(&message).unwrap(), CONTENT);
    let digest_named = |contents: &[u8]| {
        let altered = replace(&message, place::DIGEST_ALGORITHM, &|_| tlv(0xa1, contents));
        assert_eq!(verify(&altered).unwrap_err(), CMSError::DigestAlgorithmMismatch);
        for as_read in [false, true] {
            let refused = verify_allowing(&altered, as_read).unwrap_err();
            assert_eq!(refused, CMSError::DigestAlgorithmMismatch);
        }
    };
    // SHA-1 is a content digest only beside HMAC with SHA-1, whatever is allowed.
    let sha1 = common::oid(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
    digest_named(&sha1);
    // Beside an HMAC with SHA-1 identifier whose parameters are not its own, it is the MAC
    // algorithm that is not served, as it is in a message without attributes.
    for id in [&hmac_sha1, &rsadsi_hmac_sha1] {
        let altered = replace(&message, place::DIGEST_ALGORITHM, &|_| tlv(0xa1, &sha1));
        let altered =
            replace(&altered, place::MAC_ALGORITHM, &|_| seq(&[&common::oid(id), &[0x30, 0x00]]));
        mismatch(&altered);
        assert_eq!(
            verify_allowing(&altered, false).unwrap_err(),
            CMSError::PKIX(PKIXError::AlgorithmMismatch)
        );
    }
    digest_named(&common::oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c]));
    digest_named(&common::oid(&[0x2a, 0x03, 0x04]));
    let sha256 = common::oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
    digest_named(&[&sha256[..], &[0x04, 0x01, 0x00]].concat());
    // SHA-256 with NULL parameters is SHA-256 (RFC 5754 Section 2), and another digest
    // that is served gives another digest.
    let with_null = replace(&message, place::DIGEST_ALGORITHM, &|_| {
        tlv(0xa1, &[&sha256[..], &[5, 0]].concat())
    });
    assert_eq!(verify(&with_null).unwrap(), CONTENT);
    let sha384 = common::oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]);
    let other = replace(&message, place::DIGEST_ALGORITHM, &|_| tlv(0xa1, &sha384));
    assert_eq!(verify(&other).unwrap_err(), CMSError::MessageDigestMismatch);
}

trait WithoutProtection {
    fn without_protection(self) -> Self;
}

impl WithoutProtection for Shape<'static> {
    fn without_protection(self) -> Self {
        const ATTRIBUTES: AuthenticatedAttributes<'static> = AuthenticatedAttributes::new();
        static BARE: std::sync::OnceLock<AuthenticatedAttributes<'static>> =
            std::sync::OnceLock::new();
        let bare = BARE.get_or_init(|| ATTRIBUTES.without_algorithm_protection());
        Shape { attributes: Some(bare), ..self }
    }
}

/// Attributes a sender wrote in an encoding that is not DER are authenticated in their DER
/// form (Section 9.1: "The AuthAttributes structure MUST be DER encoded, even if the rest
/// of the structure is BER encoded"), and in the encoding they have only for a provider
/// that accepts it.
#[test]
fn attributes_that_are_not_der_are_authenticated_over_their_der_form() {
    let (message, key) = build::<SHA256>(CONTENT, with_attributes());
    let attributes = attributes_of(&message);
    let der = set(&attributes.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let reversed = set(&attributes.iter().rev().map(Vec::as_slice).collect::<Vec<_>>());
    assert_ne!(der, reversed);
    let verify_with = |message: &[u8], as_read: bool| {
        let info = ContentInfo::from_ber(message, &mut [])?;
        let data = info.authenticated_data()?;
        assert!(!data.auth_attrs.as_ref().unwrap().is_der_form());
        let recipient = data.recipients().next().unwrap()?.into();
        let provider = HMACInputVerifierProvider::new();
        assert!(!provider.accepts_authenticated_as_read());
        if as_read {
            let provider = AcceptAsRead::new(provider);
            assert!(provider.accepts_authenticated_as_read());
            data.verify_with(&recipient, &kek(), &provider).map(<[u8]>::to_vec)
        } else {
            data.verify_with(&recipient, &kek(), &provider).map(<[u8]>::to_vec)
        }
    };
    // Out of order, and authenticated over the DER form.
    let over_der = with_attributes_and_mac(&message, &key, &reversed, &der);
    assert_eq!(verify_with(&over_der, false).unwrap(), CONTENT);
    assert_eq!(verify_with(&over_der, true).unwrap(), CONTENT);
    // Out of order, and authenticated as written.
    let as_written = with_attributes_and_mac(&message, &key, &reversed, &reversed);
    mac_failed(verify_with(&as_written, false));
    assert_eq!(verify_with(&as_written, true).unwrap(), CONTENT);
    // Neither.
    let neither = with_attributes_and_mac(&message, &key, &reversed, b"neither");
    mac_failed(verify_with(&neither, false));
    mac_failed(verify_with(&neither, true));

    // The whole message in BER, attributes included: an indefinite length is not DER, and
    // the MAC of a message built here is over the DER form.
    let ber = ber_common::ber_of(&message);
    assert_eq!(verify_with(&ber, false).unwrap(), CONTENT);
}

/// Attributes that are not DER, out of order under a length in the long form or an
/// indefinite one, are kept as they were read, in a `ContentInfo` and in a bare
/// `AuthenticatedData`, and where the message is first put into definite lengths for a
/// content in segments: authenticated over their DER form they verify, and authenticated
/// as written only for a provider that accepts that.
#[test]
fn attributes_with_a_length_that_is_not_der_are_kept_as_read() {
    let (message, key) = build::<SHA256>(CONTENT, with_attributes());
    let attributes = attributes_of(&message);
    let der = set(&attributes.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let reversed = set(&attributes.iter().rev().map(Vec::as_slice).collect::<Vec<_>>());
    let (_, contents, _) = common::split(&reversed);
    let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
    let long = [&[0x83, 0x00, len[0], len[1]][..], contents].concat();
    let indefinite = [&[0x80][..], contents, &[0, 0]].concat();
    // The content as an OCTET STRING in two segments.
    let in_segments = |info: &[u8]| {
        let (_, fields, _) = common::split(info);
        let (_, content_type, content) = common::split(fields);
        let (_, octets, _) = common::split(content);
        let (_, octets, _) = common::split(octets);
        let (front, back) = octets.split_at(octets.len() / 2);
        let segments = tlv(0x24, &[tlv(0x04, front), tlv(0x04, back)].concat());
        seq(&[&common::oid(content_type), &tlv(0xa0, &segments)])
    };

    let verify_with = |message: &[u8], bare: bool, as_read: bool| {
        let mut scratch = Vec::new();
        let data = if bare {
            let (_, content_info, _) = common::split(message);
            let (_, _, content) = common::split(content_info);
            let (_, data, _) = common::split(content);
            AuthenticatedData::from_ber_vec_backed(data, &mut scratch)?
        } else {
            let info = ContentInfo::from_ber_vec_backed(message, &mut scratch)?;
            info.authenticated_data()?
        };
        assert!(!data.auth_attrs.as_ref().unwrap().is_der_form());
        let recipient = data.recipients().next().unwrap()?.into();
        let provider = HMACInputVerifierProvider::new();
        if as_read {
            data.verify_with(&recipient, &kek(), &AcceptAsRead::new(provider)).map(<[u8]>::to_vec)
        } else {
            data.verify_with(&recipient, &kek(), &provider).map(<[u8]>::to_vec)
        }
    };
    for form in [&long, &indefinite] {
        let as_written = [&[0x31][..], form].concat();
        for authenticated in [&der, &as_written] {
            // The MAC first: the attributes, once indefinite, are the last member a
            // definite-length reading finds.
            let mac = hmac_sha256(&key, authenticated);
            let altered = replace(&message, place::MAC, &|_| tlv(0x04, &mac));
            for segments in [false, true] {
                let altered = if segments {
                    replace(&altered, place::ENCAP_CONTENT_INFO, &in_segments)
                } else {
                    altered.clone()
                };
                let altered =
                    replace(&altered, place::AUTH_ATTRS, &|_| [&[0xa2][..], form].concat());
                for bare in [false, true] {
                    assert_eq!(verify_with(&altered, bare, true).unwrap(), CONTENT);
                    if authenticated == &der {
                        assert_eq!(verify_with(&altered, bare, false).unwrap(), CONTENT);
                    } else {
                        mac_failed(verify_with(&altered, bare, false));
                    }
                }
            }
        }
    }
}

/// Attributes that are DER but for the length they are under, in the long form or
/// indefinite, and that the sender authenticated as written: refused over their DER form,
/// and verified only for a provider that accepts them as read.
#[test]
fn attributes_in_order_under_a_length_that_is_not_der_are_accepted_as_read_when_asked() {
    let (message, key) = build::<SHA256>(CONTENT, with_attributes());
    let attributes = attributes_of(&message);
    let der = set(&attributes.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let (_, contents, _) = common::split(&der);
    let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
    let long = [&[0x82, len[0], len[1]][..], contents].concat();
    let indefinite = [&[0x80][..], contents, &[0, 0]].concat();

    let verify_with = |message: &[u8], as_read: bool| {
        let info = ContentInfo::from_ber(message, &mut [])?;
        let data = info.authenticated_data()?;
        // In DER but for the length, which `is_der_form` does not look at.
        assert!(data.auth_attrs.as_ref().unwrap().is_der_form());
        let recipient = data.recipients().next().unwrap()?.into();
        let provider = HMACInputVerifierProvider::new();
        if as_read {
            data.verify_with(&recipient, &kek(), &AcceptAsRead::new(provider)).map(<[u8]>::to_vec)
        } else {
            data.verify_with(&recipient, &kek(), &provider).map(<[u8]>::to_vec)
        }
    };
    for form in [&long, &indefinite] {
        let as_written = [&[0x31][..], form].concat();
        assert_ne!(as_written, der);
        let with = |authenticated: &[u8]| {
            let mac = hmac_sha256(&key, authenticated);
            let altered = replace(&message, place::MAC, &|_| tlv(0x04, &mac));
            replace(&altered, place::AUTH_ATTRS, &|_| [&[0xa2][..], form].concat())
        };
        // Authenticated over the DER form, as Section 9.2 has it.
        assert_eq!(verify_with(&with(&der), false).unwrap(), CONTENT);
        assert_eq!(verify_with(&with(&der), true).unwrap(), CONTENT);
        // Authenticated as written.
        let message = with(&as_written);
        mac_failed(verify_with(&message, false));
        assert_eq!(verify_with(&message, true).unwrap(), CONTENT);
        // Neither, and as written with an octet of the MAC or of an attribute changed.
        mac_failed(verify_with(&with(b"neither"), false));
        mac_failed(verify_with(&with(b"neither"), true));
        let mac = hmac_sha256(&key, &as_written);
        let at = message.windows(mac.len()).position(|w| w == mac).unwrap();
        let mut altered = message.clone();
        altered[at] ^= 1;
        mac_failed(verify_with(&altered, false));
        mac_failed(verify_with(&altered, true));
    }
}

#[test]
fn the_callers_attributes_are_written_in_der_order_and_checked() {
    let (text, number) = (tlv(0x0c, b"a note"), [0x02, 0x01, 0x07]);
    let first = bouncycastle_pkix::asn1::oid!("1.2.3.4");
    let second = bouncycastle_pkix::asn1::oid!("1.2.3.5");
    let authenticated = [
        EncodedAttribute::new(second.clone(), &number),
        EncodedAttribute::new(first.clone(), &text),
    ];
    let unauthenticated = [
        EncodedAttribute::new(second.clone(), &text),
        EncodedAttribute::new(first.clone(), &number),
    ];
    let attributes = AuthenticatedAttributes::new()
        .with_authenticated(&authenticated)
        .with_unauthenticated(&unauthenticated);
    let shape = Shape { attributes: Some(&attributes), ..Shape::default() };
    let (message, _) = build::<SHA256>(CONTENT, shape);
    assert_eq!(verify(&message).unwrap(), CONTENT);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    let read = data.auth_attrs.as_ref().unwrap();
    assert_eq!(read.len(), 5);
    assert!(read.is_der_form());
    assert_eq!(read.get(&first).unwrap().unwrap().single_value().unwrap().raw(), text);
    assert_eq!(read.get(&second).unwrap().unwrap().single_value().unwrap().raw(), number);
    let unauth: Vec<_> = data.unauth_attrs.as_ref().unwrap().iter().map(Result::unwrap).collect();
    assert_eq!(unauth.len(), 2);
    assert_eq!(unauth[0].attr_type, first);
    assert_eq!(unauth[0].single_value().unwrap().raw(), number);
    assert_eq!(unauth[1].attr_type, second);
    // The unauthenticated attributes are under nothing.
    let at = message.len() - 2;
    let mut altered = message.clone();
    altered[at] ^= 1;
    assert_eq!(verify(&altered).unwrap(), CONTENT);

    // What a builder writes itself, a countersignature, a type given twice, a value that
    // is not one DER value, and more than the most.
    let refused = |authenticated: &[EncodedAttribute<'_>],
                   unauthenticated: &[EncodedAttribute<'_>]| {
        let attributes = AuthenticatedAttributes::new()
            .with_authenticated(authenticated)
            .with_unauthenticated(unauthenticated);
        let mut rng = DefaultRNG::default();
        let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
        let mut scratch = [0u8; 2048];
        let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator)
            .with_attributes(attributes);
        builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
        let mut out = [0xAAu8; 2048];
        let error = builder.finish_out(CONTENT, &mut out).unwrap_err();
        assert!(out.iter().all(|&b| b == 0));
        error
    };
    for id in [
        cms_oid::ID_CONTENT_TYPE,
        cms_oid::ID_MESSAGE_DIGEST,
        cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION,
        cms_oid::ID_COUNTERSIGNATURE,
    ] {
        let attribute = [EncodedAttribute::new(id, &number)];
        assert_eq!(refused(&attribute, &[]), CMSError::RefusedAttribute);
        assert_eq!(refused(&[], &attribute), CMSError::RefusedAttribute);
    }
    let twice = [
        EncodedAttribute::new(first.clone(), &number),
        EncodedAttribute::new(first.clone(), &text),
    ];
    assert_eq!(refused(&twice, &[]), CMSError::RefusedAttribute);
    assert_eq!(refused(&[], &twice), CMSError::RefusedAttribute);
    let not_der = [EncodedAttribute::new(first.clone(), &[0x02, 0x05, 0x07])];
    assert!(matches!(refused(&not_der, &[]), CMSError::ASN1(_)));
    assert!(matches!(refused(&[], &not_der), CMSError::ASN1(_)));
    let ids: Vec<_> = (0u8..9).map(|i| [0x2a, 0x03, i]).collect();
    let many: Vec<_> = ids
        .iter()
        .map(|id| EncodedAttribute::new(bouncycastle_pkix::asn1::OID::new(id).unwrap(), &number))
        .collect();
    assert_eq!(many.len(), AuthenticatedAttributes::MAX_ATTRIBUTES + 1);
    for (authenticated, unauthenticated) in [(&many[..], &[][..]), (&[][..], &many[..])] {
        match refused(authenticated, unauthenticated) {
            CMSError::ASN1(e) => assert_eq!(*e.kind(), ErrorKind::CapacityExceeded),
            other => panic!("{other:?}"),
        }
    }
    // The most there can be, both ways.
    let attributes = AuthenticatedAttributes::default()
        .with_authenticated(&many[..8])
        .with_unauthenticated(&many[..8]);
    let shape = Shape { attributes: Some(&attributes), ..Shape::default() };
    let (message, _) = build::<SHA512>(CONTENT, shape);
    assert_eq!(verify(&message).unwrap(), CONTENT);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    assert_eq!(data.auth_attrs.as_ref().unwrap().len(), 11);
    assert_eq!(data.unauth_attrs.as_ref().unwrap().iter().count(), 8);
}

#[test]
fn a_builder_refuses_what_it_cannot_write_and_leaves_nothing() {
    let mut rng = DefaultRNG::default();
    // No recipient: "There MUST be at least one element".
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let builder = AuthenticatedDataBuilder::new(&mut scratch, calculator);
    let mut out = [0xAAu8; 512];
    constraint_violated(builder.finish_out(CONTENT, &mut out));
    assert!(out.iter().all(|&b| b == 0));

    // More recipients than the bound, and a scratch too short for one.
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator);
    builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
    match builder.add_kek_recipient(b"kek-2", &kek(), &mut rng).unwrap_err() {
        CMSError::ASN1(e) => assert_eq!(*e.kind(), ErrorKind::CapacityExceeded),
        other => panic!("{other:?}"),
    }
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut short = [0u8; 16];
    let mut builder = AuthenticatedDataBuilder::new(&mut short, calculator);
    match builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap_err() {
        CMSError::ASN1(e) => assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
        other => panic!("{other:?}"),
    }

    // An output a byte short, with and without attributes; the scratch of a message with
    // attributes holds them as they are sorted.
    for shape in [Shape::default(), with_attributes()] {
        let (message, _) = build::<SHA256>(CONTENT, shape.clone());
        let make = |scratch: &mut [u8], out: &mut [u8]| {
            let mut rng = DefaultRNG::default();
            let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
            let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(scratch, calculator);
            if let Some(attributes) = shape.attributes {
                builder = builder.with_attributes(attributes.clone());
            }
            builder.add_kek_recipient(b"kek", &kek(), &mut rng).unwrap();
            builder.finish_out(CONTENT, out)
        };
        let mut scratch = [0u8; 1024];
        let mut out = vec![0xAAu8; message.len()];
        assert_eq!(make(&mut scratch, &mut out), Ok(message.len()));
        assert_eq!(verify(&out).unwrap(), CONTENT);
        let mut out = vec![0xAAu8; message.len() - 1];
        match make(&mut scratch, &mut out).unwrap_err() {
            CMSError::ASN1(e) => assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
            other => panic!("{other:?}"),
        }
        assert!(out.iter().all(|&b| b == 0));
        if shape.attributes.is_some() {
            let mut scratch = [0u8; 128];
            let mut out = vec![0xAAu8; message.len()];
            match make(&mut scratch, &mut out).unwrap_err() {
                CMSError::ASN1(e) => {
                    assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }))
                }
                other => panic!("{other:?}"),
            }
            assert!(out.iter().all(|&b| b == 0));
        }
    }
}

/// The verifier's policy on the key and the calculators' identifiers.
#[test]
fn the_hmac_operators_name_their_algorithms_and_bound_the_key() {
    let provider = HMACInputVerifierProvider::new();
    let algorithm = AlgorithmIdentifier::new(ID_HMAC_WITH_SHA256);
    assert!(provider.get(&algorithm, &[7; 14]).is_ok());
    assert!(provider.get(&algorithm, &[7; 64]).is_ok());
    for len in [0, 1, 13, 65] {
        let refused = provider.get(&algorithm, &vec![7; len]).err();
        assert_eq!(refused, Some(PKIXError::NotAcceptedByPolicy), "{len}");
    }
    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<SHA224>::new(&mut rng).unwrap();
    assert_eq!(calculator.max_mac_len(), 28);
    assert_eq!(calculator.digest_algorithm(), oid::ID_SHA224);
    assert_eq!(calculator.algorithm_identifier().algorithm, ID_HMAC_WITH_SHA224);
    let other = HMACOutputCalculator::<SHA224>::new(&mut rng).unwrap();
    assert_ne!(calculator.key(), other.key());
    let calculator = HMACOutputCalculator::<SHA384>::new(&mut rng).unwrap();
    assert_eq!(calculator.digest_algorithm(), oid::ID_SHA384);
    assert_eq!(calculator.algorithm_identifier().algorithm, ID_HMAC_WITH_SHA384);
    let calculator = HMACOutputCalculator::<SHA512>::new(&mut rng).unwrap();
    assert_eq!(calculator.digest_algorithm(), oid::ID_SHA512);
    assert_eq!(calculator.algorithm_identifier().algorithm, ID_HMAC_WITH_SHA512);
    let mut short = [0xAAu8; 63];
    assert!(calculator.do_final_out(&mut short).is_err());
    assert_eq!(short, [0; 63]);

    // A calculator's key is as strong as the generator it is drawn from, and one weaker
    // than the HMAC is refused.
    use SecurityStrength::{_112bit, _128bit, _192bit, _256bit};
    let draw = |strength| {
        let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 251, _>(|i| i as u8));
        rng.set_security_strength(strength);
        rng
    };
    for strength in [_112bit, _128bit, _192bit] {
        let refused = HMACOutputCalculator::<SHA512>::new(&mut draw(strength)).err();
        assert!(matches!(refused, Some(PKIXError::MAC(_))), "{strength:?}: {refused:?}");
    }
    assert!(HMACOutputCalculator::<SHA512>::new(&mut draw(_256bit)).is_ok());
    assert!(HMACOutputCalculator::<SHA256>::new(&mut draw(_112bit)).is_err());
    assert!(HMACOutputCalculator::<SHA256>::new(&mut draw(_128bit)).is_ok());
}

/// HMAC with SHA-1, where it is allowed, is held to the key lengths the other HMACs are
/// and to its MAC's whole length: RFC 2202 Section 3, test case 1.
#[test]
fn hmac_with_sha1_is_held_to_the_key_floor_and_the_whole_mac() {
    let allowing = HMACInputVerifierProvider::new().allow_hmac_with_sha1();
    let key = [0x0b; 20];
    let mac = common::hex("b617318655057264e28bc0b6fb378c8ef146be00");
    let failed = Err(PKIXError::MAC(MACError::VerificationFailed));
    for id in [ID_HMAC_SHA1, ID_HMAC_WITH_SHA1] {
        let algorithm = AlgorithmIdentifier::new(id);
        let check = |key: &[u8], data: &[u8], mac: &[u8]| {
            let mut verifier = allowing.get(&algorithm, key)?;
            verifier.do_update(data);
            verifier.do_verify_final(mac)
        };
        assert_eq!(check(&key, b"Hi There", &mac), Ok(()));
        assert_eq!(check(&key, b"Hi there", &mac), failed);
        assert_eq!(check(&[0x0c; 20], b"Hi There", &mac), failed);
        // The MAC cut short, with an octet more, and empty.
        assert_eq!(check(&key, b"Hi There", &mac[..19]), failed);
        assert_eq!(check(&key, b"Hi There", &mac[..10]), failed);
        assert_eq!(check(&key, b"Hi There", &[&mac[..], &[0]].concat()), failed);
        assert_eq!(check(&key, b"Hi There", &[]), failed);
        // HMAC with SHA-256's, whole and cut to SHA-1's length.
        let other = hmac_sha256(&key, b"Hi There");
        assert_eq!(check(&key, b"Hi There", &other), failed);
        assert_eq!(check(&key, b"Hi There", &other[..20]), failed);
        // The key's length.
        assert!(allowing.get(&algorithm, &[7; 14]).is_ok());
        assert!(allowing.get(&algorithm, &[7; 64]).is_ok());
        for len in [0, 1, 13, 65] {
            let refused = allowing.get(&algorithm, &vec![7; len]).err();
            assert_eq!(refused, Some(PKIXError::NotAcceptedByPolicy), "{len}");
        }
    }
}
