//! CMC's PKI Requests and Responses in authenticated-data, under a shared secret: the round
//! trips, and each rule of RFC 10002 Sections 3.2 and 10 refused with its own error.
#![cfg(all(feature = "pbe", feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{HashOneShot, RNG};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, OID, OctetString, UTF8String, oid as new_oid};
use bouncycastle_pkix::cmc::{
    BodyPartID, BodyPartPath, CMCError, CMCUnsignedData, Identification, PKIDataBuilder,
    SenderNonce, SharedSecret, SharedSecretKeyWrap, SharedSecretRequest, SharedSecretResponse, oid,
};
use bouncycastle_pkix::cms::{
    AuthenticatedAttributes, AuthenticatedData, AuthenticatedDataBuilder, CMSError, ContentInfo,
    EncodedAttribute, RecipientInfo,
};
use bouncycastle_pkix::operator::Password;
use bouncycastle_pkix::operator::aes::AESKeyWrap;
use bouncycastle_pkix::operator::mac::{
    DEFAULT_MAX_ITERATIONS, HMACInputVerifierProvider, HMACOutputCalculator, ID_HMAC_WITH_SHA1,
    ID_HMAC_WITH_SHA256, MACCalculator, OutputMACCalculator,
};
use bouncycastle_pkix::operator::pbe::{PBKDF2KeyUnwrapper, PasswordKeyWrapper};
use bouncycastle_pkix::x509::AlgorithmIdentifier;
use bouncycastle_rng::DefaultRNG;

use cmc_cms_common::{Key, der, in_segments, pki_data, pki_response};

const IDENTIFIER: &str = "client-17 \u{e9}";
/// 14 octets or more, which the `fips` feature asks of a secret that makes a message.
const SECRET: &[u8] = b"a shared secret of the client";
const ITERATIONS: u32 = 1000;

fn secret() -> SharedSecret<'static> {
    SharedSecret::new(IDENTIFIER, SECRET).unwrap()
}

/// A request whose Identification control is `identifier`, if there is one.
fn request(identifier: Option<&str>) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    if let Some(identifier) = identifier {
        builder.add_control(&Identification(UTF8String::new(identifier))).unwrap();
    }
    let pkcs10 = Key::new().pkcs10(None);
    let pkcs10 = bouncycastle_pkix::pkcs::CertificationRequest::from_der(&pkcs10).unwrap();
    builder.add_certification_request(&pkcs10).unwrap();
    builder.finish().unwrap().to_vec()
}

/// `content` in an authenticated-data with a recipient for each of `wrappers`.
fn message<W: PasswordKeyWrapper>(
    content: &[u8],
    content_type: OID<'static>,
    wrappers: &[&W],
) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
        .with_content_type(content_type);
    for wrapper in wrappers {
        builder.add_password_recipient(*wrapper, &mut rng).unwrap();
    }
    builder.finish(content).unwrap()
}

/// [`message`] for the one recipient that has `secret`, by `id-alg-PWRI-KEK`.
fn for_secret(content: &[u8], content_type: OID<'static>, secret: &SharedSecret<'_>) -> Vec<u8> {
    let mut parameters = [0u8; 64];
    let wrapper =
        secret.pwri_kek_key_wrapper::<SHA256, 32>(&[7; 16], ITERATIONS, &mut parameters).unwrap();
    message(content, content_type, &[&wrapper])
}

fn read<'a>(message: &'a [u8], scratch: &'a mut Vec<u8>) -> AuthenticatedData<'a> {
    ContentInfo::from_ber_vec_backed(message, scratch).unwrap().authenticated_data().unwrap()
}

fn verify_request(message: &[u8], secret: &SharedSecret<'_>) -> Result<Vec<u8>, CMCError> {
    let mut scratch = Vec::new();
    let verified = SharedSecretRequest::verify(&read(message, &mut scratch), secret)?;
    verified.pki_data()?;
    Ok(verified.content().to_vec())
}

fn verify_response(message: &[u8], secret: &SharedSecret<'_>) -> Result<Vec<u8>, CMCError> {
    let mut scratch = Vec::new();
    let verified = SharedSecretResponse::verify(&read(message, &mut scratch), secret)?;
    verified.pki_response()?;
    Ok(verified.content().to_vec())
}

/// The server reads the identifier, finds the secret and verifies, for each key wrap and in BER.
#[test]
fn a_request_and_a_response() {
    let content = request(Some(IDENTIFIER));
    let mut rng = DefaultRNG::default();
    let mut salt = [0u8; 16];
    rng.next_bytes_out(&mut salt).unwrap();
    let (mut first, mut second) = ([0u8; 64], [0u8; 64]);
    let secret = secret();
    assert_eq!(secret.identifier(), IDENTIFIER);
    let aes = secret.aes_key_wrapper::<SHA512, 16>(&salt, ITERATIONS, &mut first).unwrap();
    let pwri = secret.pwri_kek_key_wrapper::<SHA256, 32>(&salt, ITERATIONS, &mut second).unwrap();
    for message in [
        message(&content, oid::ID_CCT_PKI_DATA, &[&aes]),
        message(&content, oid::ID_CCT_PKI_DATA, &[&pwri]),
    ] {
        for message in [in_segments(&message, &content), message] {
            let mut scratch = Vec::new();
            let data = read(&message, &mut scratch);
            let claimed = SharedSecretRequest::unauthenticated_identification(&data).unwrap();
            assert_eq!(claimed, Some(Identification(UTF8String::new(IDENTIFIER))));
            assert_eq!(verify_request(&message, &secret), Ok(content.clone()));
            assert_eq!(verify_response(&message, &secret), Err(CMCError::ContentType));
        }
    }

    let answer = for_secret(&pki_response(), oid::ID_CCT_PKI_RESPONSE, &secret);
    assert_eq!(verify_response(&answer, &secret), Ok(pki_response()));
    assert_eq!(verify_request(&answer, &secret), Err(CMCError::ContentType));
    let mut scratch = Vec::new();
    let claimed = SharedSecretRequest::unauthenticated_identification(&read(&answer, &mut scratch));
    assert_eq!(claimed, Err(CMCError::ContentType));
}

/// The password is the identifier in UTF-8 and then the secret, and no other arrangement.
#[test]
fn the_key_is_derived_from_the_identifier_and_the_secret() {
    let content = request(None);
    let made = for_secret(&content, oid::ID_CCT_PKI_DATA, &secret());
    let mut scratch = Vec::new();
    let data = read(&made, &mut scratch);
    let recipient = data.password_recipients().next().unwrap().unwrap();
    let verify = |password: &[u8]| {
        let password = Password::from_bytes(password).unwrap();
        data.verify(&recipient, &PBKDF2KeyUnwrapper::new(&password)).map(<[u8]>::to_vec)
    };
    assert_eq!(verify(&[IDENTIFIER.as_bytes(), SECRET].concat()), Ok(content));
    assert!(verify(&[SECRET, IDENTIFIER.as_bytes()].concat()).is_err());
    assert!(verify(SECRET).is_err());
}

#[test]
fn a_wrong_secret_or_a_changed_message_is_refused() {
    let [content, other] = [[0x11; 16], [0x22; 16]].map(|nonce| {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_control(&SenderNonce(OctetString::new(&nonce))).unwrap();
        builder.finish().unwrap().to_vec()
    });
    let message = for_secret(&content, oid::ID_CCT_PKI_DATA, &secret());
    for wrong in [
        SharedSecret::new(IDENTIFIER, b"another shared secret").unwrap(),
        SharedSecret::new("client-18", SECRET).unwrap(),
        SharedSecret::new("", SECRET).unwrap(),
    ] {
        assert_eq!(verify_request(&message, &wrong), Err(CMCError::SharedSecretRefused));
    }

    let at = message.windows(content.len()).position(|w| w == content).unwrap();
    let mut swapped = message.clone();
    swapped[at..at + other.len()].copy_from_slice(&other);
    assert_eq!(verify_request(&swapped, &secret()), Err(CMCError::SharedSecretRefused));
    // The last octet is the MAC's.
    let mut changed = message.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(verify_request(&changed, &secret()), Err(CMCError::SharedSecretRefused));
}

/// A wrong secret is one error, in a request and a response and under each key wrap, whatever the
/// wrong key makes of the wrapped one. What is found without the secret keeps its own.
#[test]
fn a_wrong_secret_has_one_error() {
    let (request, response) = (request(None), pki_response());
    let mut parameters = [0u8; 64];
    let secret = secret();
    let aes = secret.aes_key_wrapper::<SHA256, 16>(&[7; 16], ITERATIONS, &mut parameters).unwrap();
    let requests = [
        for_secret(&request, oid::ID_CCT_PKI_DATA, &secret),
        message(&request, oid::ID_CCT_PKI_DATA, &[&aes]),
    ];
    let answer = for_secret(&response, oid::ID_CCT_PKI_RESPONSE, &secret);
    for i in 0..100u8 {
        let wrong = [&[i][..], SECRET].concat();
        let wrong = SharedSecret::new(IDENTIFIER, &wrong).unwrap();
        for message in &requests {
            assert_eq!(verify_request(message, &wrong), Err(CMCError::SharedSecretRefused));
        }
        assert_eq!(verify_response(&answer, &wrong), Err(CMCError::SharedSecretRefused));
    }
    let refused = verify_request(&requests[0], &secret.with_max_iterations(1));
    assert_eq!(refused, Err(CMCError::TooManyIterations));
    let said = CMCError::SharedSecretRefused.to_string();
    assert_eq!(said, "the shared secret is another, or the message was changed");
}

/// Two identifiers and secrets that make one password are told apart by the control, and a
/// request without the control is verified by the secret alone.
#[test]
fn the_identifier_is_the_secrets() {
    let (longer, shorter) = (
        SharedSecret::new("client-1", b"7 and then the secret").unwrap(),
        SharedSecret::new("client-17", b" and then the secret").unwrap(),
    );
    let with = request(Some("client-17"));
    let message = for_secret(&with, oid::ID_CCT_PKI_DATA, &shorter);
    assert_eq!(verify_request(&message, &shorter), Ok(with));
    assert_eq!(verify_request(&message, &longer), Err(CMCError::IdentificationMismatch));

    let without = request(None);
    let message = for_secret(&without, oid::ID_CCT_PKI_DATA, &shorter);
    let mut scratch = Vec::new();
    let data = read(&message, &mut scratch);
    assert_eq!(SharedSecretRequest::unauthenticated_identification(&data), Ok(None));
    assert_eq!(verify_request(&message, &shorter), Ok(without));
}

/// Of a message that fails both checks the MAC's refusal is given: what an unauthenticated control
/// says is not looked at.
#[test]
fn the_mac_is_checked_before_the_identifier() {
    let with = request(Some("client-17"));
    let secret = SharedSecret::new("client-1", b"7 and then the secret").unwrap();
    let mut message = for_secret(&with, oid::ID_CCT_PKI_DATA, &secret);
    assert_eq!(verify_request(&message, &secret), Err(CMCError::IdentificationMismatch));
    *message.last_mut().unwrap() ^= 1;
    assert_eq!(verify_request(&message, &secret), Err(CMCError::SharedSecretRefused));
}

/// RFC 10002 Section 10: whoever else has the MAC key could have made the message. Section 3.2:
/// the recipient is a password recipient.
#[test]
fn the_one_recipient_has_the_secret() {
    let content = request(Some(IDENTIFIER));
    let (mut first, mut second) = ([0u8; 64], [0u8; 64]);
    let (mine, other) = (secret(), SharedSecret::new("other", b"somebody else's secret").unwrap());
    let mine = mine.aes_key_wrapper::<SHA256, 16>(&[1; 16], ITERATIONS, &mut first).unwrap();
    let other = other.aes_key_wrapper::<SHA256, 16>(&[2; 16], ITERATIONS, &mut second).unwrap();
    let two = message(&content, oid::ID_CCT_PKI_DATA, &[&mine, &other]);
    assert_eq!(verify_request(&two, &secret()), Err(CMCError::RecipientCount));

    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
        .with_content_type(oid::ID_CCT_PKI_DATA);
    let kek = bouncycastle_core::key_material::KeyMaterial::<16>::from_rng_as_type(
        &mut rng,
        16,
        bouncycastle_core::key_material::KeyType::SymmetricCipherKey,
    )
    .unwrap();
    let kek = AESKeyWrap::<16>::from_key_material(&kek).unwrap();
    builder.add_kek_recipient(b"kek", &kek, &mut rng).unwrap();
    let kek = builder.finish(&content).unwrap();
    assert_eq!(verify_request(&kek, &secret()), Err(CMCError::RecipientNotPassword));
}

/// The iterations are the sender's choice, and the reader bounds them before the work.
#[test]
fn the_iterations_are_bounded() {
    let content = request(None);
    let message = for_secret(&content, oid::ID_CCT_PKI_DATA, &secret());
    let bounded = |max| verify_request(&message, &secret().with_max_iterations(max));
    assert_eq!(bounded(ITERATIONS), Ok(content.clone()));
    assert_eq!(bounded(ITERATIONS - 1), Err(CMCError::TooManyIterations));
    let response = pki_response();
    let message = for_secret(&response, oid::ID_CCT_PKI_RESPONSE, &secret());
    let refused = verify_response(&message, &secret().with_max_iterations(ITERATIONS - 1));
    assert_eq!(refused, Err(CMCError::TooManyIterations));
}

/// The limit there is unless another is set, at it and over it. The message is made under fewer
/// iterations and its count changed, so at the limit the key is derived and is another.
#[test]
fn the_default_limit_of_the_iterations() {
    let made_under: u32 = 0x01_0203;
    let mut parameters = [0u8; 64];
    let secret = secret();
    let wrapper =
        secret.aes_key_wrapper::<SHA256, 16>(&[7; 16], made_under, &mut parameters).unwrap();
    let message = message(&request(None), oid::ID_CCT_PKI_DATA, &[&wrapper]);
    let count = [0x02, 0x03, 0x01, 0x02, 0x03];
    let at = message.windows(count.len()).position(|w| w == count).unwrap() + 2;
    let with_count = |count: u32| {
        let mut message = message.clone();
        message[at..at + 3].copy_from_slice(&count.to_be_bytes()[1..]);
        verify_request(&message, &secret)
    };
    assert_eq!(DEFAULT_MAX_ITERATIONS, 1_000_000);
    let at_it = with_count(DEFAULT_MAX_ITERATIONS);
    assert_eq!(at_it, Err(CMCError::SharedSecretRefused));
    assert_eq!(with_count(DEFAULT_MAX_ITERATIONS + 1), Err(CMCError::TooManyIterations));
}

/// HMAC with SHA-1, which no calculator of the library's makes and its builder refuses: it is
/// given as HMAC with SHA-256, and [`as_sha1`] renames it in what is authenticated and, by the
/// caller, in the message.
struct HMACSHA1Calculator {
    key: [u8; 20],
    data: Vec<u8>,
}

impl MACCalculator<'static> for HMACSHA1Calculator {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        let hmac = HMACOutputCalculator::<SHA256>::new(&mut DefaultRNG::default()).unwrap();
        hmac.algorithm_identifier()
    }

    fn max_mac_len(&self) -> usize {
        20
    }

    fn do_update(&mut self, data: &[u8]) {
        self.data.extend(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        // RFC 2104 Section 2: H(K XOR opad, H(K XOR ipad, text)).
        let pad = |octet: u8| -> Vec<u8> {
            (0..64).map(|i| self.key.get(i).copied().unwrap_or(0) ^ octet).collect()
        };
        let inner = SHA1::hash(&[pad(0x36), as_sha1(&self.data)].concat());
        let mac = SHA1::hash(&[pad(0x5C), inner.to_vec()].concat());
        out[..20].copy_from_slice(&mac);
        Ok(20)
    }
}

impl OutputMACCalculator<'static> for HMACSHA1Calculator {
    fn key(&self) -> &[u8] {
        &self.key
    }

    fn digest_algorithm(&self) -> OID<'static> {
        new_oid!("2.16.840.1.101.3.4.2.1")
    }
}

/// `octets` with every hmacWithSHA256 made hmacWithSHA1, whose identifiers differ in their last
/// octet.
fn as_sha1(octets: &[u8]) -> Vec<u8> {
    let (sha256, mut out) = (der(&ID_HMAC_WITH_SHA256), octets.to_vec());
    for at in 0..out.len().saturating_sub(sha256.len() - 1) {
        if out[at..].starts_with(&sha256) {
            out[at..at + sha256.len()].copy_from_slice(&der(&ID_HMAC_WITH_SHA1));
        }
    }
    out
}

/// A provider of the caller's choice is the one that is asked, for a request and for a response.
#[test]
fn the_provider_is_the_callers() {
    let secret = secret();
    let mut rng = DefaultRNG::default();
    let made = |content: &[u8], content_type: OID<'static>, rng: &mut DefaultRNG| {
        let calculator = HMACSHA1Calculator { key: [0x3C; 20], data: Vec::new() };
        let mut parameters = [0u8; 64];
        // PBKDF2's own HMAC is another, for the renaming to leave it.
        let wrapper = secret
            .pwri_kek_key_wrapper::<SHA512, 32>(&[7; 16], ITERATIONS, &mut parameters)
            .unwrap();
        let mut scratch = Vec::new();
        let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
            .with_content_type(content_type);
        builder.add_password_recipient(&wrapper, rng).unwrap();
        as_sha1(&builder.finish(content).unwrap())
    };
    let allowing = HMACInputVerifierProvider::new().allow_hmac_with_sha1();
    let refused = || CMCError::CMS(CMSError::PKIX(PKIXError::AlgorithmMismatch));

    let content = request(None);
    let message = made(&content, oid::ID_CCT_PKI_DATA, &mut rng);
    assert_eq!(verify_request(&message, &secret), Err(refused()));
    let mut scratch = Vec::new();
    let data = read(&message, &mut scratch);
    let verified = SharedSecretRequest::verify_with(&data, &secret, &allowing).unwrap();
    assert_eq!(verified.content(), content);

    let content = pki_response();
    let message = made(&content, oid::ID_CCT_PKI_RESPONSE, &mut rng);
    assert_eq!(verify_response(&message, &secret), Err(refused()));
    let mut scratch = Vec::new();
    let data = read(&message, &mut scratch);
    let verified = SharedSecretResponse::verify_with(&data, &secret, &allowing).unwrap();
    assert_eq!(verified.content(), content);
}

#[test]
fn a_secret_of_no_octets_or_too_many() {
    assert!(matches!(SharedSecret::new("client", b""), Err(CMCError::InvalidForCreation(_))));
    assert!(SharedSecret::new("client", &[1; 122]).is_ok());
    assert!(SharedSecret::new("", &[1; 128]).is_ok());
    let long = "i".repeat(129);
    for (identifier, secret) in [("client", &[1u8; 123][..]), ("", &[1; 129]), (&long, &[1])] {
        let refused = SharedSecret::new(identifier, secret).err();
        assert!(matches!(refused, Some(CMCError::InvalidForCreation(_))), "{refused:?}");
    }
}

#[test]
fn unsigned_data_is_read() {
    let path = [BodyPartID(3)];
    let data = CMCUnsignedData {
        body_part_path: BodyPartPath::from_slice(&path),
        identifier: new_oid!("1.3.6.1.4.1.22554.999.1"),
        content: Any::from_der(&[0x04, 0x01, 0x05]).unwrap(),
    };
    let value = data.encode().unwrap();
    let attribute = [
        EncodedAttribute::new(new_oid!("1.3.6.1.4.1.22554.999.2"), &[0x05, 0x00]),
        EncodedAttribute::new(oid::ID_AA_CMC_UNSIGNED_DATA, &value),
    ];
    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut parameters = [0u8; 64];
    let secret = secret();
    let wrapper =
        secret.aes_key_wrapper::<SHA256, 16>(&[1; 16], ITERATIONS, &mut parameters).unwrap();
    let mut scratch = Vec::new();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
        .with_content_type(oid::ID_CCT_PKI_DATA)
        .with_attributes(AuthenticatedAttributes::new().with_unauthenticated(&attribute));
    builder.add_password_recipient(&wrapper, &mut rng).unwrap();
    let message = builder.finish(&request(None)).unwrap();
    assert!(verify_request(&message, &secret).is_ok());
    let mut scratch = Vec::new();
    let read_back: Result<Vec<_>, _> =
        CMCUnsignedData::in_authenticated_data(&read(&message, &mut scratch)).unwrap().collect();
    assert_eq!(read_back, Ok(vec![data]));
    let plain = for_secret(&request(None), oid::ID_CCT_PKI_DATA, &secret);
    let mut scratch = Vec::new();
    let none = CMCUnsignedData::in_authenticated_data(&read(&plain, &mut scratch)).unwrap().count();
    assert_eq!(none, 0);
}

/// Neither the secret nor a message is shown.
#[test]
fn debug_shows_lengths() {
    assert_eq!(format!("{:?} {:#?}", secret(), secret()), "SharedSecret SharedSecret");
    let content = request(None);
    let message = for_secret(&content, oid::ID_CCT_PKI_DATA, &secret());
    let mut scratch = Vec::new();
    let verified = SharedSecretRequest::verify(&read(&message, &mut scratch), &secret()).unwrap();
    let shown = format!("SharedSecretRequest(<{} octets>)", content.len());
    assert_eq!(format!("{verified:?}"), shown);
    let content = pki_response();
    let message = for_secret(&content, oid::ID_CCT_PKI_RESPONSE, &secret());
    let mut scratch = Vec::new();
    let verified = SharedSecretResponse::verify(&read(&message, &mut scratch), &secret()).unwrap();
    let shown = format!("SharedSecretResponse(<{} octets>)", content.len());
    assert_eq!(format!("{verified:?}"), shown);
}

/// An empty request is one.
#[test]
fn an_empty_request() {
    let content = pki_data(&[], &[]);
    let message = for_secret(&content, oid::ID_CCT_PKI_DATA, &secret());
    assert_eq!(verify_request(&message, &secret()), Ok(content));
}

/// A message made in one call is the one the builder makes, under each key wrap.
#[test]
fn a_message_protected_in_one_call() {
    use SharedSecretKeyWrap::{AES, PWRI_KEK};
    let (request, response, secret) = (request(Some(IDENTIFIER)), pki_response(), secret());
    let mut rng = DefaultRNG::default();
    let mut salts = Vec::new();
    for (key_wrap, algorithm) in
        [(AES, "2.16.840.1.101.3.4.1.45"), (PWRI_KEK, "1.2.840.113549.1.9.16.3.9")]
    {
        let (mut first, mut second) = (vec![0; 4096], vec![0; 4096]);
        let a = secret.protect_pki_data_out(&request, key_wrap, ITERATIONS, &mut rng, &mut first);
        let b =
            secret.protect_pki_response_out(&response, key_wrap, ITERATIONS, &mut rng, &mut second);
        first.truncate(a.unwrap());
        second.truncate(b.unwrap());
        let requests = [
            first.clone(),
            secret.protect_pki_data(&request, key_wrap, ITERATIONS, &mut rng).unwrap(),
        ];
        let responses = [
            second,
            secret.protect_pki_response(&response, key_wrap, ITERATIONS, &mut rng).unwrap(),
        ];
        for message in &requests {
            assert_eq!(verify_request(message, &secret), Ok(request.clone()));
            let fewer = SharedSecret::new(IDENTIFIER, SECRET).unwrap();
            let fewer = fewer.with_max_iterations(ITERATIONS - 1);
            assert_eq!(verify_request(message, &fewer), Err(CMCError::TooManyIterations));
        }
        for message in &responses {
            assert_eq!(verify_response(message, &secret), Ok(response.clone()));
        }
        for message in requests.iter().chain(&responses) {
            let mut scratch = Vec::new();
            let data = read(message, &mut scratch);
            let recipients: Vec<_> = data.recipients().map(Result::unwrap).collect();
            let [RecipientInfo::Password(recipient)] = &recipients[..] else { panic!() };
            assert_eq!(recipient.key_encryption_algorithm.algorithm.to_string(), algorithm);
            // The cipher in the parameters of id-alg-PWRI-KEK, id-aes256-CBC.
            let cbc = [0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42];
            let encoded = der(&recipient.key_encryption_algorithm);
            assert_eq!(encoded.windows(11).any(|w| w == cbc), key_wrap == PWRI_KEK);
            let kdf = der(recipient.key_derivation_algorithm.as_ref().unwrap());
            let at = kdf.windows(2).position(|w| w == [0x04, 16]).unwrap() + 2;
            salts.push(kdf[at..at + 16].to_vec());
        }

        // As long as it is and no longer.
        let mut exact = vec![0; first.len()];
        let len = exact.len();
        let made =
            secret.protect_pki_data_out(&request, key_wrap, ITERATIONS, &mut rng, &mut exact);
        assert_eq!(made, Ok(len));
        let short = secret.protect_pki_data_out(
            &request,
            key_wrap,
            ITERATIONS,
            &mut rng,
            &mut exact[..len - 1],
        );
        assert!(short.is_err());

        // Neither of the two for the other, an identifier of another, and no iterations.
        let refused = secret.protect_pki_data(&response, key_wrap, ITERATIONS, &mut rng);
        assert!(matches!(refused, Err(CMCError::ASN1(_))));
        let refused = secret.protect_pki_response(&request, key_wrap, ITERATIONS, &mut rng);
        assert!(matches!(refused, Err(CMCError::ASN1(_))));
        let refused =
            secret.protect_pki_response_out(&request, key_wrap, ITERATIONS, &mut rng, &mut exact);
        assert!(matches!(refused, Err(CMCError::ASN1(_))));
        let other = SharedSecret::new("client-18", SECRET).unwrap();
        let mismatch = Err(CMCError::IdentificationMismatch);
        assert_eq!(
            other.protect_pki_data_out(&request, key_wrap, ITERATIONS, &mut rng, &mut exact),
            mismatch
        );
        let refused = other.protect_pki_data(&request, key_wrap, ITERATIONS, &mut rng);
        assert_eq!(refused, Err(CMCError::IdentificationMismatch));
        let too_few = PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations");
        let too_few = Err(CMCError::CMS(CMSError::PKIX(too_few)));
        assert_eq!(secret.protect_pki_data(&request, key_wrap, 0, &mut rng), too_few);
    }
    salts.sort();
    salts.dedup();
    assert_eq!(salts.len(), 8);
}

/// An RNG whose draw numbered `bad` from 0 fails or, if `short`, gives one octet fewer.
struct BadDraw {
    bad: usize,
    short: bool,
    draws: usize,
    rng: DefaultRNG,
}

impl RNG for BadDraw {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        unimplemented!()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        let draw = self.draws;
        self.draws += 1;
        match (draw == self.bad, self.short) {
            (false, _) => self.rng.next_bytes_out(out),
            (true, false) => Err(RNGError::ReseedRequired),
            (true, true) => {
                let len = out.len() - 1;
                self.rng.next_bytes_out(&mut out[..len])
            }
        }
    }

    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        unimplemented!()
    }

    fn security_strength(&self) -> SecurityStrength {
        self.rng.security_strength()
    }
}

/// No message is made with a salt, a MAC key, a padding or an IV that the RNG did not give, and
/// whatever the error is nothing is left in `out`.
#[test]
fn a_draw_that_fails_makes_no_message() {
    let (request, response, secret) = (request(Some(IDENTIFIER)), pki_response(), secret());
    // The salt and the MAC key, and for the PWRI-KEK wrap its padding and its IV.
    for (key_wrap, draws) in [(SharedSecretKeyWrap::AES, 2), (SharedSecretKeyWrap::PWRI_KEK, 4)] {
        for (bad, short) in (0..=draws).flat_map(|bad| [(bad, false), (bad, true)]) {
            let rng = || BadDraw { bad, short, draws: 0, rng: DefaultRNG::default() };
            let (mut first, mut second) = ([0xA5; 2048], [0xA5; 2048]);
            let made = [
                secret
                    .protect_pki_data_out(&request, key_wrap, ITERATIONS, &mut rng(), &mut first)
                    .map(|_| ()),
                secret
                    .protect_pki_response_out(
                        &response,
                        key_wrap,
                        ITERATIONS,
                        &mut rng(),
                        &mut second,
                    )
                    .map(|_| ()),
                secret.protect_pki_data(&request, key_wrap, ITERATIONS, &mut rng()).map(|_| ()),
                secret
                    .protect_pki_response(&response, key_wrap, ITERATIONS, &mut rng())
                    .map(|_| ()),
            ];
            if bad == draws {
                assert!(made.iter().all(Result::is_ok), "{made:?}");
                continue;
            }
            for made in made {
                let Err(CMCError::RNG(e)) = made else { panic!("{bad} {short}: {made:?}") };
                // A key's draw has a text for the RNG's error.
                assert!(short || bad == 1 || e == RNGError::ReseedRequired, "{bad}: {e:?}");
            }
            assert!(first.iter().chain(&second).all(|octet| *octet == 0), "{bad} {short}");
        }
    }

    // Nor is anything for content that is not the message's, or that names another.
    let mut rng = DefaultRNG::default();
    let other = SharedSecret::new("client-18", SECRET).unwrap();
    let wrap = SharedSecretKeyWrap::AES;
    for (secret, content) in [(&secret, &response), (&other, &request)] {
        let mut out = [0xA5; 64];
        assert!(
            secret.protect_pki_data_out(content, wrap, ITERATIONS, &mut rng, &mut out).is_err()
        );
        assert_eq!(out, [0; 64]);
    }
    let mut out = [0xA5; 64];
    assert!(
        secret.protect_pki_response_out(&request, wrap, ITERATIONS, &mut rng, &mut out).is_err()
    );
    assert_eq!(out, [0; 64]);
}
