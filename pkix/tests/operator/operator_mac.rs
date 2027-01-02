//! The password-keyed MAC operators: known answers computed with Python's `hashlib` and
//! `hmac`, the identifiers they write, and what the verifier provider refuses.
#![cfg(feature = "mac")]

use bouncycastle_core::errors::MACError;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, OctetString, encode_to_slice};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA1, ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA256, ID_PASSWORD_BASED_MAC,
    ID_PBKDF2, ID_PBMAC1, MACCalculator, MACHash, MACVerifierProvider, MIN_ITERATIONS,
    MIN_PBMAC1_KEY_LEN, PBKDF2_params, PBKDF2AlgorithmIdentifier, PBKDF2Salt, PBMAC1_params,
    PBMAC1Calculator, PBMParameter, PasswordBasedMACCalculator, PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::oid::{ID_SHA3_512, ID_SHA256};
use bouncycastle_pkix::operator::{ContentVerifier, Password};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};

const PASSWORD: &[u8] = b"shared secret, out of band";
const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const MESSAGE: &[u8] = b"the protected part";

fn password() -> Password {
    Password::from_bytes(PASSWORD).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn finish<'s>(mut calculator: impl MACCalculator<'s>) -> Vec<u8> {
    let mut mac = vec![0xFF; calculator.max_mac_len()];
    // In two pieces, to show the update accumulates.
    calculator.do_update(&MESSAGE[..5]);
    calculator.do_update(&MESSAGE[5..]);
    let len = calculator.do_final_out(&mut mac).unwrap();
    mac.truncate(len);
    mac
}

fn password_based<H: MACHash>(iterations: u32) -> Vec<u8> {
    let mut scratch = [0u8; 128];
    finish(
        PasswordBasedMACCalculator::<H>::new(&password(), &SALT, iterations, &mut scratch).unwrap(),
    )
}

fn pbmac1<H: MACHash>(iterations: u32) -> Vec<u8> {
    let mut scratch = [0u8; 128];
    finish(PBMAC1Calculator::<H>::new(&password(), &SALT, iterations, &mut scratch).unwrap())
}

/// `k = pw || salt`, hashed 1000 times, keys HMAC (RFC 9810 Section 5.1.3.1).
#[test]
fn password_based_mac_known_answers() {
    assert_eq!(
        password_based::<SHA256>(1000),
        hex("2ff2dadada46e78daf4d93dee3f0eedec0aed1f2acdc39ad4a38cff0b3939e27")
    );
    assert_eq!(
        password_based::<SHA512>(1000),
        hex(concat!(
            "05ab7efeff9264d37e27bd0bf72bf2f503035c7b2efb6df9c40a9c5cb1902551",
            "a7a3c5c942c9934252686baeec182823af91b626eba8a7e8023bf65803d7fcf1"
        ))
    );
    assert_eq!(
        password_based::<SHA3_512>(1000),
        hex(concat!(
            "4e522ba79bf9aeff55f6b8d7226785b0589f2535343a07bf3f55a0dceb038d51",
            "d5bf68f2e0244a0296d756d4810fba26f1ded469e23963cca3b51d94bfc3085c"
        ))
    );
}

/// PBKDF2 over HMAC, to one hash output, keys HMAC (RFC 8018 Section 7.1).
#[test]
fn pbmac1_known_answers() {
    assert_eq!(
        pbmac1::<SHA256>(1000),
        hex("f5ebd54d11d29ef3cd74e395c7d4b507d96d29ac14959ec487ed0f0dbc228e19")
    );
    assert_eq!(
        pbmac1::<SHA512>(1000),
        hex(concat!(
            "083452c60bb147739eff467a7da2e80e74985aef8001eea19976002a09d19cad",
            "3119014fca05750fc0b56517cbb69476f3f76fba9aeb6be4bb123f3d8fb42eb2"
        ))
    );
    assert_eq!(
        pbmac1::<SHA3_512>(1000),
        hex(concat!(
            "e3b6ac17cbdb36240d31abcf1c843759052b5e5fee824e0625d3258640be8e30",
            "fc6dacd6cdd0d1644903f6fd2e317d2495bab7218bb8a27d39a69d9fed0ce020"
        ))
    );
}

/// Over SHA3-512 each calculator names the hash and HMAC over it, without parameters (RFC
/// 9688 Section 4: "the parameters field MUST be absent, not NULL but absent"), and the
/// provider verifies what it wrote, and the same with NULL parameters.
#[test]
fn sha3_512_is_named_and_verified() {
    let password = password();
    let provider = PasswordMACVerifierProvider::new(&password);
    let failed = Err(PKIXError::MAC(MACError::VerificationFailed));

    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA3_512>::new(&password, &SALT, 1000, &mut scratch).unwrap();
    let algorithm = pbm.algorithm_identifier();
    let mut p = parameters(&algorithm).decode_as::<PBMParameter<'_>>(&Config::DER).unwrap();
    assert_eq!(p.owf, AlgorithmIdentifier::new(ID_SHA3_512));
    assert_eq!(p.mac, AlgorithmIdentifier::new(ID_HMAC_WITH_SHA3_512));
    let mac = finish(pbm);
    assert_eq!(mac.len(), 64);
    assert_eq!(verify(&provider, &algorithm, MESSAGE, &mac), Ok(()));
    assert_eq!(verify(&provider, &algorithm, b"another message", &mac), failed);
    p.mac = null(ID_HMAC_WITH_SHA3_512);
    let mut scratch = [0u8; 128];
    let with_null = identifier(ID_PASSWORD_BASED_MAC, &p, &mut scratch);
    assert_eq!(verify(&provider, &with_null, MESSAGE, &mac), Ok(()));

    let mut scratch = [0u8; 128];
    let pbmac1 = PBMAC1Calculator::<SHA3_512>::new(&password, &SALT, 1000, &mut scratch).unwrap();
    let algorithm = pbmac1.algorithm_identifier();
    let mut p = parameters(&algorithm).decode_as::<PBMAC1_params<'_>>(&Config::DER).unwrap();
    let kdf = &p.key_derivation_func.parameters;
    assert_eq!(kdf.key_length, Some(64));
    assert_eq!(kdf.prf, Some(AlgorithmIdentifier::new(ID_HMAC_WITH_SHA3_512)));
    assert_eq!(p.message_auth_scheme, AlgorithmIdentifier::new(ID_HMAC_WITH_SHA3_512));
    let mac = finish(pbmac1);
    assert_eq!(mac.len(), 64);
    assert_eq!(verify(&provider, &algorithm, MESSAGE, &mac), Ok(()));
    // What other implementations write, NULL in both places, verifies too.
    p.key_derivation_func.parameters.prf = Some(null(ID_HMAC_WITH_SHA3_512));
    p.message_auth_scheme = null(ID_HMAC_WITH_SHA3_512);
    let mut scratch = [0u8; 160];
    let with_null = identifier(ID_PBMAC1, &p, &mut scratch);
    assert_eq!(verify(&provider, &with_null, MESSAGE, &mac), Ok(()));
    assert_eq!(verify(&provider, &algorithm, b"another message", &mac), failed);
}

fn parameters<'a>(algorithm: &AlgorithmIdentifier<'a>) -> bouncycastle_pkix::asn1::Any<'a> {
    match &algorithm.parameters {
        Some(AlgorithmParameters::Unknown(any)) => any.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn password_based_mac_identifier() {
    let mut scratch = [0u8; 128];
    let calculator =
        PasswordBasedMACCalculator::<SHA256>::new(&password(), &SALT, 1000, &mut scratch).unwrap();
    let algorithm = calculator.algorithm_identifier();
    assert_eq!(algorithm.algorithm, ID_PASSWORD_BASED_MAC);
    let p = parameters(&algorithm).decode_as::<PBMParameter<'_>>(&Config::DER).unwrap();
    assert_eq!(p.salt.as_bytes(), SALT);
    assert_eq!(p.owf, AlgorithmIdentifier::new(ID_SHA256));
    assert_eq!(p.iteration_count, 1000);
    assert_eq!(p.mac.algorithm, ID_HMAC_WITH_SHA256);
    // RFC 4231 Section 3.1: the parameters "SHOULD be present but have type NULL".
    assert!(matches!(p.mac.parameters, Some(AlgorithmParameters::Null(_))));
}

#[test]
fn pbmac1_identifier() {
    let mut scratch = [0u8; 128];
    let iterations = 1000;
    let calculator =
        PBMAC1Calculator::<SHA256>::new(&password(), &SALT, iterations, &mut scratch).unwrap();
    let algorithm = calculator.algorithm_identifier();
    assert_eq!(algorithm.algorithm, ID_PBMAC1);
    let p = parameters(&algorithm).decode_as::<PBMAC1_params<'_>>(&Config::DER).unwrap();
    assert_eq!(p.key_derivation_func.algorithm, ID_PBKDF2);
    let kdf = &p.key_derivation_func.parameters;
    assert!(matches!(&kdf.salt, PBKDF2Salt::Specified(salt) if salt.as_bytes() == SALT));
    assert_eq!(kdf.iteration_count, 1000);
    assert_eq!(kdf.key_length, Some(32));
    assert_eq!(kdf.prf.as_ref().unwrap().algorithm, ID_HMAC_WITH_SHA256);
    assert_eq!(p.message_auth_scheme.algorithm, ID_HMAC_WITH_SHA256);
}

fn verify(
    provider: &impl MACVerifierProvider,
    algorithm: &AlgorithmIdentifier<'_>,
    message: &[u8],
    mac: &[u8],
) -> Result<(), PKIXError> {
    let mut verifier = provider.verifier(algorithm, mac)?;
    verifier.do_update(message);
    verifier.do_verify_final()
}

#[test]
fn the_provider_verifies_both_algorithms_and_refuses_what_differs() {
    let password = password();
    let provider = PasswordMACVerifierProvider::new(&password);
    let other = Password::from_bytes(b"another secret").unwrap();
    let failed = Err(PKIXError::MAC(MACError::VerificationFailed));

    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA512>::new(&password, &SALT, 1000, &mut scratch).unwrap();
    let pbm_alg = pbm.algorithm_identifier();
    let pbm_mac = finish(pbm);
    let mut scratch = [0u8; 128];
    let iterations = 1000;
    let pbmac1 =
        PBMAC1Calculator::<SHA256>::new(&password, &SALT, iterations, &mut scratch).unwrap();
    let pbmac1_alg = pbmac1.algorithm_identifier();
    let pbmac1_mac = finish(pbmac1);

    for (algorithm, mac) in [(&pbm_alg, &pbm_mac), (&pbmac1_alg, &pbmac1_mac)] {
        assert_eq!(verify(&provider, algorithm, MESSAGE, mac), Ok(()));
        assert_eq!(verify(&provider, algorithm, b"another message", mac), failed);
        assert_eq!(
            verify(&PasswordMACVerifierProvider::new(&other), algorithm, MESSAGE, mac),
            failed
        );
        // A truncated MAC, and one with a bit changed in its last octet.
        assert_eq!(verify(&provider, algorithm, MESSAGE, &mac[..mac.len() - 1]), failed);
        assert_eq!(verify(&provider, algorithm, MESSAGE, &[]), failed);
        let mut changed = mac.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(verify(&provider, algorithm, MESSAGE, &changed), failed);
        // More work than the verifier allows, and exactly as much.
        let capped = PasswordMACVerifierProvider::new(&password).with_max_iterations(999);
        assert_eq!(verify(&capped, algorithm, MESSAGE, mac), Err(PKIXError::NotAcceptedByPolicy));
        let capped = PasswordMACVerifierProvider::new(&password).with_max_iterations(1000);
        assert_eq!(verify(&capped, algorithm, MESSAGE, mac), Ok(()));
    }
    // The two MACs are not each other's.
    assert_eq!(verify(&provider, &pbm_alg, MESSAGE, &pbmac1_mac), failed);
}

fn identifier<'a>(
    algorithm: bouncycastle_pkix::asn1::OID<'static>,
    parameters: &impl bouncycastle_pkix::asn1::Encode,
    scratch: &'a mut [u8],
) -> AlgorithmIdentifier<'a> {
    let len = encode_to_slice(parameters, &mut *scratch).unwrap().len();
    let any = bouncycastle_pkix::asn1::Any::from_der(&scratch[..len]).unwrap();
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Unknown(any)) }
}

fn null(algorithm: bouncycastle_pkix::asn1::OID<'static>) -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier {
        algorithm,
        parameters: Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null)),
    }
}

fn refusal(algorithm: &AlgorithmIdentifier<'_>) -> PKIXError {
    let password = password();
    match PasswordMACVerifierProvider::new(&password).verifier(algorithm, &[]) {
        Ok(_) => panic!("served"),
        Err(e) => e,
    }
}

/// RFC 4211 Section 4.4: "The iterationCount MUST be a minimum of 100".
#[test]
fn too_few_iterations_are_refused_both_ways() {
    let mut scratch = [0u8; 128];
    let made = PasswordBasedMACCalculator::<SHA256>::new(
        &password(),
        &SALT,
        MIN_ITERATIONS - 1,
        &mut scratch,
    );
    assert!(matches!(made, Err(PKIXError::InvalidForCreation(_))));
    let mut scratch = [0u8; 128];
    assert!(
        PasswordBasedMACCalculator::<SHA256>::new(&password(), &SALT, MIN_ITERATIONS, &mut scratch)
            .is_ok()
    );

    let pbm = |iteration_count| PBMParameter {
        salt: OctetString::new(&SALT),
        owf: AlgorithmIdentifier::new(ID_SHA256),
        iteration_count,
        mac: null(ID_HMAC_WITH_SHA256),
    };
    let mut scratch = [0u8; 128];
    let low = identifier(ID_PASSWORD_BASED_MAC, &pbm(MIN_ITERATIONS - 1), &mut scratch);
    assert_eq!(refusal(&low), PKIXError::NotAcceptedByPolicy);
    let mut scratch = [0u8; 128];
    let least = identifier(ID_PASSWORD_BASED_MAC, &pbm(MIN_ITERATIONS), &mut scratch);
    let password = password();
    assert!(PasswordMACVerifierProvider::new(&password).verifier(&least, &[]).is_ok());
}

#[test]
fn algorithms_not_served_are_a_mismatch() {
    let sha1 = bouncycastle_pkix::operator::oid::ID_SHA1;
    let hmac_sha1 = bouncycastle_pkix::asn1::oid!("1.3.6.1.5.5.8.1.2");
    // Another algorithm altogether, and no parameters.
    assert_eq!(refusal(&null(ID_HMAC_WITH_SHA256)), PKIXError::AlgorithmMismatch);
    assert_eq!(
        refusal(&AlgorithmIdentifier::new(ID_PASSWORD_BASED_MAC)),
        PKIXError::AlgorithmMismatch
    );
    assert_eq!(refusal(&AlgorithmIdentifier::new(ID_PBMAC1)), PKIXError::AlgorithmMismatch);

    // RFC 4211's own mandatory pair, SHA-1 and HMAC-SHA1, which RFC 9045 replaces.
    let mut scratch = [0u8; 128];
    let old = PBMParameter {
        salt: OctetString::new(&SALT),
        owf: AlgorithmIdentifier::new(sha1),
        iteration_count: 1000,
        mac: null(hmac_sha1),
    };
    assert_eq!(
        refusal(&identifier(ID_PASSWORD_BASED_MAC, &old, &mut scratch)),
        PKIXError::AlgorithmMismatch
    );

    let pbmac1 =
        |kdf: bouncycastle_pkix::asn1::OID<'static>, prf, key_length, salt| PBMAC1_params {
            key_derivation_func: PBKDF2AlgorithmIdentifier {
                algorithm: kdf,
                parameters: PBKDF2_params { salt, iteration_count: 1000, key_length, prf },
            },
            message_auth_scheme: null(ID_HMAC_WITH_SHA256),
        };
    let salt = || PBKDF2Salt::Specified(OctetString::new(&SALT));
    let prf = || Some(null(ID_HMAC_WITH_SHA256));
    let cases = [
        // The prf left to its default, HMAC-SHA1.
        (pbmac1(ID_PBKDF2, None, Some(32), salt()), PKIXError::AlgorithmMismatch),
        // And by name.
        (
            pbmac1(ID_PBKDF2, Some(null(ID_HMAC_WITH_SHA1)), Some(32), salt()),
            PKIXError::AlgorithmMismatch,
        ),
        // A key derivation function that is not PBKDF2.
        (pbmac1(ID_PBMAC1, prf(), Some(32), salt()), PKIXError::AlgorithmMismatch),
        // A salt from somewhere else.
        (
            pbmac1(ID_PBKDF2, prf(), Some(32), PBKDF2Salt::OtherSource(null(ID_SHA256))),
            PKIXError::AlgorithmMismatch,
        ),
    ];
    for (parameters, expected) in cases {
        let mut scratch = [0u8; 160];
        assert_eq!(refusal(&identifier(ID_PBMAC1, &parameters, &mut scratch)), expected);
    }
    // The key length is the message's to name: one short enough to try every key is
    // refused, and so is one longer than a key here. An absent one is the output length of
    // the MAC's hash, 32 octets here.
    let served = |key_length, output: bool, required: bool| {
        let parameters = pbmac1(ID_PBKDF2, prf(), key_length, salt());
        let mut scratch = [0u8; 160];
        let algorithm = identifier(ID_PBMAC1, &parameters, &mut scratch);
        let password = password();
        let provider = PasswordMACVerifierProvider::new(&password);
        let provider = if output { provider.with_output_key_length_required() } else { provider };
        let provider = if required { provider.with_key_length_required() } else { provider };
        provider.verifier(&algorithm, &[]).map(|_| ())
    };
    let refused = Err(PKIXError::NotAcceptedByPolicy);
    let least = MIN_PBMAC1_KEY_LEN as u32;
    for key_length in [1, 2, least - 1, 65, 256, u32::MAX] {
        assert_eq!(served(Some(key_length), false, false), refused, "{key_length}");
    }
    for key_length in [None, Some(least), Some(31), Some(32), Some(33), Some(64)] {
        assert_eq!(served(key_length, false, false), Ok(()), "{key_length:?}");
    }
    // Told to, a provider takes the output length alone.
    for key_length in [1, least - 1, least, 31, 33, 64, 65, 256] {
        assert_eq!(served(Some(key_length), true, false), refused, "{key_length}");
        assert_eq!(served(Some(key_length), true, true), refused, "{key_length}");
    }
    for key_length in [None, Some(32)] {
        assert_eq!(served(key_length, true, false), Ok(()), "{key_length:?}");
    }
    // And, told to, no absent one, with either rule for one that is there.
    assert_eq!(served(None, false, true), refused);
    assert_eq!(served(None, true, true), refused);
    assert_eq!(served(Some(least), false, true), Ok(()));
    assert_eq!(served(Some(32), true, true), Ok(()));
}

/// [`PBMAC1Calculator`] over each hash names a key of the hash's output length, which is
/// the one a provider takes.
#[test]
fn a_pbmac1_calculator_names_the_output_length_of_its_hash() {
    fn written<H: MACHash>() -> Option<u32> {
        let password = password();
        let mut scratch = [0u8; 128];
        let calculator = PBMAC1Calculator::<H>::new(&password, &SALT, 1000, &mut scratch).unwrap();
        let algorithm = calculator.algorithm_identifier();
        let mac = finish(calculator);
        let provider = PasswordMACVerifierProvider::new(&password);
        assert_eq!(verify(&provider, &algorithm, MESSAGE, &mac), Ok(()));
        let p = parameters(&algorithm).decode_as::<PBMAC1_params<'_>>(&Config::DER).unwrap();
        assert_eq!(mac.len() as u32, p.key_derivation_func.parameters.key_length.unwrap());
        p.key_derivation_func.parameters.key_length
    }
    assert_eq!(written::<SHA224>(), Some(28));
    assert_eq!(written::<SHA256>(), Some(32));
    assert_eq!(written::<SHA384>(), Some(48));
    assert_eq!(written::<SHA512>(), Some(64));
    assert_eq!(written::<SHA3_512>(), Some(64));
}

/// No calculator is made with zero iterations: the floor refuses it, with the floor's error.
#[test]
fn zero_iterations_are_refused() {
    let mut scratch = [0u8; 160];
    assert_eq!(
        PBMAC1Calculator::<SHA256>::new(&password(), &SALT, 0, &mut scratch).err(),
        Some(PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations"))
    );
    assert_eq!(
        PasswordBasedMACCalculator::<SHA256>::new(&password(), &SALT, 0, &mut scratch).err(),
        Some(PKIXError::InvalidForCreation("PasswordBasedMac takes 100 iterations or more"))
    );
}

/// The calculators keep the floor the verifier applies, and leave nothing in a buffer they
/// could not fill.
#[test]
fn pbmac1_keeps_the_floor_and_clears_a_short_output() {
    let mut scratch = [0u8; 160];
    let low = MIN_ITERATIONS - 1;
    assert!(matches!(
        PBMAC1Calculator::<SHA256>::new(&password(), &SALT, low, &mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    let least = MIN_ITERATIONS;
    let mut scratch = [0u8; 160];
    let mac = PBMAC1Calculator::<SHA256>::new(&password(), &SALT, least, &mut scratch).unwrap();
    let mut short = [0xFFu8; 31];
    assert!(matches!(mac.do_final_out(&mut short), Err(PKIXError::ASN1(_))));
    assert_eq!(short, [0u8; 31]);
    let mut scratch = [0u8; 160];
    let mac = PBMAC1Calculator::<SHA256>::new(&password(), &SALT, least, &mut scratch).unwrap();
    let mut long = [0xFFu8; 40];
    assert_eq!(mac.do_final_out(&mut long), Ok(32));
    assert_eq!(long[32..], [0u8; 8]);
}

/// A scratch too small for the parameters is reported, not written past.
#[test]
fn a_small_scratch_is_refused() {
    let mut scratch = [0u8; 20];
    let made = PasswordBasedMACCalculator::<SHA256>::new(&password(), &SALT, 1000, &mut scratch);
    assert!(matches!(made, Err(PKIXError::ASN1(_))));
    let mut scratch = [0u8; 20];
    let iterations = 1000;
    let made = PBMAC1Calculator::<SHA256>::new(&password(), &SALT, iterations, &mut scratch);
    assert!(matches!(made, Err(PKIXError::ASN1(_))));
}

/// An output too small for the MAC is refused.
#[test]
fn a_small_output_is_refused() {
    let mut scratch = [0u8; 128];
    let calculator =
        PasswordBasedMACCalculator::<SHA256>::new(&password(), &SALT, 1000, &mut scratch).unwrap();
    assert_eq!(calculator.max_mac_len(), 32);
    let mut out = [0u8; 31];
    assert!(calculator.do_final_out(&mut out).is_err());
}
