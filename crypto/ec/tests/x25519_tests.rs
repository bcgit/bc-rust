use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KeyAgreementError, KeyMaterialError};
use bouncycastle_core::hex;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kdf_params::{KDFDescription, KDFParams, KeyLen};
use bouncycastle_core::key_material::{
    KeyMaterial, KeyMaterial0, KeyMaterial256, KeyMaterialTrait, KeyType,
};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::{KDF, KeyAgreement, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::DUMMY_SEED;
use bouncycastle_core_test_framework::key_agreement::TestFrameworkKeyAgreement;
use bouncycastle_digest::hkdf::HKDF_SHA256;
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::x25519::{
    HKDF_SHA256_MAX_LEN, PK_LEN, SK_LEN, X25519PrivateKey, X25519PublicKey,
};
use bouncycastle_rng::DefaultRNG;

fn keygen_default() -> Result<(X25519PublicKey, X25519PrivateKey), KeyAgreementError> {
    X25519PrivateKey::generate(&mut DefaultRNG::default())
}

/// The framework's agreement suite over the raw primitive and over the HKDF-SHA256 pairing.
#[test]
fn core_framework_tests() {
    TestFrameworkKeyAgreement::new().test_key_agreement(keygen_default, RawSharedSecret);
    let hkdf = HKDFDescription::<SHA256>::new();
    TestFrameworkKeyAgreement::new().test_key_agreement(
        keygen_default,
        KDFParams::new(&hkdf, b"X25519 framework info", KeyLen::<32>),
    );
}

/// The raw agreement's output is `K` typed for a KDF at X25519's strength, and the HKDF-SHA256
/// pairing is HKDF run by hand over that `K` with the same info.
#[test]
fn raw_z_is_a_shared_secret_and_the_pairing_is_hkdf_over_it() {
    let (alice_pk, alice_sk) = keygen_default().unwrap();
    let (bob_pk, bob_sk) = keygen_default().unwrap();

    let z = alice_sk.agree(&bob_pk, RawSharedSecret).unwrap();
    assert_eq!(z.key_type(), KeyType::SharedSecret);
    assert_eq!(z.security_strength(), SecurityStrength::_128bit);
    assert_eq!(z.key_len(), PK_LEN);

    let mut info = [0u8; 2 * PK_LEN];
    info[..PK_LEN].copy_from_slice(&alice_pk.encode());
    info[PK_LEN..].copy_from_slice(&bob_pk.encode());
    let hkdf = HKDFDescription::<SHA256>::new();
    let derived = bob_sk.agree(&alice_pk, KDFParams::new(&hkdf, &info, KeyLen::<48>)).unwrap();
    let mut by_hand = KeyMaterial::<48>::new();
    hkdf.engine().unwrap().derive_key_out(&z, &info, 48, &mut by_hand).unwrap();
    assert!(derived.equals(&by_hand));
    assert_eq!(derived.key_type(), KeyType::CryptographicRandom);
    assert_eq!(derived.security_strength(), SecurityStrength::_128bit);
}

/// The pairing under a salted description: the framework suite, both sides agree, the key is
/// HKDF-SHA256 extract-and-expand by hand over `K` with that salt, and the absent salt or
/// another info derives a different key. A salt typed `Unknown` is refused at the description.
#[test]
fn the_pairing_takes_the_descriptions_salt() {
    const LEN: usize = 32;
    let salt =
        KeyMaterial::<32>::from_bytes_as_type(&DUMMY_SEED[..32], KeyType::CryptographicRandom)
            .unwrap();
    let hkdf = HKDFDescription::<SHA256>::new().with_salt(&salt).unwrap();
    let params = KDFParams::new(&hkdf, b"X25519 salted info", KeyLen::<LEN>);
    TestFrameworkKeyAgreement::new().test_key_agreement(keygen_default, params);

    let (alice_pk, alice_sk) = keygen_default().unwrap();
    let (bob_pk, bob_sk) = keygen_default().unwrap();
    let key = alice_sk.agree(&bob_pk, params).unwrap();
    assert!(key.equals(&bob_sk.agree(&alice_pk, params).unwrap()));
    assert_eq!(key.key_len(), LEN);
    assert_eq!(key.key_type(), KeyType::CryptographicRandom);
    assert_eq!(key.security_strength(), SecurityStrength::_128bit);

    let z = alice_sk.agree(&bob_pk, RawSharedSecret).unwrap();
    let mut expected = KeyMaterial::<LEN>::new();
    HKDF_SHA256::extract_and_expand_out(&salt, &z, b"X25519 salted info", LEN, &mut expected)
        .unwrap();
    assert!(key.equals(&expected));

    let other_info = KDFParams::new(&hkdf, b"another context", KeyLen::<LEN>);
    assert!(!alice_sk.agree(&bob_pk, other_info).unwrap().equals(&key));
    let absent = KeyMaterial0::new();
    let hkdf_absent = HKDFDescription::<SHA256>::new().with_salt(&absent).unwrap();
    let no_salt = KDFParams::new(&hkdf_absent, b"X25519 salted info", KeyLen::<LEN>);
    assert!(!alice_sk.agree(&bob_pk, no_salt).unwrap().equals(&key));

    let unknown =
        KeyMaterial::<32>::from_bytes_as_type(&DUMMY_SEED[..32], KeyType::Unknown).unwrap();
    assert!(HKDFDescription::<SHA256>::new().with_salt(&unknown).is_err());
}

/// The pairing derives its longest key, RFC 5869 Section 2.3's 255 * HashLen bytes, in one call,
/// and the constant is that bound: 255 * 32 for SHA-256.
#[test]
fn the_pairing_derives_its_longest_key() {
    assert_eq!(HKDF_SHA256_MAX_LEN, 8160);
    let (alice_pk, alice_sk) = keygen_default().unwrap();
    let (bob_pk, bob_sk) = keygen_default().unwrap();
    let hkdf = HKDFDescription::<SHA256>::new();
    let key_a = alice_sk
        .agree(&bob_pk, KDFParams::new(&hkdf, b"longest", KeyLen::<HKDF_SHA256_MAX_LEN>))
        .unwrap();
    let key_b = bob_sk
        .agree(&alice_pk, KDFParams::new(&hkdf, b"longest", KeyLen::<HKDF_SHA256_MAX_LEN>))
        .unwrap();
    assert_eq!(key_a.key_len(), HKDF_SHA256_MAX_LEN);
    assert!(key_a.equals(&key_b));
}

#[test]
fn iterated() {
    rfc7748_check_iterated(1000);
}

/// Ignored because it's quite slow, can be run with
///     cargo test -p bouncycastle-ec --test x25519_tests -- --ignored
/// or
///     cargo test -p bouncycastle-ec --test x25519_tests -- --include-ignored
#[ignore]
#[test]
fn iterated_full() {
    rfc7748_check_iterated(1000000);
}

/// The first X25519 single-call test vector of RFC 7748 Section 5.2.
#[test]
fn vector_1() {
    check_vector(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        "Vector #1",
    );
}

/// The second X25519 single-call test vector of RFC 7748 Section 5.2.
#[test]
fn vector_2() {
    check_vector(
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        "Vector #2",
    );
}

/// RFC 7748 Section 6.1: Alice's and Bob's public keys, X25519(a, 9) and X25519(b, 9), and the
/// shared secret K that each derives from their own private key and the other's public key.
#[test]
fn rfc7748_section_6_1() {
    let alice_sk = sk_from_bytes(&decode_32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob_sk = sk_from_bytes(&decode_32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));

    let alice_pk = alice_sk.pub_key().unwrap();
    let bob_pk = bob_sk.pub_key().unwrap();
    check_value(
        alice_pk.as_bytes(),
        "Section 6.1 Alice's public key",
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    );
    check_value(
        bob_pk.as_bytes(),
        "Section 6.1 Bob's public key",
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    );

    let k = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    let alice_k = alice_sk.agree(&bob_pk, RawSharedSecret).unwrap();
    let bob_k = bob_sk.agree(&alice_pk, RawSharedSecret).unwrap();
    check_value(alice_k.ref_to_bytes(), "Section 6.1 K (Alice)", k);
    check_value(bob_k.ref_to_bytes(), "Section 6.1 K (Bob)", k);
}

/// Every public key in Wycheproof's `x25519_test.json` (testvectors_v1, tcId 32, 33, 63 to 68,
/// 74 to 77, 81 and 82) whose shared secret is all zero: u = 0 and u = 1, the two points of
/// order 8, u = p - 1, p and p + 1, and each of them again with the ignored bit 255 set. Kept
/// here so that the check does not depend on the Wycheproof checkout being present.
const LOW_ORDER_PUBLIC_KEYS: [&str; 14] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

/// The agreement rejects a public key that gives an all-zero shared secret, however that key
/// is encoded: every small-order point, canonical or not, with or without the ignored bit 255.
/// The caller's buffer is left zeroized.
#[test]
fn key_agreement_rejects_all_zero_shared_secret() {
    for u in LOW_ORDER_PUBLIC_KEYS.map(decode_32) {
        let sk = sk_from_bytes(&decode_32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let pk = X25519PublicKey::from_bytes(&u).unwrap();
        match sk.agree(&pk, RawSharedSecret) {
            Err(KeyAgreementError::AgreementFailed) => { /* good */ }
            Err(e) => panic!("expected AgreementFailed for u = {u:02x?}, got {e:?}"),
            Ok(_) => panic!("expected AgreementFailed for u = {u:02x?}, got Ok"),
        }
        let mut ss =
            KeyMaterial::<PK_LEN>::from_bytes_as_type(&[0xFF; PK_LEN], KeyType::Seed).unwrap();
        assert!(matches!(
            sk.agree_out(&pk, RawSharedSecret, &mut ss),
            Err(KeyAgreementError::AgreementFailed)
        ));
        assert_eq!(ss.key_type(), KeyType::Zeroized);
        assert_eq!(ss.key_len(), 0);
    }
}

fn decode_32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// RFC 7748 Section 5: "Implementations MUST accept non-canonical values and process them as if
/// they had been reduced modulo the field prime", and "MUST mask the most significant bit in the
/// final byte". So u = p + 3 agrees as u = 3 does, and so does u = 3 with bit 255 set.
#[test]
fn non_canonical_u_coordinates_agree_as_their_reduced_value() {
    let sk = sk_from_bytes(&decode_32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let mut three = [0_u8; PK_LEN];
    three[0] = 3;
    // p + 3 = 2^255 - 16
    let p_plus_3 = decode_32("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    let mut three_bit_255 = three;
    three_bit_255[31] |= 0x80;

    let expected =
        sk.agree(&X25519PublicKey::from_bytes(&three).unwrap(), RawSharedSecret).unwrap();
    for u in [p_plus_3, three_bit_255] {
        let k = sk.agree(&X25519PublicKey::from_bytes(&u).unwrap(), RawSharedSecret).unwrap();
        assert_eq!(k.ref_to_bytes(), expected.ref_to_bytes(), "u = {u:02x?}");
    }
}

/// The all-zero key that `keygen_out` writes into is not a key until it is filled: it makes no
/// agreement, raw or through HKDF, and the generators leave it in that state on an error.
#[test]
fn an_unfilled_key_makes_no_agreement() {
    let unfilled = X25519PrivateKey::zeroized();
    let (pk, _) = keygen_default().unwrap();
    assert!(matches!(
        unfilled.agree(&pk, RawSharedSecret),
        Err(KeyAgreementError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    ));
    let description = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&description, b"info", KeyLen::<32>);
    assert!(matches!(
        unfilled.agree(&pk, params),
        Err(KeyAgreementError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    ));

    // A generated key is unaffected, including the one whose bytes are all zero: its scalar
    // clamps to 2^254 and its public key is not zero.
    let zero_bytes = X25519PrivateKey::from_bytes(&[0u8; SK_LEN]).unwrap();
    assert!(zero_bytes.agree(&pk, RawSharedSecret).is_ok());
}

/// A private key from its 32 bytes, via [`keygen_from_seed`].
fn sk_from_bytes(bytes: &[u8]) -> X25519PrivateKey {
    let seed = KeyMaterial256::from_bytes_as_type(bytes, KeyType::Seed).unwrap();
    X25519PrivateKey::from_seed(&seed).unwrap().1
}

/// The iterated test of RFC 7748 Section 5.2: starting from k = u = 9, each iteration sets k to
/// `X25519(k, u)` and u to the old k, and k is checked after 1, 1,000 and 1,000,000 iterations.
///
/// Feeding each output back in as the next scalar and u-coordinate exercises the ladder, field
/// arithmetic and encodings on `count` effectively random inputs against a single known answer,
/// and one wrong step corrupts every value after it. The single-call vectors cover two inputs.
fn rfc7748_check_iterated(count: usize) {
    assert_eq!(PK_LEN, SK_LEN);

    let mut k = [0_u8; PK_LEN];
    k[0] = 9;
    let mut u = [0_u8; PK_LEN];
    u[0] = 9;
    let mut iterations = 0;
    while iterations < count {
        let r = sk_from_bytes(&k)
            .agree(&X25519PublicKey::from_bytes(&u).unwrap(), RawSharedSecret)
            .unwrap();

        u = k;
        k.copy_from_slice(r.ref_to_bytes());

        iterations += 1;

        match iterations {
            1 => check_value(
                &k,
                "Iterated @1",
                "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
            ),
            1000 => check_value(
                &k,
                "Iterated @1000",
                "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51",
            ),
            1000000 => check_value(
                &k,
                "Iterated @1000000",
                "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424",
            ),
            _ => {}
        }
    }
}

fn check_value(n: &[u8], text: &str, se: &str) {
    let e = hex::decode(se).unwrap();
    assert_eq!(e.as_slice(), n, "{}", text);
}

fn check_vector(sk: &str, su: &str, se: &str, text: &str) {
    let k = sk_from_bytes(&decode_32(sk));
    let u = X25519PublicKey::from_bytes(&decode_32(su)).unwrap();

    let r = k.agree(&u, RawSharedSecret).unwrap();
    check_value(r.ref_to_bytes(), text, se);
}

/// Review of PR #186, B1: Alice's key against a u whose K is 21. The last multiply returns the
/// representation `r + p` for every r in about `[19, 2^207)`, which the old normalize's debug
/// assertion rejected, so this agreement panicked in a debug build. Debug and release give 21.
#[test]
fn a_shared_secret_of_21_is_computed_in_every_build() {
    let sk = sk_from_bytes(&decode_32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let pk = X25519PublicKey::from_bytes(&decode_32(
        "564f21c353c8571dc99804aa5508352172195d6fd4a24387112d5caaf30d6951",
    ))
    .unwrap();
    let mut expected = [0u8; PK_LEN];
    expected[0] = 21;
    assert_eq!(sk.agree(&pk, RawSharedSecret).unwrap().ref_to_bytes(), &expected);
}

/// The workers called directly, not through the role's provided `agree_out` (which zeroizes the
/// buffer itself): each leaves a stale buffer zeroized when the peer key has small order.
#[test]
fn the_workers_leave_a_stale_buffer_zeroized_on_a_small_order_peer() {
    let (_, sk) = keygen_default().unwrap();
    let zero_pk = X25519PublicKey::from_bytes(&[0u8; PK_LEN]).unwrap();

    let raw = sk.create_agreement(RawSharedSecret).unwrap();
    let mut ss = KeyMaterial::<PK_LEN>::from_bytes_as_type(&[0xFF; PK_LEN], KeyType::Seed).unwrap();
    assert!(matches!(raw.agree_out(&zero_pk, &mut ss), Err(KeyAgreementError::AgreementFailed)));
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    assert_eq!(ss.key_len(), 0);

    let hkdf = HKDFDescription::<SHA256>::new();
    let paired = sk.create_agreement(KDFParams::new(&hkdf, b"info", KeyLen::<32>)).unwrap();
    let mut ss = KeyMaterial::<32>::from_bytes_as_type(&[0xFF; 32], KeyType::Seed).unwrap();
    assert!(matches!(paired.agree_out(&zero_pk, &mut ss), Err(KeyAgreementError::AgreementFailed)));
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    assert_eq!(ss.key_len(), 0);
}
