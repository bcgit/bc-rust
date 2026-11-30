//! X25519 as a KEM: DHKEM(X25519, HKDF-SHA256) of RFC 9180 Section 4.1, against the RFC 9180
//! Appendix A.1 vectors and the core-test-framework KEM suites.

use bouncycastle_core::traits::KeyPairFromSeed;

use bouncycastle_core::traits::KeyPairGenerator;

use bouncycastle_core::errors::{KEMError, KeyAgreementError, KeyMaterialError, RNGError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, AlgorithmInfo, KEMDecapsulator, KEMEncapsulator, PrivateKey, PublicKey, RNG,
};
use bouncycastle_core_test_framework::kem::{TestFrameworkKEM, TestFrameworkKEMKeys};
use bouncycastle_ec::dhkem::{AuthDecapsulatingKey, AuthEncapsulatingKey, DHKEM, DHKEMParams};
use bouncycastle_ec::x25519::{
    DHKEM_SS_LEN, DHKEM_X25519_HKDF_SHA256, PK_LEN, SK_LEN, X25519, X25519PrivateKey,
    X25519PublicKey,
};
use bouncycastle_rng::{DefaultRNG, HashDRBG_SHA512};
use bouncycastle_utils::secret::Secret;

type X25519DHKEM = DHKEM<X25519, PK_LEN, SK_LEN, PK_LEN, DHKEM_SS_LEN>;

/// The DHKEM values of one RFC 9180 Appendix A.1 vector set.
struct Vector {
    ikm_e: &'static str,
    pk_em: &'static str,
    sk_em: &'static str,
    ikm_r: &'static str,
    pk_rm: &'static str,
    sk_rm: &'static str,
    enc: &'static str,
    shared_secret: &'static str,
}

/// RFC 9180 Appendix A.1.1 (Base mode) and A.1.2 (PSK mode). The PSK only enters the HPKE key
/// schedule, so for the KEM these are two independent sets.
const VECTORS: [Vector; 6] = [
    Vector {
        ikm_e: "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
        pk_em: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        sk_em: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        ikm_r: "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        pk_rm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        sk_rm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        shared_secret: "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    },
    Vector {
        ikm_e: "78628c354e46f3e169bd231be7b2ff1c77aa302460a26dbfa15515684c00130b",
        pk_em: "0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b",
        sk_em: "463426a9ffb42bb17dbe6044b9abd1d4e4d95f9041cef0e99d7824eef2b6f588",
        ikm_r: "d4a09d09f575fef425905d2ab396c1449141463f698f8efdb7accfaff8995098",
        pk_rm: "9fed7e8c17387560e92cc6462a68049657246a09bfa8ade7aefe589672016366",
        sk_rm: "c5eb01eb457fe6c6f57577c5413b931550a162c71a03ac8d196babbd4e5ce0fd",
        enc: "0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b",
        shared_secret: "727699f009ffe3c076315019c69648366b69171439bd7dd0807743bde76986cd",
    },
    // A.2.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, Base): the same KEM.
    Vector {
        ikm_e: "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
        pk_em: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        sk_em: "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
        ikm_r: "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
        pk_rm: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        sk_rm: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        shared_secret: "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7",
    },
    // A.2.2 (the same, PSK mode: the KEM does not see the PSK).
    Vector {
        ikm_e: "35706a0b09fb26fb45c39c2f5079c709c7cf98e43afa973f14d88ece7e29c2e3",
        pk_em: "2261299c3f40a9afc133b969a97f05e95be2c514e54f3de26cbe5644ac735b04",
        sk_em: "0c35fdf49df7aa01cd330049332c40411ebba36e0c718ebc3edf5845795f6321",
        ikm_r: "26b923eade72941c8a85b09986cdfa3f1296852261adedc52d58d2930269812b",
        pk_rm: "13640af826b722fc04feaa4de2f28fbd5ecc03623b317834e7ff4120dbe73062",
        sk_rm: "77d114e0212be51cb1d76fa99dd41cfd4d0166b08caa09074430a6c59ef17879",
        enc: "2261299c3f40a9afc133b969a97f05e95be2c514e54f3de26cbe5644ac735b04",
        shared_secret: "4be079c5e77779d0215b3f689595d59e3e9b0455d55662d1f3666ec606e50ea7",
    },
    // A.7.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, Export-Only AEAD, Base).
    Vector {
        ikm_e: "55bc245ee4efda25d38f2d54d5bb6665291b99f8108a8c4b686c2b14893ea5d9",
        pk_em: "e5e8f9bfff6c2f29791fc351d2c25ce1299aa5eaca78a757c0b4fb4bcd830918",
        sk_em: "095182b502f1f91f63ba584c7c3ec473d617b8b4c2cec3fad5af7fa6748165ed",
        ikm_r: "683ae0da1d22181e74ed2e503ebf82840deb1d5e872cade20f4b458d99783e31",
        pk_rm: "194141ca6c3c3beb4792cd97ba0ea1faff09d98435012345766ee33aae2d7664",
        sk_rm: "33d196c830a12f9ac65d6e565a590d80f04ee9b19c83c87f2c170d972a812848",
        enc: "e5e8f9bfff6c2f29791fc351d2c25ce1299aa5eaca78a757c0b4fb4bcd830918",
        shared_secret: "e81716ce8f73141d4f25ee9098efc968c91e5b8ce52ffff59d64039e82918b66",
    },
    // A.7.2 (the same, PSK mode).
    Vector {
        ikm_e: "c51211a8799f6b8a0021fcba673d9c4067a98ebc6794232e5b06cb9febcbbdf5",
        pk_em: "d3805a97cbcd5f08babd21221d3e6b362a700572d14f9bbeb94ec078d051ae3d",
        sk_em: "1d72396121a6a826549776ef1a9d2f3a2907fc6a38902fa4e401afdb0392e627",
        ikm_r: "5e0516b1b29c0e13386529da16525210c796f7d647c37eac118023a6aa9eb89a",
        pk_rm: "d53af36ea5f58f8868bb4a1333ed4cc47e7a63b0040eb54c77b9c8ec456da824",
        sk_rm: "98f304d4ecb312689690b113973c61ffe0aa7c13f2fbe365e48f3ed09e5a6a0c",
        enc: "d3805a97cbcd5f08babd21221d3e6b362a700572d14f9bbeb94ec078d051ae3d",
        shared_secret: "024573db58c887decb4c57b6ed39f2c9a09c85600a8a0ecb11cac24c6aaec195",
    },
];

fn decode_32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn seed(s: &str) -> KeyMaterial256 {
    KeyMaterial256::from_bytes_as_type(&decode_32(s), KeyType::Seed).unwrap()
}

/// Clamps as `decodeScalar25519` does (RFC 7748 Section 5).
fn clamp(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// `keygen` with its error mapped, in the shape the KEM test framework takes.
fn keygen_kem() -> Result<(X25519PublicKey, X25519PrivateKey), KEMError> {
    X25519PrivateKey::generate(&mut DefaultRNG::default())
        .map_err(|_| KEMError::KeyGenError("X25519 keygen failed"))
}

/// `Encap` with the vector's ephemeral key: the RNG emits skEm, which keygen uses as the private
/// key unchanged.
#[test]
fn rfc9180_encaps() {
    for (i, v) in VECTORS.iter().enumerate() {
        let pk_r = X25519PublicKey::from_bytes(&decode_32(v.pk_rm)).unwrap();
        let mut rng = FixedSeedRNG::new(decode_32(v.sk_em));
        let (enc, ss) = pk_r.encaps(&mut rng, ()).unwrap();
        assert_eq!(enc, decode_32(v.enc), "vector {i}: enc");
        assert_eq!(enc, decode_32(v.pk_em), "vector {i}: enc = pkEm");
        assert_eq!(ss.ref_to_bytes(), decode_32(v.shared_secret), "vector {i}: shared_secret");
        assert_eq!(ss.key_type(), KeyType::CryptographicRandom, "vector {i}");
        assert_eq!(ss.security_strength(), SecurityStrength::_128bit, "vector {i}");
    }
}

#[test]
fn rfc9180_decaps() {
    for (i, v) in VECTORS.iter().enumerate() {
        let sk_r = X25519PrivateKey::from_bytes(&decode_32(v.sk_rm)).unwrap();
        assert_eq!(sk_r.pub_key().unwrap().as_bytes(), &decode_32(v.pk_rm), "vector {i}: pk(skRm)");
        let ss = sk_r.decaps(&decode_32(v.enc), ()).unwrap();
        assert_eq!(ss.ref_to_bytes(), decode_32(v.shared_secret), "vector {i}: shared_secret");
        assert_eq!(ss.key_type(), KeyType::CryptographicRandom, "vector {i}");
        assert_eq!(ss.security_strength(), SecurityStrength::_128bit, "vector {i}");
    }
}

/// `DeriveKeyPair` (RFC 9180 Section 7.1.3) maps ikmE and ikmR to the vectors' key pairs.
///
/// The vectors list skEm and skRm unclamped, while RFC 9180 Section 7.1.2 requires a serialized
/// private key to be clamped, so the encodings are compared against the clamped vector values.
#[test]
fn rfc9180_derive_key_pair() {
    for (i, v) in VECTORS.iter().enumerate() {
        for (ikm, pkm, skm) in [(v.ikm_e, v.pk_em, v.sk_em), (v.ikm_r, v.pk_rm, v.sk_rm)] {
            let (pk, sk) = X25519DHKEM::derive_key_pair(&seed(ikm)).unwrap();
            assert_eq!(pk.encode(), decode_32(pkm), "vector {i}: pk from ikm {ikm}");
            assert_eq!(sk.encode(), clamp(decode_32(skm)), "vector {i}: sk from ikm {ikm}");
        }
    }
}

#[test]
fn derive_key_pair_rejects_bad_ikm() {
    let ikm = VECTORS[0].ikm_e;

    let mac_key = KeyMaterial256::from_bytes_as_type(&decode_32(ikm), KeyType::MACKey).unwrap();
    match X25519DHKEM::derive_key_pair(&mac_key) {
        Err(KEMError::KeyGenError(_)) => { /* good */ }
        _ => panic!("expected KeyGenError for the wrong key type"),
    }

    // RFC 9180 Section 7.1.3's "SHOULD have length at least Nsk" is not enforced; the strength
    // is. A 31-byte seed still carries X25519's 128 bits.
    let short = KeyMaterial256::from_bytes_as_type(&decode_32(ikm)[..31], KeyType::Seed).unwrap();
    assert!(short.security_strength() >= SecurityStrength::_128bit);
    X25519DHKEM::derive_key_pair(&short).unwrap();

    let mut weak = seed(ikm);
    weak.set_security_strength(SecurityStrength::_112bit).unwrap();
    match X25519DHKEM::derive_key_pair(&weak) {
        Err(KEMError::KeyGenError(_)) => { /* good */ }
        _ => panic!("expected KeyGenError for a 112-bit ikm"),
    }

    // Exactly the algorithm's strength is enough.
    let mut just_right = seed(ikm);
    just_right.set_security_strength(SecurityStrength::_128bit).unwrap();
    X25519DHKEM::derive_key_pair(&just_right).unwrap();

    // A longer ikm is allowed.
    let long = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
    X25519DHKEM::derive_key_pair(&long).unwrap();
}

/// `encaps` rejects an RNG below 128 bits and accepts one at exactly 128 bits.
#[test]
fn encaps_rng_security_strength() {
    let (pk, _) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

    let mut weak = FixedSeedRNG::new([0x5A; 32]);
    weak.set_security_strength(SecurityStrength::_112bit);
    match pk.encaps(&mut weak, ()) {
        Err(KEMError::RNGError(_)) => { /* good */ }
        _ => panic!("expected RNGError for a 112-bit RNG"),
    }

    let mut just_right = FixedSeedRNG::new([0x5A; 32]);
    just_right.set_security_strength(SecurityStrength::_128bit);
    pk.encaps(&mut just_right, ()).unwrap();
}

/// An RNG at full strength whose every request fails.
struct FailingRNG;

impl RNG for FailingRNG {
    fn add_seed_keymaterial(&mut self, _: &dyn KeyMaterialTrait) -> Result<(), RNGError> {
        Ok(())
    }
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("failing RNG"))
    }
    fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("failing RNG"))
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("failing RNG"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// An RNG failure while generating the ephemeral key pair is passed through as the RNG's error.
#[test]
fn encaps_rng_passes_through_rng_failure() {
    let (pk, _) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    match pk.encaps(&mut FailingRNG, ()) {
        Err(KEMError::RNGError(RNGError::GenericError(_))) => { /* good */ }
        other => panic!("expected the RNG's error, got {other:?}"),
    }
}

#[test]
fn kem_framework() {
    // DHKEM is randomized. A modified ciphertext is another public key, so decaps succeeds with a
    // different shared secret, which is the behaviour the framework checks for an implicitly
    // rejecting KEM. Every bit of enc is flipped: X25519 ignores bit 255 of a u-coordinate, but
    // enc is also in kem_context, so flipping any of its 256 bits changes the shared secret.
    TestFrameworkKEM::new(false, true)
        .test_kem::<(), X25519PublicKey, X25519PrivateKey, PK_LEN, DHKEM_SS_LEN>(
            keygen_kem,
            (),
            true,
        );
}

#[test]
fn kem_keys_framework() {
    TestFrameworkKEMKeys::new()
        .test_keys::<X25519PublicKey, X25519PrivateKey, PK_LEN, SK_LEN>(keygen_kem);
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

/// Low-order public keys give an all-zero X25519 output, which RFC 9180 Section 7.1.4 requires
/// both sides to reject.
#[test]
fn rejects_low_order_public_key() {
    let (_, sk) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();

    for u in LOW_ORDER_PUBLIC_KEYS.map(decode_32) {
        match X25519PublicKey::from_bytes(&u)
            .unwrap()
            .encaps(&mut HashDRBG_SHA512::new_from_os(), ())
        {
            Err(KEMError::InvalidPublicKey(_)) => { /* good */ }
            other => panic!("encaps: expected InvalidPublicKey for u = {u:02x?}, got {other:?}"),
        }
        match sk.decaps(&u, ()) {
            Err(KEMError::DecapsulationFailed) => { /* good */ }
            other => panic!("decaps: expected DecapsulationFailed for u = {u:02x?}, got {other:?}"),
        }
    }
}

/// RFC 9180 Section 7.1.2: SerializePrivateKey clamps its output and DeserializePrivateKey clamps
/// its input, and keys differing only in the clamped bits are the same key.
#[test]
fn private_key_encoding_is_clamped() {
    let raw = decode_32(VECTORS[0].sk_rm);
    assert_ne!(raw, clamp(raw), "the vector key must be unclamped for this test to mean anything");

    let sk = X25519PrivateKey::from_bytes(&raw).unwrap();
    assert_eq!(sk.encode(), clamp(raw));
    let mut out = [0xFF_u8; 32];
    assert_eq!(sk.encode_out(&mut out), 32);
    assert_eq!(out, clamp(raw));

    // A key from keygen_from_seed keeps the unclamped bytes, but is equal to the clamped one.
    let (_, unclamped) = X25519PrivateKey::from_seed(&seed(VECTORS[0].sk_rm)).unwrap();
    assert!(unclamped == sk);
    assert_eq!(unclamped.encode(), clamp(raw));
    assert!(unclamped.clone() == sk);

    let (_, other) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    assert!(other != sk);
}

#[test]
fn public_key_encoding() {
    let bytes = decode_32(VECTORS[0].pk_rm);
    let pk = X25519PublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(pk.encode(), bytes);
    let mut out = [0xFF_u8; 32];
    assert_eq!(pk.encode_out(&mut out), 32);
    assert_eq!(out, bytes);
    assert_eq!(
        pk.to_string(),
        format!("X25519PublicKey {{ {} }}", VECTORS[0].pk_rm),
        "Display shows the bytes in hex"
    );
}

/// The KEM workers called directly, not through the roles' provided one-shots (which zeroize
/// the buffers themselves): each leaves stale buffers zeroized when the key has small order.
#[test]
fn the_kem_workers_leave_stale_buffers_zeroized_on_a_small_order_key() {
    let (_, sk) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let zero_pk = X25519PublicKey::from_bytes(&[0u8; PK_LEN]).unwrap();
    let stale = || {
        KeyMaterial::<DHKEM_SS_LEN>::from_bytes_as_type(&[0xFF; DHKEM_SS_LEN], KeyType::Seed)
            .unwrap()
    };

    let encapsulator = zero_pk.create_encapsulator(()).unwrap();
    let mut ct = [0xFFu8; PK_LEN];
    let mut ss = stale();
    assert!(matches!(
        encapsulator.encaps_out(&mut HashDRBG_SHA512::new_from_os(), &mut ct, &mut ss),
        Err(KEMError::InvalidPublicKey(_))
    ));
    assert_eq!(ct, [0u8; PK_LEN]);
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    assert_eq!(ss.key_len(), 0);

    let decapsulator = sk.create_decapsulator(()).unwrap();
    let mut ss = stale();
    assert!(matches!(
        decapsulator.decaps_out(&[0u8; PK_LEN], &mut ss),
        Err(KEMError::DecapsulationFailed)
    ));
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    assert_eq!(ss.key_len(), 0);
}

/// The KEM roles name the KEM, not the function under it, and at X25519's strength.
#[test]
fn the_kem_workers_name_dhkem() {
    let (pk, sk) = X25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let encapsulator = pk.create_encapsulator(()).unwrap();
    let decapsulator = sk.create_decapsulator(()).unwrap();
    assert_eq!(encapsulator.alg_name(), "DHKEM(X25519, HKDF-SHA256)");
    assert_eq!(decapsulator.alg_name(), "DHKEM(X25519, HKDF-SHA256)");
    assert_eq!(DHKEM_X25519_HKDF_SHA256::ALG_NAME, "DHKEM(X25519, HKDF-SHA256)");
    assert_eq!(DHKEM_X25519_HKDF_SHA256::MAX_SECURITY_STRENGTH, X25519::MAX_SECURITY_STRENGTH);
    assert_eq!(encapsulator.max_security_strength(), SecurityStrength::_128bit);
}

/// The all-zero key that `keygen_out` writes into makes no decapsulator until it is filled.
#[test]
fn an_unfilled_key_makes_no_decapsulator() {
    let unfilled = X25519PrivateKey::zeroized();
    assert!(matches!(
        unfilled.create_decapsulator(()),
        Err(KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    ));
    assert!(matches!(
        unfilled.decaps(&[9u8; PK_LEN], ()),
        Err(KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    ));

    // Nor through the generic DHKEM, which takes the key without its role: the group's DH
    // refuses it, and the secret is left zeroized.
    let mut ss = KeyMaterial::<32>::from_bytes(&[7u8; 32]).unwrap();
    assert_eq!(
        DHKEM::<X25519, 32, 32, 32, 32>::decap_out(&[9u8; PK_LEN], &unfilled, &mut ss),
        Err(KEMError::DecapsulationFailed)
    );
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    let mut dh = Secret::<[u8; PK_LEN]>::new();
    *dh = [0xFF; PK_LEN];
    let peer = X25519PublicKey::from_bytes(&[9u8; PK_LEN]).unwrap();
    assert_eq!(
        <X25519 as DHKEMParams<32, 32, 32>>::dh_into(&unfilled, &peer, &mut dh),
        Err(KeyAgreementError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey))
    );
    assert_eq!(*dh, [0u8; PK_LEN]);

    // The generic authenticated forms, which reach the same hook: an unfilled sender key in
    // AuthEncap and an unfilled recipient key in AuthDecap, with the outputs left zeroized.
    let filled = X25519PrivateKey::from_bytes(&[7u8; PK_LEN]).unwrap();
    let mut enc = [0xFFu8; PK_LEN];
    let mut ss = KeyMaterial::<32>::from_bytes(&[7u8; 32]).unwrap();
    assert!(matches!(
        DHKEM::<X25519, 32, 32, 32, 32>::auth_encap_rng_out(
            &filled.pub_key().unwrap(),
            &unfilled,
            &mut FixedSeedRNG::new([0x5A; 64]),
            &mut enc,
            &mut ss
        ),
        Err(KEMError::InvalidPublicKey(_))
    ));
    assert_eq!(enc, [0u8; PK_LEN]);
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    let mut ss = KeyMaterial::<32>::from_bytes(&[7u8; 32]).unwrap();
    assert_eq!(
        DHKEM::<X25519, 32, 32, 32, 32>::auth_decap_out(&[9u8; PK_LEN], &unfilled, &peer, &mut ss),
        Err(KEMError::DecapsulationFailed)
    );
    assert_eq!(ss.key_type(), KeyType::Zeroized);
}

/// RFC 9180 Appendix A.1.3 (Auth) and A.1.4 (AuthPSK): pkRm, skRm, pkSm, skSm, skEm, enc,
/// shared_secret.
const AUTH_VECTORS: [[&str; 7]; 2] = [
    [
        "1632d5c2f71c2b38d0a8fcc359355200caa8b1ffdf28618080466c909cb69b2e",
        "fdea67cf831f1ca98d8e27b1f6abeb5b7745e9d35348b80fa407ff6958f9137e",
        "8b0c70873dc5aecb7f9ee4e62406a397b350e57012be45cf53b7105ae731790b",
        "dc4a146313cce60a278a5323d321f051c5707e9c45ba21a3479fecdf76fc69dd",
        "ff4442ef24fbc3c1ff86375b0be1e77e88a0de1e79b30896d73411c5ff4c3518",
        "23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76",
        "2d6db4cf719dc7293fcbf3fa64690708e44e2bebc81f84608677958c0d4448a7",
    ],
    [
        "1d11a3cd247ae48e901939659bd4d79b6b959e1f3e7d66663fbc9412dd4e0976",
        "cb29a95649dc5656c2d054c1aa0d3df0493155e9d5da6d7e344ed8b6a64a9423",
        "2bfb2eb18fcad1af0e4f99142a1c474ae74e21b9425fc5c589382c69b50cc57e",
        "fc1c87d2f3832adb178b431fce2ac77c7ca2fd680f3406c77b5ecdf818b119f4",
        "14de82a5897b613616a00c39b87429df35bc2b426bcfd73febcb45e903490768",
        "820818d3c23993492cc5623ab437a48a0a7ca3e9639c140fe1e33811eb844b7c",
        "f9d0e870aba28d04709b2680cb8185466c6a6ff1d6e9d1091d5bf5e10ce3a577",
    ],
];

/// `AuthEncap` and `AuthDecap` on the keys, against the RFC's vectors.
#[test]
fn rfc9180_auth_encaps_and_auth_decaps() {
    for (i, [pk_rm, sk_rm, pk_sm, sk_sm, sk_em, enc, shared_secret]) in
        AUTH_VECTORS.iter().enumerate()
    {
        let pk_r = X25519PublicKey::from_bytes(&decode_32(pk_rm)).unwrap();
        let sk_r = X25519PrivateKey::from_bytes(&decode_32(sk_rm)).unwrap();
        let pk_s = X25519PublicKey::from_bytes(&decode_32(pk_sm)).unwrap();
        let sk_s = X25519PrivateKey::from_bytes(&decode_32(sk_sm)).unwrap();

        let mut enc_out = [0xFFu8; PK_LEN];
        let mut ss = KeyMaterial::<DHKEM_SS_LEN>::from_bytes(&[0xFF; 32]).unwrap();
        let mut rng = FixedSeedRNG::new(decode_32(sk_em));
        assert_eq!(pk_r.auth_encaps_out(&mut rng, &sk_s, &mut enc_out, &mut ss), Ok(PK_LEN));
        assert_eq!(enc_out, decode_32(enc), "vector {i}: enc");
        assert_eq!(ss.ref_to_bytes(), decode_32(shared_secret), "vector {i}: shared_secret");

        let mut ss = KeyMaterial::<DHKEM_SS_LEN>::from_bytes(&[0xFF; 32]).unwrap();
        assert_eq!(sk_r.auth_decaps_out(&decode_32(enc), &pk_s, &mut ss), Ok(DHKEM_SS_LEN));
        assert_eq!(ss.ref_to_bytes(), decode_32(shared_secret), "vector {i}: AuthDecap");
        assert_eq!(ss.key_type(), KeyType::CryptographicRandom);
        assert_eq!(ss.security_strength(), SecurityStrength::_128bit);

        // The by-value forms give the same, typed the same.
        let typing = (KeyType::CryptographicRandom, SecurityStrength::_128bit);
        let mut rng = FixedSeedRNG::new(decode_32(sk_em));
        let (enc_value, ss_value) = pk_r.auth_encaps(&mut rng, &sk_s).unwrap();
        assert_eq!((enc_value, ss_value.ref_to_bytes()), (enc_out, ss.ref_to_bytes()));
        assert_eq!((ss_value.key_type(), ss_value.security_strength()), typing);
        let ss_value = sk_r.auth_decaps(&enc_value, &pk_s).unwrap();
        assert_eq!(ss_value.ref_to_bytes(), ss.ref_to_bytes());
        assert_eq!((ss_value.key_type(), ss_value.security_strength()), typing);
    }
}

/// The authenticated forms refuse a key that has not been filled, on either side, and a
/// small-order sender key, and leave their outputs zeroized.
#[test]
fn the_authenticated_forms_refuse_unusable_keys() {
    let pk_r = X25519PublicKey::from_bytes(&decode_32(AUTH_VECTORS[0][0])).unwrap();
    let sk_r = X25519PrivateKey::from_bytes(&decode_32(AUTH_VECTORS[0][1])).unwrap();
    let pk_s = X25519PublicKey::from_bytes(&decode_32(AUTH_VECTORS[0][2])).unwrap();
    let enc = decode_32(AUTH_VECTORS[0][5]);
    let unfilled = X25519PrivateKey::zeroized();
    let zeroized = KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);

    let mut enc_out = [0xFFu8; PK_LEN];
    let mut ss = KeyMaterial::<DHKEM_SS_LEN>::from_bytes(&[0xFF; 32]).unwrap();
    let mut rng = FixedSeedRNG::new([0x5A; 64]);
    assert_eq!(pk_r.auth_encaps_out(&mut rng, &unfilled, &mut enc_out, &mut ss), Err(zeroized));
    assert_eq!(enc_out, [0u8; PK_LEN]);
    assert_eq!(ss.key_type(), KeyType::Zeroized);

    let zeroized = KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);
    let mut ss = KeyMaterial::<DHKEM_SS_LEN>::from_bytes(&[0xFF; 32]).unwrap();
    assert_eq!(unfilled.auth_decaps_out(&enc, &pk_s, &mut ss), Err(zeroized));
    assert_eq!(ss.key_type(), KeyType::Zeroized);
    // The by-value forms give the `_out` forms' errors.
    let zeroized = || KEMError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey);
    assert_eq!(pk_r.auth_encaps(&mut rng, &unfilled).err(), Some(zeroized()));
    assert_eq!(unfilled.auth_decaps(&enc, &pk_s).err(), Some(zeroized()));

    let small_order = X25519PublicKey::from_bytes(&[0u8; PK_LEN]).unwrap();
    let mut ss = KeyMaterial::<DHKEM_SS_LEN>::from_bytes(&[0xFF; 32]).unwrap();
    assert!(matches!(
        sk_r.auth_decaps_out(&enc, &small_order, &mut ss),
        Err(KEMError::InvalidPublicKey(_))
    ));
    assert_eq!(ss.key_type(), KeyType::Zeroized);
}
