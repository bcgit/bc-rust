//! What `Debug` shows of each private key in the crate: its type and the identifier of its
//! public key, the public key's encoding folded to 20 bytes, and `no key` for a key never
//! filled. The framework's key suites hold every key type to showing nothing of the private
//! key; these pin the identifier.

use bouncycastle_core::key_id::public_key_id;
use bouncycastle_core::traits::{Algorithm, KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::curve::{Curve, ScalarFieldElement};
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::ed448::Ed448PrivateKey;
use bouncycastle_ec::ed25519::Ed25519PrivateKey;
use bouncycastle_ec::sm2::SM2PrivateKey;
use bouncycastle_ec::sm2::encryption::SM2EncryptionPrivateKey;
use bouncycastle_ec::x448::X448PrivateKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, CurveSM2, P256, P384, P521, Secp256K1};
use bouncycastle_rng::HashDRBG_SHA512;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn id(public: &[u8]) -> String {
    hex(&public_key_id(public))
}

#[test]
fn each_key_shows_its_type_and_its_public_keys_id() {
    let mut rng = HashDRBG_SHA512::new_from_os();

    let (pk, sk) = Ed25519PrivateKey::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("Ed25519PrivateKey({})", id(&pk.encode())));
    let (pk, sk) = Ed448PrivateKey::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("Ed448PrivateKey({})", id(&pk.encode())));
    let (pk, sk) = X25519PrivateKey::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("X25519PrivateKey({})", id(&pk.encode())));
    let (pk, sk) = X448PrivateKey::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("X448PrivateKey({})", id(&pk.encode())));
    let (pk, sk) = SM2PrivateKey::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("SM2PrivateKey({})", id(&pk.encode())));
    let (pk, sk) = SM2EncryptionPrivateKey::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("SM2EncryptionPrivateKey({})", id(&pk.encode())));
}

/// The generic keys name their curve, and ECDSA its hash; the identifier is of the SEC 1
/// uncompressed encoding, the one `encode` gives.
#[test]
fn the_generic_keys_name_their_parameters() {
    let mut rng = HashDRBG_SHA512::new_from_os();

    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    assert_eq!(
        format!("{sk:?}"),
        format!("ECDSAPrivateKey<{}, {}>({})", P256::NAME, SHA256::ALG_NAME, id(&pk.encode()))
    );
    let (pk, sk) = ECCDHPrivateKey::<P384>::generate(&mut rng).unwrap();
    assert_eq!(format!("{sk:?}"), format!("ECCDHPrivateKey<{}>({})", P384::NAME, id(&pk.encode())));
    // One scalar under two key types is two keys with one public point, and one identifier.
    let (_, ecdsa) = ECDSAPrivateKey::<P384, SHA256>::generate(&mut rng).unwrap();
    let eccdh = {
        use bouncycastle_core::traits::PrivateKey;
        let bytes: [u8; 48] = ecdsa.encode();
        ECCDHPrivateKey::<P384>::from_bytes(&bytes).unwrap()
    };
    let tail = |shown: String| shown.split_once('(').unwrap().1.to_owned();
    assert_eq!(tail(format!("{ecdsa:?}")), tail(format!("{eccdh:?}")));
}

#[test]
fn a_key_never_filled_shows_no_key() {
    assert_eq!(format!("{:?}", Ed25519PrivateKey::zeroized()), "Ed25519PrivateKey(no key)");
    assert_eq!(format!("{:?}", Ed448PrivateKey::zeroized()), "Ed448PrivateKey(no key)");
    assert_eq!(format!("{:?}", X25519PrivateKey::zeroized()), "X25519PrivateKey(no key)");
    assert_eq!(format!("{:?}", X448PrivateKey::zeroized()), "X448PrivateKey(no key)");
    assert_eq!(format!("{:?}", SM2PrivateKey::zeroized()), "SM2PrivateKey(no key)");
    assert_eq!(
        format!("{:?}", SM2EncryptionPrivateKey::zeroized()),
        "SM2EncryptionPrivateKey(no key)"
    );
    assert_eq!(
        format!("{:?}", ECDSAPrivateKey::<P256, SHA256>::zeroized()),
        format!("ECDSAPrivateKey<{}, {}>(no key)", P256::NAME, SHA256::ALG_NAME)
    );
    assert_eq!(
        format!("{:?}", ECCDHPrivateKey::<P256>::zeroized()),
        format!("ECCDHPrivateKey<{}>(no key)", P256::NAME)
    );
}

/// The field elements signing computes with, which hold the private key and `k`.
#[test]
fn a_scalar_field_element_shows_no_value() {
    fn check<C: Curve>(name: &str, limbs: C::Limbs) {
        let element = C::ScalarField::from_limbs(limbs);
        assert_eq!(format!("{element:?}"), format!("{name}(<redacted>)"));
    }
    check::<P256>("P256ScalarField", [5; 4]);
    check::<P384>("P384ScalarField", [5; 6]);
    check::<P521>("P521ScalarField", [5; 9]);
    check::<Secp256K1>("P256K1ScalarField", [5; 4]);
    check::<Bp256r1>("Bp256r1ScalarField", [5; 4]);
    check::<Bp384r1>("Bp384r1ScalarField", [5; 6]);
    check::<Bp512r1>("Bp512r1ScalarField", [5; 8]);
    check::<CurveSM2>("SM2ScalarField", [5; 4]);
}
