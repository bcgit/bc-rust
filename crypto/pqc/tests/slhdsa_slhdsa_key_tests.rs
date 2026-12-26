//! SLH-DSA key objects: the framework's encoding checks for all twelve parameter sets, and the
//! encodings, equality, formatting and key generation's RNG checks, over one SHA2 and one SHAKE
//! set (the key code is generic over the set).

use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::signature::TestFrameworkSignatureKeys;
use bouncycastle_pqc::slhdsa::*;
use bouncycastle_rng::DefaultRNG;

#[test]
fn core_framework_tests() {
    let tf = TestFrameworkSignatureKeys::new();
    macro_rules! test_keys {
        ($($alg:ident, $pk:ident, $sk:ident, $pk_len:ident, $sk_len:ident;)*) => {$(
            tf.test_keys::<$pk, $sk, $pk_len, $sk_len>(|| $alg::keygen(&mut DefaultRNG::default()));
        )*};
    }
    test_keys! {
        SLHDSA_SHA2_128s, SLHDSA_SHA2_128sPublicKey, SLHDSA_SHA2_128sPrivateKey, SLHDSA_SHA2_128s_PK_LEN, SLHDSA_SHA2_128s_SK_LEN;
        SLHDSA_SHA2_128f, SLHDSA_SHA2_128fPublicKey, SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_128f_PK_LEN, SLHDSA_SHA2_128f_SK_LEN;
        SLHDSA_SHA2_192s, SLHDSA_SHA2_192sPublicKey, SLHDSA_SHA2_192sPrivateKey, SLHDSA_SHA2_192s_PK_LEN, SLHDSA_SHA2_192s_SK_LEN;
        SLHDSA_SHA2_192f, SLHDSA_SHA2_192fPublicKey, SLHDSA_SHA2_192fPrivateKey, SLHDSA_SHA2_192f_PK_LEN, SLHDSA_SHA2_192f_SK_LEN;
        SLHDSA_SHA2_256s, SLHDSA_SHA2_256sPublicKey, SLHDSA_SHA2_256sPrivateKey, SLHDSA_SHA2_256s_PK_LEN, SLHDSA_SHA2_256s_SK_LEN;
        SLHDSA_SHA2_256f, SLHDSA_SHA2_256fPublicKey, SLHDSA_SHA2_256fPrivateKey, SLHDSA_SHA2_256f_PK_LEN, SLHDSA_SHA2_256f_SK_LEN;
        SLHDSA_SHAKE_128s, SLHDSA_SHAKE_128sPublicKey, SLHDSA_SHAKE_128sPrivateKey, SLHDSA_SHAKE_128s_PK_LEN, SLHDSA_SHAKE_128s_SK_LEN;
        SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128fPublicKey, SLHDSA_SHAKE_128fPrivateKey, SLHDSA_SHAKE_128f_PK_LEN, SLHDSA_SHAKE_128f_SK_LEN;
        SLHDSA_SHAKE_192s, SLHDSA_SHAKE_192sPublicKey, SLHDSA_SHAKE_192sPrivateKey, SLHDSA_SHAKE_192s_PK_LEN, SLHDSA_SHAKE_192s_SK_LEN;
        SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192fPublicKey, SLHDSA_SHAKE_192fPrivateKey, SLHDSA_SHAKE_192f_PK_LEN, SLHDSA_SHAKE_192f_SK_LEN;
        SLHDSA_SHAKE_256s, SLHDSA_SHAKE_256sPublicKey, SLHDSA_SHAKE_256sPrivateKey, SLHDSA_SHAKE_256s_PK_LEN, SLHDSA_SHAKE_256s_SK_LEN;
        SLHDSA_SHAKE_256f, SLHDSA_SHAKE_256fPublicKey, SLHDSA_SHAKE_256fPrivateKey, SLHDSA_SHAKE_256f_PK_LEN, SLHDSA_SHAKE_256f_SK_LEN;
    }
}

/// A key pair from a counting seed, so that SK.seed, SK.prf and PK.seed all differ.
fn keypair<P: SLHDSAParams>() -> (SLHDSAPublicKey<P>, SLHDSAPrivateKey<P>) {
    let seed: Vec<u8> = (0u8..96).collect();
    SLHDSA::<P>::keygen(&mut FixedSeedRNG::new(seed)).unwrap()
}

fn check_encodings<P, const PK_LEN: usize, const SK_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN>,
{
    let n = P::n;
    let (pk, sk) = keypair::<P>();
    let pk_bytes = pk.encode();
    let sk_bytes = sk.encode();

    // Figure 15: SK.seed ∥ SK.prf ∥ PK.seed ∥ PK.root, the seeds being the RNG's three draws, and
    // Figure 16: PK.seed ∥ PK.root, the last 2𝑛 bytes of the private key.
    let drawn: Vec<u8> = (0u8..3 * n as u8).collect();
    assert_eq!(sk_bytes[..3 * n], drawn[..]);
    assert_eq!(pk_bytes[..], sk_bytes[2 * n..]);

    let mut out = [0xAAu8; PK_LEN];
    assert_eq!(pk.encode_out(&mut out), PK_LEN);
    assert_eq!(out, pk_bytes);
    let mut out = [0xAAu8; SK_LEN];
    assert_eq!(sk.encode_out(&mut out), SK_LEN);
    assert_eq!(out, sk_bytes);

    assert!(SLHDSAPublicKey::<P>::from_bytes(&pk_bytes).unwrap() == pk);
    assert!(SLHDSAPrivateKey::<P>::from_bytes(&sk_bytes).unwrap() == sk);
    assert!(sk.pub_key().unwrap() == pk);
}

fn check_equality<P, const PK_LEN: usize, const SK_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN>,
{
    let n = P::n;
    let (pk, sk) = keypair::<P>();
    assert!(pk == pk.clone());
    assert!(sk == sk.clone());

    // A key differing in any one field (one byte of it) is a different key.
    for field in 0..4 {
        let mut bytes = sk.encode();
        bytes[field * n + n / 2] ^= 0x01;
        let other = SLHDSAPrivateKey::<P>::from_bytes(&bytes).unwrap();
        assert!(other != sk, "private key field {field}");
    }
    for field in 0..2 {
        let mut bytes = pk.encode();
        bytes[field * n + n / 2] ^= 0x01;
        let other = SLHDSAPublicKey::<P>::from_bytes(&bytes).unwrap();
        assert!(other != pk, "public key field {field}");
    }
}

fn check_formatting<P, const PK_LEN: usize, const SK_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN>,
{
    let n = P::n;
    let (pk, sk) = keypair::<P>();
    let pk_bytes = pk.encode();

    // The identifier is the one the private key shows, folded from PK.root, and nothing of
    // PK.seed or PK.root is printed in full.
    let pk_debug = format!("{pk:?}");
    let id = pk_debug
        .strip_prefix(&format!("SLHDSAPublicKey<{}>(", P::ALG_NAME))
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or_else(|| panic!("{pk_debug}"));
    assert_eq!(id.len(), 40, "{pk_debug}");
    assert_eq!(format!("{sk:?}"), format!("SLHDSAPrivateKey<{}>({id})", P::ALG_NAME));
    let hex_of = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert!(!pk_debug.contains(&hex_of(&pk_bytes[..n])), "PK.seed: {pk_debug}");
    assert!(!pk_debug.contains(&hex_of(&pk_bytes[n..])), "PK.root: {pk_debug}");
    assert_eq!(format!("{pk}"), pk_debug);
    assert_eq!(
        format!("{:?}", SLHDSAPublicKey::<P>::zeroized()),
        format!("SLHDSAPublicKey<{}>(no key)", P::ALG_NAME)
    );
    // The private key's Debug is pinned in `private_key_debug_tests.rs`, and held by the
    // framework's key suite to showing nothing of the private key.
}

fn check_keygen_rng<P: SLHDSAParams>() {
    // Section 3.1: the RBG "shall have a security strength of at least 8𝑛 bits".
    let mut weak = FixedSeedRNG::new((0u8..96).collect::<Vec<u8>>());
    let below = match P::MAX_SECURITY_STRENGTH {
        SecurityStrength::_128bit => SecurityStrength::_112bit,
        SecurityStrength::_192bit => SecurityStrength::_128bit,
        _ => SecurityStrength::_192bit,
    };
    weak.set_security_strength(below);
    assert!(matches!(
        SLHDSA::<P>::keygen(&mut weak),
        Err(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    ));
    let mut exact = FixedSeedRNG::new((0u8..96).collect::<Vec<u8>>());
    exact.set_security_strength(P::MAX_SECURITY_STRENGTH);
    assert!(SLHDSA::<P>::keygen(&mut exact).is_ok());
}

#[test]
fn test_encodings() {
    check_encodings::<SLHDSA_SHA2_128fParams, 32, 64>();
    check_encodings::<SLHDSA_SHAKE_256fParams, 64, 128>();
}

#[test]
fn test_equality() {
    check_equality::<SLHDSA_SHA2_128fParams, 32, 64>();
    check_equality::<SLHDSA_SHAKE_256fParams, 64, 128>();
}

#[test]
fn test_formatting() {
    check_formatting::<SLHDSA_SHA2_128fParams, 32, 64>();
    check_formatting::<SLHDSA_SHAKE_256fParams, 64, 128>();
}

#[test]
fn test_keygen_rng_strength() {
    check_keygen_rng::<SLHDSA_SHA2_128fParams>();
    check_keygen_rng::<SLHDSA_SHA2_192fParams>();
    check_keygen_rng::<SLHDSA_SHAKE_256fParams>();
}

/// The module docs state that a key object is exactly its encoding.
#[test]
fn test_key_objects_are_their_encodings() {
    use core::mem::size_of;
    assert_eq!(size_of::<SLHDSA_SHA2_128sPublicKey>(), SLHDSA_SHA2_128s_PK_LEN);
    assert_eq!(size_of::<SLHDSA_SHA2_128sPrivateKey>(), SLHDSA_SHA2_128s_SK_LEN);
    assert_eq!(size_of::<SLHDSA_SHAKE_192fPublicKey>(), SLHDSA_SHAKE_192f_PK_LEN);
    assert_eq!(size_of::<SLHDSA_SHAKE_192fPrivateKey>(), SLHDSA_SHAKE_192f_SK_LEN);
    assert_eq!(size_of::<SLHDSA_SHA2_256fPublicKey>(), SLHDSA_SHA2_256f_PK_LEN);
    assert_eq!(size_of::<SLHDSA_SHA2_256fPrivateKey>(), SLHDSA_SHA2_256f_SK_LEN);
}
