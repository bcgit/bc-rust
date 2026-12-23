//! The `approved` facade of the `approved-only` feature: each wrapper does what the function it
//! wraps does with the same DRBG state, the DRBG strength checks still apply, and the re-exported
//! aliases are the algorithm crates' own.
//!
//! The wrappers' signatures are what keeps a non-approved RNG, curve or hash out; that the traits
//! are sealed is a compile-time property, so no test here could pass anything else to observe a
//! refusal.

use std::any::TypeId;
use std::fmt::Debug;

use bouncycastle_core::errors::{KeyAgreementError, RNGError, SignatureError};
use bouncycastle_core::key_material::{KeyMaterial0, KeyMaterial256, KeyMaterial512, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey, SigningKey};
use bouncycastle_core::traits::{CollisionResistantHash, KeyPairGenerator, SignatureSigner};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521};
use bouncycastle_fips::approved::*;
use bouncycastle_rng::SP800_90A_DRBG;
use bouncycastle_rng::hazmat::NewUninitialized;

/// A 256-bit Hash_DRBG instantiated from a fixed seed, so two of them produce the same output.
fn drbg_sha512(seed: u8) -> HashDRBG_SHA512 {
    let mut drbg = HashDRBG_SHA512::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&[seed; 64], KeyType::Seed).unwrap();
    drbg.instantiate(
        false,
        seed,
        &KeyMaterial0::new(),
        b"approved_tests",
        SecurityStrength::_256bit,
    )
    .unwrap();
    drbg
}

/// A 128-bit Hash_DRBG instantiated from a fixed seed.
fn drbg_sha256(seed: u8) -> HashDRBG_SHA256 {
    let mut drbg = HashDRBG_SHA256::new_uninitialized();
    let seed = KeyMaterial256::from_bytes_as_type(&[seed; 32], KeyType::Seed).unwrap();
    drbg.instantiate(
        false,
        seed,
        &KeyMaterial0::new(),
        b"approved_tests",
        SecurityStrength::_128bit,
    )
    .unwrap();
    drbg
}

/// One ECDSA key type through the facade against the same calls made directly on
/// `bouncycastle-ec`, each side with its own identically seeded DRBG: the same key pair, the same
/// signature from each signing form, and the signatures verify.
fn ecdsa_same_as_direct<C, H, const SIG_LEN: usize>()
where
    ECDSAPrivateKey<C, H>: ApprovedECDSAKey
        + KeyPairGenerator<PublicKey = ECDSAPublicKey<C, H>, Error = SignatureError>,
    ECDSAPublicKey<C, H>: OneShotVerifyingKey<ECDSA<C, H>, SIG_LEN> + PartialEq + Debug,
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    let mut facade = drbg_sha512(1);
    let mut direct = drbg_sha512(1);
    let (pk, sk) = <ECDSAPrivateKey<C, H>>::generate_approved(&mut facade).unwrap();
    let (direct_pk, direct_sk) = ECDSAPrivateKey::<C, H>::generate(&mut direct).unwrap();
    assert_eq!(pk, direct_pk);
    assert_eq!(sk, direct_sk);

    let msg = b"approved-only facade";
    let sig = ecdsa_sign(&sk, msg, &mut facade).unwrap();
    assert_eq!(
        sig,
        OneShotSigningKey::<ECDSA<C, H>, SIG_LEN>::sign(&sk, msg, (), &mut direct).unwrap()
    );
    pk.verify(msg, (), &sig).unwrap();

    let mut out = [0xffu8; SIG_LEN];
    assert_eq!(ecdsa_sign_out(&sk, msg, &mut facade, &mut out).unwrap(), SIG_LEN);
    let mut direct_out = [0u8; SIG_LEN];
    OneShotSigningKey::<ECDSA<C, H>, SIG_LEN>::sign_out(&sk, msg, (), &mut direct, &mut direct_out)
        .unwrap();
    assert_eq!(out, direct_out);
    pk.verify(msg, (), &out).unwrap();

    let mut signer = ecdsa_create_signer(&sk, &mut facade).unwrap();
    signer.do_update(&msg[..5]);
    signer.do_update(&msg[5..]);
    let streamed = signer.do_final().unwrap();
    let mut direct_signer =
        SigningKey::<ECDSA<C, H>, SIG_LEN>::create_signer(&sk, (), &mut direct).unwrap();
    direct_signer.do_update(msg);
    assert_eq!(streamed, direct_signer.do_final().unwrap());
    pk.verify(msg, (), &streamed).unwrap();
    // k is drawn afresh each time, so the three signatures differ.
    assert_ne!(sig, out);
    assert_ne!(out, streamed);
}

#[test]
fn ecdsa_wrappers_match_bouncycastle_ec() {
    // The hash and signature length are named, not inferred with `_`: inferring a const
    // argument needs a later Rust than the workspace's `rust-version`.
    ecdsa_same_as_direct::<P256, SHA256, 64>();
    ecdsa_same_as_direct::<P384, SHA384, 96>();
    ecdsa_same_as_direct::<P521, SHA512, 132>();
    ecdsa_same_as_direct::<Bp256r1, SHA256, 64>();
    ecdsa_same_as_direct::<Bp384r1, SHA384, 96>();
    ecdsa_same_as_direct::<Bp512r1, SHA512, 128>();
    ecdsa_same_as_direct::<bouncycastle_ec::Secp256K1, SHA256, 64>();
}

/// One ECC CDH curve through the facade against `bouncycastle-ec` directly: the same key pair.
fn eccdh_same_as_direct<C: Curve>()
where
    ECCDHPrivateKey<C>:
        ApprovedECCDHKey + KeyPairGenerator<Error = KeyAgreementError> + PartialEq + Debug,
    <ECCDHPrivateKey<C> as KeyPairGenerator>::PublicKey: PartialEq + Debug,
{
    let (pk, sk) = <ECCDHPrivateKey<C>>::generate_approved(&mut drbg_sha512(3)).unwrap();
    let (direct_pk, direct_sk) = ECCDHPrivateKey::<C>::generate(&mut drbg_sha512(3)).unwrap();
    assert_eq!(pk, direct_pk);
    assert_eq!(sk, direct_sk);
}

#[test]
fn eccdh_wrapper_matches_bouncycastle_ec() {
    eccdh_same_as_direct::<P256>();
    eccdh_same_as_direct::<P384>();
    eccdh_same_as_direct::<P521>();
    eccdh_same_as_direct::<Bp256r1>();
    eccdh_same_as_direct::<Bp384r1>();
    eccdh_same_as_direct::<Bp512r1>();
}

fn insufficient<T, E: From<RNGError> + PartialEq + Debug>(result: Result<T, E>) -> bool {
    result.err() == Some(RNGError::SecurityStrengthInsufficientForAlgorithm.into())
}

/// Key generation with a 128-bit Hash_DRBG: the 256-bit curves accept it, the larger ones refuse
/// it.
#[test]
fn the_drbg_strength_check_still_applies() {
    let mut d = drbg_sha256(2);
    let (_, sk) = ECDSAP256PrivateKey::generate_approved(&mut d).unwrap();
    ecdsa_sign(&sk, b"m", &mut d).unwrap();
    ECDSABp256r1PrivateKey::generate_approved(&mut d).unwrap();
    ECDSASecp256K1PrivateKey::generate_approved(&mut d).unwrap();
    assert!(insufficient(ECDSAP384PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(ECDSAP521PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(ECDSABp384r1PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(ECDSABp512r1PrivateKey::generate_approved(&mut d)));

    <ECCDHPrivateKey<P256>>::generate_approved(&mut d).unwrap();
    assert!(insufficient(<ECCDHPrivateKey<P384>>::generate_approved(&mut d)));
}

#[test]
fn the_aliases_are_the_algorithm_crates_own() {
    use bouncycastle_digest::hmac::HMACKey;
    use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
    use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
    use bouncycastle_digest::{hkdf, hmac};

    assert_eq!(TypeId::of::<HKDF_SHA256>(), TypeId::of::<hkdf::HKDF_SHA256>());
    assert_eq!(TypeId::of::<HKDF_SHA384>(), TypeId::of::<hkdf::HKDF_SHA384>());
    assert_eq!(TypeId::of::<HKDF_SHA512>(), TypeId::of::<hkdf::HKDF_SHA512>());
    assert_ne!(TypeId::of::<HKDF_SHA256>(), TypeId::of::<HKDF_SHA512>());

    assert_eq!(TypeId::of::<HMAC_SHA224_Key>(), TypeId::of::<HMACKey<SHA224>>());
    assert_eq!(TypeId::of::<HMAC_SHA256_Key>(), TypeId::of::<HMACKey<SHA256>>());
    assert_eq!(TypeId::of::<HMAC_SHA384_Key>(), TypeId::of::<HMACKey<SHA384>>());
    assert_eq!(TypeId::of::<HMAC_SHA512_Key>(), TypeId::of::<HMACKey<SHA512>>());
    assert_eq!(TypeId::of::<HMAC_SHA512_224_Key>(), TypeId::of::<HMACKey<SHA512_224>>());
    assert_eq!(TypeId::of::<HMAC_SHA512_256_Key>(), TypeId::of::<HMACKey<SHA512_256>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_224_Key>(), TypeId::of::<HMACKey<SHA3_224>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_256_Key>(), TypeId::of::<HMACKey<SHA3_256>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_384_Key>(), TypeId::of::<HMACKey<SHA3_384>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_512_Key>(), TypeId::of::<HMACKey<SHA3_512>>());
    assert_eq!(
        TypeId::of::<HMAC_SHA256<'static, ()>>(),
        TypeId::of::<hmac::HMAC_SHA256<'static, ()>>()
    );
    assert_eq!(
        TypeId::of::<HMAC_SHA3_512<'static, ()>>(),
        TypeId::of::<hmac::HMAC_SHA3_512<'static, ()>>()
    );

    assert_eq!(TypeId::of::<ECDSAP256PrivateKey>(), TypeId::of::<ECDSAPrivateKey<P256, SHA256>>());
    assert_eq!(TypeId::of::<ECDSAP384PublicKey>(), TypeId::of::<ECDSAPublicKey<P384, SHA384>>());
    assert_eq!(TypeId::of::<ECDSAP521PrivateKey>(), TypeId::of::<ECDSAPrivateKey<P521, SHA512>>());
}
