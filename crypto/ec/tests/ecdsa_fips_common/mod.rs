//! Helpers shared by the `ecdsa_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::{FixedSeedRNG, WithoutCollisionResistance};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, SigningKey,
    VerifyingKey,
};
use bouncycastle_core::traits::{CollisionResistantHash, KeyPairGenerator, PrivateKey};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHA3_384;
use bouncycastle_ec::ecdsa::{ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{Bp256r1, P256, P384, Secp256K1};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The message `f` panicked with, or `None` if it did not panic.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> Option<String> {
    let payload = catch_unwind(AssertUnwindSafe(f)).err()?;
    Some(match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => {
            payload.downcast::<&str>().map_or_else(|_| String::new(), |m| m.to_string())
        }
    })
}

/// A deterministic RNG at 256 bits, which works whatever the module's state (a Hash_DRBG stops
/// in the error state when its own `fips` feature is on).
pub fn rng() -> FixedSeedRNG<[u8; 64]> {
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// The P-256 / SHA-256 key the tests sign with, decoded, which is not gated.
pub fn p256_sk() -> ECDSAPrivateKey<P256, SHA256> {
    ECDSAPrivateKey::from_bytes(&[0x11; 32]).unwrap()
}

/// [`p256_sk`]'s public key, derived under RIPEMD-160, a pairing outside the module, and
/// re-paired, so that making it runs no gate.
pub fn p256_pk() -> ECDSAPublicKey<P256, SHA256> {
    let sk = ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&[0x11; 32]).unwrap();
    sk.pub_key().unwrap().with_hash()
}

/// What every ECDSA service of the module gives for one pairing, in order: key generation, key
/// generation into a held key, the public key, a random-`k` signer, a deterministic signer and a
/// verifier; `Ok(())` for each one available.
fn services_of<C, H, const SIG_LEN: usize>(
    sk: &ECDSAPrivateKey<C, H>,
    pk: &ECDSAPublicKey<C, H>,
) -> [Result<(), SignatureError>; 6]
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    let mut held = ECDSAPrivateKey::<C, H>::zeroized();
    [
        ECDSAPrivateKey::<C, H>::generate(&mut rng()).map(|_| ()),
        ECDSAPrivateKey::<C, H>::generate_out(&mut rng(), &mut held),
        sk.pub_key().map(|_| ()),
        SigningKey::<_, SIG_LEN>::create_signer(sk, (), &mut rng()).map(|_| ()),
        DeterministicSigningKey::<_, SIG_LEN>::create_signer_deterministic(sk, ()).map(|_| ()),
        VerifyingKey::<_, SIG_LEN>::create_verifier(pk, ()).map(|_| ()),
    ]
}

/// [`services_of`] for every pairing the checks cover, all in the module: P-256 with SHA-256,
/// P-384 with SHA3-384, and secp256k1 and brainpoolP256r1, the curves FIPS 140-3 IG C.A allows,
/// with SHA-256. The public keys are made as [`p256_pk`]'s is.
fn services() -> [[Result<(), SignatureError>; 6]; 4] {
    let p384 = ECDSAPrivateKey::<P384, SHA3_384>::from_bytes(&[0x22; 48]).unwrap();
    let p384_pk = ECDSAPrivateKey::<P384, RIPEMD160>::from_bytes(&[0x22; 48]).unwrap();
    let k1 = ECDSAPrivateKey::<Secp256K1, SHA256>::from_bytes(&[0x33; 32]).unwrap();
    let k1_pk = ECDSAPrivateKey::<Secp256K1, RIPEMD160>::from_bytes(&[0x33; 32]).unwrap();
    let bp = ECDSAPrivateKey::<Bp256r1, SHA256>::from_bytes(&[0x44; 32]).unwrap();
    let bp_pk = ECDSAPrivateKey::<Bp256r1, RIPEMD160>::from_bytes(&[0x44; 32]).unwrap();
    [
        services_of(&p256_sk(), &p256_pk()),
        services_of(&p384, &p384_pk.pub_key().unwrap().with_hash()),
        services_of(&k1, &k1_pk.pub_key().unwrap().with_hash()),
        services_of(&bp, &bp_pk.pub_key().unwrap().with_hash()),
    ]
}

/// ECDSA with SHA-1, which is gated: a deterministic signer, which needs the hazmat wrapper, and
/// a verifier, over [`p256_sk`]'s key.
pub fn sha1_services() -> [Result<(), SignatureError>; 2] {
    let sk =
        ECDSAPrivateKey::<P256, WithoutCollisionResistance<SHA1>>::from_bytes(&[0x11; 32]).unwrap();
    let pk = p256_pk().with_hash::<SHA1>();
    [
        DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).map(|_| ()),
        VerifyingKey::<_, 64>::create_verifier(&pk, ()).map(|_| ()),
    ]
}

/// A signature over SHA-1 under [`p256_sk`]'s key verifies.
pub fn assert_sha1_signs_and_verifies() {
    let sk =
        ECDSAPrivateKey::<P256, WithoutCollisionResistance<SHA1>>::from_bytes(&[0x11; 32]).unwrap();
    let sig = sk.sign_deterministic(b"legacy", ()).unwrap();
    assert_eq!(p256_pk().with_hash::<SHA1>().verify(b"legacy", (), &sig), Ok(()));
}

/// Every service of every pairing in [`services`] is refused with `status`.
pub fn assert_every_service_refused(status: SelfTestStatus) {
    for (i, pairing) in services().into_iter().enumerate() {
        for (j, service) in pairing.into_iter().enumerate() {
            assert_eq!(service, Err(SignatureError::SelfTestNotPassed(status)), "{i}, {j}");
        }
    }
}

/// Every service of every pairing in [`services`] is available.
pub fn assert_every_service_admitted() {
    for (i, pairing) in services().into_iter().enumerate() {
        for (j, service) in pairing.into_iter().enumerate() {
            assert_eq!(service, Ok(()), "{i}, {j}");
        }
    }
}

/// ECDSA outside the module, over RIPEMD-160, derives its public key, signs and verifies whatever
/// the module's state, and never runs the ECDSA self-test.
pub fn assert_outside_the_module_admitted() {
    let sk =
        ECDSAPrivateKey::<P256, WithoutCollisionResistance<RIPEMD160>>::from_bytes(&[0x11; 32])
            .unwrap();
    let pk = sk.pub_key().unwrap().with_hash::<RIPEMD160>();
    let sig = sk.sign_deterministic(b"outside", ()).unwrap();
    assert_eq!(pk.verify(b"outside", (), &sig), Ok(()));
}
