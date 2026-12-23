//! Helpers shared by the `ecdsa_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::{FixedSeedRNG, WithoutCollisionResistance};
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, SigningKey,
    VerifyingKey,
};
use bouncycastle_core::traits::{CollisionResistantHash, KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHA3_384;
use bouncycastle_digest::sm3::SM3;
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

/// [`p256_sk`]'s public key, decoded, which is not gated.
pub fn p256_pk() -> ECDSAPublicKey<P256, SHA256> {
    decoded(P256_PK)
}

/// The public key with the SEC 1 uncompressed encoding `hex`.
fn decoded<C: ECDSACurve<PkUncompressed = [u8; PK]>, H: ECDSAHash, const PK: usize>(
    hex: &str,
) -> ECDSAPublicKey<C, H> {
    ECDSAPublicKey::from_bytes(&hex_decode(hex).unwrap()).unwrap()
}

// The public keys of the private keys the checks use, `[d]G` as this library computed it, which
// `assert_the_public_keys_belong_to_the_private_keys` holds them to. Decoded and not derived,
// since the derivation is a gated service whatever the hash.
/// Of [`p256_sk`], `d = 0x11..11`.
const P256_PK: &str = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed\
                       194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
/// Of `d = 0x22..22` on P-384.
const P384_PK: &str = "044f2bda7fd2105f8467e21f45223ad58863ffa4c084832d9f6c64ffc47fdd5197\
                       27ab53cb71f9c40de24b64acde61f02fc7dce130b612fa5dbcac94573a2354fd\
                       005d8e9caefdc5fde48304474708bbd82f77e1fd2c630bea236f6f8dccc1678e";
/// Of `d = 0x33..33` on secp256k1.
const SECP256K1_PK: &str = "043c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1\
                            3b306b0fe085665d8fc1b28ae1676cd3ad6e08eaeda225fe38d0da4de55703e0";
/// Of `d = 0x44..44` on brainpoolP256r1.
const BP256R1_PK: &str = "04a0aa745f779c88ec52952d5876e6b38aa275485f1e810079c9e0d4eba5196f86\
                          4f91a5b2e179c16df60386a283878b94b54bd147ec8b52dd47c1c80e4de08366";

/// Each private key the checks use with the public key they decode for it, both under SHA-256
/// but P-384's, which is under SHA3-384.
type Pair<C, H> = (ECDSAPrivateKey<C, H>, ECDSAPublicKey<C, H>);

fn p384_pair() -> Pair<P384, SHA3_384> {
    (ECDSAPrivateKey::from_bytes(&[0x22; 48]).unwrap(), decoded(P384_PK))
}

fn secp256k1_pair() -> Pair<Secp256K1, SHA256> {
    (ECDSAPrivateKey::from_bytes(&[0x33; 32]).unwrap(), decoded(SECP256K1_PK))
}

fn bp256r1_pair() -> Pair<Bp256r1, SHA256> {
    (ECDSAPrivateKey::from_bytes(&[0x44; 32]).unwrap(), decoded(BP256R1_PK))
}

/// Once the self-test has passed: each decoded public key is its private key's.
pub fn assert_the_public_keys_belong_to_the_private_keys() {
    assert_eq!(p256_sk().pub_key(), Ok(p256_pk()));
    let (sk, pk) = p384_pair();
    assert_eq!(sk.pub_key(), Ok(pk));
    let (sk, pk) = secp256k1_pair();
    assert_eq!(sk.pub_key(), Ok(pk));
    let (sk, pk) = bp256r1_pair();
    assert_eq!(sk.pub_key(), Ok(pk));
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
/// with SHA-256. The keys are decoded, so that making them runs no gate.
fn services() -> [[Result<(), SignatureError>; 6]; 4] {
    let (p384, p384_pk) = p384_pair();
    let (k1, k1_pk) = secp256k1_pair();
    let (bp, bp_pk) = bp256r1_pair();
    [
        services_of(&p256_sk(), &p256_pk()),
        services_of(&p384, &p384_pk),
        services_of(&k1, &k1_pk),
        services_of(&bp, &bp_pk),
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

/// The services that do not use the hash, for keys whose hash is outside the module, in order:
/// key generation and key generation into a held key over SM3, and the public key of a key over
/// SM3, over RIPEMD-160 and over RIPEMD-160 marked for signing. `with_hash` would re-pair what
/// each returns with a hash in the module, so they are gated as the module's own are.
fn key_services_outside_the_module() -> [Result<(), SignatureError>; 5] {
    let mut held = ECDSAPrivateKey::<P256, SM3>::zeroized();
    let d = [0x11; 32];
    [
        ECDSAPrivateKey::<P256, SM3>::generate(&mut rng()).map(|_| ()),
        ECDSAPrivateKey::<P256, SM3>::generate_out(&mut rng(), &mut held),
        ECDSAPrivateKey::<P256, SM3>::from_bytes(&d).unwrap().pub_key().map(|_| ()),
        ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&d).unwrap().pub_key().map(|_| ()),
        ECDSAPrivateKey::<P256, WithoutCollisionResistance<RIPEMD160>>::from_bytes(&d)
            .unwrap()
            .pub_key()
            .map(|_| ()),
    ]
}

/// Every service of every pairing in [`services`], and every one of
/// [`key_services_outside_the_module`], is refused with `status`.
pub fn assert_every_service_refused(status: SelfTestStatus) {
    for (i, pairing) in services().into_iter().enumerate() {
        for (j, service) in pairing.into_iter().enumerate() {
            assert_eq!(service, Err(SignatureError::SelfTestNotPassed(status)), "{i}, {j}");
        }
    }
    for (j, service) in key_services_outside_the_module().into_iter().enumerate() {
        assert_eq!(service, Err(SignatureError::SelfTestNotPassed(status)), "outside, {j}");
    }
    // A refused generation leaves the held key unfilled.
    let mut held = ECDSAPrivateKey::<P256, SM3>::from_bytes(&[0x11; 32]).unwrap();
    assert!(ECDSAPrivateKey::<P256, SM3>::generate_out(&mut rng(), &mut held).is_err());
    assert!(held == ECDSAPrivateKey::zeroized());
}

/// Every service of every pairing in [`services`], and every one of
/// [`key_services_outside_the_module`], is available.
pub fn assert_every_service_admitted() {
    for (i, pairing) in services().into_iter().enumerate() {
        for (j, service) in pairing.into_iter().enumerate() {
            assert_eq!(service, Ok(()), "{i}, {j}");
        }
    }
    for (j, service) in key_services_outside_the_module().into_iter().enumerate() {
        assert_eq!(service, Ok(()), "outside, {j}");
    }
}

/// The private keys whose encoding the checks cover, all on curves in the module: P-256 under
/// SHA-256 and under SM3 (keyed on the curve alone, since `with_hash` re-pairs the key), P-384
/// and secp256k1. Each encoding is `d` as it was decoded, or the panic it gives; `encode_out`'s
/// buffer, which starts non-zero, comes back with it.
fn private_key_encodings() -> [(Option<String>, Option<String>, Vec<u8>, Vec<u8>); 4] {
    fn of<C: ECDSACurve<ScalarBytes = [u8; N]>, H: ECDSAHash, const N: usize>(
        sk: &ECDSAPrivateKey<C, H>,
    ) -> (Option<String>, Option<String>, Vec<u8>, Vec<u8>) {
        let mut encoded = Vec::new();
        let by_value = panic_message(|| encoded = PrivateKey::encode(sk).to_vec());
        let mut out = [0xA5u8; N];
        let into = panic_message(|| PrivateKey::encode_out(sk, &mut out));
        (by_value, into, encoded, out.to_vec())
    }
    [
        of(&p256_sk()),
        of(&ECDSAPrivateKey::<P256, SM3>::from_bytes(&[0x11; 32]).unwrap()),
        of(&p384_pair().0),
        of(&secp256k1_pair().0),
    ]
}

/// The `d` of each key in [`private_key_encodings`].
fn private_key_bytes() -> [Vec<u8>; 4] {
    [vec![0x11; 32], vec![0x11; 32], vec![0x22; 48], vec![0x33; 32]]
}

/// Every private key in [`private_key_encodings`] encodes, both ways, to its `d`.
pub fn assert_private_keys_encode() {
    for (i, (enc, d)) in private_key_encodings().into_iter().zip(private_key_bytes()).enumerate() {
        assert_eq!(enc, (None, None, d.clone(), d), "{i}");
    }
}

/// Encoding every private key in [`private_key_encodings`] panics, naming ECDSA and the error
/// state, and `encode_out` leaves its buffer zeroized.
pub fn assert_private_key_encoding_refused() {
    for (i, (by_value, into, encoded, out)) in private_key_encodings().into_iter().enumerate() {
        for message in [by_value, into] {
            let message = message.expect("encoding panics");
            assert!(message.starts_with("ECDSA cannot be used"), "{i}: {message}");
            assert!(message.contains("error state"), "{i}: {message}");
        }
        assert!(encoded.is_empty(), "{i}");
        assert!(out.iter().all(|&b| b == 0), "{i}");
    }
}

/// Before any failure, signing and verifying outside the module, over RIPEMD-160, never run the
/// ECDSA self-test: they are behind the module-wide gate, which runs none. The public key is
/// decoded: deriving it is ECDSA's own gated service.
pub fn assert_outside_the_module_admitted() {
    let sk =
        ECDSAPrivateKey::<P256, WithoutCollisionResistance<RIPEMD160>>::from_bytes(&[0x11; 32])
            .unwrap();
    let pk: ECDSAPublicKey<P256, RIPEMD160> = decoded(P256_PK);
    let sig = sk.sign_deterministic(b"outside", ()).unwrap();
    assert_eq!(pk.verify(b"outside", (), &sig), Ok(()));
}

/// In the error state, signing and verifying outside the module, over RIPEMD-160 and over SM3,
/// are refused as the module's own are, by the module-wide gate. The keys are decoded, which no
/// gate stops.
pub fn assert_outside_the_module_refused() {
    const REFUSED: SignatureError = SignatureError::SelfTestNotPassed(SelfTestStatus::Failed);
    let sk =
        ECDSAPrivateKey::<P256, WithoutCollisionResistance<RIPEMD160>>::from_bytes(&[0x11; 32])
            .unwrap();
    let pk: ECDSAPublicKey<P256, RIPEMD160> = decoded(P256_PK);
    assert_eq!(sk.sign_deterministic(b"outside", ()), Err(REFUSED));
    assert_eq!(pk.verify(b"outside", (), &[1u8; 64]), Err(REFUSED));
    assert_eq!(
        DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).err(),
        Some(REFUSED)
    );
    let sk = ECDSAPrivateKey::<P256, SM3>::from_bytes(&[0x11; 32]).unwrap();
    let pk: ECDSAPublicKey<P256, SM3> = decoded(P256_PK);
    assert_eq!(SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).err(), Some(REFUSED));
    assert_eq!(VerifyingKey::<_, 64>::create_verifier(&pk, ()).err(), Some(REFUSED));
}
