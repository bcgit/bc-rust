//! Helpers shared by the `eccdh_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::KeyAgreementError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_digest::x963kdf::X963KDF;
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDH, ECCDHPrivateKey, ECCDHPublicKey, KDFPairing, MatchedHash};
use bouncycastle_ec::{Bp256r1, CurveSM2, P256, P384, Secp256K1};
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

/// A P-256 key, decoded, which is not gated.
pub fn p256_sk() -> ECCDHPrivateKey<P256> {
    ECCDHPrivateKey::from_bytes(&[0x11; 32]).unwrap()
}

/// A P-256 peer key, decoded, which is not gated.
pub fn p256_peer() -> ECCDHPublicKey<P256> {
    ECCDHPublicKey::from_bytes(&P256_PEER).unwrap()
}

/// SEC 1 uncompressed `04 || QCAVSx || QCAVSy` of NIST CAVP `KAS_ECC_CDH_PrimitiveTest.txt`
/// (CAVS 14.1), `[P-256]`, `COUNT = 0`.
const P256_PEER: [u8; 65] = [
    0x04, 0x70, 0x0c, 0x48, 0xf7, 0x7f, 0x56, 0x58, //
    0x4c, 0x5c, 0xc6, 0x32, 0xca, 0x65, 0x64, 0x0d, //
    0xb9, 0x1b, 0x6b, 0xac, 0xce, 0x3a, 0x4d, 0xf6, //
    0xb4, 0x2c, 0xe7, 0xcc, 0x83, 0x88, 0x33, 0xd2, //
    0x87, 0xdb, 0x71, 0xe5, 0x09, 0xe3, 0xfd, 0x9b, //
    0x06, 0x0d, 0xdb, 0x20, 0xba, 0x5c, 0x51, 0xdc, //
    0xc5, 0x94, 0x8d, 0x46, 0xfb, 0xf6, 0x40, 0xdf, //
    0xe0, 0x44, 0x17, 0x82, 0xca, 0xb8, 0x5f, 0xa4, //
    0xac,
];

/// What every ECC CDH service of the module gives for one curve, in order: key generation, key
/// generation into a held key, the public key, a raw agreement and an agreement through the
/// X9.63 KDF; `Ok(())` for each one available.
fn services_of<C, const Z_LEN: usize>(sk: &ECCDHPrivateKey<C>) -> [Result<(), KeyAgreementError>; 5]
where
    C: Curve<FeBytes = [u8; Z_LEN]> + MatchedHash,
    ECCDH<C>: KDFPairing<X963KDF<C::Hash>, 32>,
{
    let mut held = ECCDHPrivateKey::<C>::zeroized();
    let kdf = X963KDF::<C::Hash>::new();
    let params = KDFParams::new(&kdf, b"eccdh fips tests", KeyLen::<32>);
    [
        ECCDHPrivateKey::<C>::generate(&mut rng()).map(|_| ()),
        ECCDHPrivateKey::<C>::generate_out(&mut rng(), &mut held),
        sk.pub_key().map(|_| ()),
        AgreementKey::<RawSharedSecret, Z_LEN>::create_agreement(sk, RawSharedSecret).map(|_| ()),
        AgreementKey::<KDFParams<'_, X963KDF<C::Hash>, 32>, 32>::create_agreement(sk, params)
            .map(|_| ()),
    ]
}

/// [`services_of`] for the curves the checks cover, all in the module: P-256, P-384 and
/// brainpoolP256r1, which FIPS 140-3 IG C.A allows.
fn services() -> [[Result<(), KeyAgreementError>; 5]; 3] {
    [
        services_of(&p256_sk()),
        services_of(&ECCDHPrivateKey::<P384>::from_bytes(&[0x22; 48]).unwrap()),
        services_of(&ECCDHPrivateKey::<Bp256r1>::from_bytes(&[0x44; 32]).unwrap()),
    ]
}

/// Every service of every curve in [`services`] is refused with `status`.
pub fn assert_every_service_refused(status: SelfTestStatus) {
    for (i, curve) in services().into_iter().enumerate() {
        for (j, service) in curve.into_iter().enumerate() {
            assert_eq!(service, Err(KeyAgreementError::SelfTestNotPassed(status)), "{i}, {j}");
        }
    }
}

/// Every service of every curve in [`services`] is available.
pub fn assert_every_service_admitted() {
    for (i, curve) in services().into_iter().enumerate() {
        for (j, service) in curve.into_iter().enumerate() {
            assert_eq!(service, Ok(()), "{i}, {j}");
        }
    }
}

/// ECC CDH on secp256k1 and on the SM2 curve, which are outside the module, generates, derives
/// its public key and agrees whatever the module's state, and never runs the ECC CDH self-test.
pub fn assert_outside_the_module_admitted() {
    let (pk, sk) = ECCDHPrivateKey::<Secp256K1>::generate(&mut rng()).unwrap();
    assert_eq!(sk.pub_key(), Ok(pk));
    let z = sk.agree(&pk, RawSharedSecret).unwrap();
    assert_eq!(z.key_len(), 32);
    let (pk, sk) = ECCDHPrivateKey::<CurveSM2>::generate(&mut rng()).unwrap();
    assert_eq!(sk.pub_key(), Ok(pk));
    let z = sk.agree(&pk, RawSharedSecret).unwrap();
    assert_eq!(z.key_len(), 32);
}
