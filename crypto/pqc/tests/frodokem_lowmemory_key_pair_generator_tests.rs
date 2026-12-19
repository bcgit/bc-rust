//! `KeyPairGenerator` for the `frodokem_lowmemory` seed keys, through the core test framework: all
//! eight, in every build.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_pqc::frodokem_lowmemory::{
    FrodoKEM976AESSeedPrivateKey, FrodoKEM976SHAKESeedPrivateKey, FrodoKEM1344AESSeedPrivateKey,
    FrodoKEM1344SHAKESeedPrivateKey, eFrodoKEM976AESSeedPrivateKey,
    eFrodoKEM976SHAKESeedPrivateKey, eFrodoKEM1344AESSeedPrivateKey,
    eFrodoKEM1344SHAKESeedPrivateKey,
};

#[test]
fn frodokem_seed_keys_generate() {
    let framework = TestFrameworkKeyPairGenerator::new();
    // A fixed-seed RNG of 4096 bytes that do not repeat within a draw, so that a failure
    // reproduces and two consecutive generations still differ.
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 4096, _>(|i| {
        ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
    }));
    framework.test::<FrodoKEM976SHAKESeedPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM1344SHAKESeedPrivateKey>(&mut rng);
    framework.test::<FrodoKEM976AESSeedPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM1344AESSeedPrivateKey>(&mut rng);
    framework.test::<FrodoKEM1344SHAKESeedPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM976SHAKESeedPrivateKey>(&mut rng);
    framework.test::<FrodoKEM1344AESSeedPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM976AESSeedPrivateKey>(&mut rng);
}
