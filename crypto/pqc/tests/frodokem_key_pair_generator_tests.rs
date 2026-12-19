//! `KeyPairGenerator` for the `frodokem` parameter sets, through the core test framework: all
//! eight, in every build.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_pqc::frodokem::{
    FrodoKEM976AESPrivateKey, FrodoKEM976SHAKEPrivateKey, FrodoKEM1344AESPrivateKey,
    FrodoKEM1344SHAKEPrivateKey, eFrodoKEM976AESPrivateKey, eFrodoKEM976SHAKEPrivateKey,
    eFrodoKEM1344AESPrivateKey, eFrodoKEM1344SHAKEPrivateKey,
};

#[test]
fn frodokem_keys_generate() {
    let framework = TestFrameworkKeyPairGenerator::new();
    // A fixed-seed RNG of 4096 bytes that do not repeat within a draw, so that a failure
    // reproduces and two consecutive generations still differ.
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 4096, _>(|i| {
        ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
    }));
    framework.test::<FrodoKEM976SHAKEPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM1344SHAKEPrivateKey>(&mut rng);
    framework.test::<FrodoKEM976AESPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM1344AESPrivateKey>(&mut rng);
    framework.test::<FrodoKEM1344SHAKEPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM976SHAKEPrivateKey>(&mut rng);
    framework.test::<FrodoKEM1344AESPrivateKey>(&mut rng);
    framework.test::<eFrodoKEM976AESPrivateKey>(&mut rng);
}
