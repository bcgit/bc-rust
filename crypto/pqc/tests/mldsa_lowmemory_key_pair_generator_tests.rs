//! `KeyPairGenerator` for every `mldsa_lowmemory` parameter set, through the core test framework.

use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_pqc::mldsa_lowmemory::{
    MLDSA44SeedPrivateKey, MLDSA65SeedPrivateKey, MLDSA87SeedPrivateKey,
};
use bouncycastle_rng::DefaultRNG;

#[test]
fn mldsa_lowmemory_keys_generate() {
    let framework = TestFrameworkKeyPairGenerator::new();
    let mut rng = DefaultRNG::default();
    framework.test::<MLDSA44SeedPrivateKey>(&mut rng);
    framework.test::<MLDSA65SeedPrivateKey>(&mut rng);
    framework.test::<MLDSA87SeedPrivateKey>(&mut rng);
}
