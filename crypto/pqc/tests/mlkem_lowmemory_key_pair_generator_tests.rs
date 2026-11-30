//! `KeyPairGenerator` for every `mlkem_lowmemory` parameter set, through the core test framework.

use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_pqc::mlkem_lowmemory::{
    MLKEM512SeedPrivateKey, MLKEM768SeedPrivateKey, MLKEM1024SeedPrivateKey,
};
use bouncycastle_rng::DefaultRNG;

#[test]
fn mlkem_lowmemory_keys_generate() {
    let framework = TestFrameworkKeyPairGenerator::new();
    let mut rng = DefaultRNG::default();
    framework.test::<MLKEM512SeedPrivateKey>(&mut rng);
    framework.test::<MLKEM768SeedPrivateKey>(&mut rng);
    framework.test::<MLKEM1024SeedPrivateKey>(&mut rng);
}
