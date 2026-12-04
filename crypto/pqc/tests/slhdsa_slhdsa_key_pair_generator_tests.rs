//! `KeyPairGenerator` for the `slhdsa` keys, through the core test framework. The impl is generic
//! over the parameter set, so it runs over the fast `f` sets of both families, whose key
//! generation is the cheapest.

use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_pqc::slhdsa::{
    SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_192fPrivateKey, SLHDSA_SHA2_256fPrivateKey,
    SLHDSA_SHAKE_128fPrivateKey, SLHDSA_SHAKE_192fPrivateKey, SLHDSA_SHAKE_256fPrivateKey,
};
use bouncycastle_rng::DefaultRNG;

#[test]
fn slhdsa_keys_generate() {
    let framework = TestFrameworkKeyPairGenerator::new();
    let mut rng = DefaultRNG::default();
    framework.test::<SLHDSA_SHA2_128fPrivateKey>(&mut rng);
    framework.test::<SLHDSA_SHA2_192fPrivateKey>(&mut rng);
    framework.test::<SLHDSA_SHA2_256fPrivateKey>(&mut rng);
    framework.test::<SLHDSA_SHAKE_128fPrivateKey>(&mut rng);
    framework.test::<SLHDSA_SHAKE_192fPrivateKey>(&mut rng);
    framework.test::<SLHDSA_SHAKE_256fPrivateKey>(&mut rng);
}
