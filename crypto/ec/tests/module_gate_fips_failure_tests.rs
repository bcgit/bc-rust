//! With the `fips` feature: a self-test failure puts the module in the error state, which refuses
//! every new service of this crate that has no self-test of its own, stops the keys and workers
//! that already exist, and cannot be left: AS03.07 (quoted in the `bouncycastle-fips` crate
//! docs) has no exception for a service that is not an approved one. Its own test binary, as the
//! error state is process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_ec::P256;
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::x25519::X25519PrivateKey;
use module_gate_common::{
    assert_every_curve_multiplies, assert_every_made_key_has_stopped, assert_every_worker_stops,
    assert_no_service_is_made, make_every_service, panic_message, rng,
};

#[test]
fn a_failure_stops_new_and_existing_services_for_good() {
    let made = make_every_service();
    assert_every_curve_multiplies();
    let (_, d) = X25519PrivateKey::generate(&mut rng()).unwrap();
    let (scalar, _) = P256::keygen_extra_bits(&mut rng()).unwrap();

    // Every worker is made before the failure, and has stopped after it.
    assert_every_worker_stops(&made, || enter_error_state(SelfTestedAlgorithm::AES));

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    // The panic of a function with no `Result` names the service and the algorithm whose
    // failure entered the error state.
    assert_eq!(
        panic_message(|| P256::multiply_base_point(&scalar)),
        "P-256 scalar multiplication cannot be used: the module is in the FIPS 140-3 error state \
         since the AES self-test failed"
    );
    assert_eq!(
        panic_message(|| bouncycastle_core::traits::PrivateKey::encode(&d)),
        "X25519 cannot be used: the module is in the FIPS 140-3 error state since the AES \
         self-test failed"
    );
    assert_no_service_is_made();
    assert_every_made_key_has_stopped(&made);
    // Nothing takes the module out of the error state, so asking again changes nothing.
    assert_no_service_is_made();
    assert_every_made_key_has_stopped(&made);
}
