//! `Debug` of an X25519MLKEM768 private key prints in the FIPS 140-3 error state what it printed
//! before it. Its own test binary, as the error state is process-global and permanent.

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_hybrid::x25519mlkem768::X25519MLKEM768PrivateKey;
use bouncycastle_rng::HashDRBG_SHA512;

#[test]
fn an_x25519mlkem768_private_key_prints_in_the_error_state() {
    let (_, sk) = X25519MLKEM768PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
    let unfilled = X25519MLKEM768PrivateKey::zeroized();
    let shown = format!("{sk:?}");
    let id = shown.strip_prefix("X25519MLKEM768PrivateKey(").and_then(|s| s.strip_suffix(')'));
    let id = id.unwrap_or_else(|| panic!("{shown}"));
    assert_eq!(id.len(), 40, "{shown}");
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{shown}");
    assert_eq!(format!("{unfilled:?}"), "X25519MLKEM768PrivateKey(no key)");

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    assert_eq!(format!("{sk:?}"), shown);
    assert_eq!(format!("{unfilled:?}"), "X25519MLKEM768PrivateKey(no key)");
}
