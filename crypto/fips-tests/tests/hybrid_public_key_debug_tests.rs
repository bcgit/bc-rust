//! `Debug` and `Display` of an X25519MLKEM768 public key print in the FIPS 140-3 error state
//! what they printed before it: they show the ML-KEM key's XOR-folded identifier and the X25519
//! key, and run no hash. Its own test binary, as the error state is process-global and
//! permanent.

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_hybrid::x25519mlkem768::{PK_LEN, X25519MLKEM768PublicKey};

#[test]
fn an_x25519mlkem768_public_key_prints_in_the_error_state() {
    // Every 12-bit coefficient of the ML-KEM half is 0x111, which is below q.
    let pk = X25519MLKEM768PublicKey::from_bytes(&[0x11u8; PK_LEN]).unwrap();
    let shown = format!("{pk:?} {pk}");
    assert!(
        shown.starts_with("X25519MLKEM768PublicKey { mlkem: MLKEMPublicKey<ML-KEM-768>("),
        "{shown}"
    );

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    assert_eq!(format!("{pk:?} {pk}"), shown);
}
