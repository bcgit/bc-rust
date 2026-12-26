//! `Debug` of a Composite ML-DSA private key prints in the FIPS 140-3 error state what it printed
//! before it, and passes no gate: it runs no self-test in a process that has run none. Its own
//! test binary, as the self-test statuses and the error state are process-global.

use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_fips::self_test_status;
use bouncycastle_hybrid::mldsa_composite::{
    CompositeMLDSAPrivateKey, MLDSA44_Ed25519_SHA512, MLDSA65_ECDSA_P256_SHA512,
};

type EdKey = CompositeMLDSAPrivateKey<MLDSA44_Ed25519_SHA512>;
type ECKey = CompositeMLDSAPrivateKey<MLDSA65_ECDSA_P256_SHA512>;

/// A 32-byte ML-DSA seed, then 32 bytes that are an Ed25519 private key and a P-256 scalar.
const SK_LEN: usize = 64;

fn assert_shows_an_identifier(shown: &str, key_type: &str) {
    let id = shown.strip_prefix(key_type).and_then(|s| s.strip_prefix('('));
    let id = id.and_then(|s| s.strip_suffix(')')).unwrap_or_else(|| panic!("{shown}"));
    assert_eq!(id.len(), 40, "{shown}");
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{shown}");
}

#[test]
fn a_composite_mldsa_private_key_prints_in_every_state() {
    // A key never filled, in a process that has run no self-test: printing it runs none.
    let unfilled = EdKey::zeroized();
    assert_eq!(self_test_status(SelfTestedAlgorithm::MLDSA), SelfTestStatus::NotRun);
    assert_eq!(format!("{unfilled:?}"), "CompositeMLDSAPrivateKey<MLDSA44-Ed25519-SHA512>(no key)");
    assert_eq!(self_test_status(SelfTestedAlgorithm::MLDSA), SelfTestStatus::NotRun);

    let ed = <EdKey as PrivateKey<SK_LEN>>::from_bytes(&[0x11u8; SK_LEN]).unwrap();
    let ec = <ECKey as PrivateKey<SK_LEN>>::from_bytes(&[0x22u8; SK_LEN]).unwrap();
    let shown = [format!("{ed:?}"), format!("{ec:?}")];
    assert_shows_an_identifier(&shown[0], "CompositeMLDSAPrivateKey<MLDSA44-Ed25519-SHA512>");
    assert_shows_an_identifier(&shown[1], "CompositeMLDSAPrivateKey<MLDSA65-ECDSA-P256-SHA512>");

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    assert_eq!([format!("{ed:?}"), format!("{ec:?}")], shown);
    assert_eq!(format!("{unfilled:?}"), "CompositeMLDSAPrivateKey<MLDSA44-Ed25519-SHA512>(no key)");
}
