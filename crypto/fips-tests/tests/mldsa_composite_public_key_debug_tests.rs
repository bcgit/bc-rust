//! `Debug` of a Composite ML-DSA public key prints in the FIPS 140-3 error state what it printed
//! before it: it shows the Ed25519 key and the ML-DSA key's identifier, a fold of the `tr` it
//! has held since it was decoded, and runs no hash. Decoding one takes that hash, and is
//! refused there. Its own test binary, as the error state is process-global and permanent.

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_hybrid::mldsa_composite::{CompositeMLDSAPublicKey, MLDSA44_Ed25519_SHA512};

const MLDSA44_PK_LEN: usize = 1312;
const PK_LEN: usize = MLDSA44_PK_LEN + 32;

const ED25519_PK: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

#[test]
fn a_composite_mldsa_public_key_prints_in_the_error_state() {
    // Any 1312 bytes are an ML-DSA-44 public key; the Ed25519 half is the public key of RFC 8032
    // Section 7.1's TEST 1, as crypto/ec/tests/ed_ed25519_rfc8032_tests.rs has it.
    let mut encoding = [0x11u8; PK_LEN];
    encoding[MLDSA44_PK_LEN..].copy_from_slice(&ED25519_PK);
    let pk = <CompositeMLDSAPublicKey<MLDSA44_Ed25519_SHA512> as PublicKey<PK_LEN>>::from_bytes(
        &encoding,
    )
    .unwrap();
    let shown = format!("{pk:?}");
    assert!(shown.contains("mldsa: MLDSAPublicKey<ML-DSA-44>("), "{shown}");

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    assert_eq!(format!("{pk:?}"), shown);
    let refused =
        <CompositeMLDSAPublicKey<MLDSA44_Ed25519_SHA512> as PublicKey<PK_LEN>>::from_bytes(
            &encoding,
        )
        .err()
        .unwrap();
    assert!(refused.0.starts_with("Composite ML-DSA cannot be used: "), "{refused:?}");
}
