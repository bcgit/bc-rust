//! What Composite ML-DSA reports in the FIPS 140-3 error state: the module's refusal, and not a
//! fault of the key or signature it was given. Its own test binary, as the error state is
//! process-global and permanent.

use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_hybrid::mldsa_composite::{CompositeMLDSAPrivateKey, MLDSA44_Ed25519_SHA512};

type Key = CompositeMLDSAPrivateKey<MLDSA44_Ed25519_SHA512>;

/// A 32-byte ML-DSA seed and a 32-byte Ed25519 private key.
const SK_LEN: usize = 64;
/// An ML-DSA-44 signature (FIPS 204 Table 2) and an Ed25519 one.
const SIG_LEN: usize = 2420 + 64;

const BAD_SEED: &str = "the ML-DSA seed is not a usable seed";

#[test]
fn a_refusal_of_the_module_is_not_reported_as_a_bad_key_or_signature() {
    let encoding = [0x11u8; SK_LEN];
    let mut zero_seed = encoding;
    zero_seed[..32].fill(0);

    // Operational: a good encoding decodes, and an all-zero seed is the encoding's fault.
    let sk = <Key as PrivateKey<SK_LEN>>::from_bytes(&encoding).unwrap();
    let pk = sk.pub_key().unwrap();
    assert_eq!(
        <Key as PrivateKey<SK_LEN>>::from_bytes(&zero_seed).err(),
        Some(KeyDecodingError(BAD_SEED))
    );
    // No signature, so its ML-DSA half is refused.
    let sig = [0u8; SIG_LEN];
    assert_eq!(
        pk.verify_ph(&[0u8; 64], b"", &sig),
        Err(SignatureError::SignatureVerificationFailed)
    );

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    // The same good encoding: the module refuses, and the seed is not blamed.
    let refused = <Key as PrivateKey<SK_LEN>>::from_bytes(&encoding).err().unwrap();
    assert_ne!(refused, KeyDecodingError(BAD_SEED));
    assert!(refused.0.contains("FIPS 140-3"), "{refused}");
    let mut target = Key::zeroized();
    assert_eq!(Key::from_bytes_out(&encoding, &mut target), Err(refused));

    // Verification over a digest the caller made hashes nothing itself, so it reaches the
    // components, whose refusal is the module's and not a verdict on the signature.
    assert!(matches!(
        pk.verify_ph(&[0u8; 64], b"", &sig),
        Err(SignatureError::SelfTestNotPassed(_))
    ));
    assert!(matches!(sk.pub_key(), Err(SignatureError::SelfTestNotPassed(_))));
}
