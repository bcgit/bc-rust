//! `pqc::mldsa_lowmemory` as the `form` of the `mldsa_lowmemory_fips_*` test binaries: its types
//! under the names `mldsa_fips_common` uses, and what only this module has, which is the
//! constructors of a key from its seed and the encoding of FIPS 204, Algorithm 24.

#![allow(dead_code)]

use crate::mldsa_fips_common::{CountingRng, Keys, panic_message, seed};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::SelfTestedAlgorithm;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::PrivateKey;
pub use bouncycastle_pqc::mldsa_lowmemory::hash_mldsa::{HashMLDSASigner, HashMLDSAVerifier};
pub use bouncycastle_pqc::mldsa_lowmemory::{
    MLDSA44 as Alg, MLDSA44_FULL_SK_LEN as FULL_SK_LEN, MLDSA44_PK_LEN as PK_LEN,
    MLDSA44_SIG_LEN as SIG_LEN, MLDSA44_SK_LEN as SK_LEN, MLDSA44Params as Params,
    MLDSA44PublicKey as Pk, MLDSA44SeedPrivateKey as Sk, MLDSA65SeedPrivateKey as Sk65,
    MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MLDSASigner, MLDSATrait, MLDSAVerifier, self_test,
    self_test_status,
};

/// The module's self-tested algorithm.
pub const ALGORITHM: SelfTestedAlgorithm = SelfTestedAlgorithm::MLDSALowMemory;
/// How a refusal of the module that is not a `SignatureError` begins.
pub const REFUSED: &str = "ML-DSA (low-memory) cannot be used: ";
/// The value of `--cfg bouncycastle_fips_corrupt_kat` that fails this module's self-test.
pub const CORRUPT_KAT: &str = "mldsa_lowmemory";

/// The private key in the encoding of FIPS 204, Algorithm 24.
pub fn full_encoding(sk: &Sk) -> [u8; FULL_SK_LEN] {
    sk.encode_full_sk()
}

/// The services only this module has that return a `SignatureError`.
pub fn services(
    keys: &Keys,
    _rng: &mut CountingRng,
) -> Vec<(&'static str, Result<(), SignatureError>)> {
    vec![
        (
            "keygen_from_seed_and_encoded",
            Alg::keygen_from_seed_and_encoded(&seed(), &keys.encoded).map(|_| ()),
        ),
        ("new", Sk::new(&seed()).map(|_| ())),
        ("from_keymaterial", Sk::from_keymaterial(&seed()).map(|_| ())),
    ]
}

/// A private key is not expanded into the encoding of Algorithm 24, and `encode_full_sk_out`
/// leaves its buffer zeroized.
pub fn assert_refused(keys: &Keys) {
    let message = panic_message(|| keys.sk.encode_full_sk::<FULL_SK_LEN>());
    assert!(message.starts_with(REFUSED), "{message}");
    let mut out = [0xA5u8; FULL_SK_LEN];
    let message = panic_message(|| keys.sk.encode_full_sk_out(&mut out));
    assert!(message.starts_with(REFUSED), "{message}");
    assert_eq!(out, [0u8; FULL_SK_LEN]);
}

/// The key of a seed is the key of its encoding, and encodes in full as the other module's key
/// of that seed does.
pub fn assert_admitted(keys: &Keys) {
    assert!(Sk::new(&seed()).unwrap() == keys.sk);
    assert!(Sk::from_keymaterial(&seed()).unwrap() == keys.sk);
    let seed_bytes: [u8; SK_LEN] = keys.sk.encode();
    assert_eq!(&seed_bytes[..], seed().ref_to_bytes());
    let mut out = [0xA5u8; FULL_SK_LEN];
    assert_eq!(keys.sk.encode_full_sk_out(&mut out), FULL_SK_LEN);
    assert_eq!(out, keys.encoded);
}

/// This module makes nothing of a key beyond its signers and verifiers.
pub struct Made<'k>(core::marker::PhantomData<&'k Keys>);

/// [`Made`] of `keys`.
pub fn made(_keys: &Keys) -> Made<'_> {
    Made(core::marker::PhantomData)
}

/// Nothing to stop.
pub fn assert_made_stopped(_first: Made<'_>, _second: Made<'_>, _keys: &Keys, _cause: &str) {}
