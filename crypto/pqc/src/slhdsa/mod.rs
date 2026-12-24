//! SLH-DSA, the stateless hash-based digital signature algorithm of FIPS 205, in its twelve
//! parameter sets: SHA2 or SHAKE, at 128, 192 or 256 bits, each in a small form (`s`, smaller
//! signatures, slower signing) and a fast one (`f`). [`SLHDSA_SHA2_128s`] and the like are the
//! algorithm markers; the keys sign through the one-shot roles of `bouncycastle_core`, and
//! [`hash_slhdsa`] is the pre-hash form, HashSLH-DSA, which also streams.
//!
//! # Usage Examples
//!
//! ```rust
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128fPrivateKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = SLHDSA_SHA2_128fPrivateKey::generate(&mut rng).unwrap();
//!
//! let msg = b"The quick brown fox";
//! let sig = sk.sign(msg, b"my protocol", &mut rng).unwrap();
//!
//! match pk.verify(msg, b"my protocol", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//! ```
//!
//! Deterministic signing, and keys generated into storage the caller holds, so that no copy of the
//! private key is left behind by a move:
//!
//! ```rust
//! use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_pqc::slhdsa::{SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192f_SIG_LEN, SLHDSATrait};
//! use bouncycastle_pqc::slhdsa::{SLHDSA_SHAKE_192fPrivateKey, SLHDSA_SHAKE_192fPublicKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut pk = SLHDSA_SHAKE_192fPublicKey::zeroized();
//! let mut sk = SLHDSA_SHAKE_192fPrivateKey::zeroized();
//! SLHDSA_SHAKE_192f::keygen_out(&mut HashDRBG_SHA512::new_from_os(), &mut pk, &mut sk).unwrap();
//!
//! // A signature is up to 49,856 bytes; `_out` writes it where the caller wants it.
//! let mut sig = Box::new([0u8; SLHDSA_SHAKE_192f_SIG_LEN]);
//! sk.sign_deterministic_out(b"message", b"", &mut sig).unwrap();
//! pk.verify(b"message", b"", sig.as_slice()).unwrap();
//! ```
//!
//! Keys are encoded with `bouncycastle_core::traits::{PublicKey, PrivateKey}`, and a pair can be
//! checked with [`SLHDSATrait::keypair_consistency_check`]. A verifier that has the signature
//! before the message takes the message in pieces, the public key being a
//! [`SignatureFirstVerifyingKey`](bouncycastle_core::signature_key::SignatureFirstVerifyingKey);
//! signing reads the message twice and cannot. The pre-hash form is on the [`hash_slhdsa`]
//! page.
//!
//! # Memory Usage
//!
//! | Parameter set   | PK bytes | SK bytes | Signature bytes |
//! |-----------------|----------|----------|-----------------|
//! | SLH-DSA-*-128s  | 32       | 64       | 7,856           |
//! | SLH-DSA-*-128f  | 32       | 64       | 17,088          |
//! | SLH-DSA-*-192s  | 48       | 96       | 16,224          |
//! | SLH-DSA-*-192f  | 48       | 96       | 35,664          |
//! | SLH-DSA-*-256s  | 64       | 128      | 29,792          |
//! | SLH-DSA-*-256f  | 64       | 128      | 49,856          |
//!
//! The key objects hold exactly their encodings (`size_of` is the PK or SK length).
//!
//! Peak stack usage of each operation, measured with `mem_usage_benches/bench_slhdsa_mem_usage`
//! under valgrind massif on 2026-12-20 (release build, x86-64, rustc 1.97 nightly, one call; the
//! method is in `mem_usage_benches/src/measure.rs`):
//!
//! | Parameter set      | KeyGen  | Sign    | `sign_out` | Verify | Hash sign | Hash verify |
//! |--------------------|---------|---------|------------|--------|-----------|-------------|
//! | SLH-DSA-SHA2-128s  |   6,240 |  30,288 |   7,008 |   2,432 |   7,904 |   3,264 |
//! | SLH-DSA-SHA2-128f  |   3,168 |  55,088 |   4,128 |   2,400 |   5,024 |   3,232 |
//! | SLH-DSA-SHA2-192s  |   9,280 |  58,624 |  10,496 |   3,536 |  11,616 |   4,560 |
//! | SLH-DSA-SHA2-192f  |   4,960 | 113,344 |   6,912 |   3,552 |   8,032 |   4,576 |
//! | SLH-DSA-SHA2-256s  |   8,864 |  99,360 |  10,528 |   3,616 |  11,664 |   4,640 |
//! | SLH-DSA-SHA2-256f  |   5,856 | 156,528 |   7,520 |   3,584 |   8,640 |   4,608 |
//! | SLH-DSA-SHAKE-128s |  12,768 |  36,288 |  13,600 |   4,960 |  15,088 |   6,400 |
//! | SLH-DSA-SHAKE-128f |   6,720 |  57,904 |   7,504 |   4,896 |   9,008 |   6,304 |
//! | SLH-DSA-SHAKE-192s |  13,072 |  61,584 |  13,792 |   5,040 |  15,312 |   6,480 |
//! | SLH-DSA-SHAKE-192f |   6,928 | 113,696 |   7,584 |   4,928 |   9,088 |   6,336 |
//! | SLH-DSA-SHAKE-256s |  12,080 | 101,296 |  12,800 |   4,976 |  14,320 |   6,432 |
//! | SLH-DSA-SHAKE-256f |   7,984 | 157,328 |   8,640 |   4,976 |  10,160 |   6,384 |
//!
//! Values are in bytes, and are what the operation uses below its caller: the signature buffer
//! the caller holds for `sign_out`, a streaming signer or a verifier is not in them, and the key
//! pair KeyGen returns is. `sign` returns
//! the signature by value and holds two more copies of it on the way, so the `_out` one-shots are
//! the way to sign on a small stack. The hash columns are HashSLH-DSA's streaming signer and
//! verifier under the set's registered hash.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, SLH-DSA carries its FIPS 140-3 self-test
//! (CAST), `self_test()`, and `self_test_status()`. This is a self-test, not a validated module;
//! the `bouncycastle-fips` crate documents the requirements, and `self_test()` what it runs.
//!
//! * Key generation, [`SLHDSATrait::keypair_consistency_check`], signing and verifying, the
//!   making of a signer or verifier, and [`hazmat`]'s signing and verifying, of SLH-DSA and
//!   HashSLH-DSA on every parameter set, return `SignatureError::SelfTestNotPassed` until the
//!   self-test has passed. If it has not run, the first of them runs it, after the SHA-256,
//!   SHA-512, HMAC and SHA-3 self-tests; others called meanwhile wait for that run.
//!   `hazmat`'s `keygen_internal`, which returns no `Result`, panics instead.
//! * Decoding a key, `pub_key` and `as_prehash` compute nothing and are not gated. A private
//!   key's `encode` and `encode_out` do not wait for the self-test, but a plaintext private key
//!   is data output: they panic in the error state and, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, unless the software integrity test has passed.
//! * Every generated key pair passes a pair-wise consistency test before it is returned: the
//!   public key handed back is the PK.seed and PK.root of the private key. A pair that fails is
//!   zeroized, the call returns `SignatureError::ConsistencyCheckFailed`, and the module enters
//!   the error state.
//! * A failure of any self-test puts the module in the error state for the rest of the process:
//!   every service above is refused, a signer or verifier that already exists panics on its next
//!   update or final, and so does a call its gate had admitted before the failure, at its next
//!   hash.
//!
//! The self-test signs on the stack of whichever call runs it, so the first use of SLH-DSA takes
//! about 23 KB more stack than a later one (x86-64, optimised) and about 0.1 s. Where that is
//! too much, call `self_test()`, or `bouncycastle-fips`'s `power_on_self_tests()`, once from a
//! context with the room.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - SK.seed and SK.prf are the private key. Key generation draws them, and PK.seed, from an RNG
//!   that must have at least the parameter set's strength (FIPS 205, Section 3.1), and refuses a
//!   weaker one.
//! - Hedged signing draws 𝑛 fresh bytes, 𝑎𝑑𝑑𝑟𝑛𝑑, per signature; FIPS 205, Section 9.2 recommends
//!   it "on platforms where side-channel attacks are a concern". The deterministic form uses
//!   PK.seed instead, so the same message always gives the same signature; it does not weaken
//!   the key.
//! - The context binds a signature to its use, and must be something the application knows, not
//!   read off the wire. It is at most 255 bytes.
//! - Decoding a key checks only its length. [`SLHDSATrait::keypair_consistency_check`] makes
//!   Section 3.1's private-key check, a key generation's worth of hashing.
//! - SLH-DSA signatures are not message-bound (FIPS 205, Section 11): the key's owner can find
//!   two messages with one signature at less than the set's strength, except for the 128f sets.
//! - What steers control flow and memory access is the public digest H_msg; secret values reach
//!   only hash inputs. SK.seed, SK.prf and 𝑎𝑑𝑑𝑟𝑛𝑑, the WOTS+ and FORS secret values a key
//!   generation or signature computes and does not reveal, and the hash states that absorb any of
//!   them, are held in `Secret`s and wiped on drop. The secret values a signature reveals are
//!   computed in place in the caller's signature buffer.
//! - [`hazmat`] generates a key pair from the three seeds, and signs and verifies a message as
//!   given, without 𝑀′: for testing, and for an 𝑀′ built elsewhere.

// `SLHDSAParams::Hash` is bounded on the sealed, unnameable `HashSuite`, whose methods take the
// module-private `ADRS`.
#![allow(private_bounds, private_interfaces)]

mod adrs;
mod aux_functions;
mod fors;
pub mod hash_slhdsa;
mod hash_suite;
pub mod hazmat;
mod ht;
mod mgf1;
mod params;
#[cfg(feature = "fips")]
mod self_test;
// The family layout names the primitive's main file after it, as `mldsa/mldsa.rs` does.
#[allow(clippy::module_inception)]
mod slhdsa;
mod slhdsa_keys;
mod wots;
mod xmss;

/*** Exported types ***/
pub use params::SLHDSAParams;
pub use params::{
    SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128sParams, SLHDSA_SHA2_192fParams, SLHDSA_SHA2_192sParams,
    SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
};
pub use params::{
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams,
};

pub use hash_slhdsa::{HashSLHDSA, HashSLHDSAPrivateKey, HashSLHDSAPublicKey};
pub use hash_slhdsa::{
    HashSLHDSA_SHA2_128f_with_SHA256, HashSLHDSA_SHA2_128s_with_SHA256,
    HashSLHDSA_SHA2_192f_with_SHA512, HashSLHDSA_SHA2_192s_with_SHA512,
    HashSLHDSA_SHA2_256f_with_SHA512, HashSLHDSA_SHA2_256s_with_SHA512,
    HashSLHDSA_SHAKE_128f_with_SHAKE128, HashSLHDSA_SHAKE_128s_with_SHAKE128,
    HashSLHDSA_SHAKE_192f_with_SHAKE256, HashSLHDSA_SHAKE_192s_with_SHAKE256,
    HashSLHDSA_SHAKE_256f_with_SHAKE256, HashSLHDSA_SHAKE_256s_with_SHAKE256,
};
pub use hash_slhdsa::{HashSLHDSASigner, HashSLHDSAVerifier};
pub use params::{PrivateKeyLen, PublicKeyLen, SignatureLen};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};
pub use slhdsa::{SLHDSA, SLHDSATrait, SLHDSAVerifier};
pub use slhdsa::{
    SLHDSA_SHA2_128f, SLHDSA_SHA2_128s, SLHDSA_SHA2_192f, SLHDSA_SHA2_192s, SLHDSA_SHA2_256f,
    SLHDSA_SHA2_256s, SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128s, SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192s,
    SLHDSA_SHAKE_256f, SLHDSA_SHAKE_256s,
};
pub use slhdsa_keys::{
    SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_128sPrivateKey, SLHDSA_SHA2_192fPrivateKey,
    SLHDSA_SHA2_192sPrivateKey, SLHDSA_SHA2_256fPrivateKey, SLHDSA_SHA2_256sPrivateKey,
    SLHDSA_SHAKE_128fPrivateKey, SLHDSA_SHAKE_128sPrivateKey, SLHDSA_SHAKE_192fPrivateKey,
    SLHDSA_SHAKE_192sPrivateKey, SLHDSA_SHAKE_256fPrivateKey, SLHDSA_SHAKE_256sPrivateKey,
};
pub use slhdsa_keys::{
    SLHDSA_SHA2_128fPublicKey, SLHDSA_SHA2_128sPublicKey, SLHDSA_SHA2_192fPublicKey,
    SLHDSA_SHA2_192sPublicKey, SLHDSA_SHA2_256fPublicKey, SLHDSA_SHA2_256sPublicKey,
    SLHDSA_SHAKE_128fPublicKey, SLHDSA_SHAKE_128sPublicKey, SLHDSA_SHAKE_192fPublicKey,
    SLHDSA_SHAKE_192sPublicKey, SLHDSA_SHAKE_256fPublicKey, SLHDSA_SHAKE_256sPublicKey,
};
pub use slhdsa_keys::{SLHDSAPrivateKey, SLHDSAPublicKey};

/*** Exported constants ***/
pub use params::{
    SLH_DSA_SHA2_128f_NAME, SLH_DSA_SHA2_128s_NAME, SLH_DSA_SHA2_192f_NAME, SLH_DSA_SHA2_192s_NAME,
    SLH_DSA_SHA2_256f_NAME, SLH_DSA_SHA2_256s_NAME,
};
pub use params::{
    SLH_DSA_SHAKE_128f_NAME, SLH_DSA_SHAKE_128s_NAME, SLH_DSA_SHAKE_192f_NAME,
    SLH_DSA_SHAKE_192s_NAME, SLH_DSA_SHAKE_256f_NAME, SLH_DSA_SHAKE_256s_NAME,
};
pub use slhdsa::{
    SLHDSA_SHA2_128f_PK_LEN, SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128f_SK_LEN,
    SLHDSA_SHA2_128s_PK_LEN, SLHDSA_SHA2_128s_SIG_LEN, SLHDSA_SHA2_128s_SK_LEN,
    SLHDSA_SHA2_192f_PK_LEN, SLHDSA_SHA2_192f_SIG_LEN, SLHDSA_SHA2_192f_SK_LEN,
    SLHDSA_SHA2_192s_PK_LEN, SLHDSA_SHA2_192s_SIG_LEN, SLHDSA_SHA2_192s_SK_LEN,
    SLHDSA_SHA2_256f_PK_LEN, SLHDSA_SHA2_256f_SIG_LEN, SLHDSA_SHA2_256f_SK_LEN,
    SLHDSA_SHA2_256s_PK_LEN, SLHDSA_SHA2_256s_SIG_LEN, SLHDSA_SHA2_256s_SK_LEN,
    SLHDSA_SHAKE_128f_PK_LEN, SLHDSA_SHAKE_128f_SIG_LEN, SLHDSA_SHAKE_128f_SK_LEN,
    SLHDSA_SHAKE_128s_PK_LEN, SLHDSA_SHAKE_128s_SIG_LEN, SLHDSA_SHAKE_128s_SK_LEN,
    SLHDSA_SHAKE_192f_PK_LEN, SLHDSA_SHAKE_192f_SIG_LEN, SLHDSA_SHAKE_192f_SK_LEN,
    SLHDSA_SHAKE_192s_PK_LEN, SLHDSA_SHAKE_192s_SIG_LEN, SLHDSA_SHAKE_192s_SK_LEN,
    SLHDSA_SHAKE_256f_PK_LEN, SLHDSA_SHAKE_256f_SIG_LEN, SLHDSA_SHAKE_256f_SK_LEN,
    SLHDSA_SHAKE_256s_PK_LEN, SLHDSA_SHAKE_256s_SIG_LEN, SLHDSA_SHAKE_256s_SK_LEN,
};
