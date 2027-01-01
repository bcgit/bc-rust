//! LMS and HSS, the stateful hash-based signatures of RFC 8554, as NIST SP 800-208 approves
//! them: signature verification only. [`HSSPublicKey`] verifies an HSS signature (RFC 8554,
//! Section 6.3), the form certificates and CMS carry, a single tree being HSS with one level;
//! [`LMSPublicKey`] verifies a bare LMS signature (Algorithm 6).
//!
//! The parameter sets are those of SP 800-208, Section 4, and no other: [`LMOTS_PARAMETER_SETS`]
//! and [`LMS_PARAMETER_SETS`], over the four hash functions of [`LMSHash`]. A key is of the sets
//! its typecodes name, so there is one key type for all of them, and a key or signature with a
//! typecode outside the tables is refused.
//!
//! # Usage Examples
//!
//! ```rust
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
//! use bouncycastle_core::traits::SignatureFirstVerifier;
//! use bouncycastle_pqc::lms::{HSSPublicKey, LMSHash};
//!
//! // The public key of RFC 8554, Appendix F, Test Case 1.
//! let pk = HSSPublicKey::from_bytes(&bouncycastle_core::hex::decode(
//!     "00000002\
//!      00000005\
//!      00000004\
//!      61a5d57d37f5e46bfb7520806b07a1b8\
//!      50650e3b31fe4a773ea29a07f09cf2ea30e579f0df58ef8e298da0434cb2b878",
//! ).unwrap()).unwrap();
//! assert_eq!(pk.levels(), 2);
//! assert_eq!(pk.hash(), LMSHash::SHA256);
//! assert_eq!(pk.lms_public_key().lms_parameters().name(), "LMS_SHA256_M32_H5");
//!
//! /// A whole message.
//! fn check(pk: &HSSPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
//!     pk.verify(msg, (), sig)
//! }
//!
//! /// A message in pieces: the signature is given first, since the message is hashed behind
//! /// the signature's randomizer.
//! fn check_pieces(pk: &HSSPublicKey, msg: &[&[u8]], sig: &[u8]) -> Result<(), SignatureError> {
//!     let mut verifier = pk.create_verifier_for(sig, ())?;
//!     for piece in msg {
//!         verifier.do_update(piece);
//!     }
//!     verifier.do_verify_final()
//! }
//! ```
//!
//! [`LMSPublicKey`] has the same two roles for a bare LMS signature. A key's encoding is 48 to
//! 60 bytes by its hash and so is not `bouncycastle_core`'s fixed-length `PublicKey`: the key
//! types have `from_bytes` and `encode_out` of their own.
//!
//! # Memory Usage
//!
//! | Hash output | LMS public key | HSS public key |
//! |-------------|----------------|----------------|
//! | 192 bits    | 48 bytes       | 52 bytes       |
//! | 256 bits    | 56 bytes       | 60 bytes       |
//!
//! In memory an [`LMSPublicKey`] is 64 bytes and an [`HSSPublicKey`] 72, whatever the hash.
//!
//! An LMS signature is 12 + n(p + 1) + mh bytes ([`LMSPublicKey::sig_len`]), 780 for
//! LMOTS_SHA256_N24_W8 with LMS_SHA256_M24_H5 and at most [`LMS_MAX_SIG_LEN`]. An HSS signature
//! is 4 bytes and, for each level, an LMS signature, with an LMS public key between two of
//! them; at most [`HSS_MAX_SIG_LEN`].
//!
//! Verification allocates nothing and reads the signature where it is. Its buffers are sized
//! for the largest parameter set, so the peak stack is by hash function and not by parameter
//! set. The signed public keys of an HSS signature of two or more levels are verified one
//! after another before the message's signature is begun, each an LMS verification of its own:
//!
//! | Peak stack, bytes                        | SHA-256 | SHAKE256 |
//! |------------------------------------------|---------|----------|
//! | LMS, one-shot                            | 4,320   | 4,864    |
//! | HSS of one level, one-shot               | 4,464   | 5,008    |
//! | HSS of one level, streaming              | 4,352   | 4,896    |
//! | HSS of two levels, one-shot              | 4,960   | 5,504    |
//! | HSS of two levels, making the verifier   | 5,840   | 6,384    |
//!
//! Measured with `mem_usage_benches/bench_lms_mem_usage` under valgrind massif on 2026-12-30
//! (release build, x86-64, rustc 1.100, one call; the method is in
//! `mem_usage_benches/src/measure.rs`). The streaming figures include the caller's verifier,
//! 528 bytes ([`LMSVerifier`], [`HSSVerifier`]); at two levels the peak is where the verifier
//! is made, the signed public key being verified there, under the frame that is to hold it.
//! Signatures of three levels or more were not measured.
//!
//! # The `fips` feature
//!
//! The crate's off-by-default `fips` cargo feature adds the FIPS 140-3 self-test of LMS and HSS
//! verification (`self_test`: an HSS signature of two levels over SHA-256 and one of one level
//! over SHAKE256, each accepted, and rejected over a changed message) and gates both on it:
//! `verify` and `create_verifier_for` of either key run it on first use, and return
//! `SignatureError::SelfTestNotPassed`, ahead of any error of the signature's, if it fails or the
//! module is in the error state. A verifier made before a failure stops at its next call, its
//! update with a panic and its final with that error. Decoding, encoding, copying, comparing and
//! printing a key compute no hash and have no gate. The self-test takes some 10 ms and 4,048
//! bytes of stack (release build, x86-64, 2027-01-01, measured as the table above is). It is a
//! self-test, not a validated module.
//!
//! `bouncycastle_fips::approved` names the two key types. SP 800-208, Section 8.2 is what a
//! module that only verifies has to meet, and the parameter sets here meet it. LMS has CAVP
//! testing, and HSS, which has none, can be vendor-affirmed over it (FIPS 140-3 IG C.O;
//! crypto/fips/README.md, "Scope"). The `hss` and `lms` commands of both CLIs verify
//! these signatures, and `bouncycastle-pkix` HSS ones in certificates and in CMS.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - The library verifies LMS and HSS signatures and does not make them, and has no private
//!   key type. A private key signs each message with a one-time key it must never use twice,
//!   which software cannot promise of a key that can be copied or restored, and SP 800-208,
//!   Section 8.1 keeps signing out of it: "Implementations of the key generation and signature
//!   algorithms in this document shall only be validated for use within hardware cryptographic
//!   modules."
//! - Only the parameter sets of SP 800-208, Section 4 are accepted, in every build, and within
//!   one key only one hash function: that of an LMS tree is that of its LM-OTS keys, and that
//!   of the tree at level 0 of an HSS instance is that of every tree below it. A signature
//!   that breaks either rule is refused, not verified.
//! - A 192-bit hash gives the strength of AES-192 and a 256-bit hash that of AES-256 (RFC
//!   9858, Section 8); [`LMSHash::security_strength`] says which a key has.
//! - LMS and HSS have no context input. What a signature is for is the application's to bind
//!   into the message.
//! - Everything a verification handles is public: the key, the signature and the hashes
//!   computed from them. Nothing is held in a `Secret`, nothing is wiped from the stack, and
//!   the time taken depends on the signature. The message is absorbed by the hash and is not
//!   kept.

mod hash;
mod hss;
mod lmots;
// The family layout names the primitive's main file after it, as `mldsa/mldsa.rs` does.
#[allow(clippy::module_inception)]
mod lms;
mod params;
#[cfg(feature = "fips")]
mod self_test;

pub use hss::{HSS, HSSPublicKey, HSSVerifier};
pub use lms::{LMS, LMSPublicKey, LMSVerifier};
pub use params::{LMOTSParameters, LMSHash, LMSParameters};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

pub use params::{
    HSS_MAX_LEVELS, HSS_MAX_PK_LEN, HSS_MAX_SIG_LEN, LMOTS_PARAMETER_SETS, LMS_MAX_PK_LEN,
    LMS_MAX_SIG_LEN, LMS_PARAMETER_SETS,
};
