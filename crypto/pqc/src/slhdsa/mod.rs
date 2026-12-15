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
//! under `valgrind --tool=massif --heap=no --stacks=yes` on 2026-12-04 (release build, x86-64, one
//! call):
//!
//! | Parameter set      | KeyGen  | Sign    | `sign_out` | Verify | Hash sign | Hash verify |
//! |--------------------|---------|---------|------------|--------|-----------|-------------|
//! | SLH-DSA-SHA2-128s  |   6,408 |  30,920 |  15,320 |  11,336 |  16,424 |  12,312 |
//! | SLH-DSA-SHA2-128f  |   3,784 |  56,008 |  22,168 |  20,584 |  23,072 |  21,560 |
//! | SLH-DSA-SHA2-192s  |   9,256 |  59,992 |  27,656 |  20,936 |  29,064 |  22,104 |
//! | SLH-DSA-SHA2-192f  |   5,112 | 114,752 |  43,544 |  40,392 |  44,952 |  41,560 |
//! | SLH-DSA-SHA2-256s  |   8,840 | 100,728 |  41,040 |  34,552 |  42,680 |  35,720 |
//! | SLH-DSA-SHA2-256f  |   5,880 | 157,976 |  58,376 |  54,640 |  59,576 |  55,448 |
//! | SLH-DSA-SHAKE-128s |   6,064 |  30,040 |  14,440 |  12,728 |  16,072 |  14,344 |
//! | SLH-DSA-SHAKE-128f |   4,680 |  56,416 |  22,536 |  21,960 |  24,168 |  23,576 |
//! | SLH-DSA-SHAKE-192s |   6,496 |  55,104 |  22,848 |  21,128 |  24,424 |  22,744 |
//! | SLH-DSA-SHAKE-192f |   5,440 | 112,352 |  41,168 |  40,464 |  42,816 |  42,016 |
//! | SLH-DSA-SHAKE-256s |   6,528 |  96,080 |  36,616 |  34,392 |  38,280 |  36,008 |
//! | SLH-DSA-SHAKE-256f |   5,312 | 155,216 |  55,712 |  54,640 |  57,376 |  56,264 |
//!
//! Values are in bytes, sampled by massif, and include the harness's own frames: for every column
//! but KeyGen that is a signature buffer on the stack, which is most of the figure. `sign` returns
//! the signature by value and holds two more copies of it on the way, so the `_out` one-shots are
//! the way to sign on a small stack. The hash columns are HashSLH-DSA's streaming signer and
//! verifier under the set's registered hash.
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
