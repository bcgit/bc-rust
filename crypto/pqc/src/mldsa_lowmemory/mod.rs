//! This module implements the Module Lattice Digital Signature Algorithm (ML-DSA) as per FIPS 204 optimized
//! to have the lowest-reasonable runtime memory footprint (aka peak memory usage).
//!
//! We achieve **roughly a quarter to a ninth of the peak stack** of our un-optimized implementation in the
//! [`pqc::mldsa`](crate::mldsa) module, at a cost in throughput that is largest for signing; the table below has both.
//!
//! # Philosophy of a low-memory implementation
//!
//! First, a little primer on the objects that make up an ML-DSA key pair.
//! The "elements" of the lattice are polynomials of degree 256, represented in memory as
//! arrays of 256 i32's. That's 1 kb per polynomial.
//! Then the vectors and matrices composed of these polynomials are built.
//! ML-DSA is parametrized as ML-DSA-k,l where k and l are the sizes of the vectors, and the matrices
//! have size k x l.
//! So ML-DSA-44 carries vectors of 4 polynomials and matrices of 4 x 4 = 16 polynomials.
//! ML-DSA-65 is 6, 5 and 6 x 5 = 30 polynomials, and ML-DSA-87 is 8, 7, and 8 x 7 = 56 polynomials.
//!
//! A straightforward implementation of ML-DSA will start by un-compressing all the key material into
//! memory, into the format that is needed to perform the computation.
//! A ready-to-use private key consists of a `Vector<l>` and two `Vector<k>`s,
//! while the public key is a `Vector<k>` and a `Matrix<k,l>`.
//! For ML-DSA-65, it is expected to use 53 kb of RAM just for holding expanded key material, and then
//! it is expected `.sign()` operation to require several multiples of that as variables for holding
//! intermediate values as the computation proceeds.
//! A well-written but not memory-optimized ML-DSA-65 can be expected to consume approximately 150 kb of RAM
//! at the widest point of the `.sign()` operation.
//!
//! This module strives to do better!
//!
//! The core observation that makes this implementation possible is that, by a careful examination of
//! how the matrix multiplication works, the vectors and matrices never need to be fully
//! expanded at the same time.
//! In fact, it is possible to work one polynomial at a time.
//! This is because the ML-DSA keygen algorithm starts with a single 32-byte seed and expands that
//! into intermediate seeds `rho` (32 byte), `rho_prime`(64 byte), and `K` (32 byte), from which all
//! of the vectors and matrices are derived via hash functions.
//! The public matrix A can be derived in a random-access fashion from `rho` and the matrix index `i,j`.
//! The various vectors cannot, but the polynomial compression algorithm given in FIPS 204 as part of
//! the key encoding procedure can be used to hold the vectors in memory compressed and only un-compress
//! a single polynomial entry at a time.
//! The downside of this approach is that it costs performance:
//! throughout this implementation, bits and pieces of matrices, that previously would be in memory, are
//! instead being re-derived, used, and released.
//!
//! Furthermore, a surprising amount of memory-savings are achieved by simply following good coding hygiene:
//! Using un-named scopes to tell the compiler when an intermediate variable is no longer needed and
//! can be popped off the stack. This sometimes requires re-ordering the steps of the algorithms given in
//! FIPS 204 so that variables can be created, used, and released in a self-contained block.
//! Sometimes this is not possible, it is necessary to make a choice between keeping the variable around
//! or releasing it and re-deriving it later.
//! We also attempt to be clean about noting the last time a long-lived variable is used and
//! re-using / re-naming / moving it to a new purpose rather than allocating an additional variable.
//! These hygiene points can always be further improved with increasingly aggressive design choices.
//! The authors feel that the trade-offs have hit the point of diminishing returns, maintaining an acceptable balance
//! of memory footprint, performance, and code readability. That being said, we welcome pull requests if, for example,
//! a polynomial that does not need to exist has been missed and could be eliminated.
//!
//! # Memory Usage
//!
//! Below, find performance charts relative to the standard ML-DSA implementation in the [`pqc::mldsa`](crate::mldsa) module.
//!
//! ## Keys sizes in memory and on disk
//!
//! This implementation greatly reduces the size of keys both on disk and in memory
//! by only handling the matrices and vectors either as seeds or in their compressed representation
//! expanding on-demand as part of a sign or verify operation rather than storing them in memory as part of a keygen or key load.
//!
//! | Key Object | PK size on disk | PK size in memory | SK Size on disk | SK size in memory |
//! |------------|-----------------|-------------------|-----------------|-------------------|
//! | ML-DSA-44  | 1312 (1312)     | 1312 (4128)       | 32 (2560)       | 240 (12464)       |
//! | ML-DSA-65  | 1952 (1952)     | 1952 (6176)       | 32 (4032)       | 240 (17584)       |
//! | ML-DSA-87  | 2592 (2592)     | 2592 (8224)       | 32 (4896)       | 240 (23728)       |
//!
//! All values are in bytes. The "in memory" sizes are measured by rust's `std::mem::size_of`.
//! Values in parentheses are the usual sizes in our un-optimized implementation in the [`pqc::mldsa`](crate::mldsa) module.
//!
//!
//! ## Algorithm Peak Memory Usage
//! The table below shows peak memory usage of the ML-DSA algorithms and the rough performance (throughput) impact.
//!
//! | Algorithm                 | Peak stack memory usage (kB) | Throughput (ops/s)  |
//! |---------------------------|-----------------------------|---------------------|
//! | MLDSA44_lowmemory/KeyGen  | 15.4 (71.4)                 | 11,200     (12,800) |
//! | MLDSA65_lowmemory/KeyGen  | 19.3 (107.0)                | 5,900      (7,800)  |
//! | MLDSA87_lowmemory/KeyGen  | 22.5 (158.0)                | 3,600      (4,700)  |
//! | MLDSA44_lowmemory/KeyGen, `keygen_out` | 13.8 (41.9)    |                     |
//! | MLDSA65_lowmemory/KeyGen, `keygen_out` | 16.4 (65.6)    |                     |
//! | MLDSA87_lowmemory/KeyGen, `keygen_out` | 18.3 (102.0)   |                     |
//! | MLDSA44_lowmemory/Sign    | 20.0 (67.8)                 | 1,100      (4,500)  |
//! | MLDSA65_lowmemory/Sign    | 23.3 (106.8)                | 650        (3,200)  |
//! | MLDSA87_lowmemory/Sign    | 27.3 (158.6)                | 370        (2,000)  |
//! | MLDSA44_lowmemory/Verify  | 16.6 (58.6)                 | 11,300     (15,400) |
//! | MLDSA65_lowmemory/Verify  | 18.2 (88.8)                 | 6,900      (8,500)  |
//! | MLDSA87_lowmemory/Verify  | 20.1 (133.2)                | 3,400      (5,200)  |
//!
//! Values in parentheses are the comparison values from the un-optimized implementation in the [`pqc::mldsa`](crate::mldsa) module.
//! The memory figures were measured on 2026-11-21 (the KeyGen and Sign rows on 2026-11-24) with `mem_usage_benches/src/bench_mldsa_mem_usage.rs`
//! under `valgrind --tool=massif --heap=no --stacks=yes`; the method is the one the
//! [`pqc::mlkem_lowmemory`](crate::mlkem_lowmemory) module docs describe. The throughput figures come from the two modules'
//! criterion benches on 2026-11-24, on a developer desktop shared with other work, where a figure
//! moves by up to 15% between runs, so that column is indicative only. The `keygen_out` rows
//! generate into keys the caller holds, which leaves no copy of the private key behind. Both
//! KeyGen forms run in a frame of their own and leave the keys in storage the caller holds, the
//! by-value form's result being moved there, so the two compare like with like. Regenerate both with those harnesses after a change to
//! the signing or verifying path.
//!
//! # Usage Examples
//!
//! This module has been designed to serve a wide range of use cases, from people dabbling in
//! cryptography for the first time, to cryptographic protocol designers who need access to the advanced
//! functionality of the ML-DSA algorithm, to embedded systems developers who want access to memory
//! and performance optimized functions.
//!
//! This page gives examples of simple usage for generating keys and signatures, and verifying signatures.
//!
//! The `bc-rust` CLI's ML-DSA subcommands are built on `pqc::mldsa`. This module produces
//! the same keys and signatures, byte for byte (see `tests/mldsa_lowmemory_cross_check_tests.rs`), so it has no
//! subcommand of its own.
//!
//! More examples on advanced usage can be found on the [`mldsa`] and [`hash_mldsa`] pages.
//!
//! ## Generating Keys
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait};
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! ```
//! That's it. That will use the library's default OS-backend RNG.
//!
//! Commonly with the ML-DSA algorithm, a 32-byte seed is used as the private key, and expanded into
//! a full private key as needed. This is offered through the library's [`KeyMaterialTrait`] object:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType, KeyMaterialTrait};
//! use bouncycastle_core::hex as hex;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait};
//!
//! let seed = KeyMaterial256::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::from_seed(&seed).unwrap();
//! ```
//!
//! The private key is the seed: signing expands what it needs from the seed as it goes, so
//! there is no separate expansion step to pay for before [`OneShotSigningKey::sign`].
//!
//! ## Generating and Verifying Signatures
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait};
//!
//! let msg = b"The quick brown fox";
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk.sign(msg, b"", &mut rng).unwrap();
//! // This is the signature value that can be saved to a file or whatever it is need.
//!
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//!
//! ```
//! And that's the basic usage! There are lots more bells-and-whistles in the form of exposed algorithm
//! parameters, streaming APIs and other goodies that can be found by poking around this documentation.
//!
//! # 🚨 Security Considerations 🚨
//!
//! This module intends to expose only APIs that are secure to use.
//! There are, however, a few exceptions that are worth mentioning.
//!
//! If using a [`MLDSA::keygen_from_seed`], then it is your responsibility to ensure that the seed is
//! cryptographically random and unpredictable at a security strength that matches the MLDSA parameter set.
//!
//! ML-DSA and HashML-DSA take several parameters: `seed`, `mu`, `ph`, `ctx`, and `rnd`.
//! They fall into two groups with very different failure modes.
//!
//! `seed` and `rnd` are secret or entropy inputs and must be handled with care:
//!
//! - `seed` *is* the private key, i.e. the entire key is derived from it. It must be generated
//!   with a strong cryptographically secure PRNG, it must be kept secret, and it must never be reused.
//!   A low-entropy, predictable, or disclosed seed yields a full key compromise,
//!   not merely an unverifiable signature. The private key *is* the seed in this module, so
//!   `MLDSA44SeedPrivateKey::from_bytes` and its siblings take any 32 bytes as a seed of full
//!   strength: nothing can be checked at that point, and a key loaded from storage is trusted
//!   to have been generated as above. [`MLDSA::keygen_from_seed`] on typed `KeyMaterial` is the
//!   path that enforces the key type and strength.
//!
//! - `rnd` is the signing randomizer. ML-DSA is designed to be nonce-misuse-resistant, i.e. the
//!   signing mask is derived from a secret key value together with `rnd` and `mu`, so
//!   reusing `rnd`, or using the all-zero "deterministic" mode, does NOT
//!   leak the private key (unlike ECDSA). Deterministic signing is FIPS-approved and safe. The randomized
//!   mode exists to add resistance to fault and side-channel attacks, so `rnd`
//!   should come from a good RNG when that threat model applies.
//!
//! `mu`, `ph`, and `ctx` are binding values that the verifier must reproduce. This means that getting
//! them wrong does not compromise security, it just yields a signature the intended
//! verifier won't accept (a correctness/interoperability failure).
//! One caveat: `ctx` can still be security-relevant at the protocol level (domain separation, replay and
//! cross-protocol binding), so choosing it incorrectly can weaken those properties.
//!
//! ## When signing fails
//!
//! FIPS 204 Section 6.2 lets an implementation bound the rejection-sampling loop, and this one
//! does, at 1000·k iterations. Reaching it has negligible probability; when it happens, signing
//! returns [`SignatureError::RejectionLimitExceeded`] and writes nothing. The hedged variant
//! succeeds on a retry with fresh randomness; the deterministic one fails the same way again.
//!
//! [`SignatureError::RejectionLimitExceeded`]: bouncycastle_core::errors::SignatureError::RejectionLimitExceeded
//!
//! ## What is zeroized
//!
//! FIPS 204 Section 3.6.3 asks that "any potentially sensitive intermediate data is destroyed as
//! soon as it is no longer needed". Here the private key's `K` and `rho'`, the packed `s1` and
//! `s2` it expands on demand, the seed, and the signing randomizer `rho''` are `Secret` or
//! `KeyMaterial`, wiped on drop, on the error paths included. The per-row vectors signing works
//! through, and the `s1` and `s2` rows unpacked for them, are plain stack values that are not
//! wiped when their scope ends.

// These are because the code matching variable names exactly against FIPS 204, for example both 'K' and 'k',
// or 'A' and 'a' are used and have specific meanings.
// But need to tell the rust linter to not care.
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// so that private traits can be used to hide internal stuff that needs to be generic within the
// MLDSA implementation, but should not get accessed from outside, such as FIPS-internal functions.
#![allow(private_bounds)]

// imports needed just for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyMaterialTrait;
#[allow(unused_imports)]
use bouncycastle_core::signature_key::{OneShotSigningKey, VerifyingKey};

mod aux_functions;
pub mod hash_mldsa;
pub mod hazmat;
mod low_memory_helpers;
pub mod mldsa;
mod mldsa_keys;
mod params;

/*** Exported types ***/
pub use hash_mldsa::HashMLDSA44_with_SHA256;
pub use hash_mldsa::{HashMLDSA, HashMLDSAPrivateKey, HashMLDSAPublicKey};
pub use hash_mldsa::{HashMLDSA44_with_SHA512, HashMLDSA65_with_SHA512, HashMLDSA87_with_SHA512};
pub use mldsa::MuBuilder;
pub use mldsa::{MLDSA, MLDSA44, MLDSA65, MLDSA87, MLDSATrait};
pub use mldsa_keys::{MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey, MLDSAPublicKey};
pub use mldsa_keys::{
    MLDSA44SeedPrivateKey, MLDSA65SeedPrivateKey, MLDSA87SeedPrivateKey, MLDSASeedPrivateKey,
};
pub use mldsa_keys::{MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait};
pub use params::{FullPrivateKeyLen, PrivateKeyLen, PublicKeyLen, SignatureLen};
pub use params::{MLDSA44Params, MLDSA65Params, MLDSA87Params};

/*** Exported constants ***/
pub use mldsa::ML_DSA_44_NAME;
pub use mldsa::ML_DSA_65_NAME;
pub use mldsa::ML_DSA_87_NAME;

pub use hash_mldsa::HASH_ML_DSA_44_with_SHA256_NAME;

pub use hash_mldsa::HASH_ML_DSA_44_with_SHA512_NAME;
pub use hash_mldsa::HASH_ML_DSA_65_with_SHA512_NAME;
pub use hash_mldsa::HASH_ML_DSA_87_with_SHA512_NAME;

pub use mldsa::{MLDSA_MU_LEN, MLDSA_RND_LEN, MLDSA_SEED_LEN, MLDSA_TR_LEN};
pub use mldsa::{MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44_SK_LEN};
pub use mldsa::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN};
pub use mldsa::{MLDSA87_PK_LEN, MLDSA87_SIG_LEN, MLDSA87_SK_LEN};

pub use mldsa::SUSPENDED_MU_BUILDER_STATE_LEN;
