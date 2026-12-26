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
//! | ML-DSA-44  | 1312 (1312)     | 1376 (4192)       | 32 (2560)       | 240 (12472)       |
//! | ML-DSA-65  | 1952 (1952)     | 2016 (6240)       | 32 (4032)       | 240 (17592)       |
//! | ML-DSA-87  | 2592 (2592)     | 2656 (8288)       | 32 (4896)       | 240 (23736)       |
//!
//! All values are in bytes. The "in memory" sizes are measured by rust's `std::mem::size_of`.
//! Values in parentheses are the usual sizes in our un-optimized implementation in the [`pqc::mldsa`](crate::mldsa) module.
//! The public key holds its encoding and `tr`, the 64-byte hash of it, which is computed once,
//! where the key is decoded, or copied from the private key it is derived from.
//!
//!
//! ## Algorithm Peak Memory Usage
//! The table below shows peak memory usage of the ML-DSA algorithms and the rough performance (throughput) impact.
//!
//! | Algorithm                 | Peak stack memory usage (kB) | Throughput (ops/s)  |
//! |---------------------------|-----------------------------|---------------------|
//! | MLDSA44_lowmemory/KeyGen  | 10.9 (38.6)                 | 11,200     (12,800) |
//! | MLDSA65_lowmemory/KeyGen  | 12.8 (60.5)                 | 5,900      (7,800)  |
//! | MLDSA87_lowmemory/KeyGen  | 14.2 (96.0)                 | 3,600      (4,700)  |
//! | MLDSA44_lowmemory/KeyGen, `keygen_out` | 9.2 (21.7)     |                     |
//! | MLDSA65_lowmemory/KeyGen, `keygen_out` | 9.9 (36.7)     |                     |
//! | MLDSA87_lowmemory/KeyGen, `keygen_out` | 9.9 (63.9)     |                     |
//! | MLDSA44_lowmemory/Sign    | 19.4 (62.2)                 | 1,100      (4,500)  |
//! | MLDSA65_lowmemory/Sign    | 22.7 (94.7)                 | 650        (3,200)  |
//! | MLDSA87_lowmemory/Sign    | 26.7 (142.5)                | 370        (2,000)  |
//! | MLDSA44_lowmemory/Verify  | 12.0 (48.9)                 | 11,300     (15,400) |
//! | MLDSA65_lowmemory/Verify  | 12.0 (76.6)                 | 6,900      (8,500)  |
//! | MLDSA87_lowmemory/Verify  | 12.0 (117.9)                | 3,400      (5,200)  |
//!
//! Values in parentheses are the comparison values from the un-optimized implementation in the [`pqc::mldsa`](crate::mldsa) module.
//! The memory figures were measured on 2026-12-26 with `mem_usage_benches/src/bench_mldsa_mem_usage.rs`
//! under valgrind massif (release build for x86-64 with rustc 1.97 nightly; the method is in
//! `mem_usage_benches/src/measure.rs`), and are what the operation uses below its caller: the keys
//! and the signature the caller holds are not in them. The throughput figures come from the two modules'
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
//! The advanced features follow the simple examples, and HashML-DSA is on the [`hash_mldsa`] page.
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
//!
//! ## Streaming APIs
//!
//! Sometimes the message that needs to be signed or verified is too big to fit in device memory all at once.
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{OneShotVerifyingKey, SigningKey, VerifyingKey};
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // For illustration purposes, assume that this message was so long that it couldn't possibly
//! // be streamed in its entirety over a network, and therefore it needs to be pre-hashed.
//! let msg_chunk1 = b"The quick brown fox ";
//! let msg_chunk2 = b"jumped over the lazy dog";
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let mut signer = sk.create_signer(b"", &mut rng).unwrap();
//! signer.do_update(msg_chunk1);
//! signer.do_update(msg_chunk2);
//! let sig = signer.do_final().unwrap();
//! // This is the signature value that can be saved to a file or whatever it is needed.
//!
//! // This is compatible with a verifies that takes the whole message as one chunk:
//! let msg = b"The quick brown fox jumped over the lazy dog";
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//!
//! // But of course there's also a streaming API for the verifier!
//! let mut verifier = pk.create_verifier(b"").unwrap();
//! verifier.do_update(msg_chunk1);
//! verifier.do_update(msg_chunk2);
//!
//! match verifier.do_verify_final(&sig.as_slice()) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//! ```
//!
//! The streaming signer takes the signing context `ctx`, explained below, as its first argument.
//!
//! ## External Mu mode
//!
//! Here, `mu` refers to the message digest which is computed internally to the ML-DSA algorithm:
//!
//! > 𝜇 ← H(BytesToBits(𝑡𝑟)||𝑀′, 64)
//! >   ▷ message representative that may optionally be computed in a different cryptographic module
//!
//! The External Mu mode of ML-DSA fulfills a similar function to [`hash_mldsa`] in that it allows large
//! messages to be pre-digested outside of the cryptographic module that holds the private key,
//! but it does it in a way that is compatible with the ML-DSA verification function.
//! In other works, whereas [`hash_mldsa`] represents a different signature algorithm, the external mu
//! mode of ML-DSA is simply internal implementation detail of how the signature was computed and
//! produces signatures that are indistinguishable from "direct" ML-DSA mode.
//!
//! The one potential complication with external mu mode -- that [`hash_mldsa`] does not have --
//! is that it requires the user to know the public key that they are about to sign the message with.
//! Or, more specifically, the hash of the public key `tr`.
//! `tr` is a public value (derivable from the public key), so there is no harm in, for example,
//! sending it down to a client device so that it can pre-hash a large message and only send the
//! 64-byte `mu` value up to the server to be signed.
//! But in some contexts, the message has to be pre-hashed for performance reasons but
//! the public key that will be used for signing cannot be known in advance.
//! For those use cases, the only choice is to use [`hash_mldsa`].
//!
//! This library exposes [`MuBuilder`] which can be used to pre-hash a large to-be-signed message
//! along with the public key hash `tr`:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{SigningKey, VerifyingKey};
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let (pk, _) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // Let's pretend this message was so long that it couldn't possibly
//! // streamed in its entirety over a network, and it needs to be pre-hashed.
//! let msg = b"The quick brown fox jumped over the lazy dog";
//!
//! let mu: [u8; 64] = pk.compute_mu(msg, b"").unwrap();
//! ```
//!
//! Note: a `ctx` value (explained below) is bound into `mu` here, as the argument of `compute_mu`.
//!
//! If the message really is so huge that it can't all be held in memory at once, then it might
//! be preferable to use a streaming API for computing mu:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{SigningKey, VerifyingKey};
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let (pk, _) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // Let's pretend this message was so long that it couldn't possibly
//! // streamed in its entirety over a network, and it needs to be pre-hashed.
//! let msg_chunk1 = b"The quick brown fox ";
//! let msg_chunk2 = b"jumped over the lazy dog";
//!
//! let mut mb = pk.create_mu_builder(b"").unwrap();
//! mb.do_update(msg_chunk1);
//! mb.do_update(msg_chunk2);
//! let mu = mb.do_final();
//! ```
//!
//! Given a mu value, it is possible to compute a signature that verifies as normal (no mu's required!):
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::OneShotVerifyingKey;
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let msg = b"The quick brown fox jumped over the lazy dog";
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // Assume this was computed somewhere else and received by the user.
//! // Then the sender would have had to know pk!
//! let mu: [u8; 64] = pk.compute_mu(msg, b"").unwrap();
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk.sign_mu(&mu, &mut rng).unwrap();
//! // This is the signature value that can be saved to a file or whatever it is need.
//!
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//!
//! ```
//!
//! ## Ctx and Rnd params
//! Various functions in this module allows setting the signing context value (`ctx`) and the signing nonce (`rnd`).
//! Here is an overview of both:
//!
//! ### ctx
//! The `ctx` value allows the signer to bind the signature value to an extra piece of information
//! (up to 255 bytes long) that must also be known to the verifier in order to successfully verify the signature.
//! This optional parameter allows cryptographic protocol designers to get additional binding properties
//! from the ML-DSA signature.
//! The `ctx` value should be something that is known to both the signer and verifier,
//! does not necessarily need to be a secret, but should not go over the wire as part of the not-yet-verified message.
//! Examples of uses of the `ctx` could include binding the application data type (ex: `FooEmailData`) in order
//! to disambiguate other data types that share an encoding (ex: `FooTextDocumentData`) and might otherwise be possible for an
//! attacker to trick a verifier into accepting one in place of the other.
//! In a network protocol, `ctx` could be used to bind a transaction ID or protocol nonce in order to strongly
//! protect against replay attacks.
//! Generally, it is safe to ignore any property about a `ctx` object that is not well understood.
//!
//! Example of signing and verifying with a `ctx` value:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MLDSATrait};
//!
//! let msg = b"The quick brown fox";
//! let ctx = b"FooTextDocumentFormat";
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk.sign(msg, ctx, &mut rng).unwrap();
//! // This is the signature value that can be saved to a file or whatever it is needed.
//!
//! match pk.verify(msg, ctx, &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//! ```
//!
//! ### rnd
//!
//! The 32-byte signing randomizer of FIPS 204 Algorithm 2, step 5. This implementation signs the
//! hedged variant: `rnd` is drawn from the RNG the caller passes to `create_signer`, `sign`,
//! `sign_mu` and a HashML-DSA key's forms, so signing one message twice gives two different
//! signatures.
//! FIPS 204 also permits the deterministic variant, `rnd` all zeros; it is as secure against
//! forgery, but it loses some privacy: identical signatures reveal that the same message was
//! signed twice by the same key. The deterministic variant is
//! [`DeterministicSigningKey`](bouncycastle_core::signature_key::DeterministicSigningKey) on the
//! key (`create_signer_deterministic`, `sign_deterministic`), [`MLDSAPrivateKeyTrait::sign_mu_deterministic`]
//! at the mu level, and the same roles on a HashML-DSA key. No method takes `rnd`
//! itself; a known-answer test with some other `rnd` passes an RNG that returns it
//! (`bouncycastle_core::hazmat::FixedSeedRNG`).
//!
//! ## Signing from a seed
//!
//! The private key of this module is the seed: a very careful analysis of the ML-DSA signing
//! algorithm shows that the entire expanded private key never needs to be in memory at the same
//! time, so keygen() and sign() are merged and every signing method of the key
//! ([`SigningKey::create_signer`](bouncycastle_core::signature_key::SigningKey::create_signer), [`MLDSAPrivateKeyTrait::sign_mu`] and the rest) derives
//! each row of the key as it is needed. That has a significantly lower peak memory footprint
//! than signing with a fully expanded key and, on our benchmarks, is only around 25% slower
//! than it, which is still faster than a full keygen followed by a regular sign since the
//! intermediate values common to keygen and sign are computed once.
//!
//! Since this is intended for hard-core embedded systems people, this has not been wrapped in all
//! the beginner-friendly APIs. It is implied that a user that needs this functionality also knows how
//! to use it and what they are doing
//!
//! Example usage:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA44SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::OneShotVerifyingKey;
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType, KeyMaterialTrait};
//! use bouncycastle_core::hex as hex;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA44, MLDSA44_SIG_LEN, MLDSATrait, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let msg = b"The quick brown fox jumped over the lazy dog";
//!
//! let seed = KeyMaterial256::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! // The public key is computed so that the signature can be verified by anyone; the private
//! // key is the seed plus the public key hash `tr`, which binds the public key at signing time.
//! let (pk, sk) = MLDSA44SeedPrivateKey::from_seed(&seed).unwrap();
//! let tr: [u8; 64] = pk.compute_tr();
//!
//! // Assume this was computed somewhere else, then
//! // the party that computed it would have had to know pk
//! let mut mb = MuBuilder::from_tr(&tr, b"").unwrap();
//! mb.do_update(msg);
//! let mu: [u8; 64] = mb.do_final();
//!
//! let mut sig = [0u8; MLDSA44_SIG_LEN];
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let bytes_written = sk.sign_mu_out(&mu, &mut rng, &mut sig).unwrap();
//!
//! // it can be verified normally
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//! ```
//!
//! This module's private key is the seed, so a key that exists only in FIPS 204's skEncode form (the
//! "semi-expanded" encoding `pqc::mldsa` stores, from which the seed cannot be recovered)
//! cannot be imported here. A signer that derives each row from that encoding as it goes would be
//! possible in the same way; contact us if you need one.
//!
//! ## Suspending and resuming a message in progress
//!
//! When signing or verifying a large message, it can be advantageous to be able to suspend the operation
//! to a cache and resume it later; for example if waiting for the message to stream over a slow network
//! connection.
//!
//! This can bo accomplished for both the ML-DSA signer and verifier through the [`MuBuilder`] object.
//!
//! Suspending an in-progress sign operation:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa_lowmemory::MLDSA65SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_pqc::mldsa_lowmemory::{MLDSA65, MuBuilder, MLDSATrait, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait};
//! use bouncycastle_core::traits::Suspendable;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let msg_part1 = b"The quick brown fox";
//! let msg_part2 = b" jumped over the lazy dog";
//!
//! let (pk, sk) = MLDSA65SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! let mut mb = pk.create_mu_builder(b"").unwrap();
//! mb.do_update(msg_part1);
//!
//! // here, we'll suspend while "waiting" for the second part of the message
//! let serialized_state = mb.suspend();
//!
//! // ...
//! // do other things in the meantime
//! // ...
//!
//! let mut mb_resumed = MuBuilder::from_suspended(serialized_state).unwrap();
//! mb_resumed.do_update(msg_part2);
//! let mu: [u8; 64] = mb_resumed.do_final();
//!
//! // Now we'll do the actual sign_mu operation
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk.sign_mu(&mu, &mut rng).unwrap();
//! ```
//!
//! A verification is suspended the same way: the `mu` from the resumed builder goes to
//! [`MLDSAPublicKeyTrait::verify_mu`].
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, this implementation of ML-DSA carries
//! its FIPS 140-3 self-test (CAST), `self_test()`, and `self_test_status()`;
//! [`mldsa`](crate::mldsa) is a second implementation, with a self-test and
//! a status of its own. This is a self-test, not a validated module; the `bouncycastle-fips`
//! crate documents the requirements, and `self_test()` what it runs.
//!
//! * Key generation ([`MLDSASeedPrivateKey::new`] and `from_keymaterial` included),
//!   [`MLDSATrait::keypair_consistency_check`] and
//!   [`MLDSATrait::keygen_from_seed_and_encoded`], the making of a signer, a verifier or a
//!   [`MuBuilder`] from a key, every signature and verification (ML-DSA and HashML-DSA,
//!   one-shot, streaming and over a `mu`), and a private key's `pub_key`, on every parameter
//!   set, return `SignatureError::SelfTestNotPassed` until the self-test has
//!   passed; a private key's `from_bytes`, whose error has no such variant, returns a
//!   `KeyDecodingError` that says so. If the self-test has not run, the first of them runs it,
//!   after the SHA-3 self-test; others called meanwhile wait for that run.
//! * `derive_pk`, `encode_full_sk` and `encode_full_sk_out`, which derive a public key or the FIPS
//!   204 encoding from the seed, return no `Result`, and panic instead. A signer's or verifier's
//!   `do_update` does not wait for the self-test, which the making of it has passed, and panics in
//!   the error state.
//! * Decoding a public key computes its `tr`, so `from_bytes` passes the module-wide gate,
//!   after the SHA-3 self-test if that has not run, and not this self-test, and returns a
//!   `KeyDecodingError` that says so.
//! * A public key's encoding, a key's copy, comparison and `Debug`, and `tr` are not
//!   gated; `compute_tr` and a [`MuBuilder`] made from a `tr` are SHA-3's services, which panic in
//!   the error state. A private key's `encode`, `encode_out` and `seed`, which give out the seed,
//!   do not wait for the self-test, but a plaintext private key is data output: they panic in the
//!   error state and, in a program built with `--cfg bouncycastle_fips_integrity`, unless the
//!   software integrity test has passed.
//! * Every generated key pair, from an RNG or from a seed, passes a pair-wise consistency test
//!   before it is returned: the new private key signs a fixed message, deterministically, and
//!   the new public key verifies the signature. A pair that fails is zeroized, the call returns
//!   `SignatureError::ConsistencyCheckFailed`, and the module enters the error state. A key
//!   decoded from bytes (`from_bytes` takes the same 32 bytes `new` does), or checked by
//!   `keygen_from_seed_and_encoded`, is not tested.
//! * A failure of any self-test puts the module in the error state for the rest of the process:
//!   every service above is refused, and a call its gate had admitted before the failure panics
//!   at its next hash.
//!
//! The self-test is of ML-DSA-44, through FIPS 204's Algorithms 6, 7 and 8 with the `mu` of a
//! fixed 𝑀′. It does not run the building of 𝑀′ (the context string, the pre-hash and its
//! OID), the drawing of 𝑟𝑛𝑑, or the arithmetic only ML-DSA-65 and ML-DSA-87 have (𝜂 = 4,
//! 𝛾1 = 2^19, 𝛾2 = (𝑞 − 1)/32); the pair-wise consistency test runs the first on every
//! generated pair of any set, with an empty context.
//!
//! What the feature costs, as measured on x86-64 with rustc 1.100, optimised:
//!
//! * The first use of any ML-DSA service runs the self-test on the stack of that call: 20 kB,
//!   whatever the parameter set, which is an ML-DSA-44 signature's. Where that is too much,
//!   call `self_test()`, or `bouncycastle-fips`'s `power_on_self_tests()`, once from a context
//!   with the room.
//! * Every key generation signs and verifies, and every construction of a key from a seed
//!   (`new`, `from_keymaterial`, `from_seed`) is one. A signature here costs ten times a key
//!   generation, so that is six to fourteen times the instructions of a generation without
//!   the feature (16.6, 34.0 and 51.6 million a pair on ML-DSA-44, -65 and -87, where it ran
//!   1.4, 2.4 and 4.3), and 20, 21 and 20 kB of stack in `keygen_out`, where it took 10. The
//!   forms that return the pair by value hold it above that: 25, 27 and 29 kB, and 28, 30 and
//!   34 kB when the call is also the first use, the deepest calls of the module.
//! * A private key's `from_bytes`, which takes the same 32 bytes, and
//!   `keygen_from_seed_and_encoded` run no pair-wise consistency test: they are how a key that
//!   was tested when it was generated is read back without that cost.
//!
//! This module wipes no stack, with the feature or without it, so the self-test and the
//! pair-wise consistency test leave there what a signature does ("What is zeroized" below).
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
#![allow(private_interfaces)]

// imports needed just for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyMaterialTrait;
#[allow(unused_imports)]
use bouncycastle_core::signature_key::{OneShotSigningKey, VerifyingKey};

mod aux_functions;
pub mod hash_mldsa;
pub mod hazmat;
mod low_memory_helpers;
// The family layout names the primitive's main file after it.
#[allow(clippy::module_inception)]
mod mldsa;
mod mldsa_keys;
mod params;
#[cfg(feature = "fips")]
mod self_test;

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
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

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
pub use mldsa::{MLDSA44_FULL_SK_LEN, MLDSA65_FULL_SK_LEN, MLDSA87_FULL_SK_LEN};
pub use mldsa::{MLDSASigner, MLDSAVerifier};
