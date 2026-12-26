//! This module implements the Module Lattice Key-Encapsulation Mechanism (ML-KEM) as per FIPS 203.
//!
//! # Philosophy of a low-memory implementation
//!
//! First, a little primer on the objects that make up an ML-KEM key pair.
//! The "elements" of the lattice are polynomials of degree 256, represented in memory as
//! arrays of 256 i16's. That's 512 bytes per polynomial.
//! Vectors and matrices are built from these polynomials.
//! ML-KEM is parametrized as ML-KEM-k where k in {2, 3, 4} is the size of the vectors, and the matrices
//! have size k x k.
//! So ML-KEM-512 carries vectors of 2 polynomials and matrices of 2 x 2 = 4 polynomials.
//! ML-KEM-768 is 3 and 3 x 3 = 9 polynomials, and ML-KEM-1024 is 4, and 4 x 4 = 16 polynomials.
//!
//! A straightforward implementation of ML-KEM will start by un-compressing all the key material into
//! memory into the format needed to perform the computation.
//! A ready-to-use private key consists of a `Vector<k>`
//! while the public key is a `Vector<k>` and a `Matrix<k,k>`.
//! For ML-KEM-768, it is expected to use 6 kb of RAM just for holding expanded key material, and then
//! the `.encaps()` and `.decaps()` operations are expected to require several multiples of that as variables for holding
//! intermediate values as the computation proceeds.
//! A well-written but not memory-optimized ML-KEM-768 consumes over 20 kb of stack at the widest point of the
//! `.decaps()` operation; the [`pqc::mlkem`](crate::mlkem) module's figure is in the table below.
//!
//! This module does better.
//!
//! The core observation that makes this implementation possible is that by a careful examination of
//! how the matrix multiplication works, the vectors and matrices don't ever need to be fully
//! expanded at the same time.
//! In fact, it is possible to work one polynomial at a time.
//! This is because the ML-KEM keygen algorithm starts with a single 64-byte seed and expands that
//! into intermediate seeds `rho` (32 byte), and `sigma` (32 byte), from which all
//! of the vectors and matrices are derived via hash functions.
//! The public matrix A can be derived in a random-access fashion from `rho` and the matrix index `i,j`.
//! The various vectors cannot, but the polynomial compression algorithm given in FIPS 203 as part of
//! the key encoding procedure can be used to hold the vectors in memory compressed and only un-compress
//! a single polynomial entry at a time.
//! The downside of this approach is that it costs performance: throughout this implementation, pieces of
//! matrices that were in memory earlier and released are re-derived.
//!
//! A surprising amount of the saving comes from coding hygiene:
//! un-named scopes tell the compiler when an intermediate variable is no longer needed and
//! can be popped off the stack. This sometimes requires re-ordering the steps of the algorithms given in
//! FIPS 203 so that variables can be created, used, and released in a self-contained block.
//! Where that is not possible, the choice is between keeping the variable and releasing it to
//! re-derive it later. The last use of a long-lived variable is noted and the variable is
//! re-used, renamed or moved to a new purpose rather than a new one being allocated.
//! These points can always be pushed further; this module stops at what keeps an acceptable balance
//! of memory footprint, performance and readability. Pull requests are welcome if, for example,
//! a polynomial that does not need to exist has been missed.
//!
//! All this combined gives roughly a half to five sixths of the peak stack of the un-optimized implementation
//! in the [`pqc::mlkem`](crate::mlkem) module for encapsulation and decapsulation, at a cost in throughput that is largest
//! for decapsulation; the table below has both.
//!
//! # Memory Usage
//!
//! Below are the figures relative to the standard ML-KEM implementation in the [`pqc::mlkem`](crate::mlkem) module.
//!
//! ## Keys sizes in memory and on disk
//!
//! This implementation greatly reduces the size of keys both on disk and in memory
//! by only handling the matrices and vectors either as seeds or in their compressed representation
//! expanding on demand as part of an encapsulation or decapsulation rather than storing them in memory as part of a keygen or key load.
//!
//! | Key Object | PK size on disk | PK size in memory | SK Size on disk | SK size in memory |
//! |------------|-----------------|-------------------|-----------------|-------------------|
//! | ML-KEM-512  | 800 (800)      | 832 (1088)        | 64 (1632)       | 160 (2178) |
//! | ML-KEM-768  | 1184 (1184)    | 1216 (1600)       | 64 (2400)       | 160 (3202) |
//! | ML-KEM-1024 | 1568 (1568)    | 1600 (2112)       | 64 (3168)       | 160 (4226) |
//!
//! All values are in bytes. The "in memory" sizes are measured by rust's `std::mem::size_of`.
//! Values in parentheses are the sizes in the un-optimized implementation in the [`pqc::mlkem`](crate::mlkem) module.
//! The public key holds its encoding and H(ek), the hash of it, which is computed once, where
//! the key is decoded, or copied from the private key it is derived from.
//! The private key is the 64-byte seed on disk and, in memory, the seed with 𝜌, 𝜎 and H(ek) alongside.
//! [`MLKEMSeedPrivateKeyExpanded`] adds the packed 𝐭̂ (384𝑘 bytes: 928 / 1312 / 1696 in
//! memory) and in exchange decapsulates without the key generation a seed key runs each time; its
//! encoding on disk is the same 64-byte seed.
//!
//! ## Algorithm Peak Memory Usage
//!
//! The table below shows peak memory usage of the ML-KEM algorithms and the rough performance (throughput) impact.
//!
//! The measurement compiles a standalone application that only calls the function under test
//! with as minimal as possible hard-coded data (such as keys or ciphertexts) and measures its stack under
//! valgrind massif; the cryptographic functions use no heap memory.
//! The Encaps and Decaps rows are the operation on a key the caller already holds. Each row is the operation
//! alone, with the stack wipe that ends it, which reaches a quarter deeper than the operation's secrets did on
//! x86-64 or arm64, whichever was deeper (see [What is wiped](#what-is-wiped)). The bench's setup
//! is not in it, nor are the keys and the buffers the caller holds: the figure is the peak of a run
//! less that of one with nothing run, as `mem_usage_benches/src/measure.rs` describes.
//! Deriving a private key from its seed reaches deeper than decapsulating with it does.
//! A wipe's frame is its full size on every target, whatever the operation used there: among these
//! rows from 4.5 kB (encapsulation into the caller's buffers) to 12.9 kB (ML-KEM-1024
//! decapsulation), and 0.4 kB of margin. Where frames are smaller than x86-64's, the wipe can be the peak.
//!
//! | Algorithm                  | Peak stack memory (kB) | Throughput (Kops/s) |
//! |----------------------------|------------------------|-------------------|
//! | MLKEM512_lowmemory/KeyGen  | 9.0 (13.8)             | 39.8 (40.3)       |
//! | MLKEM768_lowmemory/KeyGen  | 9.8 (20.5)             | 24.5 (31.2)       |
//! | MLKEM1024_lowmemory/KeyGen | 10.5 (27.1)            | 13.9 (15.7)       |
//! | MLKEM512_lowmemory/KeyGen, `generate_out`  | 9.1 (8.0)   |                   |
//! | MLKEM768_lowmemory/KeyGen, `generate_out`  | 10.6 (11.6) |                   |
//! | MLKEM1024_lowmemory/KeyGen, `generate_out` | 12.1 (15.1) |                   |
//! | MLKEM512_lowmemory/Encaps  | 9.0 (15.2)             | 35.8 (48.8)       |
//! | MLKEM768_lowmemory/Encaps  | 10.4 (22.0)            | 21.1 (28.8)       |
//! | MLKEM1024_lowmemory/Encaps | 12.1 (29.1)            | 14.4 (19.7)       |
//! | MLKEM512_lowmemory/Decaps  | 11.7 (13.1)            | 19.2 (37.4)       |
//! | MLKEM768_lowmemory/Decaps  | 12.5 (18.7)            | 10.8 (28.6)       |
//! | MLKEM1024_lowmemory/Decaps | 13.2 (24.3)            | 7.1 (20.4)        |
//! | MLKEM512_lowmemory/KdfEncaps  | 10.6 (15.7)         |                   |
//! | MLKEM768_lowmemory/KdfEncaps  | 13.1 (21.5)         |                   |
//! | MLKEM1024_lowmemory/KdfEncaps | 15.1 (28.5)         |                   |
//! | MLKEM512_lowmemory/KdfDecaps  | 12.7 (14.0)         |                   |
//! | MLKEM768_lowmemory/KdfDecaps  | 12.8 (20.3)         |                   |
//! | MLKEM1024_lowmemory/KdfDecaps | 13.6 (26.0)         |                   |
//!
//! The Kdf rows derive a 32-byte key through [`MLKEM512_HKDF_SHA256`] and a 64-byte one through
//! [`MLKEM768_HKDF_SHA512`] and [`MLKEM1024_HKDF_SHA512`]; they have no throughput figure.
//!
//! Values in parentheses are the comparison values from the un-optimized implementation in the [`pqc::mlkem`](crate::mlkem) module.
//! Memory figures were measured with `mem_usage_benches/bench_mlkem_mem_usage` under massif on 2026-12-26,
//! in a release build for x86-64 with rustc 1.97 nightly, `main` calling that bench alone;
//! throughput figures come from the modules' criterion benches on 2026-11-24, on a developer desktop
//! shared with other work, where a figure moves by up to 15% between runs.
//! The KeyGen rows leave the returned pair in the slot it is returned to; the `generate_out` rows
//! generate into a key the caller holds and make no public key. By value is the cheaper here, its
//! wipe being the smaller; a caller that then moves the keys pays for each copy.
//! A KeyGen row counts the slot of the pair it returns, and a `generate_out` row does not count
//! the key it writes into: 160 bytes here against 2,178 in the standard form at ML-KEM-512, which
//! is why `generate_out` reads 9.1 against 8.0 there (9,216 bytes against 10,146 with the key).
//! Actual values vary with build configuration and target architecture.
//!
//! # Usage Examples
//!
//! This module has been designed to serve a wide range of use cases, from people dabbling in
//! cryptography for the first time, to cryptographic protocol designers who need access to the internal
//! functionality of the ML-KEM algorithm, to embedded systems developers who want access to memory
//! and performance optimized functions.
//!
//! This page gives examples of simple usage for generating keys and performing encapsulation and decapsulation operations.
//!
//! What this module adds beyond the core traits, including the expanded private key for repeated
//! decapsulations, follows the simple examples.
//!
//! # Primer on KEM algorithms
//!
//! Since Key-Encapsulation Mechanisms behave differently from the Diffie-Hellman key exchanges that many people are familiar with,
//! here is a brief primer on KEMs.
//!
//! The core operation of a KEM is "encapsulation" which performs a mathematical operation against a KEM public key and yields
//! a shared secret key, and a ciphertext. Internally, the encapsulation routine will use a cryptographic random number generator
//! to ensure that the shared secret key and ciphertext are strongly unique to this encapsulation operation.
//! The receiving party can then perform a "decapsulation" using the corresponding private key to obtain
//! the same shared secret key from the ciphertext.
//!
//! Some sources, including FIPS 203 refer to the public key as the "encapsulation key `ek`" and the private key
//! as the "decapsulation key `dk`". These are used interchangeable with the public key `pk` and private key (or secret key) `sk`.
//!
//! The three operations of a KEM algorithm are:
//!
//! * `keygen(rng) -> (pk, sk)`
//! * `encaps(pk) -> (ss, ct)`
//! * `decaps(sk, ct) -> (ss)`
//!
//! Since both `keygen` and `encaps` require a source of randomness, it is also common for a cryptographic
//! library to expose deterministic versions, which are often labelled as "internal" since they should
//! be used carefully as their misuse can catastrophically reduce the algorithm's security.
//! For ML-KEM in particular, these are:
//!
//! * `ML-KEM.keygen_internal(seed: \[u8; 64])`, sometimes written as `ML-KEM.keygen_internal(d: \[u8; 32], z: \[u8; 32])`
//! * `ML-KEM.encaps_internal(pk, m: \[u8; 32])`
//!
//!
//!
//! ## Generating Keys
//!
//! ```rust
//! use bouncycastle_pqc::mlkem_lowmemory::MLKEM768SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem_lowmemory::{MLKEM768};
//!
//! let (pk, sk) = MLKEM768SeedPrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! ```
//! That's it. That will use the library's default OS-backend RNG.
//!
//! Commonly with the ML-KEM algorithm, a 64-byte seed is used as the private key, and expanded into
//! a full private key as needed. This is offered through the library's [`KeyMaterialTrait`] object:
//!
//! ```rust
//! use bouncycastle_pqc::mlkem_lowmemory::MLKEM768SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_core::key_material::{KeyMaterial512, KeyType, KeyMaterialTrait};
//! use bouncycastle_pqc::mlkem_lowmemory::{MLKEM768};
//! use bouncycastle_core::hex as hex;
//!
//! let seed = KeyMaterial512::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
//!                   202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! let (pk, sk) = MLKEM768SeedPrivateKey::from_seed(&seed).unwrap();
//! ```
//!
//! See [`MLKEM`] and [`MLKEM::decaps_from_seed`] for an API that uses a merged
//! keygen-and-decaps function to that allows to store the private key only as a 64-byte seed.
//!
//! ## Encapsulating and Decapsulating
//!
//! Encapsulation and decapsulation are methods of the keys, through the
//! [`EncapsulatingKey`](bouncycastle_core::kem_key::EncapsulatingKey) and
//! [`DecapsulatingKey`](bouncycastle_core::kem_key::DecapsulatingKey) roles. Each takes the
//! caller's RNG and the parameters the algorithm is made from, which for ML-KEM are none: `()`.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem_lowmemory::MLKEM768SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem_lowmemory::{MLKEM768};
//! use bouncycastle_core::kem_key::{EncapsulatingKey, DecapsulatingKey};
//! use bouncycastle_core::errors::KEMError;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM768SeedPrivateKey::generate(&mut rng).unwrap();
//!
//! // Create the shared secret and ciphertext using the public key
//! let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
//!
//! // Recover the shared secret using the private key
//! let ss1 = match sk.decaps(&ct, ()) {
//!     Err(KEMError) => panic!("Error decapsulating"),
//!     Ok(ss) => ss,
//! };
//!
//! assert_eq!(ss, ss1);
//! ```
//! And that's the basic usage! A key that will be used many times hands out a worker once
//! instead, `pk.create_encapsulator(())?` or `sk.create_decapsulator(())?`, which the
//! [`KEMEncapsulator`](bouncycastle_core::traits::KEMEncapsulator) and
//! [`KEMDecapsulator`](bouncycastle_core::traits::KEMDecapsulator) traits describe.
//!
//! ## Deriving the shared secret through HKDF
//!
//! The same keys run ML-KEM-512-HKDF-SHA256, ML-KEM-768-HKDF-SHA512 and ML-KEM-1024-HKDF-SHA512
//! ([`MLKEM512_HKDF_SHA256`], [`MLKEM768_HKDF_SHA512`], [`MLKEM1024_HKDF_SHA512`]), whose shared
//! secret is HKDF-Hash(salt, 𝐾, info) over the ML-KEM secret 𝐾, of the length the parameters name. The
//! parameters are a [`KDFParams`]: a borrowed description of the HKDF, its hash and RFC 5869's
//! salt (`bouncycastle_digest::hkdf::HKDFDescription`; key material of any length but
//! [`KeyType::Unknown`](bouncycastle_core::key_material::KeyType::Unknown), a zero-length one
//! being the absent salt), and the info. The description is readable, so a key that cannot run
//! the derivation itself, one held in a token, can hand it on; a software key builds the HKDF
//! from it. The KDF type on the parameters selects the algorithm, and each parameter set is
//! paired with one HKDF, so the wrong one is a compile error.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem_lowmemory::MLKEM512SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem_lowmemory::{KDFParams, KeyLen, MLKEM512};
//! use bouncycastle_core::kem_key::{EncapsulatingKey, DecapsulatingKey};
//! use bouncycastle_core::key_material::KeyMaterial;
//! use bouncycastle_digest::hkdf::HKDFDescription;
//! use bouncycastle_digest::sha2::SHA256;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM512SeedPrivateKey::generate(&mut rng).unwrap();
//!
//! // The KDF and info both parties agree on: HKDF-SHA256 with the salt, as a description.
//! let salt = KeyMaterial::<32>::from_rng(&mut rng).unwrap();
//! let hkdf = HKDFDescription::<SHA256>::new().with_salt(&salt).unwrap();
//! // The parameters name the key's length too: here one SHA-256 output.
//! let params = KDFParams::new(&hkdf, b"example protocol v1", KeyLen::<32>);
//!
//! let (ct, key) = pk.encaps(&mut rng, params).unwrap();
//! let key1 = sk.decaps(&ct, params).unwrap();
//! assert_eq!(key, key1);
//! ```
//!
//! ## Pre-expanding the seed key for repeated use
//!
//! Beyond the core KEM traits this module adds `decaps_from_seed`, the `hazmat` module, and
//! [`MLKEMSeedPrivateKeyExpanded`]: a seed key derives 𝐭̂ inside every decapsulation (a key
//! generation's worth of work), the expanded key holds it, at 384𝑘 more bytes in memory and the
//! same 64-byte encoding on disk, and implements the same [`DecapsulatingKey`](bouncycastle_core::kem_key::DecapsulatingKey) role. The
//! pre-expanded 𝐀̂ of the [`pqc::mlkem`](crate::mlkem) module has no counterpart here: holding 𝐀̂ is what
//! this module exists to avoid.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem_lowmemory::MLKEM768SeedPrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
//! use bouncycastle_pqc::mlkem_lowmemory::{MLKEM768, MLKEM768SeedPrivateKeyExpanded};
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM768SeedPrivateKey::generate(&mut rng).unwrap();
//! let sk_expanded = MLKEM768SeedPrivateKeyExpanded::from(&sk);
//!
//! let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
//! let ss1 = sk_expanded.decaps(&ct, ()).unwrap();
//! assert_eq!(ss, ss1);
//! ```
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, this implementation of ML-KEM carries
//! its FIPS 140-3 self-test (CAST), `self_test()`, and `self_test_status()`;
//! [`mlkem`](crate::mlkem) is a second implementation, with a self-test and a status of its
//! own. This is a self-test, not a validated module; the `bouncycastle-fips` crate documents
//! the requirements, and `self_test()` what it runs.
//!
//! * Key generation ([`MLKEMSeedPrivateKey::new`] and `from_keymaterial` included),
//!   [`MLKEMTrait::keypair_consistency_check`] and
//!   [`MLKEMTrait::keygen_from_seed_and_encoded`], the making of an encapsulator or
//!   decapsulator, encapsulation and decapsulation (with a KDF pairing or without, from a seed,
//!   and [`hazmat`]'s), and a seed key's `pk` and `pub_key`, which derive the public key, on
//!   every parameter set, return `KEMError::SelfTestNotPassed` until the self-test has passed;
//!   a private key's `from_bytes`, whose error has no such variant, returns a
//!   `KeyDecodingError` that says so. If the self-test has not run, the first of them runs it,
//!   after the SHA-3 self-test; others called meanwhile wait for that run.
//! * `sk_decode`, `encode_full_sk`, `encode_full_sk_out` and
//!   `MLKEMSeedPrivateKeyExpanded::from`, which derive a key or its FIPS 203 encoding from the
//!   seed, return no `Result`, and panic instead.
//! * Decoding a public key computes its hash, so it passes the module-wide gate, after the
//!   SHA-3 self-test if that has not run, and not this self-test: `from_bytes` returns a
//!   `KeyDecodingError` that says so, and `pk_decode` `KEMError::SelfTestNotPassed`.
//! * A public key's encoding, an expanded key's `pk`, and a key's copy, comparison and `Debug`
//!   are not gated. A private key's `encode`, `encode_out` and `seed`, which give
//!   out the seed, do not wait for the self-test, but a plaintext private key is data output:
//!   they panic in the error state and, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, unless the software integrity test has passed.
//! * Every generated key pair, from an RNG or from a seed, passes a pair-wise consistency test
//!   before it is returned: a shared secret is encapsulated to the new public key and
//!   decapsulated with the new private key. A pair that fails is zeroized, the call returns
//!   `KEMError::ConsistencyCheckFailed`, and the module enters the error state. A key decoded
//!   from bytes, or checked by `keygen_from_seed_and_encoded`, is not tested.
//! * A failure of any self-test puts the module in the error state for the rest of the process:
//!   every service above is refused, and a call its gate had admitted before the failure panics
//!   at its next hash.
//!
//! The self-test runs on the stack of whichever call runs it and takes 10.0 kB there (x86-64,
//! optimised, rustc 1.100) and 0.4 to 0.7 ms: 3.2 kB more than a later encapsulation does,
//! and less than a decapsulation (11.6 kB or more). Its peak is the decapsulation with the
//! expanded ML-KEM-512 key, held in the frame above it. Where that is too much, call
//! `self_test()`, or `bouncycastle-fips`'s `power_on_self_tests()`, once from a context with
//! the room. The pair-wise consistency test is a decapsulation under key generation, which
//! makes it four to five times as long (0.12, 0.20 and 0.32 ms where it was 0.03, 0.05 and
//! 0.08) and, with the stack it wipes, about twice as deep: 17.3, 20.4 and 23.4 kB for
//! `generate_out`, where it was 9.0, 10.5 and 12.0, and 16.3, 18.6 and 20.9 kB for the
//! by-value `generate`, where it was 7.9, 8.3 and 8.7 (each from the call down, the returned
//! pair's slot not counted).
//!
//! # 🚨 Security Considerations 🚨
//!
//! This module intends to expose only APIs that are secure to use.
//! There are, however, a few exceptions worth mentioning.
//!
//! If using [`KeyPairFromSeed::from_seed`](bouncycastle_core::traits::KeyPairFromSeed::from_seed), it is the caller's responsibility to ensure that the seed is
//! cryptographically random and unpredictable at a security strength that matches the ML-KEM parameter set.
//!
//! A private key here *is* its 64-byte seed. `PrivateKey::from_bytes` therefore takes any 64 bytes
//! as a seed at the parameter set's strength, with no check possible on where they came from, so an
//! all-zero or otherwise weak file loads as a key; [`KeyPairFromSeed::from_seed`](bouncycastle_core::traits::KeyPairFromSeed::from_seed) on typed
//! [`KeyMaterial`](bouncycastle_core::key_material::KeyMaterial) is the path that enforces key type
//! and strength.
//!
//! Also, [`hazmat::EncapsWithRandomness`] requires the encapsulation randomness to be provided, so the ciphertext
//! will only be as strong as the randomness that you provide.
//!
//! ## What is wiped
//!
//! Keys and buffers holding secrets are zeroized on drop. Every operation that handles a secret
//! also runs below an entry point that overwrites the stack it used once it returns, on success
//! and on error, since the compiler spills intermediates there: key generation, the decoding and
//! expanding of a private key, the public key and the FIPS 203 encoding derived from its seed,
//! encapsulation and decapsulation, in each of their forms, with the expanded key and through a
//! KDF pairing. A
//! value returned by value is built under that wipe; where the caller keeps it is the caller's.
//!
//! Not wiped: registers; what a caller's RNG keeps; the buffers a caller passes in; and the
//! operations that leave nothing of a secret on the stack ([`MLKEMPrivateKeyTrait::seed`], the
//! seed key's `encode_out`, copy and comparison) or read none. The wipe sizes are measured for release builds:
//! `dev_scripts/check_mlkem_stack.sh` checks them, and CI runs it on x86-64 and arm64 Linux. For
//! another target, compiler, set of features or flags, or optimisation level they may not reach
//! everything: an unoptimised build's frames are larger than the wipes are sized for. What an
//! operation leaves also depends on the program that calls it.
//!
//! A note about cryptographic side-channel attacks: considerable effort has been expended to attempt
//! to make this implementation constant-time, which generally means that the core mathematical algorithm
//! code that handles secret data uses bitshift-and-xor type constructions instead of if-and-loop
//! constructions. That should give this implementation reasonably good resistance to timing and
//! power analysis key extraction attacks, however:
//!     A) this is a "best-effort" and not formally verified, and
//!     B) the Rust compiler does not guarantee constant-time behaviour no matter how good the design is,
//! so like all Safe Rust code (ie Rust code that does not include inline assembly),
//! it is up to the Rust compiler's optimizer whether the bitshift-and-xor code actually remains
//! constant-time after compilation.

// These are because variable names need to be matched exactly against FIPS 203,
// for example both 'K' and 'k', or 'A' and 'a' are used and have specific meanings.
// linter needs to be instructed to ignore these cases
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// This is so that private traits can be used to hide internal components that needs to be generic within the
// MLKEM implementation without providing access from outside, such as FIPS-internal functions.
#![allow(private_bounds)]

// imports needed just for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyMaterialTrait;

pub mod hazmat;
mod low_memory_helpers;
// The family layout names the primitive's main file after it.
#[allow(clippy::module_inception)]
mod mlkem;
mod mlkem_kdf;
mod mlkem_keys;
mod params;
#[cfg(feature = "fips")]
mod self_test;

/*** Exported types ***/
#[doc(inline)]
pub use crate::mlkem_common::kdf::MLKEMKDFDecapsulator;
#[doc(inline)]
pub use crate::mlkem_common::kdf::{
    ML_KEM_512_HKDF_SHA256_NAME, ML_KEM_768_HKDF_SHA512_NAME, ML_KEM_1024_HKDF_SHA512_NAME,
};
#[doc(inline)]
pub use crate::mlkem_common::kdf::{
    MLKEM512_HKDF_SHA256, MLKEM768_HKDF_SHA512, MLKEM1024_HKDF_SHA512, MLKEMKDFPairing,
};
#[doc(inline)]
pub use crate::mlkem_common::kdf::{
    MLKEM512_HKDF_SHA256_SS_LEN, MLKEM768_HKDF_SHA512_SS_LEN, MLKEM1024_HKDF_SHA512_SS_LEN,
};
pub use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
pub use mlkem::{MLKEM, MLKEM512, MLKEM768, MLKEM1024, MLKEMTrait};
pub use mlkem::{MLKEMDecapsulator, MLKEMEncapsulator};
pub use mlkem_kdf::MLKEMKDFEncapsulator;
pub use mlkem_keys::{MLKEM512PublicKey, MLKEM768PublicKey, MLKEM1024PublicKey, MLKEMPublicKey};
pub use mlkem_keys::{
    MLKEM512SeedPrivateKey, MLKEM768SeedPrivateKey, MLKEM1024SeedPrivateKey, MLKEMSeedPrivateKey,
};
pub use mlkem_keys::{
    MLKEM512SeedPrivateKeyExpanded, MLKEM768SeedPrivateKeyExpanded,
    MLKEM1024SeedPrivateKeyExpanded, MLKEMSeedPrivateKeyExpanded,
};
pub use mlkem_keys::{MLKEMPrivateKeyTrait, MLKEMPublicKeyTrait};
pub use params::{CiphertextLen, PrivateKeyLen, PublicKeyLen};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

/*** Exported constants ***/
pub use mlkem::ML_KEM_512_NAME;
pub use mlkem::ML_KEM_768_NAME;
pub use mlkem::ML_KEM_1024_NAME;

pub use mlkem::{MLKEM_RND_LEN, MLKEM_SEED_LEN, MLKEM_SS_LEN};

pub use mlkem::{MLKEM512_CT_LEN, MLKEM512_PK_LEN, MLKEM512_SK_LEN};
pub use mlkem::{MLKEM512_FULL_SK_LEN, MLKEM768_FULL_SK_LEN, MLKEM1024_FULL_SK_LEN};
pub use mlkem::{MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768_SK_LEN};
pub use mlkem::{MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN};

/*** Parameter sets ***/
