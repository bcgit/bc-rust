//! This module implements the Module Lattice Key-Encapsulation Mechanism (ML-KEM) as per FIPS 203.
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
//! The advanced features follow the simple examples.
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
//! * `ML-KEM.keygen_internal(seed)` requires a seed either written as `seed: [u8;64]` sometimes decomposed into `(d: [u8;32], z: [u8;32])`.
//! * `ML-KEM.encaps_internal(pk, m)` requires a random message `m: [u8;32]`.
//!
//! Using these functions without sufficiently random values for `seed` and `m` is ill-advised.
//!
//!
//! ## Generating Keys
//!
//! ```rust
//! use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem::{MLKEM768};
//!
//! let (pk, sk) = MLKEM768PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! ```
//! That's it. That will use the library's default OS-backend RNG.
//!
//! Commonly with the ML-KEM algorithm, a 64-byte seed is used as the private key, and expanded into
//! a full private key as needed. This is offered through the library's [`KeyMaterialTrait`] object:
//!
//! ```rust
//! use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_core::key_material::{KeyMaterial512, KeyType, KeyMaterialTrait};
//! use bouncycastle_pqc::mlkem::{MLKEM768};
//! use bouncycastle_core::hex as hex;
//!
//! let seed = KeyMaterial512::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
//!                   202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! let (pk, sk) = MLKEM768PrivateKey::from_seed(&seed).unwrap();
//! ```
//!
//! Into a private key the caller holds, so that it is built where it will live and no copy of it
//! is left behind by a move; the private key holds the public key:
//!
//! ```rust
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_pqc::mlkem::{MLKEM768, MLKEM768PrivateKey, MLKEMPrivateKeyTrait};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut sk = MLKEM768PrivateKey::zeroized();
//! MLKEM768PrivateKey::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk).unwrap();
//! let pk = sk.pk().unwrap();
//! ```
//!
//! See [`MLKEM`] and [`MLKEM::decaps_from_seed`] for an API that uses a merged
//! keygen-and-decaps function that allows the private key to be stored only as a 64-byte seed.
//!
//! ## Encapsulating and Decapsulating
//!
//! Encapsulation and decapsulation are methods of the keys, through the
//! [`EncapsulatingKey`](bouncycastle_core::kem_key::EncapsulatingKey) and
//! [`DecapsulatingKey`](bouncycastle_core::kem_key::DecapsulatingKey) roles. Each takes the
//! caller's RNG and the parameters the algorithm is made from, which for ML-KEM are none: `()`.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem::MLKEM768;
//! use bouncycastle_pqc::prelude::*;
//! use bouncycastle_core::errors::KEMError;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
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
//! use bouncycastle_pqc::mlkem::MLKEM512PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem::{KDFParams, KeyLen, MLKEM512};
//! use bouncycastle_core::kem_key::{EncapsulatingKey, DecapsulatingKey};
//! use bouncycastle_core::key_material::KeyMaterial;
//! use bouncycastle_digest::hkdf::HKDFDescription;
//! use bouncycastle_digest::sha2::SHA256;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM512PrivateKey::generate(&mut rng).unwrap();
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
//! ## Pre-expanding the public key for repeated use
//!
//! Within the usual ML-KEM public key representation, the public matrix A is stored as a seed rho, which
//! means that both the ML-KEM.encaps() and ML-KEM.decaps() operations need to expand it into a full matrix
//! before performing the matrix multiplication.
//! We offer a version of the public and private key structs that pre-expand the public matrix for repeated use.
//!
//! When done as part of the keygen, expansion of the public matrix accounts for roughly 25% of the keygen time,
//! however it accounts for roughly 35% / 60% / 80% of an encaps and 30% / 45% / 65% of a decaps
//! for MLKEM512 / MLKEM768 / MLKEM1024.
//!
//! Most often, ML-KEM is used in an ephemeral mode where a key pair is generated, used for a single encaps
//! and decaps and then discarded. In this mode, there is no performance difference to whether the
//! public matrix A is expanded as part of keygen or as part of encaps / decaps, but it does make both
//! the public and private key take up more space in memory, so the default ML-KEM public and private key
//! objects defer expansion until it is needed.
//!
//! However, in non-ephemeral uses where many encaps or decaps operations are performed against the same
//! key pair in quick succession, there can be substantial performance improvements to pre-computing
//! this and holding on to a larger key object.
//! This is accomplished via constructing a [`MLKEMPublicKeyExpanded`] or [`MLKEMPrivateKeyExpanded`] object
//! of the appropriate parameter set from the original key. Both implement the same traits as their
//! non-expanded counterparts, including the
//! [`EncapsulatingKey`](bouncycastle_core::kem_key::EncapsulatingKey) and
//! [`DecapsulatingKey`](bouncycastle_core::kem_key::DecapsulatingKey) roles, and
//! therefore behave the same in every regard but speed and size.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem::{MLKEM768};
//! use bouncycastle_pqc::mlkem::{MLKEM768PublicKeyExpanded, MLKEM768PrivateKeyExpanded};
//! use bouncycastle_core::kem_key::{EncapsulatingKey, DecapsulatingKey};
//! use bouncycastle_core::errors::KEMError;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
//!
//! // Pre-expand the public key uses more memory, but has performance
//! // improvements if doing multiple encapsulations for the same key
//! let pk_expanded = MLKEM768PublicKeyExpanded::from(&pk);
//! let (ct, ss) = pk_expanded.encaps(&mut rng, ()).unwrap();
//!
//! // Pre-expand the private key, which uses more memory, but has performance
//! // improvements if doing multiple decapsulations with the same key
//! let sk_expanded = MLKEM768PrivateKeyExpanded::from(&sk);
//! let ss1 = match sk_expanded.decaps(&ct, ()) {
//!     Err(KEMError) => panic!("Error decapsulating"),
//!     Ok(ss) => ss,
//! };
//!
//! assert_eq!(ss, ss1);
//! ```
//!
//! ## decaps_from_seed
//!
//! This mode is intended for users who want the simplicity of storing only the seed form of the private key.
//! This is merely a convenience function that calls [`KeyPairFromSeed::from_seed`](bouncycastle_core::traits::KeyPairFromSeed::from_seed) before performing a decapsulation.
//!
//! Example usage:
//!
//! ```rust
//! use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem::{MLKEM768};
//! use bouncycastle_core::kem_key::EncapsulatingKey;
//! use bouncycastle_core::errors::KEMError;
//! use bouncycastle_core::key_material::{KeyMaterial512, KeyType};
//! use bouncycastle_core::hex as hex;
//!
//! let seed = KeyMaterial512::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
//!                   202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! // for this demo, it is necessary to run keygen only to get the public key
//! let (pk, _sk) = MLKEM768PrivateKey::from_seed(&seed).unwrap();
//!
//! // Create the shared secret and ciphertext using the public key
//! let (ct, ss) = pk.encaps(&mut HashDRBG_SHA512::new_from_os(), ()).unwrap();
//!
//! // Recover the shared secret using the private key seed
//! let ss1 = match MLKEM768::decaps_from_seed(&seed, &ct) {
//!     Err(KEMError) => panic!("Error decapsulating"),
//!     Ok(ss) => ss,
//! };
//!
//! assert_eq!(ss, ss1);
//! ```
//!
//! This is only offered for the seed form of the private key; a decapsulation straight from the
//! FIPS 203 encoding of `dk` would be `sk_decode()` followed by `decaps()`, which is what loading the
//! key and decapsulating already does.
//!
//! ### Deterministic encapsulation
//!
//! [`EncapsWithRandomness`](crate::mlkem::hazmat::EncapsWithRandomness) takes the encapsulation
//! randomness from the caller; its docs say when that is acceptable and why it is under `hazmat`.
//!
//! ```rust
//! use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mlkem::hazmat::EncapsWithRandomness;
//! use bouncycastle_pqc::mlkem::{MLKEM768};
//! use bouncycastle_core::kem_key::DecapsulatingKey;
//! use bouncycastle_core::errors::KEMError;
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait};
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
//! // The message `m` is 32 bytes from a cryptographically secure RNG, typed as what it is.
//! let m = KeyMaterial256::from_rng(&mut rng).unwrap();
//!
//! // Create the shared secret and ciphertext using the public key and the random message `m`
//! let (ct, ss) = pk.encaps_with_randomness(&m).unwrap();
//!
//! // Recover the shared secret using the private key
//! let ss1 = match sk.decaps(&ct, ()) {
//!     Err(KEMError) => panic!("Error decapsulating"),
//!     Ok(ss) => ss,
//! };
//!
//! assert_eq!(ss.ref_to_bytes(), ss1.ref_to_bytes());
//! ```
//!
//! # Memory Usage
//!
//! The following table lists the size of the on-disk bytes encoding and the in-memory struct size of the
//! standard key objects:
//!
//! | Key Object | PK size on disk | PK size in memory | SK Size on disk | SK size in memory |
//! |------------|-----------------|-------------------|-----------------|-------------------|
//! | ML-KEM-512  | 800            | 1088              | 1632            | 2178 |
//! | ML-KEM-768  | 1184           | 1600              | 2400            | 3202 |
//! | ML-KEM-1024 | 1568           | 2112              | 3168            | 4226 |
//!
//! The following table lists the size of the on-disk bytes encoding and the in-memory struct size of the
//! expanded key objects that pre-expand the public matrix A for faster repeated encaps() and decaps() operations:
//!
//! | Key Object           | PK size on disk | PK size in memory | SK Size on disk | SK size in memory |
//! |----------------------|-----------------|-------------------|-----------------|-------------------|
//! | ML-KEM-512_expanded  | 800            | 3136              | 1632            | 4226 |
//! | ML-KEM-768_expanded  | 1184           | 6208              | 2400            | 7810 |
//! | ML-KEM-1024_expanded | 1568           | 10304             | 3168            | 12418 |
//!
//! All values are in bytes. The "in memory" sizes are measured by rust's `std::mem::size_of`.
//! A public key holds H(ek), the 32-byte hash of its encoding, computed once, where the key is
//! decoded or generated: encapsulation reads it, and `Debug` shows the identifier the private
//! key shows, a fold of it.
//!
//! Peak stack usage of each operation, measured with `mem_usage_benches/bench_mlkem_mem_usage` under
//! valgrind massif on 2026-12-26, in a release build for x86-64 with rustc 1.97 nightly, `main`
//! calling that bench alone (one call, on a key the caller already holds, the encoded inputs being
//! statics; the method is in `mem_usage_benches/src/measure.rs`):
//!
//! | Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
//! |-----------|------------|------------|-------------|
//! | KeyGen    | 13,824 | 20,480 | 27,136 |
//! | KeyGen, `generate_out` | 7,968 | 11,552 | 15,136 |
//! | Encaps    | 15,216 | 22,000 | 29,104 |
//! | Decaps    | 13,056 | 18,688 | 24,320 |
//! | Encaps, expanded key | 13,936 | 20,752 | 30,416 |
//! | Decaps, expanded key | 18,848 | 29,088 | 40,352 |
//! | Encaps, HKDF | 15,712 | 21,504 | 28,544 |
//! | Decaps, HKDF | 14,048 | 20,336 | 25,968 |
//!
//! [`KeyPairGenerator::generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out) writes into a private key the caller holds, so no copy of it is left
//! behind by a move.
//! The KeyGen row leaves the returned pair in the slot it is returned to, which is in its figure;
//! the key `generate_out` writes into is the caller's, and is not. `generate_out` is the
//! cheaper: the by-value form builds the private key under its wipe and moves it out once, and
//! the wipe reaches that copy.
//! The expanded-key rows include building the expanded key. The HKDF rows
//! derive a 32-byte key through [`MLKEM512_HKDF_SHA256`] and a 64-byte one through
//! [`MLKEM768_HKDF_SHA512`] and [`MLKEM1024_HKDF_SHA512`].
//!
//! Each row is the operation alone, with the stack wipe that ends it, which reaches a quarter
//! deeper than the operation's secrets did on x86-64 or arm64, whichever was deeper (see
//! [What is wiped](#what-is-wiped)). The bench's setup is not in it, nor are the keys and the
//! buffers the caller holds. Decoding a private key reaches deeper than decapsulating with it
//! does.
//!
//! Values are in bytes. A row can move by a kilobyte or more with what else the binary
//! contains, since the compiler inlines differently.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, this implementation of ML-KEM carries
//! its FIPS 140-3 self-test (CAST), `self_test()`, and `self_test_status()`;
//! [`mlkem_lowmemory`](crate::mlkem_lowmemory) is a second implementation, with a self-test and
//! a status of its own. This is a self-test, not a validated module; the `bouncycastle-fips`
//! crate documents the requirements, and `self_test()` what it runs.
//!
//! * Key generation, [`MLKEMTrait::keypair_consistency_check`] and
//!   [`MLKEMTrait::keygen_from_seed_and_encoded`], the making of an encapsulator or
//!   decapsulator, encapsulation and decapsulation (with a KDF pairing or without, from a seed,
//!   and [`hazmat`]'s), and the decoding of a private key or of an expanded public key, on
//!   every parameter set, return `KEMError::SelfTestNotPassed` until the self-test has passed;
//!   `from_bytes`, whose error has no such variant, returns a `KeyDecodingError` that says so.
//!   If the self-test has not run, the first of them runs it, after the SHA-3 self-test; others
//!   called meanwhile wait for that run.
//! * Expanding a key (`MLKEMPublicKeyExpanded::from`, `MLKEMPrivateKeyExpanded::from`) returns
//!   no `Result`, and panics instead.
//! * Decoding a public key computes its hash, so it passes the module-wide gate, after the
//!   SHA-3 self-test if that has not run, and not this self-test: `from_bytes` returns a
//!   `KeyDecodingError` that says so, and `pk_decode` `KEMError::SelfTestNotPassed`.
//! * A public key's encoding, `pub_key` and `pk`, and a key's copy, comparison and `Debug`
//!   are not gated. A private key's `encode`, `encode_out` and `seed` do not wait for
//!   the self-test, but a plaintext private key is data output: they panic in the error state
//!   and, in a program built with `--cfg bouncycastle_fips_integrity`, unless the software
//!   integrity test has passed.
//! * Every generated key pair, from an RNG or from a seed, passes a pair-wise consistency test
//!   before it is returned: a shared secret is encapsulated to the new public key and
//!   decapsulated with the new private key. A pair that fails is zeroized, the call returns
//!   `KEMError::ConsistencyCheckFailed`, and the module enters the error state. A key decoded
//!   from bytes, or checked by `keygen_from_seed_and_encoded`, is not tested.
//! * A failure of any self-test puts the module in the error state for the rest of the process:
//!   every service above is refused, and a call its gate had admitted before the failure panics
//!   at its next hash.
//!
//! The self-test runs on the stack of whichever call runs it and takes 18.6 kB there (x86-64,
//! optimised, rustc 1.100) and 0.2 to 0.4 ms: more than a later ML-KEM-512 encapsulation or
//! decapsulation does (11.2 and 12.9 kB), as much as an ML-KEM-768 decapsulation and less than
//! ML-KEM-1024's (24.2 kB). Most of it is the expanding of the ML-KEM-512 private key, 6.4 kB
//! in one frame, under the two decapsulation checks. Where that is too much, call
//! `self_test()`, or `bouncycastle-fips`'s `power_on_self_tests()`, once from a context with
//! the room. The pair-wise consistency test makes key generation about three times as long
//! (0.08, 0.12 and 0.18 ms where it was 0.02, 0.04 and 0.06) and, with the stack it wipes,
//! twice as deep: 15.6, 22.3 and 28.9 kB for `generate_out`, where it was 7.9, 11.5 and 15.0,
//! and 17.6, 26.3 and 35.0 kB for the by-value `generate`, where it was 10.5, 15.6 and 20.7
//! (each from the call down, the returned pair's slot not counted).
//!
//! # 🚨 Security Considerations 🚨
//!
//! Everything at the module root is considered secure to use, with one caution: a private key
//! made by [`MLKEMPrivateKey::zeroized`] and not yet filled by `generate_out` holds the all-zero
//! public key, which must not be published. The one
//! [hazmat](bouncycastle_core::hazmat) item is [`hazmat::EncapsWithRandomness`], which takes the
//! encapsulation randomness from the caller, so the ciphertext is only as strong as the randomness
//! provided. Beyond that, the obvious points about handling your private keys properly apply: if
//! you post your private key to github, or you generate production keys from a weak seed, that use
//! is unsupported. If using [`KeyPairFromSeed::from_seed`](bouncycastle_core::traits::KeyPairFromSeed::from_seed), it is your responsibility to ensure that
//! the seed is cryptographically random and unpredictable.
//!
//! ## What is wiped
//!
//! Keys and buffers holding secrets are zeroized on drop. Every operation that handles a secret
//! also runs below an entry point that overwrites the stack it used once it returns, on success
//! and on error, since the compiler spills intermediates there: key generation, the decoding,
//! copying, comparing and expanding of a private key and its encoding by value, encapsulation and
//! decapsulation, in each of their forms, with the expanded keys and through a KDF pairing. A
//! value returned by value is built under that wipe; where the caller keeps it is the caller's.
//!
//! Not wiped: registers; what a caller's RNG keeps; the buffers a caller passes in; and the
//! operations that leave nothing of a secret on the stack ([`MLKEMPrivateKeyTrait::seed`], a
//! private key's `encode_out`) or read none. The wipe sizes are measured for release builds:
//! `dev_scripts/check_mlkem_stack.sh` checks them, and CI runs it on x86-64 and arm64 Linux. For
//! another target, compiler, set of features or flags, or optimisation level they may not reach
//! everything: an unoptimised build's frames are larger than the wipes are sized for. What an
//! operation leaves also depends on the program that calls it.
//!
//! A note about cryptographic side-channel attacks: considerable effort has been expended to attempt
//! to make this implementation constant-time, which generally means that the core mathematical algorithm
//! code that handles secret data uses bitshift-and-xor type constructions instead of if-and-loop
//! constructions. That should give this implementation reasonably good resistance to timing and
//! power analysis key extraction attacks, however: A) this is a "best-effort" and not formally verified,
//! and B) the Rust compiler does not guarantee constant-time behaviour no matter how clever your code,
//! so like all Safe Rust code (ie Rust code that does not include inline assembly), the Rust compiler's optimizer
//! determines whether the bitshift-and-xor code actually remains
//! constant-time after compilation.

// These are because variable names are matched exactly against FIPS 203, for example both 'K' and 'k',
// or 'A' and 'a' are used and have specific meanings.
// But need to tell the rust linter to not care.
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// so private traits can hide internal items that need to be generic within the
// MLKEM implementation, but should not be accessed from outside, such as FIPS-internal functions.
#![allow(private_bounds)]

// imports needed just for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyMaterialTrait;

mod aux_functions;
pub mod hazmat;
mod matrix;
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
#[doc(inline)]
pub use crate::mlkem_common::kdf::{MLKEMKDFDecapsulator, MLKEMKDFEncapsulator};
pub use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
pub use mlkem::{MLKEM, MLKEM512, MLKEM768, MLKEM1024, MLKEMTrait};
pub use mlkem::{MLKEMDecapsulator, MLKEMEncapsulator};
pub use mlkem_keys::{
    MLKEM512PrivateKey, MLKEM768PrivateKey, MLKEM1024PrivateKey, MLKEMPrivateKey,
};
pub use mlkem_keys::{
    MLKEM512PrivateKeyExpanded, MLKEM768PrivateKeyExpanded, MLKEM1024PrivateKeyExpanded,
    MLKEMPrivateKeyExpanded,
};
pub use mlkem_keys::{MLKEM512PublicKey, MLKEM768PublicKey, MLKEM1024PublicKey, MLKEMPublicKey};
pub use mlkem_keys::{
    MLKEM512PublicKeyExpanded, MLKEM768PublicKeyExpanded, MLKEM1024PublicKeyExpanded,
    MLKEMPublicKeyExpanded,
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
pub use mlkem::{MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768_SK_LEN};
pub use mlkem::{MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN};
