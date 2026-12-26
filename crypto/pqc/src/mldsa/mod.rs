//! This module implements the Module Lattice Digital Signature Algorithm (ML-DSA) as per FIPS 204.
//!
//! # Usage Examples
//!
//! This module has been designed to serve a wide range of use cases, from people dabbling in
//! cryptography for the first time, to cryptographic protocol designers who need access to the internal and advanced
//! functionality of the ML-DSA algorithm, to embedded systems developers who want access to memory
//! and performance optimized functions.
//!
//! This page gives examples of simple usage for generating keys and signatures, and verifying signatures.
//!
//! The advanced features follow the simple examples, and HashML-DSA is on the [`hash_mldsa`] page.
//!
//! ## Generating Keys
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait};
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//! ```
//! That's it. That will use the library's default OS-backend RNG.
//!
//! Commonly with the ML-DSA algorithm, a 32-byte seed is used as the private key, and expanded into
//! a full private key as needed. This is offered through the library's [`KeyMaterialTrait`] object:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType, KeyMaterialTrait};
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait};
//! use bouncycastle_core::hex as hex;
//!
//! let seed = KeyMaterial256::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! let (pk, sk) = MLDSA65PrivateKey::from_seed(&seed).unwrap();
//! ```
//!
//! Into keys the caller holds, so that the private key is built where it will live and no copy
//! of it is left behind by a move:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSATrait};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut pk = MLDSA65PublicKey::zeroized();
//! let mut sk = MLDSA65PrivateKey::zeroized();
//! MLDSA65::keygen_out(&mut HashDRBG_SHA512::new_from_os(), &mut pk, &mut sk).unwrap();
//! ```
//!
//! ## Generating and Verifying Signatures
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait};
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_core::errors::SignatureError;
//!
//! let msg = b"The quick brown fox";
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk.sign(msg, b"", &mut rng).unwrap();
//! // This is the signature value that you can save to a file or whatever you need.
//!
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//! ```
//!
//! ## Streaming APIs
//!
//! Sometimes the message that needs to be signed or verified is too big to fit in device memory all at once.
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{OneShotVerifyingKey, SigningKey, VerifyingKey};
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // For this example, assume that this message was so long that it is impractical to
//! // stream the whole text over a network, and therefore it needs to be pre-hashed.
//! let msg_chunk1 = b"The quick brown fox ";
//! let msg_chunk2 = b"jumped over the lazy dog";
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let mut signer = sk.create_signer(b"", &mut rng).unwrap();
//! signer.do_update(msg_chunk1);
//! signer.do_update(msg_chunk2);
//! let sig = signer.do_final().unwrap();
//! // This is the signature value that can be saved to a file or whatever is needed.
//!
//! // This is compatible with a verifier that takes the whole message as one chunk:
//! let msg = b"The quick brown fox jumped over the lazy dog";
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//!
//! // There is also a streaming API for the verifier.
//!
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
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait, MLDSAPublicKeyTrait, MuBuilder};
//! use bouncycastle_core::signature_key::{SigningKey, VerifyingKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let (pk, _) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // For this example, assume that this message was so long that it is impractical to
//! // stream the whole text over a network, and therefore it needs to be pre-hashed.
//! let msg = b"The quick brown fox jumped over the lazy dog";
//!
//! let mu: [u8; 64] = pk.compute_mu(msg, b"").unwrap();
//! // or, with only the public key hash in hand:
//! let mut mb = MuBuilder::from_tr(&pk.compute_tr(), b"").unwrap();
//! mb.do_update(msg);
//! let mu: [u8; 64] = mb.do_final();
//! ```
//!
//! Note: a `ctx` value (explained below) is bound into `mu` here, as the second argument.
//!
//! If the message really is so huge that it can't be hold it all in memory at once,
//! then it might be preferable to use a streaming API for computing mu:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::{SigningKey, VerifyingKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let (pk, _) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // For this example, assume that this message was so long that it is impractical to
//! // stream the whole text over a network, and therefore it needs to be pre-hashed.
//! let msg_chunk1 = b"The quick brown fox ";
//! let msg_chunk2 = b"jumped over the lazy dog";
//!
//! let mut mb = pk.create_mu_builder(b"").unwrap();
//! mb.do_update(msg_chunk1);
//! mb.do_update(msg_chunk2);
//! let mu = mb.do_final();
//! ```
//!
//! Given a mu value, the user can compute a signature that verifies as normal (no mu's required!):
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::OneShotVerifyingKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let msg = b"The quick brown fox jumped over the lazy dog";
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // Assume this was computed somewhere else, then
//! // the party that computed it would have had to know pk
//! let mu: [u8; 64] = pk.compute_mu(msg, b"").unwrap();
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk.sign_mu(&mu, &mut rng).unwrap();
//! // This is the signature value that can be saved to a file or whatever it is needed.
//!
//! match pk.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//!
//! ```
//!
//! A private key that is in a device and signs only a mu is an [`MLDSAMuSigningKey`], and
//! [`MLDSAMuSigner`] is its streaming signer.
//!
//! ## Ctx and Rnd params
//! Various functions in this module let the user set the signing context value (`ctx`) and the signing nonce (`rnd`).
//! Let's talk about them both:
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
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait};
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let msg = b"The quick brown fox";
//! let ctx = b"FooTextDocumentFormat";
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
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
//! ## Pre-expanding the public key for repeated use
//!
//! An ML-DSA key holds the public matrix A as its seed rho, so signing and verifying each expand
//! it first. A key used once gains nothing from holding the matrix, and it makes the key larger
//! in memory, so the standard key objects do not. For many operations under one key,
//! [`MLDSAPublicKeyExpanded`] and [`MLDSAPrivateKeyExpanded`] are made from a key, hold the
//! expanded matrix, and implement the same key role traits ([`SigningKey`], [`VerifyingKey`] and
//! the pre-hash forms), so they are used the same way.
//!
//! Verification is where it pays: 38% / 45% / 63% faster for ML-DSA 44 / 65 / 87. Signing is
//! dominated by the rejection sampling loop and gains only a few percent.
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MLDSATrait};
//! use bouncycastle_pqc::mldsa::{MLDSA65PublicKeyExpanded, MLDSA65PrivateKeyExpanded};
//! use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_core::errors::SignatureError;
//!
//! let msg = b"The quick brown fox";
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
//!
//! // The expanded private key signs only slightly faster.
//! let sk_expanded = MLDSA65PrivateKeyExpanded::from(&sk);
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let sig = sk_expanded.sign(msg, b"", &mut rng).unwrap();
//!
//! // The expanded public key is where repeated verification gains.
//! let pk_expanded = MLDSA65PublicKeyExpanded::from(&pk);
//! match pk_expanded.verify(msg, b"", &sig) {
//!     Ok(()) => println!("Signature is valid!"),
//!     Err(SignatureError::SignatureVerificationFailed) => println!("Signature is invalid!"),
//!     Err(e) => panic!("Something else went wrong: {:?}", e),
//! }
//! ```
//!
//! ## Signing from a seed
//!
//! A key stored as its 32-byte seed is expanded with [`MLDSATrait::keygen_from_seed`] and then
//! signs as any other; nothing is cached between calls, so a caller that signs more than once
//! should expand the key once and keep it. Signing from the seed costs a key generation on top
//! of the signature, about 40% more than signing with an expanded key on the benches.
//!
//! Example usage:
//!
//! ```rust
//! use bouncycastle_pqc::mldsa::MLDSA44PrivateKey;
//! use bouncycastle_core::traits::KeyPairFromSeed;
//! use bouncycastle_core::errors::SignatureError;
//! use bouncycastle_core::signature_key::OneShotVerifyingKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType, KeyMaterialTrait};
//! use bouncycastle_core::hex as hex;
//! use bouncycastle_pqc::mldsa::{MLDSA44, MLDSA44_SIG_LEN, MLDSATrait, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MuBuilder};
//!
//! let msg = b"The quick brown fox jumped over the lazy dog";
//!
//! let seed = KeyMaterial256::from_bytes_as_type(
//!     &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap(),
//!     KeyType::Seed,
//! ).unwrap();
//!
//! // The public key is computed so that the signature can be verified by anyone.
//! // It also computes the hash `tr` of the public key to later be used to bind the public key at the time of signing.
//! // There is no short-cut to efficiently computing the public key or `tr` from the seed;
//! // The full keygen need to be run in order to get the full private key, at least momentarily, then
//! // it can be discarded and only keep `tr` and `seed`.
//! let (pk, _) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
//! let tr: [u8; 64] = pk.compute_tr();
//!
//! // Assume this was computed somewhere else, then
//! // the party that computed it would have had to know pk
//! let mut mb = MuBuilder::from_tr(&tr, b"").unwrap();
//! mb.do_update(msg);
//! let mu: [u8; 64] = mb.do_final();
//!
//! let mut sig = [0u8; MLDSA44_SIG_LEN];
//! let (_, sk) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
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
//! use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_pqc::mldsa::{MLDSA65, MuBuilder, MLDSATrait, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait};
//! use bouncycastle_core::traits::Suspendable;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let msg_part1 = b"The quick brown fox";
//! let msg_part2 = b" jumped over the lazy dog";
//!
//! let (pk, sk) = MLDSA65PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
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
//! # Memory Usage
//!
//! The following table lists the size of the on-disk bytes encoding and the in-memory struct size of the
//! standard key objects:
//!
//! | Key Object | PK size on disk | PK size in memory | SK Size on disk | SK size in memory |
//! |------------|-----------------|-------------------|-----------------|-------------------|
//! | ML-DSA-44  | 1312            | 4192              | 2560            | 12472             |
//! | ML-DSA-65  | 1952            | 6240              | 4032            | 17592             |
//! | ML-DSA-87  | 2592            | 8288              | 4896            | 23736             |
//!
//! A public key holds `tr`, the 64-byte hash of its encoding, computed once, where the key is
//! decoded, derived or generated: verification reads it, and `Debug` shows the identifier the
//! private key shows, a fold of it.
//!
//! The expanded key objects, which pre-expand the public matrix A for faster repeated sign() and
//! verify() operations, borrow the key above and add the matrix; their in-memory size is that
//! matrix plus a reference, on top of the key they borrow:
//!
//! | Key Object          | PK size in memory | SK size in memory |
//! |---------------------|-------------------|-------------------|
//! | ML-DSA-44_expanded  | 16392             | 16392             |
//! | ML-DSA-65_expanded  | 30728             | 30728             |
//! | ML-DSA-87_expanded  | 57352             | 57352             |
//!
//! All values are in bytes. The "in memory" sizes are measured by rust's `std::mem::size_of`.
//!
//! Peak stack usage of each operation, measured with `mem_usage_benches/bench_mldsa_mem_usage` under
//! valgrind massif on 2026-12-26 (release build for x86-64 with rustc 1.97 nightly, one call; the
//! method is in `mem_usage_benches/src/measure.rs`):
//!
//! | Operation             | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
//! |-----------------------|-----------|-----------|-----------|
//! | KeyGen                | 38,560    | 60,496    | 95,952    |
//! | KeyGen, `keygen_out`  | 21,696    | 36,688    | 63,936    |
//! | Sign                  | 62,176    | 94,736    | 142,496   |
//! | Verify                | 48,912    | 76,592    | 117,920   |
//! | Sign, expanded key    | 64,544    | 98,000    | 147,072   |
//! | Verify, expanded key  | 48,640    | 76,320    | 120,992   |
//!
//! Values are in bytes, and are what the operation uses below its caller: the keys the caller holds
//! and the signature it has verified are not in them, and the signature Sign returns is. The
//! expanded-key rows include building the expanded key from the key it borrows.
//! [`MLDSATrait::keygen_out`] writes into keys the caller holds, so no copy of the private key is
//! left behind by a move; the KeyGen row is the by-value form with its result moved into storage
//! the caller holds, moves of the keys the `_out` form does not make. Neither row counts that
//! storage.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, this implementation of ML-DSA carries
//! its FIPS 140-3 self-test (CAST), `self_test()`, and `self_test_status()`;
//! [`mldsa_lowmemory`](crate::mldsa_lowmemory) is a second implementation, with a self-test and
//! a status of its own. This is a self-test, not a validated module; the `bouncycastle-fips`
//! crate documents the requirements, and `self_test()` what it runs.
//!
//! * Key generation, [`MLDSATrait::keypair_consistency_check`] and
//!   [`MLDSATrait::keygen_from_seed_and_encoded`], the making of a signer, a verifier or a
//!   [`MuBuilder`] from a key, every signature and verification (ML-DSA and HashML-DSA,
//!   one-shot, streaming, over a `mu`, and [`MLDSAMuSigner`]'s), and a private key's `pub_key`,
//!   on every parameter set, return `SignatureError::SelfTestNotPassed` until the self-test has
//!   passed; a private key's `from_bytes`, whose error has no such variant, returns a
//!   `KeyDecodingError` that says so. If the self-test has not run, the first of them runs it,
//!   after the SHA-3 self-test; others called meanwhile wait for that run.
//! * `derive_pk`, `MLDSAPublicKeyExpanded::from` and `MLDSAPrivateKeyExpanded::from` return no
//!   `Result`, and panic instead. A signer's or verifier's `do_update` does not wait for the
//!   self-test, which the making of it has passed, and panics in the error state.
//! * Decoding a public key computes its `tr`, so `from_bytes` passes the module-wide gate,
//!   after the SHA-3 self-test if that has not run, and not this self-test, and returns a
//!   `KeyDecodingError` that says so.
//! * A public key's encoding, a key's copy, comparison and `Debug`, and `tr` are
//!   not gated; `compute_tr` and a [`MuBuilder`] made from a `tr` are SHA-3's services, which
//!   panic in the error state. A private key's `encode`, `encode_out` and `seed` do not wait
//!   for the self-test, but a plaintext private key is data output: they panic in the error
//!   state and, in a program built with `--cfg bouncycastle_fips_integrity`, unless the
//!   software integrity test has passed.
//! * Every generated key pair, from an RNG or from a seed, passes a pair-wise consistency test
//!   before it is returned: the new private key signs a fixed message, deterministically, and
//!   the new public key verifies the signature. A pair that fails is zeroized, the call returns
//!   `SignatureError::ConsistencyCheckFailed`, and the module enters the error state. A key
//!   decoded from bytes, or checked by `keygen_from_seed_and_encoded`, is not tested.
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
//! * The first use of any ML-DSA service runs the self-test on the stack of that call: 92 kB,
//!   whatever the parameter set, where an ML-DSA-44 signature takes 62 kB. Where that is too
//!   much, call `self_test()`, or `bouncycastle-fips`'s `power_on_self_tests()`, once from a
//!   context with the room.
//! * Every key generation signs and verifies, and every construction of a key from a seed is
//!   one: three to five times the instructions of a generation without the feature (5.9, 10.1
//!   and 14.8 million a pair on ML-DSA-44, -65 and -87, where it ran 1.3, 2.2 and 3.7), and
//!   60, 92 and 138 kB of stack in `keygen_out`, where it took 21, 37 and 64.
//! * `from_bytes` and `sk_decode` of an encoded private key, and
//!   `keygen_from_seed_and_encoded`, run no pair-wise consistency test: they are how a key that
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
//!   not merely an unverifiable signature.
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
//! soon as it is no longer needed". Here the private key's `K`, `s1_hat` and `s2_hat` are `Secret`
//! and the seed is `KeyMaterial`, and the key-generation seed `rho'` and the signing randomizer
//! `rho''` are `Secret`, all wiped on drop, on the error paths included. The per-signature vectors
//! `y`, `w`, `cs1`, `cs2`, `ct0` and `r0`, and the polynomials and buffer `sk_encode_out` packs
//! through, are plain stack values that are not wiped when their scope ends.

// These are because the code is matching variable names exactly against FIPS 204, for example both 'K' and 'k',
// or 'A' and 'a' are used and have specific meanings.
// But need to tell the rust linter to not care.
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// so that private traits can be used to hide internal stuff that needs to be generic within the
// MLDSA implementation, but should not get accessed from outside, such as FIPS-internal functions.
#![allow(private_bounds)]
#![allow(private_interfaces)]
// Used in HashMLDSA for oid: &'static [u8] params.
// #![allow(incomplete_features)] // needed because currently unsized_const_params is experimental
// #![feature(adt_const_params)]
// #![feature(unsized_const_params)]

// imports needed just for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyMaterialTrait;
#[allow(unused_imports)]
use bouncycastle_core::signature_key::{SigningKey, VerifyingKey};

mod aux_functions;
mod external_mu;
pub mod hash_mldsa;
pub mod hazmat;
mod matrix;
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
pub use mldsa_keys::{MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey, MLDSAPrivateKey};
pub use mldsa_keys::{
    MLDSA44PrivateKeyExpanded, MLDSA65PrivateKeyExpanded, MLDSA87PrivateKeyExpanded,
    MLDSAPrivateKeyExpanded,
};
pub use mldsa_keys::{MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey, MLDSAPublicKey};
pub use mldsa_keys::{
    MLDSA44PublicKeyExpanded, MLDSA65PublicKeyExpanded, MLDSA87PublicKeyExpanded,
    MLDSAPublicKeyExpanded,
};
pub use mldsa_keys::{MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait};
pub use params::{MLDSA44Params, MLDSA65Params, MLDSA87Params};
pub use params::{PrivateKeyLen, PublicKeyLen, SignatureLen};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

/*** Exported constants ***/
pub use mldsa::ML_DSA_44_NAME;
pub use mldsa::ML_DSA_65_NAME;
pub use mldsa::ML_DSA_87_NAME;

pub use mldsa::{MLDSA_MU_LEN, MLDSA_RND_LEN, MLDSA_SEED_LEN, MLDSA_TR_LEN};
pub use mldsa::{MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44_SK_LEN};
pub use mldsa::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN};
pub use mldsa::{MLDSA87_PK_LEN, MLDSA87_SIG_LEN, MLDSA87_SK_LEN};

pub use external_mu::{MLDSAMuSigner, MLDSAMuSigningKey};
pub use mldsa::SUSPENDED_MU_BUILDER_STATE_LEN;
pub use mldsa::{MLDSASigner, MLDSAVerifier};

pub use hash_mldsa::HASH_ML_DSA_44_with_SHA256_NAME;

pub use hash_mldsa::HASH_ML_DSA_44_with_SHA512_NAME;
pub use hash_mldsa::HASH_ML_DSA_65_with_SHA512_NAME;
pub use hash_mldsa::HASH_ML_DSA_87_with_SHA512_NAME;
