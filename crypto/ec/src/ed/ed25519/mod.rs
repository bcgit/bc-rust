//! Ed25519 and Ed25519ph (RFC 8032 Section 5.1; EdDSA and HashEdDSA over edwards25519 in FIPS
//! 186-5 Section 7), on the signature roles. [`Ed25519PrivateKey`] and [`Ed25519PublicKey`] are
//! keys of [`Ed25519`], the algorithm their identifier names: RFC 8410 Section 3 defines its
//! OIDs for "EdDSA in pure mode". [`Ed25519ph`] is reached through a key's `as_prehash()`,
//! which gives a view that borrows the key: [`Ed25519phPrivateKey`], [`Ed25519phPublicKey`].
//! Ed25519ctx is not provided.
//!
//! # Usage Examples
//!
//! ## Generating keys
//!
//! `Ed25519PrivateKey::generate` draws the 32-octet private key from the caller's RNG, which must offer 128 bits;
//! `Ed25519PrivateKey::generate_out` does so into a key the caller holds. An existing key is imported with
//! `from_bytes`, from its 32 octets, or with [`Ed25519PrivateKey::from_bytes_out`] into a key
//! the caller holds.
//!
//! ```rust
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::traits::{PrivateKey, PublicKey};
//! use bouncycastle_ec::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let (pk, sk) = Ed25519PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os())?;
//! assert_eq!(sk.pub_key()?, pk);
//!
//! // Decoding a public key validates it in full, which costs about as much as a verification.
//! let pk2 = Ed25519PublicKey::from_bytes(&pk.encode())?;
//! assert_eq!(pk2, pk);
//! assert!(Ed25519PrivateKey::from_bytes(&sk.encode())? == sk);
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! ## Ed25519
//!
//! Ed25519 takes the whole message, through the one-shot roles; a verifier given the
//! signature first (`SignatureFirstVerifyingKey`) takes the message in pieces:
//!
//! ```rust
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
//! use bouncycastle_ec::ed25519::Ed25519PrivateKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let (pk, sk) = Ed25519PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os())?;
//!
//! let sig = sk.sign_deterministic(b"msg", ())?;
//! pk.verify(b"msg", (), &sig)?;
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! ## Ed25519ph
//!
//! Ed25519ph signs the SHA-512 digest of the message under an optional context, so the message
//! can be streamed. It is asked for by name, with `as_prehash()` on either key; the workers
//! borrow the key, so the view need not be kept.
//!
//! ```rust
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_core::signature_key::{
//!     DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, VerifyingKey,
//! };
//! use bouncycastle_core::traits::{SignatureSigner, SignatureVerifier};
//! use bouncycastle_ec::ed25519::Ed25519PrivateKey;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let (pk, sk) = Ed25519PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os())?;
//!
//! let mut signer = sk.as_prehash().create_signer_deterministic(b"my protocol")?;
//! signer.do_update(b"a message ");
//! signer.do_update(b"in two parts");
//! let sig = signer.do_final()?;
//!
//! let mut verifier = pk.as_prehash().create_verifier(b"my protocol")?;
//! verifier.do_update(b"a message in two parts");
//! verifier.do_verify_final(&sig)?;
//!
//! // The one-shots give and take the same signature.
//! let msg = b"a message in two parts";
//! let ctx = b"my protocol";
//! assert_eq!(sk.as_prehash().sign_deterministic(msg, ctx)?, sig);
//! pk.as_prehash().verify(msg, ctx, &sig)?;
//!
//! // It is not an Ed25519 signature.
//! assert!(pk.verify(msg, (), &sig).is_err());
//! # Ok::<(), bouncycastle_core::errors::SignatureError>(())
//! ```
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, Ed25519 carries its FIPS 140-3 power-on
//! self-test (CAST), `self_test()`, and `self_test_status()`, which cover Ed25519ph as well (IG
//! 10.3.A Note11). This is a self-test, not a validated module; the `bouncycastle-fips` crate
//! documents the requirements and names the ACVP vectors the self-test embeds. FIPS 186-5
//! approves EdDSA, and with a self-test of both curves, which Note12 asks for where both are
//! supported, the `approved` module of `bouncycastle-fips` names Ed25519, Ed25519ph, Ed448 and
//! Ed448ph.
//!
//! * Key generation (`generate`, `generate_out`), `pub_key`, `keypair_consistency_check`, the
//!   one-shot signing and verifying of both forms, `create_verifier_for`, and the pre-hash
//!   form's `create_signer_deterministic` and `create_verifier` return
//!   `SignatureError::SelfTestNotPassed` until the self-test has passed, before anything is drawn
//!   or checked. Decoding a private key, which runs SHA-512 to derive the public key, refuses with
//!   a `KeyDecodingError`, the one error it has. If the self-test has not run, the first of them
//!   runs it, after the SHA-512 self-test; others called meanwhile wait for that run.
//! * Every generated key pair passes a pair-wise consistency test, a signature under the new
//!   private key verified under the new public key, before it is returned. A pair that fails is
//!   zeroized, the call returns `SignatureError::ConsistencyCheckFailed`, and the module enters
//!   the error state. The test adds a signature and a verification to the time and stack of key
//!   generation; decoding a key runs none.
//! * A private key's `encode` and `encode_out` pass the module-wide gate
//!   (`bouncycastle_digest::integrity::module_gate`), and panic if it refuses: in the error state
//!   or, in a program built with `--cfg bouncycastle_fips_integrity`, unless the software
//!   integrity test has passed.
//! * A failure of any self-test, Ed25519's or another algorithm's, puts the module in the error
//!   state for the rest of the process: every service above is refused, and a signer or verifier
//!   that already exists panics on its next update or final. So does a call its gate had admitted
//!   before the module failed on another thread, at its next use of the hash.
//!   `bouncycastle_fips::power_on_self_tests()` at startup reports a self-test failure as an `Err`
//!   instead.
//! * Decoding and encoding a public key are not gated, and `Debug` shows a private key's
//!   identifier, which is not a hash, in every state of the module.
//!
//! # Memory Usage
//!
//! The base-point tables are constants, and nothing is allocated.
//!
//! | Key Object | PK size on disk | PK size in memory | SK size on disk | SK size in memory |
//! |------------|-----------------|-------------------|-----------------|-------------------|
//! | Ed25519    | 32              | 80                | 32              | 128               |
//!
//! All values are in bytes. The "in memory" sizes are measured by rust's `std::mem::size_of`.
//! [`Ed25519PublicKey`] holds the decoded point; [`Ed25519PrivateKey`] holds the private key,
//! the scalar and prefix derived from it, and the encoded public key.
//!
//! Per-call stack usage, measured as the deepest frame chain from the `measure` wrapper of
//! `mem_usage_benches`' ed25519 harness down, the wrapper's own frame included, in the release
//! build (x86-64 Linux, rustc 1.97.0-nightly, return addresses included):
//!
//! | Entry point                          | Stack  |
//! |--------------------------------------|--------|
//! | `generate`                           | 4616 B |
//! | `generate_out`                       | 3880 B |
//! | `Ed25519PrivateKey::from_bytes`      | 4152 B |
//! | `Ed25519PrivateKey::from_bytes_out`  | 3736 B |
//! | `Ed25519PublicKey::from_bytes`       | 4376 B |
//! | `Ed25519PrivateKey::pub_key`         | 2200 B |
//! | Ed25519 sign                         | 4488 B |
//! | Ed25519 verify                       | 5896 B |
//! | Ed25519ph sign                       | 5576 B |
//! | Ed25519ph verify                     | 7080 B |
//!
//! Key generation, decoding a private key and signing peak in the 3 KiB stack wipe that follows the
//! fixed-base multiplication. The key generation figures leave out the RNG. The Ed25519ph figures
//! are for the streaming signer and verifier, and include the worker: a SHA-512 state and the
//! context. They were taken without the `fips` feature. With it, the pair-wise consistency test
//! takes key generation as deep as signing and verifying, and the 9 KiB of stack wiped after the
//! test is the peak: about 10 kB for `generate` and for `generate_out` (the stack
//! `dev_scripts/ecdsa_stack_harness` counts as used, x86-64, rustc 1.88 to 1.101).
//!
//! # 🚨 Security Considerations 🚨
//!
//! **Signatures are deterministic** (RFC 8032 Section 8.2): signing draws no randomness, and
//! the same key, message and context always give the same signature. The roles are the
//! deterministic ones for that reason, and only `Ed25519PrivateKey::generate` takes an RNG.
//!
//! **Verification is cofactored**: it checks the first equation of RFC 8032 Section 5.1.7,
//! `[8][S]B = [8]R + [8][k]A'`, which the RFC and FIPS 186-5 Section 7.7 state first. A
//! verifier that checks the equation without the factor of 8 refuses some signatures this one
//! accepts, those whose `R` is off by a point of small order; RFC 8032 Section 8.8 notes that
//! "in some applications it is undesirable for implementations to disagree about the exact set
//! of valid signatures". An honest signer never produces such a signature. `S` is required to
//! be below the group order, the check Section 8.4 rests non-malleability on.
//!
//! **Public keys are validated in full when decoded.** [`Ed25519PublicKey`]'s `from_bytes`
//! refuses a non-canonical encoding, a point off the curve, and any point outside the
//! prime-order subgroup: the eight points of small order and every point of mixed order.
//! Verifiers that accept such keys exist, so a key and signature another library accepts can be
//! refused here at the key. The validation costs about one scalar multiplication per decoding;
//! see [`Ed25519PublicKey`].
//!
//! **Ed25519 has no context**: its `ctx` is `()`. Ed25519ph binds
//! its context, of up to 255 octets; RFC 8032 Section 8.3 has advice on choosing one.
//!
//! **Ed25519ph trades strength for streaming.** RFC 8032 Section 8.5: "The prehashing also
//! makes the functions greatly more vulnerable to weaknesses in hash functions used. These
//! variants SHOULD NOT be used." Prefer Ed25519 unless the message cannot be held. A streaming
//! verifier has also read the whole message before it can say whether the signature is good;
//! Section 8.7 warns against acting on data before then. One key pair may serve both algorithms
//! (Section 8.6), and the two never verify each other's signatures; a key is Ed25519's unless
//! `as_prehash()` is called on it, so neither a streaming call nor a one-shot selects Ed25519ph
//! unasked. RFC 8410 gives Ed25519ph no identifier, so nothing in a certificate or an encoded
//! key says it is meant: both sides have to know. The digest is computed here, from the
//! message: a caller that holds only a SHA-512 digest cannot sign or verify it as Ed25519ph.
//!
//! **Strength.** RFC 8032 Section 8.5 gives Ed25519 and Ed25519ph "a nominal strength of 128
//! bits", the level they are classed at and what `Ed25519PrivateKey::generate` asks of its RNG.
//!
//! **Constant time.** Key expansion and signing are constant time in the private key and
//! everything derived from it, on a target that multiplies two 64-bit words into 128 bits in
//! time independent of their values; on a 32-bit target that product is a call into the
//! compiler's runtime, and constant time rests on that routine. Decoding a public key and
//! verification are variable time: their inputs are public.
//!
//! **What is wiped, and what is not.** The private key, the scalar and prefix derived from it,
//! and the secret intermediates of signing live in `Secret`s or self-wiping types and are
//! cleared at the end of their lifetime. A value returned by value is moved, and a move does
//! not wipe its source: that holds for the key pair of `Ed25519PrivateKey::generate`, for the trait's `from_bytes`,
//! for `clone` and for the array `encode` returns. Use `Ed25519PrivateKey::generate_out`,
//! [`Ed25519PrivateKey::from_bytes_out`], `clone_from` and `encode_out` into a key or buffer you
//! own where that matters. `Ed25519PrivateKey::generate`, `from_bytes` and `clone` build the key in a frame of their
//! own whose stack is overwritten afterwards, so the copies left are those of the caller's
//! moves, not of theirs. Signing also overwrites the stack its last step used, where the
//! compiler otherwise leaves limbs of the scalar it held in registers, and each fixed-base
//! multiplication (key expansion's `[s]B`, signing's `[r]B`) the stack it used, where it leaves
//! limbs of the point's coordinates and of the inversion that normalizes them.
//! `dev_scripts/check_ecdsa_stack.sh` finds none of the key after key generation, decoding and
//! every form of signing in release builds for x86-64 (rustc 1.97 and 1.88) and arm64 (rustc
//! 1.100), the wipes being sized on x86-64.
//!
//! Each fixed-base multiplication checks that its result is a point of the curve before
//! anything is released, and a failure is reported as an error; no input causes one.

mod keys;
mod point;
mod precomp;
mod scalar;
mod scheme;
#[cfg(feature = "fips")]
mod self_test;

pub use keys::{
    ED25519_NAME, ED25519PH_NAME, Ed25519, Ed25519PrivateKey, Ed25519PublicKey, Ed25519Verifier,
    Ed25519ph, Ed25519phPrivateKey, Ed25519phPublicKey, Ed25519phSigner, Ed25519phVerifier,
    keypair_consistency_check,
};
pub use scheme::{CONTEXT_MAX_LEN, PK_LEN, SIG_LEN, SK_LEN};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};
