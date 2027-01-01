//! RNG objects for cryptographically secure random number generation.
//!
//! This crate provides the implementations of the deterministic random bit generator (DRBG) algorithms
//! which, together with a strong entropy source, form the basis of cryptographic random number generation.
//!
//! # Usage Examples
//!
//! Here is the basic way to get some random bytes:
//!
#![cfg_attr(feature = "std", doc = "```")]
#![cfg_attr(not(feature = "std"), doc = "```ignore")]
//! use bouncycastle_core::traits::RNG;
//! use bouncycastle_rng as rng;
//!
//! let mut random_bytes = [0u8; 32];
//! rng::DefaultRNG::default().next_bytes_out(&mut random_bytes).unwrap();
//! ```
//! This is secure because `::default()` seeds the RNG from the OS, configured for general use.
//! It needs the `std` feature.
//!
//! # Supplying the entropy
//!
//! Where the entropy is not the operating system's (a hardware noise source, an entropy daemon, a
//! token), the application implements [`EntropySource`] over it, and a [`ReseedingDRBG`] holds the
//! source, seeds itself from it and reseeds itself. It is an RNG like the others, goes wherever a
//! `&mut dyn RNG` does, and needs neither `std` nor an allocator:
//!
//! ```
//! use bouncycastle_core::errors::{EntropySourceError, RNGError};
//! use bouncycastle_core::traits::RNG;
//! use bouncycastle_rng::{
//!     EntropySource, EntropySupplied, HashDRBG_SHA512, ReseedPolicy, ReseedingDRBG,
//! };
//!
//! # fn read_noise(out: &mut [u8]) -> bool { out.fill(0x5a); true }
//! /// The device's noise source, assessed at 4 bits of entropy a byte.
//! struct NoiseSource;
//!
//! impl EntropySource for NoiseSource {
//!     fn get_entropy_out(
//!         &mut self,
//!         min_entropy_bits: usize,
//!         out: &mut [u8],
//!     ) -> Result<EntropySupplied, EntropySourceError> {
//!         let len = min_entropy_bits.div_ceil(4);
//!         let out = out.get_mut(..len).ok_or(EntropySourceError::OutputBufferTooSmall(len))?;
//!         if !read_noise(out) {
//!             return Err(EntropySourceError::Failed("the noise source's health test"));
//!         }
//!         Ok(EntropySupplied { len, entropy_bits: 4 * len })
//!     }
//! }
//!
//! # fn main() -> Result<(), RNGError> {
//! let mut made = ReseedingDRBG::<HashDRBG_SHA512, _>::new(
//!     NoiseSource,
//!     b"device serial 0042",
//!     ReseedPolicy::EndOfSeedLife,
//! );
//! // Borrowed where it was returned: `?` would leave a copy of the seeded state behind.
//! let rng = match made {
//!     Ok(ref mut rng) => rng,
//!     Err(e) => return Err(e),
//! };
//! let mut random_bytes = [0u8; 32];
//! rng.next_bytes_out(&mut random_bytes)?;
//! # Ok(())
//! # }
//! ```
//!
//! The source is the application's responsibility: that it gives the entropy it says it gives,
//! that it notices when it stops doing so, and that no byte is used twice. The DRBG refuses an
//! answer that claims too little, and cannot know that a claim is false. [`ReseedPolicy`] is when
//! the DRBG reseeds itself, prediction resistance included; [`ReseedingDRBG`]'s docs have what
//! happens when the source fails.
//!
//! A source written over raw noise may run the health tests of SP 800-90B on it, which
//! [`entropy_health_tests`] has. They are optional, and not for a source that has its own.
//!
//! # The DRBGs
//!
//! | Type | Mechanism | Hash or cipher | Security strength |
//! |---|---|---|---|
//! | [`HashDRBG_SHA256`] | Hash_DRBG, SP 800-90A Rev. 1 Section 10.1.1 | SHA-256 | 128 bits |
//! | [`HashDRBG_SHA512`] | Hash_DRBG | SHA-512 | 256 bits |
//! | [`HMACDRBG_SHA256`] | HMAC_DRBG, Section 10.1.2 | SHA-256 | 128 bits |
//! | [`HMACDRBG_SHA512`] | HMAC_DRBG | SHA-512 | 256 bits |
//! | [`CTRDRBG_AES128`], [`CTRDRBG_AES128_NoDF`] | CTR_DRBG, Section 10.2.1 | AES-128 | 128 bits |
//! | [`CTRDRBG_AES192`], [`CTRDRBG_AES192_NoDF`] | CTR_DRBG | AES-192 | 192 bits |
//! | [`CTRDRBG_AES256`], [`CTRDRBG_AES256_NoDF`] | CTR_DRBG | AES-256 | 256 bits |
//!
//! All have the same constructors and methods, but that the `_NoDF` types, CTR_DRBG without its
//! derivation function, cannot be seeded from the operating system: they need an entropy input of
//! full entropy (see [`ctr_drbg80090a`]), which an [`EntropySource`] may claim to give.
//! [`DefaultRNG`] is a Hash_DRBG.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Misuse of the objects in this crate can lead to output which may appear random, but
//! is in fact completely deterministic (ie multiple runs of your application will give the same outputs)
//! and will therefore compromise any cryptographic operation built on top of those outputs.
//! The constructors above do not ask for that care beyond the source itself. What follows is for an
//! application that seeds a DRBG by hand.
//!
//! This crate contains the [`SP800_90A_DRBG`] trait, which is intentionally defined here and not in [`bouncycastle_core::traits`]
//! since misuse of [`SP800_90A_DRBG::instantiate`] can completely undermine the security of your entire
//! cryptographic application. A DRBG with no seed at all comes only from
//! [`hazmat::NewUninitialized`].
//!
//! A caller that seeds the DRBG itself owes what the OS-seeded constructors otherwise supply,
//! and the crate can check only lengths and the key type (SP 800-90A Rev. 1):
//!
//! * **The entropy input** carries at least the instantiation's security strength in entropy
//!   (Section 8.6.3: "having less entropy than the assessed amount could be fatal to security"),
//!   comes from an approved randomness source (Section 8.6.5) and stays secret (Section 8.6.6),
//!   as does every seed given to [`SP800_90A_DRBG::reseed`]. A constant, a serial number or a
//!   clock reading is not an entropy input.
//! * **The nonce** is Section 8.6.7's, quoted on [`SP800_90A_DRBG::instantiate`]: it does not
//!   repeat across instantiations, and need not be secret. With an empty nonce the entropy
//!   input carries 3/2 of the security strength instead.
//! * **For a `_NoDF` type** the entropy input is instead exactly `seedlen` bytes of full entropy,
//!   at a reseed too, and there is no nonce.
//! * **The personalization string** (Section 8.7.1) is "optional (but recommended)" and tells
//!   this instantiation from every other; a DRBG "does not rely on a personalization string to
//!   provide entropy".
//!
//! Two instances given the same three inputs produce the same output. Seeded by hand:
//!
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial256, KeyType};
//! use bouncycastle_core::security_strength::SecurityStrength;
//! use bouncycastle_rng::HashDRBG_SHA256;
//! use bouncycastle_rng::hazmat::NewUninitialized;
//! use bouncycastle_rng::prelude::*;
//!
//! # fn read_entropy_source() -> [u8; 32] { [0x5a; 32] }
//! # fn instantiation_counter() -> u64 { 7 }
//! # fn main() -> Result<(), bouncycastle_core::errors::RNGError> {
//! // 256 bits from the device's entropy source, and a nonce that does not repeat: a persistent
//! // count of the instantiations made on this device.
//! let entropy_input = KeyMaterial256::from_bytes_as_type(&read_entropy_source(), KeyType::Seed)?;
//! let nonce =
//!     KeyMaterial::<8>::from_bytes_as_type(&instantiation_counter().to_be_bytes(), KeyType::Seed)?;
//!
//! let mut drbg = HashDRBG_SHA256::new_uninitialized();
//! drbg.instantiate(false, entropy_input, &nonce, b"device serial 0042", SecurityStrength::_128bit)?;
//!
//! let mut random_bytes = [0u8; 32];
//! drbg.next_bytes_out(&mut random_bytes)?;
//!
//! // Later, with fresh entropy.
//! let fresh = KeyMaterial256::from_bytes_as_type(&read_entropy_source(), KeyType::Seed)?;
//! drbg.reseed(&fresh, &[])?;
//! # Ok(())
//! # }
//! ```
//!
//! # The `fips` feature
//!
//! With the off-by-default `fips` cargo feature, the crate carries the FIPS 140-3 power-on
//! self-tests (CASTs) of its three DRBG algorithms: Hash_DRBG's, `hash_drbg_self_test()`, with
//! `hash_drbg_self_test_status()`, HMAC_DRBG's, `hmac_drbg_self_test()`, with
//! `hmac_drbg_self_test_status()`, and CTR_DRBG's, `ctr_drbg_self_test()`, with
//! `ctr_drbg_self_test_status()`. These are self-tests, not a validated module; the
//! `bouncycastle-fips` crate documents the requirements, and the source of each self-test names
//! the CAVP records it embeds.
//!
//! * No Hash_DRBG, over SHA-256 or SHA-512, can be created until Hash_DRBG's self-test has passed,
//!   no HMAC_DRBG until HMAC_DRBG's has, and no CTR_DRBG, over any AES key size, with the
//!   derivation function or without, until CTR_DRBG's has. If it has not run, the first DRBG of
//!   its kind created (by `new_from_os`, `Default`, `new_uninitialized` or a `ReseedingDRBG`) runs
//!   it; others created meanwhile wait for that run. None runs another DRBG's. The constructors
//!   return no `Result`, so a refusal is a panic.
//! * A failure of any self-test, a DRBG's or another algorithm's, puts the module in the error
//!   state (`bouncycastle_core::fips::error_state()`) for the rest of the process: creating a
//!   DRBG panics, and a DRBG that already exists panics when it is next instantiated, reseeded or
//!   asked for output. An [`EntropySource`] is asked for nothing in it. A source's own failure
//!   is not a self-test's, and does not enter it: it ends the one [`ReseedingDRBG`] that met it.
//! * The feature turns on `bouncycastle-digest`'s, whose SHA-2 gates, and for HMAC_DRBG
//!   its HMAC gate, a DRBG passes through as well, and `bouncycastle-symmetric`'s, whose AES gate
//!   CTR_DRBG does. An application normally enables it through
//!   `bouncycastle-fips`. It may leave each self-test to the first DRBG of its kind it creates, or
//!   run every self-test up front with `bouncycastle_fips::power_on_self_tests()` first thing in
//!   `main`.
//!
//! # Features
//!
//! * `std`, on by default, adds the constructors that seed from the operating system
//!   (`new_from_os` and `Default`) and `OsEntropy`, the [`EntropySource`] they draw from, with
//!   the dependency on `getrandom`. It implies `alloc`.
//! * `alloc` adds `SP800_90A_DRBG::generate`, which returns a `Vec`.
//! * `fips`, off by default, adds the self-tests and their gates (above).
//!
//! With neither (`default-features = false`) the crate links no allocator and draws from no
//! operating system: a DRBG is a [`ReseedingDRBG`] over the application's [`EntropySource`], or is
//! seeded by hand, and there is no fallback seed. Neither feature turns on a
//! feature of `bouncycastle-core`, `bouncycastle-digest` or `bouncycastle-symmetric`; `fips` turns
//! on all three crates'. So CTR_DRBG runs on the portable AES unless something else in the build,
//! such as the `bouncycastle` crate's defaults, turns on `bouncycastle-symmetric`'s `asm`.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

use crate::ctr_drbg80090a::{
    CTRDRBG80090A, CTRDRBG80090AParams_AES128, CTRDRBG80090AParams_AES128_NoDF,
    CTRDRBG80090AParams_AES192, CTRDRBG80090AParams_AES192_NoDF, CTRDRBG80090AParams_AES256,
    CTRDRBG80090AParams_AES256_NoDF,
};
use crate::hash_drbg80090a::{
    HashDRBG80090A, HashDRBG80090AParams_SHA256, HashDRBG80090AParams_SHA512,
};
use crate::hmac_drbg80090a::{
    HMACDRBG80090A, HMACDRBG80090AParams_SHA256, HMACDRBG80090AParams_SHA512,
};
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;

// needed for docs
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyType;
// end doc-only imports

#[cfg(feature = "alloc")]
extern crate alloc;
// The unit tests use `format!`, `Vec` and `catch_unwind`.
#[cfg(test)]
extern crate std;

pub mod ctr_drbg80090a;
#[cfg(feature = "fips")]
mod ctr_drbg_self_test;
mod entropy;
pub mod entropy_health_tests;
pub mod hash_drbg80090a;
#[cfg(feature = "fips")]
mod hash_drbg_self_test;
pub mod hazmat;
pub mod hmac_drbg80090a;
#[cfg(feature = "fips")]
mod hmac_drbg_self_test;
pub mod prelude;
mod reseeding_drbg;

#[cfg(feature = "fips")]
pub use ctr_drbg_self_test::{ctr_drbg_self_test, ctr_drbg_self_test_status};
#[cfg(feature = "fips")]
pub use hash_drbg_self_test::{hash_drbg_self_test, hash_drbg_self_test_status};
#[cfg(feature = "fips")]
pub use hmac_drbg_self_test::{hmac_drbg_self_test, hmac_drbg_self_test_status};

#[cfg(feature = "std")]
pub use entropy::OsEntropy;
pub use entropy::{EntropySource, EntropySupplied};
pub use reseeding_drbg::{ReseedPolicy, ReseedingDRBG};

/*** pub types ***/
/// Public type for HashDRBG using SHA256.
#[allow(non_camel_case_types)]
pub type HashDRBG_SHA256 = HashDRBG80090A<HashDRBG80090AParams_SHA256>;
/// Public type for HashDRBG using SHA512.
#[allow(non_camel_case_types)]
pub type HashDRBG_SHA512 = HashDRBG80090A<HashDRBG80090AParams_SHA512>;
/// Public type for HMAC_DRBG using SHA256.
#[allow(non_camel_case_types)]
pub type HMACDRBG_SHA256 = HMACDRBG80090A<HMACDRBG80090AParams_SHA256>;
/// Public type for HMAC_DRBG using SHA512.
#[allow(non_camel_case_types)]
pub type HMACDRBG_SHA512 = HMACDRBG80090A<HMACDRBG80090AParams_SHA512>;
/// Public type for CTR_DRBG using AES-128 and the derivation function.
#[allow(non_camel_case_types)]
pub type CTRDRBG_AES128 = CTRDRBG80090A<CTRDRBG80090AParams_AES128>;
/// Public type for CTR_DRBG using AES-192 and the derivation function.
#[allow(non_camel_case_types)]
pub type CTRDRBG_AES192 = CTRDRBG80090A<CTRDRBG80090AParams_AES192>;
/// Public type for CTR_DRBG using AES-256 and the derivation function.
#[allow(non_camel_case_types)]
pub type CTRDRBG_AES256 = CTRDRBG80090A<CTRDRBG80090AParams_AES256>;
/// Public type for CTR_DRBG using AES-128 and no derivation function: its entropy input is exactly
/// 32 bytes, of full entropy (see [`ctr_drbg80090a`]).
#[allow(non_camel_case_types)]
pub type CTRDRBG_AES128_NoDF = CTRDRBG80090A<CTRDRBG80090AParams_AES128_NoDF>;
/// Public type for CTR_DRBG using AES-192 and no derivation function: its entropy input is exactly
/// 40 bytes, of full entropy (see [`ctr_drbg80090a`]).
#[allow(non_camel_case_types)]
pub type CTRDRBG_AES192_NoDF = CTRDRBG80090A<CTRDRBG80090AParams_AES192_NoDF>;
/// Public type for CTR_DRBG using AES-256 and no derivation function: its entropy input is exactly
/// 48 bytes, of full entropy (see [`ctr_drbg80090a`]).
#[allow(non_camel_case_types)]
pub type CTRDRBG_AES256_NoDF = CTRDRBG80090A<CTRDRBG80090AParams_AES256_NoDF>;

/*** Defaults ***/
/// The library's default RNG.
pub type DefaultRNG = HashDRBG_SHA512;
/// The library's default RNG at the 128-bit security level.
pub type Default128BitRNG = HashDRBG_SHA256;
/// The library's default RNG at the 256-bit security level.
pub type Default256BitRNG = HashDRBG_SHA512;

/// The shortest non-empty nonce [`SP800_90A_DRBG::instantiate`] accepts, in bytes: a 64-bit
/// timestamp, which can meet SP 800-90A Rev. 1 Section 8.6.7 b.
pub const MIN_NONCE_LEN: usize = 8;

/// The DRBG mechanism functions of SP 800-90A Rev. 1 Section 7.4: instantiate, generate and
/// reseed are the methods below; uninstantiate is Rust's `Drop` on the sensitive working state;
/// the health test is the `fips` feature's self-test of each algorithm (see the crate docs), not a
/// method.
/// `prediction_resistance` is not supported here: only `false` is accepted. A constructor that
/// seeds from the OS (`new_from_os`, `Default`, both behind the `std` feature) panics if the OS
/// entropy source fails, since it cannot return an error.
///
/// Reseeding is the caller's: after `reseed_interval` (2^48) requests every generating method,
/// the [`bouncycastle_core::traits::RNG`] ones included, returns [`RNGError::ReseedRequired`] until [`Self::reseed`]
/// has run (Section 9.3.1 steps 7-8, with the "go back" loop left to the application). It is
/// the full reseed of Section 10.1.1.3, 10.1.2.4 or 10.2.1.4, so the seed it takes must carry at least the
/// instance's security strength, as at instantiation. [`ReseedingDRBG`] is the DRBG that reseeds
/// itself, and that provides prediction resistance.
#[allow(non_camel_case_types)]
pub trait SP800_90A_DRBG {
    /// The highest security strength the DRBG can be instantiated at.
    const MAX_SECURITY_STRENGTH: SecurityStrength;
    /// `Some`, the one length in bytes, if every seed must have that length and full entropy, as
    /// CTR_DRBG's must without its derivation function; `None` if it may be longer than its
    /// entropy.
    const FULL_ENTROPY_SEED_LEN: Option<usize>;
    /// `max_number_of_bits_per_request` (Tables 2 and 3), in bytes.
    const MAX_BYTES_PER_REQUEST: u64;
    /// `max_personalization_string_length` (Tables 2 and 3), in bytes.
    const MAX_PERSONALIZATION_STRING_LEN: u64;
    /// `max_additional_input_length` (Tables 2 and 3), in bytes.
    const MAX_ADDITIONAL_INPUT_LEN: u64;

    /// The input KeyMaterial must be of type [`KeyType::Seed`].
    ///
    /// """
    /// 8.6.3 Entropy Requirements for the Entropy Input
    /// The entropy input shall have entropy that is equal to or greater than the security strength of the
    /// instantiation. Additional entropy may be provided in the nonce or the optional personalization
    /// string during instantiation, or in the additional input during reseeding and generation, but this is
    /// not required and does not increase the “official” security strength of the DRBG instantiation that
    /// is recorded in the internal state.
    ///
    /// 8.6.4 Seed Length
    /// The minimum length of the seed depends on the DRBG mechanism and the security strength
    /// required by the consuming application, but shall be at least the number of bits of entropy
    /// required.
    /// """
    ///
    /// This function takes ownership of the seed KeyMaterial object,
    /// to reduce the likelihood of its reuse in a second function call.
    ///
    /// The nonce is Section 8.6.7's: "either: a. A value with at least (security_strength/2) bits
    /// of entropy, or b. A value that is expected to repeat no more often than a
    /// (security_strength/2)-bit random string would be expected to repeat", unique to the module
    /// and "considered to be a critical security parameter" though it "need not be secret", which
    /// is why it is a KeyMaterial. Only its length can be checked: a non-empty nonce shorter than
    /// [`MIN_NONCE_LEN`] bytes is refused. An empty nonce is Section 9.1's alternative of drawing
    /// the nonce's entropy with the entropy input, so the seed must then be at least
    /// `3 * security_strength / 2` bits long; `new_from_os` takes this route with a seed of twice
    /// the strength.
    ///
    /// A mechanism may ask more of its inputs, which its own docs then say: CTR_DRBG does (see
    /// [`ctr_drbg80090a`]).
    ///
    /// A `security_strength` below 112 bits, [`SecurityStrength::None`] included, is taken as
    /// 112 bits (Section 9.1, Instantiate Process step 4), and the seed and nonce are checked
    /// against that.
    ///
    /// # Errors
    /// [`RNGError::GenericError`] if the instance is already instantiated, if
    /// `prediction_resistance` is `true` (it is not supported), or if the personalization string
    /// is longer than 2^35 bits; [`RNGError::KeyMaterialError`] if the seed is not
    /// [`KeyType::Seed`], if the seed is too short or longer than 2^35 bits, if the nonce is too
    /// short, or if `security_strength` exceeds what the DRBG supports. Those lengths are
    /// Hash_DRBG's and HMAC_DRBG's (Table 2); CTR_DRBG's are in [`ctr_drbg80090a`].
    fn instantiate(
        &mut self,
        prediction_resistance: bool,
        seed: impl KeyMaterialTrait,
        nonce: &impl KeyMaterialTrait,
        personalization_string: &[u8],
        security_strength: SecurityStrength,
    ) -> Result<(), RNGError>;

    /// Reseeds the DRBG from `seed`, fresh entropy input, with `additional_input` (SP 800-90A
    /// Rev. 1 Section 9.2), and starts its reseed counter again.
    ///
    /// # Errors
    /// [`RNGError::Uninitialized`] if the DRBG is not instantiated;
    /// [`RNGError::GenericError`] if `additional_input` is longer than the DRBG takes;
    /// [`RNGError::KeyMaterialError`] if the seed is not [`KeyType::Seed`], is shorter than
    /// the DRBG's strength or is longer than the DRBG takes.
    fn reseed<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        seed: &K,
        additional_input: &[u8],
    ) -> Result<(), RNGError>;

    /// Fills `out` with pseudorandom bytes, first zeroizing it, and returns the number of bytes
    /// written, the slice's length.
    ///
    /// Note that for a calling application to be in compliance with SP 800-90A, this requirement
    /// from section 8.4 must be met:
    ///    "The pseudorandom bits returned from a DRBG shall not be used for any
    /// application that requires a higher security strength than the DRBG is instantiated to support. The
    /// security strength provided in these returned bits is the minimum of the security strength
    /// supported by the DRBG and the length of the bit string returned"
    ///
    /// Section 8.4 does not limit the output length: "Security_strength_of_output =
    /// min(output_length, DRBG_security_strength)", so a longer output is allowed and carries no
    /// more strength than the instance has, and neither does a concatenation of outputs.
    /// Extracting two 128-bit values from an instance instantiated at
    /// [`SecurityStrength::_128bit`] and combining them into an AES-256 key gives a 128-bit key.
    /// What is limited is one request: an `out` longer than `max_number_of_bits_per_request`
    /// (2^19 bits, Tables 2 and 3) is refused, and so is an `additional_input` longer than the
    /// mechanism takes: 2^35 bits for Hash_DRBG and HMAC_DRBG, and for CTR_DRBG what
    /// [`ctr_drbg80090a`] gives.
    ///
    /// # Errors
    /// [`RNGError::Uninitialized`] before [`Self::instantiate`]; [`RNGError::ReseedRequired`] after
    /// `reseed_interval` requests; [`RNGError::GenericError`] for the length limits. On any error
    /// `out` is left zeroized: Section 9.3.1 has "a Null string" returned as the pseudorandom bits
    /// with any status other than SUCCESS.
    fn generate_out(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<usize, RNGError>;

    /// [`SP800_90A_DRBG::generate_out`] into a new `Vec` of `len` bytes, with its limits and
    /// errors. Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    fn generate(
        &mut self,
        additional_input: &[u8],
        len: usize,
    ) -> Result<alloc::vec::Vec<u8>, RNGError> {
        let mut out = alloc::vec![0u8; len];
        self.generate_out(additional_input, &mut out)?;
        Ok(out)
    }

    /// As per [`SP800_90A_DRBG::generate_out`], but writes to the provided KeyMaterial, which is
    /// filled to capacity and tagged [`KeyType::CryptographicRandom`] at Section 8.4's
    /// `min(output_length, DRBG_security_strength)`. Returns the number of bytes written.
    fn generate_keymaterial_out<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        additional_input: &[u8],
        out: &mut K,
    ) -> Result<usize, RNGError>;
}
