//! The Hash-Based Message Authentication Code (HMAC), as specified in RFC 2104, taking into account
//! NIST Implementation Guidance in FIPS 140-3 IG C.L, generic over the hash, and its instantiations
//! over the library's hashes.
//!
//! [`HMACKey`] is the key object, which holds the two precomputed pad states RFC 2104 Section 4
//! describes and hands out workers; [`HMAC`] is the worker, one per message, which borrows the key
//! it came from and generates (`HMAC<'k, H, Encrypting>`) or verifies (`HMAC<'k, H, Decrypting>`) a
//! tag. Both are generic over any struct that implements [`Hash`] and [`HMACParams`], the extension
//! point through which a hash declares the metadata from which the HMAC instance is built. This
//! module implements [`HMACParams`] for the library's hashes and names the instantiations:
//!
//! | Hash family | Instantiations                                                                                 |
//! |-------------|------------------------------------------------------------------------------------------------|
//! | SHA-2       | [`HMAC_SHA224`], [`HMAC_SHA256`], [`HMAC_SHA384`], [`HMAC_SHA512`], [`HMAC_SHA512_224`], [`HMAC_SHA512_256`] |
//! | SHA-3       | [`HMAC_SHA3_224`], [`HMAC_SHA3_256`], [`HMAC_SHA3_384`], [`HMAC_SHA3_512`]                     |
//! | SM3         | [`HMAC_SM3`]                                                                                   |
//! | RIPEMD      | [`HMAC_RIPEMD160`]                                                                             |
//! | SHA-1       | [`HMAC_SHA1`]                                                                                  |
//!
//! Users are free to implement [`Hash`] and [`HMACParams`] for a hash function not included with
//! the library, and will then be able to instantiate [`HMAC`] for it as well.
//!
//! A key of any length is accepted: per RFC 2104, a key longer than the hash's block
//! (for SHA-3 the sponge *rate*, FIPS 202 Table 3's "Input block sizes for HMAC") is pre-hashed to
//! the output length. The key's two pad states are computed once, when the [`HMACKey`] is built.
//!
//! # Usage
//!
//! * [`FromAnyKeyMaterial::from_key_material`] checks that the material is a [`KeyType::MACKey`]
//!   tagged at the security strength of the chosen hash; [`FromAnyKeyMaterial::generate`] draws a
//!   key of the hash's output length. Where a protocol calls for a weak key (an all-zero salt,
//!   say), [`FromAnyKeyMaterial::from_key_material_allow_weak`] skips the strength check.
//! * [`MACGenerationKey::create_generator`] / [`MACVerificationKey::create_verifier`] start a
//!   worker, whose `do_update` takes the content in chunks and whose `do_final` /
//!   [`MACVerifier::do_verify_final`] finish it. The key's own [`MACGenerationKey::mac`] and
//!   [`MACVerificationKey::verify`] are the one-shots.
//!
//! # Usage Examples
//!
//! A key is built once, from key material of any length, and used for any number of messages:
//!
//! ```
//! use bouncycastle_digest::hmac::HMACKey;
//! use bouncycastle_digest::prelude::*;
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_digest::sha2::SHA256;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let key = HMACKey::<SHA256>::generate(&mut rng).expect("a 32-byte MAC key from the RNG");
//!
//! let mut generator = key.create_generator();          // infallible, any number of times
//! generator.do_update(b"part one");
//! generator.do_update(b"part two");
//! let tag: [u8; 32] = generator.do_final();
//!
//! let mut verifier = key.create_verifier();
//! verifier.do_update(b"part onepart two");
//! assert!(verifier.do_verify_final(&tag).is_ok());
//! assert!(key.verify(b"part onepart two", &tag).is_ok());   // one-shot, same path underneath
//! ```
//!
//! The aliases name a worker's type, and a key built from known material verifies a known tag:
//!
//! ```
//! use bouncycastle_core::direction::Decrypting;
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
//! use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACVerificationKey};
//! use bouncycastle_core::traits::MACVerifier;
//! use bouncycastle_digest::hmac::{HMAC_SHA256, HMACKey};
//! use bouncycastle_digest::sha2::SHA256;
//!
//! let key_material = KeyMaterial256::from_bytes_as_type(
//!             b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
//!             KeyType::MACKey).unwrap();
//! let key = HMACKey::<SHA256>::from_key_material(&key_material).unwrap();
//!
//! let mut hmac: HMAC_SHA256<Decrypting> = key.create_verifier();
//! hmac.do_update(b"Hello,");
//! hmac.do_update(b" world!");
//! assert!(hmac.do_verify_final(b"\xa2\xd1\x2e\xcf\xfc\x41\xba\xf1\x23\xd6\x3e\x44\xfc\x27\x88\x90\x47\xcd\x08\xe7\x05\xd7\x0f\xa3\xb8\xaa\x8a\x5c\x18\x7c\x6c\xa9").is_ok());
//! ```
//!
//! # Instantiating HMAC over a Hash
//!
//! HMAC works with any hash: [`HMAC<HASH>`](HMAC) needs only [`Hash`]. What HMAC cannot
//! derive on its own is the *metadata* of the resulting construction -- the name "HMAC-SHA256" is not
//! mechanically obtainable from "SHA256", and RFC 4231 assigns each hash/HMAC combination its own OID
//! rather than deriving it from the hash's OID. Supplying that metadata is what makes an HMAC a
//! first-class algorithm in this library rather than an anonymous `HMAC<H>`.
//!
//! There are three steps, of which only the second is mandatory:
//!
//! 1. Have a hash type that implements [`Hash`] + [`HashAlgParams`] + [`Default`]. Implementing
//!    [`Hash`] is documented in `bouncycastle-core`; nothing about it is HMAC-specific.
//! 2. Implement [`HMACParams`] for that hash type, supplying the HMAC's name, claimed security
//!    strength and OID, plus `KeyMaterial<{OUTPUT_LEN}>` as the key type that
//!    [`HMACKey::keygen_from_rng`] returns, which is also what fixes the tag length of the MAC
//!    roles. This allows this module to provide blanket [`Algorithm`], [`AlgorithmOID`] and role
//!    impls.
//! 3. Publish a type alias for the instantiation, `HMAC<'k, SHA256, Dir>`.
//!
//! ## Worked example
//!
//! This module follows exactly the recipe above for the library's hashes; its entry for SHA-256
//! reduces to:
//!
//! ```rust,ignore
//! pub type HMAC_SHA256<'k, Dir> = HMAC<'k, SHA256, Dir>;
//!
//! impl HMACParams for SHA256 {
//!     type MACKey = KeyMaterial<{ <SHA256 as HashAlgParams>::OUTPUT_LEN }>;
//!     const HMAC_ALG_NAME: &'static str = "HMAC-SHA256";
//!     const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
//!     /// Defined in RFC 4231: id-hmacWithSHA256 { digestAlgorithm 9 }
//!     const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 9];
//!     const HMAC_OID_DER: &'static [u8] =
//!         &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
//! }
//! ```
//!
//! [`HMACParams`] is deliberately **not** sealed, so the same recipe works for a hash function
//! defined in any other crate. Simply follow the recipe above!
//!
//! # Memory Usage
//!
//! HMAC allocates nothing: the tag is a fixed-length array.
//!
//! | Object                                                   | Size (bytes) |
//! |----------------------------------------------------------|--------------|
//! | `HMACKey` for `HMAC_SHA224`, `HMAC_SHA256`               | 232          |
//! | `HMACKey` for `HMAC_SHA384`, `HMAC_SHA512`               | 424          |
//! | `HMACKey` for `HMAC_SHA3_224` .. `HMAC_SHA3_512`         | 856          |
//! | `HMAC_SHA224`, `HMAC_SHA256` worker                      | 128          |
//! | `HMAC_SHA384`, `HMAC_SHA512` worker                      | 224          |
//! | `HMAC_SHA3_224` .. `HMAC_SHA3_512` worker                | 440          |
//!
//! The key is two of the underlying hash object (see the hash modules' Memory Usage sections): the
//! inner and the outer pad state, 2 x 112 = 224 for the SHA-256 family, 2 x 208 = 416 for the
//! SHA-512 family, 2 x 424 = 848 for the Keccak-f\[1600\] sponge. The worker is the inner hash
//! plus a reference to the key it borrows and a flag.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, HMAC carries its FIPS 140-3 power-on
//! self-test (CAST), `self_test()`, and `self_test_status()`. This is a self-test, not a validated
//! module; the `bouncycastle-fips` crate documents the requirements, and `self_test()` names the
//! vector it embeds.
//!
//! * The HMACs over SHA-1 and the SHA-2 and SHA-3 hashes are gated on it: no key of one can be
//!   created until the self-test has passed. If it has not run, the first such key runs it
//!   (others made meanwhile wait for that run) and is made only if it passes; otherwise the key
//!   constructors return `MACError::SelfTestNotPassed` with the status (which HKDF and PBKDF2
//!   wrap in a `KDFError`). [`HMACKey::keygen_from_rng`] passes the same gate, as
//!   `RNGError::SelfTestNotPassed`; it and `generate` ask before they draw from the RNG.
//! * HMAC over SHA-1 is gated but is still a non-approved service, as SHA-1 is
//!   ([`crate::sha1`], "The `fips` feature"): `bouncycastle_fips::approved` does not offer it.
//! * HMAC over SM3, RIPEMD-160 or a hash from another crate is not approved and has no
//!   self-test. It passes the module-wide gate instead (`integrity::module_gate`, "The
//!   module-wide gate"): no key of one is made in the error state, nor, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, before the software integrity test has passed, and
//!   the key constructors return the refusal as `MACError::SelfTestNotPassed`. A key or worker
//!   that already exists panics at its next step in the error state, as a gated one does.
//! * The hash underneath has a gate of its own, which the key constructors run after the HMAC
//!   self-test, before they make a hash: a key also waits for that hash's self-test, and a
//!   refusal by it is the same `MACError::SelfTestNotPassed`. Only if another thread's self-test
//!   fails between that gate and the hash's construction does the constructor panic in the hash.
//! * A failure of any self-test, HMAC's or another algorithm's, puts the module in the error state
//!   (`bouncycastle_core::fips::error_state()`) for the rest of the process: no gated key can be
//!   created, and with a gated key that already exists, creating a worker (and so a one-shot
//!   `mac` or `verify`) panics in the hash, as does a worker that already exists when it next
//!   takes data or finishes a tag.
//! * An application normally enables it through `bouncycastle-fips`. It may leave the self-test
//!   to the first use of HMAC, or run every self-test up front with
//!   `bouncycastle_fips::power_on_self_tests()` first thing in `main`.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * [`HMACParams::HMAC_MAX_SECURITY_STRENGTH`] is a claim that
//!   [`FromAnyKeyMaterial::from_key_material`] enforces against the key's tagged strength, and
//!   that [`HMACKey::keygen_from_rng`] enforces against the RNG's. Declaring a strength the
//!   underlying hash cannot support does not make the construction stronger, it just makes the
//!   check wrong. NIST SP 800-107-r1 Section 5.3.4 gives the ceiling: the effective strength is
//!   `min(strength of K, 2C)` for an internal chaining value of `C` bits.
//! * [`FromAnyKeyMaterial::from_key_material_allow_weak`] deliberately skips the key-strength
//!   check. It exists for protocols that call for a weak or all-zero key -- an all-zero HKDF salt,
//!   for example -- and should not be used to silence an error from
//!   [`FromAnyKeyMaterial::from_key_material`].
//! * Verification via [`MACVerificationKey::verify`] / [`MACVerifier::do_verify_final`] uses a
//!   constant-time comparison. Recomputing the MAC and comparing it with `==` leaks how many
//!   leading bytes matched.
//! * The tag is the hash's full output. A protocol that truncates it does so on the array it
//!   gets back and takes on the rules: RFC 2104 Section 5 recommends that the output length "be
//!   not less than half the length of the hash output ... and not less than 80 bits", and FIPS
//!   140-3 IG C.L Resolution C.4 (formerly NIST SP 800-107r1 Section 5.3.3) sets the floor at
//!   32 bits. A truncated tag cannot go through the verifier, which takes the full length.
//! * The two pad states are key-equivalent, as RFC 2104 Section 4 says ("the stored intermediate
//!   values need to be treated and protected the same as secret keys"). [`HMACKey`] and the worker
//!   hold them as hash states, which the hash modules zeroize on drop; neither has a `Debug` that
//!   prints them. The padded key block they are built from is a [`Secret`] scratch, zeroized when
//!   construction returns, and the stack a worker uses to take the inner state and to finish a
//!   tag is overwritten before it returns.
//! * A key longer than the hash's block is pre-hashed down to the output length (RFC 2104
//!   Section 2), so very long keys add no strength beyond that point.
//! * SHA-3 is a sponge and is not vulnerable to the length-extension attack that motivates HMAC for
//!   Merkle-Damgard hashes, so a plain `SHA3(k || m)` is not broken the way `SHA256(k || m)` is.
//!   HMAC-SHA3 remains the right choice for interoperability and for FIPS 198-1 conformance, and
//!   KMAC (NIST SP 800-185) is the SHA-3-native alternative.
//! * [`HMAC_RIPEMD160`] and [`HMAC_SHA1`] are legacy constructions, here for formats that
//!   name them: each reports [`SecurityStrength::None`], as the hash does (see
//!   [`crate::ripemd`], [`crate::sha1`]). [`FromAnyKeyMaterial::from_key_material`] still refuses
//!   a key that carries no security strength, such as RFC 2286's 4-byte key; a protocol that
//!   needs one uses [`FromAnyKeyMaterial::from_key_material_allow_weak`].
//!
//! [`Secret`]: bouncycastle_utils::secret::Secret
//! [`MACVerificationKey::verify`]: bouncycastle_core::symmetric_key::MACVerificationKey::verify
//! [`MACVerifier::do_verify_final`]: bouncycastle_core::traits::MACVerifier::do_verify_final

pub mod hazmat;
#[cfg(feature = "fips")]
mod self_test;

#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

use crate::padding::{WORD_ALIGN, field, fill};
use bouncycastle_core::direction::{Decrypting, Encrypting};
use bouncycastle_core::errors::{KeyMaterialError, MACError, RNGError};
#[cfg(feature = "fips")]
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::{WithoutCollisionResistance, do_hazardous_operations};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    FromAnyKeyMaterial, KeyStrength, MACGenerationKey, MACVerificationKey,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, FinishToken, HashAlgParams, HashOneShot, MACGenerator, MACVerifier,
    RNG,
};
use bouncycastle_utils::stack_wipe::{in_wiped_frame, wipe_stack_below};
use bouncycastle_utils::{ct, secret::Secret};
use core::fmt::{Debug, Display, Formatter};
use core::marker::PhantomData;

use crate::ripemd::RIPEMD160;
use crate::sha1::SHA1;
use crate::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use crate::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use crate::sm3::SM3;

/*** Parameters ***/

/// The HMAC-specific parameters for one underlying hash function.
///
/// [`HMAC`] itself is fully generic: it works with any [`Hash`], including hashes supplied by crates
/// outside this library. What HMAC cannot derive on its own is the *metadata* of the resulting
/// construction -- this trait supplies exactly that metadata, so the blanket [`Algorithm`], [`AlgorithmOID`] and
/// [`HMACKey::keygen_from_rng`] can be impl'd generically rather than being written out once
/// per hash.
///
/// This module implements it for the library's hashes and names the instantiations, such as
/// [`HMAC_SHA256`] and [`HMAC_SHA3_256`].
///
/// The block length and the generated-key length do not need to be restated here since they are already
/// carried by the hash itself as [`HashAlgParams::BLOCK_LEN`] and [`HashAlgParams::OUTPUT_LEN`].
///
/// An implementor is aligned no more strictly than a `u64`: [`HMACKey`] and [`HMAC`] fill their
/// own fields out to that alignment, and over a hash aligned more strictly they fail to compile
/// where a key or a worker is made. Padding inside the implementor is not checked, and a copy
/// of a key or a worker carries it.
pub trait HMACParams: HashOneShot + HashAlgParams + Clone {
    /// The key type produced by [`HMACKey::keygen_from_rng`] and drawn by
    /// [`FromAnyKeyMaterial::generate`], sized to this hash's output length, which is also the
    /// tag length: the MAC role impls are generic over `N` and bound on
    /// `MACKey = KeyMaterial<N>`, which is how the output length reaches a const parameter.
    ///
    /// Implementors must set this to `KeyMaterial<{Self::OUTPUT_LEN}>`; any other length fails to
    /// compile at the first tag. The check is evaluated when the worker's `finish` is
    /// monomorphised, so `cargo build` and `cargo test` report it and `cargo check` does not.
    ///
    // todo: once rust stabilizes generic_const_exprs, delete this and use
    //     `Self::OUTPUT_LEN` as the role impls' MAC_LEN instead.
    type MACKey: KeyMaterialTrait + Default;

    /// The name of the HMAC over this hash, as reported by [`Algorithm::ALG_NAME`].
    const HMAC_ALG_NAME: &'static str;
    /// The strength claimed by the HMAC over this hash, as reported by
    /// [`Algorithm::MAX_SECURITY_STRENGTH`].
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength;
    /// The OID of the HMAC over this hash in component form, as reported by [`AlgorithmOID::OID`].
    const HMAC_OID: &'static [u32];
    /// The DER encoding of [`HMACParams::HMAC_OID`], as reported by [`AlgorithmOID::OID_DER`].
    const HMAC_OID_DER: &'static [u8];

    /// With the `fips` feature, whether the HMAC over this hash is gated on the HMAC FIPS 140-3
    /// self-test (see "The `fips` feature" in the module docs): true for SHA-1 and the SHA-2 and
    /// SHA-3 hashes, false by default. Set it for a foreign hash only if HMAC over it is
    /// approved, and only alongside a self-test of that hash. The HMAC over a hash that leaves
    /// it false is still gated module-wide, as a service with no self-test of its own.
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = false;

    /// With the `fips` feature, the hash's own FIPS 140-3 gate, which the HMAC gate runs after
    /// its own self-test so that a refusal of either is the call's error. Not for implementors:
    /// its argument cannot be named outside this crate, so a hash from another crate keeps this
    /// default, the module-wide gate of a service with no self-test of its own
    /// (`integrity::module_gate`). Only this crate's self-tested hashes replace it with
    /// their own gate, and only its self-tests' hashes with one that admits.
    #[cfg(feature = "fips")]
    #[doc(hidden)]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        crate::integrity::module_gate()
    }
}

/// HMAC over [`WithoutCollisionResistance<H>`] is HMAC over `H`: every parameter is `H`'s. The
/// wrapper needs them because RFC 6979 keys an HMAC on a deterministic signature's hash.
impl<H: HMACParams> HMACParams for WithoutCollisionResistance<H> {
    type MACKey = H::MACKey;
    const HMAC_ALG_NAME: &'static str = H::HMAC_ALG_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = H::HMAC_MAX_SECURITY_STRENGTH;
    const HMAC_OID: &'static [u32] = H::HMAC_OID;
    const HMAC_OID_DER: &'static [u8] = H::HMAC_OID_DER;
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = H::FIPS_GATED;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(token: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        H::fips_hash_gate(token)
    }
}

/// Evaluates the size assertions of the key and the workers of an HMAC over `HASH`, and over
/// `HASH` in its [`WithoutCollisionResistance`] wrapper. Called from a `const _` for each hash
/// the crate gives HMAC parameters: where an assertion is only referred to from a generic
/// function, `cargo check` does not evaluate it.
// rustc 1.88 does not count a call from a `const _` item as a use.
#[allow(dead_code)]
const fn no_padding_over<HASH: HMACParams + 'static>() {
    let () = HMACKey::<HASH>::NO_PADDING;
    let () = HMAC::<'static, HASH, Encrypting>::NO_PADDING;
    let () = HMAC::<'static, HASH, Decrypting>::NO_PADDING;
    let () = HMACKey::<WithoutCollisionResistance<HASH>>::NO_PADDING;
    let () = HMAC::<'static, WithoutCollisionResistance<HASH>, Encrypting>::NO_PADDING;
    let () = HMAC::<'static, WithoutCollisionResistance<HASH>, Decrypting>::NO_PADDING;
}

impl<HASH: HMACParams, Dir> Algorithm for HMAC<'_, HASH, Dir> {
    const ALG_NAME: &'static str = HASH::HMAC_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = HASH::HMAC_MAX_SECURITY_STRENGTH;
}

impl<HASH: HMACParams, Dir> AlgorithmOID for HMAC<'_, HASH, Dir> {
    const OID: &'static [u32] = HASH::HMAC_OID;
    const OID_DER: &'static [u8] = HASH::HMAC_OID_DER;
}

/*** Instantiations ***/

// SHA-2

/// Algorithm name string for HMAC over SHA-224.
pub const HMAC_SHA224_NAME: &str = "HMAC-SHA224";
/// Algorithm name string for HMAC over SHA-256.
pub const HMAC_SHA256_NAME: &str = "HMAC-SHA256";
/// Algorithm name string for HMAC over SHA-384.
pub const HMAC_SHA384_NAME: &str = "HMAC-SHA384";
/// Algorithm name string for HMAC over SHA-512.
pub const HMAC_SHA512_NAME: &str = "HMAC-SHA512";
/// Algorithm name string for HMAC over SHA-512/224.
pub const HMAC_SHA512_224_NAME: &str = "HMAC-SHA512/224";
/// Algorithm name string for HMAC over SHA-512/256.
pub const HMAC_SHA512_256_NAME: &str = "HMAC-SHA512/256";

/// Public type for HMAC using SHA224.
#[allow(non_camel_case_types)]
pub type HMAC_SHA224<'k, Dir> = HMAC<'k, SHA224, Dir>;
const _: () = no_padding_over::<SHA224>();
impl HMACParams for SHA224 {
    type MACKey = KeyMaterial<{ <SHA224 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA224_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_112bit;
    /// Defined in RFC 4231: id-hmacWithSHA224 { digestAlgorithm 8 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 8];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x08];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA256.
#[allow(non_camel_case_types)]
pub type HMAC_SHA256<'k, Dir> = HMAC<'k, SHA256, Dir>;
const _: () = no_padding_over::<SHA256>();
impl HMACParams for SHA256 {
    type MACKey = KeyMaterial<{ <SHA256 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA256_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// Defined in RFC 4231: id-hmacWithSHA256 { digestAlgorithm 9 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 9];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA384.
#[allow(non_camel_case_types)]
pub type HMAC_SHA384<'k, Dir> = HMAC<'k, SHA384, Dir>;
const _: () = no_padding_over::<SHA384>();
impl HMACParams for SHA384 {
    type MACKey = KeyMaterial<{ <SHA384 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA384_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// Defined in RFC 4231: id-hmacWithSHA384 { digestAlgorithm 10 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 10];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA512.
#[allow(non_camel_case_types)]
pub type HMAC_SHA512<'k, Dir> = HMAC<'k, SHA512, Dir>;
const _: () = no_padding_over::<SHA512>();
impl HMACParams for SHA512 {
    type MACKey = KeyMaterial<{ <SHA512 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA512_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// Defined in RFC 4231: id-hmacWithSHA512 { digestAlgorithm 11 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 11];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA512/224.
#[allow(non_camel_case_types)]
pub type HMAC_SHA512_224<'k, Dir> = HMAC<'k, SHA512_224, Dir>;
const _: () = no_padding_over::<SHA512_224>();
impl HMACParams for SHA512_224 {
    type MACKey = KeyMaterial<{ <SHA512_224 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA512_224_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_112bit;
    /// Defined in RFC 8018 Appendix B.1.2: id-hmacWithSHA512-224 { digestAlgorithm 12 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 12];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0c];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA512/256.
#[allow(non_camel_case_types)]
pub type HMAC_SHA512_256<'k, Dir> = HMAC<'k, SHA512_256, Dir>;
const _: () = no_padding_over::<SHA512_256>();
impl HMACParams for SHA512_256 {
    type MACKey = KeyMaterial<{ <SHA512_256 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA512_256_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// Defined in RFC 8018 Appendix B.1.2: id-hmacWithSHA512-256 { digestAlgorithm 13 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 13];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0d];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

// SHA-3

/// The name of HMAC over SHA3-224.
pub const HMAC_SHA3_224_NAME: &str = "HMAC-SHA3-224";
/// The name of HMAC over SHA3-256.
pub const HMAC_SHA3_256_NAME: &str = "HMAC-SHA3-256";
/// The name of HMAC over SHA3-384.
pub const HMAC_SHA3_384_NAME: &str = "HMAC-SHA3-384";
/// The name of HMAC over SHA3-512.
pub const HMAC_SHA3_512_NAME: &str = "HMAC-SHA3-512";

/// Public type for HMAC using SHA3_224.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_224<'k, Dir> = HMAC<'k, SHA3_224, Dir>;
const _: () = no_padding_over::<SHA3_224>();
impl HMACParams for SHA3_224 {
    type MACKey = KeyMaterial<{ <SHA3_224 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA3_224_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_112bit;
    /// Assigned by NIST in the Computer Security Objects Register: id-hmacWithSHA3-224 { hashAlgs 13 }
    const HMAC_OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 13];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0d];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA3_256.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_256<'k, Dir> = HMAC<'k, SHA3_256, Dir>;
const _: () = no_padding_over::<SHA3_256>();
impl HMACParams for SHA3_256 {
    type MACKey = KeyMaterial<{ <SHA3_256 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA3_256_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// Assigned by NIST in the Computer Security Objects Register: id-hmacWithSHA3-256 { hashAlgs 14 }
    const HMAC_OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 14];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0e];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA3_384.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_384<'k, Dir> = HMAC<'k, SHA3_384, Dir>;
const _: () = no_padding_over::<SHA3_384>();
impl HMACParams for SHA3_384 {
    type MACKey = KeyMaterial<{ <SHA3_384 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA3_384_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// Assigned by NIST in the Computer Security Objects Register: id-hmacWithSHA3-384 { hashAlgs 15 }
    const HMAC_OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 15];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0f];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

/// Public type for HMAC using SHA3_512.
#[allow(non_camel_case_types)]
pub type HMAC_SHA3_512<'k, Dir> = HMAC<'k, SHA3_512, Dir>;
const _: () = no_padding_over::<SHA3_512>();
impl HMACParams for SHA3_512 {
    type MACKey = KeyMaterial<{ <SHA3_512 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA3_512_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// Assigned by NIST in the Computer Security Objects Register: id-hmacWithSHA3-512 { hashAlgs 16 }
    const HMAC_OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 16];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x10];
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Self::self_test_passed()
    }
}

// SM3

/// Algorithm name string for HMAC over SM3.
pub const HMAC_SM3_NAME: &str = "HMAC-SM3";

/// Public type for HMAC using SM3.
#[allow(non_camel_case_types)]
pub type HMAC_SM3<'k, Dir> = HMAC<'k, SM3, Dir>;
const _: () = no_padding_over::<SM3>();
impl HMACParams for SM3 {
    type MACKey = KeyMaterial<{ <SM3 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SM3_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// Assigned by the Chinese OSCCA (GM/T 0006): hmac-sm3 { sm3 2 } = 1.2.156.10197.1.401.2
    const HMAC_OID: &'static [u32] = &[1, 2, 156, 10197, 1, 401, 2];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x83, 0x11, 0x02];
}

// RIPEMD

/// Algorithm name string for HMAC over RIPEMD-160.
pub const HMAC_RIPEMD160_NAME: &str = "HMAC-RIPEMD160";

/// Public type for HMAC using RIPEMD-160.
#[allow(non_camel_case_types)]
pub type HMAC_RIPEMD160<'k, Dir> = HMAC<'k, RIPEMD160, Dir>;
const _: () = no_padding_over::<RIPEMD160>();
impl HMACParams for RIPEMD160 {
    type MACKey = KeyMaterial<{ <RIPEMD160 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_RIPEMD160_NAME;
    // Half the hash's output length in bits (160 / 2 = 80), which below 112 bits is `None`.
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength =
        SecurityStrength::from_bits(<RIPEMD160 as HashAlgParams>::OUTPUT_LEN * 8 / 2);
    /// Assigned by IANA in the registry "SMI Security for Mechanism isakmpOakley Codes":
    /// HMAC-RIPEMD160 { 1 3 6 1 5 5 8 1 4 }
    const HMAC_OID: &'static [u32] = &[1, 3, 6, 1, 5, 5, 8, 1, 4];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x01, 0x04];
}

// SHA-1

/// Algorithm name string for HMAC over SHA-1.
pub const HMAC_SHA1_NAME: &str = "HMAC-SHA1";

/// Public type for HMAC using SHA-1.
#[allow(non_camel_case_types)]
pub type HMAC_SHA1<'k, Dir> = HMAC<'k, SHA1, Dir>;
const _: () = no_padding_over::<SHA1>();
impl HMACParams for SHA1 {
    type MACKey = KeyMaterial<{ <SHA1 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = HMAC_SHA1_NAME;
    // Half the hash's output length in bits (160 / 2 = 80), which below 112 bits is `None`.
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength =
        SecurityStrength::from_bits(<SHA1 as HashAlgParams>::OUTPUT_LEN * 8 / 2);
    /// Defined in RFC 8018 Appendix B.1.1: id-hmacWithSHA1 { digestAlgorithm 7 }
    const HMAC_OID: &'static [u32] = &[1, 2, 840, 113549, 2, 7];
    const HMAC_OID_DER: &'static [u8] =
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
    // Gated like the HMACs over SHA-2 and SHA-3, since SHA-1 has its own self-test; still not an
    // approved service (see "The `fips` feature" in the module docs).
    #[cfg(feature = "fips")]
    const FIPS_GATED: bool = true;
    #[cfg(feature = "fips")]
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        crate::sha1::self_test_passed()
    }
}

/// The largest block length, in bytes, of any hash HMAC is instantiated with (SHA3-224's 144).
///
/// The scratch the pad blocks are built in must hold one block of the underlying hash: per RFC 2104
/// Section 2 step (1) the key is zero-padded to B bytes, and only a key longer than B is pre-hashed
/// first (Section 3). The scratch is sliced to the hash's own block. HKDF sizes the MAC-key copies
/// it hands this module from the same constant.
pub const LARGEST_HASHER_BLOCK_LEN: usize = 144;

/// The largest output length across the supported hashes (SHA-512, SHA3-512), which sizes the key
/// [`FromAnyKeyMaterial::generate`] draws before trimming it to the hash's own output length, and
/// the scratch the inner digest is finished into.
const LARGEST_HASHER_OUTPUT_LEN: usize = 64;

/// How much stack [`wipe_stack_below`] overwrites when an [`HMACKey`] is made, and again after a
/// key longer than the block is hashed, in 64-bit words: more than either leaves written below
/// the frame that wipes, with room for a compiler that lays the frames out less tightly. In the
/// x86-64 release build the key's own frame is 1448 bytes for HMAC-SHA3 (1032 for SHA-512, 632
/// for SHA-256), the absorbing below it adds little (the permutation and the compressions wipe
/// their own frames), and the deepest write that differs between two keys is about 1320 bytes
/// down; hashing a long key writes up to 1504 bytes below the key's frame, and is wiped where it
/// ends. An unoptimised build's frames are not covered.
const KEY_WIPED_STACK_WORDS: usize = 256;

/// How much stack [`wipe_stack_below`] overwrites after a worker takes the key's inner pad
/// state, in 64-bit words. The hashes' `clone_from` copies field by field into the worker's
/// state, with no temporary: in the x86-64 release build the copy's frame is at most three saved
/// registers (SHA-3's), over `memcpy`'s.
const LOAD_WIPED_STACK_WORDS: usize = 32;

/// How much stack [`wipe_stack_below`] overwrites after a tag is finished, in 64-bit words. In
/// the x86-64 release build 48 clear RIPEMD-160 (40 leave four bytes in its final's frame, below
/// the 312 of the finishing frame) and 32 clear SHA-2 and SM3; SHA-3 leaves nothing.
const FINISH_WIPED_STACK_WORDS: usize = 64;

/*** Key ***/

/// An HMAC key: the two intermediate hash states of RFC 2104 Section 4, `H` after absorbing
/// `K XOR ipad` and after absorbing `K XOR opad`, computed once from key material of any length.
///
/// Every worker the key hands out starts from a clone of the inner state and borrows the key for
/// the outer one, so the per-message cost of the key is one clone and no hashing. The key holds
/// no key bytes: a caller who needs the material again keeps the `KeyMaterial`. Construction is
/// [`FromAnyKeyMaterial`]; the workers come from [`MACGenerationKey`] and [`MACVerificationKey`],
/// whose tag length is the hash's output length.
pub struct HMACKey<HASH: HMACParams> {
    /// `H` after absorbing `K XOR ipad`: the start of RFC 2104 Section 2 step (4).
    inner: HASH,
    /// `H` after absorbing `K XOR opad`: the start of step (7).
    outer: HASH,
    /// The strength of the material the key was made from, capped at the HMAC's.
    strength: SecurityStrength,
    _pad: [u8; STRENGTH_PAD],
}

/// What fills the key's `strength` out to the alignment of the hash states.
const STRENGTH_PAD: usize = fill(size_of::<SecurityStrength>(), WORD_ALIGN);

impl<HASH: HMACParams> KeyStrength for HMACKey<HASH> {
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

// `Clone` is written out rather than derived so that it has no bound beyond the struct's own.
impl<HASH: HMACParams> Clone for HMACKey<HASH> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            outer: self.outer.clone(),
            strength: self.strength,
            _pad: [0; STRENGTH_PAD],
        }
    }
}

impl<HASH: HMACParams> HMACKey<HASH> {
    /// The struct has no padding, which a copy would carry: see `crate::padding`.
    const NO_PADDING: () = assert!(
        size_of::<Self>()
            == field(|s: &Self| &s.inner)
                + field(|s: &Self| &s.outer)
                + field(|s: &Self| &s.strength)
                + field(|s: &Self| &s._pad),
        "HMACKey has padding: its hash is aligned more strictly than a u64 (see HMACParams)"
    );

    /// RFC 2104 Section 2 steps (1), (2) and (5), plus Section 3's pre-hash of a key longer than
    /// the block, absorbed into the key's two states where they sit, so that they are ready for
    /// steps (4) and (7). No key checks: the callers do those.
    fn absorb_pads(&mut self, key_bytes: &[u8]) {
        // The pad scratch and the output scratch are sized for the library's hashes; a foreign
        // `HMACParams` hash past either bound is a compile error, not a panic at the first key.
        const { assert!(HASH::BLOCK_LEN <= LARGEST_HASHER_BLOCK_LEN) };
        const { assert!(HASH::OUTPUT_LEN <= LARGEST_HASHER_OUTPUT_LEN) };
        let block_len = HASH::BLOCK_LEN;

        // Step (1): "append zeros to the end of K to create a B byte string". The scratch is
        // already zero, so only K (or, per Section 3, H(K) when K is "longer than B bytes") is
        // written.
        let mut k: Secret<[u8; LARGEST_HASHER_BLOCK_LEN]> = Secret::new();
        if key_bytes.len() > block_len {
            let output_len = HASH::OUTPUT_LEN;
            HASH::hash_out(key_bytes, &mut k[..output_len]);
            // The hash of the key is the key: the stack hashing it used is overwritten here,
            // where it ends, and not left to the caller's wipe, which is sized for the pads.
            wipe_stack_below::<KEY_WIPED_STACK_WORDS>();
        } else {
            k[..key_bytes.len()].copy_from_slice(key_bytes);
        }

        // Step (2): "XOR ... the B byte string computed in step (1) with ipad", absorbed into the
        // inner hash; step (5): the same with opad, absorbed into the outer hash. Section 4: these
        // two block compressions are what the key saves on every message.
        for byte in k[..block_len].iter_mut() {
            *byte ^= IPAD_BYTE;
        }
        self.inner.do_update(&k[..block_len]);
        for byte in k[..block_len].iter_mut() {
            *byte ^= IPAD_BYTE ^ OPAD_BYTE; // undo ipad, apply opad
        }
        self.outer.do_update(&k[..block_len]);
    }

    /// The key-type check and, unless `allow_weak_keys`, the strength check, then the pads.
    ///
    /// The pad states are key-equivalent (RFC 2104 Section 4). They are built, and the result
    /// made, in [`Self::checked_in_own_frame`], which leaves copies of them in its frame and its
    /// callees'; that stack is overwritten here. The result is written straight to the
    /// caller's, not held in this frame across the wipe, which would leave a copy of both pad
    /// states above the stack the wipe reaches.
    fn from_key_material_checked(
        key: &dyn KeyMaterialTrait,
        allow_weak_keys: bool,
    ) -> Result<Self, MACError> {
        in_wiped_frame::<KEY_WIPED_STACK_WORDS, _>(|| {
            Self::checked_in_own_frame(key, allow_weak_keys)
        })
    }

    /// [`Self::from_key_material_checked`] without its wipe, for HKDF, whose operations each run
    /// in a frame of their own and overwrite the stack below it afterwards, which covers this.
    /// Only for such a caller: elsewhere the pad states' copies are left on the stack.
    pub(crate) fn from_key_material_unwiped(
        key: &dyn KeyMaterialTrait,
        allow_weak_keys: bool,
    ) -> Result<Self, MACError> {
        Self::checked_in_own_frame(key, allow_weak_keys)
    }

    /// [`Self::from_key_material_checked`]'s work. Never inlined, so that its frame lies below
    /// its caller's, where the caller's wipe reaches it.
    #[inline(never)]
    fn checked_in_own_frame(
        key: &dyn KeyMaterialTrait,
        allow_weak_keys: bool,
    ) -> Result<Self, MACError> {
        #[cfg(feature = "fips")]
        require_self_tests_passed::<HASH>().map_err(MACError::SelfTestNotPassed)?;
        if !(key.key_type() == KeyType::Zeroized || key.key_type() == KeyType::MACKey) {
            return Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(
                "Key type must be a MAC key.",
            )));
        }
        // The bar is the HMAC's own claim, as `keygen_from_rng`'s is, not the hash's collision
        // strength: SP 800-107r1 Section 5.3.4 bounds an HMAC key's effective strength by 2C, twice
        // the chaining value's length, so the two are separate claims. A key of no security strength is
        // refused whatever the HMAC claims: for an HMAC that itself claims none (a legacy hash),
        // `<` alone would accept every key.
        if !allow_weak_keys
            && (key.security_strength() < HASH::HMAC_MAX_SECURITY_STRENGTH
                || key.security_strength() == SecurityStrength::None)
        {
            return Err(MACError::KeyMaterialError(KeyMaterialError::SecurityStrength(
                "HMACKey: provided key has a lower security strength than the instantiated HMAC",
            )));
        }
        let strength =
            SecurityStrength::weaker_of(key.security_strength(), HASH::HMAC_MAX_SECURITY_STRENGTH);
        const { Self::NO_PADDING };
        let mut key_states = Self {
            inner: HASH::default(),
            outer: HASH::default(),
            strength,
            _pad: [0; STRENGTH_PAD],
        };
        key_states.absorb_pads(key.ref_to_bytes());
        Ok(key_states)
    }

    /// Generates a fresh key for this HMAC from `rng`: [`HMACParams::MACKey`] bytes (the hash's
    /// output length), tagged [`KeyType::MACKey`]. [`FromAnyKeyMaterial::generate`] draws the
    /// same key and builds the key object from it in one step.
    ///
    /// # Errors
    /// [`RNGError::SecurityStrengthInsufficientForAlgorithm`] if `rng` is instantiated below
    /// [`HMACParams::HMAC_MAX_SECURITY_STRENGTH`]; [`RNGError::GenericError`] if it fills less
    /// than the whole key; or whatever the RNG returns. With the `fips` feature,
    /// `RNGError::SelfTestNotPassed` with the status if the gate of the HMAC or of its hash
    /// refuses (see "The `fips` feature" in the module docs); checked first, before the RNG is
    /// drawn from.
    pub fn keygen_from_rng(rng: &mut dyn RNG) -> Result<HASH::MACKey, RNGError> {
        #[cfg(feature = "fips")]
        require_self_tests_passed::<HASH>().map_err(RNGError::SelfTestNotPassed)?;
        if rng.security_strength() < HASH::HMAC_MAX_SECURITY_STRENGTH {
            return Err(RNGError::SecurityStrengthInsufficientForAlgorithm);
        }
        let mut key = HASH::MACKey::default();
        // The count is the key's length, so a short one is a short key, which HMAC would take.
        if rng.fill_keymaterial_out(&mut key)? != key.capacity() {
            return Err(RNGError::GenericError("the RNG wrote fewer bytes than it was asked for"));
        }
        // An RNG types its draw as it likes (`FixedSeedRNG`'s is a `Seed`), and turning one key
        // type into another is a hazardous operation; drawn for this purpose, it is a MAC key.
        do_hazardous_operations(&mut key, |key| key.set_key_type(KeyType::MACKey))?;
        Ok(key)
    }
}

impl<HASH: HMACParams> FromAnyKeyMaterial for HMACKey<HASH> {
    /// Builds the key from material tagged [`KeyType::MACKey`] (or [`KeyType::Zeroized`], for an
    /// all-zero key) whose security strength is at least
    /// [`HMACParams::HMAC_MAX_SECURITY_STRENGTH`] and is not [`SecurityStrength::None`].
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] with [`KeyMaterialError::InvalidKeyType`] or
    /// [`KeyMaterialError::SecurityStrength`]. With the `fips` feature,
    /// `MACError::SelfTestNotPassed` with the status if the gate of the HMAC or of its hash
    /// refuses: a FIPS 140-3 self-test has not passed, or the module is in the error state (see
    /// "The `fips` feature" in the module docs).
    fn from_key_material(key: &dyn KeyMaterialTrait) -> Result<Self, MACError> {
        Self::from_key_material_checked(key, false)
    }

    /// As [`from_key_material`](Self::from_key_material) without the strength check.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] with [`KeyMaterialError::InvalidKeyType`]; with the `fips`
    /// feature, `MACError::SelfTestNotPassed` as for `from_key_material`.
    fn from_key_material_allow_weak(key: &dyn KeyMaterialTrait) -> Result<Self, MACError> {
        Self::from_key_material_checked(key, true)
    }

    /// Draws a key of the hash's output length (RFC 2104 Section 3's recommended minimum) from
    /// `rng`, tagged [`KeyType::MACKey`] at the RNG's strength capped at what that length can
    /// carry, and builds the key from it.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the RNG fails, or with
    /// [`KeyMaterialError::SecurityStrength`] if its strength is below the HMAC's; with the `fips`
    /// feature, `MACError::SelfTestNotPassed` as for `from_key_material`, checked before the RNG
    /// is drawn from.
    fn generate(rng: &mut dyn RNG) -> Result<Self, MACError> {
        // The FIPS 140-3 gate, before the draw: a refusal takes nothing from the RNG.
        #[cfg(feature = "fips")]
        require_self_tests_passed::<HASH>().map_err(MACError::SelfTestNotPassed)?;
        // A hash output's worth of key, at the RNG's strength capped by the length: a 28-byte
        // HMAC-SHA224 key from a 256-bit DRBG is a 192-bit key.
        let key = KeyMaterial::<LARGEST_HASHER_OUTPUT_LEN>::from_rng_as_type(
            rng,
            HASH::OUTPUT_LEN,
            KeyType::MACKey,
        )?;
        Self::from_key_material(&key)
    }
}

impl<HASH: HMACParams> HMACKey<HASH> {
    /// `H` after absorbing `K XOR ipad`, ready for the text: the start of RFC 2104 Section 2
    /// step (4), returned for [`hazmat`]; `finish_out` is its other half. A worker takes it
    /// through [`Self::load_inner_state`] instead.
    pub(in crate::hmac) fn inner_state(&self) -> HASH {
        assert_operational::<HASH>();
        self.inner.clone()
    }

    /// [`Self::inner_state`] written over `hasher` where it sits, rather than returned: the
    /// pad state is key-equivalent (RFC 2104 Section 4), and a returned one leaves copies in the
    /// caller's frame. The clone is made in [`Self::load_inner_state_in_own_frame`], and the
    /// stack it used is overwritten here.
    fn load_inner_state(&self, hasher: &mut HASH) {
        self.load_inner_state_in_own_frame(hasher);
        wipe_stack_below::<LOAD_WIPED_STACK_WORDS>();
    }

    /// [`Self::load_inner_state`]'s clone. Never inlined, so that the copy of the pad state the
    /// clone passes through lies below its caller's frame, where the caller's wipe reaches it.
    #[inline(never)]
    fn load_inner_state_in_own_frame(&self, hasher: &mut HASH) {
        hasher.clone_from(&self.inner);
    }

    /// RFC 2104 Section 2 steps (4), (6) and (7) over an inner hash that has absorbed the text:
    /// finishes it where it sits, feeds the result to the outer pad state, and finishes that into
    /// `out` as [`Hash::do_final_out`] does, the whole buffer zeroized first and the tag in its
    /// first [`HashAlgParams::OUTPUT_LEN`] bytes. Returns the number of bytes written. Neither
    /// hash is moved; `token` is the one a worker's final was given, or [`hazmat`]'s.
    pub(in crate::hmac) fn finish_out(
        &self,
        token: &FinishToken,
        inner: &mut HASH,
        out: &mut [u8],
    ) -> usize {
        assert_operational::<HASH>();
        let n = self.finish_out_in_own_frame(token, inner, out);
        wipe_stack_below::<FINISH_WIPED_STACK_WORDS>();
        n
    }

    /// [`Self::finish_out`]'s work. Never inlined, so that the copies of the outer pad state and
    /// of the inner digest that it and the hashes' finals leave lie below its caller's frame,
    /// where the caller's wipe reaches them.
    #[inline(never)]
    fn finish_out_in_own_frame(
        &self,
        token: &FinishToken,
        inner: &mut HASH,
        out: &mut [u8],
    ) -> usize {
        // The inner hash is keying material in flight; a stack scratch, zeroized on drop.
        let mut ihash: Secret<[u8; LARGEST_HASHER_OUTPUT_LEN]> = Secret::new();
        let n = inner.finish_into(token, &mut ihash[..HASH::OUTPUT_LEN]); // step (4)
        // Copied into a state that sits here: a `clone()` is made in a temporary and moved, which
        // is a second copy of the pad state in this frame.
        let mut outer = HASH::default();
        outer.clone_from(&self.outer);
        outer.do_update(&ihash[..n]); // step (6)
        outer.finish_into(token, out) // step (7)
    }
}

// The role impls are generic over the tag length and bound through `MACKey = KeyMaterial<N>`,
// which the solver resolves from the hash: stable Rust cannot name `HASH::OUTPUT_LEN` as a
// const-generic argument, and this is the one place the parameters already spell it as a type.
impl<HASH, const MAC_LEN: usize> MACGenerationKey<MAC_LEN> for HMACKey<HASH>
where
    HASH: HMACParams<MACKey = KeyMaterial<MAC_LEN>>,
{
    type Generator<'k>
        = HMAC<'k, HASH, Encrypting>
    where
        Self: 'k;

    /// A generator worker for one message, borrowing this key.
    ///
    /// # Panics
    /// With the `fips` feature, once the module is in the FIPS 140-3 error state: the worker's
    /// hash is made here, and the hash constructors return no `Result`. So do the one-shots
    /// provided over this, `mac`, `mac_out` and `verify`. Over a hash from another crate, whose
    /// constructor has no gate, the worker is made and panics at its first update or final.
    /// `bouncycastle_fips::power_on_self_tests()` reports the failure as an `Err` instead.
    fn create_generator<'k>(&'k self) -> Self::Generator<'k> {
        HMAC::new(self)
    }
}

impl<HASH, const MAC_LEN: usize> MACVerificationKey<MAC_LEN> for HMACKey<HASH>
where
    HASH: HMACParams<MACKey = KeyMaterial<MAC_LEN>>,
{
    type Verifier<'k>
        = HMAC<'k, HASH, Decrypting>
    where
        Self: 'k;

    /// A verifier worker for one message, borrowing this key.
    ///
    /// # Panics
    /// With the `fips` feature, once the module is in the FIPS 140-3 error state: the worker's
    /// hash is made here, and the hash constructors return no `Result`. So do the one-shots
    /// provided over this, `mac`, `mac_out` and `verify`. Over a hash from another crate, whose
    /// constructor has no gate, the worker is made and panics at its first update or final.
    /// `bouncycastle_fips::power_on_self_tests()` reports the failure as an `Err` instead.
    fn create_verifier<'k>(&'k self) -> Self::Verifier<'k> {
        HMAC::new(self)
    }
}

/*** Worker ***/

/// The HMAC worker for one message: the inner hash, absorbing the message, and the key it was made
/// from, borrowed for `'k`, whose outer pad state it is finished through. Obtained from an
/// [`HMACKey`]: `Dir` is [`Encrypting`] for the generator, which implements [`MACGenerator`],
/// and [`Decrypting`] for the verifier, which implements [`MACVerifier`]. Not `Clone`: a second
/// worker comes from the key.
///
/// ```compile_fail
/// # use bouncycastle_core::direction::Encrypting;
/// # use bouncycastle_digest::hmac::HMAC;
/// # use bouncycastle_digest::sha2::SHA256;
/// fn cloneable<T: Clone>() {}
/// cloneable::<HMAC<'static, SHA256, Encrypting>>();
/// ```
pub struct HMAC<'k, HASH: HMACParams, Dir> {
    /// RFC 2104 Section 2 steps (3)-(4): `H(K XOR ipad, text)` in progress, once `keyed`; the
    /// hash's initial state until then.
    hasher: HASH,
    /// Whether `hasher` holds the key's inner pad state. The worker is returned by value, and
    /// moved by its callers; it takes the pad state at its first update or at its final, where
    /// it sits, so that a move before then copies no key-equivalent state. A move after the
    /// first update (a consuming `do_final`, say) does copy it, into the caller's frame.
    keyed: bool,
    /// The key, for `H` after absorbing `K XOR opad` at step (7).
    key: &'k HMACKey<HASH>,
    dir: PhantomData<Dir>,
    _pad: [u8; WORKER_PAD],
}

/// What fills a worker's `keyed` and `key` out to the alignment of the hash state.
const WORKER_PAD: usize = fill(size_of::<bool>() + size_of::<usize>(), WORD_ALIGN);

impl<HASH: HMACParams, Dir> Debug for HMAC<'_, HASH, Dir> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} instance", HASH::HMAC_ALG_NAME)
    }
}

impl<HASH: HMACParams, Dir> Display for HMAC<'_, HASH, Dir> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} instance", HASH::HMAC_ALG_NAME)
    }
}

/// With the `fips` feature, the FIPS 140-3 gate of a key of the HMAC over `HASH`. If that HMAC
/// is gated on the HMAC self-test: that self-test, then the hash's own, each run on first use,
/// so that a refusal of either is the caller's error rather than the hash constructor's panic.
/// If it is not (SM3, RIPEMD-160, a hash from another crate): the module-wide gate of a service
/// with no self-test of its own, which is what such a hash's `fips_hash_gate` is. Only the
/// self-tests' own hashes pass ungated. The module entering the error state between this and the
/// hash's construction (another thread's self-test failing) still panics there.
///
/// # Errors
/// The status of the first self-test that has not passed, or `Failed` from the module-wide gate.
#[cfg(feature = "fips")]
pub(crate) fn require_self_tests_passed<HASH: HMACParams>() -> Result<(), SelfTestStatus> {
    if HASH::FIPS_GATED {
        self_test::require_passed()?;
    }
    HASH::fips_hash_gate(crate::fips_gate::HashGateToken::new())
}

/// With the `fips` feature, panics once the module is in the FIPS 140-3 error state, so that
/// keys and workers made before it stop: called before a worker takes data, before a tag is
/// finished and before a key's pad state is given out. An HMAC that is not gated on the HMAC
/// self-test asks its hash's gate, which is the module-wide one except for the self-tests' own
/// hashes, whose HMAC must not stop mid-run. A worker over one of this crate's hashes also stops
/// in the hash, whose own check panics in the error state.
#[inline(always)]
fn assert_operational<HASH: HMACParams>() {
    #[cfg(feature = "fips")]
    if HASH::FIPS_GATED {
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::HMAC,
        );
    } else if let Err(status) = HASH::fips_hash_gate(crate::fips_gate::HashGateToken::new()) {
        crate::fips_gate::refuse(HASH::HMAC_ALG_NAME, status);
    }
}

// See definitions in RFC 2104 Section 2.
const IPAD_BYTE: u8 = 0x36;
const OPAD_BYTE: u8 = 0x5C;

impl<'k, HASH: HMACParams, Dir> HMAC<'k, HASH, Dir> {
    /// The struct has no padding, which a copy would carry: see `crate::padding`.
    const NO_PADDING: () = assert!(
        size_of::<Self>()
            == field(|s: &Self| &s.hasher)
                + field(|s: &Self| &s.keyed)
                + field(|s: &Self| &s.key)
                + field(|s: &Self| &s.dir)
                + field(|s: &Self| &s._pad),
        "HMAC has padding: its hash is aligned more strictly than a u64 (see HMACParams)"
    );

    /// A worker at the start of step (3), not yet holding the key's inner pad state.
    fn new(key: &'k HMACKey<HASH>) -> Self {
        const { Self::NO_PADDING };
        Self { hasher: HASH::default(), keyed: false, key, dir: PhantomData, _pad: [0; WORKER_PAD] }
    }

    /// Puts the key's inner pad state in `hasher`, the first time it is called.
    fn ensure_keyed(&mut self) {
        if !self.keyed {
            self.key.load_inner_state(&mut self.hasher);
            self.keyed = true;
        }
    }

    /// Step (3): the text, in pieces.
    fn absorb(&mut self, data: &[u8]) {
        assert_operational::<HASH>();
        self.ensure_keyed();
        self.hasher.do_update(data)
    }

    /// Steps (4), (6) and (7), through the key: [`HMACKey::finish_out`] into a buffer of the
    /// hash's output length. `MAC_LEN` is that length by the role impls' bound; the check makes
    /// a foreign `HMACParams` whose `MACKey` says otherwise fail to compile.
    fn finish<const MAC_LEN: usize>(
        &mut self,
        token: &FinishToken,
        out: &mut [u8; MAC_LEN],
    ) -> usize {
        const {
            assert!(
                MAC_LEN == HASH::OUTPUT_LEN,
                "HMACParams::MACKey must be KeyMaterial<OUTPUT_LEN>"
            )
        };
        self.ensure_keyed();
        self.key.finish_out(token, &mut self.hasher, out)
    }
}

impl<HASH, const MAC_LEN: usize> MACGenerator<MAC_LEN> for HMAC<'_, HASH, Encrypting>
where
    HASH: HMACParams<MACKey = KeyMaterial<MAC_LEN>>,
{
    fn do_update(&mut self, data: &[u8]) {
        self.absorb(data)
    }

    fn finish_mac_into(&mut self, token: &FinishToken, out: &mut [u8; MAC_LEN]) -> usize {
        self.finish(token, out)
    }
}

impl<HASH, const MAC_LEN: usize> MACVerifier<MAC_LEN> for HMAC<'_, HASH, Decrypting>
where
    HASH: HMACParams<MACKey = KeyMaterial<MAC_LEN>>,
{
    fn do_update(&mut self, data: &[u8]) {
        self.absorb(data)
    }

    /// Recomputes the tag and compares it in constant time.
    fn finish_mac_verify(
        &mut self,
        token: &FinishToken,
        mac: &[u8; MAC_LEN],
    ) -> Result<(), MACError> {
        // The recomputed tag is the valid tag of whatever message was absorbed, so it is kept
        // off the stack's leftovers.
        let mut computed: Secret<[u8; MAC_LEN]> = Secret::new();
        self.finish(token, &mut computed);
        if ct::ct_eq_bytes(&*computed, mac) { Ok(()) } else { Err(MACError::VerificationFailed) }
    }
}
