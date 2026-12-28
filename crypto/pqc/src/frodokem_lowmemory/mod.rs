//! FrodoKEM, as `pqc::frodokem` implements it, with the private key held as its seed: a key that
//! encodes in 64 to 112 bytes in place of 31 to 43 KB, and less stack for encapsulation,
//! decapsulation and key generation by value (see Memory Usage).
//!
//! The algorithm, its parameter sets, its public key encoding and its ciphertexts are those of
//! [`pqc::frodokem`](crate::frodokem), and the two modules interoperate: a public key encodes to
//! the same bytes, and either module decapsulates the other's encapsulations. The algorithm,
//! trait, worker and public key types keep that module's names. The private key is
//! [`FrodoKEMSeedPrivateKey`]: the seed 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 that key generation draws (Section 8.1,
//! step 1), with 𝑠𝑒𝑒𝑑A and the public key's hash 𝑝𝑘ℎ.
//!
//! # How it holds less
//!
//! The public matrix A is generated a row at a time in both modules. This one also holds no
//! S^T, 𝑏 or 𝑛̅ × 𝑛 accumulator in encapsulation, and no S^T or 𝑏 in decapsulation:
//!
//! * Encapsulation accumulates B′ = S′A + E′ in the caller's ciphertext buffer, in 𝑐1's packed
//!   form, rather than in an accumulator of its own. Until the call returns, that buffer holds
//!   values derived from the secret noise; the call holds it by `&mut`, so nothing else can read
//!   it meanwhile, and an error leaves it cleared.
//! * Decapsulation regenerates S^T and E from the seed as streams. Step 13's S′B, which needs B =
//!   AS + E, is computed as (S′A)S + S′E, the same value over Z𝑞, from the B′′ = S′A + E′ that
//!   step 10 computes anyway, so A is generated once and neither S^T nor B is held.
//! * Key generation streams 𝑏 into the hash 𝑝𝑘ℎ, holding it only where a public key is asked for.
//!
//! The cost is a few more SHAKE256 squeezes per operation, small beside generating A.
//!
//! # Specification
//!
//! As [`pqc::frodokem`](crate::frodokem); section, step and table numbers are that document's.
//!
//! # Usage Examples
//!
//! ```rust
//! use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
//! use bouncycastle_pqc::frodokem_lowmemory::FrodoKEM976SHAKESeedPrivateKey;
//! use bouncycastle_pqc::prelude::*;
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let mut rng = HashDRBG_SHA512::new_from_os();
//! let (pk, sk) = FrodoKEM976SHAKESeedPrivateKey::generate(&mut rng).unwrap();
//!
//! let (ct, ss) = pk.encaps(&mut rng, ()).unwrap();
//! assert_eq!(sk.decaps(&ct, ()).unwrap(), ss);
//!
//! // The private key encodes as its seed, 88 bytes for FrodoKEM-976.
//! let seed: [u8; 88] = sk.encode();
//! ```
//!
//! As in [`pqc::frodokem`](crate::frodokem), a ciphertext is passed as an array of the parameter
//! set's ciphertext length, so one of the wrong length cannot be passed to decapsulation at all.
//!
//! The standard key of the same pair, for a peer that wants the specification's private-key
//! encoding, is made from the seed; there is no conversion the other way:
//!
//! ```rust
//! use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey};
//! use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
//! use bouncycastle_rng::HashDRBG_SHA512;
//!
//! let (_, sk) = frodokem_lowmemory::FrodoKEM976SHAKESeedPrivateKey::generate(
//!     &mut HashDRBG_SHA512::new_from_os(),
//! ).unwrap();
//! let mut full = frodokem::FrodoKEM976SHAKEPrivateKey::zeroized();
//! frodokem::FrodoKEM976SHAKEPrivateKey::from_seed_out(&sk.seed(), &mut full).unwrap();
//! assert_eq!(full.encode(), sk.encode_full_sk());
//! ```
//!
//! # Memory Usage
//!
//! Key sizes in bytes; figures in brackets are [`pqc::frodokem`](crate::frodokem)'s. The public
//! key and the ciphertext are the same in both modules; a public key in memory is its encoding
//! and 𝑝𝑘ℎ, the hash of it.
//!
//! | Parameter set | PK on disk | PK in memory | SK on disk | SK in memory |
//! |---------------|-----------:|-------------:|-----------:|-------------:|
//! | FrodoKEM-976   | 15,632 | 15,656 | 88 (31,296) | 128 (31,296) |
//! | FrodoKEM-1344  | 21,520 | 21,552 | 112 (43,088) | 160 (43,088) |
//! | eFrodoKEM-976  | 15,632 | 15,656 | 64 (31,296) | 104 (31,296) |
//! | eFrodoKEM-1344 | 21,520 | 21,552 | 80 (43,088) | 128 (43,088) |
//!
//! Nothing in this module allocates. Decapsulation holds one 𝑛̅ × 𝑛 accumulator of 16-bit
//! coefficients (15,616 bytes for 976, 21,504 for 1344), S′ as 8-bit samples (7,808 and 10,752)
//! and one row of A; encapsulation holds S′ and the row, and key generation S^T as 8-bit samples
//! and the row. [`FrodoKEMTrait::keygen_from_seed_and_encoded`] holds a full standard
//! private-key encoding to compare against, 31,296 or 43,088 bytes, beside the key pair it
//! returns.
//!
//! Peak stack in bytes, measured by `mem_usage_benches`' `bench_frodokem_mem_usage --paint`
//! (release, aarch64 macOS, rustc 1.100.1; the SHAKE and AES sets are the same), with
//! [`pqc::frodokem`](crate::frodokem)'s in brackets. Most of it is the stack wipe, as there; a
//! by-value figure includes the caller's slot for the value returned.
//!
//! | Operation | 976 | 1344 |
//! |-----------|----:|-----:|
//! | [`KeyPairGenerator::generate_out`](bouncycastle_core::traits::KeyPairGenerator::generate_out) | 18,280 (8,456) | 23,448 (9,944) |
//! | [`FrodoKEMSeedPrivateKey::from_bytes_out`] | 18,056 (3,288) | 23,208 (3,288) |
//! | [`encode_full_sk_out`](FrodoKEMSeedPrivateKey::encode_full_sk_out) | 18,040 | 23,192 |
//! | Encapsulation | 20,152 (39,768) | 26,056 (52,296) |
//! | Decapsulation | 37,624 (39,672) | 50,136 (52,184) |
//! | [`pk`](FrodoKEMSeedPrivateKey::pk), by value | 54,488 | 72,888 |
//! | [`KeyPairGenerator::generate`](bouncycastle_core::traits::KeyPairGenerator::generate), by value | 55,400 (173,688) | 74,584 (235,544) |
//! | [`keygen_from_seed_and_encoded`](FrodoKEMTrait::keygen_from_seed_and_encoded), by value | 94,328 (172,536) | 128,216 (234,376) |
//!
//! Key generation into a key the caller holds, and decoding, which is a key generation, take more
//! stack here than in the standard form; the other operations take less.
//!
//! The seed key regenerates what it does not hold. Loading it, and each call of its
//! [`pk`](FrodoKEMSeedPrivateKey::pk), its `pub_key` or its
//! [`encode_full_sk`](FrodoKEMSeedPrivateKey::encode_full_sk), runs a whole key generation pass,
//! one pass over A; a caller that needs the public key more than once keeps it.
//!
//! # Panics
//!
//! As in [`pqc::frodokem`](crate::frodokem#panics): on the `-AES` parameter sets key
//! generation, encapsulation, decapsulation and a seed key's
//! [`pk`](FrodoKEMSeedPrivateKey::pk) and `pub_key` panic in a process that cannot use AES.
//!
//! # The `fips` feature
//!
//! As in [`pqc::frodokem`](crate::frodokem#the-fips-feature): no self-test, and the same
//! services behind the module-wide gate. Here the seed key's
//! [`pk`](FrodoKEMSeedPrivateKey::pk) and `pub_key`, which regenerate the public key, are
//! gated too and return `KEMError::SelfTestNotPassed`, and
//! [`seed`](FrodoKEMSeedPrivateKey::seed),
//! [`encode_full_sk`](FrodoKEMSeedPrivateKey::encode_full_sk) and `encode_full_sk_out` panic as
//! `encode` does.
//!
//! # 🚨 Security Considerations 🚨
//!
//! The private key's encoding is its seed: this library's own, not the specification's, which
//! [`FrodoKEMSeedPrivateKey::encode_full_sk`] gives. A standard private key cannot be made into a
//! seed key, so keep the seed if both forms may be wanted.
//!
//! The ephemeral sets, eFrodoKEM, omit the salt that protects FrodoKEM against multi-ciphertext
//! attacks, and Section 9.6 says they are "exclusively intended for applications that guarantee
//! that only a small number of ciphertexts (e.g., 2^8) are produced per public key". Use FrodoKEM
//! wherever a key pair may serve more encapsulations than that (Sections 9.5.2 and 9.6).
//!
//! A private key made by [`FrodoKEMSeedPrivateKey::zeroized`] and not yet filled holds the
//! all-zero seed: its public key and decapsulation are refused, but its encoding is not. A public
//! key has no such check: every string of the encoding's length is one, so
//! [`FrodoKEMPublicKey::zeroized`], or `PK_LEN` zero bytes decoded, encapsulates, the two
//! alike, though the first holds no hash of itself and shows `no key`. The one
//! [hazmat](bouncycastle_core::hazmat) item is [`hazmat::EncapsWithRandomness`], which takes
//! 𝑢 ‖ 𝑠𝑎𝑙𝑡 from the caller. A seed given to `from_seed` must be as random as an RNG's draw.
//!
//! What is wiped, and what the constant-time claim covers, are as in
//! [`pqc::frodokem`](crate::frodokem), with this module's operations: key generation, the seed
//! key's decoding, encodings, copy, comparison, [`seed`](FrodoKEMSeedPrivateKey::seed) and
//! [`pk`](FrodoKEMSeedPrivateKey::pk), encapsulation and decapsulation each run under a stack
//! wipe, and `dev_scripts/check_frodokem_stack.sh` and `check_frodokem_ct.sh` cover both modules.

// Names follow the specification, where for example 'B' and 'b', or 'S' and 's', are different
// things.
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// The parameter trait's supertrait, which holds the implementation's types, is crate-private.
#![allow(private_bounds)]
// Every index, cast, unwrap and integer operation that could panic or overflow is either written
// so that it cannot or carries an `allow` naming its bound.
#![warn(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

// The family layout names the primitive's main file after it.
#[allow(clippy::module_inception)]
mod frodokem;
mod frodokem_keys;
pub mod hazmat;
mod params;

/*** Exported types ***/
pub use frodokem::{FrodoKEM, FrodoKEMDecapsulator, FrodoKEMEncapsulator, FrodoKEMTrait};
pub use frodokem_keys::{
    FrodoKEM976AESPublicKey, FrodoKEM976AESSeedPrivateKey, FrodoKEM976SHAKEPublicKey,
    FrodoKEM976SHAKESeedPrivateKey, FrodoKEM1344AESPublicKey, FrodoKEM1344AESSeedPrivateKey,
    FrodoKEM1344SHAKEPublicKey, FrodoKEM1344SHAKESeedPrivateKey, FrodoKEMPublicKey,
    FrodoKEMSeedPrivateKey, eFrodoKEM976AESPublicKey, eFrodoKEM976AESSeedPrivateKey,
    eFrodoKEM976SHAKEPublicKey, eFrodoKEM976SHAKESeedPrivateKey, eFrodoKEM1344AESPublicKey,
    eFrodoKEM1344AESSeedPrivateKey, eFrodoKEM1344SHAKEPublicKey, eFrodoKEM1344SHAKESeedPrivateKey,
};
pub use params::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};

/// The FrodoKEM-976-SHAKE algorithm.
pub type FrodoKEM976SHAKE = FrodoKEM<FrodoKEM976SHAKEParams>;
/// The FrodoKEM-1344-SHAKE algorithm.
pub type FrodoKEM1344SHAKE = FrodoKEM<FrodoKEM1344SHAKEParams>;
/// The eFrodoKEM-976-SHAKE algorithm.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976SHAKE = FrodoKEM<eFrodoKEM976SHAKEParams>;
/// The eFrodoKEM-1344-SHAKE algorithm.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344SHAKE = FrodoKEM<eFrodoKEM1344SHAKEParams>;
/// The FrodoKEM-976-AES algorithm.
pub type FrodoKEM976AES = FrodoKEM<FrodoKEM976AESParams>;
/// The FrodoKEM-1344-AES algorithm.
pub type FrodoKEM1344AES = FrodoKEM<FrodoKEM1344AESParams>;
/// The eFrodoKEM-976-AES algorithm.
#[allow(non_camel_case_types)]
pub type eFrodoKEM976AES = FrodoKEM<eFrodoKEM976AESParams>;
/// The eFrodoKEM-1344-AES algorithm.
#[allow(non_camel_case_types)]
pub type eFrodoKEM1344AES = FrodoKEM<eFrodoKEM1344AESParams>;

/*** Exported constants ***/

/// Length of a FrodoKEM-976 or eFrodoKEM-976 public key, with either generator.
pub const FRODOKEM976_PK_LEN: usize = <FrodoKEM976SHAKEParams as FrodoKEMParams>::PK_LEN;
/// Length of a FrodoKEM-976 private key in this module: its seed. eFrodoKEM-976's is
/// [`EFRODOKEM976_SK_LEN`].
pub const FRODOKEM976_SK_LEN: usize = <FrodoKEM976SHAKEParams as FrodoKEMParams>::KEYGEN_RND_LEN;
/// Length of a FrodoKEM-976 ciphertext.
pub const FRODOKEM976_CT_LEN: usize = <FrodoKEM976SHAKEParams as FrodoKEMParams>::CT_LEN;
/// Length of an eFrodoKEM-976 private key in this module: its seed.
pub const EFRODOKEM976_SK_LEN: usize = <eFrodoKEM976SHAKEParams as FrodoKEMParams>::KEYGEN_RND_LEN;
/// Length of an eFrodoKEM-976 ciphertext.
pub const EFRODOKEM976_CT_LEN: usize = <eFrodoKEM976SHAKEParams as FrodoKEMParams>::CT_LEN;
/// Length of a FrodoKEM-976 or eFrodoKEM-976 shared secret.
pub const FRODOKEM976_SS_LEN: usize = <FrodoKEM976SHAKEParams as FrodoKEMParams>::SS_LEN;

/// Length of a FrodoKEM-1344 or eFrodoKEM-1344 public key, with either generator.
pub const FRODOKEM1344_PK_LEN: usize = <FrodoKEM1344SHAKEParams as FrodoKEMParams>::PK_LEN;
/// Length of a FrodoKEM-1344 private key in this module: its seed. eFrodoKEM-1344's is
/// [`EFRODOKEM1344_SK_LEN`].
pub const FRODOKEM1344_SK_LEN: usize = <FrodoKEM1344SHAKEParams as FrodoKEMParams>::KEYGEN_RND_LEN;
/// Length of a FrodoKEM-1344 ciphertext.
pub const FRODOKEM1344_CT_LEN: usize = <FrodoKEM1344SHAKEParams as FrodoKEMParams>::CT_LEN;
/// Length of an eFrodoKEM-1344 private key in this module: its seed.
pub const EFRODOKEM1344_SK_LEN: usize =
    <eFrodoKEM1344SHAKEParams as FrodoKEMParams>::KEYGEN_RND_LEN;
/// Length of an eFrodoKEM-1344 ciphertext.
pub const EFRODOKEM1344_CT_LEN: usize = <eFrodoKEM1344SHAKEParams as FrodoKEMParams>::CT_LEN;
/// Length of a FrodoKEM-1344 or eFrodoKEM-1344 shared secret.
pub const FRODOKEM1344_SS_LEN: usize = <FrodoKEM1344SHAKEParams as FrodoKEMParams>::SS_LEN;
