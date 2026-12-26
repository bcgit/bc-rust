//! The component algorithms a Composite ML-DSA algorithm is built from, as the traits the
//! composite is written over: its ML-DSA parameter set, its traditional algorithm and its
//! pre-hash function PH (RFC 10073 Section 6). The module is private, so nothing here can be
//! named outside the crate, and [`CompositeEngine`] seals
//! [`CompositeMLDSA`](super::CompositeMLDSA): the 18 algorithms of RFC 10073 are the only ones.
//!
//! Each component reads and writes its keys in the raw encodings of its own crate, in a fixed
//! number of bytes, and signs and verifies the message representative M' it is handed, its
//! signature in the encoding RFC 10073 Section 4 fixes for it, so that what the composite adds,
//! Section 3's combiner, is written once in `composite.rs`.

use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{FinishToken, RNG};
use core::fmt::Debug;

/// The longest output of the three pre-hash functions, SHA-512's and SHAKE256/64's.
pub const MAX_PH_LEN: usize = 64;

/// One of RFC 10073 Section 6's pre-hash functions: SHA-256, SHA-512, or SHAKE256 read for 64
/// bytes.
pub trait PreHashFunction: Default + Clone + 'static {
    /// The length of the output, in bytes.
    const PH_LEN: usize;
    /// The name the library gives the function.
    const NAME: &'static str;
    /// The function's collision strength, the one that bounds a signature over its output.
    const STRENGTH: SecurityStrength;

    /// Absorbs the next chunk of the message.
    fn update(&mut self, data: &[u8]);

    /// The output, into the first [`PH_LEN`](Self::PH_LEN) bytes of `out`; the rest is zero.
    /// The function is finished where it sits and is not used again (see [`FinishToken`]).
    fn finish(&mut self, token: &FinishToken, out: &mut [u8; MAX_PH_LEN]);
}

/// The ML-DSA component at one parameter set (FIPS 204), signing and verifying with a context
/// string, the composite's label.
pub trait MLDSAComponent: 'static {
    /// The parameter set's public key.
    type PublicKey: Clone + PartialEq + Eq + Debug;
    /// The parameter set's private key, which holds the seed it was expanded from.
    type PrivateKey: Clone + PartialEq + Eq + Debug;
    /// A signature in progress, its randomizer drawn.
    type Signer<'k>;

    /// The parameter set's name, `ML-DSA-65`.
    const NAME: &'static str;
    /// The parameter set's security strength.
    const STRENGTH: SecurityStrength;
    /// FIPS 204 Table 2's public key length, which RFC 10073 Section 4's Table 1 repeats.
    const PK_LEN: usize;
    /// FIPS 204 Table 2's signature length.
    const SIG_LEN: usize;

    /// A key that holds nothing.
    fn zeroized() -> Self::PrivateKey;
    /// A fresh key from a seed drawn from `rng` (FIPS 204 Algorithm 1), into `sk`.
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self::PrivateKey) -> Result<(), SignatureError>;
    /// The key FIPS 204 Algorithm 6 (ML-DSA.KeyGen_internal) expands `seed` into, into `sk`.
    fn from_seed_out(
        seed: &KeyMaterial<32>,
        sk: &mut Self::PrivateKey,
    ) -> Result<(), SignatureError>;
    /// The 32-byte seed the key was expanded from, RFC 10073 Section 4.2's `mldsaSeed`.
    fn seed(sk: &Self::PrivateKey) -> Option<&KeyMaterial<32>>;
    /// The key's public key.
    fn pub_key(sk: &Self::PrivateKey) -> Result<Self::PublicKey, SignatureError>;

    /// FIPS 204 Algorithm 22 (pkEncode) into `out`, which is [`PK_LEN`](Self::PK_LEN) bytes.
    fn encode_public_key(pk: &Self::PublicKey, out: &mut [u8]);
    /// FIPS 204 Algorithm 23 (pkDecode) of exactly [`PK_LEN`](Self::PK_LEN) bytes.
    fn decode_public_key(bytes: &[u8]) -> Result<Self::PublicKey, KeyDecodingError>;

    /// Begins ML-DSA.Sign (FIPS 204 Algorithm 2) under `ctx`, drawing `rnd` from `rng`.
    fn create_signer<'k>(
        sk: &'k Self::PrivateKey,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError>;
    /// Signs `msg` with `signer` into the first [`SIG_LEN`](Self::SIG_LEN) bytes of `out`;
    /// returns `SIG_LEN`. The signer is finished where it sits and is not used again (see
    /// [`FinishToken`]).
    fn finish_signer(
        signer: &mut Self::Signer<'_>,
        token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError>;
    /// ML-DSA.Verify (FIPS 204 Algorithm 3) of `sig` over `msg` under `ctx`.
    fn verify(
        pk: &Self::PublicKey,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), SignatureError>;
}

/// The traditional component: RSASSA-PSS, RSASSA-PKCS1-v1_5, ECDSA, Ed25519 or Ed448, at the
/// size, curve and hash RFC 10073 Section 6 pairs with it, implemented on that algorithm's own
/// marker type. Its keys are its crate's raw encodings, [`PK_LEN`](Self::PK_LEN) and
/// [`SK_LEN`](Self::SK_LEN) bytes; its signature is RFC 10073 Section 4's, whose length varies
/// for ECDSA.
pub trait TradComponent: 'static {
    /// The traditional public key.
    type PublicKey: Clone + PartialEq + Eq + Debug;
    /// The traditional private key.
    type PrivateKey: Clone + PartialEq + Eq + Debug;
    /// A signature in progress, whatever randomness the algorithm needs drawn.
    type Signer<'k>;

    /// The algorithm's name as the library gives it, `ECDSA-P256-SHA256`.
    const NAME: &'static str;
    /// The length of the public key's raw encoding.
    const PK_LEN: usize;
    /// The length of the private key's raw encoding.
    const SK_LEN: usize;
    /// The longest signature encoding.
    const SIG_MAX_LEN: usize;
    /// Whether every signature is [`SIG_MAX_LEN`](Self::SIG_MAX_LEN) bytes: an RSA or EdDSA
    /// signature is, a DER ECDSA one is not.
    const SIG_LEN_IS_FIXED: bool;

    /// A key that holds nothing.
    fn zeroized() -> Self::PrivateKey;
    /// A fresh key pair's private key, into `sk`.
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self::PrivateKey) -> Result<(), SignatureError>;
    /// The key's public key.
    fn pub_key(sk: &Self::PrivateKey) -> Result<Self::PublicKey, SignatureError>;

    /// The public key's raw encoding into `out`, which is [`PK_LEN`](Self::PK_LEN) bytes.
    fn encode_public_key(pk: &Self::PublicKey, out: &mut [u8]);
    /// The public key whose raw encoding is `bytes`, validated as its algorithm validates it.
    fn decode_public_key(bytes: &[u8]) -> Result<Self::PublicKey, KeyDecodingError>;
    /// The private key's raw encoding into `out`, which is [`SK_LEN`](Self::SK_LEN) bytes.
    fn encode_private_key(sk: &Self::PrivateKey, out: &mut [u8]);
    /// The private key whose raw encoding is `bytes`, validated as its algorithm validates it,
    /// into `sk`: decoded in place where the algorithm's key can be.
    fn decode_private_key_out(
        bytes: &[u8],
        sk: &mut Self::PrivateKey,
    ) -> Result<(), KeyDecodingError>;

    /// Begins a signature, drawing from `rng` what the algorithm needs (ECDSA's `k`, PSS's salt).
    fn create_signer<'k>(
        sk: &'k Self::PrivateKey,
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError>;
    /// Signs `msg` with `signer`, the signature in Section 4's encoding into the front of `out`;
    /// returns its length. The signer is finished where it sits and is not used again (see
    /// [`FinishToken`]).
    fn finish_signer(
        signer: &mut Self::Signer<'_>,
        token: &FinishToken,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SignatureError>;
    /// Verifies `sig`, in Section 4's encoding, over `msg`.
    fn verify(pk: &Self::PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError>;
}

/// What a Composite ML-DSA algorithm is made of beside its traditional algorithm, which
/// [`CompositeMLDSA::Traditional`](super::CompositeMLDSA::Traditional) names: RFC 10073 Section
/// 6's "ML-DSA variant" and "Pre-Hash function (PH)".
pub trait CompositeEngine: 'static {
    /// The ML-DSA component.
    type MLDSA: MLDSAComponent;
    /// The pre-hash function.
    type PH: PreHashFunction;
}
