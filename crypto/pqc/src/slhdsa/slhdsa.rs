//! The SLH-DSA algorithm markers and the internal functions of FIPS 205, Section 9:
//! slh_keygen_internal, slh_sign_internal and slh_verify_internal (Algorithms 18-20), plus key
//! generation from an RNG (Algorithm 21).
//!
//! What steers control flow and memory access here -- 𝑚𝑑, 𝑖𝑑𝑥𝑡𝑟𝑒𝑒, 𝑖𝑑𝑥𝑙𝑒𝑎𝑓 and the chain lengths
//! -- comes from the public digest H_msg; secret values reach only the inputs of the hash
//! functions.

#![allow(non_snake_case, non_upper_case_globals)]

use crate::slhdsa::adrs::{ADRS, FORS_TREE};
use crate::slhdsa::aux_functions::split_digest;
use crate::slhdsa::fors::{fors_pkFromSig, fors_sign};
use crate::slhdsa::hash_suite::HashSuite;
use crate::slhdsa::ht::{ht_sign, ht_verify};
use crate::slhdsa::params::{
    SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128sParams, SLHDSA_SHA2_192fParams, SLHDSA_SHA2_192sParams,
    SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
};
use crate::slhdsa::params::{
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams,
};
use crate::slhdsa::params::{SLHDSAParams, SignatureLen};
use crate::slhdsa::slhdsa_keys::{SLHDSAPrivateKey, SLHDSAPublicKey};
use crate::slhdsa::xmss::xmss_node;
use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey, SignatureAlgorithm,
    SignatureFirstVerifyingKey,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, FinishToken, KeyPairGenerator, RNG, RNGExt, SignatureFirstVerifier,
};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use core::marker::PhantomData;

/// The SLH-DSA algorithm marker for one parameter set, such as [`SLHDSA_SHA2_128s`]. It carries
/// the metadata ([`Algorithm`], [`AlgorithmOID`]) and, through [`SLHDSATrait`], key generation.
pub struct SLHDSA<P: SLHDSAParams> {
    _phantom: PhantomData<P>,
}

/// The name and claimed strength are the parameter set's.
impl<P: SLHDSAParams> Algorithm for SLHDSA<P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

/// The OIDs NIST assigned in the Computer Security Objects Register, id-slh-dsa-sha2-128s
/// { sigAlgs 20 } through id-slh-dsa-shake-256f { sigAlgs 31 }.
impl<P: SLHDSAParams> AlgorithmOID for SLHDSA<P> {
    const OID: &'static [u32] = P::OID;
    const OID_DER: &'static [u8] = P::OID_DER;
}

/// The context string of FIPS 205, Algorithms 22 and 24, at most 255 bytes.
impl<P: SLHDSAParams> SignatureAlgorithm for SLHDSA<P> {
    type Context<'c> = &'c [u8];
}

/// The SLH-DSA-SHA2-128s algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_128s = SLHDSA<SLHDSA_SHA2_128sParams>;
/// The SLH-DSA-SHA2-128f algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_128f = SLHDSA<SLHDSA_SHA2_128fParams>;
/// The SLH-DSA-SHA2-192s algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_192s = SLHDSA<SLHDSA_SHA2_192sParams>;
/// The SLH-DSA-SHA2-192f algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_192f = SLHDSA<SLHDSA_SHA2_192fParams>;
/// The SLH-DSA-SHA2-256s algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_256s = SLHDSA<SLHDSA_SHA2_256sParams>;
/// The SLH-DSA-SHA2-256f algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHA2_256f = SLHDSA<SLHDSA_SHA2_256fParams>;
/// The SLH-DSA-SHAKE-128s algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_128s = SLHDSA<SLHDSA_SHAKE_128sParams>;
/// The SLH-DSA-SHAKE-128f algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_128f = SLHDSA<SLHDSA_SHAKE_128fParams>;
/// The SLH-DSA-SHAKE-192s algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_192s = SLHDSA<SLHDSA_SHAKE_192sParams>;
/// The SLH-DSA-SHAKE-192f algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_192f = SLHDSA<SLHDSA_SHAKE_192fParams>;
/// The SLH-DSA-SHAKE-256s algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_256s = SLHDSA<SLHDSA_SHAKE_256sParams>;
/// The SLH-DSA-SHAKE-256f algorithm.
#[allow(non_camel_case_types)]
pub type SLHDSA_SHAKE_256f = SLHDSA<SLHDSA_SHAKE_256fParams>;

/// The length of an SLH-DSA-SHA2-128s public key.
pub const SLHDSA_SHA2_128s_PK_LEN: usize = SLHDSA_SHA2_128sParams::PK_LEN;
/// The length of an SLH-DSA-SHA2-128s private key.
pub const SLHDSA_SHA2_128s_SK_LEN: usize = SLHDSA_SHA2_128sParams::SK_LEN;
/// The length of an SLH-DSA-SHA2-128s signature.
pub const SLHDSA_SHA2_128s_SIG_LEN: usize = SLHDSA_SHA2_128sParams::SIG_LEN;
/// The length of an SLH-DSA-SHA2-128f public key.
pub const SLHDSA_SHA2_128f_PK_LEN: usize = SLHDSA_SHA2_128fParams::PK_LEN;
/// The length of an SLH-DSA-SHA2-128f private key.
pub const SLHDSA_SHA2_128f_SK_LEN: usize = SLHDSA_SHA2_128fParams::SK_LEN;
/// The length of an SLH-DSA-SHA2-128f signature.
pub const SLHDSA_SHA2_128f_SIG_LEN: usize = SLHDSA_SHA2_128fParams::SIG_LEN;
/// The length of an SLH-DSA-SHA2-192s public key.
pub const SLHDSA_SHA2_192s_PK_LEN: usize = SLHDSA_SHA2_192sParams::PK_LEN;
/// The length of an SLH-DSA-SHA2-192s private key.
pub const SLHDSA_SHA2_192s_SK_LEN: usize = SLHDSA_SHA2_192sParams::SK_LEN;
/// The length of an SLH-DSA-SHA2-192s signature.
pub const SLHDSA_SHA2_192s_SIG_LEN: usize = SLHDSA_SHA2_192sParams::SIG_LEN;
/// The length of an SLH-DSA-SHA2-192f public key.
pub const SLHDSA_SHA2_192f_PK_LEN: usize = SLHDSA_SHA2_192fParams::PK_LEN;
/// The length of an SLH-DSA-SHA2-192f private key.
pub const SLHDSA_SHA2_192f_SK_LEN: usize = SLHDSA_SHA2_192fParams::SK_LEN;
/// The length of an SLH-DSA-SHA2-192f signature.
pub const SLHDSA_SHA2_192f_SIG_LEN: usize = SLHDSA_SHA2_192fParams::SIG_LEN;
/// The length of an SLH-DSA-SHA2-256s public key.
pub const SLHDSA_SHA2_256s_PK_LEN: usize = SLHDSA_SHA2_256sParams::PK_LEN;
/// The length of an SLH-DSA-SHA2-256s private key.
pub const SLHDSA_SHA2_256s_SK_LEN: usize = SLHDSA_SHA2_256sParams::SK_LEN;
/// The length of an SLH-DSA-SHA2-256s signature.
pub const SLHDSA_SHA2_256s_SIG_LEN: usize = SLHDSA_SHA2_256sParams::SIG_LEN;
/// The length of an SLH-DSA-SHA2-256f public key.
pub const SLHDSA_SHA2_256f_PK_LEN: usize = SLHDSA_SHA2_256fParams::PK_LEN;
/// The length of an SLH-DSA-SHA2-256f private key.
pub const SLHDSA_SHA2_256f_SK_LEN: usize = SLHDSA_SHA2_256fParams::SK_LEN;
/// The length of an SLH-DSA-SHA2-256f signature.
pub const SLHDSA_SHA2_256f_SIG_LEN: usize = SLHDSA_SHA2_256fParams::SIG_LEN;
/// The length of an SLH-DSA-SHAKE-128s public key.
pub const SLHDSA_SHAKE_128s_PK_LEN: usize = SLHDSA_SHAKE_128sParams::PK_LEN;
/// The length of an SLH-DSA-SHAKE-128s private key.
pub const SLHDSA_SHAKE_128s_SK_LEN: usize = SLHDSA_SHAKE_128sParams::SK_LEN;
/// The length of an SLH-DSA-SHAKE-128s signature.
pub const SLHDSA_SHAKE_128s_SIG_LEN: usize = SLHDSA_SHAKE_128sParams::SIG_LEN;
/// The length of an SLH-DSA-SHAKE-128f public key.
pub const SLHDSA_SHAKE_128f_PK_LEN: usize = SLHDSA_SHAKE_128fParams::PK_LEN;
/// The length of an SLH-DSA-SHAKE-128f private key.
pub const SLHDSA_SHAKE_128f_SK_LEN: usize = SLHDSA_SHAKE_128fParams::SK_LEN;
/// The length of an SLH-DSA-SHAKE-128f signature.
pub const SLHDSA_SHAKE_128f_SIG_LEN: usize = SLHDSA_SHAKE_128fParams::SIG_LEN;
/// The length of an SLH-DSA-SHAKE-192s public key.
pub const SLHDSA_SHAKE_192s_PK_LEN: usize = SLHDSA_SHAKE_192sParams::PK_LEN;
/// The length of an SLH-DSA-SHAKE-192s private key.
pub const SLHDSA_SHAKE_192s_SK_LEN: usize = SLHDSA_SHAKE_192sParams::SK_LEN;
/// The length of an SLH-DSA-SHAKE-192s signature.
pub const SLHDSA_SHAKE_192s_SIG_LEN: usize = SLHDSA_SHAKE_192sParams::SIG_LEN;
/// The length of an SLH-DSA-SHAKE-192f public key.
pub const SLHDSA_SHAKE_192f_PK_LEN: usize = SLHDSA_SHAKE_192fParams::PK_LEN;
/// The length of an SLH-DSA-SHAKE-192f private key.
pub const SLHDSA_SHAKE_192f_SK_LEN: usize = SLHDSA_SHAKE_192fParams::SK_LEN;
/// The length of an SLH-DSA-SHAKE-192f signature.
pub const SLHDSA_SHAKE_192f_SIG_LEN: usize = SLHDSA_SHAKE_192fParams::SIG_LEN;
/// The length of an SLH-DSA-SHAKE-256s public key.
pub const SLHDSA_SHAKE_256s_PK_LEN: usize = SLHDSA_SHAKE_256sParams::PK_LEN;
/// The length of an SLH-DSA-SHAKE-256s private key.
pub const SLHDSA_SHAKE_256s_SK_LEN: usize = SLHDSA_SHAKE_256sParams::SK_LEN;
/// The length of an SLH-DSA-SHAKE-256s signature.
pub const SLHDSA_SHAKE_256s_SIG_LEN: usize = SLHDSA_SHAKE_256sParams::SIG_LEN;
/// The length of an SLH-DSA-SHAKE-256f public key.
pub const SLHDSA_SHAKE_256f_PK_LEN: usize = SLHDSA_SHAKE_256fParams::PK_LEN;
/// The length of an SLH-DSA-SHAKE-256f private key.
pub const SLHDSA_SHAKE_256f_SK_LEN: usize = SLHDSA_SHAKE_256fParams::SK_LEN;
/// The length of an SLH-DSA-SHAKE-256f signature.
pub const SLHDSA_SHAKE_256f_SIG_LEN: usize = SLHDSA_SHAKE_256fParams::SIG_LEN;

/// Key generation and the key-pair check for one SLH-DSA parameter set; implemented by
/// [`SLHDSA`].
pub trait SLHDSATrait<P: SLHDSAParams>: Sized {
    /// FIPS 205, Algorithm 21 (slh_keygen): a fresh key pair, its three 𝑛-byte seeds drawn from
    /// `rng` in the order SK.seed, SK.prf, PK.seed.
    ///
    /// # Errors
    /// [`SignatureError::RNGError`] if `rng` is instantiated below the parameter set's strength
    /// (Section 3.1: "at least 8𝑛 bits"), if a draw fails, or if a draw is short.
    fn keygen(
        rng: &mut dyn RNG,
    ) -> Result<(SLHDSAPublicKey<P>, SLHDSAPrivateKey<P>), SignatureError> {
        let mut pk = SLHDSAPublicKey::<P>::zeroized();
        let mut sk = SLHDSAPrivateKey::<P>::zeroized();
        Self::keygen_out(rng, &mut pk, &mut sk)?;
        Ok((pk, sk))
    }

    /// [`keygen`](Self::keygen) into keys the caller holds, so that the private key is computed
    /// where it will stay and no copy of it is left behind by a move. Both keys are cleared first,
    /// and left cleared on every error.
    ///
    /// # Errors
    /// As [`keygen`](Self::keygen).
    fn keygen_out(
        rng: &mut dyn RNG,
        pk: &mut SLHDSAPublicKey<P>,
        sk: &mut SLHDSAPrivateKey<P>,
    ) -> Result<(), SignatureError> {
        pk.clear();
        sk.clear();
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        // 8𝑛 bits is 128, 192 or 256 for 𝑛 = 16, 24 or 32, the parameter set's strength.
        if rng.security_strength() < P::MAX_SECURITY_STRENGTH {
            return Err(RNGError::SecurityStrengthInsufficientForAlgorithm.into());
        }
        // Lines 1-6: a failed or short draw is returned as the error indication of line 5.
        let drawn = rng
            .next_bytes_exact_out(sk.SK_seed.as_mut()) // line 1
            .and_then(|_| rng.next_bytes_exact_out(sk.SK_prf.as_mut())) // line 2
            .and_then(|_| rng.next_bytes_exact_out(sk.pk.PK_seed.as_mut())); // line 3
        if let Err(e) = drawn {
            sk.clear();
            return Err(e.into());
        }
        // Line 7: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
        keygen_in_place(pk, sk);
        // The pair-wise consistency test, before the pair is the caller's.
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::accept_generated(pk, sk)?;
        Ok(())
    }

    /// Whether `sk` and `pk` are a key pair. As FIPS 205, Section 3.1, "Key checks" asks of the
    /// private key's owner, PK.root is recomputed from the private key's SK.seed and PK.seed, as
    /// slh_keygen_internal does, and compared with the private key's own; the private key's
    /// PK.seed and PK.root are then compared with `pk`.
    ///
    /// The recomputation is the top XMSS tree, a key generation's worth of hashing.
    ///
    /// # Errors
    /// [`SignatureError::ConsistencyCheckFailed`] if they are not, and
    /// [`ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
    /// if either key was never filled (see [`SLHDSAPrivateKey::zeroized`]).
    fn keypair_consistency_check(
        pk: &SLHDSAPublicKey<P>,
        sk: &SLHDSAPrivateKey<P>,
    ) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        // Two keys that were never filled are not a key pair.
        pk.check_filled()?;
        sk.check_filled()?;
        let mut PK_root = P::Seed::ZEROED;
        slh_keygen_internal::<P>(sk.SK_seed.as_ref(), &sk.pk.PK_seed, PK_root.as_mut());
        // `&`, not `&&`: both comparisons are made whatever the first finds.
        if ct_eq_bytes(PK_root.as_ref(), sk.pk.PK_root.as_ref()) & (*pk == sk.pk) {
            Ok(())
        } else {
            Err(SignatureError::ConsistencyCheckFailed)
        }
    }
}

impl<P: SLHDSAParams> SLHDSATrait<P> for SLHDSA<P> {}

/// FIPS 205, Algorithm 21 (slh_keygen) from the private key type, through
/// [`SLHDSATrait::keygen_out`].
impl<P: SLHDSAParams> KeyPairGenerator for SLHDSAPrivateKey<P> {
    type PublicKey = SLHDSAPublicKey<P>;
    type Error = SignatureError;

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        SLHDSA::<P>::keygen_out(rng, &mut SLHDSAPublicKey::zeroized(), sk)
    }

    fn pub_key(&self) -> Result<SLHDSAPublicKey<P>, SignatureError> {
        self.check_filled()?;
        Ok(self.pk.clone())
    }

    fn generate(rng: &mut dyn RNG) -> Result<(SLHDSAPublicKey<P>, Self), SignatureError> {
        SLHDSA::<P>::keygen(rng)
    }
}

/// FIPS 205, Algorithm 18 (slh_keygen_internal(SK.seed, SK.prf, PK.seed)), lines 1-3: PK.root,
/// written into the 𝑛-byte `PK_root`. Line 4, bundling the four values into the keys, is the
/// caller's; SK.prf takes no part in the computation.
pub(in crate::slhdsa) fn slh_keygen_internal<P: SLHDSAParams>(
    SK_seed: &[u8],
    PK_seed: &P::Seed,
    PK_root: &mut [u8],
) {
    let ctx = P::Hash::new_ctx(PK_seed.as_ref());
    let mut ADRS = ADRS::new(); // line 1
    ADRS.setLayerAddress(P::d as u32 - 1); // line 2
    xmss_node::<P>(SK_seed, 0, P::h_prime as u32, &ctx, &mut ADRS, PK_root); // line 3
}

/// FIPS 205, Algorithm 18 (slh_keygen_internal(SK.seed, SK.prf, PK.seed)) on the three seeds
/// `sk` holds: PK.root is computed in the key, and `pk` made its public half. Every key
/// generation ends here, and it is what the `fips` self-test runs.
pub(in crate::slhdsa) fn keygen_in_place<P: SLHDSAParams>(
    pk: &mut SLHDSAPublicKey<P>,
    sk: &mut SLHDSAPrivateKey<P>,
) {
    // Lines 1-3.
    slh_keygen_internal::<P>(sk.SK_seed.as_ref(), &sk.pk.PK_seed, sk.pk.PK_root.as_mut());
    // Line 4.
    pk.PK_seed = sk.pk.PK_seed;
    pk.PK_root = sk.pk.PK_root;
}

/// FIPS 205, Algorithm 19 (slh_sign_internal(𝑀, SK, 𝑎𝑑𝑑𝑟𝑛𝑑)): the signature of the message
/// whose parts are `M`, written into the SIG_LEN-byte `SIG` as 𝑅 ∥ SIG_FORS ∥ SIG_HT.
/// `addrnd` is the 𝑛-byte additional randomness of the hedged variant, `None` for the
/// deterministic one.
pub(in crate::slhdsa) fn slh_sign_internal<P: SLHDSAParams>(
    M: &[&[u8]],
    SK: &SLHDSAPrivateKey<P>,
    addrnd: Option<&P::Seed>,
    SIG: &mut [u8],
) {
    debug_assert_eq!(SIG.len(), P::SIG_LEN);
    let SK_seed = SK.SK_seed.as_ref();
    let PK_seed = SK.pk.PK_seed.as_ref();
    let PK_root = SK.pk.PK_root.as_ref();

    // Lines 4, 15 and 18: SIG ← 𝑅 ∥ SIG_FORS ∥ SIG_HT, each part written in place.
    let (R, rest) = SIG.split_at_mut(P::n);
    let (SIG_FORS, SIG_HT) = rest.split_at_mut(P::SIG_FORS_LEN);

    let mut ADRS = ADRS::new(); // line 1
    // Line 2: 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ← 𝑎𝑑𝑑𝑟𝑛𝑑, or PK.seed for the deterministic variant.
    let opt_rand = match addrnd {
        Some(addrnd) => addrnd.as_ref(),
        None => PK_seed,
    };
    P::Hash::PRF_msg(SK.SK_prf.as_ref(), opt_rand, M, R); // line 3: 𝑅 ← PRF_msg(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑, 𝑀)
    let mut digest = P::Digest::ZEROED;
    P::Hash::H_msg(R, PK_seed, PK_root, M, digest.as_mut()); // line 5
    let (md, idx_tree, idx_leaf) = split_digest::<P>(digest.as_ref()); // lines 6-10

    let ctx = P::Hash::new_ctx(PK_seed);
    ADRS.setTreeAddress(idx_tree); // line 11
    ADRS.setTypeAndClear(FORS_TREE); // line 12
    ADRS.setKeyPairAddress(idx_leaf); // line 13
    fors_sign::<P>(md, SK_seed, &ctx, &mut ADRS, SIG_FORS); // line 14
    let mut PK_FORS = P::Seed::ZEROED;
    fors_pkFromSig::<P>(SIG_FORS, md, &ctx, &mut ADRS, PK_FORS.as_mut()); // line 16
    ht_sign::<P>(PK_FORS.as_ref(), SK_seed, &ctx, idx_tree, idx_leaf, SIG_HT); // line 17
}

/// FIPS 205, Algorithm 20 (slh_verify_internal(𝑀, SIG, PK)): whether `SIG` is a signature of the
/// message whose parts are `M` under `PK`.
///
/// Line 1's length check is the caller's: every caller holds `SIG` as a `[u8; SIG_LEN]` or has
/// checked its length.
pub(in crate::slhdsa) fn slh_verify_internal<P: SLHDSAParams>(
    M: &[&[u8]],
    SIG: &[u8],
    PK: &SLHDSAPublicKey<P>,
) -> bool {
    debug_assert_eq!(SIG.len(), P::SIG_LEN);
    let R = &SIG[..P::n]; // line 5
    let mut digest = P::Digest::ZEROED;
    P::Hash::H_msg(R, PK.PK_seed.as_ref(), PK.PK_root.as_ref(), M, digest.as_mut()); // line 8
    slh_verify_digest::<P>(digest.as_ref(), SIG, PK)
}

/// Algorithm 20 without line 8: whether `SIG` is a signature under `PK` of the message whose
/// H_msg, under `SIG`'s 𝑅, is `digest`.
fn slh_verify_digest<P: SLHDSAParams>(digest: &[u8], SIG: &[u8], PK: &SLHDSAPublicKey<P>) -> bool {
    let PK_seed = PK.PK_seed.as_ref();
    let PK_root = PK.PK_root.as_ref();
    let mut ADRS = ADRS::new(); // line 4
    // Lines 6-7: SIG_FORS ← SIG[𝑛 ∶ (1 + 𝑘(1 + 𝑎))⋅𝑛], SIG_HT ← the rest.
    let (SIG_FORS, SIG_HT) = SIG[P::n..].split_at(P::SIG_FORS_LEN);
    let (md, idx_tree, idx_leaf) = split_digest::<P>(digest); // lines 9-13

    let ctx = P::Hash::new_ctx(PK_seed);
    ADRS.setTreeAddress(idx_tree); // line 14
    ADRS.setTypeAndClear(FORS_TREE); // line 15
    ADRS.setKeyPairAddress(idx_leaf); // line 16
    let mut PK_FORS = P::Seed::ZEROED;
    fors_pkFromSig::<P>(SIG_FORS, md, &ctx, &mut ADRS, PK_FORS.as_mut()); // line 17
    ht_verify::<P>(PK_FORS.as_ref(), SIG_HT, &ctx, idx_tree, idx_leaf, PK_root) // line 18
}

/* -------------------------------------------------------------------------------------------- */
/* Algorithms 22 and 24: the pure signature, over 𝑀′ = toByte(0, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ 𝑀 */
/* -------------------------------------------------------------------------------------------- */

/// Algorithms 22-25, lines 1-3: the context string is at most 255 bytes.
///
/// Algorithms 24 and 25 "return false" for a longer one; the verifying roles report it as the
/// [`SignatureError::LengthError`] the `core` traits document, as the signing roles do.
pub(in crate::slhdsa) fn check_ctx(ctx: &[u8]) -> Result<&[u8], SignatureError> {
    if ctx.len() > 255 {
        return Err(SignatureError::LengthError("ctx value is longer than 255 bytes"));
    }
    Ok(ctx)
}

/// Algorithm 22 (slh_sign), lines 8-9, with or without 𝑎𝑑𝑑𝑟𝑛𝑑, after the context check: 𝑀′ is
/// passed to slh_sign_internal as its three parts rather than assembled.
fn sign_pure<P: SLHDSAParams>(
    sk: &SLHDSAPrivateKey<P>,
    msg: &[u8],
    ctx: &[u8],
    addrnd: Option<&P::Seed>,
    output: &mut [u8],
) {
    // Line 8: 𝑀′ ← toByte(0, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ 𝑀.
    let prefix = [0u8, ctx.len() as u8];
    slh_sign_internal::<P>(&[&prefix, ctx, msg], sk, addrnd, output); // line 9
}

/// FIPS 205, Algorithm 22 (slh_sign), the hedged variant: 𝑎𝑑𝑑𝑟𝑛𝑑 is 𝑛 bytes drawn from `rng`.
impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> OneShotSigningKey<SLHDSA<P>, SIG_LEN>
    for SLHDSAPrivateKey<P>
{
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.check_filled()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        let mut addrnd = Secret::<P::Seed>::new();
        // Lines 4-7: a failed or short draw is the error indication of line 6.
        rng.next_bytes_exact_out(addrnd.as_mut())?;
        sign_pure::<P>(self, msg, ctx, Some(&*addrnd), output);
        Ok(SIG_LEN)
    }
}

/// FIPS 205, Algorithm 22 (slh_sign), the deterministic variant: lines 4-7 are skipped and
/// 𝑎𝑑𝑑𝑟𝑛𝑑 omitted, so that slh_sign_internal uses PK.seed.
impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize>
    DeterministicOneShotSigningKey<SLHDSA<P>, SIG_LEN> for SLHDSAPrivateKey<P>
{
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.check_filled()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        sign_pure::<P>(self, msg, ctx, None, output);
        Ok(SIG_LEN)
    }
}

/// FIPS 205, Algorithm 24 (slh_verify).
impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> OneShotVerifyingKey<SLHDSA<P>, SIG_LEN>
    for SLHDSAPublicKey<P>
{
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.check_filled()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        // Algorithm 20, line 1: a signature of any other length does not verify.
        let sig: &[u8; SIG_LEN] = sig
            .try_into()
            .map_err(|_| SignatureError::LengthError("signature is not SIG_LEN bytes"))?;
        let prefix = [0u8, ctx.len() as u8]; // line 4
        if slh_verify_internal::<P>(&[&prefix, ctx, msg], sig, self) {
            // line 5
            Ok(())
        } else {
            Err(SignatureError::SignatureVerificationFailed)
        }
    }
}

/// FIPS 205, Algorithm 24 (slh_verify), with the message taken in pieces: H_msg covers 𝑅,
/// the first 𝑛 bytes of the signature, before it.
impl<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize> SignatureFirstVerifyingKey<SLHDSA<P>, SIG_LEN>
    for SLHDSAPublicKey<P>
{
    type SignatureFirstVerifier<'k> = SLHDSAVerifier<'k, P>;

    fn create_verifier_for<'k>(
        &'k self,
        sig: &'k [u8],
        ctx: &[u8],
    ) -> Result<SLHDSAVerifier<'k, P>, SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.check_filled()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        // Algorithm 20, line 1: a signature of any other length does not verify.
        if sig.len() != SIG_LEN {
            return Err(SignatureError::LengthError("signature is not SIG_LEN bytes"));
        }
        let R = &sig[..P::n];
        let mut H_msg = P::Hash::H_msg_begin(R, self.PK_seed.as_ref(), self.PK_root.as_ref());
        // Algorithm 24, line 4: 𝑀′ ← toByte(0, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ 𝑀.
        P::Hash::H_msg_absorb(&mut H_msg, &[0u8, ctx.len() as u8]);
        P::Hash::H_msg_absorb(&mut H_msg, ctx);
        Ok(SLHDSAVerifier { pk: self, sig, H_msg })
    }
}

/// A verification of one pure SLH-DSA signature in progress (FIPS 205, Algorithm 24): the
/// worker of the key's [`SignatureFirstVerifyingKey`] role. It borrows the key and the
/// signature.
///
/// A worker is not `Clone`:
///
/// ```compile_fail,E0599
/// use bouncycastle_pqc::slhdsa::{SLHDSA_SHA2_128fParams, SLHDSAVerifier};
///
/// fn copy(verifier: SLHDSAVerifier<'_, SLHDSA_SHA2_128fParams>) {
///     let _ = verifier.clone();
/// }
/// ```
pub struct SLHDSAVerifier<'k, P: SLHDSAParams> {
    pk: &'k SLHDSAPublicKey<P>,
    sig: &'k [u8],
    /// H_msg of Algorithm 20, line 8, after 𝑅 ∥ PK.seed ∥ PK.root and what of 𝑀′ has been given.
    H_msg: <P::Hash as HashSuite>::HMsg,
}

impl<P: SLHDSAParams> Algorithm for SLHDSAVerifier<'_, P> {
    const ALG_NAME: &'static str = SLHDSA::<P>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SLHDSA::<P>::MAX_SECURITY_STRENGTH;
}

impl<P: SLHDSAParams> SignatureFirstVerifier for SLHDSAVerifier<'_, P> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_operational();
        P::Hash::H_msg_absorb(&mut self.H_msg, msg_chunk);
    }

    fn finish_signature_verify(&mut self, _token: &FinishToken) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_operational();
        let mut digest = P::Digest::ZEROED;
        let R = &self.sig[..P::n];
        P::Hash::H_msg_finish(&mut self.H_msg, R, self.pk.PK_seed.as_ref(), digest.as_mut());
        if slh_verify_digest::<P>(digest.as_ref(), self.sig, self.pk) {
            Ok(())
        } else {
            Err(SignatureError::SignatureVerificationFailed)
        }
    }
}
