//! ECDSA signing and verification; the docs are on [`ECDSA`].

use crate::curve::{Curve, FieldElement, JacobianPoint, PublicScalar, ScalarFieldElement};
use crate::ecdsa::keys::{ECDSAPrivateKey, ECDSAPublicKey};
use crate::ecdsa::rfc6979;
use crate::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, SignatureAlgorithm, SigningKey, VerifyingKey, sign_out_with_signer,
    verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmInfo, CollisionResistantHash, FinishToken, HashAlgParams, RNG,
    SignatureSigner, SignatureVerifier,
};
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_utils::const_str::ConstStr;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::marker::PhantomData;

/// What the stack wipe overwrites after `k` is drawn and after signing: this many of the curve's
/// limb arrays and this many words, 5632 bytes on a 256-bit curve, 7168 on a 384-bit one, 8704 on
/// brainpoolP512r1 and 9472 on P-521. Unwiped, signing writes to at most 4200, 5280, 6496 and 7288
/// bytes below the call (x86-64, rustc 1.97 and 1.88, `dev_scripts/ecdsa_stack_harness`).
const SIGN_STACK_PER_LIMB: usize = 96;
const SIGN_STACK_FIXED: usize = 320;

/// The same after the pair-wise consistency test of a generated pair, whose signature is never
/// handed out and whose verification computes with it: 7168 bytes on a 256-bit curve, 10752 on a
/// 384-bit one, 14336 on brainpoolP512r1 and 16128 on P-521. Unwiped, key generation with the
/// test writes to at most 4992, 8194, 10736 and 11816 bytes below its call (x86-64, rustc 1.100
/// and 1.88, a release build with thin LTO of `dev_scripts/ecdsa_stack_harness` with its `fips`
/// feature and the wipes taken out; arm64 is still to be measured).
#[cfg(feature = "fips")]
const PCT_STACK_PER_LIMB: usize = 224;
#[cfg(feature = "fips")]
const PCT_STACK_FIXED: usize = 0;

/// The largest hash output the signers size their buffers for: SHA-512 and SHA3-512.
pub(in crate::ecdsa) const MAX_HASH_LEN: usize = 64;

/// What a curve and hash pairing must satisfy for this module's byte-wise handling of `E`
/// (Section 6.4.1 step 2) and of RFC 6979's `bits2int`: the hash fits the buffers, its output
/// is either no longer than the order (`E = H`, zero-extended) or the order's length is a whole
/// number of bytes (the leftmost `len(n)` bits are the first `len(n) / 8` bytes), and RFC 6979
/// step h.2 needs no more rounds than the buffer holds. Evaluated as a `const` in every
/// instantiation, so a pairing outside those conditions does not compile.
pub(in crate::ecdsa) const fn check_hash_fits<C: ECDSACurve, H: HashAlgParams>() {
    assert!(H::OUTPUT_LEN <= MAX_HASH_LEN, "the hash output fits MAX_HASH_LEN");
    assert!(
        C::ORDER_BITS % 8 == 0 || 8 * H::OUTPUT_LEN <= C::ORDER_BITS,
        "the leftmost len(n) bits of the hash are whole bytes"
    );
    assert!(
        C::ORDER_BITS.div_ceil(8 * H::OUTPUT_LEN) <= rfc6979::MAX_ROUNDS,
        "RFC 6979 step h.2 fits MAX_ROUNDS"
    );
}

/// `E` of FIPS 186-5 Section 6.4.1 step 2 / Section 6.4.2 step 3 as limbs: `H` itself when
/// `len(n) >= hashlen`, else its leftmost `len(n)` bits (whole bytes here, see
/// [`check_hash_fits`]), zero-extended on the left to the scalar width and converted as Appendix
/// B.2.1 says (big-endian). Also RFC 6979 Section 2.3.2's `bits2int(h1)`, which is the same rule.
pub(in crate::ecdsa) fn hash_to_limbs<C: ECDSACurve>(h: &[u8]) -> C::Limbs {
    let take = if 8 * h.len() <= C::ORDER_BITS { h.len() } else { C::ORDER_BITS / 8 };
    let mut bytes = C::ScalarBytes::ZEROED;
    let width = bytes.as_ref().len();
    bytes.as_mut()[width - take..].copy_from_slice(&h[..take]);
    C::limbs_from_be_bytes(&bytes)
}

/// The lesser of two strengths.
const fn min_strength(a: SecurityStrength, b: SecurityStrength) -> SecurityStrength {
    if (a as u8) <= (b as u8) { a } else { b }
}

/// With the `fips` feature, the gate of creating a signer or a verifier: for a pairing in the
/// module (see `self_test::gated`), `Ok` once the ECDSA self-test has passed, after running it if
/// it has not run; for ECDSA over a hash with no self-test (SM3, RIPEMD-160), the module-wide
/// gate. Everything is admitted without the feature.
// `C` and `H` choose the gate, which only the `fips` feature has.
#[cfg_attr(not(feature = "fips"), allow(clippy::extra_unused_type_parameters))]
pub(in crate::ecdsa) fn require_self_test_passed<C: Curve, H: ECDSAHash>()
-> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    if crate::ecdsa::self_test::gated::<C, H>() {
        return crate::ecdsa::self_test::require_passed();
    }
    crate::service_gate::admit_signature()
}

/// With the `fips` feature, the gate of key generation and of the public key, which do not use
/// the hash and so are gated on every curve in the module, whatever the hash (see
/// `self_test::key_gated`): `Ok` once the ECDSA self-test has passed, after running it if it has
/// not run; on a curve outside the module, the module-wide gate. Admitted at once without the
/// feature.
// `C` chooses the gate, which only the `fips` feature has.
#[cfg_attr(not(feature = "fips"), allow(clippy::extra_unused_type_parameters))]
pub(in crate::ecdsa) fn require_self_test_passed_for_key<C: Curve>() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    if crate::ecdsa::self_test::key_gated::<C>() {
        return crate::ecdsa::self_test::require_passed();
    }
    // Every `ECDSACurve` is in the module, so no key reaches this.
    crate::service_gate::admit_signature()
}

/// With the `fips` feature, the check a signer or verifier makes before it takes data or
/// produces a result, so that one that exists when the module enters the error state stops: the
/// ECDSA check for a pairing in the module, the module-wide one over a hash with no self-test.
/// Panics in the error state: `do_update` returns no `Result`, and the finals refuse the same way
/// so that a worker stops at whichever call comes next.
// `C` and `H` choose the check, which only the `fips` feature has.
#[cfg_attr(not(feature = "fips"), allow(clippy::extra_unused_type_parameters))]
#[inline(always)]
fn assert_operational<C: Curve, H: ECDSAHash>() {
    #[cfg(feature = "fips")]
    if crate::ecdsa::self_test::gated::<C, H>() {
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::ECDSA,
        );
        return;
    }
    crate::service_gate::assert_operational("ECDSA over a hash with no self-test");
}

/// ECDSA over the curve `C` with the hash `H`: the algorithm marker the key role traits are
/// implemented over. [`ECDSAPrivateKey<C, H>`] signs with it through [`SigningKey`] (a random
/// per-message `k`, Section 6.3.1 / Appendix A.3.1) and [`DeterministicSigningKey`] (`k` from `d`
/// and the message hash, Section 6.3.2 / Appendix A.3.3, RFC 6979); [`ECDSAPublicKey<C, H>`]
/// verifies through [`VerifyingKey`]. Named `ECDSA-<curve>-<hash>` (`ECDSA-P256-SHA256`), with
/// the deterministic signer reporting `ECDetDSA-<curve>-<hash>`; the strength is the lesser of
/// the curve's and the hash's. FIPS 186-5 Section 6.4.1 asks the hash's strength to be at least
/// the key pair's; a pairing below that is accepted here, at the hash's strength, for verifying
/// what was signed that way.
///
/// Raw `r || s`, `C::SIG_LEN` bytes, is the signature encoding; [`crate::ecdsa::der`] offers the RFC
/// 3279 Section 2.2.3 DER `SEQUENCE { r, s }` for interop that needs it.
///
/// ECDSA takes no context: FIPS 186-5 Sections 6.4.1 and 6.4.2 list none among their inputs, so
/// the `ctx` of every constructor and one-shot is `()`.
///
/// The private key signs only where `H` is a [`CollisionResistantHash`]; the public key verifies
/// under any hash. Signing over a hash without the marker does not compile:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
/// use bouncycastle_core::traits::PrivateKey;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSA;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_digest::ripemd::RIPEMD160;
///
/// let sk = ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&[1u8; 32]).unwrap();
/// let _ = DeterministicOneShotSigningKey::<ECDSA<P256, RIPEMD160>, 64>::sign_deterministic(
///     &sk, b"message", None,
/// );
/// ```
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::OneShotSigningKey;
/// use bouncycastle_core::traits::PrivateKey;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSA;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_digest::ripemd::RIPEMD160;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let sk = ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&[1u8; 32]).unwrap();
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let _ = OneShotSigningKey::<ECDSA<P256, RIPEMD160>, 64>::sign(&sk, b"message", (), &mut rng);
/// ```
///
/// A caller who must produce such a signature re-pairs the key with
/// [`WithoutCollisionResistance<H>`](bouncycastle_core::hazmat::WithoutCollisionResistance),
/// which signs as `H` does:
///
/// ```
/// use bouncycastle_core::hazmat::WithoutCollisionResistance;
/// use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
/// use bouncycastle_core::traits::PrivateKey;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
/// use bouncycastle_digest::ripemd::RIPEMD160;
///
/// let sk = ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&[1u8; 32]).unwrap();
/// let pk: ECDSAPublicKey<P256, RIPEMD160> = sk.pub_key()?;
/// let sk = sk.with_hash::<WithoutCollisionResistance<RIPEMD160>>();
/// let sig = sk.sign_deterministic(b"message", ())?;
/// pk.verify(b"message", (), &sig)?;
/// # Ok::<(), bouncycastle_core::errors::SignatureError>(())
/// ```
///
/// # The algorithm
///
/// ECDSA over any [`Curve`] with any hash: FIPS 186-5 Section 6.4.1 (signature generation) and
/// Section 6.4.2 (verification). [`ECDSA<C, H>`] is the algorithm marker;
/// [`ECDSAPrivateKey<C, H>`] signs through [`SigningKey`] (a random per-message `k`, Section 6.3.1
/// / Appendix A.3.1) and [`DeterministicSigningKey`] (`k` from `d` and the message hash, Section
/// 6.3.2 / Appendix A.3.3, RFC 6979), and [`ECDSAPublicKey<C, H>`] verifies through
/// [`VerifyingKey`]. Section 6 says the choice of `k` "does not impact the signature
/// verification process", so there is one verifier and a signature from either signer verifies
/// under it. The conventional pairings have aliases, [`ECDSAP256`] and its siblings.
///
/// # `r`, `s` and `e`
///
/// SP 800-186 Appendix F.1 (field element to integer) is the identity for a prime field, so `r1`
/// is `R`'s affine `x` read as its canonical `[0, p)` representative. `e` is Section 6.4.1 step 2
/// / Section 6.4.2 step 3: `E = H` when `len(n) >= hashlen`, else the leftmost `len(n)` bits of
/// `H`, then Appendix B.2.1's big-endian conversion; byte-aligned on every curve here, which
/// `check_hash_fits` pins. Both `r1` and `e` can exceed `n` as raw values below `2^len(n)`, and
/// `2n > 2^len(n)`, so the scalar field's load reduces either with one conditional subtraction,
/// which is steps 7-8's "convert, then `mod n`".
///
/// # Extracting `x_R` from a secret-derived `R`
///
/// `R = [k]G` is Jacobian output of a secret scalar multiplication, so its affine `x` is taken
/// through [`JacobianPoint::affine_x_of_nonidentity`], branch-free, rather than `to_affine`,
/// which branches on the identity. `R` is never the identity: `k` is in `[1, n-1]` (RFC 6979 or
/// Appendix A.3.1, both by construction) and `G` has prime order `n` (cofactor 1 on every curve
/// here), so skipping the branch leaks nothing about which `k` was drawn.
pub struct ECDSA<C: ECDSACurve, H: ECDSAHash>(PhantomData<(C, H)>);

impl<C: ECDSACurve, H: ECDSAHash> ECDSA<C, H> {
    const NAME: ConstStr<48> = ConstStr::concat(&["ECDSA-", C::NAME, "-", H::ALG_NAME]);
    const DET_NAME: ConstStr<48> = ConstStr::concat(&["ECDetDSA-", C::NAME, "-", H::ALG_NAME]);
    /// What the deterministic signer reports as its algorithm name: the algorithm is still this
    /// one, and the name says how `k` was chosen.
    pub const DETERMINISTIC_ALG_NAME: &'static str = Self::DET_NAME.as_str();
}

impl<C: ECDSACurve, H: ECDSAHash> Algorithm for ECDSA<C, H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        min_strength(C::STRENGTH, H::MAX_SECURITY_STRENGTH);
}

impl<C: ECDSACurve, H: ECDSAHash> SignatureAlgorithm for ECDSA<C, H> {
    type Context<'c> = ();
}

/// A curve ECDSA is offered over: the seven of the module docs. Sealed, and narrower than
/// [`Curve`], so that a curve with a signature algorithm of its own is not also an ECDSA curve.
///
/// ```
/// fn offered<C: bouncycastle_ec::ecdsa::ECDSACurve>() {}
/// offered::<bouncycastle_ec::P256>();
/// ```
///
/// The SM2 curve is a [`Curve`], for key agreement, and signs with [`crate::sm2`]:
///
/// ```compile_fail,E0277
/// fn offered<C: bouncycastle_ec::ecdsa::ECDSACurve>() {}
/// offered::<bouncycastle_ec::CurveSM2>();
/// ```
pub trait ECDSACurve: Curve + sealed::Sealed {}

mod sealed {
    pub trait Sealed {}
}

impl sealed::Sealed for P256 {}
impl ECDSACurve for P256 {}
impl sealed::Sealed for P384 {}
impl ECDSACurve for P384 {}
impl sealed::Sealed for P521 {}
impl ECDSACurve for P521 {}
impl sealed::Sealed for Secp256K1 {}
impl ECDSACurve for Secp256K1 {}
impl sealed::Sealed for Bp256r1 {}
impl ECDSACurve for Bp256r1 {}
impl sealed::Sealed for Bp384r1 {}
impl ECDSACurve for Bp384r1 {}
impl sealed::Sealed for Bp512r1 {}
impl ECDSACurve for Bp512r1 {}

/// A hash ECDSA is paired with: any [`HMACParams`] hash, because the deterministic signer keys RFC
/// 6979's HMAC on it. Implemented for every such hash, so the bound is a name for "a hash", not
/// a restriction, and it is all a key type or a verification asks. Signing and key-pair
/// generation ask in addition for a [`CollisionResistantHash`].
pub trait ECDSAHash: HMACParams {}

impl<H: HMACParams> ECDSAHash for H {}

/// ECDSA-P256-SHA256, the pairing FIPS 186-5 and TLS 1.3 use.
pub type ECDSAP256 = ECDSA<P256, SHA256>;
/// ECDSA-P384-SHA384.
pub type ECDSAP384 = ECDSA<P384, SHA384>;
/// ECDSA-P521-SHA512.
pub type ECDSAP521 = ECDSA<P521, SHA512>;
/// ECDSA-secp256k1-SHA256.
pub type ECDSASecp256K1 = ECDSA<Secp256K1, SHA256>;
/// ECDSA-brainpoolP256r1-SHA256.
pub type ECDSABp256r1 = ECDSA<Bp256r1, SHA256>;
/// ECDSA-brainpoolP384r1-SHA384.
pub type ECDSABp384r1 = ECDSA<Bp384r1, SHA384>;
/// ECDSA-brainpoolP512r1-SHA512.
pub type ECDSABp512r1 = ECDSA<Bp512r1, SHA512>;

/// The signer [`SigningKey::create_signer`] hands out: ECDSA with a random `k`.
///
/// `k` is drawn from the caller's RNG when the signer is created (Appendix A.3.1, "extra random
/// bits"), since it does not depend on the message; the signer then only hashes. Two signatures
/// of one message under one key differ. An RNG that offers less than the curve's
/// [`RNG_STRENGTH`](Curve::RNG_STRENGTH) is refused with
/// [`RNGError::SecurityStrengthInsufficientForAlgorithm`].
///
/// # Panics
/// With the `fips` feature, for a pairing in the module, on every update and final once the
/// module is in the FIPS 140-3 error state; see
/// [the `fips` feature](crate::ecdsa#the-fips-feature).
pub struct ECDSASigner<'k, C: ECDSACurve, H: ECDSAHash> {
    d: &'k C::Scalar,
    hash: H,
    k: C::Scalar,
}

/// The signer [`DeterministicSigningKey::create_signer_deterministic`] hands out: Deterministic
/// ECDSA, `k` from `d` and the message hash by RFC 6979, so the same key and message always give
/// the same signature and signing draws no randomness. Reports `ECDetDSA-<curve>-<hash>`.
///
/// # Panics
/// With the `fips` feature, for a pairing in the module, on every update and final once the
/// module is in the FIPS 140-3 error state; see
/// [the `fips` feature](crate::ecdsa#the-fips-feature).
pub struct ECDetDSASigner<'k, C: ECDSACurve, H: ECDSAHash> {
    sk: &'k ECDSAPrivateKey<C, H>,
    hash: H,
}

/// The verifier [`VerifyingKey::create_verifier`] hands out; FIPS 186-5 Section 6.4.2.
///
/// # Panics
/// With the `fips` feature, for a pairing in the module, on every update and final once the
/// module is in the FIPS 140-3 error state; see
/// [the `fips` feature](crate::ecdsa#the-fips-feature).
pub struct ECDSAVerifier<'k, C: ECDSACurve, H: ECDSAHash> {
    pk: &'k ECDSAPublicKey<C, H>,
    hash: H,
}

// The self-test's workers: the types an application's key hands out, made without the creation
// gate, and the random-`k` signer given its `k` rather than drawing one.
#[cfg(feature = "fips")]
impl<'k, C: ECDSACurve, H: ECDSAHash> ECDSASigner<'k, C, H> {
    pub(in crate::ecdsa) fn with_k_ungated(sk: &'k ECDSAPrivateKey<C, H>, k: C::Scalar) -> Self {
        Self { d: sk.scalar(), hash: H::default(), k }
    }
}

#[cfg(feature = "fips")]
impl<'k, C: ECDSACurve, H: ECDSAHash> ECDetDSASigner<'k, C, H> {
    pub(in crate::ecdsa) fn new_ungated(sk: &'k ECDSAPrivateKey<C, H>) -> Self {
        Self { sk, hash: H::default() }
    }
}

#[cfg(feature = "fips")]
impl<'k, C: ECDSACurve, H: ECDSAHash> ECDSAVerifier<'k, C, H> {
    pub(in crate::ecdsa) fn new_ungated(pk: &'k ECDSAPublicKey<C, H>) -> Self {
        Self { pk, hash: H::default() }
    }
}

/// The pair-wise consistency test's sign-and-verify: whether a deterministic signature of `msg`
/// under `sk` verifies under `pk`, over the hash of the curve's strength and not the keys' `H`,
/// which need not be an approved hash and takes no part. FIPS 186-5 Section 6.1.1: "A hash
/// function that provides a lower security strength than is associated with the bit length of n
/// shall not be used", and recommends the two be the same; by its Table 1 and SP 800-57 Part 1
/// Rev. 5 Table 3 that is SHA-256 for `len(n)` of 256 to 383 bits, SHA-384 for 384 to 511 and
/// SHA-512 from 512.
#[cfg(feature = "fips")]
pub(in crate::ecdsa) fn signs_and_verifies<C: ECDSACurve, H: ECDSAHash>(
    sk: &ECDSAPrivateKey<C, H>,
    pk: &ECDSAPublicKey<C, H>,
    msg: &[u8],
) -> bool {
    struct SignAndVerify<'a, C: ECDSACurve, H: ECDSAHash> {
        sk: &'a ECDSAPrivateKey<C, H>,
        pk: &'a ECDSAPublicKey<C, H>,
        msg: &'a [u8],
    }
    impl<C: ECDSACurve, H: ECDSAHash> OverPCTHash for SignAndVerify<'_, C, H> {
        type Output = bool;
        fn over<T: ECDSAHash>(self) -> bool {
            signs_and_verifies_over::<C, H, T>(self.sk, self.pk, self.msg)
        }
    }
    over_pct_hash::<C, _>(SignAndVerify { sk, pk, msg })
}

/// Something done over the hash the pair-wise consistency test selects for a curve.
#[cfg(feature = "fips")]
trait OverPCTHash {
    /// What it gives.
    type Output;
    /// Does it over `T`.
    fn over<T: ECDSAHash>(self) -> Self::Output;
}

/// `work` over the SHA-2 hash of the strength of `C`'s order; see [`signs_and_verifies`]. The
/// one place the hash is chosen, so that a test can ask which it is.
#[cfg(feature = "fips")]
#[inline(always)]
fn over_pct_hash<C: ECDSACurve, W: OverPCTHash>(work: W) -> W::Output {
    // No ECDSA curve here has an order under 256 bits.
    const { assert!(C::ORDER_BITS >= 256) };
    match C::ORDER_BITS {
        ..384 => work.over::<SHA256>(),
        384..512 => work.over::<SHA384>(),
        _ => work.over::<SHA512>(),
    }
}

/// [`signs_and_verifies`] over the hash `T`. The deterministic signer's and the verifier's own
/// steps, but not through the workers, which are implemented per signature length, a parameter
/// key generation does not have. It stops as they do: if the module enters the error state while
/// this runs, the next use of a hash in the module panics. All of it in a frame whose stack is
/// overwritten afterwards: the signature is made from `d` and goes to no one, so neither it nor
/// what verification computes from it is left behind.
#[cfg(feature = "fips")]
fn signs_and_verifies_over<C: ECDSACurve, H: ECDSAHash, T: ECDSAHash>(
    sk: &ECDSAPrivateKey<C, H>,
    pk: &ECDSAPublicKey<C, H>,
    msg: &[u8],
) -> bool {
    const { check_hash_fits::<C, T>() };
    in_wiped_frame_scaled::<C::Limbs, PCT_STACK_PER_LIMB, PCT_STACK_FIXED, _>(|| {
        let token = bouncycastle_core::hazmat::finish_token();
        let mut hash = T::default();
        hash.do_update(msg);
        let h = finish_hash(&mut hash, &token);
        let h = &h[..T::OUTPUT_LEN];
        let k = rfc6979::generate_k::<C, T>(sk.scalar(), h);
        let Some(sig) = sign_with_k::<C>(sk.scalar(), &e_from_hash::<C>(h), &k) else {
            return false;
        };
        let mut hash = T::default();
        hash.do_update(msg);
        verify_final::<C, T>(&mut hash, &token, &pk.with_hash::<T>(), sig.as_ref()).is_ok()
    })
}

/// FIPS 186-5 Section 6.4.1 steps 4-12, given `k` already generated (step 3) by one of Appendix
/// A.3's methods. Returns `None` for step 11's `r = 0` or `s = 0` case; each caller acts on it
/// as step 11 directs for its way of generating `k`.
fn sign_with_k<C: ECDSACurve>(
    d: &C::Scalar,
    e: &C::ScalarField,
    k: &C::Scalar,
) -> Option<C::Signature> {
    let mut k_field = C::ScalarField::from_secret(k);
    let mut k_inv = k_field.invert(); // step 4

    let mut r_point = C::multiply_base_point(k); // step 5
    let x_r = r_point.affine_x_of_nonidentity(); // steps 6-7, see the module docs
    let r = C::ScalarField::from_limbs(x_r.to_limbs()); // step 8

    let mut d_field = C::ScalarField::from_secret(d);
    let s = k_inv.mul(&e.add(&r.mul(&d_field))); // step 9

    // step 10: `k_field`, `k_inv` and `d_field` hold `k`, `k^-1` and `d`, and `r_point`'s
    // projective coordinates are a function of `k`'s bits even though its affine `x` is the
    // public `r`. Overwritten here, before step 11's check, so both ways out of the function are
    // covered. `k` itself is a `Secret` and scrubs when it drops; `e`, `r` and `s` are public.
    k_field.zeroize();
    k_inv.zeroize();
    d_field.zeroize();
    r_point.zeroize();

    // step 11: astronomically unlikely (r and s range over about 2^len(n) values each); this is
    // FIPS 186-5's own success/failure branch on the just-computed public output, not a
    // constant-time violation -- see the module docs for the one secret-derived branch avoided.
    if r_or_s_is_zero::<C>(&r, &s) {
        return None;
    }

    // step 12: r || s, each int2octets to the scalar width
    let mut sig = C::Signature::ZEROED;
    let half = C::SCALAR_LEN;
    sig.as_mut()[..half].copy_from_slice(C::be_bytes_from_limbs(&r.to_limbs()).as_ref());
    sig.as_mut()[half..].copy_from_slice(C::be_bytes_from_limbs(&s.to_limbs()).as_ref());
    Some(sig)
}

/// FIPS 186-5 Section 6.4.1 step 3 by Appendix A.3.1: the curve's extra-bits draw from `rng`
/// (at least `N + 64` bits, step 3's `t >= 64`), reduced into `[1, n-1]` by the curve's
/// `reduce_wide_bits_mod_n_minus_1`. The one place the random signer draws `k`. Step 3 asks for
/// a DRBG of "the security strength associated with N" "or more", which is key generation's
/// [`RNG_STRENGTH`](Curve::RNG_STRENGTH): a weaker `rng` is refused, with nothing drawn from it.
fn random_k<C: ECDSACurve>(rng: &mut dyn RNG) -> Result<C::Scalar, SignatureError> {
    if rng.security_strength() < C::RNG_STRENGTH {
        return Err(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm));
    }
    // Raw DRBG output, reduced below into the per-message secret: held in a Secret so it is
    // scrubbed when this function returns rather than left on the stack.
    let mut extra_bits = Secret::<C::ExtraBitsDraw>::new();
    crate::rng_draw::fill_bytes(rng, extra_bits.as_mut()).map_err(SignatureError::RNGError)?;
    Ok(C::reduce_wide_bits_mod_n_minus_1((*extra_bits).as_ref()))
}

/// `e` from the message hash, [`hash_to_limbs`] reduced mod `n` by the scalar field's load.
fn e_from_hash<C: ECDSACurve>(h: &[u8]) -> C::ScalarField {
    C::ScalarField::from_limbs(hash_to_limbs::<C>(h))
}

/// FIPS 186-5 Section 6.4.1 step 11's `r = 0` or `s = 0` check, named so it has something to
/// unit test directly: reaching either branch through `sign_with_k` needs an `r`/`s` value that
/// is astronomically unlikely for any real `k`/`d`/message.
fn r_or_s_is_zero<C: ECDSACurve>(r: &C::ScalarField, s: &C::ScalarField) -> bool {
    *r == C::ScalarField::ZERO || *s == C::ScalarField::ZERO
}

/// The finished message hash, `H::OUTPUT_LEN` bytes of a `MAX_HASH_LEN` buffer.
fn finish_hash<H: ECDSAHash>(hash: &mut H, token: &FinishToken) -> [u8; MAX_HASH_LEN] {
    let mut h = [0u8; MAX_HASH_LEN];
    hash.finish_into(token, &mut h[..H::OUTPUT_LEN]);
    h
}

/// FIPS 186-5 Section 6.4.2 on the finished message hash: step 1's range check, then steps 3-9
/// (step 2 is the hashing the caller has done). Both signer types' `do_verify_final` are this
/// one function, since how `k` was generated does not enter verification.
fn verify_final<C: ECDSACurve, H: ECDSAHash>(
    hash: &mut H,
    token: &FinishToken,
    pk: &ECDSAPublicKey<C, H>,
    sig: &[u8],
) -> Result<(), SignatureError> {
    // Exactly SIG_LEN, not "at least": the raw encoding is two fixed-width integers and nothing
    // else, so trailing bytes make this a different, malformed encoding rather than a valid
    // signature in a roomy buffer. Accepting them would let anyone turn one valid signature into
    // unlimited distinct byte strings that all verify, malleability that breaks any caller
    // treating the signature as an opaque, comparable blob.
    if sig.len() != C::SIG_LEN {
        return Err(SignatureError::LengthError(
            "an ECDSA signature is exactly twice the curve's scalar length",
        ));
    }
    let half = C::SCALAR_LEN;
    let mut r_bytes = C::ScalarBytes::ZEROED;
    r_bytes.as_mut().copy_from_slice(&sig[..half]);
    let mut s_bytes = C::ScalarBytes::ZEROED;
    s_bytes.as_mut().copy_from_slice(&sig[half..]);

    // step 1: r, s in [1, n-1], rejected (not reduced) if out of range.
    let r_limbs = C::limbs_from_be_bytes(&r_bytes);
    let s_limbs = C::limbs_from_be_bytes(&s_bytes);
    if !(C::scalar_in_range(&r_limbs) & C::scalar_in_range(&s_limbs)).to_bool() {
        return Err(SignatureError::SignatureVerificationFailed);
    }
    let r = C::ScalarField::from_limbs(r_limbs);

    let h = finish_hash(hash, token);
    let e = e_from_hash::<C>(&h[..H::OUTPUT_LEN]); // steps 2-3

    // `s` is part of the signature, so its inverse is taken in variable time on the public
    // scalar type; the constant-time `invert` is for the signer's `k`.
    let s_inv = C::PublicScalar::from_limbs(s_limbs).invert_vartime(); // step 4
    let u = e.mul(&s_inv); // step 5
    let v = r.mul(&s_inv);

    let q = C::Point::from_affine(pk.x, pk.y);
    let u_pub = C::PublicScalar::from_limbs(u.to_limbs());
    let v_pub = C::PublicScalar::from_limbs(v.to_limbs());
    let r1_point = C::shamir_multiply(&u_pub, &v_pub, &q); // step 6

    if r1_point.is_infinity().to_bool() {
        return Err(SignatureError::SignatureVerificationFailed);
    }
    let (x_r1, _) =
        r1_point.to_affine().expect("just checked r1_point is not the point at infinity");
    let r1 = C::ScalarField::from_limbs(x_r1.to_limbs()); // steps 7-8

    if r1 == r { Ok(()) } else { Err(SignatureError::SignatureVerificationFailed) } // step 9
}

impl<C, H: ECDSAHash + CollisionResistantHash, const SIG_LEN: usize>
    SigningKey<ECDSA<C, H>, SIG_LEN> for ECDSAPrivateKey<C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    type Signer<'k>
        = ECDSASigner<'k, C, H>
    where
        Self: 'k;

    /// # Errors
    /// [`SignatureError::RNGError`] with [`RNGError::SecurityStrengthInsufficientForAlgorithm`]
    /// if `rng` offers less security strength than the curve's
    /// [`RNG_STRENGTH`](Curve::RNG_STRENGTH), with nothing drawn from it (FIPS 186-5 Appendix
    /// A.3.1 step 3 asks for a DRBG of "the security strength associated with N" "or more"), or
    /// with the RNG's own error if the draw of `k` fails;
    /// `KeyMaterialError::ActingOnZeroizedKey` for a key that was never filled; with the
    /// `fips` feature, `SignatureError::SelfTestNotPassed` if the gate refuses.
    ///
    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn create_signer<'k>(
        &'k self,
        _ctx: (),
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError> {
        self.create_signer_with_hash::<H>(rng)
    }
}

impl<C: ECDSACurve, H: ECDSAHash> ECDSAPrivateKey<C, H> {
    /// The signer of this key under another hash: what
    /// [`with_hash::<H2>()`](ECDSAPrivateKey::with_hash)'s key hands out from
    /// [`SigningKey::create_signer`], borrowing this key and making no copy of it.
    ///
    /// # Errors
    /// As this key's [`SigningKey::create_signer`], the refusal of an RNG weaker than the curve
    /// among them.
    ///
    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    pub fn create_signer_with_hash<'k, H2: ECDSAHash + CollisionResistantHash>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<ECDSASigner<'k, C, H2>, SignatureError> {
        const { check_hash_fits::<C, H2>() };
        // Before `k` is drawn, so that a refused call takes nothing from the RNG.
        require_self_test_passed::<C, H2>()?;
        self.check_filled()?;
        in_wiped_frame_scaled::<C::Limbs, SIGN_STACK_PER_LIMB, SIGN_STACK_FIXED, _>(|| {
            Ok(ECDSASigner { d: self.scalar(), hash: H2::default(), k: random_k::<C>(rng)? })
        })
    }
}

impl<C, H: ECDSAHash + CollisionResistantHash, const SIG_LEN: usize>
    OneShotSigningKey<ECDSA<C, H>, SIG_LEN> for ECDSAPrivateKey<C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: (),
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        // The signer, and `k` in it, is moved on its way to the final: in the wiped frame.
        in_wiped_frame_scaled::<C::Limbs, SIGN_STACK_PER_LIMB, SIGN_STACK_FIXED, _>(|| {
            let signer = SigningKey::<ECDSA<C, H>, SIG_LEN>::create_signer(self, ctx, rng);
            sign_out_with_signer(signer, msg, output)
        })
    }
}

impl<C, H: ECDSAHash + CollisionResistantHash, const SIG_LEN: usize>
    DeterministicSigningKey<ECDSA<C, H>, SIG_LEN> for ECDSAPrivateKey<C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    type Signer<'k>
        = ECDetDSASigner<'k, C, H>
    where
        Self: 'k;

    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn create_signer_deterministic<'k>(
        &'k self,
        _ctx: (),
    ) -> Result<Self::Signer<'k>, SignatureError> {
        const { check_hash_fits::<C, H>() };
        require_self_test_passed::<C, H>()?;
        self.check_filled()?;
        Ok(ECDetDSASigner { sk: self, hash: H::default() })
    }
}

impl<C, H: ECDSAHash + CollisionResistantHash, const SIG_LEN: usize>
    DeterministicOneShotSigningKey<ECDSA<C, H>, SIG_LEN> for ECDSAPrivateKey<C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: (),
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        // No wipe of its own: the signer holds no secret but the borrowed key, and `k` lives only
        // in the final's wiped frame.
        let signer =
            DeterministicSigningKey::<ECDSA<C, H>, SIG_LEN>::create_signer_deterministic(self, ctx);
        sign_out_with_signer(signer, msg, output)
    }
}

impl<C, H: ECDSAHash, const SIG_LEN: usize> VerifyingKey<ECDSA<C, H>, SIG_LEN>
    for ECDSAPublicKey<C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    type Verifier<'k>
        = ECDSAVerifier<'k, C, H>
    where
        Self: 'k;

    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn create_verifier<'k>(&'k self, _ctx: ()) -> Result<Self::Verifier<'k>, SignatureError> {
        const { check_hash_fits::<C, H>() };
        require_self_test_passed::<C, H>()?;
        Ok(ECDSAVerifier { pk: self, hash: H::default() })
    }
}

impl<C, H: ECDSAHash, const SIG_LEN: usize> OneShotVerifyingKey<ECDSA<C, H>, SIG_LEN>
    for ECDSAPublicKey<C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state during the
    /// call; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn verify(&self, msg: &[u8], ctx: (), sig: &[u8]) -> Result<(), SignatureError> {
        let verifier = VerifyingKey::<ECDSA<C, H>, SIG_LEN>::create_verifier(self, ctx)?;
        verify_with_verifier(verifier, msg, sig)
    }
}

impl<C: ECDSACurve, H: ECDSAHash> AlgorithmInfo for ECDSASigner<'_, C, H> {
    fn alg_name(&self) -> &'static str {
        ECDSA::<C, H>::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        ECDSA::<C, H>::MAX_SECURITY_STRENGTH
    }
}

impl<C, H: ECDSAHash, const SIG_LEN: usize> SignatureSigner<SIG_LEN> for ECDSASigner<'_, C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        assert_operational::<C, H>();
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        assert_operational::<C, H>();
        let h = finish_hash(&mut self.hash, token);
        let e = e_from_hash::<C>(&h[..H::OUTPUT_LEN]);
        let sig =
            in_wiped_frame_scaled::<C::Limbs, SIGN_STACK_PER_LIMB, SIGN_STACK_FIXED, _>(|| {
                sign_with_k::<C>(self.d, &e, &self.k)
            });
        // FIPS 186-5 Section 6.4.1 step 11: with a random `k`, `r = 0` or `s = 0` goes back to
        // step 3. `k` was drawn when this signer was created and there is no RNG here to draw
        // another from, so the failure is reported instead; it has probability about 2^-(len(n)-1).
        *output = sig.ok_or(SignatureError::GenericError(
            "ECDSA produced r = 0 or s = 0; create a fresh signer and sign again",
        ))?;
        Ok(SIG_LEN)
    }
}

impl<C: ECDSACurve, H: ECDSAHash> AlgorithmInfo for ECDetDSASigner<'_, C, H> {
    fn alg_name(&self) -> &'static str {
        ECDSA::<C, H>::DETERMINISTIC_ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        ECDSA::<C, H>::MAX_SECURITY_STRENGTH
    }
}

impl<C, H: ECDSAHash, const SIG_LEN: usize> SignatureSigner<SIG_LEN> for ECDetDSASigner<'_, C, H>
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        assert_operational::<C, H>();
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        assert_operational::<C, H>();
        let h = finish_hash(&mut self.hash, token);
        let h = &h[..H::OUTPUT_LEN];
        let sig =
            in_wiped_frame_scaled::<C::Limbs, SIGN_STACK_PER_LIMB, SIGN_STACK_FIXED, _>(|| {
                let k = rfc6979::generate_k::<C, H>(self.sk.scalar(), h); // step 3, Appendix A.3.3
                sign_with_k::<C>(self.sk.scalar(), &e_from_hash::<C>(h), &k)
            });
        // FIPS 186-5 Section 6.4.1 step 11: with a deterministic `k`, `r = 0` or `s = 0` outputs
        // failure.
        *output = sig.ok_or(SignatureError::GenericError(
            "deterministic ECDSA produced r = 0 or s = 0; FIPS 186-5 Section 6.4.1 step 11: output failure",
        ))?;
        Ok(SIG_LEN)
    }
}

impl<C: ECDSACurve, H: ECDSAHash> AlgorithmInfo for ECDSAVerifier<'_, C, H> {
    fn alg_name(&self) -> &'static str {
        ECDSA::<C, H>::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        ECDSA::<C, H>::MAX_SECURITY_STRENGTH
    }
}

impl<C: ECDSACurve, H: ECDSAHash> SignatureVerifier for ECDSAVerifier<'_, C, H> {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        assert_operational::<C, H>();
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        token: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        assert_operational::<C, H>();
        verify_final::<C, H>(&mut self.hash, token, self.pk, sig)
    }
}

// `r_or_s_is_zero` is private and, through `sign_with_k`, only ever reached with an `r`/`s` value
// that is astronomically unlikely for any real input (see its own doc comment), so no realistic
// integration test exercises either disjunct -- the QUALITY_AND_STYLE.md private-function
// exception applies. `hash_to_limbs`'s truncation and extension are reached by the vector suites
// (P-256 under SHA-512, P-521 under SHA-512), so they are not pinned here.
#[cfg(test)]
mod tests {
    use super::*;

    type F = <P256 as Curve>::ScalarField;

    /// The pair-wise consistency test hashes with SHA-256 on a curve whose order has 256 to
    /// 383 bits, SHA-384 from 384 and SHA-512 from 512 (FIPS 186-5 Section 6.1.1).
    #[cfg(feature = "fips")]
    #[test]
    fn the_pairwise_consistency_test_hashes_at_the_strength_of_the_curve() {
        use bouncycastle_core::traits::Algorithm;

        struct Name;
        impl OverPCTHash for Name {
            type Output = &'static str;
            fn over<T: ECDSAHash>(self) -> &'static str {
                T::ALG_NAME
            }
        }
        for (hash, expected) in [
            (over_pct_hash::<P256, _>(Name), SHA256::ALG_NAME),
            (over_pct_hash::<Secp256K1, _>(Name), SHA256::ALG_NAME),
            (over_pct_hash::<Bp256r1, _>(Name), SHA256::ALG_NAME),
            (over_pct_hash::<P384, _>(Name), SHA384::ALG_NAME),
            (over_pct_hash::<Bp384r1, _>(Name), SHA384::ALG_NAME),
            (over_pct_hash::<Bp512r1, _>(Name), SHA512::ALG_NAME),
            (over_pct_hash::<P521, _>(Name), SHA512::ALG_NAME),
        ] {
            assert_eq!(hash, expected);
        }
        assert_ne!(SHA256::ALG_NAME, SHA384::ALG_NAME);
        assert_ne!(SHA384::ALG_NAME, SHA512::ALG_NAME);
    }

    #[test]
    fn r_or_s_is_zero_requires_only_one_to_be_zero() {
        let zero = F::ZERO;
        let one = F::ONE;
        assert!(!r_or_s_is_zero::<P256>(&one, &one));
        assert!(r_or_s_is_zero::<P256>(&zero, &one));
        assert!(r_or_s_is_zero::<P256>(&one, &zero));
        assert!(r_or_s_is_zero::<P256>(&zero, &zero));
    }
}
