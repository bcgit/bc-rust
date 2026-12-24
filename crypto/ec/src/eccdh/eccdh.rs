//! The ECC CDH primitive and its roles; the docs are on [`ECCDH`].

use crate::curve::{AGREE_STACK_FIXED, AGREE_STACK_PER_LIMB, Curve, FieldElement, JacobianPoint};
use crate::eccdh::kdf::{KDFPairing, PairedKDF, derive};
use crate::eccdh::keys::{ECCDHPrivateKey, ECCDHPublicKey};
use crate::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_core::agreement_key::{AgreementKey, KeyAgreementAlgorithm};
use bouncycastle_core::errors::{KeyAgreementError, KeyMaterialError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kdf_params::{KDFDescription, KDFParams};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, KeyAgreement};
use bouncycastle_digest::concatkdf::{ConcatKDF, ConcatKDFParams};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::x963kdf::{X963KDF, X963KDFParams};
use bouncycastle_utils::const_str::ConstStr;
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::marker::PhantomData;

/// With the `fips` feature, the gate of every ECC CDH service (key generation, the public key,
/// and creating an agreement, raw or with a KDF): on a curve in the module (see
/// `self_test::gated`), `Ok` once the ECC CDH self-test has passed, after running it if it has
/// not run; on secp256k1 and the SM2 curve, which have no self-test, the module-wide gate.
/// Everything is admitted without the feature.
// `C` chooses the gate, which only the `fips` feature has.
#[cfg_attr(not(feature = "fips"), allow(clippy::extra_unused_type_parameters))]
pub(in crate::eccdh) fn require_self_test_passed<C: Curve>() -> Result<(), KeyAgreementError> {
    #[cfg(feature = "fips")]
    if crate::eccdh::self_test::gated::<C>() {
        return crate::eccdh::self_test::require_passed();
    }
    crate::service_gate::admit_agreement()
}

/// With the `fips` feature, the check an ECC CDH worker or private key makes before it gives out
/// a shared secret or the key's encoding, so that one that exists when the module enters the
/// error state stops: the ECC CDH check on a curve in the module, the module-wide one on
/// secp256k1 and the SM2 curve.
///
/// # Panics
/// With the `fips` feature, in the FIPS 140-3 error state.
#[inline(always)]
pub(in crate::eccdh) fn assert_operational<C: Curve>() {
    #[cfg(feature = "fips")]
    if crate::eccdh::self_test::gated::<C>() {
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::ECC_CDH,
        );
        return;
    }
    crate::service_gate::assert_operational(ECCDH::<C>::ALG_NAME);
}

/// [`require_self_test_passed`] for a call that returns no `Result` (the DHKEM's `pk`).
///
/// # Panics
/// With the `fips` feature, on a curve in the module, unless the ECC CDH self-test, which this
/// runs if it has not run, has passed: in the error state naming the algorithm whose failure
/// entered it, and in a validated build with no start-up call yet, that call.
#[cfg_attr(not(feature = "fips"), allow(clippy::extra_unused_type_parameters))]
pub(in crate::eccdh) fn assert_self_test_passed<C: Curve>() {
    if let Err(e) = require_self_test_passed::<C>() {
        #[cfg(feature = "fips")]
        {
            // A refusal with `SelfTestNotPassed(Failed)` is the error state's: this names the
            // algorithm whose failure entered it.
            bouncycastle_core::fips::assert_operational(
                bouncycastle_core::fips::SelfTestedAlgorithm::ECC_CDH,
            );
            // One with `NotRun` is a validated build's, before its start-up call.
            if let Some(help) = bouncycastle_digest::integrity::start_up_help() {
                panic!("ECC CDH cannot be used: {help}");
            }
        }
        panic!("ECC CDH cannot be used: {e}");
    }
}

/// ECC CDH over the curve `C`: the algorithm an [`ECCDHPrivateKey<C>`] runs when made into a
/// worker from `RawSharedSecret`. Every curve here has cofactor 1 (see the module docs), so `Z` is the same
/// value plain ECDH gives; what the name says is that the peer key was fully validated and the
/// identity checked, as Section 5.7.1.2 asks. Named `ECC-CDH-<curve>`, at the curve's strength.
/// The shared secret `Z` is `C::FE_LEN` bytes, Appendix C.2's field-element-to-byte-string
/// conversion of `x_P`.
///
/// # The roles
///
/// The ECC CDH primitive (SP 800-56A Rev. 3 Section 5.7.1.2) over any [`Curve`], on the
/// key-agreement roles of [`bouncycastle_core::agreement_key`]: the marker [`ECCDH<C>`], the
/// worker a private key hands out, the role impl over `RawSharedSecret`, and the same keys under the ANSI
/// X9.63 KDF ([`ECCDH_X963KDF`]) and the NIST concatenation KDF ([`ECCDH_ConcatKDF`]) over the
/// hash matched to the curve's strength ([`MatchedHash`]), and on P-256 under HKDF-SHA256
/// ([`ECCDH_HKDF_SHA256`]), the two-step key-derivation method of SP 800-56C Rev. 2 Section 5.1.
/// The KDF type on the parameters selects the algorithm at the call; the pairing trait is
/// [`KDFPairing`](crate::eccdh::KDFPairing).
pub struct ECCDH<C: Curve>(PhantomData<C>);

impl<C: Curve> ECCDH<C> {
    const NAME: ConstStr<40> = ConstStr::concat(&["ECC-CDH-", C::NAME]);
}

impl<C: Curve> Algorithm for ECCDH<C> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    /// SP 800-57 Part 1 Rev. 5 Table 2, from the order's bit length.
    const MAX_SECURITY_STRENGTH: SecurityStrength = C::STRENGTH;
}

impl<C: Curve> KeyAgreementAlgorithm for ECCDH<C> {}

/// The worker [`AgreementKey::create_agreement`] hands out: the own key, borrowed. Reusable
/// against any number of peers, as a static key is in SP 800-56A Rev. 3 Section 6.2's schemes.
///
/// # Panics
/// With the `fips` feature, on a curve in the module, `agree_out` once the module is in the FIPS
/// 140-3 error state, with the output buffer zeroized; see
/// [the `fips` feature](crate::eccdh#the-fips-feature).
pub struct ECCDHAgreement<'k, C: Curve> {
    sk: &'k ECCDHPrivateKey<C>,
}

impl<C: Curve> Algorithm for ECCDHAgreement<'_, C> {
    const ALG_NAME: &'static str = ECCDH::<C>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = ECCDH::<C>::MAX_SECURITY_STRENGTH;
}

/// SP 800-56A Rev. 3 Section 5.7.1.2, the ECC CDH primitive, with `d` this worker's key and `Q`
/// the peer's: `Z` into `ss`, zeroized first, typed [`KeyType::SharedSecret`] at the curve's
/// strength, keying material for a KDF (Section 5.8), which nothing else accepts as a key. Into
/// the caller's buffer rather than returned, so that no copy of `Z` is staged in a return slot.
pub(in crate::eccdh) fn agree_out<C, const SS_LEN: usize>(
    sk: &ECCDHPrivateKey<C>,
    peer_pk: &ECCDHPublicKey<C>,
    ss: &mut KeyMaterial<SS_LEN>,
) -> Result<(), KeyAgreementError>
where
    C: Curve<FeBytes = [u8; SS_LEN]>,
{
    ss.zeroize();
    // With the `fips` feature, a worker that exists when the module enters the error state
    // stops here, with `ss` zeroized. A panic, as the other algorithms' workers refuse, so that
    // a worker stops the same way whichever call comes next.
    assert_operational::<C>();
    // In a frame whose stack is overwritten afterwards: the multiplier's intermediates depend on
    // d and on P. Z leaves it only in the caller's buffer.
    in_wiped_frame_scaled::<C::Limbs, AGREE_STACK_PER_LIMB, AGREE_STACK_FIXED, _>(|| {
        // 1. Compute the point P = h d_A Q_B. The cofactor h is 1 (the module docs), so this is
        //    [d]Q, in constant time in d; Q passed full validation when the key was decoded.
        let q = C::Point::from_affine(peer_pk.x, peer_pk.y);
        let mut p = C::multiply_point(sk.scalar(), &q);
        z_from_product::<C, SS_LEN>(&mut p, ss)
    })
}

/// Steps 2 to 4 of SP 800-56A Rev. 3 Section 5.7.1.2 over the product `P`: `Z`, the
/// x-coordinate of `P` as a byte string, into `out`, with `P` and the intermediates destroyed.
/// `P = O` is refused, with `out` left zeroized. Shared by the agreement, which types `Z` as a
/// shared secret, and by the DHKEM, whose KDF takes the bytes.
pub(in crate::eccdh) fn z_bytes_from_product<C, const SS_LEN: usize>(
    p: &mut C::Point,
    out: &mut Secret<[u8; SS_LEN]>,
) -> Result<(), KeyAgreementError>
where
    C: Curve<FeBytes = [u8; SS_LEN]>,
{
    // 2. If P = O, destroy all intermediate values ... and output an error indicator. [d]Q is
    //    the identity only for a Q of order dividing d, which a validated point of prime order n
    //    never is; the test is kept, on a condition no valid input reaches, and acted on after
    //    the zeroizing below so that the error path destroys the intermediates too.
    let p_is_infinity = p.is_infinity();

    // 3. Set z = x_P and convert z to Z (Appendix C.2, the field-element-to-byte-string
    //    conversion: big-endian, SS_LEN bytes, which is SEC 1's form). The affine x is computed
    //    without `to_affine`'s identity branch, since P came from the secret d; the limbs and
    //    the bytes are held in `Secret`s, scrubbed on return.
    let mut z = p.affine_x_of_nonidentity();
    let mut z_limbs = Secret::<C::Limbs>::new();
    z.to_limbs_into(&mut z_limbs);
    C::fe_be_bytes_from_limbs_into(&z_limbs, out);

    // 4. Destroy the results of all intermediate calculations (including P and z): those this
    //    function holds; the arithmetic's own intermediates are `bouncycastle_ec`'s.
    p.zeroize();
    z.zeroize();
    if p_is_infinity.to_bool() {
        out.zeroize();
        return Err(KeyAgreementError::AgreementFailed);
    }
    Ok(())
}

/// Steps 2 to 5 of Section 5.7.1.2 from `P = [d]Q`, which is destroyed here, into `ss`,
/// zeroized first and left so on the error path. Apart from the multiplication so that step 2's
/// identity path, which no validated key reaches, has a test.
#[allow(non_snake_case)] // `z` and `Z` are Section 5.7.1.2's names for x_P and its byte string
fn z_from_product<C, const SS_LEN: usize>(
    p: &mut C::Point,
    ss: &mut KeyMaterial<SS_LEN>,
) -> Result<(), KeyAgreementError>
where
    C: Curve<FeBytes = [u8; SS_LEN]>,
{
    ss.zeroize();
    let mut Z = Secret::<[u8; SS_LEN]>::new();
    z_bytes_from_product::<C, SS_LEN>(p, &mut Z)?;

    // 5. Output Z into the caller's buffer, typed so that a KDF credits it and nothing else
    //    accepts it as a key, at the curve's strength rather than the length-derived default. An
    //    all-zero Z (x_P = 0, a valid field element) is typed Zeroized by the buffer, which says
    //    so through its courtesy error, and takes no strength; that is not an error. The buffer
    //    skips that zero test while the caller's hazardous window is open, so an open buffer
    //    gets an all-zero Z typed SharedSecret: closing the window is the caller's side of it.
    //    Neither error below is reachable (the buffer is SS_LEN bytes and SharedSecret takes a
    //    strength), but each leaves the buffer zeroized, as the doc above says.
    match ss.set_bytes_as_type(&*Z, KeyType::SharedSecret) {
        Ok(()) | Err(KeyMaterialError::ActingOnZeroizedKey) => {}
        Err(e) => {
            ss.zeroize();
            return Err(e.into());
        }
    }
    if ss.key_type() == KeyType::SharedSecret
        && let Err(e) = do_hazardous_operations(ss, |ss| ss.set_security_strength(C::STRENGTH))
    {
        ss.zeroize();
        return Err(e.into());
    }
    Ok(())
}

impl<C, const SS_LEN: usize> KeyAgreement<ECCDHPublicKey<C>, SS_LEN> for ECCDHAgreement<'_, C>
where
    C: Curve<FeBytes = [u8; SS_LEN]>,
{
    fn agree_out(
        &self,
        peer_pk: &ECCDHPublicKey<C>,
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KeyAgreementError> {
        agree_out::<C, SS_LEN>(self.sk, peer_pk, ss)?;
        Ok(SS_LEN)
    }
}

impl<C, const SS_LEN: usize> AgreementKey<RawSharedSecret, SS_LEN> for ECCDHPrivateKey<C>
where
    C: Curve<FeBytes = [u8; SS_LEN]>,
{
    type Algorithm = ECCDH<C>;
    type PublicKey = ECCDHPublicKey<C>;
    type Agreement<'k>
        = ECCDHAgreement<'k, C>
    where
        Self: 'k;

    /// The raw primitive takes nothing beyond the key, so this fails only for a key that was
    /// never filled ([`KeyMaterialError::ActingOnZeroizedKey`]), and with the `fips` feature, on
    /// a curve in the module, with `KeyAgreementError::SelfTestNotPassed` unless the ECC CDH
    /// self-test, which this runs if it has not run, has passed.
    fn create_agreement<'k>(
        &'k self,
        _params: RawSharedSecret,
    ) -> Result<Self::Agreement<'k>, KeyAgreementError> {
        require_self_test_passed::<C>()?;
        self.check_filled()?;
        Ok(ECCDHAgreement { sk: self })
    }
}

/*** The same keys under a KDF: the pairings, and one role impl over them ***/

/// The hash a curve's X9.63 and concatenation KDF pairings run over: the SHA-2 at the curve's
/// strength (SHA-256 for the 256-bit curves, SHA-384 for the 384-bit ones, SHA-512 for P-521
/// and brainpoolP512r1), which is what the library pairs; a KDF over another hash is reached
/// by hand from the raw `Z`.
pub trait MatchedHash: Curve {
    /// The hash.
    type Hash: X963KDFParams + ConcatKDFParams;
}

impl MatchedHash for P256 {
    type Hash = SHA256;
}
impl MatchedHash for P384 {
    type Hash = SHA384;
}
impl MatchedHash for P521 {
    type Hash = SHA512;
}
impl MatchedHash for Secp256K1 {
    type Hash = SHA256;
}
impl MatchedHash for Bp256r1 {
    type Hash = SHA256;
}
impl MatchedHash for Bp384r1 {
    type Hash = SHA384;
}
impl MatchedHash for Bp512r1 {
    type Hash = SHA512;
}

/// ECC CDH over `C` with the shared secret derived through HKDF-SHA256: the algorithm an
/// [`ECCDHPrivateKey<C>`] runs when made into a worker from
/// `KDFParams<'p, HKDFDescription<'s, SHA256>, LEN>`. The key is HKDF-SHA256(salt, Z, info) over
/// the primitive's `Z`, the salt the description's, of
/// the length the parameters name, at the curve's strength, which HKDF-SHA256 caps at 128 bits;
/// paired on P-256, whose strength that is. Named `ECC-CDH-<curve>-HKDF-SHA256`.
#[allow(non_camel_case_types)]
pub struct ECCDH_HKDF_SHA256<C: Curve>(PhantomData<C>);

impl<C: Curve> ECCDH_HKDF_SHA256<C> {
    const NAME: ConstStr<48> = ConstStr::concat(&["ECC-CDH-", C::NAME, "-HKDF-SHA256"]);
}

impl<C: Curve> Algorithm for ECCDH_HKDF_SHA256<C> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength = C::STRENGTH;
}

impl<C: Curve> KeyAgreementAlgorithm for ECCDH_HKDF_SHA256<C> {}

impl<const SS_LEN: usize> KDFPairing<HKDFDescription<'_, SHA256>, SS_LEN> for ECCDH<P256> {
    type Algorithm = ECCDH_HKDF_SHA256<P256>;
}

/// ECC CDH over `C` with the keying data derived through the ANSI X9.63 KDF over `H` (SEC 1 v2
/// Sections 3.6.1 and 6.1): the algorithm an [`ECCDHPrivateKey<C>`] runs when made into a worker
/// from `KDFParams<'p, X963KDF<H>, LEN>`, `H` the curve's [`MatchedHash`]. The key is
/// `KDF(Z, SharedInfo)` with `keydatalen` the parameters' length, at the curve's strength. Named
/// `ECC-CDH-<curve>-X963KDF-<hash>`.
#[allow(non_camel_case_types)]
pub struct ECCDH_X963KDF<C: Curve, H: X963KDFParams>(PhantomData<(C, H)>);

impl<C: Curve, H: X963KDFParams> ECCDH_X963KDF<C, H> {
    const NAME: ConstStr<48> = ConstStr::concat(&["ECC-CDH-", C::NAME, "-", H::X963KDF_ALG_NAME]);
}

impl<C: Curve, H: X963KDFParams> Algorithm for ECCDH_X963KDF<C, H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength = C::STRENGTH;
}

impl<C: Curve, H: X963KDFParams> KeyAgreementAlgorithm for ECCDH_X963KDF<C, H> {}

impl<C: MatchedHash, const SS_LEN: usize> KDFPairing<X963KDF<C::Hash>, SS_LEN> for ECCDH<C> {
    type Algorithm = ECCDH_X963KDF<C, C::Hash>;
}

/// ECC CDH over `C` with the keying material derived through the NIST concatenation KDF over
/// `H` (SP 800-56C Rev. 2 Section 4.1, Option 1, as SP 800-56A Rev. 3 Section 5.8 calls for):
/// the algorithm an [`ECCDHPrivateKey<C>`] runs when made into a worker from
/// `KDFParams<'p, ConcatKDF<H>, LEN>`, `H` the curve's [`MatchedHash`]. The key is
/// `KDM(Z, OtherInput)` with `FixedInfo` the parameters' fixed info and `L` their length, at the
/// curve's strength. Named `ECC-CDH-<curve>-ConcatKDF-<hash>`.
#[allow(non_camel_case_types)]
pub struct ECCDH_ConcatKDF<C: Curve, H: ConcatKDFParams>(PhantomData<(C, H)>);

impl<C: Curve, H: ConcatKDFParams> ECCDH_ConcatKDF<C, H> {
    const NAME: ConstStr<48> =
        ConstStr::concat(&["ECC-CDH-", C::NAME, "-", H::CONCAT_KDF_ALG_NAME]);
}

impl<C: Curve, H: ConcatKDFParams> Algorithm for ECCDH_ConcatKDF<C, H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength = C::STRENGTH;
}

impl<C: Curve, H: ConcatKDFParams> KeyAgreementAlgorithm for ECCDH_ConcatKDF<C, H> {}

impl<C: MatchedHash, const SS_LEN: usize> KDFPairing<ConcatKDF<C::Hash>, SS_LEN> for ECCDH<C> {
    type Algorithm = ECCDH_ConcatKDF<C, C::Hash>;
}

/// The worker [`AgreementKey::create_agreement`] hands out over [`KDFParams`]: the own key and
/// the KDF's parameters, borrowed separately. Reusable against any number of peers.
///
/// # Panics
/// With the `fips` feature, on a curve in the module, `agree_out` once the module is in the FIPS
/// 140-3 error state, with the output buffer zeroized; see
/// [the `fips` feature](crate::eccdh#the-fips-feature).
pub struct ECCDHKDFAgreement<
    'k,
    'p,
    C: Curve,
    D: KDFDescription + PairedKDF + ?Sized,
    const SS_LEN: usize,
> {
    sk: &'k ECCDHPrivateKey<C>,
    params: KDFParams<'p, D, SS_LEN>,
}

impl<C: Curve, D: KDFDescription + PairedKDF + ?Sized, const SS_LEN: usize> Algorithm
    for ECCDHKDFAgreement<'_, '_, C, D, SS_LEN>
where
    ECCDH<C>: KDFPairing<D, SS_LEN>,
{
    const ALG_NAME: &'static str = <ECCDH<C> as KDFPairing<D, SS_LEN>>::Algorithm::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        <ECCDH<C> as KDFPairing<D, SS_LEN>>::Algorithm::MAX_SECURITY_STRENGTH;
}

impl<C, D: KDFDescription + PairedKDF + ?Sized, const Z_LEN: usize, const SS_LEN: usize>
    KeyAgreement<ECCDHPublicKey<C>, SS_LEN> for ECCDHKDFAgreement<'_, '_, C, D, SS_LEN>
where
    C: Curve<FeBytes = [u8; Z_LEN]>,
    ECCDH<C>: KDFPairing<D, SS_LEN>,
{
    /// `Z` from the primitive, then the KDF into the caller's buffer (SP 800-56A Rev. 3 Section
    /// 5.8; SEC 1 Section 6.1's steps for the X9.63 KDF): `Z` is typed `SharedSecret`, which the
    /// KDF credits; this module's frames hold it in one local, wiped when it drops.
    fn agree_out(
        &self,
        peer_pk: &ECCDHPublicKey<C>,
        ss: &mut KeyMaterial<SS_LEN>,
    ) -> Result<usize, KeyAgreementError> {
        ss.zeroize();
        // Z lives in this local, zeroized when it drops, and is written into it rather than
        // returned, so this module stages no copy of it on the way to the KDF. The copy the KDF's
        // hash leaves when it finalises by value is the module docs' subject, not this frame's.
        let mut z = KeyMaterial::<Z_LEN>::new();
        agree_out::<C, Z_LEN>(self.sk, peer_pk, &mut z)?;
        derive(self.params, &z, ss)?;
        Ok(SS_LEN)
    }
}

impl<'p, C, D: KDFDescription + PairedKDF + ?Sized, const Z_LEN: usize, const SS_LEN: usize>
    AgreementKey<KDFParams<'p, D, SS_LEN>, SS_LEN> for ECCDHPrivateKey<C>
where
    C: Curve<FeBytes = [u8; Z_LEN]>,
    ECCDH<C>: KDFPairing<D, SS_LEN>,
{
    type Algorithm = <ECCDH<C> as KDFPairing<D, SS_LEN>>::Algorithm;
    type PublicKey = ECCDHPublicKey<C>;
    type Agreement<'k>
        = ECCDHKDFAgreement<'k, 'p, C, D, SS_LEN>
    where
        Self: 'k;

    /// Fails only for a key that was never filled ([`KeyMaterialError::ActingOnZeroizedKey`]):
    /// the KDF validated what it was made from when it was made. With the `fips` feature, on a
    /// curve in the module, also with `KeyAgreementError::SelfTestNotPassed` unless the ECC CDH
    /// self-test, which this runs if it has not run, has passed; the KDF's own self-test gates
    /// each derivation.
    fn create_agreement<'k>(
        &'k self,
        params: KDFParams<'p, D, SS_LEN>,
    ) -> Result<Self::Agreement<'k>, KeyAgreementError> {
        require_self_test_passed::<C>()?;
        self.check_filled()?;
        Ok(ECCDHKDFAgreement { sk: self, params })
    }
}

// Section 5.7.1.2 step 2's identity check is on a condition no validated peer key and in-range d
// can reach ([d]Q = O needs a Q of order dividing d, and every point here has prime order n), so
// no integration test can drive it; it is pinned here on the product directly, on P-256.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::hazmat::p256_domain::{G_X_LIMBS, G_Y_LIMBS};

    type Fe = <P256 as Curve>::Fe;
    type Point = <P256 as Curve>::Point;
    const SS_LEN: usize = P256::FE_LEN;

    #[test]
    fn the_identity_product_is_an_error_and_leaves_the_buffer_zeroized() {
        let mut o = Point::INFINITY;
        let mut ss =
            KeyMaterial::<SS_LEN>::from_bytes_as_type(&[0xFF; SS_LEN], KeyType::Seed).unwrap();
        assert!(matches!(
            z_from_product::<P256, SS_LEN>(&mut o, &mut ss),
            Err(KeyAgreementError::AgreementFailed)
        ));
        assert_eq!(ss.key_type(), KeyType::Zeroized);
        assert_eq!(ss.key_len(), 0);
    }

    /// Step 5's typing on a real product (G, so Z is G's x), and step 4's destruction of P, which
    /// no integration test can see.
    /// The DHKEM's half of the same: `z_bytes_from_product` leaves its buffer zeroized when the
    /// product is the identity, as `DHKEMParams::dh_into` promises.
    #[test]
    fn the_identity_product_leaves_the_dh_buffer_zeroized() {
        let mut o = Point::INFINITY;
        let mut out = Secret::<[u8; SS_LEN]>::new();
        *out = [0xA5; SS_LEN];
        assert_eq!(
            z_bytes_from_product::<P256, SS_LEN>(&mut o, &mut out),
            Err(KeyAgreementError::AgreementFailed)
        );
        assert_eq!(*out, [0u8; SS_LEN]);
    }

    #[test]
    fn a_real_product_types_z_at_the_curve_strength_and_zeroizes_the_point() {
        let mut p = Point::from_affine(Fe::from_limbs(G_X_LIMBS), Fe::from_limbs(G_Y_LIMBS));
        let mut ss =
            KeyMaterial::<SS_LEN>::from_bytes_as_type(&[0xFF; SS_LEN], KeyType::Seed).unwrap();
        assert_eq!(z_from_product::<P256, SS_LEN>(&mut p, &mut ss), Ok(()));
        assert_eq!(ss.key_type(), KeyType::SharedSecret);
        assert_eq!(ss.security_strength(), ECCDH::<P256>::MAX_SECURITY_STRENGTH);
        assert_eq!(ss.ref_to_bytes(), &P256::fe_be_bytes_from_limbs(&G_X_LIMBS)[..]);
        assert_eq!([p.x().to_limbs(), p.y().to_limbs(), p.z().to_limbs()], [[0u64; 4]; 3]);
    }
}
