//! ECC CDH key types over any [`Curve`], and key-pair generation (SP 800-56A Rev. 3 Sections
//! 5.6.1.2.1, 5.6.2.1.2 and 5.6.2.3.3).

use crate::PointFormat;
use crate::curve::{
    Curve, DECODE_STACK_FIXED, DECODE_STACK_PER_LIMB, ENCODE_STACK_FIXED, ENCODE_STACK_PER_LIMB,
    KEYGEN_STACK_FIXED, KEYGEN_STACK_PER_LIMB, SecretScalar, keygen_scalar_into,
    private_key_from_be_bytes, public_point_wiped, scalar_is_filled, zero_scalar,
};
use crate::eccdh::eccdh::require_self_test_passed;
use bouncycastle_core::errors::{KeyAgreementError, KeyDecodingError, KeyMaterialError};
use bouncycastle_core::key_id::fmt_private_key;
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey, RNG};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::fmt;
use core::fmt::{Debug, Display, Formatter};

/// An ECC CDH private key: `d` in `[1, n-1]` (SP 800-56A Rev. 3 Section 5.6.2.1.2), held in
/// [`bouncycastle_utils::secret::Secret`] via the curve's scalar type. A key-establishment key:
/// never also a signing key (Section 5.6.3.2 item 5), which is why this is not the ECDSA type.
/// Encoded as SEC 1 Section 2.3.7's integer-to-octet-string of `d`, `C::SCALAR_LEN` bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ECCDHPrivateKey<C: Curve>(C::Scalar);

/// The key's type and the identifier of its public key
/// ([`bouncycastle_core::key_id::public_key_id`] of the SEC 1 uncompressed encoding), which is
/// computed for it; nothing of the private key.
impl<C: Curve> Debug for ECCDHPrivateKey<C> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let encoded = self.pub_key_ungated().ok().map(|pk| C::encode_uncompressed(&pk.x, &pk.y));
        let public: Option<&[u8]> = encoded.as_ref().map(|e| e.as_ref());
        fmt_private_key(f, format_args!("ECCDHPrivateKey<{}>", C::NAME), public)
    }
}

impl<C: Curve> ECCDHPrivateKey<C> {
    /// The key `ECCDHPrivateKey::generate_out` writes into, so that `d` is reduced where it will live and never
    /// moved: `d = 0`, which is not a key. Until `keygen_out` fills it, it has no public key and
    /// makes no agreement and no decapsulator ([`KeyMaterialError::ActingOnZeroizedKey`]), and
    /// it is equal to no key that was generated or decoded.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, the encoding methods having no error to give: it
    /// is all zero, which decodes as no key. Do not store or send the encoding of a key whose
    /// generation failed.
    pub fn zeroized() -> Self {
        Self(zero_scalar::<C>())
    }

    /// Whether the key has been generated or decoded, which `d != 0` says.
    pub(in crate::eccdh) fn is_filled(&self) -> bool {
        scalar_is_filled::<C>(&self.0)
    }

    /// Refuses a key that was never generated or decoded.
    pub(in crate::eccdh) fn check_filled(&self) -> Result<(), KeyMaterialError> {
        if self.is_filled() { Ok(()) } else { Err(KeyMaterialError::ActingOnZeroizedKey) }
    }

    /// Recomputes the public key `Q = [d]G`, with the fixed-base multiplier `keygen` uses: SP
    /// 800-56A Rev. 3 Section 5.6.2.1.4's pair-wise consistency check compares it with the
    /// public key held.
    ///
    /// # Errors
    /// * [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled.
    /// * With the `fips` feature, `KeyAgreementError::SelfTestNotPassed` if the ECC CDH
    ///   self-test, which this runs if it has not run, has not passed, or the module is in the
    ///   error state.
    pub fn pub_key(&self) -> Result<ECCDHPublicKey<C>, KeyAgreementError> {
        require_self_test_passed::<C>()?;
        self.pub_key_ungated()
    }

    /// [`pub_key`](Self::pub_key) without the gate: for `Debug`, which identifies a key whatever
    /// the module's state, and for the pair-wise consistency test.
    pub(in crate::eccdh) fn pub_key_ungated(&self) -> Result<ECCDHPublicKey<C>, KeyAgreementError> {
        self.check_filled()?;
        let (x, y) = public_point_wiped::<C>(&self.0);
        Ok(ECCDHPublicKey::at(x, y))
    }

    /// The wrapped scalar, for this module's own agreement to compute with.
    pub(in crate::eccdh) fn scalar(&self) -> &C::Scalar {
        &self.0
    }

    /// The key over a scalar already known to be in `[1, n-1]`.
    pub(in crate::eccdh) fn from_scalar(d: C::Scalar) -> Self {
        Self(d)
    }
}

impl<C: Curve> KeyPairGenerator for ECCDHPrivateKey<C> {
    type PublicKey = ECCDHPublicKey<C>;
    type Error = KeyAgreementError;

    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state while the new
    /// pair's consistency test runs; see [the `fips` feature](crate::eccdh#the-fips-feature).
    // The by-value form has its own frame and wipe; the provided one would leave the key's
    // copies where `generate_out` and `pub_key` put them.
    fn generate(rng: &mut dyn RNG) -> Result<(ECCDHPublicKey<C>, Self), KeyAgreementError> {
        keygen(rng)
    }

    fn zeroized() -> Self {
        Self::zeroized()
    }

    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state while the new
    /// pair's consistency test runs; see [the `fips` feature](crate::eccdh#the-fips-feature).
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), KeyAgreementError> {
        keygen_out(rng, sk)
    }

    fn pub_key(&self) -> Result<ECCDHPublicKey<C>, KeyAgreementError> {
        self.pub_key()
    }
}

/// With the `fips` feature, the gate an ECC CDH private key passes before it is written out: the
/// module-wide one on every curve, and not the ECC CDH self-test, which decoding the key did not
/// wait for either. A refusal names ECC CDH on a curve in the module and the algorithm's own name
/// on secp256k1 and the SM2 curve.
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
fn assert_encodable<C: Curve>() {
    #[cfg(feature = "fips")]
    if crate::eccdh::self_test::gated::<C>() {
        return crate::service_gate::require("ECC CDH");
    }
    crate::service_gate::require(
        <crate::eccdh::ECCDH<C> as bouncycastle_core::traits::Algorithm>::ALG_NAME,
    );
}

impl<C, const SK_LEN: usize> PrivateKey<SK_LEN> for ECCDHPrivateKey<C>
where
    C: Curve<ScalarBytes = [u8; SK_LEN]>,
{
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](crate::eccdh#the-fips-feature).
    // As the ECDSA key's: `encode` converts in a wiped frame and its array is written to the
    // caller's slot; `encode_out` writes straight into `out`.
    fn encode(&self) -> [u8; SK_LEN] {
        assert_encodable::<C>();
        in_wiped_frame_scaled::<C::Limbs, ENCODE_STACK_PER_LIMB, ENCODE_STACK_FIXED, _>(|| {
            self.0.to_be_bytes()
        })
    }

    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](crate::eccdh#the-fips-feature).
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        assert_encodable::<C>();
        in_wiped_frame_scaled::<C::Limbs, ENCODE_STACK_PER_LIMB, ENCODE_STACK_FIXED, _>(|| {
            self.0.to_be_bytes_into(out)
        });
        SK_LEN
    }

    /// `d` must be in `[1, n-1]` (SP 800-56A Rev. 3 Section 5.6.2.1.2), checked on the raw
    /// big-endian value before any reduction, so that `d = n + 1` is refused rather than loaded
    /// as `d = 1`. The check and the load stage the candidate in a `Secret`, wipe the scalar it
    /// is reduced into, and reveal only whether the key loaded.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let bytes: &[u8; SK_LEN] = bytes
            .try_into()
            .map_err(|_| KeyDecodingError("an ECC CDH private key is the curve's scalar length"))?;
        // The key is built in the wiped frame, `Result` and all: the temporaries of the
        // conversion would otherwise hold a copy of `d` in this frame.
        in_wiped_frame_scaled::<C::Limbs, DECODE_STACK_PER_LIMB, DECODE_STACK_FIXED, _>(|| {
            private_key_from_be_bytes::<C, _>(
                bytes,
                |d| Ok(Self(d.clone())),
                || Err(KeyDecodingError("ECC CDH private key must be in [1, n-1]")),
            )
        })
    }
}

/// An ECC CDH public key: `Q = [d]G`, stored as affine coordinates. A key that exists has
/// passed full public-key validation (see [`PublicKey::from_bytes`]). Encoded as
/// SEC 1 Section 2.3.3's uncompressed `04 || X || Y`, `C::PK_UNCOMPRESSED_LEN` bytes; the
/// compressed form is also accepted on decode, and is what
/// [`encode_compressed`](Self::encode_compressed) gives. The key carries which of the two it
/// prefers to be written as ([`PointFormat`]), which is no part of the key: two keys that
/// differ only in it are equal.
#[derive(Clone, Copy)]
pub struct ECCDHPublicKey<C: Curve> {
    pub(in crate::eccdh) x: C::Fe,
    pub(in crate::eccdh) y: C::Fe,
    format: PointFormat,
}

impl<C: Curve> ECCDHPublicKey<C> {
    /// The key at `(x, y)`, preferring the uncompressed point.
    pub(in crate::eccdh) fn at(x: C::Fe, y: C::Fe) -> Self {
        Self { x, y, format: PointFormat::Uncompressed }
    }

    /// The form the key prefers its point to be written in, by an encoding that has the
    /// choice: [`PointFormat::Uncompressed`] unless
    /// a copy made by [`with_point_format`](Self::with_point_format) says otherwise.
    pub fn point_format(&self) -> PointFormat {
        self.format
    }

    /// A copy of the key that prefers its point to be written in `format`, this one left as
    /// it was. The copy differs in nothing else: not in the key, its own encoding, or what it
    /// is equal to. What is derived from the written key does change with it: a key
    /// identifier is a hash of the point as written, so an authority key identifier is taken
    /// from the issuer's certificate and not from its key written again.
    pub fn with_point_format(&self, format: PointFormat) -> Self {
        Self { format, ..*self }
    }

    /// The key as SEC 1 Section 2.3.3's compressed point, `C::PK_COMPRESSED_LEN` bytes.
    pub fn encode_compressed(&self) -> C::PkCompressed {
        C::encode_compressed(&self.x, &self.y)
    }
}

impl<C: Curve> PartialEq for ECCDHPublicKey<C> {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.y == other.y
    }
}

impl<C: Curve> Eq for ECCDHPublicKey<C> {}

impl<C: Curve> Debug for ECCDHPublicKey<C> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ECCDHPublicKey").field("x", &self.x).field("y", &self.y).finish()
    }
}

impl<C, const PK_LEN: usize> PublicKey<PK_LEN> for ECCDHPublicKey<C>
where
    C: Curve<PkUncompressed = [u8; PK_LEN]>,
{
    fn encode(&self) -> [u8; PK_LEN] {
        C::encode_uncompressed(&self.x, &self.y)
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        out.fill(0);
        *out = self.encode();
        PK_LEN
    }

    /// Accepts both SEC 1 Section 2.3.3 encodings (compressed and uncompressed) and runs SP
    /// 800-56A Rev. 3 Section 5.6.2.3.3's full public-key validation, as the static keys of
    /// Section 5.6.2.2.1 require: steps 1 to 3 (not the identity, which no encoding expresses;
    /// coordinates in `[0, p-1]`; on the curve) are the curve's decoder's checks (SP 800-186
    /// Appendix D.1.1.1). Step 4, `nQ = O`, is not computed: every curve here has cofactor 1,
    /// so the curve group has prime order n and every point other than O has order n.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let (x, y) = C::decode(bytes).ok_or(KeyDecodingError(
            "invalid or out-of-range SEC 1 point encoding for the curve",
        ))?;
        Ok(Self::at(x, y))
    }
}

impl<C: Curve> Display for ECCDHPublicKey<C> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ECCDHPublicKey<{}> {{ {:x?} }}",
            C::NAME,
            C::encode_uncompressed(&self.x, &self.y).as_ref()
        )
    }
}

/// SP 800-56A Rev. 3 Section 5.6.1.2.1, key-pair generation using extra random bits, from the
/// caller's RNG, which must offer the curve's strength (step 4: "an RBG with a security
/// strength of s bits or more"; `s` from SP 800-57 Part 1 Rev. 5 Table 2): step 3's draw of at
/// least `N + 64` bits is the curve's [`keygen_extra_bits`](Curve::keygen_extra_bits).
///
/// [`keygen_out`] into a key you hold, moved out of this frame; a move wipes nothing.
///
/// With the `fips` feature, a pair on a curve in the module is refused until the ECC CDH
/// self-test has passed, and passes a pair-wise consistency test before it is returned (see
/// [`keygen_out`]). The public key returned is the one that test checked.
///
/// # Errors
/// * [`KeyAgreementError::RNGError`] if the RNG is weaker than the curve or fails to deliver.
/// * With the `fips` feature, as [`keygen_out`].
pub(crate) fn keygen<C: Curve>(
    rng: &mut dyn RNG,
) -> Result<(ECCDHPublicKey<C>, ECCDHPrivateKey<C>), KeyAgreementError> {
    in_wiped_frame_scaled::<C::Limbs, KEYGEN_STACK_PER_LIMB, KEYGEN_STACK_FIXED, _>(|| {
        let mut sk = ECCDHPrivateKey::zeroized();
        // The public key the pair-wise consistency test checked, or, where none ran, `[d]G` now.
        let pk = match keygen_tested(rng, &mut sk)? {
            Some(pk) => pk,
            None => sk.pub_key_ungated()?,
        };
        Ok((pk, sk))
    })
}

/// As [`keygen`], into `sk`, a key you hold (made with [`zeroized`](ECCDHPrivateKey::zeroized)):
/// `d` is reduced from the RNG's output straight into the key, in a frame whose stack is
/// overwritten afterwards, so no copy of it is left on the way. The same RNG output gives the
/// same key as [`keygen`]. The public key is computed from the key afterwards with
/// [`pub_key`](ECCDHPrivateKey::pub_key), which cannot fail once this has returned `Ok` unless,
/// with the `fips` feature, the module has entered the error state since.
/// `sk` is zeroized first and left so on every error.
///
/// With the `fips` feature, on a curve in the module: nothing is drawn until the ECC CDH
/// self-test has passed, and the new pair then passes SP 800-56A Rev. 3 Section 5.6.2.1.4's
/// pair-wise consistency test, method b (`dG` recomputed and compared with `Q`), before this
/// returns.
///
/// # Errors
/// * [`KeyAgreementError::RNGError`] if the RNG is weaker than the curve or fails to deliver.
/// * With the `fips` feature, `KeyAgreementError::SelfTestNotPassed` if the ECC CDH self-test,
///   which this runs if it has not run, has not passed, or the module is in the error state; and
///   [`KeyAgreementError::ConsistencyCheckFailed`] if the new pair fails its pair-wise
///   consistency test, which puts the module in the error state.
pub(crate) fn keygen_out<C: Curve>(
    rng: &mut dyn RNG,
    sk: &mut ECCDHPrivateKey<C>,
) -> Result<(), KeyAgreementError> {
    // With `fips`, the public key the pair-wise consistency test checked comes back to this
    // call, which drops it: in a wiped frame, so that this leaves no copy of it, as it leaves
    // none without the feature.
    #[cfg(feature = "fips")]
    return in_wiped_frame_scaled::<C::Limbs, KEYGEN_STACK_PER_LIMB, KEYGEN_STACK_FIXED, _>(|| {
        keygen_tested(rng, sk).map(|_| ())
    });
    #[cfg(not(feature = "fips"))]
    keygen_tested(rng, sk).map(|_| ())
}

/// [`keygen_out`], returning the public key the pair-wise consistency test checked if one ran,
/// so that [`keygen`] returns that key rather than a second computation of it.
pub(in crate::eccdh) fn keygen_tested<C: Curve>(
    rng: &mut dyn RNG,
    sk: &mut ECCDHPrivateKey<C>,
) -> Result<Option<ECCDHPublicKey<C>>, KeyAgreementError> {
    sk.0 = zero_scalar::<C>();
    require_self_test_passed::<C>()?;
    draw_out(rng, sk)?;
    #[cfg(feature = "fips")]
    if crate::eccdh::self_test::gated::<C>() {
        let pk = sk.pub_key_ungated()?;
        accept_generated(sk, &pk)?;
        return Ok(Some(pk));
    }
    Ok(None)
}

/// The last step of [`keygen_out`] with the `fips` feature: the pair-wise consistency test on the
/// pair it generated. Apart from it so that a test can hand it a pair that does not belong
/// together, which `keygen_out` never makes, and see `keygen_out`'s own failure path: the pair
/// refused, `sk` zeroized, and the module in the error state.
#[cfg(feature = "fips")]
pub(in crate::eccdh) fn accept_generated<C: Curve>(
    sk: &mut ECCDHPrivateKey<C>,
    pk: &ECCDHPublicKey<C>,
) -> Result<(), KeyAgreementError> {
    let result = crate::eccdh::self_test::pairwise_consistency_test(sk, pk);
    if result.is_err() {
        sk.0 = zero_scalar::<C>();
    }
    result
}

/// SP 800-56A Rev. 3 Section 5.6.1.2.1's draw of `d` into `sk`, as [`keygen_out`] makes it but
/// without its gate and its pair-wise consistency test: for the DHKEM's ephemeral keys, whose
/// `with_generated_key_pair` runs both around it, on the key's own frame rather than
/// `keygen_out`'s. `sk` is zeroized first and left so on every error.
///
/// # Errors
/// [`KeyAgreementError::RNGError`] if the RNG is weaker than the curve or fails to deliver.
pub(in crate::eccdh) fn draw_out<C: Curve>(
    rng: &mut dyn RNG,
    sk: &mut ECCDHPrivateKey<C>,
) -> Result<(), KeyAgreementError> {
    sk.0 = zero_scalar::<C>();
    let result =
        in_wiped_frame_scaled::<C::Limbs, KEYGEN_STACK_PER_LIMB, KEYGEN_STACK_FIXED, _>(|| {
            keygen_scalar_into::<C>(rng, &mut sk.0)
        });
    if let Err(e) = result {
        sk.0 = zero_scalar::<C>();
        return Err(e.into());
    }
    Ok(())
}
