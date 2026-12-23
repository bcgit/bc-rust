//! The ECDSA key types; the docs are on [`ECDSAPrivateKey`].

use crate::PointFormat;
use crate::curve::{
    DECODE_STACK_FIXED, DECODE_STACK_PER_LIMB, ENCODE_STACK_FIXED, ENCODE_STACK_PER_LIMB,
    KEYGEN_STACK_FIXED, KEYGEN_STACK_PER_LIMB, SecretScalar, keygen_scalar_into,
    private_key_from_be_bytes, public_point_wiped, scalar_is_filled, zero_scalar,
};
use crate::ecdsa::ecdsa::{ECDSACurve, ECDSAHash, require_self_test_passed_for_key};
use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError, SignatureError};
use bouncycastle_core::key_id::fmt_private_key;
use bouncycastle_core::traits::{
    CollisionResistantHash, KeyPairGenerator, PrivateKey, PublicKey, RNG,
};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;
use core::fmt;
use core::fmt::{Debug, Display, Formatter};
use core::marker::PhantomData;

/// An ECDSA private key for `ECDSA<C, H>`: FIPS 186-5 Section 6.2's `d`, in `[1, n-1]`, held
/// in [`bouncycastle_utils::secret::Secret`] via the curve's scalar type. Encoded as SEC 1
/// Section 2.3.7's integer-to-octet-string of `d`, `C::SCALAR_LEN` bytes, the same under every
/// hash.
///
/// ECDSA key types over any [`ECDSACurve`] and hash, and key-pair generation (FIPS 186-5 Section 6.2
/// and Appendix A.2.1). A key names the pairing it signs or verifies under,
/// [`ECDSA<C, H>`](crate::ecdsa::ECDSA), so that `sk.sign(..)` and `pk.verify(..)` resolve
/// without naming the algorithm at the call: `ECDSAPrivateKey<P256, SHA256>` is the
/// ECDSA-P256-SHA256 key, spelled in full since the customary pairing is a convention that
/// moves, and [`ECDSAPrivateKey::with_hash`] re-pairs the same key bytes with another hash.
pub struct ECDSAPrivateKey<C: ECDSACurve, H: ECDSAHash> {
    d: C::Scalar,
    _hash: PhantomData<H>,
}

impl<C: ECDSACurve, H: ECDSAHash> ECDSAPrivateKey<C, H> {
    /// The key `ECDSAPrivateKey::generate_out` writes into, so that `d` is reduced where it will live and never
    /// moved: `d = 0`, which is not a key. Until `keygen_out` fills it, it has no public key and
    /// signs nothing ([`KeyMaterialError::ActingOnZeroizedKey`]), and it is equal to no key that
    /// was generated or decoded.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, the encoding methods having no error to give: it
    /// is all zero, which decodes as no key. Do not store or send the encoding of a key whose
    /// generation failed.
    pub fn zeroized() -> Self {
        Self { d: zero_scalar::<C>(), _hash: PhantomData }
    }

    /// Whether the key has been generated or decoded, which `d != 0` says.
    pub(in crate::ecdsa) fn check_filled(&self) -> Result<(), SignatureError> {
        if scalar_is_filled::<C>(&self.d) {
            Ok(())
        } else {
            Err(KeyMaterialError::ActingOnZeroizedKey.into())
        }
    }

    /// Recomputes the public key `Q = [d]G` from `d`, with the fixed-base multiplier
    /// `ECDSAPrivateKey::generate` uses.
    ///
    /// # Errors
    /// * [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled.
    /// * With the `fips` feature, whatever the hash, `SignatureError::SelfTestNotPassed` if the
    ///   ECDSA self-test, which this runs if it has not run, has not passed, or the module is in
    ///   the error state.
    pub fn pub_key(&self) -> Result<ECDSAPublicKey<C, H>, SignatureError> {
        // By curve, not by pairing: `with_hash` re-pairs the public key with any hash.
        require_self_test_passed_for_key::<C>()?;
        self.pub_key_ungated()
    }

    /// [`pub_key`](Self::pub_key) without the gate: for `Debug`, which identifies a key whatever
    /// the module's state, and for the pair-wise consistency test.
    pub(in crate::ecdsa) fn pub_key_ungated(&self) -> Result<ECDSAPublicKey<C, H>, SignatureError> {
        self.check_filled()?;
        let (x, y) = public_point_wiped::<C>(&self.d);
        Ok(ECDSAPublicKey { x, y, format: PointFormat::Uncompressed, _hash: PhantomData })
    }

    /// The wrapped scalar, for this module's own signers to compute with.
    pub(in crate::ecdsa) fn scalar(&self) -> &C::Scalar {
        &self.d
    }

    /// A copy of this key under another hash: ECDSA-P256-SHA384 from an ECDSA-P256-SHA256 key,
    /// say. Both keys hold `d` and wipe it when dropped.
    // By reference: taking `self` by value would move `d` out of the caller's slot, which
    // nothing wipes.
    pub fn with_hash<H2: ECDSAHash>(&self) -> ECDSAPrivateKey<C, H2> {
        ECDSAPrivateKey { d: self.d.clone(), _hash: PhantomData }
    }
}

impl<C: ECDSACurve, H: ECDSAHash + CollisionResistantHash> KeyPairGenerator
    for ECDSAPrivateKey<C, H>
{
    type PublicKey = ECDSAPublicKey<C, H>;
    type Error = SignatureError;

    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state while the new
    /// pair's consistency test runs; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    // The by-value form has its own frame and wipe; the provided one would leave the key's
    // copies where `generate_out` and `pub_key` put them.
    fn generate(rng: &mut dyn RNG) -> Result<(ECDSAPublicKey<C, H>, Self), SignatureError> {
        keygen(rng)
    }

    fn zeroized() -> Self {
        Self::zeroized()
    }

    /// # Panics
    /// With the `fips` feature, if the module enters the FIPS 140-3 error state while the new
    /// pair's consistency test runs; see [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        keygen_out(rng, sk)
    }

    fn pub_key(&self) -> Result<ECDSAPublicKey<C, H>, SignatureError> {
        self.pub_key()
    }
}

/// With the `fips` feature, the gate an ECDSA private key passes before it is written out: the
/// module-wide one, on every curve and whatever the hash, and not the ECDSA self-test, which
/// decoding the key did not wait for either.
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
fn assert_encodable() {
    crate::service_gate::require("ECDSA");
}

impl<C, H: ECDSAHash, const SK_LEN: usize> PrivateKey<SK_LEN> for ECDSAPrivateKey<C, H>
where
    C: ECDSACurve<ScalarBytes = [u8; SK_LEN]>,
{
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](crate::ecdsa#the-fips-feature).
    // `encode` converts in a wiped frame, whose conversion stages the bytes of `d`, and the array
    // it returns is written to the caller's slot, not staged above that frame. `encode_out`
    // writes the bytes straight into `out`, staging none.
    fn encode(&self) -> [u8; SK_LEN] {
        assert_encodable();
        in_wiped_frame_scaled::<C::Limbs, ENCODE_STACK_PER_LIMB, ENCODE_STACK_FIXED, _>(|| {
            self.d.to_be_bytes()
        })
    }

    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](crate::ecdsa#the-fips-feature).
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        assert_encodable();
        in_wiped_frame_scaled::<C::Limbs, ENCODE_STACK_PER_LIMB, ENCODE_STACK_FIXED, _>(|| {
            self.d.to_be_bytes_into(out)
        });
        SK_LEN
    }

    /// FIPS 186-5 Section 6.2: `d` is in `[1, n-1]`, checked on the raw big-endian value before
    /// any reduction, so that `d = n + 1` is refused rather than loaded as `d = 1` (one key would
    /// otherwise have unboundedly many encodings). The check and the load stage the candidate in
    /// a `Secret`, wipe the scalar it is reduced into, and reveal only whether the key loaded.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let bytes: &[u8; SK_LEN] = bytes
            .try_into()
            .map_err(|_| KeyDecodingError("an ECDSA private key is the curve's scalar length"))?;
        // The key is built in the wiped frame, `Result` and all: the temporaries of the
        // conversion would otherwise hold a copy of `d` in this frame.
        in_wiped_frame_scaled::<C::Limbs, DECODE_STACK_PER_LIMB, DECODE_STACK_FIXED, _>(|| {
            private_key_from_be_bytes::<C, _>(
                bytes,
                |d| Ok(Self { d: d.clone(), _hash: PhantomData }),
                || Err(KeyDecodingError("ECDSA private key must be in [1, n-1]")),
            )
        })
    }
}

/// An ECDSA public key for `ECDSA<C, H>`: FIPS 186-5 Section 6.2's `Q = [d]G`, stored as
/// affine coordinates. Encoded as SEC 1 Section 2.3.3's uncompressed `04 || X || Y`,
/// `C::PK_UNCOMPRESSED_LEN` bytes, the same under every hash; the compressed form is also
/// accepted on decode, and is what [`encode_compressed`](Self::encode_compressed) gives. The
/// key carries which of the two it prefers to be written as ([`PointFormat`]), which is no
/// part of the key: two keys that differ only in it are equal.
pub struct ECDSAPublicKey<C: ECDSACurve, H: ECDSAHash> {
    pub(in crate::ecdsa) x: C::Fe,
    pub(in crate::ecdsa) y: C::Fe,
    format: PointFormat,
    _hash: PhantomData<H>,
}

impl<C: ECDSACurve, H: ECDSAHash> ECDSAPublicKey<C, H> {
    /// The same key under another hash, for verifying what was signed with it.
    pub fn with_hash<H2: ECDSAHash>(self) -> ECDSAPublicKey<C, H2> {
        ECDSAPublicKey { x: self.x, y: self.y, format: self.format, _hash: PhantomData }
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

impl<C, H: ECDSAHash, const PK_LEN: usize> PublicKey<PK_LEN> for ECDSAPublicKey<C, H>
where
    C: ECDSACurve<PkUncompressed = [u8; PK_LEN]>,
{
    fn encode(&self) -> [u8; PK_LEN] {
        C::encode_uncompressed(&self.x, &self.y)
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        out.fill(0);
        *out = self.encode();
        PK_LEN
    }

    /// Accepts both SEC 1 Section 2.3.3 encodings (compressed and uncompressed), validated by the
    /// curve's decoder as SP 800-186 Appendix D.1.1.1 asks: coordinates in `[0, p-1]` and on the
    /// curve. A point off the curve is refused here, so it never reaches a verification.
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let (x, y) = C::decode(bytes).ok_or(KeyDecodingError(
            "invalid or out-of-range SEC 1 point encoding for the curve",
        ))?;
        Ok(Self { x, y, format: PointFormat::Uncompressed, _hash: PhantomData })
    }
}

impl<C: ECDSACurve, H: ECDSAHash> Display for ECDSAPublicKey<C, H> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ECDSAPublicKey<{}, {}> {{ {:x?} }}",
            C::NAME,
            H::ALG_NAME,
            C::encode_uncompressed(&self.x, &self.y).as_ref()
        )
    }
}

/// FIPS 186-5 Appendix A.2.1, key-pair generation using extra random bits, from the caller's
/// RNG, which must offer the curve's strength (step 3: "a security strength of
/// requested_security_strength ... or more", the one SP 800-57 Part 1 Rev. 5 Table 2 associates
/// with the order's length): the draw is the curve's
/// [`keygen_extra_bits`](Curve::keygen_extra_bits), Table A.2's recommended length.
///
/// A pair is generated to sign with, so `H` is a [`CollisionResistantHash`]; a key over another
/// hash is decoded, or re-paired with [`with_hash`](ECDSAPublicKey::with_hash):
///
/// ```compile_fail,E0277
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_digest::ripemd::RIPEMD160;
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// fn generates<K: KeyPairGenerator>(_: &mut HashDRBG_SHA512) {}
/// generates::<ECDSAPrivateKey<P256, RIPEMD160>>(&mut HashDRBG_SHA512::new_from_os());
/// ```
///
/// [`keygen_out`] into a key you hold, moved out of this frame; a move wipes nothing.
///
/// With the `fips` feature, a pair on a curve in the module, whatever the hash, is refused until
/// the ECDSA self-test has passed, and passes a pair-wise consistency test before it is returned
/// (see [`keygen_out`]). The public key returned is the one that test checked.
///
/// # Errors
/// * [`SignatureError::RNGError`] if the RNG is weaker than the curve or fails to deliver.
/// * With the `fips` feature, as [`keygen_out`].
pub(crate) fn keygen<C: ECDSACurve, H: ECDSAHash + CollisionResistantHash>(
    rng: &mut dyn RNG,
) -> Result<(ECDSAPublicKey<C, H>, ECDSAPrivateKey<C, H>), SignatureError> {
    in_wiped_frame_scaled::<C::Limbs, KEYGEN_STACK_PER_LIMB, KEYGEN_STACK_FIXED, _>(|| {
        let mut sk = ECDSAPrivateKey::zeroized();
        // The public key the pair-wise consistency test checked, or, where none ran, `[d]G` now.
        let pk = match keygen_tested(rng, &mut sk)? {
            Some(pk) => pk,
            None => sk.pub_key_ungated()?,
        };
        Ok((pk, sk))
    })
}

/// As [`keygen`], into `sk`, a key you hold (made with
/// [`zeroized`](ECDSAPrivateKey::zeroized)): `d` is reduced from the RNG's output straight into
/// the key, in a frame whose stack is overwritten afterwards, so no copy of it is left on the
/// way. The same RNG output gives the same key as [`keygen`]. The public key is computed from the
/// key afterwards with [`pub_key`](ECDSAPrivateKey::pub_key), which cannot fail once this has
/// returned `Ok`. `sk` is zeroized first and left so on every error.
///
/// With the `fips` feature, on a curve in the module, whatever the hash: nothing is drawn until
/// the ECDSA self-test has passed, and the new pair then passes the pair-wise consistency test of
/// FIPS 140-3 IG 10.3.A Additional Comment 1, a deterministic signature under `d` that verifies
/// under `[d]G`, before this returns. The hash does not narrow either: a key generated with a
/// hash outside the module can be re-paired with [`with_hash`](ECDSAPrivateKey::with_hash) into
/// one inside it.
///
/// # Errors
/// * [`SignatureError::RNGError`] if the RNG is weaker than the curve or fails to deliver.
/// * With the `fips` feature, `SignatureError::SelfTestNotPassed` if the ECDSA self-test, which
///   this runs if it has not run, has not passed, or the module is in the error state; and
///   [`SignatureError::ConsistencyCheckFailed`] if the new pair fails its pair-wise consistency
///   test, which puts the module in the error state.
pub(crate) fn keygen_out<C: ECDSACurve, H: ECDSAHash + CollisionResistantHash>(
    rng: &mut dyn RNG,
    sk: &mut ECDSAPrivateKey<C, H>,
) -> Result<(), SignatureError> {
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
pub(in crate::ecdsa) fn keygen_tested<C: ECDSACurve, H: ECDSAHash + CollisionResistantHash>(
    rng: &mut dyn RNG,
    sk: &mut ECDSAPrivateKey<C, H>,
) -> Result<Option<ECDSAPublicKey<C, H>>, SignatureError> {
    sk.d = zero_scalar::<C>();
    // By curve, not by pairing, as the pair-wise consistency test below is: `with_hash` re-pairs
    // the new key with any hash.
    require_self_test_passed_for_key::<C>()?;
    let result =
        in_wiped_frame_scaled::<C::Limbs, KEYGEN_STACK_PER_LIMB, KEYGEN_STACK_FIXED, _>(|| {
            keygen_scalar_into::<C>(rng, &mut sk.d)
        });
    if let Err(e) = result {
        sk.d = zero_scalar::<C>();
        return Err(e.into());
    }
    // By curve, not by pairing: the test signs with the hash of the curve's strength, not `H`.
    #[cfg(feature = "fips")]
    if crate::ecdsa::self_test::pct_required::<C>() {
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
pub(in crate::ecdsa) fn accept_generated<C: ECDSACurve, H: ECDSAHash>(
    sk: &mut ECDSAPrivateKey<C, H>,
    pk: &ECDSAPublicKey<C, H>,
) -> Result<(), SignatureError> {
    let result = crate::ecdsa::self_test::pairwise_consistency_test(sk, pk);
    if result.is_err() {
        sk.d = zero_scalar::<C>();
    }
    result
}

// The derives would bound `H` as well as the fields, so these are written out: the hash is a
// marker and takes no part in cloning, comparing or printing a key.

impl<C: ECDSACurve, H: ECDSAHash> Clone for ECDSAPrivateKey<C, H> {
    fn clone(&self) -> Self {
        Self { d: self.d.clone(), _hash: PhantomData }
    }
}

/// The key's type and the identifier of its public key
/// ([`bouncycastle_core::key_id::public_key_id`] of the SEC 1 uncompressed encoding), which is
/// computed for it; nothing of the private key.
impl<C: ECDSACurve, H: ECDSAHash> Debug for ECDSAPrivateKey<C, H> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let encoded = self.pub_key_ungated().ok().map(|pk| C::encode_uncompressed(&pk.x, &pk.y));
        let public: Option<&[u8]> = encoded.as_ref().map(|e| e.as_ref());
        fmt_private_key(f, format_args!("ECDSAPrivateKey<{}, {}>", C::NAME, H::ALG_NAME), public)
    }
}

impl<C: ECDSACurve, H: ECDSAHash> PartialEq for ECDSAPrivateKey<C, H> {
    fn eq(&self, other: &Self) -> bool {
        self.d == other.d
    }
}

impl<C: ECDSACurve, H: ECDSAHash> Eq for ECDSAPrivateKey<C, H> {}

impl<C: ECDSACurve, H: ECDSAHash> Clone for ECDSAPublicKey<C, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C: ECDSACurve, H: ECDSAHash> Copy for ECDSAPublicKey<C, H> {}

impl<C: ECDSACurve, H: ECDSAHash> Debug for ECDSAPublicKey<C, H> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ECDSAPublicKey").field("x", &self.x).field("y", &self.y).finish()
    }
}

impl<C: ECDSACurve, H: ECDSAHash> PartialEq for ECDSAPublicKey<C, H> {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.y == other.y
    }
}

impl<C: ECDSACurve, H: ECDSAHash> Eq for ECDSAPublicKey<C, H> {}
