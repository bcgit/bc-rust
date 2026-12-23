//! The SM2 signature key types; the docs are on [`SM2PrivateKey`].

use crate::hazmat::sm2::SM2FieldElement;
use crate::hazmat::sm2_comb::comb_multiply_base_point_ungated;
use crate::hazmat::sm2_scalar::{SM2Scalar, SM2ScalarField};
use crate::hazmat::sm2_sec1;
use crate::rng_draw::fill_bytes;
use crate::sm2::extra_bits::{N_MINUS_1_LIMBS, reduce_wide_bits_mod_n_minus_2};
use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError, RNGError, SignatureError};
use bouncycastle_core::key_id::fmt_private_key;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{PrivateKey, PublicKey, RNG};
use bouncycastle_utils::nat;
use bouncycastle_utils::secret::{Secret, zeroize_in_place};
use bouncycastle_utils::stack_wipe::WipeStackBelowOnDrop;
use core::fmt;
use core::fmt::{Debug, Display, Formatter};

/// Encoded length of an SM2 private key: SEC 1 §2.3.7 integer-to-octet-string of `dA`, 32 bytes.
pub const SK_LEN: usize = 32;

/// Encoded length of an SM2 public key in the canonical uncompressed form (SEC 1 §2.3.3, `04 || X
/// || Y`); [`SM2PublicKey::from_bytes`] also accepts the 33-byte compressed form.
pub const PK_LEN: usize = 65;

/// Requested output length, in bytes, from the DRBG for key generation and for the per-signature
/// secret `k` (GB/T 32918.2-2016 §6.1 step A3): `320` bits (40 bytes) -- derived directly
/// from FIPS 186-5 Appendix A.4.1's own bias-bound check for SM2's `n` (see [`crate::sm2::extra_bits`]'s
/// docs), not copied from any other curve's table entry.
pub(in crate::sm2) const EXTRA_BITS_DRBG_OUTPUT_LEN: usize = 40;

/// What the stack wipe overwrites after a signing key is loaded or generated, in 64-bit words:
/// 5120 bytes. In x86-64 builds under the workspace's release profile with the body of the wipe
/// taken out, `dev_scripts/sm2_stack_harness` reports the stack written to 2664 bytes below a
/// call of `from_bytes` and 2968 below one of [`keygen`] with rustc 1.97 (nightly), and 2384 and
/// 2688 with rustc 1.88; with 2816 bytes wiped `dev_scripts/check_sm2_stack.sh` fails with rustc
/// 1.88, and with 2560 with either. On arm64 Linux with rustc 1.100 the harness reports 2760 and
/// 3064 bytes. The rest is room for a compiler that lays the frames out less tightly.
const WIPED_STACK_WORDS: usize = 640;

/// An SM2 private key: `dA` in `[1, n-2]` (GB/T 32918.1-2016 §6.1 a); the draft states no range),
/// held in [`bouncycastle_utils::secret::Secret`] via [`SM2Scalar`].
///
/// # Why the public key is carried alongside `dA`
///
/// Unlike ECDSA, *every* SM2 signing operation needs the signer's own public key: GB/T
/// 32918.2-2016 §5.5's `ZA = SM3(ENTLA || IDA || a || b || xG || yG || xA || yA)` mixes `PA`'s
/// affine coordinates into the
/// message hash, so `sign` cannot proceed without them. Deriving `PA` on each call means a second
/// fixed-base scalar multiplication per signature -- as expensive as the `[k]G` the signature
/// actually needs, i.e. double the cost of signing, and measurably so: signing used to cost about
/// twice what key generation did, and slightly more than *verification*, which is backwards for
/// any signature scheme.
///
/// So `PA` is computed once, when the key is created (`SM2PrivateKey::generate`, which has it for free)
/// or loaded ([`PrivateKey::from_bytes`], which pays one multiplication once instead of
/// one per signature), and kept here. The cost is [`core::mem::size_of`] for this struct rising
/// from 32 bytes to 96 -- `PA` is two field elements -- which [`crate::sm2`]'s Memory Usage
/// table records. `PA` is public data and is deliberately *not* wrapped in
/// [`bouncycastle_utils::secret::Secret`]; only `dA` is.
///
/// # Why `(1 + dA)^-1` is carried too
///
/// GB/T 32918.2-2016 §6.1 step A6 divides by `1 + dA`, and that inverse depends on the
/// key alone, not on the message or `k`. Recomputing it per signature was a constant-time
/// Fermat inversion each time -- roughly the same cost as `to_affine`'s field inversion, about a
/// tenth of a signature on P-256-class hardware -- for a value that never changes. It is computed
/// once, in `SM2PrivateKey::from_validated_scalar`, and held in [`SM2Scalar`], the same
/// [`bouncycastle_utils::secret::Secret`] wrapper as `dA`: anyone holding `(1 + dA)^-1` recovers
/// `dA` by inverting and subtracting one, so it is exactly as sensitive. That is 32 more bytes in
/// memory (128 in all, per [`crate::sm2`]'s Memory Usage table).
///
/// # Generation
///
/// SM2 key types and key-pair generation (GB/T 32918.1-2016 §6.1, which GB/T 32918.2-2016 §5.3
/// defers to for the signer's key pair). Shaped like the ECDSA keys,
/// with SM2's own field/scalar types and the wide-DRBG-output reduction from
/// [`crate::sm2::extra_bits`] substituted. §6.1 a) says only that `dA` is an integer in `[1, n-2]`
/// produced "with a random number generator" (`draft-shen-sm2-ecdsa-02` says the same without a
/// range), without specifying a DRBG-to-scalar conversion; this module uses the same FIPS 186-5
/// Appendix A.4.1 "extra random bits" method as every curve in `crate::ecdsa`, for the same
/// reason (see [`crate::sm2::extra_bits`]'s docs for the bias-bound derivation specific to SM2's `n`).
#[derive(Clone, PartialEq, Eq)]
pub struct SM2PrivateKey {
    d: SM2Scalar,
    /// `PA = [dA]G`, cached at construction; see the type's docs.
    pk: SM2PublicKey,
    /// `(1 + dA)^-1 mod n`, cached at construction; see the type's docs.
    one_plus_d_inv: SM2Scalar,
}

impl SM2PrivateKey {
    /// The key `SM2PrivateKey::generate_out` writes into, so that `dA` is reduced where it will live and never
    /// moved: `dA = 0`, which is not a key, and no public key. Until `keygen_out` fills it, it
    /// has no public key and signs nothing ([`KeyMaterialError::ActingOnZeroizedKey`]), and it
    /// is equal to no key that was generated or decoded.
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// The encoding of this key is not refused, the encoding methods having no error to give: it
    /// is all zero, which decodes as no key. Do not store or send the encoding of a key whose
    /// generation failed.
    pub fn zeroized() -> Self {
        Self {
            d: SM2Scalar::from_limbs([0; 4]),
            pk: SM2PublicKey { x: SM2FieldElement::ZERO, y: SM2FieldElement::ZERO },
            one_plus_d_inv: SM2Scalar::from_limbs([0; 4]),
        }
    }

    /// Back to the all-zero key, `dA` and `(1 + dA)^-1` wiped.
    fn clear(&mut self) {
        *self = Self::zeroized();
    }

    /// Refuses a key that was never generated or decoded. The stored public key says which it
    /// is: `[dA]G` is never `(0, 0)`, which is not on the curve (`b != 0`).
    pub(in crate::sm2) fn check_filled(&self) -> Result<(), SignatureError> {
        if self.pk.x == SM2FieldElement::ZERO && self.pk.y == SM2FieldElement::ZERO {
            Err(KeyMaterialError::ActingOnZeroizedKey.into())
        } else {
            Ok(())
        }
    }

    /// Builds the key pair from an already-validated `dA` in `[1, n-2]`, computing `PA = [dA]G`.
    fn from_validated_scalar(d: SM2Scalar) -> Self {
        let mut key = Self::zeroized();
        key.fill_from_validated_scalar(d);
        key
    }

    /// Fills this key from an already-validated `dA` in `[1, n-2]`, computing `PA = [dA]G` and
    /// `(1 + dA)^-1` where they will live. The single place `SM2PrivateKey`'s invariant (`pk`
    /// really is `[d]G`) is established.
    fn fill_from_validated_scalar(&mut self, d: SM2Scalar) {
        // Without the gate of the `fips` feature: key generation and decoding have passed it.
        let q = comb_multiply_base_point_ungated(&d);
        // dA is in [1, n-2] by construction (every caller validates first) and G has prime order n
        // (h = 1), so [dA]G is never the identity.
        let (x, y) = q.to_affine().expect("[dA]G is never infinity for dA in [1, n-2]");

        // (1 + dA)^-1, once per key rather than once per signature (see the type's docs). The
        // three scalar-field intermediates reveal dA and are scrubbed, the same way sign_with_k
        // scrubs its own; the cached value itself goes into a Secret. 1 + dA is at most n - 1,
        // since dA <= n - 2, so the inverse is never of 0.
        let mut d_field = SM2ScalarField::from_secret(&d);
        let mut one_plus_d = SM2ScalarField::ONE.add(&d_field);
        let mut inverse = one_plus_d.invert();
        self.one_plus_d_inv = SM2Scalar::from_limbs(inverse.to_limbs());
        d_field.zeroize();
        one_plus_d.zeroize();
        inverse.zeroize();

        self.d = d;
        self.pk = SM2PublicKey { x, y };
    }

    /// [`Self::from_validated_scalar`] over `dA`'s limbs, never inlined, so that what it and its
    /// callees leave lies below its caller's frame, where the stack wipe reaches it. It returns
    /// what `from_bytes` does, for `from_bytes` to end in the call: the key is then written to
    /// where `from_bytes`'s caller wants it, and to no frame above the wiped ones.
    #[inline(never)]
    fn from_validated_limbs_in_own_frame(limbs: &[u64; 4]) -> Result<Self, KeyDecodingError> {
        Ok(Self::from_validated_scalar(SM2Scalar::from_limbs(*limbs)))
    }

    /// The wrapped scalar, for this module's own sign implementation to compute with.
    pub(in crate::sm2) fn scalar(&self) -> &SM2Scalar {
        &self.d
    }

    /// The cached `(1 + dA)^-1 mod n` (see the type's docs), for step A6 of signing.
    pub(in crate::sm2) fn one_plus_d_inv(&self) -> &SM2Scalar {
        &self.one_plus_d_inv
    }

    /// The matching public key `PA = [dA]G`. Free: it was computed when this key was created or
    /// loaded (see the type's docs), not recomputed here.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`] for a key that was never filled
    /// ([`zeroized`](Self::zeroized)).
    pub fn pub_key(&self) -> Result<SM2PublicKey, SignatureError> {
        crate::service_gate::admit_signature()?;
        self.check_filled()?;
        Ok(self.pk)
    }
}

/// The key's type and the identifier of its public key
/// ([`bouncycastle_core::key_id::public_key_id`] of its encoding); nothing of the private key.
/// A key never filled shows `no key`. No hash is run and no gate of the `fips` feature passed,
/// so a key can be printed in every state of the FIPS 140-3 module.
impl core::fmt::Debug for SM2PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The stored key, not `pub_key()`, which is gated.
        let encoded = self.check_filled().ok().map(|()| self.pk.encode());
        fmt_private_key(f, "SM2PrivateKey", encoded.as_ref().map(|e| e.as_slice()))
    }
}

impl PrivateKey<SK_LEN> for SM2PrivateKey {
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](crate::sm2#the-fips-feature).
    fn encode(&self) -> [u8; SK_LEN] {
        crate::service_gate::require("SM2");
        self.d.to_be_bytes()
    }

    /// `dA` into `out`, which is zeroized first.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is not operational; see
    /// [the `fips` feature](crate::sm2#the-fips-feature).
    fn encode_out(&self, out: &mut [u8; SK_LEN]) -> usize {
        out.fill(0);
        crate::service_gate::require("SM2");
        *out = self.d.to_be_bytes();
        SK_LEN
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        // The module-wide gate of the `fips` feature, before the length check and above the
        // wiped frame: decoding computes the public key.
        crate::service_gate::admit_decoding()?;
        let array: &[u8; SK_LEN] =
            bytes.try_into().map_err(|_| KeyDecodingError("SM2 private key must be 32 bytes"))?;
        // Dropped last, after the key is where the caller wants it.
        let _wipe = WipeStackBelowOnDrop::<WIPED_STACK_WORDS>;
        // GB/T 32918.1-2016 S6.1 a): dA is in [1, n-2], checked on the value as encoded and not
        // after a reduction, so that a key has one encoding: `SM2Scalar::from_be_bytes` reduces
        // mod n, and would load `dA = n + 1` as `dA = 1`. Whether it is in range is all that the
        // branch below shows of it.
        let mut limbs = Secret::<[u64; 4]>::new();
        *limbs = sm2_sec1::limbs_from_be_bytes(array);
        // borrow == 1 iff limbs < n - 1, i.e. limbs <= n - 2.
        let (mut difference, borrow) = nat::sub(&limbs, &N_MINUS_1_LIMBS);
        zeroize_in_place(&mut difference);
        let any_bit = limbs.iter().fold(0, |bits, limb| bits | limb);
        if any_bit == 0 || borrow != 1 {
            return Err(KeyDecodingError("SM2 private key must be in [1, n-2]"));
        }
        Self::from_validated_limbs_in_own_frame(&limbs)
    }
}

/// The signer's identity `IDA` (GB/T 32918.2-2016 S5.5), which `ZA` binds into every signature:
/// the `ctx` of every SM2 signing and verifying call. It is an octet string the two parties
/// agree on, of fewer than 8192 bytes (`ENTLA` is its bit length in two octets); a longer one is
/// a [`SignatureError::GenericError`] from the call it is given to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SM2SignerId<'a>(pub &'a [u8]);

/// An SM2 public key: `PA = [dA]G` (GB/T 32918.1-2016 §6.1 b)), stored as affine coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SM2PublicKey {
    pub(in crate::sm2) x: SM2FieldElement,
    pub(in crate::sm2) y: SM2FieldElement,
}

impl PublicKey<PK_LEN> for SM2PublicKey {
    fn encode(&self) -> [u8; PK_LEN] {
        sm2_sec1::encode_uncompressed(&self.x, &self.y)
    }

    fn encode_out(&self, out: &mut [u8; PK_LEN]) -> usize {
        out.fill(0);
        *out = self.encode();
        PK_LEN
    }

    /// Accepts both SEC 1 §2.3.3 encodings (33-byte compressed, 65-byte uncompressed), fully
    /// validated per [`sm2_sec1::decode`]'s docs (partial validation is full validation here: SM2's
    /// cofactor is `h = 1`, per that module's docs).
    fn from_bytes(bytes: &[u8]) -> Result<Self, KeyDecodingError> {
        let (x, y) = sm2_sec1::decode(bytes)
            .ok_or(KeyDecodingError("invalid or out-of-range SEC 1 SM2 point encoding"))?;
        Ok(Self { x, y })
    }
}

impl Display for SM2PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "SM2PublicKey {{ {:x?} }}", self.encode())
    }
}

impl SM2PublicKey {
    /// The public key's affine `x`, `y` coordinates -- for `za`'s `ZA` computation, which
    /// needs them directly rather than through the SEC 1 encoding.
    pub(in crate::sm2) fn affine(&self) -> (SM2FieldElement, SM2FieldElement) {
        (self.x, self.y)
    }
}

/// Generates a key pair from the caller-provided RNG, which must offer
/// a security strength of at least 128 bits: GB/T 32918.2-2016 §5.4.3 asks only for an approved
/// random number generator and the draft says no more (see the module docs on why key generation
/// borrows FIPS 186-5's method wholesale), so this follows that
/// method's own Appendix A.2.1 step 3, requiring a DRBG strength "not less than" the one SP
/// 800-57 Part 1 Rev. 5's Table 2 associates with SM2's 256-bit curve order (`f = 256-383` in
/// that table's ECC column, giving 128-bit security).
///
/// [`keygen_out`] into a key you hold, moved out of this frame; a move wipes nothing.
///
/// # Errors
/// [`SignatureError::RNGError`] if `rng` offers less than 128 bits of security strength, fails,
/// or writes fewer bytes than it was asked for.
pub(crate) fn keygen(rng: &mut dyn RNG) -> Result<(SM2PublicKey, SM2PrivateKey), SignatureError> {
    // Dropped last, after the result is where the caller wants it.
    let _wipe = WipeStackBelowOnDrop::<WIPED_STACK_WORDS>;
    key_pair_in_own_frame(rng)
}

/// The key pair [`keygen_out`] gives, never inlined, so that the key it fills and what it and
/// its callees leave lie below [`keygen`]'s frame, where the stack wipe reaches them. It returns
/// what `keygen` does, for `keygen` to end in the call: the private key is then written to where
/// `keygen`'s caller wants it, and to no frame above the wiped ones.
#[inline(never)]
fn key_pair_in_own_frame(
    rng: &mut dyn RNG,
) -> Result<(SM2PublicKey, SM2PrivateKey), SignatureError> {
    let mut sk = SM2PrivateKey::zeroized();
    keygen_out(rng, &mut sk)?;
    Ok((sk.pk, sk))
}

/// As [`keygen`], into `sk`, a key you hold (made with [`SM2PrivateKey::zeroized`]): `dA` is
/// reduced from 320 bits of the RNG's output (see [`crate::sm2::extra_bits`]) straight into the
/// key, and `PA` and `(1 + dA)^-1` computed there, with the stack the work used overwritten
/// afterwards, so no copy of `dA` is left on the way. The same RNG output gives the same key as
/// [`keygen`]. The public key is read from the key afterwards with
/// [`sk.pub_key()`](SM2PrivateKey::pub_key), which cannot fail once this has returned `Ok`.
/// `sk` is zeroized first and left so on every error.
///
/// # Errors
/// As [`keygen`].
pub(crate) fn keygen_out(rng: &mut dyn RNG, sk: &mut SM2PrivateKey) -> Result<(), SignatureError> {
    sk.clear();
    // The module-wide gate of the `fips` feature, before the strength check and the draw.
    crate::service_gate::admit_signature()?;
    // FIPS 186-5 Appendix A.2.1 step 3: the DRBG must offer at least the security strength
    // SM2's 256-bit curve order calls for (SP 800-57 Part 1 Rev. 5, Table 2: 128 bits).
    if rng.security_strength() < SecurityStrength::_128bit {
        return Err(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm));
    }

    // Dropped last, after the key is filled.
    let _wipe = WipeStackBelowOnDrop::<WIPED_STACK_WORDS>;
    // Raw DRBG output, reduced into the private key: held in `Secret` so it is scrubbed when
    // this function returns rather than left on the stack.
    let mut extra_bits = Secret::<[u8; EXTRA_BITS_DRBG_OUTPUT_LEN]>::new();
    fill_bytes(rng, &mut *extra_bits).map_err(SignatureError::RNGError)?;
    fill_in_own_frame(&extra_bits, sk);
    Ok(())
}

/// The key that 320 bits of an RNG's output give, filled into `sk`, never inlined, so that what
/// it and its callees leave lies below [`keygen_out`]'s frame, where the stack wipe reaches it.
#[inline(never)]
fn fill_in_own_frame(extra_bits: &[u8; EXTRA_BITS_DRBG_OUTPUT_LEN], sk: &mut SM2PrivateKey) {
    // d is in [1, n-2] by construction (see reduce_wide_bits_mod_n_minus_2), which is what
    // `fill_from_validated_scalar` assumes; it computes PA = [d]G once, and the pair shares that
    // value.
    sk.fill_from_validated_scalar(reduce_wide_bits_mod_n_minus_2(extra_bits));
}

impl bouncycastle_core::traits::KeyPairGenerator for SM2PrivateKey {
    type PublicKey = SM2PublicKey;
    type Error = SignatureError;

    // The by-value form has its own frame and wipe; the provided one would leave the key's
    // copies where `generate_out` and `pub_key` put them.
    fn generate(rng: &mut dyn RNG) -> Result<(SM2PublicKey, Self), SignatureError> {
        keygen(rng)
    }

    fn zeroized() -> Self {
        Self::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, sk: &mut Self) -> Result<(), SignatureError> {
        keygen_out(rng, sk)
    }

    fn pub_key(&self) -> Result<SM2PublicKey, SignatureError> {
        self.pub_key()
    }
}
