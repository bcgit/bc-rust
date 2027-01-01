//! The brainpoolP512r1 scalar field, arithmetic mod the curve order `n` (RFC 5639 §3.4). Like
//! [`crate::hazmat::bp512r1`], `n` here has no special algebraic structure, so this is built on
//! [`bouncycastle_utils::montgomery`]'s generic Montgomery multiplication rather than a per-curve
//! fold -- identical in shape to every other curve's own scalar field in this crate (e.g.
//! [`crate::hazmat::p256_scalar`]), just delegating the widening-multiply/REDC work to the shared
//! module instead of hand-writing it again.

use crate::curve::{PublicScalar, ScalarFieldElement, SecretScalar};
use bouncycastle_utils::ct;
use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::montgomery;
use bouncycastle_utils::secret::Secret;

/// `n`, the order of the brainpoolP512r1 base point `G`, little-endian `u64` limbs (RFC 5639
/// §3.4).
pub const N_LIMBS: [u64; 8] = [
    0xb58796829ca90069, 0x1db1d381085ddadd, 0x418661197fac1047, 0x553e5c414ca92619,
    0xd6639cca70330870, 0xcb308db3b3c9d20e, 0x3fd4e6ae33c9fc07, 0xaadd9db8dbe9c48b,
];

/// `-n^-1 mod 2^64`, the Montgomery reduction constant.
const N_PRIME: u64 = 0xad49541f0f1b7027;

/// `R^2 mod n` (`R = 2^512`), used to bring a plain value into Montgomery form.
const R_SQUARED_LIMBS: [u64; 8] = [
    0xd2a3681ecda81671, 0x0886b75895283ddd, 0x3ec64bd033b7627f, 0xa6f230c72f0207e8,
    0xd7f9cc263b790de3, 0x723c37a22f16bbdf, 0x95df1b4c194b2e56, 0xa794586a718407b0,
];

/// `R mod n`, also the Montgomery representation of `1`.
const R_MOD_N_LIMBS: [u64; 8] = [
    0x4a78697d6356ff97, 0xe24e2c7ef7a22522, 0xbe799ee68053efb8, 0xaac1a3beb356d9e6,
    0x299c63358fccf78f, 0x34cf724c4c362df1, 0xc02b1951cc3603f8, 0x5522624724163b74,
];

/// `n - 2`, little-endian `u64` limbs -- the public exponent [`Bp512r1ScalarField::invert`]
/// raises its base to.
const N_MINUS_2_LIMBS: [u64; 8] = [
    0xb58796829ca90067, 0x1db1d381085ddadd, 0x418661197fac1047, 0x553e5c414ca92619,
    0xd6639cca70330870, 0xcb308db3b3c9d20e, 0x3fd4e6ae33c9fc07, 0xaadd9db8dbe9c48b,
];

/// An element of the brainpoolP512r1 scalar field, i.e. an integer mod `n`. Stored internally in
/// Montgomery form; see the module docs.
#[derive(Clone, Copy)]
pub struct Bp512r1ScalarField([u64; 8]);

/// The value, which is a private key or `k` when signing, is left out.
impl core::fmt::Debug for Bp512r1ScalarField {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Bp512r1ScalarField(<redacted>)")
    }
}

impl Bp512r1ScalarField {
    /// The additive identity.
    pub const ZERO: Self = Self([0, 0, 0, 0, 0, 0, 0, 0]);

    /// The multiplicative identity. Its Montgomery form is `R mod n`, not the literal integer `1`.
    pub const ONE: Self = Self(R_MOD_N_LIMBS);

    /// Builds a scalar-field element from little-endian `u64` limbs (an ordinary, non-Montgomery
    /// value), reducing once if `limbs >= n` (valid since `limbs < 2^512 < 2n`), then converting
    /// to Montgomery form.
    pub fn from_limbs(limbs: [u64; 8]) -> Self {
        let (diff, borrow) = bouncycastle_utils::nat::sub(&limbs, &N_LIMBS);
        let mut reduced = [0u64; 8];
        ct::conditional_select(Condition::<u64>::from_lsb(borrow), &limbs, &diff, &mut reduced);
        let t = montgomery::widening_mul::<8, 16>(&reduced, &R_SQUARED_LIMBS);
        Self(Self::finish_redc(&t))
    }

    /// Returns the canonical little-endian `u64` limbs (an ordinary, non-Montgomery value), `< n`.
    pub fn to_limbs(&self) -> [u64; 8] {
        let mut t = [0u64; 16];
        t[..8].copy_from_slice(&self.0);
        montgomery::redc::<8, 16, 17>(&t, &N_LIMBS, N_PRIME).0
    }

    /// TRUE iff this element is the additive identity.
    pub fn is_zero(&self) -> Condition<u64> {
        bouncycastle_utils::nat::is_zero(&self.0)
    }

    /// `self + other mod n`. Operates directly on the Montgomery-form limbs: no REDC needed.
    pub fn add(&self, other: &Self) -> Self {
        let (sum, carry) = bouncycastle_utils::nat::add(&self.0, &other.0);
        let (sum_plus_r, _) = bouncycastle_utils::nat::add(&sum, &R_MOD_N_LIMBS);
        let (diff, borrow) = bouncycastle_utils::nat::sub(&sum, &N_LIMBS);
        let mut when_no_carry = [0u64; 8];
        ct::conditional_select(Condition::<u64>::from_lsb(borrow), &sum, &diff, &mut when_no_carry);
        let mut result = [0u64; 8];
        ct::conditional_select(
            Condition::<u64>::from_lsb(carry),
            &sum_plus_r,
            &when_no_carry,
            &mut result,
        );
        Self(result)
    }

    /// `self - other mod n`.
    pub fn sub(&self, other: &Self) -> Self {
        let (diff, borrow) = bouncycastle_utils::nat::sub(&self.0, &other.0);
        let (corrected, _) = bouncycastle_utils::nat::add(&diff, &N_LIMBS);
        let mut result = [0u64; 8];
        ct::conditional_select(Condition::<u64>::from_lsb(borrow), &corrected, &diff, &mut result);
        Self(result)
    }

    /// `-self mod n`.
    pub fn negate(&self) -> Self {
        let (diff, _) = bouncycastle_utils::nat::sub(&N_LIMBS, &self.0);
        let mut result = [0u64; 8];
        ct::conditional_select(self.is_zero(), &Self::ZERO.0, &diff, &mut result);
        Self(result)
    }

    /// `self * other mod n`, via Montgomery multiplication.
    pub fn mul(&self, other: &Self) -> Self {
        let t = montgomery::widening_mul::<8, 16>(&self.0, &other.0);
        Self(Self::finish_redc(&t))
    }

    /// Overwrites this value with zero, through a write the compiler may not elide.
    ///
    /// For the signing path, where a value of this type holds `d`, `k` or `k^-1` and would
    /// otherwise stay legible on the stack after the signature is returned. This type is `Copy`
    /// and carries public values too (verification's `u`, `v`, `e`, `r`, `s`), so it is not
    /// wrapped in [`bouncycastle_utils::secret::Secret`] -- that would cost its `Copy`, its `const
    /// ZERO`/`ONE`, and a scrub on every intermediate including the public ones. The trade is that
    /// scrubbing is the caller's job, on every path out of the function; see
    /// `crate::ecdsa`'s `sign_with_k` for the intended use.
    ///
    /// This does not reach values the compiler kept in registers or spilled itself, and is
    /// defence in depth rather than a guarantee.
    pub fn zeroize(&mut self) {
        bouncycastle_utils::secret::zeroize_in_place(&mut self.0);
    }

    /// `self^2`, via a dedicated squaring rather than `self.mul(self)` -- see
    /// [`montgomery::widening_square`]. Used by the exponentiation loops, not by point arithmetic;
    /// see [`crate::hazmat::p256::P256FieldElement::square`] for the measurement behind that split.
    pub fn square(&self) -> Self {
        let t = montgomery::widening_square::<8, 16>(&self.0);
        Self(Self::finish_redc(&t))
    }

    /// Converts a secret scalar (`d` or `k`) into Montgomery form for field arithmetic. See
    /// [`crate::hazmat::p256_scalar::P256ScalarField::from_secret`]'s docs.
    pub fn from_secret(secret: &Bp512r1Scalar) -> Self {
        Self::from_limbs(*secret.limbs())
    }

    /// `self^-1 mod n`, or `0` if `self` is `0`. Fermat's little theorem (`n` is prime) over the
    /// public exponent `n-2`, by the same fixed 4-bit-window exponentiation as
    /// [`crate::hazmat::p256::P256FieldElement::invert`] -- see its docs for the constant-time
    /// argument.
    pub fn invert(&self) -> Self {
        // self^0 .. self^15, indexed by nibble value.
        let mut table = [Self::ONE; 16];
        table[1] = *self;
        for i in 2..16 {
            table[i] = table[i - 1].mul(self);
        }

        let mut result = Self::ONE;
        for limb_idx in (0..8).rev() {
            let limb = N_MINUS_2_LIMBS[limb_idx];
            for nibble_idx in (0..16).rev() {
                for _ in 0..4 {
                    result = result.square();
                }
                // `limb` is one word of a compile-time constant exponent and `nibble_idx` a loop
                // index, so both the index into `table` and this branch depend on public data
                // only: the sequence of operations is fixed at compile time and identical on every
                // call.
                let nibble = ((limb >> (4 * nibble_idx)) & 0xf) as usize;
                if nibble != 0 {
                    result = result.mul(&table[nibble]);
                }
            }
        }
        result
    }

    /// [`montgomery::redc`]'s `(high, extra)` result, reduced to the canonical `< n` value. See
    /// [`crate::hazmat::bp512r1::Bp512r1FieldElement`]'s identical `finish_redc` for the invariant
    /// this relies on and how it was verified for this specific `n`.
    fn finish_redc(t: &[u64; 16]) -> [u64; 8] {
        let (high, extra) = montgomery::redc::<8, 16, 17>(t, &N_LIMBS, N_PRIME);
        let (sum, _) = bouncycastle_utils::nat::add(&high, &R_MOD_N_LIMBS);
        let (diff, borrow) = bouncycastle_utils::nat::sub(&high, &N_LIMBS);
        let mut when_no_extra = [0u64; 8];
        ct::conditional_select(
            Condition::<u64>::from_lsb(borrow),
            &high,
            &diff,
            &mut when_no_extra,
        );
        let mut result = [0u64; 8];
        ct::conditional_select(
            Condition::<u64>::from_lsb(extra),
            &sum,
            &when_no_extra,
            &mut result,
        );
        result
    }
}

impl PartialEq for Bp512r1ScalarField {
    /// Constant-time: every limb is compared regardless of where (or whether) a difference is
    /// found. Comparing Montgomery-form limbs directly is valid: the map `x -> x*R mod n` is a
    /// bijection.
    fn eq(&self, other: &Self) -> bool {
        let mut acc = Condition::<u64>::TRUE;
        for i in 0..8 {
            acc &= Condition::<u64>::is_equal(self.0[i], other.0[i]);
        }
        acc.to_bool()
    }
}

impl Eq for Bp512r1ScalarField {}

fn reduce_once(limbs: [u64; 8]) -> [u64; 8] {
    let mut out = [0u64; 8];
    reduce_once_into(&limbs, &mut out);
    out
}

/// The one conditional subtraction of `n`, of a borrowed value into `out`, in place: `out` takes `limbs - n`, and
/// `limbs` is moved back in under the borrow's mask where the subtraction borrowed. For a
/// secret value, so that no copy of it is staged in a return slot: `limbs` is the caller's and
/// `out` the new `Secret`'s array.
fn reduce_once_into(limbs: &[u64; 8], out: &mut [u64; 8]) {
    out.copy_from_slice(limbs);
    let borrow = bouncycastle_utils::nat::sub_assign(out, &N_LIMBS);
    let keep = Condition::<u64>::from_lsb(borrow);
    for i in 0..8 {
        keep.mov(limbs[i], &mut out[i]);
    }
}

/// A scalar mod `n`, `< n`, held in `Secret`. See [`crate::hazmat::p256_scalar::P256Scalar`]'s
/// docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bp512r1Scalar(Secret<[u64; 8]>);

impl Bp512r1Scalar {
    /// Builds a secret scalar from little-endian `u64` limbs, reducing once if `limbs >= n`.
    pub fn from_limbs(mut limbs: [u64; 8]) -> Self {
        let scalar = Self::from_borrowed_limbs(&limbs);
        bouncycastle_utils::secret::zeroize_in_place(&mut limbs);
        scalar
    }

    /// As [`Self::from_limbs`], from limbs the caller holds (a `Secret`'s, usually): the
    /// reduction is made in the new `Secret` itself, so no by-value copy of the value is staged
    /// on the way. The returned scalar is moved out, which a move does not wipe.
    pub fn from_borrowed_limbs(limbs: &[u64; 8]) -> Self {
        let mut secret = Secret::<[u64; 8]>::new();
        reduce_once_into(limbs, &mut secret);
        Self(secret)
    }

    /// Builds a secret scalar from SEC 1 §2.3.7 big-endian octets, reducing once if `>= n`.
    pub fn from_be_bytes(bytes: &[u8; 64]) -> Self {
        Self::from_limbs(crate::hazmat::bp512r1_sec1::limbs_from_be_bytes(bytes))
    }

    /// Encodes to SEC 1 §2.3.7 big-endian octets.
    pub fn to_be_bytes(&self) -> [u8; 64] {
        crate::hazmat::bp512r1_sec1::be_bytes_from_limbs(&self.0)
    }

    /// The scalar's limbs, for the crate's own multiplier and field-arithmetic implementations to
    /// read. Not exposed outside the crate.
    pub(crate) fn limbs(&self) -> &[u64; 8] {
        &self.0
    }
}

/// A scalar mod `n`, `< n`, held as a plain (non-secret) value. See
/// [`crate::hazmat::p256_scalar::P256PublicScalar`]'s docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bp512r1PublicScalar([u64; 8]);

impl Bp512r1PublicScalar {
    /// Builds a public scalar from little-endian `u64` limbs, reducing once if `limbs >= n`.
    pub fn from_limbs(limbs: [u64; 8]) -> Self {
        Self(reduce_once(limbs))
    }

    /// Returns the scalar's little-endian `u64` limbs, `< n`.
    pub fn to_limbs(&self) -> [u64; 8] {
        self.0
    }

    /// `self^-1 mod n` in **variable time**, as a [`Bp512r1ScalarField`] ready for the arithmetic
    /// that follows, or `0` for `0`. For ECDSA verification's `s` (FIPS 186-5 §6.4.2 step 4),
    /// which is part of the signature and so already public; nothing derived from a private key
    /// or a per-message secret may reach this, which is why it lives on the public scalar type
    /// and not on [`Bp512r1ScalarField`], whose `invert` is the constant-time one. See
    /// [`crate::inverse_vartime`].
    pub fn invert_vartime(&self) -> Bp512r1ScalarField {
        Bp512r1ScalarField::from_limbs(crate::inverse_vartime::mod_inverse(&self.0, &N_LIMBS))
    }
}

impl SecretScalar for Bp512r1Scalar {
    type Limbs = [u64; 8];
    type Bytes = [u8; 64];

    fn from_limbs(limbs: [u64; 8]) -> Self {
        Bp512r1Scalar::from_limbs(limbs)
    }

    fn from_borrowed_limbs(limbs: &[u64; 8]) -> Self {
        Bp512r1Scalar::from_borrowed_limbs(limbs)
    }

    fn from_borrowed_limbs_into(limbs: &[u64; 8], out: &mut Self) {
        reduce_once_into(limbs, &mut out.0);
    }

    fn from_be_bytes(bytes: &[u8; 64]) -> Self {
        Bp512r1Scalar::from_be_bytes(bytes)
    }

    fn to_be_bytes(&self) -> [u8; 64] {
        Bp512r1Scalar::to_be_bytes(self)
    }

    #[inline(never)]
    fn to_be_bytes_into(&self, out: &mut [u8; 64]) {
        crate::hazmat::bp512r1_sec1::be_bytes_from_limbs_into(self.limbs(), out)
    }
}

impl ScalarFieldElement for Bp512r1ScalarField {
    type Limbs = [u64; 8];
    type Secret = Bp512r1Scalar;
    const ZERO: Self = Bp512r1ScalarField::ZERO;
    const ONE: Self = Bp512r1ScalarField::ONE;

    fn from_limbs(limbs: [u64; 8]) -> Self {
        Bp512r1ScalarField::from_limbs(limbs)
    }

    fn to_limbs(&self) -> [u64; 8] {
        Bp512r1ScalarField::to_limbs(self)
    }

    fn is_zero(&self) -> Condition<u64> {
        Bp512r1ScalarField::is_zero(self)
    }

    fn zeroize(&mut self) {
        Bp512r1ScalarField::zeroize(self)
    }

    fn add(&self, other: &Self) -> Self {
        Bp512r1ScalarField::add(self, other)
    }

    fn sub(&self, other: &Self) -> Self {
        Bp512r1ScalarField::sub(self, other)
    }

    fn negate(&self) -> Self {
        Bp512r1ScalarField::negate(self)
    }

    fn mul(&self, other: &Self) -> Self {
        Bp512r1ScalarField::mul(self, other)
    }

    fn square(&self) -> Self {
        Bp512r1ScalarField::square(self)
    }

    fn from_secret(secret: &Bp512r1Scalar) -> Self {
        Bp512r1ScalarField::from_secret(secret)
    }

    fn invert(&self) -> Self {
        Bp512r1ScalarField::invert(self)
    }
}

impl PublicScalar for Bp512r1PublicScalar {
    type Limbs = [u64; 8];
    type Field = Bp512r1ScalarField;

    fn from_limbs(limbs: [u64; 8]) -> Self {
        Bp512r1PublicScalar::from_limbs(limbs)
    }

    fn to_limbs(&self) -> [u64; 8] {
        Bp512r1PublicScalar::to_limbs(self)
    }

    fn invert_vartime(&self) -> Bp512r1ScalarField {
        Bp512r1PublicScalar::invert_vartime(self)
    }
}
