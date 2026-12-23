//! Creating and recombining shares: SAM TSS v1.0 Sections 2.2.1 and 2.2.2.

use crate::tss1::field::{inv, mul};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use bouncycastle_core::errors::RNGError;
#[cfg(feature = "alloc")]
use bouncycastle_core::key_material::SecretVec;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{RNG, RNGExt};
use bouncycastle_utils::secret::{Secret, zeroize_in_place};
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use core::fmt;
use core::marker::PhantomData;
use core::num::NonZeroU8;

/// The longest secret TSS1 splits: 65,534 bytes (Section 2.2.1).
pub const MAX_SECRET_LEN: usize = 65_534;

/// The most shares a secret is split into, and so the highest threshold: 255 (Section 2.2.1).
pub const MAX_SHARES: usize = 255;

/// The random coefficients are drawn at most this many bytes at a time: for as many bytes of the
/// secret as fit, at `threshold - 1` bytes each, which is at most 254.
const RANDOM_BLOCK_LEN: usize = 256;

/// How much stack is overwritten after shares are dealt and after a secret is interpolated, in
/// 64-bit words. [`deal`] and [`interpolate`] run in frames of their own, which with the field
/// arithmetic below them hold bytes of the secret, of the coefficients and of the shares: 584
/// and 464 bytes of stack in the x86-64 release build (rustc 1.97 nightly), so the wipe has about
/// as much again in hand for a compiler or a target that lays the frames out less tightly. An
/// RNG's frames lie below `deal`'s and can run deeper (a HashDRBG_SHA512 draw uses 1392 bytes);
/// what an RNG leaves on its stack is the RNG's to wipe. Checked by
/// `dev_scripts/check_symmetric_stack.sh`; an unoptimised build's frames are not covered.
const WIPED_STACK_WORDS: usize = 128;

mod sealed {
    pub trait Sealed {}
}

/// The irreducible polynomial of the field TSS1 works in (Section 2.1): [`Poly011B`] or
/// [`Poly011D`]. Shares are recombined over the polynomial they were made over.
pub trait TSS1Polynomial: sealed::Sealed {
    /// The polynomial's coefficients as bits, `x^8` included: `0x11B` or `0x11D`.
    const POLYNOMIAL: u32;
}

/// `{01}{1B}`, `x^8 + x^4 + x^3 + x + 1`: the polynomial of AES, which the specification calls
/// 011B.
pub struct Poly011B;

/// `{01}{1D}`, `x^8 + x^4 + x^3 + x^2 + 1`: the polynomial of the RSA BSAFE SDKs, which the
/// specification calls 011D.
pub struct Poly011D;

impl sealed::Sealed for Poly011B {}
impl TSS1Polynomial for Poly011B {
    const POLYNOMIAL: u32 = 0x11B;
}

impl sealed::Sealed for Poly011D {}
impl TSS1Polynomial for Poly011D {
    const POLYNOMIAL: u32 = 0x11D;
}

/// TSS1 over the polynomial `P`, used through [`TSS1_011B`] and [`TSS1_011D`]. It holds nothing:
/// its functions are associated ones.
pub struct TSS1<P: TSS1Polynomial> {
    _polynomial: PhantomData<P>,
}

/// TSS1 over [`Poly011B`], the specification's Polynomial 1.
#[allow(non_camel_case_types)]
pub type TSS1_011B = TSS1<Poly011B>;

/// TSS1 over [`Poly011D`], the specification's Polynomial 2.
#[allow(non_camel_case_types)]
pub type TSS1_011D = TSS1<Poly011D>;

/// Errors of TSS1's splitting and recombination. Implements [`core::error::Error`].
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TSS1Error {
    /// The secret to split is longer than [`MAX_SECRET_LEN`] bytes, or the shares to recombine are
    /// longer than its shares can be.
    SecretTooLong,
    /// The number of shares to make is below the threshold or above [`MAX_SHARES`].
    InvalidShareCount,
    /// A buffer is too short: a share buffer of [`TSS1::split_out`], or the secret's of
    /// [`TSS1::recombine_out`]. The `usize` is the length it needs.
    OutputBufferTooSmall(usize),
    /// Fewer shares than the threshold were given to recombine.
    NotEnoughShares,
    /// A share to recombine is empty, so has no ID, or has the ID 0, which no share has.
    InvalidShare,
    /// The shares to recombine are not all of one length.
    ShareLengthMismatch,
    /// Two of the shares to recombine have the same ID.
    DuplicateShareId,
    /// The RNG failed or delivered short, or is weaker than 256 bits
    /// ([`RNGError::SecurityStrengthInsufficientForAlgorithm`]).
    RNGError(RNGError),
    /// Only with the `fips` cargo feature: the FIPS 140-3 module-wide gate refused the call,
    /// because the module is in the error state or the software integrity test of a program built
    /// with it failed. Nothing is split or recombined; the status is `Failed`.
    #[cfg(feature = "fips")]
    SelfTestNotPassed(bouncycastle_core::fips::SelfTestStatus),
}

impl fmt::Display for TSS1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretTooLong => f.write_str("the secret is longer than TSS1's 65,534 bytes"),
            Self::InvalidShareCount => {
                f.write_str("the number of shares must be at least the threshold and at most 255")
            }
            Self::OutputBufferTooSmall(len) => {
                write!(f, "the output buffer must be at least {len} bytes")
            }
            Self::NotEnoughShares => f.write_str("fewer shares than the threshold"),
            Self::InvalidShare => f.write_str("a share is empty or has the ID 0"),
            Self::ShareLengthMismatch => f.write_str("the shares are not all of one length"),
            Self::DuplicateShareId => f.write_str("two shares have the same ID"),
            Self::RNGError(_) => f.write_str("the RNG failed or is weaker than 256 bits"),
            #[cfg(feature = "fips")]
            Self::SelfTestNotPassed(s) => write!(f, "FIPS 140-3 self-test not passed: {s:?}"),
        }
    }
}

impl core::error::Error for TSS1Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::RNGError(e) => Some(e),
            _ => None,
        }
    }
}

impl From<RNGError> for TSS1Error {
    fn from(e: RNGError) -> Self {
        Self::RNGError(e)
    }
}

impl<P: TSS1Polynomial> TSS1<P> {
    /// The length of each share of a `secret_len`-byte secret: the ID and then one byte per byte
    /// of the secret.
    pub const fn split_out_len(secret_len: usize) -> usize {
        secret_len.saturating_add(1)
    }

    /// Splits `secret` into `shares.len()` shares, any `threshold` of which recombine to it
    /// (Section 2.2.1). Returns the length of a share, [`split_out_len`](Self::split_out_len).
    ///
    /// The share written to `shares[k]` has the ID `k + 1`, its first byte. Each buffer is
    /// zeroized first and may be longer than a share; what follows the share stays zero.
    ///
    /// The polynomial coefficients are drawn from `rng`, `threshold - 1` bytes per byte of the
    /// secret. With a threshold of 1 or an empty secret there are none, and `rng` is not
    /// consulted.
    ///
    /// # Errors
    /// The buffers are all zero after any error.
    ///
    /// * [`TSS1Error::SecretTooLong`] if `secret` is longer than [`MAX_SECRET_LEN`].
    /// * [`TSS1Error::InvalidShareCount`] if there are fewer buffers than `threshold`, or more
    ///   than [`MAX_SHARES`].
    /// * [`TSS1Error::OutputBufferTooSmall`] if a buffer is shorter than a share.
    /// * [`TSS1Error::RNGError`] if `rng` fails or delivers short, and with
    ///   [`RNGError::SecurityStrengthInsufficientForAlgorithm`] if the split draws from it and its
    ///   strength is below [`SecurityStrength::_256bit`].
    /// * With the `fips` cargo feature, `TSS1Error::SelfTestNotPassed`, before any other check,
    ///   if the FIPS 140-3 module-wide gate refuses; see [the module docs](crate::tss1#the-fips-feature).
    pub fn split_out(
        secret: &[u8],
        threshold: NonZeroU8,
        rng: &mut dyn RNG,
        shares: &mut [&mut [u8]],
    ) -> Result<usize, TSS1Error> {
        for share in shares.iter_mut() {
            share.fill(0);
        }
        crate::service_gate::admit_sharing()?;
        let share_len = check_split(secret.len(), threshold, shares.len())?;
        if shares.iter().any(|share| share.len() < share_len) {
            return Err(TSS1Error::OutputBufferTooSmall(share_len));
        }
        check_rng(rng, secret.len(), threshold)?;
        let dealt =
            in_wiped_frame::<WIPED_STACK_WORDS, _>(|| deal::<P>(secret, threshold, rng, shares));
        if let Err(e) = dealt {
            // A draw failed part way: what was written is shares of a partial split.
            for share in shares.iter_mut() {
                for byte in share.iter_mut() {
                    zeroize_in_place(byte);
                }
            }
            return Err(e.into());
        }
        Ok(share_len)
    }

    /// As [`split_out`](Self::split_out), into `n` new shares, with the IDs 1 to `n` in order.
    ///
    /// Only available with the `alloc` feature.
    ///
    /// # Errors
    /// As [`split_out`](Self::split_out), [`TSS1Error::InvalidShareCount`] for an `n` below
    /// `threshold`, and `TSS1Error::SelfTestNotPassed` before anything is allocated.
    #[cfg(feature = "alloc")]
    pub fn split(
        secret: &[u8],
        threshold: NonZeroU8,
        n: NonZeroU8,
        rng: &mut dyn RNG,
    ) -> Result<Vec<SecretVec>, TSS1Error> {
        crate::service_gate::admit_sharing()?;
        // Checked before anything is allocated, then again by `split_out`.
        let share_len = check_split(secret.len(), threshold, usize::from(n.get()))?;
        let mut shares: Vec<SecretVec> = (0..n.get()).map(|_| SecretVec::new(share_len)).collect();
        let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|share| &mut **share).collect();
        Self::split_out(secret, threshold, rng, &mut buffers)?;
        Ok(shares)
    }

    /// The length of the secret that shares of `share_len` bytes recombine to: one less, for the
    /// ID.
    pub const fn recombine_out_len(share_len: usize) -> usize {
        share_len.saturating_sub(1)
    }

    /// Recombines a secret from `threshold` of its shares (Section 2.2.2) into `out`, which is
    /// zeroized first and may be longer than the secret. Returns the secret's length,
    /// [`recombine_out_len`](Self::recombine_out_len) of the shares'.
    ///
    /// The shares are as [`split_out`](Self::split_out) writes them, in any order. Of more than
    /// `threshold`, the first `threshold` are used and the rest are not read.
    ///
    /// Nothing in a share says what it is a share of: shares of different secrets, a share that
    /// has been altered, or a threshold or polynomial other than the split's recombine in general
    /// to bytes that are not the secret, with no error.
    ///
    /// # Errors
    /// `out` is all zero after any error. Each is a property of the shares used:
    ///
    /// * [`TSS1Error::NotEnoughShares`] if there are fewer than `threshold`.
    /// * [`TSS1Error::InvalidShare`] if the first is empty, or one has the ID 0.
    /// * [`TSS1Error::SecretTooLong`] if they are longer than a share of a [`MAX_SECRET_LEN`]-byte
    ///   secret.
    /// * [`TSS1Error::ShareLengthMismatch`] if they are not all of one length.
    /// * [`TSS1Error::DuplicateShareId`] if two have the same ID.
    /// * [`TSS1Error::OutputBufferTooSmall`] if `out` is shorter than the secret.
    /// * With the `fips` cargo feature, `TSS1Error::SelfTestNotPassed`, before any other check,
    ///   if the FIPS 140-3 module-wide gate refuses; see [the module docs](crate::tss1#the-fips-feature).
    pub fn recombine_out(
        shares: &[&[u8]],
        threshold: NonZeroU8,
        out: &mut [u8],
    ) -> Result<usize, TSS1Error> {
        out.fill(0);
        crate::service_gate::admit_sharing()?;
        let (used, secret_len) = check_recombine(shares, threshold)?;
        let Some(secret) = out.get_mut(..secret_len) else {
            return Err(TSS1Error::OutputBufferTooSmall(secret_len));
        };
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| interpolate::<P>(used, secret));
        Ok(secret_len)
    }

    /// As [`recombine_out`](Self::recombine_out), into a new [`SecretVec`] of the secret's length.
    ///
    /// Only available with the `alloc` feature.
    ///
    /// # Errors
    /// As [`recombine_out`](Self::recombine_out), but for the buffer.
    #[cfg(feature = "alloc")]
    pub fn recombine(shares: &[&[u8]], threshold: NonZeroU8) -> Result<SecretVec, TSS1Error> {
        crate::service_gate::admit_sharing()?;
        let (used, secret_len) = check_recombine(shares, threshold)?;
        let mut secret = SecretVec::new(secret_len);
        in_wiped_frame::<WIPED_STACK_WORDS, _>(|| interpolate::<P>(used, &mut secret));
        Ok(secret)
    }
}

/// CheckErrors of Section 2.2.1 for a split of a `secret_len`-byte secret into `n` shares; returns
/// the share length. The bounds on `m` itself are its type's: `NonZeroU8` is 1 to 255.
///
/// The section's share IDs are not inputs here: they are 1 to `n`, which are unique and within
/// 1 to 255 by construction, and are what its test vectors use.
fn check_split(secret_len: usize, threshold: NonZeroU8, n: usize) -> Result<usize, TSS1Error> {
    // "if L < 0 or L > 65,534 then throw an error"
    if secret_len > MAX_SECRET_LEN {
        return Err(TSS1Error::SecretTooLong);
    }
    // "if n < m or n > 255 then throw an error"
    if n < usize::from(threshold.get()) || n > MAX_SHARES {
        return Err(TSS1Error::InvalidShareCount);
    }
    Ok(secret_len + 1)
}

/// Refuses an RNG of less than 256 bits of strength, when the split draws from it at all: holders
/// of `threshold - 1` shares who can predict the coefficients recover the secret, and nothing here
/// says how strong the secret is, so the RNG must be as strong as any secret can be. Not in the specification, which takes the random bytes as an input.
fn check_rng(rng: &dyn RNG, secret_len: usize, threshold: NonZeroU8) -> Result<(), TSS1Error> {
    let draws = threshold.get() > 1 && secret_len > 0;
    if draws && rng.security_strength() < SecurityStrength::_256bit {
        return Err(TSS1Error::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm));
    }
    Ok(())
}

/// CalculateShares of Section 2.2.1, into `shares`, which `split_out` has checked: at most 255
/// of them, each at least one byte longer than `secret`.
///
/// The section's pseudocode builds the whole matrix `S` (`S[j][0] = secret[j]`,
/// `S[j][k] = R[(m - 1) * j + k - 1]` for `k = 1 .. m - 1`) and then evaluates every share. This
/// takes a run of bytes of the secret at a time, draws their part of `R` from the RNG in the same
/// order, and evaluates every share at those bytes, so that no more than one block of `R` is
/// ever held. (The pseudocode also sets `S[j][0]` inside the loop over `k`, which a threshold of
/// 1 never enters; here it is set for every threshold.)
fn deal<P: TSS1Polynomial>(
    secret: &[u8],
    threshold: NonZeroU8,
    rng: &mut dyn RNG,
    shares: &mut [&mut [u8]],
) -> Result<(), RNGError> {
    // "share[i][0] = share_id[i]", with the IDs 1 to n.
    for (share, id) in shares.iter_mut().zip(1..=u8::MAX) {
        share[0] = id;
    }

    // The coefficients of each byte of the secret after its own, `m - 1` bytes of R.
    let per_byte = usize::from(threshold.get() - 1);
    // At least 1, since `per_byte` is at most 254.
    let bytes_per_draw = RANDOM_BLOCK_LEN / per_byte.max(1);
    let mut random = Secret::<[u8; RANDOM_BLOCK_LEN]>::new();
    for (draw, chunk) in secret.chunks(bytes_per_draw).enumerate() {
        let drawn = &mut random[..per_byte * chunk.len()];
        if !drawn.is_empty() {
            rng.next_bytes_exact_out(drawn)?;
        }
        for (offset, &secret_byte) in chunk.iter().enumerate() {
            let j = draw * bytes_per_draw + offset;
            let coefficients = &drawn[offset * per_byte..(offset + 1) * per_byte];
            // "share[i][j + 1] = F(shares[i][0], S[j])"
            for share in shares.iter_mut() {
                share[j + 1] = evaluate::<P>(secret_byte, coefficients, share[0]);
            }
        }
    }
    Ok(())
}

/// `F(X, S_j)` of Section 2.2.1, `S_j[0] + S_j[1] X + ... + S_j[m-1] X^(m-1)`, for
/// `S_j = (secret_byte, coefficients[0], .., coefficients[m - 2])`, by Horner's rule: the same
/// polynomial, with one multiplication per coefficient and no powers of `X`.
fn evaluate<P: TSS1Polynomial>(secret_byte: u8, coefficients: &[u8], x: u8) -> u8 {
    let mut result = 0u8;
    for &coefficient in coefficients.iter().rev() {
        result = mul::<P>(result, x) ^ coefficient;
    }
    mul::<P>(result, x) ^ secret_byte
}

/// CheckErrors of Section 2.2.2, which compares the lengths of the `m` shares used, and the checks
/// the section leaves to GF_DIV: the IDs must be nonzero and distinct, since `L_(i)(U)` divides
/// by `U[j] + U[i]` (Section 2.1.1 item 4, "If Y is zero, an error condition is returned"), and
/// an ID of 0 is no share's (Section 2.2.1 gives them 1 to 255). Returns the shares used and the
/// secret's length.
fn check_recombine<'s, 'a>(
    shares: &'s [&'a [u8]],
    threshold: NonZeroU8,
) -> Result<(&'s [&'a [u8]], usize), TSS1Error> {
    // "If more than m shares are provided, a subset of m of the shares is selected": the first m.
    let Some(used) = shares.get(..usize::from(threshold.get())) else {
        return Err(TSS1Error::NotEnoughShares);
    };
    // `used` holds `m >= 1` shares. "set length0 = length(share[0])"
    let share_len = used[0].len();
    if share_len == 0 {
        return Err(TSS1Error::InvalidShare);
    }
    if share_len > MAX_SECRET_LEN + 1 {
        return Err(TSS1Error::SecretTooLong);
    }
    for (i, share) in used.iter().enumerate() {
        // "if length(share[i]) not equal length0 then throw an error"
        if share.len() != share_len {
            return Err(TSS1Error::ShareLengthMismatch);
        }
        let id = share[0];
        if id == 0 {
            return Err(TSS1Error::InvalidShare);
        }
        if used[..i].iter().any(|earlier| earlier[0] == id) {
            return Err(TSS1Error::DuplicateShareId);
        }
    }
    Ok((used, share_len - 1))
}

/// RecombineShares of Section 2.2.2, into `secret`, from the `m` shares `check_recombine`
/// passed: `secret[j] = I(U, V_j) = sum over i of L_(i)(U) * V_j[i]`, where `U[i]` is share `i`'s
/// ID and `V_j[i]` its byte `j + 1`.
///
/// (The pseudocode writes `V[j] = share[i][j + 1]` with its loop over `i` running through
/// `length0`; the vector is byte `i + 1` of every share `j`, for `i` below `length0 - 1`.)
fn interpolate<P: TSS1Polynomial>(shares: &[&[u8]], secret: &mut [u8]) {
    // `L_(i)(U) = prod over j != i of U[j] / (U[j] + U[i])`, the Lagrange basis polynomial of
    // `U[i]` at 0 (the section's "j = 0 ... m" is Appendix D.2's "j = 0...m – 1"). The products of
    // the numerators and of the denominators are taken first, for one division per share, which
    // the field's commutativity makes the same value. The IDs are public, and so are these.
    let mut lagrange = [0u8; MAX_SHARES];
    for (i, (share_i, l_i)) in shares.iter().zip(lagrange.iter_mut()).enumerate() {
        let (mut numerator, mut denominator) = (1u8, 1u8);
        for (j, share_j) in shares.iter().enumerate() {
            if j != i {
                numerator = mul::<P>(numerator, share_j[0]);
                denominator = mul::<P>(denominator, share_j[0] ^ share_i[0]);
            }
        }
        *l_i = mul::<P>(numerator, inv::<P>(denominator));
    }

    for (j, byte) in secret.iter_mut().enumerate() {
        // `I(U, V_j) = GF_SUM(X[i], m)` with `X[i] = GF_PROD(L_(i)(U), V_j[i])`.
        let mut sum = 0u8;
        for (share, &l_i) in shares.iter().zip(lagrange.iter()) {
            sum ^= mul::<P>(l_i, share[j + 1]);
        }
        *byte = sum;
    }
}
