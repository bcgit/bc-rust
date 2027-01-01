//! The source of entropy a DRBG is seeded from, and the operating system as one.

use crate::SP800_90A_DRBG;
#[cfg(feature = "std")]
use crate::hazmat::NewUninitialized;
use bouncycastle_core::errors::{EntropySourceError, RNGError};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};

/// A source of entropy: `Get_entropy_input` of SP 800-90A Rev. 1 Section 9, as an application
/// supplies it to a [`ReseedingDRBG`](crate::ReseedingDRBG). The [crate docs](crate) have an
/// example.
///
/// Nothing of what a source claims can be checked beyond its arithmetic. Its assessment, and its
/// health tests (SP 800-90B), are the implementer's. [`entropy_health_tests`](crate::entropy_health_tests)
/// has tests that a source over raw noise may run inside itself; no DRBG runs them, and a source
/// that meets SP 800-90B has its own.
///
/// The trait is dyn-compatible, and `&mut E` is a source wherever `E` is, `&mut dyn EntropySource`
/// included.
pub trait EntropySource {
    /// Writes bytes that carry at least `min_entropy_bits` bits of min-entropy to the start of
    /// `out`, and returns how many bytes it wrote and how much entropy they carry. A source of
    /// less than full entropy writes more bytes for the same entropy; `out.len()` is the most the
    /// caller takes (Section 9's `max_length`), and its contents on entry mean nothing. The DRBG
    /// refuses an answer whose bytes are all zero, as a source that wrote nothing gives it.
    ///
    /// Each call returns new entropy: no byte is given out twice. The caller wipes `out`, what an
    /// error left in it included; the implementation wipes its own copies.
    ///
    /// # Errors
    /// [`EntropySourceError::OutputBufferTooSmall`] if `out` cannot hold enough, never a shorter
    /// answer; [`EntropySourceError::Unavailable`] if there is no entropy to be had now;
    /// [`EntropySourceError::Failed`] if the source has failed, a health test of its own included.
    /// A failed source goes on returning that until it has been corrected and tested.
    ///
    /// The choice between the last two is the source's and has consequences: after `Unavailable`
    /// the DRBG may ask again, and `Failed` ends the [`ReseedingDRBG`](crate::ReseedingDRBG), which
    /// never asks again. So does an answer the DRBG refuses ([`EntropySourceError::Insufficient`]):
    /// a source that has too little entropy now says `Unavailable`, and does not return the little.
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError>;

    /// Whether every call returns entropy drawn fresh from a noise source, which is what
    /// prediction resistance needs (Section 8.8: it "can be provided only by ensuring that a DRBG
    /// is effectively reseeded with fresh entropy between producing output for consecutive DRBG
    /// requests"). `false` unless the source says otherwise.
    fn is_prediction_resistant(&self) -> bool {
        false
    }

    /// Whether every byte written carries 8 bits of entropy, which is what CTR_DRBG without its
    /// derivation function needs (Section 10.2.1). `false` unless the source says otherwise.
    fn is_full_entropy(&self) -> bool {
        false
    }
}

/// What an [`EntropySource`] supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropySupplied {
    /// The bytes actually written, from the start of the buffer, not the length of the buffer:
    /// the DRBG takes these as the seed, and cannot tell a byte that was not written from one that
    /// was.
    pub len: usize,
    /// The min-entropy of those bytes together, in bits, as the source assesses it: at least
    /// what was asked for, and at most `8 * len`.
    pub entropy_bits: usize,
}

impl<E: EntropySource + ?Sized> EntropySource for &mut E {
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        (**self).get_entropy_out(min_entropy_bits, out)
    }

    fn is_prediction_resistant(&self) -> bool {
        (**self).is_prediction_resistant()
    }

    fn is_full_entropy(&self) -> bool {
        (**self).is_full_entropy()
    }
}

/// The operating system's RNG as an [`EntropySource`]. Only available with the `std` feature.
///
/// It is credited with 6 bits of entropy a byte, and claims neither full entropy nor prediction
/// resistance: what an operating system returns is the output of a generator whose state and
/// reseeding this crate cannot see.
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

/// The entropy [`OsEntropy`] is credited with, in bits a byte: 3/2 of a security strength takes
/// twice the strength in bytes.
#[cfg(feature = "std")]
const OS_ENTROPY_BITS_PER_BYTE: usize = 6;

#[cfg(feature = "std")]
impl EntropySource for OsEntropy {
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        let len = min_entropy_bits.div_ceil(OS_ENTROPY_BITS_PER_BYTE);
        let out = out.get_mut(..len).ok_or(EntropySourceError::OutputBufferTooSmall(len))?;
        getrandom::fill(out).map_err(|_| {
            EntropySourceError::Failed("the operating system's RNG returned an error")
        })?;
        Ok(EntropySupplied { len, entropy_bits: len * OS_ENTROPY_BITS_PER_BYTE })
    }
}

/// Instantiates `drbg` at its highest strength from `source`, through a buffer of
/// `SEED_BUFFER_LEN` bytes.
///
/// The nonce is left empty and its entropy drawn with the entropy input (SP 800-90A Rev. 1
/// Section 9.1, instantiate parameter 2), 3/2 of the strength in all. `fresh` is
/// [`reseed_from`]'s.
pub(crate) fn instantiate_from<D, E, const SEED_BUFFER_LEN: usize>(
    drbg: &mut D,
    source: &mut E,
    personalization_string: &[u8],
    fresh: bool,
) -> Result<(), RNGError>
where
    D: SP800_90A_DRBG,
    E: EntropySource + ?Sized,
{
    // Instantiate Process step 3, ahead of step 6, which obtains the entropy input.
    if personalization_string.len() as u64 > D::MAX_PERSONALIZATION_STRING_LEN {
        return Err(RNGError::GenericError(
            "Personalization string exceeds the maximum length allowed by the DRBG instance",
        ));
    }
    let strength = D::MAX_SECURITY_STRENGTH;
    let mut seed = KeyMaterial::<SEED_BUFFER_LEN>::new();
    draw_seed::<D, E, _>(source, strength.as_int() as usize * 3 / 2, fresh, &mut seed)?;
    // Swapped out and not moved: a move would leave its bytes in this frame, with no drop to
    // zeroize them.
    let seed = core::mem::replace(&mut seed, KeyMaterial::new());
    drbg.instantiate(false, seed, &KeyMaterial::<0>::new(), personalization_string, strength)
}

/// Every DRBG's `new_from_os`, with its panics.
#[cfg(feature = "std")]
pub(crate) fn new_from_os<D: SP800_90A_DRBG + NewUninitialized>() -> D {
    // First, so that with the `fips` feature its gate is asked before any entropy is drawn.
    let mut drbg = D::new_uninitialized();
    instantiate_from::<D, _, 64>(&mut drbg, &mut OsEntropy, b"new_from_os", false).unwrap();
    // Swapped out and not moved: a move would leave the seeded state in this frame, with no
    // drop to zeroize it.
    core::mem::replace(&mut drbg, D::new_uninitialized())
}

/// Reseeds `drbg` from `source`, through a buffer of `SEED_BUFFER_LEN` bytes. Nothing of `drbg`
/// has changed if this returns an error. `fresh` is whether the entropy must be fresh, as
/// prediction resistance needs.
pub(crate) fn reseed_from<D, E, const SEED_BUFFER_LEN: usize>(
    drbg: &mut D,
    source: &mut E,
    additional_input: &[u8],
    fresh: bool,
) -> Result<(), RNGError>
where
    D: SP800_90A_DRBG,
    E: EntropySource + ?Sized,
{
    // Section 9.2, Reseed Process step 3, ahead of step 4, which obtains the entropy input.
    if additional_input.len() as u64 > D::MAX_ADDITIONAL_INPUT_LEN {
        return Err(RNGError::GenericError(
            "Additional input exceeds the maximum length allowed by the DRBG instance",
        ));
    }
    let mut seed = KeyMaterial::<SEED_BUFFER_LEN>::new();
    let strength = D::MAX_SECURITY_STRENGTH;
    draw_seed::<D, E, _>(source, strength.as_int() as usize, fresh, &mut seed)?;
    drbg.reseed(&seed, additional_input)
}

/// Fills `seed` with `entropy_bits` bits of entropy from `source`, or for a DRBG that takes full
/// entropy alone with the bytes it takes. The source writes into `seed` itself, which is
/// zeroized when its owner drops it, whatever this returns.
fn draw_seed<D, E, K>(
    source: &mut E,
    entropy_bits: usize,
    fresh: bool,
    seed: &mut K,
) -> Result<(), RNGError>
where
    D: SP800_90A_DRBG,
    E: EntropySource + ?Sized,
    K: KeyMaterialTrait,
{
    // FIPS 140-3: no entropy is asked for in the error state, in which the DRBG takes no seed.
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::assert_service_operational("A DRBG's entropy source");

    if fresh && !source.is_prediction_resistant() {
        Err(EntropySourceError::Unsuitable("the source does not claim prediction resistance"))?;
    }
    let (entropy_bits, max_len) = match D::FULL_ENTROPY_SEED_LEN {
        Some(len) if source.is_full_entropy() => (8 * len, len),
        Some(_) => Err(EntropySourceError::Unsuitable("the source does not claim full entropy"))?,
        None => (entropy_bits, seed.capacity()),
    };

    let mut drawn = Ok(0);
    do_hazardous_operations(seed, |seed| {
        drawn = checked_entropy(source, entropy_bits, &mut seed.ref_to_bytes_mut()?[..max_len]);
        if let Ok(len) = drawn {
            seed.set_key_len(len)?;
            seed.set_key_type(KeyType::Seed)?;
        }
        Ok(())
    })?;
    drawn?;
    Ok(())
}

/// Draws from `source` and returns the bytes drawn, once what it says it supplied has been
/// checked against what it was asked for, the buffer and the bytes.
fn checked_entropy<E: EntropySource + ?Sized>(
    source: &mut E,
    min_entropy_bits: usize,
    out: &mut [u8],
) -> Result<usize, EntropySourceError> {
    let EntropySupplied { len, entropy_bits } = source.get_entropy_out(min_entropy_bits, out)?;
    let supplied = out.get(..len).ok_or(EntropySourceError::Insufficient)?;
    // A source that wrote nothing leaves the zeros it was given.
    let all_zero = supplied.iter().fold(0, |acc, b| acc | b) == 0;
    if entropy_bits < min_entropy_bits || entropy_bits > 8 * len || all_zero {
        return Err(EntropySourceError::Insufficient);
    }
    Ok(len)
}
