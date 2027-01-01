//! A DRBG that holds its entropy source.

use crate::SP800_90A_DRBG;
use crate::entropy::{EntropySource, instantiate_from, reseed_from};
use crate::hazmat::NewUninitialized;
use bouncycastle_core::errors::{EntropySourceError, RNGError};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use core::num::NonZeroU64;

/// When a [`ReseedingDRBG`] reseeds itself, beside [`ReseedingDRBG::reseed_now`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReseedPolicy {
    /// At the end of the seed life SP 800-90A Rev. 1 sets for the mechanism, 2^48 requests.
    EndOfSeedLife,
    /// Before a request that follows this many since the last seeding, or at the end of the
    /// mechanism's seed life if that comes first.
    EveryRequests(NonZeroU64),
    /// Before every request, the first included: prediction resistance (Section 9.3). It needs a
    /// source that [claims it](EntropySource::is_prediction_resistant).
    PredictionResistance,
}

/// A DRBG, `D`, that seeds itself from an [`EntropySource`] it holds, `E`, and reseeds itself
/// from it as its [`ReseedPolicy`] says. It is an [`RNG`], of `D`'s highest security strength. The
/// [crate docs](crate) have an example.
///
/// `SEED_BUFFER_LEN` is the most bytes one seeding takes from the source. The default, 128,
/// holds the 384 bits of entropy a 256-bit DRBG is instantiated from if the source gives 3 bits
/// a byte or more. For a weaker source give a larger one; with too small a buffer the source
/// answers [`EntropySourceError::OutputBufferTooSmall`], and a DRBG is never made on less entropy
/// than it needs. One too small for any source does not compile:
///
/// ```compile_fail,E0080
/// use bouncycastle_rng::{EntropySource, HashDRBG_SHA512, ReseedPolicy, ReseedingDRBG};
/// # use bouncycastle_core::errors::EntropySourceError;
/// # use bouncycastle_rng::EntropySupplied;
///
/// fn make(source: &mut dyn EntropySource) {
///     // 384 bits are 48 bytes.
///     type DRBG<'a> = ReseedingDRBG<HashDRBG_SHA512, &'a mut dyn EntropySource, 47>;
///     let _ = DRBG::new(source, b"", ReseedPolicy::EndOfSeedLife);
/// }
/// # struct S;
/// # impl EntropySource for S {
/// #     fn get_entropy_out(&mut self, _: usize, _: &mut [u8])
/// #         -> Result<EntropySupplied, EntropySourceError> {
/// #         Err(EntropySourceError::Unavailable)
/// #     }
/// # }
/// # make(&mut S);
/// ```
///
/// # When the source fails
///
/// A call that needed entropy it did not get returns [`RNGError::EntropySourceError`] with the
/// reason, and no output. What follows is SP 800-90A Rev. 1 Section 11.4's, by the error's class:
///
/// * [`EntropySourceError::Unavailable`], [`OutputBufferTooSmall`] and [`Unsuitable`]: the DRBG is
///   as it was before the call, and the same call may be made again. Once a reseed is due, every
///   request asks the source until one is supplied.
/// * [`EntropySourceError::Failed`], and [`Insufficient`], which is an answer the DRBG refused (too
///   little entropy, a length or an amount that cannot be, or bytes all zero): catastrophic
///   ([`EntropySourceError::is_catastrophic`] has why). The DRBG's state is zeroized, and this and
///   every later call, whatever it is, returns that error without asking the source again. The
///   application sees to the source and makes a new `ReseedingDRBG`.
///
/// A failure in [`Self::new`] makes no DRBG, whatever its class.
///
/// [`OutputBufferTooSmall`]: EntropySourceError::OutputBufferTooSmall
/// [`Unsuitable`]: EntropySourceError::Unsuitable
/// [`Insufficient`]: EntropySourceError::Insufficient
///
/// # A copied process
///
/// Two processes that come of a `fork`, or of a virtual machine's snapshot, hold the same DRBG
/// and produce the same output. This type does not notice; call [`Self::reseed_now`] in each.
pub struct ReseedingDRBG<D, E, const SEED_BUFFER_LEN: usize = 128> {
    /// The DRBG, or the catastrophic error that ended it: Section 11.4.2's error state.
    drbg: Result<D, EntropySourceError>,
    source: E,
    policy: ReseedPolicy,
    /// The requests answered since `drbg` was last seeded.
    requests: u64,
}

impl<D, E, const SEED_BUFFER_LEN: usize> ReseedingDRBG<D, E, SEED_BUFFER_LEN>
where
    D: SP800_90A_DRBG + NewUninitialized,
    E: EntropySource,
{
    const SEED_BUFFER_HOLDS_FULL_ENTROPY_SEED: () = {
        let least = match D::FULL_ENTROPY_SEED_LEN {
            Some(len) => len,
            None => (D::MAX_SECURITY_STRENGTH.as_int() as usize * 3 / 2).div_ceil(8),
        };
        assert!(
            SEED_BUFFER_LEN >= least,
            "SEED_BUFFER_LEN is too short for a seed of full entropy"
        );
    };

    /// Instantiates a DRBG from `source`, at the highest security strength `D` has.
    ///
    /// `personalization_string` is Section 8.7.1's, "optional (but recommended)": what tells this
    /// instance from others, such as a device's serial number and the use the DRBG is for. It may
    /// be empty. There is no nonce to give: its entropy is drawn with the entropy input, 3/2 of
    /// the strength in all (Section 9.1).
    ///
    /// The DRBG comes back inside the `Result`. `?` or `unwrap` moves it out, and the move leaves a
    /// copy of the seeded state in the caller's frame, where nothing zeroizes it. A caller that
    /// wants none left borrows the DRBG where it was returned, as the example in the
    /// [crate docs](crate) does, and its drop zeroizes the one copy:
    ///
    /// ```text
    /// let mut made = ReseedingDRBG::new(source, personalization_string, policy);
    /// let rng = match made {
    ///     Ok(ref mut rng) => rng,
    ///     Err(e) => return Err(e),
    /// };
    /// ```
    ///
    /// # Errors
    /// [`RNGError::EntropySourceError`] if the source did not supply the seed, or does not claim
    /// what `policy` or `D` needs; [`RNGError::GenericError`] if `personalization_string` is longer
    /// than `D` takes, and then the source is asked for nothing.
    ///
    /// # Panics
    /// With the `fips` feature, as [`NewUninitialized::new_uninitialized`], before the source is
    /// asked for anything.
    pub fn new(
        source: E,
        personalization_string: &[u8],
        policy: ReseedPolicy,
    ) -> Result<Self, RNGError> {
        let mut seeded = Self::uninstantiated(D::new_uninitialized(), source, policy);
        seeded.instantiate(personalization_string)?;
        // Swapped out and not moved: a move would leave the seeded state in this frame, with no
        // drop to zeroize it.
        let drbg = core::mem::replace(&mut seeded.drbg, Ok(D::new_uninitialized()));
        Ok(Self { drbg, ..seeded })
    }

    /// One over `drbg`, which is not instantiated; [`Self::instantiate`] comes next. The DRBGs'
    /// self-tests start here, with a `drbg` their gate has not been asked for.
    pub(crate) fn uninstantiated(drbg: D, source: E, policy: ReseedPolicy) -> Self {
        const { Self::SEED_BUFFER_HOLDS_FULL_ENTROPY_SEED };
        Self { drbg: Ok(drbg), source, policy, requests: 0 }
    }

    /// Instantiates the DRBG from its source, as [`Self::new`] says.
    pub(crate) fn instantiate(&mut self, personalization_string: &[u8]) -> Result<(), RNGError> {
        instantiate_from::<D, E, SEED_BUFFER_LEN>(
            not_ended(&mut self.drbg)?,
            &mut self.source,
            personalization_string,
            self.policy == ReseedPolicy::PredictionResistance,
        )
    }

    /// Reseeds the DRBG from its source now, with `additional_input`, which may be empty.
    ///
    /// # Errors
    /// [`RNGError::EntropySourceError`] if the source did not supply the seed;
    /// [`RNGError::GenericError`] if `additional_input` is longer than `D` takes, and then the
    /// source is asked for nothing. After a catastrophic failure of the source, that error again
    /// (see [`Self`], "When the source fails").
    pub fn reseed_now(&mut self, additional_input: &[u8]) -> Result<(), RNGError> {
        let reseeded = reseed_from::<D, E, SEED_BUFFER_LEN>(
            not_ended(&mut self.drbg)?,
            &mut self.source,
            additional_input,
            self.policy == ReseedPolicy::PredictionResistance,
        );
        // SP 800-90A Rev. 1 Section 11.4.2: "the DRBG shall enter an error state". The state is
        // zeroized by the drop of the DRBG. No uninitialized one takes its place: making one asks
        // the FIPS 140-3 gate, which panics in the module's error state, and never returns to a
        // self-test that runs this.
        if let Err(RNGError::EntropySourceError(e)) = &reseeded
            && e.is_catastrophic()
        {
            self.drbg = Err(e.clone());
        }
        reseeded?;
        self.requests = 0;
        Ok(())
    }

    /// [`SP800_90A_DRBG::generate_out`], after a reseed if one is due, which then takes
    /// `additional_input` in place of the request (Section 9.3.1 step 7).
    ///
    /// # Errors
    /// Those of [`SP800_90A_DRBG::generate_out`] but [`RNGError::ReseedRequired`], and
    /// [`RNGError::EntropySourceError`] if a reseed was due and the source did not supply the
    /// seed, or has failed before (see [`Self`], "When the source fails"). On any error `out` is
    /// left zeroized.
    pub fn generate_out(
        &mut self,
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, RNGError> {
        out.fill(0);
        self.request(additional_input, out.len(), |drbg, additional_input| {
            drbg.generate_out(additional_input, out)
        })
    }

    /// [`Self::generate_out`] into `out`, as [`SP800_90A_DRBG::generate_keymaterial_out`] fills
    /// and labels it.
    ///
    /// # Errors
    /// As [`Self::generate_out`].
    pub fn generate_keymaterial_out<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        additional_input: &[u8],
        out: &mut K,
    ) -> Result<usize, RNGError> {
        out.zeroize();
        self.request(additional_input, out.capacity(), |drbg, additional_input| {
            drbg.generate_keymaterial_out(additional_input, out)
        })
    }

    /// The generate process of SP 800-90A Rev. 1 Section 9.3.1 for a request of `len` bytes,
    /// `generate` being its step 8 on the DRBG with the additional input left for it.
    fn request(
        &mut self,
        additional_input: &[u8],
        len: usize,
        mut generate: impl FnMut(&mut D, &[u8]) -> Result<usize, RNGError>,
    ) -> Result<usize, RNGError> {
        let drbg = not_ended(&mut self.drbg)?;

        // Steps 2 and 4: a request over the limits is refused before any reseed. The DRBG does
        // it, with its own error.
        let refused = len as u64 > D::MAX_BYTES_PER_REQUEST
            || additional_input.len() as u64 > D::MAX_ADDITIONAL_INPUT_LEN;
        let due = match self.policy {
            ReseedPolicy::EndOfSeedLife => false,
            ReseedPolicy::EveryRequests(n) => self.requests >= n.get(),
            ReseedPolicy::PredictionResistance => true,
        };

        // Step 7, when a reseed is due: 7.1 reseed with the additional input, and 7.4
        // "additional_input = the Null string". Step 9: the same when the mechanism says that its
        // seed life has ended.
        let mut result = if due && !refused {
            Err(RNGError::ReseedRequired)
        } else {
            generate(drbg, additional_input)
        };
        if result == Err(RNGError::ReseedRequired) {
            self.reseed_now(additional_input)?;
            result = generate(not_ended(&mut self.drbg)?, &[]);
        }
        if result.is_ok() {
            self.requests = self.requests.saturating_add(1);
        }
        result
    }
}

/// Section 11.4.2: "The DRBG shall not perform any instantiate, generate or reseed operations while
/// in the error state".
fn not_ended<D>(drbg: &mut Result<D, EntropySourceError>) -> Result<&mut D, RNGError> {
    drbg.as_mut().map_err(|e| RNGError::EntropySourceError(e.clone()))
}

/// As the DRBGs themselves implement it, each method with the additional input they give it.
impl<D, E, const SEED_BUFFER_LEN: usize> RNG for ReseedingDRBG<D, E, SEED_BUFFER_LEN>
where
    D: SP800_90A_DRBG + NewUninitialized,
    E: EntropySource,
{
    fn next_int(&mut self) -> Result<u32, RNGError> {
        let mut out = [0u8; 4];
        self.generate_out(b"next_int", &mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.generate_out(b"next_bytes_out", out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.generate_keymaterial_out(b"fill_keymaterial", out)
    }

    fn security_strength(&self) -> SecurityStrength {
        D::MAX_SECURITY_STRENGTH
    }
}
