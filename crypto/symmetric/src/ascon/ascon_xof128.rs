//! Ascon-XOF128 extendable-output function (NIST SP 800-232 §5.2).
//!
//! Sponge mode over `Ascon-p[12]` with rate = 64 bits and capacity = 256 bits.
//! Input absorption and output squeezing are represented by separate Rust types:
//! [`AsconXOF128`] accepts input, while [`AsconXOF128Squeezer`] produces the
//! extendable output stream.

use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, FinishToken, Hash, HashOneShot, Suspendable, XOF, XOFOneShot, XOFSqueezer,
};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::suspendable_state::{add_lib_ver, check_lib_ver};

use crate::ascon::ASCON_XOF128_NAME;
use crate::ascon::sponge::{RATE, Sponge};

/// Nominal hash-view output length for Ascon-XOF128.
///
/// XOFs do not have an inherent output length. The [`Hash`] view therefore uses
/// twice the 128-bit security strength, matching the convention used for SHAKE128.
const NOMINAL_OUTPUT_LEN: usize = 32;

/// Ascon-XOF128 as specified in NIST SP 800-232.
#[derive(Clone)]
pub struct AsconXOF128 {
    sponge: Sponge,
}

impl AsconXOF128 {
    /// Creates a new Ascon-XOF128 instance.
    ///
    /// # Panics
    /// With the `fips` feature, if the Ascon-Hash256 self-test (`ascon::hash_self_test`), which
    /// covers Ascon-XOF128, fails or has failed, or the module is in the FIPS 140-3 error state.
    /// The first Ascon-Hash256, Ascon-XOF128 or Ascon-CXOF128 runs the self-test if it has not
    /// run.
    ///
    /// Calling `bouncycastle_fips::power_on_self_tests()` at startup reports a self-test failure
    /// there as an `Err` instead. Once that has succeeded, this panics only after a later failure
    /// that was itself reported as an `Err`: of `bouncycastle_fips::run_self_tests()`, or of a
    /// pair-wise consistency test in ECDSA or ECC CDH key generation.
    pub fn new() -> Self {
        // Precomputed state after the initialization permutation
        // (SP 800-232 Table 12).
        Self {
            sponge: Sponge::from_state([
                0xDA82CE768D9447EB, 0xCC7CE6C75F1EF969, 0xE7508FD780085631, 0x0EE0EA53416B58CC,
                0xE0547524DB6F0BDE,
            ]),
        }
    }

    /// Produces the next `output.len()` bytes of the XOF stream; the absorb phase was ended by
    /// [`XOF::into_squeezer`], [`XOF::finish_xof_into`] or the hash final.
    fn squeeze_into(&mut self, output: &mut [u8]) -> usize {
        output.fill(0);
        self.sponge.squeeze(output);
        output.len()
    }
}

impl Default for AsconXOF128 {
    /// Same as [`Self::new`].
    ///
    /// # Panics
    /// As [`Self::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl Algorithm for AsconXOF128 {
    const ALG_NAME: &'static str = ASCON_XOF128_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// The output-producing half of [`AsconXOF128`].
///
/// Calling [`XOF::into_squeezer`] consumes the absorbing `AsconXOF128`, so once
/// output begins there is no longer an object on which [`Hash::do_update`] can
/// be called.
#[derive(Clone)]
pub struct AsconXOF128Squeezer {
    xof: AsconXOF128,
}

impl XOFSqueezer for AsconXOF128Squeezer {
    fn do_output_out(&mut self, output: &mut [u8]) -> usize {
        self.xof.squeeze_into(output)
    }
}

impl Hash for AsconXOF128 {
    /// Ascon-XOF128 absorbs at a rate of 64 bits.
    fn block_bitlen(&self) -> usize {
        RATE * 8
    }

    /// Nominal digest size used when Ascon-XOF128 is viewed through [`Hash`].
    fn output_len(&self) -> usize {
        NOMINAL_OUTPUT_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        // An AsconXOF128 still in use is in the absorbing phase: into_squeezer() consumes it
        // before output can begin, and a hash final ends it.
        debug_assert!(
            !self.sponge.squeezing(),
            "a reachable AsconXOF128 must not already be squeezing"
        );

        self.sponge.absorb(data);
    }

    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        let output_len = self.output_len();
        let written = output_len.min(output.len());

        // Hash::do_final_out requires bytes beyond output_len to be zero.
        output[written..].fill(0);

        self.sponge.finish_absorb();
        self.squeeze_into(&mut output[..written])
    }

    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        if num_bits > 7 {
            return Err(HashError::InvalidLength("num_bits must be in the range [0,7]"));
        }

        if num_bits != 0 {
            return Err(HashError::InvalidInput(
                "Ascon-XOF128 does not support partial byte input",
            ));
        }

        // A zero-bit partial byte means the message is byte-aligned.
        let _ = partial_byte;
        Ok(self.finish_into(token, output))
    }
}

impl XOF for AsconXOF128 {
    type Squeezer = AsconXOF128Squeezer;

    fn finish_xof_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        self.sponge.finish_absorb();
        self.squeeze_into(output)
    }

    fn into_squeezer(mut self) -> Self::Squeezer {
        // The squeezer is squeezing from the start, so a squeezer suspended before its first
        // output resumes as a squeezer.
        self.sponge.finish_absorb();
        AsconXOF128Squeezer { xof: self }
    }

    fn into_squeezer_partial_bits(
        self,
        partial_byte: u8,
        num_bits: usize,
    ) -> Result<Self::Squeezer, HashError> {
        if num_bits > 7 {
            return Err(HashError::InvalidLength("num_bits must be in the range [0,7]"));
        }

        if num_bits != 0 {
            return Err(HashError::InvalidInput(
                "Ascon-XOF128 does not support partial byte input",
            ));
        }

        // Per the XOF trait contract, zero partial bits is exactly the
        // byte-aligned into_squeezer() operation.
        let _ = partial_byte;
        Ok(self.into_squeezer())
    }
}

/// Length in bytes of the serialized Ascon-XOF128 state.
///
/// Layout:
///
/// - 3-byte library version
/// - 1-byte state tag
/// - 40-byte sponge state (`5 × u64`, little endian)
/// - 8-byte rate buffer
/// - 1-byte buffer position
/// - 1-byte squeezing flag
pub const SUSPENDED_ASCON_XOF128_STATE_LEN: usize = 54;

/// Distinguishes an Ascon-XOF128 serialized state from other Ascon sponge states.
const XOF128_STATE_TAG: u8 = 0x02;

/// Deserialize the common sponge representation used by both the absorbing
/// [`AsconXOF128`] and squeezing [`AsconXOF128Squeezer`] forms.
fn deserialize_sponge(
    serialized_state: [u8; SUSPENDED_ASCON_XOF128_STATE_LEN],
) -> Result<Sponge, SuspendableError> {
    // Infallible: check_lib_ver returns exactly 51 bytes after removing
    // the three-byte library-version prefix.
    let input: &[u8; SUSPENDED_ASCON_XOF128_STATE_LEN - 3] =
        check_lib_ver(&serialized_state, None)?.try_into().unwrap();

    if input[0] != XOF128_STATE_TAG {
        return Err(SuspendableError::InvalidData);
    }

    let mut state = Secret::<[u64; 5]>::new();

    for i in 0..5 {
        // Each selected slice is exactly eight bytes.
        state[i] = u64::from_le_bytes(input[1 + i * 8..1 + i * 8 + 8].try_into().unwrap());
    }

    let mut buf = Secret::<[u8; RATE]>::new();
    buf.copy_from_slice(&input[41..49]);

    let buf_pos = input[49] as usize;

    let squeezing = match input[50] {
        0 => false,
        1 => true,
        _ => return Err(SuspendableError::InvalidData),
    };

    // While absorbing, a full rate buffer is drained immediately, so the
    // position must be strictly less than RATE. During squeezing, RATE is
    // allowed to represent "no buffered squeezed byte remains".
    let valid_pos = if squeezing { buf_pos <= RATE } else { buf_pos < RATE };

    if !valid_pos {
        return Err(SuspendableError::InvalidData);
    }

    Ok(Sponge::from_parts(state, buf, buf_pos, squeezing))
}

/// Serialize the common sponge representation.
fn serialize_sponge(sponge: &Sponge) -> [u8; SUSPENDED_ASCON_XOF128_STATE_LEN] {
    let mut out_to_return = [0u8; SUSPENDED_ASCON_XOF128_STATE_LEN];

    // Infallible: add_lib_ver returns exactly 51 bytes.
    let out: &mut [u8; SUSPENDED_ASCON_XOF128_STATE_LEN - 3] =
        add_lib_ver(&mut out_to_return).try_into().unwrap();

    out[0] = XOF128_STATE_TAG;

    let state = sponge.state_words();
    for i in 0..5 {
        out[1 + i * 8..1 + i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }

    out[41..49].copy_from_slice(&sponge.buf_bytes());

    debug_assert!(sponge.buf_pos() <= RATE);
    out[49] = sponge.buf_pos() as u8;
    out[50] = sponge.squeezing() as u8;

    out_to_return
}

impl Suspendable<SUSPENDED_ASCON_XOF128_STATE_LEN> for AsconXOF128 {
    fn suspend(self) -> [u8; SUSPENDED_ASCON_XOF128_STATE_LEN] {
        serialize_sponge(&self.sponge)
    }

    fn from_suspended(
        serialized_state: [u8; SUSPENDED_ASCON_XOF128_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        let sponge = deserialize_sponge(serialized_state)?;

        // The absorbing type must never contain a state that has already
        // transitioned into squeezing. Such states belong to the squeezer.
        if sponge.squeezing() {
            return Err(SuspendableError::InvalidData);
        }

        Ok(Self { sponge })
    }
}

impl Suspendable<SUSPENDED_ASCON_XOF128_STATE_LEN> for AsconXOF128Squeezer {
    fn suspend(self) -> [u8; SUSPENDED_ASCON_XOF128_STATE_LEN] {
        serialize_sponge(&self.xof.sponge)
    }

    fn from_suspended(
        serialized_state: [u8; SUSPENDED_ASCON_XOF128_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        let sponge = deserialize_sponge(serialized_state)?;

        // The squeezer is only valid after the phase transition has happened.
        if !sponge.squeezing() {
            return Err(SuspendableError::InvalidData);
        }

        Ok(Self { xof: AsconXOF128 { sponge } })
    }
}

// The one-shot form: `Default` is the function itself.
impl HashOneShot for AsconXOF128 {}
impl XOFOneShot for AsconXOF128 {}
