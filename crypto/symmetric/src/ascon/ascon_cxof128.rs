//! Ascon-CXOF128 customized extendable-output function (NIST SP 800-232 §5.3).
//!
//! A variant of Ascon-XOF128 that first absorbs a user-supplied customization string `Z`
//! (length-prefixed per SP 800-232 Alg. 7) to provide domain separation. Same sponge parameters as
//! Ascon-XOF128 (rate = 64 bits, capacity = 256 bits, `Ascon-p[12]`).
//!
//! Input absorption and output squeezing are represented by separate Rust types:
//! [`AsconCXOF128`] accepts input, while [`AsconCXOF128Squeezer`] produces the
//! extendable output stream.

use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, FinishToken, Hash, Suspendable, XOF, XOFSqueezer};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::suspendable_state::{add_lib_ver, check_lib_ver};

use crate::ascon::ASCON_CXOF128_NAME;
use crate::ascon::permutation::AsconState;
use crate::ascon::sponge::{RATE, Sponge};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Maximum customization-string length in bytes (2048 bits, per SP 800-232 §5.3).
const MAX_CUSTOMIZATION_BYTES: usize = 256;

/// Nominal hash-view output length for Ascon-CXOF128.
///
/// XOFs do not have an inherent output length. The [`Hash`] view therefore uses
/// twice the 128-bit security strength, matching the convention used for SHAKE128.
const NOMINAL_OUTPUT_LEN: usize = 32;

/// Ascon-CXOF128 customized extendable-output function (NIST SP 800-232 §5.3).
#[derive(Clone)]
pub struct AsconCXOF128 {
    sponge: Sponge,
}

impl AsconCXOF128 {
    /// Create a new Ascon-CXOF128 instance with no customization string.
    ///
    /// # Panics
    /// With the `fips` feature, if the Ascon-Hash256 self-test (`ascon::hash_self_test`), which
    /// covers Ascon-CXOF128, fails or has failed, or the module is in the FIPS 140-3 error state.
    /// The first Ascon-Hash256, Ascon-XOF128 or Ascon-CXOF128 runs the self-test if it has not
    /// run.
    /// `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as an `Err`
    /// instead; see [the `fips` feature](crate::ascon#the-fips-feature).
    pub fn new() -> Self {
        Self::new_with(Sponge::from_state)
    }

    /// An instance with the customization string `z` in place of this one's: the customization
    /// is the first thing the sponge takes, so this is a step on a new instance, and whatever
    /// this one had absorbed, an earlier customization included, is discarded.
    ///
    /// Returns [`HashError::InvalidInput`] if `z` is longer than 256 bytes (2048 bits, the bound
    /// required by SP 800-232 §5.3).
    ///
    /// # Panics
    /// With the `fips` feature, as [`Self::new`].
    pub fn with_customization(self, z: &[u8]) -> Result<Self, HashError> {
        // FIPS 140-3: before the check of `z`.
        self.sponge.assert_operational();
        Self::customized_with(z, Sponge::from_state)
    }

    /// [`Self::new`]`.`[`with_customization(z)`](Self::with_customization) without the FIPS
    /// 140-3 gate, for the self-test's own XOF.
    #[cfg(feature = "fips")]
    pub(in crate::ascon) fn with_customization_ungated(z: &[u8]) -> Result<Self, HashError> {
        Self::customized_with(z, Sponge::from_state_ungated)
    }

    /// The body of [`Self::new`], over the sponge constructor given, so that the self-test's
    /// ungated XOF is built by the same code.
    fn new_with(make_sponge: fn(AsconState) -> Sponge) -> Self {
        // Precomputed state after initializing and then absorbing an empty customization string
        // (SP 800-232 Algorithm 7 with |Z| = 0): starting from the Table 12 CXOF128 initialization
        // state, XOR the length word Z_0 = int64(0) into S[0..63], Ascon-p[12], then XOR the
        // pad-only last customization block (Eq. 77: pad(empty, 64) = 0x01 || 0^63) into S[0..63]
        // and Ascon-p[12] again. Recomputed from those raw Table 12 words and pinned by
        // `permutation::tests::cxof128_empty_customization_state_matches_algorithm_7`.
        let mut sponge = make_sponge([
            0x500CCCC894E3C9E8, 0x5BED06F28F71248D, 0x3B03A0F930AFD512, 0x112EF093AA5C698B,
            0x00C8356340A347F0,
        ]);
        sponge.reset_buffer();

        Self { sponge }
    }

    /// The body of [`Self::with_customization`], over the sponge constructor given, as
    /// [`Self::new_with`].
    fn customized_with(z: &[u8], make_sponge: fn(AsconState) -> Sponge) -> Result<Self, HashError> {
        if z.len() > MAX_CUSTOMIZATION_BYTES {
            return Err(HashError::InvalidInput(
                "Ascon-CXOF128 customization string exceeds 256 bytes",
            ));
        }

        if z.is_empty() {
            return Ok(Self::new_with(make_sponge));
        }

        // Precomputed state after the initialization permutation (SP 800-232 Table 12).
        let mut sponge = make_sponge([
            0x675527C2A0E8DE03, 0x43D12D7DC0377BBC, 0xE9901DEC426E81B5, 0x2AB14907720780B6,
            0x8F3F1D02D432BC46,
        ]);

        // Z0 = int64(|Z|) in bits, then absorb the parsed/padded customization blocks
        // (SP 800-232 §5.3 Eq. 75-78 / Algorithm 7, "Customization" loop).
        let bit_length = (z.len() as u64) << 3;
        sponge.xor_word0(bit_length);
        sponge.permute();
        sponge.absorb(z);
        sponge.pad_and_absorb();
        sponge.permute();

        // Customization is complete; reset the buffer to begin the message-absorb phase.
        sponge.reset_buffer();

        Ok(Self { sponge })
    }

    /// Produces the next `output.len()` bytes of the XOF stream; the absorb phase was ended by
    /// [`XOF::into_squeezer`], [`XOF::finish_xof_into`] or the hash final.
    fn squeeze_into(&mut self, output: &mut [u8]) -> usize {
        output.fill(0);
        self.sponge.squeeze(output);
        output.len()
    }
}

impl Default for AsconCXOF128 {
    /// Same as [`Self::new`].
    ///
    /// # Panics
    /// As [`Self::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl Algorithm for AsconCXOF128 {
    const ALG_NAME: &'static str = ASCON_CXOF128_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// The output-producing half of [`AsconCXOF128`].
///
/// Calling [`XOF::into_squeezer`] consumes the absorbing `AsconCXOF128`, so once
/// output begins there is no longer an object on which [`Hash::do_update`] can
/// be called.
#[derive(Clone)]
pub struct AsconCXOF128Squeezer {
    xof: AsconCXOF128,
}

impl XOFSqueezer for AsconCXOF128Squeezer {
    fn do_output_out(&mut self, output: &mut [u8]) -> usize {
        self.xof.squeeze_into(output)
    }
}

impl Hash for AsconCXOF128 {
    /// Ascon-CXOF128 absorbs at a rate of 64 bits.
    fn block_bitlen(&self) -> usize {
        RATE * 8
    }

    /// Nominal digest size used when Ascon-CXOF128 is viewed through [`Hash`].
    fn output_len(&self) -> usize {
        NOMINAL_OUTPUT_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        // An AsconCXOF128 still in use is in the absorbing phase: into_squeezer() consumes it
        // before output can begin, and a hash final ends it.
        debug_assert!(
            !self.sponge.squeezing(),
            "a reachable AsconCXOF128 must not already be squeezing"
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
                "Ascon-CXOF128 does not support partial byte input",
            ));
        }

        // A zero-bit partial byte means the message is byte-aligned.
        let _ = partial_byte;
        Ok(self.finish_into(token, output))
    }
}

impl AsconCXOF128 {
    /// One-shot: absorbs `data` and produces `result_len` bytes, read as
    /// [`XOFSqueezer::do_output_final`](bouncycastle_core::traits::XOFSqueezer::do_output_final)
    /// reads them. [`XOFOneShot`](bouncycastle_core::traits::XOFOneShot) is for the XOFs that
    /// take no parameters; here they come with the instance, so the one-shot is a method.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn xof(self, data: &[u8], result_len: usize) -> alloc::vec::Vec<u8> {
        let mut output = alloc::vec![0u8; result_len];
        self.xof_out(data, &mut output);
        output
    }

    /// As [`Self::xof`], into `output`, which is zeroized first; returns the bytes written.
    pub fn xof_out(mut self, data: &[u8], output: &mut [u8]) -> usize {
        self.do_update(data);
        self.finish_xof_into(&bouncycastle_core::hazmat::finish_token(), output)
    }
}

impl XOF for AsconCXOF128 {
    type Squeezer = AsconCXOF128Squeezer;

    fn finish_xof_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        self.sponge.finish_absorb();
        self.squeeze_into(output)
    }

    fn into_squeezer(mut self) -> Self::Squeezer {
        // The squeezer is squeezing from the start, so a squeezer suspended before its first
        // output resumes as a squeezer.
        self.sponge.finish_absorb();
        AsconCXOF128Squeezer { xof: self }
    }

    fn into_squeezer_partial_bits(
        self,
        partial_byte: u8,
        num_bits: usize,
    ) -> Result<Self::Squeezer, HashError> {
        // FIPS 140-3: before the argument checks.
        self.sponge.assert_operational();
        if num_bits > 7 {
            return Err(HashError::InvalidLength("num_bits must be in the range [0,7]"));
        }

        if num_bits != 0 {
            return Err(HashError::InvalidInput(
                "Ascon-CXOF128 does not support partial byte input",
            ));
        }

        // Per the XOF trait contract, zero partial bits is exactly the
        // byte-aligned into_squeezer() operation.
        let _ = partial_byte;
        Ok(self.into_squeezer())
    }
}

/// Length in bytes of the serialized Ascon-CXOF128 state.
///
/// Layout:
///
/// - 3-byte library version
/// - 1-byte state tag
/// - 40-byte sponge state (`5 × u64`, little endian)
/// - 8-byte rate buffer
/// - 1-byte buffer position
/// - 1-byte squeezing flag
///
/// The customization string is already absorbed during construction, so it
/// does not need to be stored separately in the suspended representation.
pub const SUSPENDED_ASCON_CXOF128_STATE_LEN: usize = 54;

/// Distinguishes an Ascon-CXOF128 serialized state from other Ascon sponge states.
const CXOF128_STATE_TAG: u8 = 0x03;

/// Deserialize the common sponge representation used by both the absorbing
/// [`AsconCXOF128`] and squeezing [`AsconCXOF128Squeezer`] forms.
fn deserialize_sponge(
    serialized_state: [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN],
) -> Result<Sponge, SuspendableError> {
    // FIPS 140-3: the gate first, then the format, as SHA-2 and SHA-3 resume.
    Sponge::admit_resumed()?;
    // Infallible: check_lib_ver returns exactly 51 bytes after removing
    // the three-byte library-version prefix.
    let input: &[u8; SUSPENDED_ASCON_CXOF128_STATE_LEN - 3] =
        check_lib_ver(&serialized_state, None)?.try_into().unwrap();

    if input[0] != CXOF128_STATE_TAG {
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
fn serialize_sponge(sponge: &Sponge) -> [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN] {
    let mut out_to_return = [0u8; SUSPENDED_ASCON_CXOF128_STATE_LEN];

    // Infallible: add_lib_ver returns exactly 51 bytes.
    let out: &mut [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN - 3] =
        add_lib_ver(&mut out_to_return).try_into().unwrap();

    out[0] = CXOF128_STATE_TAG;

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

impl Suspendable<SUSPENDED_ASCON_CXOF128_STATE_LEN> for AsconCXOF128 {
    fn suspend(self) -> [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN] {
        serialize_sponge(&self.sponge)
    }

    fn from_suspended(
        serialized_state: [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN],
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

impl Suspendable<SUSPENDED_ASCON_CXOF128_STATE_LEN> for AsconCXOF128Squeezer {
    fn suspend(self) -> [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN] {
        serialize_sponge(&self.xof.sponge)
    }

    fn from_suspended(
        serialized_state: [u8; SUSPENDED_ASCON_CXOF128_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        let sponge = deserialize_sponge(serialized_state)?;

        // The squeezer is only valid after the phase transition has happened.
        if !sponge.squeezing() {
            return Err(SuspendableError::InvalidData);
        }

        Ok(Self { xof: AsconCXOF128 { sponge } })
    }
}

impl AsconCXOF128 {
    /// One-shot: hashes `data` with this instance's parameters.
    /// [`HashOneShot`](bouncycastle_core::traits::HashOneShot) is for the hashes
    /// that take none; here the parameters come with the instance, so the one-shot is a method.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn hash(mut self, data: &[u8]) -> Vec<u8> {
        self.do_update(data);
        let mut output = alloc::vec![0u8; self.output_len()];
        self.finish_into(&bouncycastle_core::hazmat::finish_token(), &mut output);
        output
    }

    /// As [`Self::hash`], into `output`, which is zeroized first; returns the bytes written.
    pub fn hash_out(mut self, data: &[u8], output: &mut [u8]) -> usize {
        self.do_update(data);
        self.finish_into(&bouncycastle_core::hazmat::finish_token(), output)
    }
}
