use crate::sha3::SHAKEParams;
use crate::sha3::keccak::{
    INPUT_AFTER_FINISH, KeccakInternal, SHA3_FAMILY_STATE_LEN, SUSPENDED_SHA3_STATE_LEN,
    deserialize_sha3_family_state, serialize_sha3_family_state,
};
use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Algorithm, FinishToken, Hash, HashOneShot, Suspendable, XOF, XOFOneShot, XOFSqueezer,
};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::suspendable_state::{add_lib_ver, check_lib_ver};

/// Internal struct for SHAKE. Use [`SHAKE128`](crate::sha3::SHAKE128) or [`SHAKE256`](crate::sha3::SHAKE256);
/// the parameter trait is sealed.
///
/// A [`XOF`], with a [`Hash`] view at the nominal [`Hash::output_len`] (32 or 64 bytes) for
/// callers that want a fixed-length digest. The two views are the same function: the digest is
/// the first bytes of the stream. FIPS 202 Sec 7 approves SHAKE as a XOF and not as a hash
/// function "due to the property that is discussed in Sec. A.2", which is exactly that prefix
/// relation -- SHAKE128(M, 256) is the first 32 bytes of SHAKE128(M, 512). Where two output
/// lengths of one message must be unrelated, use an SP 800-185 function, which binds the length.
#[derive(Clone)]
pub struct SHAKEInternal<PARAMS: SHAKEParams> {
    _phantomdata: core::marker::PhantomData<PARAMS>,
    keccak: KeccakInternal,
}

impl<PARAMS: SHAKEParams> Algorithm for SHAKEInternal<PARAMS> {
    const ALG_NAME: &'static str = PARAMS::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams> SHAKEInternal<PARAMS> {
    /// Get a new SHAKE instance, ready for use.
    ///
    /// # Panics
    /// With the `fips` feature, if the SHA-3 self-test (`sha3::self_test`) fails or has failed,
    /// or the module is in the FIPS 140-3 error state. The first SHA-3-family object runs the
    /// self-test if it has not run.
    /// `bouncycastle_fips::power_on_self_tests()` at startup reports a failure as an `Err`
    /// instead; see [the `fips` feature](crate::sha3#the-fips-feature).
    pub fn new() -> Self {
        Self { _phantomdata: core::marker::PhantomData, keccak: KeccakInternal::new(PARAMS::SIZE) }
    }

    /// [`Self::new`] without the FIPS 140-3 gate, for the SHA-3 self-test's own XOF.
    #[cfg(feature = "fips")]
    pub(in crate::sha3) fn new_ungated() -> Self {
        Self {
            _phantomdata: core::marker::PhantomData,
            keccak: KeccakInternal::new_ungated(PARAMS::SIZE),
        }
    }

    /// Writes the SHA3-family state under `tag` into `out`, which is exactly
    /// `SHA3_FAMILY_STATE_LEN` bytes: the sponge, with no version header.
    /// For the functions built on SHAKE, which stamp their own tag and add fields of their own.
    pub(in crate::sha3) fn write_family_state(&self, tag: u8, out: &mut [u8]) {
        let out: &mut [u8; SHA3_FAMILY_STATE_LEN] =
            out.try_into().expect("a family state is exactly SHA3_FAMILY_STATE_LEN bytes");
        serialize_sha3_family_state(out, tag, &self.keccak);
    }

    /// The reverse of [`Self::write_family_state`]. The sponge comes back in whichever phase it
    /// was suspended in; [`Self::is_squeezing`] says which, and the caller decides what that
    /// means for it.
    pub(in crate::sha3) fn read_family_state(
        state: &[u8],
        tag: u8,
    ) -> Result<Self, SuspendableError> {
        let input: &[u8; SHA3_FAMILY_STATE_LEN] =
            state.try_into().map_err(|_| SuspendableError::InvalidData)?;
        let rate = PARAMS::SIZE.rate_bits();
        let keccak = deserialize_sha3_family_state(input, tag, rate)?;
        Ok(Self { _phantomdata: core::marker::PhantomData, keccak })
    }

    /// Whether the sponge has begun producing output.
    pub(in crate::sha3) fn is_squeezing(&self) -> bool {
        self.keccak.squeezing.value
    }

    /// Ends absorbing with a caller-chosen domain separator and returns the squeezing half.
    ///
    /// SHAKE uses "1111" (FIPS 202 s. 6.2), but cSHAKE uses "00" (SP 800-185 s. 3.3, the `00` in
    /// the `KECCAK[c](... || X || 00, L)` branch), so the suffix cannot be baked in here. Module
    /// internal: callers outside pick a function, and the function picks its own separator.
    ///
    /// Panics, as [`Hash::do_update`] does, on a value that has been finished already; otherwise
    /// the queue is byte-aligned and `absorb_bits` cannot reject it.
    pub(in crate::sha3) fn into_squeezer_with_suffix(
        mut self,
        suffix: u8,
        num_bits: usize,
    ) -> SHAKESqueezer<PARAMS> {
        self.end_absorbing_with_suffix(suffix, num_bits);
        // A copy, and this value is dropped where it lies, which zeroizes it: moved into the
        // squeezer, it would stay in the frame it was passed from.
        SHAKESqueezer { shake: self.clone() }
    }

    /// [`KeccakInternal::check_operational`] on this sponge.
    pub(in crate::sha3) fn check_operational(&self) -> Result<(), HashError> {
        self.keccak.check_operational()
    }

    /// [`KeccakInternal::assert_operational`] on this sponge.
    pub(in crate::sha3) fn assert_operational(&self) {
        self.keccak.assert_operational()
    }

    /// [`Self::into_squeezer_with_suffix`] where the sponge sits: it is squeezing afterwards, and
    /// [`Self::squeeze_internal_out`] reads from it.
    pub(in crate::sha3) fn end_absorbing_with_suffix(&mut self, suffix: u8, num_bits: usize) {
        self.keccak.absorb_bits(suffix, num_bits).expect(INPUT_AFTER_FINISH);
    }

    /// Produces the next bytes of the output stream, applying the SHAKE "1111" domain separator
    /// (FIPS 202 s. 6.2) on the first call unless absorbing has already been ended. Reached only
    /// through the squeezer types and the in-place finals, so the caller cannot interleave this
    /// with absorbing.
    pub(in crate::sha3) fn squeeze_internal_out(&mut self, output: &mut [u8]) -> usize {
        output.fill(0);
        if !self.keccak.squeezing.value {
            self.keccak.absorb_bits(0x0F, 4).expect("four bits is a whole partial byte");
        }
        self.keccak.squeeze(output)
    }
}

impl<PARAMS: SHAKEParams> SHAKEInternal<PARAMS> {
    /// Ends the input phase where the sponge sits and lends out its squeezing half:
    /// [`XOF::into_squeezer`] without the move, for a sponge that has absorbed a secret.
    ///
    /// The squeezer borrows this value, so nothing is absorbed while it is alive, and it produces
    /// the stream [`XOF::into_squeezer`] would. Afterwards the value has begun producing output:
    /// the caller lets it drop, as after a hash final, which is what the token stands for (see
    /// [`FinishToken`]). A second call continues the same stream; anything else that would
    /// absorb or finish again ([`Hash::do_update`], the hash finals, [`XOF::into_squeezer`])
    /// panics, in every build, and produces nothing.
    pub fn finish_squeezer(&mut self, _token: &FinishToken) -> SHAKEBorrowedSqueezer<'_, PARAMS> {
        // The SHAKE domain separator, "1111" (FIPS 202 s. 6.2).
        self.finish_squeezer_with_suffix(0x0F, 4)
    }

    /// As [`finish_squeezer`](Self::finish_squeezer), with a final partial byte of input, under
    /// the convention of [`XOF::into_squeezer_partial_bits`].
    ///
    /// # Errors
    /// [`HashError::InvalidLength`] if `num_bits` is not in `0..=7`, and
    /// [`HashError::InvalidState`] if output has begun and `num_bits` is not 0 (an error where
    /// the other misuses of a finished sponge panic, this function being fallible already). The
    /// sponge is unchanged in either case.
    pub fn finish_squeezer_partial_bits(
        &mut self,
        _token: &FinishToken,
        partial_byte: u8,
        num_bits: usize,
    ) -> Result<SHAKEBorrowedSqueezer<'_, PARAMS>, HashError> {
        // The SHAKE domain separator, "1111" (FIPS 202 s. 6.2).
        self.finish_squeezer_partial_bits_with_suffix(partial_byte, num_bits, 0x0F, 4)
    }

    /// [`Self::finish_squeezer`] with a caller-chosen domain separator, for cSHAKE; see
    /// [`Self::into_squeezer_with_suffix`].
    pub(in crate::sha3) fn finish_squeezer_with_suffix(
        &mut self,
        suffix: u8,
        num_bits: usize,
    ) -> SHAKEBorrowedSqueezer<'_, PARAMS> {
        self.keccak.assert_operational();
        // A sponge that is already squeezing has its separator in: the squeezer goes on from
        // where the last one stopped.
        if !self.keccak.squeezing.value {
            self.end_absorbing_with_suffix(suffix, num_bits);
        }
        SHAKEBorrowedSqueezer { shake: self }
    }

    /// [`Self::finish_squeezer_partial_bits`] with a caller-chosen domain separator, for cSHAKE.
    pub(in crate::sha3) fn finish_squeezer_partial_bits_with_suffix(
        &mut self,
        partial_byte: u8,
        num_bits: usize,
        suffix: u8,
        suffix_bits: usize,
    ) -> Result<SHAKEBorrowedSqueezer<'_, PARAMS>, HashError> {
        self.keccak.check_operational()?;
        if num_bits > 7 {
            return Err(HashError::InvalidLength("num_bits must be in the range [0,7]"));
        }
        if self.keccak.squeezing.value {
            if num_bits != 0 {
                return Err(HashError::InvalidState("input bits after output has begun"));
            }
        } else {
            self.end_absorbing_partial_bits_with_suffix(
                partial_byte, num_bits, suffix, suffix_bits,
            )?;
        }
        Ok(SHAKEBorrowedSqueezer { shake: self })
    }
}

impl<PARAMS: SHAKEParams> Suspendable<SUSPENDED_SHA3_STATE_LEN> for SHAKEInternal<PARAMS> {
    fn suspend(self) -> [u8; SUSPENDED_SHA3_STATE_LEN] {
        // Written here and copied out, and this one is zeroized as it drops: an array filled
        // and returned itself is moved out of the frame it was filled in and stays there.
        let mut out_to_return = Secret::<[u8; SUSPENDED_SHA3_STATE_LEN]>::new();

        // insert the version tag
        let out: &mut [u8; SHA3_FAMILY_STATE_LEN] =
            add_lib_ver(&mut out_to_return).try_into().unwrap();

        serialize_sha3_family_state(out, PARAMS::STATE_TAG, &self.keccak);

        *out_to_return
    }

    fn from_suspended(
        serialized_state: [u8; SUSPENDED_SHA3_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        crate::service_gate::admit_resumed()?;
        // check the version tag. At the moment, we have no not_before version to specify.
        let input: &[u8; SHA3_FAMILY_STATE_LEN] =
            check_lib_ver(&serialized_state, None)?.try_into().unwrap();

        // The variant tag rejects states from any other SHA3/SHAKE variant; the rate is then the
        // correct one to rebuild with (both are fully determined by the algorithm parameters).
        let rate = PARAMS::SIZE.rate_bits();
        let keccak = deserialize_sha3_family_state(input, PARAMS::STATE_TAG, rate)?;

        // A SHAKEInternal is resumed to take input, so not in the squeezing phase. A suspended
        // squeezing sponge is a SHAKESqueezer; resume it as one.
        if keccak.squeezing.value {
            // InvalidData rather than a new variant: for this type the phase byte is simply wrong.
            return Err(SuspendableError::InvalidData);
        }

        Ok(SHAKEInternal { _phantomdata: core::marker::PhantomData, keccak })
    }
}

impl<PARAMS: SHAKEParams> Default for SHAKEInternal<PARAMS> {
    /// Same as [`Self::new`].
    ///
    /// # Panics
    /// As [`Self::new`].
    fn default() -> Self {
        Self::new()
    }
}

/// The squeezing half of SHAKE: what [`XOF::into_squeezer`] hands back.
///
/// It owns the sponge, so the absorbing value is gone by the time this exists. That is the whole
/// point: [`Hash::do_update`] cannot be called on a SHAKE that has begun producing output, because
/// there is no longer a SHAKE to call it on.
pub struct SHAKESqueezer<PARAMS: SHAKEParams> {
    shake: SHAKEInternal<PARAMS>,
}

impl<PARAMS: SHAKEParams> XOFSqueezer for SHAKESqueezer<PARAMS> {
    fn do_output_out(&mut self, output: &mut [u8]) -> usize {
        self.shake.squeeze_internal_out(output)
    }
}

/// The squeezing half of a SHAKE or cSHAKE that stays where it is: what
/// [`SHAKEInternal::finish_squeezer`] lends out. It produces the stream [`SHAKESqueezer`] would,
/// and holds the sponge mutably for as long as it lives, so that absorbing between two reads is
/// a compile error (and once it is gone the sponge is finished: input to it panics):
///
/// ```compile_fail,E0499
/// use bouncycastle_core::hazmat::finish_token;
/// use bouncycastle_core::traits::{Hash, XOFSqueezer};
/// use bouncycastle_digest::sha3::SHAKE128;
///
/// let mut shake = SHAKE128::new();
/// shake.do_update(b"abc");
/// let mut out = shake.finish_squeezer(&finish_token());
/// let _ = out.do_output(32);
/// shake.do_update(b"more");   // `shake` is still borrowed by `out`
/// let _ = out.do_output(32);
/// ```
///
/// The same value used correctly:
///
/// ```
/// use bouncycastle_core::hazmat::finish_token;
/// use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
/// use bouncycastle_digest::sha3::SHAKE128;
///
/// let mut shake = SHAKE128::new();
/// shake.do_update(b"abc");
/// let expected = shake.clone().into_squeezer().do_output(64);
/// let mut out = shake.finish_squeezer(&finish_token());
/// let mut stream = out.do_output(32);
/// stream.extend(out.do_output(32));
/// assert_eq!(stream, expected);
/// ```
pub struct SHAKEBorrowedSqueezer<'s, PARAMS: SHAKEParams> {
    shake: &'s mut SHAKEInternal<PARAMS>,
}

impl<PARAMS: SHAKEParams> XOFSqueezer for SHAKEBorrowedSqueezer<'_, PARAMS> {
    fn do_output_out(&mut self, output: &mut [u8]) -> usize {
        self.shake.squeeze_internal_out(output)
    }
}

impl<PARAMS: SHAKEParams> Clone for SHAKESqueezer<PARAMS> {
    fn clone(&self) -> Self {
        Self { shake: self.shake.clone() }
    }
}

/// The squeezing phase suspends and resumes just as the absorbing phase does, so a long output
/// stream can be paused. The serialized form is the same one [`SHAKEInternal`] writes -- the
/// keccak state records which phase it is in -- so the two `from_suspended` implementations
/// accept exactly the states the other rejects.
impl<PARAMS: SHAKEParams> Suspendable<SUSPENDED_SHA3_STATE_LEN> for SHAKESqueezer<PARAMS> {
    fn suspend(self) -> [u8; SUSPENDED_SHA3_STATE_LEN] {
        self.shake.suspend()
    }

    fn from_suspended(
        serialized_state: [u8; SUSPENDED_SHA3_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        crate::service_gate::admit_resumed()?;
        let input: &[u8; SHA3_FAMILY_STATE_LEN] =
            check_lib_ver(&serialized_state, None)?.try_into().unwrap();
        let rate = PARAMS::SIZE.rate_bits();
        let keccak = deserialize_sha3_family_state(input, PARAMS::STATE_TAG, rate)?;

        // The mirror of the check in `SHAKEInternal::from_suspended`: a state that had not begun
        // producing output is still absorbing, and resuming it here would skip the domain suffix.
        if !keccak.squeezing.value {
            return Err(SuspendableError::InvalidData);
        }

        Ok(Self { shake: SHAKEInternal { _phantomdata: core::marker::PhantomData, keccak } })
    }
}

impl<PARAMS: SHAKEParams> Hash for SHAKEInternal<PARAMS> {
    /// The sponge rate in bits: `1600 - 2c`, where the capacity `c` is twice the security level
    /// (FIPS 202 Table 3 -- 1344 bits for SHAKE128, 1088 for SHAKE256).
    fn block_bitlen(&self) -> usize {
        PARAMS::SIZE.rate_bits()
    }

    /// The nominal digest size: 32 bytes for SHAKE128, 64 for SHAKE256.
    ///
    /// A XOF has no inherent output length, so this is a convention rather than a property of the
    /// function: it is twice the security strength, the length at which the output carries the
    /// full security level.
    fn output_len(&self) -> usize {
        (PARAMS::SIZE as usize) / 4
    }

    /// Absorbing after squeezing has begun would be wrong -- FIPS 202 defines SHAKE as a single
    /// function of the whole message, so re-absorbing would be an unapproved duplex. Producing
    /// output goes through [`XOF::into_squeezer`], which consumes the value, or through a final
    /// that takes a [`FinishToken`](bouncycastle_core::traits::FinishToken) and leaves the
    /// value to be dropped.
    ///
    /// # Panics
    /// If the value has been finished through such a token ([`Hash::finish_into`],
    /// [`finish_squeezer`](Self::finish_squeezer)) and is given input all the same.
    fn do_update(&mut self, data: &[u8]) {
        // `absorb` refuses a sponge that has been finished, in every build.
        self.keccak.absorb(data);
    }

    /// A final read at the nominal length: [`output_len`](Self::output_len) bytes, 32 for
    /// SHAKE128 and 64 for SHAKE256, twice the security strength.
    ///
    /// FIPS 202 gives SHAKE no length to bind -- the output length is not an input to the function
    /// -- so these are the same bytes the squeezer produces. What the `Hash` view fixes is *how
    /// many*: a hash has one output length and it is this one. Ask for another through the XOF.
    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        let n = self.output_len();
        // Per Hash::do_final_out: a short buffer is filled and the output truncated, a long one
        // takes it in its first output_len bytes and zeros after. To fill a longer buffer, use the
        // XOF spelling -- XOFOneShot::xof_out and XOFSqueezer::do_output_out take their length from the
        // buffer, which is exactly the difference between a XOF and a hash.
        let written = n.min(output.len());
        output[written..].fill(0);
        // The SHAKE domain separator, "1111" (FIPS 202 s. 6.2).
        self.end_absorbing_with_suffix(0x0F, 4);
        self.squeeze_internal_out(&mut output[..written])
    }

    fn finish_partial_bits_into(
        &mut self,
        _token: &FinishToken,
        partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        self.keccak.check_operational()?;
        let n = self.output_len();
        // Validated before anything is written, so a rejected call leaves `output` untouched.
        // The SHAKE domain separator, "1111" (FIPS 202 s. 6.2).
        self.end_absorbing_partial_bits_with_suffix(partial_byte, num_bits, 0x0F, 4)?;
        // The buffer rule of do_final_out applies here too: output_len bytes, then zeros.
        let written = n.min(output.len());
        output[written..].fill(0);
        Ok(self.squeeze_internal_out(&mut output[..written]))
    }
}

/// The absorb-then-squeeze rule, as a compile error rather than a runtime one.
///
/// ```compile_fail
/// use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
/// use bouncycastle_digest::sha3::SHAKE128;
///
/// let mut shake = SHAKE128::new();
/// shake.do_update(b"abc");
/// let mut out = shake.into_squeezer();
/// let _ = out.do_output(32);
/// shake.do_update(b"more");   // `shake` was moved by into_squeezer()
/// ```
///
/// The same value used correctly:
///
/// ```
/// use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
/// use bouncycastle_digest::sha3::SHAKE128;
///
/// let mut shake = SHAKE128::new();
/// shake.do_update(b"abc");
/// let mut out = shake.into_squeezer();
/// assert_eq!(out.do_output(32).len(), 32);
/// ```
impl<PARAMS: SHAKEParams> XOF for SHAKEInternal<PARAMS> {
    type Squeezer = SHAKESqueezer<PARAMS>;

    fn finish_xof_into(&mut self, token: &FinishToken, output: &mut [u8]) -> usize {
        self.finish_squeezer(token).do_output_final_out(output)
    }

    fn into_squeezer(self) -> Self::Squeezer {
        // The SHAKE domain separator, "1111" (FIPS 202 s. 6.2).
        self.into_squeezer_with_suffix(0x0F, 4)
    }

    fn into_squeezer_partial_bits(
        self,
        partial_byte: u8,
        num_bits: usize,
    ) -> Result<Self::Squeezer, HashError> {
        // The SHAKE domain separator, "1111" (FIPS 202 s. 6.2).
        self.into_squeezer_partial_bits_with_suffix(partial_byte, num_bits, 0x0F, 4)
    }
}

impl<PARAMS: SHAKEParams> SHAKEInternal<PARAMS> {
    /// [`XOF::into_squeezer_partial_bits`] with a caller-chosen domain separator, for cSHAKE.
    ///
    /// The message's trailing bits and the separator are absorbed together, so the separator
    /// cannot simply be applied afterwards -- hence the suffix travels in rather than being
    /// hardcoded. See [`Self::into_squeezer_with_suffix`].
    pub(in crate::sha3) fn into_squeezer_partial_bits_with_suffix(
        mut self,
        partial_byte: u8,
        num_bits: usize,
        suffix: u8,
        suffix_bits: usize,
    ) -> Result<SHAKESqueezer<PARAMS>, HashError> {
        self.end_absorbing_partial_bits_with_suffix(partial_byte, num_bits, suffix, suffix_bits)?;
        // The suffix went in with the message's trailing bits, so the sponge is finished
        // absorbing; wrap it without applying the suffix a second time. A copy, as in
        // [`Self::into_squeezer_with_suffix`].
        Ok(SHAKESqueezer { shake: self.clone() })
    }

    /// [`Self::into_squeezer_partial_bits_with_suffix`] where the sponge sits.
    pub(in crate::sha3) fn end_absorbing_partial_bits_with_suffix(
        &mut self,
        partial_byte: u8,
        num_bits: usize,
        suffix: u8,
        suffix_bits: usize,
    ) -> Result<(), HashError> {
        self.keccak.check_operational()?;
        // A partial byte has at most 7 bits; 0 means the message ends on a byte boundary.
        // Checked before any state change, so a rejected call leaves the sponge untouched.
        if num_bits > 7 {
            return Err(HashError::InvalidLength("num_bits must be in the range [0,7]"));
        }
        // Mutants note: this is bit-setting into empty space, so OR and XOR behave identically.
        // The public convention puts the message bits in the most significant bits of partial_byte,
        // leading bit first (ASN.1 BIT STRING order, X.690 s. 8.6.2.1). Keccak absorbs a byte
        // LSB-first: FIPS 202 Algorithm 10 (h2b) step 3 sets message bit T[8i + j] = b_ij, the bit
        // of weight 2^j in byte i. So reverse the bit order and keep the low num_bits bits.
        let message_bits = (partial_byte.reverse_bits() as u16) & ((1 << num_bits) - 1);
        let mut final_input: u16 = message_bits | ((suffix as u16) << num_bits);
        let mut final_bits = num_bits + suffix_bits;

        if final_bits >= 8 {
            self.keccak.absorb(&[final_input as u8]);
            final_bits -= 8;
            final_input >>= 8;
        }

        // The queue is byte-aligned here and final_bits is in 0..=7 by construction, so the one
        // refusal left is of a sponge that has been finished already.
        self.keccak.absorb_bits(final_input as u8, final_bits).expect(INPUT_AFTER_FINISH);
        Ok(())
    }
}

// The one-shot form: `Default` is the function itself.
impl<PARAMS: SHAKEParams> HashOneShot for SHAKEInternal<PARAMS> {}
impl<PARAMS: SHAKEParams> XOFOneShot for SHAKEInternal<PARAMS> {}
