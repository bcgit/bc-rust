use crate::sha3::SHA3Params;
use crate::sha3::keccak::{
    KeccakInternal, SHA3_FAMILY_STATE_LEN, SUSPENDED_SHA3_STATE_LEN, deserialize_sha3_family_state,
    serialize_sha3_family_state,
};
use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, FinishToken, Hash, HashOneShot, Suspendable};
use bouncycastle_utils::min;
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::suspendable_state::{add_lib_ver, check_lib_ver};

/// Internal struct for SHA3.
/// This uses a private bound so that you cannot instantiate it directly and have to use the
/// provided and NIST-approved parameters.
pub struct SHA3Internal<PARAMS: SHA3Params> {
    _params: core::marker::PhantomData<PARAMS>,
    keccak: KeccakInternal,
}

// `Clone` is written out for its `clone_from`, which copies field by field into a state that is
// held. The provided one makes the copy in a temporary and moves it over the state.
impl<PARAMS: SHA3Params> Clone for SHA3Internal<PARAMS> {
    #[inline]
    fn clone(&self) -> Self {
        Self { _params: core::marker::PhantomData, keccak: self.keccak.clone() }
    }

    #[inline]
    fn clone_from(&mut self, source: &Self) {
        // Every field is named, so that one added later is copied here or does not compile.
        let Self { _params: _, keccak } = source;
        self.keccak.clone_from(keccak);
    }
}

// Note: zeroizing Drop is not necessary here because all the sensitive info is in KeccakDigest, which has one.

impl<PARAMS: SHA3Params> SHA3Internal<PARAMS> {
    /// Get a new SHA3 instance, ready for use.
    ///
    /// # Panics
    /// With the `fips` feature, if the SHA-3 self-test (`sha3::self_test`) fails or has failed,
    /// or the module is in the FIPS 140-3 error state. The first SHA-3-family object runs the
    /// self-test if it has not run.
    ///
    /// Calling `bouncycastle_fips::power_on_self_tests()` at startup reports a self-test failure
    /// there as an `Err` instead. Once that has succeeded, this panics only after a later failure
    /// that was itself reported as an `Err`: of `bouncycastle_fips::run_self_tests()`, or of a
    /// pair-wise consistency test in ECDSA or ECC CDH key generation.
    pub fn new() -> Self {
        Self { _params: core::marker::PhantomData, keccak: KeccakInternal::new(PARAMS::SIZE) }
    }

    /// The SHA-3 gate of [`Self::new`] for a call that returns the refusal: the HMAC and KDF
    /// gates, which check the hash before they make one.
    ///
    /// # Errors
    /// The SHA-3 self-test's status, never `Passed`, unless it has passed.
    #[cfg(feature = "fips")]
    pub(crate) fn self_test_passed() -> Result<(), bouncycastle_core::fips::SelfTestStatus> {
        crate::sha3::self_test::passed()
    }

    /// [`Self::new`] without the FIPS 140-3 gate, for the SHA-3 self-test's own hash.
    #[cfg(feature = "fips")]
    pub(in crate::sha3) fn new_ungated() -> Self {
        Self {
            _params: core::marker::PhantomData,
            keccak: KeccakInternal::new_ungated(PARAMS::SIZE),
        }
    }

    /// Appends the SHA3 domain-separation suffix and pads as per FIPS 202 s. 6.1, then squeezes the digest.
    ///
    /// Private, infallible body shared by [`Hash::do_final_out`] and [`Hash::do_final_partial_bits_out`].
    /// The `num_partial_bits` (0..=7, validated by the caller) trailing message bits are the most
    /// significant bits of `partial_byte`, leading bit first (ASN.1 BIT STRING order); they are reversed
    /// below into the FIPS 202 Appendix B.1 bit ordering that Keccak absorbs. FIPS 202 s. 6.1
    /// defines SHA3-d(M) = KECCAK[c](M || 01, d), so the two suffix bits are appended directly above
    /// the message bits; pad10*1 is then applied by the sponge when it switches to squeezing.
    ///
    /// Returns the number of bytes written (`min(output.len(), OUTPUT_LEN)`); a shorter output buffer
    /// truncates the digest, a longer one is zero-filled past the digest.
    fn do_final_bits_out(
        &mut self,
        partial_byte: u8,
        num_partial_bits: usize,
        output: &mut [u8],
    ) -> usize {
        debug_assert!(num_partial_bits <= 7);
        output.fill(0);

        // Mutants note: This is just bit-setting into empty space.
        // It works the same regardless of whether it's OR or XOR.
        // The public convention puts the message bits in the most significant bits of partial_byte,
        // leading bit first (ASN.1 BIT STRING order, X.690 s. 8.6.2.1). Keccak absorbs a byte
        // LSB-first: FIPS 202 Algorithm 10 (h2b) step 3 sets message bit T[8i + j] = b_ij, the bit
        // of weight 2^j in byte i. So reverse the bit order and keep the low num_partial_bits bits.
        let message_bits = (partial_byte.reverse_bits() as u16) & ((1 << num_partial_bits) - 1);
        let mut final_input: u16 = message_bits | (0x02 << num_partial_bits);
        let mut final_bits = num_partial_bits + 2;

        // If message bits + suffix fill a whole byte, absorb it as a normal byte first.
        if final_bits >= 8 {
            self.keccak.absorb(&[final_input as u8]);
            final_bits -= 8;
            final_input >>= 8;
        }

        // Infallible: the queue is byte-aligned here, final_bits is in 0..=7 by construction, and a
        // Hash object still in use has not started squeezing (do_final_bits_out is the only
        // squeeze path, and it runs as the object is finished).
        self.keccak
            .absorb_bits(final_input as u8, final_bits)
            .expect("absorb_bits is infallible on a byte-aligned, not-yet-squeezing Hash");

        // Truncate to OUTPUT_LEN if the caller supplied a larger buffer (see the Hash trait docs).
        let n = *min(&output.len(), &PARAMS::OUTPUT_LEN);
        self.keccak.squeeze(&mut output[..n])
    }
}

impl<PARAMS: SHA3Params> Default for SHA3Internal<PARAMS> {
    /// Same as [`Self::new`].
    ///
    /// # Panics
    /// As [`Self::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl<PARAMS: SHA3Params> Algorithm for SHA3Internal<PARAMS> {
    const ALG_NAME: &'static str = PARAMS::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHA3Params> Hash for SHA3Internal<PARAMS> {
    /// As per FIPS 202 Table 3.
    /// Required, for example, to compute the pad lengths in HMAC.
    fn block_bitlen(&self) -> usize {
        PARAMS::BLOCK_LEN * 8
    }

    fn output_len(&self) -> usize {
        PARAMS::OUTPUT_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.keccak.absorb(data)
    }

    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        // A whole-byte message is the zero-partial-bits case of the general finalization.
        self.do_final_bits_out(0, 0, output)
    }

    fn finish_partial_bits_into(
        &mut self,
        _token: &FinishToken,
        partial_byte: u8,
        num_partial_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        self.keccak.check_operational()?;
        // A partial byte has at most 7 bits; 0 means the message ends on a byte boundary.
        if num_partial_bits > 7 {
            return Err(HashError::InvalidLength("num_partial_bits must be in the range [0,7]"));
        }
        // do_final_bits_out appends the SHA-3 `01` suffix, pads, and squeezes.
        Ok(self.do_final_bits_out(partial_byte, num_partial_bits, output))
    }
}

impl<PARAMS: SHA3Params> Suspendable<SUSPENDED_SHA3_STATE_LEN> for SHA3Internal<PARAMS> {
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
        // check the version tag. At the moment, we have no not_before version to specify.
        let input: &[u8; SHA3_FAMILY_STATE_LEN] =
            check_lib_ver(&serialized_state, None)?.try_into().unwrap();

        // The variant tag rejects states from any other SHA3/SHAKE variant; the rate is then the
        // correct one to rebuild with (both are fully determined by the algorithm parameters).
        let rate = PARAMS::SIZE.rate_bits();
        let keccak = deserialize_sha3_family_state(input, PARAMS::STATE_TAG, rate)?;

        // A SHA3 is only ever suspended while absorbing: finalisation ends it. A state in
        // the squeezing phase is not one this type produced, and every finalisation of it would
        // fail on absorb_bits' phase check, so refuse it here as SHAKE does.
        if keccak.squeezing.value {
            return Err(SuspendableError::InvalidData);
        }

        Ok(SHA3Internal { _params: core::marker::PhantomData, keccak })
    }
}

// The one-shot form: `Default` is the function itself.
impl<PARAMS: SHA3Params> HashOneShot for SHA3Internal<PARAMS> {}
