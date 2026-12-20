//! ParallelHash, the parallelisable hash of NIST SP 800-185 Sec 6.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::sha3::cshake::{
    CSHAKE_COMPONENT_LEN, CSHAKEBorrowedSqueezer, CSHAKEInternal, CSHAKESqueezer,
    absorb_left_encode_into, right_encode,
};
use crate::sha3::keccak::SHA3_FAMILY_STATE_LEN;
use crate::sha3::shake::SHAKEInternal;
use crate::sha3::{SHAKE128Params, SHAKE256Params, SHAKEParams};
use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::XOFSqueezer;
use bouncycastle_core::traits::{Algorithm, FinishToken, Hash, Suspendable, XOF};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::suspendable_state::{
    Cursor, CursorMut, LIB_VERSION_LEN, SuspendableComponent, bounded_usize, resume_component,
    suspend_component,
};
use core::num::NonZeroUsize;

/// The name of the ParallelHash128 algorithm (NIST SP 800-185 Sec 6).
pub const PARALLELHASH128_NAME: &str = "ParallelHash128";
/// The name of the ParallelHash256 algorithm (NIST SP 800-185 Sec 6).
pub const PARALLELHASH256_NAME: &str = "ParallelHash256";
/// The name of the ParallelHashXOF128 algorithm (NIST SP 800-185 Sec 6.3.1).
pub const PARALLELHASHXOF128_NAME: &str = "ParallelHashXOF128";
/// The name of the ParallelHashXOF256 algorithm (NIST SP 800-185 Sec 6.3.1).
pub const PARALLELHASHXOF256_NAME: &str = "ParallelHashXOF256";

/// Length in bytes of the suspended state of ParallelHash.
pub const SUSPENDED_PARALLELHASH_STATE_LEN: usize = LIB_VERSION_LEN + PARALLEL_STATE_LEN + 8;
/// Length in bytes of the suspended state of ParallelHashXOF.
pub const SUSPENDED_PARALLELHASHXOF_STATE_LEN: usize = LIB_VERSION_LEN + PARALLEL_STATE_LEN;
/// The [`ParallelState`] layout: the outer cSHAKE, the inner SHAKE's family state, then
/// `block_size`, `block_fill` and `blocks` as `u64`s.
const PARALLEL_STATE_LEN: usize = CSHAKE_COMPONENT_LEN + SHA3_FAMILY_STATE_LEN + 24;

/// The function-name string every ParallelHash binds, per SP 800-185 Sec 6.3.
const PARALLELHASH_FUNCTION_NAME: &[u8] = b"ParallelHash";

/// The largest output length `L` a [`ParallelHashInternal`] can be constructed with, checked
/// at compile time; see [`crate::sha3::TUPLEHASH_MAX_OUTPUT_LEN`] for the reasoning, which is the
/// same here (Sec 6.3 step 4 encodes `L` in bits).
pub const PARALLELHASH_MAX_OUTPUT_LEN: usize = (u64::MAX / 8) as usize;

/// ParallelHash128: the parallelisable hash of NIST SP 800-185 Sec 6, 128-bit strength.
///
/// The block size `B` is part of the function, not a tuning knob: the same message under a
/// different `B` hashes differently. See [`ParallelHashInternal`].
///
/// `L` is the output length in bytes, 32 unless named: `ParallelHash128::<16>::new(b, s)`.
pub type ParallelHash128<const L: usize = 32> = ParallelHashInternal<SHAKE128Params, L>;
/// ParallelHash256: see [`ParallelHash128`]. `L` is 64 unless named.
pub type ParallelHash256<const L: usize = 64> = ParallelHashInternal<SHAKE256Params, L>;
/// ParallelHashXOF128: the arbitrary-output-length ParallelHash of Sec 6.3.1.
pub type ParallelHashXOF128 = ParallelHashXOFInternal<SHAKE128Params>;
/// ParallelHashXOF256: see [`ParallelHashXOF128`].
pub type ParallelHashXOF256 = ParallelHashXOFInternal<SHAKE256Params>;

/// The shared machinery of [`ParallelHashInternal`] and [`ParallelHashXOFInternal`]: the outer
/// cSHAKE, the block being filled, and the count of blocks hashed so far.
#[derive(Clone)]
struct ParallelState<PARAMS: SHAKEParams> {
    cshake: CSHAKEInternal<PARAMS>,
    /// `B` of Sec 6.2, which requires `0 < B`; the type carries that.
    block_size: NonZeroUsize,
    /// The block being filled, as the SHAKE over its bytes so far: each block's contribution is
    /// `SHAKE(block, 2c)`, so the sponge can take the bytes as they arrive. Holding the sponge
    /// rather than the bytes keeps this a fixed size whatever `B` is, which a suspended state
    /// needs.
    inner: SHAKEInternal<PARAMS>,
    /// Bytes of the current block absorbed into `inner` so far, always less than `block_size`.
    block_fill: usize,
    blocks: u64,
}

impl<PARAMS: SHAKEParams> ParallelState<PARAMS> {
    /// Each block is hashed to `2c` bits -- 256 for ParallelHash128, 512 for ParallelHash256
    /// (Sec 6.3 step 3, the `256` and `512` in the inner cSHAKE calls).
    const INNER_LEN: usize = (PARAMS::SIZE as usize) / 4;

    fn new(block_size: NonZeroUsize, customization: &[u8]) -> Self {
        let mut cshake = CSHAKEInternal::new(PARALLELHASH_FUNCTION_NAME, customization);
        // Step 2: z = left_encode(B).
        absorb_left_encode_into(&mut cshake, block_size.get() as u64);
        Self { cshake, block_size, inner: SHAKEInternal::new(), block_fill: 0, blocks: 0 }
    }

    /// Step 3 for the block in `inner`: finish its digest and absorb it into the outer cSHAKE.
    ///
    /// The inner call is `cSHAKE(block, 2c, "", "")`, which by Sec 3.3 step 1 is plain SHAKE --
    /// so SHAKE is what is used here.
    fn absorb_block_digest(&mut self) {
        // The digest of a block of the message, zeroized as it drops.
        let mut digest = Secret::<[u8; 64]>::new();
        let digest = &mut digest[..Self::INNER_LEN];
        // Read where the sponge sits, then start the next block's on a fresh one.
        self.inner.squeeze_internal_out(digest);
        self.inner = SHAKEInternal::new();
        self.cshake.do_update(digest);
        // Saturating: the count is bookkeeping for the final `right_encode(n)`, and a resumed
        // state may carry any value, so `+=` could overflow on one a caller corrupted.
        self.blocks = self.blocks.saturating_add(1);
        self.block_fill = 0;
    }

    fn write_state(&self, tag: u8, out: &mut [u8]) {
        let (cshake, rest) = out.split_at_mut(CSHAKE_COMPONENT_LEN);
        self.cshake.write_tagged(tag, cshake);
        let (inner, rest) = rest.split_at_mut(SHA3_FAMILY_STATE_LEN);
        // The inner sponge is plain SHAKE and carries SHAKE's own tag; it is only ever read back
        // from inside this state, under the outer tag.
        self.inner.write_family_state(PARAMS::STATE_TAG, inner);
        let mut w = CursorMut::new(rest);
        w.u64(self.block_size.get() as u64);
        w.u64(self.block_fill as u64);
        w.u64(self.blocks);
        debug_assert!(w.is_done());
    }

    fn read_state(state: &[u8], tag: u8) -> Result<Self, SuspendableError> {
        let (cshake, rest) = state.split_at(CSHAKE_COMPONENT_LEN);
        let cshake = CSHAKEInternal::read_tagged_customized(cshake, tag)?;
        let (inner, rest) = rest.split_at(SHA3_FAMILY_STATE_LEN);
        let inner = SHAKEInternal::read_family_state(inner, PARAMS::STATE_TAG)?;
        if inner.is_squeezing() {
            return Err(SuspendableError::InvalidData);
        }
        let mut r = Cursor::new(rest);
        // Sec 6.2: 0 < B. The fill is strictly inside the block, since a full block is absorbed
        // the moment it completes.
        let block_size = NonZeroUsize::new(bounded_usize(r.u64(), usize::MAX)?)
            .ok_or(SuspendableError::InvalidData)?;
        let block_fill = bounded_usize(r.u64(), block_size.get() - 1)?;
        let blocks = r.u64();
        debug_assert!(r.is_done());
        Ok(Self { cshake, block_size, inner, block_fill, blocks })
    }

    fn do_update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (self.block_size.get() - self.block_fill).min(data.len());
            let (now, rest) = data.split_at(take);
            self.inner.do_update(now);
            self.block_fill += take;
            data = rest;
            if self.block_fill == self.block_size.get() {
                self.absorb_block_digest();
            }
        }
    }

    /// Flushes the short final block and binds the block count: step 3, and the `right_encode(n)`
    /// half of step 4.
    ///
    /// The `right_encode(L)` that completes step 4 is left to the caller, because which `L` it
    /// carries is not settled here: the fixed-length function knows it up front ([`Self::finish`]),
    /// and the XOF leaves it to the first read ([`CSHAKESqueezer`]).
    fn finish_blocks(&mut self) {
        if self.block_fill > 0 {
            self.absorb_block_digest();
        }
        // Step 4: z = z || right_encode(n) ...
        let (buf, len) = right_encode(self.blocks);
        self.cshake.do_update(&buf[..len]);
    }

    /// [`Self::finish_blocks`], then the `right_encode(L)` that completes step 4 and a read into
    /// `output`.
    ///
    /// `length_bits` is the requested output length of the fixed-length function of Sec 6.3.
    fn finish(&mut self, length_bits: u64, output: &mut [u8]) -> usize {
        self.finish_blocks();
        self.cshake.finish_out_with_length(length_bits, output)
    }
}

/// Internal struct for ParallelHash. Use [`ParallelHash128`] or [`ParallelHash256`].
///
/// ParallelHash splits the message into `B`-byte blocks, hashes each independently, and hashes the
/// concatenated digests (Sec 6.1). The point is that the per-block hashes can be computed in
/// parallel on long inputs; this implementation is sequential, which gives identical output.
///
/// ```text
/// ParallelHash128(X, B, L, S) = cSHAKE128(left_encode(B) || SHAKE128(X[0], 256) || ...
///                                         || right_encode(n) || right_encode(L),
///                                         L, "ParallelHash", S)
/// ```
///
/// # The block size is part of the hash
///
/// `B` is bound by `left_encode(B)`, so the same message under a different block size gives an
/// unrelated result. It is a parameter of the function, not a tuning knob.
///
/// # The output length is the type's
///
/// `L`, in bytes, is bound into the computation (Sec 6.3 step 4), so it is a const parameter:
/// a different length is a different function. A length chosen at run time is
/// [`ParallelHashXOFInternal`]'s final read, which binds it the same way. A length whose bit
/// count does not fit a `u64`, one past [`PARALLELHASH_MAX_OUTPUT_LEN`], does not compile:
///
/// ```compile_fail
/// use bouncycastle_digest::sha3::{PARALLELHASH_MAX_OUTPUT_LEN, ParallelHash128};
/// use core::num::NonZeroUsize;
/// let b = NonZeroUsize::new(8).unwrap();
/// let _ = ParallelHash128::<{ PARALLELHASH_MAX_OUTPUT_LEN + 1 }>::new(b, b"");
/// ```
// Unlike TupleHash128, `do_update` here *is* ordinary byte-wise streaming: the block
// boundaries come from `B`, not from how the caller chunks its calls.
#[derive(Clone)]
pub struct ParallelHashInternal<PARAMS: SHAKEParams, const L: usize> {
    state: ParallelState<PARAMS>,
}

impl<PARAMS: SHAKEParams, const L: usize> Algorithm for ParallelHashInternal<PARAMS, L> {
    const ALG_NAME: &'static str = PARAMS::PARALLELHASH_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams, const L: usize> ParallelHashInternal<PARAMS, L> {
    /// `L` in bits must fit the `u64` that `right_encode(L)` takes.
    const LEN_CHECK: () = assert!(
        L <= PARALLELHASH_MAX_OUTPUT_LEN,
        "ParallelHash output length in bits does not fit a u64"
    );

    /// A new ParallelHash over `block_size`-byte blocks, producing `L` bytes.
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
    pub fn new(block_size: NonZeroUsize, customization: &[u8]) -> Self {
        const { Self::LEN_CHECK };
        Self { state: ParallelState::new(block_size, customization) }
    }
}

impl<'k, PARAMS: SHAKEParams, const L: usize> SuspendableComponent<'k>
    for ParallelHashInternal<PARAMS, L>
{
    const STATE_LEN: usize = PARALLEL_STATE_LEN + 8;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        let (state, rest) = out.split_at_mut(PARALLEL_STATE_LEN);
        self.state.write_state(PARAMS::PARALLELHASH_STATE_TAG, state);
        let mut w = CursorMut::new(rest);
        w.u64(L as u64);
        debug_assert!(w.is_done());
    }

    /// A state suspended at another output length is another function's, and is refused.
    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        const { Self::LEN_CHECK };
        let (parallel, rest) = state.split_at(PARALLEL_STATE_LEN);
        let state = ParallelState::read_state(parallel, PARAMS::PARALLELHASH_STATE_TAG)?;
        let mut r = Cursor::new(rest);
        let output_len = r.u64();
        debug_assert!(r.is_done());
        if output_len != L as u64 {
            return Err(SuspendableError::InvalidData);
        }
        Ok(Self { state })
    }
}

/// Suspends mid-block as well as between blocks: the block being filled travels as its sponge.
impl<PARAMS: SHAKEParams, const L: usize> Suspendable<SUSPENDED_PARALLELHASH_STATE_LEN>
    for ParallelHashInternal<PARAMS, L>
{
    fn suspend(self) -> [u8; SUSPENDED_PARALLELHASH_STATE_LEN] {
        suspend_component(&self)
    }

    fn from_suspended(
        state: [u8; SUSPENDED_PARALLELHASH_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        resume_component(&state, &())
    }
}

impl<PARAMS: SHAKEParams, const L: usize> Hash for ParallelHashInternal<PARAMS, L> {
    fn block_bitlen(&self) -> usize {
        self.state.cshake.block_bitlen()
    }

    fn output_len(&self) -> usize {
        L
    }

    fn do_update(&mut self, data: &[u8]) {
        self.state.do_update(data);
    }

    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        let n = L;
        // Per Hash::do_final_out: a short buffer is filled and the digest truncated, a long one
        // takes the digest in its first output_len bytes and zeros after it. `n` is bound into the
        // computation either way -- the buffer's length never reaches the length encoding, so a
        // truncated read is this ParallelHash cut short, not the ParallelHash of a shorter length.
        let written = n.min(output.len());
        output[written..].fill(0);
        self.state.finish((n as u64) * 8, &mut output[..written])
    }

    /// # Errors
    /// Always [`HashError::InvalidLength`] for a non-zero `num_bits`: the block count and length
    /// encodings have to follow the message, which a partial final byte would prevent.
    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        _partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        self.state.cshake.check_operational()?;
        if num_bits != 0 {
            return Err(HashError::InvalidLength(
                "ParallelHash cannot take a partial final byte: the encodings must follow",
            ));
        }
        Ok(self.finish_into(token, output))
    }
}

/// Internal struct for ParallelHashXOF (Sec 6.3.1). Use [`ParallelHashXOF128`] or
/// [`ParallelHashXOF256`].
///
/// Binds `right_encode(0)` in place of the output length, so -- as for KMACXOF and TupleHashXOF --
/// it is a different function from the fixed-length one, and its output at one length is a prefix
/// of its output at a longer one.
#[derive(Clone)]
pub struct ParallelHashXOFInternal<PARAMS: SHAKEParams> {
    state: ParallelState<PARAMS>,
}

impl<PARAMS: SHAKEParams> Algorithm for ParallelHashXOFInternal<PARAMS> {
    const ALG_NAME: &'static str = PARAMS::PARALLELHASHXOF_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams> ParallelHashXOFInternal<PARAMS> {
    /// A new ParallelHashXOF over `block_size`-byte blocks.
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
    pub fn new(block_size: NonZeroUsize, customization: &[u8]) -> Self {
        Self { state: ParallelState::new(block_size, customization) }
    }

    /// Ends the input phase where the sponge sits and lends out its squeezing half:
    /// [`XOF::into_squeezer`] without the move, as
    /// [`KMACXOFInternal::finish_squeezer`](crate::sha3::KMACXOFInternal::finish_squeezer)
    /// does. The squeezer reads as the one [`XOF::into_squeezer`] returns: a first read through
    /// [`XOFSqueezer::do_output_final`] is the fixed-length ParallelHash of that length. Afterwards
    /// the value is finished (see [`FinishToken`]): a second call continues the stream the first
    /// read chose, and anything else that would absorb or finish again panics, in every build.
    ///
    /// [`XOFSqueezer::do_output_final`]: bouncycastle_core::traits::XOFSqueezer::do_output_final
    pub fn finish_squeezer(&mut self, _token: &FinishToken) -> CSHAKEBorrowedSqueezer<'_, PARAMS> {
        // The short last block and the block count go in once, at the first call (Sec 6.3.1
        // steps 3 and 4); the `right_encode(L)` after them is the first read's to choose.
        if !self.state.cshake.is_lent() {
            self.state.finish_blocks();
        }
        self.state.cshake.finish_squeezer_unbound()
    }
}

impl<'k, PARAMS: SHAKEParams> SuspendableComponent<'k> for ParallelHashXOFInternal<PARAMS> {
    const STATE_LEN: usize = PARALLEL_STATE_LEN;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        // A value that lent out its squeezer is finished, as KMACXOF's is.
        self.state.cshake.assert_not_lent();
        self.state.write_state(PARAMS::PARALLELHASHXOF_STATE_TAG, out)
    }

    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        Ok(Self { state: ParallelState::read_state(state, PARAMS::PARALLELHASHXOF_STATE_TAG)? })
    }
}

/// The absorbing phase, mid-block or not; the squeezing half is a [`CSHAKESqueezer`].
impl<PARAMS: SHAKEParams> Suspendable<SUSPENDED_PARALLELHASHXOF_STATE_LEN>
    for ParallelHashXOFInternal<PARAMS>
{
    fn suspend(self) -> [u8; SUSPENDED_PARALLELHASHXOF_STATE_LEN] {
        suspend_component(&self)
    }

    fn from_suspended(
        state: [u8; SUSPENDED_PARALLELHASHXOF_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        resume_component(&state, &())
    }
}

impl<PARAMS: SHAKEParams> Hash for ParallelHashXOFInternal<PARAMS> {
    fn block_bitlen(&self) -> usize {
        self.state.cshake.block_bitlen()
    }

    /// The nominal length, 32 or 64 bytes: twice the security strength, the length at which the
    /// output carries that strength in full. Bound by the [`Hash`] view and not by the XOF one.
    fn output_len(&self) -> usize {
        self.state.cshake.output_len()
    }

    /// # Panics
    /// If the value has lent out its squeezer through
    /// [`finish_squeezer`](ParallelHashXOFInternal::finish_squeezer).
    fn do_update(&mut self, data: &[u8]) {
        // Checked here and not left to the outer cSHAKE: input goes to the block's inner sponge
        // first and reaches the outer one only when a block fills.
        self.state.cshake.assert_not_lent();
        self.state.do_update(data);
    }

    /// A final read at the nominal length, so `L` is bound: this is the fixed-length ParallelHash
    /// of Sec 6.3 at `n = ` [`Hash::output_len`], not a prefix of the ParallelHashXOF stream.
    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        let n = self.output_len();
        // Per Hash::do_final_out, as for the fixed-length form: a short buffer truncates this
        // ParallelHash rather than computing the ParallelHash of a shorter length, because `n` is
        // what reaches right_encode, not the buffer's length.
        let written = n.min(output.len());
        output[written..].fill(0);
        self.state.finish((n as u64) * 8, &mut output[..written])
    }

    /// # Errors
    /// Always [`HashError::InvalidLength`] for a non-zero `num_bits`; see
    /// [`ParallelHashInternal::do_final_partial_bits`].
    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        _partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        self.state.cshake.check_operational()?;
        if num_bits != 0 {
            return Err(HashError::InvalidLength(
                "ParallelHashXOF cannot take a partial final byte: the encodings must follow",
            ));
        }
        Ok(self.finish_into(token, output))
    }
}

impl<PARAMS: SHAKEParams> ParallelHashXOFInternal<PARAMS> {
    /// One-shot: absorbs `data` and produces `result_len` bytes, read as
    /// [`XOFSqueezer::do_output_final`]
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

impl<PARAMS: SHAKEParams> XOF for ParallelHashXOFInternal<PARAMS> {
    type Squeezer = CSHAKESqueezer<PARAMS>;

    fn finish_xof_into(&mut self, token: &FinishToken, output: &mut [u8]) -> usize {
        self.finish_squeezer(token).do_output_final_out(output)
    }

    // The block count of Sec 6.3.1 step 4 is bound here; the `right_encode` that follows it is
    // not, because whether it carries 0 or the length of a final read is
    // CSHAKESqueezer's decision.
    fn into_squeezer(mut self) -> Self::Squeezer {
        self.state.cshake.assert_not_finished();
        self.state.finish_blocks();
        CSHAKESqueezer::new(&self.state.cshake)
    }

    fn into_squeezer_partial_bits(
        self,
        _partial_byte: u8,
        num_bits: usize,
    ) -> Result<Self::Squeezer, HashError> {
        if num_bits != 0 {
            return Err(HashError::InvalidLength(
                "ParallelHashXOF cannot take a partial final byte: the encodings must follow",
            ));
        }
        Ok(self.into_squeezer())
    }
}

impl<PARAMS: SHAKEParams, const L: usize> ParallelHashInternal<PARAMS, L> {
    /// One-shot: hashes `data` with this instance's parameters.
    /// [`HashOneShot`](bouncycastle_core::traits::HashOneShot) is for the hashes
    /// that take none; here the parameters come with the instance, so the one-shot is a method.
    pub fn hash(mut self, data: &[u8]) -> [u8; L] {
        self.do_update(data);
        let mut output = [0u8; L];
        self.finish_into(&bouncycastle_core::hazmat::finish_token(), &mut output);
        output
    }

    /// As [`Self::hash`], into `output`, which is zeroized first; returns the bytes written.
    pub fn hash_out(mut self, data: &[u8], output: &mut [u8]) -> usize {
        self.do_update(data);
        self.finish_into(&bouncycastle_core::hazmat::finish_token(), output)
    }
}

impl<PARAMS: SHAKEParams> ParallelHashXOFInternal<PARAMS> {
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
