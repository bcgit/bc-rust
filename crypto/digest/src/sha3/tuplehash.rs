//! TupleHash, the tuple-hashing function of NIST SP 800-185 Sec 5.

use crate::sha3::cshake::{
    CSHAKE_COMPONENT_LEN, CSHAKEBorrowedSqueezer, CSHAKEInternal, CSHAKESqueezer,
    absorb_encoded_string_into,
};
use crate::sha3::{SHAKE128Params, SHAKE256Params, SHAKEParams};
use bouncycastle_core::errors::SuspendableError;
use bouncycastle_core::security_strength::SecurityStrength;
#[cfg(doc)]
use bouncycastle_core::traits::XOFSqueezer;
use bouncycastle_core::traits::{Algorithm, FinishToken, Suspendable};
use bouncycastle_utils::suspendable_state::{
    Cursor, CursorMut, LIB_VERSION_LEN, SuspendableComponent, resume_component, suspend_component,
};

/// The name of the TupleHash128 algorithm (NIST SP 800-185 Sec 5).
pub const TUPLEHASH128_NAME: &str = "TupleHash128";
/// The name of the TupleHash256 algorithm (NIST SP 800-185 Sec 5).
pub const TUPLEHASH256_NAME: &str = "TupleHash256";
/// The name of the TupleHashXOF128 algorithm (NIST SP 800-185 Sec 5.3.1).
pub const TUPLEHASHXOF128_NAME: &str = "TupleHashXOF128";
/// The name of the TupleHashXOF256 algorithm (NIST SP 800-185 Sec 5.3.1).
pub const TUPLEHASHXOF256_NAME: &str = "TupleHashXOF256";

/// Length in bytes of the suspended state of TupleHash.
pub const SUSPENDED_TUPLEHASH_STATE_LEN: usize = LIB_VERSION_LEN + CSHAKE_COMPONENT_LEN + 8;
/// Length in bytes of the suspended state of TupleHashXOF.
pub const SUSPENDED_TUPLEHASHXOF_STATE_LEN: usize = LIB_VERSION_LEN + CSHAKE_COMPONENT_LEN;

/// The function-name string every TupleHash binds, per SP 800-185 Sec 5.3.
const TUPLEHASH_FUNCTION_NAME: &[u8] = b"TupleHash";

/// The largest output length `L` a [`TupleHashInternal`] can be constructed with, checked at compile
/// time: the largest `L` in bits that fits the `u64` the final `right_encode(L)` (Sec 5.3 step 4)
/// and the suspended state carry. SP 800-185 Sec 5.3.1 allows any `L < 2^2040`, and Sec
/// 7.2 lets an implementation limit the lengths it produces; past this one the bit count would
/// wrap and the fixed-length function would silently become the XOF.
pub const TUPLEHASH_MAX_OUTPUT_LEN: usize = (u64::MAX / 8) as usize;

/// TupleHash128: the unambiguous tuple hash of NIST SP 800-185 Sec 5, 128-bit strength.
///
/// Each [`do_update_element`](TupleHashInternal::do_update_element) call appends one *tuple
/// element*, not a run of bytes -- so unlike every other hash here, the chunking is part of the
/// input. See [`TupleHashInternal`].
///
/// `L` is the output length in bytes, 32 unless named: `TupleHash128::<16>::new(s)`.
pub type TupleHash128<const L: usize = 32> = TupleHashInternal<SHAKE128Params, L>;
/// TupleHash256: see [`TupleHash128`]. `L` is 64 unless named.
pub type TupleHash256<const L: usize = 64> = TupleHashInternal<SHAKE256Params, L>;
/// TupleHashXOF128: the arbitrary-output-length TupleHash of Sec 5.3.1.
pub type TupleHashXOF128 = TupleHashXOFInternal<SHAKE128Params>;
/// TupleHashXOF256: see [`TupleHashXOF128`].
pub type TupleHashXOF256 = TupleHashXOFInternal<SHAKE256Params>;

/// Internal struct for TupleHash. Use [`TupleHash128`] or [`TupleHash256`].
///
/// TupleHash hashes a *sequence of strings* unambiguously (Sec 5.1): each element is length-
/// prefixed with `encode_string` before absorption, so the boundaries between elements are part of
/// the computation. `("abc", "d")` and `("ab", "cd")` therefore hash differently, even though the
/// concatenations are identical -- which is the whole point of the function.
///
/// ```text
/// TupleHash128(X, L, S) = cSHAKE128(encode_string(X[0]) || ... || right_encode(L),
///                                   L, "TupleHash", S)
/// ```
///
/// # Not a [`Hash`](bouncycastle_core::traits::Hash)
///
/// For a hash, feeding the input in pieces gives the same answer as feeding it at once. Here
/// each [`do_update_element`](Self::do_update_element) call is one tuple element, so the
/// chunking *is* the input, and the type does not implement the trait.
///
/// # The output length is the type's
///
/// `L`, in bytes, is bound into the computation (Sec 5.3 step 4), so a different length is a
/// different function rather than a longer or shorter view of the same one, and it is a const
/// parameter for that reason. A length chosen at run time is [`TupleHashXOFInternal`]'s final
/// read, which binds it the same way.
///
/// A length whose bit count does not fit the `u64` that `right_encode(L)` takes, one past
/// [`TUPLEHASH_MAX_OUTPUT_LEN`], does not compile:
///
/// ```compile_fail
/// use bouncycastle_digest::sha3::{TUPLEHASH_MAX_OUTPUT_LEN, TupleHash128};
/// let _ = TupleHash128::<{ TUPLEHASH_MAX_OUTPUT_LEN + 1 }>::new(b"");
/// ```
///
/// [`TupleHashXOFInternal`] is the arbitrary-output-length function of Sec 5.3.1.
#[derive(Clone)]
pub struct TupleHashInternal<PARAMS: SHAKEParams, const L: usize> {
    cshake: CSHAKEInternal<PARAMS>,
}

impl<PARAMS: SHAKEParams, const L: usize> Algorithm for TupleHashInternal<PARAMS, L> {
    const ALG_NAME: &'static str = PARAMS::TUPLEHASH_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams, const L: usize> TupleHashInternal<PARAMS, L> {
    /// `L` in bits must fit the `u64` that `right_encode(L)` takes.
    const LEN_CHECK: () = assert!(
        L <= TUPLEHASH_MAX_OUTPUT_LEN,
        "TupleHash output length in bits does not fit a u64"
    );

    /// A new TupleHash producing `L` bytes, optionally customized.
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
    pub fn new(customization: &[u8]) -> Self {
        const { Self::LEN_CHECK };
        Self { cshake: CSHAKEInternal::new(TUPLEHASH_FUNCTION_NAME, customization) }
    }

    /// The output length in bytes, `L`.
    pub fn output_len(&self) -> usize {
        L
    }

    /// Appends one tuple element, whole: two calls are two elements, never one element in two
    /// pieces.
    pub fn do_update_element(&mut self, element: &[u8]) {
        absorb_encoded_string_into(&mut self.cshake, element);
    }

    /// The hash of the elements appended so far.
    pub fn do_final(self) -> [u8; L] {
        let mut output = [0u8; L];
        self.do_final_out(&mut output);
        output
    }

    /// As [`do_final`](Self::do_final), into `output`; returns the number of bytes written. A
    /// buffer shorter than `L` takes the hash truncated, which is not the TupleHash of the
    /// shorter length; a longer one is zero after the hash.
    pub fn do_final_out(mut self, output: &mut [u8]) -> usize {
        // `L` is bound into the computation either way: the buffer's length never reaches
        // right_encode (Sec 5.3 step 4).
        let written = L.min(output.len());
        output[written..].fill(0);
        self.cshake.finish_out_with_length((L as u64) * 8, &mut output[..written])
    }

    /// Hashes a whole tuple in one call, the shape the specification is written in.
    pub fn hash_tuple(mut self, tuple: &[&[u8]]) -> [u8; L] {
        for element in tuple {
            self.do_update_element(element);
        }
        self.do_final()
    }

    /// As [`hash_tuple`](Self::hash_tuple), into `output` under the contract of
    /// [`do_final_out`](Self::do_final_out); returns the number of bytes written.
    pub fn hash_tuple_out(mut self, tuple: &[&[u8]], output: &mut [u8]) -> usize {
        for element in tuple {
            self.do_update_element(element);
        }
        self.do_final_out(output)
    }
}

impl<'k, PARAMS: SHAKEParams, const L: usize> SuspendableComponent<'k>
    for TupleHashInternal<PARAMS, L>
{
    const STATE_LEN: usize = CSHAKE_COMPONENT_LEN + 8;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        let (cshake, rest) = out.split_at_mut(CSHAKE_COMPONENT_LEN);
        self.cshake.write_tagged(PARAMS::TUPLEHASH_STATE_TAG, cshake);
        let mut w = CursorMut::new(rest);
        w.u64(L as u64);
        debug_assert!(w.is_done());
    }

    /// A state suspended at another output length is another function's, and is refused.
    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        const { Self::LEN_CHECK };
        let (cshake, rest) = state.split_at(CSHAKE_COMPONENT_LEN);
        let cshake = CSHAKEInternal::read_tagged_customized(cshake, PARAMS::TUPLEHASH_STATE_TAG)?;
        let mut r = Cursor::new(rest);
        let output_len = r.u64();
        debug_assert!(r.is_done());
        if output_len != L as u64 {
            return Err(SuspendableError::InvalidData);
        }
        Ok(Self { cshake })
    }
}

/// Elements are absorbed whole, so a suspended TupleHash is always between elements.
impl<PARAMS: SHAKEParams, const L: usize> Suspendable<SUSPENDED_TUPLEHASH_STATE_LEN>
    for TupleHashInternal<PARAMS, L>
{
    fn suspend(self) -> [u8; SUSPENDED_TUPLEHASH_STATE_LEN] {
        suspend_component(&self)
    }

    fn from_suspended(
        state: [u8; SUSPENDED_TUPLEHASH_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        resume_component(&state, &())
    }
}

/// Internal struct for TupleHashXOF. Use [`TupleHashXOF128`] or [`TupleHashXOF256`].
///
/// The arbitrary-output-length TupleHash of Sec 5.3.1: `right_encode(0)` in place of the length.
/// As with KMAC, it is a *different function* from the fixed-length one, not a longer view of it,
/// and it is a separate type for the same reason -- but read as a stream
/// ([`XOFSqueezer::do_output`]) the length is not bound, so output at one length is a prefix of
/// output at a longer one.
///
/// A *final* read binds it, because a caller that names a length and will not be back has said
/// what `L` is: [`XOFSqueezer::do_output_final`] produces the fixed-length TupleHash of Sec 5.3
/// (see [`CSHAKESqueezer`]).
///
/// [`do_update_element`](Self::do_update_element) appends one tuple element, exactly as for
/// [`TupleHashInternal`], and for the same reason the type implements neither
/// [`Hash`](bouncycastle_core::traits::Hash) nor [`XOF`](bouncycastle_core::traits::XOF).
#[derive(Clone)]
pub struct TupleHashXOFInternal<PARAMS: SHAKEParams> {
    cshake: CSHAKEInternal<PARAMS>,
}

impl<PARAMS: SHAKEParams> Algorithm for TupleHashXOFInternal<PARAMS> {
    const ALG_NAME: &'static str = PARAMS::TUPLEHASHXOF_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams> TupleHashXOFInternal<PARAMS> {
    /// A new TupleHashXOF, optionally customized.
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
    pub fn new(customization: &[u8]) -> Self {
        Self { cshake: CSHAKEInternal::new(TUPLEHASH_FUNCTION_NAME, customization) }
    }

    /// Appends one tuple element, whole: two calls are two elements, never one element in two
    /// pieces.
    ///
    /// # Panics
    /// If the value has lent out its squeezer through [`finish_squeezer`](Self::finish_squeezer).
    pub fn do_update_element(&mut self, element: &[u8]) {
        self.cshake.assert_not_lent();
        absorb_encoded_string_into(&mut self.cshake, element);
    }

    /// Ends the input phase and begins producing output.
    ///
    /// # Panics
    /// If the value was finished through [`finish_squeezer`](Self::finish_squeezer).
    // The `right_encode` of Sec 5.3.1 step 4 is not absorbed here: whether it carries 0 or the
    // length of a final read is CSHAKESqueezer's decision.
    pub fn into_squeezer(self) -> CSHAKESqueezer<PARAMS> {
        self.cshake.assert_not_finished();
        CSHAKESqueezer::new(&self.cshake)
    }

    /// Hashes a whole tuple and returns the output stream.
    pub fn output_for(mut self, tuple: &[&[u8]]) -> CSHAKESqueezer<PARAMS> {
        for element in tuple {
            self.do_update_element(element);
        }
        self.into_squeezer()
    }

    /// Ends the input phase where the sponge sits and lends out its squeezing half:
    /// [`into_squeezer`](Self::into_squeezer) without the move, as
    /// [`KMACXOFInternal::finish_squeezer`](crate::sha3::KMACXOFInternal::finish_squeezer)
    /// does. The squeezer reads as the one `into_squeezer` returns: a first read through
    /// [`XOFSqueezer::do_output_final`] is the fixed-length TupleHash of that length. Afterwards
    /// the value is finished (see [`FinishToken`]): a second call continues the stream the first
    /// read chose, and anything else that would absorb or finish again panics, in every build.
    pub fn finish_squeezer(&mut self, _token: &FinishToken) -> CSHAKEBorrowedSqueezer<'_, PARAMS> {
        self.cshake.finish_squeezer_unbound()
    }
}

impl<'k, PARAMS: SHAKEParams> SuspendableComponent<'k> for TupleHashXOFInternal<PARAMS> {
    const STATE_LEN: usize = CSHAKE_COMPONENT_LEN;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        // A value that lent out its squeezer is finished, as KMACXOF's is.
        self.cshake.assert_not_lent();
        self.cshake.write_tagged(PARAMS::TUPLEHASHXOF_STATE_TAG, out)
    }

    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        let cshake = CSHAKEInternal::read_tagged_customized(state, PARAMS::TUPLEHASHXOF_STATE_TAG)?;
        Ok(Self { cshake })
    }
}

// The absorbing phase, always between elements; the squeezing half is a CSHAKESqueezer.
impl<PARAMS: SHAKEParams> Suspendable<SUSPENDED_TUPLEHASHXOF_STATE_LEN>
    for TupleHashXOFInternal<PARAMS>
{
    fn suspend(self) -> [u8; SUSPENDED_TUPLEHASHXOF_STATE_LEN] {
        suspend_component(&self)
    }

    fn from_suspended(
        state: [u8; SUSPENDED_TUPLEHASHXOF_STATE_LEN],
    ) -> Result<Self, SuspendableError> {
        resume_component(&state, &())
    }
}

impl<PARAMS: SHAKEParams, const L: usize> TupleHashInternal<PARAMS, L> {
    /// One-shot: hashes `data` as a tuple of one element.
    pub fn hash(self, data: &[u8]) -> [u8; L] {
        self.hash_tuple(&[data])
    }

    /// As [`Self::hash`], into `output` under the contract of
    /// [`do_final_out`](Self::do_final_out); returns the bytes written.
    pub fn hash_out(self, data: &[u8], output: &mut [u8]) -> usize {
        self.hash_tuple_out(&[data], output)
    }
}
