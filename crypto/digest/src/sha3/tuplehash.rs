//! TupleHash, the tuple-hashing function of NIST SP 800-185 Sec 5.
//!
//! # TupleHash
//! TupleHash hashes a sequence of strings rather than one string, so `TupleHash( ("ab", "cd") )`
//! and `TupleHash( ("a", "bcd") )` are unrelated. An element is appended whole, with
//! `do_update_element`; for that reason the types here do not implement
//! [`Hash`](bouncycastle_core::traits::Hash), whose `do_update` promises that the chunking of the
//! input does not matter.
//!```
//! # #[cfg(feature = "alloc")] {
//! use bouncycastle_digest::sha3::tuplehash::TupleHash128;
//!
//! // .hash_tuple() takes tuples as an array of arrays
//! let tuple: [&[u8]; 2] = [b"user id", b"session"];
//! let output: Vec<u8> = TupleHash128::new(b"", 32).unwrap().hash_tuple(&tuple);
//!
//! // The same computation, one element per .do_update_element()
//! let mut th = TupleHash128::new(b"", 32).unwrap();
//! th.do_update_element(b"user id");
//! th.do_update_element(b"session");
//! assert_eq!(th.do_final(), output);
//! # }
//! ```
//!
//! # TupleHashXOF
//! TupleHashXOF is the arbitrary-output-length form. It is a separate function from its
//! fixed-length counterpart, and its squeezer's *final* read
//! ([`XOFSqueezer::do_output_final`]) binds the output length, so that outputs of different
//! lengths over the same input are unrelated.
//!
//! See [`TupleHashXOF128`] for detail.
//!```
//! # #[cfg(feature = "alloc")] {
//! use bouncycastle_core::traits::XOFSqueezer;
//! use bouncycastle_digest::sha3::tuplehash::{TupleHash128, TupleHashXOF128};
//!
//! let mut tuplehash = TupleHashXOF128::new(b"");
//! tuplehash.do_update_element(b"Hello, world!");
//! let mut squeezer = tuplehash.into_squeezer();
//! let first: Vec<u8> = squeezer.do_output(16);
//! let more: Vec<u8> = squeezer.do_output(1024);
//!
//! let bound: Vec<u8> = TupleHashXOF128::new(b"").output_for(&[b"Hello, world!"]).do_output_final(32);
//! assert_eq!(bound, TupleHash128::new(b"", 32).unwrap().hash_tuple(&[b"Hello, world!"]));
//! assert_ne!(bound[..16], first[..]);
//! # }
//! ```

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::sha3::cshake::{
    CSHAKE_COMPONENT_LEN, CSHAKEBorrowedSqueezer, CSHAKEInternal, CSHAKESqueezer,
    absorb_encoded_string_into,
};
use crate::sha3::{SHAKE128Params, SHAKE256Params, SHAKEParams};
use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::security_strength::SecurityStrength;
#[cfg(doc)]
use bouncycastle_core::traits::XOFSqueezer;
use bouncycastle_core::traits::{Algorithm, FinishToken, Suspendable};
use bouncycastle_utils::suspendable_state::{
    Cursor, CursorMut, LIB_VERSION_LEN, SuspendableComponent, bounded_usize, resume_component,
    suspend_component,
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

/// The largest `output_len` [`TupleHashInternal::new`] accepts, and the bound a resumed state is
/// held to: the largest `L` in bits that fits the `u64` the final `right_encode(L)` (Sec 5.3.1
/// step 3) and the suspended state carry. SP 800-185 Sec 5.3.1 allows any `L < 2^2040`, and Sec
/// 7.2 lets an implementation limit the lengths it produces; past this one the bit count would
/// wrap and the fixed-length function would silently become the XOF.
pub const TUPLEHASH_MAX_OUTPUT_LEN: usize = (u64::MAX / 8) as usize;

/// TupleHash128: the unambiguous tuple hash of NIST SP 800-185 Sec 5, 128-bit strength.
///
/// Each [`do_update_element`](TupleHashInternal::do_update_element) call appends one *tuple
/// element*, not a run of bytes -- so unlike every other hash here, the chunking is part of the
/// input. See [`TupleHashInternal`].
pub type TupleHash128 = TupleHashInternal<SHAKE128Params>;
/// TupleHash256: see [`TupleHash128`].
pub type TupleHash256 = TupleHashInternal<SHAKE256Params>;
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
/// [`TupleHashXOFInternal`] is the arbitrary-output-length function of Sec 5.3.1.
#[derive(Clone)]
pub struct TupleHashInternal<PARAMS: SHAKEParams> {
    cshake: CSHAKEInternal<PARAMS>,
    output_len: usize,
}

impl<PARAMS: SHAKEParams> Algorithm for TupleHashInternal<PARAMS> {
    const ALG_NAME: &'static str = PARAMS::TUPLEHASH_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams> TupleHashInternal<PARAMS> {
    /// A new TupleHash producing `output_len` bytes, optionally customized.
    ///
    /// `output_len` is `L` and is bound into the computation (Sec 5.3 step 4), so a different
    /// length is a different function rather than a longer or shorter view of the same one.
    ///
    /// # Errors
    /// [`HashError::InvalidLength`] if `output_len` is above [`TUPLEHASH_MAX_OUTPUT_LEN`].
    pub fn new(customization: &[u8], output_len: usize) -> Result<Self, HashError> {
        if output_len > TUPLEHASH_MAX_OUTPUT_LEN {
            return Err(HashError::InvalidLength(
                "TupleHash output length in bits does not fit a u64",
            ));
        }
        Ok(Self { cshake: CSHAKEInternal::new(TUPLEHASH_FUNCTION_NAME, customization), output_len })
    }

    /// The output length in bytes this instance was made with.
    pub fn output_len(&self) -> usize {
        self.output_len
    }

    /// Appends one tuple element, whole: two calls are two elements, never one element in two
    /// pieces.
    pub fn do_update_element(&mut self, element: &[u8]) {
        absorb_encoded_string_into(&mut self.cshake, element);
    }

    /// The hash of the elements appended so far.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn do_final(self) -> Vec<u8> {
        let mut output = alloc::vec![0u8; self.output_len];
        self.do_final_out(&mut output);
        output
    }

    /// As [`do_final`](Self::do_final), into `output`; returns the number of bytes written. A
    /// buffer shorter than [`output_len`](Self::output_len) takes the hash truncated, which is
    /// not the TupleHash of the shorter length; a longer one is zero after the hash.
    pub fn do_final_out(mut self, output: &mut [u8]) -> usize {
        let n = self.output_len;
        // `n` is bound into the computation either way: the buffer's length never reaches
        // right_encode (Sec 5.3 step 4).
        let written = n.min(output.len());
        output[written..].fill(0);
        self.cshake.finish_out_with_length((n as u64) * 8, &mut output[..written])
    }

    /// Hashes a whole tuple in one call, the shape the specification is written in.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn hash_tuple(mut self, tuple: &[&[u8]]) -> Vec<u8> {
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

impl<'k, PARAMS: SHAKEParams> SuspendableComponent<'k> for TupleHashInternal<PARAMS> {
    const STATE_LEN: usize = CSHAKE_COMPONENT_LEN + 8;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        let (cshake, rest) = out.split_at_mut(CSHAKE_COMPONENT_LEN);
        self.cshake.write_tagged(PARAMS::TUPLEHASH_STATE_TAG, cshake);
        let mut w = CursorMut::new(rest);
        w.u64(self.output_len as u64);
        debug_assert!(w.is_done());
    }

    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        let (cshake, rest) = state.split_at(CSHAKE_COMPONENT_LEN);
        let cshake = CSHAKEInternal::read_tagged_customized(cshake, PARAMS::TUPLEHASH_STATE_TAG)?;
        let mut r = Cursor::new(rest);
        let output_len = bounded_usize(r.u64(), TUPLEHASH_MAX_OUTPUT_LEN)?;
        debug_assert!(r.is_done());
        Ok(Self { cshake, output_len })
    }
}

/// Elements are absorbed whole, so a suspended TupleHash is always between elements.
impl<PARAMS: SHAKEParams> Suspendable<SUSPENDED_TUPLEHASH_STATE_LEN> for TupleHashInternal<PARAMS> {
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
        CSHAKESqueezer::new(self.cshake)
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
    /// [`KMACXOFInternal::finish_squeezer`](crate::sha3::kmac::KMACXOFInternal::finish_squeezer)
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

impl<PARAMS: SHAKEParams> TupleHashInternal<PARAMS> {
    /// One-shot: hashes `data` as a tuple of one element.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        self.hash_tuple(&[data])
    }

    /// As [`Self::hash`], into `output` under the contract of
    /// [`do_final_out`](Self::do_final_out); returns the bytes written.
    pub fn hash_out(self, data: &[u8], output: &mut [u8]) -> usize {
        self.hash_tuple_out(&[data], output)
    }
}
