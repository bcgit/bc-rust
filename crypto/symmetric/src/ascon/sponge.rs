//! The absorb/pad/squeeze sponge shared by Ascon-Hash256, Ascon-XOF128, and Ascon-CXOF128
//! (NIST SP 800-232 §5): a 64-bit rate over `Ascon-p[12]`. Each of those three types holds one
//! [`Sponge`] and differs only in its initial state and (for Ascon-CXOF128) an extra
//! customization-string absorption performed before message absorption begins.

use bouncycastle_core::errors::SuspendableError;
use bouncycastle_utils::secret::Secret;

use crate::ascon::padding::{field, fill};
use crate::ascon::permutation::{AsconState, load_u64_le, p12, store_u64_le};

/// Rate in bytes for the Hash256/XOF128/CXOF128 sponge (64 bits, per SP 800-232 §5).
pub(in crate::ascon) const RATE: usize = 8;

pub(in crate::ascon) struct Sponge {
    // 320-bit sponge state (five 64-bit words S0..S4). Wrapped in `Secret` so the working state
    // -- which absorbs the message -- is scrubbed with volatile writes when dropped.
    s: Secret<AsconState>,
    // Rate buffer: partial input block while absorbing, or leftover squeezed bytes afterwards.
    buf: Secret<[u8; RATE]>,
    buf_pos: usize,
    squeezing: bool,
    // Made through the FIPS 140-3 gate (`from_state`, or `admit_resumed` and `from_parts`) rather
    // than for the self-test: only then does an operation check the module error state. It takes
    // one byte of what would be pad, so it costs no space.
    #[cfg(feature = "fips")]
    gated: bool,
    // Zero bytes where the layout would otherwise have padding: see `crate::ascon::padding`.
    _pad: [u8; FLAG_PAD],
}

/// The size of the `gated` flag, which the `fips` feature adds.
#[cfg(feature = "fips")]
const GATED: usize = field(|s: &Sponge| &s.gated);
#[cfg(not(feature = "fips"))]
const GATED: usize = 0;

/// What fills `buf_pos`, `squeezing` and the `gated` flag out to the alignment of the state
/// words.
const FLAG_PAD: usize = fill(size_of::<usize>() + size_of::<bool>() + GATED, align_of::<u64>());

const _: () = assert!(
    size_of::<Sponge>()
        == field(|s: &Sponge| &s.s)
            + field(|s: &Sponge| &s.buf)
            + field(|s: &Sponge| &s.buf_pos)
            + field(|s: &Sponge| &s.squeezing)
            + GATED
            + field(|s: &Sponge| &s._pad),
    "Sponge has padding"
);

impl Sponge {
    /// Construct a sponge already in the given state (typically a function's precomputed
    /// post-initialization state, SP 800-232 Table 12), ready to absorb.
    ///
    /// Every Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 starts here, so with the `fips`
    /// feature this is their gate: it runs the Ascon-Hash256 self-test on first use and panics
    /// unless it has passed.
    pub(in crate::ascon) fn from_state(state: AsconState) -> Self {
        #[cfg(feature = "fips")]
        crate::ascon::self_test::require_hash_passed();
        #[allow(unused_mut)]
        let mut sponge = Self::from_state_ungated(state);
        #[cfg(feature = "fips")]
        {
            sponge.gated = true;
        }
        sponge
    }

    /// [`Self::from_state`] without the FIPS 140-3 gate: the sponge the Ascon-Hash256 self-test
    /// runs its KATs on, which must exist before the gate opens and must not panic in the error
    /// state. Without the `fips` feature it is `from_state` itself.
    pub(in crate::ascon) fn from_state_ungated(state: AsconState) -> Self {
        let mut s: Secret<AsconState> = Secret::new();
        *s = state;
        Self {
            s,
            buf: Secret::new(),
            buf_pos: 0,
            squeezing: false,
            #[cfg(feature = "fips")]
            gated: false,
            _pad: [0; FLAG_PAD],
        }
    }

    /// The FIPS 140-3 gate of a resumed sponge, as [`Self::from_state`] is of a fresh one: every
    /// `from_suspended` calls it first, before it looks at the serialized state, and builds the
    /// sponge with [`Self::from_parts`] only if it admits. A `from_suspended` returns a `Result`
    /// and makes a worker, so the refusal is an error and not `from_state`'s panic. Without the
    /// `fips` feature it admits always.
    ///
    /// # Errors
    /// With the `fips` feature, `SuspendableError::SelfTestNotPassed` with the status unless
    /// the Ascon-Hash256 self-test, run here if it has not run, has passed.
    #[inline(always)]
    pub(in crate::ascon) fn admit_resumed() -> Result<(), SuspendableError> {
        #[cfg(feature = "fips")]
        crate::ascon::self_test::hash_passed().map_err(SuspendableError::SelfTestNotPassed)?;
        Ok(())
    }

    /// Reconstruct a sponge from raw parts (used by `Suspendable::from_suspended`, after
    /// [`Self::admit_resumed`] has admitted it). The sponge is a gated one: its operations check
    /// the module error state.
    pub(in crate::ascon) fn from_parts(
        s: Secret<AsconState>,
        buf: Secret<[u8; RATE]>,
        buf_pos: usize,
        squeezing: bool,
    ) -> Self {
        Self {
            s,
            buf,
            buf_pos,
            squeezing,
            #[cfg(feature = "fips")]
            gated: true,
            _pad: [0; FLAG_PAD],
        }
    }

    /// With the `fips` feature, panics once the module is in the FIPS 140-3 error state, so that
    /// a sponge made before it stops: called before every step that takes in or gives out data,
    /// suspending included. The self-test's own sponges are not checked.
    #[inline(always)]
    pub(in crate::ascon) fn assert_operational(&self) {
        #[cfg(feature = "fips")]
        if self.gated {
            bouncycastle_core::fips::assert_operational(
                bouncycastle_core::fips::SelfTestedAlgorithm::AsconHash,
            );
        }
    }

    /// The state words, for `suspend`, which gives them out.
    pub(in crate::ascon) fn state_words(&self) -> [u64; 5] {
        self.assert_operational();
        *self.s
    }

    pub(in crate::ascon) fn buf_bytes(&self) -> [u8; RATE] {
        *self.buf
    }

    pub(in crate::ascon) fn buf_pos(&self) -> usize {
        self.buf_pos
    }

    pub(in crate::ascon) fn squeezing(&self) -> bool {
        self.squeezing
    }

    /// XOR `v` into the first state word. Used by Ascon-CXOF128 to absorb the customization
    /// string's bit length (SP 800-232 §5.3 Eq. 75) before the length-prefixed customization
    /// blocks are absorbed via [`Sponge::absorb`].
    pub(in crate::ascon) fn xor_word0(&mut self, v: u64) {
        self.s[0] ^= v;
    }

    /// Apply `Ascon-p[12]` to the state directly. Used by Ascon-CXOF128 between customization
    /// blocks (SP 800-232 Algorithm 7).
    pub(in crate::ascon) fn permute(&mut self) {
        p12(&mut self.s);
    }

    /// Reset the rate buffer to begin a fresh absorb phase. Used by Ascon-CXOF128 once the
    /// customization string has been fully absorbed, before message absorption begins.
    pub(in crate::ascon) fn reset_buffer(&mut self) {
        self.buf.fill(0);
        self.buf_pos = 0;
    }

    /// Absorb input data. Panics if called after squeezing has begun.
    pub(in crate::ascon) fn absorb(&mut self, input: &[u8]) {
        self.assert_operational();
        if self.squeezing {
            panic!("attempt to absorb while squeezing");
        }

        let available = RATE - self.buf_pos;
        if input.len() < available {
            self.buf[self.buf_pos..self.buf_pos + input.len()].copy_from_slice(input);
            self.buf_pos += input.len();
            return;
        }

        let mut input = input;

        if self.buf_pos > 0 {
            self.buf[self.buf_pos..].copy_from_slice(&input[..available]);
            self.s[0] ^= u64::from_le_bytes(*self.buf);
            p12(&mut self.s);
            input = &input[available..];
        }

        while input.len() >= RATE {
            self.s[0] ^= load_u64_le(input, 0);
            p12(&mut self.s);
            input = &input[RATE..];
        }

        self.buf[..input.len()].copy_from_slice(input);
        self.buf_pos = input.len();
    }

    // Pad the final absorbed block (SP 800-232 Appendix A.2, Algorithm 2) by XORing in the
    // buffered bytes (masked to `buf_pos` bytes -- any stale bytes beyond that in `buf` are
    // masked off) followed by the padding bit at byte position `buf_pos`. Deliberately does not
    // permute: the permutation is folded into the first block of `squeeze()` below, since Ascon-
    // Hash256's fixed 4-block output and Ascon-XOF128/CXOF128's streaming output both begin
    // their squeeze phase with a permute-then-read (SP 800-232 Algorithms 5-7).
    pub(in crate::ascon) fn pad_and_absorb(&mut self) {
        let final_bits = (self.buf_pos << 3) as u32;
        let x = u64::from_le_bytes(*self.buf);
        let mask =
            if final_bits == 0 { 0u64 } else { 0x00FF_FFFF_FFFF_FFFF_u64 >> (56 - final_bits) };
        self.s[0] ^= x & mask;
        self.s[0] ^= 0x01u64 << final_bits;
    }

    /// Ends the absorb phase: pads the final block and marks the sponge as squeezing with no
    /// squeezed bytes buffered, so the first [`Sponge::squeeze`] begins with the permutation. The
    /// buffered message bytes are cleared, since nothing reads them again.
    pub(in crate::ascon) fn finish_absorb(&mut self) {
        self.assert_operational();
        self.pad_and_absorb();
        self.buf.fill(0);
        self.buf_pos = RATE;
        self.squeezing = true;
    }

    /// Squeeze `output.len()` bytes. May be called multiple times, after
    /// [`Sponge::finish_absorb`].
    pub(in crate::ascon) fn squeeze(&mut self, output: &mut [u8]) {
        self.assert_operational();
        debug_assert!(self.squeezing, "squeeze before finish_absorb");
        let mut output = output;

        if self.buf_pos < RATE {
            let available = RATE - self.buf_pos;
            if output.len() <= available {
                let end_pos = self.buf_pos + output.len();
                output.copy_from_slice(&self.buf[self.buf_pos..end_pos]);
                self.buf_pos = end_pos;
                return;
            }

            output[..available].copy_from_slice(&self.buf[self.buf_pos..]);
            output = &mut output[available..];
            self.buf_pos = RATE;
        }

        while output.len() >= RATE {
            p12(&mut self.s);
            store_u64_le(output, 0, self.s[0]);
            output = &mut output[RATE..];
        }

        if !output.is_empty() {
            p12(&mut self.s);
            *self.buf = self.s[0].to_le_bytes();
            output.copy_from_slice(&self.buf[..output.len()]);
            self.buf_pos = output.len();
        }
    }
}

impl Clone for Sponge {
    fn clone(&self) -> Self {
        Self {
            s: self.s.clone(),
            buf: self.buf.clone(),
            buf_pos: self.buf_pos,
            squeezing: self.squeezing,
            #[cfg(feature = "fips")]
            gated: self.gated,
            _pad: [0; FLAG_PAD],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `xor_word0` cannot be exercised as an XOR (as opposed to e.g. an OR) via any published KAT:
    // its only caller (Ascon-CXOF128's customization-length absorption) combines a bit_length
    // value -- always a multiple of 8 -- with a state word whose low 3 bits happen to be the
    // only ones set for every customization length actually covered by NIST's KAT file (max 32
    // bytes). Pin the arithmetic directly instead.
    #[test]
    fn xor_word0_is_xor_not_or() {
        let mut sponge = Sponge::from_state([0b0000_0101, 0, 0, 0, 0]);
        sponge.xor_word0(0b0000_0110);
        // 0b101 ^ 0b110 = 0b011. An OR would give 0b111.
        assert_eq!(sponge.state_words()[0], 0b0000_0011);
    }
}
