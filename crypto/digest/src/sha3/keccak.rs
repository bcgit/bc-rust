use crate::padding::{Padded, WORD_ALIGN, field, fill};
use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::wipe_stack_below;

/// `RC[ir]` for the 24 rounds of KECCAK-f[1600]: FIPS 202 Algorithm 6 (iota) steps 2-3,
/// evaluated with the `rc(t)` LFSR of Algorithm 5 for `ir = 0..24` and stored as lanes.
const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// The 1600-bit state of FIPS 202 Sec 3.1 as 25 lanes: Sec 3.1.2 puts bit `A[x, y, z]` at
/// `S[64(5y + x) + z]`, so lane `(x, y)` is `buf[x + 5y]`, little-endian within the word.
pub(in crate::sha3) struct KeccakState {
    buf: Secret<[u64; 25]>,
    rate: Padded<usize, RATE_PAD>,
}

// Written out, each field a copy, so that a clone of a `KeccakInternal` is one copy of the whole,
// and for its `clone_from`, which copies into a state that is held.
impl Clone for KeccakState {
    #[inline]
    fn clone(&self) -> Self {
        Self { buf: self.buf.clone(), rate: self.rate }
    }

    #[inline]
    fn clone_from(&mut self, source: &Self) {
        // Every field is named, so that one added later is copied here or does not compile.
        let Self { buf, rate } = source;
        self.buf.copy_from_slice(&buf[..]);
        self.rate = *rate;
    }
}

/// What fills `rate` out to the alignment of the lanes.
const RATE_PAD: usize = fill(size_of::<usize>(), WORD_ALIGN);
const _: () = Padded::<usize, RATE_PAD>::NO_PADDING;

const _: () = assert!(
    size_of::<KeccakState>() == field(|s: &KeccakState| &s.buf) + field(|s: &KeccakState| &s.rate),
    "KeccakState has padding"
);

impl KeccakState {
    fn new(rate: usize) -> Self {
        Self { buf: Secret::new(), rate: Padded::new(rate) }
    }

    fn absorb(&mut self, data: &[u8]) {
        let count = self.rate.value >> 6;
        for i in 0..count {
            let mut tmp = [0u8; 8];
            tmp.copy_from_slice(&data[i * 8..(i + 1) * 8]);
            self.buf[i] ^= u64::from_le_bytes(tmp);
        }

        Self::permute(self);
    }

    /// KECCAK-p[1600, 24], FIPS 202 Algorithm 7, which Sec 3.4 names KECCAK-f[1600].
    ///
    /// The permutation holds its 25 lanes in locals, more than a 64-bit target has registers
    /// for, so lanes of the state it was given and of the one it returns are spilled to its
    /// stack frame (14 of the 25 output lanes in an x86-64 release build), and those are the
    /// message, the key or the output of whatever is being hashed. So it runs in a frame of its
    /// own and the stack that frame used is overwritten afterwards.
    pub fn permute(a: &mut Self) {
        Self::permute_in_own_frame(a);
        wipe_stack_below::<WIPED_STACK_WORDS>();
    }

    /// The computation of [`Self::permute`]: the round function
    /// `Rnd = iota(chi(pi(rho(theta(A)))))` of Sec 3.3 for `ir = 0..24`, on the lanes unrolled
    /// into locals. `aNN` is lane `(x, y) = (NN mod 5, NN / 5)`. Never inlined, so that its
    /// spills lie below its caller's frame, where [`wipe_stack_below`] reaches them.
    #[inline(never)]
    fn permute_in_own_frame(a: &mut Self) {
        let [
            mut a00,
            mut a01,
            mut a02,
            mut a03,
            mut a04,
            mut a05,
            mut a06,
            mut a07,
            mut a08,
            mut a09,
            mut a10,
            mut a11,
            mut a12,
            mut a13,
            mut a14,
            mut a15,
            mut a16,
            mut a17,
            mut a18,
            mut a19,
            mut a20,
            mut a21,
            mut a22,
            mut a23,
            mut a24,
        ] = *a.buf;

        for round_constant in KECCAK_ROUND_CONSTANTS {
            // theta, Algorithm 1: C[x] = A[x,0] ^ .. ^ A[x,4], D[x] = C[x-1] ^ ROT(C[x+1], 1),
            // A[x,y] ^= D[x]. The locals are offset: d0 is D[4], d1 is D[0], .., d4 is D[3].
            let mut c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
            let mut c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
            let c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
            let c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
            let c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;

            let d0 = c0.rotate_left(1) ^ c3;
            let d1 = c1.rotate_left(1) ^ c4;
            let d2 = c2.rotate_left(1) ^ c0;
            let d3 = c3.rotate_left(1) ^ c1;
            let d4 = c4.rotate_left(1) ^ c2;

            a00 ^= d1;
            a05 ^= d1;
            a10 ^= d1;
            a15 ^= d1;
            a20 ^= d1;
            a01 ^= d2;
            a06 ^= d2;
            a11 ^= d2;
            a16 ^= d2;
            a21 ^= d2;
            a02 ^= d3;
            a07 ^= d3;
            a12 ^= d3;
            a17 ^= d3;
            a22 ^= d3;
            a03 ^= d4;
            a08 ^= d4;
            a13 ^= d4;
            a18 ^= d4;
            a23 ^= d4;
            a04 ^= d0;
            a09 ^= d0;
            a14 ^= d0;
            a19 ^= d0;
            a24 ^= d0;

            // rho and pi fused, Algorithms 2 and 3: A'[x,y] = ROT(A[(x+3y) mod 5, x], r), with
            // r the Table 2 offset of the source lane. c1 holds A[1,0], which lands in A[0,2].
            c1 = a01.rotate_left(1);
            a01 = a06.rotate_left(44);
            a06 = a09.rotate_left(20);
            a09 = a22.rotate_left(61);
            a22 = a14.rotate_left(39);
            a14 = a20.rotate_left(18);
            a20 = a02.rotate_left(62);
            a02 = a12.rotate_left(43);
            a12 = a13.rotate_left(25);
            a13 = a19.rotate_left(8);
            a19 = a23.rotate_left(56);
            a23 = a15.rotate_left(41);
            a15 = a04.rotate_left(27);
            a04 = a24.rotate_left(14);
            a24 = a21.rotate_left(2);
            a21 = a08.rotate_left(55);
            a08 = a16.rotate_left(45);
            a16 = a05.rotate_left(36);
            a05 = a03.rotate_left(28);
            a03 = a18.rotate_left(21);
            a18 = a17.rotate_left(15);
            a17 = a11.rotate_left(10);
            a11 = a07.rotate_left(6);
            a07 = a10.rotate_left(3);
            a10 = c1;

            // chi, Algorithm 4: A'[x,y] = A[x,y] ^ (!A[x+1,y] & A[x+2,y]), one row of five at a
            // time, with the two lanes a row overwrites before reading them held in c0 and c1.
            c0 = a00 ^ (!a01 & a02);
            c1 = a01 ^ (!a02 & a03);
            a02 ^= !a03 & a04;
            a03 ^= !a04 & a00;
            a04 ^= !a00 & a01;
            a00 = c0;
            a01 = c1;

            c0 = a05 ^ (!a06 & a07);
            c1 = a06 ^ (!a07 & a08);
            a07 ^= !a08 & a09;
            a08 ^= !a09 & a05;
            a09 ^= !a05 & a06;
            a05 = c0;
            a06 = c1;

            c0 = a10 ^ (!a11 & a12);
            c1 = a11 ^ (!a12 & a13);
            a12 ^= !a13 & a14;
            a13 ^= !a14 & a10;
            a14 ^= !a10 & a11;
            a10 = c0;
            a11 = c1;

            c0 = a15 ^ (!a16 & a17);
            c1 = a16 ^ (!a17 & a18);
            a17 ^= !a18 & a19;
            a18 ^= !a19 & a15;
            a19 ^= !a15 & a16;
            a15 = c0;
            a16 = c1;

            c0 = a20 ^ (!a21 & a22);
            c1 = a21 ^ (!a22 & a23);
            a22 ^= !a23 & a24;
            a23 ^= !a24 & a20;
            a24 ^= !a20 & a21;
            a20 = c0;
            a21 = c1;

            // iota, Algorithm 6: the round constant into lane (0, 0).
            a00 ^= round_constant;
        }

        *a.buf = [
            a00, a01, a02, a03, a04, a05, a06, a07, a08, a09, a10, a11, a12, a13, a14, a15, a16,
            a17, a18, a19, a20, a21, a22, a23, a24,
        ];
    }
}

/// How much stack [`wipe_stack_below`] overwrites after a permutation, in 64-bit words: more than
/// [`KeccakState::permute_in_own_frame`], which calls nothing, uses (464 bytes with its return
/// address in the x86-64 release build), with room for a compiler that lays the frame out less
/// tightly. An unoptimised build's frame (1936 bytes on x86-64) is not covered. It is paid for on every permutation, in time and in stack depth.
const WIPED_STACK_WORDS: usize = 96;

/// What a sponge panics with when it is given input, or finished any other way, after it was
/// finished.
pub(in crate::sha3) const INPUT_AFTER_FINISH: &str =
    "the sponge has been finished: it takes no more input and no other final";

// This is pub(in crate::sha3) so that the SerializableState handlers can unpack it.
//
// `repr(C)` keeps the flag after the sponge. The default layout puts it first, and an enum over
// two types that hold a sponge (`CSHAKESqueezer`'s phases) then has them at different offsets, so
// that a clone of it is made in a temporary: a second copy of the sponge, left on the stack.
#[repr(C)]
pub(in crate::sha3) struct KeccakInternal {
    state: KeccakState,
    pub data_queue: Secret<[u8; 192]>,
    rate: usize,
    pub bits_in_queue: usize,
    /// Made through the FIPS 140-3 gate ([`Self::new`], [`deserialize_sha3_family_state`]) rather
    /// than for the self-test: only then does an operation check the module error state. It
    /// takes one byte of what would be pad, so it costs no space.
    #[cfg(feature = "fips")]
    gated: bool,
    pub squeezing: Padded<bool, FLAG_PAD>,
}

// `Clone` is written out for its `clone_from`, which copies field by field into a state that is
// held. The provided one makes the copy in a temporary and moves it over the state.
impl Clone for KeccakInternal {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            data_queue: self.data_queue.clone(),
            rate: self.rate,
            bits_in_queue: self.bits_in_queue,
            #[cfg(feature = "fips")]
            gated: self.gated,
            squeezing: self.squeezing,
        }
    }

    #[inline]
    fn clone_from(&mut self, source: &Self) {
        // Every field is named, so that one added later is copied here or does not compile.
        let Self {
            state,
            data_queue,
            rate,
            bits_in_queue,
            #[cfg(feature = "fips")]
            gated,
            squeezing,
        } = source;
        self.state.clone_from(state);
        self.data_queue.copy_from_slice(&data_queue[..]);
        self.rate = *rate;
        self.bits_in_queue = *bits_in_queue;
        #[cfg(feature = "fips")]
        {
            self.gated = *gated;
        }
        self.squeezing = *squeezing;
    }
}

/// The size of the `gated` flag, which the `fips` feature adds.
#[cfg(feature = "fips")]
const GATED: usize = field(|s: &KeccakInternal| &s.gated);
#[cfg(not(feature = "fips"))]
const GATED: usize = 0;

/// What fills `rate`, `bits_in_queue`, the `gated` flag and `squeezing` out to the alignment of
/// the state.
const FLAG_PAD: usize = fill(2 * size_of::<usize>() + GATED + size_of::<bool>(), WORD_ALIGN);
const _: () = Padded::<bool, FLAG_PAD>::NO_PADDING;

const _: () = assert!(
    size_of::<KeccakInternal>()
        == field(|s: &KeccakInternal| &s.state)
            + field(|s: &KeccakInternal| &s.data_queue)
            + field(|s: &KeccakInternal| &s.rate)
            + field(|s: &KeccakInternal| &s.bits_in_queue)
            + GATED
            + field(|s: &KeccakInternal| &s.squeezing),
    "KeccakInternal has padding"
);

/// The security strength of a FIPS 202 function in bits, which is half its sponge capacity:
/// `c = 2 * size` and the rate is `1600 - c` (FIPS 202 Table 3 and Sec 6.2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeccakSize {
    /// SHAKE128.
    _128 = 128,
    /// SHA3-224.
    _224 = 224,
    /// SHA3-256 and SHAKE256.
    _256 = 256,
    /// SHA3-384.
    _384 = 384,
    /// SHA3-512.
    _512 = 512,
}

impl KeccakSize {
    /// The sponge rate in bits, `1600 - 2 * size`: 1344, 1152, 1088, 832 and 576 (FIPS 202
    /// Table 3).
    pub const fn rate_bits(self) -> usize {
        1600 - 2 * (self as usize)
    }
}

impl KeccakInternal {
    /// A fresh sponge. Every SHA-3, SHAKE, cSHAKE, KMAC, TupleHash and ParallelHash object starts
    /// here, so with the `fips` feature this is the SHA-3 gate: it runs the SHA-3 self-test on
    /// first use and panics unless it has passed.
    pub(super) fn new(size: KeccakSize) -> Self {
        #[cfg(feature = "fips")]
        crate::sha3::self_test::require_passed();
        #[allow(unused_mut)]
        let mut keccak = Self::new_ungated(size);
        #[cfg(feature = "fips")]
        {
            keccak.gated = true;
        }
        keccak
    }

    /// [`Self::new`] without the FIPS 140-3 gate: the sponge the SHA-3 self-test runs its KATs
    /// on, which must exist before the gate opens and must not panic in the error state. Without
    /// the `fips` feature it is `new` itself.
    pub(super) fn new_ungated(size: KeccakSize) -> Self {
        let rate = size.rate_bits();

        Self {
            state: KeccakState::new(rate),
            data_queue: Secret::new(),
            rate,
            bits_in_queue: 0,
            #[cfg(feature = "fips")]
            gated: false,
            squeezing: Padded::new(false),
        }
    }

    /// With the `fips` feature, panics once the module is in the FIPS 140-3 error state, so that
    /// a sponge made before it stops: called before every step that takes in or gives out data,
    /// suspending included. The self-test's own sponges are not checked.
    #[inline(always)]
    pub(super) fn assert_operational(&self) {
        #[cfg(feature = "fips")]
        if self.gated {
            bouncycastle_core::fips::assert_operational(
                bouncycastle_core::fips::SelfTestedAlgorithm::SHA3,
            );
        }
    }

    /// [`Self::assert_operational`] for a public call that returns the refusal, made before it
    /// absorbs or squeezes: with the `fips` feature, [`HashError::SelfTestNotPassed`] once the
    /// module is in the FIPS 140-3 error state.
    #[inline(always)]
    pub(super) fn check_operational(&self) -> Result<(), HashError> {
        #[cfg(feature = "fips")]
        if self.gated && bouncycastle_core::fips::error_state().is_some() {
            return Err(HashError::SelfTestNotPassed(
                bouncycastle_core::fips::SelfTestStatus::Failed,
            ));
        }
        Ok(())
    }

    /// Absorbs `data` (whole bytes only) into the sponge.
    ///
    /// # Contract
    /// This private function has preconditions to entry that the caller must uphold:
    /// ## `bits_in_queue` is byte-aligned (a multiple of 8) on entry.
    /// currently all call sites within the module respect this, and there are unit tests to trigger
    /// the embedded debug_assert for existing call sites, but any new call sites to this MUST
    /// respect this precondition. If we ever open up the [`KeccakInternal`] object to be called publicly,
    /// then we'll have to add proper error-handling here.
    ///
    /// ## No absorbing after squeezing
    /// Enforced here, in every build: a sponge that has been padded takes no more input, and
    /// this panics rather than write into the queue the output is read from. The consuming
    /// finals make that unreachable by type; the finals that take `&mut self` (`finish_into`,
    /// `finish_squeezer`) leave a value behind that a caller could still feed, and without
    /// this check a release build would hand back zeros or repeated output for it.
    pub(super) fn absorb(&mut self, data: &[u8]) {
        self.assert_operational();
        assert!(!self.squeezing.value, "{}", INPUT_AFTER_FINISH);
        // A debug-only backstop for the other precondition: a queue is unaligned only inside
        // `absorb_bits`, which pads and switches to squeezing before it returns.
        debug_assert!(self.bits_in_queue & 7 == 0, "attempt to absorb with odd length queue");

        let rate_bytes = self.rate >> 3;
        let mut in_queue = self.bits_in_queue >> 3;
        let mut data = data;
        if in_queue > 0 {
            let take = (rate_bytes - in_queue).min(data.len());
            self.data_queue[in_queue..in_queue + take].copy_from_slice(&data[..take]);
            in_queue += take;
            data = &data[take..];
            if in_queue < rate_bytes {
                self.bits_in_queue = in_queue << 3;
                return;
            }
            self.state.absorb(&*self.data_queue);
            // What was absorbed is not left in the queue, where a clone or a suspended state
            // would carry it: for KMAC it is the key (SP 800-185 Sec 4.3 step 1's bytepad).
            // Once per call at most: whole blocks after this one are absorbed from `data`.
            self.data_queue.zeroize();
        }
        // Whole blocks are absorbed straight from `data`; only a partial block is buffered.
        while data.len() >= rate_bytes {
            self.state.absorb(&data[..rate_bytes]);
            data = &data[rate_bytes..];
        }
        self.data_queue[..data.len()].copy_from_slice(data);
        self.bits_in_queue = data.len() << 3;
    }

    /// Absorbs the final `bits` (0..=7, in the least significant bits of `data`, FIPS 202 B.1 order;
    /// the public API's MSB-first partial byte is reversed by the callers before reaching here) of the message and
    /// switches the sponge to the squeezing phase. `bits == 0` means "no further bits": the sponge is
    /// padded and switched to squeezing without absorbing anything. Callers that have already applied a
    /// domain-separation suffix rely on this — if the switch did not happen here, a later squeeze would
    /// see `squeezing == false` and apply the suffix a second time.
    pub(super) fn absorb_bits(&mut self, data: u8, bits: usize) -> Result<(), HashError> {
        self.assert_operational();
        if bits > 7 {
            return Err(HashError::InvalidLength("bits must be in the range 0 to 7"));
        }
        if (self.bits_in_queue & 7) != 0 {
            return Err(HashError::InvalidState("attempt to absorb with odd length queue"));
        }
        if self.squeezing.value {
            return Err(HashError::InvalidState("attempt to absorb while squeezing"));
        }

        if bits != 0 {
            let mask = (1 << bits) - 1;
            self.data_queue[self.bits_in_queue >> 3] = data & mask;

            // NOTE: After this, bits_in_queue is no longer a multiple of 8, so no more absorbs will work
            self.bits_in_queue += bits;
        }
        self.pad_and_switch_to_squeezing_phase();
        Ok(())
    }

    /// Panics if the output buffer is too small.
    /// Returns the number of bytes written.
    pub(super) fn squeeze(&mut self, out: &mut [u8]) -> usize {
        self.assert_operational();
        out.fill(0);

        if !self.squeezing.value {
            self.pad_and_switch_to_squeezing_phase();
        }
        // The loop below counts in bits, so a slice whose bit length does not fit a `usize` (512
        // MiB on a 32-bit target) would wrap the bound and stop early; squeeze it in pieces that
        // fit. On a 64-bit target the piece is larger than any buffer, so this is at most one
        // iteration (none for an empty `out`, which has nothing to write).
        for piece in out.chunks_mut(usize::MAX >> 3) {
            self.squeeze_into(piece);
        }
        out.len()
    }

    /// [`Self::squeeze`]'s loop for a slice of fewer than `usize::MAX / 8` bytes, with the sponge
    /// already in the squeezing phase.
    fn squeeze_into(&mut self, out: &mut [u8]) {
        let output_length = out.len() << 3;

        let mut i = 0;
        while i < output_length {
            if self.bits_in_queue == 0 {
                self.keccak_extract();
            }
            let partial_block = self.bits_in_queue.min(output_length - i);

            let length = partial_block >> 3;
            let start_data_queue = (self.rate - self.bits_in_queue) >> 3;
            let start_output = i >> 3;
            out[start_output..(start_output + length)]
                .copy_from_slice(&self.data_queue[start_data_queue..(start_data_queue + length)]);

            self.bits_in_queue -= partial_block;
            i += partial_block;
        }
    }

    #[inline(always)]
    fn keccak_extract(&mut self) {
        KeccakState::permute(&mut self.state);

        let (chunks, _) = self.data_queue.as_chunks_mut::<8>();

        for (i, chunk) in chunks.iter_mut().enumerate() {
            *chunk = self.state.buf[i].to_le_bytes();
        }

        self.bits_in_queue = self.rate;
    }

    pub(super) fn pad_and_switch_to_squeezing_phase(&mut self) {
        debug_assert!(self.bits_in_queue < self.rate);
        self.data_queue[self.bits_in_queue >> 3] |= (1 << (self.bits_in_queue & 7)) as u8;

        self.bits_in_queue += 1;
        if self.bits_in_queue == self.rate {
            self.state.absorb(&*self.data_queue);
        } else {
            let full = self.bits_in_queue >> 6;
            let partial = self.bits_in_queue & 63;
            let mut off = 0;

            for i in 0..full {
                let mut tmp = [0u8; 8];
                tmp.copy_from_slice(&self.data_queue[off..off + 8]);
                self.state.buf[i] ^= u64::from_le_bytes(tmp);
                off += 8;
            }

            let mask = (1 << partial) - 1;

            let mut tmp = [0u8; 8];
            tmp.copy_from_slice(&self.data_queue[off..off + 8]);
            self.state.buf[full] ^= u64::from_le_bytes(tmp) & mask;
        }

        self.state.buf[(self.rate - 1) >> 6] ^= 1 << 63;

        self.bits_in_queue = 0;
        self.squeezing.value = true;
    }
}

/*** State serialization ***/
//
// The SHA3 and SHAKE public objects have identical state: a [KeccakDigest]. The helpers below
// serialize that shared state so the `SerializableState` impls in
// `sha3.rs` and `shake.rs` are just thin wrappers that add/check the library version header.

/// Number of bytes needed to serialize a [`KeccakInternal`]'s mutable state.
///
/// The `rate` is intentionally NOT serialized: it is fully determined by the SHA3/SHAKE variant and
/// is re-supplied at deserialization time (see [`KeccakInternal::from_serialized_state`]).
///
/// Layout (all integers little-endian):
///   [0   .. 200)  state.buf     [u64; 25]
///   [200 .. 392)  data_queue    [u8; 192]
///   [392 .. 400)  bits_in_queue usize serialized as u64
///   [400 .. 401)  squeezing     bool  (0 or 1)
const KECCAK_SERIALIZED_LEN: usize = 200 + 192 + 8 + 1;

/// Number of bytes needed to serialize the shared SHA3-family state (a variant tag and a
/// [`KeccakInternal`]), excluding the library version header.
///
/// The leading variant tag distinguishes every SHA3/SHAKE variant — crucially including same-rate
/// pairs such as SHA3-256 and SHAKE256 — so a serialized state can never be deserialized into a
/// different algorithm (which would silently apply the wrong domain separation).
///
/// Layout (all integers little-endian):
///   [0 .. 1)                              variant tag           (see `STATE_TAG` on the param traits)
///   [1 .. 1 + KECCAK_SERIALIZED_LEN)      keccak digest state
pub(in crate::sha3) const SHA3_FAMILY_STATE_LEN: usize = 1 + KECCAK_SERIALIZED_LEN;

/// Length in bytes of the serialized state of a SHA3 or SHAKE instance.
pub const SUSPENDED_SHA3_STATE_LEN: usize = 3 + SHA3_FAMILY_STATE_LEN;

impl KeccakInternal {
    /// Serializes this digest's mutable state into `out`. The `rate` is deliberately omitted; see
    /// [`KECCAK_SERIALIZED_LEN`].
    fn serialize_state(&self, out: &mut [u8; KECCAK_SERIALIZED_LEN]) {
        self.assert_operational();
        // state.buf: [u64; 25]
        for i in 0..25 {
            out[i * 8..(i * 8) + 8].copy_from_slice(&self.state.buf[i].to_le_bytes());
        }

        // data_queue: [u8; 192]
        out[200..392].copy_from_slice(&*self.data_queue);

        // bits_in_queue: usize
        out[392..400].copy_from_slice(&(self.bits_in_queue as u64).to_le_bytes());

        // squeezing: bool
        out[400] = self.squeezing.value as u8;
    }

    /// Reconstructs a [`KeccakInternal`] from a state produced by [`KeccakInternal::serialize_state`].
    ///
    /// `rate` is supplied by the caller (derived from its algorithm parameters) rather than read
    /// from the serialized bytes, since the rate is fully determined by the SHA3/SHAKE variant. The
    /// caller is responsible for having already verified the variant tag so that this `rate` is the
    /// correct one for the serialized state.
    fn from_serialized_state(
        input: &[u8; KECCAK_SERIALIZED_LEN],
        rate: usize,
    ) -> Result<Self, SuspendableError> {
        // state.buf: [u64; 25]
        let mut buf = Secret::<[u64; 25]>::new();
        for i in 0..25 {
            buf[i] = u64::from_le_bytes(input[i * 8..(i * 8) + 8].try_into().unwrap());
        }

        // data_queue: [u8; 192]
        let mut data_queue = Secret::<[u8; 192]>::new();
        data_queue.copy_from_slice(&input[200..392]);

        // bits_in_queue: usize.
        // In a legitimate state it is always a multiple of 8 AND strictly less
        // than the rate: absorb() only enqueues whole bytes, and a sub-byte queue exists only
        // transiently inside absorb_bits(), which pads and switches to squeezing before returning.
        // So here we reject unaligned values (ie where bits_in_queue is not a multiple of 8)
        let bits_in_queue = u64::from_le_bytes(input[392..400].try_into().unwrap()) as usize;
        if bits_in_queue >= rate || (bits_in_queue & 7) != 0 {
            return Err(SuspendableError::InvalidData);
        }

        // squeezing: bool
        let squeezing = match input[400] {
            0 => false,
            1 => true,
            _ => return Err(SuspendableError::InvalidData),
        };

        Ok(Self {
            state: KeccakState { buf, rate: Padded::new(rate) },
            data_queue,
            rate,
            bits_in_queue,
            // Resumed through the gate in `deserialize_sha3_family_state`.
            #[cfg(feature = "fips")]
            gated: true,
            squeezing: Padded::new(squeezing),
        })
    }
}

/// Serializes the state shared by all SHA3-family objects (the `variant_tag` and a
/// [`KeccakInternal`]) into `out`. See [`SHA3_FAMILY_STATE_LEN`] for the layout.
pub(in crate::sha3) fn serialize_sha3_family_state(
    out: &mut [u8; SHA3_FAMILY_STATE_LEN],
    variant_tag: u8,
    keccak: &KeccakInternal,
) {
    out[0] = variant_tag;

    let keccak_out: &mut [u8; KECCAK_SERIALIZED_LEN] =
        (&mut out[1..1 + KECCAK_SERIALIZED_LEN]).try_into().unwrap();
    keccak.serialize_state(keccak_out);
}

/// Reconstructs the shared SHA3-family state from a buffer produced by [`serialize_sha3_family_state`].
///
/// `expected_variant_tag` and `rate` are both derived from the caller's algorithm parameters. The
/// tag is checked against the serialized one first: this is what prevents a state from one variant
/// being loaded into another (e.g. SHA3-256 vs SHAKE256, which share a rate but differ in domain
/// separation). Only once the tag matches is `rate` guaranteed to be the correct one to rebuild with.
///
/// Every `from_suspended` of the SHA-3 family comes through here, after its version check, so with
/// the `fips` feature this is the SHA-3 gate for a resumed sponge, as [`KeccakInternal::new`] is
/// for a fresh one: it returns `SuspendableError::SelfTestNotPassed` unless the SHA-3 self-test has
/// passed, running it on first use.
pub(in crate::sha3) fn deserialize_sha3_family_state(
    input: &[u8; SHA3_FAMILY_STATE_LEN],
    expected_variant_tag: u8,
    rate: usize,
) -> Result<KeccakInternal, SuspendableError> {
    #[cfg(feature = "fips")]
    crate::sha3::self_test::passed().map_err(SuspendableError::SelfTestNotPassed)?;
    if input[0] != expected_variant_tag {
        return Err(SuspendableError::InvalidData);
    }

    let keccak_in: &[u8; KECCAK_SERIALIZED_LEN] =
        input[1..1 + KECCAK_SERIALIZED_LEN].try_into().unwrap();
    KeccakInternal::from_serialized_state(keccak_in, rate)
}

#[cfg(test)]
mod keccak_tests {
    use super::*;
    use bouncycastle_core::hex;

    /// Basic sponge sanity: absorbing in one chunk or many gives the same output, successive
    /// squeezes continue the stream (do not repeat), and different capacities give different output.
    #[test]
    fn test_keccak() {
        let m_vec = hex::decode("6d657373616765").unwrap();

        let mut d = KeccakInternal::new(KeccakSize::_256);
        d.absorb(&m_vec);
        let mut out1 = [0u8; 32];
        d.squeeze(&mut out1);
        let mut out2 = [0u8; 32];
        d.squeeze(&mut out2);
        assert_ne!(out1, [0u8; 32]);
        assert_ne!(out1, out2, "successive squeezes must continue the output stream");

        // chunked absorb + single 64-byte squeeze must reproduce out1 || out2
        let mut d = KeccakInternal::new(KeccakSize::_256);
        for b in &m_vec {
            d.absorb(core::slice::from_ref(b));
        }
        let mut out64 = [0u8; 64];
        d.squeeze(&mut out64);
        assert_eq!(&out64[..32], &out1);
        assert_eq!(&out64[32..], &out2);

        let mut d = KeccakInternal::new(KeccakSize::_512);
        d.absorb(&m_vec);
        let mut out_c512 = [0u8; 32];
        d.squeeze(&mut out_c512);
        assert_ne!(out_c512, out1);
    }

    /// absorb_bits(): 0..=7 bits are accepted and always switch the sponge to squeezing (0 bits
    /// included — see the doc comment); 8+ bits are rejected; a second call is rejected as squeezing.
    #[test]
    fn absorb_bits_range_and_phase() {
        for bits in 0..=7usize {
            let mut d = KeccakInternal::new(KeccakSize::_256);
            d.absorb(b"abc");
            d.absorb_bits(0xFF, bits).unwrap();
            assert!(d.squeezing.value, "bits={bits}: must switch to squeezing");
            assert!(matches!(d.absorb_bits(0, 1), Err(HashError::InvalidState(_))));
        }
        for bits in [8usize, 9, 16, usize::MAX] {
            let mut d = KeccakInternal::new(KeccakSize::_256);
            assert!(
                matches!(d.absorb_bits(0, bits), Err(HashError::InvalidLength(_))),
                "bits={bits}"
            );
            assert!(!d.squeezing.value, "rejected call must not change phase");
        }
    }

    /// `clone_from` carries the phase and the queue: a copy of a sponge that has squeezed part of
    /// a block, made over one still absorbing (and the other way about), goes on as its source
    /// does. No public type can show this, a squeezer being a type of its own.
    #[test]
    fn clone_from_copies_the_phase_and_the_queue() {
        let mut squeezing = KeccakInternal::new(KeccakSize::_256);
        squeezing.absorb(b"abc");
        squeezing.squeeze(&mut [0u8; 5]);
        let mut absorbing = KeccakInternal::new(KeccakSize::_512);
        absorbing.absorb(&[7u8; 100]);

        let mut copy = absorbing.clone();
        copy.clone_from(&squeezing);
        assert!(copy.squeezing.value);
        let (mut expected, mut got) = ([0u8; 300], [0u8; 300]);
        squeezing.clone().squeeze(&mut expected);
        copy.squeeze(&mut got);
        assert_eq!(got, expected);

        let mut copy = squeezing.clone();
        copy.clone_from(&absorbing);
        assert!(!copy.squeezing.value);
        absorbing.clone().squeeze(&mut expected);
        copy.squeeze(&mut got);
        assert_eq!(got, expected);
    }

    /// Pins the constants for the lengths of the SHA3 [`Suspendable`] state arrays.
    #[test]
    fn pin_serialized_state_constants() {
        assert_eq!(
            KECCAK_SERIALIZED_LEN, 401,
            "200 (state) + 192 (queue) + 8 (bits) + 1 (squeezing)"
        );
        assert_eq!(SHA3_FAMILY_STATE_LEN, 402, "1 (tag) + 401 (keccak)");
        assert_eq!(SUSPENDED_SHA3_STATE_LEN, 405, "3 (lib version) + 402");
    }

    /// Regression test for from_serialized_state's validation of a not-yet-squeezing queue: a corrupt
    /// state whose bits_in_queue is not byte-aligned, or equals/exceeds the rate, must be rejected as
    /// InvalidData rather than deserialized into a value that later trips the debug_assert in absorb()
    /// or the pad_and_switch_to_squeezing_phase() invariant.
    #[test]
    fn from_serialized_state_rejects_corrupt_bits_in_queue() {
        let rate = KeccakSize::_256.rate_bits();

        // A valid, mid-absorb (not squeezing) serialized state.
        let mut d = KeccakInternal::new(KeccakSize::_256);
        d.absorb(b"message");
        assert!(!d.squeezing.value);
        let mut good = [0u8; KECCAK_SERIALIZED_LEN];
        d.serialize_state(&mut good);
        assert!(KeccakInternal::from_serialized_state(&good, rate).is_ok());

        // bits_in_queue lives at [392..400) as a little-endian u64 with squeezing at [400].
        assert_eq!(good[400], 0, "test setup expects a non-squeezing state");
        let set_biq = |state: &mut [u8; KECCAK_SERIALIZED_LEN], v: u64| {
            state[392..400].copy_from_slice(&v.to_le_bytes());
        };

        // > rate -> rejected.
        let mut corrupt = good;
        set_biq(&mut corrupt, rate as u64 + 8);
        assert!(matches!(
            KeccakInternal::from_serialized_state(&corrupt, rate),
            Err(SuspendableError::InvalidData)
        ));

        // == rate while not squeezing -> rejected (would trip the pad_and_switch debug_assert).
        let mut corrupt = good;
        set_biq(&mut corrupt, rate as u64);
        assert!(matches!(
            KeccakInternal::from_serialized_state(&corrupt, rate),
            Err(SuspendableError::InvalidData)
        ));

        // Non byte-aligned number of bits in queue -> rejected
        // (meaning a bits_in_queue which is not a multiple of 8, and only allowed during the absorb_bits,
        // which may not be called outside of absorb_last_partial_byte(), so is not a valid suspendable state)
        let mut corrupt = good;
        set_biq(&mut corrupt, 9);
        assert!(matches!(
            KeccakInternal::from_serialized_state(&corrupt, rate),
            Err(SuspendableError::InvalidData)
        ));
    }
}
