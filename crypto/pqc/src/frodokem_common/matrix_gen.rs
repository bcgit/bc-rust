//! 𝐺𝑒𝑛, the pseudorandom generation of the public matrix A (Section 7.7), one row at a time.
//!
//! A is never held whole: every product with it is formed row by row, so a generator hands out
//! row 𝑖 on request. 𝑠𝑒𝑒𝑑A is public, and so is A.

use crate::frodokem_common::SEED_A_LEN;
use bouncycastle_core::hazmat::BlockPermutation;
use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
use bouncycastle_digest::sha3::SHAKE128;
use bouncycastle_symmetric::aes::hazmat::AES128Internal;

/// A generator of the rows of A from 𝑠𝑒𝑒𝑑A.
///
/// Both of the specification's generators (Sections 7.7.1 and 7.7.2) produce A row by row, so a
/// row is the unit; each implementation reduces its coefficients modulo 𝑞 = 2^16, which a `u16`
/// already is.
pub trait MatrixGenerator {
    /// 𝑛, the length of a row.
    const N: usize;

    /// A generator for the A that `seed_A` determines.
    #[allow(non_snake_case)]
    fn new(seed_A: &[u8; SEED_A_LEN]) -> Self;

    /// Writes row `i` of A into `row`, which is [`Self::N`] long.
    fn row_out(&self, i: usize, row: &mut [u16]);
}

/// `i` as the 16-bit string in the little-endian byte order that Section 7.7 encodes a row or
/// column index as.
// `i` < 𝑛 ≤ 2^16 − 1: each `row_out` asserts 𝑛 ≤ `u16::MAX` at compile time, and the generators
// are crate-private, so their only callers are this crate's loops over the rows of A (`0..n`)
// and `row_out`'s own column offsets, both below 𝑛.
#[allow(clippy::cast_possible_truncation)]
fn index_le(i: usize) -> [u8; 2] {
    (i as u16).to_le_bytes()
}

/// The SHAKE128 generator of Section 7.7.2.
pub struct SHAKE128MatrixGenerator<const N: usize> {
    #[allow(non_snake_case)]
    seed_A: [u8; SEED_A_LEN],
}

/// How many coefficients are squeezed at a time: one SHAKE128 rate is 168 bytes, so 84.
const ROW_CHUNK: usize = 84;

impl<const N: usize> MatrixGenerator for SHAKE128MatrixGenerator<N> {
    const N: usize = N;

    #[allow(non_snake_case)]
    fn new(seed_A: &[u8; SEED_A_LEN]) -> Self {
        Self { seed_A: *seed_A }
    }

    fn row_out(&self, i: usize, row: &mut [u16]) {
        debug_assert_eq!(row.len(), N);
        // 1.1. 𝑏 ← 𝑖‖𝑠𝑒𝑒𝑑A, where 𝑖 is encoded as a 16-bit string in the little-endian byte order.
        const { assert!(N <= u16::MAX as usize) };
        debug_assert!(i < N);
        let mut shake = SHAKE128::new();
        shake.do_update(&index_le(i));
        shake.do_update(&self.seed_A);
        // 1.2. C𝑖,0‖C𝑖,1‖…‖C𝑖,𝑛−1 ← SHAKE128(𝑏, 16𝑛), each coefficient a 16-bit string in the
        //      little-endian byte order. The stream is read a rate at a time rather than all 2𝑛
        //      bytes at once, which would be a second row's worth of stack.
        let mut squeezer = shake.into_squeezer();
        let mut bytes = [0u8; 2 * ROW_CHUNK];
        for chunk in row.chunks_mut(ROW_CHUNK) {
            // `chunks_mut` yields at most ROW_CHUNK = 84 coefficients, and `bytes` holds
            // 2·ROW_CHUNK = 168.
            #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
            let bytes = &mut bytes[..2 * chunk.len()];
            squeezer.do_output_out(bytes);
            // 1.3. A𝑖,𝑗 ← C𝑖,𝑗 mod 𝑞: 𝑞 = 2^16, so the reduction is the conversion itself.
            for (c, b) in chunk.iter_mut().zip(bytes.as_chunks::<2>().0) {
                *c = u16::from_le_bytes(*b);
            }
        }
    }
}

/// The AES128 generator of Section 7.7.1.
///
/// The key schedule is expanded once, when the generator is made for an operation, and serves
/// every row. 𝑠𝑒𝑒𝑑A is public, and so is the schedule expanded from it, so it is expanded without
/// `KeyMaterial`'s checks. That the schedule is wiped on drop comes with the AES type that holds
/// it; nothing here requires it.
pub struct AES128MatrixGenerator<const N: usize> {
    aes: AES128Internal,
}

impl<const N: usize> AES128MatrixGenerator<N> {
    /// 1.1.1. 𝑏 ← 𝑖‖𝑗‖0‖0‖0‖0‖0‖0, each element a 16-bit string in the little-endian byte order.
    fn block(i: usize, j: usize) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(&index_le(i));
        b[2..4].copy_from_slice(&index_le(j));
        b
    }

    /// 1.1.2. C𝑖,𝑗‖…‖C𝑖,𝑗+7 ← AES128𝑠𝑒𝑒𝑑A(𝑏), each coefficient a 16-bit string in the
    /// little-endian byte order; 1.1.3. A𝑖,𝑗+𝑘 ← C𝑖,𝑗+𝑘 mod 𝑞, which with 𝑞 = 2^16 is the
    /// conversion itself.
    fn coefficients(c: &[u8; 16], out: &mut [u16]) {
        for (a, bytes) in out.iter_mut().zip(c.as_chunks::<2>().0) {
            *a = u16::from_le_bytes(*bytes);
        }
    }
}

impl<const N: usize> MatrixGenerator for AES128MatrixGenerator<N> {
    const N: usize = N;

    /// # Panics
    /// If the process cannot use AES: see the module docs of `frodokem`, "Panics".
    #[allow(non_snake_case)]
    fn new(seed_A: &[u8; SEED_A_LEN]) -> Self {
        match AES128Internal::new_from_raw_key(seed_A) {
            Ok(aes) => Self { aes },
            // AES is refused: with the `fips` feature its self-test has not passed, and in any
            // build the process's `BC_AES_ENGINE` may name no engine it can run. 𝐺𝑒𝑛 has no
            // error to return, and expanding a key returns no `Result`.
            #[allow(clippy::panic)]
            Err(e) => {
                // A validated build's, before its start-up call.
                #[cfg(feature = "fips")]
                if let Some(help) = bouncycastle_digest::integrity::start_up_help() {
                    panic!("AES cannot be used: {help}");
                }
                if let Some(refusal) = bouncycastle_symmetric::aes::engine_refusal() {
                    panic!("{refusal}");
                }
                panic!("AES cannot be used: {e}");
            }
        }
    }

    fn row_out(&self, i: usize, row: &mut [u16]) {
        debug_assert_eq!(row.len(), N);
        // 𝑛 ≡ 0 (mod 8) (Section 6), so a row is a whole number of blocks.
        const { assert!(N.is_multiple_of(8) && N <= u16::MAX as usize) };
        debug_assert!(i < N);
        // 1.1. For 𝑗 = 0 to 𝑛 − 1 step 8. The blocks of a row are independent, so they go four at
        //      a time through the four-block entry, and what is left over (two blocks when 𝑛 = 976)
        //      one at a time.
        let (quads, rest) = row.as_chunks_mut::<32>();
        for (q, coeffs) in quads.iter_mut().enumerate() {
            // 𝑞 indexes a whole chunk of 32 coefficients of a row of 𝑁 ≤ 1344, so 𝑗 + 24 < 𝑁.
            #[allow(clippy::arithmetic_side_effects)]
            let j = 32 * q;
            // 𝑗 + 24 < 𝑁, as above.
            #[allow(clippy::arithmetic_side_effects)]
            let (j8, j16, j24) = (j + 8, j + 16, j + 24);
            let mut blocks =
                [Self::block(i, j), Self::block(i, j8), Self::block(i, j16), Self::block(i, j24)];
            self.aes.encrypt_4blocks(&mut blocks);
            for (c, out) in blocks.iter().zip(coeffs.chunks_exact_mut(8)) {
                Self::coefficients(c, out);
            }
        }
        // `rest` is the tail of the row, so its length is at most 𝑁 ≤ 1344.
        #[allow(clippy::arithmetic_side_effects)]
        let j0 = N - rest.len();
        for (k, out) in rest.chunks_exact_mut(8).enumerate() {
            // `k` indexes an 8-coefficient block of the tail, so 𝑗0 + 8𝑘 < 𝑁.
            #[allow(clippy::arithmetic_side_effects)]
            let j = j0 + 8 * k;
            let mut b = Self::block(i, j);
            self.aes.encrypt_block(&mut b);
            Self::coefficients(&b, out);
        }
    }
}
