//! The block, round-key and field-element types every back end's kernels take. They are plain
//! arrays, the same on every architecture: `arm64_le` and `x86_64` both take and return these.

/// The AES block length in bytes (FIPS 197 Sec 3.4: `Nb = 4` words).
pub(crate) const BLOCK_LEN: usize = 16;

/// One AES block.
pub(crate) type Block = [u8; BLOCK_LEN];

/// Round keys for AES-128: `4 * (Nr + 1)` words with `Nr = 10`, as 11 blocks.
pub(crate) type RoundKeys128 = [Block; 11];
/// Round keys for AES-192: `Nr = 12`, 13 blocks.
pub(crate) type RoundKeys192 = [Block; 13];
/// Round keys for AES-256: `Nr = 14`, 15 blocks.
pub(crate) type RoundKeys256 = [Block; 15];

/// A block of `GF(2^128)` as two big-endian `u64`s, the form the crate's GHASH uses.
pub(crate) type Element = [u64; 2];

/// An [`Element`] as the sixteen bytes it occupies in memory on these little-endian targets,
/// `x[0].to_le_bytes() || x[1].to_le_bytes()`: the form a key keeps its hash-key powers in,
/// whose alignment of one adds no padding to the key around it. The kernels read a power
/// with the same two little-endian `u64` loads they make of an `Element`.
pub(crate) type Power = [u8; 16];

/// `x` as a [`Power`].
#[must_use]
pub(crate) const fn power(x: &Element) -> Power {
    let (a, b) = (x[0].to_le_bytes(), x[1].to_le_bytes());
    let mut p = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        p[i] = a[i];
        p[8 + i] = b[i];
        i += 1;
    }
    p
}
