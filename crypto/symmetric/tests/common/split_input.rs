//! Ways of cutting a message of `total` bytes into the pieces a streaming worker is fed, for split-input
//! tests: each [`Split`] names its family and lists its piece lengths, which sum to `total`. A piece
//! may be empty. The families are those a buffering fault shows on: a few bytes then the rest, a
//! piece either side of each block and group boundary, a growing run, random pieces, empty calls,
//! and the mirror of each at the tail; plus, for small totals, every two- and three-way split.
//!
//! Not specific to a mode: a test for any streaming worker can feed by these.

/// One way of feeding a message: a name for failure messages and the piece lengths in order.
#[derive(Clone, Debug)]
pub struct Split {
    pub family: &'static str,
    pub pieces: Vec<usize>,
}

impl Split {
    fn new(family: &'static str, mut pieces: Vec<usize>, total: usize) -> Option<Self> {
        let used: usize = pieces.iter().sum();
        if used > total {
            return None;
        }
        pieces.push(total - used);
        Some(Self { family, pieces })
    }

    /// The same pieces in reverse order: the tail mirror.
    fn mirrored(&self, family: &'static str) -> Self {
        Self { family, pieces: self.pieces.iter().rev().copied().collect() }
    }
}

/// The second-piece sizes of the boundary family: either side of the block (16), the
/// four- and eight-block groups (64, 128), and larger runs.
pub const BOUNDARY_SIZES: [usize; 21] = [
    15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1000, 4095, 4096, 4097,
    16383, 16385,
];

/// The xorshift64 generator the GCM tests use, deterministic from its nonzero seed.
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    /// A draw from `lo..=hi`.
    pub fn between(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() % (hi - lo + 1) as u64) as usize
    }
}

/// The families for a large message, each listed with its name:
/// 1. `head`: a first piece of every size 0..=33, then the remainder;
/// 2. `head-boundary`: a first piece of 1..=17, a second of each [`BOUNDARY_SIZES`], then the
///    remainder;
/// 3. `growing`: 1, 2, 3, 5, 8, 13, ... while the run stays under 16 KiB, then the remainder;
/// 4. `random`: `random` splits from `seed`, pieces of 1..=300 for the first twelve calls and
///    1..=20000 after, until the message is used up;
/// 5. `empty-calls`: empty calls before, between and after pieces;
/// 6. `tail` and 7. `tail-boundary`: the mirrors of 1 and 2, a big first piece then small last
///    ones.
pub fn large(total: usize, seed: u64, random: usize) -> Vec<Split> {
    let mut out = Vec::new();
    for a in 0..=33 {
        out.extend(Split::new("head", vec![a], total));
    }
    let mut boundary = Vec::new();
    for a in 1..=17 {
        for b in BOUNDARY_SIZES {
            boundary.extend(Split::new("head-boundary", vec![a, b], total));
        }
    }
    let mut run = vec![1, 2];
    while run.iter().sum::<usize>() + run[run.len() - 1] + run[run.len() - 2] < 16384 {
        run.push(run[run.len() - 1] + run[run.len() - 2]);
    }
    out.extend(Split::new("growing", run, total));
    let rng = &mut Lcg(seed);
    for _ in 0..random {
        let mut pieces = Vec::new();
        let mut used = 0;
        while used < total {
            let hi = if pieces.len() < 12 { 300 } else { 20000 };
            let take = rng.between(1, hi).min(total - used);
            pieces.push(take);
            used += take;
        }
        out.push(Split { family: "random", pieces });
    }
    out.extend(Split::new("empty-calls", vec![0, 5, 0, 0, 100, 0, 16, 0], total).map(|mut s| {
        s.pieces.push(0);
        s
    }));
    let tails: Vec<Split> =
        out.iter().filter(|s| s.family == "head").map(|s| s.mirrored("tail")).collect();
    let tail_boundary: Vec<Split> = boundary.iter().map(|s| s.mirrored("tail-boundary")).collect();
    out.extend(tails);
    out.extend(boundary);
    out.extend(tail_boundary);
    out
}

/// Every two-way split of `total`: `[a, total - a]` for each `a` in `0..=total`.
pub fn two_way(total: usize) -> Vec<Split> {
    (0..=total).map(|a| Split { family: "two-way", pieces: vec![a, total - a] }).collect()
}

/// Every three-way split of `total`, empty pieces included.
pub fn three_way(total: usize) -> Vec<Split> {
    let mut out = Vec::new();
    for a in 0..=total {
        for b in 0..=total - a {
            out.push(Split { family: "three-way", pieces: vec![a, b, total - a - b] });
        }
    }
    out
}

/// Splits of a stream of `body` bytes followed by a `tag`-byte tag, for a decryptor that holds
/// back the last `tag` bytes as a possible tag: cuts one byte either side of and at the
/// boundary, every cut inside the tag, a last piece of every size 0..=33, the tag alone in the
/// last call, and the tag one byte per call.
pub fn tag_hold_back(body: usize, tag: usize) -> Vec<Split> {
    let total = body + tag;
    let mut out = Vec::new();
    for cut in body.saturating_sub(1)..=body + tag {
        out.push(Split { family: "tag-cut", pieces: vec![cut, total - cut] });
    }
    for last in 0..=33.min(total) {
        out.push(Split { family: "tag-last-piece", pieces: vec![total - last, last] });
    }
    out.push(Split { family: "tag-alone", pieces: vec![body, tag] });
    let mut bytewise = vec![body];
    bytewise.extend(core::iter::repeat_n(1, tag));
    out.push(Split { family: "tag-bytewise", pieces: bytewise });
    out
}

/// Cuts `data` into the pieces of `split`.
pub fn pieces<'a>(data: &'a [u8], split: &Split) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(split.pieces.len());
    let mut start = 0;
    for &n in &split.pieces {
        out.push(&data[start..start + n]);
        start += n;
    }
    assert_eq!(start, data.len(), "split {split:?} does not cover the message");
    out
}

/// The first offset at which `a` and `b` differ, or the shorter length if one is a prefix.
pub fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    if a == b {
        return None;
    }
    Some(a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len())))
}
