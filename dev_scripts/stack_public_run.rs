//! What a comparison of two runs puts down to a public value, for the ECDSA, SM2, symmetric, TLS,
//! ML-KEM and FrodoKEM stack harnesses, each of which includes this file as its `public` module.

/// Whether the bytes `i..end`, in which the stack copies `before` and `after` of two runs differ,
/// are pieces of `public_before` in the first run and the same pieces of `public` in the second,
/// one after another: two public values can lie side by side, in any order, and a value returned
/// by value can be staged in chunks out of order (Ed448's signature, on x86-64 with rustc 1.100,
/// as bytes 23..39 then 0..7). Each piece is at least four bytes, which both runs match by chance
/// at a given place in the image with odds of 2^-64, but for a last piece that carries on where
/// the one before it ended in the image or is that piece's own last bytes again (a value staged
/// twice, the second copy a byte or more below the first, which leaves the first's end showing:
/// CCM's tag on x86-64, rustc 1.88 and nightly, in a `Result` and then bare), and for a whole run
/// shorter than that whose place in the image carries on into the bytes beside it, the same in
/// both runs (where the two images happen to agree), to four bytes in all.
///
/// `ends` is where in the image a value ends that the operation generates, for a whole run
/// shorter than four bytes that is, alone or with the bytes beside it, that value's last two or
/// three bytes in both runs: what is left of a public value in a gap of a later frame that
/// wrote over the rest of it (DHKEM's ephemeral public key on arm64: the last two bytes of
/// X448's with rustc 1.88, the top limb of P-521's `y`, two bytes and zeros, with 1.100). A
/// byte beside the run is the same in both runs, so it matches only where the two values share
/// that byte, and a one-byte run is excused only with such a neighbour; the bytes past the
/// value's end are not read. Per end and place, for uniform bytes, two secret bytes that differ
/// pass with odds of 2^-32; what is left of a value shaped as the public one is (P-521's top
/// limb, a byte and then 0 or 1) passes with about 2^-17.
pub fn public_run(
    before: &[u8],
    after: &[u8],
    i: usize,
    end: usize,
    public_before: &[u8],
    public: &[u8],
    ends: &[usize],
) -> bool {
    // How many bytes from `p` match the image from `at`, in both runs.
    let matching = |p: usize, at: usize| {
        (0..(end - p).min(public.len() - at))
            .take_while(|l| {
                public_before[at + l] == before[p + l] && public[at + l] == after[p + l]
            })
            .count()
    };
    let mut p = i;
    // Where in the image the last piece ended.
    let mut piece_end: Option<usize> = None;
    while p < end {
        let (len, at) = (0..public.len()).map(|at| (matching(p, at), at)).max().unwrap_or((0, 0));
        if len >= 4 {
            p += len;
            piece_end = Some(at + len);
            continue;
        }
        let rest = end - p;
        // How many bytes beside `i..end` match the image beside `at..at + rest`, in both runs.
        let beside = |at: usize| {
            let below = (1..=i.min(at))
                .take_while(|k| {
                    public_before[at - k] == before[i - k] && public[at - k] == after[i - k]
                })
                .count();
            let above = (0..(before.len() - end).min(public.len() - at - rest))
                .take_while(|k| {
                    public_before[at + rest + k] == before[end + k]
                        && public[at + rest + k] == after[end + k]
                })
                .count();
            below + above
        };
        // Whether the `len` bytes of the image before `value_end` are the stack's from `from`, in
        // both runs.
        let tail = |value_end: usize, len: usize, from: usize| {
            (0..len).all(|k| {
                let at = value_end - len + k;
                public_before[at] == before[from + k] && public[at] == after[from + k]
            })
        };
        return match piece_end {
            None => {
                (0..public.len().saturating_sub(rest - 1))
                    .any(|at| matching(p, at) == rest && rest + beside(at) >= 4)
                    || ends.iter().any(|&value_end| {
                        (rest.max(2)..=3).any(|len| {
                            len <= value_end
                                && (end.saturating_sub(len)..=i).any(|from| {
                                    from + len <= before.len() && tail(value_end, len, from)
                                })
                        })
                    })
            }
            Some(at) => {
                (at < public.len() && matching(p, at) == rest)
                    || (at >= rest && matching(p, at - rest) == rest)
            }
        };
    }
    true
}
