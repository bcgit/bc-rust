//! LM-OTS (RFC 8554, Section 4): the public key candidate of a one-time signature.

#![allow(non_snake_case)]

use crate::lms::hash::H;
use crate::lms::params::{I_LEN, LMOTSParameters, MAX_N};

/// D_PBLC, "when computing the hash of all of the iterates in the LM-OTS algorithm" (RFC 8554,
/// Section 7.1).
const D_PBLC: [u8; 2] = [0x80, 0x80];
/// D_MESG, "when computing the hash of the message in the LM-OTS algorithms".
pub(in crate::lms) const D_MESG: [u8; 2] = [0x81, 0x81];

/// coef(S, i, w), the i-th w-bit value of S (RFC 8554, Section 3.1.3):
///
/// ```text
/// coef(S, i, w) = (2^w - 1) AND
///                 ( byte(S, floor(i * w / 8)) >>
///                   (8 - (w * (i % (8 / w)) + w)) )
/// ```
///
/// `i` is less than the number of w-bit values in `S`, which the parameter tables' assertions
/// give for S = Q || Cksm(Q) and i < p.
fn coef(S: &[u8], i: usize, w: usize) -> u32 {
    let mask = (1u32 << w) - 1;
    mask & (u32::from(S[i * w / 8]) >> (8 - (w * (i % (8 / w)) + w)))
}

/// Cksm(S) of the n-byte S (RFC 8554, Algorithm 2).
fn Cksm(S: &[u8], params: &LMOTSParameters) -> u16 {
    let w = params.w();
    let mut sum: u32 = 0;
    for i in 0..(S.len() * 8 / w) {
        sum = sum + ((1 << w) - 1) - coef(S, i, w);
    }
    // The tables' assertions bound sum << ls by 16 bits.
    (sum << params.ls()) as u16
}

/// RFC 8554, Algorithm 4b, step 3, after Q: the public key candidate Kc, written into the
/// first n bytes of `Kc`, from the hash `Q` of the message, the p n-byte strings `y` of the
/// signature and the identifiers `I` and `q`.
///
/// Steps 1 and 2, the parsing of the signature, are the caller's: `Q` is n bytes and `y`
/// n * p.
pub(in crate::lms) fn lmots_candidate(
    params: &LMOTSParameters,
    I: &[u8; I_LEN],
    q: u32,
    Q: &[u8],
    y: &[u8],
    Kc: &mut [u8; MAX_N],
) {
    let (n, w) = (params.n(), params.w());
    debug_assert_eq!(Q.len(), n);
    debug_assert_eq!(y.len(), n * params.p());

    // Q || Cksm(Q)
    let mut Q_Cksm = [0u8; MAX_N + 2];
    Q_Cksm[..n].copy_from_slice(Q);
    Q_Cksm[n..n + 2].copy_from_slice(&Cksm(Q, params).to_be_bytes());

    // Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || z[1] || ... || z[p-1])
    let mut Kc_hash = H::new(params.hash());
    Kc_hash.update(I);
    Kc_hash.update(&q.to_be_bytes());
    Kc_hash.update(&D_PBLC);

    // I || u32str(q) || u16str(i) || u8str(j) || tmp, of which only the last three change.
    let mut input = [0u8; I_LEN + 4 + 2 + 1 + MAX_N];
    let tmp_at = I_LEN + 4 + 2 + 1;
    input[..I_LEN].copy_from_slice(I);
    input[I_LEN..I_LEN + 4].copy_from_slice(&q.to_be_bytes());
    // for ( i = 0; i < p; i = i + 1 ), y[i] being the i-th n bytes of y
    for (i, y_i) in y.chunks_exact(n).enumerate() {
        // a = coef(Q || Cksm(Q), i, w)
        let a = coef(&Q_Cksm[..n + 2], i, w);
        // p is at most 265, so i is a u16.
        input[I_LEN + 4..I_LEN + 6].copy_from_slice(&(i as u16).to_be_bytes());
        // tmp = y[i]
        input[tmp_at..tmp_at + n].copy_from_slice(y_i);
        // for ( j = a; j < 2^w - 1; j = j + 1 ), j being at most 254
        for j in a..(1 << w) - 1 {
            // tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp)
            input[I_LEN + 6] = j as u8;
            let mut hash = H::new(params.hash());
            hash.update(&input[..tmp_at + n]);
            hash.finish_into(&mut input[tmp_at..tmp_at + n]);
        }
        // z[i] = tmp
        Kc_hash.update(&input[tmp_at..tmp_at + n]);
    }
    Kc_hash.finish_into(&mut Kc[..n]);
}
