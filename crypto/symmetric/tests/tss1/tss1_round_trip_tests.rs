//! Splits of random secrets with an OS-seeded DRBG, recombined: at the edges of each parameter's
//! range, from every `m` of the `n` shares where there are few, and from fewer than `m`, which
//! do not give the secret.

use bouncycastle_core::traits::RNGExt;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::tss1::{
    MAX_SECRET_LEN, MAX_SHARES, Poly011B, Poly011D, TSS1, TSS1Polynomial,
};
use core::num::NonZeroU8;

fn t(m: u8) -> NonZeroU8 {
    NonZeroU8::new(m).unwrap()
}

fn random_secret(rng: &mut HashDRBG_SHA512, len: usize) -> Vec<u8> {
    let mut secret = vec![0u8; len];
    rng.next_bytes_exact_out(&mut secret).unwrap();
    secret
}

fn split<P: TSS1Polynomial>(
    secret: &[u8],
    m: u8,
    n: usize,
    rng: &mut HashDRBG_SHA512,
) -> Vec<Vec<u8>> {
    let mut shares = vec![vec![0u8; secret.len() + 1]; n];
    let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|s| s.as_mut_slice()).collect();
    assert_eq!(TSS1::<P>::split_out(secret, t(m), rng, &mut buffers), Ok(secret.len() + 1));
    for (share, id) in shares.iter().zip(1..=255u8) {
        assert_eq!(share[0], id);
    }
    shares
}

fn recombine<P: TSS1Polynomial>(shares: &[Vec<u8>], ids: &[u8], m: u8) -> Vec<u8> {
    let refs: Vec<&[u8]> = ids.iter().map(|&id| shares[usize::from(id) - 1].as_slice()).collect();
    let mut out = vec![0u8; shares[0].len() - 1];
    let len = TSS1::<P>::recombine_out(&refs, t(m), &mut out).unwrap();
    assert_eq!(len, out.len());
    out
}

/// Every `m`-element subset of `1..=n`.
fn subsets(n: u8, m: u8) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![vec![]];
    for id in 1..=n {
        let with: Vec<Vec<u8>> = out
            .iter()
            .filter(|s| s.len() < usize::from(m))
            .map(|s| s.iter().copied().chain([id]).collect())
            .collect();
        out.extend(with);
    }
    out.retain(|s| s.len() == usize::from(m));
    out
}

fn every_subset_recombines<P: TSS1Polynomial>() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    for (len, m, n) in [
        (0, 1, 1),
        (0, 3, 5),
        (1, 1, 1),
        (1, 2, 2),
        (16, 1, 4),
        (32, 2, 3),
        (32, 3, 5),
        (32, 5, 5),
        (33, 4, 7),
        (257, 2, 9),
        (1000, 6, 8),
    ] {
        let secret = random_secret(&mut rng, len);
        let shares = split::<P>(&secret, m, usize::from(n), &mut rng);
        for mut ids in subsets(n, m) {
            assert_eq!(recombine::<P>(&shares, &ids, m), secret, "{len} {m}-of-{n} {ids:?}");
            ids.reverse();
            assert_eq!(recombine::<P>(&shares, &ids, m), secret, "{len} {m}-of-{n} {ids:?}");
        }
    }
}

#[test]
fn tss1_011b_every_subset_recombines() {
    every_subset_recombines::<Poly011B>();
}

#[test]
fn tss1_011d_every_subset_recombines() {
    every_subset_recombines::<Poly011D>();
}

/// All 255 shares are needed at a threshold of 255, and some of them at 128, in any order.
#[test]
fn the_most_shares_recombine() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = random_secret(&mut rng, 17);
    let shares = split::<Poly011B>(&secret, 255, MAX_SHARES, &mut rng);
    let all: Vec<u8> = (1..=255).rev().collect();
    assert_eq!(recombine::<Poly011B>(&shares, &all, 255), secret);

    let shares = split::<Poly011D>(&secret, 128, MAX_SHARES, &mut rng);
    let odd: Vec<u8> = (1..=255).step_by(2).collect();
    assert_eq!(recombine::<Poly011D>(&shares, &odd, 128), secret);
    let last: Vec<u8> = (128..=255).collect();
    assert_eq!(recombine::<Poly011D>(&shares, &last, 128), secret);
}

#[test]
fn the_longest_secret_recombines() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = random_secret(&mut rng, MAX_SECRET_LEN);
    let shares = split::<Poly011B>(&secret, 2, 3, &mut rng);
    assert_eq!(recombine::<Poly011B>(&shares, &[3, 1], 2), secret);
}

/// `m - 1` shares are not enough: interpolated as if the threshold were `m - 1`, they give
/// other bytes, here of a 32-byte secret, which a chance agreement would match with probability
/// 2^-256.
#[test]
fn fewer_shares_than_the_threshold_do_not_recombine() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = random_secret(&mut rng, 32);
    for m in [2u8, 3, 5, 16] {
        let shares = split::<Poly011B>(&secret, m, usize::from(m) + 1, &mut rng);
        for ids in subsets(m + 1, m - 1) {
            assert_ne!(recombine::<Poly011B>(&shares, &ids, m - 1), secret, "{m}: {ids:?}");
        }
    }
}

/// Each split draws its own coefficients, so two splits of one secret share only what a
/// threshold of 1 makes them: the copies of the secret.
#[test]
fn each_split_is_fresh() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = random_secret(&mut rng, 32);
    let a = split::<Poly011B>(&secret, 2, 3, &mut rng);
    let b = split::<Poly011B>(&secret, 2, 3, &mut rng);
    for (a, b) in a.iter().zip(&b) {
        assert_ne!(a, b);
    }
    let a = split::<Poly011B>(&secret, 1, 3, &mut rng);
    let b = split::<Poly011B>(&secret, 1, 3, &mut rng);
    assert_eq!(a, b);
    assert_eq!(&a[2][1..], secret.as_slice());
}
