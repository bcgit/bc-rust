//! `split` and `recombine`, which allocate what they return: the same shares and secret as the
//! `_out` forms, and the same refusals, made before anything is allocated.

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::tss1::{MAX_SECRET_LEN, TSS1_011B, TSS1_011D, TSS1Error};
use core::num::NonZeroU8;

fn t(m: u8) -> NonZeroU8 {
    NonZeroU8::new(m).unwrap()
}

/// From the same R, the shares `split_out` writes; the spec's vectors are checked through it.
#[test]
fn split_gives_what_split_out_gives() {
    let secret: Vec<u8> = (1..=15).collect();
    let random = [0x5Au8, 0x17, 0xC3, 0x08, 0x99, 0xF0, 0x2E, 0x61];
    let shares = TSS1_011B::split(&secret, t(3), t(5), &mut FixedSeedRNG::new(&random)).unwrap();

    let mut expected = vec![vec![0u8; 16]; 5];
    let mut buffers: Vec<&mut [u8]> = expected.iter_mut().map(|s| s.as_mut_slice()).collect();
    TSS1_011B::split_out(&secret, t(3), &mut FixedSeedRNG::new(&random), &mut buffers).unwrap();

    assert_eq!(shares.len(), 5);
    for (share, expected) in shares.iter().zip(&expected) {
        assert_eq!(&share[..], expected.as_slice());
    }
}

#[test]
fn recombine_gives_the_secret() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = *b"a secret of thirty-two bytes ...";
    let shares = TSS1_011D::split(&secret, t(3), t(5), &mut rng).unwrap();
    let recovered = TSS1_011D::recombine(&[&shares[4], &shares[0], &shares[2]], t(3)).unwrap();
    assert_eq!(&*recovered, &secret);
    assert_eq!(recovered.len(), 32);

    // Of more than the threshold, the first three.
    let all: Vec<&[u8]> = shares.iter().map(|s| &s[..]).collect();
    assert_eq!(&*TSS1_011D::recombine(&all, t(3)).unwrap(), &secret);
}

/// What `split_out` refuses comes back through `split`: FailingRNG claims no strength.
#[test]
fn split_passes_on_what_split_out_refuses() {
    assert_eq!(
        TSS1_011B::split(b"secret", t(2), t(2), &mut FailingRNG),
        Err(TSS1Error::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );
}

#[test]
fn split_refuses_before_allocating() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    assert_eq!(
        TSS1_011B::split(&vec![0u8; MAX_SECRET_LEN + 1], t(2), t(2), &mut rng),
        Err(TSS1Error::SecretTooLong)
    );
    assert_eq!(
        TSS1_011B::split(b"secret", t(3), t(2), &mut rng),
        Err(TSS1Error::InvalidShareCount)
    );
    let copies = TSS1_011B::split(b"secret", t(1), t(255), &mut FailingRNG).unwrap();
    assert_eq!(copies.len(), 255);
    assert_eq!(&copies[254][..], b"\xffsecret");
}

#[test]
fn recombine_refuses_as_recombine_out_does() {
    let shares = TSS1_011B::split(b"secret", t(2), t(3), &mut FixedSeedRNG::new([7u8])).unwrap();
    let mut zero = shares[1].to_vec();
    zero[0] = 0;
    for (refs, error) in [
        (vec![&shares[0][..]], TSS1Error::NotEnoughShares),
        (vec![&[][..], &shares[1][..]], TSS1Error::InvalidShare),
        (vec![&shares[0][..], &zero[..]], TSS1Error::InvalidShare),
        (vec![&shares[0][..], &shares[1][..3]], TSS1Error::ShareLengthMismatch),
        (vec![&shares[2][..], &shares[2][..]], TSS1Error::DuplicateShareId),
    ] {
        assert_eq!(TSS1_011B::recombine(&refs, t(2)), Err(error));
    }
    let long = [vec![1u8; MAX_SECRET_LEN + 2], vec![2u8; MAX_SECRET_LEN + 2]];
    assert_eq!(TSS1_011B::recombine(&[&long[0], &long[1]], t(2)), Err(TSS1Error::SecretTooLong));
}
