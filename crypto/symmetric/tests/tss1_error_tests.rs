//! Every refusal of `split_out` and `recombine_out`, the bounds either side of each, and what the
//! buffers hold afterwards: zero after any error, and zero past what was written.

use bouncycastle_core::errors::{KeyMaterialError, RNGError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_core_test_framework::{FailingRNG, ShortRNG};
use bouncycastle_symmetric::tss1::{MAX_SECRET_LEN, MAX_SHARES, TSS1_011B, TSS1Error};
use core::num::NonZeroU8;

const STALE: u8 = 0xA5;

fn t(m: u8) -> NonZeroU8 {
    NonZeroU8::new(m).unwrap()
}

/// An RNG that delivers `left` bytes, then fails.
struct FailsAfter {
    left: usize,
}

impl RNG for FailsAfter {
    fn add_seed_keymaterial(&mut self, _: &dyn KeyMaterialTrait) -> Result<(), RNGError> {
        Ok(())
    }
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("FailsAfter: next_int"))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        if out.len() > self.left {
            return Err(RNGError::GenericError("FailsAfter: exhausted"));
        }
        self.left -= out.len();
        out.fill(0x5A);
        Ok(out.len())
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::KeyMaterialError(KeyMaterialError::GenericError("FailsAfter")))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// `split_out` into `n` buffers of `len` stale bytes, returning its result and the buffers.
fn split(
    secret: &[u8],
    m: u8,
    n: usize,
    len: usize,
    rng: &mut dyn RNG,
) -> (Result<usize, TSS1Error>, Vec<Vec<u8>>) {
    let mut shares = vec![vec![STALE; len]; n];
    let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|s| s.as_mut_slice()).collect();
    let result = TSS1_011B::split_out(secret, t(m), rng, &mut buffers);
    (result, shares)
}

fn all_zero(shares: &[Vec<u8>]) -> bool {
    shares.iter().all(|s| s.iter().all(|&b| b == 0))
}

#[test]
fn split_refuses_a_secret_longer_than_the_maximum() {
    let mut rng = FixedSeedRNG::new([1u8; 64]);
    let secret = vec![7u8; MAX_SECRET_LEN + 1];
    let (result, shares) = split(&secret, 2, 2, MAX_SECRET_LEN + 2, &mut rng);
    assert_eq!(result, Err(TSS1Error::SecretTooLong));
    assert!(all_zero(&shares));

    let (result, _) = split(&secret[..MAX_SECRET_LEN], 2, 2, MAX_SECRET_LEN + 1, &mut rng);
    assert_eq!(result, Ok(MAX_SECRET_LEN + 1));
}

#[test]
fn split_refuses_fewer_shares_than_the_threshold() {
    let mut rng = FixedSeedRNG::new([1u8; 64]);
    let (result, shares) = split(b"secret", 3, 2, 7, &mut rng);
    assert_eq!(result, Err(TSS1Error::InvalidShareCount));
    assert!(all_zero(&shares));
    assert_eq!(split(b"secret", 1, 0, 7, &mut rng).0, Err(TSS1Error::InvalidShareCount));
    assert_eq!(split(b"secret", 3, 3, 7, &mut rng).0, Ok(7));
    assert_eq!(split(b"secret", 255, 254, 7, &mut rng).0, Err(TSS1Error::InvalidShareCount));
}

#[test]
fn split_refuses_more_shares_than_the_maximum() {
    let mut rng = FixedSeedRNG::new([1u8; 64]);
    let (result, shares) = split(b"secret", 2, MAX_SHARES + 1, 7, &mut rng);
    assert_eq!(result, Err(TSS1Error::InvalidShareCount));
    assert!(all_zero(&shares));

    let (result, shares) = split(b"secret", 2, MAX_SHARES, 7, &mut rng);
    assert_eq!(result, Ok(7));
    for (share, id) in shares.iter().zip(1..=255u8) {
        assert_eq!(share[0], id);
    }
}

#[test]
fn split_refuses_a_share_buffer_too_short() {
    let mut rng = FixedSeedRNG::new([1u8; 64]);
    let mut shares = [vec![STALE; 7], vec![STALE; 6], vec![STALE; 7]];
    let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|s| s.as_mut_slice()).collect();
    assert_eq!(
        TSS1_011B::split_out(b"secret", t(2), &mut rng, &mut buffers),
        Err(TSS1Error::OutputBufferTooSmall(7))
    );
    assert!(all_zero(&shares));
}

#[test]
fn split_leaves_zeros_past_each_share() {
    let mut rng = FixedSeedRNG::new([1u8; 64]);
    let (result, shares) = split(b"secret", 2, 3, 12, &mut rng);
    assert_eq!(result, Ok(7));
    for share in &shares {
        assert!(share[7..].iter().all(|&b| b == 0));
        assert!(share[..7].iter().all(|&b| b != STALE));
    }
}

#[test]
fn split_reports_a_failing_rng_and_leaves_nothing() {
    let (result, shares) = split(b"secret", 2, 3, 7, &mut FailsAfter { left: 0 });
    assert!(matches!(result, Err(TSS1Error::RNGError(RNGError::GenericError(_)))));
    assert!(all_zero(&shares));
}

#[test]
fn split_reports_a_short_draw_and_leaves_nothing() {
    let (result, shares) = split(b"secret", 2, 3, 7, &mut ShortRNG);
    assert!(matches!(result, Err(TSS1Error::RNGError(RNGError::GenericError(_)))));
    assert!(all_zero(&shares));
}

/// The first draw covers 256 bytes of the secret at threshold 2 and is written into the shares
/// before the second fails: that partial split is wiped too.
#[test]
fn split_wipes_what_it_wrote_when_a_later_draw_fails() {
    let secret = [0x11u8; 300];
    let (result, shares) = split(&secret, 2, 3, 301, &mut FailsAfter { left: 256 });
    assert!(matches!(result, Err(TSS1Error::RNGError(RNGError::GenericError(_)))));
    assert!(all_zero(&shares));

    let (result, _) = split(&secret, 2, 3, 301, &mut FailsAfter { left: 300 });
    assert_eq!(result, Ok(301));
}

/// A split that draws needs a 256-bit RNG, whatever the secret's length.
#[test]
fn split_refuses_an_rng_weaker_than_256_bits() {
    let refused = Err(TSS1Error::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm));
    for strength in [
        SecurityStrength::None,
        SecurityStrength::_112bit,
        SecurityStrength::_128bit,
        SecurityStrength::_192bit,
    ] {
        for len in [1, 13, 16, 32, 64] {
            let mut rng = FixedSeedRNG::new([1u8; 64]);
            rng.set_security_strength(strength);
            let (result, shares) = split(&[3u8; 64][..len], 2, 2, 65, &mut rng);
            assert_eq!(result, refused, "{strength:?}, {len} bytes");
            assert!(all_zero(&shares));
        }
    }
    for len in [1, 64] {
        let mut rng = FixedSeedRNG::new([1u8; 64]);
        rng.set_security_strength(SecurityStrength::_256bit);
        assert_eq!(split(&[3u8; 64][..len], 2, 2, 65, &mut rng).0, Ok(len + 1));
    }
}

/// With nothing to draw the RNG is not consulted: not for a threshold of 1, whose shares are
/// copies of the secret, and not for an empty secret.
#[test]
fn split_draws_nothing_at_threshold_1_or_for_an_empty_secret() {
    // A drawing split asks for a 256-bit RNG; FailingRNG has no strength at all.
    let secret = [0x42u8; 32];
    let (result, shares) = split(&secret, 1, 3, 33, &mut FailingRNG);
    assert_eq!(result, Ok(33));
    for (share, id) in shares.iter().zip(1u8..) {
        assert_eq!(share[0], id);
        assert_eq!(&share[1..], &secret);
    }

    let (result, shares) = split(b"", 3, 4, 2, &mut FailingRNG);
    assert_eq!(result, Ok(1));
    for (share, id) in shares.iter().zip(1u8..) {
        assert_eq!(share, &[id, 0]);
    }
}

/// `recombine_out` into a buffer of `len` stale bytes, returning its result and the buffer.
fn recombine(shares: &[&[u8]], m: u8, len: usize) -> (Result<usize, TSS1Error>, Vec<u8>) {
    let mut out = vec![STALE; len];
    let result = TSS1_011B::recombine_out(shares, t(m), &mut out);
    (result, out)
}

/// Three shares of `b"secret"` at threshold 2, from a fixed R.
fn three_shares() -> Vec<Vec<u8>> {
    let mut rng = FixedSeedRNG::new([0x3Cu8, 0x99, 0x01, 0xFE, 0x42, 0x77]);
    let (result, shares) = split(b"secret", 2, 3, 7, &mut rng);
    assert_eq!(result, Ok(7));
    shares
}

#[test]
fn recombine_refuses_fewer_shares_than_the_threshold() {
    let shares = three_shares();
    let (result, out) = recombine(&[&shares[0], &shares[1]], 3, 6);
    assert_eq!(result, Err(TSS1Error::NotEnoughShares));
    assert!(out.iter().all(|&b| b == 0));
    assert_eq!(recombine(&[], 1, 6).0, Err(TSS1Error::NotEnoughShares));
    assert_eq!(recombine(&[&shares[0], &shares[1]], 2, 6).0, Ok(6));
}

#[test]
fn recombine_refuses_an_empty_share() {
    let shares = three_shares();
    let (result, out) = recombine(&[&[], &shares[1]], 2, 6);
    assert_eq!(result, Err(TSS1Error::InvalidShare));
    assert!(out.iter().all(|&b| b == 0));
    // An empty share after the first is the wrong length.
    assert_eq!(recombine(&[&shares[1], &[]], 2, 6).0, Err(TSS1Error::ShareLengthMismatch));
}

#[test]
fn recombine_refuses_the_id_0() {
    let shares = three_shares();
    let mut zero = shares[2].clone();
    zero[0] = 0;
    let (result, out) = recombine(&[&shares[0], &zero], 2, 6);
    assert_eq!(result, Err(TSS1Error::InvalidShare));
    assert!(out.iter().all(|&b| b == 0));
    assert_eq!(recombine(&[&zero, &shares[0]], 2, 6).0, Err(TSS1Error::InvalidShare));
}

#[test]
fn recombine_refuses_shares_of_different_lengths() {
    let shares = three_shares();
    let short = &shares[1][..6];
    let mut long = shares[2].clone();
    long.push(0);
    for pair in [[&shares[0][..], short], [short, &shares[0][..]], [&shares[0][..], &long[..]]] {
        let (result, out) = recombine(&pair, 2, 7);
        assert_eq!(result, Err(TSS1Error::ShareLengthMismatch));
        assert!(out.iter().all(|&b| b == 0));
    }
}

#[test]
fn recombine_refuses_two_shares_with_one_id() {
    let shares = three_shares();
    let mut copy = shares[2].clone();
    copy[0] = shares[0][0];
    let (result, out) = recombine(&[&shares[0], &shares[1], &copy], 3, 6);
    assert_eq!(result, Err(TSS1Error::DuplicateShareId));
    assert!(out.iter().all(|&b| b == 0));
    assert_eq!(recombine(&[&shares[1], &shares[1]], 2, 6).0, Err(TSS1Error::DuplicateShareId));
}

#[test]
fn recombine_refuses_shares_longer_than_a_secret_can_have() {
    let pair = |len: usize| {
        let mut a = vec![0u8; len];
        let mut b = a.clone();
        (a[0], b[0]) = (1, 2);
        (a, b)
    };
    let (a, b) = pair(MAX_SECRET_LEN + 2);
    let (result, out) = recombine(&[&a, &b], 2, 16);
    assert_eq!(result, Err(TSS1Error::SecretTooLong));
    assert!(out.iter().all(|&b| b == 0));
    let (a, b) = pair(MAX_SECRET_LEN + 1);
    let (result, _) = recombine(&[&a, &b], 2, MAX_SECRET_LEN);
    assert_eq!(result, Ok(MAX_SECRET_LEN));
}

#[test]
fn recombine_refuses_a_secret_buffer_too_short() {
    let shares = three_shares();
    let (result, out) = recombine(&[&shares[0], &shares[1]], 2, 5);
    assert_eq!(result, Err(TSS1Error::OutputBufferTooSmall(6)));
    assert!(out.iter().all(|&b| b == 0));
}

#[test]
fn recombine_leaves_zeros_past_the_secret() {
    let shares = three_shares();
    let (result, out) = recombine(&[&shares[2], &shares[0]], 2, 10);
    assert_eq!(result, Ok(6));
    assert_eq!(&out[..6], b"secret");
    assert!(out[6..].iter().all(|&b| b == 0));
}

/// Of more than `threshold` shares the first `threshold` are used: what follows is not read,
/// not even for its length or its ID.
#[test]
fn recombine_does_not_read_shares_past_the_threshold() {
    let shares = three_shares();
    let mut zero_id = shares[2].clone();
    zero_id[0] = 0;
    // Empty, the ID 0, the wrong length, and the ID of a share that is used.
    for extra in [&[][..], &zero_id[..], &shares[2][..3], &shares[1][..]] {
        let (result, out) = recombine(&[&shares[1], &shares[2], extra], 2, 6);
        assert_eq!(result, Ok(6));
        assert_eq!(out, b"secret");
    }
}

/// The shares of a 0-byte secret are their IDs alone, and recombine to nothing.
#[test]
fn an_empty_secret_has_one_byte_shares() {
    assert_eq!(recombine(&[&[2], &[1]], 2, 0), (Ok(0), vec![]));
    assert_eq!(recombine(&[&[9]], 1, 3), (Ok(0), vec![0, 0, 0]));
}

#[test]
fn the_out_lens_are_the_share_and_secret_lengths() {
    assert_eq!(TSS1_011B::split_out_len(0), 1);
    assert_eq!(TSS1_011B::split_out_len(32), 33);
    assert_eq!(TSS1_011B::split_out_len(usize::MAX), usize::MAX);
    assert_eq!(TSS1_011B::recombine_out_len(33), 32);
    assert_eq!(TSS1_011B::recombine_out_len(1), 0);
    assert_eq!(TSS1_011B::recombine_out_len(0), 0);
}

#[test]
fn every_error_says_what_it_is() {
    let errors = [
        TSS1Error::SecretTooLong,
        TSS1Error::InvalidShareCount,
        TSS1Error::OutputBufferTooSmall(33),
        TSS1Error::NotEnoughShares,
        TSS1Error::InvalidShare,
        TSS1Error::ShareLengthMismatch,
        TSS1Error::DuplicateShareId,
        TSS1Error::RNGError(RNGError::ReseedRequired),
    ];
    let messages: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
    for (i, message) in messages.iter().enumerate() {
        assert!(!message.is_empty());
        assert!(!messages[..i].contains(message), "{message}");
    }
    assert!(messages[2].contains("33"));

    use core::error::Error;
    for e in &errors[..7] {
        assert!(e.source().is_none());
    }
    let source = errors[7].source().unwrap().downcast_ref::<RNGError>().unwrap();
    assert_eq!(source, &RNGError::ReseedRequired);
    assert_eq!(
        TSS1Error::from(RNGError::Uninitialized),
        TSS1Error::RNGError(RNGError::Uninitialized)
    );
}
