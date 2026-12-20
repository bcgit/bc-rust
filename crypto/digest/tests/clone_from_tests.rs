//! `Clone::clone_from` of each hash that writes its own: a copy into a state that already holds
//! other input must leave nothing of that input behind and miss nothing of the source.

use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable};
use bouncycastle_digest::ripemd::*;
use bouncycastle_digest::sha1::*;
use bouncycastle_digest::sha2::*;
use bouncycastle_digest::sha3::*;
use bouncycastle_digest::sm3::*;

/// Longer than two blocks of every hash here, the widest being SHA3-224's 144 bytes.
const MSG_LEN: usize = 300;

/// Where the source stops before it is copied: either side of each block length here (64, 72,
/// 104, 128, 136 and 144 bytes), and lengths that are no multiple of any.
const SPLITS: [usize; 20] =
    [0, 1, 7, 55, 63, 64, 65, 71, 72, 73, 100, 104, 127, 128, 129, 136, 143, 144, 145, 299];

/// How much other input the destination has taken before the copy: none, part of a block, and
/// more than a block with a partial one buffered.
const PREFILLS: [usize; 4] = [0, 3, 70, 211];

fn digest_of<H: Hash>(hash: H) -> ([u8; 64], usize) {
    let mut out = [0u8; 64];
    let len = hash.do_final_out(&mut out);
    (out, len)
}

/// `clone_from` of an `H` stopped at each split, as made and as resumed from its suspended
/// state, into destinations that hold other input: each copy, finished over the rest of the
/// message, gives the digest of the whole, as a `clone()` does.
fn clone_from_copies_the_whole_state<H, const STATE_LEN: usize>()
where
    H: Hash + HashOneShot + Clone + Suspendable<STATE_LEN>,
{
    let msg: [u8; MSG_LEN] = core::array::from_fn(|i| (i * 7 + 1) as u8);
    let other: [u8; MSG_LEN] = core::array::from_fn(|i| (i * 13 + 5) as u8);
    let mut expected = [0u8; 64];
    let expected_len = H::hash_out(&msg, &mut expected);

    for split in SPLITS {
        let mut made = H::default();
        made.do_update(&msg[..split]);
        let resumed = H::from_suspended(made.clone().suspend()).unwrap();

        for source in [&made, &resumed] {
            let mut cloned = source.clone();
            cloned.do_update(&msg[split..]);
            assert_eq!(digest_of(cloned), (expected, expected_len), "clone at {split}");

            for prefill in PREFILLS {
                let mut copy = H::default();
                copy.do_update(&other[..prefill]);
                copy.clone_from(source);
                copy.do_update(&msg[split..]);
                assert_eq!(
                    digest_of(copy),
                    (expected, expected_len),
                    "clone_from at {split} over {prefill} bytes"
                );
            }
        }
    }
}

#[test]
fn sha1() {
    clone_from_copies_the_whole_state::<SHA1, SUSPENDED_SHA1_STATE_LEN>();
}

#[test]
fn sha2() {
    clone_from_copies_the_whole_state::<SHA224, SUSPENDED_SHA256_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA256, SUSPENDED_SHA256_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA384, SUSPENDED_SHA512_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA512, SUSPENDED_SHA512_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA512_224, SUSPENDED_SHA512_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA512_256, SUSPENDED_SHA512_STATE_LEN>();
}

#[test]
fn sha3() {
    clone_from_copies_the_whole_state::<SHA3_224, SUSPENDED_SHA3_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA3_256, SUSPENDED_SHA3_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA3_384, SUSPENDED_SHA3_STATE_LEN>();
    clone_from_copies_the_whole_state::<SHA3_512, SUSPENDED_SHA3_STATE_LEN>();
}

#[test]
fn sm3() {
    clone_from_copies_the_whole_state::<SM3, SUSPENDED_SM3_STATE_LEN>();
}

#[test]
fn ripemd() {
    clone_from_copies_the_whole_state::<RIPEMD128, SUSPENDED_RIPEMD128_STATE_LEN>();
    clone_from_copies_the_whole_state::<RIPEMD160, SUSPENDED_RIPEMD160_STATE_LEN>();
    clone_from_copies_the_whole_state::<RIPEMD256, SUSPENDED_RIPEMD256_STATE_LEN>();
    clone_from_copies_the_whole_state::<RIPEMD320, SUSPENDED_RIPEMD320_STATE_LEN>();
}
