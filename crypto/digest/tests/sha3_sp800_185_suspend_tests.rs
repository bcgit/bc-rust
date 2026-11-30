//! Suspend/resume for the SP 800-185 functions: round trips in each phase, the rejections that
//! keep one function's state out of another, and the field checks of each layout.
//!
//! Offsets used below, from the layouts in the module: 3 version bytes, then the variant tag at
//! 3, the sponge's `squeezing` flag at 404 (tag + 400 bytes of Keccak state), the cSHAKE
//! `customized` byte at 405, and whatever the function adds from 406.

use bouncycastle_core::direction::{Decrypting, Encrypting};
use bouncycastle_core::errors::SuspendableError;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{Hash, MACGenerator, MACVerifier, Suspendable, XOF, XOFSqueezer};
use bouncycastle_core_test_framework::suspendable_state::TestFrameworkSuspendableState;
use bouncycastle_digest::sha3::*;
use core::num::NonZeroUsize;

const PART1: &[u8] = b"Colorless green ideas";

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}
const PART2: &[u8] = b" sleep furiously";

const SQUEEZING_FLAG: usize = 3 + 1 + 400;
const CUSTOMIZED: usize = 3 + 402;

fn key() -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(&[0x42u8; 32], KeyType::MACKey).expect("a MAC key")
}

/// Feeds `PART1`, suspends, resumes, feeds `PART2`: the digest must match the uninterrupted one.
fn hash_round_trip<const N: usize, H: Hash + Suspendable<N> + Clone>(make: impl Fn() -> H) {
    let mut h = make();
    h.do_update(PART1);
    TestFrameworkSuspendableState::new().test(&h);
    let state = h.clone().suspend();
    h.do_update(PART2);
    let expected = h.do_final();

    let mut resumed = H::from_suspended(state).expect("a state resumes as its own type");
    resumed.do_update(PART2);
    assert_eq!(resumed.do_final(), expected);
}

/// Suspends the squeezer before its first read and again after a streamed read. The first state
/// still has the fixed-length choice open, so a final read after resume is the fixed-length
/// function and a streamed read is the XOF; the second continues the stream.
fn squeezer_round_trip<const N: usize, X>(make: impl Fn() -> X)
where
    X: XOF + Clone,
    X::Squeezer: Suspendable<N> + Clone,
{
    let mut x = make();
    x.do_update(PART1);
    let fixed = x.clone().into_squeezer().do_output_final(32);
    let mut stream = x.into_squeezer();
    TestFrameworkSuspendableState::new().test(&stream);
    let unbound_state = stream.clone().suspend();
    let first = stream.do_output(16);

    let resumed = X::Squeezer::from_suspended(unbound_state).expect("an unbound squeezer resumes");
    assert_eq!(resumed.do_output_final(32), fixed, "a final read after resume binds its length");
    let mut resumed = X::Squeezer::from_suspended(unbound_state).unwrap();
    assert_eq!(resumed.do_output(16), first, "a streamed read after resume is the XOF");

    TestFrameworkSuspendableState::new().test(&stream);
    let squeezing_state = stream.clone().suspend();
    let more = stream.do_output(100);
    let mut resumed = X::Squeezer::from_suspended(squeezing_state).expect("a squeezing one too");
    assert_eq!(resumed.do_output(100), more, "the resumed stream continues where it stopped");
}

#[test]
fn cshake_round_trips() {
    hash_round_trip(|| CSHAKE128::new(b"", b"Email Signature"));
    hash_round_trip(|| CSHAKE256::new(b"", b"Email Signature"));
    // Uncustomized cSHAKE is SHAKE, and must come back that way.
    hash_round_trip(|| CSHAKE128::new(b"", b""));
    squeezer_round_trip(|| CSHAKE128::new(b"", b"Email Signature"));
    squeezer_round_trip(|| CSHAKE256::new(b"", b""));
}

#[test]
fn kmac_round_trips() {
    fn mac_round_trip<const N: usize, const MAC_LEN: usize, M>(make: impl Fn() -> M)
    where
        M: MACGenerator<MAC_LEN> + Suspendable<N> + Clone,
    {
        let mut m = make();
        m.do_update(PART1);
        TestFrameworkSuspendableState::new().test(&m);
        let state = m.clone().suspend();
        m.do_update(PART2);
        let expected = m.do_final();

        let mut resumed = M::from_suspended(state).expect("a KMAC state resumes");
        resumed.do_update(PART2);
        assert_eq!(resumed.do_final(), expected);
    }
    mac_round_trip(|| KMAC128Key::<32>::from_key_material(&key()).unwrap().create_generator());
    mac_round_trip(|| KMAC256Key::<64>::from_key_material(&key()).unwrap().create_generator());
    mac_round_trip(|| {
        KMAC128Key::<16>::from_key_material_with_customization(&key(), b"My Tagged Application")
            .unwrap()
            .create_generator()
    });
}

#[test]
fn kmacxof_round_trips() {
    hash_round_trip(|| KMACXOF128::new(&key(), b"", false).unwrap());
    hash_round_trip(|| KMACXOF256::new(&key(), b"S", false).unwrap());
    squeezer_round_trip(|| KMACXOF128::new(&key(), b"", false).unwrap());
    squeezer_round_trip(|| KMACXOF256::new(&key(), b"S", false).unwrap());
}

/// As `hash_round_trip` and `squeezer_round_trip`, an element on each side of the suspension:
/// TupleHash is not a `Hash`, so it has runners of its own.
#[test]
fn tuplehash_round_trips() {
    fn fixed<P: SHAKEParams, const L: usize>(make: impl Fn() -> TupleHashInternal<P, L>) {
        let mut h = make();
        h.do_update_element(PART1);
        TestFrameworkSuspendableState::new().test(&h);
        let state = h.clone().suspend();
        h.do_update_element(PART2);
        let mut expected = [0u8; 64];
        let n = h.do_final_out(&mut expected);

        let mut resumed =
            TupleHashInternal::<P, L>::from_suspended(state).expect("a state resumes as its type");
        resumed.do_update_element(PART2);
        let mut out = [0u8; 64];
        assert_eq!(resumed.do_final_out(&mut out), n);
        assert_eq!(out, expected);
    }
    fn xof<P: SHAKEParams>(make: impl Fn() -> TupleHashXOFInternal<P>) {
        let mut x = make();
        x.do_update_element(PART1);
        TestFrameworkSuspendableState::new().test(&x);
        let state = x.clone().suspend();
        x.do_update_element(PART2);
        let expected = x.into_squeezer().do_output(48);

        let mut resumed =
            TupleHashXOFInternal::<P>::from_suspended(state).expect("a state resumes as its type");
        resumed.do_update_element(PART2);
        assert_eq!(resumed.into_squeezer().do_output(48), expected);

        let mut x = make();
        x.do_update_element(PART1);
        let fixed = x.clone().into_squeezer().do_output_final(32);
        let mut stream = x.into_squeezer();
        TestFrameworkSuspendableState::new().test(&stream);
        let unbound_state = stream.clone().suspend();
        let first = stream.do_output(16);

        let resumed = CSHAKESqueezer::<P>::from_suspended(unbound_state).expect("unbound resumes");
        assert_eq!(
            resumed.do_output_final(32),
            fixed,
            "a final read after resume binds its length"
        );
        let mut resumed = CSHAKESqueezer::<P>::from_suspended(unbound_state).unwrap();
        assert_eq!(resumed.do_output(16), first, "a streamed read after resume is the XOF");

        let squeezing_state = stream.clone().suspend();
        let more = stream.do_output(100);
        let mut resumed = CSHAKESqueezer::<P>::from_suspended(squeezing_state).unwrap();
        assert_eq!(resumed.do_output(100), more, "the resumed stream continues where it stopped");
    }
    fixed(|| TupleHash128::<32>::new(b""));
    fixed(|| TupleHash256::<48>::new(b"My Tuple App"));
    xof(|| TupleHashXOF128::new(b""));
    xof(|| TupleHashXOF256::new(b"My Tuple App"));
}

#[test]
fn parallelhash_round_trips() {
    // PART1 is 21 bytes: a block size of 8 suspends five bytes into a block, 7 suspends exactly
    // on a block boundary, and 64 suspends before the first block completes.
    for block_size in [nz(8), nz(7), nz(64)] {
        hash_round_trip(|| ParallelHash128::<32>::new(block_size, b""));
        hash_round_trip(|| ParallelHash256::<64>::new(block_size, b"Parallel Data"));
        hash_round_trip(|| ParallelHashXOF128::new(block_size, b""));
        hash_round_trip(|| ParallelHashXOF256::new(block_size, b"Parallel Data"));
        squeezer_round_trip(|| ParallelHashXOF128::new(block_size, b""));
        squeezer_round_trip(|| ParallelHashXOF256::new(block_size, b"Parallel Data"));
    }
}

/// A state is accepted only by the type that wrote it, even where the layouts are identical.
#[test]
fn each_type_rejects_the_others() {
    fn rejected<const N: usize, T: Suspendable<N>>(state: [u8; N], what: &str) {
        assert!(
            matches!(T::from_suspended(state), Err(SuspendableError::InvalidData)),
            "{what} must be rejected"
        );
    }
    let mut x = CSHAKE128::new(b"", b"S");
    x.do_update(PART1);
    rejected::<SUSPENDED_CSHAKE_STATE_LEN, CSHAKE256>(
        x.clone().suspend(),
        "a cSHAKE128 state in cSHAKE256",
    );
    rejected::<SUSPENDED_KMACXOF_STATE_LEN, KMACXOF128>(
        x.clone().suspend(),
        "a cSHAKE128 state in KMACXOF128",
    );
    rejected::<SUSPENDED_TUPLEHASHXOF_STATE_LEN, TupleHashXOF128>(
        x.clone().suspend(),
        "a cSHAKE128 state in TupleHashXOF128",
    );
    rejected::<SUSPENDED_CSHAKE_SQUEEZER_STATE_LEN, CSHAKESqueezer<SHAKE128Params>>(
        x.suspend(),
        "a cSHAKE128 state in a squeezer",
    );

    let mut k = KMACXOF128::new(&key(), b"", false).unwrap();
    k.do_update(PART1);
    rejected::<SUSPENDED_CSHAKE_STATE_LEN, CSHAKE128>(
        k.clone().suspend(),
        "a KMACXOF128 state in cSHAKE128",
    );
    rejected::<SUSPENDED_TUPLEHASHXOF_STATE_LEN, TupleHashXOF128>(
        k.clone().suspend(),
        "a KMACXOF128 state in TupleHashXOF128",
    );
    rejected::<SUSPENDED_KMACXOF_STATE_LEN, KMACXOF256>(
        k.clone().suspend(),
        "a KMACXOF128 state in KMACXOF256",
    );
    let squeezer = k.into_squeezer();
    rejected::<SUSPENDED_KMACXOF_STATE_LEN, KMACXOF128>(
        squeezer.clone().suspend(),
        "an unbound squeezer in KMACXOF128",
    );
    rejected::<SUSPENDED_CSHAKE_STATE_LEN, CSHAKE128>(
        squeezer.suspend(),
        "an unbound squeezer in cSHAKE128",
    );

    let k_key = KMAC128Key::<32>::from_key_material(&key()).unwrap();

    let mut k = k_key.create_generator();
    k.do_update(PART1);
    rejected::<SUSPENDED_TUPLEHASH_STATE_LEN, TupleHash128>(
        k.clone().suspend(),
        "a KMAC128 state in TupleHash128",
    );
    rejected::<SUSPENDED_KMAC_STATE_LEN, KMAC256<Encrypting>>(
        k.suspend(),
        "a KMAC128 state in KMAC256",
    );
    let mut t = TupleHash128::<32>::new(b"");
    t.do_update_element(PART1);
    rejected::<SUSPENDED_KMAC_STATE_LEN, KMAC128<Encrypting>>(
        t.suspend(),
        "a TupleHash128 state in KMAC128",
    );

    let mut p = ParallelHash128::<32>::new(nz(8), b"");
    p.do_update(PART1);
    // At the same output length, so that the state tag is what tells the two apart.
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash256<32>>(
        p.suspend(),
        "a ParallelHash128 state in ParallelHash256",
    );
    let mut p = ParallelHashXOF128::new(nz(8), b"");
    p.do_update(PART1);
    rejected::<SUSPENDED_PARALLELHASHXOF_STATE_LEN, ParallelHashXOF256>(
        p.suspend(),
        "a ParallelHashXOF128 state in 256",
    );
}

/// The shortest KMAC the floor allows suspends and resumes in both directions, and its state
/// is refused by the default-length type.
#[test]
fn minimum_length_kmac_suspends_and_resumes() {
    let k_key = KMAC128Key::<{ KMAC_MIN_OUTPUT_LEN }>::from_key_material(&key()).unwrap();
    let tag = k_key.mac(PART1);
    assert_eq!(tag.len(), KMAC_MIN_OUTPUT_LEN);

    let mut g = k_key.create_generator();
    g.do_update(&PART1[..3]);
    let state = g.suspend();
    let output_len = state.len() - 8;
    assert_eq!(state[output_len..], (KMAC_MIN_OUTPUT_LEN as u64).to_le_bytes());
    let mut g = KMAC128::<Encrypting, { KMAC_MIN_OUTPUT_LEN }>::from_suspended(state).unwrap();
    g.do_update(&PART1[3..]);
    assert_eq!(g.do_final(), tag);
    let mut v = KMAC128::<Decrypting, { KMAC_MIN_OUTPUT_LEN }>::from_suspended(state).unwrap();
    v.do_update(&PART1[3..]);
    assert_eq!(v.do_verify_final(&tag), Ok(()));
    assert!(matches!(
        KMAC128::<Encrypting>::from_suspended(state),
        Err(SuspendableError::InvalidData)
    ));
}

#[test]
fn corrupt_fields_are_rejected() {
    fn rejected<const N: usize, T: Suspendable<N>>(state: [u8; N], what: &str) {
        assert!(
            matches!(T::from_suspended(state), Err(SuspendableError::InvalidData)),
            "{what} must be rejected"
        );
    }

    let mut c = CSHAKE128::new(b"", b"S");
    c.do_update(PART1);
    let good = c.suspend();
    let mut bad = good;
    bad[CUSTOMIZED] = 2;
    rejected::<SUSPENDED_CSHAKE_STATE_LEN, CSHAKE128>(
        bad,
        "a customized byte that is neither 0 nor 1",
    );
    let mut bad = good;
    bad[SQUEEZING_FLAG] = 1;
    rejected::<SUSPENDED_CSHAKE_STATE_LEN, CSHAKE128>(
        bad,
        "a squeezing sponge in an absorbing cSHAKE",
    );

    let k_key = KMAC128Key::<32>::from_key_material(&key()).unwrap();

    let mut k = k_key.create_generator();
    k.do_update(PART1);
    let good = k.suspend();
    let mut bad = good;
    bad[CUSTOMIZED] = 0;
    rejected::<SUSPENDED_KMAC_STATE_LEN, KMAC128<Encrypting>>(
        bad,
        "a KMAC claiming an empty function name",
    );
    // The output length is the trailing u64, and it is the type's: a state written at any other
    // length is another function's, and the type that wrote it is the one that resumes it.
    let output_len = good.len() - 8;
    assert_eq!(good[output_len..], 32u64.to_le_bytes(), "KMAC128Key's default length");
    let mut bad = good;
    bad[output_len..].copy_from_slice(&0u64.to_le_bytes());
    rejected::<SUSPENDED_KMAC_STATE_LEN, KMAC128<Encrypting>>(
        bad,
        "a KMAC claiming a zero output length",
    );
    let mut bad = good;
    bad[output_len..].copy_from_slice(&(u64::MAX / 4).to_le_bytes());
    rejected::<SUSPENDED_KMAC_STATE_LEN, KMAC128<Encrypting>>(
        bad,
        "a KMAC whose output length in bits overflows a u64",
    );
    let mut other = good;
    other[output_len..].copy_from_slice(&(KMAC_MIN_OUTPUT_LEN as u64).to_le_bytes());
    rejected::<SUSPENDED_KMAC_STATE_LEN, KMAC128<Encrypting>>(
        other,
        "a 4-byte KMAC state in the 32-byte type",
    );
    assert!(
        KMAC128::<Encrypting, KMAC_MIN_OUTPUT_LEN>::from_suspended(other).is_ok(),
        "... which the 4-byte type resumes"
    );
    assert!(
        KMAC128::<Decrypting>::from_suspended(good).is_ok(),
        "a generator's state resumes as a verifier of the same function"
    );

    let mut k = KMACXOF128::new(&key(), b"", false).unwrap();
    k.do_update(PART1);
    let mut bad = k.into_squeezer().suspend();
    bad[CUSTOMIZED] = 0;
    rejected::<SUSPENDED_CSHAKE_SQUEEZER_STATE_LEN, CSHAKESqueezer<SHAKE128Params>>(
        bad,
        "a squeezer claiming no function name",
    );

    // ParallelHash: outer cSHAKE 3..406, inner SHAKE 406..808, then block_size, block_fill, blocks.
    const INNER_SQUEEZING_FLAG: usize = 406 + 1 + 400;
    const BLOCK_SIZE: usize = 406 + 402;
    const BLOCK_FILL: usize = BLOCK_SIZE + 8;
    let mut p = ParallelHash128::<32>::new(nz(8), b"");
    p.do_update(PART1);
    let good = p.suspend();
    assert_eq!(&good[BLOCK_SIZE..BLOCK_SIZE + 8], &8u64.to_le_bytes(), "layout check");
    assert_eq!(&good[BLOCK_FILL..BLOCK_FILL + 8], &5u64.to_le_bytes(), "21 bytes = 2 blocks + 5");
    let mut bad = good;
    bad[BLOCK_SIZE..BLOCK_SIZE + 8].copy_from_slice(&0u64.to_le_bytes());
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(bad, "a block size of zero");
    let mut bad = good;
    bad[BLOCK_FILL..BLOCK_FILL + 8].copy_from_slice(&8u64.to_le_bytes());
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(
        bad,
        "a fill equal to the block size",
    );
    let mut bad = good;
    bad[INNER_SQUEEZING_FLAG] = 1;
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(
        bad,
        "an inner sponge that is squeezing",
    );
    let mut bad = good;
    bad[CUSTOMIZED] = 0;
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(
        bad,
        "a ParallelHash claiming an empty function name",
    );
    // The output length is the trailing u64, and must be the type's.
    let output_len = good.len() - 8;
    let mut bad = good;
    bad[output_len..].copy_from_slice(&u64::MAX.to_le_bytes());
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(
        bad,
        "a ParallelHash whose output length in bits overflows a u64",
    );
    let mut bad = good;
    bad[output_len..].copy_from_slice(&(PARALLELHASH_MAX_OUTPUT_LEN as u64 + 1).to_le_bytes());
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(
        bad,
        "a ParallelHash output length one above the cap",
    );
    // ...and a length that is valid, but not this type's, is another function's state.
    let mut other = good;
    other[output_len..].copy_from_slice(&16u64.to_le_bytes());
    rejected::<SUSPENDED_PARALLELHASH_STATE_LEN, ParallelHash128>(
        other,
        "a ParallelHash state suspended at another output length",
    );
    assert!(ParallelHash128::<16>::from_suspended(other).is_ok(), "which its own type resumes");
    // The block count may carry any value: the largest resumes, and a further block saturates
    // the count rather than overflowing it.
    const BLOCKS: usize = BLOCK_FILL + 8;
    let mut maxed = good;
    maxed[BLOCKS..BLOCKS + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut p = ParallelHash128::<32>::from_suspended(maxed).expect("any block count resumes");
    p.do_update(&[0u8; 16]);
    assert_eq!(p.do_final().len(), 32);

    // TupleHash: cSHAKE 3..416, then output_len, which must be the type's.
    let mut t = TupleHash128::<32>::new(b"");
    t.do_update_element(PART1);
    let good = t.suspend();
    let output_len = good.len() - 8;
    let mut bad = good;
    bad[output_len..].copy_from_slice(&u64::MAX.to_le_bytes());
    rejected::<SUSPENDED_TUPLEHASH_STATE_LEN, TupleHash128>(
        bad,
        "a TupleHash whose output length in bits overflows a u64",
    );
    let mut bad = good;
    bad[output_len..].copy_from_slice(&(TUPLEHASH_MAX_OUTPUT_LEN as u64 + 1).to_le_bytes());
    rejected::<SUSPENDED_TUPLEHASH_STATE_LEN, TupleHash128>(
        bad,
        "a TupleHash output length one above the cap",
    );
    let mut other = good;
    other[output_len..].copy_from_slice(&16u64.to_le_bytes());
    rejected::<SUSPENDED_TUPLEHASH_STATE_LEN, TupleHash128>(
        other,
        "a TupleHash state suspended at another output length",
    );
    assert!(TupleHash128::<16>::from_suspended(other).is_ok(), "which its own type resumes");
}

/// Every type in the module writes a different variant tag, so no state can be misread as
/// another's: the six FIPS 202 types and the eight SP 800-185 types at each width.
#[test]
fn state_tags_are_distinct() {
    fn tag<const N: usize, T: Suspendable<N>>(t: T) -> u8 {
        t.suspend()[3]
    }
    let mut tags = vec![
        tag(SHA3_224::new()),
        tag(SHA3_256::new()),
        tag(SHA3_384::new()),
        tag(SHA3_512::new()),
        tag(SHAKE128::new()),
        tag(SHAKE256::new()),
        tag(CSHAKE128::new(b"", b"S")),
        tag(KMAC128Key::<32>::from_key_material(&key()).unwrap().create_generator()),
        tag(KMACXOF128::new(&key(), b"", false).unwrap()),
        tag(TupleHash128::<32>::new(b"")),
        tag(TupleHashXOF128::new(b"")),
        tag(ParallelHash128::<32>::new(nz(8), b"")),
        tag(ParallelHashXOF128::new(nz(8), b"")),
        tag(TupleHashXOF128::new(b"").into_squeezer()),
        tag(CSHAKE256::new(b"", b"S")),
        tag(KMAC256Key::<64>::from_key_material(&key()).unwrap().create_generator()),
        tag(KMACXOF256::new(&key(), b"", false).unwrap()),
        tag(TupleHash256::<32>::new(b"")),
        tag(TupleHashXOF256::new(b"")),
        tag(ParallelHash256::<32>::new(nz(8), b"")),
        tag(ParallelHashXOF256::new(nz(8), b"")),
        tag(TupleHashXOF256::new(b"").into_squeezer()),
    ];
    let n = tags.len();
    tags.sort_unstable();
    tags.dedup();
    assert_eq!(tags.len(), n, "two types share a state tag");
}

#[test]
fn pin_state_lengths() {
    assert_eq!(SUSPENDED_CSHAKE_STATE_LEN, 406, "3 (version) + 402 (family) + 1 (customized)");
    assert_eq!(SUSPENDED_CSHAKE_SQUEEZER_STATE_LEN, 406);
    assert_eq!(SUSPENDED_KMACXOF_STATE_LEN, 406);
    assert_eq!(SUSPENDED_TUPLEHASHXOF_STATE_LEN, 406);
    assert_eq!(SUSPENDED_KMAC_STATE_LEN, 414, "406 + 8 (output length)");
    assert_eq!(SUSPENDED_TUPLEHASH_STATE_LEN, 414);
    assert_eq!(SUSPENDED_PARALLELHASHXOF_STATE_LEN, 832, "406 + 402 (inner) + 3 * 8");
    assert_eq!(SUSPENDED_PARALLELHASH_STATE_LEN, 840, "832 + 8 (output length)");
}
