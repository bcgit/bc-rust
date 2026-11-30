//! TupleHash and TupleHashXOF behaviour tests. The SP 800-185 sample values are in
//! `sha3_tuplehash_bc-test-data.rs`.

use bouncycastle_core::errors::HashError;
use bouncycastle_core::traits::{Algorithm, Hash, XOF, XOFSqueezer};
use bouncycastle_digest::sha3::tuplehash::{
    TUPLEHASH_MAX_OUTPUT_LEN, TupleHash128, TupleHash256, TupleHashInternal, TupleHashXOF128,
    TupleHashXOF256,
};
use bouncycastle_digest::sha3::{CSHAKE128, SHAKEParams};

/// Sec 5.1, the reason TupleHash exists: the boundaries between elements are part of the hash, so
/// re-splitting the same bytes gives an unrelated result. Every other hash in this library has the
/// opposite property, which is why it is worth pinning explicitly.
#[test]
fn the_tuple_boundaries_are_part_of_the_hash() {
    let a = TupleHash128::new(b"", 32).unwrap().hash_tuple(&[b"abc", b"d"]);
    let b = TupleHash128::new(b"", 32).unwrap().hash_tuple(&[b"ab", b"cd"]);
    let c = TupleHash128::new(b"", 32).unwrap().hash_tuple(&[b"abcd"]);
    assert_ne!(a, b, "the same bytes split differently must hash differently");
    assert_ne!(a, c, "... and differently again from a single element");
    assert_ne!(b, c);

    // An empty element is an element: dropping it changes the answer.
    let with = TupleHash128::new(b"", 32).unwrap().hash_tuple(&[b"a", b"", b"b"]);
    let without = TupleHash128::new(b"", 32).unwrap().hash_tuple(&[b"a", b"b"]);
    assert_ne!(with, without, "an empty tuple element must still count");
}

/// `hash_tuple`, successive `do_update_element` calls and the `_out` forms must agree.
#[test]
fn hash_tuple_matches_successive_updates() {
    let tuple: [&[u8]; 3] = [b"first", b"second", b"third"];
    let one = TupleHash128::new(b"S", 32).unwrap().hash_tuple(&tuple);

    let mut t = TupleHash128::new(b"S", 32).unwrap();
    for element in tuple {
        t.do_update_element(element);
    }
    assert_eq!(t.do_final(), one, "do_update_element per element must equal hash_tuple");

    let mut out = [0u8; 32];
    assert_eq!(TupleHash128::new(b"S", 32).unwrap().hash_tuple_out(&tuple, &mut out), 32);
    assert_eq!(out[..], one[..]);

    // The single-element one-shots are a tuple of one.
    let single = TupleHash128::new(b"S", 32).unwrap().hash_tuple(&[b"only"]);
    assert_eq!(TupleHash128::new(b"S", 32).unwrap().hash(b"only"), single);
    let mut out = [0u8; 32];
    assert_eq!(TupleHash128::new(b"S", 32).unwrap().hash_out(b"only", &mut out), 32);
    assert_eq!(out[..], single[..]);
}

/// The output length is bound for the fixed-length function and not for the XOF, so they have
/// opposite behaviour when the length changes -- the same split as KMAC.
#[test]
fn length_binding_differs_between_the_two() {
    let t: [&[u8]; 2] = [b"x", b"y"];

    let short = TupleHash128::new(b"", 16).unwrap().hash_tuple(&t);
    let long = TupleHash128::new(b"", 32).unwrap().hash_tuple(&t);
    assert_ne!(&long[..16], &short[..], "TupleHash: a different length is a different function");

    let short = TupleHashXOF128::new(b"").output_for(&t).do_output(16);
    let long = TupleHashXOF128::new(b"").output_for(&t).do_output(32);
    assert_eq!(&long[..16], &short[..], "TupleHashXOF: one stream, so shorter is a prefix");
}

/// The customization string separates one use from another (Sec 5.2).
#[test]
fn customization_separates_the_functions() {
    let t: [&[u8]; 2] = [b"x", b"y"];
    assert_ne!(
        TupleHash128::new(b"", 32).unwrap().hash_tuple(&t),
        TupleHash128::new(b"My Application", 32).unwrap().hash_tuple(&t),
    );
}

#[test]
fn algorithm_names() {
    assert_eq!(TupleHash128::ALG_NAME, "TupleHash128");
    assert_eq!(TupleHash256::ALG_NAME, "TupleHash256");
    assert_eq!(TupleHashXOF128::ALG_NAME, "TupleHashXOF128");
    assert_eq!(TupleHashXOF256::ALG_NAME, "TupleHashXOF256");
}

#[test]
fn output_len_is_what_was_asked_for() {
    assert_eq!(TupleHash128::new(b"", 17).unwrap().output_len(), 17);
    assert_eq!(TupleHash256::new(b"", 100).unwrap().output_len(), 100);
}

/// Every output-buffer length, at both strengths and a non-default output length.
///
/// `output_len` is bound into the computation, so a short buffer must truncate this TupleHash
/// rather than compute the TupleHash of a shorter length, and a long one is zero after it.
#[test]
fn output_buffers_of_every_length() {
    fn check<P: SHAKEParams>(make: impl Fn() -> TupleHashInternal<P>) {
        let tuple: [&[u8]; 2] = [b"the quick", b"brown fox"];
        let full = make().hash_tuple(&tuple);
        let n = full.len();
        assert_eq!(n, make().output_len());
        for len in 0..=n + 9 {
            let mut out = vec![0xAAu8; len];
            let mut t = make();
            tuple.iter().for_each(|e| t.do_update_element(e));
            let written = t.do_final_out(&mut out);
            assert_eq!(written, len.min(n), "buffer of {len}");
            assert_eq!(out[..written], full[..written], "buffer of {len}");
            assert!(out[written..].iter().all(|&b| b == 0), "buffer of {len}: zero after");
        }
    }
    check(|| TupleHash128::new(b"", 32).unwrap());
    check(|| TupleHash256::new(b"", 64).unwrap());
    check(|| TupleHash128::new(b"My Tuple App", 17).unwrap());
    check(|| TupleHash256::new(b"My Tuple App", 5).unwrap());
}

/// `L` is bound into the computation as a bit count in a `u64` (Sec 5.3.1 step 3): a byte length
/// whose bit count does not fit is refused by `new` rather than wrapped into a different
/// function.
#[test]
fn an_output_length_past_the_cap_is_refused() {
    assert!(matches!(
        TupleHash128::new(b"", TUPLEHASH_MAX_OUTPUT_LEN + 1),
        Err(HashError::InvalidLength(_))
    ));
    assert!(TupleHash256::new(b"", TUPLEHASH_MAX_OUTPUT_LEN).is_ok(), "the cap itself is valid");
}

/// Sec 5.3 written out by hand over the public cSHAKE: `TupleHash128(X, L, S) =
/// cSHAKE128(encode_string(X[1]) || ... || encode_string(X[n]) || right_encode(L), L,
/// "TupleHash", S)`, with `left_encode` / `right_encode` / `encode_string` from Sec 2.3.1-2.3.3.
/// `L = 264` bits is chosen so that `right_encode(L)` is `01 08 02`, a two-byte value whose low
/// byte is non-zero; the SP 800-185 sample values only ever encode 256 and 512, whose low byte
/// is zero, and so cannot tell the digits' order apart.
#[test]
fn matches_the_cshake_definition_at_a_length_with_a_non_zero_low_encoding_byte() {
    fn encode_string(s: &[u8]) -> Vec<u8> {
        // left_encode(len(s) in bits): the digit count, then the big-endian digits.
        let bits = (s.len() * 8) as u64;
        let digits: Vec<u8> = bits.to_be_bytes().iter().copied().skip_while(|&b| b == 0).collect();
        let digits = if digits.is_empty() { vec![0] } else { digits };
        let mut out = vec![digits.len() as u8];
        out.extend_from_slice(&digits);
        out.extend_from_slice(s);
        out
    }
    fn right_encode(x: u64) -> Vec<u8> {
        let mut digits: Vec<u8> = x.to_be_bytes().iter().copied().skip_while(|&b| b == 0).collect();
        if digits.is_empty() {
            digits.push(0);
        }
        let n = digits.len() as u8;
        digits.push(n);
        digits
    }
    let (x1, x2, s, l_bytes) = (b"abc".as_slice(), b"de".as_slice(), b"S".as_slice(), 33usize);

    let mut z = encode_string(x1);
    z.extend_from_slice(&encode_string(x2));
    z.extend_from_slice(&right_encode((l_bytes * 8) as u64));
    assert_eq!(&z[z.len() - 3..], &[0x01, 0x08, 0x02], "right_encode(264)");
    let mut c = CSHAKE128::new(b"TupleHash", s);
    c.do_update(&z);
    let by_definition = c.into_squeezer().do_output(l_bytes);

    assert_eq!(TupleHash128::new(s, l_bytes).unwrap().hash_tuple(&[x1, x2]), by_definition);
}
