//! NIST SP 800-185 sample values for TupleHash128/256 and TupleHashXOF128/256.
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), which must be
//! cloned alongside this repo at "../bc-test-data" (same convention as the sha2/sha3 crates), under
//! `crypto/sp800-185/`. If it is not present the tests print a warning and pass vacuously.

use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::hex;
use bouncycastle_core::traits::XOFSqueezer;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_digest::sha3::{SHAKE128Params, SHAKE256Params, SHAKEParams};
use bouncycastle_digest::sha3::{TupleHash128, TupleHash256, TupleHashXOF128, TupleHashXOF256};
use bouncycastle_digest::sha3::{TupleHashInternal, TupleHashXOFInternal};

const TEST_DATA_DIR: &str = "crypto/sp800-185";

/// One `COUNT` block of a `.rsp` file.
struct Vector {
    strength: usize,
    s: String,
    output_len: usize,
    tuple: Vec<Vec<u8>>,
    output: Vec<u8>,
}

/// Parses an SP 800-185 TupleHash `.rsp` file into its `COUNT` blocks.
fn parse_rsp_file(content: &str) -> Vec<Vector> {
    let mut out = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    let finish = |cur: &mut Vec<(String, String)>, out: &mut Vec<Vector>| {
        if cur.is_empty() {
            return;
        }
        let get = |k: &str| cur.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone());
        let count: usize = get("Count").expect("Count").parse().expect("a number");
        let tuple = (1..=count)
            .map(|i| hex::decode(get(&format!("Tuple{i}")).expect("a tuple element")).expect("hex"))
            .collect();
        out.push(Vector {
            strength: get("Strength").expect("Strength").parse().expect("a number"),
            s: get("S").unwrap_or_default(),
            output_len: get("Outputlen").expect("Outputlen").parse().expect("a number"),
            tuple,
            output: hex::decode(get("Output").expect("Output")).expect("hex"),
        });
        cur.clear();
    };
    for line in content.lines() {
        let line = line.trim_end();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(" = ") else { continue };
        if k == "COUNT" {
            finish(&mut cur, &mut out);
        } else {
            cur.push((k.to_string(), v.to_string()));
        }
    }
    finish(&mut cur, &mut out);
    out
}

fn read_vectors(filename: &str) -> Option<Vec<Vector>> {
    Some(parse_rsp_file(&bc_test_data(TEST_DATA_DIR, filename)?))
}

fn as_slices(tuple: &[Vec<u8>]) -> Vec<&[u8]> {
    tuple.iter().map(|v| v.as_slice()).collect()
}

/// The fixed-length function at a length chosen at run time, for the lengths these tests ask
/// for: the type takes its length as a const.
fn tuplehash_at<P: SHAKEParams>(s: &[u8], n: usize, tuple: &[&[u8]]) -> Vec<u8> {
    fn at<P: SHAKEParams, const L: usize>(s: &[u8], tuple: &[&[u8]]) -> Vec<u8> {
        TupleHashInternal::<P, L>::new(s).hash_tuple(tuple).to_vec()
    }
    match n {
        16 => at::<P, 16>(s, tuple),
        31 => at::<P, 31>(s, tuple),
        32 => at::<P, 32>(s, tuple),
        63 => at::<P, 63>(s, tuple),
        64 => at::<P, 64>(s, tuple),
        other => panic!("no arm for an output length of {other} bytes: add one"),
    }
}

/// TupleHash (Sec 5.3): the output length is bound into the input.
#[test]
fn nist_sp800_185_tuplehash_sample_values() {
    let Some(vectors) = read_vectors("TupleHash.rsp") else { return };
    assert!(!vectors.is_empty());

    for (i, v) in vectors.iter().enumerate() {
        let want = v.output_len / 8;
        let t = as_slices(&v.tuple);
        let got = match v.strength {
            128 => tuplehash_at::<SHAKE128Params>(v.s.as_bytes(), want, &t),
            256 => tuplehash_at::<SHAKE256Params>(v.s.as_bytes(), want, &t),
            other => panic!("COUNT {i}: unexpected strength {other}"),
        };
        assert_eq!(
            got,
            v.output,
            "COUNT {i}: TupleHash{} with {} elements, S={:?}",
            v.strength,
            v.tuple.len(),
            v.s
        );
    }
    println!("TupleHash: {} sample values", vectors.len());
}

/// TupleHashXOF (Sec 5.3.1): `right_encode(0)` in place of the length.
#[test]
fn nist_sp800_185_tuplehashxof_sample_values() {
    let Some(vectors) = read_vectors("TupleHashXOF.rsp") else { return };
    assert!(!vectors.is_empty());

    for (i, v) in vectors.iter().enumerate() {
        let want = v.output_len / 8;
        let t = as_slices(&v.tuple);
        // do_output is the XOF reading of the stream; do_final and the one-shots bind the length
        // they are given, and are checked against the fixed-length samples elsewhere.
        let got = match v.strength {
            128 => TupleHashXOF128::new(v.s.as_bytes()).output_for(&t).do_output(want),
            256 => TupleHashXOF256::new(v.s.as_bytes()).output_for(&t).do_output(want),
            other => panic!("COUNT {i}: unexpected strength {other}"),
        };
        assert_eq!(got, v.output, "COUNT {i}: TupleHashXOF{} S={:?}", v.strength, v.s);
        // The same stream from a TupleHashXOF finished where it sits.
        let in_place = match v.strength {
            128 => {
                let mut x = TupleHashXOF128::new(v.s.as_bytes());
                t.iter().for_each(|e| x.do_update_element(e));
                x.finish_squeezer(&finish_token()).do_output(want)
            }
            _ => {
                let mut x = TupleHashXOF256::new(v.s.as_bytes());
                t.iter().for_each(|e| x.do_update_element(e));
                x.finish_squeezer(&finish_token()).do_output(want)
            }
        };
        assert_eq!(in_place, v.output, "COUNT {i}: finish_squeezer");
    }
    println!("TupleHashXOF: {} sample values", vectors.len());
}

/// `do_final` as the first read binds `right_encode(L)`, so it computes fixed-length TupleHash.
///
/// SP 800-185 s. 5.3 and s. 5.3.1 differ in one field: step 4 is `newX = z || right_encode(L)` for
/// TupleHash and `newX = z || right_encode(0)` for TupleHashXOF. The encoding therefore need not
/// be chosen until the caller says how it wants to read, and `do_final` as the first read says
/// both how many bytes it wants and that it will not be back -- which is exactly `L`.
///
/// `TupleHash.rsp` and `TupleHashXOF.rsp` publish the same tuples, customization and lengths, so
/// the fixed-length file is what `do_final` has to match, byte for byte.
#[test]
fn do_final_binds_the_length_when_nothing_has_been_read() {
    let (Some(fixed), Some(xof)) =
        (read_vectors("TupleHash.rsp"), read_vectors("TupleHashXOF.rsp"))
    else {
        return;
    };
    assert_eq!(fixed.len(), xof.len(), "the two sample files pair up");

    for (i, (f, x)) in fixed.iter().zip(xof.iter()).enumerate() {
        let t = as_slices(&f.tuple);
        let ctx = format!("COUNT {i}: TupleHashXOF{} S={:?}", f.strength, f.s);
        let s = f.s.as_bytes();
        match f.strength {
            128 => check_do_final_binds_length(
                || TupleHashXOF128::new(s),
                |n| tuplehash_at::<SHAKE128Params>(s, n, &t),
                &t,
                &f.output,
                &x.output,
                &ctx,
            ),
            256 => check_do_final_binds_length(
                || TupleHashXOF256::new(s),
                |n| tuplehash_at::<SHAKE256Params>(s, n, &t),
                &t,
                &f.output,
                &x.output,
                &ctx,
            ),
            other => panic!("COUNT {i}: unexpected strength {other}"),
        }

        // `output_for` hands back the squeezer directly, so `do_final` on it is the first read by
        // construction -- the shortest way to spell fixed-length TupleHash through the XOF type.
        let n = f.output.len();
        let got = match f.strength {
            128 => TupleHashXOF128::new(s).output_for(&t).do_output_final(n),
            256 => TupleHashXOF256::new(s).output_for(&t).do_output_final(n),
            other => panic!("COUNT {i}: unexpected strength {other}"),
        };
        assert_eq!(got, f.output, "{ctx}: output_for().do_final()");
    }
    println!("TupleHashXOF do_final: {} sample values", fixed.len());
}

/// One paired sample through `do_final`. `fixed_expected` is the published fixed-length value,
/// `xof_expected` the published XOF value over the same tuple, and `fixed_of` computes the
/// fixed-length function at a length no vector covers.
fn check_do_final_binds_length<P: SHAKEParams>(
    make: impl Fn() -> TupleHashXOFInternal<P>,
    fixed_of: impl Fn(usize) -> Vec<u8>,
    tuple: &[&[u8]],
    fixed_expected: &[u8],
    xof_expected: &[u8],
    ctx: &str,
) {
    let n = fixed_expected.len();
    assert_ne!(fixed_expected, xof_expected, "{ctx}: the two sample values must differ at all");
    let absorbed = || {
        let mut x = make();
        tuple.iter().for_each(|element| x.do_update_element(element));
        x.into_squeezer()
    };

    // The first read, with no do_output before it: right_encode(8n), so the fixed-length function.
    assert_eq!(absorbed().do_output_final(n), fixed_expected, "{ctx}: do_final binds the length");

    // Pre-filled, so the documented zeroization is observable.
    let mut buf = vec![0xFFu8; n];
    assert_eq!(
        absorbed().do_output_final_out(&mut buf),
        n,
        "{ctx}: do_final_out returns the length"
    );
    assert_eq!(buf, fixed_expected, "{ctx}: do_final_out binds the length");

    // The `L` bound is the length actually asked for, not a fixed one. No sample value covers
    // these lengths, so the comparison is against this library's own fixed-length function.
    for shorter in [n / 2, n - 1] {
        assert_eq!(absorbed().do_output_final(shorter), fixed_of(shorter), "{ctx}: L = {shorter}");
    }

    // Once a read has happened right_encode(0) is in the sponge and cannot be revised, so do_final
    // after a do_output is the XOF stream continuing, not the fixed-length function.
    let split = n / 2;
    let mut squeezer = absorbed();
    let head = squeezer.do_output(split);
    let tail = squeezer.do_output_final(n - split);
    assert_eq!([head, tail].concat(), xof_expected, "{ctx}: do_final after a read stays the XOF");
}

/// The two are different functions on identical inputs, as for KMAC.
#[test]
fn tuplehashxof_is_not_tuplehash_truncated() {
    let (Some(fixed), Some(xof)) =
        (read_vectors("TupleHash.rsp"), read_vectors("TupleHashXOF.rsp"))
    else {
        return;
    };
    assert_eq!(fixed.len(), xof.len());
    for (i, (f, x)) in fixed.iter().zip(xof.iter()).enumerate() {
        assert_eq!(f.tuple, x.tuple, "COUNT {i}: the sample pairs share a tuple");
        assert_eq!(f.output_len, x.output_len, "COUNT {i}: ... and an output length");
        assert_ne!(f.output, x.output, "COUNT {i}: the two functions must differ");
    }
}

/// The streaming and `_out` entry points of the fixed-length form against the sample values,
/// which the test above reaches through `hash_tuple` only.
#[test]
fn streaming_and_out_forms_agree_with_the_sample_values() {
    fn check<P: SHAKEParams, const L: usize>(
        make: impl Fn() -> TupleHashInternal<P, L>,
        tuple: &[&[u8]],
        expected: &[u8],
        ctx: &str,
    ) {
        let n = expected.len();
        assert_eq!(make().output_len(), n, "{ctx}: output_len");

        let mut h = make();
        tuple.iter().for_each(|e| h.do_update_element(e));
        assert_eq!(h.do_final(), expected, "{ctx}: do_final");

        let mut h = make();
        tuple.iter().for_each(|e| h.do_update_element(e));
        let mut out = vec![0u8; n];
        assert_eq!(h.do_final_out(&mut out), n, "{ctx}: do_final_out returns the length");
        assert_eq!(out, expected, "{ctx}: do_final_out");

        // A longer buffer is written up to the output length and zero after it.
        let mut out = vec![0xFFu8; n + 7];
        assert_eq!(make().hash_tuple_out(tuple, &mut out), n, "{ctx}: hash_tuple_out length");
        assert_eq!(&out[..n], expected, "{ctx}: hash_tuple_out, oversized buffer");
        assert_eq!(&out[n..], &[0u8; 7], "{ctx}: bytes past the output length are zeroized");
    }
    let Some(vectors) = read_vectors("TupleHash.rsp") else { return };
    for (i, v) in vectors.iter().enumerate() {
        // The samples are at each strength's default length.
        assert_eq!(v.output_len / 8, if v.strength == 128 { 32 } else { 64 });
        let t = as_slices(&v.tuple);
        let ctx = format!("COUNT {i}: TupleHash{}", v.strength);
        match v.strength {
            128 => check(|| TupleHash128::<32>::new(v.s.as_bytes()), &t, &v.output, &ctx),
            256 => check(|| TupleHash256::<64>::new(v.s.as_bytes()), &t, &v.output, &ctx),
            other => panic!("COUNT {i}: unexpected strength {other}"),
        }
    }
}
