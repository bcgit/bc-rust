//! Known-answer tests for the twelve SLH-DSA parameter sets against bc-test-data's vectors:
//!
//! * the ACVP samples `SLH-DSA-{keyGen,sigGen,sigVer}.txt` and the per-set
//!   `acvp/{keyGen,sigGen,sigVer}_SLH-DSA-*.txt`, which test FIPS 205's internal interface
//!   (Section 9): they carry no context, and their messages are signed as given, so key
//!   generation, signing and verifying go through `bouncycastle_pqc::slhdsa::hazmat`.
//! * the 24 `.rsp` files, pure (Algorithms 22 and 24) and pre-hash (23 and 25), each record with
//!   a hedged `optrand` and a context, which may be empty; the pure records marked
//!   `context = none` are of the internal interface instead (see `rsp_ctx`). Every record's
//!   signature is verified and refused with one bit flipped; the first record of each kind of
//!   context in a file (`none`, `zero_length`, a context) also has its keys regenerated from
//!   `seed` and is re-signed.
//!
//! Each file is run as one test per parameter set, or per file.
//!
//! A signature of a small (`s`) set is some three million hash calls, twenty times a fast set's,
//! a key generation of one a few hundred thousand, and CI runs this file unoptimised. So by default
//! the tests run, of `SLH-DSA-keyGen.txt` and `SLH-DSA-sigGen.txt`, every record of the fast sets
//! and the first two key generations and the first signature of each small set, and every
//! verification there is. The rest is in tests marked `#[ignore]`: the small sets' other keyGen
//! and sigGen records, the re-signing of their `.rsp` records, and the per-set `acvp/` keyGen and
//! sigGen files, which test what the two files above do. The ignored tests take about half a
//! minute optimised:
//!
//! ```text
//! cargo test --profile mutants -p bouncycastle-pqc --test slhdsa_slhdsa_bc-test-data -- --ignored
//! ```
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), which must
//! be cloned alongside this repo at "../bc-test-data", under `pqc/crypto/slhdsa/`. If it is not
//! present the tests print a warning and pass vacuously.

#![allow(non_snake_case)]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, PreHash, PreHashVerifyingKey,
    SignatureFirstVerifyingKey,
};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey, SignatureFirstVerifier};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_pqc::slhdsa::hazmat::{InternalSigningKey, InternalVerifyingKey};
use bouncycastle_pqc::slhdsa::*;
use bouncycastle_utils::secret::ZeroizablePrimitive;
use std::collections::HashMap;

const TEST_DATA_DIR: &str = "pqc/crypto/slhdsa";

/// One `key = value` block of an ACVP text file.
type Record = HashMap<String, String>;

/// The file's blocks, split on blank lines.
fn parse(contents: &str) -> Vec<Record> {
    contents
        .split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect::<Record>()
        })
        .filter(|record| !record.is_empty())
        .collect()
}

fn field<'r>(record: &'r Record, key: &str) -> &'r str {
    record.get(key).unwrap_or_else(|| panic!("{}: no {key}", id(record)))
}

/// The record's number, for messages: `tcId` in the ACVP files, `count` in the .rsp ones, and
/// nothing in the per-set files.
fn id(record: &Record) -> String {
    let n = record.get("tcId").or(record.get("count"));
    n.map_or_else(|| "a record".to_string(), |n| format!("record {n}"))
}

fn bytes(record: &Record, key: &str) -> Vec<u8> {
    hex::decode(field(record, key)).unwrap_or_else(|e| panic!("{}: {key}: {e:?}", id(record)))
}

/// Runs `$run::<Params, PK_LEN, SK_LEN, SIG_LEN>(record)` for the record's parameter set, or
/// for the one named.
macro_rules! dispatch {
    ($run:ident, $record:expr) => {{
        let record = $record;
        dispatch!($run, field(record, "parameterSet"), record)
    }};
    ($run:ident, $set:expr, $record:expr) => {{
        let record = $record;
        match $set {
            "SLH-DSA-SHA2-128s" => $run::<SLHDSA_SHA2_128sParams, 32, 64, 7_856>(record),
            "SLH-DSA-SHA2-128f" => $run::<SLHDSA_SHA2_128fParams, 32, 64, 17_088>(record),
            "SLH-DSA-SHA2-192s" => $run::<SLHDSA_SHA2_192sParams, 48, 96, 16_224>(record),
            "SLH-DSA-SHA2-192f" => $run::<SLHDSA_SHA2_192fParams, 48, 96, 35_664>(record),
            "SLH-DSA-SHA2-256s" => $run::<SLHDSA_SHA2_256sParams, 64, 128, 29_792>(record),
            "SLH-DSA-SHA2-256f" => $run::<SLHDSA_SHA2_256fParams, 64, 128, 49_856>(record),
            "SLH-DSA-SHAKE-128s" => $run::<SLHDSA_SHAKE_128sParams, 32, 64, 7_856>(record),
            "SLH-DSA-SHAKE-128f" => $run::<SLHDSA_SHAKE_128fParams, 32, 64, 17_088>(record),
            "SLH-DSA-SHAKE-192s" => $run::<SLHDSA_SHAKE_192sParams, 48, 96, 16_224>(record),
            "SLH-DSA-SHAKE-192f" => $run::<SLHDSA_SHAKE_192fParams, 48, 96, 35_664>(record),
            "SLH-DSA-SHAKE-256s" => $run::<SLHDSA_SHAKE_256sParams, 64, 128, 29_792>(record),
            "SLH-DSA-SHAKE-256f" => $run::<SLHDSA_SHAKE_256fParams, 64, 128, 49_856>(record),
            other => panic!("unknown parameter set {other}"),
        }
    }};
}

fn keygen<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(record: &Record)
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN>,
{
    let seed = |key| {
        let mut seed = <P as SLHDSAParams>::Seed::ZEROED;
        seed.as_mut().copy_from_slice(&bytes(record, key));
        seed
    };
    let (pk, sk) =
        SLHDSAPrivateKey::<P>::keygen_internal(&seed("skSeed"), &seed("skPrf"), &seed("pkSeed"));
    let tc_id = id(record);
    assert_eq!(pk.encode().as_slice(), bytes(record, "pk"), "keyGen tcId {tc_id}: pk");
    assert_eq!(sk.encode().as_slice(), bytes(record, "sk"), "keyGen tcId {tc_id}: sk");
}

fn sig_gen<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(record: &Record)
where
    P: PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    let sk = SLHDSAPrivateKey::<P>::from_bytes(&bytes(record, "sk")).unwrap();
    let message = bytes(record, "message");
    let mut sig = Box::new([0u8; SIG_LEN]);
    // The per-set files have no `deterministic` field: a record without additionalRandomness is.
    let deterministic = match record.get("deterministic") {
        Some(flag) => flag == "true",
        None => !record.contains_key("additionalRandomness"),
    };
    if deterministic {
        sk.sign_internal_deterministic_out(&message, &mut sig).unwrap();
    } else {
        let mut addrnd = <P as SLHDSAParams>::Seed::ZEROED;
        addrnd.as_mut().copy_from_slice(&bytes(record, "additionalRandomness"));
        sk.sign_internal_out(&message, &addrnd, &mut sig).unwrap();
    }
    let tc_id = id(record);
    assert_eq!(sig.as_slice(), bytes(record, "signature"), "sigGen tcId {tc_id}");
}

fn sig_ver<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(record: &Record)
where
    P: PublicKeyLen<PK_LEN> + SignatureLen<SIG_LEN>,
{
    let pk = SLHDSAPublicKey::<P>::from_bytes(&bytes(record, "pk")).unwrap();
    let message = bytes(record, "message");
    let signature = bytes(record, "signature");
    let expected = field(record, "testPassed").eq_ignore_ascii_case("true");
    // Algorithm 20, line 1: a signature of the wrong length does not verify. Here that is the
    // failed conversion to the fixed-length type `verify_internal` takes.
    let verified = match <&[u8; SIG_LEN]>::try_from(signature.as_slice()) {
        Ok(sig) => pk.verify_internal(&message, sig).is_ok(),
        Err(_) => false,
    };
    let tc_id = id(record);
    assert_eq!(verified, expected, "sigVer tcId {tc_id}: {:?}", record.get("reason"));
}

/// Runs the first `limit` records of `filename` for `parameter_set` through `run`, and checks
/// that the file has `expected` of them, so that a parse that finds nothing does not pass.
fn run_file(filename: &str, parameter_set: &str, expected: usize, limit: usize, run: fn(&Record)) {
    let Some(contents) = bc_test_data(TEST_DATA_DIR, filename) else { return };
    let records: Vec<Record> = parse(&contents)
        .into_iter()
        .filter(|record| field(record, "parameterSet") == parameter_set)
        .collect();
    for record in records.iter().take(limit) {
        run(record);
    }
    assert_eq!(records.len(), expected, "{filename}, {parameter_set}: record count");
}

/// One test per file and parameter set, so that the harness runs the sets in parallel and a failure
/// names its set. The first count is the set's sigGen records; the last two are how many of its
/// keyGen and sigGen records are run: all of a fast set's, the first of a small one's.
macro_rules! acvp_tests {
    ($($set:ident: $name:literal, $sig_gen_count:literal, $generated:literal, $signed:literal;)*) => {
        mod keyGen {
            use super::*;
            $(#[test] fn $set() {
                run_file("SLH-DSA-keyGen.txt", $name, 10, $generated, |r| dispatch!(keygen, r));
            })*
        }
        mod sigGen {
            use super::*;
            $(#[test] fn $set() {
                run_file("SLH-DSA-sigGen.txt", $name, $sig_gen_count, $signed, |r| {
                    dispatch!(sig_gen, r)
                });
            })*
        }
        mod sigVer {
            use super::*;
            $(#[test] fn $set() {
                run_file("SLH-DSA-sigVer.txt", $name, 9, usize::MAX, |r| dispatch!(sig_ver, r));
            })*
        }
    };
}

acvp_tests! {
    sha2_128s: "SLH-DSA-SHA2-128s", 14, 2, 1;
    sha2_128f: "SLH-DSA-SHA2-128f", 20, 10, 20;
    sha2_192s: "SLH-DSA-SHA2-192s", 14, 2, 1;
    sha2_192f: "SLH-DSA-SHA2-192f", 20, 10, 20;
    sha2_256s: "SLH-DSA-SHA2-256s", 14, 2, 1;
    sha2_256f: "SLH-DSA-SHA2-256f", 20, 10, 20;
    shake_128s: "SLH-DSA-SHAKE-128s", 14, 2, 1;
    shake_128f: "SLH-DSA-SHAKE-128f", 20, 10, 20;
    shake_192s: "SLH-DSA-SHAKE-192s", 14, 2, 1;
    shake_192f: "SLH-DSA-SHAKE-192f", 20, 10, 20;
    shake_256s: "SLH-DSA-SHAKE-256s", 14, 2, 1;
    shake_256f: "SLH-DSA-SHAKE-256f", 20, 10, 20;
}

/// Every keyGen and sigGen record of the small sets, of which `keyGen` and `sigGen` run the first.
mod small_sets {
    use super::*;
    macro_rules! tests {
        ($($set:ident: $name:literal;)*) => {$(
            #[test]
            #[ignore = "slow unoptimised; see the file's header"]
            fn $set() {
                run_file("SLH-DSA-keyGen.txt", $name, 10, usize::MAX, |r| dispatch!(keygen, r));
                run_file("SLH-DSA-sigGen.txt", $name, 14, usize::MAX, |r| dispatch!(sig_gen, r));
            }
        )*};
    }
    tests! {
        sha2_128s: "SLH-DSA-SHA2-128s";
        sha2_192s: "SLH-DSA-SHA2-192s";
        sha2_256s: "SLH-DSA-SHA2-256s";
        shake_128s: "SLH-DSA-SHAKE-128s";
        shake_192s: "SLH-DSA-SHAKE-192s";
        shake_256s: "SLH-DSA-SHAKE-256s";
    }
}

/* The acvp/ per-set files: the same internal interface, the set in the file name. */

fn run_set_file(filename: &str, parameter_set: &str, expected: usize, run: fn(&str, &Record)) {
    let Some(contents) = bc_test_data(TEST_DATA_DIR, &format!("acvp/{filename}")) else { return };
    let records = parse(&contents);
    for record in &records {
        run(parameter_set, record);
    }
    assert_eq!(records.len(), expected, "{filename}: record count");
}

#[test]
#[ignore = "slow unoptimised; see the file's header"]
fn acvp_keyGen_per_set() {
    for set in ["SHA2-128s", "SHA2-192f", "SHAKE-192s", "SHAKE-256f"] {
        run_set_file(
            &format!("keyGen_SLH-DSA-{set}.txt"),
            &format!("SLH-DSA-{set}"),
            10,
            |s, r| dispatch!(keygen, s, r),
        );
    }
}

mod acvp_sigGen_per_set {
    use super::*;
    macro_rules! tests {
        ($($t:ident: $set:literal, $count:literal;)*) => {$(
            #[test]
            #[ignore = "slow unoptimised; see the file's header"]
            fn $t() {
                run_set_file(concat!("sigGen_SLH-DSA-", $set, ".txt"), concat!("SLH-DSA-", $set), $count,
                    |s, r| dispatch!(sig_gen, s, r));
            }
        )*};
    }
    tests! {
        sha2_192s: "SHA2-192s", 14;
        sha2_256f: "SHA2-256f", 20;
        shake_128f: "SHAKE-128f", 20;
        shake_192s: "SHAKE-192s", 14;
        shake_256f: "SHAKE-256f", 20;
    }
}

#[test]
fn acvp_sigVer_per_set() {
    for set in ["SHA2-192s", "SHA2-256f", "SHAKE-128f", "SHAKE-192s", "SHAKE-256f"] {
        run_set_file(&format!("sigVer_SLH-DSA-{set}.txt"), &format!("SLH-DSA-{set}"), 9, |s, r| {
            dispatch!(sig_ver, s, r)
        });
    }
}

/* The .rsp files: the external interface, pure and pre-hash. */

/// The record's context. Two spellings are not hex: `zero_length` is the empty context, and `none`
/// marks a pure record that has no 𝑀′ at all, its message signed through the internal interface
/// (found by trial: those records verify only through `slh_verify_internal`, and the
/// `zero_length` ones only as 𝑀′ with an empty context). `None` for the latter.
fn rsp_ctx(record: &Record) -> Option<Vec<u8>> {
    match field(record, "context") {
        "none" => None,
        "zero_length" => Some(Vec::new()),
        _ => Some(bytes(record, "context")),
    }
}

/// What more than verification is done with a .rsp record.
#[derive(Clone, Copy)]
struct Redo {
    /// The keys are regenerated from `seed`: the first record of each kind of context in a file.
    keygen: bool,
    /// The signature is made again: the same records, where the file's test re-signs.
    sign: bool,
}

/// The record's keys, checked against each other, and where `regenerate` against key generation
/// from `seed`.
fn rsp_keys<P, const PK_LEN: usize, const SK_LEN: usize>(
    record: &Record,
    regenerate: bool,
) -> (SLHDSAPublicKey<P>, SLHDSAPrivateKey<P>)
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN>,
{
    let pk = SLHDSAPublicKey::<P>::from_bytes(&bytes(record, "pk")).unwrap();
    let sk = SLHDSAPrivateKey::<P>::from_bytes(&bytes(record, "sk")).unwrap();
    assert!(sk.pub_key().unwrap() == pk, "count {}: sk carries pk", field(record, "count"));
    if regenerate {
        let (kpk, ksk) =
            SLHDSA::<P>::keygen(&mut FixedSeedRNG::new(bytes(record, "seed"))).unwrap();
        assert!(kpk == pk && ksk == sk, "count {}: keygen from seed", field(record, "count"));
    }
    (pk, sk)
}

/// `sm` with one bit flipped: in R, SIG_FORS or SIG_HT, by the record's index.
fn flipped(sm: &[u8], n: usize, index: usize) -> Vec<u8> {
    let mut bad = sm.to_vec();
    let at = match index % 3 {
        0 => 0,
        1 => n + 1,
        _ => sm.len() - 1,
    };
    bad[at] ^= 0x01;
    bad
}

fn rsp_pure<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    record: &Record,
    index: usize,
    redo: Redo,
) where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    let count = field(record, "count");
    let (pk, sk) = rsp_keys::<P, PK_LEN, SK_LEN>(record, redo.keygen);
    let (msg, sm) = (bytes(record, "msg"), bytes(record, "sm"));
    let bad = flipped(&sm, P::n, index);
    let mut rng = FixedSeedRNG::new(bytes(record, "optrand"));
    let resigned = match rsp_ctx(record) {
        // Algorithms 22 and 24 over 𝑀′.
        Some(ctx) => {
            pk.verify(&msg, &ctx, &sm).unwrap_or_else(|e| panic!("count {count}: {e:?}"));
            let refused = pk.verify(&msg, &ctx, &bad);
            assert_eq!(refused, Err(SignatureError::SignatureVerificationFailed), "count {count}");
            // The verifier made from the signature, given the message in two pieces.
            let in_pieces = |sig: &[u8]| {
                let mut verifier = pk.create_verifier_for(sig, &ctx).unwrap();
                let (head, tail) = msg.split_at(msg.len() / 2);
                verifier.do_update(head);
                verifier.do_update(tail);
                verifier.do_verify_final()
            };
            in_pieces(&sm).unwrap_or_else(|e| panic!("count {count}: {e:?}"));
            let refused = in_pieces(&bad);
            assert_eq!(refused, Err(SignatureError::SignatureVerificationFailed), "count {count}");
            redo.sign.then(|| sk.sign(&msg, &ctx, &mut rng).unwrap())
        }
        // Algorithms 19 and 20 over the message.
        None => {
            let sig: &[u8; SIG_LEN] = sm.as_slice().try_into().unwrap();
            pk.verify_internal(&msg, sig).unwrap_or_else(|e| panic!("count {count}: {e:?}"));
            let bad: &[u8; SIG_LEN] = bad.as_slice().try_into().unwrap();
            assert!(pk.verify_internal(&msg, bad).is_err(), "count {count}: a flipped bit");
            redo.sign.then(|| {
                let mut addrnd = <P as SLHDSAParams>::Seed::ZEROED;
                addrnd.as_mut().copy_from_slice(&bytes(record, "optrand"));
                let mut sig = [0u8; SIG_LEN];
                sk.sign_internal_out(&msg, &addrnd, &mut sig).unwrap();
                sig
            })
        }
    };
    if let Some(sig) = resigned {
        assert_eq!(sig.as_slice(), sm, "count {count}: re-signed");
    }
}

fn rsp_pre_hash<P, H, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    record: &Record,
    index: usize,
    redo: Redo,
) where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
    H: PreHash + bouncycastle_core::traits::CollisionResistantHash,
{
    let count = field(record, "count");
    let (pk, sk) = rsp_keys::<P, PK_LEN, SK_LEN>(record, redo.keygen);
    let (msg, sm) = (bytes(record, "msg"), bytes(record, "sm"));
    let ctx = rsp_ctx(record).expect("every pre-hash record has 𝑀′");
    // The file's own PH_𝑀 and 𝑀′ = toByte(1, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ OID ∥ PH_𝑀, which pin
    // the hash and its DER OID to the ones this suite pairs with the file.
    let ph = bytes(record, "message_hash");
    assert_eq!(H::hash(&msg), ph, "count {count}: message_hash");
    let mut m_prime = vec![1u8, ctx.len() as u8];
    m_prime.extend_from_slice(&ctx);
    m_prime.extend_from_slice(H::OID_DER);
    m_prime.extend_from_slice(&ph);
    assert_eq!(bytes(record, "message_prime"), m_prime, "count {count}: message_prime");

    let pk = pk.as_prehash::<H>();
    pk.verify(&msg, &ctx, &sm).unwrap_or_else(|e| panic!("count {count}: verify: {e:?}"));
    pk.verify_ph(&ph, &ctx, &sm).unwrap_or_else(|e| panic!("count {count}: verify_ph: {e:?}"));
    assert_eq!(
        pk.verify(&msg, &ctx, &flipped(&sm, P::n, index)),
        Err(SignatureError::SignatureVerificationFailed),
        "count {count}: a flipped bit"
    );
    if redo.sign {
        let mut rng = FixedSeedRNG::new(bytes(record, "optrand"));
        let sig = sk.as_prehash::<H>().sign(&msg, &ctx, &mut rng).unwrap();
        assert_eq!(sig.as_slice(), sm, "count {count}: re-signed");
    }
}

/// Runs every record of the .rsp file `filename` through `run`, checking there are 100. The
/// first record of each kind of context (`none`, `zero_length`, a context) has its keys
/// regenerated, and where `resign` is re-signed; the file must have `kinds` of them.
fn run_rsp(filename: &str, kinds: usize, resign: bool, run: fn(&Record, usize, Redo)) {
    let Some(contents) = bc_test_data(TEST_DATA_DIR, filename) else { return };
    let records: Vec<Record> =
        parse(&contents).into_iter().filter(|r| r.contains_key("sm")).collect();
    let mut kinds_seen = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let kind = match field(record, "context") {
            kind @ ("none" | "zero_length") => kind,
            _ => "context",
        };
        let first = !kinds_seen.contains(&kind);
        kinds_seen.push(kind);
        run(record, index, Redo { keygen: first, sign: first && resign });
    }
    assert_eq!(records.len(), 100, "{filename}: record count");
    kinds_seen.sort_unstable();
    kinds_seen.dedup();
    assert_eq!(kinds_seen.len(), kinds, "{filename}: kinds of context");
}

/// The fast sets' files re-sign; the small sets' verify and regenerate keys in `rsp`, and re-sign
/// in `rsp_small_sets_resigned`. A pure file has all three kinds of context, a pre-hash file the
/// two with an 𝑀′.
macro_rules! rsp_pure {
    ($resign:literal; $($(#[$attr:meta])* $t:ident: $file:literal, $P:ty, $pk:literal, $sk:literal, $sig:literal;)*) => {$(
        #[test]
        $(#[$attr])*
        fn $t() {
            run_rsp($file, 3, $resign, rsp_pure::<$P, $pk, $sk, $sig>);
        }
    )*};
}
macro_rules! rsp_pre_hash {
    ($resign:literal; $($(#[$attr:meta])* $t:ident: $file:literal, $P:ty, $H:ty, $pk:literal, $sk:literal, $sig:literal;)*) => {$(
        #[test]
        $(#[$attr])*
        fn $t() {
            run_rsp($file, 2, $resign, rsp_pre_hash::<$P, $H, $pk, $sk, $sig>);
        }
    )*};
}

mod rsp {
    use super::*;
    rsp_pure! { false;
        sha2_128s: "sha2-128s.rsp", SLHDSA_SHA2_128sParams, 32, 64, 7_856;
        sha2_192s: "sha2-192s.rsp", SLHDSA_SHA2_192sParams, 48, 96, 16_224;
        sha2_256s: "sha2-256s.rsp", SLHDSA_SHA2_256sParams, 64, 128, 29_792;
        shake_128s: "shake-128s.rsp", SLHDSA_SHAKE_128sParams, 32, 64, 7_856;
        shake_192s: "shake-192s.rsp", SLHDSA_SHAKE_192sParams, 48, 96, 16_224;
        shake_256s: "shake-256s.rsp", SLHDSA_SHAKE_256sParams, 64, 128, 29_792;
    }
    rsp_pure! { true;
        sha2_128f: "sha2-128f.rsp", SLHDSA_SHA2_128fParams, 32, 64, 17_088;
        sha2_192f: "sha2-192f.rsp", SLHDSA_SHA2_192fParams, 48, 96, 35_664;
        sha2_256f: "sha2-256f.rsp", SLHDSA_SHA2_256fParams, 64, 128, 49_856;
        shake_128f: "shake-128f.rsp", SLHDSA_SHAKE_128fParams, 32, 64, 17_088;
        shake_192f: "shake-192f.rsp", SLHDSA_SHAKE_192fParams, 48, 96, 35_664;
        shake_256f: "shake-256f.rsp", SLHDSA_SHAKE_256fParams, 64, 128, 49_856;
    }
    rsp_pre_hash! { false;
        sha2_128s_sha256: "sha2-128s-sha256.rsp", SLHDSA_SHA2_128sParams, SHA256, 32, 64, 7_856;
        sha2_192s_sha512: "sha2-192s-sha512.rsp", SLHDSA_SHA2_192sParams, SHA512, 48, 96, 16_224;
        sha2_256s_sha512: "sha2-256s-sha512.rsp", SLHDSA_SHA2_256sParams, SHA512, 64, 128, 29_792;
        shake_128s_shake128: "shake-128s-shake128.rsp", SLHDSA_SHAKE_128sParams, SHAKE128, 32, 64, 7_856;
        shake_192s_shake256: "shake-192s-shake256.rsp", SLHDSA_SHAKE_192sParams, SHAKE256, 48, 96, 16_224;
        shake_256s_shake256: "shake-256s-shake256.rsp", SLHDSA_SHAKE_256sParams, SHAKE256, 64, 128, 29_792;
    }
    rsp_pre_hash! { true;
        sha2_128f_sha256: "sha2-128f-sha256.rsp", SLHDSA_SHA2_128fParams, SHA256, 32, 64, 17_088;
        sha2_192f_sha512: "sha2-192f-sha512.rsp", SLHDSA_SHA2_192fParams, SHA512, 48, 96, 35_664;
        sha2_256f_sha512: "sha2-256f-sha512.rsp", SLHDSA_SHA2_256fParams, SHA512, 64, 128, 49_856;
        shake_128f_shake128: "shake-128f-shake128.rsp", SLHDSA_SHAKE_128fParams, SHAKE128, 32, 64, 17_088;
        shake_192f_shake256: "shake-192f-shake256.rsp", SLHDSA_SHAKE_192fParams, SHAKE256, 48, 96, 35_664;
        shake_256f_shake256: "shake-256f-shake256.rsp", SLHDSA_SHAKE_256fParams, SHAKE256, 64, 128, 49_856;
    }
}

mod rsp_small_sets_resigned {
    use super::*;
    rsp_pure! { true;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_128s: "sha2-128s.rsp", SLHDSA_SHA2_128sParams, 32, 64, 7_856;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_192s: "sha2-192s.rsp", SLHDSA_SHA2_192sParams, 48, 96, 16_224;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_256s: "sha2-256s.rsp", SLHDSA_SHA2_256sParams, 64, 128, 29_792;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_128s: "shake-128s.rsp", SLHDSA_SHAKE_128sParams, 32, 64, 7_856;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_192s: "shake-192s.rsp", SLHDSA_SHAKE_192sParams, 48, 96, 16_224;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_256s: "shake-256s.rsp", SLHDSA_SHAKE_256sParams, 64, 128, 29_792;
    }
    rsp_pre_hash! { true;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_128s_sha256: "sha2-128s-sha256.rsp", SLHDSA_SHA2_128sParams, SHA256, 32, 64, 7_856;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_192s_sha512: "sha2-192s-sha512.rsp", SLHDSA_SHA2_192sParams, SHA512, 48, 96, 16_224;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_256s_sha512: "sha2-256s-sha512.rsp", SLHDSA_SHA2_256sParams, SHA512, 64, 128, 29_792;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_128s_shake128: "shake-128s-shake128.rsp", SLHDSA_SHAKE_128sParams, SHAKE128, 32, 64, 7_856;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_192s_shake256: "shake-192s-shake256.rsp", SLHDSA_SHAKE_192sParams, SHAKE256, 48, 96, 16_224;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_256s_shake256: "shake-256s-shake256.rsp", SLHDSA_SHAKE_256sParams, SHAKE256, 64, 128, 29_792;
    }
}
