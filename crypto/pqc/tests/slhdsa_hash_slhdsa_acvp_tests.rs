//! NIST ACVP known-answer tests for HashSLH-DSA: `acvp/SLH-DSA-sigGen-preHash.txt` and
//! `acvp/SLH-DSA-sigVer-preHash.txt`, which pair twelve hashes with four parameter sets and carry a
//! context, so they test FIPS 205, Algorithms 23 and 25.
//!
//! Every record runs through `hazmat::AnyStrength<H>`. A pairing Section 10.2 allows (a hash of at
//! least 8𝑛 bits of collision and second-preimage strength) also runs with the bare hash; one it
//! rules out is checked to be refused. Each sigGen record is signed once, by the one-shot over the
//! digest, the one-shot over the message or the streaming signer in turn (the framework suites
//! show the three agree), and verified all three ways.
//!
//! The sigGen records of the two small (`s`) sets are in tests marked `#[ignore]`: a small set's
//! signature is some three million hash calls and CI runs this file unoptimised. The two fast sets
//! cover the twelve hashes by default.
//!
//! ```text
//! cargo test --profile mutants -p bouncycastle-pqc --test slhdsa_hash_slhdsa_acvp_tests -- --ignored
//! ```
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), which must
//! be cloned alongside this repo at "../bc-test-data", under `pqc/crypto/slhdsa/acvp/`. If it is
//! not present the tests print a warning and pass vacuously.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::signature_key::{
    DeterministicPreHashSigningKey, DeterministicSigningKey, OneShotVerifyingKey, PreHash,
    PreHashAlgorithm, PreHashSigningKey, PreHashVerifyingKey, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};
use bouncycastle_core::traits::{
    CollisionResistantHash, HashOneShot, KeyPairGenerator, PrivateKey, PublicKey, SignatureSigner,
    SignatureVerifier,
};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256};
use bouncycastle_pqc::slhdsa::hazmat::AnyStrength;
use bouncycastle_pqc::slhdsa::*;
use std::collections::BTreeMap;

const TEST_DATA_DIR: &str = "pqc/crypto/slhdsa/acvp";

/// The hashes below 8𝑛 bits of collision and second-preimage strength for 𝑛 = 16 and 24: the
/// 224-bit digests are 112-bit, and the 256-bit ones (SHAKE128 at its 256-bit length included)
/// 128-bit (SP 800-107r1 Table 1, FIPS 202 Table 4). Written out here rather than read from the
/// hashes' `MAX_SECURITY_STRENGTH`, so that the refusals are checked against an independent list.
const WEAK_FOR_128: [&str; 3] = ["SHA2-224", "SHA2-512/224", "SHA3-224"];
const WEAK_FOR_192: [&str; 7] =
    ["SHA2-224", "SHA2-512/224", "SHA3-224", "SHA2-256", "SHA2-512/256", "SHA3-256", "SHAKE-128"];

/// One `key = value` record of a vector file.
struct Record(BTreeMap<String, String>);

impl Record {
    fn str(&self, field: &str) -> &str {
        self.0.get(field).unwrap_or_else(|| panic!("a record has no {field}: {:?}", self.0.keys()))
    }

    fn hex(&self, field: &str) -> Vec<u8> {
        hex::decode(self.str(field))
            .unwrap_or_else(|_| panic!("tcId {}: bad hex in {field}", self.str("tcId")))
    }

    fn flag(&self, field: &str) -> bool {
        self.str(field).parse().unwrap_or_else(|_| panic!("tcId {}: {field}", self.str("tcId")))
    }

    fn id(&self) -> String {
        format!(
            "tcId {} ({} with {})",
            self.str("tcId"),
            self.str("parameterSet"),
            self.str("hashAlg")
        )
    }

    fn is_weak(&self) -> bool {
        let hash = self.str("hashAlg");
        // Only 128- and 192-bit sets occur in these files.
        if self.str("parameterSet").contains("-192") {
            WEAK_FOR_192.contains(&hash)
        } else {
            WEAK_FOR_128.contains(&hash)
        }
    }
}

/// Records are separated by blank lines; `#` starts a comment. A value may be empty (`context`).
fn parse(contents: &str) -> Vec<Record> {
    let mut records = Vec::new();
    let mut fields = BTreeMap::new();
    for line in contents.lines().chain([""]) {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !fields.is_empty() {
                records.push(Record(core::mem::take(&mut fields)));
            }
            continue;
        }
        let (tag, value) = line.split_once('=').unwrap_or_else(|| panic!("not a field: {line}"));
        let repeated = fields.insert(tag.trim().to_string(), value.trim().to_string());
        assert!(repeated.is_none(), "{tag} occurs twice in one record");
    }
    records
}

/// How many records ran through the wrapper, with the bare hash, and were refused with it.
#[derive(Default, Debug, PartialEq)]
struct Tally {
    wrapped: usize,
    bare: usize,
    refused: usize,
}

/// Verifies `sig` over the record's message three ways, each expecting `expected`.
fn verify_as<A, PK, const SIG_LEN: usize>(
    rec: &Record,
    pk: &PK,
    sig: &[u8],
    expected: Result<(), SignatureError>,
) where
    A: PreHashAlgorithm + for<'c> SignatureAlgorithm<Context<'c> = &'c [u8]>,
    PK: PreHashVerifyingKey<A, SIG_LEN> + VerifyingKey<A, SIG_LEN>,
{
    let (msg, ctx) = (rec.hex("message"), rec.hex("context"));
    let ctx = ctx.as_slice();
    assert_eq!(pk.verify_ph(&A::Hash::hash(&msg), ctx, sig), expected, "{}: verify_ph", rec.id());
    assert_eq!(pk.verify(&msg, ctx, sig), expected, "{}: verify", rec.id());
    let mut verifier = pk.create_verifier(ctx).unwrap();
    verifier.do_update(&msg);
    assert_eq!(verifier.do_verify_final(sig), expected, "{}: streaming verify", rec.id());
}

/// Signs the record's message one of three ways, by its tcId, and checks the signature.
fn sign_as<A, SK, const SIG_LEN: usize>(rec: &Record, sk: &SK)
where
    A: PreHashAlgorithm + for<'c> SignatureAlgorithm<Context<'c> = &'c [u8]>,
    A::Hash: CollisionResistantHash,
    SK: PreHashSigningKey<A, SIG_LEN>
        + DeterministicPreHashSigningKey<A, SIG_LEN>
        + SigningKey<A, SIG_LEN>
        + DeterministicSigningKey<A, SIG_LEN>,
{
    let (msg, ctx, expected) = (rec.hex("message"), rec.hex("context"), rec.hex("signature"));
    let ctx = ctx.as_slice();
    let ph = A::Hash::hash(&msg);
    let way = rec.str("tcId").parse::<usize>().unwrap() % 3;
    let sig = if rec.flag("deterministic") {
        match way {
            0 => sk.sign_ph_deterministic(&ph, ctx).unwrap(),
            1 => sk.sign_deterministic(&msg, ctx).unwrap(),
            _ => {
                let mut signer = sk.create_signer_deterministic(ctx).unwrap();
                signer.do_update(&msg);
                signer.do_final().unwrap()
            }
        }
    } else {
        // The hedged variant draws 𝑎𝑑𝑑𝑟𝑛𝑑, 𝑛 bytes, from the RNG: the record's.
        let mut rng = FixedSeedRNG::new(rec.hex("additionalRandomness"));
        match way {
            0 => sk.sign_ph(&ph, ctx, &mut rng).unwrap(),
            1 => sk.sign(&msg, ctx, &mut rng).unwrap(),
            _ => {
                let mut signer = sk.create_signer(ctx, &mut rng).unwrap();
                signer.do_update(&msg);
                signer.do_final().unwrap()
            }
        }
    };
    assert_eq!(sig.as_slice(), expected, "sigGen {}: way {way}", rec.id());
}

/// The key over the bare hash refuses at each signing entry point.
fn sign_is_refused<A, SK, const SIG_LEN: usize>(rec: &Record, sk: &SK)
where
    A: PreHashAlgorithm + for<'c> SignatureAlgorithm<Context<'c> = &'c [u8]>,
    A::Hash: CollisionResistantHash,
    SK: PreHashSigningKey<A, SIG_LEN>
        + DeterministicPreHashSigningKey<A, SIG_LEN>
        + SigningKey<A, SIG_LEN>
        + DeterministicSigningKey<A, SIG_LEN>,
{
    let msg = rec.hex("message");
    let ph = A::Hash::hash(&msg);
    let mut rng = FixedSeedRNG::new([0u8; 32]);
    let too_weak = Err(SignatureError::PreHashTooWeak);
    assert_eq!(sk.sign_ph_deterministic(&ph, &[]), too_weak, "sigGen {}", rec.id());
    assert_eq!(sk.sign_ph(&ph, &[], &mut rng), too_weak, "sigGen {}", rec.id());
    assert_eq!(sk.sign_deterministic(&msg, &[]), too_weak, "sigGen {}", rec.id());
    assert_eq!(sk.sign(&msg, &[], &mut rng), too_weak, "sigGen {}", rec.id());
    assert!(matches!(sk.create_signer_deterministic(&[]), Err(SignatureError::PreHashTooWeak)));
    assert!(matches!(sk.create_signer(&[], &mut rng), Err(SignatureError::PreHashTooWeak)));
}

fn verify_is_refused<A, PK, const SIG_LEN: usize>(rec: &Record, pk: &PK)
where
    A: PreHashAlgorithm + for<'c> SignatureAlgorithm<Context<'c> = &'c [u8]>,
    PK: PreHashVerifyingKey<A, SIG_LEN> + VerifyingKey<A, SIG_LEN>,
{
    let (msg, sig) = (rec.hex("message"), rec.hex("signature"));
    let too_weak = Err(SignatureError::PreHashTooWeak);
    assert_eq!(pk.verify_ph(&A::Hash::hash(&msg), &[], &sig), too_weak, "{}", rec.id());
    assert_eq!(pk.verify(&msg, &[], &sig), too_weak, "{}", rec.id());
    assert!(matches!(pk.create_verifier(&[]), Err(SignatureError::PreHashTooWeak)));
}

/* sigGen */

fn sig_gen_with<P, H, const SIG_LEN: usize>(
    rec: &Record,
    pk: &SLHDSAPublicKey<P>,
    sk: &SLHDSAPrivateKey<P>,
    tally: &mut Tally,
) where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    sign_as(rec, &sk.as_prehash::<AnyStrength<H>>());
    let sig = rec.hex("signature");
    verify_as(rec, &pk.as_prehash::<AnyStrength<H>>(), &sig, Ok(()));
    tally.wrapped += 1;
    if rec.is_weak() {
        sign_is_refused(rec, &sk.as_prehash::<H>());
        verify_is_refused(rec, &pk.as_prehash::<H>());
        tally.refused += 1;
    } else {
        // The bare hash gives the same signature; verifying it is the cheap way to show that.
        verify_as(rec, &pk.as_prehash::<H>(), &sig, Ok(()));
        tally.bare += 1;
    }
}

fn sig_gen<P, const SK_LEN: usize, const SIG_LEN: usize>(rec: &Record, tally: &mut Tally)
where
    P: PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    let sk = SLHDSAPrivateKey::<P>::from_bytes(&rec.hex("sk")).unwrap();
    let pk = sk.pub_key().unwrap();
    match rec.str("hashAlg") {
        "SHA2-224" => sig_gen_with::<P, SHA224, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA2-256" => sig_gen_with::<P, SHA256, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA2-384" => sig_gen_with::<P, SHA384, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA2-512" => sig_gen_with::<P, SHA512, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA2-512/224" => sig_gen_with::<P, SHA512_224, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA2-512/256" => sig_gen_with::<P, SHA512_256, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA3-224" => sig_gen_with::<P, SHA3_224, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA3-256" => sig_gen_with::<P, SHA3_256, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA3-384" => sig_gen_with::<P, SHA3_384, SIG_LEN>(rec, &pk, &sk, tally),
        "SHA3-512" => sig_gen_with::<P, SHA3_512, SIG_LEN>(rec, &pk, &sk, tally),
        "SHAKE-128" => sig_gen_with::<P, SHAKE128, SIG_LEN>(rec, &pk, &sk, tally),
        "SHAKE-256" => sig_gen_with::<P, SHAKE256, SIG_LEN>(rec, &pk, &sk, tally),
        other => panic!("sigGen {}: unknown hashAlg {other}", rec.id()),
    }
}

/* sigVer */

fn sig_ver_with<P, H, const SIG_LEN: usize>(
    rec: &Record,
    pk: &SLHDSAPublicKey<P>,
    tally: &mut Tally,
) where
    P: SignatureLen<SIG_LEN>,
    H: PreHash,
{
    let expected = if rec.flag("testPassed") {
        Ok(())
    } else {
        Err(SignatureError::SignatureVerificationFailed)
    };
    let sig = rec.hex("signature");
    // A signature of the wrong length is refused as a LengthError rather than a failed check.
    let expected =
        if sig.len() == SIG_LEN { expected } else { Err(SignatureError::LengthError("")) };
    let check = |got: Result<(), SignatureError>, how: &str| match (&got, &expected) {
        (Err(SignatureError::LengthError(_)), Err(SignatureError::LengthError(_))) => {}
        _ => assert_eq!(got, expected, "sigVer {}: {how}", rec.id()),
    };
    let (msg, ctx) = (rec.hex("message"), rec.hex("context"));
    let ctx = ctx.as_slice();
    let wrapped = pk.as_prehash::<AnyStrength<H>>();
    check(wrapped.verify_ph(&H::hash(&msg), ctx, &sig), "verify_ph");
    check(wrapped.verify(&msg, ctx, &sig), "verify");
    tally.wrapped += 1;
    if rec.is_weak() {
        verify_is_refused(rec, &pk.as_prehash::<H>());
        tally.refused += 1;
    } else {
        check(pk.as_prehash::<H>().verify(&msg, ctx, &sig), "bare verify");
        tally.bare += 1;
    }
}

fn sig_ver<P, const PK_LEN: usize, const SIG_LEN: usize>(rec: &Record, tally: &mut Tally)
where
    P: PublicKeyLen<PK_LEN> + SignatureLen<SIG_LEN>,
{
    let pk = SLHDSAPublicKey::<P>::from_bytes(&rec.hex("pk")).unwrap();
    match rec.str("hashAlg") {
        "SHA2-224" => sig_ver_with::<P, SHA224, SIG_LEN>(rec, &pk, tally),
        "SHA2-256" => sig_ver_with::<P, SHA256, SIG_LEN>(rec, &pk, tally),
        "SHA2-384" => sig_ver_with::<P, SHA384, SIG_LEN>(rec, &pk, tally),
        "SHA2-512" => sig_ver_with::<P, SHA512, SIG_LEN>(rec, &pk, tally),
        "SHA2-512/224" => sig_ver_with::<P, SHA512_224, SIG_LEN>(rec, &pk, tally),
        "SHA2-512/256" => sig_ver_with::<P, SHA512_256, SIG_LEN>(rec, &pk, tally),
        "SHA3-224" => sig_ver_with::<P, SHA3_224, SIG_LEN>(rec, &pk, tally),
        "SHA3-256" => sig_ver_with::<P, SHA3_256, SIG_LEN>(rec, &pk, tally),
        "SHA3-384" => sig_ver_with::<P, SHA3_384, SIG_LEN>(rec, &pk, tally),
        "SHA3-512" => sig_ver_with::<P, SHA3_512, SIG_LEN>(rec, &pk, tally),
        "SHAKE-128" => sig_ver_with::<P, SHAKE128, SIG_LEN>(rec, &pk, tally),
        "SHAKE-256" => sig_ver_with::<P, SHAKE256, SIG_LEN>(rec, &pk, tally),
        other => panic!("sigVer {}: unknown hashAlg {other}", rec.id()),
    }
}

/// Runs `run` over the records of `file` for `parameter_set`, checking the count and the tally.
fn run_file(file: &str, parameter_set: &str, count: usize, run: fn(&Record, &mut Tally)) {
    let Some(contents) = bc_test_data(TEST_DATA_DIR, file) else { return };
    let records: Vec<Record> =
        parse(&contents).into_iter().filter(|r| r.str("parameterSet") == parameter_set).collect();
    assert_eq!(records.len(), count, "{file}, {parameter_set}: record count");
    let weak = records.iter().filter(|r| r.is_weak()).count();
    let mut tally = Tally::default();
    for rec in &records {
        run(rec, &mut tally);
    }
    assert_eq!(tally, Tally { wrapped: count, bare: count - weak, refused: weak }, "{file}");
}

/// One test per file and parameter set, so that the sets run in parallel. The two files share
/// SHA2-128f and SHAKE-128f, and each has two sets the other lacks.
#[allow(non_snake_case)]
mod sigGen_preHash {
    use super::*;
    macro_rules! tests {
        ($($(#[$attr:meta])* $set:ident: $name:literal, $P:ty, $sk:literal, $sig:literal, $count:literal;)*) => {$(
            #[test]
            $(#[$attr])*
            fn $set() {
                run_file("SLH-DSA-sigGen-preHash.txt", $name, $count, sig_gen::<$P, $sk, $sig>);
            }
        )*};
    }
    tests! {
        sha2_128f: "SLH-DSA-SHA2-128f", SLHDSA_SHA2_128fParams, 64, 17_088, 24;
        shake_128f: "SLH-DSA-SHAKE-128f", SLHDSA_SHAKE_128fParams, 64, 17_088, 24;
        #[ignore = "slow unoptimised; see the file's header"]
        shake_128s: "SLH-DSA-SHAKE-128s", SLHDSA_SHAKE_128sParams, 64, 7_856, 12;
        #[ignore = "slow unoptimised; see the file's header"]
        sha2_192s: "SLH-DSA-SHA2-192s", SLHDSA_SHA2_192sParams, 96, 16_224, 12;
    }
}

#[allow(non_snake_case)]
mod sigVer_preHash {
    use super::*;
    macro_rules! tests {
        ($($set:ident: $name:literal, $P:ty, $pk:literal, $sig:literal, $count:literal;)*) => {$(
            #[test]
            fn $set() {
                run_file("SLH-DSA-sigVer-preHash.txt", $name, $count, sig_ver::<$P, $pk, $sig>);
            }
        )*};
    }
    tests! {
        sha2_128f: "SLH-DSA-SHA2-128f", SLHDSA_SHA2_128fParams, 32, 17_088, 14;
        sha2_128s: "SLH-DSA-SHA2-128s", SLHDSA_SHA2_128sParams, 32, 7_856, 14;
        shake_128f: "SLH-DSA-SHAKE-128f", SLHDSA_SHAKE_128fParams, 32, 17_088, 14;
        shake_192s: "SLH-DSA-SHAKE-192s", SLHDSA_SHAKE_192sParams, 48, 16_224, 14;
    }
}
