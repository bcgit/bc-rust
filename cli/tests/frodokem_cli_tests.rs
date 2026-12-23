//! Tests for the `frodokem*` and `efrodokem*` subcommands, driving the built `bc-rust` binary as
//! a subprocess: decapsulation and the public key against the first case of each set's `.rsp`
//! file in bc-test-data (`pqc/crypto/frodo/`), key generation from a seed and both directions of
//! encapsulation cross-checked with `bouncycastle::pqc::frodokem`, `keygen-from-seed`'s hex input
//! and `check-consistency` on every set, and the refusals of a seed of the wrong length and of a
//! public key from another pair. The rest of the commands' behaviour is in `test_frodokem.sh`.

mod common;
use common::{run, run_ok};

use bouncycastle::core::hex;
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle::core::traits::{KeyPairFromSeed, PrivateKey, PublicKey, RNG};
use bouncycastle::pqc::frodokem::{
    CiphertextLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams,
    FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey, FrodoKEMPublicKey,
    KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams,
    eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle::rng::HashDRBG_SHA512;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data_root;
use std::fs;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Each set's subcommand and `.rsp` file.
const SETS: [(&str, &str); 8] = [
    ("frodokem976-shake", "frodokem976shake.rsp"),
    ("frodokem976-aes", "frodokem976aes.rsp"),
    ("frodokem1344-shake", "frodokem1344shake.rsp"),
    ("frodokem1344-aes", "frodokem1344aes.rsp"),
    ("efrodokem976-shake", "efrodokem976shake.rsp"),
    ("efrodokem976-aes", "efrodokem976aes.rsp"),
    ("efrodokem1344-shake", "efrodokem1344shake.rsp"),
    ("efrodokem1344-aes", "efrodokem1344aes.rsp"),
];

/// Each set's subcommand and seed length, 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 (Section 8.1, step 1).
const SEED_LENS: [(&str, usize); 8] = [
    ("frodokem976-shake", 88),
    ("frodokem976-aes", 88),
    ("frodokem1344-shake", 112),
    ("frodokem1344-aes", 112),
    ("efrodokem976-shake", 64),
    ("efrodokem976-aes", 64),
    ("efrodokem1344-shake", 80),
    ("efrodokem1344-aes", 80),
];

/// A refusal is exit status 255 with an `Error:` line, never a panic: stricter than
/// `common::run_err`, which asks only for a failure.
fn run_refused(args: &[&str], stdin_bytes: &[u8]) -> String {
    let out = run(args, stdin_bytes);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(255), "{args:?}: {err}");
    assert!(err.starts_with("Error: "), "{args:?}: {err}");
    assert!(!err.contains("panicked"), "{args:?}: {err}");
    err
}

/// A fresh scratch directory under the system temp directory.
fn scratch_dir() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "bc-rust-frodokem-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// Writes `bytes` to `dir/name` and returns the path. `common` has no file helpers: the block
/// cipher commands it serves read stdin only.
fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write scratch file");
    path.to_str().expect("utf-8 path").to_string()
}

/// The hex field `name` of the first case (`count = 0`) of an `.rsp` file.
fn rsp_field(rsp: &str, name: &str) -> Vec<u8> {
    let prefix = format!("{name} = ");
    let value = rsp
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no `{name}` in the .rsp file"));
    hex::decode(value.trim()).expect("hex field")
}

/// The first case of each set's `.rsp` file: `pk-from-sk` gives its pk, and `decaps` its ss
/// from its sk and ct, with the ct on stdin and from `--ctfile`, raw and as hex.
#[test]
fn pk_and_decaps_match_bc_test_data() {
    let data = bc_test_data_root();
    let dir = scratch_dir();
    for (cmd, file) in SETS {
        let rsp = fs::read_to_string(data.join("pqc/crypto/frodo").join(file))
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        let (pk, sk, ct, ss) = (
            rsp_field(&rsp, "pk"),
            rsp_field(&rsp, "sk"),
            rsp_field(&rsp, "ct"),
            rsp_field(&rsp, "ss"),
        );
        let skfile = write_file(&dir, "sk", &sk);
        let ctfile = write_file(&dir, "ct", &ct);

        assert_eq!(run_ok(&[cmd, "pk-from-sk", "--skfile", &skfile], b""), pk, "{cmd} pk");
        assert_eq!(run_ok(&[cmd, "decaps", "--skfile", &skfile], &ct), ss, "{cmd} ss, ct on stdin");
        assert_eq!(
            run_ok(&[cmd, "decaps", "--skfile", &skfile, "--ctfile", &ctfile], b""),
            ss,
            "{cmd} ss, ct from --ctfile"
        );
        let skhex = write_file(&dir, "sk.hex", hex::encode(&sk).as_bytes());
        let got = run_ok(
            &["--hex-input", cmd, "decaps", "--skfile", &skhex, "-x"],
            hex::encode(&ct).as_bytes(),
        );
        assert_eq!(String::from_utf8(got).unwrap().trim_end(), hex::encode(&ss), "{cmd} hex");
    }
    fs::remove_dir_all(&dir).ok();
}

/// For one set: `keygen-from-seed` gives the library's key from the same seed; the library
/// decapsulates the CLI's ciphertext to the CLI's secret, and the CLI the library's.
fn cross_check<
    P: FrodoKEMParams
        + PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<SEED_LEN>,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
    const SEED_LEN: usize,
>(
    _set: PhantomData<P>,
    cmd: &str,
) {
    let dir = scratch_dir();
    let seed = KeyMaterial::<SEED_LEN>::from_rng_as_type(
        &mut HashDRBG_SHA512::new_from_os(),
        SEED_LEN,
        KeyType::Seed,
    )
    .unwrap();
    let (pk, sk): (FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>) =
        FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap();

    let cli_sk = run_ok(&[cmd, "keygen-from-seed"], seed.ref_to_bytes());
    assert_eq!(cli_sk, sk.encode(), "{cmd}: keygen-from-seed");
    let skfile = write_file(&dir, "sk", &cli_sk);
    let pkfile = write_file(&dir, "pk", &pk.encode());

    // The CLI encapsulates; the library decapsulates.
    let ctfile = dir.join("ct").to_str().unwrap().to_string();
    let cli_ss = run_ok(&[cmd, "encaps", "--pkfile", &pkfile, "--ctfile", &ctfile], b"");
    let ct: [u8; CT_LEN] = fs::read(&ctfile).unwrap().try_into().expect("ct length");
    let lib_ss: KeyMaterial<SS_LEN> = sk.decaps(&ct, ()).unwrap();
    assert_eq!(cli_ss, lib_ss.ref_to_bytes(), "{cmd}: the library decapsulates the CLI's ct");

    // The library encapsulates; the CLI decapsulates.
    let (ct, lib_ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        pk.encaps(&mut HashDRBG_SHA512::new_from_os(), ()).unwrap();
    let cli_ss = run_ok(&[cmd, "decaps", "--skfile", &skfile], &ct);
    assert_eq!(cli_ss, lib_ss.ref_to_bytes(), "{cmd}: the CLI decapsulates the library's ct");

    // A ciphertext one byte short or long is refused before the key is read.
    let err = run_refused(&[cmd, "decaps", "--skfile", &skfile], &ct[..CT_LEN - 1]);
    assert!(err.contains(&format!("the ciphertext is {} bytes", CT_LEN - 1)), "{cmd}: {err}");
    let mut long = ct.to_vec();
    long.push(0);
    let err = run_refused(&[cmd, "decaps", "--skfile", &skfile], &long);
    assert!(err.contains(&format!("ciphertext is {CT_LEN}")), "{cmd}: {err}");

    // A public key, private key or seed one byte short is refused.
    let short_pk = write_file(&dir, "short-pk", &pk.encode()[..PK_LEN - 1]);
    let err = run_refused(&[cmd, "encaps", "--pkfile", &short_pk], b"");
    assert!(err.contains("public key"), "{cmd}: {err}");
    let short_sk = write_file(&dir, "short-sk", &cli_sk[..SK_LEN - 1]);
    let err = run_refused(&[cmd, "decaps", "--skfile", &short_sk], &ct);
    assert!(err.contains("private key or seed"), "{cmd}: {err}");
    let err = run_refused(&[cmd, "keygen-from-seed"], &seed.ref_to_bytes()[..SEED_LEN - 1]);
    assert!(err.contains(&format!("the seed must be {SEED_LEN} bytes")), "{cmd}: {err}");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn frodokem976_shake_matches_the_library() {
    cross_check(PhantomData::<FrodoKEM976SHAKEParams>, "frodokem976-shake");
}

#[test]
fn frodokem976_aes_matches_the_library() {
    cross_check(PhantomData::<FrodoKEM976AESParams>, "frodokem976-aes");
}

#[test]
fn frodokem1344_shake_matches_the_library() {
    cross_check(PhantomData::<FrodoKEM1344SHAKEParams>, "frodokem1344-shake");
}

#[test]
fn frodokem1344_aes_matches_the_library() {
    cross_check(PhantomData::<FrodoKEM1344AESParams>, "frodokem1344-aes");
}

#[test]
fn efrodokem976_shake_matches_the_library() {
    cross_check(PhantomData::<eFrodoKEM976SHAKEParams>, "efrodokem976-shake");
}

#[test]
fn efrodokem976_aes_matches_the_library() {
    cross_check(PhantomData::<eFrodoKEM976AESParams>, "efrodokem976-aes");
}

#[test]
fn efrodokem1344_shake_matches_the_library() {
    cross_check(PhantomData::<eFrodoKEM1344SHAKEParams>, "efrodokem1344-shake");
}

#[test]
fn efrodokem1344_aes_matches_the_library() {
    cross_check(PhantomData::<eFrodoKEM1344AESParams>, "efrodokem1344-aes");
}

/// `keygen-from-seed` gives the same key from a seed given raw and as hex, and refuses a seed
/// one byte short or one byte long, on every set.
#[test]
fn keygen_from_seed_reads_hex_and_refuses_a_wrong_length() {
    let mut rng = HashDRBG_SHA512::new_from_os();
    for (cmd, seed_len) in SEED_LENS {
        let mut seed = vec![0u8; seed_len + 1];
        rng.next_bytes_out(&mut seed).unwrap();
        // The byte too many is not a newline: one trailing newline is tolerated (below).
        seed[seed_len] = 0xA5;
        let seed_hex = hex::encode(&seed[..seed_len]);

        let raw = run_ok(&[cmd, "keygen-from-seed"], &seed[..seed_len]);
        let from_hex = run_ok(&["--hex-input", cmd, "keygen-from-seed"], seed_hex.as_bytes());
        assert_eq!(raw, from_hex, "{cmd}: the same seed, raw and as hex");
        assert_eq!(raw, run_ok(&[cmd, "keygen-from-seed"], &seed[..seed_len]), "{cmd}: repeat");
        let with_newline = [&seed[..seed_len], b"\n"].concat();
        assert_eq!(raw, run_ok(&[cmd, "keygen-from-seed"], &with_newline), "{cmd}: a newline");

        for wrong in [seed_len - 1, seed_len + 1] {
            let err = run_refused(&[cmd, "keygen-from-seed"], &seed[..wrong]);
            assert!(
                err.contains(&format!("the seed must be {seed_len} bytes"))
                    && err.contains(&format!("got {wrong} bytes")),
                "{cmd}: {err}"
            );
        }
    }
}

/// `check-consistency` accepts a private key with its own public key and refuses it with the
/// public key of another pair, on every set.
#[test]
fn check_consistency_accepts_a_pair_and_refuses_another_public_key() {
    let dir = scratch_dir();
    for (cmd, _) in SETS {
        let sk = run_ok(&[cmd, "keygen"], b"");
        let skfile = write_file(&dir, "sk", &sk);
        let pkfile =
            write_file(&dir, "pk", &run_ok(&[cmd, "pk-from-sk", "--skfile", &skfile], b""));
        let out =
            run_ok(&[cmd, "check-consistency", "--skfile", &skfile, "--pkfile", &pkfile], b"");
        assert_eq!(String::from_utf8_lossy(&out).trim_end(), "SUCCESS: pk and sk match.", "{cmd}");

        let other = write_file(&dir, "other-sk", &run_ok(&[cmd, "keygen"], b""));
        let other_pk = run_ok(&[cmd, "pk-from-sk", "--skfile", &other], b"");
        let other_pkfile = write_file(&dir, "other-pk", &other_pk);
        let err = run_refused(
            &[cmd, "check-consistency", "--skfile", &skfile, "--pkfile", &other_pkfile],
            b"",
        );
        assert!(err.contains("do not match"), "{cmd}: {err}");
    }
    fs::remove_dir_all(&dir).ok();
}
