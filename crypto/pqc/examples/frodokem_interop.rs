//! FrodoKEM interoperation with bc-java on fresh randomness, both forms, all eight parameter
//! sets: this example is bc-rust's half; `tests/bc_java/FrodoInterop.java` is bc-java's. They
//! exchange text files, one line per key pair, all values in hex.
//!
//! Every random draw comes from the NIST PQC AES-256 CTR DRBG seeded with 48 bytes from the OS
//! RNG, and the seed is written beside the result, so any line reproduces in either language.
//!
//! The Java half is compiled from a bc-java checkout, which has the DRBG among its test sources
//! (the file's header says which), into a directory `<out>`. Then, from the repository root,
//! direction A (bc-rust's keys) and direction B (bc-java's keys), each ending in a
//! `TOTAL pass=400 fail=0` line for 50 keys per set:
//!
//! ```text
//! javac -d <out> -sourcepath <bc-java>/core/src/main/java:<bc-java>/core/src/test/java crypto/pqc/tests/bc_java/FrodoInterop.java
//! cargo run --release -p bouncycastle-pqc --example frodokem_interop -- rust-keygen  A_rust_keys.txt 50
//! java -cp <out> FrodoInterop encaps A_rust_keys.txt A_java_encaps.txt
//! cargo run --release -p bouncycastle-pqc --example frodokem_interop -- rust-check-a A_rust_keys.txt A_java_encaps.txt A_results.txt
//! java -cp <out> FrodoInterop keygen B_java_keys.txt 50
//! cargo run --release -p bouncycastle-pqc --example frodokem_interop -- rust-encaps-b B_java_keys.txt B_rust_encaps.txt
//! java -cp <out> FrodoInterop check B_java_keys.txt B_rust_encaps.txt B_results.txt
//! ```
//!
//! * `rust-keygen OUT N`: N key pairs per set from fresh seeds, "set i seed pk sk". The standard
//!   key gives `sk`; the low-memory seed key made from the same draw must give the same `pk` and
//!   full `sk`, or the example stops.
//! * `rust-check-a KEYS JAVA OUT`: for each of bc-java's encapsulations to those keys, both forms
//!   decapsulate the ciphertext and the tampered ciphertext, and must give bc-java's secrets.
//! * `rust-encaps-b KEYS OUT`: for each of bc-java's key pairs, both forms encapsulate (each from a
//!   fresh logged seed), and both decapsulate a tampered copy of the standard form's ciphertext
//!   (the standard key decoded from bc-java's `sk`, the seed key rebuilt from bc-java's keygen
//!   seed): "set i seed_std ct_std ss_std seed_low ct_low ss_low tampered_ct tss_std tss_low".

#[path = "../tests/common/mod.rs"]
mod common;

use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey, RNGExt};
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
use bouncycastle_rng::DefaultRNG;
use common::NistKatDrbg;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};

const NAMES: [&str; 8] = [
    "frodokem976shake", "frodokem1344shake", "efrodokem976shake", "efrodokem1344shake",
    "frodokem976aes", "frodokem1344aes", "efrodokem976aes", "efrodokem1344aes",
];

fn os_seed() -> [u8; 48] {
    let mut seed = [0u8; 48];
    DefaultRNG::default().next_bytes_exact_out(&mut seed).expect("OS-seeded DRBG");
    seed
}

/// The tampering bc-java's side applies: flip bit (seed[4] & 7) of byte (seed[0..4] as a
/// big-endian unsigned integer) modulo the ciphertext's length.
fn tamper<const CT_LEN: usize>(ct: &[u8; CT_LEN], seed: &[u8; 48]) -> [u8; CT_LEN] {
    let pos = u32::from_be_bytes([seed[0], seed[1], seed[2], seed[3]]) as usize % CT_LEN;
    let mut t = *ct;
    t[pos] ^= 1 << (seed[4] & 7);
    t
}

fn unhex<const N: usize>(field: &str) -> [u8; N] {
    hex::decode(field).expect("hex").try_into().expect("length")
}

/// Both forms' private keys from a keygen seed: the DRBG's first draw is 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧, as in
/// bc-java's `kem_keypair`.
fn keys_from_drbg_seed<P: KeyGenRandomnessLen<KG_LEN>, const KG_LEN: usize>(
    seed: &[u8; 48],
) -> (frodokem::FrodoKEMPrivateKey<P>, frodokem_lowmemory::FrodoKEMSeedPrivateKey<P>) {
    let mut randomness = [0u8; KG_LEN];
    NistKatDrbg::new(seed).random_bytes(&mut randomness);
    let km = common::seed(&randomness, P::MAX_SECURITY_STRENGTH);
    let (_, sk) = frodokem::FrodoKEMPrivateKey::<P>::from_seed(&km).expect("keygen");
    let (_, lsk) = frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_seed(&km).expect("keygen");
    (sk, lsk)
}

fn decaps_both<P, const CT_LEN: usize, const SS_LEN: usize>(
    sk: &frodokem::FrodoKEMPrivateKey<P>,
    lsk: &frodokem_lowmemory::FrodoKEMSeedPrivateKey<P>,
    ct: &[u8; CT_LEN],
) -> (Vec<u8>, Vec<u8>)
where
    P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    let a = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(sk, ct, ()).expect("decaps");
    let b = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(lsk, ct, ()).expect("decaps");
    (a.ref_to_bytes().to_vec(), b.ref_to_bytes().to_vec())
}

struct Set<P>(core::marker::PhantomData<P>);

impl<P> Set<P> {
    fn keygen<const PK: usize, const SK: usize, const KG: usize>(
        name: &str,
        n: usize,
        out: &mut String,
    ) where
        P: PublicKeyLen<PK> + PrivateKeyLen<SK> + KeyGenRandomnessLen<KG>,
    {
        for i in 0..n {
            let seed = os_seed();
            let (sk, lsk) = keys_from_drbg_seed::<P, KG>(&seed);
            let pk = sk.pk().expect("filled").encode();
            assert_eq!(lsk.pk().expect("filled").encode(), pk, "{name} {i}: forms' pk differ");
            let full: [u8; SK] = sk.encode();
            assert_eq!(lsk.encode_full_sk::<SK>(), full, "{name} {i}: forms' sk differ");
            writeln!(
                out,
                "{name} {i} {} {} {}",
                hex::encode(seed),
                hex::encode(pk),
                hex::encode(full)
            )
            .unwrap();
        }
    }

    fn check_a<const CT: usize, const SS: usize, const KG: usize>(
        key_line: &[&str],
        enc_line: &[&str],
        out: &mut String,
    ) -> bool
    where
        P: CiphertextLen<CT> + SharedSecretLen<SS> + KeyGenRandomnessLen<KG>,
    {
        let (sk, lsk) = keys_from_drbg_seed::<P, KG>(&unhex::<48>(key_line[2]));
        let ct = unhex::<CT>(enc_line[3]);
        let (s, l) = decaps_both::<P, CT, SS>(&sk, &lsk, &ct);
        let ss_ok = s == hex::decode(enc_line[4]).unwrap() && l == s;
        let tct = unhex::<CT>(enc_line[5]);
        let (ts, tl) = decaps_both::<P, CT, SS>(&sk, &lsk, &tct);
        let t_ok = ts == hex::decode(enc_line[6]).unwrap() && tl == ts;
        let ok = ss_ok && t_ok;
        writeln!(
            out,
            "{} {} {} ss_std_and_low_eq_java={ss_ok} tampered_std_and_low_eq_java={t_ok} java_encaps_seed={}",
            enc_line[0],
            enc_line[1],
            if ok { "PASS" } else { "FAIL" },
            enc_line[2]
        )
        .unwrap();
        ok
    }

    fn encaps_b<
        const PK: usize,
        const CT: usize,
        const SS: usize,
        const KG: usize,
        const ENC: usize,
    >(
        key_line: &[&str],
        out: &mut String,
    ) where
        P: PublicKeyLen<PK>
            + CiphertextLen<CT>
            + SharedSecretLen<SS>
            + KeyGenRandomnessLen<KG>
            + EncapsRandomnessLen<ENC>,
    {
        use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness as StdEncaps;
        use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness as LowEncaps;
        let pk_bytes = hex::decode(key_line[3]).unwrap();
        let pk = frodokem::FrodoKEMPublicKey::<P>::from_bytes(&pk_bytes).expect("pk");
        let lpk = frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&pk_bytes).expect("pk");
        let draw = |seed: &[u8; 48]| {
            let mut r = [0u8; ENC];
            NistKatDrbg::new(seed).random_bytes(&mut r);
            common::seed(&r, P::MAX_SECURITY_STRENGTH)
        };
        let seed_std = os_seed();
        let (ct_std, ss_std): ([u8; CT], KeyMaterial<SS>) =
            StdEncaps::encaps_with_randomness(&pk, &draw(&seed_std)).expect("encaps");
        let seed_low = os_seed();
        let (ct_low, ss_low): ([u8; CT], KeyMaterial<SS>) =
            LowEncaps::encaps_with_randomness(&lpk, &draw(&seed_low)).expect("encaps");
        // The tampered copy, decapsulated by the standard key decoded from bc-java's sk and by
        // the seed key rebuilt from bc-java's keygen seed.
        let tct = tamper(&ct_std, &seed_std);
        let mut sk = frodokem::FrodoKEMPrivateKey::<P>::zeroized();
        frodokem::FrodoKEMPrivateKey::from_bytes_out(&hex::decode(key_line[4]).unwrap(), &mut sk)
            .expect("java sk decodes");
        let (_, lsk) = keys_from_drbg_seed::<P, KG>(&unhex::<48>(key_line[2]));
        let (ts, tl) = decaps_both::<P, CT, SS>(&sk, &lsk, &tct);
        writeln!(
            out,
            "{} {} {} {} {} {} {} {} {} {} {}",
            key_line[0],
            key_line[1],
            hex::encode(seed_std),
            hex::encode(ct_std),
            hex::encode(ss_std.ref_to_bytes()),
            hex::encode(seed_low),
            hex::encode(ct_low),
            hex::encode(ss_low.ref_to_bytes()),
            hex::encode(tct),
            hex::encode(ts),
            hex::encode(tl)
        )
        .unwrap();
    }
}

/// Calls `$m` on the parameter set named `$name`, with the set's lengths.
macro_rules! dispatch {
    ($name:expr, $f:ident, ($($c:ident),*), $($arg:expr),*) => {
        match $name {
            "frodokem976shake" => dispatch!(@ FrodoKEM976SHAKEParams, $f, ($($c),*), $($arg),*),
            "frodokem1344shake" => dispatch!(@ FrodoKEM1344SHAKEParams, $f, ($($c),*), $($arg),*),
            "efrodokem976shake" => dispatch!(@ eFrodoKEM976SHAKEParams, $f, ($($c),*), $($arg),*),
            "efrodokem1344shake" => dispatch!(@ eFrodoKEM1344SHAKEParams, $f, ($($c),*), $($arg),*),
            "frodokem976aes" => dispatch!(@ FrodoKEM976AESParams, $f, ($($c),*), $($arg),*),
            "frodokem1344aes" => dispatch!(@ FrodoKEM1344AESParams, $f, ($($c),*), $($arg),*),
            "efrodokem976aes" => dispatch!(@ eFrodoKEM976AESParams, $f, ($($c),*), $($arg),*),
            "efrodokem1344aes" => dispatch!(@ eFrodoKEM1344AESParams, $f, ($($c),*), $($arg),*),
            other => panic!("unknown parameter set {other}"),
        }
    };
    (@ $p:ty, $f:ident, ($($c:ident),*), $($arg:expr),*) => {
        Set::<$p>::$f::<$({ <$p as FrodoKEMParams>::$c }),*>($($arg),*)
    };
}

fn lines(path: &str) -> Vec<String> {
    BufReader::new(std::fs::File::open(path).expect(path)).lines().map(|l| l.unwrap()).collect()
}

fn write(path: &str, contents: &str) {
    std::fs::File::create(path).expect(path).write_all(contents.as_bytes()).expect(path);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out = String::new();
    match args[1].as_str() {
        "rust-keygen" => {
            let n: usize = args[3].parse().expect("iterations");
            for name in NAMES {
                dispatch!(name, keygen, (PK_LEN, SK_LEN, KEYGEN_RND_LEN), name, n, &mut out);
            }
            write(&args[2], &out);
        }
        "rust-check-a" => {
            let keys = lines(&args[2]);
            let encs = lines(&args[3]);
            assert_eq!(keys.len(), encs.len(), "one encapsulation per key");
            let (mut pass, mut fail) = (0, 0);
            for (k, e) in keys.iter().zip(&encs) {
                let k: Vec<&str> = k.split(' ').collect();
                let e: Vec<&str> = e.split(' ').collect();
                assert_eq!((k[0], k[1]), (e[0], e[1]), "files out of step");
                let ok =
                    dispatch!(k[0], check_a, (CT_LEN, SS_LEN, KEYGEN_RND_LEN), &k, &e, &mut out);
                if ok { pass += 1 } else { fail += 1 }
            }
            writeln!(out, "TOTAL pass={pass} fail={fail}").unwrap();
            println!("TOTAL pass={pass} fail={fail}");
            write(&args[4], &out);
        }
        "rust-encaps-b" => {
            for k in lines(&args[2]) {
                let k: Vec<&str> = k.split(' ').collect();
                dispatch!(
                    k[0],
                    encaps_b,
                    (PK_LEN, CT_LEN, SS_LEN, KEYGEN_RND_LEN, ENCAPS_RND_LEN),
                    &k,
                    &mut out
                );
            }
            write(&args[3], &out);
        }
        other => panic!("unknown mode {other}"),
    }
}
