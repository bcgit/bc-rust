//! The stack each FrodoKEM operation uses, in two ways. With `--paint` it measures every
//! operation on every set itself, on any platform, and prints a table:
//!
//! ```text
//! cargo run --release -p mem_usage_benches --bin bench_frodokem_mem_usage -- --paint
//! ```
//!
//! It paints a region of stack below its own frame, runs the operation, and reads the same
//! addresses back from that frame, so the figure is the depth the operation alone reached,
//! with none of the setup in it. With an operation and a set it runs that operation once, for
//! massif, which runs on Linux:
//!
//! ```text
//! cargo build --release -p mem_usage_benches --bin bench_frodokem_mem_usage
//! valgrind --tool=massif --heap=no --stacks=yes --massif-out-file=massif.out \
//!     target/release/bench_frodokem_mem_usage <operation> <set>
//! ms_print massif.out | head -40
//! ```
//!
//! `<set>` is one of `976shake`, `1344shake`, `976aes`, `1344aes` (the salted sets; the ephemeral
//! ones hold the same buffers) and `<operation>` one of:
//!
//! ```text
//! std-keygen  std-keygen-out  std-from-bytes-out  std-encaps  std-decaps  std-from-seed-and-encoded
//! low-keygen  low-keygen-out  low-from-bytes-out  low-pk  low-encode-full-sk-out
//! low-encaps  low-decaps  low-from-seed-and-encoded  do-nothing
//! ```
//!
//! Inputs are made on the heap before the operation, each in a frame of its own: byte strings
//! from a fixed pattern (every string of a public key's or a ciphertext's length is one, and a
//! decapsulation of a ciphertext not made to the key takes the same path), a standard private
//! key by decoding a pattern whose 𝑝𝑘ℎ is hashed here, and a low-memory key by decoding a seed.
//! Under massif the peak is the larger of the setup's and the operation's, and the setup is
//! lighter than the operation in every row but two: `low-encaps`, whose public key can only be
//! decoded by value (a key's worth of stack), and `low-encode-full-sk-out`, which is the same key
//! generation pass as the `low-from-bytes-out` that sets it up. `--paint` has neither caveat. A
//! by-value operation's figure includes the caller's one slot for the value it returns.
//!
//! The only `unsafe` here is in `paint` and `measure`, which write and read the stack below
//! their own frames through a raw pointer.

#![allow(dead_code)]

use bouncycastle::core::hazmat::FixedSeedRNG;
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::{KeyMaterial, KeyType};
use bouncycastle::core::traits::{Hash, KeyPairGenerator, PublicKey, XOF, XOFSqueezer};
use bouncycastle::digest::sha3::SHAKE256;
use bouncycastle::pqc::frodokem::FrodoKEMTrait as _;
use bouncycastle::pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen,
};
use bouncycastle::pqc::frodokem_lowmemory::FrodoKEMTrait as _;
use bouncycastle::pqc::{frodokem, frodokem_lowmemory};
use core::hint::black_box;

const OPERATIONS: [&str; 15] = [
    "do-nothing",
    "std-keygen",
    "std-keygen-out",
    "std-from-bytes-out",
    "std-encaps",
    "std-decaps",
    "std-from-seed-and-encoded",
    "low-keygen",
    "low-keygen-out",
    "low-from-bytes-out",
    "low-pk",
    "low-encode-full-sk-out",
    "low-encaps",
    "low-decaps",
    "low-from-seed-and-encoded",
];

/// How much stack below `measure` is painted: more than any operation uses.
const DEPTH: usize = 512 * 1024;
const PAINT: u8 = 0xA5;

/// Paints `DEPTH` bytes of stack below the caller and returns the lowest address painted.
#[inline(never)]
fn paint() -> usize {
    let mut buf = [0u8; DEPTH];
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, PAINT) };
    }
    black_box(&buf);
    buf.as_ptr() as usize
}

/// Runs `op` in a frame of its own.
#[inline(never)]
fn run(op: &mut dyn FnMut()) {
    op()
}

/// The depth below this frame that `op` wrote to: the region is painted, `op` run, and the
/// region read back from here, above it, from its far end up to the first byte changed.
#[inline(never)]
fn measure(op: &mut dyn FnMut()) -> usize {
    let lowest = paint() as *const u8;
    run(op);
    for i in 0..DEPTH {
        if unsafe { core::ptr::read_volatile(lowest.add(i)) } != PAINT {
            return DEPTH - i;
        }
    }
    0
}

/// `len` bytes of a fixed pattern, different for each `tag`.
fn pattern(len: usize, tag: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(tag) ^ (i >> 8) as u8).collect()
}

/// An encoded standard private key, 𝑠 ‖ 𝑠𝑒𝑒𝑑A ‖ 𝑏 ‖ S^T ‖ 𝑝𝑘ℎ, from the pattern, with 𝑝𝑘ℎ =
/// SHAKE256(𝑠𝑒𝑒𝑑A ‖ 𝑏) so that it decodes.
#[inline(never)]
fn std_sk_bytes<P: FrodoKEMParams>() -> Vec<u8> {
    let mut bytes = pattern(P::SK_LEN, 1);
    let pk = P::SEC_LEN..P::SEC_LEN + P::PK_LEN;
    let mut pkh = vec![0u8; P::SEC_LEN];
    let mut h = SHAKE256::new();
    h.do_update(&bytes[pk]);
    h.into_squeezer().do_output_out(&mut pkh);
    bytes[P::SK_LEN - P::SEC_LEN..].copy_from_slice(&pkh);
    bytes
}

/// A zeroized standard private key on the heap. `Box::new(zeroized())` builds the key on the
/// stack and then moves it, a key's worth of stack more than any operation it sets up for but
/// keygen; written into the allocation, the zeroing is done where the key will live.
#[inline(never)]
fn std_sk_zeroized<P: FrodoKEMParams>() -> Box<frodokem::FrodoKEMPrivateKey<P>> {
    let mut sk = Box::new_uninit();
    sk.write(frodokem::FrodoKEMPrivateKey::<P>::zeroized());
    // `write` has initialised it.
    unsafe { sk.assume_init() }
}

#[inline(never)]
fn std_sk<P: FrodoKEMParams>() -> Box<frodokem::FrodoKEMPrivateKey<P>> {
    let mut sk = std_sk_zeroized::<P>();
    frodokem::FrodoKEMPrivateKey::from_bytes_out(&std_sk_bytes::<P>(), &mut sk).unwrap();
    sk
}

#[inline(never)]
fn low_sk<P: FrodoKEMParams>() -> Box<frodokem_lowmemory::FrodoKEMSeedPrivateKey<P>> {
    let mut sk = Box::new(frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::zeroized());
    frodokem_lowmemory::FrodoKEMSeedPrivateKey::from_bytes_out(
        &pattern(P::KEYGEN_RND_LEN, 2),
        &mut sk,
    )
    .unwrap();
    sk
}

#[inline(never)]
fn low_pk<P, const PK: usize>() -> Box<frodokem_lowmemory::FrodoKEMPublicKey<P>>
where
    P: PublicKeyLen<PK>,
{
    Box::new(frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&pattern(PK, 3)).unwrap())
}

/// The heap inputs `op` needs, and the operation itself as a closure over them, passed to `f`.
fn with_operation<
    P,
    const PK: usize,
    const SK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    op: &str,
    f: &mut dyn FnMut(&mut dyn FnMut()),
) where
    P: PublicKeyLen<PK>
        + PrivateKeyLen<SK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
{
    let seed: [u8; KG] = pattern(KG, 4).try_into().unwrap();
    let rnd: [u8; ENC] = pattern(ENC, 5).try_into().unwrap();
    let ct: Box<[u8; CT]> = pattern(CT, 6).into_boxed_slice().try_into().unwrap();
    let mut ss = Box::new(KeyMaterial::<SS>::new());
    match op {
        "do-nothing" => f(&mut || black_box(())),
        "std-keygen" => f(&mut || {
            let r = frodokem::FrodoKEMPrivateKey::<P>::generate(&mut FixedSeedRNG::new(seed));
            black_box(&r);
        }),
        "std-keygen-out" => {
            let mut sk = std_sk_zeroized::<P>();
            f(&mut || {
                frodokem::FrodoKEMPrivateKey::<P>::generate_out(
                    &mut FixedSeedRNG::new(seed),
                    &mut sk,
                )
                .unwrap()
            });
        }
        "std-from-bytes-out" => {
            let bytes = std_sk_bytes::<P>();
            let mut sk = std_sk_zeroized::<P>();
            f(&mut || frodokem::FrodoKEMPrivateKey::from_bytes_out(&bytes, &mut sk).unwrap());
        }
        "std-encaps" => {
            let sk = std_sk::<P>();
            let pk = sk.pk().unwrap();
            let mut ct = Box::new([0u8; CT]);
            f(&mut || {
                let rng = &mut FixedSeedRNG::new(rnd);
                EncapsulatingKey::<(), CT, SS>::encaps_out(pk, rng, (), &mut ct, &mut ss).unwrap();
            });
        }
        "std-decaps" => {
            let sk = std_sk::<P>();
            f(&mut || {
                DecapsulatingKey::<(), CT, SS>::decaps_out(&*sk, &ct, (), &mut ss).unwrap();
            });
        }
        "low-keygen" => f(&mut || {
            let r = frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::generate(
                &mut FixedSeedRNG::new(seed),
            );
            black_box(&r);
        }),
        "low-keygen-out" => {
            let mut sk = Box::new(frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::zeroized());
            f(&mut || {
                let rng = &mut FixedSeedRNG::new(seed);
                frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::generate_out(rng, &mut sk).unwrap()
            });
        }
        "low-from-bytes-out" => {
            let mut sk = Box::new(frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::zeroized());
            f(&mut || {
                frodokem_lowmemory::FrodoKEMSeedPrivateKey::from_bytes_out(&seed, &mut sk).unwrap()
            });
        }
        "low-pk" => {
            let sk = low_sk::<P>();
            f(&mut || {
                let r = sk.pk();
                black_box(&r);
            });
        }
        "low-encode-full-sk-out" => {
            let sk = low_sk::<P>();
            let mut out: Box<[u8; SK]> = vec![0u8; SK].into_boxed_slice().try_into().unwrap();
            f(&mut || {
                sk.encode_full_sk_out(&mut out);
            });
        }
        "low-encaps" => {
            let pk = low_pk::<P, PK>();
            let mut ct = Box::new([0u8; CT]);
            f(&mut || {
                let rng = &mut FixedSeedRNG::new(rnd);
                EncapsulatingKey::<(), CT, SS>::encaps_out(&*pk, rng, (), &mut ct, &mut ss)
                    .unwrap();
            });
        }
        "low-decaps" => {
            let sk = low_sk::<P>();
            f(&mut || {
                DecapsulatingKey::<(), CT, SS>::decaps_out(&*sk, &ct, (), &mut ss).unwrap();
            });
        }
        "std-from-seed-and-encoded" | "low-from-seed-and-encoded" => {
            let km = KeyMaterial::<KG>::from_bytes_as_type(&pattern(KG, 2), KeyType::Seed).unwrap();
            let mut encoded: Box<[u8; SK]> = vec![0u8; SK].into_boxed_slice().try_into().unwrap();
            low_sk::<P>().encode_full_sk_out(&mut encoded);
            if op.starts_with("std") {
                f(&mut || {
                    let r = frodokem::FrodoKEM::<P>::keygen_from_seed_and_encoded(&km, &encoded);
                    black_box(&r);
                });
            } else {
                f(&mut || {
                    let r = frodokem_lowmemory::FrodoKEM::<P>::keygen_from_seed_and_encoded(
                        &km, &encoded,
                    );
                    black_box(&r);
                });
            }
        }
        other => panic!("unknown operation {other}"),
    }
}

macro_rules! with_set {
    ($set:expr, $op:expr, $f:expr) => {
        match $set {
            "976shake" => with_set!(@ FrodoKEM976SHAKEParams, $op, $f),
            "1344shake" => with_set!(@ FrodoKEM1344SHAKEParams, $op, $f),
            "976aes" => with_set!(@ FrodoKEM976AESParams, $op, $f),
            "1344aes" => with_set!(@ FrodoKEM1344AESParams, $op, $f),
            other => panic!("unknown set {other}"),
        }
    };
    (@ $p:ty, $op:expr, $f:expr) => {
        with_operation::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($op, $f)
    };
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--paint") {
        println!("{:10} {:24} {:>8}", "set", "operation", "bytes");
        for set in ["976shake", "1344shake", "976aes", "1344aes"] {
            for op in OPERATIONS {
                with_set!(set, op, &mut |f: &mut dyn FnMut()| {
                    println!("{set:10} {op:24} {:>8}", measure(f));
                });
            }
        }
    } else {
        let (op, set) = (args[1].as_str(), args[2].as_str());
        with_set!(set, op, &mut |f: &mut dyn FnMut()| run(f));
    }
}
