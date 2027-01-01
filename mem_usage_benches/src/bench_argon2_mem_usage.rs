//! The purpose of this binary is to perform a single run of the primitive under test so that
//! the stack it uses can be measured with valgrind massif, as [`mem_usage_benches::measure`]
//! describes: a figure is the peak of a run less the peak of a run with the argument `baseline`.
//! Make sure you build in release mode!
//!
//! The figure is the stack only: Argon2id's working memory, `Argon2Params::work_len` bytes, is the
//! caller's buffer, a heap allocation here, made outside the measured region. It is in the `argon2`
//! module docs.
//!
//! Note: print!() forces the compiler not to optimize away the actual code. The name of the bench
//! goes to stderr so that the junk on stdout can be piped to /dev/null.

#![allow(dead_code)]

use core::hint::black_box;

use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle::digest::argon2::{Argon2Params, Argon2id};
use mem_usage_benches::measure::measure;

/// Argon2id with m = 1 MiB, t = 3, p = 4, a secret value and associated data, on one thread; the
/// stack does not depend on the parameters.
fn bench_argon2id() {
    eprintln!("Argon2id::derive_key_with_memory_out");
    let password = KeyMaterial::<64>::from_bytes_as_type(
        &black_box(*b"correct horse battery staple"),
        KeyType::Unknown,
    )
    .unwrap();
    let secret =
        KeyMaterial::<32>::from_bytes_as_type(&black_box([0x33; 32]), KeyType::MACKey).unwrap();
    let salt = black_box([0x5Au8; 16]);
    let params = Argon2Params::new(black_box(1024), 3, 4).unwrap();
    let mut work = vec![0u8; params.work_len()];
    let mut out = KeyMaterial::<32>::new();
    measure(|| {
        Argon2id::new(params)
            .with_secret(&secret)
            .unwrap()
            .with_associated_data(b"example.com")
            .derive_key_with_memory_out(&password, &salt, 32, &mut work, &mut out)
            .unwrap();
    });
    print!("{:x?}", out.ref_to_bytes());
}

fn main() {
    bench_argon2id()
}
