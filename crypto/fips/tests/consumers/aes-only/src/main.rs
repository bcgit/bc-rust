//! One of the two programs of `two_consumers_tests.rs`: makes an AES-128-GCM key, and nothing
//! else of the module, without calling `power_on_self_tests()`. The key's gate runs the SHA-2 and
//! HMAC self-tests, the software integrity test and the AES self-test on this first use. Then it
//! prints the module info and a done line. Exits 0 only if all of that succeeds.
//!
//! With the argument `wait` it first reads its standard input to the end, so that the test can
//! change what the program's path names while it runs and before the integrity test does.
//!
//! It also holds two marks for the test to find in its file and change, in the segments that
//! the loader writes to: neither is in a read-only segment, and the program does nothing with either: `main` reads
//! them only so that they are in the file, which `#[used]` alone does not see to under every
//! compiler and linker.

use std::process::ExitCode;
use std::sync::atomic::AtomicU64;

use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_digest::integrity::{self, FAILURE_HELP};
use bouncycastle_fips::{SelfTestStatus, module_info};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;

/// Printed once the key is made. The test flips one of its bytes in the file: it is data the
/// program reads only after the integrity test has run.
const PASSED: &str = "aes-only consumer: the AES key was made";

/// In `.data`: a `static` the program may write.
#[used]
static WRITABLE_MARK: AtomicU64 = AtomicU64::new(0x6b72_616d_2d77_722d);

/// In `.data.rel.ro`: a `static` with a pointer in it, which the loader relocates.
#[used]
static RELOCATED_MARK: (&u8, u64) = (&0, 0x6b72_616d_2d6f_722d);

fn main() -> ExitCode {
    // SAFETY: each pointer is to a `static`: non-null, aligned, initialised and never freed.
    // Volatile, so that the reads are of the statics and not of their initialisers.
    unsafe {
        std::ptr::read_volatile(&raw const WRITABLE_MARK);
        std::ptr::read_volatile(&raw const RELOCATED_MARK);
    }
    if std::env::args().nth(1).as_deref() == Some("wait") {
        std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("stdin can be read");
    }
    // A fixed key: a test program, never a pattern to copy.
    let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("16 bytes fit");
    if let Err(e) = AES128Key::<GCM>::from_key_material(&material) {
        eprintln!("aes-only consumer: the AES key was refused: {e:?}");
        if integrity::self_test_status() == SelfTestStatus::Failed {
            eprintln!("{FAILURE_HELP}");
        }
        return ExitCode::FAILURE;
    }
    println!("{PASSED}");
    print!("{}", module_info().expect("HMAC-SHA-512 has passed"));
    println!("aes-only consumer done");
    ExitCode::SUCCESS
}
