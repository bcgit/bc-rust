//! The post-link step of a build with the FIPS 140-3 software integrity test
//! (`--cfg bouncycastle_fips_integrity`): writes a program's binary HMAC into its slot. Until
//! that is done the program refuses every service of the module.
//!
//! ```text
//! RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo build --release --target-dir target/integrity
//! cargo run -p bouncycastle-fips --example install_integrity_hmac -- target/integrity/release/my-program
//! ```
//!
//! Run it from a bc-rust checkout of the version the program was built from, and build it
//! without the `cfg` (hence the target directory above, which keeps the two builds apart):
//! built with it, this program would need its own value written first. Run it again after
//! anything that changes the file, such as `strip`. `cargo bc-fips install`
//! (bc-fips-tools-rust) is to do the same; see "Deferred" in this crate's README.
//!
//! It refuses a file that was not built with the test, which has a slot at most and nothing
//! that reads it, and leaves a file it refuses untouched.

use std::fs;
use std::process::ExitCode;

use bouncycastle_digest::integrity::image_hmac;
use bouncycastle_fips_image::{ImageError, SLOT_MAGIC_LEN, find_slot, find_test_marker};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(program), None) = (args.next(), args.next()) else {
        eprintln!("usage: install_integrity_hmac <program>");
        return ExitCode::from(2);
    };
    match install(&program) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{program}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Writes the binary HMAC of the program at `path` into its slot.
///
/// # Errors
/// A sentence for the user if the file cannot be read or written, is not an ELF file with one
/// slot, or was not built with the software integrity test.
pub fn install(path: &str) -> Result<(), String> {
    let mut image = fs::read(path).map_err(|e| format!("cannot be read: {e}"))?;
    let value = value_of(&image).map_err(|e| match e {
        ImageError::NoTestMarker | ImageError::NoSlot => format!(
            "not built with the software integrity test ({e:?}): build it with \
             RUSTFLAGS=\"--cfg bouncycastle_fips_integrity\", and with bouncycastle-fips in it"
        ),
        e => format!("not a program this can install: {e:?}"),
    })?;
    // `value_of` found the slot.
    let at = find_slot(&image).map_err(|e| format!("{e:?}"))? as usize + SLOT_MAGIC_LEN;
    image[at..at + value.len()].copy_from_slice(&value);
    fs::write(path, image).map_err(|e| format!("cannot be written: {e}"))
}

/// The value `image` must carry: its binary HMAC, if it was built with the test.
fn value_of(image: &[u8]) -> Result<[u8; 64], ImageError> {
    find_test_marker(image)?;
    image_hmac(image)
}
