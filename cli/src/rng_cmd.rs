//! The `rng` subcommand: bytes from a Hash_DRBG or an HMAC_DRBG (SP 800-90A Rev. 1 Sections 10.1.1
//! and 10.1.2), seeded from the operating system, or (not in the approved-mode CLI) from a file for a reproducible stream.

use crate::error::CliError;
#[cfg(not(bc_approved_only))]
use crate::helpers::read_secret_file;
use crate::helpers::{CHUNK_LEN, flush_stdout, write_secret_bytes_or_hex, write_stdout};
#[cfg(not(bc_approved_only))]
use bouncycastle::core::hazmat::do_hazardous_operations;
#[cfg(not(bc_approved_only))]
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
#[cfg(not(bc_approved_only))]
use bouncycastle::core::security_strength::SecurityStrength;
use bouncycastle::core::traits::{RNG, RNGExt};
#[cfg(not(bc_approved_only))]
use bouncycastle::rng::SP800_90A_DRBG;
#[cfg(not(bc_approved_only))]
use bouncycastle::rng::hazmat::NewUninitialized;
use bouncycastle::rng::{HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512};
use bouncycastle_utils::secret::Secret;
use clap::ValueEnum;

/// The DRBG mechanism of SP 800-90A Rev. 1: Hash_DRBG (Section 10.1.1) or HMAC_DRBG (Section
/// 10.1.2).
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum DrbgMechanism {
    Hash,
    Hmac,
}

/// The hash under the DRBG: SHA-256 gives a 128-bit instance, SHA-512 a 256-bit one.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum DrbgHash {
    Sha256,
    Sha512,
}

/// The approved-mode CLI has no `seed_file`: a DRBG instantiated from a caller's file gives the
/// same stream every run, which is not an approved random bit generation service.
pub(crate) fn rng_cmd(
    len: Option<u32>,
    mechanism: DrbgMechanism,
    hash: DrbgHash,
    #[cfg(not(bc_approved_only))] seed_file: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    use DrbgHash::{Sha256, Sha512};
    use DrbgMechanism::{Hash, Hmac};
    #[cfg(not(bc_approved_only))]
    if let Some(file) = seed_file {
        const S128: SecurityStrength = SecurityStrength::_128bit;
        const S256: SecurityStrength = SecurityStrength::_256bit;
        return match (mechanism, hash) {
            (Hash, Sha256) => generate(seeded::<HashDRBG_SHA256>(file, S128)?, len, output_hex),
            (Hash, Sha512) => generate(seeded::<HashDRBG_SHA512>(file, S256)?, len, output_hex),
            (Hmac, Sha256) => generate(seeded::<HMACDRBG_SHA256>(file, S128)?, len, output_hex),
            (Hmac, Sha512) => generate(seeded::<HMACDRBG_SHA512>(file, S256)?, len, output_hex),
        };
    }
    match (mechanism, hash) {
        (Hash, Sha256) => generate(HashDRBG_SHA256::new_from_os(), len, output_hex),
        (Hash, Sha512) => generate(HashDRBG_SHA512::new_from_os(), len, output_hex),
        (Hmac, Sha256) => generate(HMACDRBG_SHA256::new_from_os(), len, output_hex),
        (Hmac, Sha512) => generate(HMACDRBG_SHA512::new_from_os(), len, output_hex),
    }
}

/// A DRBG instantiated from the bytes of `file` as its entropy input, with an empty nonce and
/// personalization string (SP 800-90A Rev. 1 Section 10.1.1.2 or 10.1.2.3): the same file gives the same
/// stream, which is the point, and the reason the help calls it hazardous. With no nonce, the
/// seed must carry 3/2 of the instance's strength (Section 9.1), which the library checks by its
/// length.
#[cfg(not(bc_approved_only))]
fn seeded<D: NewUninitialized + SP800_90A_DRBG>(
    file: &str,
    strength: SecurityStrength,
) -> Result<D, CliError> {
    let mut seed = read_secret_file(file)?;
    do_hazardous_operations(&mut seed, |seed| seed.set_key_type(KeyType::Seed))
        .map_err(|e| CliError::Error(format!("couldn't use the seed file: {e:?}")))?;
    let mut drbg = D::new_uninitialized();
    drbg.instantiate(false, seed, &KeyMaterial::<0>::new(), &[], strength).map_err(|e| {
        CliError::Error(format!(
            "couldn't instantiate the DRBG from the seed file (with no nonce it must be at least {} bytes): {e:?}",
            strength.as_int() * 3 / 16
        ))
    })?;
    Ok(drbg)
}

fn generate(mut rng: impl RNG, len: Option<u32>, output_hex: bool) -> Result<(), CliError> {
    // The output may be used as a key: the buffer is wiped when the function returns, a failed
    // write (the usual end of `rng | head -c N`) included.
    let mut buf = Secret::<[u8; CHUNK_LEN]>::new();

    let loop_forever = len.is_none();
    let mut bytes_left_to_write = len.unwrap_or(u32::MAX) as usize;
    while loop_forever || bytes_left_to_write > 0 {
        rng.next_bytes_exact_out(&mut *buf)
            .map_err(|e| CliError::Error(format!("the DRBG refused to generate: {e:?}")))?;

        let n = bytes_left_to_write.min(CHUNK_LEN);
        write_secret_bytes_or_hex(&buf[..n], output_hex)?;
        bytes_left_to_write -= n;
    }
    // Only a hex line gets a terminator: raw output is exactly `len` bytes, so that
    // `rng --len 16 > key.bin` is a 16-byte key and not a 17-byte one.
    if output_hex {
        write_stdout(b"\n")?;
    }
    drop(buf);
    drop(rng);
    flush_stdout()
}
