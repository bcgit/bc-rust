//! The `pbkdf2` subcommand: PBKDF2 (RFC 8018 Section 5.2) over HMAC, a derived key of `--len`
//! bytes from a password, a salt and an iteration count. The password comes from a file or from
//! stdin, never from the command line, which other users can read and the shell records.

use crate::error::CliError;
use crate::helpers::{
    decode_hex_arg, flush_stdout, read_input_file, read_secret_file_or_stdin,
    write_secret_bytes_or_hex,
};
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle::digest::hmac::HMACParams;
use bouncycastle::digest::pbkdf2::PBKDF2;
use bouncycastle::digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle::digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use clap::ValueEnum;
use std::num::NonZeroU32;

/// The most key one invocation produces: the other KDF commands' bound.
const MAX_OUT_LEN: usize = 255 * 64;

/// The iteration count when `--iterations` is not given: the minimum NIST SP 800-132 Section 5.2
/// recommends. A smaller count is taken, in the approved-mode CLI too.
pub(crate) const DEFAULT_ITERATIONS: NonZeroU32 = NonZeroU32::new(1000).unwrap();

/// The shortest salt the approved-mode CLI takes: 128 bits.
#[cfg(bc_approved_only)]
const APPROVED_MIN_SALT_LEN: usize = 128 / 8;

/// The shortest derived key the approved-mode CLI gives: 112 bits.
#[cfg(bc_approved_only)]
const APPROVED_MIN_KEY_LEN: usize = 112 / 8;

/// The shortest password the approved-mode CLI takes: 112 bits, what it asks of an HMAC key.
#[cfg(bc_approved_only)]
const APPROVED_MIN_PASSWORD_LEN: usize = 112 / 8;

/// In the approved-mode CLI, refuses a password of under 14 bytes, for `pbkdf2` and `scrypt`,
/// once it has been read and before anything is derived from it.
#[cfg(bc_approved_only)]
pub(crate) fn refuse_short_password(service: &str, password_len: usize) -> Result<(), CliError> {
    if password_len < APPROVED_MIN_PASSWORD_LEN {
        return Err(CliError::Error(format!(
            "{service} needs a password of at least 112 bits ({APPROVED_MIN_PASSWORD_LEN} bytes) in approved mode; got {password_len} bytes."
        )));
    }
    Ok(())
}

/// In the approved-mode CLI, refuses a salt under 128 bits or a derived key under 112, before the
/// password is read: the two minimums of NIST SP 800-132 that have a fixed figure (Section
/// 5.1 of the salt's randomly generated portion, Section 5 of kLen; both quoted in
/// `bouncycastle::digest::pbkdf2`, "Using PBKDF2 in approved mode"), and so of `scrypt`, approved
/// as an augmentation of it under the same conditions. Where a salt came from cannot be told
/// here, so its length is necessary and not sufficient.
///
/// Section 5.2 only recommends an iteration count, so there is no minimum for it, nor for scrypt's
/// N, r and p: with the rest of that list they are the operator's (cli-fips/APPROVED_MODE.md).
#[cfg(bc_approved_only)]
pub(crate) fn refuse_below_sp800_132_minimums(
    service: &str,
    salt: &[u8],
    len: usize,
) -> Result<(), CliError> {
    if salt.len() < APPROVED_MIN_SALT_LEN {
        return Err(CliError::Error(format!(
            "{service} needs a salt of at least 128 bits ({APPROVED_MIN_SALT_LEN} bytes) in approved mode (SP 800-132 Section 5.1); got {} bytes.",
            salt.len()
        )));
    }
    if len < APPROVED_MIN_KEY_LEN {
        return Err(CliError::Error(format!(
            "{service} needs a derived key of at least 112 bits ({APPROVED_MIN_KEY_LEN} bytes) in approved mode (SP 800-132 Section 5); got --len {len}."
        )));
    }
    Ok(())
}

/// The HMAC PBKDF2 runs over: SHA-2 or SHA-3, each an approved hash function, which is what NIST
/// SP 800-132 Section 5.3 asks of the PRF. The approved-mode CLI offers them all; a hash that is
/// not approved does not belong here without `#[cfg(not(bc_approved_only))]`.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum Pbkdf2Prf {
    #[value(name = "hmac-sha224")]
    HmacSha224,
    #[value(name = "hmac-sha256")]
    HmacSha256,
    #[value(name = "hmac-sha384")]
    HmacSha384,
    #[value(name = "hmac-sha512")]
    HmacSha512,
    #[value(name = "hmac-sha3-224")]
    HmacSha3_224,
    #[value(name = "hmac-sha3-256")]
    HmacSha3_256,
    #[value(name = "hmac-sha3-384")]
    HmacSha3_384,
    #[value(name = "hmac-sha3-512")]
    HmacSha3_512,
}

fn run<H: HMACParams>(
    password: &impl KeyMaterialTrait,
    salt: &[u8],
    iterations: NonZeroU32,
    len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    let mut out_key = KeyMaterial::<MAX_OUT_LEN>::new();
    if let Err(e) = PBKDF2::<H>::derive_key_out(password, salt, iterations, len, &mut out_key) {
        return Err(CliError::Error(format!("key derivation failed: {e:?}")));
    }
    write_secret_bytes_or_hex(out_key.ref_to_bytes(), output_hex)
}

pub(crate) fn pbkdf2_cmd(
    prf: Pbkdf2Prf,
    password_file: &Option<String>,
    salt: &Option<String>,
    salt_file: &Option<String>,
    iterations: NonZeroU32,
    len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    // The salt is public; from a file or hex on the command line, the file winning.
    let salt = match (salt_file, salt) {
        (Some(file), _) => read_input_file(file)?,
        (None, Some(hex_str)) => decode_hex_arg(hex_str, "salt")?,
        (None, None) => {
            return Err(CliError::Error(
                "either `--salt` or `--salt-file` must be supplied.".to_string(),
            ));
        }
    };
    if len > MAX_OUT_LEN {
        return Err(CliError::Error(format!("--len must be at most {MAX_OUT_LEN}.")));
    }
    #[cfg(bc_approved_only)]
    refuse_below_sp800_132_minimums("PBKDF2", &salt, len)?;
    // The password's bytes as they are, a trailing newline included: the function takes octets.
    let password = read_secret_file_or_stdin(password_file)?;
    if password.key_len() == 0 {
        return Err(CliError::Error("the password is empty.".to_string()));
    }
    #[cfg(bc_approved_only)]
    refuse_short_password("PBKDF2", password.key_len())?;

    let written = match prf {
        Pbkdf2Prf::HmacSha224 => run::<SHA224>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha256 => run::<SHA256>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha384 => run::<SHA384>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha512 => run::<SHA512>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha3_224 => run::<SHA3_224>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha3_256 => run::<SHA3_256>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha3_384 => run::<SHA3_384>(&password, &salt, iterations, len, output_hex),
        Pbkdf2Prf::HmacSha3_512 => run::<SHA3_512>(&password, &salt, iterations, len, output_hex),
    };
    drop(password);
    written?;
    flush_stdout()
}
