//! The `argon2id` subcommand: Argon2id (RFC 9106), a tag of `--len` bytes from a password, a salt,
//! the cost parameters m, t and p and, where given, a secret value and associated data. The
//! password comes from a file or from stdin and the secret value from a file, never from the
//! command line, as for `pbkdf2`.

use crate::error::CliError;
use crate::helpers::{
    decode_hex_arg, flush_stdout, read_input_file, read_secret_file, read_secret_file_or_stdin,
    write_secret_bytes_or_hex,
};
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle::digest::argon2::{Argon2Params, Argon2id};
use std::num::NonZeroUsize;

/// The most key one invocation produces: the other KDF commands' bound.
const MAX_OUT_LEN: usize = 255 * 64;

#[allow(clippy::too_many_arguments)]
pub(crate) fn argon2id_cmd(
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    threads: NonZeroUsize,
    max_memory_mib: usize,
    password_file: &Option<String>,
    salt: &Option<String>,
    salt_file: &Option<String>,
    secret_file: &Option<String>,
    ad: &Option<String>,
    ad_file: &Option<String>,
    len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    // The salt and the associated data are public; from a file or hex on the command line, the
    // file winning.
    let salt = match (salt_file, salt) {
        (Some(file), _) => read_input_file(file)?,
        (None, Some(hex_str)) => decode_hex_arg(hex_str, "salt")?,
        (None, None) => {
            return Err(CliError::Error(
                "either `--salt` or `--salt-file` must be supplied.".to_string(),
            ));
        }
    };
    let associated_data = match (ad_file, ad) {
        (Some(file), _) => read_input_file(file)?,
        (None, Some(hex_str)) => decode_hex_arg(hex_str, "ad")?,
        (None, None) => Vec::new(),
    };
    if len > MAX_OUT_LEN {
        return Err(CliError::Error(format!("--len must be at most {MAX_OUT_LEN}.")));
    }
    let params = Argon2Params::new(memory_kib, passes, lanes)
        .map_err(|e| CliError::Error(format!("the Argon2id parameters are not valid: {e:?}")))?;
    let max_work_len = max_memory_mib.saturating_mul(1024 * 1024);
    if params.work_len() > max_work_len {
        return Err(CliError::Error(format!(
            "these parameters need {} bytes of working memory, more than --max-memory allows ({max_memory_mib} MiB).",
            params.work_len()
        )));
    }
    // The password's bytes as they are, a trailing newline included: the function takes octets.
    let password = read_secret_file_or_stdin(password_file)?;
    if password.key_len() == 0 {
        return Err(CliError::Error("the password is empty.".to_string()));
    }
    let secret = match secret_file {
        Some(file) => Some(read_secret_file(file)?),
        None => None,
    };

    let mut argon2 = Argon2id::new(params)
        .with_associated_data(&associated_data)
        .with_max_work_len(max_work_len)
        .with_max_threads(threads);
    if let Some(secret) = &secret {
        argon2 = argon2
            .with_secret(secret)
            .map_err(|e| CliError::Error(format!("--secret-file is refused: {e:?}")))?;
    }
    let mut tag = KeyMaterial::<MAX_OUT_LEN>::new();
    if let Err(e) = argon2.derive_key_out(&password, &salt, len, &mut tag) {
        return Err(CliError::Error(format!("key derivation failed: {e:?}")));
    }
    write_secret_bytes_or_hex(tag.ref_to_bytes(), output_hex)?;
    drop(tag);
    drop(secret);
    drop(password);
    flush_stdout()
}
