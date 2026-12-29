//! The `scrypt` subcommand: scrypt (RFC 7914), a derived key of `--len` bytes from a password,
//! a salt and the cost parameters N, r and p. The password comes from a file or from stdin,
//! never from the command line, as for `pbkdf2`.

use crate::error::CliError;
use crate::helpers::{
    decode_hex_arg, flush_stdout, read_input_file, read_secret_file_or_stdin,
    write_secret_bytes_or_hex,
};
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle::digest::scrypt::{Scrypt, ScryptParams};

/// The most key one invocation produces: the other KDF commands' bound.
const MAX_OUT_LEN: usize = 255 * 64;

#[allow(clippy::too_many_arguments)]
pub(crate) fn scrypt_cmd(
    log2_n: u8,
    r: u32,
    p: u32,
    max_memory_mib: usize,
    password_file: &Option<String>,
    salt: &Option<String>,
    salt_file: &Option<String>,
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
    crate::pbkdf2_cmd::refuse_below_sp800_132_minimums("scrypt", &salt, len)?;
    let params = ScryptParams::new(log2_n, r, p)
        .map_err(|e| CliError::Error(format!("the scrypt parameters are not valid: {e:?}")))?;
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
    #[cfg(bc_approved_only)]
    crate::pbkdf2_cmd::refuse_short_password("scrypt", password.key_len())?;

    let kdf = Scrypt::new(params).with_max_work_len(max_work_len);
    let mut out_key = KeyMaterial::<MAX_OUT_LEN>::new();
    if let Err(e) = kdf.derive_key_out(&password, &salt, len, &mut out_key) {
        return Err(CliError::Error(format!("key derivation failed: {e:?}")));
    }
    write_secret_bytes_or_hex(out_key.ref_to_bytes(), output_hex)?;
    drop(out_key);
    drop(password);
    flush_stdout()
}
