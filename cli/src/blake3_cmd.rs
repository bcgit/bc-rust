//! BLAKE3 (BLAKE3 specification, version 20211102173700): the `hash`, `keyed_hash` and
//! `derive_key` modes, each with output of any length.

use bouncycastle::core::hazmat::finish_token;
use bouncycastle::core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle::core::traits::{Hash, MACGenerator};
use bouncycastle::digest::blake3::{BLAKE3, BLAKE3DeriveKey, BLAKE3KeyedHashKey};

use crate::error::CliError;
use crate::helpers::{load_mac_key, squeeze_to_stdout, stream_stdin, stream_xof};
use crate::mac_cmd::do_mac_with_key;

/// BLAKE3 spec s. 2.3: `keyed_hash` "takes an input of any length together with a 256-bit key".
/// The `blake3` module has no public constant for it.
const BLAKE3_KEY_LEN: usize = 32;

/// The default-length BLAKE3 output: BLAKE3 spec s. 2.1, "The chaining value of the root node,
/// encoded as 32 bytes in little-endian order, is the default-length BLAKE3 hash of the input."
pub(crate) const BLAKE3_DEFAULT_OUT_LEN: usize = 32;

/// BLAKE3 `hash` mode of stdin, streamed in 1 KiB pieces, squeezing `output_len` bytes.
pub(crate) fn blake3_cmd(output_len: usize, output_hex: bool) -> Result<(), CliError> {
    stream_xof(BLAKE3::new(), output_len, output_hex)
}

/// BLAKE3 `derive_key` mode: the key material is streamed from stdin, the context string is the
/// argument, and `output_len` bytes of derived key are written out.
///
/// BLAKE3 spec s. 6.2: the context string "should be hardcoded, globally unique, and
/// application-specific"; this command takes it as an argument only so that scripts can name the
/// application's fixed string.
pub(crate) fn blake3_derive_key_cmd(
    context: &str,
    output_len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    // Finished where it sits, since it holds the key material's chaining values.
    let mut kdf = BLAKE3DeriveKey::new(context.as_bytes());
    stream_stdin(|chunk| kdf.do_update(chunk))?;
    squeeze_to_stdout(kdf.finish_squeezer(&finish_token()), output_len, output_hex)
}

/// BLAKE3 `keyed_hash` mode of stdin: write `output_len` bytes of keyed output, or with `--verify`
/// check a 32-byte tag and report the result in the exit status.
pub(crate) fn blake3_keyed_hash_cmd(
    key: &Option<String>,
    key_file: &Option<String>,
    verify_val: &Option<String>,
    output_len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    // Verification goes through MACVerifier::do_verify_final, which compares the default 32-byte
    // tag in constant time; an extended output length has no
    // meaning there, so refuse the combination rather than silently ignore --length.
    if verify_val.is_some() && output_len != BLAKE3_DEFAULT_OUT_LEN {
        return Err(CliError::Error(format!(
            "--verify checks the {BLAKE3_DEFAULT_OUT_LEN}-byte tag and cannot be combined \
             with --length."
        )));
    }

    let key =
        load_mac_key(key, key_file, Some(("BLAKE3-KeyedHash", BLAKE3_KEY_LEN..=BLAKE3_KEY_LEN)))?;
    // The allow-weak form, as the HMAC and KMAC commands use: a CLI is used for test vectors and
    // scripting, where a low-entropy or all-zero key is a legitimate thing to want.
    // infallible: a 32-byte MACKey (or Zeroized) key is exactly what the key object accepts once
    // the strength check is skipped.
    let mac_key = BLAKE3KeyedHashKey::from_key_material_allow_weak(&key).unwrap();

    if verify_val.is_some() {
        // do_mac_with_key streams stdin and, given a value to verify, returns the result.
        return do_mac_with_key(&mac_key, verify_val, output_hex);
    }

    // BLAKE3 spec s. 2.6: the keyed output stream, of which the MAC tag is the first 32 bytes.
    let mut mac = mac_key.create_generator();
    stream_stdin(|chunk| mac.do_update(chunk))?;
    squeeze_to_stdout(mac.finish_squeezer(&finish_token()), output_len, output_hex)
}
