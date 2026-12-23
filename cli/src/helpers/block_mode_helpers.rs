//! Shared plumbing for the block-cipher-mode subcommands: `aes{128,192,256}-{cbc,ecb}`.
//!
//! Everything here is mode-independent -- key loading, stdin framing, block-alignment enforcement,
//! output formatting -- and is generic over the mode via [`SymmetricCipherEncryptor`] /
//! [`SymmetricCipherDecryptor`]. `cbc_cmd` and `ecb_cmd` are thin dispatchers over it,
//! driving it with the workers their keys hand out, `CBC<PKCS7>` and `ECB<NoPadding>`, so the
//! commands cannot drift apart on the parts that matter for correctness.
//!
//! The CFB and CTR commands are stream ciphers and live in [`crate::helpers::stream_mode_helpers`] instead;
//! they share
//! [`load_key`] and [`CipherDirection`] with this module, so the key handling and the `encrypt` /
//! `decrypt` spelling stay identical across all of them.
//!
//! # The IV travels in the ciphertext, unless `--iv` is given
//!
//! By default `encrypt` generates the IV from the OS-backed DRBG and writes it as the **first
//! block of the output**, and `decrypt` reads it back from the **first block of the input**, so
//! the two compose directly. NIST SP 800-38A Sec 5.3 requires the CBC and CFB IV to be
//! *unpredictable*, and a DRBG draw is the way to get one. The framing is generic over the mode's
//! `INIT_DATA_LEN`: for ECB it is 0, so those commands write and read no IV and the ciphertext
//! is exactly as long as the plaintext.
//!
//! ```text
//! bc-rust aes128-cbc encrypt --key-file k.bin < plain.bin > cipher.bin
//! bc-rust aes128-cbc decrypt --key-file k.bin < cipher.bin > plain.bin
//! ```
//!
//! Every mode with an IV or nonce (CBC, CFB, CFB8, OFB, CTR, GCM) also takes `--iv` / `--iv-file`,
//! or `--nonce` / `--nonce-file`, which spell the same flag, loaded by [`load_iv`], for a format
//! that carries the IV itself and for reproducing published vectors. With it, `encrypt` runs the
//! key's `create_encryptor_nonce`, or for CBC and CFB the `hazmat` `create_encryptor_iv`, through
//! [`start_encryptor`] and writes **only the ciphertext**,
//! and `decrypt` takes it from the flag and reads **only ciphertext** from stdin. Unpredictability
//! for CBC and CFB, and uniqueness for OFB, CTR and GCM, is then the caller's responsibility. CCM keeps
//! its own variable-length nonce, which was never generated, under the same two spellings.
//!
//! The IV is not secret (Sec 5.3), so shipping it in the clear is correct. Its *integrity* is not
//! protected, and neither is the ciphertext's -- see the warnings on each subcommand.
//!
//! # Padding and block alignment
//!
//! The modes in this module are defined only on whole blocks (SP 800-38A Sec 5.2). The CBC
//! commands pad with PKCS7, so they encrypt input of any length, and the ciphertext body is always
//! one to sixteen bytes longer than the plaintext. The ECB commands apply no padding, so input that
//! is not a multiple of 16 bytes is rejected rather than silently padded. (The CFB commands have
//! no such requirement; see [`crate::helpers::stream_mode_helpers`].)
//!
//! # Binary in, binary out
//!
//! stdin is read as binary so the commands compose in a pipeline. `-x` renders the *output* as hex.
//! For hex input, pipe through `hex-decode` first:
//!
//! ```text
//! cat cipher.hex | bc-rust hex-decode | bc-rust aes256-cbc decrypt --key-file k.bin
//! ```

use crate::error::CliError;
use crate::helpers::{
    decode_hex_arg, flush_stdout, hex_input, load_secret, read_input_file, strip_trailing_newline,
    write_bytes_or_hex, write_stdout,
};
use bouncycastle::core::errors::SymmetricCipherError;
use bouncycastle::core::hazmat::do_hazardous_operations;
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle::core::security_strength::SecurityStrength;
use bouncycastle::core::symmetric_key::FromKeyMaterial;
use bouncycastle::core::traits::{RNG, SymmetricCipherDecryptor, SymmetricCipherEncryptor};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use std::io;
use std::io::{Read, Write};

/// Bytes read from stdin per call: 1 KiB = 64 blocks, shared with the stream-mode commands.
pub(crate) const CHUNK_LEN: usize = 1024;

/// Which direction to run. Shared by cipher subcommands, -- see the specific subcommand's
/// own `--help` (`bc-rust aes128-ccm --help` and friends) for what `encrypt`/`decrypt` actually do
/// for the mode you are running.
#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum CipherDirection {
    /// Encrypt stdin to stdout.
    Encrypt,
    /// Decrypt stdin to stdout.
    Decrypt,
}

/// The one action a decryption-only command offers. A separate enum rather than a flag, so that
/// `tdes2-* encrypt` is rejected by the parser with the list of valid values, not by the command.
#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum DecryptOnlyAction {
    Decrypt,
}

/// Loads the key from `--key-file` (raw bytes; hex with `--hex-input`) or `--key` (hex), and
/// checks its length.
///
/// `KEY_LEN` is exact: AES has three key lengths and the command selects one, so a key of the
/// wrong length is a mistake rather than something to truncate or pad.
pub(crate) fn load_key<const KEY_LEN: usize>(
    key: &Option<String>,
    key_file: &Option<String>,
    alg: &str,
) -> Result<KeyMaterial<KEY_LEN>, CliError> {
    load_key_typed(key, key_file, alg, KeyType::SymmetricCipherKey)
}

/// As [`load_key`], tagged `key_type`: `MACKey` for the CMAC and GMAC keys.
pub(crate) fn load_key_typed<const KEY_LEN: usize>(
    key: &Option<String>,
    key_file: &Option<String>,
    alg: &str,
    key_type: KeyType,
) -> Result<KeyMaterial<KEY_LEN>, CliError> {
    let secret = load_secret(key, key_file, "key")?;
    // A raw key file may end in a newline, which lengthens the key by a byte; strip it only
    // when that leaves exactly the key, so a binary key whose last byte really is `0x0a` is not
    // shortened.
    let trimmed = strip_trailing_newline(secret.ref_to_bytes());
    let key_bytes = if trimmed.len() == KEY_LEN { trimmed } else { secret.ref_to_bytes() };

    if key_bytes.len() != KEY_LEN {
        return Err(CliError::Error(format!(
            "{alg} needs a {KEY_LEN}-byte key, got {} bytes.",
            key_bytes.len()
        )));
    }

    // `from_bytes_as_type` tags the key at the strength its length implies, which is what the
    // key's constructor asks for -- except for an all-zero key, which it marks Zeroized, with no
    // strength.
    let mut key = KeyMaterial::<KEY_LEN>::from_bytes_as_type(key_bytes, key_type)
        .map_err(|e| CliError::Error(format!("couldn't load the key: {e:?}")))?;

    if key.key_type() != key_type {
        // Same stance as `helpers::parse_seed`: warn, then do what was asked. A CLI is used for
        // test vectors and scripting, where an all-zero key is a legitimate thing to want.
        eprintln!(
            "Warning: all-zero (or otherwise zeroized) key provided. Proceeding, but this is not secure."
        );
        // The type is restored and the strength left at none: `key_object` then takes the key
        // through the weak-key form, and the key object reports no strength.
        do_hazardous_operations(&mut key, |key| key.set_key_type(key_type))
            .map_err(|e| CliError::Error(format!("couldn't tag the key: {e:?}")))?;
    }

    Ok(key)
}

/// The key object for a command: the material from `--key` / `--key-file`, checked and expanded
/// once. `K` is the key type the command's mode wants, `AES128Key<CBC<Blocks>>` and the like.
pub(crate) fn load_key_object<K: FromKeyMaterial<KEY_LEN>, const KEY_LEN: usize>(
    key: &Option<String>,
    key_file: &Option<String>,
    alg: &str,
) -> Result<K, CliError> {
    load_key_object_typed(key, key_file, alg, KeyType::SymmetricCipherKey)
}

/// As [`load_key_object`], with the material tagged `key_type`.
pub(crate) fn load_key_object_typed<K: FromKeyMaterial<KEY_LEN>, const KEY_LEN: usize>(
    key: &Option<String>,
    key_file: &Option<String>,
    alg: &str,
    key_type: KeyType,
) -> Result<K, CliError> {
    key_object(&load_key_typed::<KEY_LEN>(key, key_file, alg, key_type)?)
        .map_err(|e| CliError::Error(format!("couldn't load the key: {e:?}")))
}

/// The key object over `material` as [`load_key_typed`] returns it: through the ordinary
/// constructor, or through the weak-key form for the all-zero key that was warned about, which
/// carries no strength.
pub(crate) fn key_object<K: FromKeyMaterial<KEY_LEN>, const KEY_LEN: usize>(
    material: &KeyMaterial<KEY_LEN>,
) -> Result<K, SymmetricCipherError> {
    if material.security_strength() < SecurityStrength::from_bytes(KEY_LEN) {
        K::from_key_material_allow_weak(material)
    } else {
        K::from_key_material(material)
    }
}

/// In the approved-mode CLI, refuses a GCM IV the caller supplied for `service`, an encryption or
/// a GMAC generation, before any input is read; decryption and GMAC verification still take one.
/// IG C.H accepts only IVs the module constructs: "The methods presented in this IG apply to the
/// module's generation of an IV parameter for the AES GCM encryption. When an IV is used for
/// decryption, the responsibility for the IV generation lies with the party that performs the AES
/// GCM encryption therefore none of the SP 800-38D requirements and none of the Scenarios presented
/// in this Guidance are applicable to the module performing the decryption." (Additional Comment
/// 7). Without `--iv` the IV is drawn from the DRBG, its Scenario 2: "The IV may be generated
/// internally at its entirety randomly".
#[cfg(bc_approved_only)]
pub(crate) fn refuse_caller_iv(supplied: bool, service: &str) -> Result<(), CliError> {
    if supplied {
        return Err(CliError::Error(format!(
            "{service} in approved mode generates its own IV (FIPS 140-3 IG C.H); `--iv` and `--iv-file` are for decryption and verification only."
        )));
    }
    Ok(())
}

/// Loads `--iv-file` (raw bytes; hex with `--hex-input`) or `--iv` (hex); the file wins if
/// both are given, as for `--key-file`. `None` when neither is given, which selects the
/// generated, in-band IV. The IV must be exactly `INIT_DATA_LEN` bytes.
///
/// As for CCM's `--nonce-file`, a trailing newline in a raw file is part of the IV, and is
/// warned about, because a file written with `echo` rather than `echo -n` is the usual way to
/// get one.
pub(crate) fn load_iv<const INIT_DATA_LEN: usize>(
    iv: &Option<String>,
    iv_file: &Option<String>,
) -> Result<Option<[u8; INIT_DATA_LEN]>, CliError> {
    load_init_data(iv, iv_file, "IV", "iv")
}

/// [`load_iv`] for a command whose flags are `--nonce` / `--nonce-file` first and `--iv` only as
/// an alias: the same loading, with messages that say "nonce".
pub(crate) fn load_nonce<const INIT_DATA_LEN: usize>(
    nonce: &Option<String>,
    nonce_file: &Option<String>,
) -> Result<Option<[u8; INIT_DATA_LEN]>, CliError> {
    load_init_data(nonce, nonce_file, "nonce", "nonce")
}

/// The body of [`load_iv`] and [`load_nonce`]; `what` names the value in messages and `flag` the
/// option that carries it inline.
fn load_init_data<const INIT_DATA_LEN: usize>(
    value: &Option<String>,
    file: &Option<String>,
    what: &str,
    flag: &str,
) -> Result<Option<[u8; INIT_DATA_LEN]>, CliError> {
    let bytes = if let Some(file) = file {
        let bytes = read_input_file(file)?;
        if !hex_input() && bytes.last() == Some(&b'\n') {
            eprintln!(
                "Warning: {what} file '{file}' ends with a newline byte (0x0a), which is used as \
                 part of the {what}. If that is not intended, write it with `printf` or `echo -n`."
            );
        }
        bytes
    } else if let Some(v) = value {
        decode_hex_arg(v, flag)?
    } else {
        return Ok(None);
    };
    let init_data = bytes.as_slice().try_into().map_err(|_| {
        CliError::Error(format!(
            "{what} is {} bytes; this mode requires exactly {INIT_DATA_LEN}.",
            bytes.len()
        ))
    })?;
    Ok(Some(init_data))
}

/// Starts an encryptor from the key's constructors: `create_nonce` under `iv` when one was
/// supplied, and otherwise `create` under a fresh IV from the OS-backed DRBG. A generated IV comes
/// back for the caller to write ahead of the ciphertext; a supplied one does not, since it is the
/// caller's to carry.
pub(crate) fn start_encryptor<E, const INIT_DATA_LEN: usize>(
    iv: Option<[u8; INIT_DATA_LEN]>,
    create: impl FnOnce(&mut dyn RNG) -> Result<([u8; INIT_DATA_LEN], E), SymmetricCipherError>,
    create_nonce: impl FnOnce(&[u8; INIT_DATA_LEN]) -> E,
) -> Result<(E, Option<[u8; INIT_DATA_LEN]>), CliError> {
    match iv {
        Some(iv) => Ok((create_nonce(&iv), None)),
        None => create(&mut HashDRBG_SHA512::new_from_os())
            .map(|(iv, enc)| (enc, Some(iv)))
            .map_err(|e| CliError::Error(format!("couldn't start encryption: {e:?}"))),
    }
}

/// Encrypts stdin to stdout through `enc`, a worker the command's key has already made, writing
/// `generated_iv` first when there is one.
///
/// `INIT_DATA_LEN` is the mode's: one block for CBC, 0 for ECB. `generated_iv` is `None` when the
/// IV was supplied with `--iv`, or when the mode has none, and then nothing is written ahead of
/// the ciphertext; see [`start_encryptor`]. `aligned_mode` names a mode whose input must be a
/// whole number of blocks, for the error that reports a partial one (ECB under `NoPadding`); it is
/// `None` for a padded mode, which takes any length.
pub(crate) fn encrypt_stream<E, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>(
    enc: E,
    generated_iv: Option<&[u8; INIT_DATA_LEN]>,
    output_hex: bool,
    aligned_mode: Option<&str>,
) -> Result<(), CliError>
where
    E: SymmetricCipherEncryptor<INIT_DATA_LEN, BLOCK_LEN>,
{
    encrypt_stream_bounded::<E, INIT_DATA_LEN, BLOCK_LEN>(
        enc, generated_iv, output_hex, aligned_mode, None,
    )
}

/// A bound on how much one invocation may encrypt under its key, for an algorithm whose
/// standard limits the data a key may protect: the command refuses input past `max_bytes` with
/// `message` on stderr and an error exit, before any byte past the bound is processed.
pub(crate) struct InputLimit {
    pub(crate) max_bytes: u64,
    pub(crate) message: &'static str,
}

/// SP 800-67 Rev 2 Sec 3.4: "One key bundle shall not be used to apply cryptographic protection
/// (e.g., encrypt) more than 2^20 64-bit data blocks", 8 MiB for a mode that passes each 8 bytes
/// of input through TDEA once (ECB, CBC, CFB64, OFB, CTR). The bound counts blocks the cipher
/// processes, so a mode that invokes TDEA more often per byte has a lower figure below. The
/// command is the one place that sees a bundle's whole use within an invocation, so it holds the
/// input to that; it cannot count across invocations.
pub(crate) const TDEA_LIMIT: InputLimit = InputLimit {
    max_bytes: 1 << 23,
    message: "TDEA: one key bundle may protect at most 2^20 blocks (8 MiB; SP 800-67 Rev 2 Sec \
              3.4), and the input exceeds that",
};

/// The same bound for a padded mode, whose padding adds up to one block: one byte less, so the
/// padded message still fits.
pub(crate) const TDEA_LIMIT_PADDED: InputLimit =
    InputLimit { max_bytes: (1 << 23) - 1, message: TDEA_LIMIT.message };

/// The bound for CFB8, which enciphers one block per byte (SP 800-38A Sec 6.3, `s = 8`): 2^20
/// blocks is 2^20 bytes, 1 MiB.
pub(crate) const TDEA_LIMIT_CFB8: InputLimit = InputLimit {
    max_bytes: 1 << 20,
    message: "TDEA: one key bundle may protect at most 2^20 blocks (SP 800-67 Rev 2 Sec 3.4), and \
              CFB8 enciphers one block per byte, so the input exceeds that at 1 MiB",
};

/// The bound for TKW, whose wrapping function makes six TDEA calls per 4-byte semiblock of
/// plaintext (SP 800-38F Algorithm 7, `s = 6(n - 1)`): 2^20 blocks is `2^20 / 6` semiblocks,
/// 699,048 bytes.
pub(crate) const TDEA_LIMIT_TKW: InputLimit = InputLimit {
    max_bytes: (1 << 20) / 6 * 4,
    message: "TDEA: one key bundle may protect at most 2^20 blocks (SP 800-67 Rev 2 Sec 3.4), and \
              TKW makes six TDEA calls per 4-byte block of input, so the input exceeds that at \
              699,048 bytes",
};

/// [`encrypt_stream`] under an [`InputLimit`]: the running input total is checked against the
/// bound before each chunk is encrypted, so nothing past it is ever written.
pub(crate) fn encrypt_stream_bounded<E, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>(
    mut enc: E,
    generated_iv: Option<&[u8; INIT_DATA_LEN]>,
    output_hex: bool,
    aligned_mode: Option<&str>,
    limit: Option<&InputLimit>,
) -> Result<(), CliError>
where
    E: SymmetricCipherEncryptor<INIT_DATA_LEN, BLOCK_LEN>,
{
    // A generated IV goes out ahead of the ciphertext, so `decrypt` can pick it up. A supplied
    // one is the caller's to carry. (Nothing for ECB.)
    if let Some(iv) = generated_iv {
        write_bytes_or_hex(iv, output_hex)?;
    }

    const { assert!(CHUNK_LEN.is_multiple_of(BLOCK_LEN), "the chunk must be whole blocks") };
    let mut out = [0u8; CHUNK_LEN];
    let mut seen: u64 = 0;
    let total = stream_chunks(|data| {
        seen += data.len() as u64;
        if let Some(limit) = limit
            && seen > limit.max_bytes
        {
            return Err(CliError::Error(limit.message.to_string()));
        }
        // Cannot fail: `out` has room for every whole block of `data` plus the fewer than
        // `BLOCK_LEN` bytes held over from the last call, and none of these modes has a per-IV
        // data limit.
        let written = enc.do_encrypt_out(data, &mut out).unwrap();
        write_bytes_or_hex(&out[..written], output_hex)
    })?;

    if let Some(mode) = aligned_mode {
        check_aligned::<BLOCK_LEN>(mode, total)?;
    }
    // The padded final block; under `NoPadding` an aligned message has none, and this reports 0.
    let last =
        enc.do_encrypt_final().map_err(|e| CliError::Error(format!("encryption failed: {e:?}")))?;
    write_bytes_or_hex(&last, output_hex)?;

    finish(output_hex)
}

/// Decrypts stdin to stdout through the worker `make_decryptor` gives for the init data (the IV):
/// `iv` if it was supplied, else the first `INIT_DATA_LEN` bytes of input -- one block for CBC,
/// nothing for ECB. `aligned_mode` is as for [`encrypt_stream`].
pub(crate) fn decrypt_stream<D, const INIT_DATA_LEN: usize, const BLOCK_LEN: usize>(
    iv: Option<[u8; INIT_DATA_LEN]>,
    make_decryptor: impl FnOnce(&[u8; INIT_DATA_LEN]) -> D,
    output_hex: bool,
    aligned_mode: Option<&str>,
) -> Result<(), CliError>
where
    D: SymmetricCipherDecryptor<INIT_DATA_LEN, BLOCK_LEN>,
{
    let iv = match iv {
        Some(iv) => iv,
        None => {
            // The leading bytes are the IV, not ciphertext. (None for ECB: the read is skipped.)
            let mut iv = [0u8; INIT_DATA_LEN];
            if INIT_DATA_LEN > 0
                && let Err(e) = io::stdin().read_exact(&mut iv)
            {
                return Err(CliError::Error(format!(
                    "input too short to contain the {INIT_DATA_LEN}-byte IV that `encrypt` \
                     writes as its first block ({e}). If the IV is held separately, pass it with --iv."
                )));
            }
            iv
        }
    };

    let mut dec = make_decryptor(&iv);

    let mut out = [0u8; CHUNK_LEN];
    let total = stream_chunks(|data| {
        // Cannot fail: the decryptor releases no more than it is given plus what it holds over
        // (under one block buffered, and one whole block held back in case it is the last), and
        // that never exceeds `out`.
        let written = dec.do_decrypt_out(data, &mut out).unwrap();
        write_bytes_or_hex(&out[..written], output_hex)
    })?;

    if let Some(mode) = aligned_mode {
        check_aligned::<BLOCK_LEN>(mode, total)?;
    }
    // Releases the block held back above, unpadded; under `NoPadding` all of it is data. A
    // padded ciphertext that is unaligned or has malformed padding fails here.
    let mut last = [0u8; BLOCK_LEN];
    let last_len = dec.do_decrypt_final_out(&mut last).map_err(|e| {
        // Flush what was already written first, as `check_aligned` does, so the error follows it.
        let _ = io::stdout().flush();
        CliError::Verbatim(format!("\nError: decryption failed: {e:?}"))
    })?;
    write_bytes_or_hex(&last[..last_len], output_hex)?;

    finish(output_hex)
}

/// Reads stdin to the end, handing it to `process` in pieces of at most `CHUNK_LEN` bytes, and
/// returns the total number of bytes read, or the first error `process` or the read returns.
/// Pieces need not be block-aligned: the cipher buffers a partial block across calls.
fn stream_chunks(
    mut process: impl FnMut(&[u8]) -> Result<(), CliError>,
) -> Result<usize, CliError> {
    let mut buf = [0u8; CHUNK_LEN];
    let mut total = 0usize;
    loop {
        let n = io::stdin()
            .read(&mut buf)
            .map_err(|e| CliError::Error(format!("failed to read from stdin: {e}")))?;
        if n == 0 {
            return Ok(total);
        }
        total += n;
        process(&buf[..n])?;
    }
}

/// An error if `total` is not a whole number of blocks, for a mode that is defined only on whole
/// blocks and pads nothing. `NoPadding` would also refuse it at `do_*_final`, but without saying
/// how many bytes were left over.
fn check_aligned<const BLOCK_LEN: usize>(mode: &str, total: usize) -> Result<(), CliError> {
    if !total.is_multiple_of(BLOCK_LEN) {
        // Everything before the misaligned tail has already been written (bar the one block a
        // decryptor holds back until `do_decrypt_final_out`), and in hex mode is
        // still sitting in stdout's line buffer with no newline to release it. Flush first so the
        // output and the error come out in order rather than the error landing inside it.
        let _ = io::stdout().flush();
        return Err(CliError::Verbatim(format!(
            "\nError: input to {mode} must be a whole number of {BLOCK_LEN}-byte blocks (data contained {} trailing byte(s)).",
            total % BLOCK_LEN
        )));
    }
    Ok(())
}

/// Flushes stdout, and adds the trailing newline the hex-output commands all emit.
fn finish(output_hex: bool) -> Result<(), CliError> {
    if output_hex {
        write_stdout(b"\n")?;
    }
    flush_stdout()
}
