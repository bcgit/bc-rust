//! Shared plumbing: how files and stdin are read, how secrets are held, how output is written,
//! and the streaming loops the hash-like commands share.
//!
//! # Input conventions, the same for every subcommand
//!
//! - A value given inline (`--key`, `--iv`, `--nonce`, `--aad`, `--salt`, `--ikm`, `--verify`,
//!   `--element`, `--customization-hex`, ...) is hex.
//! - A value given as a file (`--key-file`, `--iv-file`, `--skfile`, `--sigfile`, ...), or on
//!   stdin where a command reads a key, seed, signature or ciphertext there, is the file's raw
//!   bytes. With the global `--hex-input` flag it is hex text instead, with whitespace, `\x`
//!   prefixes and a trailing newline ignored. There is no guessing: a raw file whose bytes happen
//!   to be hex digits is still raw.
//! - A trailing newline is part of a raw value except where a command says it strips one.
//! - Keys, seeds, private keys, salts and IKM are read into [`SecretBytes`], a `KeyMaterial`
//!   buffer that is zeroized when dropped, and never through a `Vec`; a secret longer than
//!   [`MAX_SECRET_LEN`] is refused.
//! - A read or write failure, a malformed value and a wrong length are reported on stderr with
//!   an `Error:` line and exit status 255; a panic is never the answer to input. Every function
//!   here returns its failure as a [`CliError`] for the command to pass up to `main`, so that
//!   whatever the command holds is dropped before the process ends.

use crate::error::CliError;
use bouncycastle::core::hazmat::do_hazardous_operations;
use bouncycastle::core::hex;
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType, SecretVec};
use bouncycastle::core::security_strength::SecurityStrength;
use bouncycastle::core::traits::{Hash, PrivateKey, XOF, XOFSqueezer};
use bouncycastle_utils::secret::{Secret, zeroize_in_place};
use std::fs::File;
use std::io;
use std::io::{Read, Write};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering};

pub mod aead_cipher_helpers;
pub mod block_mode_helpers;
pub mod kem_helpers;
pub mod stream_mode_helpers;

/// Bytes read from stdin per call, and squeezed per call for an XOF.
pub(crate) const CHUNK_LEN: usize = 1024;

/// The most a secret read from a file, stdin or the command line may be: enough for an ML-DSA-87
/// private key (4896 bytes) in hex with room to spare.
pub(crate) const MAX_SECRET_LEN: usize = 16 * 1024;

/// A secret as read: a zeroized buffer holding up to [`MAX_SECRET_LEN`] bytes, tagged
/// [`KeyType::Unknown`] (or `Zeroized` when all zero); the command re-tags what it makes of it.
pub(crate) type SecretBytes = KeyMaterial<MAX_SECRET_LEN>;

/// The parsed `--hex-input` flag, process-wide: a CLI has one invocation, and `main` stores it
/// before any reader below runs, so no reader can see the default by mistake.
static HEX_INPUT: AtomicBool = AtomicBool::new(false);

/// Records the global `--hex-input` flag for the readers below.
pub(crate) fn set_hex_input(on: bool) {
    HEX_INPUT.store(on, Ordering::Relaxed);
}

/// Whether files and stdin values are hex text rather than raw bytes.
pub(crate) fn hex_input() -> bool {
    HEX_INPUT.load(Ordering::Relaxed)
}

// ---- public (non-secret) input ---------------------------------------------------------------

/// A file's bytes exactly as they are, regardless of `--hex-input`: for the data a command
/// authenticates or hashes rather than a value it decodes.
pub(crate) fn read_file(filename: &str) -> Result<Vec<u8>, CliError> {
    std::fs::read(filename)
        .map_err(|e| CliError::Error(format!("couldn't read file '{filename}': {e}")))
}

/// A file's value: its raw bytes, or its hex decoding under `--hex-input`.
pub(crate) fn read_input_file(filename: &str) -> Result<Vec<u8>, CliError> {
    let bytes = read_file(filename)?;
    if !hex_input() {
        return Ok(bytes);
    }
    hex::decode(&bytes).map_err(|e| {
        CliError::Error(format!("file '{filename}' is not valid hex (given --hex-input): {e:?}"))
    })
}

/// Stdin's value, as [`read_input_file`] for a file.
pub(crate) fn read_input_stdin() -> Result<Vec<u8>, CliError> {
    let bytes = read_stdin_all()?;
    if !hex_input() {
        return Ok(bytes);
    }
    hex::decode(&bytes)
        .map_err(|e| CliError::Error(format!("stdin is not valid hex (given --hex-input): {e:?}")))
}

/// The file `--<flag>` names, where the action cannot do without one; an error if it was not
/// given.
pub(crate) fn required_file<'a>(file: &'a Option<String>, flag: &str) -> Result<&'a str, CliError> {
    file.as_deref().ok_or_else(|| CliError::Error(format!("no {flag} provided.")))
}

/// `--pkfile` and the like where the command cannot fall back to stdin.
pub(crate) fn read_required_file(file: &Option<String>, flag: &str) -> Result<Vec<u8>, CliError> {
    read_input_file(required_file(file, flag)?)
}

/// `--ctxfile`'s bytes, or the empty context, a signature scheme's default, without one.
pub(crate) fn read_ctx(ctxfile: &Option<String>) -> Result<Vec<u8>, CliError> {
    ctxfile.as_ref().map_or(Ok(Vec::new()), |f| read_input_file(f))
}

/// An error if `flag` was given to an action that does not read it, `applies` saying whether
/// this one does and `actions` naming those that do: accepting it would suggest it had been
/// used.
pub(crate) fn refuse_unused_flag(
    flag: &str,
    given: bool,
    applies: bool,
    actions: &str,
) -> Result<(), CliError> {
    if given && !applies {
        return Err(CliError::Error(format!("--{flag} applies to {actions} only.")));
    }
    Ok(())
}

/// The pre-hash of HashML-DSA (FIPS 204 Section 5.4) and HashSLH-DSA (FIPS 205 Section 10.2):
/// the hash must carry at least the parameter set's strength, so SHA-256 and SHAKE128 (at its
/// 32-byte digest) fit the 128-bit sets only.
#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub(crate) enum PreHashAlg {
    Sha256,
    Sha512,
    Shake128,
    Shake256,
}

/// The value from the file when one is named, else from stdin.
pub(crate) fn read_input_file_or_stdin(filename: &Option<String>) -> Result<Vec<u8>, CliError> {
    match filename {
        Some(filename) => read_input_file(filename),
        None => read_input_stdin(),
    }
}

/// Decodes an inline hex argument, naming the flag in the error.
pub(crate) fn decode_hex_arg(value: &str, flag: &str) -> Result<Vec<u8>, CliError> {
    hex::decode(value).map_err(|_| CliError::Error(format!("`--{flag}` must be hex.")))
}

// ---- secret input ----------------------------------------------------------------------------

/// Reads `source` to its end into a fresh `KeyMaterial<N>`, refusing more than `N` bytes
/// ([`MAX_SECRET_LEN`] for a [`SecretBytes`]). `what` names the source for the messages.
fn read_secret_from<const N: usize>(
    source: &mut impl Read,
    what: &str,
) -> Result<KeyMaterial<N>, CliError> {
    let mut secret = KeyMaterial::<N>::new();
    let mut len = 0usize;
    // Why the read stopped short of the end of the input: the closure can return only a
    // `KeyMaterialError`, so it leaves its own failure here. The bytes read before it are in
    // `secret`, which is wiped, its whole buffer, when the return below drops it.
    let mut failure = None;
    let result = do_hazardous_operations(&mut secret, |secret| {
        let buf = secret.ref_to_bytes_mut()?;
        loop {
            let n = match source.read(&mut buf[len..]) {
                Ok(n) => n,
                Err(e) => {
                    failure = Some(CliError::Error(format!("couldn't read {what}: {e}")));
                    return Ok(());
                }
            };
            if n == 0 {
                break;
            }
            len += n;
            if len == buf.len() {
                // Full: anything more is over the limit. (A read of 0 into an empty slice is
                // indistinguishable from end of input, so probe explicitly.)
                let mut probe = [0u8; 1];
                if source.read(&mut probe).unwrap_or(0) != 0 {
                    failure = Some(CliError::Error(format!(
                        "{what} is longer than the {N} bytes a secret may be."
                    )));
                    return Ok(());
                }
                break;
            }
        }
        secret.set_key_len(len)?;
        secret.set_key_type(KeyType::Unknown)
    });
    if let Some(e) = failure {
        return Err(e);
    }
    secret_tagging_error(result, what)?;
    Ok(secret)
}

/// The hex decoding of `text`, into a fresh `KeyMaterial<N>`: the decoder writes straight into
/// the zeroized buffer, so the plaintext of the secret is never in a `Vec`.
fn decode_secret_hex<const N: usize>(text: &[u8], what: &str) -> Result<KeyMaterial<N>, CliError> {
    let mut secret = KeyMaterial::<N>::new();
    // As in `read_secret_from`: a decoder that stops part-way may have written into `secret`,
    // which the return below drops, and so wipes.
    let mut failure = None;
    let result = do_hazardous_operations(&mut secret, |secret| {
        let out = secret.ref_to_bytes_mut()?;
        let len = match hex::decode_out(text, out) {
            Ok(len) => len,
            Err(e) => {
                failure = Some(CliError::Error(format!("{what} is not valid hex: {e:?}")));
                return Ok(());
            }
        };
        secret.set_key_len(len)?;
        secret.set_key_type(KeyType::Unknown)
    });
    if let Some(e) = failure {
        return Err(e);
    }
    secret_tagging_error(result, what)?;
    Ok(secret)
}

/// `set_key_len` and `set_key_type` refuse nothing a reader can cause except an all-zero value,
/// which they tag `Zeroized` and report; that is a value, not an error, so it passes.
fn secret_tagging_error(
    result: Result<(), bouncycastle::core::errors::KeyMaterialError>,
    what: &str,
) -> Result<(), CliError> {
    use bouncycastle::core::errors::KeyMaterialError;
    match result {
        Ok(()) | Err(KeyMaterialError::ActingOnZeroizedKey) => Ok(()),
        Err(e) => Err(CliError::Error(format!("couldn't hold {what} as key material: {e:?}"))),
    }
}

/// A secret from a file: its raw bytes, or its hex decoding under `--hex-input`.
pub(crate) fn read_secret_file(filename: &str) -> Result<SecretBytes, CliError> {
    let mut file = File::open(filename)
        .map_err(|e| CliError::Error(format!("couldn't open file '{filename}': {e}")))?;
    let what = format!("file '{filename}'");
    let raw = read_secret_from(&mut file, &what)?;
    if !hex_input() {
        return Ok(raw);
    }
    decode_secret_hex(raw.ref_to_bytes(), &what)
}

/// `--skfile` where the command cannot take the key from stdin, which carries the message.
pub(crate) fn read_required_secret(
    file: &Option<String>,
    flag: &str,
) -> Result<SecretBytes, CliError> {
    read_secret_file(required_file(file, flag)?)
}

/// A secret from stdin, as [`read_secret_file`] for a file.
pub(crate) fn read_secret_stdin() -> Result<SecretBytes, CliError> {
    let raw = read_secret_from(&mut io::stdin(), "stdin")?;
    if !hex_input() {
        return Ok(raw);
    }
    decode_secret_hex(raw.ref_to_bytes(), "stdin")
}

/// The secret from the file when one is named, else from stdin.
pub(crate) fn read_secret_file_or_stdin(
    filename: &Option<String>,
) -> Result<SecretBytes, CliError> {
    match filename {
        Some(filename) => read_secret_file(filename),
        None => read_secret_stdin(),
    }
}

/// [`read_secret_file_or_stdin`] into a buffer of `N` bytes, for a secret longer than
/// [`MAX_SECRET_LEN`] may be (a FrodoKEM private key). Hex is read as text into one such buffer
/// and decoded into another.
pub(crate) fn read_large_secret_file_or_stdin<const N: usize>(
    filename: &Option<String>,
) -> Result<KeyMaterial<N>, CliError> {
    let (raw, what) = match filename {
        Some(filename) => {
            let mut file = File::open(filename)
                .map_err(|e| CliError::Error(format!("couldn't open file '{filename}': {e}")))?;
            let what = format!("file '{filename}'");
            (read_secret_from::<N>(&mut file, &what)?, what)
        }
        None => (read_secret_from::<N>(&mut io::stdin(), "stdin")?, "stdin".to_string()),
    };
    if !hex_input() {
        return Ok(raw);
    }
    decode_secret_hex::<N>(raw.ref_to_bytes(), &what)
}

/// A secret given inline, in hex. The command line is visible to other users and kept in shell
/// history, which the help texts say; this only decodes what was given.
pub(crate) fn decode_hex_secret(value: &str, flag: &str) -> Result<SecretBytes, CliError> {
    decode_secret_hex(value.as_bytes(), &format!("`--{flag}`"))
}

/// A secret from `--<flag>-file` or `--<flag>` (hex); the file wins when both are given, as the
/// help texts say. Neither is an error.
pub(crate) fn load_secret(
    inline: &Option<String>,
    file: &Option<String>,
    flag: &str,
) -> Result<SecretBytes, CliError> {
    match (file, inline) {
        (Some(file), _) => read_secret_file(file),
        (None, Some(value)) => decode_hex_secret(value, flag),
        (None, None) => {
            Err(CliError::Error(format!("either `--{flag}` or `--{flag}-file` must be supplied.")))
        }
    }
}

/// `bytes` without one trailing line ending (`\n` or `\r\n`), if it has one. Only the caller
/// knows, by the length it expects, whether that byte is part of the value.
pub(crate) fn strip_trailing_newline(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\r\n").or_else(|| bytes.strip_suffix(b"\n")).unwrap_or(bytes)
}

/// Warns on stderr, then lets the caller carry on, if `key` is empty or all zero bytes. A CLI is
/// used for test vectors and scripting, where such a key is a legitimate thing to want, so this
/// is a warning and not a refusal. Shared by every MAC key loader so they all say the same thing.
///
/// This looks at the bytes, not at [`KeyType::Zeroized`]: the secret readers above tag what they
/// read `Unknown` inside a hazardous-operations closure, which never produces `Zeroized`.
pub(crate) fn warn_if_zeroized_key(key: &impl KeyMaterialTrait) {
    if bouncycastle_utils::ct::ct_eq_zero_bytes(key.ref_to_bytes()) {
        eprintln!(
            "Warning: all-zero (or otherwise zeroized) key provided. Proceeding, but this is not secure."
        );
    }
}

/// The MAC key from `--key-file` or `--key` (hex), tagged as a MAC key with no stated strength
/// (a CLI is used for test vectors and scripting, so the commands build their keys allow-weak).
/// An all-zero key is accepted with a warning, see [`warn_if_zeroized_key`].
///
/// `len` is the algorithm's bound on the key length where it has one (BLAKE2b 1 to 64 bytes,
/// BLAKE2s 1 to 32, BLAKE3 exactly 32), refused here with a message naming the limit rather than
/// as the constructor's error. HMAC and KMAC pass `None`: HMAC hashes a key longer than its block
/// (RFC 2104 Section 2) and KMAC encodes the key's length (SP 800-185 Section 4.2), so any length
/// the secret buffer holds is accepted.
pub(crate) fn load_mac_key(
    key: &Option<String>,
    key_file: &Option<String>,
    len: Option<(&str, RangeInclusive<usize>)>,
) -> Result<SecretBytes, CliError> {
    let mut key = load_secret(key, key_file, "key")?;
    if let Some((alg_name, range)) = len {
        let got = key.key_len();
        if !range.contains(&got) {
            let (min_len, max_len) = (range.start(), range.end());
            return Err(CliError::Error(if min_len == max_len {
                format!("{alg_name} requires a {min_len}-byte key; got {got} bytes.")
            } else {
                format!(
                    "{alg_name} requires a key of {min_len} to {max_len} bytes; got {got} bytes."
                )
            }));
        }
    }
    warn_if_zeroized_key(&key);
    do_hazardous_operations(&mut key, |key| key.set_key_type(KeyType::MACKey))
        .map_err(|e| CliError::Error(format!("couldn't load the key: {e:?}")))?;
    Ok(key)
}

// ---- stdin as data ---------------------------------------------------------------------------

/// One read from stdin into `buf`; a read error is reported, not a panic. Returns 0 at the end.
pub(crate) fn read_stdin_chunk(buf: &mut [u8]) -> Result<usize, CliError> {
    io::stdin().read(buf).map_err(|e| CliError::Error(format!("failed to read from stdin: {e}")))
}

/// Feeds stdin to `sink` in pieces of at most [`CHUNK_LEN`] bytes, so a long input is never
/// held in memory.
pub(crate) fn stream_stdin(mut sink: impl FnMut(&[u8])) -> Result<(), CliError> {
    let mut buf = [0u8; CHUNK_LEN];
    loop {
        let n = read_stdin_chunk(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        sink(&buf[..n]);
    }
}

/// All of stdin, where the whole input must be held anyway.
pub(crate) fn read_stdin_all() -> Result<Vec<u8>, CliError> {
    let mut out = Vec::new();
    stream_stdin(|chunk| out.extend_from_slice(chunk))?;
    Ok(out)
}

// ---- output ----------------------------------------------------------------------------------

/// Writes `bytes` to stdout. A failure is returned for the command to pass up, so that what it
/// holds is dropped before the process ends.
///
/// A closed stdout -- `bc-rust ... | head -c 16` -- is the reader's choice, not a failure of ours,
/// and Unix tools die silently of SIGPIPE in that case. Rust ignores SIGPIPE and reports the
/// condition as an `io::Error` of kind `BrokenPipe` instead, which `print!`, `println!` and an
/// `.unwrap()` on a write all turn into a panic. So every write to stdout in this binary goes
/// through here or [`flush_stdout`], and a broken pipe is [`CliError::BrokenPipe`], a quiet exit
/// with status 0: the reader got what it asked for. Any other write failure is reported and is
/// an error.
///
/// Stdout is std's line-buffered writer, with a 1 KiB buffer: a write shorter than that with no
/// newline is held in the buffer and reaches the file descriptor only on a later write, a flush
/// or the flush std makes at exit, which ignores errors. So a command ends its secret output
/// with [`flush_stdout`], which reports the failure the write did not. What passes through the
/// buffer, a short secret included, is left in it: std frees it at exit without wiping it.
pub(crate) fn write_stdout(bytes: &[u8]) -> Result<(), CliError> {
    io::stdout().write_all(bytes).map_err(stdout_error)
}

/// Flushes stdout; see [`write_stdout`] for the broken-pipe behaviour.
pub(crate) fn flush_stdout() -> Result<(), CliError> {
    io::stdout().flush().map_err(stdout_error)
}

/// `println!` without the panic: `text` and a newline, through [`write_stdout`].
pub(crate) fn println_stdout(text: &str) -> Result<(), CliError> {
    write_stdout(text.as_bytes())?;
    write_stdout(b"\n")
}

/// A failed write to stdout, as [`write_stdout`] describes.
fn stdout_error(e: io::Error) -> CliError {
    if e.kind() == io::ErrorKind::BrokenPipe {
        return CliError::BrokenPipe;
    }
    CliError::Error(format!("failed to write to stdout: {e}"))
}

pub(crate) fn write_bytes_or_hex(bytes: &[u8], output_hex: bool) -> Result<(), CliError> {
    if output_hex { write_stdout(hex::encode(bytes).as_bytes()) } else { write_stdout(bytes) }
}

/// [`write_bytes_or_hex`] for a secret (a private key, a shared secret): the hex form is built
/// in a stack buffer that is wiped, a chunk at a time, rather than in a heap `String` that is
/// freed as it stands, and each digit is computed, not looked up by the secret nibble.
pub(crate) fn write_secret_bytes_or_hex(bytes: &[u8], output_hex: bool) -> Result<(), CliError> {
    if !output_hex {
        return write_stdout(bytes);
    }
    let mut hex = Secret::<[u8; 2 * CHUNK_LEN]>::new();
    for chunk in bytes.chunks(CHUNK_LEN) {
        for (i, b) in chunk.iter().enumerate() {
            hex[2 * i] = hex_digit(b >> 4);
            hex[2 * i + 1] = hex_digit(b & 0x0f);
        }
        write_stdout(&hex[..2 * chunk.len()])?;
    }
    Ok(())
}

/// A private key's encoding to stdout, raw or as hex: it is encoded into a wiped buffer, not
/// returned by value, and written by [`write_secret_bytes_or_hex`].
pub(crate) fn write_private_key<SK: PrivateKey<SK_LEN>, const SK_LEN: usize>(
    sk: &SK,
    output_hex: bool,
) -> Result<(), CliError> {
    let mut bytes = Secret::<[u8; SK_LEN]>::new();
    let len = sk.encode_out(&mut bytes);
    write_secret_bytes_or_hex(&bytes[..len], output_hex)
}

/// Overwrites `bytes` with zeros through volatile writes, for a secret held in a `Vec`, which
/// is not wiped when it is freed.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        zeroize_in_place(b);
    }
}

/// All of stdin, as raw bytes, for a secret of any length, in a buffer wiped when it is dropped.
/// A `SecretVec` is never reallocated, so the input moves to one twice the size when it fills
/// one, and the buffer it outgrew is wiped as it is dropped.
pub(crate) fn read_secret_stdin_all() -> Result<SecretVec, CliError> {
    let mut stdin = io::stdin().lock();
    let mut buf = SecretVec::new(4 * CHUNK_LEN);
    let mut len = 0;
    loop {
        if len == buf.len() {
            let mut bigger = SecretVec::new(2 * len);
            bigger[..len].copy_from_slice(&buf);
            buf = bigger;
        }
        match stdin.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(CliError::Error(format!("couldn't read stdin: {e}"))),
        }
    }
    buf.truncate(len);
    Ok(buf)
}

/// The lower-case hex digit of the nibble `n`, with no branch or table on its value: '0'..'9'
/// is `48 + n` and 'a'..'f' is `48 + n + 39`, and the mask is all ones exactly when `n > 9`.
fn hex_digit(n: u8) -> u8 {
    b'0' + n + ((((9i16 - n as i16) >> 8) as u8) & 39)
}

/// Writes `bytes`, raw or as hex, to a new file `filename`; a failure names the path.
pub(crate) fn write_bytes_or_hex_to_file(
    bytes: &[u8],
    filename: &str,
    output_hex: bool,
) -> Result<(), CliError> {
    File::create(filename)
        .and_then(|mut file| {
            if output_hex {
                file.write_all(hex::encode(bytes).as_bytes())
            } else {
                file.write_all(bytes)
            }
        })
        .map_err(|e| CliError::Error(format!("couldn't write file '{filename}': {e}")))
}

// ---- seeds -----------------------------------------------------------------------------------

/// Why a seed was refused.
pub(crate) enum SeedError {
    /// Its length, which is the only thing checked, and the one refusal a caller with another
    /// reading of the bytes (a private key that may also be a seed) passes over.
    Length { got: usize },
    /// The seed could not be held or tagged as key material.
    Other(CliError),
}

/// A `SEED_LEN`-byte seed from its bytes, which the caller has already read (raw, or decoded
/// from hex under `--hex-input`). One trailing newline is tolerated, since a seed file written
/// with `echo` has one.
///
/// A seed is required to be unpredictable at the parameter set's strength; the CLI cannot know
/// whether it is, so an all-zero seed is accepted with a warning, which is what test vectors
/// need. The approved-mode CLI refuses one: it has no strength to give the key, and no approved
/// key generation produced it.
pub(crate) fn parse_seed<const SEED_LEN: usize>(
    bytes: &[u8],
) -> Result<KeyMaterial<SEED_LEN>, SeedError> {
    let bytes = if bytes.len() == SEED_LEN + 1 { strip_trailing_newline(bytes) } else { bytes };
    if bytes.len() != SEED_LEN {
        return Err(SeedError::Length { got: bytes.len() });
    }
    let seed = KeyMaterial::<SEED_LEN>::from_bytes_as_type(bytes, KeyType::Seed).map_err(|e| {
        SeedError::Other(CliError::Error(format!("couldn't hold the seed as key material: {e:?}")))
    })?;
    if seed.key_type() != KeyType::Zeroized && seed.security_strength() >= SecurityStrength::_256bit
    {
        return Ok(seed);
    }
    #[cfg(bc_approved_only)]
    {
        Err(SeedError::Other(CliError::Error(
            "the seed is all zero, which approved mode refuses: a seed must be one that the key \
             generation of a validated module produced."
                .to_string(),
        )))
    }
    #[cfg(not(bc_approved_only))]
    {
        let mut seed = seed;
        eprintln!(
            "Warning: low entropy seed provided. We'll still process it, but it may be insecure."
        );
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed)?;
            seed.set_security_strength(SecurityStrength::_256bit)
        })
        .map_err(|e| SeedError::Other(CliError::Error(format!("couldn't tag the seed: {e:?}"))))?;
        Ok(seed)
    }
}

/// The report for a refused seed.
pub(crate) fn seed_error<const SEED_LEN: usize>(e: SeedError) -> CliError {
    match e {
        SeedError::Length { got } => CliError::Error(format!(
            "the seed must be {SEED_LEN} bytes (raw, or hex with --hex-input), got {got} bytes."
        )),
        SeedError::Other(e) => e,
    }
}

// ---- streaming loops -------------------------------------------------------------------------

/// Streams stdin through a [`Hash`] and writes the digest to stdout (hex or binary), followed by
/// a newline. Used by the SHA-2, SHA-3, SM3, RIPEMD and Ascon-Hash256 subcommands.
pub(crate) fn stream_hash(mut hasher: impl Hash, output_hex: bool) -> Result<(), CliError> {
    stream_stdin(|chunk| hasher.do_update(chunk))?;
    let out = hasher.do_final();
    write_bytes_or_hex(&out, output_hex)?;
    write_stdout(b"\n")
}

/// Streams stdin through an [`XOF`] and squeezes `output_len` bytes to stdout (hex or binary),
/// followed by a newline. Used by the SHAKE, cSHAKE, the SP 800-185 XOFs and Ascon-XOF128/CXOF128
/// subcommands.
pub(crate) fn stream_xof(
    mut xof: impl XOF,
    output_len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    stream_stdin(|chunk| xof.do_update(chunk))?;
    squeeze_to_stdout(xof.into_squeezer(), output_len, output_hex)
}

/// Writes `output_len` bytes of `squeezer` to stdout in [`CHUNK_LEN`] pieces, followed by a
/// newline, so the output is never held whole and a very long one is a long run rather than an
/// allocation.
pub(crate) fn squeeze_to_stdout(
    mut squeezer: impl XOFSqueezer,
    output_len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    let mut buf = [0u8; CHUNK_LEN];
    let mut left = output_len;
    while left > 0 {
        let n = left.min(CHUNK_LEN);
        squeezer.do_output_out(&mut buf[..n]);
        write_bytes_or_hex(&buf[..n], output_hex)?;
        left -= n;
    }
    write_stdout(b"\n")
}

#[cfg(test)]
mod tests {
    use super::{MAX_SECRET_LEN, decode_secret_hex, hex_digit, read_secret_from};
    use crate::error::CliError;
    use bouncycastle::core::key_material::KeyMaterialTrait;
    use std::io::{self, Read};

    /// Gives `prefix`, then fails every read with `error`, as a file on a failing disk or a pipe
    /// whose writer died would.
    struct FailsAfter<'a> {
        prefix: &'a [u8],
        error: io::ErrorKind,
    }

    impl Read for FailsAfter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.prefix.is_empty() {
                return Err(io::Error::new(self.error, "the source failed"));
            }
            let n = self.prefix.len().min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[..n]);
            self.prefix = &self.prefix[n..];
            Ok(n)
        }
    }

    fn message(result: Result<impl Sized, CliError>) -> String {
        match result {
            Err(CliError::Error(message)) => message,
            Err(_) => panic!("not an `Error`"),
            Ok(_) => panic!("succeeded"),
        }
    }

    // Each failure is returned to the caller, with the partly filled buffer dropped on the way,
    // rather than ending the process: a test harness whose process had ended would report no
    // result at all.

    #[test]
    fn a_read_that_fails_part_way_is_returned() {
        let mut source = FailsAfter { prefix: &[0x5a; 100], error: io::ErrorKind::Other };
        assert_eq!(
            message(read_secret_from::<MAX_SECRET_LEN>(&mut source, "the source")),
            "couldn't read the source: the source failed"
        );
    }

    #[test]
    fn a_secret_one_byte_over_the_limit_is_returned_as_an_error() {
        let long = vec![0x5a; MAX_SECRET_LEN + 1];
        assert_eq!(
            message(read_secret_from::<MAX_SECRET_LEN>(&mut &long[..], "the source")),
            format!("the source is longer than the {MAX_SECRET_LEN} bytes a secret may be.")
        );
        let full = &long[..MAX_SECRET_LEN];
        match read_secret_from::<MAX_SECRET_LEN>(&mut &full[..], "the source") {
            Ok(secret) => assert_eq!(secret.key_len(), MAX_SECRET_LEN),
            Err(_) => panic!("a secret at the limit is refused"),
        }
    }

    #[test]
    fn hex_that_fails_part_way_is_returned_as_an_error() {
        // The decoder has written the first bytes into the buffer when it meets the bad digit.
        assert_eq!(
            message(decode_secret_hex::<MAX_SECRET_LEN>(b"00112233zz", "the value")),
            "the value is not valid hex: InvalidHexCharacter(8)"
        );
    }

    #[test]
    fn hex_digit_is_the_lower_case_digit_of_every_nibble() {
        for (n, expected) in b"0123456789abcdef".iter().enumerate() {
            assert_eq!(hex_digit(n as u8), *expected, "nibble {n}");
        }
    }
}
