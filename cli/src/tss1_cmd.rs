//! The `tss1-011b` and `tss1-011d` subcommands: threshold secret sharing as OASIS SAM TSS v1.0
//! specifies it. `split` reads a secret from stdin and writes one share to each named file;
//! `recombine` reads the named share files and writes the secret to stdout.
//!
//! Neither streams: a secret is at most 65,534 bytes, and a split computes every share of a byte
//! of it together. The secret and the shares are held in buffers wiped when dropped, and the hex
//! of a share is built in a wiped stack buffer.

use crate::helpers::{CHUNK_LEN, finish_stdout, hex_input, write_secret_bytes_or_hex};
use bouncycastle::core::hex;
use bouncycastle::core::key_material::SecretVec;
use bouncycastle::rng::HashDRBG_SHA512;
use bouncycastle::symmetric::tss1::{MAX_SECRET_LEN, TSS1, TSS1Polynomial};
use bouncycastle_utils::secret::Secret;
use clap::ValueEnum;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::num::NonZeroU8;
use std::process::exit;

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum TSS1Action {
    /// Split the secret on stdin into one share per FILE.
    Split,
    /// Recombine the secret from the share FILEs, to stdout.
    Recombine,
}

pub(crate) fn tss1_cmd<P: TSS1Polynomial>(
    action: &TSS1Action,
    threshold: u8,
    files: &[String],
    output_hex: bool,
) {
    let Some(threshold) = NonZeroU8::new(threshold) else {
        eprintln!("Error: the threshold must be from 1 to 255.");
        exit(-1);
    };
    match action {
        TSS1Action::Split => split::<P>(threshold, files, output_hex),
        TSS1Action::Recombine => recombine::<P>(threshold, files, output_hex),
    }
}

fn split<P: TSS1Polynomial>(threshold: NonZeroU8, files: &[String], output_hex: bool) {
    // The IDs are the files' places, 1 to n, so n is a u8 from the threshold to 255.
    let n = match u8::try_from(files.len()).ok().and_then(NonZeroU8::new) {
        Some(n) if n >= threshold => n,
        _ => {
            eprintln!(
                "Error: split writes from {threshold} (the threshold) to 255 share files; {} were named.",
                files.len()
            );
            exit(-1);
        }
    };
    for (i, file) in files.iter().enumerate() {
        if files[..i].contains(file) {
            eprintln!("Error: the share file '{file}' is named twice.");
            exit(-1);
        }
    }

    // All created before the secret is read, so that a name that is taken fails first.
    let mut outputs = Vec::with_capacity(files.len());
    for file in files {
        match create_share_file(file) {
            Ok(output) => outputs.push(output),
            Err(e) => {
                remove_files(&files[..outputs.len()]);
                eprintln!("Error: couldn't create the share file '{file}': {e}");
                exit(-1);
            }
        }
    }

    let result = read_secret(&mut io::stdin().lock(), MAX_SECRET_LEN, "stdin", "the secret")
        .and_then(|secret| {
            TSS1::<P>::split(&secret, threshold, n, &mut HashDRBG_SHA512::new_from_os())
                .map_err(|e| format!("couldn't split the secret: {e}"))
        })
        .and_then(|shares| {
            for ((share, output), file) in shares.iter().zip(outputs.iter_mut()).zip(files) {
                write_share(output, share, output_hex)
                    .map_err(|e| format!("couldn't write the share file '{file}': {e}"))?;
            }
            Ok(())
        });
    // The secret and the shares were dropped, and so wiped, within the closures.
    if let Err(message) = result {
        drop(outputs);
        remove_files(files);
        eprintln!("Error: {message}");
        exit(-1);
    }
}

fn recombine<P: TSS1Polynomial>(threshold: NonZeroU8, files: &[String], output_hex: bool) {
    // Only the first `threshold` are read: they are the shares the library would use.
    let Some(used) = files.get(..usize::from(threshold.get())) else {
        eprintln!(
            "Error: recombine needs {threshold} (the threshold) share files; {} were named.",
            files.len()
        );
        exit(-1);
    };
    let mut shares = Vec::with_capacity(used.len());
    for file in used {
        let share = File::open(file)
            .map_err(|e| format!("couldn't open the share file '{file}': {e}"))
            .and_then(|mut f| {
                read_secret(
                    &mut f,
                    MAX_SECRET_LEN + 1,
                    &format!("the share file '{file}'"),
                    "a share",
                )
            });
        match share {
            Ok(share) => shares.push(share),
            Err(message) => {
                drop(shares);
                eprintln!("Error: {message}");
                exit(-1);
            }
        }
    }

    let refs: Vec<&[u8]> = shares.iter().map(|share| &**share).collect();
    let recombined = TSS1::<P>::recombine(&refs, threshold);
    drop(refs);
    drop(shares);
    let secret = recombined.unwrap_or_else(|e| {
        eprintln!("Error: couldn't recombine the secret: {e}");
        exit(-1);
    });
    let written = write_secret_bytes_or_hex(&secret, output_hex);
    // `exit` runs no destructors, so the secret is dropped before a failed write exits.
    drop(secret);
    finish_stdout(written);
}

/// A new file for a share: created only if `path` does not exist, so that no earlier share is
/// overwritten, and on Unix readable and writable by its owner alone, since a share is a secret.
fn create_share_file(path: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Removes the share files a failed split created, so that no partial set is left.
fn remove_files(files: &[String]) {
    for file in files {
        // The error, if any, is the one being reported; a file that cannot be removed is no worse.
        let _ = fs::remove_file(file);
    }
}

/// A share to its file, raw or as hex, the hex built a chunk at a time in a wiped buffer.
fn write_share(output: &mut File, share: &[u8], output_hex: bool) -> io::Result<()> {
    if !output_hex {
        return output.write_all(share);
    }
    let mut text = Secret::<[u8; 2 * CHUNK_LEN]>::new();
    for chunk in share.chunks(CHUNK_LEN) {
        let len = hex::encode_out(chunk, &mut *text).map_err(io::Error::other)?;
        output.write_all(&text[..len])?;
    }
    Ok(())
}

/// All of `source` into a buffer wiped on drop, refused past `limit` bytes: its raw bytes, or its
/// hex decoding under `--hex-input`. `what` names the source and `kind` the value in messages.
fn read_secret(
    source: &mut impl Read,
    limit: usize,
    what: &str,
    kind: &str,
) -> Result<SecretVec, String> {
    let too_long = || format!("{what} is longer than the {limit} bytes {kind} may be");
    // Hex takes two characters a byte, and whitespace and `\x` prefixes more: eight a byte is
    // room for any layout of them.
    let text_limit = if hex_input() { 8 * limit } else { limit };
    // One byte past the limit, so that filling it says the input is too long.
    let mut text = SecretVec::new(text_limit + 1);
    let mut len = 0;
    while len < text.len() {
        match source.read(&mut text[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("couldn't read {what}: {e}")),
        }
    }
    if len > text_limit {
        return Err(too_long());
    }
    text.truncate(len);
    if !hex_input() {
        return Ok(text);
    }
    let mut value = SecretVec::new(hex::decode_out_len(len));
    let len = hex::decode_out(&*text, &mut value)
        .map_err(|e| format!("{what} is not valid hex (given --hex-input): {e}"))?;
    value.truncate(len);
    if len > limit {
        return Err(too_long());
    }
    Ok(value)
}
