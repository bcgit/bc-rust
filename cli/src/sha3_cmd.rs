//! The SHA-3 family subcommands: `sha3-*`, `shake*`, `cshake*`, `tuplehash*`, `tuplehashxof*`,
//! `parallelhash*` and `parallelhashxof*`.

use bouncycastle::core::traits::{Hash, XOF, XOFSqueezer};

use bouncycastle::digest::sha3::{
    CSHAKE128, CSHAKE256, SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256,
};
use bouncycastle::digest::sha3::{ParallelHashXOF128, ParallelHashXOF256};
use bouncycastle::digest::sha3::{TupleHashXOF128, TupleHashXOF256};
use core::num::NonZeroUsize;

use crate::error::CliError;
use crate::helpers::{
    decode_hex_arg, read_stdin_all, squeeze_to_stdout, stream_hash, stream_stdin, stream_xof,
};

/// The most a fixed-length SP 800-185 function (KMAC, TupleHash, ParallelHash) will produce
/// here: their output length is bound into the computation before any output, so the library
/// computes it whole, and a request of gigabytes would be an allocation rather than a run. The
/// `*xof` subcommands stream any length.
pub(crate) const MAX_FIXED_OUTPUT_LEN: usize = 1 << 28;

#[allow(non_camel_case_types)]
pub(crate) enum SHA3Variant {
    SHA3_224,
    SHA3_256,
    SHA3_384,
    SHA3_512,
}

/// The security strength that selects a SHAKE-based function's instance: SHAKE128 or SHAKE256,
/// and with them the 128- and 256-bit KMAC, TupleHash and ParallelHash.
#[derive(Clone, Copy)]
pub(crate) enum Strength {
    Bits128,
    Bits256,
}

/// The customization string S of SP 800-185, from `--customization` (the characters) or
/// `--customization-hex` (bytes); empty when neither is given. Both given is an error, since
/// the one would silently win over the other.
pub(crate) fn load_customization(
    text: &Option<String>,
    hex: &Option<String>,
) -> Result<Vec<u8>, CliError> {
    match (text, hex) {
        (Some(_), Some(_)) => Err(CliError::Error(
            "give `--customization` or `--customization-hex`, not both.".to_string(),
        )),
        (Some(text), None) => Ok(text.as_bytes().to_vec()),
        (None, Some(hex)) => decode_hex_arg(hex, "customization-hex"),
        (None, None) => Ok(Vec::new()),
    }
}

fn refuse_long_fixed_output(output_len: usize, xof_command: &str) -> Result<(), CliError> {
    if output_len > MAX_FIXED_OUTPUT_LEN {
        return Err(CliError::Error(format!(
            "this output is computed whole; the command takes at most {MAX_FIXED_OUTPUT_LEN} bytes. Use {xof_command} for a long, streamed output."
        )));
    }
    Ok(())
}

pub(crate) fn sha3_cmd(variant: SHA3Variant, output_hex: bool) -> Result<(), CliError> {
    match variant {
        SHA3Variant::SHA3_224 => stream_hash(SHA3_224::new(), output_hex),
        SHA3Variant::SHA3_256 => stream_hash(SHA3_256::new(), output_hex),
        SHA3Variant::SHA3_384 => stream_hash(SHA3_384::new(), output_hex),
        SHA3Variant::SHA3_512 => stream_hash(SHA3_512::new(), output_hex),
    }
}

pub(crate) fn shake_cmd(
    strength: Strength,
    output_len: usize,
    output_hex: bool,
) -> Result<(), CliError> {
    match strength {
        Strength::Bits128 => stream_xof(SHAKE128::new(), output_len, output_hex),
        Strength::Bits256 => stream_xof(SHAKE256::new(), output_len, output_hex),
    }
}

/// cSHAKE (NIST SP 800-185 Sec 3): SHAKE with a function name N and a customization string S
/// bound in; with both empty it is SHAKE itself.
pub(crate) fn cshake_cmd(
    strength: Strength,
    output_len: usize,
    function_name: &[u8],
    customization: &[u8],
    output_hex: bool,
) -> Result<(), CliError> {
    match strength {
        Strength::Bits128 => {
            stream_xof(CSHAKE128::new(function_name, customization), output_len, output_hex)
        }
        Strength::Bits256 => {
            stream_xof(CSHAKE256::new(function_name, customization), output_len, output_hex)
        }
    }
}

/// TupleHashXOF (SP 800-185 Sec 5.3.1): TupleHash with the length not bound in, so the output
/// streams at any length.
pub(crate) fn tuplehashxof_cmd(
    strength: Strength,
    output_len: usize,
    elements: &[String],
    customization: &[u8],
    output_hex: bool,
) -> Result<(), CliError> {
    let tuple = load_tuple(elements)?;
    match strength {
        Strength::Bits128 => {
            let mut x = TupleHashXOF128::new(customization);
            tuple.iter().for_each(|e| x.do_update_element(e));
            squeeze_to_stdout(x.into_squeezer(), output_len, output_hex)
        }
        Strength::Bits256 => {
            let mut x = TupleHashXOF256::new(customization);
            tuple.iter().for_each(|e| x.do_update_element(e));
            squeeze_to_stdout(x.into_squeezer(), output_len, output_hex)
        }
    }
}

/// ParallelHashXOF (SP 800-185 Sec 6.3.1): ParallelHash with the length not bound in.
pub(crate) fn parallelhashxof_cmd(
    strength: Strength,
    output_len: usize,
    block_size: usize,
    customization: &[u8],
    output_hex: bool,
) -> Result<(), CliError> {
    let block_size = require_block_size(block_size)?;
    match strength {
        Strength::Bits128 => {
            stream_xof(ParallelHashXOF128::new(block_size, customization), output_len, output_hex)
        }
        Strength::Bits256 => {
            stream_xof(ParallelHashXOF256::new(block_size, customization), output_len, output_hex)
        }
    }
}

/// TupleHash (NIST SP 800-185 Sec 5): hashes a *tuple* of strings unambiguously.
///
/// The tuple comes from repeated `--element` flags, each a hex string. With none given, stdin is
/// hashed as a single-element tuple -- which is not the same as hashing those bytes with SHAKE,
/// because the element is length-prefixed.
pub(crate) fn tuplehash_cmd(
    strength: Strength,
    output_len: usize,
    elements: &[String],
    customization: &[u8],
    output_hex: bool,
) -> Result<(), CliError> {
    refuse_long_fixed_output(output_len, "tuplehashxof*")?;
    let tuple = load_tuple(elements)?;
    let refs: Vec<&[u8]> = tuple.iter().map(|v| v.as_slice()).collect();

    // The length is the user's, chosen at run time, so it is bound by the XOF type's final read,
    // which as the first read is the fixed-length function (SP 800-185 Sec 5.3).
    let out = match strength {
        Strength::Bits128 => {
            TupleHashXOF128::new(customization).output_for(&refs).do_output_final(output_len)
        }
        Strength::Bits256 => {
            TupleHashXOF256::new(customization).output_for(&refs).do_output_final(output_len)
        }
    };
    write_out(&out, output_hex)
}

/// The tuple: the `--element` flags decoded, or stdin as the single element.
pub(crate) fn load_tuple(elements: &[String]) -> Result<Vec<Vec<u8>>, CliError> {
    if elements.is_empty() {
        Ok(vec![read_stdin_all()?])
    } else {
        elements.iter().map(|e| decode_hex_arg(e, "element")).collect()
    }
}

/// ParallelHash (NIST SP 800-185 Sec 6): hashes stdin in `block_size`-byte blocks.
///
/// The block size is part of the function, not a tuning knob -- the same input under a different
/// block size gives an unrelated hash, so it must match on both sides.
pub(crate) fn parallelhash_cmd(
    strength: Strength,
    output_len: usize,
    block_size: usize,
    customization: &[u8],
    output_hex: bool,
) -> Result<(), CliError> {
    refuse_long_fixed_output(output_len, "parallelhashxof*")?;
    let block_size = require_block_size(block_size)?;
    match strength {
        // As for TupleHash: a run-time length is the XOF type's final read (Sec 6.3).
        Strength::Bits128 => {
            let mut p = ParallelHashXOF128::new(block_size, customization);
            stream_stdin(|chunk| p.do_update(chunk))?;
            write_out(&p.into_squeezer().do_output_final(output_len), output_hex)
        }
        Strength::Bits256 => {
            let mut p = ParallelHashXOF256::new(block_size, customization);
            stream_stdin(|chunk| p.do_update(chunk))?;
            write_out(&p.into_squeezer().do_output_final(output_len), output_hex)
        }
    }
}

/// SP 800-185 Sec 6.2: B must be greater than zero.
pub(crate) fn require_block_size(block_size: usize) -> Result<NonZeroUsize, CliError> {
    NonZeroUsize::new(block_size).ok_or_else(|| {
        CliError::Error("--block-size must be greater than zero (SP 800-185 Sec 6.2).".to_string())
    })
}

/// Writes the digest as raw bytes or hex, with the trailing newline the other commands emit.
fn write_out(out: &[u8], output_hex: bool) -> Result<(), CliError> {
    crate::helpers::write_bytes_or_hex(out, output_hex)?;
    crate::helpers::write_stdout(b"\n")
}
