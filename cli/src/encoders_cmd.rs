use bouncycastle::core::base64;
use bouncycastle::core::hex;

use crate::error::CliError;
use crate::helpers::{read_stdin_chunk as read_chunk, write_stdout};

pub(crate) fn hex_encode_cmd() -> Result<(), CliError> {
    // Stream from stdin to stdout in chunks of 1 kb. Hex has no state to carry: every byte
    // becomes exactly two characters, so the chunking is invisible.
    let mut buf = [0u8; 1024];
    loop {
        let n = read_chunk(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        write_stdout(hex::encode(&buf[..n]).as_bytes())?;
    }
}

/// Streams hex from stdin to raw bytes on stdout.
///
/// A read from a pipe can end anywhere, including between the two digits of one byte, so each
/// chunk is decoded only as far as it forms whole bytes and the remainder is carried into the next
/// one. [`hex::decode`] already skips whitespace and `\x` prefixes, which is what lets the output
/// of `-x` (hex plus a newline) and `\x41`-style dumps be piped straight in.
pub(crate) fn hex_decode_cmd() -> Result<(), CliError> {
    fn fail(e: hex::HexError) -> CliError {
        CliError::Error(format!("input is not valid hex: {e:?}"))
    }

    let mut buf = [0u8; 1024];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let n = read_chunk(&mut buf)?;
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n]);

        // A trailing backslash may be the start of a `\x` that continues in the next chunk, so
        // backslashes at the end are never handed to the decoder on their own.
        let mut decodable = pending.len();
        while pending[..decodable].last() == Some(&b'\\') {
            decodable -= 1;
        }
        let decoded = match hex::decode(&pending[..decodable]) {
            Ok(bytes) => bytes,
            Err(hex::HexError::OddLengthInput) => {
                // The chunk ended between two digits. Hold the unpaired digit -- the last hex
                // digit present, since everything after it is skippable -- back for the next chunk.
                let last_digit = pending[..decodable]
                    .iter()
                    .rposition(|b| b.is_ascii_hexdigit())
                    .expect("OddLengthInput means at least one digit was seen");
                decodable = last_digit;
                hex::decode(&pending[..decodable]).map_err(fail)?
            }
            Err(e) => return Err(fail(e)),
        };
        write_stdout(&decoded)?;
        pending.drain(..decodable);
    }

    // Whatever is still held back at end of input has to decode on its own: an unpaired digit or
    // a dangling backslash here is a malformed input, not a chunk boundary.
    if pending.last() == Some(&b'\\') {
        return Err(CliError::Error(
            "input is not valid hex: it ends in a lone backslash".to_string(),
        ));
    }
    if !pending.is_empty() {
        write_stdout(&hex::decode(&pending).map_err(fail)?)?;
    }
    Ok(())
}

/// Streams raw bytes from stdin to base64 on stdout.
///
/// [`base64::Base64Encoder`] holds an incomplete 3-byte group across `do_update` calls, so the
/// chunking of the input is invisible; `do_final` at end of input emits the last group with its
/// padding, which is what makes the output decodable by anything.
pub(crate) fn base64_encode_cmd() -> Result<(), CliError> {
    let mut encoder = base64::Base64Encoder::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = read_chunk(&mut buf)?;
        if n == 0 {
            return write_stdout(encoder.do_final([]).as_bytes());
        }
        write_stdout(encoder.do_update(&buf[..n]).as_bytes())?;
    }
}

/// Streams base64 from stdin to raw bytes on stdout.
///
/// [`base64::Base64Decoder`] is a streaming decoder, so a read from a pipe may end anywhere: it
/// carries a partial quartet across `do_update` calls itself. What it will not do is accept
/// padding through `do_update`; a chunk containing `=` is handed to `do_final` instead, which
/// also tolerates missing padding, so input that simply ends is finished the same way.
pub(crate) fn base64_decode_cmd() -> Result<(), CliError> {
    fn fail(e: base64::Base64Error) -> CliError {
        CliError::Error(format!("input is not valid base64: {e:?}"))
    }

    let mut buf = [0u8; 1024];
    let mut decoder = base64::Base64Decoder::new(true);
    loop {
        let n = read_chunk(&mut buf)?;
        if n == 0 {
            // End of input with no padding seen: finish whatever partial block is held.
            return write_stdout(&decoder.do_final([]).map_err(fail)?);
        }
        match decoder.do_update(&buf[..n]) {
            Ok(bytes) => write_stdout(&bytes)?,
            Err(base64::Base64Error::PaddingEncounteredDuringDoUpdate) => {
                // The chunk holds the padded final block; the decoder has not consumed it.
                write_stdout(&decoder.do_final(&buf[..n]).map_err(fail)?)?;
                // Padding ends the message. Anything but whitespace after it is not base64. The
                // library refuses data after the padding within the chunk it is given; what later
                // chunks hold it never sees, since `do_final` consumed the decoder, so the check
                // is repeated here for them.
                loop {
                    let n = read_chunk(&mut buf)?;
                    if n == 0 {
                        return Ok(());
                    }
                    if buf[..n].iter().any(|b| !b.is_ascii_whitespace()) {
                        return Err(CliError::Error(
                            "input is not valid base64: data follows the padding".to_string(),
                        ));
                    }
                }
            }
            Err(e) => return Err(fail(e)),
        }
    }
}
