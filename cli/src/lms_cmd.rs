//! The `hss` and `lms` subcommands: verification of the stateful hash-based signatures of RFC
//! 8554, at the parameter sets of SP 800-208. The library makes no such signature and has no
//! private key type, so `verify` is the one action.
//!
//! The signature is given to the library ahead of the message, so the message is streamed.

use crate::error::CliError;
use crate::helpers::{println_stdout, read_required_file, stream_stdin};
use bouncycastle::core::errors::{KeyDecodingError, SignatureError};
use bouncycastle::core::signature_key::SignatureFirstVerifyingKey;
use bouncycastle::core::traits::SignatureFirstVerifier;
use bouncycastle::pqc::lms::{HSSPublicKey, LMSPublicKey};
use clap::ValueEnum;

#[derive(ValueEnum, Clone, Debug, PartialEq)]
pub(crate) enum LMSAction {
    /// Verify a message read from stdin against the public key in --pkfile and the signature in
    /// --sigfile.
    Verify,
}

/// `hss`: an HSS public key and signature (RFC 8554, Sections 6.1 and 6.2).
pub(crate) fn hss_cmd(
    action: &LMSAction,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
) -> Result<(), CliError> {
    match action {
        LMSAction::Verify => {
            let pk = parse_pk("HSS", HSSPublicKey::from_bytes, pkfile)?;
            let sig = read_required_file(sigfile, "sigfile")?;
            verify_stream(pk.create_verifier_for(&sig, ()))
        }
    }
}

/// `lms`: a bare LMS public key and signature (RFC 8554, Sections 5.3 and 5.4).
pub(crate) fn lms_cmd(
    action: &LMSAction,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
) -> Result<(), CliError> {
    match action {
        LMSAction::Verify => {
            let pk = parse_pk("LMS", LMSPublicKey::from_bytes, pkfile)?;
            let sig = read_required_file(sigfile, "sigfile")?;
            verify_stream(pk.create_verifier_for(&sig, ()))
        }
    }
}

/// The public key in `--pkfile`. A refusal gives the library's reason: the length of a key and
/// the algorithm it is for are in the key itself, so "not valid" alone would not say which was
/// wrong.
fn parse_pk<PK>(
    name: &str,
    from_bytes: fn(&[u8]) -> Result<PK, KeyDecodingError>,
    pkfile: &Option<String>,
) -> Result<PK, CliError> {
    from_bytes(&read_required_file(pkfile, "pkfile")?).map_err(|KeyDecodingError(reason)| {
        CliError::Error(format!(
            "couldn't parse the input as a valid {name} public key (raw bytes; hex needs \
             --hex-input): {reason}."
        ))
    })
}

/// Verifies stdin with `verifier`, or with the reason there is none: a signature that is
/// malformed, or whose signed public keys do not verify, is refused before stdin is read.
fn verify_stream(
    verifier: Result<impl SignatureFirstVerifier, SignatureError>,
) -> Result<(), CliError> {
    let verified = match verifier {
        Ok(mut verifier) => {
            stream_stdin(|chunk| verifier.do_update(chunk))?;
            verifier.do_verify_final()
        }
        Err(e) => Err(e),
    };
    if verified.is_ok() {
        println_stdout("Signature is valid.")
    } else {
        Err(CliError::Error("the signature is invalid.".to_string()))
    }
}
