//! The `ed448` and `ed448ph` subcommands: Ed448 and Ed448ph signatures (RFC 8032
//! Section 5.2) on one key pair.
//!
//! Ed448 hashes the message twice, the second time after a value computed from the first
//! (RFC 8032 Section 5.2.6, steps 2 and 4), so `ed448` holds all of stdin before it signs or
//! verifies. Ed448ph signs the 64-octet SHAKE256 digest of the message, so `ed448ph` streams
//! it. Unlike Ed25519, both take a context.

use bouncycastle::core::traits::KeyPairGenerator;

use crate::error::CliError;
use crate::helpers::{
    CHUNK_LEN, SecretBytes, flush_stdout, println_stdout, read_ctx, read_required_file,
    read_required_secret, read_secret_file_or_stdin, read_stdin_all, stream_stdin,
    write_bytes_or_hex, write_private_key,
};
use bouncycastle::core::errors::SignatureError;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, VerifyingKey,
};
use bouncycastle::core::traits::{PublicKey, SignatureSigner, SignatureVerifier};
use bouncycastle::ec::ed448::{
    CONTEXT_MAX_LEN, Ed448PrivateKey, Ed448PublicKey, SIG_LEN, keypair_consistency_check,
};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use std::io::Read;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum Ed448Action {
    /// Generate a private key (57 bytes) to stdout.
    Keygen,
    /// Derive the public key from the private key.
    PkFromSk,
    /// Check that a public key matches a private key.
    CheckConsistency,
    /// Sign a message read from stdin with a private key file and output the signature.
    Sign,
    /// Verify a message read from stdin with a public key file and a signature file.
    Verify,
}

/// Which of the two algorithms a subcommand runs.
pub(crate) enum Ed448Variant {
    Pure,
    Prehash,
}

pub(crate) fn ed448_cmd(
    variant: &Ed448Variant,
    action: &Ed448Action,
    ctxfile: &Option<String>,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    // A context is an input to signing and verification alone; accepting one elsewhere would
    // suggest it had been used.
    if ctxfile.is_some() && !matches!(action, Ed448Action::Sign | Ed448Action::Verify) {
        return Err(CliError::Error("--ctxfile applies to sign and verify only.".to_string()));
    }
    match action {
        Ed448Action::Keygen => {
            // The private key is drawn straight into this key, never moved.
            let mut sk = Ed448PrivateKey::zeroized();
            Ed448PrivateKey::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk)
                .map_err(|e| CliError::Error(format!("key generation failed: {e:?}")))?;
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        Ed448Action::PkFromSk => {
            // The private key is dropped before the public key is written.
            let pk = {
                let mut sk = Ed448PrivateKey::zeroized();
                load_sk(read_secret_file_or_stdin(skfile)?, &mut sk)?;
                // A decoded key is filled, so it has a public key.
                sk.pub_key().unwrap()
            };
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        Ed448Action::CheckConsistency => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            // The private key is dropped, and so wiped, before the result is reported.
            let matches = {
                let mut sk = Ed448PrivateKey::zeroized();
                load_sk(read_secret_file_or_stdin(skfile)?, &mut sk)?;
                keypair_consistency_check(&pk, &sk).is_ok()
            };
            if matches {
                println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Verbatim("FAILURE: pk and sk do not match.".to_string()))
            }
        }
        Ed448Action::Sign => {
            // What is read from a file or all of stdin is read first, so that the key is held
            // only while it signs.
            let ctx = read_ctx(ctxfile)?;
            let input = match variant {
                Ed448Variant::Pure => SignInput::Message { ctx, msg: read_stdin_all()? },
                Ed448Variant::Prehash => SignInput::Context(ctx),
            };
            // The key is dropped before the result is looked at.
            let sig = {
                let mut sk = Ed448PrivateKey::zeroized();
                load_sk(read_required_secret(skfile, "skfile")?, &mut sk)?;
                sign(&input, &sk)
            };
            let sig = sig.map_err(|e| match e {
                SignFailure::Stdin(e) => CliError::Error(format!("failed to read from stdin: {e}")),
                SignFailure::Signature(e) => CliError::Error(format!("signing failed: {e:?}")),
            })?;
            write_bytes_or_hex(&sig, output_hex)?;
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout()
        }
        Ed448Action::Verify => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            let sig = read_required_file(sigfile, "sigfile")?;
            let ctx = read_ctx(ctxfile)?;
            // A context that is too long is the caller's mistake, not a bad signature.
            if ctx.len() > CONTEXT_MAX_LEN {
                return Err(CliError::Error(format!(
                    "the context is at most {CONTEXT_MAX_LEN} bytes."
                )));
            }
            if verify(variant, &pk, &ctx, &sig)? {
                println_stdout("Signature is valid.")
            } else {
                Err(CliError::Verbatim("Signature is invalid.".to_string()))
            }
        }
    }
}

/// What signing needs besides the key, read before the key is loaded: the context, and for
/// Ed448 the whole message, that of Ed448ph being streamed.
enum SignInput {
    Message { ctx: Vec<u8>, msg: Vec<u8> },
    Context(Vec<u8>),
}

/// Why [`sign`] gave no signature.
enum SignFailure {
    Stdin(std::io::Error),
    Signature(SignatureError),
}

/// The signature: over the message already read for Ed448, and over stdin in chunks for
/// Ed448ph.
fn sign(input: &SignInput, sk: &Ed448PrivateKey) -> Result<[u8; SIG_LEN], SignFailure> {
    match input {
        SignInput::Message { ctx, msg } => {
            sk.sign_deterministic(msg, ctx).map_err(SignFailure::Signature)
        }
        SignInput::Context(ctx) => {
            let mut signer =
                sk.as_prehash().create_signer_deterministic(ctx).map_err(SignFailure::Signature)?;
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; CHUNK_LEN];
            loop {
                match stdin.read(&mut buf).map_err(SignFailure::Stdin)? {
                    0 => break,
                    n => signer.do_update(&buf[..n]),
                }
            }
            signer.do_final().map_err(SignFailure::Signature)
        }
    }
}

/// Whether `sig` verifies over stdin under `pk`; an error is a failure to get that far. `ctx`
/// is at most [`CONTEXT_MAX_LEN`] bytes.
fn verify(
    variant: &Ed448Variant,
    pk: &Ed448PublicKey,
    ctx: &[u8],
    sig: &[u8],
) -> Result<bool, CliError> {
    match variant {
        Ed448Variant::Pure => {
            let msg = read_stdin_all()?;
            Ok(pk.verify(&msg, ctx, sig).is_ok())
        }
        Ed448Variant::Prehash => {
            let Ok(mut verifier) = pk.as_prehash().create_verifier(ctx) else {
                return Ok(false);
            };
            stream_stdin(|chunk| verifier.do_update(chunk))?;
            Ok(verifier.do_verify_final(sig).is_ok())
        }
    }
}

/// Decodes the private key that `bytes` encode into `sk`, the caller's key, so that it is not
/// moved. The bytes are dropped, and so wiped, before this returns.
fn load_sk(bytes: SecretBytes, sk: &mut Ed448PrivateKey) -> Result<(), CliError> {
    let parsed = Ed448PrivateKey::from_bytes_out(bytes.ref_to_bytes(), sk);
    drop(bytes);
    parsed.map_err(|_| {
        CliError::Error("couldn't parse the input as a 57-byte Ed448 private key.".to_string())
    })
}

fn parse_pk(bytes: &[u8]) -> Result<Ed448PublicKey, CliError> {
    Ed448PublicKey::from_bytes(bytes).map_err(|_| {
        CliError::Error("couldn't parse the input as a valid Ed448 public key.".to_string())
    })
}
