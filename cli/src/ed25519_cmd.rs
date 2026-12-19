//! The `ed25519` and `ed25519ph` subcommands: Ed25519 and Ed25519ph signatures (RFC 8032
//! Section 5.1) on one key pair.
//!
//! Ed25519 hashes the message twice, the second time after a value computed from the first
//! (RFC 8032 Section 5.1.6, steps 2 and 4), so `ed25519` holds all of stdin before it signs or
//! verifies. Ed25519ph signs the SHA-512 digest of the message, so `ed25519ph` streams it.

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
use bouncycastle::ec::ed25519::{
    Ed25519PrivateKey, Ed25519PublicKey, SIG_LEN, keypair_consistency_check,
};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use std::io::Read;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum Ed25519Action {
    /// Generate a private key (32 bytes) to stdout.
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

/// Which of the two algorithms a subcommand runs. Ed25519 takes no context, so only the
/// Ed25519ph subcommand has a `--ctxfile` to carry.
pub(crate) enum Ed25519Variant<'a> {
    Pure,
    Prehash { ctxfile: &'a Option<String> },
}

pub(crate) fn ed25519_cmd(
    variant: &Ed25519Variant,
    action: &Ed25519Action,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    // A context is an input to signing and verification alone; accepting one elsewhere would
    // suggest it had been used.
    if let Ed25519Variant::Prehash { ctxfile: Some(_) } = variant
        && !matches!(action, Ed25519Action::Sign | Ed25519Action::Verify)
    {
        return Err(CliError::Error("--ctxfile applies to sign and verify only.".to_string()));
    }
    match action {
        Ed25519Action::Keygen => {
            // The private key is drawn straight into this key, never moved.
            let mut sk = Ed25519PrivateKey::zeroized();
            Ed25519PrivateKey::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk)
                .map_err(|e| CliError::Error(format!("key generation failed: {e:?}")))?;
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        Ed25519Action::PkFromSk => {
            // The private key is dropped before the public key is written.
            let pk = {
                let mut sk = Ed25519PrivateKey::zeroized();
                load_sk(read_secret_file_or_stdin(skfile)?, &mut sk)?;
                // A decoded key is filled, so it has a public key.
                sk.pub_key().unwrap()
            };
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        Ed25519Action::CheckConsistency => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            // The private key is dropped, and so wiped, before the result is reported.
            let matches = {
                let mut sk = Ed25519PrivateKey::zeroized();
                load_sk(read_secret_file_or_stdin(skfile)?, &mut sk)?;
                keypair_consistency_check(&pk, &sk).is_ok()
            };
            if matches {
                println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Verbatim("FAILURE: pk and sk do not match.".to_string()))
            }
        }
        Ed25519Action::Sign => {
            // What is read from a file or all of stdin is read first, so that the key is held
            // only while it signs.
            let input = match variant {
                Ed25519Variant::Pure => SignInput::Message(read_stdin_all()?),
                Ed25519Variant::Prehash { ctxfile } => SignInput::Context(read_ctx(ctxfile)?),
            };
            // The key is dropped before the result is looked at.
            let sig = {
                let mut sk = Ed25519PrivateKey::zeroized();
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
        Ed25519Action::Verify => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            let sig = read_required_file(sigfile, "sigfile")?;
            if verify(variant, &pk, &sig)? {
                println_stdout("Signature is valid.")
            } else {
                Err(CliError::Verbatim("Signature is invalid.".to_string()))
            }
        }
    }
}

/// What signing needs besides the key, read before the key is loaded: the whole message for
/// Ed25519, and for Ed25519ph the context, its message being streamed.
enum SignInput {
    Message(Vec<u8>),
    Context(Vec<u8>),
}

/// Why [`sign`] gave no signature.
enum SignFailure {
    Stdin(std::io::Error),
    Signature(SignatureError),
}

/// The signature: over the message already read for Ed25519, and over stdin in chunks for
/// Ed25519ph.
fn sign(input: &SignInput, sk: &Ed25519PrivateKey) -> Result<[u8; SIG_LEN], SignFailure> {
    match input {
        SignInput::Message(msg) => sk.sign_deterministic(msg, ()).map_err(SignFailure::Signature),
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

/// Whether `sig` verifies over stdin under `pk`; an error is a failure to get that far.
fn verify(variant: &Ed25519Variant, pk: &Ed25519PublicKey, sig: &[u8]) -> Result<bool, CliError> {
    match variant {
        Ed25519Variant::Pure => {
            let msg = read_stdin_all()?;
            Ok(pk.verify(&msg, (), sig).is_ok())
        }
        Ed25519Variant::Prehash { ctxfile } => {
            let ctx = read_ctx(ctxfile)?;
            // A context that is too long is the caller's mistake, not a bad signature.
            let mut verifier = pk
                .as_prehash()
                .create_verifier(&ctx)
                .map_err(|e| CliError::Error(format!("{e:?}")))?;
            stream_stdin(|chunk| verifier.do_update(chunk))?;
            Ok(verifier.do_verify_final(sig).is_ok())
        }
    }
}

/// Decodes the private key that `bytes` encode into `sk`, the caller's key, so that it is not
/// moved. The bytes are dropped, and so wiped, before this returns.
fn load_sk(bytes: SecretBytes, sk: &mut Ed25519PrivateKey) -> Result<(), CliError> {
    let parsed = Ed25519PrivateKey::from_bytes_out(bytes.ref_to_bytes(), sk);
    drop(bytes);
    parsed.map_err(|_| {
        CliError::Error("couldn't parse the input as a 32-byte Ed25519 private key.".to_string())
    })
}

fn parse_pk(bytes: &[u8]) -> Result<Ed25519PublicKey, CliError> {
    Ed25519PublicKey::from_bytes(bytes).map_err(|_| {
        CliError::Error("couldn't parse the input as a valid Ed25519 public key.".to_string())
    })
}
