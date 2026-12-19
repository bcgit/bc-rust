//! CLI wiring for `bouncycastle_ec::sm2`. Bespoke rather than routed through `ecdsa_cmd`'s generic
//! function: every SM2 `SigningKey`/`VerifyingKey` call requires `ctx` to carry the signer's
//! identity `IDA` (GB/T 32918.2-2016 §5.5; see `bouncycastle_ec::sm2`'s docs), whereas every
//! curve `ecdsa_cmd` covers ignores `ctx` entirely. `--idfile` is mandatory for
//! `Sign`/`Verify`: `bouncycastle_ec::sm2` has no default identity: the context type is `SM2SignerId`.

use bouncycastle::core::traits::KeyPairGenerator;

use crate::error::CliError;
use crate::helpers::{
    flush_stdout, println_stdout, read_input_file, read_required_file, read_required_secret,
    read_secret_file_or_stdin, stream_stdin, write_bytes_or_hex, write_private_key,
};
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::signature_key::{SigningKey, VerifyingKey};
use bouncycastle::core::traits::{PrivateKey, PublicKey, SignatureSigner, SignatureVerifier};
use bouncycastle::ec::sm2::{SM2PrivateKey, SM2PublicKey, SM2SignerId};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum SM2Action {
    /// Generate and output a new private key.
    Keygen,
    /// Derive and output the public key matching a private key read from stdin (raw bytes, or
    /// hex with --hex-input).
    PkFromSk,
    /// Accepts a private key (stdin) and a public key (--pkfile), and checks that they match.
    CheckConsistency,
    /// Sign a message read from stdin with a private key file and output the signature.
    /// Requires --idfile: SM2 signing needs the signer's identity IDA, and the library has no
    /// default identity to fall back to.
    Sign,
    /// Verify a message read from stdin with a public key file and a signature file.
    /// Requires --idfile: SM2 verification needs the signer's identity IDA, and the library has no
    /// default identity to fall back to.
    Verify,
}

pub(crate) fn sm2_cmd(
    action: &SM2Action,
    idfile: &Option<String>,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    match action {
        SM2Action::Keygen => {
            let (_pk, sk) = SM2PrivateKey::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        SM2Action::PkFromSk => {
            // The key is a temporary of this statement, so it is dropped before the write.
            let pk = parse_sk(read_secret_file_or_stdin(skfile)?.ref_to_bytes())?
                .pub_key()
                .expect("a decoded key is filled");
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        SM2Action::CheckConsistency => {
            let pk_bytes = read_required_file(pkfile, "pkfile")?;
            let pk = parse_pk(&pk_bytes)?;

            // As above: the key is dropped before the result is reported.
            let matches = parse_sk(read_secret_file_or_stdin(skfile)?.ref_to_bytes())?
                .pub_key()
                .expect("a decoded key is filled")
                == pk;
            if matches {
                println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Verbatim("FAILURE: pk and sk do not match.".to_string()))
            }
        }
        SM2Action::Sign => {
            let id = require_id(idfile)?;
            // The key is dropped before the signature is written; see `PkFromSk`.
            let sig = {
                let sk = parse_sk(read_required_secret(skfile, "skfile")?.ref_to_bytes())?;

                // stream the message from stdin
                let mut signer = sk
                    .create_signer(SM2SignerId(&id), &mut HashDRBG_SHA512::new_from_os())
                    .unwrap();
                stream_stdin(|chunk| signer.do_update(chunk))?;
                signer.do_final().unwrap()
            };

            write_bytes_or_hex(&sig, output_hex)?;
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout()
        }
        SM2Action::Verify => {
            let pk_bytes = read_required_file(pkfile, "pkfile")?;
            let pk = parse_pk(&pk_bytes)?;
            let sig = read_required_file(sigfile, "sigfile")?;
            let id = require_id(idfile)?;

            // stream the message from stdin
            let mut verifier = pk.create_verifier(SM2SignerId(&id)).unwrap();
            stream_stdin(|chunk| verifier.do_update(chunk))?;

            if verifier.do_verify_final(&sig).is_ok() {
                println_stdout("Signature is valid.")
            } else {
                Err(CliError::Verbatim("Signature is invalid.".to_string()))
            }
        }
    }
}

fn require_id(idfile: &Option<String>) -> Result<Vec<u8>, CliError> {
    match idfile {
        Some(f) => read_input_file(f),
        None => Err(CliError::Error(
            "no idfile provided. SM2 signing and verification require the signer's \
             identity IDA (GB/T 32918.2-2016 S5.5); the library has no default identity to \
             fall back to."
                .to_string(),
        )),
    }
}

/// The key from its encoding: the file's bytes, or their hex under `--hex-input`.
fn parse_sk(bytes: &[u8]) -> Result<SM2PrivateKey, CliError> {
    SM2PrivateKey::from_bytes(bytes).map_err(|_| {
        CliError::Error("couldn't parse the input as a valid SM2 private key.".to_string())
    })
}

/// See [`parse_sk`].
fn parse_pk(bytes: &[u8]) -> Result<SM2PublicKey, CliError> {
    SM2PublicKey::from_bytes(bytes).map_err(|_| {
        CliError::Error("couldn't parse the input as a valid SM2 public key.".to_string())
    })
}
