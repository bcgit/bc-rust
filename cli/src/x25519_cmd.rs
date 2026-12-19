//! The `x25519` subcommand: X25519 key agreement (RFC 7748) through the agreement role, and
//! DHKEM(X25519, HKDF-SHA256) (RFC 9180) through the KEM roles, on one key pair. `agree` writes
//! the raw shared secret for a KDF (`hkdf-* --ikm-file` and the others), as `eccdh-*` does.

use bouncycastle::core::traits::KeyPairGenerator;

use crate::error::CliError;
use crate::helpers::kem_helpers::{decaps_cmd, encaps_cmd};
use crate::helpers::{
    SecretBytes, flush_stdout, println_stdout, read_required_file, read_secret_file_or_stdin,
    write_bytes_or_hex, write_private_key, write_secret_bytes_or_hex,
};
use bouncycastle::core::agreement_key::AgreementKey;
use bouncycastle::core::kdf_params::RawSharedSecret;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::traits::{PrivateKey, PublicKey};
use bouncycastle::ec::x25519::{
    PK_LEN, SK_LEN, X25519PrivateKey, X25519PublicKey, keypair_consistency_check,
};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum X25519Action {
    /// Generate a private key (32 bytes) to stdout.
    Keygen,
    /// Derive the public key from the private key.
    PkFromSk,
    /// Check that a public key matches a private key.
    CheckConsistency,
    /// The raw X25519 shared secret from the private key and the peer's public key, for a KDF.
    Agree,
    /// DHKEM encapsulation against the public key: the shared secret, and the ciphertext.
    Encaps,
    /// DHKEM decapsulation of the ciphertext with the private key.
    Decaps,
}

pub(crate) fn x25519_cmd(
    action: &X25519Action,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    match action {
        X25519Action::Keygen => {
            // The scalar is drawn straight into this key, never moved.
            let mut sk = X25519PrivateKey::zeroized();
            X25519PrivateKey::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk)
                .map_err(|e| CliError::Error(format!("key generation failed: {e:?}")))?;
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        X25519Action::PkFromSk => {
            // A decoded key is filled, so it has a public key.
            let pk = load_sk(skfile)?.pub_key().unwrap();
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        X25519Action::CheckConsistency => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            // The private key is dropped, and so wiped, before the result is reported.
            let matches = keypair_consistency_check(&pk, &load_sk(skfile)?).is_ok();
            if matches {
                println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Verbatim("FAILURE: pk and sk do not match.".to_string()))
            }
        }
        X25519Action::Agree => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            // The key is dropped before the result is looked at.
            let z = {
                let sk = load_sk(skfile)?;
                sk.agree(&pk, RawSharedSecret)
            };
            let z = z.map_err(|e| CliError::Error(format!("key agreement failed: {e:?}")))?;
            write_secret_bytes_or_hex(z.ref_to_bytes(), output_hex)?;
            drop(z);
            flush_stdout()
        }
        X25519Action::Encaps => {
            encaps_cmd::<X25519PublicKey, PK_LEN, PK_LEN, 32>(pkfile, ctfile, output_hex, "X25519")
        }
        X25519Action::Decaps => {
            decaps_cmd::<X25519PrivateKey, SK_LEN, PK_LEN, 32>(skfile, ctfile, output_hex, "X25519")
        }
    }
}

/// The private key in `--skfile`, or on stdin.
fn load_sk(skfile: &Option<String>) -> Result<X25519PrivateKey, CliError> {
    parse_sk(read_secret_file_or_stdin(skfile)?)
}

/// The private key that `bytes` encode. The bytes are dropped, and so wiped, before this
/// returns.
fn parse_sk(bytes: SecretBytes) -> Result<X25519PrivateKey, CliError> {
    let parsed = X25519PrivateKey::from_bytes(bytes.ref_to_bytes());
    drop(bytes);
    parsed.map_err(|_| {
        CliError::Error("couldn't parse the input as a 32-byte X25519 private key.".to_string())
    })
}

fn parse_pk(bytes: &[u8]) -> Result<X25519PublicKey, CliError> {
    X25519PublicKey::from_bytes(bytes).map_err(|_| {
        CliError::Error("couldn't parse the input as a 32-byte X25519 public key.".to_string())
    })
}
