//! The `x448` subcommand: X448 key agreement (RFC 7748) through the agreement role, and
//! DHKEM(X448, HKDF-SHA512) (RFC 9180) through the KEM roles, on one key pair. `agree` writes
//! the raw shared secret for a KDF (`hkdf-* --ikm-file` and the others), as `x25519` does.

use bouncycastle::core::traits::KeyPairGenerator;

use crate::error::CliError;
use crate::helpers::kem_helpers::{decaps_cmd, encaps_cmd};
use crate::helpers::{
    flush_stdout, println_stdout, read_required_file, read_secret_file_or_stdin,
    write_bytes_or_hex, write_private_key, write_secret_bytes_or_hex,
};
use bouncycastle::core::agreement_key::AgreementKey;
use bouncycastle::core::kdf_params::RawSharedSecret;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::traits::PublicKey;
use bouncycastle::ec::x448::{
    DHKEM_SS_LEN, PK_LEN, SK_LEN, X448PrivateKey, X448PublicKey, keypair_consistency_check,
};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum X448Action {
    /// Generate a private key (56 bytes) to stdout.
    Keygen,
    /// Derive the public key from the private key.
    PkFromSk,
    /// Check that a public key matches a private key.
    CheckConsistency,
    /// The raw X448 shared secret from the private key and the peer's public key, for a KDF.
    Agree,
    /// DHKEM encapsulation against the public key: the shared secret, and the ciphertext.
    Encaps,
    /// DHKEM decapsulation of the ciphertext with the private key.
    Decaps,
}

pub(crate) fn x448_cmd(
    action: &X448Action,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    match action {
        X448Action::Keygen => {
            // The scalar is drawn straight into this key, never moved.
            let mut sk = X448PrivateKey::zeroized();
            X448PrivateKey::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk)
                .map_err(|e| CliError::Error(format!("key generation failed: {e:?}")))?;
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        X448Action::PkFromSk => {
            // The private key is dropped before the public key is written.
            let pk = {
                let mut sk = X448PrivateKey::zeroized();
                load_sk(skfile, &mut sk)?;
                // A decoded key is filled, so it has a public key.
                sk.pub_key().unwrap()
            };
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        X448Action::CheckConsistency => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            // The private key is dropped, and so wiped, before the result is reported.
            let matches = {
                let mut sk = X448PrivateKey::zeroized();
                load_sk(skfile, &mut sk)?;
                keypair_consistency_check(&pk, &sk).is_ok()
            };
            if matches {
                println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Verbatim("FAILURE: pk and sk do not match.".to_string()))
            }
        }
        X448Action::Agree => {
            let pk = parse_pk(&read_required_file(pkfile, "pkfile")?)?;
            // The key is dropped before the result is looked at.
            let z = {
                let mut sk = X448PrivateKey::zeroized();
                load_sk(skfile, &mut sk)?;
                sk.agree(&pk, RawSharedSecret)
            };
            let z = z.map_err(|e| CliError::Error(format!("key agreement failed: {e:?}")))?;
            write_secret_bytes_or_hex(z.ref_to_bytes(), output_hex)?;
            drop(z);
            flush_stdout()
        }
        X448Action::Encaps => encaps_cmd::<X448PublicKey, PK_LEN, PK_LEN, DHKEM_SS_LEN>(
            pkfile, ctfile, output_hex, "X448",
        ),
        X448Action::Decaps => decaps_cmd::<X448PrivateKey, SK_LEN, PK_LEN, DHKEM_SS_LEN>(
            skfile, ctfile, output_hex, "X448",
        ),
    }
}

/// Decodes the private key in `--skfile`, or on stdin, into `sk`, the caller's key, so that it
/// is not moved. The bytes are dropped, and so wiped, before this returns.
fn load_sk(skfile: &Option<String>, sk: &mut X448PrivateKey) -> Result<(), CliError> {
    let bytes = read_secret_file_or_stdin(skfile)?;
    let parsed = X448PrivateKey::from_bytes_out(bytes.ref_to_bytes(), sk);
    drop(bytes);
    parsed.map_err(|_| {
        CliError::Error("couldn't parse the input as a 56-byte X448 private key.".to_string())
    })
}

fn parse_pk(bytes: &[u8]) -> Result<X448PublicKey, CliError> {
    X448PublicKey::from_bytes(bytes).map_err(|_| {
        CliError::Error("couldn't parse the input as a 56-byte X448 public key.".to_string())
    })
}
