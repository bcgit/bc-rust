//! CLI wiring for RSASVE (SP 800-56B Rev. 2 §7.2.1), `bouncycastle_modexp::rsa`'s RSA KEM. There is one
//! command per modulus size, since the size fixes the key, ciphertext and shared-secret lengths
//! (the same split `rsa_cmd.rs` makes for signatures). A single generic [`rsasve_cmd`], bound over
//! the `EncapsulatingKey` / `DecapsulatingKey` roles, is monomorphised once per size.
//!
//! The shape follows `mlkem_cmd.rs`'s `Encaps`/`Decaps`. The shared secret always goes to stdout
//! and is never written to a file. `encaps` writes the ciphertext to `--ctfile` if one is given;
//! otherwise it prints the ciphertext and then the shared secret, both in hex, one per line.
//! `keygen` is `rsa_cmd.rs`'s: the private key to stdout, the public key to `--pkfile`, since
//! no command derives the public key from the private key file.
//!
//! These are separate subcommands from `rsa-<size>` because `bouncycastle_modexp::rsa` keeps
//! key-establishment and signing keys as separate types (see its `rsasve` module's
//! `# Key separation`). The file encodings are the same raw layouts, however, and nothing here
//! stops a caller from pointing one command at the other's key files. The encodings cannot tell
//! the two kinds of key apart.
//!
//! The shared secret is RSASVE's raw secret value `Z`, the modulus's full length. It still needs
//! a KDF (e.g. `hkdf`) before it can be used as a key.

use bouncycastle::core::traits::KeyPairGenerator;

use crate::error::CliError;
use crate::helpers::{
    flush_stdout, read_input_file_or_stdin, read_required_secret, write_bytes_or_hex,
    write_bytes_or_hex_to_file, write_private_key, write_secret_bytes_or_hex, write_stdout,
};
use bouncycastle::core::errors::KEMError;
use bouncycastle::core::kdf_params::RawSharedSecret;
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::traits::{PrivateKey, PublicKey, RNG};
use bouncycastle::modexp::rsa::{rsa_2048, rsa_3072, rsa_4096, rsa_8192};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;

#[derive(ValueEnum, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RSASVEAction {
    /// Generate a key-establishment key pair: the private key to stdout, the public key to
    /// `--pkfile`.
    Keygen,
    /// Encapsulate to the public key in `--pkfile` (or read from stdin). With `--ctfile`, the
    /// ciphertext goes to that file and the shared secret to stdout. Without it, the ciphertext
    /// and then the shared secret go to stdout in hex, separated by a newline.
    Encaps,
    /// Decapsulate the ciphertext in `--ctfile` (or read from stdin) with the private key in
    /// `--skfile`, and write the shared secret to stdout.
    Decaps,
}

/// One modulus size's RSASVE, per `action`.
#[allow(clippy::too_many_arguments)] // the size's two key functions, and one flag per input
fn rsasve_cmd<
    PK: PublicKey<PK_LEN> + EncapsulatingKey<RawSharedSecret, CT_LEN, SS_LEN>,
    SK: PrivateKey<SK_LEN> + DecapsulatingKey<RawSharedSecret, CT_LEN, SS_LEN>,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
>(
    action: &RSASVEAction,
    keygen: fn(&mut dyn RNG) -> Result<(PK, SK), KEMError>,
    validate: fn(&PK, &mut dyn RNG) -> Result<(), KEMError>,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) -> Result<(), CliError> {
    match action {
        RSASVEAction::Keygen => {
            let Some(pkfile) = pkfile else {
                return Err(CliError::Error(format!(
                    "{alg_name} keygen needs --pkfile to receive the public key (this \
                     command cannot derive it from the private key file later)."
                )));
            };
            let (pk, sk) = keygen(&mut HashDRBG_SHA512::new_from_os())
                .map_err(|e| CliError::Error(format!("{alg_name} key generation failed: {e:?}")))?;
            write_bytes_or_hex_to_file(&pk.encode(), pkfile, output_hex)?;
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        RSASVEAction::Encaps => {
            let pk = PK::from_bytes(&read_input_file_or_stdin(pkfile)?).map_err(|e| {
                CliError::Error(format!(
                    "couldn't parse the input as a valid {alg_name} public key (must be \
                     exactly {PK_LEN} bytes): {e:?}"
                ))
            })?;
            // The key comes from elsewhere, so it is validated here, once, before it is used
            // (SP 800-56B Rev. 2 Section 6.4.2.2), with the DRBG the secret value is drawn from.
            let mut rng = HashDRBG_SHA512::new_from_os();
            validate(&pk, &mut rng).map_err(|e| {
                CliError::Error(format!("the {alg_name} public key failed validation: {e:?}"))
            })?;
            let (ct, ss) = pk
                .encaps(&mut rng, RawSharedSecret)
                .map_err(|e| CliError::Error(format!("{alg_name} encapsulation failed: {e:?}")))?;
            match ctfile {
                Some(ctfile) => {
                    write_bytes_or_hex_to_file(&ct, ctfile, output_hex)?;
                    write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex)?;
                }
                None => {
                    write_bytes_or_hex(&ct, true)?;
                    write_stdout(b"\n")?;
                    write_secret_bytes_or_hex(ss.ref_to_bytes(), true)?;
                }
            }
            drop(ss);
            flush_stdout()
        }
        RSASVEAction::Decaps => {
            let ct = crate::mlkem_cmd::read_ciphertext::<CT_LEN>(ctfile, alg_name)?;
            // The key file's bytes and the key are dropped before either result is looked at.
            let ss = {
                let parsed = {
                    let bytes = read_required_secret(skfile, "skfile")?;
                    SK::from_bytes(bytes.ref_to_bytes())
                };
                parsed.map(|sk| sk.decaps(&ct, RawSharedSecret))
            };
            let ss = ss.map_err(|e| {
                CliError::Error(format!(
                    "couldn't parse the input as a valid {alg_name} private key (must be \
                     exactly {SK_LEN} bytes): {e:?}"
                ))
            })?;
            let ss =
                ss.map_err(|e| CliError::Error(format!("{alg_name} decapsulation failed: {e:?}")))?;
            write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex)?;
            drop(ss);
            flush_stdout()
        }
    }
}

pub(crate) fn rsasve_2048_cmd(
    action: &RSASVEAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    use rsa_2048::{CT_LEN, PK_LEN, RSA2048KEMPrivateKey, RSA2048KEMPublicKey, SK_LEN, SS_LEN};
    rsasve_cmd::<RSA2048KEMPublicKey, RSA2048KEMPrivateKey, PK_LEN, SK_LEN, CT_LEN, SS_LEN>(
        action,
        RSA2048KEMPrivateKey::generate,
        RSA2048KEMPublicKey::validate,
        skfile,
        pkfile,
        ctfile,
        output_hex,
        "RSASVE-2048",
    )
}

pub(crate) fn rsasve_3072_cmd(
    action: &RSASVEAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    use rsa_3072::{CT_LEN, PK_LEN, RSA3072KEMPrivateKey, RSA3072KEMPublicKey, SK_LEN, SS_LEN};
    rsasve_cmd::<RSA3072KEMPublicKey, RSA3072KEMPrivateKey, PK_LEN, SK_LEN, CT_LEN, SS_LEN>(
        action,
        RSA3072KEMPrivateKey::generate,
        RSA3072KEMPublicKey::validate,
        skfile,
        pkfile,
        ctfile,
        output_hex,
        "RSASVE-3072",
    )
}

pub(crate) fn rsasve_4096_cmd(
    action: &RSASVEAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    use rsa_4096::{CT_LEN, PK_LEN, RSA4096KEMPrivateKey, RSA4096KEMPublicKey, SK_LEN, SS_LEN};
    rsasve_cmd::<RSA4096KEMPublicKey, RSA4096KEMPrivateKey, PK_LEN, SK_LEN, CT_LEN, SS_LEN>(
        action,
        RSA4096KEMPrivateKey::generate,
        RSA4096KEMPublicKey::validate,
        skfile,
        pkfile,
        ctfile,
        output_hex,
        "RSASVE-4096",
    )
}

pub(crate) fn rsasve_8192_cmd(
    action: &RSASVEAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    use rsa_8192::{CT_LEN, PK_LEN, RSA8192KEMPrivateKey, RSA8192KEMPublicKey, SK_LEN, SS_LEN};
    rsasve_cmd::<RSA8192KEMPublicKey, RSA8192KEMPrivateKey, PK_LEN, SK_LEN, CT_LEN, SS_LEN>(
        action,
        RSA8192KEMPrivateKey::generate,
        RSA8192KEMPublicKey::validate,
        skfile,
        pkfile,
        ctfile,
        output_hex,
        "RSASVE-8192",
    )
}
