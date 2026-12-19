//! The `frodokem976-shake`, `frodokem976-aes`, `frodokem1344-shake`, `frodokem1344-aes` and
//! `efrodokem*` subcommands: one body, [`frodokem_cmd`], generic over the eight parameter sets,
//! with the lengths inferred from the set through its length traits.
//!
//! Private keys and seeds are read through the zeroized secret path; public keys and
//! ciphertexts through the plain one. All of them are raw bytes, or hex with `--hex-input`.
//! Private keys are generated and decoded into a key made here, the `_out` forms, so that no
//! copy of one is left behind by a move.

use crate::error::CliError;
use crate::helpers::{
    SeedError, flush_stdout, parse_seed, read_input_file_or_stdin, read_large_secret_file_or_stdin,
    read_required_file, seed_error, write_bytes_or_hex, write_bytes_or_hex_to_file,
    write_private_key, write_secret_bytes_or_hex, write_stdout,
};
use bouncycastle::core::errors::KEMError;
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle::core::traits::{KeyPairFromSeed, KeyPairGenerator, PublicKey};
use bouncycastle::pqc::frodokem::{
    CiphertextLen, FrodoKEM, FrodoKEMParams, FrodoKEMPrivateKey, FrodoKEMPublicKey, FrodoKEMTrait,
    KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen, SharedSecretLen,
};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use std::marker::PhantomData;

/// The most a private key or seed read from a file or stdin may be: a FrodoKEM-1344 private key
/// (43,088 bytes) in hex, with room for line breaks.
const MAX_SK_INPUT_LEN: usize = 96 * 1024;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum FrodoKEMAction {
    /// Generate and output a new private key
    Keygen,
    /// Generate and output a private key from a seed s || seedSE || z read from stdin: 88 bytes
    /// for FrodoKEM-976, 112 for FrodoKEM-1344, 64 for eFrodoKEM-976 and 80 for eFrodoKEM-1344.
    /// Accepts either binary or hex.
    KeygenFromSeed,
    /// Generate and output a new public key from a private key read from stdin.
    /// Accepts either binary or hex.
    PkFromSk,
    /// Accepts a sk and pk, and checks that they match.
    CheckConsistency,
    /// Perform an encapsulation with a public key and output the shared secret key and
    /// the ciphertext.
    /// If a ctfile is provided, then the shared secret key is output to std out in either binary or hex
    /// and the ciphertext to file also in binary or hex.
    /// If no ctfile is provided then ct followed by ss are output to stdout in hex, separated by a newline.
    /// The shared secret is always output to stdout to prevent it
    /// staying in a file longer than it should and causing a vulnerability.
    /// Accepts the public key as binary or hex.
    Encaps,
    /// Perform a decapsulation with a private key and ciphertext and output the shared secret key to stdout either in
    /// binary or hex.
    /// The ciphertext can be read either from ctfile or stdin, in binary or hex.
    /// Accepts the private key as full or seed, binary or hex.
    Decaps,
}

pub(crate) fn frodokem_cmd<
    P: FrodoKEMParams
        + PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<SEED_LEN>,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
    const SEED_LEN: usize,
>(
    _set: PhantomData<P>,
    action: &FrodoKEMAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    // Each arm drops its secrets before a write's result, or a check's, is acted on.
    match action {
        FrodoKEMAction::Keygen => {
            let written = {
                let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
                FrodoKEMPrivateKey::<P>::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk)
                    .map_err(keygen_error)?;
                write_private_key(&sk, output_hex)
            };
            written?;
            flush_stdout()
        }
        FrodoKEMAction::KeygenFromSeed => {
            let written = {
                let input = read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile)?;
                let seed =
                    parse_seed::<SEED_LEN>(input.ref_to_bytes()).map_err(seed_error::<SEED_LEN>)?;
                let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
                FrodoKEMPrivateKey::<P>::from_seed_out(&seed, &mut sk).map_err(keygen_error)?;
                write_private_key(&sk, output_hex)
            };
            written?;
            flush_stdout()
        }
        FrodoKEMAction::PkFromSk => {
            let pk = {
                let sk = parse_sk::<P, SEED_LEN>(
                    read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile)?.ref_to_bytes(),
                )?;
                sk.pk().cloned()
            }
            .map_err(|e| CliError::Error(format!("{e:?}")))?;
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        FrodoKEMAction::CheckConsistency => {
            let pk = parse_pk::<P, PK_LEN>(&read_required_file(pkfile, "pkfile")?)?;
            let matches = {
                let sk = parse_sk::<P, SEED_LEN>(
                    read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile)?.ref_to_bytes(),
                )?;
                FrodoKEM::<P>::keypair_consistency_check(&pk, &sk).is_ok()
            };
            if matches {
                crate::helpers::println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Error("the public and private keys do not match.".to_string()))
            }
        }
        FrodoKEMAction::Encaps => {
            let pk = parse_pk::<P, PK_LEN>(&read_input_file_or_stdin(pkfile)?)?;
            let (ct, ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = pk
                .encaps(&mut HashDRBG_SHA512::new_from_os(), ())
                .map_err(|e| CliError::Error(format!("encapsulation failed: {e:?}")))?;
            let written = write_encaps_output(&ss, &ct, ctfile, output_hex);
            drop(ss);
            written?;
            flush_stdout()
        }
        FrodoKEMAction::Decaps => {
            let ct = read_ciphertext::<CT_LEN>(ctfile, P::ALG_NAME)?;
            let ss: Result<KeyMaterial<SS_LEN>, KEMError> = {
                let sk = parse_sk::<P, SEED_LEN>(
                    read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile)?.ref_to_bytes(),
                )?;
                sk.decaps(&ct, ())
            };
            let ss = ss.map_err(|e| CliError::Error(format!("decapsulation failed: {e:?}")))?;
            let written = write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex);
            drop(ss);
            written?;
            flush_stdout()
        }
    }
}

/// The ciphertext to file and the secret to stdout, or both to stdout in hex separated by a
/// newline when there is no ctfile. A failed write is returned for the caller to act on once it
/// has dropped the secret.
fn write_encaps_output<const SS_LEN: usize, const CT_LEN: usize>(
    ss: &KeyMaterial<SS_LEN>,
    ct: &[u8; CT_LEN],
    ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    if let Some(ctfile) = ctfile {
        write_bytes_or_hex_to_file(ct, ctfile, output_hex)?;
        write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex)
    } else {
        write_bytes_or_hex(ct, true)?;
        write_stdout(b"\n")?;
        write_secret_bytes_or_hex(ss.ref_to_bytes(), true)
    }
}

/// The ciphertext from `--ctfile` or stdin, which must be exactly the parameter set's length.
fn read_ciphertext<const CT_LEN: usize>(
    ctfile: &Option<String>,
    name: &str,
) -> Result<[u8; CT_LEN], CliError> {
    let ct = read_input_file_or_stdin(ctfile)?;
    <[u8; CT_LEN]>::try_from(ct.as_slice()).map_err(|_| {
        CliError::Error(format!(
            "the ciphertext is {} bytes; a {name} ciphertext is {CT_LEN}.",
            ct.len()
        ))
    })
}

fn keygen_error(e: KEMError) -> CliError {
    CliError::Error(format!("key generation failed: {e:?}"))
}

/// A private key from its bytes: a full key, or a seed.
fn parse_sk<P: FrodoKEMParams + KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize>(
    bytes: &[u8],
) -> Result<FrodoKEMPrivateKey<P>, CliError> {
    let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
    if bytes.len() == P::SK_LEN && FrodoKEMPrivateKey::from_bytes_out(bytes, &mut sk).is_ok() {
        return Ok(sk);
    }
    match parse_seed::<SEED_LEN>(bytes) {
        Ok(seed) => {
            if FrodoKEMPrivateKey::<P>::from_seed_out(&seed, &mut sk).is_ok() {
                return Ok(sk);
            }
        }
        // Not seed-length: the input is neither, and is reported as such below.
        Err(SeedError::Length { .. }) => {}
        Err(SeedError::Other(e)) => return Err(e),
    }
    Err(CliError::Error(format!(
        "couldn't parse the input as a valid {} private key or seed (raw bytes; hex needs --hex-input).",
        P::ALG_NAME
    )))
}

/// A public key from its bytes.
fn parse_pk<P: FrodoKEMParams + PublicKeyLen<PK_LEN>, const PK_LEN: usize>(
    bytes: &[u8],
) -> Result<FrodoKEMPublicKey<P>, CliError> {
    if bytes.len() == PK_LEN
        && let Ok(pk) = FrodoKEMPublicKey::<P>::from_bytes(bytes)
    {
        return Ok(pk);
    }
    Err(CliError::Error(format!(
        "couldn't parse the input as a valid {} public key (raw bytes; hex needs --hex-input).",
        P::ALG_NAME
    )))
}
