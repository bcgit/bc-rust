//! The `frodokem976-shake`, `frodokem976-aes`, `frodokem1344-shake`, `frodokem1344-aes` and
//! `efrodokem*` subcommands: one body, [`frodokem_cmd`], generic over the eight parameter sets,
//! with the lengths inferred from the set through its length traits.
//!
//! Private keys and seeds are read through the zeroized secret path; public keys and
//! ciphertexts through the plain one. All of them are raw bytes, or hex with `--hex-input`.
//! Private keys are generated and decoded into a key made here, the `_out` forms, so that no
//! copy of one is left behind by a move.

use crate::helpers::{
    WriteError, finish_stdout, parse_seed, read_input_file_or_stdin,
    read_large_secret_file_or_stdin, read_required_file, seed_error, try_write_bytes_or_hex,
    try_write_bytes_or_hex_to_file, try_write_stdout, write_bytes_or_hex, write_private_key,
    write_secret_bytes_or_hex,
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
use std::process::exit;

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
) {
    // `exit` runs no destructors, so each arm drops its secrets before a write's result, or
    // a check's, can end the process.
    match action {
        FrodoKEMAction::Keygen => {
            let written = {
                let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
                FrodoKEMPrivateKey::<P>::generate_out(&mut HashDRBG_SHA512::new_from_os(), &mut sk)
                    .unwrap_or_else(|e| keygen_error(e));
                write_private_key(&sk, output_hex)
            };
            finish_stdout(written);
        }
        FrodoKEMAction::KeygenFromSeed => {
            let written = {
                let input = read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile);
                let seed = parse_seed::<SEED_LEN>(input.ref_to_bytes())
                    .unwrap_or_else(|e| seed_error::<SEED_LEN>(e));
                let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
                FrodoKEMPrivateKey::<P>::from_seed_out(&seed, &mut sk)
                    .unwrap_or_else(|e| keygen_error(e));
                write_private_key(&sk, output_hex)
            };
            finish_stdout(written);
        }
        FrodoKEMAction::PkFromSk => {
            let pk = {
                let sk = parse_sk::<P, SEED_LEN>(
                    read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile).ref_to_bytes(),
                );
                sk.pk().cloned()
            }
            .unwrap_or_else(|e| {
                eprintln!("Error: {e:?}");
                exit(-1)
            });
            write_bytes_or_hex(&pk.encode(), output_hex);
        }
        FrodoKEMAction::CheckConsistency => {
            let pk = parse_pk::<P, PK_LEN>(&read_required_file(pkfile, "pkfile"));
            let matches = {
                let sk = parse_sk::<P, SEED_LEN>(
                    read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile).ref_to_bytes(),
                );
                FrodoKEM::<P>::keypair_consistency_check(&pk, &sk).is_ok()
            };
            if matches {
                crate::helpers::println_stdout("SUCCESS: pk and sk match.");
            } else {
                eprintln!("Error: the public and private keys do not match.");
                exit(-1);
            }
        }
        FrodoKEMAction::Encaps => {
            let pk = parse_pk::<P, PK_LEN>(&read_input_file_or_stdin(pkfile));
            let (ct, ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
                pk.encaps(&mut HashDRBG_SHA512::new_from_os(), ()).unwrap_or_else(|e| {
                    eprintln!("Error: encapsulation failed: {e:?}");
                    exit(-1);
                });
            let written = write_encaps_output(&ss, &ct, ctfile, output_hex);
            drop(ss);
            finish_stdout(written);
        }
        FrodoKEMAction::Decaps => {
            let ct = read_ciphertext::<CT_LEN>(ctfile, P::ALG_NAME);
            let ss: Result<KeyMaterial<SS_LEN>, KEMError> = {
                let sk = parse_sk::<P, SEED_LEN>(
                    read_large_secret_file_or_stdin::<MAX_SK_INPUT_LEN>(skfile).ref_to_bytes(),
                );
                sk.decaps(&ct, ())
            };
            let ss = ss.unwrap_or_else(|e| {
                eprintln!("Error: decapsulation failed: {e:?}");
                exit(-1);
            });
            let written = write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex);
            drop(ss);
            finish_stdout(written);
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
) -> Result<(), WriteError> {
    if let Some(ctfile) = ctfile {
        try_write_bytes_or_hex_to_file(ct, ctfile, output_hex).and_then(|()| {
            write_secret_bytes_or_hex(ss.ref_to_bytes(), output_hex).map_err(WriteError::from)
        })
    } else {
        try_write_bytes_or_hex(ct, true)
            .and_then(|()| try_write_stdout(b"\n"))
            .and_then(|()| write_secret_bytes_or_hex(ss.ref_to_bytes(), true))
            .map_err(WriteError::from)
    }
}

/// The ciphertext from `--ctfile` or stdin, which must be exactly the parameter set's length.
fn read_ciphertext<const CT_LEN: usize>(ctfile: &Option<String>, name: &str) -> [u8; CT_LEN] {
    let ct = read_input_file_or_stdin(ctfile);
    <[u8; CT_LEN]>::try_from(ct.as_slice()).unwrap_or_else(|_| {
        eprintln!("Error: the ciphertext is {} bytes; a {name} ciphertext is {CT_LEN}.", ct.len());
        exit(-1);
    })
}

fn keygen_error(e: KEMError) -> ! {
    eprintln!("Error: key generation failed: {e:?}");
    exit(-1);
}

/// A private key from its bytes: a full key, or a seed.
fn parse_sk<P: FrodoKEMParams + KeyGenRandomnessLen<SEED_LEN>, const SEED_LEN: usize>(
    bytes: &[u8],
) -> FrodoKEMPrivateKey<P> {
    let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
    if bytes.len() == P::SK_LEN && FrodoKEMPrivateKey::from_bytes_out(bytes, &mut sk).is_ok() {
        return sk;
    }
    if let Ok(seed) = parse_seed::<SEED_LEN>(bytes)
        && FrodoKEMPrivateKey::<P>::from_seed_out(&seed, &mut sk).is_ok()
    {
        return sk;
    }
    eprintln!(
        "Error: couldn't parse the input as a valid {} private key or seed (raw bytes; hex needs --hex-input).",
        P::ALG_NAME
    );
    exit(-1);
}

/// A public key from its bytes.
fn parse_pk<P: FrodoKEMParams + PublicKeyLen<PK_LEN>, const PK_LEN: usize>(
    bytes: &[u8],
) -> FrodoKEMPublicKey<P> {
    if bytes.len() == PK_LEN
        && let Ok(pk) = FrodoKEMPublicKey::<P>::from_bytes(bytes)
    {
        return pk;
    }
    eprintln!(
        "Error: couldn't parse the input as a valid {} public key (raw bytes; hex needs --hex-input).",
        P::ALG_NAME
    );
    exit(-1);
}
