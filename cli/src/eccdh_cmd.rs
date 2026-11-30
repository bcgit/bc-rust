//! Generic CLI wiring for every curve in `bouncycastle_ec::eccdh`: one instantiation of
//! [`eccdh_cmd`] per curve marker, as `ecdsa_cmd.rs` does for ECDSA. `agree` writes the raw shared secret `Z` of SP 800-56A Rev. 3
//! Section 5.7.1.2, which is keying material for a KDF (`hkdf-sha256` and friends take it from
//! a file through `--ikm-file`; the inline `--ikm` would leave it in the command history), not a
//! key. `encaps` and `decaps` are DHKEM (RFC 9180 Section 4.1) on the same key pair, for the
//! three curves RFC 9180 defines it over: P-256, P-384 and P-521.

use crate::helpers::kem_helpers::{decaps_cmd, encaps_cmd};
use crate::helpers::{
    finish_stdout, println_stdout, read_input_file, read_secret_file_or_stdin, write_bytes_or_hex,
    write_private_key, write_secret_bytes_or_hex,
};
use bouncycastle::core::agreement_key::AgreementKey;
use bouncycastle::core::errors::KeyAgreementError;
use bouncycastle::core::kdf_params::RawSharedSecret;
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::traits::{KeyPairGenerator, PrivateKey, PublicKey, RNG};
use bouncycastle::ec::curve::Curve;
use bouncycastle::ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle::ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use std::process::exit;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum ECCDHAction {
    /// Generate and output a new private key.
    Keygen,
    /// Derive and output the public key matching a private key read from stdin (raw bytes, or
    /// hex with --hex-input).
    PkFromSk,
    /// Accepts a private key (stdin) and a public key (--pkfile), and checks that they match.
    CheckConsistency,
    /// Compute the shared secret Z from the own private key (stdin or --skfile) and the peer's
    /// public key (--pkfile), and output it. Z is for a KDF, not a key.
    Agree,
    /// DHKEM encapsulation against the public key (--pkfile or stdin): the shared secret, and
    /// the ciphertext. eccdh-p256, eccdh-p384 and eccdh-p521 only.
    Encaps,
    /// DHKEM decapsulation of the ciphertext (--ctfile or stdin) with the private key
    /// (--skfile). eccdh-p256, eccdh-p384 and eccdh-p521 only.
    Decaps,
}

#[allow(clippy::type_complexity)] // the keygen function pointer is the one per-curve input
pub(crate) fn eccdh_cmd<
    PK: PublicKey<PK_LEN>,
    SK: PrivateKey<SK_LEN>
        + KeyPairGenerator<PublicKey = PK, Error = KeyAgreementError>
        + AgreementKey<RawSharedSecret, SS_LEN, PublicKey = PK>,
    const SK_LEN: usize,
    const PK_LEN: usize,
    const SS_LEN: usize,
>(
    action: &ECCDHAction,
    keygen: fn(&mut dyn RNG) -> Result<(PK, SK), KeyAgreementError>,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) {
    // `exit` runs no destructors, so each arm drops its secrets before a write's result, or
    // a check's, can end the process.
    match action {
        ECCDHAction::Keygen => {
            let written = {
                let (_pk, sk) = keygen(&mut HashDRBG_SHA512::new_from_os()).unwrap_or_else(|e| {
                    eprintln!("Error: key generation failed: {e:?}");
                    exit(-1);
                });
                write_private_key(&sk, output_hex)
            };
            finish_stdout(written);
        }
        ECCDHAction::PkFromSk => {
            let pk = {
                let sk = parse_sk::<SK, SK_LEN>(
                    read_secret_file_or_stdin(skfile).ref_to_bytes(),
                    alg_name,
                );
                sk.pub_key().expect("a decoded key is filled")
            };
            write_bytes_or_hex(&pk.encode(), output_hex);
        }
        ECCDHAction::CheckConsistency => {
            let pk = parse_pk::<PK, PK_LEN>(&require_file(pkfile, "pkfile"), alg_name);
            // SP 800-56A Rev. 3 Section 5.6.2.1.4 method (b): recompute dG and compare.
            let matches = {
                let sk = parse_sk::<SK, SK_LEN>(
                    read_secret_file_or_stdin(skfile).ref_to_bytes(),
                    alg_name,
                );
                sk.pub_key().expect("a decoded key is filled") == pk
            };
            if matches {
                println_stdout("SUCCESS: pk and sk match.");
            } else {
                eprintln!("FAILURE: pk and sk do not match.");
                exit(-1);
            }
        }
        ECCDHAction::Agree => {
            let peer_pk = parse_pk::<PK, PK_LEN>(&require_file(pkfile, "pkfile"), alg_name);
            let z = {
                let sk = parse_sk::<SK, SK_LEN>(
                    read_secret_file_or_stdin(skfile).ref_to_bytes(),
                    alg_name,
                );
                sk.agree(&peer_pk, RawSharedSecret)
            };
            let z = z.unwrap_or_else(|e| {
                eprintln!("Error: key agreement failed: {e:?}");
                exit(-1);
            });
            let written = write_secret_bytes_or_hex(z.ref_to_bytes(), output_hex);
            drop(z);
            finish_stdout(written);
        }
        // The three curves with a DHKEM take these two in `dhkem_cmd`.
        ECCDHAction::Encaps | ECCDHAction::Decaps => {
            eprintln!(
                "Error: {alg_name} has no DHKEM: RFC 9180 defines one over P-256, P-384 and P-521 only."
            );
            exit(-1);
        }
    }
}

/// `encaps` and `decaps`: DHKEM over `C` (RFC 9180 Section 4.1), through the shared KEM actions.
fn dhkem_cmd<C, const SK_LEN: usize, const N_ENC: usize, const N_SECRET: usize>(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) where
    C: Curve,
    ECCDHPublicKey<C>: PublicKey<N_ENC> + EncapsulatingKey<(), N_ENC, N_SECRET>,
    ECCDHPrivateKey<C>: PrivateKey<SK_LEN> + DecapsulatingKey<(), N_ENC, N_SECRET>,
{
    match action {
        ECCDHAction::Encaps => encaps_cmd::<ECCDHPublicKey<C>, N_ENC, N_ENC, N_SECRET>(
            pkfile, ctfile, output_hex, alg_name,
        ),
        ECCDHAction::Decaps => decaps_cmd::<ECCDHPrivateKey<C>, SK_LEN, N_ENC, N_SECRET>(
            skfile, ctfile, output_hex, alg_name,
        ),
        _ => unreachable!("the callers pass encaps and decaps only"),
    }
}

/// `--pkfile`, which cannot fall back to stdin (that carries the private key).
fn require_file(file: &Option<String>, flag_name: &str) -> Vec<u8> {
    match file {
        Some(f) => read_input_file(f),
        None => {
            eprintln!("Error: no {flag_name} provided.");
            exit(-1);
        }
    }
}

/// The key from its encoding; the bytes are what the file held, or its hex decoded under
/// `--hex-input`, with nothing guessed from their shape.
fn parse_sk<SK: PrivateKey<SK_LEN>, const SK_LEN: usize>(bytes: &[u8], alg_name: &str) -> SK {
    match SK::from_bytes(bytes) {
        Ok(sk) => sk,
        Err(_) => {
            eprintln!("Error: couldn't parse the input as a valid {alg_name} private key.");
            exit(-1);
        }
    }
}

/// See [`parse_sk`]. A public key that parses has passed full validation.
fn parse_pk<PK: PublicKey<PK_LEN>, const PK_LEN: usize>(bytes: &[u8], alg_name: &str) -> PK {
    match PK::from_bytes(bytes) {
        Ok(pk) => pk,
        Err(_) => {
            eprintln!("Error: couldn't parse the input as a valid {alg_name} public key.");
            exit(-1);
        }
    }
}

pub(crate) fn eccdh_p256_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) {
    if matches!(action, ECCDHAction::Encaps | ECCDHAction::Decaps) {
        return dhkem_cmd::<P256, { P256::SCALAR_LEN }, { P256::PK_UNCOMPRESSED_LEN }, 32>(
            action, skfile, pkfile, ctfile, output_hex, "ECC CDH P-256",
        );
    }
    eccdh_cmd::<
        ECCDHPublicKey<P256>,
        ECCDHPrivateKey<P256>,
        { P256::SCALAR_LEN },
        { P256::PK_UNCOMPRESSED_LEN },
        { P256::FE_LEN },
    >(action, ECCDHPrivateKey::<P256>::generate, skfile, pkfile, output_hex, "ECC CDH P-256")
}

pub(crate) fn eccdh_p384_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) {
    if matches!(action, ECCDHAction::Encaps | ECCDHAction::Decaps) {
        return dhkem_cmd::<P384, { P384::SCALAR_LEN }, { P384::PK_UNCOMPRESSED_LEN }, 48>(
            action, skfile, pkfile, ctfile, output_hex, "ECC CDH P-384",
        );
    }
    eccdh_cmd::<
        ECCDHPublicKey<P384>,
        ECCDHPrivateKey<P384>,
        { P384::SCALAR_LEN },
        { P384::PK_UNCOMPRESSED_LEN },
        { P384::FE_LEN },
    >(action, ECCDHPrivateKey::<P384>::generate, skfile, pkfile, output_hex, "ECC CDH P-384")
}

pub(crate) fn eccdh_p521_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
) {
    if matches!(action, ECCDHAction::Encaps | ECCDHAction::Decaps) {
        return dhkem_cmd::<P521, { P521::SCALAR_LEN }, { P521::PK_UNCOMPRESSED_LEN }, 64>(
            action, skfile, pkfile, ctfile, output_hex, "ECC CDH P-521",
        );
    }
    eccdh_cmd::<
        ECCDHPublicKey<P521>,
        ECCDHPrivateKey<P521>,
        { P521::SCALAR_LEN },
        { P521::PK_UNCOMPRESSED_LEN },
        { P521::FE_LEN },
    >(action, ECCDHPrivateKey::<P521>::generate, skfile, pkfile, output_hex, "ECC CDH P-521")
}

pub(crate) fn eccdh_secp256k1_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    output_hex: bool,
) {
    eccdh_cmd::<
        ECCDHPublicKey<Secp256K1>,
        ECCDHPrivateKey<Secp256K1>,
        { Secp256K1::SCALAR_LEN },
        { Secp256K1::PK_UNCOMPRESSED_LEN },
        { Secp256K1::FE_LEN },
    >(
        action,
        ECCDHPrivateKey::<Secp256K1>::generate,
        skfile,
        pkfile,
        output_hex,
        "ECC CDH secp256k1",
    )
}

pub(crate) fn eccdh_bp256r1_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    output_hex: bool,
) {
    eccdh_cmd::<
        ECCDHPublicKey<Bp256r1>,
        ECCDHPrivateKey<Bp256r1>,
        { Bp256r1::SCALAR_LEN },
        { Bp256r1::PK_UNCOMPRESSED_LEN },
        { Bp256r1::FE_LEN },
    >(
        action,
        ECCDHPrivateKey::<Bp256r1>::generate,
        skfile,
        pkfile,
        output_hex,
        "ECC CDH brainpoolP256r1",
    )
}

pub(crate) fn eccdh_bp384r1_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    output_hex: bool,
) {
    eccdh_cmd::<
        ECCDHPublicKey<Bp384r1>,
        ECCDHPrivateKey<Bp384r1>,
        { Bp384r1::SCALAR_LEN },
        { Bp384r1::PK_UNCOMPRESSED_LEN },
        { Bp384r1::FE_LEN },
    >(
        action,
        ECCDHPrivateKey::<Bp384r1>::generate,
        skfile,
        pkfile,
        output_hex,
        "ECC CDH brainpoolP384r1",
    )
}

pub(crate) fn eccdh_bp512r1_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    output_hex: bool,
) {
    eccdh_cmd::<
        ECCDHPublicKey<Bp512r1>,
        ECCDHPrivateKey<Bp512r1>,
        { Bp512r1::SCALAR_LEN },
        { Bp512r1::PK_UNCOMPRESSED_LEN },
        { Bp512r1::FE_LEN },
    >(
        action,
        ECCDHPrivateKey::<Bp512r1>::generate,
        skfile,
        pkfile,
        output_hex,
        "ECC CDH brainpoolP512r1",
    )
}
