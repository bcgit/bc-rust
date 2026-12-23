//! Generic CLI wiring for every curve in `bouncycastle_ec::eccdh`: one instantiation of
//! [`eccdh_cmd`] per curve marker, as `ecdsa_cmd.rs` does for ECDSA. `agree` writes the raw shared secret `Z` of SP 800-56A Rev. 3
//! Section 5.7.1.2, which is keying material for a KDF (`hkdf-sha256` and friends take it from
//! a file through `--ikm-file`; the inline `--ikm` would leave it in the command history), not a
//! key. `encaps` and `decaps` are DHKEM (RFC 9180 Section 4.1) on the same key pair, for the
//! three curves RFC 9180 defines it over: P-256, P-384 and P-521.

use crate::error::CliError;
#[cfg(not(bc_approved_only))]
use crate::helpers::kem_helpers::{decaps_cmd, encaps_cmd};
use crate::helpers::{
    flush_stdout, println_stdout, read_required_file, read_secret_file_or_stdin,
    write_bytes_or_hex, write_private_key, write_secret_bytes_or_hex,
};
use bouncycastle::core::agreement_key::AgreementKey;
use bouncycastle::core::errors::KeyAgreementError;
use bouncycastle::core::kdf_params::RawSharedSecret;
#[cfg(not(bc_approved_only))]
use bouncycastle::core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::traits::{KeyPairGenerator, PrivateKey, PublicKey, RNG};
#[cfg(not(bc_approved_only))]
use bouncycastle::ec::Secp256K1;
use bouncycastle::ec::curve::Curve;
use bouncycastle::ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle::ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;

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
    // DHKEM is outside the FIPS module's approved services, so the approved-mode CLI has
    // neither action.
    #[cfg(not(bc_approved_only))]
    /// DHKEM encapsulation against the public key (--pkfile or stdin): the shared secret, and
    /// the ciphertext. eccdh-p256, eccdh-p384 and eccdh-p521 only.
    Encaps,
    #[cfg(not(bc_approved_only))]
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
) -> Result<(), CliError> {
    match action {
        ECCDHAction::Keygen => {
            let written = {
                let (_pk, sk) = keygen(&mut HashDRBG_SHA512::new_from_os())
                    .map_err(|e| CliError::Error(format!("key generation failed: {e:?}")))?;
                write_private_key(&sk, output_hex)
            };
            written?;
            flush_stdout()
        }
        ECCDHAction::PkFromSk => {
            let pk = {
                let sk = parse_sk::<SK, SK_LEN>(
                    read_secret_file_or_stdin(skfile)?.ref_to_bytes(),
                    alg_name,
                )?;
                sk.pub_key().expect("a decoded key is filled")
            };
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        ECCDHAction::CheckConsistency => {
            let pk = parse_pk::<PK, PK_LEN>(&read_required_file(pkfile, "pkfile")?, alg_name)?;
            // SP 800-56A Rev. 3 Section 5.6.2.1.4 method (b): recompute dG and compare.
            let matches = {
                let sk = parse_sk::<SK, SK_LEN>(
                    read_secret_file_or_stdin(skfile)?.ref_to_bytes(),
                    alg_name,
                )?;
                sk.pub_key().expect("a decoded key is filled") == pk
            };
            if matches {
                println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Verbatim("FAILURE: pk and sk do not match.".to_string()))
            }
        }
        ECCDHAction::Agree => {
            let peer_pk = parse_pk::<PK, PK_LEN>(&read_required_file(pkfile, "pkfile")?, alg_name)?;
            let z = {
                let sk = parse_sk::<SK, SK_LEN>(
                    read_secret_file_or_stdin(skfile)?.ref_to_bytes(),
                    alg_name,
                )?;
                sk.agree(&peer_pk, RawSharedSecret)
            };
            let z = z.map_err(|e| CliError::Error(format!("key agreement failed: {e:?}")))?;
            write_secret_bytes_or_hex(z.ref_to_bytes(), output_hex)?;
            drop(z);
            flush_stdout()
        }
        // The three curves with a DHKEM take these two in `dhkem_cmd`.
        #[cfg(not(bc_approved_only))]
        ECCDHAction::Encaps | ECCDHAction::Decaps => Err(CliError::Error(format!(
            "{alg_name} has no DHKEM: RFC 9180 defines one over P-256, P-384 and P-521 only."
        ))),
    }
}

/// `encaps` and `decaps`: DHKEM over `C` (RFC 9180 Section 4.1), through the shared KEM actions.
#[cfg(not(bc_approved_only))]
fn dhkem_cmd<C, const SK_LEN: usize, const N_ENC: usize, const N_SECRET: usize>(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    ctfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) -> Result<(), CliError>
where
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

/// The key from its encoding; the bytes are what the file held, or its hex decoded under
/// `--hex-input`, with nothing guessed from their shape.
fn parse_sk<SK: PrivateKey<SK_LEN>, const SK_LEN: usize>(
    bytes: &[u8],
    alg_name: &str,
) -> Result<SK, CliError> {
    SK::from_bytes(bytes).map_err(|_| {
        CliError::Error(format!("couldn't parse the input as a valid {alg_name} private key."))
    })
}

/// See [`parse_sk`]. A public key that parses has passed full validation.
fn parse_pk<PK: PublicKey<PK_LEN>, const PK_LEN: usize>(
    bytes: &[u8],
    alg_name: &str,
) -> Result<PK, CliError> {
    PK::from_bytes(bytes).map_err(|_| {
        CliError::Error(format!("couldn't parse the input as a valid {alg_name} public key."))
    })
}

pub(crate) fn eccdh_p256_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    #[cfg(not(bc_approved_only))] ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    #[cfg(not(bc_approved_only))]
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
    #[cfg(not(bc_approved_only))] ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    #[cfg(not(bc_approved_only))]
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
    #[cfg(not(bc_approved_only))] ctfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
    #[cfg(not(bc_approved_only))]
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

#[cfg(not(bc_approved_only))]
pub(crate) fn eccdh_secp256k1_cmd(
    action: &ECCDHAction,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    output_hex: bool,
) -> Result<(), CliError> {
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
) -> Result<(), CliError> {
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
) -> Result<(), CliError> {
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
) -> Result<(), CliError> {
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
