//! CLI wiring for RSA signatures (RFC 8017 §8, RFC 8702 §3.2.1), one command function per modulus
//! size (`rsa_1024_cmd` .. `rsa_8192_cmd`) since modulus size is what fixes the private/public key
//! and signature byte lengths -- the same reason `ecdsa_cmd.rs` picks one command per curve.
//! Scheme (PKCS#1 v1.5 / PSS) and hash (SHA-256/384/512, or SHAKE128/256 for PSS) are
//! `--scheme`/`--hash` flags within a size's command rather than further separate subcommands:
//! unlike curve alone (ECDSA) or hash alone (HMAC) elsewhere in this CLI, RSA varies along three
//! independent axes at once, and multiplying all three out into subcommand names
//! (`RSA_2048_PSS_SHA384`, ...) would mean over thirty near-identical subcommands for what is
//! fundamentally one primitive per modulus size.
//!
//! Every (size, scheme, hash) pairing is one of `bouncycastle_modexp::rsa`'s algorithm marker
//! types (`rsa_2048::RSA2048_PKCS1_v1_5_SHA256` and siblings), and a key is a key for one of
//! them, `RSAPrivateKey<A>` / `RSAPublicKey<A>`, so, as `ecdsa_cmd.rs` does for its curves, one
//! generic command per role ([`rsa_pss_cmd`] over `SigningKey`, [`rsa_pkcs1_cmd`] over
//! `DeterministicSigningKey`) is monomorphised once per pairing below, and the message streams
//! from stdin through the workers' `do_update` in this CLI's usual ~1 KB chunks rather than
//! being read whole. A key file is decoded under the pairing of the command that reads it: the
//! bytes carry no scheme, and the key type the command names is the one it is for. The traits'
//! `ctx` is not exposed as a flag: RSA has no context input, so its context type is `()`.
//!
//! `keygen` (FIPS 186-5 Appendix A.1.3 through the size marker's per-scheme generators,
//! `RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::generate` and siblings) writes the private key
//! to stdout like the other key-generating commands, and -- unlike them -- also needs `--pkfile`
//! to receive the public key: there is no `PkFromSk`/`CheckConsistency` here, so the public key
//! has to be kept from generation time. Private and public key files use the raw fixed-width layout
//! `RSAPrivateKey`/`RSAPublicKey`'s `PrivateKey`/`PublicKey` impls encode
//! (documented under `# Encoding` on `RSAPrivateComponents`/`RSAPublicComponents`): not PEM,
//! not ASN.1 DER -- the library has no encoder for either -- so a key produced by another RSA
//! implementation cannot be fed to this CLI directly.
//!
//! 1024- and 1536-bit RSA are verification-only in `bouncycastle_modexp::rsa` (see its module docs' `#
//! Scope`), so `rsa_1024_cmd`/`rsa_1536_cmd` take no `action`/`skfile` at all: they only verify,
//! through [`do_verify`], which needs only a `VerifyingKey` -- exactly the trait those sizes'
//! types implement.

use bouncycastle::core::traits::KeyPairGenerator;

use bouncycastle::modexp::rsa::RSASSA_PKCS1_v1_5;

use bouncycastle::modexp::rsa::RSASSA_PSS;

use crate::helpers::{
    WriteError, finish_stdout, flush_stdout, println_stdout, read_input_file, read_secret_file,
    stream_stdin, try_write_bytes_or_hex_to_file, write_bytes_or_hex, write_private_key,
};
use bouncycastle::core::errors::SignatureError;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::signature_key::{DeterministicSigningKey, SigningKey, VerifyingKey};
use bouncycastle::core::traits::{PrivateKey, PublicKey, RNG, SignatureSigner, SignatureVerifier};
use bouncycastle::digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle::digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle::modexp::rsa::{
    RSA2048, RSA3072, RSA4096, RSA8192, rsa_1024, rsa_1536, rsa_2048, rsa_3072, rsa_4096, rsa_8192,
};
use bouncycastle::modexp::rsa::{
    RSADeterministicSignatureAlgorithm, RSARandomizedSignatureAlgorithm, RSASignatureAlgorithm,
};
use bouncycastle::modexp::rsa::{RSAPrivateKey, RSAPublicKey};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use std::process::exit;

#[derive(ValueEnum, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RSAAction {
    /// Generate a key pair: the private key to stdout, the public key to `--pkfile`.
    Keygen,
    /// Sign a message read from stdin with a private key file and output the signature.
    Sign,
    /// Verify a message read from stdin with a public key file and a signature file.
    Verify,
}

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum RSAScheme {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2).
    Pkcs1v15,
    /// RSASSA-PSS (RFC 8017 §8.1 for SHA-256/384/512 with MGF1; RFC 8702 §3.2.1 for SHAKE128/256
    /// used natively as both the hash and the mask generation function). Salt length is fixed to
    /// the hash's own output length in both cases.
    Pss,
}

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum RSAHash {
    Sha256,
    Sha384,
    Sha512,
    /// Only valid with `--scheme pss`; RFC 8702 §5 recommends this pairing for a 2048- or
    /// 3072-bit modulus.
    Shake128,
    /// Only valid with `--scheme pss`; RFC 8702 §5 recommends this pairing for a 4096-bit or
    /// larger modulus.
    Shake256,
}

/// `--pkfile` and `--sigfile`, which cannot fall back to stdin (that carries the message): raw
/// bytes, or hex under `--hex-input`.
fn require_file(file: &Option<String>, flag_name: &str) -> Vec<u8> {
    match file {
        Some(f) => read_input_file(f),
        None => {
            eprintln!("Error: no {flag_name} provided.");
            exit(-1);
        }
    }
}

/// `--skfile`, into a zeroized buffer.
fn require_secret(file: &Option<String>, flag_name: &str) -> crate::helpers::SecretBytes {
    match file {
        Some(f) => read_secret_file(f),
        None => {
            eprintln!("Error: no {flag_name} provided.");
            exit(-1);
        }
    }
}

fn unsupported(scheme: &RSAScheme, hash: &RSAHash, alg_name: &str) -> ! {
    eprintln!("Error: {scheme:?}/{hash:?} is not supported for {alg_name}.");
    exit(-1);
}

/// The private key in `--skfile`. See `RSAPrivateComponents`'s `# Encoding` docs for the
/// expected layout; a wrong-length file is one of the `DecodingError`s `PrivateKey::from_bytes`
/// reports.
fn load_sk<SK: PrivateKey<SK_LEN>, const SK_LEN: usize>(
    skfile: &Option<String>,
    alg_name: &str,
) -> SK {
    // `exit` runs no destructors: the key file's bytes go out of scope, and so are wiped,
    // before a failure exits.
    let parsed = {
        let bytes = require_secret(skfile, "skfile");
        SK::from_bytes(bytes.ref_to_bytes())
    };
    match parsed {
        Ok(sk) => sk,
        Err(_) => {
            eprintln!(
                "Error: couldn't parse the input as a valid {alg_name} private key (must be \
                 exactly {SK_LEN} bytes)."
            );
            exit(-1);
        }
    }
}

/// See `RSAPublicComponents`'s `# Encoding` docs for the expected layout; a wrong-length file
/// is one of the `DecodingError`s `PublicKey::from_bytes` reports.
fn parse_pk<PK: PublicKey<PK_LEN>, const PK_LEN: usize>(bytes: &[u8], alg_name: &str) -> PK {
    match PK::from_bytes(bytes) {
        Ok(pk) => pk,
        Err(_) => {
            eprintln!(
                "Error: couldn't parse the input as a valid {alg_name} public key (must be exactly \
                 {PK_LEN} bytes)."
            );
            exit(-1);
        }
    }
}

/// Verifies stdin against `--pkfile`/`--sigfile` through `PK`'s streaming `VerifyingKey`
/// impl. Shared by the `Verify` arms of [`rsa_pss_cmd`] and [`rsa_pkcs1_cmd`], and called
/// directly by the verify-only sizes (`rsa_1024_cmd`, `rsa_1536_cmd`). A signature file of the
/// wrong length is simply invalid (RFC 8017 §8.1.2/§8.2.2 step 1), as `do_verify_final` reports
/// it.
fn do_verify<A: RSASignatureAlgorithm, const PK_LEN: usize, const SIG_LEN: usize>(
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    alg_name: &str,
) where
    RSAPublicKey<A>: PublicKey<PK_LEN> + VerifyingKey<A, SIG_LEN>,
{
    let pk = parse_pk::<RSAPublicKey<A>, PK_LEN>(&require_file(pkfile, "pkfile"), alg_name);
    let sig = require_file(sigfile, "sigfile");

    // `create_verifier` refuses nothing, so this unwrap cannot fire.
    let mut verifier = VerifyingKey::<A, SIG_LEN>::create_verifier(&pk, ()).unwrap();
    stream_stdin(|chunk| verifier.do_update(chunk));

    if verifier.do_verify_final(&sig).is_ok() {
        println_stdout("Signature is valid.");
    } else {
        eprintln!("Signature is invalid.");
        exit(-1);
    }
}

/// The generator a command runs for its pairing: the size marker's, for the command's algorithm.
type Keygen<A> = fn(&mut dyn RNG) -> Result<(RSAPublicKey<A>, RSAPrivateKey<A>), SignatureError>;

/// Generates a key pair for one (size, scheme, hash) pairing: the private key to stdout and
/// the public key to `--pkfile`. `keygen` is the size's FIPS 186-5 generator.
fn rsa_keygen_cmd<A: RSASignatureAlgorithm, const PK_LEN: usize, const SK_LEN: usize>(
    keygen: Keygen<A>,
    pkfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) where
    RSAPublicKey<A>: PublicKey<PK_LEN>,
    RSAPrivateKey<A>: PrivateKey<SK_LEN>,
{
    let Some(pkfile) = pkfile else {
        eprintln!(
            "Error: {alg_name} keygen needs --pkfile to receive the public key (this command \
             cannot derive it from the private key file later)."
        );
        exit(-1);
    };
    let (pk, sk) = keygen(&mut HashDRBG_SHA512::new_from_os()).unwrap_or_else(|e| {
        eprintln!("Error: {alg_name} key generation failed: {e:?}");
        exit(-1);
    });
    let written = try_write_bytes_or_hex_to_file(&pk.encode(), pkfile, output_hex)
        .and_then(|()| write_private_key(&sk, output_hex).map_err(WriteError::from));
    // `exit` runs no destructors, so the key is dropped before a failed write exits.
    drop(sk);
    finish_stdout(written);
}

/// One RSASSA-PSS pairing: `keygen` and `verify` as for every scheme; `sign` draws the salt from
/// an OS-seeded DRBG through [`SigningKey::create_signer`].
#[allow(clippy::too_many_arguments)]
fn rsa_pss_cmd<
    A: RSARandomizedSignatureAlgorithm,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
>(
    action: &RSAAction,
    keygen: Keygen<A>,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) where
    RSAPublicKey<A>: PublicKey<PK_LEN> + VerifyingKey<A, SIG_LEN>,
    RSAPrivateKey<A>: PrivateKey<SK_LEN> + SigningKey<A, SIG_LEN>,
{
    match action {
        RSAAction::Keygen => {
            rsa_keygen_cmd::<A, PK_LEN, SK_LEN>(keygen, pkfile, output_hex, alg_name)
        }
        RSAAction::Sign => {
            // `exit` runs no destructors, so the key is dropped before the result is looked at.
            let sig = {
                let sk = load_sk::<RSAPrivateKey<A>, SK_LEN>(skfile, alg_name);
                // A loaded key, and an RNG that delivers: neither refusal of `create_signer`
                // applies, so this unwrap cannot fire.
                let mut signer = SigningKey::<A, SIG_LEN>::create_signer(
                    &sk,
                    (),
                    &mut HashDRBG_SHA512::new_from_os(),
                )
                .unwrap();
                stream_stdin(|chunk| signer.do_update(chunk));
                signer.do_final()
            };
            let sig = sig.unwrap_or_else(|_| {
                eprintln!("Error: signing failed.");
                exit(-1);
            });
            write_bytes_or_hex(&sig, output_hex);
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout();
        }
        RSAAction::Verify => do_verify::<A, PK_LEN, SIG_LEN>(pkfile, sigfile, alg_name),
    }
}

/// One RSASSA-PKCS1-v1_5 pairing: as [`rsa_pss_cmd`], but the scheme is deterministic and signs
/// through [`DeterministicSigningKey::create_signer_deterministic`].
#[allow(clippy::too_many_arguments)]
fn rsa_pkcs1_cmd<
    A: RSADeterministicSignatureAlgorithm,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
>(
    action: &RSAAction,
    keygen: Keygen<A>,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
    alg_name: &str,
) where
    RSAPublicKey<A>: PublicKey<PK_LEN> + VerifyingKey<A, SIG_LEN>,
    RSAPrivateKey<A>: PrivateKey<SK_LEN> + DeterministicSigningKey<A, SIG_LEN>,
{
    match action {
        RSAAction::Keygen => {
            rsa_keygen_cmd::<A, PK_LEN, SK_LEN>(keygen, pkfile, output_hex, alg_name)
        }
        RSAAction::Sign => {
            // `exit` runs no destructors, so the key is dropped before the result is looked at.
            let sig = {
                let sk = load_sk::<RSAPrivateKey<A>, SK_LEN>(skfile, alg_name);
                // A loaded key, and an unfilled one is all `create_signer_deterministic` refuses.
                let mut signer =
                    DeterministicSigningKey::<A, SIG_LEN>::create_signer_deterministic(&sk, ())
                        .unwrap();
                stream_stdin(|chunk| signer.do_update(chunk));
                signer.do_final()
            };
            let sig = sig.unwrap_or_else(|_| {
                eprintln!("Error: signing failed.");
                exit(-1);
            });
            write_bytes_or_hex(&sig, output_hex);
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout();
        }
        RSAAction::Verify => do_verify::<A, PK_LEN, SIG_LEN>(pkfile, sigfile, alg_name),
    }
}

pub(crate) fn rsa_1024_cmd(
    scheme: &RSAScheme,
    hash: &RSAHash,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
) {
    use rsa_1024::{PK_LEN, RSA1024_PKCS1_v1_5_SHA256, RSA1024_PKCS1_v1_5_SHA384, SIG_LEN};
    match (scheme, hash) {
        (RSAScheme::Pkcs1v15, RSAHash::Sha256) => {
            do_verify::<RSA1024_PKCS1_v1_5_SHA256, PK_LEN, SIG_LEN>(
                pkfile,
                sigfile,
                "RSA-1024/PKCS#1v1.5/SHA-256",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha384) => {
            do_verify::<RSA1024_PKCS1_v1_5_SHA384, PK_LEN, SIG_LEN>(
                pkfile,
                sigfile,
                "RSA-1024/PKCS#1v1.5/SHA-384",
            )
        }
        (scheme, hash) => unsupported(scheme, hash, "RSA-1024"),
    }
}

pub(crate) fn rsa_1536_cmd(
    scheme: &RSAScheme,
    hash: &RSAHash,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
) {
    use rsa_1536::{
        PK_LEN, RSA1536_PKCS1_v1_5_SHA256, RSA1536_PKCS1_v1_5_SHA384, RSA1536_PKCS1_v1_5_SHA512,
        SIG_LEN,
    };
    match (scheme, hash) {
        (RSAScheme::Pkcs1v15, RSAHash::Sha256) => {
            do_verify::<RSA1536_PKCS1_v1_5_SHA256, PK_LEN, SIG_LEN>(
                pkfile,
                sigfile,
                "RSA-1536/PKCS#1v1.5/SHA-256",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha384) => {
            do_verify::<RSA1536_PKCS1_v1_5_SHA384, PK_LEN, SIG_LEN>(
                pkfile,
                sigfile,
                "RSA-1536/PKCS#1v1.5/SHA-384",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha512) => {
            do_verify::<RSA1536_PKCS1_v1_5_SHA512, PK_LEN, SIG_LEN>(
                pkfile,
                sigfile,
                "RSA-1536/PKCS#1v1.5/SHA-512",
            )
        }
        (scheme, hash) => unsupported(scheme, hash, "RSA-1536"),
    }
}

/// RSA-2048: `keygen`, `sign` and `verify` for every pairing offered at this size.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rsa_2048_cmd(
    action: &RSAAction,
    scheme: &RSAScheme,
    hash: &RSAHash,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) {
    use rsa_2048::{
        PK_LEN, RSA2048_PKCS1_v1_5_SHA256, RSA2048_PKCS1_v1_5_SHA384, RSA2048_PKCS1_v1_5_SHA512,
        RSA2048_PSS_SHA256, RSA2048_PSS_SHA384, RSA2048_PSS_SHA512, RSA2048_PSS_SHAKE128, SIG_LEN,
        SK_LEN,
    };
    match (scheme, hash) {
        (RSAScheme::Pkcs1v15, RSAHash::Sha256) => {
            rsa_pkcs1_cmd::<RSA2048_PKCS1_v1_5_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PKCS#1v1.5/SHA-256",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha384) => {
            rsa_pkcs1_cmd::<RSA2048_PKCS1_v1_5_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA2048, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PKCS#1v1.5/SHA-384",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha512) => {
            rsa_pkcs1_cmd::<RSA2048_PKCS1_v1_5_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA2048, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PKCS#1v1.5/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha256) => {
            rsa_pss_cmd::<RSA2048_PSS_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PSS/SHA-256",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha384) => {
            rsa_pss_cmd::<RSA2048_PSS_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PSS/SHA-384",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha512) => {
            rsa_pss_cmd::<RSA2048_PSS_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA2048, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PSS/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Shake128) => {
            rsa_pss_cmd::<RSA2048_PSS_SHAKE128, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA2048, SHAKE128>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-2048/PSS-SHAKE128",
            )
        }
        (scheme, hash) => unsupported(scheme, hash, "RSA-2048"),
    }
}

/// RSA-3072: `keygen`, `sign` and `verify` for every pairing offered at this size.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rsa_3072_cmd(
    action: &RSAAction,
    scheme: &RSAScheme,
    hash: &RSAHash,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) {
    use rsa_3072::{
        PK_LEN, RSA3072_PKCS1_v1_5_SHA256, RSA3072_PKCS1_v1_5_SHA384, RSA3072_PKCS1_v1_5_SHA512,
        RSA3072_PSS_SHA256, RSA3072_PSS_SHA384, RSA3072_PSS_SHA512, RSA3072_PSS_SHAKE128, SIG_LEN,
        SK_LEN,
    };
    match (scheme, hash) {
        (RSAScheme::Pkcs1v15, RSAHash::Sha256) => {
            rsa_pkcs1_cmd::<RSA3072_PKCS1_v1_5_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA3072, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PKCS#1v1.5/SHA-256",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha384) => {
            rsa_pkcs1_cmd::<RSA3072_PKCS1_v1_5_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA3072, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PKCS#1v1.5/SHA-384",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha512) => {
            rsa_pkcs1_cmd::<RSA3072_PKCS1_v1_5_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA3072, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PKCS#1v1.5/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha256) => {
            rsa_pss_cmd::<RSA3072_PSS_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA3072, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PSS/SHA-256",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha384) => {
            rsa_pss_cmd::<RSA3072_PSS_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA3072, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PSS/SHA-384",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha512) => {
            rsa_pss_cmd::<RSA3072_PSS_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA3072, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PSS/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Shake128) => {
            rsa_pss_cmd::<RSA3072_PSS_SHAKE128, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA3072, SHAKE128>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-3072/PSS-SHAKE128",
            )
        }
        (scheme, hash) => unsupported(scheme, hash, "RSA-3072"),
    }
}

/// RSA-4096: `keygen`, `sign` and `verify` for every pairing offered at this size.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rsa_4096_cmd(
    action: &RSAAction,
    scheme: &RSAScheme,
    hash: &RSAHash,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) {
    use rsa_4096::{
        PK_LEN, RSA4096_PKCS1_v1_5_SHA256, RSA4096_PKCS1_v1_5_SHA384, RSA4096_PKCS1_v1_5_SHA512,
        RSA4096_PSS_SHA256, RSA4096_PSS_SHA384, RSA4096_PSS_SHA512, RSA4096_PSS_SHAKE256, SIG_LEN,
        SK_LEN,
    };
    match (scheme, hash) {
        (RSAScheme::Pkcs1v15, RSAHash::Sha256) => {
            rsa_pkcs1_cmd::<RSA4096_PKCS1_v1_5_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA4096, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PKCS#1v1.5/SHA-256",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha384) => {
            rsa_pkcs1_cmd::<RSA4096_PKCS1_v1_5_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA4096, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PKCS#1v1.5/SHA-384",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha512) => {
            rsa_pkcs1_cmd::<RSA4096_PKCS1_v1_5_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA4096, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PKCS#1v1.5/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha256) => {
            rsa_pss_cmd::<RSA4096_PSS_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA4096, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PSS/SHA-256",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha384) => {
            rsa_pss_cmd::<RSA4096_PSS_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA4096, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PSS/SHA-384",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha512) => {
            rsa_pss_cmd::<RSA4096_PSS_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA4096, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PSS/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Shake256) => {
            rsa_pss_cmd::<RSA4096_PSS_SHAKE256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA4096, SHAKE256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-4096/PSS-SHAKE256",
            )
        }
        (scheme, hash) => unsupported(scheme, hash, "RSA-4096"),
    }
}

/// RSA-8192: `keygen`, `sign` and `verify` for every pairing offered at this size.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rsa_8192_cmd(
    action: &RSAAction,
    scheme: &RSAScheme,
    hash: &RSAHash,
    skfile: &Option<String>,
    pkfile: &Option<String>,
    sigfile: &Option<String>,
    output_hex: bool,
) {
    use rsa_8192::{
        PK_LEN, RSA8192_PKCS1_v1_5_SHA256, RSA8192_PKCS1_v1_5_SHA384, RSA8192_PKCS1_v1_5_SHA512,
        RSA8192_PSS_SHA256, RSA8192_PSS_SHA384, RSA8192_PSS_SHA512, SIG_LEN, SK_LEN,
    };
    match (scheme, hash) {
        (RSAScheme::Pkcs1v15, RSAHash::Sha256) => {
            rsa_pkcs1_cmd::<RSA8192_PKCS1_v1_5_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA8192, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-8192/PKCS#1v1.5/SHA-256",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha384) => {
            rsa_pkcs1_cmd::<RSA8192_PKCS1_v1_5_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA8192, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-8192/PKCS#1v1.5/SHA-384",
            )
        }
        (RSAScheme::Pkcs1v15, RSAHash::Sha512) => {
            rsa_pkcs1_cmd::<RSA8192_PKCS1_v1_5_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PKCS1_v1_5<RSA8192, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-8192/PKCS#1v1.5/SHA-512",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha256) => {
            rsa_pss_cmd::<RSA8192_PSS_SHA256, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA8192, SHA256>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-8192/PSS/SHA-256",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha384) => {
            rsa_pss_cmd::<RSA8192_PSS_SHA384, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA8192, SHA384>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-8192/PSS/SHA-384",
            )
        }
        (RSAScheme::Pss, RSAHash::Sha512) => {
            rsa_pss_cmd::<RSA8192_PSS_SHA512, PK_LEN, SK_LEN, SIG_LEN>(
                action,
                RSAPrivateKey::<RSASSA_PSS<RSA8192, SHA512>>::generate,
                skfile,
                pkfile,
                sigfile,
                output_hex,
                "RSA-8192/PSS/SHA-512",
            )
        }
        (scheme, hash) => unsupported(scheme, hash, "RSA-8192"),
    }
}
