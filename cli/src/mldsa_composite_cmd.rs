//! The `mldsa-composite` subcommand: the 18 Composite ML-DSA algorithms of RFC 10073, named by
//! the first argument, through one generic body, [`composite_cmd`]. Keys are the library's own
//! encodings, the components' one after the other (not RFC 10073 Section 4's serializations,
//! which carry an RSA or ECDSA key as DER), and signatures Section 4.3's; the message streams in
//! from stdin.
//!
//! `--ctxfile` is the application context of Sections 3.2 and 3.3, empty without it, which is
//! what CMS uses (RFC 10082 Section 3.3). `prehash` outputs PH of stdin: in CMS, the message
//! digest of RFC 10082 Section 3.4, whose digestAlgorithm is the composite's pre-hash function.
//!
//! Private keys are read through the zeroized secret path; public keys, signatures and contexts
//! through the plain one. All of them are raw bytes, or hex with `--hex-input`.

use crate::error::CliError;
use crate::helpers::{
    flush_stdout, println_stdout, read_ctx, read_required_file, read_required_secret,
    read_secret_file_or_stdin, refuse_unused_flag, stream_stdin, write_bytes_or_hex,
    write_private_key,
};
use bouncycastle::core::errors::SignatureError;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::signature_key::{VariableLengthSigningKey, VerifyingKey};
use bouncycastle::core::traits::{
    KeyPairGenerator, PrivateKey, PublicKey, SignatureVerifier, VariableLengthSignatureSigner,
};
use bouncycastle::hybrid::mldsa_composite::*;
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;

/// The algorithms, by RFC 10073 Section 6's names without their `id-`, in lower case.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub(crate) enum CompositeAlg {
    #[value(name = "mldsa44-rsa2048-pss-sha256")]
    MLDSA44_RSA2048_PSS_SHA256,
    #[value(name = "mldsa44-rsa2048-pkcs15-sha256")]
    MLDSA44_RSA2048_PKCS15_SHA256,
    #[value(name = "mldsa44-ed25519-sha512")]
    MLDSA44_Ed25519_SHA512,
    #[value(name = "mldsa44-ecdsa-p256-sha256")]
    MLDSA44_ECDSA_P256_SHA256,
    #[value(name = "mldsa65-rsa3072-pss-sha512")]
    MLDSA65_RSA3072_PSS_SHA512,
    #[value(name = "mldsa65-rsa3072-pkcs15-sha512")]
    MLDSA65_RSA3072_PKCS15_SHA512,
    #[value(name = "mldsa65-rsa4096-pss-sha512")]
    MLDSA65_RSA4096_PSS_SHA512,
    #[value(name = "mldsa65-rsa4096-pkcs15-sha512")]
    MLDSA65_RSA4096_PKCS15_SHA512,
    #[value(name = "mldsa65-ecdsa-p256-sha512")]
    MLDSA65_ECDSA_P256_SHA512,
    #[value(name = "mldsa65-ecdsa-p384-sha512")]
    MLDSA65_ECDSA_P384_SHA512,
    #[value(name = "mldsa65-ecdsa-brainpoolp256r1-sha512")]
    MLDSA65_ECDSA_brainpoolP256r1_SHA512,
    #[value(name = "mldsa65-ed25519-sha512")]
    MLDSA65_Ed25519_SHA512,
    #[value(name = "mldsa87-ecdsa-p384-sha512")]
    MLDSA87_ECDSA_P384_SHA512,
    #[value(name = "mldsa87-ecdsa-brainpoolp384r1-sha512")]
    MLDSA87_ECDSA_brainpoolP384r1_SHA512,
    #[value(name = "mldsa87-ed448-shake256")]
    MLDSA87_Ed448_SHAKE256,
    #[value(name = "mldsa87-rsa3072-pss-sha512")]
    MLDSA87_RSA3072_PSS_SHA512,
    #[value(name = "mldsa87-rsa4096-pss-sha512")]
    MLDSA87_RSA4096_PSS_SHA512,
    #[value(name = "mldsa87-ecdsa-p521-sha512")]
    MLDSA87_ECDSA_P521_SHA512,
}

#[derive(ValueEnum, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CompositeAction {
    /// Generate and output a new private key: the ML-DSA seed, then the traditional key.
    Keygen,
    /// Output the public key of the private key read from stdin (or --skfile).
    PkFromSk,
    /// Sign the message read from stdin with the private key in --skfile, under the context in
    /// --ctxfile (empty without it), and output the signature.
    Sign,
    /// Verify the message read from stdin against the public key in --pkfile, the signature in
    /// --sigfile and the context in --ctxfile.
    Verify,
    /// Output the algorithm's pre-hash PH of the message read from stdin.
    Prehash,
}

/// The files a command names.
pub(crate) struct Files<'a> {
    pub(crate) ctx: &'a Option<String>,
    pub(crate) sk: &'a Option<String>,
    pub(crate) pk: &'a Option<String>,
    pub(crate) sig: &'a Option<String>,
}

pub(crate) fn composite_cmd(
    alg: CompositeAlg,
    action: &CompositeAction,
    files: &Files,
    output_hex: bool,
) -> Result<(), CliError> {
    use CompositeAlg as C;
    match alg {
        C::MLDSA44_RSA2048_PSS_SHA256 => run::<
            MLDSA44_RSA2048_PSS_SHA256,
            { MLDSA44_RSA2048_PSS_SHA256::PK_LEN },
            { MLDSA44_RSA2048_PSS_SHA256::SK_LEN },
            { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA44_RSA2048_PKCS15_SHA256 => run::<
            MLDSA44_RSA2048_PKCS15_SHA256,
            { MLDSA44_RSA2048_PKCS15_SHA256::PK_LEN },
            { MLDSA44_RSA2048_PKCS15_SHA256::SK_LEN },
            { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA44_Ed25519_SHA512 => run::<
            MLDSA44_Ed25519_SHA512,
            { MLDSA44_Ed25519_SHA512::PK_LEN },
            { MLDSA44_Ed25519_SHA512::SK_LEN },
            { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA44_ECDSA_P256_SHA256 => run::<
            MLDSA44_ECDSA_P256_SHA256,
            { MLDSA44_ECDSA_P256_SHA256::PK_LEN },
            { MLDSA44_ECDSA_P256_SHA256::SK_LEN },
            { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_RSA3072_PSS_SHA512 => run::<
            MLDSA65_RSA3072_PSS_SHA512,
            { MLDSA65_RSA3072_PSS_SHA512::PK_LEN },
            { MLDSA65_RSA3072_PSS_SHA512::SK_LEN },
            { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_RSA3072_PKCS15_SHA512 => run::<
            MLDSA65_RSA3072_PKCS15_SHA512,
            { MLDSA65_RSA3072_PKCS15_SHA512::PK_LEN },
            { MLDSA65_RSA3072_PKCS15_SHA512::SK_LEN },
            { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_RSA4096_PSS_SHA512 => run::<
            MLDSA65_RSA4096_PSS_SHA512,
            { MLDSA65_RSA4096_PSS_SHA512::PK_LEN },
            { MLDSA65_RSA4096_PSS_SHA512::SK_LEN },
            { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_RSA4096_PKCS15_SHA512 => run::<
            MLDSA65_RSA4096_PKCS15_SHA512,
            { MLDSA65_RSA4096_PKCS15_SHA512::PK_LEN },
            { MLDSA65_RSA4096_PKCS15_SHA512::SK_LEN },
            { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_ECDSA_P256_SHA512 => run::<
            MLDSA65_ECDSA_P256_SHA512,
            { MLDSA65_ECDSA_P256_SHA512::PK_LEN },
            { MLDSA65_ECDSA_P256_SHA512::SK_LEN },
            { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_ECDSA_P384_SHA512 => run::<
            MLDSA65_ECDSA_P384_SHA512,
            { MLDSA65_ECDSA_P384_SHA512::PK_LEN },
            { MLDSA65_ECDSA_P384_SHA512::SK_LEN },
            { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_ECDSA_brainpoolP256r1_SHA512 => run::<
            MLDSA65_ECDSA_brainpoolP256r1_SHA512,
            { MLDSA65_ECDSA_brainpoolP256r1_SHA512::PK_LEN },
            { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SK_LEN },
            { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA65_Ed25519_SHA512 => run::<
            MLDSA65_Ed25519_SHA512,
            { MLDSA65_Ed25519_SHA512::PK_LEN },
            { MLDSA65_Ed25519_SHA512::SK_LEN },
            { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA87_ECDSA_P384_SHA512 => run::<
            MLDSA87_ECDSA_P384_SHA512,
            { MLDSA87_ECDSA_P384_SHA512::PK_LEN },
            { MLDSA87_ECDSA_P384_SHA512::SK_LEN },
            { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA87_ECDSA_brainpoolP384r1_SHA512 => run::<
            MLDSA87_ECDSA_brainpoolP384r1_SHA512,
            { MLDSA87_ECDSA_brainpoolP384r1_SHA512::PK_LEN },
            { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SK_LEN },
            { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA87_Ed448_SHAKE256 => run::<
            MLDSA87_Ed448_SHAKE256,
            { MLDSA87_Ed448_SHAKE256::PK_LEN },
            { MLDSA87_Ed448_SHAKE256::SK_LEN },
            { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA87_RSA3072_PSS_SHA512 => run::<
            MLDSA87_RSA3072_PSS_SHA512,
            { MLDSA87_RSA3072_PSS_SHA512::PK_LEN },
            { MLDSA87_RSA3072_PSS_SHA512::SK_LEN },
            { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA87_RSA4096_PSS_SHA512 => run::<
            MLDSA87_RSA4096_PSS_SHA512,
            { MLDSA87_RSA4096_PSS_SHA512::PK_LEN },
            { MLDSA87_RSA4096_PSS_SHA512::SK_LEN },
            { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
        C::MLDSA87_ECDSA_P521_SHA512 => run::<
            MLDSA87_ECDSA_P521_SHA512,
            { MLDSA87_ECDSA_P521_SHA512::PK_LEN },
            { MLDSA87_ECDSA_P521_SHA512::SK_LEN },
            { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN },
        >(action, files, output_hex),
    }
}

fn run<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_MAX_LEN: usize>(
    action: &CompositeAction,
    files: &Files,
    output_hex: bool,
) -> Result<(), CliError>
where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_MAX_LEN>,
{
    use CompositeAction::*;
    let on = |actions: &[CompositeAction]| actions.contains(action);
    refuse_unused_flag("ctxfile", files.ctx.is_some(), on(&[Sign, Verify]), "sign and verify")?;
    refuse_unused_flag("skfile", files.sk.is_some(), on(&[PkFromSk, Sign]), "pk-from-sk and sign")?;
    refuse_unused_flag("pkfile", files.pk.is_some(), on(&[Verify]), "verify")?;
    refuse_unused_flag("sigfile", files.sig.is_some(), on(&[Verify]), "verify")?;
    match action {
        Keygen => {
            let (_pk, sk) =
                CompositeMLDSAPrivateKey::<A>::generate(&mut HashDRBG_SHA512::new_from_os())
                    .map_err(|e| failed("key generation failed", e))?;
            write_private_key(&sk, output_hex)?;
            drop(sk);
            flush_stdout()
        }
        PkFromSk => {
            let sk = parse_sk::<A, SK_LEN>(read_secret_file_or_stdin(files.sk)?.ref_to_bytes())?;
            let pk = sk.pub_key().map_err(|e| failed("deriving the public key failed", e))?;
            drop(sk);
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        Sign => {
            let ctx = read_ctx(files.ctx)?;
            let sk =
                parse_sk::<A, SK_LEN>(read_required_secret(files.sk, "skfile")?.ref_to_bytes())?;
            let signing_failed = |e| failed("signing failed", e);
            let mut signer =
                VariableLengthSigningKey::<A, SIG_MAX_LEN>::create_variable_length_signer(
                    &sk,
                    &ctx,
                    &mut HashDRBG_SHA512::new_from_os(),
                )
                .map_err(signing_failed)?;
            stream_stdin(|chunk| signer.do_update(chunk))?;
            let mut sig = [0u8; SIG_MAX_LEN];
            let len = signer.do_final_out(&mut sig).map_err(signing_failed)?;
            drop(sk);
            write_bytes_or_hex(&sig[..len], output_hex)?;
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout()
        }
        Verify => {
            let pk = parse_pk::<A, PK_LEN>(&read_required_file(files.pk, "pkfile")?)?;
            let ctx = read_ctx(files.ctx)?;
            let sig = read_required_file(files.sig, "sigfile")?;
            let mut verifier = VerifyingKey::<A, SIG_MAX_LEN>::create_verifier(&pk, &ctx)
                .map_err(|e| failed("couldn't start verifying", e))?;
            stream_stdin(|chunk| verifier.do_update(chunk))?;
            if verifier.do_verify_final(&sig).is_ok() {
                println_stdout("Signature is valid.")
            } else {
                Err(CliError::Error("the signature is invalid.".to_string()))
            }
        }
        Prehash => {
            let mut hasher = CompositeMLDSAPreHasher::<A>::new();
            stream_stdin(|chunk| hasher.do_update(chunk))?;
            let mut ph = [0u8; 64];
            let len = hasher.do_final_out(&mut ph).map_err(|e| failed("hashing failed", e))?;
            write_bytes_or_hex(&ph[..len], output_hex)
        }
    }
}

fn failed(what: &str, e: SignatureError) -> CliError {
    CliError::Error(format!("{what}: {e:?}"))
}

fn parse_sk<A: CompositePrivateKeyLen<SK_LEN>, const SK_LEN: usize>(
    bytes: &[u8],
) -> Result<CompositeMLDSAPrivateKey<A>, CliError> {
    CompositeMLDSAPrivateKey::<A>::from_bytes(bytes).map_err(|e| {
        CliError::Error(format!(
            "couldn't parse the input as a {} private key (raw bytes; hex needs --hex-input): {}",
            A::ALG_NAME,
            e.0
        ))
    })
}

fn parse_pk<A: CompositePublicKeyLen<PK_LEN>, const PK_LEN: usize>(
    bytes: &[u8],
) -> Result<CompositeMLDSAPublicKey<A>, CliError> {
    CompositeMLDSAPublicKey::<A>::from_bytes(bytes).map_err(|e| {
        CliError::Error(format!(
            "couldn't parse the input as a {} public key (raw bytes; hex needs --hex-input): {}",
            A::ALG_NAME,
            e.0
        ))
    })
}
