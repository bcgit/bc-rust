//! The `mldsa44`, `mldsa65`, `mldsa87` and `hash-mldsa*` subcommands: one body, [`mldsa_cmd`],
//! over the three parameter sets, which differ only in their key types, their lengths and the
//! functions that make and check a key pair. Those come in through a [`ParameterSet`], so a
//! length or a function can no longer be right for two sets and wrong for the third.
//!
//! Private keys and seeds are read through the zeroized secret path; public keys, signatures,
//! contexts and message representatives through the plain one. All of them are raw bytes, or
//! hex with `--hex-input`.

use crate::error::CliError;
use crate::helpers::{
    PreHashAlg, SeedError, flush_stdout, parse_seed, read_ctx, read_input_file_or_stdin,
    read_required_file, read_required_secret, read_secret_file_or_stdin, refuse_unused_flag,
    seed_error, stream_stdin, write_bytes_or_hex, write_private_key,
};
use bouncycastle::core::errors::SignatureError;
use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle::core::signature_key::{
    DeterministicSigningKey, PreHash, SigningKey, VerifyingKey,
};
use bouncycastle::core::traits::{
    CollisionResistantHash, PrivateKey, PublicKey, RNG, SignatureSigner, SignatureVerifier,
};
use bouncycastle::digest::sha2::{SHA256, SHA512};
use bouncycastle::digest::sha3::{SHAKE128, SHAKE256};
#[cfg(not(bc_approved_only))]
use bouncycastle::pqc::mldsa::hazmat::AnyStrength;
use bouncycastle::pqc::mldsa::{
    MLDSA, MLDSA_MU_LEN, MLDSA_SEED_LEN, MLDSA44, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44_SK_LEN,
    MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA65, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN,
    MLDSA65PrivateKey, MLDSA65PublicKey, MLDSA87, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, MLDSA87_SK_LEN,
    MLDSA87PrivateKey, MLDSA87PublicKey, MLDSAPrivateKey, MLDSAPrivateKeyTrait, MLDSAPublicKey,
    MLDSAPublicKeyTrait, MLDSATrait, MuBuilder, PrivateKeyLen, PublicKeyLen, SignatureLen,
};
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use core::marker::PhantomData;

/// The pre-hash type of an `--allow-weak-hash` arm: in the full CLI `AnyStrength<H>`, which
/// lifts the comparison with the parameter set.
#[cfg(not(bc_approved_only))]
type UnderAllowWeakHash<H> = AnyStrength<H>;
/// The approved-mode CLI has no `--allow-weak-hash`, a pre-hash weaker than the parameter set
/// not being an approved service (FIPS 204 Section 5.4), so those arms are never taken there, and
/// are given `H` itself, which is held to the parameter set.
#[cfg(bc_approved_only)]
type UnderAllowWeakHash<H> = H;

#[derive(ValueEnum, Clone, Debug, PartialEq)]
pub(crate) enum MLDSAAction {
    /// Generate and output a new private key
    Keygen,
    /// Generate and output a private key from a 32-byte seed read from stdin (or --skfile).
    KeygenFromSeed,
    /// Generate and output a new public key from a private key read from stdin (or --skfile).
    PkFromSk,
    /// Accepts a sk (stdin or --skfile) and a pk (--pkfile), and checks that they match.
    CheckConsistency,
    /// Sign a message read from stdin with the private key in --skfile and output the signature.
    /// Accepts the private key as full or seed. Hedged (FIPS 204 Section 3.4) unless
    /// --deterministic.
    Sign,
    /// Verify a message read from stdin against the public key in --pkfile and the signature in
    /// --sigfile.
    Verify,
    /// Output the 64-byte message representative mu (FIPS 204 Algorithm 7 line 6) of the
    /// message on stdin under the public key in --pkfile and the context, for signing elsewhere
    /// with sign-mu. Not for hash-mldsa*, whose representative frames the digest differently.
    ComputeMu,
    /// Sign a message representative (64 bytes, from --mufile or stdin) with the private key in
    /// --skfile: the external-mu interface. The signature verifies as an ordinary one.
    SignMu,
    /// Verify the signature in --sigfile against a message representative (64 bytes, from
    /// --mufile or stdin) under the public key in --pkfile.
    VerifyMu,
}

/// The files a command names.
pub(crate) struct Files<'a> {
    pub(crate) ctx: &'a Option<String>,
    pub(crate) sk: &'a Option<String>,
    pub(crate) pk: &'a Option<String>,
    pub(crate) sig: &'a Option<String>,
    pub(crate) mu: &'a Option<String>,
}

/// A parameter set as the command sees it: its name for messages, the algorithm marker the
/// signing traits are keyed by, and the operations the core traits do not carry: the key pair's,
/// and the external-mu interface of the ML-DSA key traits. The three sets below are the only
/// instances.
#[allow(clippy::type_complexity)] // the function-pointer fields are the table's point
pub(crate) struct ParameterSet<
    A,
    PK,
    SK,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
> {
    name: &'static str,
    alg: PhantomData<A>,
    keygen: fn(&mut dyn RNG) -> Result<(PK, SK), SignatureError>,
    keygen_from_seed: fn(&KeyMaterial<MLDSA_SEED_LEN>) -> Result<(PK, SK), SignatureError>,
    keypair_consistency_check: fn(&PK, &SK) -> Result<(), SignatureError>,
    pk_of: fn(&SK) -> PK,
    mu_builder: fn(&PK, &[u8]) -> Result<MuBuilder, SignatureError>,
    sign_mu: fn(&SK, &[u8; MLDSA_MU_LEN], &mut dyn RNG) -> Result<[u8; SIG_LEN], SignatureError>,
    sign_mu_deterministic: fn(&SK, &[u8; MLDSA_MU_LEN]) -> Result<[u8; SIG_LEN], SignatureError>,
    verify_mu: fn(&PK, &[u8; MLDSA_MU_LEN], &[u8; SIG_LEN]) -> Result<(), SignatureError>,
}

pub(crate) const MLDSA44_SET: ParameterSet<
    MLDSA44,
    MLDSA44PublicKey,
    MLDSA44PrivateKey,
    MLDSA44_PK_LEN,
    MLDSA44_SK_LEN,
    MLDSA44_SIG_LEN,
> = ParameterSet {
    name: "ML-DSA-44",
    alg: PhantomData,
    keygen: MLDSA44::keygen,
    keygen_from_seed: MLDSA44::keygen_from_seed,
    keypair_consistency_check: MLDSA44::keypair_consistency_check,
    pk_of: |sk| sk.derive_pk(),
    mu_builder: |pk, ctx| pk.create_mu_builder(ctx),
    sign_mu: |sk, mu, rng| sk.sign_mu(mu, rng),
    sign_mu_deterministic: |sk, mu| sk.sign_mu_deterministic(mu),
    verify_mu: |pk, mu, sig| pk.verify_mu(mu, sig),
};

pub(crate) const MLDSA65_SET: ParameterSet<
    MLDSA65,
    MLDSA65PublicKey,
    MLDSA65PrivateKey,
    MLDSA65_PK_LEN,
    MLDSA65_SK_LEN,
    MLDSA65_SIG_LEN,
> = ParameterSet {
    name: "ML-DSA-65",
    alg: PhantomData,
    keygen: MLDSA65::keygen,
    keygen_from_seed: MLDSA65::keygen_from_seed,
    keypair_consistency_check: MLDSA65::keypair_consistency_check,
    pk_of: |sk| sk.derive_pk(),
    mu_builder: |pk, ctx| pk.create_mu_builder(ctx),
    sign_mu: |sk, mu, rng| sk.sign_mu(mu, rng),
    sign_mu_deterministic: |sk, mu| sk.sign_mu_deterministic(mu),
    verify_mu: |pk, mu, sig| pk.verify_mu(mu, sig),
};

pub(crate) const MLDSA87_SET: ParameterSet<
    MLDSA87,
    MLDSA87PublicKey,
    MLDSA87PrivateKey,
    MLDSA87_PK_LEN,
    MLDSA87_SK_LEN,
    MLDSA87_SIG_LEN,
> = ParameterSet {
    name: "ML-DSA-87",
    alg: PhantomData,
    keygen: MLDSA87::keygen,
    keygen_from_seed: MLDSA87::keygen_from_seed,
    keypair_consistency_check: MLDSA87::keypair_consistency_check,
    pk_of: |sk| sk.derive_pk(),
    mu_builder: |pk, ctx| pk.create_mu_builder(ctx),
    sign_mu: |sk, mu, rng| sk.sign_mu(mu, rng),
    sign_mu_deterministic: |sk, mu| sk.sign_mu_deterministic(mu),
    verify_mu: |pk, mu, sig| pk.verify_mu(mu, sig),
};

/// `prehash` selects HashML-DSA with that hash (FIPS 204 Section 5.4) over pure ML-DSA;
/// `allow_weak_hash` lets that hash be weaker than the parameter set, which is otherwise refused;
/// `deterministic` the variant with `rnd` all zero (Section 3.4) over the hedged one.
pub(crate) fn mldsa_cmd<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    set: &ParameterSet<MLDSA<P>, MLDSAPublicKey<P>, MLDSAPrivateKey<P>, PK_LEN, SK_LEN, SIG_LEN>,
    action: &MLDSAAction,
    files: &Files,
    prehash: Option<PreHashAlg>,
    allow_weak_hash: bool,
    deterministic: bool,
    output_hex: bool,
) -> Result<(), CliError>
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    use MLDSAAction::*;
    let on = |actions: &[MLDSAAction]| actions.iter().any(|a| a == action);
    refuse_unused_flag(
        "ctxfile",
        files.ctx.is_some(),
        on(&[Sign, Verify, ComputeMu]),
        "sign, verify and compute-mu",
    )?;
    refuse_unused_flag(
        "skfile",
        files.sk.is_some(),
        on(&[KeygenFromSeed, PkFromSk, CheckConsistency, Sign, SignMu]),
        "keygen-from-seed, pk-from-sk, check-consistency, sign and sign-mu",
    )?;
    refuse_unused_flag(
        "pkfile",
        files.pk.is_some(),
        on(&[CheckConsistency, Verify, ComputeMu, VerifyMu]),
        "check-consistency, verify, compute-mu and verify-mu",
    )?;
    refuse_unused_flag(
        "sigfile",
        files.sig.is_some(),
        on(&[Verify, VerifyMu]),
        "verify and verify-mu",
    )?;
    refuse_unused_flag(
        "mufile",
        files.mu.is_some(),
        on(&[SignMu, VerifyMu]),
        "sign-mu and verify-mu",
    )?;
    refuse_unused_flag("deterministic", deterministic, on(&[Sign, SignMu]), "sign and sign-mu")?;
    refuse_unused_flag("allow-weak-hash", allow_weak_hash, on(&[Sign, Verify]), "sign and verify")?;
    // The key-handling arms drop their secrets before a write's result, or a check's, is looked
    // at.
    match action {
        MLDSAAction::Keygen => {
            let written = {
                let (_pk, sk) =
                    (set.keygen)(&mut HashDRBG_SHA512::new_from_os()).map_err(keygen_error)?;
                write_private_key(&sk, output_hex)
            };
            written?;
            flush_stdout()
        }
        MLDSAAction::KeygenFromSeed => {
            let written = {
                let input = read_secret_file_or_stdin(files.sk)?;
                let seed = parse_seed::<MLDSA_SEED_LEN>(input.ref_to_bytes())
                    .map_err(seed_error::<MLDSA_SEED_LEN>)?;
                let (_pk, sk) = (set.keygen_from_seed)(&seed).map_err(keygen_error)?;
                write_private_key(&sk, output_hex)
            };
            written?;
            flush_stdout()
        }
        MLDSAAction::PkFromSk => {
            let pk = {
                let sk = parse_sk(set, read_secret_file_or_stdin(files.sk)?.ref_to_bytes())?;
                (set.pk_of)(&sk)
            };
            write_bytes_or_hex(&pk.encode(), output_hex)
        }
        MLDSAAction::CheckConsistency => {
            let pk = parse_pk(set, &read_required_file(files.pk, "pkfile")?)?;
            let matches = {
                let sk = parse_sk(set, read_secret_file_or_stdin(files.sk)?.ref_to_bytes())?;
                (set.keypair_consistency_check)(&pk, &sk).is_ok()
            };
            if matches {
                crate::helpers::println_stdout("SUCCESS: pk and sk match.")
            } else {
                Err(CliError::Error("the public and private keys do not match.".to_string()))
            }
        }
        MLDSAAction::Sign => {
            let ctx = read_ctx(files.ctx)?;
            let ctx = ctx.as_slice();
            // The key and the signer are dropped before a failure is reported or the signature
            // written.
            let sig = {
                let sk = parse_sk(set, read_required_secret(files.sk, "skfile")?.ref_to_bytes())?;
                let mut rng = HashDRBG_SHA512::new_from_os();
                match (prehash, deterministic) {
                    (None, false) => sk
                        .create_signer(ctx, &mut rng)
                        .map_err(SignFailure::Start)
                        .and_then(sign_stream),
                    (None, true) => sk
                        .create_signer_deterministic(ctx)
                        .map_err(SignFailure::Start)
                        .and_then(sign_stream),
                    (Some(hash), det) => match (hash, allow_weak_hash) {
                        (PreHashAlg::Sha256, false) => {
                            sign_ph::<P, SHA256, SIG_LEN>(&sk, &mut rng, ctx, det)
                        }
                        (PreHashAlg::Sha256, true) => {
                            sign_ph::<P, UnderAllowWeakHash<SHA256>, SIG_LEN>(
                                &sk, &mut rng, ctx, det,
                            )
                        }
                        (PreHashAlg::Sha512, false) => {
                            sign_ph::<P, SHA512, SIG_LEN>(&sk, &mut rng, ctx, det)
                        }
                        (PreHashAlg::Sha512, true) => {
                            sign_ph::<P, UnderAllowWeakHash<SHA512>, SIG_LEN>(
                                &sk, &mut rng, ctx, det,
                            )
                        }
                        (PreHashAlg::Shake128, false) => {
                            sign_ph::<P, SHAKE128, SIG_LEN>(&sk, &mut rng, ctx, det)
                        }
                        (PreHashAlg::Shake128, true) => {
                            sign_ph::<P, UnderAllowWeakHash<SHAKE128>, SIG_LEN>(
                                &sk, &mut rng, ctx, det,
                            )
                        }
                        (PreHashAlg::Shake256, false) => {
                            sign_ph::<P, SHAKE256, SIG_LEN>(&sk, &mut rng, ctx, det)
                        }
                        (PreHashAlg::Shake256, true) => {
                            sign_ph::<P, UnderAllowWeakHash<SHAKE256>, SIG_LEN>(
                                &sk, &mut rng, ctx, det,
                            )
                        }
                    },
                }
            };
            write_bytes_or_hex(&sig.map_err(SignFailure::into_error)?, output_hex)?;
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout()
        }
        MLDSAAction::Verify => {
            let pk = parse_pk(set, &read_required_file(files.pk, "pkfile")?)?;
            let ctx = read_ctx(files.ctx)?;
            let ctx = ctx.as_slice();
            let sig = read_required_file(files.sig, "sigfile")?;
            match prehash {
                None => {
                    let v = pk.create_verifier(ctx).map_err(signer_error)?;
                    verify_stream(v, &sig)
                }
                Some(hash) => match (hash, allow_weak_hash) {
                    (PreHashAlg::Sha256, false) => verify_ph::<P, SHA256, SIG_LEN>(&pk, ctx, &sig),
                    (PreHashAlg::Sha256, true) => {
                        verify_ph::<P, UnderAllowWeakHash<SHA256>, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (PreHashAlg::Sha512, false) => verify_ph::<P, SHA512, SIG_LEN>(&pk, ctx, &sig),
                    (PreHashAlg::Sha512, true) => {
                        verify_ph::<P, UnderAllowWeakHash<SHA512>, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (PreHashAlg::Shake128, false) => {
                        verify_ph::<P, SHAKE128, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (PreHashAlg::Shake128, true) => {
                        verify_ph::<P, UnderAllowWeakHash<SHAKE128>, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (PreHashAlg::Shake256, false) => {
                        verify_ph::<P, SHAKE256, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (PreHashAlg::Shake256, true) => {
                        verify_ph::<P, UnderAllowWeakHash<SHAKE256>, SIG_LEN>(&pk, ctx, &sig)
                    }
                },
            }
        }
        MLDSAAction::ComputeMu => {
            refuse_mu_with_prehash(prehash)?;
            let pk = parse_pk(set, &read_required_file(files.pk, "pkfile")?)?;
            let ctx = read_ctx(files.ctx)?;
            let mut mb = (set.mu_builder)(&pk, &ctx).map_err(signer_error)?;
            stream_stdin(|chunk| mb.do_update(chunk))?;
            write_bytes_or_hex(&mb.do_final(), output_hex)
        }
        MLDSAAction::SignMu => {
            refuse_mu_with_prehash(prehash)?;
            let mu = read_mu(files.mu)?;
            // As for `Sign`: the key is dropped before the result is looked at.
            let sig = {
                let sk = parse_sk(set, read_required_secret(files.sk, "skfile")?.ref_to_bytes())?;
                if deterministic {
                    (set.sign_mu_deterministic)(&sk, &mu)
                } else {
                    (set.sign_mu)(&sk, &mu, &mut HashDRBG_SHA512::new_from_os())
                }
            };
            let sig = sig.map_err(|e| CliError::Error(format!("signing failed: {e:?}")))?;
            write_bytes_or_hex(&sig, output_hex)?;
            // A short signature is held in std's stdout buffer; see `write_stdout`.
            flush_stdout()
        }
        MLDSAAction::VerifyMu => {
            refuse_mu_with_prehash(prehash)?;
            let pk = parse_pk(set, &read_required_file(files.pk, "pkfile")?)?;
            let sig = read_required_file(files.sig, "sigfile")?;
            let sig: &[u8; SIG_LEN] = sig.as_slice().try_into().map_err(|_| {
                CliError::Error(format!(
                    "the signature is {} bytes; an {} signature is {SIG_LEN}.",
                    sig.len(),
                    set.name
                ))
            })?;
            let mu = read_mu(files.mu)?;
            if (set.verify_mu)(&pk, &mu, sig).is_ok() {
                crate::helpers::println_stdout("Signature is valid.")
            } else {
                Err(CliError::Error("the signature is invalid.".to_string()))
            }
        }
    }
}

/// The mu actions are pure ML-DSA's: HashML-DSA's representative frames the digest and the
/// hash's OID (FIPS 204 Algorithm 4 line 23), which `compute-mu` does not produce.
fn refuse_mu_with_prehash(prehash: Option<PreHashAlg>) -> Result<(), CliError> {
    if prehash.is_some() {
        return Err(CliError::Error(
            "the mu actions are for the mldsa* commands, not hash-mldsa*.".to_string(),
        ));
    }
    Ok(())
}

/// The 64-byte message representative from `--mufile` or stdin.
fn read_mu(mufile: &Option<String>) -> Result<[u8; MLDSA_MU_LEN], CliError> {
    let mu = read_input_file_or_stdin(mufile)?;
    mu.as_slice()
        .try_into()
        .map_err(|_| CliError::Error(format!("mu must be {MLDSA_MU_LEN} bytes, got {}.", mu.len())))
}

fn keygen_error(e: SignatureError) -> CliError {
    CliError::Error(format!("key generation failed: {e:?}"))
}

/// A signer or verifier refused to start: the context is over 255 bytes (FIPS 204 Algorithm 2
/// line 1), the pre-hash is too weak for the parameter set, or the RNG failed.
fn signer_error(e: SignatureError) -> CliError {
    CliError::Error(format!("couldn't start the signature: {e:?}"))
}

/// Why a signature was not made, reported by the caller once it has dropped the key.
enum SignFailure {
    /// The signer refused to start; see [`signer_error`].
    Start(SignatureError),
    /// The message could not be read from stdin.
    Read(CliError),
    /// The signer refused to finish.
    Sign(SignatureError),
}

impl SignFailure {
    fn into_error(self) -> CliError {
        match self {
            SignFailure::Start(e) => signer_error(e),
            SignFailure::Read(e) => e,
            SignFailure::Sign(e) => CliError::Error(format!("signing failed: {e:?}")),
        }
    }
}

/// Signs stdin with the pre-hash `H`: hedged, or deterministic.
fn sign_ph<P, H, const SIG_LEN: usize>(
    sk: &MLDSAPrivateKey<P>,
    rng: &mut dyn RNG,
    ctx: &[u8],
    deterministic: bool,
) -> Result<[u8; SIG_LEN], SignFailure>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    let sk = sk.as_prehash::<H>();
    if deterministic {
        sk.create_signer_deterministic(ctx).map_err(SignFailure::Start).and_then(sign_stream)
    } else {
        sk.create_signer(ctx, rng).map_err(SignFailure::Start).and_then(sign_stream)
    }
}

/// Verifies stdin against `sig` with the pre-hash `H`.
fn verify_ph<P, H, const SIG_LEN: usize>(
    pk: &MLDSAPublicKey<P>,
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), CliError>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash,
{
    let v = pk.as_prehash::<H>().create_verifier(ctx);
    verify_stream(v.map_err(signer_error)?, sig)
}

/// Streams stdin into `signer` and returns the signature.
fn sign_stream<const SIG_LEN: usize>(
    mut signer: impl SignatureSigner<SIG_LEN>,
) -> Result<[u8; SIG_LEN], SignFailure> {
    stream_stdin(|chunk| signer.do_update(chunk)).map_err(SignFailure::Read)?;
    signer.do_final().map_err(SignFailure::Sign)
}

/// Streams stdin into `verifier` and reports whether `sig` verifies, through the exit status.
fn verify_stream(mut verifier: impl SignatureVerifier, sig: &[u8]) -> Result<(), CliError> {
    stream_stdin(|chunk| verifier.do_update(chunk))?;
    if verifier.do_verify_final(sig).is_ok() {
        crate::helpers::println_stdout("Signature is valid.")
    } else {
        Err(CliError::Error("the signature is invalid.".to_string()))
    }
}

/// A private key from its bytes: a full key, or a seed.
fn parse_sk<
    A,
    PK,
    SK: PrivateKey<SK_LEN>,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
>(
    set: &ParameterSet<A, PK, SK, PK_LEN, SK_LEN, SIG_LEN>,
    bytes: &[u8],
) -> Result<SK, CliError> {
    if bytes.len() == SK_LEN
        && let Ok(sk) = SK::from_bytes(bytes)
    {
        return Ok(sk);
    }
    match parse_seed::<MLDSA_SEED_LEN>(bytes) {
        Ok(seed) => {
            if let Ok((_pk, sk)) = (set.keygen_from_seed)(&seed) {
                return Ok(sk);
            }
        }
        // Not seed-length: the input is neither, and is reported as such below.
        Err(SeedError::Length { .. }) => {}
        Err(SeedError::Other(e)) => return Err(e),
    }
    Err(CliError::Error(format!(
        "couldn't parse the input as a valid {} private key or seed (raw bytes; hex needs --hex-input).",
        set.name
    )))
}

/// A public key from its bytes.
fn parse_pk<
    A,
    PK: PublicKey<PK_LEN>,
    SK,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
>(
    set: &ParameterSet<A, PK, SK, PK_LEN, SK_LEN, SIG_LEN>,
    bytes: &[u8],
) -> Result<PK, CliError> {
    if bytes.len() == PK_LEN
        && let Ok(pk) = PK::from_bytes(bytes)
    {
        return Ok(pk);
    }
    Err(CliError::Error(format!(
        "couldn't parse the input as a valid {} public key (raw bytes; hex needs --hex-input).",
        set.name
    )))
}
