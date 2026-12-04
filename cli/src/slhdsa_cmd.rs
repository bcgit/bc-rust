//! The `slhdsa-*` and `hash-slhdsa-*` subcommands: one body, [`slhdsa_cmd`], over the twelve
//! parameter sets, each named by a [`ParameterSet`] that carries its type and lengths.
//!
//! Signing reads the message twice, in PRF_msg and again in H_msg (FIPS 205, Algorithm 19 lines 3
//! and 5), so the library's pure SLH-DSA keys are one-shot, for verifying as for signing, and
//! `slhdsa-*` holds all of stdin before it does either. HashSLH-DSA signs a digest of the
//! message, so `hash-slhdsa-*` streams it.
//!
//! Private keys are read through the zeroized secret path; public keys, signatures and contexts
//! through the plain one. All of them are raw bytes, or hex with `--hex-input`.

// The parameter-set constants keep FIPS 205's lowercase `s` and `f`, as the library's names do.
#![allow(non_upper_case_globals)]

use crate::helpers::{
    CHUNK_LEN, SecretBytes, finish_stdout, flush_stdout, println_stdout, read_input_file,
    read_secret_file, read_secret_file_or_stdin, read_stdin_all, stream_stdin, write_bytes_or_hex,
    write_private_key,
};
use bouncycastle::core::errors::SignatureError;
use bouncycastle::core::key_material::KeyMaterialTrait;
use bouncycastle::core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, PreHash, SigningKey, VerifyingKey,
};
use bouncycastle::core::traits::{
    CollisionResistantHash, KeyPairGenerator, PrivateKey, PublicKey, RNG, SignatureSigner,
    SignatureVerifier,
};
use bouncycastle::digest::sha2::{SHA256, SHA512};
use bouncycastle::digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle::pqc::slhdsa::hazmat::AnyStrength;
use bouncycastle::pqc::slhdsa::*;
use bouncycastle::rng::HashDRBG_SHA512;
use clap::ValueEnum;
use core::marker::PhantomData;
use std::io::Read;
use std::process::exit;

#[derive(ValueEnum, Clone, Debug)]
pub(crate) enum SLHDSAAction {
    /// Generate and output a new private key.
    Keygen,
    /// Output the public key of a private key read from stdin (or --skfile): the copy the private
    /// key carries, as it is. check-consistency is what recomputes it.
    PkFromSk,
    /// Accepts a sk (stdin or --skfile) and a pk (--pkfile), and checks that they match, by
    /// recomputing PK.root from the private key (FIPS 205 Section 3.1, "Key checks").
    CheckConsistency,
    /// Sign a message read from stdin with the private key in --skfile and output the signature.
    /// Hedged (FIPS 205 Section 9.2) unless --deterministic.
    Sign,
    /// Verify a message read from stdin against the public key in --pkfile and the signature in
    /// --sigfile.
    Verify,
}

/// The pre-hash of HashSLH-DSA (FIPS 205 Algorithms 23 and 25). Section 10.2 requires it to give
/// at least the parameter set's strength, and Section 10.2.2 limits SHA-256 and SHAKE128 to the
/// 128-bit (category 1) sets.
#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum SLHDSAPreHash {
    Sha256,
    Sha512,
    Shake128,
    Shake256,
}

/// The files a command names.
pub(crate) struct Files<'a> {
    pub(crate) ctx: &'a Option<String>,
    pub(crate) sk: &'a Option<String>,
    pub(crate) pk: &'a Option<String>,
    pub(crate) sig: &'a Option<String>,
}

/// A parameter set as the command sees it: the type, and through it the key and signature
/// lengths, which [`slhdsa_cmd`] infers from the constant it is handed.
pub(crate) struct ParameterSet<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    PhantomData<P>,
);

pub(crate) const SLHDSA_SHA2_128s_SET: ParameterSet<
    SLHDSA_SHA2_128sParams,
    SLHDSA_SHA2_128s_PK_LEN,
    SLHDSA_SHA2_128s_SK_LEN,
    SLHDSA_SHA2_128s_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHA2_128f_SET: ParameterSet<
    SLHDSA_SHA2_128fParams,
    SLHDSA_SHA2_128f_PK_LEN,
    SLHDSA_SHA2_128f_SK_LEN,
    SLHDSA_SHA2_128f_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHA2_192s_SET: ParameterSet<
    SLHDSA_SHA2_192sParams,
    SLHDSA_SHA2_192s_PK_LEN,
    SLHDSA_SHA2_192s_SK_LEN,
    SLHDSA_SHA2_192s_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHA2_192f_SET: ParameterSet<
    SLHDSA_SHA2_192fParams,
    SLHDSA_SHA2_192f_PK_LEN,
    SLHDSA_SHA2_192f_SK_LEN,
    SLHDSA_SHA2_192f_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHA2_256s_SET: ParameterSet<
    SLHDSA_SHA2_256sParams,
    SLHDSA_SHA2_256s_PK_LEN,
    SLHDSA_SHA2_256s_SK_LEN,
    SLHDSA_SHA2_256s_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHA2_256f_SET: ParameterSet<
    SLHDSA_SHA2_256fParams,
    SLHDSA_SHA2_256f_PK_LEN,
    SLHDSA_SHA2_256f_SK_LEN,
    SLHDSA_SHA2_256f_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHAKE_128s_SET: ParameterSet<
    SLHDSA_SHAKE_128sParams,
    SLHDSA_SHAKE_128s_PK_LEN,
    SLHDSA_SHAKE_128s_SK_LEN,
    SLHDSA_SHAKE_128s_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHAKE_128f_SET: ParameterSet<
    SLHDSA_SHAKE_128fParams,
    SLHDSA_SHAKE_128f_PK_LEN,
    SLHDSA_SHAKE_128f_SK_LEN,
    SLHDSA_SHAKE_128f_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHAKE_192s_SET: ParameterSet<
    SLHDSA_SHAKE_192sParams,
    SLHDSA_SHAKE_192s_PK_LEN,
    SLHDSA_SHAKE_192s_SK_LEN,
    SLHDSA_SHAKE_192s_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHAKE_192f_SET: ParameterSet<
    SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192f_PK_LEN,
    SLHDSA_SHAKE_192f_SK_LEN,
    SLHDSA_SHAKE_192f_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHAKE_256s_SET: ParameterSet<
    SLHDSA_SHAKE_256sParams,
    SLHDSA_SHAKE_256s_PK_LEN,
    SLHDSA_SHAKE_256s_SK_LEN,
    SLHDSA_SHAKE_256s_SIG_LEN,
> = ParameterSet(PhantomData);
pub(crate) const SLHDSA_SHAKE_256f_SET: ParameterSet<
    SLHDSA_SHAKE_256fParams,
    SLHDSA_SHAKE_256f_PK_LEN,
    SLHDSA_SHAKE_256f_SK_LEN,
    SLHDSA_SHAKE_256f_SIG_LEN,
> = ParameterSet(PhantomData);

/// `prehash` selects HashSLH-DSA with that hash (FIPS 205 Algorithms 23 and 25) over pure SLH-DSA;
/// `allow_weak_hash` lets that hash be weaker than the parameter set, which is otherwise refused;
/// `deterministic` the variant that signs with PK.seed in place of 𝑎𝑑𝑑𝑟𝑛𝑑 (Algorithm 22 or 23
/// with lines 4-7 skipped, and Algorithm 19, line 2) over the hedged one.
pub(crate) fn slhdsa_cmd<P, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    _set: &ParameterSet<P, PK_LEN, SK_LEN, SIG_LEN>,
    action: &SLHDSAAction,
    files: &Files,
    prehash: Option<SLHDSAPreHash>,
    allow_weak_hash: bool,
    deterministic: bool,
    output_hex: bool,
) where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    // A context is an input to signing and verification alone; accepting one elsewhere would
    // suggest it had been used.
    if files.ctx.is_some() && !matches!(action, SLHDSAAction::Sign | SLHDSAAction::Verify) {
        eprintln!("Error: --ctxfile applies to sign and verify only.");
        exit(-1);
    }
    // `exit` runs no destructors, so the key-handling arms drop their secrets before a
    // write's result, or a check's, can end the process.
    match action {
        SLHDSAAction::Keygen => {
            let written = {
                // The keys are generated where they stay, never moved.
                let mut pk = SLHDSAPublicKey::<P>::zeroized();
                let mut sk = SLHDSAPrivateKey::<P>::zeroized();
                SLHDSA::<P>::keygen_out(&mut HashDRBG_SHA512::new_from_os(), &mut pk, &mut sk)
                    .unwrap_or_else(|e| {
                        eprintln!("Error: key generation failed: {e:?}");
                        exit(-1);
                    });
                write_private_key(&sk, output_hex)
            };
            finish_stdout(written);
        }
        SLHDSAAction::PkFromSk => {
            let sk = parse_sk::<P, SK_LEN>(&read_secret_file_or_stdin(files.sk));
            // A key whose PK.root is all zero is refused, as it is for signing.
            let pk = sk.and_then(|sk| sk.pub_key().ok()).unwrap_or_else(|| bad_sk::<P, SK_LEN>());
            write_bytes_or_hex(&pk.encode(), output_hex);
        }
        SLHDSAAction::CheckConsistency => {
            let pk = parse_pk::<P, PK_LEN>(&read_required_file(files.pk, "pkfile"));
            let matches = {
                let sk = parse_sk::<P, SK_LEN>(&read_secret_file_or_stdin(files.sk));
                let sk = sk.unwrap_or_else(|| bad_sk::<P, SK_LEN>());
                SLHDSA::<P>::keypair_consistency_check(&pk, &sk).is_ok()
            };
            if matches {
                println_stdout("SUCCESS: pk and sk match.");
            } else {
                eprintln!("Error: the public and private keys do not match.");
                exit(-1);
            }
        }
        SLHDSAAction::Sign => {
            // The helpers that read a file or all of stdin end the process themselves on a
            // failure, so what they read is read first, while there is no key to leave unwiped.
            // A missing --skfile is reported before stdin is read to its end for nothing.
            if files.sk.is_none() {
                eprintln!("Error: no skfile provided.");
                exit(-1);
            }
            let ctx = read_ctx(files.ctx);
            let msg = if prehash.is_none() { read_stdin_all() } else { Vec::new() };
            // Up to 49,856 bytes, so on the heap, and written in place by the `_out` signers.
            let mut sig = Box::new([0u8; SIG_LEN]);
            let signed = {
                let sk = parse_sk::<P, SK_LEN>(&read_required_secret(files.sk, "skfile"));
                let sk = sk.unwrap_or_else(|| bad_sk::<P, SK_LEN>());
                let mut rng = HashDRBG_SHA512::new_from_os();
                let ctx = ctx.as_slice();
                match prehash {
                    None if deterministic => sk
                        .sign_deterministic_out(&msg, ctx, &mut sig)
                        .map_err(SignFailure::Signature),
                    None => {
                        sk.sign_out(&msg, ctx, &mut rng, &mut sig).map_err(SignFailure::Signature)
                    }
                    Some(hash) => {
                        let det = deterministic;
                        let out = &mut *sig;
                        match (hash, allow_weak_hash) {
                            (SLHDSAPreHash::Sha256, false) => {
                                sign_ph::<P, SHA256, SIG_LEN>(&sk, &mut rng, ctx, det, out)
                            }
                            (SLHDSAPreHash::Sha256, true) => {
                                sign_ph::<P, AnyStrength<SHA256>, SIG_LEN>(
                                    &sk, &mut rng, ctx, det, out,
                                )
                            }
                            (SLHDSAPreHash::Sha512, false) => {
                                sign_ph::<P, SHA512, SIG_LEN>(&sk, &mut rng, ctx, det, out)
                            }
                            (SLHDSAPreHash::Sha512, true) => {
                                sign_ph::<P, AnyStrength<SHA512>, SIG_LEN>(
                                    &sk, &mut rng, ctx, det, out,
                                )
                            }
                            (SLHDSAPreHash::Shake128, false) => {
                                sign_ph::<P, SHAKE128, SIG_LEN>(&sk, &mut rng, ctx, det, out)
                            }
                            (SLHDSAPreHash::Shake128, true) => {
                                sign_ph::<P, AnyStrength<SHAKE128>, SIG_LEN>(
                                    &sk, &mut rng, ctx, det, out,
                                )
                            }
                            (SLHDSAPreHash::Shake256, false) => {
                                sign_ph::<P, SHAKE256, SIG_LEN>(&sk, &mut rng, ctx, det, out)
                            }
                            (SLHDSAPreHash::Shake256, true) => {
                                sign_ph::<P, AnyStrength<SHAKE256>, SIG_LEN>(
                                    &sk, &mut rng, ctx, det, out,
                                )
                            }
                        }
                    }
                }
            };
            if let Err(e) = signed {
                match e {
                    SignFailure::Stdin(e) => eprintln!("Error: failed to read from stdin: {e}"),
                    SignFailure::Signature(e) => eprintln!("Error: signing failed: {e:?}"),
                }
                exit(-1);
            }
            write_bytes_or_hex(&*sig, output_hex);
            flush_stdout();
        }
        SLHDSAAction::Verify => {
            let pk = parse_pk::<P, PK_LEN>(&read_required_file(files.pk, "pkfile"));
            let ctx = read_ctx(files.ctx);
            let ctx = ctx.as_slice();
            let sig = read_required_file(files.sig, "sigfile");
            let verified = match prehash {
                None => pk.verify(&read_stdin_all(), ctx, &sig),
                Some(hash) => match (hash, allow_weak_hash) {
                    (SLHDSAPreHash::Sha256, false) => {
                        verify_ph::<P, SHA256, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Sha256, true) => {
                        verify_ph::<P, AnyStrength<SHA256>, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Sha512, false) => {
                        verify_ph::<P, SHA512, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Sha512, true) => {
                        verify_ph::<P, AnyStrength<SHA512>, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Shake128, false) => {
                        verify_ph::<P, SHAKE128, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Shake128, true) => {
                        verify_ph::<P, AnyStrength<SHAKE128>, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Shake256, false) => {
                        verify_ph::<P, SHAKE256, SIG_LEN>(&pk, ctx, &sig)
                    }
                    (SLHDSAPreHash::Shake256, true) => {
                        verify_ph::<P, AnyStrength<SHAKE256>, SIG_LEN>(&pk, ctx, &sig)
                    }
                },
            };
            match verified {
                Ok(()) => println_stdout("Signature is valid."),
                Err(SignatureError::SignatureVerificationFailed) => invalid(),
                // A signature of the wrong length is a signature that does not verify. The only
                // other `LengthError` the verifiers give here is for a context over 255 bytes.
                Err(SignatureError::LengthError(_)) if sig.len() != SIG_LEN && ctx.len() <= 255 => {
                    invalid()
                }
                // A context over 255 bytes, or a pre-hash weaker than the set: the caller's
                // mistake, not a bad signature.
                Err(e) => {
                    eprintln!("Error: couldn't verify: {e:?}");
                    exit(-1);
                }
            }
        }
    }
}

fn invalid() -> ! {
    eprintln!("Error: the signature is invalid.");
    exit(-1);
}

/// Why no signature was made. Returned, not exited on, so that the caller's key is dropped first.
enum SignFailure {
    Stdin(std::io::Error),
    Signature(SignatureError),
}

/// Signs stdin with the pre-hash `H`, hedged or deterministic, into `out`. Nothing here ends the
/// process, the private key being alive throughout.
fn sign_ph<P, H, const SIG_LEN: usize>(
    sk: &SLHDSAPrivateKey<P>,
    rng: &mut dyn RNG,
    ctx: &[u8],
    deterministic: bool,
    out: &mut [u8; SIG_LEN],
) -> Result<usize, SignFailure>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    let sk = sk.as_prehash::<H>();
    if deterministic {
        let signer = sk.create_signer_deterministic(ctx).map_err(SignFailure::Signature)?;
        sign_stream(signer, out)
    } else {
        let signer = sk.create_signer(ctx, rng).map_err(SignFailure::Signature)?;
        sign_stream(signer, out)
    }
}

/// Streams stdin into `signer` and finishes it into `out`. A read error is returned, so that the
/// signer and its key are dropped before the process ends.
fn sign_stream<const SIG_LEN: usize>(
    mut signer: impl SignatureSigner<SIG_LEN>,
    out: &mut [u8; SIG_LEN],
) -> Result<usize, SignFailure> {
    let mut stdin = std::io::stdin();
    let mut buf = [0u8; CHUNK_LEN];
    loop {
        match stdin.read(&mut buf).map_err(SignFailure::Stdin)? {
            0 => break,
            n => signer.do_update(&buf[..n]),
        }
    }
    signer.do_final_out(out).map_err(SignFailure::Signature)
}

/// Verifies stdin against `sig` with the pre-hash `H`, streaming it.
fn verify_ph<P, H, const SIG_LEN: usize>(
    pk: &SLHDSAPublicKey<P>,
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), SignatureError>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash,
{
    let mut verifier = pk.as_prehash::<H>().create_verifier(ctx)?;
    stream_stdin(|chunk| verifier.do_update(chunk));
    verifier.do_verify_final(sig)
}

/// `--ctxfile`'s bytes, or the empty context (FIPS 205's default) without one.
fn read_ctx(ctxfile: &Option<String>) -> Vec<u8> {
    ctxfile.as_ref().map(|f| read_input_file(f)).unwrap_or_default()
}

/// `--pkfile` and `--sigfile`, which cannot fall back to stdin (that carries the message).
fn read_required_file(file: &Option<String>, flag: &str) -> Vec<u8> {
    match file {
        Some(file) => read_input_file(file),
        None => {
            eprintln!("Error: no {flag} provided.");
            exit(-1);
        }
    }
}

/// `--skfile` where signing cannot take the key from stdin, which carries the message.
fn read_required_secret(file: &Option<String>, flag: &str) -> SecretBytes {
    match file {
        Some(file) => read_secret_file(file),
        None => {
            eprintln!("Error: no {flag} provided.");
            exit(-1);
        }
    }
}

/// A private key from its encoding, SK.seed ∥ SK.prf ∥ PK.seed ∥ PK.root (FIPS 205 Figure 15),
/// or `None`. It does not end the process itself: the caller drops `bytes`, which may be a key in
/// the wrong form, before calling [`bad_sk`].
fn parse_sk<P: PrivateKeyLen<SK_LEN>, const SK_LEN: usize>(
    bytes: &SecretBytes,
) -> Option<SLHDSAPrivateKey<P>> {
    SLHDSAPrivateKey::<P>::from_bytes(bytes.ref_to_bytes()).ok()
}

/// Ends the process for a private key [`parse_sk`] refused.
fn bad_sk<P: SLHDSAParams, const SK_LEN: usize>() -> ! {
    eprintln!(
        "Error: couldn't parse the input as a valid {} private key of {SK_LEN} bytes (raw bytes; hex needs --hex-input).",
        P::ALG_NAME
    );
    exit(-1);
}

/// A public key from its encoding, PK.seed ∥ PK.root (FIPS 205 Figure 16).
fn parse_pk<P: PublicKeyLen<PK_LEN>, const PK_LEN: usize>(bytes: &[u8]) -> SLHDSAPublicKey<P> {
    SLHDSAPublicKey::<P>::from_bytes(bytes).unwrap_or_else(|_| {
        eprintln!(
            "Error: couldn't parse the input as a valid {} public key of {PK_LEN} bytes (raw bytes; hex needs --hex-input).",
            P::ALG_NAME
        );
        exit(-1);
    })
}
