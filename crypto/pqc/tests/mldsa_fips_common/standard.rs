//! `pqc::mldsa` as the `form` of the `mldsa_fips_*` test binaries: its types under the names
//! `mldsa_fips_common` uses, and what only this module has, which is the expanded keys, the
//! signer over a key that signs a message representative, and the check of a seed against an
//! encoded private key.

#![allow(dead_code)]

use crate::mldsa_fips_common::{CountingRng, H, Keys, Sig, panic_message};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm};
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, VerifyingKey,
};
use bouncycastle_core::traits::{PrivateKey, SignatureSigner};
pub use bouncycastle_pqc::mldsa::hash_mldsa::{HashMLDSASigner, HashMLDSAVerifier};
use bouncycastle_pqc::mldsa::{
    MLDSA_MU_LEN, MLDSA_TR_LEN, MLDSA44PrivateKeyExpanded, MLDSA44PublicKeyExpanded, MLDSAMuSigner,
    MLDSAMuSigningKey,
};
pub use bouncycastle_pqc::mldsa::{
    MLDSA44 as Alg, MLDSA44_PK_LEN as PK_LEN, MLDSA44_SIG_LEN as SIG_LEN, MLDSA44_SK_LEN as SK_LEN,
    MLDSA44Params as Params, MLDSA44PrivateKey as Sk, MLDSA44PublicKey as Pk,
    MLDSA65PrivateKey as Sk65, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MLDSASigner, MLDSATrait,
    MLDSAVerifier, self_test, self_test_status,
};

/// The module's self-tested algorithm.
pub const ALGORITHM: SelfTestedAlgorithm = SelfTestedAlgorithm::MLDSA;
/// How a refusal of the module that is not a `SignatureError` begins.
pub const REFUSED: &str = "ML-DSA cannot be used: ";
/// The length of the encoding of FIPS 204, Algorithm 24, which is this module's private key.
pub const FULL_SK_LEN: usize = SK_LEN;
/// The value of `--cfg bouncycastle_fips_corrupt_kat` that fails this module's self-test.
pub const CORRUPT_KAT: &str = "mldsa";

/// The private key in the encoding of FIPS 204, Algorithm 24.
pub fn full_encoding(sk: &Sk) -> [u8; FULL_SK_LEN] {
    sk.encode()
}

/// A key in a device, which signs a message representative: it gives a `tr` and a signature
/// that are not a key's, the module's part being the representative and the gates.
pub struct Device;

static DEVICE: Device = Device;

impl MLDSAMuSigningKey<Params, SIG_LEN> for Device {
    fn tr(&self) -> Result<[u8; MLDSA_TR_LEN], SignatureError> {
        Ok([0x42; MLDSA_TR_LEN])
    }

    fn sign_mu_out(
        &self,
        _mu: &[u8; MLDSA_MU_LEN],
        output: &mut Sig,
    ) -> Result<(), SignatureError> {
        output.fill(0x42);
        Ok(())
    }
}

/// The services only this module has that return a `SignatureError`.
pub fn services(
    keys: &Keys,
    _rng: &mut CountingRng,
) -> Vec<(&'static str, Result<(), SignatureError>)> {
    vec![
        (
            "keygen_from_seed_and_encoded",
            Alg::keygen_from_seed_and_encoded(&crate::mldsa_fips_common::seed(), &keys.encoded)
                .map(|_| ()),
        ),
        ("MLDSAMuSigner::new", MLDSAMuSigner::<Params, Device>::new(&DEVICE, b"").map(|_| ())),
    ]
}

/// A key is not expanded.
pub fn assert_refused(keys: &Keys) {
    let message = panic_message(|| MLDSA44PublicKeyExpanded::from(&keys.pk));
    assert!(message.starts_with(REFUSED), "{message}");
    let message = panic_message(|| MLDSA44PrivateKeyExpanded::from(&keys.sk));
    assert!(message.starts_with(REFUSED), "{message}");
}

/// The expanded keys sign and verify, alone and as HashML-DSA keys, and a device's key signs.
pub fn assert_admitted(keys: &Keys) {
    let made = made(keys);
    let sig: Sig = made.sk.sign_deterministic(b"message", b"").unwrap();
    assert_eq!(sig, keys.sig);
    assert_eq!(made.pk.verify(b"message", b"", &sig), Ok(()));
    let sig: Sig = made.sk.as_prehash::<H>().sign_deterministic(b"message", b"").unwrap();
    assert_eq!(sig, keys.hash_sig);
    assert_eq!(made.pk.as_prehash::<H>().verify(b"message", b"", &sig), Ok(()));
    assert!(made.sk.derive_pk() == keys.pk && made.sk.seed().is_some());
    let mut signer = made.mu_signer;
    signer.do_update(b"message");
    assert_eq!(signer.do_final(), Ok([0x42; SIG_LEN]));
}

/// What this module makes of a key beyond its signers and verifiers: the expanded keys, and a
/// signer over a device's key.
pub struct Made<'k> {
    pub pk: MLDSA44PublicKeyExpanded<'k>,
    /// Expanded from a key that was never filled.
    pub unfilled_pk: MLDSA44PublicKeyExpanded<'static>,
    pub sk: MLDSA44PrivateKeyExpanded<'k>,
    pub mu_signer: MLDSAMuSigner<'static, Params, Device>,
}

/// [`Made`] of `keys`, which the module must admit to make.
pub fn made(keys: &Keys) -> Made<'_> {
    Made {
        pk: (&keys.pk).into(),
        unfilled_pk: (&*Box::leak(Box::new(Pk::zeroized()))).into(),
        sk: (&keys.sk).into(),
        mu_signer: MLDSAMuSigner::new(&DEVICE, b"").unwrap(),
    }
}

/// Expanded keys made before a failure sign and verify nothing and make no worker, and a
/// signer over a device's key takes no data and asks the device for nothing.
pub fn assert_made_stopped(mut first: Made<'_>, second: Made<'_>, keys: &Keys, cause: &str) {
    let refused = || SignatureError::SelfTestNotPassed(SelfTestStatus::Failed);
    let Made { pk, unfilled_pk, sk, mu_signer } = second;
    let results = [
        DeterministicSigningKey::<Alg, SIG_LEN>::create_signer_deterministic(&sk, b"").map(|_| ()),
        sk.sign_deterministic(b"message", b"").map(|_: Sig| ()),
        sk.as_prehash::<H>().sign_deterministic(b"message", b"").map(|_: Sig| ()),
        MLDSAPrivateKeyTrait::create_mu_builder(&sk, b"").map(|_| ()),
        sk.sign_mu_deterministic(&keys.mu).map(|_: Sig| ()),
        VerifyingKey::<Alg, SIG_LEN>::create_verifier(&pk, b"").map(|_| ()),
        OneShotVerifyingKey::<Alg, SIG_LEN>::verify(&pk, b"message", b"", &keys.sig),
        OneShotVerifyingKey::<_, SIG_LEN>::verify(
            &pk.as_prehash::<H>(),
            b"message",
            b"",
            &keys.hash_sig,
        ),
        MLDSAPublicKeyTrait::create_mu_builder(&pk, b"").map(|_| ()),
        pk.verify_mu(&keys.mu, &keys.sig),
    ];
    for (i, result) in results.into_iter().enumerate() {
        assert_eq!(result, Err(refused()), "expanded key service {i}");
    }
    // The gate is asked before the key is looked at.
    let unfilled = VerifyingKey::<Alg, SIG_LEN>::create_verifier(&unfilled_pk, b"").map(|_| ());
    assert_eq!(unfilled, Err(refused()));
    for message in [panic_message(|| sk.derive_pk()), panic_message(|| sk.seed())] {
        assert!(message.starts_with(REFUSED), "{message}");
    }

    let message = panic_message(|| first.mu_signer.do_update(b"after"));
    assert!(message.starts_with(REFUSED) && message.contains(cause), "{message}");
    let mut out = [0xA5u8; SIG_LEN];
    assert_eq!(mu_signer.do_final_out(&mut out), Err(refused()));
    assert_eq!(out, [0u8; SIG_LEN], "the device was not asked");
}
