//! The expanded FrodoKEM keys against the keys they expand, on all eight parameter sets: from one
//! seed or one RNG stream the same key pair; to and with them the same ciphertexts and shared
//! secrets, through every entry point, a rejected ciphertext included; the conversions, copies,
//! encodings and comparisons; a key never filled refused; and the lengths a caller can choose
//! (`from_bytes` of both expanded keys: 0 bytes, one short, exact, one long), in the style of
//! `frodokem_caller_length_tests.rs`. That every row of the A an expanded key holds is the row
//! generator's is a unit test of `frodokem_expanded.rs`.

use bouncycastle_core::errors::{KEMError, KeyMaterialError};
use bouncycastle_core::hazmat::{FixedSeedRNG, do_hazardous_operations};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    KEMDecapsulator, KEMEncapsulator, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey,
};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_core_test_framework::kem::{TestFrameworkKEM, TestFrameworkKEMKeys};
use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey,
    FrodoKEMPrivateKeyExpanded, FrodoKEMPublicKey, FrodoKEMPublicKeyExpanded, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_rng::DefaultRNG;

/// An RNG whose stream does not repeat within a key generation or an encapsulation.
fn rng() -> FixedSeedRNG<[u8; 512]> {
    FixedSeedRNG::new(core::array::from_fn(|i| (i as u8).wrapping_mul(71) ^ (i >> 8) as u8 ^ 0x3c))
}

/// `valid` cut or padded to each boundary length, with whether that length is the exact one.
fn boundaries(valid: &[u8]) -> [(Vec<u8>, bool); 4] {
    let len = valid.len();
    let mut long = valid.to_vec();
    long.push(0);
    [(Vec::new(), false), (valid[..len - 1].to_vec(), false), (valid.to_vec(), true), (long, false)]
}

fn check<
    P,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
    const KG_LEN: usize,
    const ENC_LEN: usize,
>()
where
    P: PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>,
{
    let name = P::ALG_NAME;

    // Key generation from one seed, and from one RNG stream, through both forms.
    let bytes: [u8; KG_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
    let seed = KeyMaterial::<KG_LEN>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap();
    let (pk, sk) = FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap();
    let (xpk_plain, xsk) = FrodoKEMPrivateKeyExpanded::<P>::from_seed(&seed).unwrap();
    assert!(xpk_plain == pk, "{name}: from_seed public key");
    assert_eq!(xsk.encode(), sk.encode(), "{name}: from_seed private key");
    assert!(xsk.pk().unwrap() == &pk, "{name}: pk()");
    let mut out = FrodoKEMPrivateKeyExpanded::<P>::zeroized();
    FrodoKEMPrivateKeyExpanded::<P>::from_seed_out(&seed, &mut out).unwrap();
    assert!(out == xsk, "{name}: from_seed_out");
    let (gpk, gsk) = FrodoKEMPrivateKey::<P>::generate(&mut rng()).unwrap();
    let (xgpk, xgsk) = FrodoKEMPrivateKeyExpanded::<P>::generate(&mut rng()).unwrap();
    assert!(xgpk == gpk, "{name}: generate public key");
    assert_eq!(xgsk.encode(), gsk.encode(), "{name}: generate private key");
    assert!(xgsk != xsk, "{name}: two key pairs compare unequal");

    // Conversions, copies and encodings.
    let xpk = FrodoKEMPublicKeyExpanded::<P>::from(&pk);
    assert!(xpk.pk() == &pk, "{name}: expanded public key holds its key");
    assert_eq!(xpk.encode(), pk.encode(), "{name}: public key encoding");
    let mut pk_out = [0u8; PK_LEN];
    assert_eq!(xpk.encode_out(&mut pk_out), PK_LEN);
    assert_eq!(pk_out, pk.encode(), "{name}: public key encode_out");
    assert!(xpk.clone() == xpk, "{name}: public key clone");
    assert!(FrodoKEMPublicKeyExpanded::<P>::from(&gpk) != xpk, "{name}: public keys differ");
    assert!(FrodoKEMPrivateKeyExpanded::<P>::from(&sk) == xsk, "{name}: private key from");
    assert!(xsk.clone() == xsk, "{name}: private key clone");
    let mut sk_out = [0u8; SK_LEN];
    assert_eq!(xsk.encode_out(&mut sk_out), SK_LEN);
    assert_eq!(sk_out, sk.encode(), "{name}: private key encode_out");
    assert_eq!(xsk.pub_key().unwrap().encode(), pk.encode(), "{name}: pub_key");

    // Encapsulation with supplied randomness.
    let rnd: [u8; ENC_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x77);
    let rnd = KeyMaterial::<ENC_LEN>::from_bytes_as_type(&rnd, KeyType::Seed).unwrap();
    let (ct, ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = pk.encaps_with_randomness(&rnd).unwrap();
    let (xct, xss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = xpk.encaps_with_randomness(&rnd).unwrap();
    assert_eq!(
        (xct, xss.ref_to_bytes()),
        (ct, ss.ref_to_bytes()),
        "{name}: encaps_with_randomness"
    );
    assert_eq!(xss.key_type(), KeyType::CryptographicRandom, "{name}: supplied randomness");
    assert_eq!(xss.security_strength(), P::MAX_SECURITY_STRENGTH, "{name}: supplied randomness");
    // Randomness the row-wise key refuses, the expanded key refuses.
    let refused = |randomness: &KeyMaterial<ENC_LEN>| -> KeyMaterialError {
        let result: Result<([u8; CT_LEN], KeyMaterial<SS_LEN>), KEMError> =
            xpk.encaps_with_randomness(randomness);
        match result {
            Err(KEMError::KeyMaterialError(e)) => e,
            other => panic!("{name}: {:?}", other.map(|(_, ss)| ss)),
        }
    };
    let wrong_type =
        KeyMaterial::<ENC_LEN>::from_bytes_as_type(rnd.ref_to_bytes(), KeyType::MACKey).unwrap();
    assert!(matches!(refused(&wrong_type), KeyMaterialError::InvalidKeyType(_)), "{name}: type");
    let unfilled = KeyMaterial::<ENC_LEN>::new();
    assert!(matches!(refused(&unfilled), KeyMaterialError::InvalidKeyType(_)), "{name}: unfilled");
    let short = KeyMaterial::<ENC_LEN>::from_bytes_as_type(
        &rnd.ref_to_bytes()[..ENC_LEN - 1],
        KeyType::Seed,
    )
    .unwrap();
    assert_eq!(refused(&short), KeyMaterialError::InvalidLength, "{name}: short");
    let mut weak = rnd.clone();
    do_hazardous_operations(&mut weak, |s| s.set_security_strength(SecurityStrength::_112bit))
        .unwrap();
    assert!(matches!(refused(&weak), KeyMaterialError::SecurityStrength(_)), "{name}: weak");

    // Encapsulation through the role and the worker, by value and into buffers.
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pk, &mut rng(), ()).unwrap();
    let (xct, xss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&xpk, &mut rng(), ()).unwrap();
    assert_eq!(xct, ct, "{name}: role encaps ct");
    assert_eq!(xss.ref_to_bytes(), ss.ref_to_bytes(), "{name}: role encaps ss");
    let worker = EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(&xpk, ()).unwrap();
    let (wct, wss) = worker.encaps(&mut rng()).unwrap();
    assert_eq!((wct, wss.ref_to_bytes()), (ct, ss.ref_to_bytes()), "{name}: worker encaps");
    let (mut oct, mut oss) = ([0u8; CT_LEN], KeyMaterial::<SS_LEN>::new());
    assert_eq!(worker.encaps_out(&mut rng(), &mut oct, &mut oss).unwrap(), CT_LEN);
    assert_eq!((oct, oss.ref_to_bytes()), (ct, ss.ref_to_bytes()), "{name}: worker encaps_out");

    // Decapsulation through both forms, of the ciphertext and of a tampered one.
    let mut tampered = ct;
    tampered[CT_LEN - 1] ^= 0x80;
    for (c, what) in [(&ct, "ct"), (&tampered, "tampered ct")] {
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, c, ()).unwrap();
        let xss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&xsk, c, ()).unwrap();
        assert_eq!(xss.ref_to_bytes(), ss.ref_to_bytes(), "{name}: role decaps of {what}");
        let worker = DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(&xsk, ()).unwrap();
        let wss = worker.decaps(c).unwrap();
        assert_eq!(wss.ref_to_bytes(), ss.ref_to_bytes(), "{name}: worker decaps of {what}");
        let mut oss = KeyMaterial::<SS_LEN>::new();
        assert_eq!(worker.decaps_out(c, &mut oss).unwrap(), SS_LEN);
        assert_eq!(oss.ref_to_bytes(), ss.ref_to_bytes(), "{name}: worker decaps_out of {what}");
    }
    let ss_back = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&xsk, &ct, ()).unwrap();
    assert_ne!(
        ss_back.ref_to_bytes(),
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&xsk, &tampered, ()).unwrap().ref_to_bytes(),
        "{name}: tampered ct not rejected"
    );

    // A key never filled, and a generation that fails, are refused.
    let empty = FrodoKEMPrivateKeyExpanded::<P>::zeroized();
    assert!(empty.pk().is_err() && empty.pub_key().is_err(), "{name}: pk of a zeroized key");
    assert!(DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&empty, &ct, ()).is_err());
    // `decaps_out` with it clears the secret buffer it was handed.
    let mut ss_out = ss.clone();
    assert!(
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps_out(&empty, &ct, (), &mut ss_out).is_err()
    );
    assert_eq!(ss_out.key_len(), 0, "{name}: an unfilled key left a secret");
    assert_eq!(ss_out.key_type(), KeyType::Zeroized, "{name}: an unfilled key left a secret");

    // The core suites over the expanded keys, as over the keys they expand.
    let pair: fn() -> Result<
        (FrodoKEMPublicKeyExpanded<P>, FrodoKEMPrivateKeyExpanded<P>),
        bouncycastle_core::errors::KEMError,
    > = || {
        let (pk, sk) = FrodoKEMPrivateKeyExpanded::<P>::generate(&mut DefaultRNG::default())?;
        Ok((FrodoKEMPublicKeyExpanded::<P>::from(&pk), sk))
    };
    TestFrameworkKEM::new(false, true).test_kem::<
        (),
        FrodoKEMPublicKeyExpanded<P>,
        FrodoKEMPrivateKeyExpanded<P>,
        CT_LEN,
        SS_LEN,
    >(pair, (), false);
    TestFrameworkKEMKeys::new()
        .test_keys::<FrodoKEMPublicKeyExpanded<P>, FrodoKEMPrivateKeyExpanded<P>, PK_LEN, SK_LEN>(
            pair,
        );
    TestFrameworkKeyPairGenerator::new()
        .test::<FrodoKEMPrivateKeyExpanded<P>>(&mut DefaultRNG::default());
    let mut failed = xsk.clone();
    assert!(FrodoKEMPrivateKeyExpanded::<P>::generate_out(&mut FailingRNG, &mut failed).is_err());
    assert!(failed.pk().is_err(), "{name}: a failed generation leaves the key cleared");

    // The lengths a caller chooses.
    for (input, exact) in boundaries(&pk.encode()) {
        let len = input.len();
        let decoded = FrodoKEMPublicKeyExpanded::<P>::from_bytes(&input);
        assert_eq!(decoded.is_ok(), exact, "{name}: expanded public key from_bytes, {len} bytes");
        if exact {
            assert!(decoded.unwrap() == xpk, "{name}: expanded public key round trip");
        }
    }
    for (input, exact) in boundaries(&sk.encode()) {
        let len = input.len();
        let decoded = FrodoKEMPrivateKeyExpanded::<P>::from_bytes(&input);
        assert_eq!(decoded.is_ok(), exact, "{name}: expanded private key from_bytes, {len} bytes");
        if exact {
            let decoded = decoded.unwrap();
            assert!(decoded == xsk, "{name}: expanded private key round trip");
            // Decoded, it decapsulates as the generated key does: its A is the key's.
            let dss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&decoded, &ct, ()).unwrap();
            assert_eq!(dss.ref_to_bytes(), ss.ref_to_bytes(), "{name}: decoded key decaps");
        }
    }
    // A decoded public key encapsulates as the key it decodes to.
    let decoded = FrodoKEMPublicKeyExpanded::<P>::from_bytes(&pk.encode()).unwrap();
    let (dct, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        decoded.encaps_with_randomness(&rnd).unwrap();
    let (ct_rnd, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = pk.encaps_with_randomness(&rnd).unwrap();
    assert_eq!(dct, ct_rnd, "{name}: decoded public key encaps");
    // A corrupted 𝑝𝑘ℎ is refused, as by the key the expanded key holds.
    let mut corrupt = sk.encode();
    corrupt[SK_LEN - 1] ^= 1;
    assert!(FrodoKEMPrivateKeyExpanded::<P>::from_bytes(&corrupt).is_err());

    // An expanded key shows its own type name and the identifier of the key it expands,
    // through `Debug` and `Display` alike; a private key never filled shows that it holds none.
    let plain_pk = FrodoKEMPublicKey::<P>::from_bytes(&pk.encode()).unwrap();
    let plain_sk = FrodoKEMPrivateKey::<P>::from_bytes(&sk.encode()).unwrap();
    let pk_id = format!("{plain_pk:?}").split_once('(').unwrap().1.to_string();
    let sk_id = format!("{plain_sk:?}").split_once('(').unwrap().1.to_string();
    assert_eq!(pk_id.len(), 41, "{name}: 20 bytes in hex and the bracket");
    assert_eq!(sk_id.len(), 41, "{name}: 20 bytes in hex and the bracket");
    assert_eq!(pk_id, sk_id, "{name}: a public key shows its private key's identifier");
    let xpk = FrodoKEMPublicKeyExpanded::<P>::from(&plain_pk);
    let xsk = FrodoKEMPrivateKeyExpanded::<P>::from(&plain_sk);
    assert_eq!(format!("{xpk:?}"), format!("FrodoKEMPublicKeyExpanded<{name}>({pk_id}"));
    assert_eq!(format!("{xsk:?}"), format!("FrodoKEMPrivateKeyExpanded<{name}>({sk_id}"));
    assert_eq!(format!("{xpk}"), format!("{xpk:?}"));
    assert_eq!(format!("{xsk}"), format!("{xsk:?}"));
    let unfilled = FrodoKEMPrivateKeyExpanded::<P>::zeroized();
    assert_eq!(format!("{unfilled:?}"), format!("FrodoKEMPrivateKeyExpanded<{name}>(no key)"));
    assert_eq!(format!("{unfilled}"), format!("{unfilled:?}"));
}

/// Runs `f` on a thread of 16 MiB: `check` holds several keys of each form at once, which an
/// unoptimised build lays out in more than a test thread's default stack.
fn on_large_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap();
}

macro_rules! check_for {
    ($p:ty) => {
        on_large_stack(
            check::<
                $p,
                { <$p as FrodoKEMParams>::PK_LEN },
                { <$p as FrodoKEMParams>::SK_LEN },
                { <$p as FrodoKEMParams>::CT_LEN },
                { <$p as FrodoKEMParams>::SS_LEN },
                { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
                { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
            >,
        )
    };
}

#[test]
fn frodokem976shake() {
    check_for!(FrodoKEM976SHAKEParams);
}

#[test]
fn frodokem1344shake() {
    check_for!(FrodoKEM1344SHAKEParams);
}

#[test]
fn efrodokem976shake() {
    check_for!(eFrodoKEM976SHAKEParams);
}

#[test]
fn efrodokem1344shake() {
    check_for!(eFrodoKEM1344SHAKEParams);
}

#[test]
fn frodokem976aes() {
    check_for!(FrodoKEM976AESParams);
}

#[test]
fn frodokem1344aes() {
    check_for!(FrodoKEM1344AESParams);
}

#[test]
fn efrodokem976aes() {
    check_for!(eFrodoKEM976AESParams);
}

#[test]
fn efrodokem1344aes() {
    check_for!(eFrodoKEM1344AESParams);
}
