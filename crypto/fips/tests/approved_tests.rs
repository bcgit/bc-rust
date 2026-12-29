//! The `approved` facade of the `approved-only` feature: each wrapper does what the function it
//! wraps does with the same DRBG state, the DRBG strength checks still apply, and the re-exported
//! aliases are the algorithm crates' own.
//!
//! The wrappers' signatures are what keeps a non-approved RNG, curve or hash out; that the traits
//! are sealed is a compile-time property, so no test here could pass anything else to observe a
//! refusal. For `AnyStrength` and FrodoKEM that is the `compile_fail` doctests of
//! `ApprovedSignature` and `ApprovedKEM`.

use std::any::TypeId;
use std::fmt::Debug;

use bouncycastle_core::errors::{KEMError, KeyAgreementError, RNGError, SignatureError};
use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{
    KeyMaterial0, KeyMaterial256, KeyMaterial512, KeyMaterialTrait, KeyType,
};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey, SigningKey,
};
use bouncycastle_core::traits::{CollisionResistantHash, KeyPairGenerator, SignatureSigner};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521};
use bouncycastle_fips::approved::*;
use bouncycastle_pqc::{mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory, slhdsa};
use bouncycastle_rng::SP800_90A_DRBG;
use bouncycastle_rng::hazmat::NewUninitialized;

/// A 256-bit Hash_DRBG instantiated from a fixed seed, so two of them produce the same output.
fn drbg_sha512(seed: u8) -> HashDRBG_SHA512 {
    let mut drbg = HashDRBG_SHA512::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&[seed; 64], KeyType::Seed).unwrap();
    drbg.instantiate(
        false,
        seed,
        &KeyMaterial0::new(),
        b"approved_tests",
        SecurityStrength::_256bit,
    )
    .unwrap();
    drbg
}

/// A 128-bit Hash_DRBG instantiated from a fixed seed.
fn drbg_sha256(seed: u8) -> HashDRBG_SHA256 {
    let mut drbg = HashDRBG_SHA256::new_uninitialized();
    let seed = KeyMaterial256::from_bytes_as_type(&[seed; 32], KeyType::Seed).unwrap();
    drbg.instantiate(
        false,
        seed,
        &KeyMaterial0::new(),
        b"approved_tests",
        SecurityStrength::_128bit,
    )
    .unwrap();
    drbg
}

/// One ECDSA key type through the facade against the same calls made directly on
/// `bouncycastle-ec`, each side with its own identically seeded DRBG: the same key pair, the same
/// signature from each signing form, and the signatures verify.
fn ecdsa_same_as_direct<C, H, const SIG_LEN: usize>()
where
    ECDSAPrivateKey<C, H>: ApprovedECDSAKey
        + KeyPairGenerator<PublicKey = ECDSAPublicKey<C, H>, Error = SignatureError>,
    ECDSAPublicKey<C, H>: OneShotVerifyingKey<ECDSA<C, H>, SIG_LEN> + PartialEq + Debug,
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    let mut facade = drbg_sha512(1);
    let mut direct = drbg_sha512(1);
    let (pk, sk) = <ECDSAPrivateKey<C, H>>::generate_approved(&mut facade).unwrap();
    let (direct_pk, direct_sk) = ECDSAPrivateKey::<C, H>::generate(&mut direct).unwrap();
    assert_eq!(pk, direct_pk);
    assert_eq!(sk, direct_sk);

    let msg = b"approved-only facade";
    let sig = ecdsa_sign(&sk, msg, &mut facade).unwrap();
    assert_eq!(
        sig,
        OneShotSigningKey::<ECDSA<C, H>, SIG_LEN>::sign(&sk, msg, (), &mut direct).unwrap()
    );
    pk.verify(msg, (), &sig).unwrap();

    let mut out = [0xffu8; SIG_LEN];
    assert_eq!(ecdsa_sign_out(&sk, msg, &mut facade, &mut out).unwrap(), SIG_LEN);
    let mut direct_out = [0u8; SIG_LEN];
    OneShotSigningKey::<ECDSA<C, H>, SIG_LEN>::sign_out(&sk, msg, (), &mut direct, &mut direct_out)
        .unwrap();
    assert_eq!(out, direct_out);
    pk.verify(msg, (), &out).unwrap();

    let mut signer = ecdsa_create_signer(&sk, &mut facade).unwrap();
    signer.do_update(&msg[..5]);
    signer.do_update(&msg[5..]);
    let streamed = signer.do_final().unwrap();
    let mut direct_signer =
        SigningKey::<ECDSA<C, H>, SIG_LEN>::create_signer(&sk, (), &mut direct).unwrap();
    direct_signer.do_update(msg);
    assert_eq!(streamed, direct_signer.do_final().unwrap());
    pk.verify(msg, (), &streamed).unwrap();
    // k is drawn afresh each time, so the three signatures differ.
    assert_ne!(sig, out);
    assert_ne!(out, streamed);
}

#[test]
fn ecdsa_wrappers_match_bouncycastle_ec() {
    // The hash and signature length are named, not inferred with `_`: inferring a const
    // argument needs a later Rust than the workspace's `rust-version`.
    ecdsa_same_as_direct::<P256, SHA256, 64>();
    ecdsa_same_as_direct::<P384, SHA384, 96>();
    ecdsa_same_as_direct::<P521, SHA512, 132>();
    ecdsa_same_as_direct::<Bp256r1, SHA256, 64>();
    ecdsa_same_as_direct::<Bp384r1, SHA384, 96>();
    ecdsa_same_as_direct::<Bp512r1, SHA512, 128>();
    ecdsa_same_as_direct::<bouncycastle_ec::Secp256K1, SHA256, 64>();
}

/// Ed25519 and Ed448 through the facade against `bouncycastle-ec` directly: the same key pair, which
/// signs and verifies in both forms of its algorithm.
macro_rules! eddsa_same_as_direct {
    ($module:ident, $sk:ident, $alg:ident, $alg_ph:ident, $ctx:expr) => {{
        let (pk, sk) = $sk::generate_approved(&mut drbg_sha512(10)).unwrap();
        let (direct_pk, direct_sk) =
            bouncycastle_ec::$module::$sk::generate(&mut drbg_sha512(10)).unwrap();
        assert_eq!(pk, direct_pk);
        assert_eq!(sk, direct_sk);
        assert_eq!(TypeId::of::<$alg>(), TypeId::of::<bouncycastle_ec::$module::$alg>());
        assert_eq!(TypeId::of::<$alg_ph>(), TypeId::of::<bouncycastle_ec::$module::$alg_ph>());

        let msg = b"approved-only facade";
        let sig = sk.sign_deterministic(msg, $ctx).unwrap();
        assert_eq!(pk.verify(msg, $ctx, &sig), Ok(()));
        let ph_sig = sk.as_prehash().sign_deterministic(msg, b"ctx").unwrap();
        assert_eq!(pk.as_prehash().verify(msg, b"ctx", &ph_sig), Ok(()));
        assert_ne!(sig, ph_sig);
    }};
}

#[test]
fn eddsa_wrappers_match_bouncycastle_ec() {
    eddsa_same_as_direct!(ed25519, Ed25519PrivateKey, Ed25519, Ed25519ph, ());
    eddsa_same_as_direct!(ed448, Ed448PrivateKey, Ed448, Ed448ph, b"ctx");
}

/// One ECC CDH curve through the facade against `bouncycastle-ec` directly: the same key pair.
fn eccdh_same_as_direct<C: Curve>()
where
    ECCDHPrivateKey<C>:
        ApprovedECCDHKey + KeyPairGenerator<Error = KeyAgreementError> + PartialEq + Debug,
    <ECCDHPrivateKey<C> as KeyPairGenerator>::PublicKey: PartialEq + Debug,
{
    let (pk, sk) = <ECCDHPrivateKey<C>>::generate_approved(&mut drbg_sha512(3)).unwrap();
    let (direct_pk, direct_sk) = ECCDHPrivateKey::<C>::generate(&mut drbg_sha512(3)).unwrap();
    assert_eq!(pk, direct_pk);
    assert_eq!(sk, direct_sk);
}

#[test]
fn eccdh_wrapper_matches_bouncycastle_ec() {
    eccdh_same_as_direct::<P256>();
    eccdh_same_as_direct::<P384>();
    eccdh_same_as_direct::<P521>();
    eccdh_same_as_direct::<Bp256r1>();
    eccdh_same_as_direct::<Bp384r1>();
    eccdh_same_as_direct::<Bp512r1>();
}

fn insufficient<T, E: From<RNGError> + PartialEq + Debug>(result: Result<T, E>) -> bool {
    result.err() == Some(RNGError::SecurityStrengthInsufficientForAlgorithm.into())
}

/// Key generation with a 128-bit Hash_DRBG: the 256-bit curves and Ed25519 accept it, the larger
/// ones refuse it.
#[test]
fn the_drbg_strength_check_still_applies() {
    let mut d = drbg_sha256(2);
    let (_, sk) = ECDSAP256PrivateKey::generate_approved(&mut d).unwrap();
    ecdsa_sign(&sk, b"m", &mut d).unwrap();
    ECDSABp256r1PrivateKey::generate_approved(&mut d).unwrap();
    ECDSASecp256K1PrivateKey::generate_approved(&mut d).unwrap();
    assert!(insufficient(ECDSAP384PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(ECDSAP521PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(ECDSABp384r1PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(ECDSABp512r1PrivateKey::generate_approved(&mut d)));

    Ed25519PrivateKey::generate_approved(&mut d).unwrap();
    assert!(insufficient(Ed448PrivateKey::generate_approved(&mut d)));

    <ECCDHPrivateKey<P256>>::generate_approved(&mut d).unwrap();
    assert!(insufficient(<ECCDHPrivateKey<P384>>::generate_approved(&mut d)));
}

/// One ML-KEM key type through the facade against the same calls made directly on
/// `bouncycastle-pqc`: the same key pair, ciphertext and shared secret, which the private key
/// decapsulates.
fn mlkem_same_as_direct<SK, const CT_LEN: usize>()
where
    SK: ApprovedMLKEMKey + DecapsulatingKey<(), CT_LEN, 32> + PartialEq + Debug,
    SK::PublicKey: EncapsulatingKey<(), CT_LEN, 32> + PartialEq + Debug,
    <SK::PublicKey as EncapsulatingKey<(), CT_LEN, 32>>::Algorithm: ApprovedKEM,
{
    let mut facade = drbg_sha512(4);
    let mut direct = drbg_sha512(4);
    let (pk, sk) = SK::generate_approved(&mut facade).unwrap();
    let (direct_pk, direct_sk) = SK::generate(&mut direct).unwrap();
    assert_eq!(pk, direct_pk);
    assert_eq!(sk, direct_sk);

    let (ct, ss) = mlkem_encaps(&pk, (), &mut facade).unwrap();
    let (direct_ct, direct_ss) = pk.encaps(&mut direct, ()).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(ss.ref_to_bytes(), direct_ss.ref_to_bytes());
    assert_eq!(sk.decaps(&ct, ()).unwrap().ref_to_bytes(), ss.ref_to_bytes());

    let mut ct_out = [0xffu8; CT_LEN];
    let mut ss_out = KeyMaterial256::new();
    assert_eq!(mlkem_encaps_out(&pk, (), &mut facade, &mut ct_out, &mut ss_out).unwrap(), CT_LEN);
    let (direct_ct, direct_ss) = pk.encaps(&mut direct, ()).unwrap();
    assert_eq!(ct_out, direct_ct);
    assert_eq!(ss_out.ref_to_bytes(), direct_ss.ref_to_bytes());
    // The randomness is drawn afresh each time.
    assert_ne!(ct, ct_out);
}

#[test]
fn mlkem_wrappers_match_bouncycastle_pqc() {
    mlkem_same_as_direct::<mlkem::MLKEM512PrivateKey, 768>();
    mlkem_same_as_direct::<mlkem::MLKEM768PrivateKey, 1088>();
    mlkem_same_as_direct::<mlkem::MLKEM1024PrivateKey, 1568>();
    mlkem_same_as_direct::<mlkem_lowmemory::MLKEM512SeedPrivateKey, 768>();
    mlkem_same_as_direct::<mlkem_lowmemory::MLKEM768SeedPrivateKey, 1088>();
    mlkem_same_as_direct::<mlkem_lowmemory::MLKEM1024SeedPrivateKey, 1568>();
}

/// A pairing with HKDF through [`mlkem_encaps`]: the key `pk.encaps` derives, which the private
/// key derives from the ciphertext.
#[test]
fn mlkem_encaps_takes_the_hkdf_pairings() {
    let mut facade = drbg_sha512(5);
    let mut direct = drbg_sha512(5);
    let (pk, sk) = mlkem::MLKEM768PrivateKey::generate_approved(&mut facade).unwrap();
    mlkem::MLKEM768PrivateKey::generate(&mut direct).unwrap();

    let hkdf = HKDFDescription::<SHA512>::new();
    let params = || KDFParams::new(&hkdf, b"approved_tests", KeyLen);
    let (ct, key): ([u8; 1088], KeyMaterial512) = mlkem_encaps(&pk, params(), &mut facade).unwrap();
    let (direct_ct, direct_key): ([u8; 1088], KeyMaterial512) =
        pk.encaps(&mut direct, params()).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(key.ref_to_bytes(), direct_key.ref_to_bytes());
    let decapsulated: KeyMaterial512 = sk.decaps(&ct, params()).unwrap();
    assert_eq!(decapsulated.ref_to_bytes(), key.ref_to_bytes());
}

/// One signing key through [`pqc_sign`] and [`pqc_sign_out`] against the key's own one-shots,
/// each side with its own identically seeded DRBG.
fn pqc_sign_same_as_direct<A, K, const SIG_LEN: usize>(sk: &K, verify: impl Fn(&[u8], &[u8]))
where
    A: ApprovedSignature
        + for<'c> bouncycastle_core::signature_key::SignatureAlgorithm<Context<'c> = &'c [u8]>,
    K: OneShotSigningKey<A, SIG_LEN>,
{
    let mut facade = drbg_sha512(6);
    let mut direct = drbg_sha512(6);
    let msg = b"approved-only facade";
    let sig = pqc_sign(sk, msg, b"ctx", &mut facade).unwrap();
    assert_eq!(sig, sk.sign(msg, b"ctx", &mut direct).unwrap());
    verify(msg, &sig);

    let mut out = [0xffu8; SIG_LEN];
    assert_eq!(pqc_sign_out(sk, msg, b"ctx", &mut facade, &mut out).unwrap(), SIG_LEN);
    assert_eq!(out, sk.sign(msg, b"ctx", &mut direct).unwrap());
    verify(msg, &out);
    // The signature is hedged: the randomness is drawn afresh each time.
    assert_ne!(sig, out);
}

/// One ML-DSA parameter set, pure and with a pre-hash of its strength, and its streaming signer.
macro_rules! mldsa_same_as_direct {
    ($form:ident, $sk:ident, $alg:ident, $params:ident, $sig_len:expr) => {{
        let mut facade = drbg_sha512(7);
        let mut direct = drbg_sha512(7);
        let (pk, sk) = $form::$sk::generate_approved(&mut facade).unwrap();
        let (direct_pk, direct_sk) = $form::$sk::generate(&mut direct).unwrap();
        assert_eq!(pk, direct_pk);
        assert_eq!(sk, direct_sk);

        pqc_sign_same_as_direct::<$form::$alg, _, { $sig_len }>(&sk, |msg, sig| {
            OneShotVerifyingKey::<$form::$alg, { $sig_len }>::verify(&pk, msg, b"ctx", sig).unwrap()
        });
        pqc_sign_same_as_direct::<$form::HashMLDSA<$form::$params, SHA512>, _, { $sig_len }>(
            &sk.as_prehash::<SHA512>(),
            |msg, sig| pk.as_prehash::<SHA512>().verify(msg, b"ctx", sig).unwrap(),
        );
        pqc_sign_same_as_direct::<$form::HashMLDSA<$form::$params, SHAKE256>, _, { $sig_len }>(
            &sk.as_prehash::<SHAKE256>(),
            |msg, sig| pk.as_prehash::<SHAKE256>().verify(msg, b"ctx", sig).unwrap(),
        );

        let msg = b"approved-only facade";
        let mut signer =
            pqc_create_signer::<$form::$alg, _, { $sig_len }>(&sk, b"ctx", &mut facade).unwrap();
        signer.do_update(&msg[..5]);
        signer.do_update(&msg[5..]);
        let streamed = signer.do_final().unwrap();
        assert_eq!(
            streamed,
            OneShotSigningKey::<$form::$alg, { $sig_len }>::sign(&sk, msg, b"ctx", &mut direct)
                .unwrap()
        );
    }};
}

#[test]
fn mldsa_wrappers_match_bouncycastle_pqc() {
    mldsa_same_as_direct!(mldsa, MLDSA44PrivateKey, MLDSA44, MLDSA44Params, 2420);
    mldsa_same_as_direct!(mldsa, MLDSA65PrivateKey, MLDSA65, MLDSA65Params, 3309);
    mldsa_same_as_direct!(mldsa, MLDSA87PrivateKey, MLDSA87, MLDSA87Params, 4627);
    mldsa_same_as_direct!(mldsa_lowmemory, MLDSA44SeedPrivateKey, MLDSA44, MLDSA44Params, 2420);
    mldsa_same_as_direct!(mldsa_lowmemory, MLDSA65SeedPrivateKey, MLDSA65, MLDSA65Params, 3309);
    mldsa_same_as_direct!(mldsa_lowmemory, MLDSA87SeedPrivateKey, MLDSA87, MLDSA87Params, 4627);
}

/// SLH-DSA on a fast set of each hash family, pure and pre-hashed.
macro_rules! slhdsa_same_as_direct {
    ($sk:ident, $alg:ident, $params:ident, $sig_len:expr) => {{
        let mut facade = drbg_sha512(8);
        let mut direct = drbg_sha512(8);
        let (pk, sk) = slhdsa::$sk::generate_approved(&mut facade).unwrap();
        let (direct_pk, direct_sk) = slhdsa::$sk::generate(&mut direct).unwrap();
        assert_eq!(pk, direct_pk);
        assert_eq!(sk, direct_sk);

        pqc_sign_same_as_direct::<slhdsa::$alg, _, { $sig_len }>(&sk, |msg, sig| {
            pk.verify(msg, b"ctx", sig).unwrap()
        });
        pqc_sign_same_as_direct::<slhdsa::HashSLHDSA<slhdsa::$params, SHAKE128>, _, { $sig_len }>(
            &sk.as_prehash::<SHAKE128>(),
            |msg, sig| pk.as_prehash::<SHAKE128>().verify(msg, b"ctx", sig).unwrap(),
        );
    }};
}

#[test]
fn slhdsa_wrappers_match_bouncycastle_pqc() {
    slhdsa_same_as_direct!(
        SLHDSA_SHA2_128fPrivateKey,
        SLHDSA_SHA2_128f,
        SLHDSA_SHA2_128fParams,
        17088
    );
    slhdsa_same_as_direct!(
        SLHDSA_SHAKE_128fPrivateKey,
        SLHDSA_SHAKE_128f,
        SLHDSA_SHAKE_128fParams,
        17088
    );
}

/// An approved pre-hash is still held to the parameter set's strength, and a 128-bit Hash_DRBG
/// to the 128-bit sets.
#[test]
fn the_pqc_strength_checks_still_apply() {
    let mut d = drbg_sha512(9);
    let (_, sk) = mldsa::MLDSA87PrivateKey::generate_approved(&mut d).unwrap();
    assert_eq!(
        pqc_sign::<mldsa::HashMLDSA<mldsa::MLDSA87Params, SHA256>, _, 4627>(
            &sk.as_prehash::<SHA256>(),
            b"m",
            b"",
            &mut d
        ),
        Err(SignatureError::PreHashTooWeak)
    );
    let (_, sk) = slhdsa::SLHDSA_SHA2_192fPrivateKey::generate_approved(&mut d).unwrap();
    assert_eq!(
        pqc_sign::<slhdsa::HashSLHDSA<slhdsa::SLHDSA_SHA2_192fParams, SHAKE128>, _, 35664>(
            &sk.as_prehash::<SHAKE128>(),
            b"m",
            b"",
            &mut d
        ),
        Err(SignatureError::PreHashTooWeak)
    );

    let mut d = drbg_sha256(9);
    let (pk, _) = mlkem::MLKEM512PrivateKey::generate_approved(&mut d).unwrap();
    mlkem_encaps::<_, _, 768, 32>(&pk, (), &mut d).unwrap();
    mldsa::MLDSA44PrivateKey::generate_approved(&mut d).unwrap();
    slhdsa::SLHDSA_SHAKE_128fPrivateKey::generate_approved(&mut d).unwrap();
    assert!(insufficient::<_, KEMError>(mlkem::MLKEM768PrivateKey::generate_approved(&mut d)));
    assert!(insufficient::<_, KEMError>(mlkem::MLKEM1024PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(mlkem_lowmemory::MLKEM768SeedPrivateKey::generate_approved(&mut d)));
    assert!(insufficient(mldsa::MLDSA65PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(mldsa::MLDSA87PrivateKey::generate_approved(&mut d)));
    assert!(insufficient(mldsa_lowmemory::MLDSA87SeedPrivateKey::generate_approved(&mut d)));
    assert!(insufficient(slhdsa::SLHDSA_SHA2_192fPrivateKey::generate_approved(&mut d)));
    assert!(insufficient(slhdsa::SLHDSA_SHAKE_256fPrivateKey::generate_approved(&mut d)));
    let (pk, _) = mlkem::MLKEM768PrivateKey::generate_approved(&mut drbg_sha512(9)).unwrap();
    assert!(insufficient(mlkem_encaps::<_, _, 1088, 32>(&pk, (), &mut d)));
}

#[test]
fn the_aliases_are_the_algorithm_crates_own() {
    use bouncycastle_digest::hmac::HMACKey;
    use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
    use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
    use bouncycastle_digest::{hkdf, hmac, pbkdf2::PBKDF2};
    use bouncycastle_symmetric::kbkdf::{
        self, KDF_Counter, KDF_DoublePipeline, KDF_Feedback, PRF_CMAC_AES128, PRF_CMAC_AES192,
        PRF_CMAC_AES256, PRF_HMAC,
    };

    assert_eq!(TypeId::of::<HKDF_SHA256>(), TypeId::of::<hkdf::HKDF_SHA256>());
    assert_eq!(TypeId::of::<HKDF_SHA384>(), TypeId::of::<hkdf::HKDF_SHA384>());
    assert_eq!(TypeId::of::<HKDF_SHA512>(), TypeId::of::<hkdf::HKDF_SHA512>());
    assert_ne!(TypeId::of::<HKDF_SHA256>(), TypeId::of::<HKDF_SHA512>());

    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA224>(), TypeId::of::<PBKDF2<SHA224>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA256>(), TypeId::of::<PBKDF2<SHA256>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA384>(), TypeId::of::<PBKDF2<SHA384>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA512>(), TypeId::of::<PBKDF2<SHA512>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA3_224>(), TypeId::of::<PBKDF2<SHA3_224>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA3_256>(), TypeId::of::<PBKDF2<SHA3_256>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA3_384>(), TypeId::of::<PBKDF2<SHA3_384>>());
    assert_eq!(TypeId::of::<PBKDF2_HMAC_SHA3_512>(), TypeId::of::<PBKDF2<SHA3_512>>());

    assert_eq!(
        TypeId::of::<KDF_Counter_HMAC_SHA256>(),
        TypeId::of::<KDF_Counter<PRF_HMAC<SHA256>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Counter_HMAC_SHA384>(),
        TypeId::of::<KDF_Counter<PRF_HMAC<SHA384>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Counter_HMAC_SHA512>(),
        TypeId::of::<KDF_Counter<PRF_HMAC<SHA512>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Counter_HMAC_SHA3_256>(),
        TypeId::of::<KDF_Counter<PRF_HMAC<SHA3_256>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Counter_CMAC_AES128>(),
        TypeId::of::<KDF_Counter<PRF_CMAC_AES128>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Counter_CMAC_AES192>(),
        TypeId::of::<KDF_Counter<PRF_CMAC_AES192>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Counter_CMAC_AES256>(),
        TypeId::of::<KDF_Counter<PRF_CMAC_AES256>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Feedback_HMAC_SHA256>(),
        TypeId::of::<KDF_Feedback<PRF_HMAC<SHA256>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Feedback_HMAC_SHA512>(),
        TypeId::of::<KDF_Feedback<PRF_HMAC<SHA512>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Feedback_HMAC_SHA3_512>(),
        TypeId::of::<KDF_Feedback<PRF_HMAC<SHA3_512>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Feedback_CMAC_AES128>(),
        TypeId::of::<KDF_Feedback<PRF_CMAC_AES128>>()
    );
    assert_eq!(
        TypeId::of::<KDF_Feedback_CMAC_AES256>(),
        TypeId::of::<KDF_Feedback<PRF_CMAC_AES256>>()
    );
    assert_eq!(
        TypeId::of::<KDF_DoublePipeline_HMAC_SHA256>(),
        TypeId::of::<KDF_DoublePipeline<PRF_HMAC<SHA256>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_DoublePipeline_HMAC_SHA512>(),
        TypeId::of::<KDF_DoublePipeline<PRF_HMAC<SHA512>>>()
    );
    assert_eq!(
        TypeId::of::<KDF_DoublePipeline_CMAC_AES128>(),
        TypeId::of::<KDF_DoublePipeline<PRF_CMAC_AES128>>()
    );
    assert_eq!(TypeId::of::<KDF_KMAC128>(), TypeId::of::<kbkdf::KDF_KMAC128>());
    assert_eq!(TypeId::of::<KDF_KMAC256>(), TypeId::of::<kbkdf::KDF_KMAC256>());

    assert_eq!(TypeId::of::<HMAC_SHA224_Key>(), TypeId::of::<HMACKey<SHA224>>());
    assert_eq!(TypeId::of::<HMAC_SHA256_Key>(), TypeId::of::<HMACKey<SHA256>>());
    assert_eq!(TypeId::of::<HMAC_SHA384_Key>(), TypeId::of::<HMACKey<SHA384>>());
    assert_eq!(TypeId::of::<HMAC_SHA512_Key>(), TypeId::of::<HMACKey<SHA512>>());
    assert_eq!(TypeId::of::<HMAC_SHA512_224_Key>(), TypeId::of::<HMACKey<SHA512_224>>());
    assert_eq!(TypeId::of::<HMAC_SHA512_256_Key>(), TypeId::of::<HMACKey<SHA512_256>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_224_Key>(), TypeId::of::<HMACKey<SHA3_224>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_256_Key>(), TypeId::of::<HMACKey<SHA3_256>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_384_Key>(), TypeId::of::<HMACKey<SHA3_384>>());
    assert_eq!(TypeId::of::<HMAC_SHA3_512_Key>(), TypeId::of::<HMACKey<SHA3_512>>());
    assert_eq!(
        TypeId::of::<HMAC_SHA256<'static, ()>>(),
        TypeId::of::<hmac::HMAC_SHA256<'static, ()>>()
    );
    assert_eq!(
        TypeId::of::<HMAC_SHA3_512<'static, ()>>(),
        TypeId::of::<hmac::HMAC_SHA3_512<'static, ()>>()
    );

    assert_eq!(TypeId::of::<ECDSAP256PrivateKey>(), TypeId::of::<ECDSAPrivateKey<P256, SHA256>>());
    assert_eq!(TypeId::of::<ECDSAP384PublicKey>(), TypeId::of::<ECDSAPublicKey<P384, SHA384>>());
    assert_eq!(TypeId::of::<ECDSAP521PrivateKey>(), TypeId::of::<ECDSAPrivateKey<P521, SHA512>>());
}
