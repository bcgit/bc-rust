//! The `approved` facade of the `approved-only` feature: each wrapper does what the function it
//! wraps does with the same DRBG state, the DRBG strength checks still apply, and the re-exported
//! aliases are the algorithm crates' own.
//!
//! The wrappers' signatures are what keeps a non-approved RNG, curve or hash out; that the traits
//! are sealed is a compile-time property, so no test here could pass anything else to observe a
//! refusal. For `AnyStrength`, LMS signing, FrodoKEM and other RSASSA-PSS parameters that is the `compile_fail`
//! doctests of `ApprovedSignature`, `ApprovedLMSVerification`, `ApprovedKEM`, `AllowedHybridKEMKey`, `ApprovedRSAPSS`, `ApprovedRSAKey`,
//! `ApprovedOAEPHash` and `ApprovedRSASVE`.

use std::any::TypeId;
use std::fmt::Debug;

use bouncycastle_core::errors::{
    EntropySourceError, KEMError, KeyAgreementError, KeyTransportError, RNGError, SignatureError,
};
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{
    KeyMaterial, KeyMaterial0, KeyMaterial256, KeyMaterial512, KeyMaterialTrait, KeyType,
};
use bouncycastle_core::key_transport_key::{KeyTransportDecryptingKey, KeyTransportEncryptingKey};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey, SigningKey,
    VerifyingKey,
};
use bouncycastle_core::traits::{
    CollisionResistantHash, KDF, KeyPairGenerator, PublicKey, RNG, SignatureSigner,
    SignatureVerifier,
};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521};
use bouncycastle_fips::approved::*;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
use bouncycastle_modexp::rsa::{
    RSA1024, RSA1536, RSA2048, RSA3072, RSA4096, RSA8192, RSAPublicKey, RSASSA_PKCS1_v1_5,
    RSASSA_PSS, RSASVE, RSASVE_HKDF, RSASignatureAlgorithm, RSASigningSize, RSASize,
};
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

/// Each form of ECDSA signing refuses a 128-bit Hash_DRBG for `k` on a curve of more strength,
/// and `ecdsa_sign_out` leaves its output zeroized; a 256-bit one signs.
fn ecdsa_signing_refuses_a_128_bit_drbg<C, H, const SIG_LEN: usize>()
where
    ECDSAPrivateKey<C, H>: ApprovedECDSAKey<PublicKey = ECDSAPublicKey<C, H>>,
    ECDSAPublicKey<C, H>: OneShotVerifyingKey<ECDSA<C, H>, SIG_LEN>,
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    let mut strong = drbg_sha512(3);
    let (pk, sk) = <ECDSAPrivateKey<C, H>>::generate_approved(&mut strong).unwrap();
    let mut weak = drbg_sha256(3);
    assert!(insufficient(ecdsa_create_signer(&sk, &mut weak).map(|_| ())));
    assert!(insufficient(ecdsa_sign(&sk, b"m", &mut weak)));
    let mut out = [0xffu8; SIG_LEN];
    assert!(insufficient(ecdsa_sign_out(&sk, b"m", &mut weak, &mut out)));
    assert_eq!(out, [0u8; SIG_LEN]);
    let sig = ecdsa_sign(&sk, b"m", &mut strong).unwrap();
    pk.verify(b"m", (), &sig).unwrap();
}

/// Key generation with a 128-bit Hash_DRBG: the 256-bit curves and Ed25519 accept it, the larger
/// ones refuse it, for key generation and for ECDSA's `k`. Ed448 refuses a 192-bit one too, and
/// accepts one of 256 bits.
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
    ecdsa_signing_refuses_a_128_bit_drbg::<P384, SHA384, 96>();
    ecdsa_signing_refuses_a_128_bit_drbg::<P521, SHA512, 132>();
    ecdsa_signing_refuses_a_128_bit_drbg::<Bp384r1, SHA384, 96>();
    ecdsa_signing_refuses_a_128_bit_drbg::<Bp512r1, SHA512, 128>();

    Ed25519PrivateKey::generate_approved(&mut d).unwrap();
    assert!(insufficient(Ed448PrivateKey::generate_approved(&mut d)));
    // FIPS 186-5 Appendix A.2.3 asks for 224 bits or more for Ed448, which a 192-bit DRBG is
    // not, though the key is classed at 192 bits.
    let mut d192 = HashDRBG_SHA512::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&[2; 64], KeyType::Seed).unwrap();
    d192.instantiate(
        false,
        seed,
        &KeyMaterial0::new(),
        b"approved_tests",
        SecurityStrength::_192bit,
    )
    .unwrap();
    assert_eq!(bouncycastle_core::traits::RNG::security_strength(&d192), SecurityStrength::_192bit);
    assert!(insufficient(Ed448PrivateKey::generate_approved(&mut d192)));
    Ed448PrivateKey::generate_approved(&mut drbg_sha512(2)).unwrap();

    <ECCDHPrivateKey<P256>>::generate_approved(&mut d).unwrap();
    assert!(insufficient(<ECCDHPrivateKey<P384>>::generate_approved(&mut d)));
}

/// An HMAC_DRBG or a CTR_DRBG instantiated from a fixed seed at `strength`, so two of them
/// produce the same output.
fn seeded_drbg<D: NewUninitialized + SP800_90A_DRBG>(seed: u8, strength: SecurityStrength) -> D {
    let mut drbg = D::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&[seed; 64], KeyType::Seed).unwrap();
    drbg.instantiate(false, seed, &KeyMaterial0::new(), b"approved_tests", strength).unwrap();
    drbg
}

/// An HMAC_DRBG is an approved DRBG as a Hash_DRBG is: the wrappers take it, and do what the
/// functions they wrap do with the same DRBG state.
#[test]
fn the_wrappers_take_an_hmac_drbg() {
    let drbg = || seeded_drbg::<HMACDRBG_SHA512>(7, SecurityStrength::_256bit);
    let (mut facade, mut direct) = (drbg(), drbg());
    let (pk, sk) = ECDSAP384PrivateKey::generate_approved(&mut facade).unwrap();
    assert_eq!((pk, sk.clone()), ECDSAP384PrivateKey::generate(&mut direct).unwrap());
    let sig = ecdsa_sign(&sk, b"m", &mut facade).unwrap();
    assert_eq!(sig, OneShotSigningKey::sign(&sk, b"m", (), &mut direct).unwrap());
    pk.verify(b"m", (), &sig).unwrap();

    let (pk, sk) = mlkem::MLKEM768PrivateKey::generate_approved(&mut facade).unwrap();
    assert_eq!((pk.clone(), sk.clone()), mlkem::MLKEM768PrivateKey::generate(&mut direct).unwrap());
    let (ct, ss) = mlkem_encaps(&pk, (), &mut facade).unwrap();
    let (direct_ct, direct_ss): ([u8; 1088], KeyMaterial256) = pk.encaps(&mut direct, ()).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(ss.ref_to_bytes(), direct_ss.ref_to_bytes());

    Ed448PrivateKey::generate_approved(&mut facade).unwrap();
    <ECCDHPrivateKey<P521>>::generate_approved(&mut facade).unwrap();
}

/// The application's own source, as a `ReseedingDRBG` holds it: bytes that count its calls.
struct Counted(u8);

impl EntropySource for Counted {
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        self.0 = self.0.checked_add(1).ok_or(EntropySourceError::Failed("used up"))?;
        let len = min_entropy_bits.div_ceil(8);
        out[..len].fill(self.0);
        Ok(EntropySupplied { len, entropy_bits: 8 * len })
    }
}

/// A `ReseedingDRBG` over an approved DRBG is one: the wrappers take it, draw what the functions
/// they wrap draw, hold it to the strength of its mechanism, and give its source's failure.
#[test]
fn the_wrappers_take_a_reseeding_drbg() {
    fn drbg<D: ApprovedDRBG + SP800_90A_DRBG + NewUninitialized>(
        calls: u8,
    ) -> ReseedingDRBG<D, Counted> {
        let every = ReseedPolicy::EveryRequests(core::num::NonZeroU64::MIN);
        ReseedingDRBG::new(Counted(calls), b"approved_tests", every).unwrap()
    }
    let (mut facade, mut direct) = (drbg::<CTRDRBG_AES256>(0), drbg::<CTRDRBG_AES256>(0));
    let (pk, sk) = ECDSAP384PrivateKey::generate_approved(&mut facade).unwrap();
    assert_eq!((pk, sk.clone()), ECDSAP384PrivateKey::generate(&mut direct).unwrap());
    let sig = ecdsa_sign(&sk, b"m", &mut facade).unwrap();
    assert_eq!(sig, OneShotSigningKey::sign(&sk, b"m", (), &mut direct).unwrap());
    pk.verify(b"m", (), &sig).unwrap();

    assert!(insufficient(ecdsa_sign(&sk, b"m", &mut drbg::<HashDRBG_SHA256>(0))));

    let mut failing = drbg::<HMACDRBG_SHA512>(254);
    ecdsa_sign(&sk, b"m", &mut failing).unwrap();
    let failed = RNGError::EntropySourceError(EntropySourceError::Failed("used up"));
    assert_eq!(ecdsa_sign(&sk, b"m", &mut failing), Err(SignatureError::RNGError(failed)));
}

/// The strength checks hold an HMAC_DRBG as they do a Hash_DRBG: the 128-bit one over SHA-256
/// generates and signs on P-256, and is refused for a P-384 key, for `k` on P-384 by each form
/// of signing, and for Ed448, ML-KEM-768 and an ECC CDH key on P-384.
#[test]
fn the_drbg_strength_check_applies_to_an_hmac_drbg() {
    let mut weak = seeded_drbg::<HMACDRBG_SHA256>(8, SecurityStrength::_128bit);
    assert_eq!(bouncycastle_core::traits::RNG::security_strength(&weak), SecurityStrength::_128bit);
    let (pk, sk) = ECDSAP256PrivateKey::generate_approved(&mut weak).unwrap();
    pk.verify(b"m", (), &ecdsa_sign(&sk, b"m", &mut weak).unwrap()).unwrap();
    Ed25519PrivateKey::generate_approved(&mut weak).unwrap();

    assert!(insufficient(ECDSAP384PrivateKey::generate_approved(&mut weak)));
    let mut strong = seeded_drbg::<HMACDRBG_SHA512>(8, SecurityStrength::_256bit);
    let (pk, sk) = ECDSAP384PrivateKey::generate_approved(&mut strong).unwrap();
    assert!(insufficient(ecdsa_create_signer(&sk, &mut weak).map(|_| ())));
    assert!(insufficient(ecdsa_sign(&sk, b"m", &mut weak)));
    let mut out = [0xffu8; 96];
    assert!(insufficient(ecdsa_sign_out(&sk, b"m", &mut weak, &mut out)));
    assert_eq!(out, [0u8; 96]);
    pk.verify(b"m", (), &ecdsa_sign(&sk, b"m", &mut strong).unwrap()).unwrap();

    assert!(insufficient(Ed448PrivateKey::generate_approved(&mut weak)));
    assert!(insufficient(mlkem::MLKEM768PrivateKey::generate_approved(&mut weak)));
    assert!(insufficient(<ECCDHPrivateKey<P384>>::generate_approved(&mut weak)));
}

/// A CTR_DRBG with its derivation function is an approved DRBG as a Hash_DRBG is: the wrappers
/// take it, and do what the functions they wrap do with the same DRBG state.
#[test]
fn the_wrappers_take_a_ctr_drbg() {
    let drbg = || seeded_drbg::<CTRDRBG_AES256>(9, SecurityStrength::_256bit);
    let (mut facade, mut direct) = (drbg(), drbg());
    let (pk, sk) = ECDSAP384PrivateKey::generate_approved(&mut facade).unwrap();
    assert_eq!((pk, sk.clone()), ECDSAP384PrivateKey::generate(&mut direct).unwrap());
    let sig = ecdsa_sign(&sk, b"m", &mut facade).unwrap();
    assert_eq!(sig, OneShotSigningKey::sign(&sk, b"m", (), &mut direct).unwrap());
    pk.verify(b"m", (), &sig).unwrap();

    let (pk, sk) = mlkem::MLKEM768PrivateKey::generate_approved(&mut facade).unwrap();
    assert_eq!((pk.clone(), sk.clone()), mlkem::MLKEM768PrivateKey::generate(&mut direct).unwrap());
    let (ct, ss) = mlkem_encaps(&pk, (), &mut facade).unwrap();
    let (direct_ct, direct_ss): ([u8; 1088], KeyMaterial256) = pk.encaps(&mut direct, ()).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(ss.ref_to_bytes(), direct_ss.ref_to_bytes());

    Ed448PrivateKey::generate_approved(&mut facade).unwrap();
    <ECCDHPrivateKey<P521>>::generate_approved(&mut facade).unwrap();
}

/// The strength checks hold a CTR_DRBG at the strength of its AES key: the one over AES-128
/// generates and signs on P-256, and is refused for a P-384 key, for `k` on P-384 by each form
/// of signing, and for Ed448, ML-KEM-768 and an ECC CDH key on P-384; the one over AES-192 is
/// taken for P-384 and ML-KEM-768 and refused for P-521, Ed448 and ML-KEM-1024.
#[test]
fn the_drbg_strength_check_applies_to_a_ctr_drbg() {
    let mut weak = seeded_drbg::<CTRDRBG_AES128>(10, SecurityStrength::_128bit);
    assert_eq!(bouncycastle_core::traits::RNG::security_strength(&weak), SecurityStrength::_128bit);
    let (pk, sk) = ECDSAP256PrivateKey::generate_approved(&mut weak).unwrap();
    pk.verify(b"m", (), &ecdsa_sign(&sk, b"m", &mut weak).unwrap()).unwrap();
    Ed25519PrivateKey::generate_approved(&mut weak).unwrap();

    assert!(insufficient(ECDSAP384PrivateKey::generate_approved(&mut weak)));
    let mut strong = seeded_drbg::<CTRDRBG_AES256>(10, SecurityStrength::_256bit);
    let (pk, sk) = ECDSAP384PrivateKey::generate_approved(&mut strong).unwrap();
    assert!(insufficient(ecdsa_create_signer(&sk, &mut weak).map(|_| ())));
    assert!(insufficient(ecdsa_sign(&sk, b"m", &mut weak)));
    let mut out = [0xffu8; 96];
    assert!(insufficient(ecdsa_sign_out(&sk, b"m", &mut weak, &mut out)));
    assert_eq!(out, [0u8; 96]);
    pk.verify(b"m", (), &ecdsa_sign(&sk, b"m", &mut strong).unwrap()).unwrap();

    assert!(insufficient(Ed448PrivateKey::generate_approved(&mut weak)));
    assert!(insufficient(mlkem::MLKEM768PrivateKey::generate_approved(&mut weak)));
    assert!(insufficient(<ECCDHPrivateKey<P384>>::generate_approved(&mut weak)));

    let mut middle = seeded_drbg::<CTRDRBG_AES192>(10, SecurityStrength::_192bit);
    assert_eq!(
        bouncycastle_core::traits::RNG::security_strength(&middle),
        SecurityStrength::_192bit
    );
    ECDSAP384PrivateKey::generate_approved(&mut middle).unwrap();
    mlkem::MLKEM768PrivateKey::generate_approved(&mut middle).unwrap();
    assert!(insufficient(ECDSAP521PrivateKey::generate_approved(&mut middle)));
    assert!(insufficient(Ed448PrivateKey::generate_approved(&mut middle)));
    assert!(insufficient(mlkem::MLKEM1024PrivateKey::generate_approved(&mut middle)));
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

/// X25519MLKEM768 through the facade against the same calls made directly on
/// `bouncycastle-hybrid`: the same key pair, ciphertext and secret, which the private key
/// decapsulates, ML-KEM's half first; and the secret goes back into the module's HKDF, the
/// approved key combiner of IG D.S Scenario 2, on both sides.
#[test]
fn x25519mlkem768_wrappers_match_bouncycastle_hybrid() {
    let mut facade = drbg_sha512(4);
    let mut direct = drbg_sha512(4);
    let (pk, sk) = X25519MLKEM768PrivateKey::generate_allowed(&mut facade).unwrap();
    let (direct_pk, direct_sk) = X25519MLKEM768PrivateKey::generate(&mut direct).unwrap();
    assert_eq!(pk, direct_pk);
    assert_eq!(sk, direct_sk);

    let (ct, ss) = x25519mlkem768_encaps(&pk, &mut facade).unwrap();
    let (direct_ct, direct_ss) = pk.encaps(&mut direct, RawSharedSecret).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(ss.ref_to_bytes(), direct_ss.ref_to_bytes());
    let received = sk.decaps(&ct, RawSharedSecret).unwrap();
    assert_eq!(received.ref_to_bytes(), ss.ref_to_bytes());

    // The first half is what ML-KEM alone encapsulates under the same first draw.
    let mut mlkem_drbg = drbg_sha512(4);
    X25519MLKEM768PrivateKey::generate(&mut mlkem_drbg).unwrap();
    let mlkem_pk = mlkem::MLKEM768PublicKey::from_bytes(&pk.encode()[..1184]).unwrap();
    let (_, mlkem_ss): ([u8; 1088], KeyMaterial256) = mlkem_pk.encaps(&mut mlkem_drbg, ()).unwrap();
    assert_eq!(&ss.ref_to_bytes()[..32], mlkem_ss.ref_to_bytes());

    // Raw, it is a shared secret at X25519's strength; combined, a key.
    assert_eq!(ss.key_type(), KeyType::SharedSecret);
    assert_eq!(ss.security_strength(), SecurityStrength::_128bit);
    let sent = HKDF_SHA256::new().derive_key::<32>(&ss, b"approved_tests").unwrap();
    let combined = HKDF_SHA256::new().derive_key::<32>(&received, b"approved_tests").unwrap();
    assert_eq!(sent.ref_to_bytes(), combined.ref_to_bytes());
    assert_eq!(sent.key_type(), KeyType::CryptographicRandom);

    let (mut ct_out, mut ss_out) = ([0xffu8; 1120], KeyMaterial512::new());
    let written = x25519mlkem768_encaps_out(&pk, &mut facade, &mut ct_out, &mut ss_out);
    assert_eq!(written, Ok(1120));
    let (direct_ct, direct_ss) = pk.encaps(&mut direct, RawSharedSecret).unwrap();
    assert_eq!(ct_out, direct_ct);
    assert_eq!(ss_out.ref_to_bytes(), direct_ss.ref_to_bytes());
    assert_ne!(ct, ct_out);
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

/// LMS and HSS verification through the approved names, which are `bouncycastle-pqc`'s own types:
/// the LMS self-test has passed by the time either answers, and a signature of the right shape
/// that is not the key's is refused at the comparison with the root. That good ones verify is
/// `bouncycastle-pqc`'s `lms_*` tests'.
#[test]
fn lms_and_hss_verify_through_the_approved_names() {
    use bouncycastle_core::fips::SelfTestStatus;
    use bouncycastle_pqc::lms;

    fn approved<A: ApprovedLMSVerification>() {}
    approved::<LMS>();
    approved::<HSS>();
    assert_eq!(TypeId::of::<LMSPublicKey>(), TypeId::of::<lms::LMSPublicKey>());
    assert_eq!(TypeId::of::<HSSPublicKey>(), TypeId::of::<lms::HSSPublicKey>());

    // One level of LMS_SHAKE_M32_H5 with LMOTS_SHAKE_N32_W8.
    let (lms_type, lmots_type) = (15u32.to_be_bytes(), 12u32.to_be_bytes());
    let lms_pk = [&lms_type[..], &lmots_type, &[0x11; 48]].concat();
    let hss_pk = [&1u32.to_be_bytes()[..], &lms_pk].concat();
    let sig =
        [&3u32.to_be_bytes()[..], &lmots_type, &[0x22; 32 * 35], &lms_type, &[0x33; 160]].concat();
    let hss_sig = [&0u32.to_be_bytes()[..], &sig].concat();

    let refused = Err(SignatureError::SignatureVerificationFailed);
    assert_eq!(LMSPublicKey::from_bytes(&lms_pk).unwrap().verify(b"m", (), &sig), refused);
    assert_eq!(HSSPublicKey::from_bytes(&hss_pk).unwrap().verify(b"m", (), &hss_sig), refused);
    assert_eq!(lms::self_test_status(), SelfTestStatus::Passed);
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

    // The hybrid asks ML-KEM-768's strength, not the 128 bits its secret is typed at.
    assert!(insufficient(X25519MLKEM768PrivateKey::generate_allowed(&mut d)));
    let (pk, _) = X25519MLKEM768PrivateKey::generate_allowed(&mut drbg_sha512(9)).unwrap();
    assert!(insufficient(x25519mlkem768_encaps(&pk, &mut d)));
}

/// The key of NIST CAVP's `SigGen15_186-3.txt` at 2048 bits, by its factors
/// (`bouncycastle-modexp`'s `rsa_pkcs1_v1_5_cavp_tests` has where they come from).
const RSA_P: &str = "f364e16ef12017ec95b192308c01e087cee619ab50a5d537cc01841dc92b30bcef0d9f2c6bbd5dc10bdf5b9f6c354a4f9f210520caa72b4f5c36b8d33f10324c55956141891e45b84b49f59ea5bfac6ffa38900aca5099afcd02f6a8257c41ce5bb2e4153832b5c22f91eb389fa2035c3cf9b3374531c483cb30ceb007259b1d";
const RSA_Q: &str = "d95c0995fabdfcbccfe63e0f3262f806869ab571e1793e97234cbb9bd4b6872a7695389955cf6ce7245345a5df8021f7d9519563afbc2667f5311fad093de2c02cd069109b630d68e3bf767f8a788a6add7ab199f2d8f6a40b7c1910d9dab52ac80d0d333aacab321a9309dc884ddd4db637a0c1115ae3c08efa683f99eb7331";
/// The 2048-bit MODP prime of RFC 3526 Section 3: a modulus that is no product of primes.
const MODP_2048: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff";
/// A sound RSA-8192 modulus: the one of bc-test-data's
/// `crypto/rsa/openssl/openssl_rsasve_8192.json`, a key OpenSSL generated.
const RSA_8192_N: &str = concat!(
    "bbe0daf202831e4fc3931d9e64e00e7e39b4442c69062552a74a3615e98135cb",
    "d2b96e193568cb17c2e4aca4521e7646fbc795c4fbcdb96dbfecda6e9ae0d571",
    "addec942799ca4b5bc58768a2fc765a056243f7a2c0d65802db2f0e4c4e7ab53",
    "0862a2db29f3c036e5ded49344e8fd38e6b5e5c2f1598577af43f88b191128b6",
    "4ba420b9e622e65f27970650987d3837dd443e6ddffc5222cbbf5f91cf51f963",
    "21072d34bee1cecc25a497e46c04f954f6d129d4c5c413802229e829a0afa810",
    "2db82f3827c96a337f0e156f3bfca8026ef05ed2890b69cdad9ef08bd5b0c2ac",
    "c9bd40e5f891dca9c7570e6630834c5128ef47c09185420c87cbc3b90abcc08d",
    "382538ae0ec7ac017e12e224c4b5a13266bc1256e6ac805a4ed4307e5ed37611",
    "5a0d85908f4c02b2507bdc40cba58e7b4768905e3bf0a063c9b1d65182279084",
    "7e18724a73f2742b8b9d58726f85b993b616c0f1a74bf76da8a24019e9a0d215",
    "a230ef4bcc109f07df522542cda706e204ea200fccf895efe4871ecb46f9a1d6",
    "8e9ae5bbd5b35f70f8f3e0554079062122ef084d10f9d9f673a3c751cc193098",
    "cb31f52ff7bc308b84a49d1e0fb09789af9923ec71efda881f6e5fa7d8378b18",
    "10678410e841dc48618f75c57be36b5d7fb6b1e8f4555d886929111cb551ba3f",
    "ab8b06026f3cfb2b9ed9945d6647f56cef599fb645c5db79e991148b81635eb9",
    "f32274a2923ee896d35e505fb0b1333d2ef5dfd640598880d95d137cdb35bbf3",
    "9917cd257fb2710f1485ad21e9ad5e31d67af05832ddc1648b4d55d5455730dc",
    "5eb4c5fe43c2fce975a2cf21227ad21b478191cbaf2504bc4d6009a4fec9f496",
    "120fac36859438194bc18659f9b6513ce64777c10e5d4c8efcfe4e79635c9d84",
    "c22ca7faf1f22bfaba118d3502193a4d127e03519517924efa9c209ddf9ce2bf",
    "777b0f79155d4da73f6a3bb4d206b03296c402072d7f000160b2eaf9afc41458",
    "de34704d06c05ea79781ec96d5f55adcc6ad6dc48dd85a323689696c417a6193",
    "738496135117de461b0d18c8969349d1c8d674957585c7472774a62ea2b5c63e",
    "6d2950fd62af094a0d353abc63edcb0600ca38174b8757c9ff2a1ee5e4670938",
    "732e79154fca95551b9345c67e2f5f8a04431858f5778ef3f93a735a455b1fed",
    "14ead79e29d8db588ada0ae9d6f233dfa9245593f4a6820ff31fb01e1fd84672",
    "172ac3f71ea4402483395eabc377e07c761621a08bc3d10a7196285cc7009b80",
    "2dd18d8137b3607e316efae3f1d9e64b6936777bb25da3c61efff3b2e14775b6",
    "3d26c546ecfa00cf1dc9c5c9c9c505e29c9471bf9ddaa6c1905a54f2ce80b2c4",
    "926a5dcc0439f9f6e8b6aca44956ee8700170390316eb6180a368ca32ba37324",
    "a8c4a6006c88e99669d51fb3a2c03115d13f36d85b3710574e5e08fd61c40e59",
);

fn rsa_2048_key<A: RSASignatureAlgorithm<Size = RSA2048>>() -> RSAPrivateKey<A> {
    let [p, q] = [RSA_P, RSA_Q].map(|hex| bouncycastle_core::hex::decode(hex).unwrap());
    RSAPrivateKey::from_be_primes(&p, &q, &[0x26, 0x04, 0x45]).unwrap()
}

/// One RSASSA-PSS algorithm through the facade against the same calls made directly on
/// `bouncycastle-modexp`, each side with its own identically seeded DRBG: the same signature from
/// each signing form, and the signatures verify.
fn rsa_pss_same_as_direct<A: ApprovedRSAPSS<Size = RSA2048>>() {
    let sk = rsa_2048_key::<A>();
    let pk = sk.pub_key().unwrap();
    let (mut facade, mut direct) = (drbg_sha256(11), drbg_sha256(11));
    let msg = b"approved-only facade";

    let sig: [u8; 256] = rsa_pss_sign(&sk, msg, &mut facade).unwrap();
    assert_eq!(sig, OneShotSigningKey::<A, 256>::sign(&sk, msg, (), &mut direct).unwrap());
    pk.verify(msg, (), &sig).unwrap();

    let (mut out, mut direct_out) = ([0xffu8; 256], [0u8; 256]);
    assert_eq!(rsa_pss_sign_out(&sk, msg, &mut facade, &mut out).unwrap(), 256);
    OneShotSigningKey::<A, 256>::sign_out(&sk, msg, (), &mut direct, &mut direct_out).unwrap();
    assert_eq!(out, direct_out);
    pk.verify(msg, (), &out).unwrap();

    let mut signer = rsa_pss_create_signer::<A, 256>(&sk, &mut facade).unwrap();
    signer.do_update(&msg[..5]);
    signer.do_update(&msg[5..]);
    let streamed: [u8; 256] = signer.do_final().unwrap();
    assert_eq!(streamed, OneShotSigningKey::<A, 256>::sign(&sk, msg, (), &mut direct).unwrap());
    pk.verify(msg, (), &streamed).unwrap();
    // The salt is drawn afresh each time, so the three signatures differ.
    assert_ne!(sig, out);
    assert_ne!(out, streamed);
}

#[test]
fn rsa_pss_wrappers_match_bouncycastle_modexp() {
    rsa_pss_same_as_direct::<RSA2048_PSS_SHA256>();
    rsa_pss_same_as_direct::<RSA2048_PSS_SHA512>();
    rsa_pss_same_as_direct::<RSA2048_PSS_SHAKE128>();
    rsa_pss_same_as_direct::<RSASSA_PSS<RSA2048, SHA3_256>>();
}

/// The keys the facade names sign RSASSA-PKCS1-v1_5 and verify it with their own methods.
#[test]
fn rsa_pkcs1_v1_5_signs_through_the_named_keys() {
    let sk = rsa_2048_key::<RSA2048_PKCS1_v1_5_SHA256>();
    let sig: [u8; 256] = sk.sign_deterministic(b"m", ()).unwrap();
    let pk = ApprovedRSAPublicKey::from_public_key(sk.pub_key().unwrap(), &mut drbg_sha256(23));
    pk.unwrap().verify(b"m", (), &sig).unwrap();
}

/// A received signature public key is validated where it is made: a sound one by each
/// constructor, drawing what `bouncycastle-modexp`'s validation does, and it then verifies,
/// one-shot and streaming, as the key it holds.
#[test]
fn a_validated_rsa_public_key_verifies() {
    type Approved = ApprovedRSAPublicKey<RSA2048_PSS_SHA256>;
    let sk = rsa_2048_key::<RSA2048_PSS_SHA256>();
    let pk = sk.pub_key().unwrap();
    let sig: [u8; 256] = rsa_pss_sign(&sk, b"m", &mut drbg_sha256(24)).unwrap();
    let be = |limbs: &[u64]| limbs.iter().rev().flat_map(|l| l.to_be_bytes()).collect::<Vec<_>>();
    let (n, e) = (be(pk.n()), pk.e().to_be_bytes());
    type Plain = RSAPublicKey<RSA2048_PSS_SHA256>;
    let constructors: [fn(&Plain, &[u8], &[u8], &mut HashDRBG_SHA256) -> _; 3] = [
        |pk, _, _, drbg| Approved::new(pk.n(), pk.e(), drbg),
        |_, n, e, drbg| Approved::from_be(n, e, drbg),
        |pk, _, _, drbg| Approved::from_public_key(pk.clone(), drbg),
    ];
    for construct in constructors {
        let (mut facade, mut direct) = (drbg_sha256(25), drbg_sha256(25));
        let validated = construct(&pk, &n, &e, &mut facade).unwrap();
        assert_eq!(validated.as_public_key(), &pk);
        pk.validate(&mut direct).unwrap();
        assert_eq!(facade.next_int().unwrap(), direct.next_int().unwrap());
        assert_eq!(validated.clone(), validated);
        validated.verify(b"m", (), &sig).unwrap();
        assert_eq!(validated.verify(b"n", (), &sig), pk.verify(b"n", (), &sig));
        assert!(validated.verify(b"n", (), &sig).is_err());
        let mut verifier = validated.create_verifier(()).unwrap();
        verifier.do_update(b"m");
        verifier.do_verify_final(&sig).unwrap();
    }
}

/// Two approved public keys are equal as the keys they hold are, of either kind.
#[test]
fn approved_rsa_public_keys_over_different_keys_differ() {
    // The largest modulus with no prime factor below 1024.
    let mut n = [u64::MAX; 32];
    while RSAPublicKey::<RSA2048_PSS_SHA256>::new(&n, 65_537).is_err() {
        n[0] -= 2;
    }
    type Approved = ApprovedRSAPublicKey<RSA2048_PSS_SHA256>;
    let mut drbg = drbg_sha256(28);
    let a = Approved::new(&n, 65_537, &mut drbg).unwrap();
    let b = Approved::new(&n, 65_539, &mut drbg).unwrap();
    assert_eq!(a, a.clone());
    assert_ne!(a, b);
    type ApprovedKEM = ApprovedRSAKEMPublicKey<RSA2048>;
    let a = ApprovedKEM::new(&n, 65_537, &mut drbg).unwrap();
    let b = ApprovedKEM::new(&n, 65_539, &mut drbg).unwrap();
    assert_eq!(a, a.clone());
    assert_ne!(a, b);
}

/// A modulus that is not sound is refused at construction, by each constructor: the square of a
/// prime and a prime, each of which `RSAPublicKey::new` takes. So is a key that it does not.
#[test]
fn a_bogus_rsa_public_key_is_refused_at_construction() {
    type Approved = ApprovedRSAPublicKey<RSA2048_PKCS1_v1_5_SHA256>;
    let be = |limbs: &[u64]| limbs.iter().rev().flat_map(|l| l.to_be_bytes()).collect::<Vec<_>>();
    let p = bouncycastle_core::hex::decode(RSA_P).unwrap();
    let p = RSA2048::half_limbs_from_be_bytes(&p.try_into().unwrap());
    let prime = RSA2048::limbs_from_be_bytes(
        &bouncycastle_core::hex::decode(MODP_2048).unwrap().try_into().unwrap(),
    );
    for (n, reason) in [
        (
            RSA2048::modulus_from_primes(&p, &p),
            "the modulus is a power of a prime or is easily factored",
        ),
        (prime, "the modulus is a prime"),
    ] {
        let refused = Err(SignatureError::DecodingError(reason));
        let mut drbg = drbg_sha256(26);
        assert_eq!(Approved::new(&n, 65_537, &mut drbg), refused);
        assert_eq!(Approved::from_be(&be(&n), &[1, 0, 1], &mut drbg), refused);
        let plain = RSAPublicKey::new(&n, 65_537).unwrap();
        assert_eq!(Approved::from_public_key(plain, &mut drbg), refused);
    }

    // What the plain constructors refuse: a modulus with a small factor and an even modulus.
    let mut drbg = drbg_sha256(26);
    let small_factor = Err(SignatureError::DecodingError("the modulus has a small factor"));
    assert_eq!(Approved::new(&[u64::MAX; 32], 65_537, &mut drbg), small_factor);
    assert_eq!(Approved::from_be(&[0xFF; 256], &[1, 0, 1], &mut drbg), small_factor);
    let mut even = *rsa_2048_kem_key().pub_key().unwrap().n();
    even[0] &= !1;
    assert!(matches!(
        Approved::new(&even, 65_537, &mut drbg),
        Err(SignatureError::DecodingError(_))
    ));
    assert_eq!(drbg.next_int().unwrap(), drbg_sha256(26).next_int().unwrap());
}

/// The strength check still applies to the validation: a 128-bit DRBG is refused at 8192 bits,
/// and serves at 1024 and 1536 bits, where verification is legacy use and the key is validated
/// all the same.
#[test]
fn rsa_public_key_validation_asks_the_sizes_strength() {
    let n = bouncycastle_core::hex::decode(RSA_8192_N).unwrap();
    assert_eq!(
        ApprovedRSAPublicKey::<RSA8192_PSS_SHA512>::from_be(&n, &[1, 0, 1], &mut drbg_sha256(27))
            .err(),
        Some(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );

    // The largest modulus of each legacy size with no prime factor below 1024.
    let mut n = [u64::MAX; 16];
    while RSAPublicKey::<RSA1024_PKCS1_v1_5_SHA256>::new(&n, 65_537).is_err() {
        n[0] -= 2;
    }
    ApprovedRSAPublicKey::<RSA1024_PKCS1_v1_5_SHA256>::new(&n, 65_537, &mut drbg_sha256(27))
        .unwrap();
    assert_eq!(
        ApprovedRSAPublicKey::<RSA1024_PKCS1_v1_5_SHA256>::new(
            &[u64::MAX; 16],
            65_537,
            &mut drbg_sha256(27)
        )
        .err(),
        Some(SignatureError::DecodingError("the modulus has a small factor"))
    );
    let mut n = [u64::MAX; 24];
    while RSAPublicKey::<RSA1536_PKCS1_v1_5_SHA256>::new(&n, 65_537).is_err() {
        n[0] -= 2;
    }
    ApprovedRSAPublicKey::<RSA1536_PKCS1_v1_5_SHA256>::new(&n, 65_537, &mut drbg_sha256(27))
        .unwrap();
}

/// Approved verification at every size over the approved hashes, PSS at the sizes that sign, and
/// the public key of an approved key pair; a compile-time property.
#[test]
fn every_size_has_approved_rsa_verification() {
    fn approved<A: ApprovedRSAVerification>() {}
    macro_rules! pkcs1 {
        ($($size:ty),+) => {$(
            approved::<RSASSA_PKCS1_v1_5<$size, SHA224>>();
            approved::<RSASSA_PKCS1_v1_5<$size, SHA256>>();
            approved::<RSASSA_PKCS1_v1_5<$size, SHA512_256>>();
            approved::<RSASSA_PKCS1_v1_5<$size, SHA3_224>>();
            approved::<RSASSA_PKCS1_v1_5<$size, SHA3_512>>();
        )+};
    }
    pkcs1!(RSA1024, RSA1536, RSA2048, RSA3072, RSA4096, RSA8192);
    macro_rules! pss {
        ($($size:ty),+) => {$(
            approved::<RSASSA_PSS<$size, SHA256>>();
            approved::<RSASSA_PSS<$size, SHA3_512>>();
            approved::<RSASSA_PSS<$size, SHAKE128>>();
            approved::<RSASSA_PSS<$size, SHAKE256>>();
        )+};
    }
    pss!(RSA2048, RSA3072, RSA4096, RSA8192);
    fn pair<K: ApprovedRSAKey<ApprovedPublicKey = ApprovedRSAPublicKey<A>>, A>()
    where
        A: ApprovedRSAVerification,
    {
    }
    pair::<RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>, RSA2048_PKCS1_v1_5_SHA256>();
    pair::<RSAPrivateKey<RSA8192_PSS_SHA512>, RSA8192_PSS_SHA512>();
}

/// RSA key generation through the facade gives the pair `bouncycastle-modexp`'s gives from the same
/// DRBG state, and the pair signs under its algorithm.
#[test]
fn rsa_key_generation_matches_bouncycastle_modexp() {
    type Pkcs1Key = RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>;
    let (mut facade, mut direct) = (drbg_sha256(12), drbg_sha256(12));
    let (pk, sk) = Pkcs1Key::generate_approved(&mut facade).unwrap();
    let (direct_pk, direct_sk) = Pkcs1Key::generate(&mut direct).unwrap();
    // The public key comes back of the approved type, with nothing more drawn for it.
    assert_eq!(pk.as_public_key(), &direct_pk);
    assert_eq!(facade.next_int().unwrap(), direct.next_int().unwrap());
    assert_eq!(sk, direct_sk);
    let sig: [u8; 256] = sk.sign_deterministic(b"m", ()).unwrap();
    pk.verify(b"m", (), &sig).unwrap();
}

/// The strength check still applies: a 128-bit DRBG is refused at 8192 bits, before anything is
/// drawn. (At 2048 bits it is accepted: the test above.)
#[test]
fn rsa_key_generation_refuses_a_weaker_drbg() {
    let refused = |result: Option<SignatureError>| {
        assert_eq!(
            result,
            Some(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
        );
    };
    let mut d = drbg_sha256(13);
    refused(RSAPrivateKey::<RSA8192_PKCS1_v1_5_SHA512>::generate_approved(&mut d).err());
    refused(RSAPrivateKey::<RSA8192_PSS_SHA512>::generate_approved(&mut d).err());
}

fn rsa_2048_kem_key() -> RSA2048KEMPrivateKey {
    let [p, q] = [RSA_P, RSA_Q].map(|hex| bouncycastle_core::hex::decode(hex).unwrap());
    RSA2048KEMPrivateKey::from_be_primes(&p, &q, &[0x26, 0x04, 0x45]).unwrap()
}

/// The public key of [`rsa_2048_kem_key`] as the approved encapsulations take it, validated from a
/// DRBG of its own so that the caller's stay in step.
fn rsa_2048_validated_public_key() -> ApprovedRSAKEMPublicKey<RSA2048> {
    let pk = rsa_2048_kem_key().pub_key().unwrap();
    ApprovedRSAKEMPublicKey::from_public_key(pk, &mut drbg_sha256(20)).unwrap()
}

/// RSAES-OAEP under one pair of hashes through the facade against the same calls made directly on
/// `bouncycastle-modexp`, each side with its own identically seeded DRBG: the same ciphertexts and
/// keys, which the private key takes back out.
fn rsa_oaep_same_as_direct<H: ApprovedOAEPHash, M: ApprovedOAEPHash>() {
    let sk = rsa_2048_kem_key();
    let (validated, pk) = (rsa_2048_validated_public_key(), sk.pub_key().unwrap());
    let (mut facade, mut direct) = (drbg_sha256(14), drbg_sha256(14));
    let params = OAEPParams::<H, M>::new(b"approved-only facade");

    let (ct, key) = rsa_oaep_encaps(&validated, params, &mut facade).unwrap();
    let (direct_ct, direct_key) = pk.encaps(&mut direct, params).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(key.ref_to_bytes(), direct_key.ref_to_bytes());
    assert_eq!(sk.decaps(&ct, params).unwrap().ref_to_bytes(), key.ref_to_bytes());

    let (mut ct_out, mut key_out) = ([0xffu8; 256], KeyMaterial256::new());
    let written =
        rsa_oaep_encaps_out(&validated, params, &mut facade, &mut ct_out, &mut key_out).unwrap();
    assert_eq!(written, 256);
    let (direct_ct, direct_key) = pk.encaps(&mut direct, params).unwrap();
    assert_eq!(ct_out, direct_ct);
    assert_eq!(key_out.ref_to_bytes(), direct_key.ref_to_bytes());
    assert_ne!(ct, ct_out);

    let held = KeyMaterial::<16>::from_bytes(&[0xA5; 16]).unwrap();
    let ct = rsa_oaep_transport(&validated, params, &held, &mut facade).unwrap();
    assert_eq!(ct, pk.transport(&mut direct, params, &held).unwrap());
    assert_eq!(*sk.recover::<16>(&ct, params).unwrap(), [0xA5; 16]);
    let mut ct_out = [0xffu8; 256];
    let written =
        rsa_oaep_transport_out(&validated, params, &held, &mut facade, &mut ct_out).unwrap();
    assert_eq!(written, 256);
    assert_eq!(ct_out, pk.transport(&mut direct, params, &held).unwrap());
    assert_ne!(ct, ct_out);
}

#[test]
fn rsa_oaep_wrappers_match_bouncycastle_modexp() {
    rsa_oaep_same_as_direct::<SHA256, SHA256>();
    rsa_oaep_same_as_direct::<SHA512, SHA224>();
    rsa_oaep_same_as_direct::<SHA512_224, SHA512_256>();
    rsa_oaep_same_as_direct::<SHA384, SHA384>();
}

/// RSASVE under one kind of parameters through the facade against the same calls made directly on
/// `bouncycastle-modexp`, each side with its own identically seeded DRBG: the same ciphertexts and
/// secrets, which the private key recovers.
fn rsasve_same_as_direct<Params, const SS_LEN: usize>(params: Params)
where
    Params: Copy,
    RSA2048KEMPublicKey: EncapsulatingKey<Params, 256, SS_LEN, Algorithm: ApprovedRSASVE>,
    RSA2048KEMPrivateKey: DecapsulatingKey<Params, 256, SS_LEN>,
{
    let sk = rsa_2048_kem_key();
    let (validated, pk) = (rsa_2048_validated_public_key(), sk.pub_key().unwrap());
    let (mut facade, mut direct) = (drbg_sha256(18), drbg_sha256(18));

    let (ct, ss) = rsasve_encaps(&validated, params, &mut facade).unwrap();
    let (direct_ct, direct_ss) = pk.encaps(&mut direct, params).unwrap();
    assert_eq!(ct, direct_ct);
    assert_eq!(ss.ref_to_bytes(), direct_ss.ref_to_bytes());
    assert_eq!(sk.decaps(&ct, params).unwrap().ref_to_bytes(), ss.ref_to_bytes());

    let (mut ct_out, mut ss_out) = ([0xffu8; 256], KeyMaterial::<SS_LEN>::new());
    let written =
        rsasve_encaps_out(&validated, params, &mut facade, &mut ct_out, &mut ss_out).unwrap();
    assert_eq!(written, 256);
    let (direct_ct, direct_ss) = pk.encaps(&mut direct, params).unwrap();
    assert_eq!(ct_out, direct_ct);
    assert_eq!(ss_out.ref_to_bytes(), direct_ss.ref_to_bytes());
    assert_ne!(ct, ct_out);
}

#[test]
fn rsasve_wrappers_match_bouncycastle_modexp() {
    rsasve_same_as_direct(RawSharedSecret);
    let hkdf = HKDFDescription::<SHA256>::new();
    rsasve_same_as_direct(KDFParams::new(&hkdf, b"approved-only facade", KeyLen::<32>));
    let hkdf = HKDFDescription::<SHA512>::new();
    rsasve_same_as_direct(KDFParams::new(&hkdf, b"approved-only facade", KeyLen::<48>));
}

/// A sound RSA-8192 public key, validated with a 256-bit DRBG, once for the tests that use it.
fn rsa_8192_validated_public_key() -> ApprovedRSAKEMPublicKey<RSA8192> {
    static KEY: std::sync::OnceLock<ApprovedRSAKEMPublicKey<RSA8192>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let n = bouncycastle_core::hex::decode(RSA_8192_N).unwrap();
        ApprovedRSAKEMPublicKey::from_be(&n, &[1, 0, 1], &mut drbg_sha512(22)).unwrap()
    })
    .clone()
}

/// A 128-bit DRBG is refused at 8192 bits, raw and with HKDF.
#[test]
fn rsasve_refuses_a_weaker_drbg() {
    const WEAK: KEMError = KEMError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm);
    let mut d = drbg_sha256(19);
    let pk = rsa_8192_validated_public_key();
    assert_eq!(rsasve_encaps(&pk, RawSharedSecret, &mut d).err(), Some(WEAK));
    let hkdf = HKDFDescription::<SHA512>::new();
    let params = KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    assert_eq!(rsasve_encaps(&pk, params, &mut d).err(), Some(WEAK));
}

/// RSASVE at every signing size, raw and with each named HKDF; a compile-time property.
#[test]
fn every_signing_size_has_approved_rsasve() {
    fn algorithm<A: ApprovedRSASVE>() {}
    fn size<K: RSASigningSize>() {
        algorithm::<RSASVE<K>>();
        algorithm::<RSASVE_HKDF<K, SHA256>>();
        algorithm::<RSASVE_HKDF<K, SHA384>>();
        algorithm::<RSASVE_HKDF<K, SHA512>>();
    }
    size::<RSA2048>();
    size::<RSA3072>();
    size::<RSA4096>();
    size::<RSA8192>();
}

/// The strength checks still apply: a 128-bit DRBG is refused at 8192 bits, before anything is
/// drawn, by key generation, encapsulation and transport, and by the validation that makes the
/// public key they take.
#[test]
fn rsa_oaep_refuses_a_weaker_drbg() {
    const WEAK: RNGError = RNGError::SecurityStrengthInsufficientForAlgorithm;
    let mut d = drbg_sha256(15);
    assert_eq!(
        RSA8192KEMPrivateKey::generate_approved(&mut d).err(),
        Some(KEMError::RNGError(WEAK))
    );
    let pk = rsa_8192_validated_public_key();
    let params = OAEPParams::<SHA256>::new(b"");
    assert_eq!(rsa_oaep_encaps(&pk, params, &mut d).err(), Some(KEMError::RNGError(WEAK)));
    let key = KeyMaterial256::from_bytes(&[0xA5; 32]).unwrap();
    assert_eq!(
        rsa_oaep_transport(&pk, params, &key, &mut d).err(),
        Some(KeyTransportError::RNGError(WEAK))
    );
    assert_eq!(
        ApprovedRSAKEMPublicKey::from_public_key(pk.as_public_key().clone(), &mut d).err(),
        Some(KEMError::RNGError(WEAK))
    );
}

/// Generation gives the pair `bouncycastle-modexp`'s gives from the same DRBG state, and validates
/// it: the DRBG has moved on by exactly what a validation draws.
#[test]
fn rsa_kem_key_generation_validates_the_pair() {
    let (mut facade, mut direct) = (drbg_sha256(16), drbg_sha256(16));
    let (pk, sk) = RSA2048KEMPrivateKey::generate_approved(&mut facade).unwrap();
    let (direct_pk, direct_sk) = RSA2048KEMPrivateKey::generate(&mut direct).unwrap();
    assert!(*pk.as_public_key() == direct_pk && sk == direct_sk);
    let params = OAEPParams::<SHA256>::new(b"");
    direct_sk.validate(&mut direct).unwrap();
    // The public key comes back of the validated type, with nothing more drawn for it.
    let (ct, _) = rsa_oaep_encaps(&pk, params, &mut facade).unwrap();
    assert_eq!(ct, direct_pk.encaps(&mut direct, params).unwrap().0);
}

/// Validation of a key from elsewhere: a sound one passes, and one with a composite factor, which
/// its constructor takes, does not.
#[test]
fn rsa_kem_keys_are_validated() {
    let mut d = drbg_sha256(17);
    rsa_2048_kem_key().validate_approved(&mut d).unwrap();
    // The factor `q` of the key, less 2 until `e` has an inverse: odd, of full length, not prime.
    let [p, mut q] = [RSA_P, RSA_Q].map(|hex| bouncycastle_core::hex::decode(hex).unwrap());
    let composite = loop {
        *q.last_mut().unwrap() -= 2;
        if let Ok(sk) = RSA2048KEMPrivateKey::from_be_primes(&p, &q, &[1, 0, 1]) {
            break sk;
        }
    };
    assert!(matches!(composite.validate_approved(&mut d), Err(KEMError::DecodingError(_))));
}

/// A received public key is validated where it is made: a sound one by each constructor, drawing
/// what `bouncycastle-modexp`'s validation does, and it then encapsulates.
#[test]
fn a_validated_rsa_kem_public_key_encapsulates() {
    let sk = rsa_2048_kem_key();
    let pk = sk.pub_key().unwrap();
    let be = |limbs: &[u64]| limbs.iter().rev().flat_map(|l| l.to_be_bytes()).collect::<Vec<_>>();
    let (n, e) = (be(pk.n()), pk.e().to_be_bytes());
    type Validated = ApprovedRSAKEMPublicKey<RSA2048>;
    let constructors: [fn(&RSA2048KEMPublicKey, &[u8], &[u8], &mut HashDRBG_SHA256) -> _; 3] = [
        |pk, _, _, drbg| Validated::new(pk.n(), pk.e(), drbg),
        |_, n, e, drbg| Validated::from_be(n, e, drbg),
        |pk, _, _, drbg| Validated::from_public_key(pk.clone(), drbg),
    ];
    for construct in constructors {
        let (mut facade, mut direct) = (drbg_sha256(18), drbg_sha256(18));
        let validated = construct(&pk, &n, &e, &mut facade).unwrap();
        assert_eq!(validated.as_public_key(), &pk);
        pk.validate(&mut direct).unwrap();
        let params = OAEPParams::<SHA256>::new(b"");
        let (ct, key) = rsa_oaep_encaps(&validated, params, &mut facade).unwrap();
        assert_eq!(ct, pk.encaps(&mut direct, params).unwrap().0);
        assert_eq!(sk.decaps(&ct, params).unwrap().ref_to_bytes(), key.ref_to_bytes());
    }
}

/// A modulus that is not sound is refused at construction, by each constructor: the square of a
/// prime and a prime, each of which `RSAKEMPublicKey::new` takes. So is a key that it does not.
#[test]
fn a_bogus_rsa_kem_public_key_is_refused_at_construction() {
    type Validated = ApprovedRSAKEMPublicKey<RSA2048>;
    let be = |limbs: &[u64]| limbs.iter().rev().flat_map(|l| l.to_be_bytes()).collect::<Vec<_>>();
    let p = bouncycastle_core::hex::decode(RSA_P).unwrap();
    let p = RSA2048::half_limbs_from_be_bytes(&p.try_into().unwrap());
    let prime = RSA2048::limbs_from_be_bytes(
        &bouncycastle_core::hex::decode(MODP_2048).unwrap().try_into().unwrap(),
    );
    for (n, reason) in [
        (
            RSA2048::modulus_from_primes(&p, &p),
            "the modulus is a power of a prime or is easily factored",
        ),
        (prime, "the modulus is a prime"),
    ] {
        let refused = Err(KEMError::DecodingError(reason));
        let mut drbg = drbg_sha256(21);
        assert_eq!(Validated::new(&n, 65_537, &mut drbg), refused);
        assert_eq!(Validated::from_be(&be(&n), &[1, 0, 1], &mut drbg), refused);
        let plain = RSA2048KEMPublicKey::new(&n, 65_537).unwrap();
        assert_eq!(Validated::from_public_key(plain, &mut drbg), refused);
    }

    // What the plain constructors refuse: a modulus with a small factor, an exponent below 65537,
    // and an even modulus.
    let mut drbg = drbg_sha256(21);
    let small_factor = Err(KEMError::DecodingError("the modulus has a small factor"));
    assert_eq!(Validated::new(&[u64::MAX; 32], 65_537, &mut drbg), small_factor);
    assert_eq!(Validated::from_be(&[0xFF; 256], &[1, 0, 1], &mut drbg), small_factor);
    let n = *rsa_2048_kem_key().pub_key().unwrap().n();
    assert!(matches!(Validated::new(&n, 3, &mut drbg), Err(KEMError::DecodingError(_))));
    let mut even = n;
    even[0] &= !1;
    assert!(matches!(Validated::new(&even, 65_537, &mut drbg), Err(KEMError::DecodingError(_))));
    assert!(matches!(
        Validated::from_be(&be(&even), &[1, 0, 1], &mut drbg),
        Err(KEMError::DecodingError(_))
    ));
}

/// The key-establishment keys of every signing size, and every SHA-2 hash; a compile-time property.
#[test]
fn every_signing_size_has_approved_rsa_oaep() {
    fn key<K: ApprovedRSAKEMKey>() {}
    key::<RSA2048KEMPrivateKey>();
    key::<RSA3072KEMPrivateKey>();
    key::<RSA4096KEMPrivateKey>();
    key::<RSA8192KEMPrivateKey>();
    fn validated<K: ApprovedRSAKEMKey<ApprovedPublicKey = ApprovedRSAKEMPublicKey<S>>, S>()
    where
        S: RSASigningSize,
    {
    }
    validated::<RSA2048KEMPrivateKey, RSA2048>();
    validated::<RSA3072KEMPrivateKey, RSA3072>();
    validated::<RSA4096KEMPrivateKey, RSA4096>();
    validated::<RSA8192KEMPrivateKey, RSA8192>();
    fn hash<H: ApprovedOAEPHash>() {}
    hash::<SHA224>();
    hash::<SHA256>();
    hash::<SHA384>();
    hash::<SHA512>();
    hash::<SHA512_224>();
    hash::<SHA512_256>();
}

/// Every size that signs generates keys for both schemes over the approved hashes; a compile-time
/// property.
#[test]
fn every_signing_size_has_approved_rsa_keys() {
    fn approved<K: ApprovedRSAKey>() {}
    macro_rules! both_schemes {
        ($($size:ty),+) => {$(
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA224>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA256>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA384>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA512>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA512_224>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA512_256>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA3_224>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA3_256>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA3_384>>>();
            approved::<RSAPrivateKey<RSASSA_PKCS1_v1_5<$size, SHA3_512>>>();
            approved::<RSAPrivateKey<RSASSA_PSS<$size, SHA256>>>();
            approved::<RSAPrivateKey<RSASSA_PSS<$size, SHA3_512>>>();
            approved::<RSAPrivateKey<RSASSA_PSS<$size, SHAKE256>>>();
        )+};
    }
    both_schemes!(RSA2048, RSA3072, RSA4096, RSA8192);
}

/// Every size that signs has RSASSA-PSS over every approved hash; a compile-time property.
#[test]
fn every_signing_size_is_an_approved_rsa_pss() {
    fn approved<A: ApprovedRSAPSS>() {}
    macro_rules! every_hash {
        ($($size:ty),+) => {$(
            approved::<RSASSA_PSS<$size, SHA224>>();
            approved::<RSASSA_PSS<$size, SHA256>>();
            approved::<RSASSA_PSS<$size, SHA384>>();
            approved::<RSASSA_PSS<$size, SHA512>>();
            approved::<RSASSA_PSS<$size, SHA512_224>>();
            approved::<RSASSA_PSS<$size, SHA512_256>>();
            approved::<RSASSA_PSS<$size, SHA3_224>>();
            approved::<RSASSA_PSS<$size, SHA3_256>>();
            approved::<RSASSA_PSS<$size, SHA3_384>>();
            approved::<RSASSA_PSS<$size, SHA3_512>>();
            approved::<RSASSA_PSS<$size, SHAKE128>>();
            approved::<RSASSA_PSS<$size, SHAKE256>>();
        )+};
    }
    every_hash!(RSA2048, RSA3072, RSA4096, RSA8192);
}

/// The RSA names are `bouncycastle-modexp`'s algorithms, each of the size and the hash it says.
#[test]
fn the_rsa_aliases_are_bouncycastle_modexps() {
    macro_rules! same {
        ($($alias:ty = $alg:ty;)+) => {$(
            assert_eq!(TypeId::of::<$alias>(), TypeId::of::<$alg>());
        )+};
    }
    same! {
        RSA1024_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA1024, SHA256>;
        RSA1024_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA1024, SHA384>;
        RSA1536_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA1536, SHA256>;
        RSA1536_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA1536, SHA384>;
        RSA1536_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA1536, SHA512>;
        RSA2048_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA2048, SHA256>;
        RSA2048_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA2048, SHA384>;
        RSA2048_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA2048, SHA512>;
        RSA2048_PSS_SHA256 = RSASSA_PSS<RSA2048, SHA256>;
        RSA2048_PSS_SHA384 = RSASSA_PSS<RSA2048, SHA384>;
        RSA2048_PSS_SHA512 = RSASSA_PSS<RSA2048, SHA512>;
        RSA2048_PSS_SHAKE128 = RSASSA_PSS<RSA2048, SHAKE128>;
        RSA3072_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA3072, SHA256>;
        RSA3072_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA3072, SHA384>;
        RSA3072_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA3072, SHA512>;
        RSA3072_PSS_SHA256 = RSASSA_PSS<RSA3072, SHA256>;
        RSA3072_PSS_SHA384 = RSASSA_PSS<RSA3072, SHA384>;
        RSA3072_PSS_SHA512 = RSASSA_PSS<RSA3072, SHA512>;
        RSA3072_PSS_SHAKE128 = RSASSA_PSS<RSA3072, SHAKE128>;
        RSA4096_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA4096, SHA256>;
        RSA4096_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA4096, SHA384>;
        RSA4096_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA4096, SHA512>;
        RSA4096_PSS_SHA256 = RSASSA_PSS<RSA4096, SHA256>;
        RSA4096_PSS_SHA384 = RSASSA_PSS<RSA4096, SHA384>;
        RSA4096_PSS_SHA512 = RSASSA_PSS<RSA4096, SHA512>;
        RSA4096_PSS_SHAKE256 = RSASSA_PSS<RSA4096, SHAKE256>;
        RSA8192_PKCS1_v1_5_SHA256 = RSASSA_PKCS1_v1_5<RSA8192, SHA256>;
        RSA8192_PKCS1_v1_5_SHA384 = RSASSA_PKCS1_v1_5<RSA8192, SHA384>;
        RSA8192_PKCS1_v1_5_SHA512 = RSASSA_PKCS1_v1_5<RSA8192, SHA512>;
        RSA8192_PSS_SHA256 = RSASSA_PSS<RSA8192, SHA256>;
        RSA8192_PSS_SHA384 = RSASSA_PSS<RSA8192, SHA384>;
        RSA8192_PSS_SHA512 = RSASSA_PSS<RSA8192, SHA512>;
    }
}

#[test]
fn the_aliases_are_the_algorithm_crates_own() {
    use bouncycastle_digest::hmac::HMACKey;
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
    assert_eq!(TypeId::of::<Scrypt>(), TypeId::of::<bouncycastle_digest::scrypt::Scrypt>());
    assert_eq!(
        TypeId::of::<ScryptParams>(),
        TypeId::of::<bouncycastle_digest::scrypt::ScryptParams>()
    );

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

/// scrypt derives through the approved name: the PBKDF2 self-test has passed by then, the key is
/// typed as PBKDF2's is, and it is not what PBKDF2 with a count of 1 gives by itself. That scrypt's
/// own gate comes first is `bouncycastle-digest`'s module gate tests'.
#[test]
fn scrypt_derives_through_the_approved_name() {
    use bouncycastle_core::fips::SelfTestStatus;
    use bouncycastle_digest::pbkdf2;

    let password =
        KeyMaterial256::from_bytes_as_type(b"a password for storage", KeyType::Unknown).unwrap();
    let salt = [0x5A; 16];
    let scrypt = Scrypt::new(ScryptParams::new(4, 1, 1).unwrap());
    let mut work = [0u8; 128 * (16 + 1 + 1)];
    assert_eq!(scrypt.params().work_len(), work.len());

    let mut key = KeyMaterial256::new();
    assert_eq!(
        scrypt.derive_key_with_memory_out(&password, &salt, 32, &mut work, &mut key),
        Ok(32)
    );
    assert_eq!(pbkdf2::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(key.key_type(), KeyType::Unknown);

    // Not PBKDF2 with a count of 1 alone: the memory-hard step is between its two.
    let mut plain = KeyMaterial256::new();
    let one = core::num::NonZeroU32::new(1).unwrap();
    assert_eq!(PBKDF2_HMAC_SHA256::derive_key_out(&password, &salt, one, 32, &mut plain), Ok(32));
    assert_ne!(key.ref_to_bytes(), plain.ref_to_bytes());
}
