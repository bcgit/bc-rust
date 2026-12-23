//! What the `module_gate_fips_*` binaries share: every service of this crate that has no
//! self-test of its own, run once end to end ([`make_every_service`],
//! [`assert_every_curve_multiplies`]), and the assertions about them in the FIPS 140-3 error
//! state: none is made ([`assert_no_service_is_made`]), a worker made before it has stopped
//! ([`assert_every_worker_stops`]), and so has a key ([`assert_every_made_key_has_stopped`]).
//!
//! The services: X25519 and X448 with their DHKEMs, Ed25519 and Ed448 with their prehash forms,
//! SM2 signatures and SM2 encryption, ECDSA over SM3 and RIPEMD-160, ECC CDH over secp256k1 and
//! the SM2 curve, and the key generation and scalar multiplications of `hazmat` and of `Curve`
//! on all eight curves.
//!
//! A refusal is asked for with arguments the function would refuse on their own account wherever
//! it has such an argument (an RNG below the algorithm's strength, a key never filled, a wrong
//! length, a context too long), so that a gate that is not the first thing the function does
//! shows as the argument's error. A panic is matched by its whole message, which names the
//! service that refused: a gate lower down (a hash's, a multiplier's) names another.
#![allow(dead_code)]

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{
    KEMError, KeyAgreementError, KeyDecodingError, PublicKeyEncryptionError, RNGError,
    SignatureError,
};
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::hazmat::{FixedSeedRNG, WithoutCollisionResistance};
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, SignatureFirstVerifyingKey, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{
    Algorithm, CollisionResistantHash, KEMDecapsulator, KEMEncapsulator, KeyAgreement,
    KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, SignatureFirstVerifier,
    SignatureSigner, SignatureVerifier,
};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::integrity;
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::curve::{Curve, JacobianPoint, PublicScalar, SecretScalar};
use bouncycastle_ec::dhkem::{AuthDecapsulatingKey, AuthEncapsulatingKey, DHKEM, DHKEMParams};
use bouncycastle_ec::eccdh::{ECCDH, ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::ecdsa::{ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_ec::sm2::encryption::{
    C1_LEN, C3_LEN, OVERHEAD_LEN, SM2EncryptionPrivateKey, SM2EncryptionPublicKey,
};
use bouncycastle_ec::sm2::{SM2, SM2PrivateKey, SM2PublicKey, SM2SignerId};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, CurveSM2, P256, P384, P521, Secp256K1};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};
use std::panic::{AssertUnwindSafe, catch_unwind};

const SIGNATURE: SignatureError = SignatureError::SelfTestNotPassed(SelfTestStatus::Failed);
const AGREEMENT: KeyAgreementError = KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed);
const KEM: KEMError = KEMError::SelfTestNotPassed(SelfTestStatus::Failed);
const ENCRYPTION: PublicKeyEncryptionError =
    PublicKeyEncryptionError::SelfTestNotPassed(SelfTestStatus::Failed);
const DRAW: RNGError = RNGError::SelfTestNotPassed(SelfTestStatus::Failed);

const MSG: &[u8] = b"the module-wide gate";
const CTX: &[u8] = b"a context";
const INFO: &[u8] = b"module gate tests";
/// Longer than an Ed25519ph or Ed448 context may be (RFC 8032: at most 255 octets).
const LONG_CTX: &[u8] = &[0x63; 256];
/// Longer than an SM2 signer's identifier may be: its length in bits is carried in 16 of them.
const LONG_ID: &[u8] = &[0x69; 8192];

/// Runs `f`, which must panic, and returns its panic message.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).err().expect("the call must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// The panic of `service` in the state the binary put the module in: the error state `AES`
/// entered, which is the failure the `module_gate_fips_*` binaries inject, or the failed
/// software integrity test of the integrity binary.
fn stopped(service: &str) -> String {
    match error_state() {
        Some(SelfTestedAlgorithm::SoftwareIntegrity) => {
            format!("{service} cannot be used: {}", integrity::FAILURE_HELP)
        }
        _ => format!(
            "{service} cannot be used: the module is in the FIPS 140-3 error state since the AES \
             self-test failed"
        ),
    }
}

fn counting_rng(strength: SecurityStrength) -> FixedSeedRNG<[u8; 256]> {
    let mut rng =
        FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| (i as u8).wrapping_mul(7) | 1));
    rng.set_security_strength(strength);
    rng
}

/// A deterministic RNG at 256 bits, which works whatever the module's state (a Hash_DRBG stops
/// in the error state when its own `fips` feature is on). Each call gives the same bytes.
pub fn rng() -> FixedSeedRNG<[u8; 256]> {
    counting_rng(SecurityStrength::_256bit)
}

/// An RNG below the strength every algorithm here asks for.
fn weak_rng() -> FixedSeedRNG<[u8; 256]> {
    counting_rng(SecurityStrength::_112bit)
}

/// The refusal of a decoding, which has no `SelfTestNotPassed` to carry.
pub fn assert_decoding_refused(e: Option<KeyDecodingError>) {
    let message = e.expect("the decoding is refused").0;
    assert!(message.starts_with("the FIPS 140-3 module is not operational"), "{message}");
}

fn assert_zeroized(bytes: &[u8]) {
    assert!(bytes.iter().all(|&b| b == 0));
}

/// The base point of `C` as a public key's encoding: the public key of `d = 1`, from arithmetic
/// that has no gate.
fn g_uncompressed<C: Curve>() -> C::PkUncompressed {
    let (x, y) = C::base_point().to_affine().unwrap();
    C::encode_uncompressed(&x, &y)
}

/// X25519 or X448: the function, the roles of its keys, and its DHKEM through the keys' roles,
/// through the generic [`DHKEM`] and through the group functions of [`DHKEMParams`].
macro_rules! xdh {
    ($name:ident, $module:ident, $alg:ident, $sk:ident, $pk:ident, $hash:ty, $service:literal) => {
        pub mod $name {
            use super::*;
            use bouncycastle_ec::$module::{
                DHKEM_SS_LEN, PK_LEN, SK_LEN, SS_LEN, $alg as Alg, $pk as Pk, $sk as Sk,
            };

            type Kem = DHKEM<Alg, PK_LEN, SK_LEN, SS_LEN, DHKEM_SS_LEN>;

            /// A key pair, its peer's public key, an encapsulation to it, and what `Debug`
            /// showed of the private key.
            pub struct Made {
                pk: Pk,
                sk: Sk,
                peer: Pk,
                enc: [u8; PK_LEN],
                debug: String,
            }

            fn seed() -> KeyMaterial<SK_LEN> {
                let bytes: [u8; SK_LEN] = core::array::from_fn(|i| (i as u8).wrapping_add(3));
                KeyMaterial::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
            }

            fn encoded(pk: &Pk) -> [u8; PK_LEN] {
                PublicKey::encode(pk)
            }

            fn secret() -> KeyMaterial<DHKEM_SS_LEN> {
                KeyMaterial::from_bytes(&[0xA5; DHKEM_SS_LEN]).unwrap()
            }

            /// `DHKEMParams::dh_into` into a buffer that starts non-zero: its result and the
            /// buffer afterwards.
            fn dh(sk: &Sk, pk: &Pk) -> (Result<(), KeyAgreementError>, [u8; SS_LEN]) {
                let mut out = Secret::<[u8; SS_LEN]>::new();
                *out = [0xA5; SS_LEN];
                let result =
                    <Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::dh_into(sk, pk, &mut out);
                (result, *out)
            }

            /// Every service, used: each must work, as this runs before any failure.
            pub fn make() -> Made {
                // The keys: generated, from a seed, into a held key, and their public keys.
                let (pk, sk) = Sk::generate(&mut rng()).unwrap();
                let mut held = Sk::zeroized();
                Sk::generate_out(&mut rng(), &mut held).unwrap();
                assert!(held == sk);
                let (peer, peer_sk) = Sk::from_seed(&seed()).unwrap();
                Sk::from_seed_out(&seed(), &mut held).unwrap();
                assert!(held == peer_sk);
                assert_eq!(encoded(&sk.pub_key().unwrap()), encoded(&pk));
                assert_eq!(
                    Sk::generate(&mut weak_rng()).err(),
                    Some(RNGError::SecurityStrengthInsufficientForAlgorithm.into())
                );

                // The function, raw and through HKDF, from both sides.
                let raw = sk.agree(&peer, RawSharedSecret).unwrap();
                let raw_peer = peer_sk.agree(&pk, RawSharedSecret).unwrap();
                assert_eq!(raw.ref_to_bytes(), raw_peer.ref_to_bytes());
                let hkdf = HKDFDescription::<$hash>::new();
                let derived = sk.agree(&peer, KDFParams::new(&hkdf, INFO, KeyLen::<32>)).unwrap();
                let derived_peer =
                    peer_sk.agree(&pk, KDFParams::new(&hkdf, INFO, KeyLen::<32>)).unwrap();
                assert_eq!(derived.ref_to_bytes(), derived_peer.ref_to_bytes());

                // The private key's encoding, both ways.
                let bytes: [u8; SK_LEN] = PrivateKey::encode(&sk);
                assert!(Sk::from_bytes(&bytes).unwrap() == sk);
                let mut held = Sk::zeroized();
                Sk::from_bytes_out(&bytes, &mut held).unwrap();
                assert!(held == sk);
                assert!(
                    <Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::private_key_from_bytes(&bytes)
                        .is_some()
                );
                let mut out = [0u8; SK_LEN];
                assert_eq!(PrivateKey::encode_out(&sk, &mut out), SK_LEN);
                assert_eq!(out, bytes);

                // The DHKEM through the keys' roles.
                let (mut enc, mut ss, mut ss_r) = ([0u8; PK_LEN], secret(), secret());
                let encapsulator =
                    EncapsulatingKey::<(), PK_LEN, DHKEM_SS_LEN>::create_encapsulator(&pk, ())
                        .unwrap();
                encapsulator.encaps_out(&mut rng(), &mut enc, &mut ss).unwrap();
                let decapsulator =
                    DecapsulatingKey::<(), PK_LEN, DHKEM_SS_LEN>::create_decapsulator(&sk, ())
                        .unwrap();
                decapsulator.decaps_out(&enc, &mut ss_r).unwrap();
                assert_eq!(ss.ref_to_bytes(), ss_r.ref_to_bytes());
                let base_enc = enc;
                pk.auth_encaps_out(&mut rng(), &peer_sk, &mut enc, &mut ss).unwrap();
                sk.auth_decaps_out(&enc, &peer, &mut ss_r).unwrap();
                assert_eq!(ss.ref_to_bytes(), ss_r.ref_to_bytes());

                // The generic DHKEM over the group.
                Kem::encap_rng_out(&pk, &mut rng(), &mut enc, &mut ss).unwrap();
                Kem::decap_out(&enc, &sk, &mut ss_r).unwrap();
                assert_eq!(ss.ref_to_bytes(), ss_r.ref_to_bytes());
                Kem::decap_with_pk_out(&enc, &sk, &pk, &mut ss_r).unwrap();
                assert_eq!(ss.ref_to_bytes(), ss_r.ref_to_bytes());
                Kem::auth_encap_rng_out(&pk, &peer_sk, &mut rng(), &mut enc, &mut ss).unwrap();
                Kem::auth_decap_out(&enc, &sk, &peer, &mut ss_r).unwrap();
                assert_eq!(ss.ref_to_bytes(), ss_r.ref_to_bytes());
                Kem::auth_decap_with_pk_out(&enc, &sk, &pk, &peer, &mut ss_r).unwrap();
                assert_eq!(ss.ref_to_bytes(), ss_r.ref_to_bytes());
                let (derived_pk, derived_sk) = Kem::derive_key_pair(&seed()).unwrap();
                assert_eq!(encoded(&derived_sk.pub_key().unwrap()), encoded(&derived_pk));

                // The group functions the DHKEM is built on.
                assert_eq!(
                    encoded(&<Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::pk(&sk)),
                    encoded(&pk)
                );
                let (result, z) = dh(&sk, &peer);
                assert_eq!(result, Ok(()));
                assert_eq!(z.as_slice(), raw.ref_to_bytes());
                let drawn = <Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::with_generated_key_pair(
                    &mut rng(),
                    |pk, _| encoded(pk),
                );
                assert_eq!(drawn, Ok(encoded(&pk)));

                let debug = format!("{sk:?}");
                Made { pk, sk, peer, enc: base_enc, debug }
            }

            /// No service is made or run: each refuses with `SelfTestNotPassed`, ahead of the
            /// error its arguments would otherwise get, or panics naming the algorithm. A
            /// private key is not decoded either, which is a scalar multiplication.
            pub fn assert_nothing_is_made() {
                // Decoding a public key has no gate, and neither has `Debug`.
                let pk = Pk::from_bytes(&[0x42; PK_LEN]).unwrap();
                assert_eq!(encoded(&pk), [0x42; PK_LEN]);
                let empty = Sk::zeroized();
                assert!(format!("{empty:?}").ends_with("(no key)"));
                let unfilled = KeyMaterial::<SK_LEN>::new();

                // The keys.
                assert_eq!(Sk::generate(&mut weak_rng()).err(), Some(AGREEMENT));
                let mut held = Sk::zeroized();
                assert_eq!(Sk::generate_out(&mut weak_rng(), &mut held), Err(AGREEMENT));
                assert!(held == empty);
                assert_eq!(Sk::from_seed(&unfilled).err(), Some(AGREEMENT));
                assert_eq!(Sk::from_seed_out(&unfilled, &mut held), Err(AGREEMENT));
                assert!(held == empty);
                assert_decoding_refused(Sk::from_bytes(&[0x42; SK_LEN]).err());
                assert_decoding_refused(Sk::from_bytes(&[0x42; 5]).err());
                assert_decoding_refused(Sk::from_bytes_out(&[0x42; 5], &mut held).err());
                assert_decoding_refused(Sk::from_bytes_out(&[0x42; SK_LEN], &mut held).err());
                assert!(held == empty);
                assert!(
                    <Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::private_key_from_bytes(
                        &[0x42; SK_LEN]
                    )
                    .is_none()
                );
                assert_eq!(empty.pub_key().err(), Some(AGREEMENT));

                // The function.
                assert_eq!(
                    AgreementKey::<RawSharedSecret, SS_LEN>::create_agreement(
                        &empty, RawSharedSecret
                    )
                    .err(),
                    Some(AGREEMENT)
                );
                let hkdf = HKDFDescription::<$hash>::new();
                assert_eq!(
                    AgreementKey::<_, 32>::create_agreement(
                        &empty,
                        KDFParams::new(&hkdf, INFO, KeyLen::<32>)
                    )
                    .err(),
                    Some(AGREEMENT)
                );
                let mut ss = KeyMaterial::<SS_LEN>::from_bytes(&[0xA5; SS_LEN]).unwrap();
                assert_eq!(empty.agree_out(&pk, RawSharedSecret, &mut ss), Err(AGREEMENT));

                // The DHKEM through the keys' roles.
                let (mut enc, mut ss) = ([0xA5u8; PK_LEN], secret());
                assert_eq!(
                    EncapsulatingKey::<(), PK_LEN, DHKEM_SS_LEN>::create_encapsulator(&pk, ())
                        .err(),
                    Some(KEM)
                );
                assert_eq!(
                    DecapsulatingKey::<(), PK_LEN, DHKEM_SS_LEN>::create_decapsulator(&empty, ())
                        .err(),
                    Some(KEM)
                );
                assert_eq!(
                    pk.auth_encaps_out(&mut weak_rng(), &empty, &mut enc, &mut ss),
                    Err(KEM)
                );
                assert_zeroized(&enc);
                assert_eq!(ss.key_len(), 0);
                let mut ss = secret();
                assert_eq!(empty.auth_decaps_out(&enc, &pk, &mut ss), Err(KEM));
                assert_eq!(ss.key_len(), 0);

                // The generic DHKEM over the group.
                let (mut enc, mut ss) = ([0xA5u8; PK_LEN], secret());
                assert_eq!(Kem::encap_rng_out(&pk, &mut weak_rng(), &mut enc, &mut ss), Err(KEM));
                assert_zeroized(&enc);
                assert_eq!(ss.key_len(), 0);
                let (mut enc, mut ss) = ([0xA5u8; PK_LEN], secret());
                assert_eq!(
                    Kem::auth_encap_rng_out(&pk, &empty, &mut weak_rng(), &mut enc, &mut ss),
                    Err(KEM)
                );
                assert_zeroized(&enc);
                assert_eq!(ss.key_len(), 0);
                let mut ss = secret();
                assert_eq!(Kem::decap_out(&enc, &empty, &mut ss), Err(KEM));
                assert_eq!(ss.key_len(), 0);
                let mut ss = secret();
                assert_eq!(Kem::decap_with_pk_out(&enc, &empty, &pk, &mut ss), Err(KEM));
                assert_eq!(ss.key_len(), 0);
                let mut ss = secret();
                assert_eq!(Kem::auth_decap_out(&enc, &empty, &pk, &mut ss), Err(KEM));
                assert_eq!(ss.key_len(), 0);
                let mut ss = secret();
                assert_eq!(Kem::auth_decap_with_pk_out(&enc, &empty, &pk, &pk, &mut ss), Err(KEM));
                assert_eq!(ss.key_len(), 0);
                assert_eq!(Kem::derive_key_pair(&unfilled).err(), Some(KEM));

                // The group functions: `pk` has no `Result` to refuse through.
                assert_eq!(
                    panic_message(|| <Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::pk(&empty)),
                    stopped($service)
                );
                assert_eq!(dh(&empty, &pk), (Err(AGREEMENT), [0u8; SS_LEN]));
                assert_eq!(
                    <Alg as DHKEMParams<PK_LEN, SK_LEN, SS_LEN>>::with_generated_key_pair(
                        &mut weak_rng(),
                        |_, _| ()
                    ),
                    Err(KEM)
                );
            }

            /// Makes the workers, has `enter` put the module in the error state, and checks
            /// that each has stopped: an agreement by panicking, with the buffer zeroized, and
            /// a KEM worker through its `Result`.
            pub fn assert_workers_stop(made: &Made, enter: impl FnOnce()) {
                let raw = AgreementKey::<RawSharedSecret, SS_LEN>::create_agreement(
                    &made.sk, RawSharedSecret,
                )
                .unwrap();
                let hkdf = HKDFDescription::<$hash>::new();
                let with_kdf = AgreementKey::<_, 32>::create_agreement(
                    &made.sk,
                    KDFParams::new(&hkdf, INFO, KeyLen::<32>),
                )
                .unwrap();
                let encapsulator =
                    EncapsulatingKey::<(), PK_LEN, DHKEM_SS_LEN>::create_encapsulator(&made.pk, ())
                        .unwrap();
                let decapsulator =
                    DecapsulatingKey::<(), PK_LEN, DHKEM_SS_LEN>::create_decapsulator(&made.sk, ())
                        .unwrap();

                enter();

                let mut ss = KeyMaterial::<SS_LEN>::from_bytes(&[0xA5; SS_LEN]).unwrap();
                assert_eq!(panic_message(|| raw.agree_out(&made.peer, &mut ss)), stopped($service));
                assert_eq!(ss.key_len(), 0);
                let mut ss = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
                assert_eq!(
                    panic_message(|| with_kdf.agree_out(&made.peer, &mut ss)),
                    stopped($service)
                );
                assert_eq!(ss.key_len(), 0);
                let (mut enc, mut ss) = ([0xA5u8; PK_LEN], secret());
                assert_eq!(encapsulator.encaps_out(&mut weak_rng(), &mut enc, &mut ss), Err(KEM));
                assert_zeroized(&enc);
                assert_eq!(ss.key_len(), 0);
                let mut ss = secret();
                assert_eq!(decapsulator.decaps_out(&made.enc, &mut ss), Err(KEM));
                assert_eq!(ss.key_len(), 0);
            }

            /// A key made before the error state gives nothing more: no public key, and no
            /// encoding, the buffer of `encode_out` left zeroized. `Debug` shows what it did.
            /// A copy of it is zeroized by what refuses to fill it.
            pub fn assert_made_keys_have_stopped(made: &Made) {
                let empty = Sk::zeroized();
                let mut held = made.sk.clone();
                assert_eq!(Sk::generate_out(&mut weak_rng(), &mut held), Err(AGREEMENT));
                assert!(held == empty);
                let mut held = made.sk.clone();
                assert_eq!(
                    Sk::from_seed_out(&KeyMaterial::<SK_LEN>::new(), &mut held),
                    Err(AGREEMENT)
                );
                assert!(held == empty);
                let mut held = made.sk.clone();
                assert_decoding_refused(Sk::from_bytes_out(&[0x42; SK_LEN], &mut held).err());
                assert!(held == empty);
                assert_eq!(format!("{:?}", made.sk), made.debug);
                assert_eq!(made.sk.pub_key().err(), Some(AGREEMENT));
                assert_eq!(panic_message(|| PrivateKey::encode(&made.sk)), stopped($service));
                let mut out = [0xA5u8; SK_LEN];
                assert_eq!(
                    panic_message(|| PrivateKey::encode_out(&made.sk, &mut out)),
                    stopped($service)
                );
                assert_zeroized(&out);
                // A public key is still written out and read back.
                let bytes = encoded(&made.pk);
                assert_eq!(encoded(&Pk::from_bytes(&bytes).unwrap()), bytes);
            }
        }
    };
}

xdh!(x25519, x25519, X25519, X25519PrivateKey, X25519PublicKey, SHA256, "X25519");
xdh!(x448, x448, X448, X448PrivateKey, X448PublicKey, SHA512, "X448");

/// Ed25519 or Ed448, and its prehash form through the keys' views. `$ctx` is the context of the
/// pure form: `()` for Ed25519, which has none.
macro_rules! eddsa {
    (
        $name:ident,
        $alg:ident,
        $sk:ident,
        $pk:ident,
        $ctx:expr,
        $service:literal,
        $service_ph:literal,
        $rfc8032_pk:literal
    ) => {
        pub mod $name {
            use super::*;
            use bouncycastle_ec::$name::{
                PK_LEN, SIG_LEN, SK_LEN, keypair_consistency_check, $alg as Alg, $pk as Pk,
                $sk as Sk,
            };

            /// The public key of the first vector of RFC 8032 (Section 7.1 or 7.4), copied by
            /// script from this crate's RFC 8032 tests: a public key that can be decoded where
            /// none can be derived.
            const RFC8032_PK: &str = $rfc8032_pk;

            /// A key pair, a signature of each form by it, and what `Debug` showed of the
            /// private key.
            pub struct Made {
                pk: Pk,
                sk: Sk,
                sig: [u8; SIG_LEN],
                ph_sig: [u8; SIG_LEN],
                debug: String,
            }

            fn rfc8032_pk() -> Pk {
                Pk::from_bytes(&bouncycastle_core::hex::decode(RFC8032_PK).unwrap()).unwrap()
            }

            /// Every service, used: each must work, as this runs before any failure.
            pub fn make() -> Made {
                // The keys: generated, into a held key, encoded and decoded.
                let (pk, sk) = Sk::generate(&mut rng()).unwrap();
                let mut held = Sk::zeroized();
                Sk::generate_out(&mut rng(), &mut held).unwrap();
                assert!(held == sk);
                assert!(sk.pub_key().unwrap() == pk);
                assert_eq!(keypair_consistency_check(&pk, &sk), Ok(()));
                let bytes: [u8; SK_LEN] = PrivateKey::encode(&sk);
                assert!(Sk::from_bytes(&bytes).unwrap() == sk);
                let mut out = [0u8; SK_LEN];
                assert_eq!(PrivateKey::encode_out(&sk, &mut out), SK_LEN);
                assert_eq!(out, bytes);
                Sk::from_bytes_out(&bytes, &mut held).unwrap();
                assert!(held == sk);
                assert_eq!(
                    Sk::generate(&mut weak_rng()).err(),
                    Some(RNGError::SecurityStrengthInsufficientForAlgorithm.into())
                );
                let encoded: [u8; PK_LEN] = PublicKey::encode(&pk);
                assert!(Pk::from_bytes(&encoded).unwrap() == pk);

                // The pure form: the one-shots, and the verifier the signature is given to.
                let sig = DeterministicOneShotSigningKey::<Alg, SIG_LEN>::sign_deterministic(
                    &sk, MSG, $ctx,
                )
                .unwrap();
                assert_eq!(
                    OneShotVerifyingKey::<Alg, SIG_LEN>::verify(&pk, MSG, $ctx, &sig),
                    Ok(())
                );
                let mut verifier = SignatureFirstVerifyingKey::<Alg, SIG_LEN>::create_verifier_for(
                    &pk, &sig, $ctx,
                )
                .unwrap();
                verifier.do_update(MSG);
                assert_eq!(verifier.do_verify_final(), Ok(()));

                // The prehash form: the workers and the one-shots over them.
                let (ph_sk, ph_pk) = (sk.as_prehash(), pk.as_prehash());
                let mut signer = ph_sk.create_signer_deterministic(CTX).unwrap();
                signer.do_update(MSG);
                let ph_sig = signer.do_final().unwrap();
                let mut verifier = ph_pk.create_verifier(CTX).unwrap();
                verifier.do_update(MSG);
                assert_eq!(verifier.do_verify_final(&ph_sig), Ok(()));
                assert_eq!(ph_sk.sign_deterministic(MSG, CTX), Ok(ph_sig));
                assert_eq!(ph_pk.verify(MSG, CTX, &ph_sig), Ok(()));
                assert!(matches!(
                    ph_pk.create_verifier(LONG_CTX).err(),
                    Some(SignatureError::LengthError(_))
                ));

                let debug = format!("{sk:?}");
                Made { pk, sk, sig, ph_sig, debug }
            }

            /// No service is made or run: each refuses with `SelfTestNotPassed`, ahead of the
            /// error its arguments would otherwise get. A private key is not decoded either,
            /// which is its hash and a scalar multiplication.
            pub fn assert_nothing_is_made() {
                // A public key is decoded and encoded, and `Debug` has no gate.
                let pk = rfc8032_pk();
                let encoded: [u8; PK_LEN] = PublicKey::encode(&pk);
                assert_eq!(encoded.as_slice(), bouncycastle_core::hex::decode(RFC8032_PK).unwrap());
                let empty = Sk::zeroized();
                assert!(format!("{empty:?}").ends_with("(no key)"));

                // The keys.
                assert_eq!(Sk::generate(&mut weak_rng()).err(), Some(SIGNATURE));
                let mut held = Sk::zeroized();
                assert_eq!(Sk::generate_out(&mut weak_rng(), &mut held), Err(SIGNATURE));
                assert!(held == empty);
                assert_decoding_refused(Sk::from_bytes(&[0x42; SK_LEN]).err());
                assert_decoding_refused(Sk::from_bytes(&[0x42; 5]).err());
                assert_decoding_refused(Sk::from_bytes_out(&[0x42; 5], &mut held).err());
                assert_decoding_refused(Sk::from_bytes_out(&[0x42; SK_LEN], &mut held).err());
                assert!(held == empty);
                assert_eq!(empty.pub_key().err(), Some(SIGNATURE));
                assert_eq!(keypair_consistency_check(&rfc8032_pk(), &empty), Err(SIGNATURE));

                // The pure form.
                assert_eq!(
                    DeterministicOneShotSigningKey::<Alg, SIG_LEN>::sign_deterministic(
                        &empty, MSG, $ctx
                    ),
                    Err(SIGNATURE)
                );
                let mut out = [0xA5u8; SIG_LEN];
                assert_eq!(
                    DeterministicOneShotSigningKey::<Alg, SIG_LEN>::sign_deterministic_out(
                        &empty, MSG, $ctx, &mut out
                    ),
                    Err(SIGNATURE)
                );
                assert_zeroized(&out);
                assert_eq!(
                    OneShotVerifyingKey::<Alg, SIG_LEN>::verify(&pk, MSG, $ctx, &[0u8; 3]),
                    Err(SIGNATURE)
                );
                assert_eq!(
                    SignatureFirstVerifyingKey::<Alg, SIG_LEN>::create_verifier_for(
                        &pk, &[0u8; 3], $ctx
                    )
                    .err(),
                    Some(SIGNATURE)
                );

                // The prehash form.
                let (ph_sk, ph_pk) = (empty.as_prehash(), pk.as_prehash());
                assert_eq!(ph_sk.create_signer_deterministic(LONG_CTX).err(), Some(SIGNATURE));
                assert_eq!(ph_sk.sign_deterministic(MSG, LONG_CTX), Err(SIGNATURE));
                let mut out = [0xA5u8; SIG_LEN];
                assert_eq!(ph_sk.sign_deterministic_out(MSG, LONG_CTX, &mut out), Err(SIGNATURE));
                assert_zeroized(&out);
                assert_eq!(ph_pk.create_verifier(LONG_CTX).err(), Some(SIGNATURE));
                assert_eq!(ph_pk.verify(MSG, LONG_CTX, &[0u8; 3]), Err(SIGNATURE));
            }

            /// Makes the workers, has `enter` put the module in the error state, and checks
            /// that each has stopped, at an update and at its final, naming its algorithm.
            pub fn assert_workers_stop(made: &Made, enter: impl FnOnce()) {
                let verifier = || {
                    SignatureFirstVerifyingKey::<Alg, SIG_LEN>::create_verifier_for(
                        &made.pk, &made.sig, $ctx,
                    )
                    .unwrap()
                };
                let (mut verifier, verifier_at_final) = (verifier(), verifier());
                let (ph_sk, ph_pk) = (made.sk.as_prehash(), made.pk.as_prehash());
                let mut signer = ph_sk.create_signer_deterministic(CTX).unwrap();
                let signer_at_final = ph_sk.create_signer_deterministic(CTX).unwrap();
                let signer_at_final_out = ph_sk.create_signer_deterministic(CTX).unwrap();
                let mut ph_verifier = ph_pk.create_verifier(CTX).unwrap();
                let ph_verifier_at_final = ph_pk.create_verifier(CTX).unwrap();

                enter();

                assert_eq!(panic_message(|| verifier.do_update(MSG)), stopped($service));
                assert_eq!(
                    panic_message(|| verifier_at_final.do_verify_final()),
                    stopped($service)
                );
                assert_eq!(panic_message(|| signer.do_update(MSG)), stopped($service_ph));
                assert_eq!(panic_message(|| signer_at_final.do_final()), stopped($service_ph));
                let mut out = [0xA5u8; SIG_LEN];
                assert_eq!(
                    panic_message(|| signer_at_final_out.do_final_out(&mut out)),
                    stopped($service_ph)
                );
                assert_zeroized(&out);
                assert_eq!(panic_message(|| ph_verifier.do_update(MSG)), stopped($service_ph));
                assert_eq!(
                    panic_message(|| ph_verifier_at_final.do_verify_final(&made.ph_sig)),
                    stopped($service_ph)
                );
            }

            /// A key made before the error state gives nothing more: no public key, no
            /// signature, and no encoding, the buffer of `encode_out` left zeroized. `Debug`
            /// shows what it did.
            pub fn assert_made_keys_have_stopped(made: &Made) {
                assert_eq!(format!("{:?}", made.sk), made.debug);
                assert_eq!(made.sk.pub_key().err(), Some(SIGNATURE));
                assert_eq!(keypair_consistency_check(&made.pk, &made.sk), Err(SIGNATURE));
                assert_eq!(
                    DeterministicOneShotSigningKey::<Alg, SIG_LEN>::sign_deterministic(
                        &made.sk, MSG, $ctx
                    ),
                    Err(SIGNATURE)
                );
                assert_eq!(
                    OneShotVerifyingKey::<Alg, SIG_LEN>::verify(&made.pk, MSG, $ctx, &made.sig),
                    Err(SIGNATURE)
                );
                assert_eq!(made.sk.as_prehash().sign_deterministic(MSG, CTX), Err(SIGNATURE));
                assert_eq!(made.pk.as_prehash().verify(MSG, CTX, &made.ph_sig), Err(SIGNATURE));
                assert_eq!(panic_message(|| PrivateKey::encode(&made.sk)), stopped($service));
                let mut out = [0xA5u8; SK_LEN];
                assert_eq!(
                    panic_message(|| PrivateKey::encode_out(&made.sk, &mut out)),
                    stopped($service)
                );
                assert_zeroized(&out);
                // A public key is still written out and read back.
                let bytes: [u8; PK_LEN] = PublicKey::encode(&made.pk);
                assert!(Pk::from_bytes(&bytes).unwrap() == made.pk);
            }
        }
    };
}

eddsa!(
    ed25519,
    Ed25519,
    Ed25519PrivateKey,
    Ed25519PublicKey,
    (),
    "Ed25519",
    "Ed25519ph",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
);
eddsa!(
    ed448,
    Ed448,
    Ed448PrivateKey,
    Ed448PublicKey,
    CTX,
    "Ed448",
    "Ed448ph",
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
);

/// SM2 signatures and SM2 encryption.
pub mod sm2 {
    use super::*;

    const ID: SM2SignerId<'static> = SM2SignerId(b"1234567812345678");

    /// A key pair of each kind, a signature and a ciphertext of each order by them, and what
    /// `Debug` showed of the private keys.
    pub struct Made {
        pk: SM2PublicKey,
        sk: SM2PrivateKey,
        sig: [u8; 64],
        enc_pk: SM2EncryptionPublicKey,
        enc_sk: SM2EncryptionPrivateKey,
        ciphertext: Vec<u8>,
        ciphertext_c1c2c3: Vec<u8>,
        debug: [String; 2],
    }

    /// Every service, used: each must work, as this runs before any failure.
    pub fn make() -> Made {
        // The signature keys.
        let (pk, sk) = SM2PrivateKey::generate(&mut rng()).unwrap();
        let mut held = SM2PrivateKey::zeroized();
        SM2PrivateKey::generate_out(&mut rng(), &mut held).unwrap();
        assert!(held == sk);
        assert_eq!(sk.pub_key().unwrap().encode(), pk.encode());
        let bytes: [u8; 32] = PrivateKey::encode(&sk);
        assert!(SM2PrivateKey::from_bytes(&bytes).unwrap() == sk);
        let mut out = [0u8; 32];
        assert_eq!(PrivateKey::encode_out(&sk, &mut out), 32);
        assert_eq!(out, bytes);

        // Signing and verifying, by the workers and by the one-shots.
        let mut signer = sk.create_signer(ID, &mut rng()).unwrap();
        signer.do_update(MSG);
        let sig = signer.do_final().unwrap();
        let mut verifier = pk.create_verifier(ID).unwrap();
        verifier.do_update(MSG);
        assert_eq!(verifier.do_verify_final(&sig), Ok(()));
        assert_eq!(sk.sign(MSG, ID, &mut rng()), Ok(sig));
        assert_eq!(pk.verify(MSG, ID, &sig), Ok(()));
        assert!(pk.create_verifier(SM2SignerId(LONG_ID)).is_err());

        // The encryption keys.
        let (enc_pk, enc_sk) = SM2EncryptionPrivateKey::generate(&mut rng()).unwrap();
        let mut held = SM2EncryptionPrivateKey::zeroized();
        SM2EncryptionPrivateKey::generate_out(&mut rng(), &mut held).unwrap();
        assert!(held == enc_sk);
        assert_eq!(enc_sk.pub_key().unwrap().encode(), enc_pk.encode());
        let bytes: [u8; 32] = PrivateKey::encode(&enc_sk);
        assert!(SM2EncryptionPrivateKey::from_bytes(&bytes).unwrap() == enc_sk);
        assert_eq!(PrivateKey::encode_out(&enc_sk, &mut out), 32);
        assert_eq!(out, bytes);

        // Encryption and decryption: in place, and in each order into a buffer.
        let mut buf = MSG.to_vec();
        let (c1, len, c3) = enc_pk.encrypt_detached_inplace(&mut rng(), &mut buf).unwrap();
        assert_eq!(len, MSG.len());
        assert_ne!(buf, MSG);
        assert_eq!(enc_sk.decrypt_detached_inplace(&c1, &c3, &mut buf), Ok(MSG.len()));
        assert_eq!(buf, MSG);
        let mut ciphertext = vec![0u8; MSG.len() + OVERHEAD_LEN];
        let mut plaintext = vec![0u8; MSG.len()];
        assert_eq!(enc_pk.encrypt_out(&mut rng(), MSG, &mut ciphertext), Ok(ciphertext.len()));
        assert_eq!(enc_sk.decrypt_out(&ciphertext, &mut plaintext), Ok(MSG.len()));
        assert_eq!(plaintext, MSG);
        let mut ciphertext_c1c2c3 = vec![0u8; MSG.len() + OVERHEAD_LEN];
        assert_eq!(
            enc_pk.encrypt_c1c2c3_out(&mut rng(), MSG, &mut ciphertext_c1c2c3),
            Ok(ciphertext.len())
        );
        assert_eq!(enc_sk.decrypt_c1c2c3_out(&ciphertext_c1c2c3, &mut plaintext), Ok(MSG.len()));
        assert_eq!(plaintext, MSG);
        #[cfg(feature = "alloc")]
        {
            assert_eq!(enc_pk.encrypt(&mut rng(), MSG).as_ref(), Ok(&ciphertext));
            assert_eq!(&*enc_sk.decrypt(&ciphertext).unwrap(), MSG);
            assert_eq!(enc_pk.encrypt_c1c2c3(&mut rng(), MSG).as_ref(), Ok(&ciphertext_c1c2c3));
            assert_eq!(&*enc_sk.decrypt_c1c2c3(&ciphertext_c1c2c3).unwrap(), MSG);
        }

        let debug = [format!("{sk:?}"), format!("{enc_sk:?}")];
        Made { pk, sk, sig, enc_pk, enc_sk, ciphertext, ciphertext_c1c2c3, debug }
    }

    /// No service is made or run: each refuses with `SelfTestNotPassed`, ahead of the error its
    /// arguments would otherwise get.
    pub fn assert_nothing_is_made() {
        // Decoding a public key or a decryption key has no gate, and neither has `Debug`.
        let g = g_uncompressed::<CurveSM2>();
        let pk = SM2PublicKey::from_bytes(&g).unwrap();
        assert_eq!(pk.encode(), g);
        let empty = SM2PrivateKey::zeroized();
        assert_eq!(format!("{empty:?}"), "SM2PrivateKey(no key)");

        // The signature keys, signing and verifying. A signing key is not decoded, which is a
        // scalar multiplication.
        assert_eq!(SM2PrivateKey::generate(&mut weak_rng()).err(), Some(SIGNATURE));
        let mut held = SM2PrivateKey::zeroized();
        assert_eq!(SM2PrivateKey::generate_out(&mut weak_rng(), &mut held), Err(SIGNATURE));
        assert!(held == empty);
        assert_decoding_refused(SM2PrivateKey::from_bytes(&[0x11; 32]).err());
        assert_decoding_refused(SM2PrivateKey::from_bytes(&[0x11; 5]).err());
        assert_eq!(empty.pub_key().err(), Some(SIGNATURE));
        assert_eq!(
            empty.create_signer(SM2SignerId(LONG_ID), &mut weak_rng()).err(),
            Some(SIGNATURE)
        );
        assert_eq!(empty.sign(MSG, SM2SignerId(LONG_ID), &mut weak_rng()), Err(SIGNATURE));
        let mut out = [0xA5u8; 64];
        assert_eq!(
            empty.sign_out(MSG, SM2SignerId(LONG_ID), &mut weak_rng(), &mut out),
            Err(SIGNATURE)
        );
        assert_zeroized(&out);
        assert_eq!(pk.create_verifier(SM2SignerId(LONG_ID)).err(), Some(SIGNATURE));
        assert_eq!(pk.verify(MSG, SM2SignerId(LONG_ID), &[0u8; 3]), Err(SIGNATURE));

        // The encryption keys.
        let enc_pk = SM2EncryptionPublicKey::from_bytes(&g).unwrap();
        assert_eq!(enc_pk.encode(), g);
        let empty = SM2EncryptionPrivateKey::zeroized();
        assert_eq!(format!("{empty:?}"), "SM2EncryptionPrivateKey(no key)");
        assert_eq!(SM2EncryptionPrivateKey::generate(&mut weak_rng()).err(), Some(ENCRYPTION));
        let mut held = SM2EncryptionPrivateKey::from_bytes(&[0x11; 32]).unwrap();
        assert_eq!(
            SM2EncryptionPrivateKey::generate_out(&mut weak_rng(), &mut held),
            Err(ENCRYPTION)
        );
        assert!(held == empty);
        assert_eq!(empty.pub_key().err(), Some(ENCRYPTION));

        // Encryption, of an empty message, which is refused, into a buffer too short for any.
        assert_eq!(
            enc_pk.encrypt_detached_inplace(&mut weak_rng(), &mut []).err(),
            Some(ENCRYPTION)
        );
        let mut out = [0xA5u8; 4];
        assert_eq!(enc_pk.encrypt_out(&mut weak_rng(), b"", &mut out), Err(ENCRYPTION));
        assert_zeroized(&out);
        let mut out = [0xA5u8; 4];
        assert_eq!(enc_pk.encrypt_c1c2c3_out(&mut weak_rng(), b"", &mut out), Err(ENCRYPTION));
        assert_zeroized(&out);

        // Decryption, by a key never filled, of what is too short to be a ciphertext.
        let mut buf = [0xA5u8; 8];
        assert_eq!(
            empty.decrypt_detached_inplace(&[0u8; C1_LEN], &[0u8; C3_LEN], &mut buf),
            Err(ENCRYPTION)
        );
        assert_zeroized(&buf);
        let mut out = [0xA5u8; 4];
        assert_eq!(empty.decrypt_out(&[0u8; 3], &mut out), Err(ENCRYPTION));
        assert_zeroized(&out);
        let mut out = [0xA5u8; 4];
        assert_eq!(empty.decrypt_c1c2c3_out(&[0u8; 3], &mut out), Err(ENCRYPTION));
        assert_zeroized(&out);
        #[cfg(feature = "alloc")]
        {
            assert_eq!(enc_pk.encrypt(&mut weak_rng(), b""), Err(ENCRYPTION));
            assert_eq!(enc_pk.encrypt_c1c2c3(&mut weak_rng(), b""), Err(ENCRYPTION));
            assert_eq!(empty.decrypt(&[0u8; 3]).err(), Some(ENCRYPTION));
            assert_eq!(empty.decrypt_c1c2c3(&[0u8; 3]).err(), Some(ENCRYPTION));
        }
    }

    /// Makes the workers, has `enter` put the module in the error state, and checks that each
    /// has stopped, at an update and at its final, naming SM2.
    pub fn assert_workers_stop(made: &Made, enter: impl FnOnce()) {
        let mut signer = made.sk.create_signer(ID, &mut rng()).unwrap();
        let signer_at_final = made.sk.create_signer(ID, &mut rng()).unwrap();
        let signer_at_final_out = made.sk.create_signer(ID, &mut rng()).unwrap();
        let mut verifier = made.pk.create_verifier(ID).unwrap();
        let verifier_at_final = made.pk.create_verifier(ID).unwrap();

        enter();

        assert_eq!(panic_message(|| signer.do_update(MSG)), stopped("SM2"));
        assert_eq!(panic_message(|| signer_at_final.do_final()), stopped("SM2"));
        let mut out = [0xA5u8; 64];
        assert_eq!(panic_message(|| signer_at_final_out.do_final_out(&mut out)), stopped("SM2"));
        assert_zeroized(&out);
        assert_eq!(panic_message(|| verifier.do_update(MSG)), stopped("SM2"));
        assert_eq!(panic_message(|| verifier_at_final.do_verify_final(&made.sig)), stopped("SM2"));
    }

    /// A key made before the error state gives nothing more: no public key, no signature or
    /// plaintext, and no encoding, the buffer of `encode_out` left zeroized. `Debug` shows what
    /// it did.
    pub fn assert_made_keys_have_stopped(made: &Made) {
        assert_eq!(SM2::ALG_NAME, "SM2");
        let mut held = made.sk.clone();
        assert_eq!(SM2PrivateKey::generate_out(&mut weak_rng(), &mut held), Err(SIGNATURE));
        assert!(held == SM2PrivateKey::zeroized());
        assert_eq!([format!("{:?}", made.sk), format!("{:?}", made.enc_sk)], made.debug);
        assert_eq!(made.sk.pub_key().err(), Some(SIGNATURE));
        assert_eq!(made.sk.sign(MSG, ID, &mut rng()), Err(SIGNATURE));
        assert_eq!(made.pk.verify(MSG, ID, &made.sig), Err(SIGNATURE));
        assert_eq!(panic_message(|| PrivateKey::encode(&made.sk)), stopped("SM2"));
        let mut out = [0xA5u8; 32];
        assert_eq!(panic_message(|| PrivateKey::encode_out(&made.sk, &mut out)), stopped("SM2"));
        assert_zeroized(&out);

        assert_eq!(made.enc_sk.pub_key().err(), Some(ENCRYPTION));
        let mut buf = MSG.to_vec();
        assert_eq!(
            made.enc_pk.encrypt_detached_inplace(&mut rng(), &mut buf).err(),
            Some(ENCRYPTION)
        );
        assert_eq!(buf, MSG);
        let mut out = vec![0xA5u8; MSG.len()];
        assert_eq!(made.enc_sk.decrypt_out(&made.ciphertext, &mut out), Err(ENCRYPTION));
        assert_zeroized(&out);
        let mut out = vec![0xA5u8; MSG.len()];
        assert_eq!(
            made.enc_sk.decrypt_c1c2c3_out(&made.ciphertext_c1c2c3, &mut out),
            Err(ENCRYPTION)
        );
        assert_zeroized(&out);
        assert_eq!(panic_message(|| PrivateKey::encode(&made.enc_sk)), stopped("SM2 encryption"));
        let mut out = [0xA5u8; 32];
        assert_eq!(
            panic_message(|| PrivateKey::encode_out(&made.enc_sk, &mut out)),
            stopped("SM2 encryption")
        );
        assert_zeroized(&out);

        // The public keys are still written out and read back.
        assert_eq!(SM2PublicKey::from_bytes(&made.pk.encode()).unwrap().encode(), made.pk.encode());
        assert_eq!(
            SM2EncryptionPublicKey::from_bytes(&made.enc_pk.encode()).unwrap().encode(),
            made.enc_pk.encode()
        );
    }
}

/// ECDSA on P-256 over a hash with no self-test: `S` is the hash the private key signs under
/// and `V` the one the public key verifies under, which differ where the hash needs its
/// collision resistance waived to sign. The keys are decoded, since key generation and the
/// public key are ECDSA's own gated services whatever the hash: the private key is `d = 1` and
/// the public key the base point.
pub mod ecdsa_outside {
    use super::*;

    const SERVICE: &str = "ECDSA over a hash with no self-test";

    fn sk<S: ECDSAHash>() -> ECDSAPrivateKey<P256, S> {
        let mut d = [0u8; 32];
        d[31] = 1;
        ECDSAPrivateKey::from_bytes(&d).unwrap()
    }

    fn pk<V: ECDSAHash>() -> ECDSAPublicKey<P256, V> {
        ECDSAPublicKey::from_bytes(&g_uncompressed::<P256>()).unwrap()
    }

    /// Every service, used: each must work, as this runs before any failure. Returns a
    /// signature.
    pub fn make<S: ECDSAHash + CollisionResistantHash, V: ECDSAHash>() -> [u8; 64] {
        let (sk, pk) = (sk::<S>(), pk::<V>());
        let mut signer = SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).unwrap();
        signer.do_update(MSG);
        let sig = signer.do_final().unwrap();
        let mut verifier = VerifyingKey::<_, 64>::create_verifier(&pk, ()).unwrap();
        verifier.do_update(MSG);
        assert_eq!(verifier.do_verify_final(&sig), Ok(()));
        let mut signer =
            DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).unwrap();
        signer.do_update(MSG);
        let det_sig = signer.do_final().unwrap();
        assert_eq!(pk.verify(MSG, (), &det_sig), Ok(()));
        assert_eq!(sk.sign_deterministic(MSG, ()), Ok(det_sig));
        let sig = OneShotSigningKey::<_, 64>::sign(&sk, MSG, (), &mut rng()).unwrap();
        assert_eq!(pk.verify(MSG, (), &sig), Ok(()));
        sig
    }

    /// No signer or verifier is made and no one-shot run: each refuses with
    /// `SelfTestNotPassed`, ahead of the error its arguments would otherwise get.
    pub fn assert_nothing_is_made<S: ECDSAHash + CollisionResistantHash, V: ECDSAHash>() {
        let (empty, pk) = (ECDSAPrivateKey::<P256, S>::zeroized(), pk::<V>());
        assert_eq!(
            SigningKey::<_, 64>::create_signer(&empty, (), &mut weak_rng()).err(),
            Some(SIGNATURE)
        );
        assert_eq!(
            DeterministicSigningKey::<_, 64>::create_signer_deterministic(&empty, ()).err(),
            Some(SIGNATURE)
        );
        assert_eq!(VerifyingKey::<_, 64>::create_verifier(&pk, ()).err(), Some(SIGNATURE));
        assert_eq!(
            OneShotSigningKey::<_, 64>::sign(&empty, MSG, (), &mut weak_rng()),
            Err(SIGNATURE)
        );
        assert_eq!(empty.sign_deterministic(MSG, ()), Err(SIGNATURE));
        assert_eq!(pk.verify(MSG, (), &[0u8; 3]), Err(SIGNATURE));
    }

    /// Makes the workers, has `enter` put the module in the error state, and checks that each
    /// has stopped, at an update and at its final: by ECDSA's check, ahead of the hash's.
    pub fn assert_workers_stop<S: ECDSAHash + CollisionResistantHash, V: ECDSAHash>(
        sig: &[u8; 64],
        enter: impl FnOnce(),
    ) {
        let (sk, pk) = (sk::<S>(), pk::<V>());
        let mut signer = SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).unwrap();
        let signer_at_final = SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).unwrap();
        let mut det =
            DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).unwrap();
        let det_at_final =
            DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).unwrap();
        let mut verifier = VerifyingKey::<_, 64>::create_verifier(&pk, ()).unwrap();
        let verifier_at_final = VerifyingKey::<_, 64>::create_verifier(&pk, ()).unwrap();

        enter();

        assert_eq!(panic_message(|| signer.do_update(MSG)), stopped(SERVICE));
        assert_eq!(panic_message(|| signer_at_final.do_final()), stopped(SERVICE));
        assert_eq!(panic_message(|| det.do_update(MSG)), stopped(SERVICE));
        assert_eq!(panic_message(|| det_at_final.do_final()), stopped(SERVICE));
        assert_eq!(panic_message(|| verifier.do_update(MSG)), stopped(SERVICE));
        assert_eq!(panic_message(|| verifier_at_final.do_verify_final(sig)), stopped(SERVICE));
    }
}

/// ECC CDH on a curve with no self-test: secp256k1 and the SM2 curve.
pub mod eccdh_outside {
    use super::*;

    /// A key pair, and what `Debug` showed of the private key.
    pub struct Made<C: Curve> {
        pk: ECCDHPublicKey<C>,
        sk: ECCDHPrivateKey<C>,
        debug: String,
    }

    /// Every service, used: each must work, as this runs before any failure.
    pub fn make<C>() -> Made<C>
    where
        C: Curve<FeBytes = [u8; 32], ScalarBytes = [u8; 32], PkUncompressed = [u8; 65]>,
    {
        let (pk, sk) = ECCDHPrivateKey::<C>::generate(&mut rng()).unwrap();
        let mut held = ECCDHPrivateKey::<C>::zeroized();
        ECCDHPrivateKey::<C>::generate_out(&mut rng(), &mut held).unwrap();
        assert!(held == sk);
        assert_eq!(sk.pub_key(), Ok(pk));
        let (peer, peer_sk) = ECCDHPrivateKey::<C>::generate(&mut counting_rng_from(9)).unwrap();
        let z = sk.agree(&peer, RawSharedSecret).unwrap();
        let z_peer = peer_sk.agree(&pk, RawSharedSecret).unwrap();
        assert_eq!(z.ref_to_bytes(), z_peer.ref_to_bytes());
        let bytes: [u8; 32] = PrivateKey::encode(&sk);
        assert!(ECCDHPrivateKey::<C>::from_bytes(&bytes).unwrap() == sk);
        let mut out = [0u8; 32];
        assert_eq!(PrivateKey::encode_out(&sk, &mut out), 32);
        assert_eq!(out, bytes);
        let debug = format!("{sk:?}");
        Made { pk, sk, debug }
    }

    /// No key or agreement is made: each refuses with `SelfTestNotPassed`, ahead of the error
    /// its arguments would otherwise get.
    pub fn assert_nothing_is_made<C>()
    where
        C: Curve<FeBytes = [u8; 32], ScalarBytes = [u8; 32], PkUncompressed = [u8; 65]>,
    {
        // Decoding has no gate, and neither has `Debug`.
        let g = g_uncompressed::<C>();
        let pk = ECCDHPublicKey::<C>::from_bytes(&g).unwrap();
        assert_eq!(PublicKey::encode(&pk), g);
        let empty = ECCDHPrivateKey::<C>::zeroized();
        assert!(format!("{empty:?}").ends_with("(no key)"));

        assert_eq!(ECCDHPrivateKey::<C>::generate(&mut weak_rng()).err(), Some(AGREEMENT));
        let mut held = ECCDHPrivateKey::<C>::from_bytes(&[0x11; 32]).unwrap();
        assert_eq!(ECCDHPrivateKey::<C>::generate_out(&mut weak_rng(), &mut held), Err(AGREEMENT));
        assert!(held == empty);
        assert_eq!(empty.pub_key().err(), Some(AGREEMENT));
        assert_eq!(
            AgreementKey::<RawSharedSecret, 32>::create_agreement(&empty, RawSharedSecret).err(),
            Some(AGREEMENT)
        );
        let mut ss = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
        assert_eq!(empty.agree_out(&pk, RawSharedSecret, &mut ss), Err(AGREEMENT));
    }

    /// Makes an agreement, has `enter` put the module in the error state, and checks that it
    /// has stopped, naming ECC CDH on its curve and leaving the buffer zeroized.
    pub fn assert_workers_stop<C>(made: &Made<C>, enter: impl FnOnce())
    where
        C: Curve<FeBytes = [u8; 32], ScalarBytes = [u8; 32], PkUncompressed = [u8; 65]>,
    {
        let agreement =
            AgreementKey::<RawSharedSecret, 32>::create_agreement(&made.sk, RawSharedSecret)
                .unwrap();

        enter();

        let mut ss = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
        assert_eq!(
            panic_message(|| agreement.agree_out(&made.pk, &mut ss)),
            stopped(ECCDH::<C>::ALG_NAME)
        );
        assert_eq!(ss.key_len(), 0);
    }

    /// A key made before the error state gives nothing more: no public key, and no encoding,
    /// the buffer of `encode_out` left zeroized. `Debug` shows what it did.
    pub fn assert_made_keys_have_stopped<C>(made: &Made<C>)
    where
        C: Curve<FeBytes = [u8; 32], ScalarBytes = [u8; 32], PkUncompressed = [u8; 65]>,
    {
        assert_eq!(format!("{:?}", made.sk), made.debug);
        assert_eq!(made.sk.pub_key().err(), Some(AGREEMENT));
        assert_eq!(panic_message(|| PrivateKey::encode(&made.sk)), stopped(ECCDH::<C>::ALG_NAME));
        let mut out = [0xA5u8; 32];
        assert_eq!(
            panic_message(|| PrivateKey::encode_out(&made.sk, &mut out)),
            stopped(ECCDH::<C>::ALG_NAME)
        );
        assert_zeroized(&out);
        // A public key is still written out and read back.
        let bytes: [u8; 65] = PublicKey::encode(&made.pk);
        assert!(ECCDHPublicKey::<C>::from_bytes(&bytes).unwrap() == made.pk);
    }
}

/// Another deterministic RNG at 256 bits, for a second key.
fn counting_rng_from(start: u8) -> FixedSeedRNG<[u8; 256]> {
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| {
        (i as u8).wrapping_mul(5).wrapping_add(start) | 1
    }));
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// The key generation and the scalar multiplications of [`Curve`], which are those of `hazmat`.
pub mod curves {
    use super::*;

    /// A scalar in range on every curve, from bytes: a short one.
    fn scalar_bytes<C: Curve>() -> C::ScalarBytes {
        let mut bytes = <C::ScalarBytes as ZeroizablePrimitive>::ZEROED;
        let tail = bytes.as_mut();
        let len = tail.len();
        tail[len - 8..].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        bytes
    }

    pub fn scalar<C: Curve>() -> C::Scalar {
        C::Scalar::from_be_bytes(&scalar_bytes::<C>())
    }

    /// The same scalar as a public one, for the variable-time double multiplication.
    pub fn public_scalar<C: Curve>() -> C::PublicScalar {
        <C::PublicScalar as PublicScalar>::from_limbs(C::limbs_from_be_bytes(&scalar_bytes::<C>()))
    }

    /// Key generation at both draws and the public point, and the three multipliers, which
    /// agree: `[d]G` by the comb and by the variable-base multiplier, and `[d]G + [d]G` by the
    /// double multiplication.
    pub fn assert_runs<C: Curve, const DRBG_LEN: usize>() {
        let (d, q) = C::keygen_extra_bits(&mut rng()).unwrap();
        assert!(C::public_point(&d) == q);
        let (d, q) = C::keygen::<DRBG_LEN>(&mut rng()).unwrap();
        assert!(C::public_point(&d) == q);
        assert_eq!(
            C::keygen::<DRBG_LEN>(&mut weak_rng()).err(),
            Some(RNGError::SecurityStrengthInsufficientForAlgorithm)
        );

        let (d, g) = (scalar::<C>(), C::base_point());
        let q = C::public_point(&d);
        assert_eq!(C::multiply_base_point(&d).to_affine(), Some(q));
        assert_eq!(C::multiply_point(&d, &g).to_affine(), Some(q));
        let u = public_scalar::<C>();
        assert_eq!(
            C::shamir_multiply(&u, &u, &g).to_affine(),
            C::multiply_base_point(&d).double().to_affine()
        );
    }

    /// No key pair is drawn, an RNG below the curve's strength notwithstanding, and the public
    /// point and the three multipliers, which return no `Result`, panic naming the curve.
    pub fn assert_refused<C: Curve, const DRBG_LEN: usize>(name: &str) {
        assert_eq!(C::keygen_extra_bits(&mut weak_rng()).err(), Some(DRAW));
        assert_eq!(C::keygen::<DRBG_LEN>(&mut weak_rng()).err(), Some(DRAW));
        let (d, g, u) = (scalar::<C>(), C::base_point(), public_scalar::<C>());
        let multiplication = stopped(&format!("{name} scalar multiplication"));
        assert_eq!(
            panic_message(|| C::public_point(&d)),
            stopped(&format!("{name} key generation"))
        );
        assert_eq!(panic_message(|| C::multiply_base_point(&d)), multiplication);
        assert_eq!(panic_message(|| C::multiply_point(&d, &g)), multiplication);
        assert_eq!(panic_message(|| C::shamir_multiply(&u, &u, &g)), multiplication);
    }

    /// The `hazmat` functions of one curve called by their own paths: they run.
    macro_rules! assert_hazmat_runs {
        ($curve:ty, $keygen:ident, $comb:ident, $mul:ident, $wnaf:ident, $drbg_len:literal) => {{
            use bouncycastle_ec::hazmat::{$comb, $keygen, $mul, $wnaf};
            let (d, q) = $keygen::keygen::<$drbg_len>(&mut rng()).unwrap();
            assert!($keygen::public_point(&d) == q);
            let (g, u) = (<$curve>::base_point(), public_scalar::<$curve>());
            assert_eq!($comb::comb_multiply_base_point(&d).to_affine(), Some(q));
            assert_eq!($mul::multiply_point(&d, &g).to_affine(), Some(q));
            assert!($wnaf::shamir_multiply(&u, &u, &g).to_affine().is_some());
        }};
    }

    /// The `hazmat` functions of one curve called by their own paths: each refuses.
    macro_rules! assert_hazmat_refused {
        (
            $curve:ty,
            $keygen:ident,
            $comb:ident,
            $mul:ident,
            $wnaf:ident,
            $drbg_len:literal,
            $name:literal
        ) => {{
            use bouncycastle_ec::hazmat::{$comb, $keygen, $mul, $wnaf};
            assert_eq!($keygen::keygen::<$drbg_len>(&mut weak_rng()).err(), Some(DRAW));
            let (d, g, u) = (scalar::<$curve>(), <$curve>::base_point(), public_scalar::<$curve>());
            let multiplication = stopped(concat!($name, " scalar multiplication"));
            assert_eq!(
                panic_message(|| $keygen::public_point(&d)),
                stopped(concat!($name, " key generation"))
            );
            assert_eq!(panic_message(|| $comb::comb_multiply_base_point(&d)), multiplication);
            assert_eq!(panic_message(|| $mul::multiply_point(&d, &g)), multiplication);
            assert_eq!(panic_message(|| $wnaf::shamir_multiply(&u, &u, &g)), multiplication);
        }};
    }

    /// Every curve, through [`Curve`], and P-256 and the SM2 curve through `hazmat` as well.
    pub fn assert_every_curve_runs() {
        assert_runs::<P256, 40>();
        assert_runs::<P384, 56>();
        assert_runs::<P521, 74>();
        assert_runs::<Secp256K1, 40>();
        assert_runs::<Bp256r1, 40>();
        assert_runs::<Bp384r1, 56>();
        assert_runs::<Bp512r1, 72>();
        assert_runs::<CurveSM2, 40>();
        assert_hazmat_runs!(P256, p256_keygen, p256_comb, p256_mul, p256_wnaf, 40);
        assert_hazmat_runs!(CurveSM2, sm2_keygen, sm2_comb, sm2_mul, sm2_wnaf, 40);
    }

    /// Every curve refuses, through [`Curve`], and P-256 and the SM2 curve through `hazmat` as
    /// well.
    pub fn assert_every_curve_refuses() {
        assert_refused::<P256, 40>("P-256");
        assert_refused::<P384, 56>("P-384");
        assert_refused::<P521, 74>("P-521");
        assert_refused::<Secp256K1, 40>("secp256k1");
        assert_refused::<Bp256r1, 40>("brainpoolP256r1");
        assert_refused::<Bp384r1, 56>("brainpoolP384r1");
        assert_refused::<Bp512r1, 72>("brainpoolP512r1");
        assert_refused::<CurveSM2, 40>("SM2 curve");
        assert_hazmat_refused!(P256, p256_keygen, p256_comb, p256_mul, p256_wnaf, 40, "P-256");
        assert_hazmat_refused!(CurveSM2, sm2_keygen, sm2_comb, sm2_mul, sm2_wnaf, 40, "SM2 curve");
    }
}

/// DHKEM over the NIST curves: its authenticated roles and `LabeledExpand`, which have a
/// return of their own before the step that asks the gate.
pub mod dhkem_nist {
    use super::*;
    use bouncycastle_ec::dhkem::hazmat::{labeled_expand, labeled_extract_prk_into};

    fn assert_auth_roles_refuse<C, const N_ENC: usize, const N_SECRET: usize>()
    where
        C: Curve<PkUncompressed = [u8; N_ENC]>,
        ECCDHPublicKey<C>:
            AuthEncapsulatingKey<N_ENC, N_SECRET, SenderPrivateKey = ECCDHPrivateKey<C>>,
        ECCDHPrivateKey<C>:
            AuthDecapsulatingKey<N_ENC, N_SECRET, SenderPublicKey = ECCDHPublicKey<C>>,
    {
        let pk = ECCDHPublicKey::<C>::from_bytes(&g_uncompressed::<C>()).unwrap();
        let empty = ECCDHPrivateKey::<C>::zeroized();
        let mut enc = [0xA5u8; N_ENC];
        let mut ss = KeyMaterial::<N_SECRET>::from_bytes(&[0xA5; N_SECRET]).unwrap();
        assert_eq!(pk.auth_encaps_out(&mut weak_rng(), &empty, &mut enc, &mut ss), Err(KEM));
        assert_zeroized(&enc);
        assert_eq!(ss.key_len(), 0);
        let mut ss = KeyMaterial::<N_SECRET>::from_bytes(&[0xA5; N_SECRET]).unwrap();
        assert_eq!(empty.auth_decaps_out(&enc, &pk, &mut ss), Err(KEM));
        assert_eq!(ss.key_len(), 0);
    }

    /// Each refuses with the gate's answer, ahead of the one an unfilled key or an `out` of no
    /// bytes would otherwise get.
    pub fn assert_nothing_is_made() {
        assert_auth_roles_refuse::<P256, 65, 32>();
        assert_auth_roles_refuse::<P384, 97, 48>();
        assert_auth_roles_refuse::<P521, 133, 64>();
        let prk = KeyMaterial::<64>::from_bytes(&[0x11; 32]).unwrap();
        for len in [0, 32] {
            let mut out = [0u8; 32];
            assert_eq!(
                panic_message(|| labeled_expand::<SHA256>(
                    b"KEM",
                    &prk,
                    b"x",
                    &[],
                    &mut out[..len]
                )),
                stopped("DHKEM LabeledExpand")
            );
        }
        // Nor `LabeledExtract`, for a salt it takes or for one too long for it.
        for salt in [&[][..], &[0x22; 65]] {
            let mut out = KeyMaterial::<64>::new();
            assert_eq!(
                panic_message(|| labeled_extract_prk_into::<SHA256>(
                    b"KEM",
                    salt,
                    b"x",
                    &[b"ikm"],
                    &mut out
                )),
                stopped("DHKEM LabeledExtract")
            );
        }
    }
}

/// What [`make_every_service`] made that the later checks use.
pub struct Made {
    x25519: x25519::Made,
    x448: x448::Made,
    ed25519: ed25519::Made,
    ed448: ed448::Made,
    sm2: sm2::Made,
    ecdsa_sm3_sig: [u8; 64],
    ecdsa_ripemd160_sig: [u8; 64],
    secp256k1: eccdh_outside::Made<Secp256K1>,
    curve_sm2: eccdh_outside::Made<CurveSM2>,
}

/// Uses every service once, end to end. Each must work: this runs before any failure, and in
/// the additive binary, where no self-test has run and none is needed.
pub fn make_every_service() -> Made {
    Made {
        x25519: x25519::make(),
        x448: x448::make(),
        ed25519: ed25519::make(),
        ed448: ed448::make(),
        sm2: sm2::make(),
        ecdsa_sm3_sig: ecdsa_outside::make::<SM3, SM3>(),
        ecdsa_ripemd160_sig: ecdsa_outside::make::<WithoutCollisionResistance<RIPEMD160>, RIPEMD160>(
        ),
        secp256k1: eccdh_outside::make(),
        curve_sm2: eccdh_outside::make(),
    }
}

/// The key generation and the multipliers of every curve run, through [`Curve`] and through
/// `hazmat`.
pub fn assert_every_curve_multiplies() {
    curves::assert_every_curve_runs();
}

/// No service is made or run, by any route.
pub fn assert_no_service_is_made() {
    x25519::assert_nothing_is_made();
    x448::assert_nothing_is_made();
    ed25519::assert_nothing_is_made();
    ed448::assert_nothing_is_made();
    sm2::assert_nothing_is_made();
    ecdsa_outside::assert_nothing_is_made::<SM3, SM3>();
    ecdsa_outside::assert_nothing_is_made::<WithoutCollisionResistance<RIPEMD160>, RIPEMD160>();
    eccdh_outside::assert_nothing_is_made::<Secp256K1>();
    eccdh_outside::assert_nothing_is_made::<CurveSM2>();
    dhkem_nist::assert_nothing_is_made();
    curves::assert_every_curve_refuses();
}

/// Makes a worker of every kind from `made`, has `enter` put the module in the error state, and
/// checks that every one of them has stopped.
pub fn assert_every_worker_stops(made: &Made, enter: impl FnOnce()) {
    x25519::assert_workers_stop(&made.x25519, || {
        x448::assert_workers_stop(&made.x448, || {
            ed25519::assert_workers_stop(&made.ed25519, || {
                ed448::assert_workers_stop(&made.ed448, || {
                    sm2::assert_workers_stop(&made.sm2, || {
                        ecdsa_outside::assert_workers_stop::<SM3, SM3>(&made.ecdsa_sm3_sig, || {
                            ecdsa_outside::assert_workers_stop::<
                                WithoutCollisionResistance<RIPEMD160>,
                                RIPEMD160,
                            >(&made.ecdsa_ripemd160_sig, || {
                                eccdh_outside::assert_workers_stop(&made.secp256k1, || {
                                    eccdh_outside::assert_workers_stop(&made.curve_sm2, enter)
                                })
                            })
                        })
                    })
                })
            })
        })
    });
}

/// Every key made before the error state has stopped, and shows under `Debug` what it did.
pub fn assert_every_made_key_has_stopped(made: &Made) {
    x25519::assert_made_keys_have_stopped(&made.x25519);
    x448::assert_made_keys_have_stopped(&made.x448);
    ed25519::assert_made_keys_have_stopped(&made.ed25519);
    ed448::assert_made_keys_have_stopped(&made.ed448);
    sm2::assert_made_keys_have_stopped(&made.sm2);
    eccdh_outside::assert_made_keys_have_stopped(&made.secp256k1);
    eccdh_outside::assert_made_keys_have_stopped(&made.curve_sm2);
}
