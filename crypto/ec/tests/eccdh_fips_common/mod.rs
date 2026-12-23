//! Helpers shared by the `eccdh_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KEMError, KeyAgreementError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_digest::x963kdf::X963KDF;
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::dhkem::{DHKEM, DHKEMParams, derive_key_pair};
use bouncycastle_ec::eccdh::{ECCDH, ECCDHPrivateKey, ECCDHPublicKey, KDFPairing, MatchedHash};
use bouncycastle_ec::{Bp256r1, CurveSM2, P256, P384, Secp256K1};
use bouncycastle_utils::secret::Secret;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The message `f` panicked with, or `None` if it did not panic.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> Option<String> {
    let payload = catch_unwind(AssertUnwindSafe(f)).err()?;
    Some(match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => {
            payload.downcast::<&str>().map_or_else(|_| String::new(), |m| m.to_string())
        }
    })
}

/// A deterministic RNG at 256 bits, which works whatever the module's state (a Hash_DRBG stops
/// in the error state when its own `fips` feature is on).
pub fn rng() -> FixedSeedRNG<[u8; 64]> {
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// A P-256 key, decoded, which is not gated.
pub fn p256_sk() -> ECCDHPrivateKey<P256> {
    ECCDHPrivateKey::from_bytes(&[0x11; 32]).unwrap()
}

/// A P-256 peer key, decoded, which is not gated.
pub fn p256_peer() -> ECCDHPublicKey<P256> {
    ECCDHPublicKey::from_bytes(&P256_PEER).unwrap()
}

/// SEC 1 uncompressed `04 || QCAVSx || QCAVSy` of NIST CAVP `KAS_ECC_CDH_PrimitiveTest.txt`
/// (CAVS 14.1), `[P-256]`, `COUNT = 0`.
const P256_PEER: [u8; 65] = [
    0x04, 0x70, 0x0c, 0x48, 0xf7, 0x7f, 0x56, 0x58, //
    0x4c, 0x5c, 0xc6, 0x32, 0xca, 0x65, 0x64, 0x0d, //
    0xb9, 0x1b, 0x6b, 0xac, 0xce, 0x3a, 0x4d, 0xf6, //
    0xb4, 0x2c, 0xe7, 0xcc, 0x83, 0x88, 0x33, 0xd2, //
    0x87, 0xdb, 0x71, 0xe5, 0x09, 0xe3, 0xfd, 0x9b, //
    0x06, 0x0d, 0xdb, 0x20, 0xba, 0x5c, 0x51, 0xdc, //
    0xc5, 0x94, 0x8d, 0x46, 0xfb, 0xf6, 0x40, 0xdf, //
    0xe0, 0x44, 0x17, 0x82, 0xca, 0xb8, 0x5f, 0xa4, //
    0xac,
];

/// What every ECC CDH service of the module gives for one curve, in order: key generation, key
/// generation into a held key, the public key, a raw agreement and an agreement through the
/// X9.63 KDF; `Ok(())` for each one available.
fn services_of<C, const Z_LEN: usize>(sk: &ECCDHPrivateKey<C>) -> [Result<(), KeyAgreementError>; 5]
where
    C: Curve<FeBytes = [u8; Z_LEN]> + MatchedHash,
    ECCDH<C>: KDFPairing<X963KDF<C::Hash>, 32>,
{
    let mut held = ECCDHPrivateKey::<C>::zeroized();
    let kdf = X963KDF::<C::Hash>::new();
    let params = KDFParams::new(&kdf, b"eccdh fips tests", KeyLen::<32>);
    [
        ECCDHPrivateKey::<C>::generate(&mut rng()).map(|_| ()),
        ECCDHPrivateKey::<C>::generate_out(&mut rng(), &mut held),
        sk.pub_key().map(|_| ()),
        AgreementKey::<RawSharedSecret, Z_LEN>::create_agreement(sk, RawSharedSecret).map(|_| ()),
        AgreementKey::<KDFParams<'_, X963KDF<C::Hash>, 32>, 32>::create_agreement(sk, params)
            .map(|_| ()),
    ]
}

/// DHKEM(P-256, HKDF-SHA256) as the generic DHKEM over the ECC CDH group.
type Kem = DHKEM<ECCDH<P256>, 65, 32, 32, 32>;
/// The same group's `DHKEMParams`.
type Group = ECCDH<P256>;

/// What every DHKEM service over P-256 gives, in order: the KEM roles' `create_encapsulator` and
/// `create_decapsulator`, then the `DHKEM` functions `encap_rng_out`, `decap_out`,
/// `decap_with_pk_out`, `auth_encap_rng_out`, `auth_decap_out`, `auth_decap_with_pk_out` and
/// `derive_key_pair`; `Ok(())` for each one available. The `_with_pk` and `auth_encap` forms
/// reach `dh_into` before anything else that is gated, so they show how its refusal is reported.
fn dhkem_services() -> [Result<(), KEMError>; 9] {
    let (sk, pk) = (p256_sk(), p256_peer());
    let mut enc = [0u8; 65];
    let mut ss = KeyMaterial::<32>::new();
    let ikm = KeyMaterial::<32>::from_bytes_as_type(&[0x5a; 32], KeyType::Seed).unwrap();
    [
        EncapsulatingKey::<(), 65, 32>::create_encapsulator(&pk, ()).map(|_| ()),
        DecapsulatingKey::<(), 65, 32>::create_decapsulator(&sk, ()).map(|_| ()),
        Kem::encap_rng_out(&pk, &mut rng(), &mut enc, &mut ss).map(|_| ()),
        Kem::decap_out(&P256_PEER, &sk, &mut ss).map(|_| ()),
        Kem::decap_with_pk_out(&P256_PEER, &sk, &pk, &mut ss).map(|_| ()),
        Kem::auth_encap_rng_out(&pk, &sk, &mut rng(), &mut enc, &mut ss).map(|_| ()),
        Kem::auth_decap_out(&P256_PEER, &sk, &pk, &mut ss).map(|_| ()),
        Kem::auth_decap_with_pk_out(&P256_PEER, &sk, &pk, &pk, &mut ss).map(|_| ()),
        derive_key_pair::<P256>(&ikm).map(|_| ()),
    ]
}

/// `DHKEMParams::dh_into` over P-256, into a buffer that starts non-zero: its result and the
/// buffer afterwards.
fn dhkem_dh() -> (Result<(), KeyAgreementError>, [u8; 32]) {
    let mut out = Secret::<[u8; 32]>::new();
    *out = [0xA5; 32];
    let result = <Group as DHKEMParams<65, 32, 32>>::dh_into(&p256_sk(), &p256_peer(), &mut out);
    (result, *out)
}

/// `DHKEMParams::pk` over P-256.
fn dhkem_pk() -> ECCDHPublicKey<P256> {
    <Group as DHKEMParams<65, 32, 32>>::pk(&p256_sk())
}

/// Every DHKEM service over P-256 is refused with `status`, `dh_into` leaving its buffer
/// zeroized, and `pk`, which returns no `Result`, panics naming ECC CDH and the error state.
fn assert_every_dhkem_service_refused(status: SelfTestStatus) {
    for (j, service) in dhkem_services().into_iter().enumerate() {
        assert_eq!(service, Err(KEMError::SelfTestNotPassed(status)), "DHKEM {j}");
    }
    // The gate comes before `enc` is decoded: an `enc` that is no point is refused for the
    // module's state, not as a failed decapsulation.
    let (sk, pk) = (p256_sk(), p256_peer());
    let mut ss = KeyMaterial::<32>::new();
    let not_a_point = [0xff; 65];
    let refused = Err(KEMError::SelfTestNotPassed(status));
    assert_eq!(Kem::decap_out(&not_a_point, &sk, &mut ss).map(|_| ()), refused);
    assert_eq!(Kem::decap_with_pk_out(&not_a_point, &sk, &pk, &mut ss).map(|_| ()), refused);
    assert_eq!(Kem::auth_decap_out(&not_a_point, &sk, &pk, &mut ss).map(|_| ()), refused);
    assert_eq!(
        Kem::auth_decap_with_pk_out(&not_a_point, &sk, &pk, &pk, &mut ss).map(|_| ()),
        refused
    );
    assert_eq!(dhkem_dh(), (Err(KeyAgreementError::SelfTestNotPassed(status)), [0u8; 32]));
    let message = panic_message(dhkem_pk).expect("pk panics");
    assert!(message.starts_with("ECC CDH cannot be used"), "{message}");
    assert!(message.contains("error state"), "{message}");
}

/// Every DHKEM service over P-256 is available, and `pk` is the key's public key.
fn assert_every_dhkem_service_admitted() {
    for (j, service) in dhkem_services().into_iter().enumerate() {
        assert_eq!(service, Ok(()), "DHKEM {j}");
    }
    assert!(dhkem_dh().0.is_ok());
    assert_eq!(Ok(dhkem_pk()), p256_sk().pub_key());
}

/// [`services_of`] for the curves the checks cover, all in the module: P-256, P-384 and
/// brainpoolP256r1, which FIPS 140-3 IG C.A allows.
fn services() -> [[Result<(), KeyAgreementError>; 5]; 3] {
    [
        services_of(&p256_sk()),
        services_of(&ECCDHPrivateKey::<P384>::from_bytes(&[0x22; 48]).unwrap()),
        services_of(&ECCDHPrivateKey::<Bp256r1>::from_bytes(&[0x44; 32]).unwrap()),
    ]
}

/// Every service of every curve in [`services`] is refused with `status`, and every service of
/// the DHKEM over P-256.
pub fn assert_every_service_refused(status: SelfTestStatus) {
    for (i, curve) in services().into_iter().enumerate() {
        for (j, service) in curve.into_iter().enumerate() {
            assert_eq!(service, Err(KeyAgreementError::SelfTestNotPassed(status)), "{i}, {j}");
        }
    }
    assert_every_dhkem_service_refused(status);
}

/// Every service of every curve in [`services`] is available, and every service of the DHKEM
/// over P-256.
pub fn assert_every_service_admitted() {
    for (i, curve) in services().into_iter().enumerate() {
        for (j, service) in curve.into_iter().enumerate() {
            assert_eq!(service, Ok(()), "{i}, {j}");
        }
    }
    assert_every_dhkem_service_admitted();
}

/// The private keys on curves in the module whose encoding the checks cover: P-256 and
/// brainpoolP256r1. Each encoding is `d` as it was decoded, or the panic it gives; `encode_out`'s
/// buffer, which starts non-zero, comes back with it.
fn private_key_encodings() -> [(Option<String>, Option<String>, Vec<u8>, Vec<u8>); 2] {
    fn of<C: Curve<ScalarBytes = [u8; N]>, const N: usize>(
        sk: &ECCDHPrivateKey<C>,
    ) -> (Option<String>, Option<String>, Vec<u8>, Vec<u8>) {
        let mut encoded = Vec::new();
        let by_value = panic_message(|| encoded = PrivateKey::encode(sk).to_vec());
        let mut out = [0xA5u8; N];
        let into = panic_message(|| PrivateKey::encode_out(sk, &mut out));
        (by_value, into, encoded, out.to_vec())
    }
    [of(&p256_sk()), of(&ECCDHPrivateKey::<Bp256r1>::from_bytes(&[0x44; 32]).unwrap())]
}

/// Every private key in [`private_key_encodings`] encodes, both ways, to its `d`.
pub fn assert_private_keys_encode() {
    for (i, (enc, d)) in
        private_key_encodings().into_iter().zip([vec![0x11; 32], vec![0x44; 32]]).enumerate()
    {
        assert_eq!(enc, (None, None, d.clone(), d), "{i}");
    }
}

/// Encoding every private key in [`private_key_encodings`] panics, naming ECC CDH and the error
/// state, and `encode_out` leaves its buffer zeroized.
pub fn assert_private_key_encoding_refused() {
    for (i, (by_value, into, encoded, out)) in private_key_encodings().into_iter().enumerate() {
        for message in [by_value, into] {
            let message = message.expect("encoding panics");
            assert!(message.starts_with("ECC CDH cannot be used"), "{i}: {message}");
            assert!(message.contains("error state"), "{i}: {message}");
        }
        assert!(encoded.is_empty(), "{i}");
        assert!(out.iter().all(|&b| b == 0), "{i}");
    }
}

/// Before any failure, ECC CDH on secp256k1 and on the SM2 curve, which are outside the module,
/// generates, derives its public key, encodes its private key and agrees, and never runs the
/// ECC CDH self-test: it is behind the module-wide gate, which runs none.
pub fn assert_outside_the_module_admitted() {
    let k1 = ECCDHPrivateKey::<Secp256K1>::from_bytes(&[0x33; 32]).unwrap();
    assert_eq!(PrivateKey::encode(&k1), [0x33; 32]);
    let sm2 = ECCDHPrivateKey::<CurveSM2>::from_bytes(&[0x33; 32]).unwrap();
    let mut out = [0u8; 32];
    assert_eq!(PrivateKey::encode_out(&sm2, &mut out), 32);
    assert_eq!(out, [0x33; 32]);
    let (pk, sk) = ECCDHPrivateKey::<Secp256K1>::generate(&mut rng()).unwrap();
    assert_eq!(sk.pub_key(), Ok(pk));
    let z = sk.agree(&pk, RawSharedSecret).unwrap();
    assert_eq!(z.key_len(), 32);
    let (pk, sk) = ECCDHPrivateKey::<CurveSM2>::generate(&mut rng()).unwrap();
    assert_eq!(sk.pub_key(), Ok(pk));
    let z = sk.agree(&pk, RawSharedSecret).unwrap();
    assert_eq!(z.key_len(), 32);
}

/// In the error state, ECC CDH on secp256k1 and on the SM2 curve is refused as the module's own
/// is, by the module-wide gate: no key is generated, no public key derived and no agreement
/// made, and a private key decoded, which no gate stops, is not written out again, the buffer
/// of `encode_out` left zeroized.
pub fn assert_outside_the_module_refused() {
    fn of<C: Curve<FeBytes = [u8; 32], ScalarBytes = [u8; 32]>>() {
        const REFUSED: KeyAgreementError =
            KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed);
        let sk = ECCDHPrivateKey::<C>::from_bytes(&[0x33; 32]).unwrap();
        let mut held = ECCDHPrivateKey::<C>::zeroized();
        assert_eq!(ECCDHPrivateKey::<C>::generate(&mut rng()).err(), Some(REFUSED));
        assert_eq!(ECCDHPrivateKey::<C>::generate_out(&mut rng(), &mut held), Err(REFUSED));
        assert_eq!(sk.pub_key().err(), Some(REFUSED));
        assert_eq!(
            AgreementKey::<RawSharedSecret, 32>::create_agreement(&sk, RawSharedSecret).err(),
            Some(REFUSED)
        );
        let mut out = [0xA5u8; 32];
        for message in [
            panic_message(|| PrivateKey::encode(&sk)),
            panic_message(|| PrivateKey::encode_out(&sk, &mut out)),
        ] {
            let message = message.expect("encoding panics");
            let service = ECCDH::<C>::ALG_NAME;
            assert!(message.starts_with(&format!("{service} cannot be used")), "{message}");
            assert!(message.contains("error state"), "{message}");
        }
        assert_eq!(out, [0u8; 32]);
    }
    of::<Secp256K1>();
    of::<CurveSM2>();
}
