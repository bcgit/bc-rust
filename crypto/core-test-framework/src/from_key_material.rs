//! Generic behaviour tests for the key constructors [`FromKeyMaterial`] and
//! [`FromAnyKeyMaterial`]: the key-type and security-strength policy that the cipher and MAC
//! suites used to check at every `do_*_init`, now checked once where the key is made.

use crate::{DUMMY_SEED, ShortRNG};
use bouncycastle_core::errors::{KeyMaterialError, MACError, SymmetricCipherError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial512, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, FromKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{AlgorithmInfo, MACGenerator};

/// Instance of the test framework.
pub struct TestFrameworkFromKeyMaterial {
    // Put any config options here
}

impl Default for TestFrameworkFromKeyMaterial {
    fn default() -> Self {
        Self::new()
    }
}

impl TestFrameworkFromKeyMaterial {
    /// The suite with its default settings.
    pub fn new() -> Self {
        Self {}
    }

    /// Exercises the [`FromKeyMaterial`] contract for one key type, named `alg_name` in the
    /// failure messages, whose strength is `max_strength`.
    ///
    /// Checks, in order:
    /// * material of the right type is accepted;
    /// * material of the wrong [`KeyType`] is refused with [`KeyMaterialError::InvalidKeyType`];
    /// * the security-strength policy matches `max_strength`, which is the strength
    ///   ([`KeyStrength`](bouncycastle_core::symmetric_key::KeyStrength)) every key it accepts reports;
    /// * [`FromKeyMaterial::from_key_material_allow_weak`] takes the key at every strength,
    ///   reports the weaker of that strength and `max_strength`, leaves the caller's material
    ///   as it was, and refuses the wrong type, untyped material and a short key as
    ///   `from_key_material` does;
    /// * [`FromKeyMaterial::generate`] draws a key from an RNG of sufficient strength, tagged
    ///   [`FromKeyMaterial::KEY_TYPE`], and refuses one instantiated below the key's strength
    ///   and one that writes short.
    pub fn test<const KEY_LEN: usize, K: FromKeyMaterial<KEY_LEN>>(
        &self,
        alg_name: &'static str,
        max_strength: SecurityStrength,
    ) {
        let key = KeyMaterial::<KEY_LEN>::from_bytes_as_type(&DUMMY_SEED[..KEY_LEN], K::KEY_TYPE)
            .unwrap();
        let strict = K::from_key_material(&key).unwrap_or_else(|e| {
            panic!("{alg_name}: material of the key's own type must be accepted: {e:?}")
        });
        assert_eq!(strict.security_strength(), max_strength, "{alg_name}: a full-strength key");

        // the wrong key type
        let other_type = match K::KEY_TYPE {
            KeyType::MACKey => KeyType::SymmetricCipherKey,
            _ => KeyType::MACKey,
        };
        let wrong =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&DUMMY_SEED[..KEY_LEN], other_type).unwrap();
        match K::from_key_material(&wrong) {
            Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_))) => {}
            Ok(_) => panic!("a key of the wrong KeyType must be refused"),
            Err(e) => panic!("a key of the wrong KeyType must be refused as InvalidKeyType: {e:?}"),
        }

        // security strengths too weak, and strong enough
        let mut key = key;
        for ss in [
            SecurityStrength::None,
            SecurityStrength::_112bit,
            SecurityStrength::_128bit,
            SecurityStrength::_192bit,
            SecurityStrength::_256bit,
        ] {
            // Skip the strengths a KEY_LEN-byte key cannot carry; see
            // `TestFrameworkElectronicCodeBook`.
            if ss > SecurityStrength::from_bytes(KEY_LEN) {
                continue;
            }
            do_hazardous_operations(&mut key, |key| key.set_security_strength(ss)).unwrap();
            match K::from_key_material(&key) {
                Ok(strict) => {
                    assert!(
                        ss >= max_strength,
                        "should have required a key at least as strong as the algorithm ({ss:?})"
                    );
                    assert_eq!(
                        strict.security_strength(),
                        max_strength,
                        "{alg_name}: a key made strictly operates at the algorithm's strength"
                    );
                }
                Err(SymmetricCipherError::KeyMaterialError(_)) => assert!(
                    ss < max_strength,
                    "should not have rejected a key strong enough for the algorithm ({ss:?})"
                ),
                Err(e) => panic!("unexpected error for a {ss:?} key: {e:?}"),
            }
        }

        // allow_weak: every strength is taken and reported, never raised
        for ss in [
            SecurityStrength::None,
            SecurityStrength::_112bit,
            SecurityStrength::_128bit,
            SecurityStrength::_192bit,
            SecurityStrength::_256bit,
        ] {
            if ss > SecurityStrength::from_bytes(KEY_LEN) {
                continue;
            }
            do_hazardous_operations(&mut key, |key| key.set_security_strength(ss)).unwrap();
            let weak = K::from_key_material_allow_weak(&key).unwrap_or_else(|e| {
                panic!("{alg_name}: allow_weak must take a key at {ss:?}: {e:?}")
            });
            assert_eq!(
                weak.security_strength(),
                SecurityStrength::weaker_of(ss, max_strength),
                "{alg_name}: a key made from {ss:?} material operates at that strength, capped"
            );
            // The caller's key is as it was.
            assert_eq!(key.security_strength(), ss);
            assert_eq!(key.key_type(), K::KEY_TYPE);
            assert_eq!(key.ref_to_bytes(), &DUMMY_SEED[..KEY_LEN]);
        }
        // What is refused whatever the strength is refused alike by both forms.
        assert_eq!(
            K::from_key_material_allow_weak(&wrong).err(),
            Some(invalid_key_type(K::from_key_material(&wrong).err())),
            "{alg_name}: allow_weak must refuse a key of the wrong KeyType as InvalidKeyType"
        );
        for no_key in [KeyType::Unknown, KeyType::Zeroized] {
            let mut untyped =
                KeyMaterial::<KEY_LEN>::from_bytes_as_type(&DUMMY_SEED[..KEY_LEN], K::KEY_TYPE)
                    .unwrap();
            do_hazardous_operations(&mut untyped, |untyped| untyped.set_key_type(no_key)).unwrap();
            assert_eq!(
                K::from_key_material_allow_weak(&untyped).err(),
                Some(invalid_key_type(K::from_key_material(&untyped).err())),
                "{alg_name}: allow_weak must refuse {no_key:?} material as InvalidKeyType"
            );
        }
        let short =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&DUMMY_SEED[..KEY_LEN - 1], K::KEY_TYPE)
                .unwrap();
        // A short key carries less than the algorithm's strength, so `from_key_material` may
        // refuse it for either; without the strength check it is refused for its length.
        assert!(K::from_key_material(&short).is_err(), "{alg_name}: a short key");
        assert_eq!(
            K::from_key_material_allow_weak(&short).err(),
            Some(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidLength)),
            "{alg_name}: allow_weak must refuse a short key"
        );

        // generate: from a strong enough RNG, and not from a weaker one
        let mut rng =
            FixedSeedRNG::new(core::array::from_fn::<u8, KEY_LEN, _>(|i| DUMMY_SEED[200 + i]));
        let generated = K::generate(&mut rng).expect("generate from a 256-bit RNG");
        assert_eq!(generated.security_strength(), max_strength, "{alg_name}: a generated key");
        let mut weak =
            FixedSeedRNG::new(core::array::from_fn::<u8, KEY_LEN, _>(|i| DUMMY_SEED[200 + i]));
        weak.set_security_strength(SecurityStrength::None);
        match K::generate(&mut weak) {
            Ok(_) => assert!(
                max_strength <= SecurityStrength::None,
                "generate must refuse an RNG below the key's strength"
            ),
            Err(SymmetricCipherError::KeyMaterialError(_)) => {}
            Err(e) => panic!("unexpected error from generate: {e:?}"),
        }
        // ... and not from one that writes fewer bytes than it was asked for
        assert!(K::generate(&mut ShortRNG).is_err(), "generate must refuse a short draw");
    }
}

/// `refusal`, which must be the strict form's refusal for the key type, for comparing the weak
/// form's with.
fn invalid_key_type(refusal: Option<SymmetricCipherError>) -> SymmetricCipherError {
    match refusal {
        Some(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_))) => {}
        other => panic!("must be refused as InvalidKeyType: {other:?}"),
    }
    refusal.unwrap()
}

/// Instance of the test framework.
pub struct TestFrameworkFromAnyKeyMaterial {
    // Put any config options here
}

impl Default for TestFrameworkFromAnyKeyMaterial {
    fn default() -> Self {
        Self::new()
    }
}

impl TestFrameworkFromAnyKeyMaterial {
    /// The suite with its default settings.
    pub fn new() -> Self {
        Self {}
    }

    /// Exercises the [`FromAnyKeyMaterial`] contract for one MAC key type, given a key its
    /// construction accepts (the strength check is what `from_key_material_allow_weak` skips).
    ///
    /// Checks, in order:
    /// * `from_key_material_allow_weak` accepts `key` and produces a working generator;
    /// * at every strength a key can carry, `from_key_material_allow_weak` gives a key that
    ///   reports ([`KeyStrength`](bouncycastle_core::symmetric_key::KeyStrength)) the weaker of it and the construction's, with the caller's
    ///   material left as it was, and a key `from_key_material` accepts reports the
    ///   construction's;
    /// * a key tagged at no security strength is refused by `from_key_material` with
    ///   [`KeyMaterialError::SecurityStrength`];
    /// * a key one step below the construction's strength is refused by `from_key_material` and
    ///   accepted by `from_key_material_allow_weak`;
    /// * material of the wrong [`KeyType`] is refused with [`KeyMaterialError::InvalidKeyType`];
    /// * [`FromAnyKeyMaterial::generate`] draws a usable key, and refuses an RNG that writes
    ///   short.
    pub fn test<const MAC_LEN: usize, K: FromAnyKeyMaterial + MACGenerationKey<MAC_LEN>>(
        &self,
        key: &impl KeyMaterialTrait,
    ) {
        let weak_ok = K::from_key_material_allow_weak(key).expect("allow_weak must accept the key");
        let strength = weak_ok.create_generator().max_security_strength();
        assert_eq!(
            weak_ok.security_strength(),
            SecurityStrength::weaker_of(key.security_strength(), strength),
            "the key operates at the strength of its material, capped at the construction's"
        );
        let mut generator = weak_ok.create_generator();
        generator.do_update(b"Hi There");
        assert_eq!(generator.do_final(), weak_ok.mac(b"Hi There"));

        // a no-security (and non-zero) key is refused at any strength
        let mut key_none =
            KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[0..64], KeyType::MACKey).unwrap();
        key_none.set_security_strength(SecurityStrength::None).unwrap();
        match K::from_key_material(&key_none) {
            Err(MACError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => {}
            _ => panic!("a key of no security strength must be refused as SecurityStrength"),
        }

        // one step below the construction's strength: refused, unless weak keys are allowed.
        // The key takes the caller's length where that fits, so a construction that accepts
        // exactly one length is tested at that length.
        let weak_key_len = |default_len: usize, min_len: usize| match key.key_len() {
            1..=64 => key.key_len().max(min_len),
            _ => default_len,
        };
        let mut low =
            KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..64], KeyType::MACKey).unwrap();
        do_hazardous_operations(&mut low, |low| {
            match strength {
                SecurityStrength::None => {
                    low.set_key_len(weak_key_len(13, 0))?;
                    low.set_security_strength(SecurityStrength::None)
                }
                SecurityStrength::_112bit => {
                    low.set_key_len(weak_key_len(28, 0))?;
                    low.set_security_strength(SecurityStrength::None)
                }
                SecurityStrength::_128bit => {
                    low.set_key_len(weak_key_len(32, 14))?;
                    low.set_security_strength(SecurityStrength::_112bit)
                }
                SecurityStrength::_192bit => {
                    low.set_key_len(weak_key_len(48, 16))?;
                    low.set_security_strength(SecurityStrength::_128bit)
                }
                SecurityStrength::_256bit => {
                    low.set_key_len(weak_key_len(64, 24))?;
                    low.set_security_strength(SecurityStrength::_192bit)
                }
                // `SecurityStrength` is `#[non_exhaustive]`, so this arm is required.
                _ => panic!("unhandled SecurityStrength variant -- add a case for it here"),
            }
        })
        .unwrap();
        // A construction that claims no strength has no step below it: its refused key is the
        // no-strength one.
        assert!(low.security_strength() < strength || strength == SecurityStrength::None);
        match K::from_key_material(&low) {
            Err(MACError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => {}
            _ => panic!("a key below the construction's strength must be refused"),
        }
        let allowed = K::from_key_material_allow_weak(&low).expect("allow_weak must accept it");
        let mut generator = allowed.create_generator();
        generator.do_update(b"Hi There");
        generator.do_final();

        // every strength the key's length carries: taken as it is by allow_weak, and reported
        let len = low.key_len();
        for ss in [
            SecurityStrength::None,
            SecurityStrength::_112bit,
            SecurityStrength::_128bit,
            SecurityStrength::_192bit,
            SecurityStrength::_256bit,
        ] {
            if ss > SecurityStrength::from_bytes(len) {
                continue;
            }
            do_hazardous_operations(&mut low, |low| low.set_security_strength(ss)).unwrap();
            let weak = K::from_key_material_allow_weak(&low).expect("allow_weak must accept it");
            assert_eq!(
                weak.security_strength(),
                SecurityStrength::weaker_of(ss, strength),
                "a key made from {ss:?} material operates at that strength, capped"
            );
            assert_eq!(low.security_strength(), ss, "the caller's material is as it was");
            assert_eq!(low.key_type(), KeyType::MACKey);
            assert_eq!(low.ref_to_bytes(), &DUMMY_SEED[..len]);
            if let Ok(strict) = K::from_key_material(&low) {
                assert!(ss >= strength, "a key below the construction's strength was accepted");
                assert_eq!(strict.security_strength(), strength, "a key made strictly");
            }
        }

        // the wrong key type
        let cipher_key =
            KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..64], KeyType::SymmetricCipherKey)
                .unwrap();
        match K::from_key_material(&cipher_key) {
            Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_))) => {}
            _ => panic!("a key that is not a MAC key must be refused as InvalidKeyType"),
        }
        match K::from_key_material_allow_weak(&cipher_key) {
            Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_))) => {}
            _ => panic!("allow_weak must still refuse a key that is not a MAC key"),
        }

        // generate
        let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 64, _>(|i| DUMMY_SEED[300 + i]));
        let generated = K::generate(&mut rng).expect("generate from a 256-bit RNG");
        assert_eq!(generated.security_strength(), strength, "a generated key");
        let mut generator = generated.create_generator();
        generator.do_update(b"Hi There");
        assert_eq!(generator.do_final(), generated.mac(b"Hi There"));
        assert_ne!(generated.mac(b"Hi There"), weak_ok.mac(b"Hi There"), "a fresh key");
        assert!(K::generate(&mut ShortRNG).is_err(), "generate must refuse a short draw");
    }
}
