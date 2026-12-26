//! Helpers shared by the `mlkem_fips_*` test binaries, each of which is one process-global
//! scenario: every gated service of `pqc::mlkem`, asked for and either refused or run.

#![allow(dead_code)]

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    KEMDecapsulator, KEMEncapsulator, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey,
};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pqc::mlkem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::mlkem::{
    KDFParams, KeyLen, MLKEM512, MLKEM512_CT_LEN, MLKEM512_PK_LEN, MLKEM512_SK_LEN,
    MLKEM512PrivateKey, MLKEM512PrivateKeyExpanded, MLKEM512PublicKey, MLKEM512PublicKeyExpanded,
    MLKEM768PrivateKey, MLKEMPrivateKeyTrait, MLKEMPublicKeyTrait, MLKEMTrait,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The ciphertext length of the keys here.
pub const CT_LEN: usize = MLKEM512_CT_LEN;
/// A ciphertext.
pub type Ct = [u8; CT_LEN];
/// What a refusing gate's panic begins with.
pub const REFUSED: &str = "ML-KEM cannot be used: ";

/// An RNG instantiated at 256 bits.
pub fn rng() -> FixedSeedRNG<[u8; 64]> {
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// A key-generation seed.
pub fn seed() -> KeyMaterial<64> {
    let mut seed = KeyMaterial::<64>::from_bytes_as_type(&[0xa5; 64], KeyType::Seed).unwrap();
    seed.set_security_strength(SecurityStrength::_256bit).unwrap();
    seed
}

/// Encapsulation randomness for the hazmat form.
fn m() -> KeyMaterial<32> {
    let mut m = KeyMaterial::<32>::from_bytes_as_type(&[0x17; 32], KeyType::Seed).unwrap();
    m.set_security_strength(SecurityStrength::_256bit).unwrap();
    m
}

/// The message of a panic `f` must raise.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => panic!("the call did not panic"),
        Err(payload) => payload,
    };
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => payload.downcast::<&'static str>().map(|m| m.to_string()).unwrap(),
    }
}

/// The keys the services are asked for with.
pub struct Keys {
    /// `None` where none could be decoded: see [`keys_made_without_a_gate`].
    pub pk: Option<MLKEM512PublicKey>,
    pub sk: MLKEM512PrivateKey,
    /// The FIPS 203 encoding of `sk`.
    pub encoded: [u8; MLKEM512_SK_LEN],
    /// A ciphertext to `pk`.
    pub ct: Ct,
}

impl Keys {
    /// The public key, of keys that have one.
    pub fn pk(&self) -> &MLKEM512PublicKey {
        self.pk.as_ref().expect("these keys have a public key")
    }
}

/// A key pair of [`seed`], its encoding and a ciphertext to it: made through the gates, so only
/// while the module admits them.
pub fn keys() -> Keys {
    let (pk, sk) = MLKEM512PrivateKey::from_seed(&seed()).unwrap();
    let (ct, _) = pk.encaps(&mut rng(), ()).unwrap();
    Keys { pk: Some(pk), encoded: sk.encode(), sk, ct }
}

/// Keys that took no gate to make: a private key that was never filled, which every service
/// refuses at the gate before it looks at the key. There is no public key among them: decoding
/// one hashes it, which asks the module-wide gate and runs the SHA-3 self-test.
pub fn keys_made_without_a_gate() -> Keys {
    Keys {
        pk: None,
        sk: MLKEM512PrivateKey::zeroized(),
        encoded: [0u8; MLKEM512_SK_LEN],
        ct: [0u8; CT_LEN],
    }
}

/// [`keys_made_without_a_gate`] with the public key the all-zero encoding decodes to, which
/// takes the SHA-3 self-test and not ML-KEM's: to be made while the module admits it.
pub fn keys_made_without_mlkem() -> Keys {
    let pk = MLKEM512PublicKey::from_bytes(&[0u8; MLKEM512_PK_LEN]).unwrap();
    Keys { pk: Some(pk), ..keys_made_without_a_gate() }
}

/// Every service of the module that returns a `KEMError`, asked for once with `keys`, with its
/// name; those that take a public key only of keys that have one.
pub fn services(keys: &Keys) -> Vec<(&'static str, Result<(), KEMError>)> {
    let Keys { pk, sk, encoded, ct } = keys;
    let pk = pk.as_ref();
    let hkdf = HKDFDescription::<SHA256>::new();
    let kdf = || KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    let mut generated = MLKEM512PrivateKey::zeroized();
    let mut ct_out = [0u8; CT_LEN];
    let mut ss = KeyMaterial::<32>::new();
    let mut services = vec![
        ("generate", MLKEM512PrivateKey::generate(&mut rng()).map(|_| ())),
        ("generate, ML-KEM-768", MLKEM768PrivateKey::generate(&mut rng()).map(|_| ())),
        ("generate_out", MLKEM512PrivateKey::generate_out(&mut rng(), &mut generated)),
        ("from_seed", MLKEM512PrivateKey::from_seed(&seed()).map(|_| ())),
        ("from_seed_out", MLKEM512PrivateKey::from_seed_out(&seed(), &mut generated)),
        (
            "keygen_from_seed_and_encoded",
            MLKEM512::keygen_from_seed_and_encoded(&seed(), encoded).map(|_| ()),
        ),
        ("decaps_from_seed", MLKEM512::decaps_from_seed(&seed(), ct).map(|_| ())),
        ("sk_decode", MLKEM512PrivateKey::sk_decode(encoded).map(|_| ())),
        ("expanded sk_decode", MLKEM512PrivateKeyExpanded::sk_decode(encoded).map(|_| ())),
        (
            "create_decapsulator",
            DecapsulatingKey::<(), CT_LEN, 32>::create_decapsulator(sk, ()).map(|_| ()),
        ),
        ("decaps", sk.decaps(ct, ()).map(|_| ())),
        ("decaps_out", sk.decaps_out(ct, (), &mut ss).map(|_| ())),
        (
            "KDF create_decapsulator",
            DecapsulatingKey::<_, CT_LEN, 32>::create_decapsulator(sk, kdf()).map(|_| ()),
        ),
        ("KDF decaps", sk.decaps(ct, kdf()).map(|_: KeyMaterial<32>| ())),
        ("KDF decaps_out", sk.decaps_out(ct, kdf(), &mut ss).map(|_| ())),
    ];
    if let Some(pk) = pk {
        services.extend([
            (
                "expanded pk_decode",
                MLKEM512PublicKeyExpanded::pk_decode(&PublicKey::encode(pk)).map(|_| ()),
            ),
            ("keypair_consistency_check", MLKEM512::keypair_consistency_check(pk, sk)),
            ("create_encapsulator", pk.create_encapsulator(()).map(|_| ())),
            ("encaps", EncapsulatingKey::<(), CT_LEN, 32>::encaps(pk, &mut rng(), ()).map(|_| ())),
            ("encaps_out", pk.encaps_out(&mut rng(), (), &mut ct_out, &mut ss).map(|_| ())),
            ("encaps_with_randomness", pk.encaps_with_randomness(&m()).map(|_: (Ct, _)| ())),
            ("KDF create_encapsulator", pk.create_encapsulator(kdf()).map(|_| ())),
            ("KDF encaps", pk.encaps(&mut rng(), kdf()).map(|_: (Ct, _)| ())),
            ("KDF encaps_out", pk.encaps_out(&mut rng(), kdf(), &mut ct_out, &mut ss).map(|_| ())),
        ]);
    }
    services
}

/// Every service is refused with `status`: those that return a `KEMError`, the decoders that
/// return a message, and those that can only panic. `generate_out` leaves its key zeroized, and
/// an `_out` form its buffers.
pub fn assert_every_service_refused(keys: &Keys, status: SelfTestStatus) {
    for (name, result) in services(keys) {
        assert_eq!(result, Err(KEMError::SelfTestNotPassed(status)), "{name}");
    }
    let mut generated = keys.sk.clone();
    assert!(MLKEM512PrivateKey::generate_out(&mut rng(), &mut generated).is_err());
    assert!(generated == MLKEM512PrivateKey::zeroized());
    // Key generation asks the gate before it asks anything of the RNG: one too weak for the
    // parameter set is not what the call reports.
    let refused = Err(KEMError::SelfTestNotPassed(status));
    let mut weak = rng();
    weak.set_security_strength(SecurityStrength::_112bit);
    assert_eq!(MLKEM512PrivateKey::generate(&mut weak).map(|_| ()), refused);
    assert_eq!(MLKEM512PrivateKey::generate_out(&mut weak, &mut generated), refused);
    let (mut ct, mut ss) = ([0xA5u8; CT_LEN], KeyMaterial::<32>::new());
    if let Some(pk) = &keys.pk {
        assert!(pk.encaps_out(&mut rng(), (), &mut ct, &mut ss).is_err());
        assert_eq!(ct, [0u8; CT_LEN]);
    }
    // A public key is not decoded: its hash is not taken.
    let encoded_pk = keys.pk.as_ref().map_or([0u8; MLKEM512_PK_LEN], PublicKey::encode);
    let e = MLKEM512PublicKey::from_bytes(&encoded_pk).err().unwrap();
    assert!(e.0.starts_with(REFUSED), "{e:?}");
    assert_eq!(
        MLKEM512PublicKey::pk_decode(&encoded_pk).map(|_| ()),
        Err(KEMError::SelfTestNotPassed(status))
    );

    let not_operational = |message: &str| message.starts_with(REFUSED);
    let e = MLKEM512PrivateKey::from_bytes(&keys.encoded).err().unwrap();
    assert!(not_operational(e.0), "{e:?}");
    let e = MLKEM512PrivateKeyExpanded::from_bytes(&keys.encoded).err().unwrap();
    assert!(not_operational(e.0), "{e:?}");
    let e = MLKEM512PublicKeyExpanded::from_bytes(&encoded_pk).err().unwrap();
    assert!(not_operational(e.0), "{e:?}");

    if let Some(pk) = &keys.pk {
        let message = panic_message(|| MLKEM512PublicKeyExpanded::from(pk));
        assert!(message.starts_with(REFUSED), "{message}");
    }
    let message = panic_message(|| MLKEM512PrivateKeyExpanded::from(&keys.sk));
    assert!(message.starts_with(REFUSED), "{message}");
}

/// The expanded forms of `keys`, made while the module admits them.
pub fn expanded(keys: &Keys) -> (MLKEM512PublicKeyExpanded, MLKEM512PrivateKeyExpanded) {
    (MLKEM512PublicKeyExpanded::from(keys.pk()), MLKEM512PrivateKeyExpanded::from(&keys.sk))
}

/// Expanded keys made before a failure make no worker, with a KDF pairing or without.
pub fn assert_expanded_keys_refused(
    epk: &MLKEM512PublicKeyExpanded,
    esk: &MLKEM512PrivateKeyExpanded,
    status: SelfTestStatus,
) {
    let hkdf = HKDFDescription::<SHA256>::new();
    let kdf = || KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    let refused = Err(KEMError::SelfTestNotPassed(status));
    assert_eq!(
        EncapsulatingKey::<(), CT_LEN, 32>::create_encapsulator(epk, ()).map(|_| ()),
        refused
    );
    assert_eq!(
        EncapsulatingKey::<_, CT_LEN, 32>::create_encapsulator(epk, kdf()).map(|_| ()),
        refused
    );
    assert_eq!(
        DecapsulatingKey::<(), CT_LEN, 32>::create_decapsulator(esk, ()).map(|_| ()),
        refused
    );
    assert_eq!(
        DecapsulatingKey::<_, CT_LEN, 32>::create_decapsulator(esk, kdf()).map(|_| ()),
        refused
    );
}

/// A private key is not written out, as itself or as its seed, and `encode_out` leaves its
/// buffer zeroized.
pub fn assert_private_key_encoding_refused(sk: &MLKEM512PrivateKey) {
    let message = panic_message(|| sk.encode());
    assert!(message.starts_with(REFUSED), "{message}");
    let mut out = [0xA5u8; MLKEM512_SK_LEN];
    let message = panic_message(|| sk.encode_out(&mut out));
    assert!(message.starts_with(REFUSED), "{message}");
    assert_eq!(out, [0u8; MLKEM512_SK_LEN]);
    let message = panic_message(|| sk.seed());
    assert!(message.starts_with(REFUSED), "{message}");
}

/// What needs no gate still answers: a public key encodes, and keys are copied, compared and
/// printed, a public key with the identifier it had when it was made. (Decoding a public key
/// takes its hash, and [`MLKEMPublicKeyTrait::compute_hash`] is SHA-3's to refuse.)
pub fn assert_ungated_services_run(keys: &Keys) {
    assert!(keys.sk.clone() == keys.sk);
    assert!(!format!("{:?}", keys.sk).is_empty());
    let _ = MLKEM512PrivateKey::zeroized();
    let Some(pk) = &keys.pk else { return };
    let _: [u8; MLKEM512_PK_LEN] = pk.encode();
    assert!(pk.clone() == *pk);
    assert_eq!(format!("{:?}", pk.clone()), format!("{pk:?}"));
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
}

/// A public key decodes, to a key that is equal and shows the identifier of the private key.
pub fn assert_public_key_decodes(keys: &Keys) {
    let pk = keys.pk();
    let encoded: [u8; MLKEM512_PK_LEN] = pk.encode();
    for decoded in [
        MLKEM512PublicKey::from_bytes(&encoded).unwrap(),
        MLKEM512PublicKey::pk_decode(&encoded).unwrap(),
    ] {
        assert!(decoded == *pk);
        assert_eq!(format!("{decoded:?}"), format!("{pk:?}"));
    }
    let id = |shown: String| shown[shown.find('(').unwrap()..].to_string();
    assert_eq!(id(format!("{pk:?}")), id(format!("{:?}", keys.sk)));
}

/// Every service runs: keys are generated, decoded and expanded, each way of encapsulating gives
/// a ciphertext its way of decapsulating recovers the secret of, and a private key encodes.
pub fn assert_every_service_admitted() {
    let keys = keys();
    for (name, result) in services(&keys) {
        assert_eq!(result, Ok(()), "{name}");
    }
    assert_public_key_decodes(&keys);
    let Keys { sk, encoded, .. } = &keys;
    let pk = keys.pk();
    assert!(MLKEM512PrivateKey::from_bytes(encoded).unwrap() == *sk);
    assert!(sk.seed().is_some());
    let (epk, esk) = (MLKEM512PublicKeyExpanded::from(pk), MLKEM512PrivateKeyExpanded::from(sk));
    assert!(MLKEM512PrivateKeyExpanded::from_bytes(encoded).unwrap() == esk);
    assert!(MLKEM512PublicKeyExpanded::from_bytes(&PublicKey::encode(pk)).unwrap() == epk);

    // Each form of each key, by value and into buffers.
    let (ct, ss): (Ct, _) = pk.encaps(&mut rng(), ()).unwrap();
    assert!(sk.decaps(&ct, ()).unwrap() == ss);
    assert!(esk.decaps(&ct, ()).unwrap() == ss);
    let (ct, ss): (Ct, _) = epk.encaps(&mut rng(), ()).unwrap();
    let mut out = KeyMaterial::<32>::new();
    sk.decaps_out(&ct, (), &mut out).unwrap();
    assert!(out == ss);
    let (ct, ss): (Ct, _) = epk.encaps_with_randomness(&m()).unwrap();
    assert!(MLKEM512::decaps_from_seed(&seed(), &ct).unwrap() == ss);

    // Through the workers, plain and with HKDF.
    let encapsulator = pk.create_encapsulator(()).unwrap();
    let decapsulator = DecapsulatingKey::<(), CT_LEN, 32>::create_decapsulator(sk, ()).unwrap();
    let (ct, ss): (Ct, _) = encapsulator.encaps(&mut rng()).unwrap();
    assert!(decapsulator.decaps(&ct).unwrap() == ss);
    let hkdf = HKDFDescription::<SHA256>::new();
    let kdf = || KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    let (ct, ss): (Ct, KeyMaterial<32>) = pk.encaps(&mut rng(), kdf()).unwrap();
    assert!(esk.decaps(&ct, kdf()).unwrap() == ss);
}

/// The workers of the module, made while it admits them.
pub struct Workers<'k> {
    pub encapsulator: <MLKEM512PublicKey as EncapsulatingKey<(), CT_LEN, 32>>::Encapsulator<'k>,
    pub decapsulator: <MLKEM512PrivateKey as DecapsulatingKey<(), CT_LEN, 32>>::Decapsulator<'k>,
}

/// One of each worker over `keys`.
pub fn workers(keys: &Keys) -> Workers<'_> {
    Workers {
        encapsulator: keys.pk().create_encapsulator(()).unwrap(),
        decapsulator: DecapsulatingKey::<(), CT_LEN, 32>::create_decapsulator(&keys.sk, ())
            .unwrap(),
    }
}

/// Workers made before a failure give nothing after it, and leave their buffers zeroized.
pub fn assert_workers_stopped(workers: &Workers<'_>, ct: &Ct, status: SelfTestStatus) {
    let refused = Err(KEMError::SelfTestNotPassed(status));
    assert_eq!(workers.encapsulator.encaps(&mut rng()).map(|_: (Ct, _)| ()), refused);
    let (mut out, mut ss) = ([0xA5u8; CT_LEN], KeyMaterial::<32>::new());
    assert_eq!(workers.encapsulator.encaps_out(&mut rng(), &mut out, &mut ss).map(|_| ()), refused);
    assert_eq!(out, [0u8; CT_LEN]);
    assert_eq!(workers.decapsulator.decaps(ct).map(|_| ()), refused);
    assert_eq!(workers.decapsulator.decaps_out(ct, &mut ss).map(|_| ()), refused);
}
