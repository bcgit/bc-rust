//! Helpers shared by the `frodokem_fips_*` and `frodokem_integrity_fips_gate_tests` binaries,
//! each of which is one process-global scenario: every gated service of `pqc::frodokem` and
//! `pqc::frodokem_lowmemory`, asked for and either refused or run. The keys are
//! FrodoKEM-976-SHAKE's.

#![allow(dead_code)]

use bouncycastle_core::errors::{KEMError, RNGError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    KEMDecapsulator, KEMEncapsulator, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, RNG,
};
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    FRODOKEM976_CT_LEN, FRODOKEM976_PK_LEN, FRODOKEM976_SK_LEN, FRODOKEM976_SS_LEN,
    FrodoKEM976AESPrivateKey, FrodoKEM976SHAKE, FrodoKEM976SHAKEPrivateKey,
    FrodoKEM976SHAKEPrivateKeyExpanded, FrodoKEM976SHAKEPublicKey,
    FrodoKEM976SHAKEPublicKeyExpanded, FrodoKEMTrait,
};
use bouncycastle_pqc::frodokem_lowmemory as low;
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness as _;
use bouncycastle_pqc::frodokem_lowmemory::{
    FrodoKEM976AESSeedPrivateKey, FrodoKEM976SHAKESeedPrivateKey, FrodoKEMTrait as _,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The lengths of the keys here: a ciphertext, a public key, the standard private key's
/// encoding, a shared secret, a key-generation seed (the seed key's encoding) and the
/// randomness of an encapsulation.
pub const CT_LEN: usize = FRODOKEM976_CT_LEN;
pub const PK_LEN: usize = FRODOKEM976_PK_LEN;
pub const SK_LEN: usize = FRODOKEM976_SK_LEN;
pub const SS_LEN: usize = FRODOKEM976_SS_LEN;
pub const SEED_LEN: usize = low::FRODOKEM976_SK_LEN;
pub const RND_LEN: usize = 72;
/// A ciphertext.
pub type Ct = [u8; CT_LEN];
/// A shared secret.
pub type Ss = KeyMaterial<SS_LEN>;
/// What a refusing gate's panic, and a refused decoding's message, begin with.
pub const REFUSED: &str = "FrodoKEM cannot be used: ";

/// An RNG instantiated at 256 bits, with a key generation's draw in it.
pub fn rng() -> FixedSeedRNG<[u8; 128]> {
    let mut rng = FixedSeedRNG::new(core::array::from_fn(|i| (i as u8).wrapping_mul(167) ^ 0x5a));
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// An RNG that counts what is asked of it and answers each draw as a fresh [`rng`] does.
pub struct CountingRng {
    pub draws: usize,
}

impl CountingRng {
    pub fn new() -> Self {
        Self { draws: 0 }
    }
}

impl RNG for CountingRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.draws += 1;
        rng().next_int()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.draws += 1;
        rng().next_bytes_out(out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.draws += 1;
        rng().fill_keymaterial_out(out)
    }

    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// A shared secret that holds one, for a refusal to clear.
fn filled_ss() -> Ss {
    Ss::from_bytes_as_type(&[0xA5; SS_LEN], KeyType::CryptographicRandom).unwrap()
}

/// A key-generation seed.
pub fn seed() -> KeyMaterial<SEED_LEN> {
    let bytes: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_add(0xa5));
    KeyMaterial::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
}

/// Encapsulation randomness for the hazmat form.
fn randomness() -> KeyMaterial<RND_LEN> {
    let bytes: [u8; RND_LEN] = core::array::from_fn(|i| (i as u8).wrapping_add(0x17));
    KeyMaterial::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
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

/// The keys the services are asked for with: one pair in each form's types.
pub struct Keys {
    pub pk: FrodoKEM976SHAKEPublicKey,
    pub sk: FrodoKEM976SHAKEPrivateKey,
    /// The specification's encoding of `sk`.
    pub encoded: Box<[u8; SK_LEN]>,
    pub low_pk: low::FrodoKEM976SHAKEPublicKey,
    pub low_sk: FrodoKEM976SHAKESeedPrivateKey,
    /// A ciphertext to `pk`.
    pub ct: Box<Ct>,
}

/// The key pair of [`seed`] in both forms, its encoding and a ciphertext to it: made through the
/// gates, so only while the module admits them.
pub fn keys() -> Keys {
    let (pk, sk) = FrodoKEM976SHAKEPrivateKey::from_seed(&seed()).unwrap();
    let (low_pk, low_sk) = FrodoKEM976SHAKESeedPrivateKey::from_seed(&seed()).unwrap();
    let (ct, _): (Ct, Ss) = pk.encaps(&mut rng(), ()).unwrap();
    Keys { pk, encoded: Box::new(sk.encode()), sk, low_pk, low_sk, ct: Box::new(ct) }
}

/// Keys that took no gate to make: private keys that were never filled, which every service
/// refuses at the gate before it looks at the key, and the all-zero public keys: decoding one
/// hashes it, which asks the module-wide gate.
pub fn keys_made_without_a_gate() -> Keys {
    Keys {
        pk: FrodoKEM976SHAKEPublicKey::zeroized(),
        sk: FrodoKEM976SHAKEPrivateKey::zeroized(),
        encoded: Box::new([0u8; SK_LEN]),
        low_pk: low::FrodoKEM976SHAKEPublicKey::zeroized(),
        low_sk: FrodoKEM976SHAKESeedPrivateKey::zeroized(),
        ct: Box::new([0u8; CT_LEN]),
    }
}

/// Every service of `pqc::frodokem` that returns a `KEMError`, asked for once with `keys`, with
/// its name, drawing from `rng`.
pub fn services(keys: &Keys, rng: &mut CountingRng) -> Vec<(&'static str, Result<(), KEMError>)> {
    let Keys { pk, sk, encoded, ct, .. } = keys;
    let mut generated = FrodoKEM976SHAKEPrivateKey::zeroized();
    let mut ct_out = [0u8; CT_LEN];
    let mut ss = Ss::new();
    vec![
        ("generate", FrodoKEM976SHAKEPrivateKey::generate(&mut *rng).map(|_| ())),
        ("generate, AES", FrodoKEM976AESPrivateKey::generate(&mut *rng).map(|_| ())),
        ("generate_out", FrodoKEM976SHAKEPrivateKey::generate_out(&mut *rng, &mut generated)),
        ("from_seed", FrodoKEM976SHAKEPrivateKey::from_seed(&seed()).map(|_| ())),
        ("from_seed_out", FrodoKEM976SHAKEPrivateKey::from_seed_out(&seed(), &mut generated)),
        (
            "keygen_from_seed_and_encoded",
            FrodoKEM976SHAKE::keygen_from_seed_and_encoded(&seed(), encoded).map(|_| ()),
        ),
        ("keypair_consistency_check", FrodoKEM976SHAKE::keypair_consistency_check(pk, sk)),
        (
            "create_encapsulator",
            EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(pk, ()).map(|_| ()),
        ),
        ("encaps", pk.encaps(&mut *rng, ()).map(|_: (Ct, Ss)| ())),
        ("encaps_out", pk.encaps_out(&mut *rng, (), &mut ct_out, &mut ss).map(|_| ())),
        ("encaps_with_randomness", pk.encaps_with_randomness(&randomness()).map(|_: (Ct, Ss)| ())),
        (
            "create_decapsulator",
            DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(sk, ()).map(|_| ()),
        ),
        ("decaps", sk.decaps(ct, ()).map(|_: Ss| ())),
        ("decaps_out", sk.decaps_out(ct, (), &mut ss).map(|_| ())),
    ]
}

/// Every service of `pqc::frodokem_lowmemory` that returns a `KEMError`, as [`services`].
pub fn low_services(
    keys: &Keys,
    rng: &mut CountingRng,
) -> Vec<(&'static str, Result<(), KEMError>)> {
    let Keys { low_pk: pk, low_sk: sk, encoded, ct, .. } = keys;
    let mut generated = FrodoKEM976SHAKESeedPrivateKey::zeroized();
    let mut ct_out = [0u8; CT_LEN];
    let mut ss = Ss::new();
    vec![
        ("low generate", FrodoKEM976SHAKESeedPrivateKey::generate(&mut *rng).map(|_| ())),
        ("low generate, AES", FrodoKEM976AESSeedPrivateKey::generate(&mut *rng).map(|_| ())),
        (
            "low generate_out",
            FrodoKEM976SHAKESeedPrivateKey::generate_out(&mut *rng, &mut generated),
        ),
        ("low from_seed", FrodoKEM976SHAKESeedPrivateKey::from_seed(&seed()).map(|_| ())),
        (
            "low from_seed_out",
            FrodoKEM976SHAKESeedPrivateKey::from_seed_out(&seed(), &mut generated),
        ),
        (
            "low keygen_from_seed_and_encoded",
            low::FrodoKEM976SHAKE::keygen_from_seed_and_encoded(&seed(), encoded).map(|_| ()),
        ),
        ("low keypair_consistency_check", low::FrodoKEM976SHAKE::keypair_consistency_check(pk, sk)),
        ("low pk", sk.pk().map(|_| ())),
        ("low pub_key", sk.pub_key().map(|_| ())),
        (
            "low create_encapsulator",
            EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(pk, ()).map(|_| ()),
        ),
        ("low encaps", pk.encaps(&mut *rng, ()).map(|_: (Ct, Ss)| ())),
        ("low encaps_out", pk.encaps_out(&mut *rng, (), &mut ct_out, &mut ss).map(|_| ())),
        (
            "low encaps_with_randomness",
            pk.encaps_with_randomness(&randomness()).map(|_: (Ct, Ss)| ()),
        ),
        (
            "low create_decapsulator",
            DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(sk, ()).map(|_| ()),
        ),
        ("low decaps", sk.decaps(ct, ()).map(|_: Ss| ())),
        ("low decaps_out", sk.decaps_out(ct, (), &mut ss).map(|_| ())),
    ]
}

/// Every service of both forms is refused with `status`: those that return a `KEMError`, the
/// decoders that return a message, and those that can only panic. `generate_out` leaves its key
/// zeroized, and an `_out` form its buffers.
pub fn assert_every_service_refused(keys: &Keys, status: SelfTestStatus) {
    let refused = Err(KEMError::SelfTestNotPassed(status));
    // No refused service draws from its RNG.
    let mut counted = CountingRng::new();
    let all = services(keys, &mut counted).into_iter().chain(low_services(keys, &mut counted));
    for (name, result) in all {
        assert_eq!(result, refused, "{name}");
    }

    // The standard form.
    let mut generated = keys.sk.clone();
    assert!(FrodoKEM976SHAKEPrivateKey::generate_out(&mut counted, &mut generated).is_err());
    assert!(generated == FrodoKEM976SHAKEPrivateKey::zeroized());
    let mut generated = keys.sk.clone();
    assert!(FrodoKEM976SHAKEPrivateKey::from_seed_out(&seed(), &mut generated).is_err());
    assert!(generated == FrodoKEM976SHAKEPrivateKey::zeroized());
    // Key generation asks the gate before it asks anything of the RNG: one too weak for the
    // parameter set is not what the call reports.
    let mut weak = rng();
    weak.set_security_strength(SecurityStrength::_112bit);
    assert_eq!(FrodoKEM976SHAKEPrivateKey::generate(&mut weak).map(|_| ()), refused);
    assert_eq!(FrodoKEM976SHAKEPrivateKey::generate_out(&mut weak, &mut generated), refused);
    // A shared secret the caller's buffer held is cleared, by encapsulation and decapsulation.
    let (mut ct, mut ss) = ([0xA5u8; CT_LEN], filled_ss());
    assert!(keys.pk.encaps_out(&mut counted, (), &mut ct, &mut ss).is_err());
    assert_eq!(ct, [0u8; CT_LEN]);
    assert_eq!(ss.key_len(), 0);
    let mut ss = filled_ss();
    assert!(keys.sk.decaps_out(&keys.ct, (), &mut ss).is_err());
    assert_eq!(ss.key_len(), 0);

    // A decoder says the module refused whatever it was given: a string of the wrong length
    // too.
    for bytes in [&keys.encoded[..], &keys.encoded[1..]] {
        let e = FrodoKEM976SHAKEPrivateKey::from_bytes(bytes).err().unwrap();
        assert!(e.0.starts_with(REFUSED), "{e:?}");
        let mut decoded = keys.sk.clone();
        let e = FrodoKEM976SHAKEPrivateKey::from_bytes_out(bytes, &mut decoded);
        assert!(e.err().unwrap().0.starts_with(REFUSED));
        assert!(decoded == FrodoKEM976SHAKEPrivateKey::zeroized());
    }
    // A public key is not decoded: its hash is not taken, and a key that was to be written is
    // left all zero. One of the wrong length is refused by the module likewise.
    let pk_bytes = [0x11u8; PK_LEN];
    for bytes in [&pk_bytes[..], &pk_bytes[1..]] {
        let e = FrodoKEM976SHAKEPublicKey::from_bytes(bytes).err().unwrap();
        assert!(e.0.starts_with(REFUSED), "{e:?}");
        let mut decoded = keys.pk.clone();
        let e = FrodoKEM976SHAKEPublicKey::from_bytes_out(bytes, &mut decoded);
        assert!(e.err().unwrap().0.starts_with(REFUSED));
        assert!(decoded == FrodoKEM976SHAKEPublicKey::zeroized());
        assert!(format!("{decoded:?}").ends_with("(no key)"));
    }

    // The low-memory form.
    let mut generated = keys.low_sk.clone();
    assert!(FrodoKEM976SHAKESeedPrivateKey::generate_out(&mut counted, &mut generated).is_err());
    assert!(generated == FrodoKEM976SHAKESeedPrivateKey::zeroized());
    let mut generated = keys.low_sk.clone();
    assert!(FrodoKEM976SHAKESeedPrivateKey::from_seed_out(&seed(), &mut generated).is_err());
    assert!(generated == FrodoKEM976SHAKESeedPrivateKey::zeroized());
    assert_eq!(FrodoKEM976SHAKESeedPrivateKey::generate(&mut weak).map(|_| ()), refused);
    assert_eq!(FrodoKEM976SHAKESeedPrivateKey::generate_out(&mut weak, &mut generated), refused);
    let (mut ct, mut ss) = ([0xA5u8; CT_LEN], filled_ss());
    assert!(keys.low_pk.encaps_out(&mut counted, (), &mut ct, &mut ss).is_err());
    assert_eq!(ct, [0u8; CT_LEN]);
    assert_eq!(ss.key_len(), 0);
    let mut ss = filled_ss();
    assert!(keys.low_sk.decaps_out(&keys.ct, (), &mut ss).is_err());
    assert_eq!(ss.key_len(), 0);

    let seed = seed();
    let seed_bytes: &[u8] = seed.ref_to_bytes();
    for bytes in [seed_bytes, &seed_bytes[1..]] {
        let e = FrodoKEM976SHAKESeedPrivateKey::from_bytes(bytes).err().unwrap();
        assert!(e.0.starts_with(REFUSED), "{e:?}");
        let mut decoded = keys.low_sk.clone();
        let e = FrodoKEM976SHAKESeedPrivateKey::from_bytes_out(bytes, &mut decoded);
        assert!(e.err().unwrap().0.starts_with(REFUSED));
        assert!(decoded == FrodoKEM976SHAKESeedPrivateKey::zeroized());
    }
    for bytes in [&pk_bytes[..], &pk_bytes[1..]] {
        let e = low::FrodoKEM976SHAKEPublicKey::from_bytes(bytes).err().unwrap();
        assert!(e.0.starts_with(REFUSED), "{e:?}");
        let mut decoded = keys.low_pk.clone();
        let e = low::FrodoKEM976SHAKEPublicKey::from_bytes_out(bytes, &mut decoded);
        assert!(e.err().unwrap().0.starts_with(REFUSED));
        assert!(decoded == low::FrodoKEM976SHAKEPublicKey::zeroized());
        assert!(format!("{decoded:?}").ends_with("(no key)"));
    }
    assert_eq!(counted.draws, 0, "a refused service draws nothing");
}

/// The expanded keys: generated, decoded or made from a key, each is
/// refused with `status`, by an error, a message or a panic.
pub fn assert_expanding_refused(keys: &Keys, status: SelfTestStatus) {
    let refused = Err(KEMError::SelfTestNotPassed(status));
    let mut counted = CountingRng::new();
    let mut generated = FrodoKEM976SHAKEPrivateKeyExpanded::zeroized();
    assert_eq!(FrodoKEM976SHAKEPrivateKeyExpanded::generate(&mut counted).map(|_| ()), refused);
    assert_eq!(
        FrodoKEM976SHAKEPrivateKeyExpanded::generate_out(&mut counted, &mut generated),
        refused
    );
    assert_eq!(FrodoKEM976SHAKEPrivateKeyExpanded::from_seed(&seed()).map(|_| ()), refused);
    assert_eq!(FrodoKEM976SHAKEPrivateKeyExpanded::from_seed_out(&seed(), &mut generated), refused);
    assert_eq!(counted.draws, 0, "a refused key generation draws nothing");
    let pk_encoded = PublicKey::<PK_LEN>::encode(&keys.pk);
    for cut in [0, 1] {
        let e = FrodoKEM976SHAKEPrivateKeyExpanded::from_bytes(&keys.encoded[cut..]).err().unwrap();
        assert!(e.0.starts_with(REFUSED), "{e:?}");
        let e = FrodoKEM976SHAKEPublicKeyExpanded::from_bytes(&pk_encoded[cut..]).err().unwrap();
        assert!(e.0.starts_with(REFUSED), "{e:?}");
    }
    let message = panic_message(|| FrodoKEM976SHAKEPublicKeyExpanded::from(&keys.pk));
    assert!(message.starts_with(REFUSED), "{message}");
    let message = panic_message(|| FrodoKEM976SHAKEPrivateKeyExpanded::from(&keys.sk));
    assert!(message.starts_with(REFUSED), "{message}");
}

/// The expanded forms of `keys`, made while the module admits them.
pub fn expanded(
    keys: &Keys,
) -> (FrodoKEM976SHAKEPublicKeyExpanded, FrodoKEM976SHAKEPrivateKeyExpanded) {
    (
        FrodoKEM976SHAKEPublicKeyExpanded::from(&keys.pk),
        FrodoKEM976SHAKEPrivateKeyExpanded::from(&keys.sk),
    )
}

/// Expanded keys made before a failure make no worker, give no ciphertext and no shared secret,
/// and the private one is not written out; both are still copied and printed.
pub fn assert_expanded_keys_refused(
    epk: &FrodoKEM976SHAKEPublicKeyExpanded,
    esk: &FrodoKEM976SHAKEPrivateKeyExpanded,
    ct: &Ct,
    status: SelfTestStatus,
) {
    let refused = Err(KEMError::SelfTestNotPassed(status));
    let mut counted = CountingRng::new();
    let (mut out, mut ss) = ([0xA5u8; CT_LEN], filled_ss());
    assert_eq!(
        EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(epk, ()).map(|_| ()),
        refused
    );
    assert_eq!(epk.encaps(&mut counted, ()).map(|_: (Ct, Ss)| ()), refused);
    assert_eq!(epk.encaps_out(&mut counted, (), &mut out, &mut ss).map(|_| ()), refused);
    assert_eq!(out, [0u8; CT_LEN]);
    assert_eq!(ss.key_len(), 0);
    assert_eq!(counted.draws, 0, "a refused encapsulation draws nothing");
    assert_eq!(epk.encaps_with_randomness(&randomness()).map(|_: (Ct, Ss)| ()), refused);
    assert_eq!(
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(esk, ()).map(|_| ()),
        refused
    );
    assert_eq!(esk.decaps(ct, ()).map(|_: Ss| ()), refused);
    let mut ss = filled_ss();
    assert_eq!(esk.decaps_out(ct, (), &mut ss).map(|_| ()), refused);
    assert_eq!(ss.key_len(), 0);
    let message = panic_message(|| PrivateKey::<SK_LEN>::encode(esk));
    assert!(message.starts_with(REFUSED), "{message}");

    assert!(epk.clone() == *epk);
    assert!(esk.clone() == *esk);
    assert!(*esk.pk().unwrap() == *epk.pk());
    assert!(!format!("{epk:?} {esk:?}").is_empty());
}

/// A private key is not written out, in either form, as itself or as its seed, and an `_out`
/// form leaves its buffer zeroized.
pub fn assert_private_key_encoding_refused(keys: &Keys) {
    let Keys { sk, low_sk, .. } = keys;
    let message = panic_message(|| PrivateKey::<SK_LEN>::encode(sk));
    assert!(message.starts_with(REFUSED), "{message}");
    let mut out = Box::new([0xA5u8; SK_LEN]);
    let message = panic_message(|| sk.encode_out(&mut out));
    assert!(message.starts_with(REFUSED), "{message}");
    assert_eq!(out[..], [0u8; SK_LEN]);

    let message = panic_message(|| PrivateKey::<SEED_LEN>::encode(low_sk));
    assert!(message.starts_with(REFUSED), "{message}");
    let mut seed_out = [0xA5u8; SEED_LEN];
    let message = panic_message(|| low_sk.encode_out(&mut seed_out));
    assert!(message.starts_with(REFUSED), "{message}");
    assert_eq!(seed_out, [0u8; SEED_LEN]);
    let message = panic_message(|| low_sk.seed::<SEED_LEN>());
    assert!(message.starts_with(REFUSED), "{message}");
    let message = panic_message(|| low_sk.encode_full_sk::<SK_LEN>());
    assert!(message.starts_with(REFUSED), "{message}");
    let mut out = Box::new([0xA5u8; SK_LEN]);
    let message = panic_message(|| low_sk.encode_full_sk_out(&mut out));
    assert!(message.starts_with(REFUSED), "{message}");
    assert_eq!(out[..], [0u8; SK_LEN]);
}

/// A private key is written out, in both forms, as itself and as its seed.
pub fn assert_private_key_encoding_admitted(keys: &Keys) {
    let Keys { sk, low_sk, encoded, .. } = keys;
    let mut out = Box::new([0xA5u8; SK_LEN]);
    assert_eq!(sk.encode_out(&mut out), SK_LEN);
    assert_eq!(out, *encoded);
    let mut out = Box::new([0xA5u8; SK_LEN]);
    assert_eq!(low_sk.encode_full_sk_out(&mut out), SK_LEN);
    assert_eq!(out, *encoded);
    let mut seed_out = [0u8; SEED_LEN];
    assert_eq!(low_sk.encode_out(&mut seed_out), SEED_LEN);
    assert_eq!(seed_out, PrivateKey::<SEED_LEN>::encode(low_sk));
}

/// What needs no gate still answers, in both forms: a public key encodes, a standard private
/// key hands out the public key it holds, and keys are made all zero, copied, compared and
/// printed, a public key with the identifier it had when it was made. (Decoding a public key
/// takes its hash.)
pub fn assert_ungated_services_run(keys: &Keys) {
    let Keys { pk, sk, low_pk, low_sk, .. } = keys;
    let encoded: [u8; PK_LEN] = pk.encode();
    assert!(pk.clone() == *pk);
    assert_eq!(format!("{:?}", pk.clone()), format!("{pk:?}"));
    let mut out = [0u8; PK_LEN];
    assert_eq!(pk.encode_out(&mut out), PK_LEN);
    assert_eq!(out, encoded);
    assert!(sk.clone() == *sk);
    if *sk != FrodoKEM976SHAKEPrivateKey::zeroized() {
        assert!(sk.pk().unwrap() == pk);
        assert!(sk.pub_key().unwrap() == *pk);
    }
    assert!(!format!("{sk:?} {sk} {pk:?} {pk}").is_empty());

    let low_encoded: [u8; PK_LEN] = low_pk.encode();
    assert!(low_pk.clone() == *low_pk);
    assert_eq!(format!("{:?}", low_pk.clone()), format!("{low_pk:?}"));
    assert_eq!(low_pk.encode_out(&mut out), PK_LEN);
    assert_eq!(out, low_encoded);
    assert!(low_sk.clone() == *low_sk);
    assert!(!format!("{low_sk:?} {low_sk} {low_pk:?} {low_pk}").is_empty());
}

/// A public key decodes in both forms, by value and into a key the caller holds, to a key that
/// is equal and shows the identifier of the private key.
pub fn assert_public_key_decodes(keys: &Keys) {
    let Keys { pk, sk, low_pk, low_sk, .. } = keys;
    let id = |shown: String| shown[shown.find('(').unwrap()..].to_string();
    let encoded: [u8; PK_LEN] = pk.encode();
    let mut decoded = FrodoKEM976SHAKEPublicKey::zeroized();
    FrodoKEM976SHAKEPublicKey::from_bytes_out(&encoded, &mut decoded).unwrap();
    for decoded in [decoded, FrodoKEM976SHAKEPublicKey::from_bytes(&encoded).unwrap()] {
        assert!(decoded == *pk);
        assert_eq!(format!("{decoded:?}"), format!("{pk:?}"));
    }
    assert_eq!(id(format!("{pk:?}")), id(format!("{sk:?}")));

    let mut decoded = low::FrodoKEM976SHAKEPublicKey::zeroized();
    low::FrodoKEM976SHAKEPublicKey::from_bytes_out(&encoded, &mut decoded).unwrap();
    for decoded in [decoded, low::FrodoKEM976SHAKEPublicKey::from_bytes(&encoded).unwrap()] {
        assert!(decoded == *low_pk);
        assert_eq!(format!("{decoded:?}"), format!("{low_pk:?}"));
    }
    assert_eq!(id(format!("{low_pk:?}")), id(format!("{low_sk:?}")));
    assert_eq!(id(format!("{low_pk:?}")), id(format!("{pk:?}")));
}

/// Every service runs, in both forms: keys are generated, decoded and expanded, each way of
/// encapsulating gives a ciphertext its way of decapsulating recovers the secret of, and a
/// private key encodes.
pub fn assert_every_service_admitted() {
    let keys = keys();
    let mut counted = CountingRng::new();
    let all = services(&keys, &mut counted).into_iter().chain(low_services(&keys, &mut counted));
    for (name, result) in all {
        assert_eq!(result, Ok(()), "{name}");
    }
    assert_eq!(counted.draws, 10, "one draw for each key generation and encapsulation");
    assert_public_key_decodes(&keys);
    let Keys { pk, sk, encoded, low_pk, low_sk, .. } = &keys;
    assert!(FrodoKEM976SHAKEPrivateKey::from_bytes(&encoded[..]).unwrap() == *sk);
    let seed = seed();
    let seed_bytes: &[u8] = seed.ref_to_bytes();
    assert!(FrodoKEM976SHAKESeedPrivateKey::from_bytes(seed_bytes).unwrap() == *low_sk);
    assert!(low_sk.seed::<SEED_LEN>() == seed);
    assert_eq!(PrivateKey::<SEED_LEN>::encode(low_sk)[..], *seed_bytes);
    assert_eq!(low_sk.encode_full_sk::<SK_LEN>(), **encoded);
    assert!(low_sk.pk().unwrap() == *low_pk);

    // Across the forms, by value and into buffers, and through the workers.
    let (ct, ss): (Ct, Ss) = pk.encaps(&mut rng(), ()).unwrap();
    assert!(low_sk.decaps(&ct, ()).unwrap() == ss);
    let (ct, ss): (Ct, Ss) = low_pk.encaps_with_randomness(&randomness()).unwrap();
    let mut out = Ss::new();
    sk.decaps_out(&ct, (), &mut out).unwrap();
    assert!(out == ss);
    let made = workers(&keys);
    let (ct, ss): (Ct, Ss) = made.encapsulator.encaps(&mut rng()).unwrap();
    assert!(made.low_decapsulator.decaps(&ct).unwrap() == ss);
    let (ct, ss): (Ct, Ss) = made.low_encapsulator.encaps(&mut rng()).unwrap();
    assert!(made.decapsulator.decaps(&ct).unwrap() == ss);

    {
        let (epk, esk) = expanded(&keys);
        assert!(FrodoKEM976SHAKEPrivateKeyExpanded::from_bytes(&encoded[..]).unwrap() == esk);
        let pk_encoded = PublicKey::<PK_LEN>::encode(pk);
        assert!(FrodoKEM976SHAKEPublicKeyExpanded::from_bytes(&pk_encoded).unwrap() == epk);
        let (_, generated) = FrodoKEM976SHAKEPrivateKeyExpanded::from_seed(&seed).unwrap();
        assert!(generated == esk);
        let (ct, ss): (Ct, Ss) = epk.encaps(&mut rng(), ()).unwrap();
        assert!(esk.decaps(&ct, ()).unwrap() == ss);
    }
}

/// The workers of both forms, made while the module admits them.
pub struct Workers<'k> {
    pub encapsulator:
        <FrodoKEM976SHAKEPublicKey as EncapsulatingKey<(), CT_LEN, SS_LEN>>::Encapsulator<'k>,
    pub decapsulator:
        <FrodoKEM976SHAKEPrivateKey as DecapsulatingKey<(), CT_LEN, SS_LEN>>::Decapsulator<'k>,
    pub low_encapsulator:
        <low::FrodoKEM976SHAKEPublicKey as EncapsulatingKey<(), CT_LEN, SS_LEN>>::Encapsulator<'k>,
    pub low_decapsulator:
        <FrodoKEM976SHAKESeedPrivateKey as DecapsulatingKey<(), CT_LEN, SS_LEN>>::Decapsulator<'k>,
}

/// One of each worker over `keys`.
pub fn workers(keys: &Keys) -> Workers<'_> {
    Workers {
        encapsulator: EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(&keys.pk, ())
            .unwrap(),
        decapsulator: DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(&keys.sk, ())
            .unwrap(),
        low_encapsulator: EncapsulatingKey::<(), CT_LEN, SS_LEN>::create_encapsulator(
            &keys.low_pk,
            (),
        )
        .unwrap(),
        low_decapsulator: DecapsulatingKey::<(), CT_LEN, SS_LEN>::create_decapsulator(
            &keys.low_sk,
            (),
        )
        .unwrap(),
    }
}

/// Workers made before a failure give nothing after it, and leave their buffers zeroized.
pub fn assert_workers_stopped(workers: &Workers<'_>, ct: &Ct, status: SelfTestStatus) {
    let refused = Err(KEMError::SelfTestNotPassed(status));
    let mut counted = CountingRng::new();
    let (mut out, mut ss) = ([0xA5u8; CT_LEN], filled_ss());
    assert_eq!(workers.encapsulator.encaps(&mut counted).map(|_: (Ct, Ss)| ()), refused);
    assert_eq!(
        workers.encapsulator.encaps_out(&mut counted, &mut out, &mut ss).map(|_| ()),
        refused
    );
    assert_eq!(out, [0u8; CT_LEN]);
    assert_eq!(workers.decapsulator.decaps(ct).map(|_: Ss| ()), refused);
    assert_eq!(workers.decapsulator.decaps_out(ct, &mut ss).map(|_| ()), refused);

    let mut out = [0xA5u8; CT_LEN];
    assert_eq!(workers.low_encapsulator.encaps(&mut counted).map(|_: (Ct, Ss)| ()), refused);
    assert_eq!(
        workers.low_encapsulator.encaps_out(&mut counted, &mut out, &mut ss).map(|_| ()),
        refused
    );
    assert_eq!(out, [0u8; CT_LEN]);
    assert_eq!(workers.low_decapsulator.decaps(ct).map(|_: Ss| ()), refused);
    assert_eq!(workers.low_decapsulator.decaps_out(ct, &mut ss).map(|_| ()), refused);
    assert_eq!(counted.draws, 0, "a stopped worker draws nothing");
}
