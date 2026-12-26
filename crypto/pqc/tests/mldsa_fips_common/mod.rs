//! Helpers shared by the `mldsa_fips_*` and `mldsa_lowmemory_fips_*` test binaries, each of
//! which is one process-global scenario over one of the two ML-DSA modules: every gated service,
//! asked for and either refused or run. The module is the binary's `form`, which names its types
//! and adds what only it has.

#![allow(dead_code)]

use crate::form::{
    self, Alg, HashMLDSASigner, HashMLDSAVerifier, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait,
    MLDSASigner, MLDSATrait, MLDSAVerifier, PK_LEN, Params, Pk, REFUSED, SIG_LEN, SK_LEN, Sk, Sk65,
};
use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicPreHashSigningKey, DeterministicSigningKey,
    OneShotSigningKey, OneShotVerifyingKey, PreHashSigningKey, PreHashVerifyingKey, SigningKey,
    VerifyingKey,
};
use bouncycastle_core::traits::{
    HashOneShot, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, RNG, SignatureSigner,
    SignatureVerifier,
};
use bouncycastle_digest::sha2::SHA256;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// A signature.
pub type Sig = [u8; SIG_LEN];
/// The pre-hash the HashML-DSA services here run under.
pub type H = SHA256;

/// A key pair and what its services are asked for with.
pub struct Keys {
    pub pk: Pk,
    pub sk: Sk,
    /// The private key in the encoding of FIPS 204, Algorithm 24.
    pub encoded: [u8; form::FULL_SK_LEN],
    /// The message representative of `b"message"` under the empty context.
    pub mu: [u8; 64],
    /// The pre-hash of `b"message"`.
    pub ph: [u8; 32],
    /// The key's ML-DSA signature of `b"message"`, and its HashML-DSA one.
    pub sig: Sig,
    pub hash_sig: Sig,
}

/// An RNG instantiated at 256 bits.
pub fn rng() -> FixedSeedRNG<[u8; 64]> {
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

/// [`rng`], counting what is drawn from it.
pub struct CountingRng {
    rng: FixedSeedRNG<[u8; 64]>,
    pub draws: usize,
}

impl CountingRng {
    pub fn new() -> Self {
        Self { rng: rng(), draws: 0 }
    }
}

impl RNG for CountingRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.draws += 1;
        self.rng.next_int()
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.draws += 1;
        self.rng.next_bytes_out(out)
    }

    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        self.draws += 1;
        self.rng.fill_keymaterial_out(out)
    }

    fn security_strength(&self) -> SecurityStrength {
        self.rng.security_strength()
    }
}

/// A seed 𝜉.
pub fn seed() -> KeyMaterial<32> {
    let mut seed = KeyMaterial::<32>::from_bytes_as_type(&[0xa5; 32], KeyType::Seed).unwrap();
    seed.set_security_strength(SecurityStrength::_256bit).unwrap();
    seed
}

/// The key pair of [`seed`] with its signatures, which the module must admit to make.
pub fn keys() -> Keys {
    let (pk, sk) = Sk::from_seed(&seed()).unwrap();
    let hsk = sk.as_prehash::<H>();
    Keys {
        encoded: form::full_encoding(&sk),
        mu: MLDSAPrivateKeyTrait::compute_mu(&sk, b"message", b"").unwrap(),
        ph: H::hash(b"message").try_into().unwrap(),
        sig: sk.sign_deterministic(b"message", b"").unwrap(),
        hash_sig: hsk.sign_deterministic(b"message", b"").unwrap(),
        pk,
        sk,
    }
}

/// Keys that no gated call made: the all-zero keys, which every service that looks at its key
/// refuses with another error, so that a refusal by the gate shows the gate came first.
pub fn keys_made_without_a_gate() -> Keys {
    Keys {
        pk: Pk::zeroized(),
        sk: Sk::zeroized(),
        encoded: [0u8; form::FULL_SK_LEN],
        mu: [0u8; 64],
        ph: [0u8; 32],
        sig: [0u8; SIG_LEN],
        hash_sig: [0u8; SIG_LEN],
    }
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

/// Every service of the module that returns a `SignatureError`, asked for once with `keys`,
/// with its name. Each that takes an RNG is given `rng`.
pub fn services(
    keys: &Keys,
    rng: &mut CountingRng,
) -> Vec<(&'static str, Result<(), SignatureError>)> {
    let Keys { pk, sk, mu, ph, sig, hash_sig, .. } = keys;
    let (hsk, hpk) = (sk.as_prehash::<H>(), pk.as_prehash::<H>());
    let mut out = [0u8; SIG_LEN];
    let (mut made_pk, mut made) = (Pk::zeroized(), Sk::zeroized());
    let mut all = vec![
        ("keygen", Alg::keygen(rng).map(|_| ())),
        ("keygen_out", Alg::keygen_out(rng, &mut made_pk, &mut made)),
        ("keygen_from_seed", Alg::keygen_from_seed(&seed()).map(|_| ())),
        ("keygen_from_seed_out", Alg::keygen_from_seed_out(&seed(), &mut made_pk, &mut made)),
        ("keypair_consistency_check", Alg::keypair_consistency_check(pk, sk)),
        ("generate", Sk::generate(rng).map(|_| ())),
        ("generate, ML-DSA-65", Sk65::generate(rng).map(|_| ())),
        ("generate_out", Sk::generate_out(rng, &mut made)),
        ("from_seed", Sk::from_seed(&seed()).map(|_| ())),
        ("from_seed_out", Sk::from_seed_out(&seed(), &mut made)),
        ("pub_key", sk.pub_key().map(|_| ())),
        ("create_signer", SigningKey::<Alg, SIG_LEN>::create_signer(sk, b"", rng).map(|_| ())),
        (
            "create_signer_deterministic",
            DeterministicSigningKey::<Alg, SIG_LEN>::create_signer_deterministic(sk, b"")
                .map(|_| ()),
        ),
        ("sign_out", sk.sign_out(b"message", b"", rng, &mut out).map(|_| ())),
        (
            "sign_deterministic_out",
            sk.sign_deterministic_out(b"message", b"", &mut out).map(|_| ()),
        ),
        ("create_verifier", VerifyingKey::<Alg, SIG_LEN>::create_verifier(pk, b"").map(|_| ())),
        ("verify", OneShotVerifyingKey::<Alg, SIG_LEN>::verify(pk, b"message", b"", sig)),
        ("public create_mu_builder", MLDSAPublicKeyTrait::create_mu_builder(pk, b"").map(|_| ())),
        ("public compute_mu", MLDSAPublicKeyTrait::compute_mu(pk, b"message", b"").map(|_| ())),
        ("private create_mu_builder", MLDSAPrivateKeyTrait::create_mu_builder(sk, b"").map(|_| ())),
        ("private compute_mu", MLDSAPrivateKeyTrait::compute_mu(sk, b"message", b"").map(|_| ())),
        ("verify_mu", pk.verify_mu(mu, sig)),
        ("sign_mu_out", sk.sign_mu_out(mu, rng, &mut out).map(|_| ())),
        ("sign_mu_deterministic_out", sk.sign_mu_deterministic_out(mu, &mut out).map(|_| ())),
        ("hash create_signer", SigningKey::<_, SIG_LEN>::create_signer(&hsk, b"", rng).map(|_| ())),
        (
            "hash create_signer_deterministic",
            DeterministicSigningKey::<_, SIG_LEN>::create_signer_deterministic(&hsk, b"")
                .map(|_| ()),
        ),
        ("hash sign_out", hsk.sign_out(b"message", b"", rng, &mut out).map(|_| ())),
        (
            "hash sign_deterministic_out",
            hsk.sign_deterministic_out(b"message", b"", &mut out).map(|_| ()),
        ),
        ("hash sign_ph_out", hsk.sign_ph_out(ph, b"", rng, &mut out).map(|_| ())),
        (
            "hash sign_ph_deterministic_out",
            hsk.sign_ph_deterministic_out(ph, b"", &mut out).map(|_| ()),
        ),
        (
            "hash create_verifier",
            VerifyingKey::<_, SIG_LEN>::create_verifier(&hpk, b"").map(|_| ()),
        ),
        ("hash verify", OneShotVerifyingKey::<_, SIG_LEN>::verify(&hpk, b"message", b"", hash_sig)),
        ("hash verify_ph", PreHashVerifyingKey::<_, SIG_LEN>::verify_ph(&hpk, ph, b"", hash_sig)),
    ];
    all.extend(form::services(keys, rng));
    all
}

/// Every service is refused with `status`, before it draws from its RNG or looks at its key,
/// and leaves nothing in what it was to write; and those that can only panic do.
pub fn assert_every_service_refused(keys: &Keys, status: SelfTestStatus) {
    let refused = Err(SignatureError::SelfTestNotPassed(status));
    let mut rng = CountingRng::new();
    for (name, result) in services(keys, &mut rng) {
        assert_eq!(result, refused, "{name}");
    }
    assert_eq!(rng.draws, 0, "a refused service draws nothing");
    // Key generation asks the gate before it asks anything of the RNG: one too weak for the
    // parameter set is not what the call reports.
    let mut weak = self::rng();
    weak.set_security_strength(SecurityStrength::_112bit);
    assert_eq!(Sk::generate(&mut weak).map(|_| ()), refused);
    assert_eq!(Alg::keygen(&mut weak).map(|_| ()), refused);

    // Keys that were to be written are left all zero, and signatures too.
    let Keys { pk, sk, mu, ph, .. } = keys;
    let (zero_pk, zero_sk) = (Pk::zeroized(), Sk::zeroized());
    let (mut made_pk, mut made) = (pk.clone(), sk.clone());
    assert_eq!(Alg::keygen_out(&mut rng, &mut made_pk, &mut made), refused);
    assert!(made_pk == zero_pk && made == zero_sk);
    let (mut made_pk, mut made) = (pk.clone(), sk.clone());
    assert_eq!(Alg::keygen_from_seed_out(&seed(), &mut made_pk, &mut made), refused);
    assert!(made_pk == zero_pk && made == zero_sk);
    let mut made = sk.clone();
    assert_eq!(Sk::generate_out(&mut rng, &mut made), refused);
    assert!(made == zero_sk);
    let mut made = sk.clone();
    assert_eq!(Sk::from_seed_out(&seed(), &mut made), refused);
    assert!(made == zero_sk);
    let hsk = sk.as_prehash::<H>();
    let signings: [&dyn Fn(&mut Sig) -> bool; 6] = [
        &|out| sk.sign_out(b"message", b"", &mut self::rng(), out).is_err(),
        &|out| sk.sign_deterministic_out(b"message", b"", out).is_err(),
        &|out| sk.sign_mu_out(mu, &mut self::rng(), out).is_err(),
        &|out| sk.sign_mu_deterministic_out(mu, out).is_err(),
        &|out| hsk.sign_deterministic_out(b"message", b"", out).is_err(),
        &|out| hsk.sign_ph_out(ph, b"", &mut self::rng(), out).is_err(),
    ];
    for (i, sign) in signings.iter().enumerate() {
        let mut out = [0xA5u8; SIG_LEN];
        assert!(sign(&mut out), "signing {i}");
        assert_eq!(out, [0u8; SIG_LEN], "signing {i}");
    }

    // A private key is not decoded, nor a public key derived from one; and a public key is
    // not decoded: its hash is not taken.
    let e = <Sk as PrivateKey<SK_LEN>>::from_bytes(&[0x11u8; SK_LEN]).err().unwrap();
    assert!(e.0.starts_with(REFUSED), "{e:?}");
    let e = Pk::from_bytes(&[0x11u8; PK_LEN]).err().unwrap();
    assert!(e.0.starts_with(REFUSED), "{e:?}");
    let message = panic_message(|| sk.derive_pk());
    assert!(message.starts_with(REFUSED), "{message}");
    form::assert_refused(keys);
}

/// A private key is not written out, as itself or as its seed, and `encode_out` leaves its
/// buffer zeroized.
pub fn assert_private_key_encoding_refused(sk: &Sk) {
    let message = panic_message(|| PrivateKey::<SK_LEN>::encode(sk));
    assert!(message.starts_with(REFUSED), "{message}");
    let mut out = [0xA5u8; SK_LEN];
    let message = panic_message(|| sk.encode_out(&mut out));
    assert!(message.starts_with(REFUSED), "{message}");
    assert_eq!(out, [0u8; SK_LEN]);
    let message = panic_message(|| sk.seed());
    assert!(message.starts_with(REFUSED), "{message}");
}

/// What needs no gate still answers: a public key encodes, and keys are copied, compared,
/// viewed for HashML-DSA and printed, a public key with the identifier it had when it was
/// made. (Decoding a public key takes its hash, and `compute_tr` is SHA-3's to refuse.)
pub fn assert_ungated_services_run(keys: &Keys) {
    let _: [u8; PK_LEN] = keys.pk.encode();
    assert!(keys.pk.clone() == keys.pk && keys.sk.clone() == keys.sk);
    assert!(!format!("{:?} {}", keys.sk, keys.sk).is_empty());
    assert_eq!(format!("{:?}", keys.pk.clone()), format!("{:?}", keys.pk));
    assert_eq!(format!("{}", keys.pk), format!("{:?}", keys.pk));
    let _ = (Pk::zeroized(), Sk::zeroized(), keys.sk.tr());
    let _ = (keys.sk.as_prehash::<H>(), keys.pk.as_prehash::<H>());
}

/// A public key decodes, to a key that is equal, has the private key's `tr` and shows its
/// identifier.
pub fn assert_public_key_decodes(keys: &Keys) {
    let Keys { pk, sk, .. } = keys;
    let encoded: [u8; PK_LEN] = pk.encode();
    let decoded = Pk::from_bytes(&encoded).unwrap();
    assert!(decoded == *pk);
    assert_eq!(&decoded.compute_tr(), sk.tr());
    assert_eq!(&pk.compute_tr(), sk.tr());
    assert_eq!(format!("{decoded:?}"), format!("{pk:?}"));
    let id = |shown: String| shown[shown.find('(').unwrap()..].to_string();
    assert_eq!(id(format!("{pk:?}")), id(format!("{sk:?}")));
}

/// Every service runs: keys are generated and decoded, each way of signing gives a signature
/// its way of verifying accepts, and a private key encodes.
pub fn assert_every_service_admitted() {
    let keys = keys();
    let mut rng = CountingRng::new();
    for (name, result) in services(&keys, &mut rng) {
        assert_eq!(result, Ok(()), "{name}");
    }
    assert_public_key_decodes(&keys);
    let Keys { pk, sk, mu, ph, .. } = &keys;
    let encoded: [u8; SK_LEN] = sk.encode();
    assert!(<Sk as PrivateKey<SK_LEN>>::from_bytes(&encoded).unwrap() == *sk);
    assert!(sk.seed().is_some());
    assert!(sk.derive_pk() == *pk && sk.pub_key().unwrap() == *pk);
    let (hsk, hpk) = (sk.as_prehash::<H>(), pk.as_prehash::<H>());

    let sig: Sig = sk.sign(b"message", b"ctx", &mut rng).unwrap();
    assert_eq!(pk.verify(b"message", b"ctx", &sig), Ok(()));
    let sig: Sig = sk.sign_mu(mu, &mut rng).unwrap();
    assert_eq!(pk.verify(b"message", b"", &sig), Ok(()));
    let sig: Sig = hsk.sign(b"message", b"ctx", &mut rng).unwrap();
    assert_eq!(hpk.verify_ph(ph, b"ctx", &sig), Ok(()));
    let sig: Sig = hsk.sign_ph(ph, b"ctx", &mut rng).unwrap();
    assert_eq!(hpk.verify(b"message", b"ctx", &sig), Ok(()));
    for hedged in [true, false] {
        let mut w = workers(&keys);
        if hedged {
            w.signer = sk.create_signer(b"", &mut rng).unwrap();
            w.hash_signer = hsk.create_signer(b"", &mut rng).unwrap();
        }
        w.signer.do_update(b"mess");
        w.signer.do_update(b"age");
        w.verifier.do_update(b"message");
        assert_eq!(w.verifier.do_verify_final(&w.signer.do_final().unwrap()), Ok(()));
        w.hash_signer.do_update(b"message");
        w.hash_verifier.do_update(b"mess");
        w.hash_verifier.do_update(b"age");
        assert_eq!(w.hash_verifier.do_verify_final(&w.hash_signer.do_final().unwrap()), Ok(()));
    }
    form::assert_admitted(&keys);
}

/// The signers and verifiers of the module, and what else its `form` makes of a key, made while
/// the module admits them.
pub struct Workers<'k> {
    pub signer: MLDSASigner<'k, Params, Sk>,
    pub verifier: MLDSAVerifier<'k, Params, Pk, SIG_LEN>,
    pub hash_signer: HashMLDSASigner<'k, Params, Sk, H>,
    pub hash_verifier: HashMLDSAVerifier<'k, Params, Pk, H, SIG_LEN>,
    pub form: form::Made<'k>,
}

/// One of each worker over `keys`, the signers deterministic and all under the empty context.
pub fn workers(keys: &Keys) -> Workers<'_> {
    let Keys { pk, sk, .. } = keys;
    Workers {
        signer: sk.create_signer_deterministic(b"").unwrap(),
        verifier: pk.create_verifier(b"").unwrap(),
        hash_signer: sk.as_prehash::<H>().create_signer_deterministic(b"").unwrap(),
        hash_verifier: pk.as_prehash::<H>().create_verifier(b"").unwrap(),
        form: form::made(keys),
    }
}

/// Workers made before a failure take no data, by panicking with the module's own check, which
/// names `cause`, and finish nothing; `first` is given the data and `second` is finished.
pub fn assert_workers_stopped(
    mut first: Workers<'_>,
    second: Workers<'_>,
    keys: &Keys,
    cause: &str,
) {
    let stopped = |message: String| {
        assert!(message.starts_with(REFUSED), "{message}");
        assert!(message.contains(cause), "{message}");
    };
    stopped(panic_message(|| first.signer.do_update(b"after")));
    stopped(panic_message(|| first.verifier.do_update(b"after")));
    stopped(panic_message(|| first.hash_signer.do_update(b"after")));
    stopped(panic_message(|| first.hash_verifier.do_update(b"after")));

    let refused = || SignatureError::SelfTestNotPassed(SelfTestStatus::Failed);
    let mut out = [0xA5u8; SIG_LEN];
    assert_eq!(second.signer.do_final_out(&mut out), Err(refused()));
    assert_eq!(out, [0u8; SIG_LEN]);
    assert_eq!(second.verifier.do_verify_final(&keys.sig), Err(refused()));
    let mut out = [0xA5u8; SIG_LEN];
    assert_eq!(second.hash_signer.do_final_out(&mut out), Err(refused()));
    assert_eq!(out, [0u8; SIG_LEN]);
    assert_eq!(second.hash_verifier.do_verify_final(&keys.hash_sig), Err(refused()));
    form::assert_made_stopped(first.form, second.form, keys, cause);
}
