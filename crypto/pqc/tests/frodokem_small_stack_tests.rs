//! Every by-value form of `frodokem`, each of which builds what it returns under a stack wipe
//! that needs room of its own, run on a thread whose stack is a stated size, for all eight
//! parameter sets: a regression in the stack these forms need fails here, in a debug build and
//! in a release build alike, rather than as an abort in a caller's thread.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey};
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey,
    FrodoKEMTrait, KeyGenRandomnessLen, PrivateKeyLen, SharedSecretLen, eFrodoKEM976AESParams,
    eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};

/// The stack the thread runs on: the most a by-value form may need, the library's frames and
/// its wipe, with this test's own around them. The deepest measured is 234,328 bytes in a release
/// build (`generate`; FrodoKEM-1344, `bench_frodokem_mem_usage --paint`, aarch64 macOS); a debug
/// build has larger frames.
const STACK: usize = if cfg!(debug_assertions) { 768 * 1024 } else { 384 * 1024 };

/// Runs `f` on a thread of `STACK` bytes; a stack overflow there aborts the test.
fn on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(STACK).spawn(f).unwrap().join().unwrap();
}

/// What `f` returns, moved to the heap in a frame of its own: an unoptimised build keeps every
/// temporary of a function in a slot of its own, so built in the test's closure, the results
/// would all lie in its frame at once.
#[inline(never)]
fn boxed<R>(f: impl FnOnce() -> R) -> Box<R> {
    Box::new(f())
}

/// Each by-value form once, every result moved to the heap at once.
fn by_value_forms<
    P,
    const KG_LEN: usize,
    const ENC_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
>()
where
    P: FrodoKEMParams
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    on_small_stack(|| {
        let seed_bytes: [u8; KG_LEN] = core::array::from_fn(|i| i as u8 ^ 0x5a);
        let seed = Box::new(
            KeyMaterial::<KG_LEN>::from_bytes_as_type(&seed_bytes, KeyType::Seed).unwrap(),
        );
        let draw = || FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| i as u8 ^ 0xa5));

        let pair = boxed(|| FrodoKEMPrivateKey::<P>::generate(&mut draw()).unwrap());
        let from_seed = boxed(|| FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap());
        let generated = boxed(|| FrodoKEMPrivateKey::<P>::generate(&mut draw()).unwrap());
        let derived = boxed(|| FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap());
        let encoded: Box<[u8; SK_LEN]> = boxed(|| from_seed.1.encode());
        let checked =
            boxed(|| FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded).unwrap());
        let decoded = boxed(|| FrodoKEMPrivateKey::<P>::from_bytes(&encoded[..]).unwrap());
        let copy = boxed(|| (*decoded).clone());
        assert!(*copy == from_seed.1 && checked.1 == derived.1 && generated.1 == pair.1);

        let encapsulated = boxed(|| {
            EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pair.0, &mut draw(), ()).unwrap()
        });
        let (ct, ss) = (&encapsulated.0, &encapsulated.1);
        let decapsulated =
            boxed(|| DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&pair.1, ct, ()).unwrap());
        assert!(*decapsulated == *ss);
        let rnd: [u8; ENC_LEN] = core::array::from_fn(|i| i as u8);
        let rnd = KeyMaterial::<ENC_LEN>::from_bytes_as_type(&rnd, KeyType::Seed).unwrap();
        let ct2 = boxed(|| -> ([u8; CT_LEN], KeyMaterial<SS_LEN>) {
            pair.0.encaps_with_randomness(&rnd).unwrap()
        });
        let ct2 = &ct2.0;
        assert_ne!(ct2[..], ct[..]);
    });
}

macro_rules! on_set {
    ($p:ty) => {
        by_value_forms::<
            $p,
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
        >()
    };
}

#[test]
fn by_value_forms_fit_a_small_stack() {
    on_set!(FrodoKEM976SHAKEParams);
    on_set!(FrodoKEM1344SHAKEParams);
    on_set!(eFrodoKEM976SHAKEParams);
    on_set!(eFrodoKEM1344SHAKEParams);
    on_set!(FrodoKEM976AESParams);
    on_set!(FrodoKEM1344AESParams);
    on_set!(eFrodoKEM976AESParams);
    on_set!(eFrodoKEM1344AESParams);
}
