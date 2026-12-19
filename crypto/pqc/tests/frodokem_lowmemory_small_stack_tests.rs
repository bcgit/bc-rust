//! Every operation of `frodokem_lowmemory` that runs under a stack wipe, by value and into a
//! buffer the caller holds, run on a thread whose stack is a stated size, for all eight parameter
//! sets: the low-memory form exists for small stacks, and a regression in the stack it needs with
//! its wipes fails here, in a debug build and in a release build alike, rather than as an abort
//! in a caller's thread.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey};
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem_lowmemory::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMSeedPrivateKey,
    FrodoKEMTrait, KeyGenRandomnessLen, PrivateKeyLen, SharedSecretLen, eFrodoKEM976AESParams,
    eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};

/// The stack the thread runs on: the most a wiped operation of this form needs, the library's
/// frames and its wipe, with this test's own around them. The deepest is
/// `keygen_from_seed_and_encoded`, measured with its wipe at 128,008 bytes in a release build
/// (FrodoKEM-1344, `bench_frodokem_mem_usage --paint`, aarch64 macOS), which the bound is about
/// 40% over. In a debug build, whose frames are larger, the test passes at 448 KiB and not at 384
/// (x86-64, rustc 1.97). Both are under the standard form's 384 KiB and 768 KiB.
const STACK: usize = if cfg!(debug_assertions) { 512 * 1024 } else { 176 * 1024 };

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

/// Each wiped operation once, every result moved to the heap at once.
fn wiped_operations<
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
        let zeroized = || Box::new(FrodoKEMSeedPrivateKey::<P>::zeroized());

        // Key generation and decoding, by value and into a key the caller holds.
        let pair = boxed(|| FrodoKEMSeedPrivateKey::<P>::generate(&mut draw()).unwrap());
        let from_seed = boxed(|| FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).unwrap());
        let generated = boxed(|| FrodoKEMSeedPrivateKey::<P>::generate(&mut draw()).unwrap());
        let derived = boxed(|| FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).unwrap());
        let mut sk_out = zeroized();
        FrodoKEMSeedPrivateKey::<P>::generate_out(&mut draw(), &mut sk_out).unwrap();
        let mut sk_seed_out = zeroized();
        FrodoKEMSeedPrivateKey::<P>::from_seed_out(&seed, &mut sk_seed_out).unwrap();
        let mut generated_out = zeroized();
        FrodoKEMSeedPrivateKey::<P>::generate_out(&mut draw(), &mut generated_out).unwrap();
        let mut derived_out = zeroized();
        FrodoKEMSeedPrivateKey::<P>::from_seed_out(&seed, &mut derived_out).unwrap();
        assert!(*sk_out == pair.1 && *generated_out == generated.1);
        assert!(*sk_seed_out == from_seed.1 && *derived_out == derived.1);

        // The encodings, the seed, the public key, a copy and the comparison.
        let encoded: Box<[u8; KG_LEN]> = boxed(|| from_seed.1.encode());
        let mut encoded_out = Box::new([0u8; KG_LEN]);
        from_seed.1.encode_out(&mut encoded_out);
        let full: Box<[u8; SK_LEN]> = boxed(|| from_seed.1.encode_full_sk());
        let mut full_out = Box::new([0u8; SK_LEN]);
        from_seed.1.encode_full_sk_out(&mut full_out);
        let seed_copy: Box<KeyMaterial<KG_LEN>> = boxed(|| from_seed.1.seed());
        assert!(*encoded == *encoded_out && *full == *full_out && *seed_copy == *seed);
        let decoded = boxed(|| FrodoKEMSeedPrivateKey::<P>::from_bytes(&encoded[..]).unwrap());
        let mut decoded_out = zeroized();
        FrodoKEMSeedPrivateKey::<P>::from_bytes_out(&encoded[..], &mut decoded_out).unwrap();
        let copy = boxed(|| (*decoded).clone());
        let pk = boxed(|| from_seed.1.pk().unwrap());
        let pub_key = boxed(|| from_seed.1.pub_key().unwrap());
        assert!(*copy == from_seed.1 && *decoded_out == from_seed.1);
        assert!(*pk == from_seed.0 && *pub_key == from_seed.0);
        let checked = boxed(|| FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &full).unwrap());
        assert!(checked.1 == derived.1);

        // Encapsulation and decapsulation, by value and into buffers the caller holds.
        let encapsulated = boxed(|| {
            EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pair.0, &mut draw(), ()).unwrap()
        });
        let (ct, ss) = (&encapsulated.0, &encapsulated.1);
        let mut ct_out = Box::new([0u8; CT_LEN]);
        let mut ss_out = Box::new(KeyMaterial::<SS_LEN>::new());
        EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps_out(
            &pair.0,
            &mut draw(),
            (),
            &mut ct_out,
            &mut ss_out,
        )
        .unwrap();
        assert!(*ct_out == *ct && *ss_out == *ss);
        let decapsulated =
            boxed(|| DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&pair.1, ct, ()).unwrap());
        let mut decapsulated_out = Box::new(KeyMaterial::<SS_LEN>::new());
        DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps_out(&pair.1, ct, (), &mut decapsulated_out)
            .unwrap();
        assert!(*decapsulated == *ss && *decapsulated_out == *ss);
        let rnd: [u8; ENC_LEN] = core::array::from_fn(|i| i as u8);
        let rnd = KeyMaterial::<ENC_LEN>::from_bytes_as_type(&rnd, KeyType::Seed).unwrap();
        let ct2 = boxed(|| -> ([u8; CT_LEN], KeyMaterial<SS_LEN>) {
            pair.0.encaps_with_randomness(&rnd).unwrap()
        });
        assert_ne!(ct2.0[..], ct[..]);
    });
}

macro_rules! on_set {
    ($p:ty) => {
        wiped_operations::<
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
fn wiped_operations_fit_a_small_stack() {
    on_set!(FrodoKEM976SHAKEParams);
    on_set!(FrodoKEM1344SHAKEParams);
    on_set!(eFrodoKEM976SHAKEParams);
    on_set!(eFrodoKEM1344SHAKEParams);
    on_set!(FrodoKEM976AESParams);
    on_set!(FrodoKEM1344AESParams);
    on_set!(eFrodoKEM976AESParams);
    on_set!(eFrodoKEM1344AESParams);
}
