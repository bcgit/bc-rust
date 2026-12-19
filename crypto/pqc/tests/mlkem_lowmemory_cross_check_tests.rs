//! Cross-implementation check against `pqc::mlkem`. The two modules carry near-duplicate
//! arithmetic, encodings and parameters with no shared source, so this pins that the same seed
//! gives the same encapsulation key and the same FIPS 203 decapsulation key in both, that the
//! same encapsulation randomness gives the same ciphertext and shared secret, and that each
//! module decapsulates the other's ciphertexts.

use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterial512, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::DUMMY_SEED;
use bouncycastle_pqc::mlkem as full;
use bouncycastle_pqc::mlkem_lowmemory as low;
#[allow(unused_imports)]
use full::MLKEMPublicKeyTrait as _;
#[allow(unused_imports)]
use low::{MLKEMPrivateKeyTrait as _, MLKEMPublicKeyTrait as _};

macro_rules! cross_check {
    ($name:ident, $sk:ident, $seed_sk:ident) => {
        #[test]
        fn $name() {
            let seed =
                KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..64], KeyType::Seed).unwrap();
            let (pk_full, sk_full) = full::$sk::from_seed(&seed).unwrap();
            let (pk_low, sk_low) = low::$seed_sk::from_seed(&seed).unwrap();

            assert_eq!(pk_full.encode().as_slice(), pk_low.encode().as_slice(), "ek");
            assert_eq!(
                PrivateKey::encode(&sk_full).as_slice(),
                sk_low.encode_full_sk().as_slice(),
                "dk (Algorithm 16 encoding)"
            );
            assert_eq!(pk_full.compute_hash(), *sk_low.pk_hash(), "H(ek)");

            let m = KeyMaterial256::from_bytes_as_type(&[0x5au8; 32], KeyType::Seed).unwrap();
            let (ct_full, ss_full) = {
                use full::hazmat::EncapsWithRandomness;
                pk_full.encaps_with_randomness(&m).unwrap()
            };
            let (ct_low, ss_low) = {
                use low::hazmat::EncapsWithRandomness;
                pk_low.encaps_with_randomness(&m).unwrap()
            };
            assert_eq!(ss_full.ref_to_bytes(), ss_low.ref_to_bytes(), "shared secret");
            assert_eq!(ct_full.as_slice(), ct_low.as_slice(), "ciphertext");

            // each decapsulates the other's ciphertext to the same secret
            let ss = sk_full.decaps(&ct_low, ()).unwrap();
            assert_eq!(ss.ref_to_bytes(), ss_full.ref_to_bytes());
            let ss = sk_low.decaps(&ct_full, ()).unwrap();
            assert_eq!(ss.ref_to_bytes(), ss_low.ref_to_bytes());

            // and both implicitly reject a damaged ciphertext to the same value
            let mut bad = ct_full;
            bad[0] ^= 1;
            let rej_full = sk_full.decaps(&bad, ()).unwrap();
            let rej_low = sk_low.decaps(&bad, ()).unwrap();
            assert_eq!(rej_full.ref_to_bytes(), rej_low.ref_to_bytes(), "implicit rejection");
            assert_ne!(rej_full.ref_to_bytes(), ss_full.ref_to_bytes());
        }
    };
}

cross_check!(mlkem512_agrees_with_pqc_mlkem, MLKEM512PrivateKey, MLKEM512SeedPrivateKey);
cross_check!(mlkem768_agrees_with_pqc_mlkem, MLKEM768PrivateKey, MLKEM768SeedPrivateKey);
cross_check!(mlkem1024_agrees_with_pqc_mlkem, MLKEM1024PrivateKey, MLKEM1024SeedPrivateKey);
