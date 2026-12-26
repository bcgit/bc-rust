//! What `Debug` shows of the ML-KEM, ML-DSA, SLH-DSA and FrodoKEM keys, private and public: the
//! key's type with its parameter set and an identifier of the public key, here an XOR fold to
//! 20 bytes of the hash of the public key that the key holds (`H(ek)`, `tr`, PK.root, `pkh`),
//! and `no key` for a key never filled. A public key shows the identifier of its private key,
//! and the standard and low-memory forms of one key show the same. The framework's key suites
//! hold every key type to showing nothing of the private key. `Display` on each of them is the
//! same text.

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{
    HashOneShot, KeyPairFromSeed, PublicKey, XOF, XOFOneShot, XOFSqueezer,
};
use bouncycastle_digest::sha3::{SHA3_256, SHAKE256};
use bouncycastle_pqc::slhdsa::{self, SLHDSATrait};
use bouncycastle_pqc::{
    frodokem, frodokem_lowmemory, mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory,
};
use bouncycastle_rng::HashDRBG_SHA512;

/// The identifier: the XOR of bytes `0..=i` of the hash of the public key, XORed into byte
/// `i mod 20`.
fn id(pk_hash: &[u8]) -> String {
    let mut id = [0u8; 20];
    let mut running = 0u8;
    for (i, byte) in pk_hash.iter().enumerate() {
        running ^= byte;
        id[i % 20] ^= running;
    }
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn seed<const N: usize>() -> KeyMaterial<N> {
    KeyMaterial::<N>::from_rng_as_type(&mut HashDRBG_SHA512::new_from_os(), N, KeyType::Seed)
        .unwrap()
}

/// The private key `encoded` decodes to, its length taken from the array.
fn decoded_private_key<K: bouncycastle_core::traits::PrivateKey<N>, const N: usize>(
    encoded: &[u8; N],
) -> K {
    K::from_bytes(encoded).unwrap()
}

#[test]
fn mlkem_keys_show_the_folded_public_key_hash() {
    let seed = seed::<64>();
    let (_, full) = mlkem::MLKEM768PrivateKey::from_seed(&seed).unwrap();
    let (_, low) = mlkem_lowmemory::MLKEM768SeedPrivateKey::from_seed(&seed).unwrap();

    let expected = id(mlkem::MLKEMPrivateKeyTrait::pk_hash(&full));
    assert_eq!(format!("{full:?}"), format!("MLKEMPrivateKey<ML-KEM-768>({expected})"));
    // The seed key of the same pair holds the same hash.
    assert_eq!(expected, id(mlkem_lowmemory::MLKEMPrivateKeyTrait::pk_hash(&low)));
    assert_eq!(format!("{low:?}"), format!("MLKEMSeedPrivateKey<ML-KEM-768>({expected})"));

    // The expanded forms show the key they were made from.
    let expanded = mlkem::MLKEM768PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded:?}"), format!("MLKEMPrivateKeyExpanded<ML-KEM-768>({expected})"));
    let expanded = mlkem_lowmemory::MLKEM768SeedPrivateKeyExpanded::from(&low);
    assert_eq!(
        format!("{expanded:?}"),
        format!("MLKEMSeedPrivateKeyExpanded<ML-KEM-768>({expected})")
    );
}

/// For one ML-KEM parameter set: the public key of each form, however it was made, shows the
/// identifier of its private key, the fold of SHA3-256 of its encoding.
macro_rules! mlkem_public_keys_show_the_private_keys_identifier {
    ($name:literal, $pk_len:literal, $full:ident, $full_x:ident, $full_pk_x:ident, $low:ident,
     $low_x:ident, $full_pk:ident, $low_pk:ident) => {{
        use bouncycastle_core::traits::KeyPairGenerator;
        let seed = seed::<64>();
        let (pk, sk) = mlkem::$full::from_seed(&seed).unwrap();
        let (low, low_sk) = mlkem_lowmemory::$low::from_seed(&seed).unwrap();
        let encoded: [u8; $pk_len] = pk.encode();
        let expected = id(&SHA3_256::hash(&encoded));
        let shown = format!("MLKEMPublicKey<{}>({expected})", $name);

        assert_eq!(format!("{sk:?}"), format!("MLKEMPrivateKey<{}>({expected})", $name));
        assert_eq!(format!("{low_sk:?}"), format!("MLKEMSeedPrivateKey<{}>({expected})", $name));
        assert_eq!(format!("{pk:?}"), shown);
        assert_eq!(format!("{pk}"), shown);
        assert_eq!(format!("{:?}", pk.clone()), shown);
        // The low-memory module's key of the same pair is the same public key.
        assert_eq!(format!("{low:?}"), shown);
        assert_eq!(format!("{low}"), shown);
        assert_eq!(format!("{:?}", low.clone()), shown);
        // Decoded, from a slice and from an array.
        assert_eq!(format!("{:?}", mlkem::$full_pk::from_bytes(&encoded).unwrap()), shown);
        assert_eq!(format!("{:?}", mlkem_lowmemory::$low_pk::from_bytes(&encoded).unwrap()), shown);
        let decoded = <mlkem::$full_pk as mlkem::MLKEMPublicKeyTrait<_>>::pk_decode(&encoded);
        assert_eq!(format!("{:?}", decoded.unwrap()), shown);
        let decoded =
            <mlkem_lowmemory::$low_pk as mlkem_lowmemory::MLKEMPublicKeyTrait<_>>::pk_decode(
                &encoded,
            );
        assert_eq!(format!("{:?}", decoded.unwrap()), shown);
        // Read from a private key, plain, decoded or expanded.
        assert_eq!(format!("{:?}", mlkem::MLKEMPrivateKeyTrait::pk(&sk).unwrap()), shown);
        assert_eq!(format!("{:?}", sk.pub_key().unwrap()), shown);
        let sk_encoded = bouncycastle_core::traits::PrivateKey::encode(&sk);
        let sk_decoded: mlkem::$full = decoded_private_key(&sk_encoded);
        assert_eq!(format!("{:?}", sk_decoded.pub_key().unwrap()), shown);
        let sk_x = mlkem::$full_x::from(&sk);
        assert_eq!(format!("{:?}", mlkem::MLKEMPrivateKeyTrait::pk(&sk_x).unwrap()), shown);
        assert_eq!(
            format!("{:?}", mlkem_lowmemory::MLKEMPrivateKeyTrait::pk(&low_sk).unwrap()),
            shown
        );
        assert_eq!(format!("{:?}", low_sk.pub_key().unwrap()), shown);
        let low_x = mlkem_lowmemory::$low_x::from(&low_sk);
        assert_eq!(
            format!("{:?}", mlkem_lowmemory::MLKEMPrivateKeyTrait::pk(&low_x).unwrap()),
            shown
        );
        // Generated from an RNG.
        let (generated, generated_sk) =
            mlkem::$full::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
        assert_eq!(
            format!("{generated:?}").strip_prefix("MLKEMPublicKey"),
            format!("{generated_sk:?}").strip_prefix("MLKEMPrivateKey")
        );
        assert_ne!(format!("{generated:?}"), shown, "another key has another identifier");
        let (generated, generated_sk) =
            mlkem_lowmemory::$low::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
        assert_eq!(
            format!("{generated:?}").strip_prefix("MLKEMPublicKey"),
            format!("{generated_sk:?}").strip_prefix("MLKEMSeedPrivateKey")
        );
        // The expanded public key shows the key it was made from.
        let expanded = mlkem::$full_pk_x::from(&pk);
        let shown_x = format!("MLKEMPublicKeyExpanded<{}>({expected})", $name);
        assert_eq!(format!("{expanded:?}"), shown_x);
        assert_eq!(format!("{expanded}"), shown_x);
        assert_eq!(format!("{:?}", expanded.clone()), shown_x);
        assert_eq!(format!("{:?}", mlkem::$full_pk_x::from_bytes(&encoded).unwrap()), shown_x);
    }};
}

#[test]
fn mlkem_public_keys_show_the_private_keys_identifier() {
    mlkem_public_keys_show_the_private_keys_identifier!(
        "ML-KEM-512",
        800,
        MLKEM512PrivateKey,
        MLKEM512PrivateKeyExpanded,
        MLKEM512PublicKeyExpanded,
        MLKEM512SeedPrivateKey,
        MLKEM512SeedPrivateKeyExpanded,
        MLKEM512PublicKey,
        MLKEM512PublicKey
    );
    mlkem_public_keys_show_the_private_keys_identifier!(
        "ML-KEM-768",
        1184,
        MLKEM768PrivateKey,
        MLKEM768PrivateKeyExpanded,
        MLKEM768PublicKeyExpanded,
        MLKEM768SeedPrivateKey,
        MLKEM768SeedPrivateKeyExpanded,
        MLKEM768PublicKey,
        MLKEM768PublicKey
    );
    mlkem_public_keys_show_the_private_keys_identifier!(
        "ML-KEM-1024",
        1568,
        MLKEM1024PrivateKey,
        MLKEM1024PrivateKeyExpanded,
        MLKEM1024PublicKeyExpanded,
        MLKEM1024SeedPrivateKey,
        MLKEM1024SeedPrivateKeyExpanded,
        MLKEM1024PublicKey,
        MLKEM1024PublicKey
    );
}

/// Encapsulation takes H(ek) from the key: to a decoded key and to the one key generation
/// made, the same randomness gives the same ciphertext and secret.
#[test]
fn mlkem_encapsulation_to_a_decoded_key_is_the_generated_keys() {
    use bouncycastle_pqc::mlkem::hazmat::EncapsWithRandomness;
    use bouncycastle_pqc::mlkem_lowmemory::hazmat::EncapsWithRandomness as LowEncaps;
    let seed = seed::<64>();
    let m =
        KeyMaterial::<32>::from_rng_as_type(&mut HashDRBG_SHA512::new_from_os(), 32, KeyType::Seed)
            .unwrap();
    let (pk, _) = mlkem::MLKEM768PrivateKey::from_seed(&seed).unwrap();
    let encoded: [u8; 1184] = pk.encode();
    let decoded = mlkem::MLKEM768PublicKey::from_bytes(&encoded).unwrap();
    let (ct, ss): ([u8; 1088], _) = pk.encaps_with_randomness(&m).unwrap();
    let (ct_decoded, ss_decoded): ([u8; 1088], _) = decoded.encaps_with_randomness(&m).unwrap();
    assert!(ct == ct_decoded && ss == ss_decoded);
    let expanded = mlkem::MLKEM768PublicKeyExpanded::from_bytes(&encoded).unwrap();
    let (ct_x, ss_x): ([u8; 1088], _) = expanded.encaps_with_randomness(&m).unwrap();
    assert!(ct == ct_x && ss == ss_x);

    let (low, _) = mlkem_lowmemory::MLKEM768SeedPrivateKey::from_seed(&seed).unwrap();
    let low_decoded = mlkem_lowmemory::MLKEM768PublicKey::from_bytes(&encoded).unwrap();
    let (ct_low, ss_low): ([u8; 1088], _) = LowEncaps::encaps_with_randomness(&low, &m).unwrap();
    let (ct_d, ss_d): ([u8; 1088], _) =
        LowEncaps::encaps_with_randomness(&low_decoded, &m).unwrap();
    assert!(ct == ct_low && ss == ss_low);
    assert!(ct == ct_d && ss == ss_d);
}

#[test]
fn mldsa_keys_show_the_folded_tr() {
    let seed = seed::<32>();
    let (_, full) = mldsa::MLDSA65PrivateKey::from_seed(&seed).unwrap();
    let (_, low) = mldsa_lowmemory::MLDSA65SeedPrivateKey::from_seed(&seed).unwrap();

    let expected = id(mldsa::MLDSAPrivateKeyTrait::tr(&full));
    assert_eq!(format!("{full:?}"), format!("MLDSAPrivateKey<ML-DSA-65>({expected})"));
    assert_eq!(expected, id(mldsa_lowmemory::MLDSAPrivateKeyTrait::tr(&low)));
    assert_eq!(format!("{low:?}"), format!("MLDSASeedPrivateKey<ML-DSA-65>({expected})"));

    let expanded = mldsa::MLDSA65PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded:?}"), format!("MLDSAPrivateKeyExpanded<ML-DSA-65>({expected})"));
}

/// For one ML-DSA parameter set: the public key of each form, however it was made, holds
/// `tr` = SHAKE256(𝑝𝑘, 64) and shows the identifier of its private key, the fold of it.
macro_rules! mldsa_public_keys_show_the_private_keys_identifier {
    ($name:literal, $pk_len:literal, $sk:ident, $pk:ident, $pk_x:ident, $low_sk:ident) => {{
        use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
        let seed = seed::<32>();
        let (pk, sk) = mldsa::$sk::from_seed(&seed).unwrap();
        let (low, low_sk) = mldsa_lowmemory::$low_sk::from_seed(&seed).unwrap();
        let encoded: [u8; $pk_len] = pk.encode();
        let mut tr = [0u8; 64];
        SHAKE256::xof_out(&encoded, &mut tr);
        let expected = id(&tr);
        let shown = format!("MLDSAPublicKey<{}>({expected})", $name);

        assert_eq!(format!("{sk:?}"), format!("MLDSAPrivateKey<{}>({expected})", $name));
        assert_eq!(format!("{low_sk:?}"), format!("MLDSASeedPrivateKey<{}>({expected})", $name));
        let std_keys = [
            pk.clone(),
            mldsa::$pk::from_bytes(&encoded).unwrap(),
            sk.pub_key().unwrap(),
            mldsa::MLDSAPrivateKeyTrait::derive_pk(&sk),
        ];
        for (i, key) in std_keys.iter().enumerate() {
            assert_eq!(format!("{key:?}"), shown, "{i}");
            assert_eq!(format!("{key}"), shown, "{i}");
            assert_eq!(mldsa::MLDSAPublicKeyTrait::tr(key), &tr, "{i}");
            assert_eq!(mldsa::MLDSAPublicKeyTrait::compute_tr(key), tr, "{i}");
            assert!(*key == pk, "{i}");
        }
        let low_keys = [
            low.clone(),
            mldsa_lowmemory::MLDSAPublicKey::from_bytes(&encoded).unwrap(),
            low_sk.pub_key().unwrap(),
            mldsa_lowmemory::MLDSAPrivateKeyTrait::derive_pk(&low_sk),
        ];
        for (i, key) in low_keys.iter().enumerate() {
            assert_eq!(format!("{key:?}"), shown, "low-memory {i}");
            assert_eq!(format!("{key}"), shown, "low-memory {i}");
            assert_eq!(mldsa_lowmemory::MLDSAPublicKeyTrait::tr(key), &tr, "low-memory {i}");
            assert_eq!(mldsa_lowmemory::MLDSAPublicKeyTrait::compute_tr(key), tr, "{i}");
            assert!(*key == low, "low-memory {i}");
        }
        // The expanded public key shows the key it was made from.
        let expanded = mldsa::$pk_x::from(&pk);
        let shown_x = format!("MLDSAPublicKeyExpanded<{}>({expected})", $name);
        assert_eq!(format!("{expanded:?}"), shown_x);
        assert_eq!(format!("{expanded}"), shown_x);
        assert_eq!(mldsa::MLDSAPublicKeyTrait::tr(&expanded), &tr);

        // Generated from an RNG: another key, with its own identifier.
        let (generated, generated_sk) =
            mldsa::$sk::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
        assert_eq!(
            format!("{generated:?}").strip_prefix("MLDSAPublicKey"),
            format!("{generated_sk:?}").strip_prefix("MLDSAPrivateKey")
        );
        assert_ne!(format!("{generated:?}"), shown);
        let (generated, generated_sk) =
            mldsa_lowmemory::$low_sk::generate(&mut HashDRBG_SHA512::new_from_os()).unwrap();
        assert_eq!(
            format!("{generated:?}").strip_prefix("MLDSAPublicKey"),
            format!("{generated_sk:?}").strip_prefix("MLDSASeedPrivateKey")
        );

        // A private key decoded from its FIPS 204 encoding takes 𝑡𝑟 from there, unchecked. The
        // public key derived from one holds the hash of its own encoding all the same, which
        // is what verification is over.
        let mut sk_encoded = sk.encode();
        let decoded = mldsa::$sk::from_bytes(&sk_encoded).unwrap();
        assert_eq!(format!("{:?}", decoded.pub_key().unwrap()), shown);
        sk_encoded[64] ^= 1;
        let decoded = mldsa::$sk::from_bytes(&sk_encoded).unwrap();
        let derived = decoded.pub_key().unwrap();
        assert_eq!(format!("{derived:?}"), shown);
        assert_eq!(mldsa::MLDSAPublicKeyTrait::tr(&derived), &tr);
        assert_ne!(mldsa::MLDSAPrivateKeyTrait::tr(&decoded), &tr);
    }};
}

#[test]
fn mldsa_public_keys_show_the_private_keys_identifier() {
    mldsa_public_keys_show_the_private_keys_identifier!(
        "ML-DSA-44", 1312, MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA44PublicKeyExpanded,
        MLDSA44SeedPrivateKey
    );
    mldsa_public_keys_show_the_private_keys_identifier!(
        "ML-DSA-65", 1952, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSA65PublicKeyExpanded,
        MLDSA65SeedPrivateKey
    );
    mldsa_public_keys_show_the_private_keys_identifier!(
        "ML-DSA-87", 2592, MLDSA87PrivateKey, MLDSA87PublicKey, MLDSA87PublicKeyExpanded,
        MLDSA87SeedPrivateKey
    );
}

/// Verification takes `tr` from the key: a decoded key and the one key generation made
/// accept the same signatures, pure and pre-hashed, and give the same message representative.
#[test]
fn mldsa_verification_with_a_decoded_key_is_the_generated_keys() {
    use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
    let seed = seed::<32>();
    let (pk, sk) = mldsa::MLDSA65PrivateKey::from_seed(&seed).unwrap();
    let (low, low_sk) = mldsa_lowmemory::MLDSA65SeedPrivateKey::from_seed(&seed).unwrap();
    let encoded: [u8; 1952] = pk.encode();
    let decoded = mldsa::MLDSA65PublicKey::from_bytes(&encoded).unwrap();
    let low_decoded = mldsa_lowmemory::MLDSA65PublicKey::from_bytes(&encoded).unwrap();
    let sig: [u8; 3309] = sk.sign_deterministic(b"message", b"ctx").unwrap();
    let low_sig: [u8; 3309] = low_sk.sign_deterministic(b"message", b"ctx").unwrap();
    assert!(sig == low_sig);
    assert_eq!(pk.verify(b"message", b"ctx", &sig), Ok(()));
    assert_eq!(decoded.verify(b"message", b"ctx", &sig), Ok(()));
    assert_eq!(low.verify(b"message", b"ctx", &sig), Ok(()));
    assert_eq!(low_decoded.verify(b"message", b"ctx", &sig), Ok(()));
    assert!(decoded.verify(b"another", b"ctx", &sig).is_err());
    assert!(low_decoded.verify(b"another", b"ctx", &sig).is_err());

    let mu = mldsa::MLDSAPublicKeyTrait::compute_mu(&pk, b"message", b"ctx").unwrap();
    assert_eq!(mldsa::MLDSAPublicKeyTrait::compute_mu(&decoded, b"message", b"ctx"), Ok(mu));
    assert_eq!(
        mldsa_lowmemory::MLDSAPublicKeyTrait::compute_mu(&low_decoded, b"message", b"ctx"),
        Ok(mu)
    );

    type H = bouncycastle_digest::sha2::SHA512;
    let hash_sig: [u8; 3309] = sk.as_prehash::<H>().sign_deterministic(b"message", b"").unwrap();
    assert_eq!(decoded.as_prehash::<H>().verify(b"message", b"", &hash_sig), Ok(()));
    assert_eq!(low_decoded.as_prehash::<H>().verify(b"message", b"", &hash_sig), Ok(()));
}

#[test]
fn a_key_never_filled_shows_no_key() {
    assert_eq!(
        format!("{:?}", mlkem::MLKEM768PrivateKey::zeroized()),
        "MLKEMPrivateKey<ML-KEM-768>(no key)"
    );
    assert_eq!(
        format!("{:?}", mlkem_lowmemory::MLKEM768SeedPrivateKey::zeroized()),
        "MLKEMSeedPrivateKey<ML-KEM-768>(no key)"
    );
    assert_eq!(
        format!("{:?}", mldsa::MLDSA65PrivateKey::zeroized()),
        "MLDSAPrivateKey<ML-DSA-65>(no key)"
    );
    assert_eq!(
        format!("{:?}", mldsa_lowmemory::MLDSA65SeedPrivateKey::zeroized()),
        "MLDSASeedPrivateKey<ML-DSA-65>(no key)"
    );

    assert_eq!(
        format!("{:?}", mldsa::MLDSA65PublicKey::zeroized()),
        "MLDSAPublicKey<ML-DSA-65>(no key)"
    );
    assert_eq!(
        format!("{:?}", mldsa_lowmemory::MLDSA65PublicKey::zeroized()),
        "MLDSAPublicKey<ML-DSA-65>(no key)"
    );

    // An expanded form of one shows the same.
    let unfilled = mlkem::MLKEM768PrivateKey::zeroized();
    assert_eq!(
        format!("{:?}", mlkem::MLKEM768PrivateKeyExpanded::from(&unfilled)),
        "MLKEMPrivateKeyExpanded<ML-KEM-768>(no key)"
    );
    let unfilled = mlkem_lowmemory::MLKEM768SeedPrivateKey::zeroized();
    assert_eq!(
        format!("{:?}", mlkem_lowmemory::MLKEM768SeedPrivateKeyExpanded::from(&unfilled)),
        "MLKEMSeedPrivateKeyExpanded<ML-KEM-768>(no key)"
    );
    let unfilled = mldsa::MLDSA65PrivateKey::zeroized();
    assert_eq!(
        format!("{:?}", mldsa::MLDSA65PrivateKeyExpanded::from(&unfilled)),
        "MLDSAPrivateKeyExpanded<ML-DSA-65>(no key)"
    );
}

#[test]
fn display_is_the_same_as_debug() {
    let (_, full) = mlkem::MLKEM768PrivateKey::from_seed(&seed::<64>()).unwrap();
    let (_, low) = mlkem_lowmemory::MLKEM768SeedPrivateKey::from_seed(&seed::<64>()).unwrap();
    assert_eq!(format!("{full}"), format!("{full:?}"));
    assert_eq!(format!("{low}"), format!("{low:?}"));
    let expanded = mlkem::MLKEM768PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));
    let expanded = mlkem_lowmemory::MLKEM768SeedPrivateKeyExpanded::from(&low);
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));

    let (_, full) = mldsa::MLDSA65PrivateKey::from_seed(&seed::<32>()).unwrap();
    let (_, low) = mldsa_lowmemory::MLDSA65SeedPrivateKey::from_seed(&seed::<32>()).unwrap();
    assert_eq!(format!("{full}"), format!("{full:?}"));
    assert_eq!(format!("{low}"), format!("{low:?}"));
    let expanded = mldsa::MLDSA65PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));

    let unfilled = mlkem::MLKEM768PrivateKey::zeroized();
    assert_eq!(format!("{unfilled}"), "MLKEMPrivateKey<ML-KEM-768>(no key)");
}

/// The identifier a FrodoKEM-976 private key shows: over pkh = SHAKE256(seedA || b, len_sec),
/// the public key's encoding, 24 bytes for FrodoKEM-976.
fn frodokem976_id(pk: &frodokem::FrodoKEM976SHAKEPublicKey) -> String {
    let mut pkh = [0u8; 24];
    let mut shake = SHAKE256::new();
    bouncycastle_core::traits::Hash::do_update(&mut shake, &pk.encode());
    shake.into_squeezer().do_output_out(&mut pkh);
    id(&pkh)
}

#[test]
fn frodokem_keys_show_the_folded_pkh() {
    let seed = seed::<88>();
    let (pk, sk) = frodokem::FrodoKEM976SHAKEPrivateKey::from_seed(&seed).unwrap();
    let expected = frodokem976_id(&pk);
    assert_eq!(format!("{sk:?}"), format!("FrodoKEMPrivateKey<FrodoKEM-976-SHAKE>({expected})"));
    assert_eq!(format!("{sk}"), format!("{sk:?}"));
    // The public key shows the same identifier, in both forms, generated or decoded.
    assert_eq!(format!("{pk:?}"), format!("FrodoKEMPublicKey<FrodoKEM-976-SHAKE>({expected})"));
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
    let decoded = frodokem::FrodoKEM976SHAKEPublicKey::from_bytes(&pk.encode()).unwrap();
    assert_eq!(format!("{decoded:?}"), format!("{pk:?}"));
    let decoded = frodokem_lowmemory::FrodoKEM976SHAKEPublicKey::from_bytes(&pk.encode()).unwrap();
    assert_eq!(format!("{decoded:?}"), format!("{pk:?}"));
    assert_eq!(
        format!("{:?}", frodokem::FrodoKEM976SHAKEPrivateKey::zeroized()),
        "FrodoKEMPrivateKey<FrodoKEM-976-SHAKE>(no key)"
    );
    // The seed key of the same pair shows the same identifier.
    let (low_pk, low) =
        frodokem_lowmemory::FrodoKEM976SHAKESeedPrivateKey::from_seed(&seed).unwrap();
    assert_eq!(
        format!("{low:?}"),
        format!("FrodoKEMSeedPrivateKey<FrodoKEM-976-SHAKE>({expected})")
    );
    assert_eq!(format!("{low_pk:?}"), format!("{pk:?}"));
    assert_eq!(format!("{low_pk}"), format!("{pk:?}"));
}

/// The expanded keys, which need `alloc`, show the identifier of the pair they were made from.
#[cfg(feature = "alloc")]
#[test]
fn frodokem_expanded_keys_show_the_folded_pkh() {
    let seed = seed::<88>();
    let (pk, _) = frodokem::FrodoKEM976SHAKEPrivateKey::from_seed(&seed).unwrap();
    let expected = frodokem976_id(&pk);
    let (_, xsk) = frodokem::FrodoKEM976SHAKEPrivateKeyExpanded::from_seed(&seed).unwrap();
    assert_eq!(
        format!("{xsk:?}"),
        format!("FrodoKEMPrivateKeyExpanded<FrodoKEM-976-SHAKE>({expected})")
    );
    assert_eq!(format!("{xsk}"), format!("{xsk:?}"));
    let xpk = frodokem::FrodoKEM976SHAKEPublicKeyExpanded::from(&pk);
    assert_eq!(
        format!("{xpk:?}"),
        format!("FrodoKEMPublicKeyExpanded<FrodoKEM-976-SHAKE>({expected})")
    );
    assert_eq!(format!("{xpk}"), format!("{xpk:?}"));
    assert_eq!(
        format!("{:?}", frodokem::FrodoKEM976SHAKEPrivateKeyExpanded::zeroized()),
        "FrodoKEMPrivateKeyExpanded<FrodoKEM-976-SHAKE>(no key)"
    );
}

#[test]
fn slhdsa_keys_show_the_folded_pk_root() {
    use bouncycastle_core::traits::PublicKey;
    let mut rng = HashDRBG_SHA512::new_from_os();

    // PK.root is the second half of the public key's encoding, PK.seed ∥ PK.root.
    let (pk, sk) = slhdsa::SLHDSA_SHA2_128f::keygen(&mut rng).unwrap();
    let expected = id(&pk.encode()[16..]);
    assert_eq!(format!("{sk:?}"), format!("SLHDSAPrivateKey<SLH-DSA-SHA2-128f>({expected})"));
    // The public key shows the same identifier.
    assert_eq!(format!("{pk:?}"), format!("SLHDSAPublicKey<SLH-DSA-SHA2-128f>({expected})"));
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
    let (pk, sk) = slhdsa::SLHDSA_SHAKE_256f::keygen(&mut rng).unwrap();
    let expected = id(&pk.encode()[32..]);
    assert_eq!(format!("{sk:?}"), format!("SLHDSAPrivateKey<SLH-DSA-SHAKE-256f>({expected})"));
    assert_eq!(format!("{sk}"), format!("{sk:?}"));
    assert_eq!(format!("{pk:?}"), format!("SLHDSAPublicKey<SLH-DSA-SHAKE-256f>({expected})"));

    let unfilled = slhdsa::SLHDSA_SHA2_128sPublicKey::zeroized();
    assert_eq!(format!("{unfilled:?}"), "SLHDSAPublicKey<SLH-DSA-SHA2-128s>(no key)");
    let unfilled = slhdsa::SLHDSA_SHA2_128sPrivateKey::zeroized();
    assert_eq!(format!("{unfilled:?}"), "SLHDSAPrivateKey<SLH-DSA-SHA2-128s>(no key)");
}
