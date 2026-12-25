//! `bouncycastle_pqc::mlkem_lowmemory`: the seed private key generated, built from its seed,
//! encoded in both its forms, copied, compared and expanded, its public key derived,
//! encapsulation, and decapsulation with the seed key and the expanded one.
use super::*;
use bouncycastle_pqc::mlkem_lowmemory::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::mlkem_lowmemory::{
    MLKEM512, MLKEM512SeedPrivateKey, MLKEM512SeedPrivateKeyExpanded, MLKEM768,
    MLKEM768SeedPrivateKey, MLKEM768SeedPrivateKeyExpanded, MLKEM1024, MLKEM1024SeedPrivateKey,
    MLKEM1024SeedPrivateKeyExpanded, MLKEMPrivateKeyTrait, MLKEMTrait,
};
use bouncycastle_pqc::mlkem_lowmemory::{
    MLKEM512_CT_LEN, MLKEM512_FULL_SK_LEN, MLKEM512_PK_LEN, MLKEM768_CT_LEN, MLKEM768_FULL_SK_LEN,
    MLKEM768_PK_LEN, MLKEM1024_CT_LEN, MLKEM1024_FULL_SK_LEN, MLKEM1024_PK_LEN,
};

/// One parameter set. A macro, the parameter trait the key types are generic over being private
/// to the module.
macro_rules! low_form {
    (
        $scan:expr, $name:literal, $k:literal, $alg:ty, $sk:ty, $ske:ty,
        $PK:expr, $FULL:expr, $CT:expr, $hash:ty, $kdf_len:literal
    ) => {{
        const PK: usize = $PK;
        const FULL: usize = $FULL;
        const CT: usize = $CT;
        const KDF: usize = $kdf_len;
        let scan: &mut Scan = $scan;
        let label = |what: &str| format!("{} low {what}", $name);

        let sets: Vec<KeySet> = (0..2)
            .map(|i| {
                let seed = bytes_of(&format!("{} seed {i}", $name), 64);
                let m = bytes_of(&format!("{} m {i}", $name), 32);
                let (pk, sk) = <$sk>::from_seed(&seed_of(&seed)).unwrap();
                let (ct, ss): ([u8; CT], _) =
                    pk.encaps_with_randomness(&randomness_of(&m)).unwrap();
                let sk: [u8; FULL] = sk.encode_full_sk();
                let pk: [u8; PK] = pk.encode();
                KeySet::new($k, &seed, &m, &sk, &pk, &ct, ss.ref_to_bytes())
            })
            .collect();
        let key_of = |i: usize| <$sk>::from_seed(&seed_of(&sets[i].seed)).unwrap();
        let salt = KeyMaterial::<32>::from_bytes_as_type(&[0x11u8; 32], KeyType::MACKey).unwrap();
        let hkdf = HKDFDescription::<$hash>::new().with_salt(&salt).unwrap();
        // What the HKDF pairing derives from each set's 𝐾, from a run of it.
        let derived: Vec<Vec<u8>> = (0..2)
            .map(|i| {
                let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
                let ct: &[u8; CT] = sets[i].ct[..].try_into().unwrap();
                let ss: KeyMaterial<KDF> =
                    DecapsulatingKey::<_, CT, KDF>::decaps(&key_of(i).1, ct, params).unwrap();
                ss.ref_to_bytes().to_vec()
            })
            .collect();
        let key_out =
            |i: usize| Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() };
        // A key generation's, which with the `fips` feature ends with the pair-wise consistency
        // test.
        let generated_out = |i: usize| Out {
            values: sets[i].generated_values.clone(),
            public: sets[i].pk_image.clone(),
        };
        let decaps_out = |i: usize| Out {
            values: sets[i].decaps_values.clone(),
            public: sets[i].public_with(&sets[i].ct),
        };

        // Everything an operation is handed or fills, on the heap.
        let mut rng = Box::new(rng_of(&[]));
        let mut seed = Box::new(seed_of(&sets[0].seed));
        let mut m = Box::new(randomness_of(&sets[0].m));
        let mut sk = Box::new(<$sk>::zeroized());
        let mut other = Box::new(<$sk>::zeroized());
        let mut ske = Box::new(<$ske>::from(&key_of(0).1));
        let mut pk = Box::new(key_of(0).0);
        let mut encoded = Box::new([0u8; 64]);
        let mut full = Box::new([0u8; FULL]);
        let mut ct = Box::new([0u8; CT]);
        let mut ss = Box::new(KeyMaterial::<32>::new());
        let mut ss_kdf = Box::new(KeyMaterial::<KDF>::new());

        // ---- Key generation. ----
        scan.line(&label("generate_out"), |scan, i| {
            *rng = rng_of(&[&sets[i].seed]);
            scan.run(|| <$sk>::generate_out(&mut *rng, &mut sk)).unwrap();
            assert_eq!(sk.encode()[..], sets[i].seed[..]);
            generated_out(i)
        });
        scan.line(&label("generate (by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].seed]);
            let (public, private) = scan.run(|| <$sk>::generate(&mut *rng)).unwrap();
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            assert_eq!(PublicKey::<PK>::encode(&public)[..], sets[i].pk[..]);
            generated_out(i)
        });
        scan.line(&label("from_seed_out"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            scan.run(|| <$sk>::from_seed_out(&seed, &mut sk)).unwrap();
            assert_eq!(sk.encode()[..], sets[i].seed[..]);
            generated_out(i)
        });
        scan.line(&label("from_seed (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            let (_, private) = scan.run(|| <$sk>::from_seed(&seed)).unwrap();
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            generated_out(i)
        });
        scan.line(&label("new (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            let private = scan.run(|| <$sk>::new(&seed)).unwrap();
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            generated_out(i)
        });
        scan.line(&label("from_keymaterial (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            let private = scan.run(|| <$sk>::from_keymaterial(&seed)).unwrap();
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            generated_out(i)
        });
        scan.line(&label("keygen_from_seed_and_encoded (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            full.copy_from_slice(&sets[i].sk);
            let (_, private) =
                scan.run(|| <$alg>::keygen_from_seed_and_encoded(&seed, &full)).unwrap();
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            key_out(i)
        });

        // ---- Decoding, encoding, copying and comparing a private key. ----
        scan.line(&label("from_bytes (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].seed);
            let private = scan.run(|| <$sk>::from_bytes(&encoded[..])).unwrap();
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("sk_decode (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].seed);
            let private = scan.run(|| <$sk>::sk_decode(&encoded));
            assert_eq!(private.encode()[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("encode_out"), |scan, i| {
            *sk = key_of(i).1;
            scan.run(|| sk.encode_out(&mut encoded));
            assert_eq!(encoded[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("encode (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let bytes = scan.run(|| sk.encode());
            assert_eq!(bytes[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("encode_full_sk_out"), |scan, i| {
            *sk = key_of(i).1;
            scan.run(|| sk.encode_full_sk_out(&mut full));
            assert_eq!(full[..], sets[i].sk[..]);
            key_out(i)
        });
        scan.line(&label("encode_full_sk (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let bytes: [u8; FULL] = scan.run(|| sk.encode_full_sk());
            assert_eq!(bytes[..], sets[i].sk[..]);
            key_out(i)
        });
        scan.line(&label("seed (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let bytes = scan.run(|| sk.seed());
            assert_eq!(bytes.ref_to_bytes(), &sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("pk (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let public = scan.run(|| sk.pk()).unwrap();
            assert_eq!(PublicKey::<PK>::encode(&public)[..], sets[i].pk[..]);
            key_out(i)
        });
        scan.line(&label("clone"), |scan, i| {
            *sk = key_of(i).1;
            let copy = scan.run(|| (*sk).clone());
            assert!(copy == *sk);
            key_out(i)
        });
        scan.line(&label("PartialEq::eq (equal)"), |scan, i| {
            *sk = key_of(i).1;
            *other = key_of(i).1;
            assert!(scan.run(|| *sk == *other));
            key_out(i)
        });
        scan.line(&label("PartialEq::eq (unequal)"), |scan, i| {
            *sk = key_of(i).1;
            *other = key_of(1 - i).1;
            assert!(!scan.run(|| *sk == *other));
            let mut values = sets[i].key_values.clone();
            values.extend(sets[1 - i].key_values.clone());
            Out { values, public: [&sets[0].pk_image[..], &sets[1].pk_image[..]].concat() }
        });
        scan.line(&label("expanded from (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let expanded = scan.run(|| <$ske>::from(&*sk));
            assert_eq!(expanded.encode()[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("expanded from_keymaterial (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            let expanded = scan.run(|| <$ske>::from_keymaterial(&seed)).unwrap();
            assert_eq!(expanded.encode()[..], sets[i].seed[..]);
            generated_out(i)
        });
        scan.line(&label("expanded from_bytes (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].seed);
            let expanded = scan.run(|| <$ske>::from_bytes(&encoded[..])).unwrap();
            assert_eq!(expanded.encode()[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("expanded sk_decode (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].seed);
            let expanded = scan.run(|| <$ske>::sk_decode(&encoded));
            assert_eq!(expanded.encode()[..], sets[i].seed[..]);
            key_out(i)
        });
        scan.line(&label("expanded clone"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            let copy = scan.run(|| (*ske).clone());
            assert!(copy == *ske);
            key_out(i)
        });
        scan.line(&label("expanded encode_full_sk_out"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            scan.run(|| ske.encode_full_sk_out(&mut full));
            assert_eq!(full[..], sets[i].sk[..]);
            key_out(i)
        });
        scan.line(&label("expanded encode_full_sk (by value)"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            let bytes: [u8; FULL] = scan.run(|| ske.encode_full_sk());
            assert_eq!(bytes[..], sets[i].sk[..]);
            key_out(i)
        });

        // ---- Encapsulation: to one key, over two draws of 𝑚. ----
        *pk = key_of(0).0;
        let (encaps_ct, encaps_ss): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (0..2)
            .map(|i| {
                let (c, s): ([u8; CT], KeyMaterial<32>) =
                    pk.encaps_with_randomness(&randomness_of(&sets[i].m)).unwrap();
                (c.to_vec(), s.ref_to_bytes().to_vec())
            })
            .unzip();
        let encaps_values: Vec<Values> =
            (0..2).map(|i| encaps_values_of(&sets[0].pk, &sets[i].m, &encaps_ss[i])).collect();
        let encaps_public = |i: usize| sets[0].public_with(&encaps_ct[i]);
        scan.line(&label("encaps_out"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            scan.run(|| pk.encaps_out(&mut *rng, (), &mut ct, &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &encaps_ss[i][..]);
            Out { values: encaps_values[i].clone(), public: encaps_public(i) }
        });
        scan.line(&label("encaps (by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            let (c, s): ([u8; CT], KeyMaterial<32>) =
                scan.run(|| pk.encaps(&mut *rng, ())).unwrap();
            assert_eq!(c[..], encaps_ct[i][..]);
            assert_eq!(s.ref_to_bytes(), &encaps_ss[i][..]);
            Out { values: encaps_values[i].clone(), public: encaps_public(i) }
        });
        scan.line(&label("encaps_with_randomness (by value)"), |scan, i| {
            *m = randomness_of(&sets[i].m);
            let (c, s): ([u8; CT], KeyMaterial<32>) =
                scan.run(|| pk.encaps_with_randomness(&m)).unwrap();
            assert_eq!(c[..], encaps_ct[i][..]);
            assert_eq!(s.ref_to_bytes(), &encaps_ss[i][..]);
            Out { values: encaps_values[i].clone(), public: encaps_public(i) }
        });
        scan.line(&label("encaps_out (HKDF)"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
            scan.run(|| pk.encaps_out(&mut *rng, params, &mut ct, &mut ss_kdf)).unwrap();
            assert_eq!(ct[..], encaps_ct[i][..]);
            Out {
                values: with(&encaps_values[i], "derived", ss_kdf.ref_to_bytes()),
                public: encaps_public(i),
            }
        });
        scan.line(&label("encaps (HKDF, by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
            let (c, s): ([u8; CT], KeyMaterial<KDF>) =
                scan.run(|| pk.encaps(&mut *rng, params)).unwrap();
            assert_eq!(c[..], encaps_ct[i][..]);
            Out {
                values: with(&encaps_values[i], "derived", s.ref_to_bytes()),
                public: encaps_public(i),
            }
        });

        // ---- Decapsulation: with two keys, each of a ciphertext made to it. ----
        scan.line(&label("decaps_out"), |scan, i| {
            *sk = key_of(i).1;
            ct.copy_from_slice(&sets[i].ct);
            scan.run(|| sk.decaps_out(&ct, (), &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &sets[i].ss[..]);
            decaps_out(i)
        });
        scan.line(&label("decaps (by value)"), |scan, i| {
            *sk = key_of(i).1;
            ct.copy_from_slice(&sets[i].ct);
            let s: KeyMaterial<32> = scan.run(|| sk.decaps(&ct, ())).unwrap();
            assert_eq!(s.ref_to_bytes(), &sets[i].ss[..]);
            decaps_out(i)
        });
        scan.line(&label("decaps_out (rejected)"), |scan, i| {
            *sk = key_of(i).1;
            ct.copy_from_slice(&sets[i].ct_rejected);
            scan.run(|| sk.decaps_out(&ct, (), &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &sets[i].ss_rejected[..]);
            Out {
                values: with(&sets[i].key_values, "K-bar", &sets[i].ss_rejected),
                public: sets[i].public_with(&sets[i].ct_rejected),
            }
        });
        scan.line(&label("decaps_out (HKDF)"), |scan, i| {
            *sk = key_of(i).1;
            ct.copy_from_slice(&sets[i].ct);
            let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
            scan.run(|| sk.decaps_out(&ct, params, &mut ss_kdf)).unwrap();
            assert_eq!(ss_kdf.ref_to_bytes(), &derived[i][..]);
            Out {
                values: with(&sets[i].decaps_values, "derived", &derived[i]),
                public: sets[i].public_with(&sets[i].ct),
            }
        });
        scan.line(&label("decaps (HKDF, by value)"), |scan, i| {
            *sk = key_of(i).1;
            ct.copy_from_slice(&sets[i].ct);
            let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
            let s: KeyMaterial<KDF> = scan.run(|| sk.decaps(&ct, params)).unwrap();
            assert_eq!(s.ref_to_bytes(), &derived[i][..]);
            Out {
                values: with(&sets[i].decaps_values, "derived", &derived[i]),
                public: sets[i].public_with(&sets[i].ct),
            }
        });
        scan.line(&label("decaps_from_seed (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            ct.copy_from_slice(&sets[i].ct);
            let s = scan.run(|| <$alg>::decaps_from_seed(&seed, &ct)).unwrap();
            assert_eq!(s.ref_to_bytes(), &sets[i].ss[..]);
            decaps_out(i)
        });
        scan.line(&label("expanded decaps_out"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            ct.copy_from_slice(&sets[i].ct);
            scan.run(|| ske.decaps_out(&ct, (), &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &sets[i].ss[..]);
            decaps_out(i)
        });
        scan.line(&label("expanded decaps (by value)"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            ct.copy_from_slice(&sets[i].ct);
            let s: KeyMaterial<32> = scan.run(|| ske.decaps(&ct, ())).unwrap();
            assert_eq!(s.ref_to_bytes(), &sets[i].ss[..]);
            decaps_out(i)
        });
        scan.line(&label("expanded decaps (HKDF, by value)"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            ct.copy_from_slice(&sets[i].ct);
            let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
            let s: KeyMaterial<KDF> = scan.run(|| ske.decaps(&ct, params)).unwrap();
            assert_eq!(s.ref_to_bytes(), &derived[i][..]);
            Out {
                values: with(&sets[i].decaps_values, "derived", &derived[i]),
                public: sets[i].public_with(&sets[i].ct),
            }
        });
    }};
}

pub fn run(scan: &mut Scan) {
    low_form!(
        scan,
        "ML-KEM-512",
        2,
        MLKEM512,
        MLKEM512SeedPrivateKey,
        MLKEM512SeedPrivateKeyExpanded,
        MLKEM512_PK_LEN,
        MLKEM512_FULL_SK_LEN,
        MLKEM512_CT_LEN,
        SHA256,
        32
    );
    low_form!(
        scan,
        "ML-KEM-768",
        3,
        MLKEM768,
        MLKEM768SeedPrivateKey,
        MLKEM768SeedPrivateKeyExpanded,
        MLKEM768_PK_LEN,
        MLKEM768_FULL_SK_LEN,
        MLKEM768_CT_LEN,
        SHA512,
        64
    );
    low_form!(
        scan,
        "ML-KEM-1024",
        4,
        MLKEM1024,
        MLKEM1024SeedPrivateKey,
        MLKEM1024SeedPrivateKeyExpanded,
        MLKEM1024_PK_LEN,
        MLKEM1024_FULL_SK_LEN,
        MLKEM1024_CT_LEN,
        SHA512,
        64
    );
}
