//! The low-memory form's lines (`pqc::frodokem_lowmemory`), checked as the standard form's are:
//! every line that handles a secret runs under the library's wipe and is held to the zero
//! criterion, the depth check and the comparison over the key sets, by-value lines and refusals
//! included; `keypair_consistency_check` is held to the comparison alone, over key sets that
//! differ only in 𝑠.

use super::*;
use bouncycastle_pqc::frodokem::FrodoKEMPrivateKey;
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness as LowEncapsWithRandomness;
use bouncycastle_pqc::frodokem_lowmemory::{
    FrodoKEM as LowFrodoKEM, FrodoKEMPublicKey as LowPublicKey, FrodoKEMSeedPrivateKey,
    FrodoKEMTrait as LowFrodoKEMTrait,
};

pub(crate) fn low_form<
    P,
    const PK: usize,
    const SK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    scan: &mut Scan,
    master: &[u8],
) where
    P: PublicKeyLen<PK>
        + PrivateKeyLen<SK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
{
    let name = P::ALG_NAME;
    if !scan.selected("low", name) {
        return;
    }
    let (sec, se) = (P::SEC_LEN, P::SEED_SE_LEN);
    let keys = scan.keys;
    let n = (PK - 16) / 16;
    let b_bits = if n == 976 { 3 } else { 4 };
    // The fixtures are the standard form's, from the same seeds: the low-memory key of a seed is
    // the same key pair, and its encoding is the seed.
    let seeds: Vec<Vec<u8>> = (0..keys).map(|i| fixture(master, name, "seed", i, KG)).collect();
    let rnds: Vec<Vec<u8>> = (0..keys).map(|i| fixture(master, name, "rnd", i, ENC)).collect();
    let firsts: Vec<Vec<u8>> = (0..keys).map(|i| fixture(master, name, "first", i, ENC)).collect();
    let s_only: Vec<Vec<u8>> =
        (0..keys).map(|i| [&seeds[i][..sec], &seeds[0][sec..]].concat()).collect();
    let km = |seed: &[u8]| KeyMaterial::<KG>::from_bytes_as_type(seed, KeyType::Seed).unwrap();
    let low_pair = |seed: &[u8]| FrodoKEMSeedPrivateKey::<P>::from_seed(&km(seed)).unwrap();
    let full: Vec<Vec<u8>> = seeds
        .iter()
        .map(|s| FrodoKEMPrivateKey::<P>::from_seed(&km(s)).unwrap().1.encode().to_vec())
        .collect();
    let pairs: Vec<_> = seeds.iter().map(|s| low_pair(s)).collect();
    let pk_encodings: Vec<Vec<u8>> = pairs.iter().map(|p| p.0.encode().to_vec()).collect();
    let pk_images: Vec<Vec<u8>> = pk_encodings.iter().map(|e| pk_image(e)).collect();
    let s_t = |i: usize| -> Vec<i16> {
        full[i][sec + PK..SK - sec]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes(*c))
            .collect()
    };
    // What the search looks for of a key: 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸, 𝑧, and S^T as the standard key holds it
    // (16-bit) and as this form samples it (8-bit).
    let key_values = |i: usize| -> Values {
        let (s, rest) = seeds[i].split_at(sec);
        let (seed_se, z) = rest.split_at(se);
        vec![
            ("s".into(), s.to_vec()),
            ("seedSE".into(), seed_se.to_vec()),
            ("z".into(), z.to_vec()),
            ("S^T".into(), full[i][sec + PK..SK - sec].to_vec()),
            ("S^T i8".into(), s_t(i).iter().map(|&c| c as i8 as u8).collect()),
        ]
    };
    let encaps_values = |i: usize, rnd: &[u8]| -> Values {
        let (u, salt) = rnd.split_at(sec);
        let pkh = shake256(&[&pk_encodings[i]], sec);
        let derived = shake256(&[&pkh, u, salt], se + sec);
        vec![
            ("u".into(), u.to_vec()),
            ("seedSE'".into(), derived[..se].to_vec()),
            ("k".into(), derived[se..].to_vec()),
        ]
    };
    let rng_of = |bytes: &[u8]| {
        let mut draw = [0u8; 256];
        draw[..bytes.len()].copy_from_slice(bytes);
        FixedSeedRNG::new(draw)
    };
    let own_ct = |i: usize, rnd: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let fixed = KeyMaterial::<ENC>::from_bytes_as_type(rnd, KeyType::Seed).unwrap();
        let (c, s): ([u8; CT], KeyMaterial<SS>) =
            LowEncapsWithRandomness::encaps_with_randomness(&pairs[i].0, &fixed).unwrap();
        (c.to_vec(), s.ref_to_bytes().to_vec())
    };
    // The ciphertexts, as the standard form's lines take them (see there).
    let cts: Vec<(Vec<u8>, Vec<u8>)> = (0..keys).map(|i| own_ct(i, &rnds[i])).collect();
    let first_cts: Vec<(Vec<u8>, Vec<u8>)> = (0..keys).map(|i| own_ct(i, &firsts[i])).collect();
    let rejected: Vec<[Vec<u8>; 2]> = (0..keys)
        .map(|i| {
            let st = s_t(i);
            let ct = &cts[i].0;
            let u = decoded_values(ct, &st, n, b_bits);
            let top = (0..n).find(|&k| (0..8).any(|c| st[c * n + k] & 1 != 0)).unwrap();
            let mut changed = ct.clone();
            changed[2 * top] ^= 0x80;
            assert_ne!(decoded_values(&changed, &st, n, b_bits), u);
            let kept = (0..n)
                .rev()
                .map(|k| {
                    let mut c = ct.clone();
                    c[2 * (7 * n + k) + 1] ^= 0x01;
                    c
                })
                .find(|c| decoded_values(c, &st, n, b_bits) == u)
                .unwrap();
            [changed, kept]
        })
        .collect();
    let fallback = |i: usize, c: &[u8]| shake256(&[c, &seeds[i][..sec]], SS);

    let mut sk = Box::new(FrodoKEMSeedPrivateKey::<P>::zeroized());
    let mut other = Box::new(FrodoKEMSeedPrivateKey::<P>::zeroized());
    let mut pk = Box::new(pairs[0].0.clone());
    let mut rng = Box::new(rng_of(&seeds[0]));
    let mut rng2 = Box::new(rng_of(&seeds[0]));
    let mut short = Box::new(ShortRng(0));
    let mut seed = Box::new(km(&seeds[0]));
    let mut encoded = Box::new([0u8; KG]);
    let mut wrong_length = Box::new(vec![0u8; KG - 1]);
    let mut full_out = Box::new([0u8; SK]);
    let mut ct = Box::new([0u8; CT]);
    let mut ct2 = Box::new([0u8; CT]);
    let mut ss = Box::new(KeyMaterial::<SS>::new());
    let mut fixed_rnd = Box::new(KeyMaterial::<ENC>::new());
    let label = |what: &str| format!("{name} low {what}");
    let none = |values: Values, public: Vec<u8>| Out { values, public };
    let key_of = |seed: &[u8]| FrodoKEMSeedPrivateKey::<P>::from_bytes(seed).unwrap();

    // ---- Key generation and decoding into a key the caller holds. ----
    scan.line(&label("keygen_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&seeds[i]);
        scan.run(|| FrodoKEMSeedPrivateKey::<P>::generate_out(&mut *rng, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), seeds[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("keygen_out (short rng)"), Kind::Wiped, |scan, i| {
        *short = ShortRng(i as u8);
        assert!(
            scan.run(|| FrodoKEMSeedPrivateKey::<P>::generate_out(&mut *short, &mut sk)).is_err()
        );
        none(Vec::new(), Vec::new())
    });
    scan.line(&label("keygen_from_seed_out"), Kind::Wiped, |scan, i| {
        *seed = km(&seeds[i]);
        scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_seed_out(&seed, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), seeds[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("KeyPairGenerator::generate_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&seeds[i]);
        scan.run(|| FrodoKEMSeedPrivateKey::<P>::generate_out(&mut *rng, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), seeds[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("KeyPairFromSeed::from_seed_out"), Kind::Wiped, |scan, i| {
        *seed = km(&seeds[i]);
        scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_seed_out(&seed, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), seeds[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("from_bytes_out"), Kind::Wiped, |scan, i| {
        encoded.copy_from_slice(&seeds[i]);
        scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_bytes_out(&encoded[..], &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), seeds[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("from_bytes_out (wrong length)"), Kind::Wiped, |scan, i| {
        wrong_length.copy_from_slice(&seeds[i][..KG - 1]);
        assert!(
            scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_bytes_out(&wrong_length[..], &mut sk))
                .is_err()
        );
        none(key_values(i), Vec::new())
    });

    // ---- The private key's encodings and comparison. ----
    scan.line(&label("encode_out"), Kind::Wiped, |scan, i| {
        *sk = key_of(&seeds[i]);
        assert_eq!(scan.run(|| sk.encode_out(&mut encoded)), KG);
        assert_eq!(encoded.to_vec(), seeds[i]);
        none(key_values(i), Vec::new())
    });
    scan.line(&label("encode_full_sk_out"), Kind::Wiped, |scan, i| {
        *sk = key_of(&seeds[i]);
        assert_eq!(scan.run(|| sk.encode_full_sk_out(&mut full_out)), SK);
        assert_eq!(full_out.to_vec(), full[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("PartialEq::eq (equal)"), Kind::Wiped, |scan, i| {
        *sk = key_of(&seeds[i]);
        *other = key_of(&seeds[i]);
        assert!(scan.run(|| *sk == *other));
        none(key_values(i), Vec::new())
    });
    scan.line(&label("PartialEq::eq (unequal)"), Kind::Wiped, |scan, i| {
        *sk = key_of(&seeds[i]);
        *other = key_of(&seeds[(i + 1) % keys]);
        assert!(!scan.run(|| *sk == *other));
        none(key_values(i), Vec::new())
    });

    // ---- What touches nothing secret, over key sets that differ only in 𝑠. ----
    scan.line(
        &label("keypair_consistency_check"),
        Kind::Public("hashes the public key and compares it with the pkh the private key holds"),
        |scan, i| {
            *sk = key_of(&s_only[i]);
            *pk = pairs[0].0.clone();
            scan.run(|| LowFrodoKEM::<P>::keypair_consistency_check(&pk, &sk)).unwrap();
            none(Vec::new(), pk_images[0].clone())
        },
    );

    // ---- Encapsulation, to each key set's key with its own randomness. ----
    let encaps_public = |i: usize, c: &[u8]| [c, &pk_encodings[i][..], &pk_images[i][..]].concat();
    scan.line(&label("encaps_out (rng)"), Kind::Wiped, |scan, i| {
        *pk = pairs[i].0.clone();
        *rng = rng_of(&rnds[i]);
        scan.run(|| {
            EncapsulatingKey::<(), CT, SS>::encaps_out(&*pk, &mut *rng, (), &mut ct, &mut ss)
        })
        .unwrap();
        assert_eq!(ct.to_vec(), cts[i].0);
        none(encaps_values(i, &rnds[i]), encaps_public(i, &ct[..]))
    });
    scan.line(&label("encaps_out (short rng)"), Kind::Wiped, |scan, i| {
        *pk = pairs[i].0.clone();
        *short = ShortRng(i as u8);
        let result = scan.run(|| {
            EncapsulatingKey::<(), CT, SS>::encaps_out(&*pk, &mut *short, (), &mut ct, &mut ss)
        });
        assert!(result.is_err());
        none(Vec::new(), [&pk_encodings[i][..], &pk_images[i][..]].concat())
    });
    scan.line(&label("encaps_out (rng, later call)"), Kind::Wiped, |scan, i| {
        *pk = pairs[i].0.clone();
        *rng = rng_of(&firsts[i]);
        *rng2 = rng_of(&rnds[i]);
        scan.run(|| {
            EncapsulatingKey::<(), CT, SS>::encaps_out(&*pk, &mut *rng, (), &mut ct2, &mut ss)?;
            EncapsulatingKey::<(), CT, SS>::encaps_out(&*pk, &mut *rng2, (), &mut ct, &mut ss)
        })
        .unwrap();
        assert_eq!(ct.to_vec(), cts[i].0);
        let mut values = encaps_values(i, &rnds[i]);
        values.extend(encaps_values(i, &firsts[i]));
        none(values, [&encaps_public(i, &ct[..])[..], &ct2[..]].concat())
    });
    scan.line(&label("encapsulator encaps_out (rng)"), Kind::Wiped, |scan, i| {
        *pk = pairs[i].0.clone();
        *rng = rng_of(&rnds[i]);
        scan.run(|| {
            let worker = EncapsulatingKey::<(), CT, SS>::create_encapsulator(&*pk, ()).unwrap();
            worker.encaps_out(&mut *rng, &mut ct, &mut ss)
        })
        .unwrap();
        none(encaps_values(i, &rnds[i]), encaps_public(i, &ct[..]))
    });
    scan.line(&label("encapsulator encaps (rng, by value)"), Kind::ByValue, |scan, i| {
        *pk = pairs[i].0.clone();
        *rng = rng_of(&rnds[i]);
        let (c, s) = scan
            .run(|| {
                let worker = EncapsulatingKey::<(), CT, SS>::create_encapsulator(&*pk, ()).unwrap();
                worker.encaps(&mut *rng)
            })
            .unwrap();
        assert_eq!(c.to_vec(), cts[i].0);
        black_box(&s);
        Out { values: encaps_values(i, &rnds[i]), public: encaps_public(i, &c[..]) }
    });
    scan.line(&label("EncapsulatingKey::encaps (rng, by value)"), Kind::ByValue, |scan, i| {
        *pk = pairs[i].0.clone();
        *rng = rng_of(&rnds[i]);
        let (c, s) =
            scan.run(|| EncapsulatingKey::<(), CT, SS>::encaps(&*pk, &mut *rng, ())).unwrap();
        assert_eq!(c.to_vec(), cts[i].0);
        black_box(&s);
        Out { values: encaps_values(i, &rnds[i]), public: encaps_public(i, &c[..]) }
    });
    scan.line(&label("encaps_with_randomness (hazmat, by value)"), Kind::ByValue, |scan, i| {
        *pk = pairs[i].0.clone();
        *fixed_rnd = KeyMaterial::<ENC>::from_bytes_as_type(&rnds[i], KeyType::Seed).unwrap();
        let (c, s): ([u8; CT], KeyMaterial<SS>) =
            scan.run(|| LowEncapsWithRandomness::encaps_with_randomness(&*pk, &fixed_rnd)).unwrap();
        assert_eq!(c.to_vec(), cts[i].0);
        black_box(&s);
        Out { values: encaps_values(i, &rnds[i]), public: encaps_public(i, &c[..]) }
    });

    // ---- Decapsulation by each key set's key of its own ciphertexts. ----
    for (what, which) in [("valid", 0usize), ("rejected", 1), ("rejected, u' kept", 2)] {
        let ct_of =
            |i: usize| -> &Vec<u8> { if which == 0 { &cts[i].0 } else { &rejected[i][which - 1] } };
        let expected = |i: usize| -> Vec<u8> {
            if which == 0 { cts[i].1.clone() } else { fallback(i, ct_of(i)) }
        };
        let decaps_public =
            |i: usize| [&ct_of(i)[..], &pk_encodings[i][..], &pk_images[i][..]].concat();
        let decaps_values = |i: usize| {
            let mut values = key_values(i);
            values.extend(encaps_values(i, &rnds[i]));
            values.push(("ss".into(), expected(i)));
            values
        };
        scan.line(&label(&format!("decaps_out ({what})")), Kind::Wiped, |scan, i| {
            *sk = key_of(&seeds[i]);
            ct.copy_from_slice(ct_of(i));
            scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps_out(&*sk, &ct, (), &mut ss))
                .unwrap();
            assert_eq!(ss.ref_to_bytes(), &expected(i)[..]);
            none(decaps_values(i), decaps_public(i))
        });
        scan.line(&label(&format!("decaps_out ({what}, later call)")), Kind::Wiped, |scan, i| {
            *sk = key_of(&seeds[i]);
            ct2.copy_from_slice(&first_cts[i].0);
            ct.copy_from_slice(ct_of(i));
            scan.run(|| {
                DecapsulatingKey::<(), CT, SS>::decaps_out(&*sk, &ct2, (), &mut ss)?;
                DecapsulatingKey::<(), CT, SS>::decaps_out(&*sk, &ct, (), &mut ss)
            })
            .unwrap();
            assert_eq!(ss.ref_to_bytes(), &expected(i)[..]);
            let mut values = decaps_values(i);
            values.extend(encaps_values(i, &firsts[i]));
            values.push(("ss (first call)".into(), first_cts[i].1.clone()));
            none(values, [&decaps_public(i)[..], &first_cts[i].0[..]].concat())
        });
        scan.line(&label(&format!("decapsulator decaps_out ({what})")), Kind::Wiped, |scan, i| {
            *sk = key_of(&seeds[i]);
            ct.copy_from_slice(ct_of(i));
            scan.run(|| {
                let worker = DecapsulatingKey::<(), CT, SS>::create_decapsulator(&*sk, ()).unwrap();
                worker.decaps_out(&ct, &mut ss)
            })
            .unwrap();
            assert_eq!(ss.ref_to_bytes(), &expected(i)[..]);
            none(decaps_values(i), decaps_public(i))
        });
        scan.line(
            &label(&format!("decapsulator decaps ({what}, by value)")),
            Kind::ByValue,
            |scan, i| {
                *sk = key_of(&seeds[i]);
                ct.copy_from_slice(ct_of(i));
                let secret = Box::new(
                    scan.run(|| {
                        let worker =
                            DecapsulatingKey::<(), CT, SS>::create_decapsulator(&*sk, ()).unwrap();
                        worker.decaps(&ct)
                    })
                    .unwrap(),
                );
                assert_eq!(secret.ref_to_bytes(), &expected(i)[..]);
                Out { values: decaps_values(i), public: decaps_public(i) }
            },
        );
        scan.line(&label(&format!("decaps ({what}, by value)")), Kind::ByValue, |scan, i| {
            *sk = key_of(&seeds[i]);
            ct.copy_from_slice(ct_of(i));
            let secret = Box::new(
                scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps(&*sk, &ct, ())).unwrap(),
            );
            assert_eq!(secret.ref_to_bytes(), &expected(i)[..]);
            Out { values: decaps_values(i), public: decaps_public(i) }
        });
    }

    // ---- What returns a key, its public key or an encoding by value. ----
    let pair_out =
        |i: usize| -> Out { Out { values: key_values(i), public: pk_images[i].clone() } };
    scan.line(&label("keygen (rng, by value)"), Kind::ByValue, |scan, i| {
        *rng = rng_of(&seeds[i]);
        let pair = Box::new(scan.run(|| FrodoKEMSeedPrivateKey::<P>::generate(&mut *rng)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), seeds[i]);
        pair_out(i)
    });
    // The by-value forms' refusals: nothing is returned, so nothing may be left below the call.
    scan.line(&label("keygen (short rng, by value)"), Kind::ByValue, |scan, i| {
        *short = ShortRng(i as u8);
        assert!(scan.run(|| FrodoKEMSeedPrivateKey::<P>::generate(&mut *short)).is_err());
        none(Vec::new(), Vec::new())
    });
    scan.line(&label("from_bytes (wrong length, by value)"), Kind::ByValue, |scan, i| {
        wrong_length.copy_from_slice(&seeds[i][..KG - 1]);
        assert!(scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_bytes(&wrong_length[..])).is_err());
        none(key_values(i), Vec::new())
    });
    scan.line(
        &label("EncapsulatingKey::encaps (short rng, by value)"),
        Kind::ByValue,
        |scan, i| {
            *pk = pairs[i].0.clone();
            *short = ShortRng(i as u8);
            let result = scan.run(|| EncapsulatingKey::<(), CT, SS>::encaps(&*pk, &mut *short, ()));
            assert!(result.is_err());
            none(Vec::new(), [&pk_encodings[i][..], &pk_images[i][..]].concat())
        },
    );
    scan.line(&label("decaps (unfilled key, by value)"), Kind::ByValue, |scan, i| {
        *sk = FrodoKEMSeedPrivateKey::<P>::zeroized();
        ct.copy_from_slice(&cts[i].0);
        assert!(scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps(&*sk, &ct, ())).is_err());
        none(Vec::new(), [&cts[i].0[..], &pk_encodings[i][..]].concat())
    });
    scan.line(&label("pk() (unfilled key, by value)"), Kind::ByValue, |scan, _| {
        *sk = FrodoKEMSeedPrivateKey::<P>::zeroized();
        assert!(scan.run(|| sk.pk()).is_err());
        none(Vec::new(), Vec::new())
    });
    scan.line(&label("keygen_from_seed (by value)"), Kind::ByValue, |scan, i| {
        *seed = km(&seeds[i]);
        let pair = Box::new(scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_seed(&seed)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), seeds[i]);
        pair_out(i)
    });
    scan.line(&label("KeyPairGenerator::generate (rng, by value)"), Kind::ByValue, |scan, i| {
        *rng = rng_of(&seeds[i]);
        let pair = Box::new(scan.run(|| FrodoKEMSeedPrivateKey::<P>::generate(&mut *rng)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), seeds[i]);
        pair_out(i)
    });
    scan.line(&label("KeyPairFromSeed::from_seed (by value)"), Kind::ByValue, |scan, i| {
        *seed = km(&seeds[i]);
        let pair = Box::new(scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_seed(&seed)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), seeds[i]);
        pair_out(i)
    });
    scan.line(&label("keygen_from_seed_and_encoded (by value)"), Kind::ByValue, |scan, i| {
        *seed = km(&seeds[i]);
        full_out.copy_from_slice(&full[i]);
        let pair = Box::new(
            scan.run(|| LowFrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &full_out)).unwrap(),
        );
        assert_eq!(pair.1.encode().to_vec(), seeds[i]);
        pair_out(i)
    });
    // Refused: the seed against another key set's encoding. Nothing is returned, so nothing of
    // either key may be left below the call.
    scan.line(&label("keygen_from_seed_and_encoded (mismatch)"), Kind::Wiped, |scan, i| {
        *seed = km(&seeds[i]);
        let j = (i + 1) % keys;
        full_out.copy_from_slice(&full[j]);
        let result = scan.run(|| LowFrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &full_out));
        assert!(result.is_err());
        let mut values = key_values(i);
        values.extend(key_values(j).into_iter().map(|(k, v)| (format!("{k} (encoding)"), v)));
        none(values, [&pk_images[j][..], &full[j][sec..sec + PK]].concat())
    });
    // Refused: the key set's own encoding with only 𝑝𝑘ℎ damaged, the last byte compared.
    scan.line(&label("keygen_from_seed_and_encoded (pkh differs)"), Kind::Wiped, |scan, i| {
        *seed = km(&seeds[i]);
        full_out.copy_from_slice(&full[i]);
        full_out[SK - 1] ^= 1;
        let result = scan.run(|| LowFrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &full_out));
        assert!(result.is_err());
        none(key_values(i), [&pk_images[i][..], &full[i][sec..sec + PK]].concat())
    });
    scan.line(&label("from_bytes (by value)"), Kind::ByValue, |scan, i| {
        encoded.copy_from_slice(&seeds[i]);
        let key =
            Box::new(scan.run(|| FrodoKEMSeedPrivateKey::<P>::from_bytes(&encoded[..])).unwrap());
        assert_eq!(key.encode().to_vec(), seeds[i]);
        Out { values: key_values(i), public: Vec::new() }
    });
    scan.line(&label("Clone (by value)"), Kind::ByValue, |scan, i| {
        *sk = key_of(&seeds[i]);
        let copy = Box::new(scan.run(|| (*sk).clone()));
        assert_eq!(copy.encode().to_vec(), seeds[i]);
        Out { values: key_values(i), public: Vec::new() }
    });
    scan.line(&label("encode (by value)"), Kind::ByValue, |scan, i| {
        *sk = key_of(&seeds[i]);
        let bytes: Box<[u8; KG]> = Box::new(scan.run(|| sk.encode()));
        assert_eq!(bytes.to_vec(), seeds[i]);
        Out { values: key_values(i), public: Vec::new() }
    });
    scan.line(&label("seed() (by value)"), Kind::ByValue, |scan, i| {
        *sk = key_of(&seeds[i]);
        let copy: Box<KeyMaterial<KG>> = Box::new(scan.run(|| sk.seed()));
        assert_eq!(copy.ref_to_bytes(), &seeds[i][..]);
        Out { values: key_values(i), public: Vec::new() }
    });
    scan.line(&label("encode_full_sk (by value)"), Kind::ByValue, |scan, i| {
        *sk = key_of(&seeds[i]);
        let bytes: Box<[u8; SK]> = Box::new(scan.run(|| sk.encode_full_sk()));
        assert_eq!(bytes.to_vec(), full[i]);
        Out { values: key_values(i), public: pk_images[i].clone() }
    });
    // The public key, regenerated through a key generation pass that reads S^T: the key returned
    // is public, and nothing of S^T may be left below the call.
    scan.line(&label("pk() (by value)"), Kind::ByValue, |scan, i| {
        *sk = key_of(&seeds[i]);
        let public: Box<LowPublicKey<P>> = Box::new(scan.run(|| sk.pk()).unwrap());
        assert_eq!(public.encode().to_vec(), pk_encodings[i]);
        Out { values: key_values(i), public: pk_images[i].clone() }
    });
    scan.line(&label("pub_key (by value)"), Kind::ByValue, |scan, i| {
        *sk = key_of(&seeds[i]);
        let public: Box<LowPublicKey<P>> = Box::new(scan.run(|| sk.pub_key()).unwrap());
        assert_eq!(public.encode().to_vec(), pk_encodings[i]);
        Out { values: key_values(i), public: pk_images[i].clone() }
    });
}

macro_rules! low_form_of {
    ($scan:expr, $master:expr, $p:ty) => {
        low::low_form::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($scan, $master)
    };
}
pub(crate) use low_form_of;
