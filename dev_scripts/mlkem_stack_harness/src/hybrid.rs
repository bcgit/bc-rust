//! `bouncycastle_hybrid::x25519mlkem768`: the key pair generated, copied and compared, its
//! public key derived, encapsulation and decapsulation. ML-KEM-768 and X25519 each wipe the stack they use, so what
//! is looked at here is the hybrid's own frames: the two component secrets, their
//! concatenation and the ephemeral X25519 key.
//!
//! Each operation is run as two lines. In the first the two runs differ in everything that is
//! ML-KEM's (the seed, 𝑚) and share everything that is X25519's, so that the comparison is of
//! the hybrid's frames and ML-KEM's; the search is for the secrets of both. In the second the
//! runs differ in what is X25519's as well.
use super::*;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_hybrid::x25519mlkem768::{CT_LEN, PK_LEN, SS_LEN, X25519MLKEM768PrivateKey};

/// One key pair and one encapsulation to it: the draws they are made from and what follows.
struct Set {
    /// The key generation's draws: ML-KEM's 𝑑 ‖ 𝑧, then the X25519 key.
    key_draws: [Vec<u8>; 2],
    /// The encapsulation's draws: 𝑚, then the ephemeral X25519 key.
    encaps_draws: [Vec<u8>; 2],
    pk: Vec<u8>,
    ct: Vec<u8>,
    key_values: Values,
    /// `key_values` and what else ML-KEM's key generation handles ([`KeySet`]'s).
    generated_values: Values,
    encaps_values: Values,
    decaps_values: Values,
    public: Vec<u8>,
}

/// The X25519 key drawn as `draw`: as drawn and as the scalar it is used as.
fn x25519_values(name: &str, draw: &[u8]) -> Values {
    let clamped = X25519PrivateKey::from_bytes(draw).unwrap().encode();
    vec![
        (format!("{name} (drawn)"), draw.to_vec()),
        (format!("{name} (clamped)"), clamped.to_vec()),
    ]
}

fn key_of(draws: &[Vec<u8>; 2]) -> X25519MLKEM768PrivateKey {
    let mut rng = rng_of(&[&draws[0], &draws[1]]);
    let mut sk = X25519MLKEM768PrivateKey::zeroized();
    X25519MLKEM768PrivateKey::generate_out(&mut rng, &mut sk).unwrap();
    sk
}

impl Set {
    fn new(mlkem: usize, x25519: usize) -> Self {
        let key_draws = [
            bytes_of(&format!("hybrid seed {mlkem}"), 64),
            bytes_of(&format!("hybrid x25519 {x25519}"), 32),
        ];
        let encaps_draws = [
            bytes_of(&format!("hybrid m {mlkem}"), 32),
            bytes_of(&format!("hybrid ephemeral {x25519}"), 32),
        ];
        let sk = key_of(&key_draws);
        let pk: [u8; PK_LEN] = sk.pub_key().unwrap().encode();
        let mut rng = rng_of(&[&encaps_draws[0], &encaps_draws[1]]);
        let (ct, ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
            sk.pub_key().unwrap().encaps(&mut rng, RawSharedSecret).unwrap();
        let ss = ss.ref_to_bytes().to_vec();

        // The ML-KEM-768 half, from its own module, which must agree with the hybrid's.
        let (mlkem_pk, mlkem_sk) = MLKEM768PrivateKey::from_seed(&seed_of(&key_draws[0])).unwrap();
        let mlkem_pk: [u8; MLKEM768_PK_LEN] = mlkem_pk.encode();
        let mlkem_sk: [u8; MLKEM768_SK_LEN] = mlkem_sk.encode();
        assert_eq!(pk[..MLKEM768_PK_LEN], mlkem_pk[..]);
        let half = KeySet::new(
            3,
            &key_draws[0],
            &encaps_draws[0],
            &mlkem_sk,
            &mlkem_pk,
            &ct[..MLKEM768_CT_LEN],
            &ss[..32],
        );

        let mut key_values = half.key_values.clone();
        key_values.extend(x25519_values("x25519 key", &key_draws[1]));
        let mut generated_values = half.generated_values.clone();
        generated_values.extend(x25519_values("x25519 key", &key_draws[1]));
        let mut shared: Values = vec![
            ("x25519 shared secret".to_string(), ss[32..].to_vec()),
            ("shared secret".to_string(), ss.clone()),
        ];
        let mut encaps_values = encaps_values_of(&mlkem_pk, &encaps_draws[0], &ss[..32]);
        encaps_values.extend(x25519_values("ephemeral x25519 key", &encaps_draws[1]));
        encaps_values.extend(shared.clone());
        let mut decaps_values = half.decaps_values.clone();
        decaps_values.extend(x25519_values("x25519 key", &key_draws[1]));
        decaps_values.append(&mut shared);
        let public = [&half.pk_image[..], &pk, &ct].concat();
        Self {
            key_draws,
            encaps_draws,
            pk: pk.to_vec(),
            ct: ct.to_vec(),
            key_values,
            generated_values,
            encaps_values,
            decaps_values,
            public,
        }
    }
}

pub fn run(scan: &mut Scan) {
    // The first pair differs in ML-KEM's inputs alone, the second in X25519's as well.
    let pairs = [
        ("", [Set::new(0, 0), Set::new(1, 0)]),
        (", two X25519 keys", [Set::new(0, 0), Set::new(1, 1)]),
    ];
    for (which, sets) in &pairs {
        let label = |what: &str| format!("X25519MLKEM768 {what}{which}");
        let generated = |i: usize| Out {
            values: sets[i].generated_values.clone(),
            public: sets[i].public.clone(),
        };

        let mut rng = Box::new(rng_of(&[]));
        let mut sk = Box::new(X25519MLKEM768PrivateKey::zeroized());
        let mut other = Box::new(X25519MLKEM768PrivateKey::zeroized());
        let mut pk = Box::new(key_of(&sets[0].key_draws).pub_key().unwrap());
        let mut ct = Box::new([0u8; CT_LEN]);
        let mut ss = Box::new(KeyMaterial::<SS_LEN>::new());

        scan.line(&label("generate_out"), |scan, i| {
            *rng = rng_of(&[&sets[i].key_draws[0], &sets[i].key_draws[1]]);
            scan.run(|| X25519MLKEM768PrivateKey::generate_out(&mut *rng, &mut sk)).unwrap();
            assert_eq!(sk.pub_key().unwrap().encode()[..], sets[i].pk[..]);
            generated(i)
        });
        scan.line(&label("generate (by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].key_draws[0], &sets[i].key_draws[1]]);
            let (public, _private) =
                scan.run(|| X25519MLKEM768PrivateKey::generate(&mut *rng)).unwrap();
            assert_eq!(public.encode()[..], sets[i].pk[..]);
            generated(i)
        });
        scan.line(&label("pub_key"), |scan, i| {
            *sk = key_of(&sets[i].key_draws);
            let public = scan.run(|| sk.pub_key()).unwrap();
            assert_eq!(public.encode()[..], sets[i].pk[..]);
            // The returned key as it is in memory is public too: it holds 𝐭̂ as ML-KEM computed
            // it, which is not the reduced form its encoding has.
            // SAFETY: `public` is live and of that size. A byte of padding in it would be read
            // as whatever it holds, as this program reads the dead stack.
            let image = unsafe {
                std::slice::from_raw_parts((&raw const public).cast::<u8>(), size_of_val(&public))
            };
            Out {
                values: sets[i].key_values.clone(),
                public: [&sets[i].public[..], image].concat(),
            }
        });
        scan.line(&label("clone"), |scan, i| {
            *sk = key_of(&sets[i].key_draws);
            let copy = scan.run(|| (*sk).clone());
            assert!(copy == *sk);
            generated(i)
        });
        scan.line(&label("PartialEq::eq (equal)"), |scan, i| {
            *sk = key_of(&sets[i].key_draws);
            *other = key_of(&sets[i].key_draws);
            assert!(scan.run(|| *sk == *other));
            generated(i)
        });
        scan.line(&label("PartialEq::eq (unequal)"), |scan, i| {
            *sk = key_of(&sets[i].key_draws);
            *other = key_of(&sets[1 - i].key_draws);
            assert!(!scan.run(|| *sk == *other));
            let mut values = sets[i].key_values.clone();
            values.extend(sets[1 - i].key_values.clone());
            Out { values, public: [&sets[0].public[..], &sets[1].public[..]].concat() }
        });
        scan.line(&label("encaps_out"), |scan, i| {
            *pk = key_of(&sets[i].key_draws).pub_key().unwrap();
            *rng = rng_of(&[&sets[i].encaps_draws[0], &sets[i].encaps_draws[1]]);
            scan.run(|| pk.encaps_out(&mut *rng, RawSharedSecret, &mut ct, &mut ss)).unwrap();
            assert_eq!(ct[..], sets[i].ct[..]);
            Out { values: sets[i].encaps_values.clone(), public: sets[i].public.clone() }
        });
        scan.line(&label("encaps (by value)"), |scan, i| {
            *pk = key_of(&sets[i].key_draws).pub_key().unwrap();
            *rng = rng_of(&[&sets[i].encaps_draws[0], &sets[i].encaps_draws[1]]);
            let (c, _s): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
                scan.run(|| pk.encaps(&mut *rng, RawSharedSecret)).unwrap();
            assert_eq!(c[..], sets[i].ct[..]);
            Out { values: sets[i].encaps_values.clone(), public: sets[i].public.clone() }
        });
        scan.line(&label("decaps_out"), |scan, i| {
            *sk = key_of(&sets[i].key_draws);
            ct.copy_from_slice(&sets[i].ct);
            scan.run(|| sk.decaps_out(&ct, RawSharedSecret, &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &sets[i].decaps_values.last().unwrap().1[..]);
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public.clone() }
        });
        scan.line(&label("decaps (by value)"), |scan, i| {
            *sk = key_of(&sets[i].key_draws);
            ct.copy_from_slice(&sets[i].ct);
            let s: KeyMaterial<SS_LEN> = scan.run(|| sk.decaps(&ct, RawSharedSecret)).unwrap();
            assert_eq!(s.ref_to_bytes(), &sets[i].decaps_values.last().unwrap().1[..]);
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public.clone() }
        });
    }
}
