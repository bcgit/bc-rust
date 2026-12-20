//! What holds a secret in a struct with padding and is handed over by value, beside the sponges
//! of [`sponge`](super::sponge): HKDF's streaming extract and the `HKDF` its constructors
//! return (bouncycastle_digest::hkdf), over SHA-256, SHA-512 and SHA3-256, and `KeyMaterial`
//! (bouncycastle_core::key_material) as it is made from bytes, from another key and from an
//! RNG, copied, cut short, and returned by HKDF's by-value forms.
//!
//! Searched for: what the rows of HKDF in `main` search for, computed the same way, and the pads
//! and pad states of the salt, which is typed as a key here and differs between the two runs;
//! for `KeyMaterial`, the key's bytes.
//!
//! Which lines fail the check. A search that finds one of those values fails it, on every row.
//! The comparison of two runs fails it for the operations that end in a wipe of their own
//! (`with_salt` and a description's `engine`, `do_extract_init`, `do_extract_final_out` and
//! `hazmat::expand_bytes_out`) and for what returns a `KeyMaterial`, which hands over a copy
//! and zeroizes the key it built (`KeyMaterial`'s own rows, the PRK of `extract` and
//! `do_extract_final`, `KDF::derive_key` and `derive_key_from_multiple`); the updates wipe
//! nothing, so their comparisons are reported. What a returned value's padding holds
//! ([`Scan::image`]) is reported.

use super::*;
use bouncycastle_core::errors::{KDFError, KeyMaterialError, MACError};
use bouncycastle_core::kdf_params::KDFDescription;
use bouncycastle_digest::hkdf::{HKDFDescription, hazmat as hkdf_hazmat};

pub(crate) fn run(scan: &mut Scan) {
    hkdf_streaming::<SHA256>(scan, "SHA-256");
    hkdf_streaming::<SHA512>(scan, "SHA-512");
    hkdf_streaming::<SHA3_256>(scan, "SHA3-256");

    key_material::<32>(scan);
    key_material::<64>(scan);
}

/// The bytes HKDF's by-value derivation is asked for: two and a half blocks of SHA-256.
const OKM_LEN: usize = 80;

/// HKDF over `H` through its streaming API and its by-value forms, each over two salts and two
/// IKMs: an `HKDF` returned keyed (`with_salt`, and a description's `engine`); the extract's
/// init, its update by a key and by bytes, and its finals, into a buffer and by value;
/// `extract` by value; the expand a protocol's key schedule runs; and `KDF::derive_key` and
/// `derive_key_from_multiple`.
fn hkdf_streaming<H: Chaining + HKDFParams>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("HKDF-{name} {what}");
    let info = b"symmetric stack harness";
    let mut salt = Box::new(mac_key(&[1; 32]));
    let mut ikm = Box::new(mac_key(&[1; 32]));
    // The IKM in two parts, the first given as a key and the second as bytes.
    let mut ikm_key = Box::new(mac_key(&[1; 32]));
    let mut ikm_rest = Box::new([0u8; 100]);
    let mut ikm_tail = Box::new(mac_key(&[1; 32]));
    let mut prk_in = Box::new(KeyMaterial::<MAX_HMAC_OUTPUT_LEN>::new());
    let mut prk = Box::new(KeyMaterial::<MAX_HMAC_OUTPUT_LEN>::new());
    let mut okm = Box::new([0u8; OKM_LEN]);
    let mut kdf = Slot::<Result<HKDF<H>, KDFError>>::new();
    let mut engine = Slot::<Result<HKDF<H>, KDFError>>::new();
    let mut worker = Slot::<HKDF<H>>::new();
    let mut final_prk = Slot::<Result<KeyMaterial<MAX_HMAC_OUTPUT_LEN>, MACError>>::new();
    let mut extracted = Slot::new();
    let mut derived = Slot::<Result<KeyMaterial<OKM_LEN>, KDFError>>::new();

    for i in 0..2 {
        let salt_bytes = bytes_of(&format!("HKDF-{name} streaming salt {i}"), 32);
        // Longer than a block, so that the extract compresses some of it.
        let ikm_bytes = bytes_of(&format!("HKDF-{name} streaming IKM {i}"), 200);
        let trace = hkdf_trace::<H>(&salt_bytes, &ikm_bytes, info, OKM_LEN);
        // The salt is a key here: its pads and pad states, which the `HKDF` holds.
        let salt_parts = hmac_trace::<H>("salt", &salt_bytes, &ikm_bytes).key_parts;
        let extract = [salt_parts.clone(), trace.extract.clone()].concat();
        let both = [extract.clone(), trace.expand.clone()].concat();
        let prk_value = vec![named("PRK", &trace.prk)];
        *salt = mac_key(&salt_bytes);
        *ikm = mac_key(&ikm_bytes);
        *ikm_key = mac_key(&ikm_bytes[..100]);
        *ikm_tail = mac_key(&ikm_bytes[100..]);
        ikm_rest.copy_from_slice(&ikm_bytes[100..]);
        *prk_in = KeyMaterial::from_bytes_as_type(&trace.prk, KeyType::MACKey).unwrap();

        scan.run_into(&mut kdf, || HKDF::<H>::new().with_salt(&*salt));
        assert!(kdf.get().is_ok());
        scan.clean(&op("with_salt"), &salt_parts);
        scan.pair(i, &op("with_salt"), &[]);
        scan.image(i, &op("with_salt, the HKDF returned"), &kdf.image(), &salt_parts);

        scan.run_into(&mut engine, || {
            HKDFDescription::<H>::new()
                .with_salt(&*salt)
                .and_then(|description| description.engine())
        });
        assert!(engine.get().is_ok());
        scan.clean(&op("description engine"), &salt_parts);
        scan.pair(i, &op("description engine"), &[]);
        let what = op("description engine, the HKDF returned");
        scan.image(i, &what, &engine.image(), &salt_parts);

        // The streaming extract, on a worker where it sits.
        scan.make(&mut worker, HKDF::<H>::new);
        let streaming = worker.get_mut();
        scan.run(|| streaming.do_extract_init(&*salt)).unwrap();
        scan.clean(&op("do_extract_init"), &salt_parts);
        scan.pair(i, &op("do_extract_init"), &[]);
        scan.run(|| streaming.do_extract_update_key(&*ikm_key)).unwrap();
        scan.clean(&op("do_extract_update_key"), &extract);
        scan.pair_reported(i, &op("do_extract_update_key"), &[]);
        scan.run(|| streaming.do_extract_update_bytes(&ikm_rest[..])).unwrap();
        scan.clean(&op("do_extract_update_bytes"), &extract);
        scan.pair_reported(i, &op("do_extract_update_bytes"), &[]);

        // Its finals, the worker moved into each.
        let (moved, to) = (worker.take(), &mut *prk);
        assert_eq!(scan.run(move || moved.do_extract_final_out(to)), Ok(H::OUTPUT_LEN));
        assert_eq!(prk.ref_to_bytes(), &trace.prk[..], "not RFC 5869's PRK");
        scan.clean(&op("do_extract_final_out"), &extract);
        scan.pair(i, &op("do_extract_final_out"), &trace.prk);

        // What an operation is given by value is made in a slot ([`Scan::make`]).
        scan.make(&mut worker, || {
            let mut absorbed = HKDF::<H>::new();
            absorbed.do_extract_init(&*salt).unwrap();
            absorbed.do_extract_update_key(&*ikm_key).unwrap();
            absorbed.do_extract_update_bytes(&ikm_rest[..]).unwrap();
            absorbed
        });
        let moved = worker.take();
        scan.run_into(&mut final_prk, move || moved.do_extract_final());
        let returned = final_prk.get().as_ref().unwrap();
        assert_eq!(returned.ref_to_bytes(), &trace.prk[..], "not RFC 5869's PRK");
        scan.clean(&op("do_extract_final (by value)"), &extract);
        scan.pair(i, &op("do_extract_final (by value)"), &[]);
        let what = op("do_extract_final (by value), the PRK returned");
        scan.image(i, &what, &final_prk.image(), &prk_value);

        // `extract` returns an opaque type that is taken to borrow its arguments, which it
        // does not, and one slot serves both runs.
        let (salt_at, ikm_at): (*const KeyMaterial<256>, *const KeyMaterial<256>) = (&*salt, &*ikm);
        // SAFETY: the boxes outlive the slot, and what the slot holds borrows nothing.
        let (extract_salt, extract_ikm): (&'static KeyMaterial<256>, &'static KeyMaterial<256>) =
            unsafe { (&*salt_at, &*ikm_at) };
        scan.run_into(&mut extracted, || HKDF::<H>::extract(extract_salt, extract_ikm));
        let returned = extracted.get().as_ref().unwrap();
        assert_eq!(returned.ref_to_bytes(), &trace.prk[..], "not RFC 5869's PRK");
        scan.clean(&op("extract (by value)"), &extract);
        scan.pair(i, &op("extract (by value)"), &[]);
        scan.image(i, &op("extract (by value), the PRK returned"), &extracted.image(), &prk_value);

        assert_eq!(
            scan.run(|| hkdf_hazmat::expand_bytes_out::<H>(&*prk_in, &[info], &mut okm[..])),
            Ok(OKM_LEN)
        );
        assert_eq!(okm[..], trace.okm[..], "not RFC 5869's OKM");
        scan.clean(&op("hazmat expand_bytes_out"), &trace.expand);
        scan.pair(i, &op("hazmat expand_bytes_out"), &trace.okm);

        let keyed = kdf.get().as_ref().unwrap();
        scan.run_into(&mut derived, || keyed.derive_key::<OKM_LEN>(&*ikm, info));
        let returned = derived.get().as_ref().unwrap();
        assert_eq!(returned.ref_to_bytes(), &trace.okm[..], "not RFC 5869's OKM");
        scan.clean(&op("KDF derive_key (by value)"), &both);
        scan.pair(i, &op("KDF derive_key (by value)"), &[]);
        let what = op("KDF derive_key (by value), the OKM returned");
        scan.image(i, &what, &derived.image(), &vec![named("OKM", &trace.okm)]);

        // The same IKM as two keys, which the derivation concatenates.
        let parts: [&dyn KeyMaterialTrait; 2] = [&*ikm_key, &*ikm_tail];
        scan.run_into(&mut derived, || keyed.derive_key_from_multiple::<OKM_LEN>(&parts, info));
        let returned = derived.get().as_ref().unwrap();
        assert_eq!(returned.ref_to_bytes(), &trace.okm[..], "not RFC 5869's OKM");
        scan.clean(&op("KDF derive_key_from_multiple (by value)"), &both);
        scan.pair(i, &op("KDF derive_key_from_multiple (by value)"), &[]);
        let what = op("KDF derive_key_from_multiple (by value), the OKM returned");
        scan.image(i, &what, &derived.image(), &vec![named("OKM", &trace.okm)]);
    }
}

/// A `KeyMaterial<N>` holding `N` secret bytes: made from them, copied, made from another,
/// drawn from an RNG and cut short into a smaller one.
fn key_material<const N: usize>(scan: &mut Scan) {
    let op = |what: &str| format!("KeyMaterial<{N}> {what}");
    let mut bytes = Box::new([0u8; N]);
    let mut made = Slot::<Result<KeyMaterial<N>, KeyMaterialError>>::new();
    let mut copy = Slot::<KeyMaterial<N>>::new();
    let mut from_key = Slot::<Result<KeyMaterial<N>, KeyMaterialError>>::new();
    let mut drawn = Slot::<Result<KeyMaterial<N>, KeyMaterialError>>::new();
    let mut rng = Box::new(FixedSeedRNG::new([0u8; N]));
    let mut given = Slot::<KeyMaterial<N>>::new();
    let mut shorter = Box::new(KeyMaterial::<16>::new());

    for i in 0..2 {
        let raw = bytes_of(&format!("KeyMaterial<{N}> key {i}"), N);
        bytes.copy_from_slice(&raw);
        let values = vec![named("key", &raw)];

        scan.run_into(&mut made, || {
            KeyMaterial::<N>::from_bytes_as_type(&bytes[..], KeyType::MACKey)
        });
        let source = made.get().as_ref().unwrap();
        assert_eq!(source.ref_to_bytes(), &raw[..]);
        scan.clean(&op("from_bytes_as_type"), &values);
        scan.pair(i, &op("from_bytes_as_type"), &[]);
        scan.image(i, &op("from_bytes_as_type, the key returned"), &made.image(), &values);

        scan.run_into(&mut copy, || source.clone());
        assert_eq!(copy.get().ref_to_bytes(), &raw[..]);
        scan.clean(&op("clone"), &values);
        scan.pair(i, &op("clone"), &[]);
        scan.image(i, &op("clone, the key returned"), &copy.image(), &values);

        scan.run_into(&mut from_key, || KeyMaterial::<N>::from_key(source));
        assert_eq!(from_key.get().as_ref().unwrap().ref_to_bytes(), &raw[..]);
        scan.clean(&op("from_key"), &values);
        scan.pair(i, &op("from_key"), &[]);
        scan.image(i, &op("from_key, the key returned"), &from_key.image(), &values);

        // The fixed RNG hands back its seed, so the key drawn is the same bytes.
        *rng = FixedSeedRNG::new(*bytes);
        scan.run_into(&mut drawn, || KeyMaterial::<N>::from_rng(&mut *rng));
        assert_eq!(drawn.get().as_ref().unwrap().ref_to_bytes(), &raw[..]);
        scan.clean(&op("from_rng"), &values);
        scan.pair(i, &op("from_rng"), &[]);
        scan.image(i, &op("from_rng, the key returned"), &drawn.image(), &values);

        // The key is taken out of its slot under the call, as a caller's move of it would be,
        // and consumed there.
        scan.make(&mut given, || source.clone());
        scan.run(|| given.take().truncate(&mut *shorter));
        assert_eq!(shorter.ref_to_bytes(), &raw[..16]);
        scan.clean(&op("truncate"), &values);
        scan.pair(i, &op("truncate"), &[]);
    }
}
