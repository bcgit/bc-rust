//! FrodoKEM's caller's-slot check, for `../check_frodokem_slot.sh`: on every refusal of a by-value
//! operation, in both modules (`pqc::frodokem`, "std", and `pqc::frodokem_lowmemory`, "low"),
//! nothing of the key or of the other secrets the operation was handed lies in the result slot
//! the caller handed it.
//!
//! The slot, and how it is read, are `../stack_result_slot.rs`'s (the `result_slot` module): the
//! `R` the caller hands the call, on the heap, painted before the call and written through a
//! never-inlined writer, the stack painted too before every call; a temporary the compiler
//! keeps for the result in the caller's frame is the caller's. Each secret is searched for in
//! windows of 16 units of its own width at every unit offset, windows with fewer than half
//! their units non-zero left out, and each line prints, for each secret, how many of its
//! windows were searched and skipped and how many were found. A key's secrets are 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸,
//! 𝑧 and S^T as 16-bit and as 8-bit coefficients, both widths required to have a searched
//! window; what the form's key holds is marked held (`*` in the report).
//!
//! Each refusal is a line with a twin: the same operation's success, into the same type of
//! slot, on the same key set. The success is the positive control, not a criterion: each value
//! its result holds (the standard key's 𝑠 and S^T i16, the low-memory key's 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸 and 𝑧,
//! an encapsulation's shared secret) must be seen in the slot, each on its own, or the line
//! fails as blind. A line with a required value unsearched fails too. Every run of a line, the
//! success's, each refusal's and each control's, is made from one frame through one call site,
//! so that the runs lay their frames out alike. Over four key sets per parameter set, all eight
//! sets, with these controls on each line, each of which must come out as stated:
//!
//! - blind, secrets emptied: the success's slot searched with no secrets reports blind;
//! - blind, slot repainted: a freshly painted slot searched for the success's secrets reports
//!   blind;
//! - unpainted run: the success, then each refusal into a fresh painted slot with the stack not
//!   painted between the two runs; searched for the success's secrets, the refusal's slot must
//!   fail, what the success left in a temporary reaching it;
//! - false positive: key set 1's success slot searched for key set 0's secrets finds nothing.
//!
//! The by-value operations of each form, and whether each has a line:
//!
//! | operation | std | low |
//! |---|---|---|
//! | `keygen` | short rng | short rng |
//! | `KeyPairGenerator::generate` | short rng | short rng |
//! | `keygen_from_seed` | seed of the wrong key type | seed of the wrong key type |
//! | `KeyPairFromSeed::from_seed` | seed of the wrong key type | seed of the wrong key type |
//! | `keygen_from_seed_and_encoded` | mismatch, 𝑝𝑘ℎ differs | mismatch, 𝑝𝑘ℎ differs |
//! | `from_bytes` (private key) | wrong length, 𝑝𝑘ℎ differs | wrong length |
//! | `EncapsulatingKey::encaps` | short rng | short rng |
//! | encapsulator `encaps` | short rng | short rng |
//! | `decaps`, decapsulator `decaps` | none: refused only for an unfilled key, which holds no secret, with a public ciphertext; an invalid ciphertext is implicit rejection, a success | the same |
//! | `pub_key` | none: refused only for an unfilled key | the same |
//! | `pk()` | not by value (a reference) | none: refused only for an unfilled key |
//! | `encaps_with_randomness` (hazmat), and with an expanded key in the standard form | randomness of the wrong key type, a byte short, of 112 bits' strength | the same |
//! | `Clone`, `encode`, `encode_full_sk`, `seed()` | none: cannot refuse | the same |
//!
//! The script has been run natively on x86-64 Linux on an Intel host (rustc 1.88 and 1.100.1);
//! a run under amd64 emulation (docker, `--platform linux/amd64` on an arm64 host) is not relied
//! on.

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::{FixedSeedRNG, do_hazardous_operations};
use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Hash, KEMEncapsulator, KeyPairFromSeed, KeyPairGenerator, PrivateKey, RNG, XOF, XOFSqueezer,
};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey,
    FrodoKEMPublicKeyExpanded, FrodoKEMTrait, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen,
    SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness as LowEncapsWithRandomness;
use bouncycastle_pqc::frodokem_lowmemory::{
    FrodoKEM as LowFrodoKEM, FrodoKEMSeedPrivateKey, FrodoKEMTrait as LowFrodoKEMTrait,
};
use result_slot::{Found, Secret, describe, into_slot, judge_refusal, judge_success, painted_slot};
use std::hint::black_box;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};

#[path = "../../stack_result_slot.rs"]
mod result_slot;
#[path = "../../stack_scrubbed_call.rs"]
mod scrubbed;

/// The key sets per parameter set.
const KEYS: usize = 4;
/// How far below the call the stack is painted: more than the deepest by-value operation, key
/// generation checked against an encoding for FrodoKEM-1344 (about 250 KB without its wipe).
const DEPTH: usize = 512 * 1024;
const PAINT: u8 = 0xA5;

type Values = Vec<Secret>;

#[inline(never)]
fn paint() {
    let mut frame = [PAINT; DEPTH];
    black_box(&mut frame);
}

/// Set for the unpainted-run control only: the next [`call`] does not paint the stack.
static UNPAINTED: AtomicBool = AtomicBool::new(false);

/// Paints the stack and runs `f` into `slot`, from one frame, with the registers zero.
fn call<R>(slot: &mut MaybeUninit<R>, f: impl FnOnce() -> R) {
    let unpainted = UNPAINTED.swap(false, Ordering::SeqCst);
    scrubbed::call(|| {
        if !unpainted {
            paint();
        }
        into_slot(slot, f);
    });
}

/// An RNG that writes what it is asked for and then reports one byte fewer: a short draw, which
/// the library refuses after the bytes are in its buffer.
struct ShortRng(u8);

/// What [`ShortRng`] writes into a request of `len` bytes.
fn short_draw(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|j| (j as u8).wrapping_mul(29).wrapping_add(tag)).collect()
}

impl RNG for ShortRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("not drawn"))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.copy_from_slice(&short_draw(self.0, out.len()));
        Ok(out.len() - 1)
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("not drawn"))
    }
    fn security_strength(&self) -> bouncycastle_core::security_strength::SecurityStrength {
        bouncycastle_core::security_strength::SecurityStrength::_256bit
    }
}

fn shake256(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = SHAKE256::new();
    for part in parts {
        h.do_update(part);
    }
    h.into_squeezer().do_output_out(&mut out);
    out
}

/// A fixture: `len` bytes of SHAKE256 over the parameter set, a tag and the key set.
fn fixture(set: &str, tag: &str, i: usize, len: usize) -> Vec<u8> {
    shake256(&[b"frodokem_slot_harness", set.as_bytes(), tag.as_bytes(), &i.to_le_bytes()], len)
}

fn rng_of(bytes: &[u8]) -> FixedSeedRNG<[u8; 256]> {
    let mut draw = [0u8; 256];
    draw[..bytes.len()].copy_from_slice(bytes);
    FixedSeedRNG::new(draw)
}

/// A run of an operation, to be made into a slot by [`Check::twin`] itself, so that every run
/// of a line is made from the same frame, at the same depth.
type Thunk<'a, R> = Box<dyn FnOnce() -> R + 'a>;

/// How a line runs its operation for key set `i`: the secrets to search for, and the run.
type Run<'a, R> = Box<dyn FnMut(usize) -> (Values, Thunk<'a, R>) + 'a>;

/// One refusal of a line: its name and its run.
type Refusal<'a, R> = (&'a str, Run<'a, R>);

struct Check {
    failures: usize,
    lines: Vec<String>,
}

impl Check {
    fn fail(&mut self, line: String) {
        println!("FAIL {line}");
        self.failures += 1;
    }

    /// Prints `ok` for a control that came out as expected, or fails it.
    fn control(&mut self, label: &str, what: &str, outcome: Result<(), String>, expect_fail: bool) {
        match (outcome, expect_fail) {
            (Err(why), true) => {
                println!("ok   control {label}, {what}: fails as it should ({why})")
            }
            (Ok(()), false) => println!("ok   control {label}, {what}: passes as it should"),
            (Ok(()), true) => self.fail(format!("control {label}, {what}: passes")),
            (Err(why), false) => self.fail(format!("control {label}, {what}: fails ({why})")),
        }
    }

    /// One line: `success` and each of `refusals` run over every key set into a painted slot,
    /// with the controls on the first two key sets. `is_ok` tells a success from a refusal.
    /// Every run is made by [`call`] from this frame.
    fn twin<'a, R>(
        &mut self,
        label: &str,
        mut success: impl FnMut(usize) -> (Values, Thunk<'a, R>),
        mut refusals: Vec<Refusal<'a, R>>,
        is_ok: impl Fn(&R) -> bool,
    ) {
        let mut first: Option<Values> = None;
        let mut seen_least: Option<Vec<Found>> = None;
        let mut blind = 0;
        for i in 0..KEYS {
            let mut slot = painted_slot::<R>();
            let (values, run) = success(i);
            call(&mut slot, run);
            // SAFETY: `call` wrote the slot through `into_slot`.
            assert!(is_ok(unsafe { slot.assume_init_ref() }), "{label}: the success refused");
            let bytes = result_slot::slot_bytes(&*slot);
            // SAFETY: the success's value, dropped once.
            unsafe { slot.assume_init_drop() };
            let found = result_slot::search(&bytes, &values);
            if let Err(why) = judge_success(&found) {
                blind += 1;
                self.fail(format!("slot {label} (success, key set {i}): {why}"));
            }
            let total = |f: &[Found]| f.iter().map(|f| f.found).sum::<usize>();
            if seen_least.as_deref().is_none_or(|s| total(s) > total(&found)) {
                seen_least = Some(found);
            }
            match &first {
                None => {
                    self.control(
                        label,
                        "blind, secrets emptied",
                        judge_success(&result_slot::search(&bytes, &[])),
                        true,
                    );
                    let repainted = painted_slot::<R>();
                    self.control(
                        label,
                        "blind, slot repainted",
                        judge_success(&result_slot::search(
                            &result_slot::slot_bytes(&*repainted),
                            &values,
                        )),
                        true,
                    );
                    // The unpainted run: the success, then the refusal into a fresh painted
                    // slot with the stack not painted between them. Made from this frame both,
                    // the two runs lay their frames out alike, so what the success left in a
                    // temporary is there for the refusal's; searched for the success's secrets,
                    // the refusal's slot must show them.
                    for (name, refuse) in refusals.iter_mut() {
                        let mut before = painted_slot::<R>();
                        let mut after = painted_slot::<R>();
                        let (_, run) = success(i);
                        let (_, refused_run) = refuse(i);
                        call(&mut before, run);
                        UNPAINTED.store(true, Ordering::SeqCst);
                        call(&mut after, refused_run);
                        // SAFETY: each `call` wrote its slot; each value is dropped once.
                        let refused = !is_ok(unsafe { after.assume_init_ref() });
                        let bytes_after = result_slot::slot_bytes(&*after);
                        unsafe {
                            before.assume_init_drop();
                            after.assume_init_drop();
                        }
                        assert!(refused, "{label} {name}: succeeded");
                        self.control(
                            label,
                            &format!("unpainted run, {name} after the success"),
                            judge_refusal(&result_slot::search(&bytes_after, &values)),
                            true,
                        );
                    }
                    first = Some(values);
                }
                Some(first_values) if i == 1 => {
                    let other = result_slot::search(&bytes, first_values);
                    let clean = if other.iter().any(|f| f.found > 0) {
                        Err(format!("found: {}", describe(&other)))
                    } else {
                        Ok(())
                    };
                    self.control(label, "false positive, key set 0's secrets", clean, false);
                }
                Some(_) => {}
            }
        }
        for (name, refuse) in refusals.iter_mut() {
            let mut bad = 0;
            let mut shown = None;
            for i in 0..KEYS {
                let mut slot = painted_slot::<R>();
                let (values, run) = refuse(i);
                call(&mut slot, run);
                // SAFETY: `call` wrote the slot.
                assert!(!is_ok(unsafe { slot.assume_init_ref() }), "{label} {name}: succeeded");
                let found = result_slot::search(&result_slot::slot_bytes(&*slot), &values);
                // SAFETY: the refusal's value, dropped once.
                unsafe { slot.assume_init_drop() };
                if let Err(why) = judge_refusal(&found) {
                    bad += 1;
                    self.fail(format!("slot {label} ({name}, key set {i}): {why}"));
                }
                shown.get_or_insert(found);
            }
            let line = format!("{label} ({name})");
            if bad == 0 && blind == 0 {
                println!(
                    "ok   slot {line}: nothing of its secrets in the slot over {KEYS} key sets: {}; \
                     the success seen: {}",
                    describe(&shown.unwrap_or_default()),
                    describe(&seen_least.clone().unwrap_or_default())
                );
            }
            self.lines.push(line);
        }
    }
}

/// What is searched for of a key: 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸, 𝑧 and S^T in both widths the library holds it
/// in, 16-bit (the standard key's, little-endian, as in its encoding) and 8-bit (the low form's
/// sampling width), both required to have a searched window. Held, so that a success's slot
/// must show it: what the form's key holds, 𝑠 and S^T i16 for the standard key, 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧
/// for the low-memory one, which holds no S^T.
fn key_values(seed: &[u8], encoding: &[u8], sec: usize, se: usize, pk: usize, low: bool) -> Values {
    let (s, rest) = seed.split_at(sec);
    let (seed_se, z) = rest.split_at(se);
    let s_t = &encoding[sec + pk..encoding.len() - sec];
    let s_t8: Vec<u8> =
        s_t.chunks_exact(2).map(|c| i16::from_le_bytes([c[0], c[1]]) as i8 as u8).collect();
    let held = |v: Secret, yes: bool| if yes { v.held() } else { v };
    vec![
        Secret::new("s", s.to_vec(), 1).held(),
        held(Secret::new("seedSE", seed_se.to_vec(), 1), low),
        held(Secret::new("z", z.to_vec(), 1), low),
        held(Secret::new("S^T i16", s_t.to_vec(), 2).required(), !low),
        Secret::new("S^T i8", s_t8, 1).required(),
    ]
}

fn renamed(values: Values, suffix: &str) -> Values {
    values.into_iter().map(|v| Secret { name: format!("{} ({suffix})", v.name), ..v }).collect()
}

fn standard_form<
    P,
    const PK: usize,
    const SK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    check: &mut Check,
) where
    P: PublicKeyLen<PK>
        + PrivateKeyLen<SK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
{
    let name = P::ALG_NAME;
    let (sec, se) = (P::SEC_LEN, P::SEED_SE_LEN);
    let label = |op: &str| format!("{name} std {op}");
    let seeds: Vec<Vec<u8>> = (0..KEYS).map(|i| fixture(name, "seed", i, KG)).collect();
    let rnds: Vec<Vec<u8>> = (0..KEYS).map(|i| fixture(name, "rnd", i, ENC)).collect();
    let km = |s: &[u8], t: KeyType| Box::new(KeyMaterial::<KG>::from_bytes_as_type(s, t).unwrap());
    let rnd_km =
        |r: &[u8], t: KeyType| Box::new(KeyMaterial::<ENC>::from_bytes_as_type(r, t).unwrap());
    let pairs: Vec<_> = seeds
        .iter()
        .map(|s| FrodoKEMPrivateKey::<P>::from_seed(&km(s, KeyType::Seed)).unwrap())
        .collect();
    let encodings: Vec<Box<[u8; SK]>> = pairs.iter().map(|p| Box::new(p.1.encode())).collect();
    let key_values = |i: usize| key_values(&seeds[i], &encodings[i][..], sec, se, PK, false);
    let draw_values = |i: usize, len: usize| vec![Secret::new("draw", short_draw(i as u8, len), 1)];
    let ss_values = |i: usize| -> Values {
        let (_, ss): ([u8; CT], KeyMaterial<SS>) =
            pairs[i].0.encaps_with_randomness(&rnd_km(&rnds[i], KeyType::Seed)).unwrap();
        vec![Secret::new("ss", ss.ref_to_bytes().to_vec(), 1).held()]
    };
    let rnd_values = |i: usize| vec![Secret::new("rnd", rnds[i].clone(), 1)];
    type Pair<P> = Result<
        (bouncycastle_pqc::frodokem::FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>),
        bouncycastle_core::errors::KEMError,
    >;
    type Encaps<const CT: usize, const SS: usize> =
        Result<([u8; CT], KeyMaterial<SS>), bouncycastle_core::errors::KEMError>;

    check.twin::<Pair<P>>(
        &label("keygen"),
        |i| {
            let mut rng = Box::new(rng_of(&seeds[i]));
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMPrivateKey::<P>::generate(&mut *rng));
            (key_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMPrivateKey::<P>::generate(&mut *rng));
                (draw_values(i, KG), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("KeyPairGenerator::generate"),
        |i| {
            let mut rng = Box::new(rng_of(&seeds[i]));
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMPrivateKey::<P>::generate(&mut *rng));
            (key_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMPrivateKey::<P>::generate(&mut *rng));
                (draw_values(i, KG), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("keygen_from_seed"),
        |i| {
            let seed = km(&seeds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> = Box::new(move || FrodoKEMPrivateKey::<P>::from_seed(&seed));
            (key_values(i), thunk)
        },
        vec![(
            "seed of the wrong key type",
            Box::new(|i| {
                let seed = km(&seeds[i], KeyType::MACKey);
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMPrivateKey::<P>::from_seed(&seed));
                (key_values(i), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("KeyPairFromSeed::from_seed"),
        |i| {
            let seed = km(&seeds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> = Box::new(move || FrodoKEMPrivateKey::<P>::from_seed(&seed));
            (key_values(i), thunk)
        },
        vec![(
            "seed of the wrong key type",
            Box::new(|i| {
                let seed = km(&seeds[i], KeyType::MACKey);
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMPrivateKey::<P>::from_seed(&seed));
                (key_values(i), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("keygen_from_seed_and_encoded"),
        |i| {
            let seed = km(&seeds[i], KeyType::Seed);
            let encoded = encodings[i].clone();
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded));
            (key_values(i), thunk)
        },
        vec![
            (
                "mismatch",
                Box::new(|i| {
                    let j = (i + 1) % KEYS;
                    let seed = km(&seeds[i], KeyType::Seed);
                    let encoded = encodings[j].clone();
                    let thunk: Thunk<'_, _> = Box::new(move || {
                        FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded)
                    });
                    let mut v = key_values(i);
                    v.extend(renamed(key_values(j), "encoding"));
                    (v, thunk)
                }),
            ),
            (
                "pkh differs",
                Box::new(|i| {
                    let seed = km(&seeds[i], KeyType::Seed);
                    let mut encoded = encodings[i].clone();
                    encoded[SK - 1] ^= 1;
                    let thunk: Thunk<'_, _> = Box::new(move || {
                        FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded)
                    });
                    (key_values(i), thunk)
                }),
            ),
        ],
        Result::is_ok,
    );
    check.twin::<Result<FrodoKEMPrivateKey<P>, bouncycastle_core::errors::KeyDecodingError>>(
        &label("from_bytes"),
        |i| {
            let encoded = encodings[i].clone();
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMPrivateKey::<P>::from_bytes(&encoded[..]));
            (key_values(i), thunk)
        },
        vec![
            (
                "wrong length",
                Box::new(|i| {
                    let encoded = encodings[i].clone();
                    let thunk: Thunk<'_, _> =
                        Box::new(move || FrodoKEMPrivateKey::<P>::from_bytes(&encoded[..SK - 1]));
                    (key_values(i), thunk)
                }),
            ),
            (
                "pkh differs",
                Box::new(|i| {
                    let mut encoded = encodings[i].clone();
                    encoded[SK - 1] ^= 1;
                    let thunk: Thunk<'_, _> =
                        Box::new(move || FrodoKEMPrivateKey::<P>::from_bytes(&encoded[..]));
                    (key_values(i), thunk)
                }),
            ),
        ],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("EncapsulatingKey::encaps"),
        |i| {
            let pk = Box::new(pairs[i].0.clone());
            let mut rng = Box::new(rng_of(&rnds[i]));
            let thunk: Thunk<'_, _> =
                Box::new(move || EncapsulatingKey::<(), CT, SS>::encaps(&*pk, &mut *rng, ()));
            (ss_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let pk = Box::new(pairs[i].0.clone());
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> =
                    Box::new(move || EncapsulatingKey::<(), CT, SS>::encaps(&*pk, &mut *rng, ()));
                (draw_values(i, ENC), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("encapsulator encaps"),
        |i| {
            let pk = Box::new(pairs[i].0.clone());
            let mut rng = Box::new(rng_of(&rnds[i]));
            let thunk: Thunk<'_, _> = Box::new(move || {
                let worker = EncapsulatingKey::<(), CT, SS>::create_encapsulator(&*pk, ()).unwrap();
                worker.encaps(&mut *rng)
            });
            (ss_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let pk = Box::new(pairs[i].0.clone());
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> = Box::new(move || {
                    let worker =
                        EncapsulatingKey::<(), CT, SS>::create_encapsulator(&*pk, ()).unwrap();
                    worker.encaps(&mut *rng)
                });
                (draw_values(i, ENC), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("encaps_with_randomness"),
        |i| {
            let pk = Box::new(pairs[i].0.clone());
            let rnd = rnd_km(&rnds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
            (ss_values(i), thunk)
        },
        vec![
            (
                "randomness of the wrong key type",
                Box::new(|i| {
                    let pk = Box::new(pairs[i].0.clone());
                    let rnd = rnd_km(&rnds[i], KeyType::MACKey);
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
            (
                "randomness a byte short",
                Box::new(|i| {
                    let pk = Box::new(pairs[i].0.clone());
                    let mut rnd = rnd_km(&rnds[i], KeyType::Seed);
                    rnd.set_key_len(ENC - 1).unwrap();
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
            (
                "randomness of 112 bits' strength",
                Box::new(|i| {
                    let pk = Box::new(pairs[i].0.clone());
                    let mut rnd = rnd_km(&rnds[i], KeyType::Seed);
                    do_hazardous_operations(&mut *rnd, |r| {
                        r.set_security_strength(SecurityStrength::_112bit)
                    })
                    .unwrap();
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
        ],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("encaps_with_randomness (expanded key)"),
        |i| {
            let pk = Box::new(FrodoKEMPublicKeyExpanded::<P>::from(&pairs[i].0));
            let rnd = rnd_km(&rnds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
            (ss_values(i), thunk)
        },
        vec![
            (
                "randomness of the wrong key type",
                Box::new(|i| {
                    let pk = Box::new(FrodoKEMPublicKeyExpanded::<P>::from(&pairs[i].0));
                    let rnd = rnd_km(&rnds[i], KeyType::MACKey);
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
            (
                "randomness a byte short",
                Box::new(|i| {
                    let pk = Box::new(FrodoKEMPublicKeyExpanded::<P>::from(&pairs[i].0));
                    let mut rnd = rnd_km(&rnds[i], KeyType::Seed);
                    rnd.set_key_len(ENC - 1).unwrap();
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
            (
                "randomness of 112 bits' strength",
                Box::new(|i| {
                    let pk = Box::new(FrodoKEMPublicKeyExpanded::<P>::from(&pairs[i].0));
                    let mut rnd = rnd_km(&rnds[i], KeyType::Seed);
                    do_hazardous_operations(&mut *rnd, |r| {
                        r.set_security_strength(SecurityStrength::_112bit)
                    })
                    .unwrap();
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
        ],
        Result::is_ok,
    );
}

fn low_form<
    P,
    const PK: usize,
    const SK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    check: &mut Check,
) where
    P: PublicKeyLen<PK>
        + PrivateKeyLen<SK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
{
    let name = P::ALG_NAME;
    let (sec, se) = (P::SEC_LEN, P::SEED_SE_LEN);
    let label = |op: &str| format!("{name} low {op}");
    let seeds: Vec<Vec<u8>> = (0..KEYS).map(|i| fixture(name, "seed", i, KG)).collect();
    let rnds: Vec<Vec<u8>> = (0..KEYS).map(|i| fixture(name, "rnd", i, ENC)).collect();
    let km = |s: &[u8], t: KeyType| Box::new(KeyMaterial::<KG>::from_bytes_as_type(s, t).unwrap());
    let rnd_km =
        |r: &[u8], t: KeyType| Box::new(KeyMaterial::<ENC>::from_bytes_as_type(r, t).unwrap());
    let pairs: Vec<_> = seeds
        .iter()
        .map(|s| FrodoKEMSeedPrivateKey::<P>::from_seed(&km(s, KeyType::Seed)).unwrap())
        .collect();
    // The standard encoding of each key set's key, which `keygen_from_seed_and_encoded` checks.
    let full: Vec<Box<[u8; SK]>> = seeds
        .iter()
        .map(|s| {
            Box::new(FrodoKEMPrivateKey::<P>::from_seed(&km(s, KeyType::Seed)).unwrap().1.encode())
        })
        .collect();
    let key_values = |i: usize| key_values(&seeds[i], &full[i][..], sec, se, PK, true);
    let draw_values = |i: usize, len: usize| vec![Secret::new("draw", short_draw(i as u8, len), 1)];
    let ss_values = |i: usize| -> Values {
        let (_, ss): ([u8; CT], KeyMaterial<SS>) =
            pairs[i].0.encaps_with_randomness(&rnd_km(&rnds[i], KeyType::Seed)).unwrap();
        vec![Secret::new("ss", ss.ref_to_bytes().to_vec(), 1).held()]
    };
    let rnd_values = |i: usize| vec![Secret::new("rnd", rnds[i].clone(), 1)];
    type Pair<P> = Result<
        (bouncycastle_pqc::frodokem_lowmemory::FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>),
        bouncycastle_core::errors::KEMError,
    >;
    type Encaps<const CT: usize, const SS: usize> =
        Result<([u8; CT], KeyMaterial<SS>), bouncycastle_core::errors::KEMError>;

    check.twin::<Pair<P>>(
        &label("keygen"),
        |i| {
            let mut rng = Box::new(rng_of(&seeds[i]));
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMSeedPrivateKey::<P>::generate(&mut *rng));
            (key_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMSeedPrivateKey::<P>::generate(&mut *rng));
                (draw_values(i, KG), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("KeyPairGenerator::generate"),
        |i| {
            let mut rng = Box::new(rng_of(&seeds[i]));
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMSeedPrivateKey::<P>::generate(&mut *rng));
            (key_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMSeedPrivateKey::<P>::generate(&mut *rng));
                (draw_values(i, KG), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("keygen_from_seed"),
        |i| {
            let seed = km(&seeds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMSeedPrivateKey::<P>::from_seed(&seed));
            (key_values(i), thunk)
        },
        vec![(
            "seed of the wrong key type",
            Box::new(|i| {
                let seed = km(&seeds[i], KeyType::MACKey);
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMSeedPrivateKey::<P>::from_seed(&seed));
                (key_values(i), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("KeyPairFromSeed::from_seed"),
        |i| {
            let seed = km(&seeds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMSeedPrivateKey::<P>::from_seed(&seed));
            (key_values(i), thunk)
        },
        vec![(
            "seed of the wrong key type",
            Box::new(|i| {
                let seed = km(&seeds[i], KeyType::MACKey);
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMSeedPrivateKey::<P>::from_seed(&seed));
                (key_values(i), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Pair<P>>(
        &label("keygen_from_seed_and_encoded"),
        |i| {
            let seed = km(&seeds[i], KeyType::Seed);
            let encoded = full[i].clone();
            let thunk: Thunk<'_, _> =
                Box::new(move || LowFrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded));
            (key_values(i), thunk)
        },
        vec![
            (
                "mismatch",
                Box::new(|i| {
                    let j = (i + 1) % KEYS;
                    let seed = km(&seeds[i], KeyType::Seed);
                    let encoded = full[j].clone();
                    let thunk: Thunk<'_, _> = Box::new(move || {
                        LowFrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded)
                    });
                    let mut v = key_values(i);
                    v.extend(renamed(key_values(j), "encoding"));
                    (v, thunk)
                }),
            ),
            (
                "pkh differs",
                Box::new(|i| {
                    let seed = km(&seeds[i], KeyType::Seed);
                    let mut encoded = full[i].clone();
                    encoded[SK - 1] ^= 1;
                    let thunk: Thunk<'_, _> = Box::new(move || {
                        LowFrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded)
                    });
                    (key_values(i), thunk)
                }),
            ),
        ],
        Result::is_ok,
    );
    check.twin::<Result<FrodoKEMSeedPrivateKey<P>, bouncycastle_core::errors::KeyDecodingError>>(
        &label("from_bytes"),
        |i| {
            let encoded = seeds[i].clone();
            let thunk: Thunk<'_, _> =
                Box::new(move || FrodoKEMSeedPrivateKey::<P>::from_bytes(&encoded[..]));
            (key_values(i), thunk)
        },
        vec![(
            "wrong length",
            Box::new(|i| {
                let encoded = seeds[i].clone();
                let thunk: Thunk<'_, _> =
                    Box::new(move || FrodoKEMSeedPrivateKey::<P>::from_bytes(&encoded[..KG - 1]));
                (key_values(i), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("EncapsulatingKey::encaps"),
        |i| {
            let pk = Box::new(pairs[i].0.clone());
            let mut rng = Box::new(rng_of(&rnds[i]));
            let thunk: Thunk<'_, _> =
                Box::new(move || EncapsulatingKey::<(), CT, SS>::encaps(&*pk, &mut *rng, ()));
            (ss_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let pk = Box::new(pairs[i].0.clone());
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> =
                    Box::new(move || EncapsulatingKey::<(), CT, SS>::encaps(&*pk, &mut *rng, ()));
                (draw_values(i, ENC), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("encapsulator encaps"),
        |i| {
            let pk = Box::new(pairs[i].0.clone());
            let mut rng = Box::new(rng_of(&rnds[i]));
            let thunk: Thunk<'_, _> = Box::new(move || {
                let worker = EncapsulatingKey::<(), CT, SS>::create_encapsulator(&*pk, ()).unwrap();
                worker.encaps(&mut *rng)
            });
            (ss_values(i), thunk)
        },
        vec![(
            "short rng",
            Box::new(|i| {
                let pk = Box::new(pairs[i].0.clone());
                let mut rng = Box::new(ShortRng(i as u8));
                let thunk: Thunk<'_, _> = Box::new(move || {
                    let worker =
                        EncapsulatingKey::<(), CT, SS>::create_encapsulator(&*pk, ()).unwrap();
                    worker.encaps(&mut *rng)
                });
                (draw_values(i, ENC), thunk)
            }),
        )],
        Result::is_ok,
    );
    check.twin::<Encaps<CT, SS>>(
        &label("encaps_with_randomness"),
        |i| {
            let pk = Box::new(pairs[i].0.clone());
            let rnd = rnd_km(&rnds[i], KeyType::Seed);
            let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
            (ss_values(i), thunk)
        },
        vec![
            (
                "randomness of the wrong key type",
                Box::new(|i| {
                    let pk = Box::new(pairs[i].0.clone());
                    let rnd = rnd_km(&rnds[i], KeyType::MACKey);
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
            (
                "randomness a byte short",
                Box::new(|i| {
                    let pk = Box::new(pairs[i].0.clone());
                    let mut rnd = rnd_km(&rnds[i], KeyType::Seed);
                    rnd.set_key_len(ENC - 1).unwrap();
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
            (
                "randomness of 112 bits' strength",
                Box::new(|i| {
                    let pk = Box::new(pairs[i].0.clone());
                    let mut rnd = rnd_km(&rnds[i], KeyType::Seed);
                    do_hazardous_operations(&mut *rnd, |r| {
                        r.set_security_strength(SecurityStrength::_112bit)
                    })
                    .unwrap();
                    let thunk: Thunk<'_, _> = Box::new(move || pk.encaps_with_randomness(&rnd));
                    (rnd_values(i), thunk)
                }),
            ),
        ],
        Result::is_ok,
    );
}

macro_rules! each_set {
    ($f:ident, $check:expr, $p:ty) => {
        $f::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($check)
    };
}

macro_rules! every_set {
    ($f:ident, $check:expr) => {
        each_set!($f, $check, FrodoKEM976SHAKEParams);
        each_set!($f, $check, FrodoKEM1344SHAKEParams);
        each_set!($f, $check, eFrodoKEM976SHAKEParams);
        each_set!($f, $check, eFrodoKEM1344SHAKEParams);
        each_set!($f, $check, FrodoKEM976AESParams);
        each_set!($f, $check, FrodoKEM1344AESParams);
        each_set!($f, $check, eFrodoKEM976AESParams);
        each_set!($f, $check, eFrodoKEM1344AESParams);
    };
}

fn main() {
    println!(
        "frodokem_slot_harness: {} {}, {KEYS} key sets per parameter set",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let mut check = Check { failures: 0, lines: Vec::new() };
    every_set!(standard_form, &mut check);
    every_set!(low_form, &mut check);
    for form in ["std", "low"] {
        let mut ops: Vec<&str> = check
            .lines
            .iter()
            .filter_map(|l| l.split_once(&format!(" {form} ")).map(|(_, op)| op))
            .collect();
        ops.sort();
        ops.dedup();
        println!("lines, {form}: {} per parameter set: {}", ops.len(), ops.join("; "));
    }
    println!("refusal lines: {}", check.lines.len());
    println!("failures: {}", check.failures);
    if check.failures > 0 {
        std::process::exit(1);
    }
}
