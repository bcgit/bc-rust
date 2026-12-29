//! Runs one FrodoKEM operation, of either module, over secrets memcheck regards as undefined, so
//! that memcheck reports any conditional jump, memory address or system-call argument computed
//! from them. A select the compiler lowers to a conditional move or select instruction is not
//! reported, nor is a value barrier whose removal leaves the code branch-free: what is checked is
//! the code this build emitted.
//! `check_frodokem_ct.sh` names the scenario and holds the list; the operations are reached
//! through the public API and `hazmat` only. Each case is the first of the parameter set's `.rsp`
//! file in bc-test-data, its key-generation and encapsulation randomness drawn by the file's own
//! DRBG; the rejected ciphertexts and the changed key are rows of the reference witness
//! (bc-test-data's `pqc/crypto/frodo/rejection/reference-witness.txt`).
//!
//!   valgrind -q --error-exitcode=9 --main-stacksize=67000000 target/release/memcheck <name>
//!
//! A name is `<set>.<form>-<operation>`, `control.<set>.<form>-<operation>` or
//! `control.<local>`. The sets are `976aes`, `976shake`, `1344aes`, `1344shake` and the
//! eFrodoKEM sets `e976aes` to `e1344shake`; the forms `std` (`pqc::frodokem`) and `low`
//! (`pqc::frodokem_lowmemory`). What is undefined:
//!
//!   keygen               `from_seed`, with 𝑠 and 𝑠𝑒𝑒𝑑𝑆𝐸 of the seed undefined; 𝑧 is not, since
//!                        𝑠𝑒𝑒𝑑A and A are public. AES and SHAKE128 over 𝑠𝑒𝑒𝑑A are therefore
//!                        outside the secret path, and AES is in it nowhere else.
//!   keygen-seed-out      `from_seed_out`, the same; the public key through `pub_key`.
//!   keygen-rng, keygen-rng-out  `KeyPairGenerator::generate` and `generate_out` (then
//!                        `pub_key`), the seed drawn from an RNG that marks the same bytes
//!                        undefined as it writes them.
//!   encaps               `hazmat::EncapsWithRandomness`, with 𝑢 undefined; the salt and the
//!                        public key are not.
//!   encaps-rng, encaps-out  `EncapsulatingKey::encaps` and `encaps_out`, 𝑢 drawn undefined.
//!   decaps, decaps-out   `DecapsulatingKey::decaps` and `decaps_out` of the case's own
//!                        ciphertext, with 𝑠 and S^T undefined (std), or 𝑠 and 𝑠𝑒𝑒𝑑𝑆𝐸 of the
//!                        seed (low).
//!   reject-c1, -c2, -salt  the same over the witness's first edge row in that part of the
//!                        ciphertext, which the reference rejected (no salt in eFrodoKEM).
//!   key                  (std) the case's ciphertext under the witness's first changed S^T.
//!   pub-key (std), consistency  `pub_key` and `keypair_consistency_check` over a key whose
//!                        secret fields are undefined; neither result depends on them.
//!   from-bytes, from-bytes-out  decoding, with the same parts of the encoding undefined.
//!   encode, encode-out, clone, eq  over a key whose secret fields are undefined; `eq` against
//!                        an equal key and against the changed key.
//!   seed, pk, encode-full-sk, encode-full-sk-out  (low) the same.
//!
//! The form `xstd` is `pqc::frodokem`'s expanded keys, over the same cases: keygen-seed-out,
//! keygen-rng-out (the public key read from the key's encoding), encaps, encaps-rng,
//! encaps-out, decaps, decaps-out, reject-c1, -c2, -salt, from-bytes and clone, the private key
//! a standard key with its secret fields undefined, copied into an expanded one.
//!
//! Declassified, each where it is marked: the public outputs (the public key after key
//! generation, and its hash 𝑝𝑘ℎ in a key generated in place, the ciphertext after
//! encapsulation, the verdict of `==`) before anything
//! branches on them, and, after the operation, the shared secret or the encoding it produced,
//! which is then compared with the expected value, so that a run that took the wrong path fails.
//! Nothing else.
//!
//! The controls must be reported, or a clean run proves nothing: `control.<scenario>` is the
//! scenario with a branch on its result before that result is declassified, which
//! shows that the secret was undefined all the way through; `control.table-lookup` is a
//! sampler that indexes a table by an undefined value, and `control.early-exit` a comparison
//! that stops at the first difference.
//!
//! The memcheck client requests are inline assembly for aarch64 and x86-64, the sequences of
//! valgrind.h; outside valgrind they do nothing, and the scenarios run, unchecked.
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hex;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, RNG};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem as std_form, frodokem_lowmemory as low_form};
use std::hint::black_box;

#[path = "../../../../crypto/pqc/tests/common/mod.rs"]
mod common;

use common::rejection_vectors::{Kind, Row, reference_witness};
use common::{kat_randomness, parse_rsp};

/// memcheck's client requests, as valgrind.h issues them.
mod client_request {
    use std::arch::asm;

    const RUNNING_ON_VALGRIND: usize = 0x1001;
    /// `VG_USERREQ_TOOL_BASE('M', 'C')` + 1 and + 2 (memcheck.h).
    const MAKE_MEM_UNDEFINED: usize = 0x4D43_0001;
    const MAKE_MEM_DEFINED: usize = 0x4D43_0002;

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR(0, request, a1, a2, 0, 0, 0)`: the special instruction
    /// sequence, which rotates a register by 128 bits in all, a no-op outside valgrind.
    fn request(request: usize, a1: usize, a2: usize) -> usize {
        let args: [usize; 6] = [request, a1, a2, 0, 0, 0];
        let result: usize;
        // SAFETY: the sequence changes no register but the result's, and reads `args`.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            asm!(
                "ror x12, x12, #3", "ror x12, x12, #13", "ror x12, x12, #51", "ror x12, x12, #61",
                "orr x10, x10, x10",
                inout("x3") 0usize => result, in("x4") args.as_ptr(), options(nostack),
            );
        }
        // SAFETY: as above, but for the flags, which the rotates change: the block does not
        // declare `preserves_flags`, so the compiler takes them as clobbered.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!(
                "rolq $3, %rdi", "rolq $13, %rdi", "rolq $61, %rdi", "rolq $51, %rdi",
                "xchgq %rbx, %rbx",
                inout("rdx") 0usize => result, in("rax") args.as_ptr(),
                options(nostack, att_syntax),
            );
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        compile_error!("no memcheck client request sequence for this architecture");
        result
    }

    pub fn running_on_valgrind() -> bool {
        request(RUNNING_ON_VALGRIND, 0, 0) != 0
    }

    /// Marks `bytes` undefined, leaving their values as they are.
    pub fn undefined(bytes: &[u8]) {
        request(MAKE_MEM_UNDEFINED, bytes.as_ptr() as usize, bytes.len());
    }

    /// Marks `bytes` defined: a declassification. It takes them by `&mut`, though it leaves their
    /// values as they are, because the mark is on the memory and not on the value: a shared
    /// reference would promise the compiler that the bytes do not change here, and it could then
    /// read them afterwards from another copy it holds, which is still undefined (rustc 1.101 does
    /// so with a ciphertext returned by value).
    pub fn public(bytes: &mut [u8]) {
        request(MAKE_MEM_DEFINED, bytes.as_mut_ptr() as usize, bytes.len());
    }
}

use client_request::{public, undefined};

/// The two key types `bytes_of` reads: made of byte and integer arrays with no padding, which
/// `run` checks by asserting that each one's size is the sum of the fields it knows of.
trait KeyBytes {}
impl<P: FrodoKEMParams> KeyBytes for std_form::FrodoKEMPrivateKey<P> {}
impl<P: FrodoKEMParams> KeyBytes for low_form::FrodoKEMSeedPrivateKey<P> {}

/// The bytes of `x`, as they lie.
fn bytes_of<T: KeyBytes>(x: &T) -> &[u8] {
    // SAFETY: `x` is `size_of::<T>()` readable bytes, and `T` is one of the two key types, which
    // have no padding: every byte is initialized.
    unsafe { std::slice::from_raw_parts((x as *const T).cast::<u8>(), size_of::<T>()) }
}

/// [`bytes_of`], to be declassified in place.
fn bytes_of_mut<T: KeyBytes>(x: &mut T) -> &mut [u8] {
    // SAFETY: as in `bytes_of`, borrowed exclusively; `T` is made of integers, for which every
    // value of the bytes is a valid one.
    unsafe { std::slice::from_raw_parts_mut((x as *mut T).cast::<u8>(), size_of::<T>()) }
}

/// Marks undefined the one place in `x` where each of `patterns` lies. The key types give no
/// access to their fields, so the secret fields are found by their values, all of them before
/// any is marked: a search over bytes already undefined would be the harness's own report.
fn undefined_in<T: KeyBytes>(x: &T, patterns: &[&[u8]]) {
    let b = bytes_of(x);
    for place in places(x, patterns) {
        undefined(&b[place]);
    }
}

/// Where in `x` each of `patterns` lies, once each.
fn places<T: KeyBytes>(x: &T, patterns: &[&[u8]]) -> Vec<std::ops::Range<usize>> {
    let b = bytes_of(x);
    patterns
        .iter()
        .map(|p| {
            let mut at = b.windows(p.len()).enumerate().filter(|(_, w)| w == p);
            let (i, _) = at.next().expect("a field not found in the key");
            assert!(at.next().is_none(), "a field found twice in the key");
            i..i + p.len()
        })
        .collect()
}

/// The scenario's result, declassified, against `expected`; for a control, first a branch on
/// the result while it is still undefined.
fn finish(name: &str, control: bool, result: &[u8], expected: &[u8]) {
    if control {
        // The control's branch, on every byte at once (a public key's first 16 are 𝑠𝑒𝑒𝑑A, which
        // is defined): memcheck must report it.
        if black_box(result.iter().fold(0u8, |a, &b| a ^ b)) & 1 == 1 {
            println!("control {name}: odd");
        } else {
            println!("control {name}: even");
        }
    }
    // The operation is over; its result is compared with the known answer.
    let mut result = result.to_vec();
    public(&mut result);
    assert_eq!(hex::encode(&result), hex::encode(expected), "{name}: wrong result");
}

struct Case<const KG: usize, const ENC: usize> {
    keygen: [u8; KG],
    encaps: [u8; ENC],
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// The first three cases of `file`, the cases the witness rows are on.
fn cases<const KG: usize, const ENC: usize>(file: &str) -> Vec<Case<KG, ENC>> {
    let contents = bc_test_data("pqc/crypto/frodo", file);
    // Only the first three cases are read: parsing the rest under memcheck costs seconds.
    let end = contents.find("count = 3").expect("a fourth case");
    parse_rsp(&contents[..end])
        .iter()
        .map(|case| {
            let (keygen, encaps) = kat_randomness::<KG, ENC>(case);
            Case {
                keygen,
                encaps,
                pk: case.bytes("pk"),
                sk: case.bytes("sk"),
                ct: case.bytes("ct"),
                ss: case.bytes("ss"),
            }
        })
        .collect()
}

/// The witness's first row of `file` that `pick` accepts.
fn row(file: &str, pick: impl Fn(&Row) -> bool) -> Row {
    let witness = reference_witness();
    *witness.iter().find(|r| r.0 == file && pick(r)).expect("a witness row")
}

/// An RNG that hands out `bytes` in one draw of exactly that length and marks its first
/// `secret` bytes undefined as it writes them: a case's key generation or encapsulation
/// randomness, drawn through the API's RNG forms.
struct Supplied<'a> {
    bytes: &'a [u8],
    secret: usize,
    strength: SecurityStrength,
    drawn: bool,
}

impl<'a> Supplied<'a> {
    fn new(bytes: &'a [u8], secret: usize, strength: SecurityStrength) -> Self {
        Supplied { bytes, secret, strength, drawn: false }
    }
}

impl RNG for Supplied<'_> {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        unimplemented!("the operations run here draw their randomness in one request")
    }

    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        assert!(!self.drawn, "a second draw");
        assert_eq!(out.len(), self.bytes.len(), "a draw of another length than the case's");
        self.drawn = true;
        out.copy_from_slice(self.bytes);
        undefined(&out[..self.secret]);
        Ok(out.len())
    }

    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        unimplemented!("the operations run here draw into their own buffers")
    }

    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

fn run<
    P,
    const PK: usize,
    const SK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    file: &str,
    name: &str,
    scenario: &str,
    control: bool,
) where
    P: PublicKeyLen<PK>
        + PrivateKeyLen<SK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
{
    type StdSk<P> = std_form::FrodoKEMPrivateKey<P>;
    type LowSk<P> = low_form::FrodoKEMSeedPrivateKey<P>;

    // Fixtures, all made before anything is undefined.
    let cases = cases::<KG, ENC>(file);
    let sec = P::SEC_LEN;
    // 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸, the secret part of the seed; 𝑧 follows.
    let seed_secret = sec + P::SEED_SE_LEN;
    // S^T in the encoding of a standard key, 𝑠 ‖ 𝑠𝑒𝑒𝑑A ‖ 𝑏 ‖ S^T ‖ 𝑝𝑘ℎ.
    let s_t = sec + P::PK_LEN..SK - sec;
    // c1 is 𝑏's size: the public key is 𝑠𝑒𝑒𝑑A (16 bytes) ‖ 𝑏.
    let c1 = 0..PK - 16;
    let c2 = PK - 16..CT - P::SALT_LEN;
    let salt = CT - P::SALT_LEN..CT;
    assert_eq!(
        size_of::<StdSk<P>>(),
        SK,
        "the standard key holds a field the harness does not know"
    );
    assert_eq!(
        size_of::<LowSk<P>>(),
        KG + 16 + sec,
        "the seed key holds a field the harness does not know"
    );

    let std_key = |sk: &[u8]| {
        let mut k = Box::new(StdSk::<P>::zeroized());
        StdSk::<P>::from_bytes_out(sk, &mut k).expect("the case's key decodes");
        k
    };
    let low_key = |seed: &[u8]| {
        let mut k = Box::new(LowSk::<P>::zeroized());
        LowSk::<P>::from_bytes_out(seed, &mut k).expect("the case's seed decodes");
        k
    };
    // The secret fields of a key, undefined: 𝑠 and S^T, or 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 of the seed.
    let undefined_std = |k: &StdSk<P>, sk: &[u8]| {
        undefined_in(k, &[&sk[..sec], &sk[s_t.clone()]]);
    };
    let undefined_low = |k: &LowSk<P>, seed: &[u8]| undefined_in(k, &[&seed[..seed_secret]]);
    // The decapsulation of `ct` by a key whose secret fields are undefined.
    let decaps_std = |sk: &[u8], ct: &[u8], expected: &[u8]| {
        let k = std_key(sk);
        undefined_std(&k, sk);
        let ct: Box<[u8; CT]> = Box::new(ct.try_into().unwrap());
        let ss = DecapsulatingKey::<(), CT, SS>::decaps(&*k, &ct, ()).expect("decaps");
        finish(name, control, ss.ref_to_bytes(), expected);
    };
    let decaps_low = |seed: &[u8], ct: &[u8], expected: &[u8]| {
        let k = low_key(seed);
        undefined_low(&k, seed);
        let ct: Box<[u8; CT]> = Box::new(ct.try_into().unwrap());
        let ss = DecapsulatingKey::<(), CT, SS>::decaps(&*k, &ct, ()).expect("decaps");
        finish(name, control, ss.ref_to_bytes(), expected);
    };
    // A rejected row of the witness in `part` of the ciphertext, and its ciphertext.
    let rejected = |part: &std::ops::Range<usize>| {
        let r = row(file, |r| r.1 == Kind::Edge && part.contains(&r.5));
        assert!(!r.7, "{name}: the witness row was accepted");
        let mut ct = cases[r.2].ct.clone();
        ct[r.5] ^= r.6;
        (r.2, ct, hex::decode(r.8).unwrap())
    };

    let case = &cases[0];
    let (form, op) = scenario.split_once('-').expect("a form");
    // The expanded keys (`xstd`): a private key is the standard key made undefined and then
    // copied into an expanded one, whose fields the harness cannot reach; the copy carries the
    // undefined bytes with it. A is generated from 𝑠𝑒𝑒𝑑A, which is defined.
    type XSk<P> = std_form::FrodoKEMPrivateKeyExpanded<P>;
    type XPk<P> = std_form::FrodoKEMPublicKeyExpanded<P>;
    let xstd_key = |sk: &[u8]| {
        let k = std_key(sk);
        undefined_std(&k, sk);
        Box::new(XSk::<P>::from(&*k))
    };
    let decaps_xstd = |sk: &[u8], ct: &[u8], expected: &[u8]| {
        let k = xstd_key(sk);
        let ct: Box<[u8; CT]> = Box::new(ct.try_into().unwrap());
        let ss = DecapsulatingKey::<(), CT, SS>::decaps(&*k, &ct, ()).expect("decaps");
        finish(name, control, ss.ref_to_bytes(), expected);
    };
    match (form, op) {
        ("xstd", "keygen-seed-out" | "keygen-rng-out") => {
            // The public key is read out of the key's encoding, not through `pub_key`, whose
            // filled-check branches on 𝑝𝑘ℎ, which the harness cannot declassify in place.
            let mut rng = Supplied::new(&case.keygen, seed_secret, P::MAX_SECURITY_STRENGTH);
            let mut sk = Box::new(XSk::<P>::zeroized());
            if op == "keygen-rng-out" {
                XSk::<P>::generate_out(&mut rng, &mut sk).expect("keygen");
            } else {
                let km = Box::new(common::seed(&case.keygen, P::MAX_SECURITY_STRENGTH));
                undefined(&km.ref_to_bytes()[..seed_secret]);
                XSk::<P>::from_seed_out(&km, &mut sk).expect("keygen");
            }
            let mut out = Box::new([0u8; SK]);
            sk.encode_out(&mut out);
            finish(name, control, &out[sec..sec + PK], &case.pk);
        }
        ("xstd", "encaps") => {
            use std_form::hazmat::EncapsWithRandomness;
            let rnd = Box::new(common::seed(&case.encaps, P::MAX_SECURITY_STRENGTH));
            undefined(&rnd.ref_to_bytes()[..sec]);
            let pk = XPk::<P>::from_bytes(&case.pk).unwrap();
            let (mut ct, ss): ([u8; CT], KeyMaterial<SS>) =
                pk.encaps_with_randomness(&rnd).expect("encaps");
            public(&mut ct); // The ciphertext is public.
            assert_eq!(hex::encode(&ct[..]), hex::encode(&case.ct), "{name}: wrong ciphertext");
            finish(name, control, ss.ref_to_bytes(), &case.ss);
        }
        ("xstd", "encaps-rng" | "encaps-out") => {
            let mut rng = Supplied::new(&case.encaps, sec, P::MAX_SECURITY_STRENGTH);
            let pk = XPk::<P>::from_bytes(&case.pk).unwrap();
            let mut ct = Box::new([0u8; CT]);
            let mut ss = Box::new(KeyMaterial::<SS>::new());
            if op == "encaps-rng" {
                let (c, s) =
                    EncapsulatingKey::<(), CT, SS>::encaps(&pk, &mut rng, ()).expect("encaps");
                (*ct, *ss) = (c, s);
            } else {
                EncapsulatingKey::<(), CT, SS>::encaps_out(&pk, &mut rng, (), &mut ct, &mut ss)
                    .expect("encaps");
            }
            public(&mut ct[..]); // The ciphertext is public.
            assert_eq!(hex::encode(&ct[..]), hex::encode(&case.ct), "{name}: wrong ciphertext");
            finish(name, control, ss.ref_to_bytes(), &case.ss);
        }
        ("xstd", "decaps") => decaps_xstd(&case.sk, &case.ct, &case.ss),
        ("xstd", "decaps-out") => {
            let k = xstd_key(&case.sk);
            let ct: Box<[u8; CT]> = Box::new(case.ct.as_slice().try_into().unwrap());
            let mut ss = Box::new(KeyMaterial::<SS>::new());
            DecapsulatingKey::<(), CT, SS>::decaps_out(&*k, &ct, (), &mut ss).expect("decaps");
            finish(name, control, ss.ref_to_bytes(), &case.ss);
        }
        ("xstd", "reject-c1" | "reject-c2" | "reject-salt") => {
            let part = match op {
                "reject-c1" => &c1,
                "reject-c2" => &c2,
                _ if P::SALT_LEN > 0 => &salt,
                _ => panic!("{name}: eFrodoKEM has no salt"),
            };
            let (count, ct, expected) = rejected(part);
            decaps_xstd(&cases[count].sk, &ct, &expected);
        }
        ("xstd", "from-bytes") => {
            let sk = Box::new(case.sk.clone());
            undefined(&sk[..sec]);
            undefined(&sk[s_t.clone()]);
            let k = Box::new(XSk::<P>::from_bytes(&sk).expect("decodes"));
            let mut out = Box::new([0u8; SK]);
            k.encode_out(&mut out);
            finish(name, control, &out[..], &case.sk);
        }
        ("xstd", "clone") => {
            let k = xstd_key(&case.sk);
            let copy = Box::new((*k).clone());
            let mut out = Box::new([0u8; SK]);
            copy.encode_out(&mut out);
            finish(name, control, &out[..], &case.sk);
        }
        ("std" | "low", "keygen") => {
            let km = Box::new(common::seed(&case.keygen, P::MAX_SECURITY_STRENGTH));
            undefined(&km.ref_to_bytes()[..seed_secret]);
            let mut pk = Box::new([0u8; PK]);
            if form == "std" {
                let (p, _sk) = StdSk::<P>::from_seed(&km).expect("keygen");
                p.encode_out(&mut pk);
            } else {
                let (p, _sk) = LowSk::<P>::from_seed(&km).expect("keygen");
                p.encode_out(&mut pk);
            }
            finish(name, control, &pk[..], &case.pk);
        }
        ("std" | "low", "encaps") => {
            let rnd = Box::new(common::seed(&case.encaps, P::MAX_SECURITY_STRENGTH));
            undefined(&rnd.ref_to_bytes()[..sec]);
            let (mut ct, ss): ([u8; CT], KeyMaterial<SS>) = if form == "std" {
                use std_form::hazmat::EncapsWithRandomness;
                let pk = std_form::FrodoKEMPublicKey::<P>::from_bytes(&case.pk).unwrap();
                pk.encaps_with_randomness(&rnd).expect("encaps")
            } else {
                use low_form::hazmat::EncapsWithRandomness;
                let pk = low_form::FrodoKEMPublicKey::<P>::from_bytes(&case.pk).unwrap();
                pk.encaps_with_randomness(&rnd).expect("encaps")
            };
            public(&mut ct); // The ciphertext is public.
            assert_eq!(hex::encode(&ct[..]), hex::encode(&case.ct), "{name}: wrong ciphertext");
            finish(name, control, ss.ref_to_bytes(), &case.ss);
        }
        ("std", "decaps") => decaps_std(&case.sk, &case.ct, &case.ss),
        ("low", "decaps") => decaps_low(&case.keygen, &case.ct, &case.ss),
        ("std" | "low", "decaps-out") => {
            let ct: Box<[u8; CT]> = Box::new(case.ct.as_slice().try_into().unwrap());
            let mut ss = Box::new(KeyMaterial::<SS>::new());
            if form == "std" {
                let k = std_key(&case.sk);
                undefined_std(&k, &case.sk);
                DecapsulatingKey::<(), CT, SS>::decaps_out(&*k, &ct, (), &mut ss).expect("decaps");
            } else {
                let k = low_key(&case.keygen);
                undefined_low(&k, &case.keygen);
                DecapsulatingKey::<(), CT, SS>::decaps_out(&*k, &ct, (), &mut ss).expect("decaps");
            }
            finish(name, control, ss.ref_to_bytes(), &case.ss);
        }
        ("std" | "low", "keygen-rng" | "keygen-rng-out" | "keygen-seed-out") => {
            // 𝑝𝑘ℎ is SHAKE256 of the public key alone, so public, but a key generated in place
            // holds it undefined, and `pub_key`'s filled-check (`is_filled`, which reads 𝑝𝑘ℎ and
            // nothing else of the key) branches on it: it stops at 𝑝𝑘ℎ's first nonzero byte.
            // Exactly its bytes are declassified, nothing else, so the public key the key holds
            // stays undefined. Its offset is found in a key decoded from the case's own bytes,
            // all defined; the generated key's bytes are never compared.
            let pkh = &case.sk[SK - sec..];
            // The RNG for keygen-rng and keygen-rng-out, the seed for keygen-seed-out.
            let mut rng = Supplied::new(&case.keygen, seed_secret, P::MAX_SECURITY_STRENGTH);
            let km = (op == "keygen-seed-out").then(|| {
                let km = Box::new(common::seed(&case.keygen, P::MAX_SECURITY_STRENGTH));
                undefined(&km.ref_to_bytes()[..seed_secret]);
                km
            });
            let mut pk = Box::new([0u8; PK]);
            if form == "std" {
                let p = if op == "keygen-rng" {
                    StdSk::<P>::generate(&mut rng).expect("keygen").0
                } else {
                    let mut sk = Box::new(StdSk::<P>::zeroized());
                    if op == "keygen-rng-out" {
                        StdSk::<P>::generate_out(&mut rng, &mut sk).expect("keygen");
                    } else {
                        StdSk::<P>::from_seed_out(km.as_deref().expect("a seed"), &mut sk)
                            .expect("keygen");
                    }
                    let at = places(&*std_key(&case.sk), &[pkh]);
                    public(&mut bytes_of_mut(&mut *sk)[at[0].clone()]); // 𝑝𝑘ℎ hashes the public key.
                    sk.pub_key().expect("a filled key")
                };
                p.encode_out(&mut pk);
            } else {
                let p = if op == "keygen-rng" {
                    LowSk::<P>::generate(&mut rng).expect("keygen").0
                } else {
                    let mut sk = Box::new(LowSk::<P>::zeroized());
                    if op == "keygen-rng-out" {
                        LowSk::<P>::generate_out(&mut rng, &mut sk).expect("keygen");
                    } else {
                        LowSk::<P>::from_seed_out(km.as_deref().expect("a seed"), &mut sk)
                            .expect("keygen");
                    }
                    let at = places(&*low_key(&case.keygen), &[pkh]);
                    public(&mut bytes_of_mut(&mut *sk)[at[0].clone()]); // 𝑝𝑘ℎ hashes the public key.
                    sk.pub_key().expect("a filled key")
                };
                p.encode_out(&mut pk);
            }
            finish(name, control, &pk[..], &case.pk);
        }
        ("std" | "low", "encaps-rng" | "encaps-out") => {
            let mut rng = Supplied::new(&case.encaps, sec, P::MAX_SECURITY_STRENGTH);
            let mut ct = Box::new([0u8; CT]);
            let mut ss = Box::new(KeyMaterial::<SS>::new());
            macro_rules! through {
                ($pk:expr) => {
                    if op == "encaps-rng" {
                        let (c, s) = EncapsulatingKey::<(), CT, SS>::encaps(&$pk, &mut rng, ())
                            .expect("encaps");
                        (*ct, *ss) = (c, s);
                    } else {
                        EncapsulatingKey::<(), CT, SS>::encaps_out(
                            &$pk,
                            &mut rng,
                            (),
                            &mut ct,
                            &mut ss,
                        )
                        .expect("encaps");
                    }
                };
            }
            if form == "std" {
                through!(std_form::FrodoKEMPublicKey::<P>::from_bytes(&case.pk).unwrap());
            } else {
                through!(low_form::FrodoKEMPublicKey::<P>::from_bytes(&case.pk).unwrap());
            }
            public(&mut ct[..]); // The ciphertext is public.
            assert_eq!(hex::encode(&ct[..]), hex::encode(&case.ct), "{name}: wrong ciphertext");
            finish(name, control, ss.ref_to_bytes(), &case.ss);
        }
        ("std", "pub-key") => {
            let k = std_key(&case.sk);
            undefined_std(&k, &case.sk);
            let mut out = Box::new([0u8; PK]);
            k.pub_key().expect("a filled key").encode_out(&mut out);
            finish(name, control, &out[..], &case.pk);
        }
        ("std" | "low", "consistency") => {
            let ok = if form == "std" {
                use std_form::FrodoKEMTrait;
                let k = std_key(&case.sk);
                undefined_std(&k, &case.sk);
                let pk = std_form::FrodoKEMPublicKey::<P>::from_bytes(&case.pk).unwrap();
                std_form::FrodoKEM::<P>::keypair_consistency_check(&pk, &k).is_ok()
            } else {
                use low_form::FrodoKEMTrait;
                let k = low_key(&case.keygen);
                undefined_low(&k, &case.keygen);
                let pk = low_form::FrodoKEMPublicKey::<P>::from_bytes(&case.pk).unwrap();
                low_form::FrodoKEM::<P>::keypair_consistency_check(&pk, &k).is_ok()
            };
            finish(name, control, &[u8::from(black_box(ok))], &[1]);
        }
        ("std" | "low", "reject-c1" | "reject-c2" | "reject-salt") => {
            let part = match op {
                "reject-c1" => &c1,
                "reject-c2" => &c2,
                _ if P::SALT_LEN > 0 => &salt,
                _ => panic!("{name}: eFrodoKEM has no salt"),
            };
            let (count, ct, expected) = rejected(part);
            if form == "std" {
                decaps_std(&cases[count].sk, &ct, &expected);
            } else {
                decaps_low(&cases[count].keygen, &ct, &expected);
            }
        }
        ("std", "key") => {
            let r = row(file, |r| r.1 == Kind::Key);
            assert!(!r.7, "{name}: the witness row was accepted");
            let mut sk = cases[r.2].sk.clone();
            sk[r.3] ^= r.4;
            decaps_std(&sk, &cases[r.2].ct, &hex::decode(r.8).unwrap());
        }
        ("std", "from-bytes" | "from-bytes-out") => {
            let sk = Box::new(case.sk.clone());
            undefined(&sk[..sec]);
            undefined(&sk[s_t.clone()]);
            let k = if op == "from-bytes" {
                Box::new(StdSk::<P>::from_bytes(&sk).expect("decodes"))
            } else {
                let mut k = Box::new(StdSk::<P>::zeroized());
                StdSk::<P>::from_bytes_out(&sk, &mut k).expect("decodes");
                k
            };
            let mut out = Box::new([0u8; SK]);
            k.encode_out(&mut out);
            finish(name, control, &out[..], &case.sk);
        }
        ("low", "from-bytes" | "from-bytes-out") => {
            let seed = Box::new(case.keygen);
            undefined(&seed[..seed_secret]);
            let k = if op == "from-bytes" {
                Box::new(LowSk::<P>::from_bytes(&seed[..]).expect("decodes"))
            } else {
                let mut k = Box::new(LowSk::<P>::zeroized());
                LowSk::<P>::from_bytes_out(&seed[..], &mut k).expect("decodes");
                k
            };
            let mut out = Box::new([0u8; KG]);
            k.encode_out(&mut out);
            finish(name, control, &out[..], &case.keygen);
        }
        ("std", "encode" | "encode-out" | "clone") => {
            let k = std_key(&case.sk);
            undefined_std(&k, &case.sk);
            let mut out = Box::new([0u8; SK]);
            match op {
                "encode" => *out = k.encode(),
                "encode-out" => _ = k.encode_out(&mut out),
                _ => _ = k.clone().encode_out(&mut out),
            }
            finish(name, control, &out[..], &case.sk);
        }
        ("low", "encode" | "encode-out" | "clone" | "seed") => {
            let k = low_key(&case.keygen);
            undefined_low(&k, &case.keygen);
            let mut out = Box::new([0u8; KG]);
            match op {
                "encode" => *out = k.encode(),
                "encode-out" => _ = k.encode_out(&mut out),
                "clone" => _ = k.clone().encode_out(&mut out),
                _ => out.copy_from_slice(k.seed::<KG>().ref_to_bytes()),
            }
            finish(name, control, &out[..], &case.keygen);
        }
        ("low", "encode-full-sk" | "encode-full-sk-out") => {
            let k = low_key(&case.keygen);
            undefined_low(&k, &case.keygen);
            let mut out = Box::new([0u8; SK]);
            if op == "encode-full-sk" {
                *out = k.encode_full_sk::<SK>();
            } else {
                k.encode_full_sk_out(&mut out);
            }
            finish(name, control, &out[..], &case.sk);
        }
        ("low", "pk") => {
            let k = low_key(&case.keygen);
            undefined_low(&k, &case.keygen);
            let mut out = Box::new([0u8; PK]);
            k.pk().expect("a filled key").encode_out(&mut out);
            finish(name, control, &out[..], &case.pk);
        }
        ("std" | "low", "eq") => {
            // Against an equal key, and against the witness's first changed S^T (std) or a seed
            // with a changed bit of 𝑠𝑒𝑒𝑑𝑆𝐸 (low).
            let (equal, unequal) = if form == "std" {
                let r = row(file, |r| r.1 == Kind::Key);
                let mut other = cases[0].sk.clone();
                other[r.3] ^= r.4;
                let (a, b, c) = (std_key(&case.sk), std_key(&case.sk), std_key(&other));
                undefined_std(&a, &case.sk);
                undefined_std(&b, &case.sk);
                undefined_std(&c, &other);
                (black_box(*a == *b), black_box(*a == *c))
            } else {
                let mut other = case.keygen;
                other[sec] ^= 1;
                let (a, b, c) = (low_key(&case.keygen), low_key(&case.keygen), low_key(&other));
                undefined_low(&a, &case.keygen);
                undefined_low(&b, &case.keygen);
                undefined_low(&c, &other);
                (black_box(*a == *b), black_box(*a == *c))
            };
            let verdicts = Box::new([u8::from(equal), u8::from(unequal)]);
            finish(name, control, &verdicts[..], &[1, 0]);
        }
        _ => panic!("unknown scenario {name}"),
    }
}

/// A sampler that looks its result up in a table indexed by the undefined value, and a
/// comparison that stops at the first difference: memcheck must report both.
fn local_control(which: &str) {
    let secret = Box::new([0x5au8; 32]);
    undefined(&secret[..]);
    match which {
        "table-lookup" => {
            let table: Box<[i16; 256]> = Box::new(std::array::from_fn(|i| i as i16 - 128));
            let mut acc = 0i16;
            for &b in secret.iter() {
                acc = acc.wrapping_add(table[usize::from(black_box(b))]);
            }
            black_box(acc);
        }
        "early-exit" => {
            let other = Box::new([0x5au8; 32]);
            let mut equal = true;
            for (a, b) in black_box(&secret).iter().zip(other.iter()) {
                if a != b {
                    equal = false;
                    break;
                }
            }
            black_box(equal);
        }
        _ => panic!("unknown control {which}"),
    }
}

macro_rules! run_for {
    ($p:ty, $file:expr, $name:expr, $scenario:expr, $control:expr) => {
        run::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($file, $name, $scenario, $control)
    };
}

fn main() {
    let name = std::env::args().nth(1).expect("usage: memcheck <scenario>");
    if !client_request::running_on_valgrind() {
        eprintln!("not under valgrind: {name} runs, but nothing is checked");
    }
    let (control, rest) = match name.strip_prefix("control.") {
        Some(rest) => (true, rest),
        None => (false, name.as_str()),
    };
    let Some((set, scenario)) = rest.split_once('.') else {
        assert!(control, "unknown scenario {name}");
        local_control(rest);
        println!("control {name}: ran");
        return;
    };
    match set {
        "976aes" => run_for!(FrodoKEM976AESParams, "frodokem976aes.rsp", &name, scenario, control),
        "976shake" => {
            run_for!(FrodoKEM976SHAKEParams, "frodokem976shake.rsp", &name, scenario, control)
        }
        "1344aes" => {
            run_for!(FrodoKEM1344AESParams, "frodokem1344aes.rsp", &name, scenario, control)
        }
        "1344shake" => {
            run_for!(FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp", &name, scenario, control)
        }
        "e976aes" => {
            run_for!(eFrodoKEM976AESParams, "efrodokem976aes.rsp", &name, scenario, control)
        }
        "e976shake" => {
            run_for!(eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp", &name, scenario, control)
        }
        "e1344aes" => {
            run_for!(eFrodoKEM1344AESParams, "efrodokem1344aes.rsp", &name, scenario, control)
        }
        "e1344shake" => {
            run_for!(eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp", &name, scenario, control)
        }
        _ => panic!("unknown set in {name}"),
    }
    if control {
        println!("control {name}: ran");
    } else {
        println!("scenario {name}: ok");
    }
}
