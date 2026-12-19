//! Shared by the FrodoKEM test files: the NIST AES-256 CTR DRBG that drives the `.rsp`
//! known-answer files, a reader for those files, and the implicit-rejection rows
//! (`rejection_vectors`).

#![allow(dead_code)]

pub mod rejection_vectors;

use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, do_hazardous_operations};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_symmetric::aes::hazmat::AES256Internal;
use std::collections::HashMap;

/// The DRBG of the NIST PQC known-answer harness (`rng.c`, `randombytes_init` / `randombytes`):
/// SP 800-90A CTR_DRBG over AES-256 with no derivation function, no personalization string and
/// no reseeding, as bc-java's `NISTSecureRandom`.
///
/// Its output depends on how it is asked: each request ends with an update of the key and `V`,
/// so one request for 88 bytes is not two requests for 44. A test draws the randomness of each
/// operation in one request, as the harness that made the files did.
pub struct NistKatDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistKatDrbg {
    /// `randombytes_init(entropy_input, NULL, 256)`: Key and V zero, then an update with the
    /// 48-byte seed.
    pub fn new(seed: &[u8; 48]) -> Self {
        let mut drbg = Self { key: [0u8; 32], v: [0u8; 16] };
        drbg.update(Some(seed));
        drbg
    }

    fn cipher(&self) -> AES256Internal {
        let mut key = KeyMaterial::<32>::new();
        // Typed inside the hazardous window, where an all-zero key (the first update's) is not
        // re-typed `Zeroized`.
        do_hazardous_operations(&mut key, |key| {
            key.set_bytes_as_type(&self.key, KeyType::SymmetricCipherKey)?;
            key.set_security_strength(SecurityStrength::_256bit)
        })
        .expect("a 32-byte key with a 256-bit strength is accepted");
        <AES256Internal as KeyExpansion<32>>::new(&key).expect("a 256-bit symmetric key expands")
    }

    /// V as a 128-bit big-endian counter.
    fn increment_v(&mut self) {
        for byte in self.v.iter_mut().rev() {
            let (next, carry) = byte.overflowing_add(1);
            *byte = next;
            if !carry {
                break;
            }
        }
    }

    /// `AES256_CTR_DRBG_Update`: three blocks of keystream, XORed with the provided data if any,
    /// become the new Key ‖ V.
    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let cipher = self.cipher();
        let mut temp = [0u8; 48];
        for block in temp.chunks_exact_mut(16) {
            self.increment_v();
            let mut b = self.v;
            cipher.encrypt_block(&mut b);
            block.copy_from_slice(&b);
        }
        if let Some(provided) = provided {
            for (t, p) in temp.iter_mut().zip(provided) {
                *t ^= p;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    /// `randombytes(x, xlen)`: one request.
    pub fn random_bytes(&mut self, out: &mut [u8]) {
        let cipher = self.cipher();
        for chunk in out.chunks_mut(16) {
            self.increment_v();
            let mut b = self.v;
            cipher.encrypt_block(&mut b);
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        self.update(None);
    }
}

/// A known-answer case's randomness as its harness drew it: the DRBG seeded with the case's
/// `seed`, then 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 in one request and 𝑢 ‖ 𝑠𝑎𝑙𝑡 in another.
pub fn kat_randomness<const KG_LEN: usize, const ENC_LEN: usize>(
    case: &RspCase,
) -> ([u8; KG_LEN], [u8; ENC_LEN]) {
    let seed: [u8; 48] = case.bytes("seed").try_into().expect("a 48-byte seed");
    let mut drbg = NistKatDrbg::new(&seed);
    let mut keygen = [0u8; KG_LEN];
    drbg.random_bytes(&mut keygen);
    let mut encaps = [0u8; ENC_LEN];
    drbg.random_bytes(&mut encaps);
    (keygen, encaps)
}

/// `bytes` as a key-generation seed, or as supplied encapsulation randomness: typed
/// [`KeyType::Seed`] at `strength`, inside the hazardous window, since the known-answer DRBG is
/// not an RNG of the library's that could vouch for it.
pub fn seed<const N: usize>(bytes: &[u8; N], strength: SecurityStrength) -> KeyMaterial<N> {
    let mut seed = KeyMaterial::<N>::new();
    do_hazardous_operations(&mut seed, |seed| {
        seed.set_bytes_as_type(bytes, KeyType::Seed)?;
        seed.set_security_strength(strength)
    })
    .expect("a full-length seed accepts the parameter set's strength");
    seed
}

/// One case of a NIST `.rsp` KEM file: `count`, then hex fields by name.
pub struct RspCase {
    pub count: usize,
    fields: HashMap<String, String>,
}

impl RspCase {
    /// The hex field `name`, decoded.
    pub fn bytes(&self, name: &str) -> Vec<u8> {
        let hex = self
            .fields
            .get(name)
            .unwrap_or_else(|| panic!("count {}: no field {name}", self.count));
        hex::decode(hex).unwrap_or_else(|_| panic!("count {}: bad hex in {name}", self.count))
    }
}

/// The cases an `.rsp` file holds.
pub const KAT_CASES_IN_FILE: usize = 100;

/// The cases of a file that a build with debug assertions runs: its first three, which are also
/// the cases the implicit-rejection rows are made from.
pub const KAT_CASES_WITH_DEBUG_ASSERTIONS: usize = 3;

/// How many cases of each file the suites that walk a whole file run: all of them in an optimised
/// build, and [`KAT_CASES_WITH_DEBUG_ASSERTIONS`] with debug assertions on, where a FrodoKEM
/// operation is slow enough that eight files of 100 cases in four suites take tens of minutes.
/// CI runs the optimised build as well, so every case is run on every pull request.
pub const fn kat_cases_run() -> usize {
    if cfg!(debug_assertions) { KAT_CASES_WITH_DEBUG_ASSERTIONS } else { KAT_CASES_IN_FILE }
}

/// The first [`kat_cases_run`] cases of a file, which must hold [`KAT_CASES_IN_FILE`].
pub fn kat_cases<'a>(file: &str, cases: &'a [RspCase]) -> &'a [RspCase] {
    assert_eq!(cases.len(), KAT_CASES_IN_FILE, "{file}: cases in the file");
    &cases[..kat_cases_run()]
}

/// The cases of an `.rsp` file, in order.
pub fn parse_rsp(contents: &str) -> Vec<RspCase> {
    let mut cases: Vec<RspCase> = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        let Some((name, value)) = line.split_once(" = ") else { continue };
        if name == "count" {
            let count = value.parse().expect("count is a number");
            cases.push(RspCase { count, fields: HashMap::new() });
        } else if let Some(case) = cases.last_mut() {
            case.fields.insert(name.to_string(), value.to_string());
        }
    }
    cases
}
