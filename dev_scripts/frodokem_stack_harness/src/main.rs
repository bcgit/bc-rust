//! What FrodoKEM's two forms (bouncycastle_pqc::frodokem, and bouncycastle_pqc::frodokem_lowmemory
//! in [`low`]) leave on the dead stack, for `../check_frodokem_stack.sh`. For each operation the
//! stack below the call is painted, the operation run with everything it is handed and everything
//! it fills on the heap, and the dead stack copied out. Each operation runs once for each of
//! `FRODOKEM_STACK_KEYS` key sets (16 by default), whose keys, seeds and draws differ, and three
//! checks are made of the copies:
//!
//! - The zero criterion, for an operation that runs under the library's wipe: below a fixed top
//!   slice under the call (`TOP_SLICE`), where the entry point's and the wipe's frames lie, every
//!   byte must be zero, which the wipe wrote, or the paint, which nothing touched. On x86-64 one
//!   word below the wipe's array is a bounded exception under the rule `../stack_wipe_slot.rs`
//!   defines (rule S): a word in that fixed place
//!   that reads as a return address into this program's code and is the same with every key set.
//!   The rule does not prove which call left it. An operation that returns a value by value is
//!   held to the same: what is checked is the stack below the call, not the caller's result
//!   slot, which lies above it and which this harness does not read; that no copy of the value
//!   lies below the call is what was observed on the builds it has run on.
//! - The comparison: each run's copy must be the same as the first key set's, to the byte, but
//!   for pieces of what the operation makes public, a ciphertext or a public key
//!   ([`public::public_run`]). That needs no known value, so it reaches
//!   intermediates no search has a name for; it decides the top slice, and it decides an
//!   operation that touches nothing secret, which runs over key sets that differ only in 𝑠, so
//!   that nothing public differs at all.
//! - The search, a diagnostic: the 8-byte words of the secrets the operation handled (𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸,
//!   𝑧, S^T, 𝑢, 𝑠𝑒𝑒𝑑𝑆𝐸′, 𝑘, the shared secret) are looked for, to name what a failure is.
//!
//! Each operation runs with the callee- and caller-saved registers zero ([`scrubbed`]), so that a
//! word this program computed with is not saved to the stack by the operation's first frames.
//!
//! With `FRODOKEM_STACK_MEASURE` set it prints instead, for every operation that runs under a
//! wipe, how deep below the call it wrote, and how deep it left anything neither zero nor the
//! paint, over the key sets: run over a copy of the library with its wipe sizes set to zero, as
//! `check_frodokem_stack.sh` builds one, the second is the depth a wipe must clear. With
//! `FRODOKEM_STACK_DEPTHS` naming such a file, each such operation's reach, the zero interval
//! that runs down from the top slice, must reach that depth below the call and `MARGIN_PERCENT`
//! of it again, rounded up, with every key set; the least reach decides. Where the zero interval
//! begins, inferred from its top, is printed as a diagnostic and does not enter the check. Each
//! such line also prints a record, `record reach R need N slack S line LABEL`, which the script
//! reads.
//! In the measuring run only, and on x86-64 only, one word is left out of the depth: on that
//! target a wipe nested inside the operation (Keccak's) writes its frame through a `memcpy` call,
//! whose return address stays directly below the nested wipe's zeros. The deepest word a capture
//! leaves is excepted, once per capture, only if it is a return address into this program's code
//! by rule S's test, the word below it is the paint, and directly above it lie at most one paint
//! word and then a zero run of exactly a listed nested wipe's length ([`INNER_WIPE_RUNS`]), with
//! the same value with every key set; the depth is then the deepest residue above that run.
//! Each excepted line is printed (`excepted LABEL: ...`, and its depth line carries the word, the
//! run and the depth with the word), then a summary with the distinct (run, address low 12 bits)
//! pairs, then the exception's controls. Any line it would except off x86-64 fails, and so does
//! any capture it would except in a run against depths (`FRODOKEM_STACK_DEPTHS`): the shipped
//! build's zero criterion has no such exception. On x86-64 a count of zero passes.
//! `FRODOKEM_STACK_NO_EXCEPTION` turns it off, reporting what it would have excepted.
//! An operation that leaves nothing below the top slice without its wipe is shallow, and the
//! comparison decides it if its wipe has no size (the guard then clears only the 128 bytes under
//! its entry point). One whose wipe has a size is held to the same requirement and prints a record
//! whatever its depth: where its zeros end above the top slice, its reach is the bottom of the
//! first run of at least [`GUARD_RUN`] zero bytes below the call, the run every guard leaves
//! under the frames above it ([`Scan::near_extent`]). A wiped operation the file has no depth
//! for, and a depth in the file no operation took, fail.
//!
//! `FRODOKEM_STACK_ONLY` runs one line, named by its exact label, and the controls.
//! `FRODOKEM_STACK_SETS` runs the lines of the parameter sets it names and the controls: a
//! comma-separated list of `FORM NAME` (`std FrodoKEM-976-SHAKE`, `low eFrodoKEM-1344-AES`), so
//! that the sets can be run side by side. A depth of another set is then not looked for.
//!
//! The library has one AES path, the bit-sliced one, so there is no second backend to run here.
//!
//! Built with the `fips` feature, the same operations run through the FIPS 140-3 gates:
//! FrodoKEM's, the module-wide one, asked below each wipe, and those of the SHAKE and AES under
//! it, whose self-tests are run before the first line ([`self_tests`]).
//!
//! Controls: nothing run must leave nothing, and the same stack twice; four coefficients of S^T
//! left in a frame must fail the zero criterion and differ between two keys; and a two-byte
//! secret left after eight public bytes must fail the comparison although the public bytes are
//! allowed, since the allowance for a short last piece must not cover a secret tail.
//!
//!   target/release/frodokem_stack_harness
//!
//! One line per check, `ok` or `FAIL`; the exit status is 1 if anything failed, 2 if nothing failed
//! but the run is not a full one (fewer than 16 key sets, `FRODOKEM_STACK_ONLY`,
//! `FRODOKEM_STACK_SETS`, or no depths to check against), 4 if a setting does not parse, and 0 otherwise.
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    Hash, KEMDecapsulator, KEMEncapsulator, KeyPairFromSeed, KeyPairGenerator, PrivateKey,
    PublicKey, RNG, XOF, XOFSqueezer,
};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM, FrodoKEMPrivateKey, FrodoKEMPrivateKeyExpanded,
    FrodoKEMPublicKeyExpanded, FrodoKEMTrait, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen,
    SharedSecretLen,
};
use std::collections::{HashMap, HashSet};
use std::hint::black_box;

mod low;
#[path = "../../stack_public_run.rs"]
mod public;
#[path = "../../stack_scrubbed_call.rs"]
mod scrubbed;
#[path = "../../stack_wipe_slot.rs"]
mod slot;

/// The parameter sets, by the name their lines carry.
const SET_NAMES: &[&str] = &[
    "FrodoKEM-976-SHAKE", "FrodoKEM-1344-SHAKE", "eFrodoKEM-976-SHAKE", "eFrodoKEM-1344-SHAKE",
    "FrodoKEM-976-AES", "FrodoKEM-1344-AES", "eFrodoKEM-976-AES", "eFrodoKEM-1344-AES",
];

/// The operations whose wipe has no size: the guard clears only the 128 bytes under the entry
/// point, and no call is made below an array, so no slot is left. A sized wipe whose zeros end
/// inside the top slice may or may not leave one, as the compiler zeroes its array; the slot
/// count ([`count_check`]) leaves such a line out either way.
/// Each form's own, by its label's form word: one listed for one form does not excuse the other.
const ZERO_SIZE_OPS: &[(&str, &str)] = &[
    ("std", "encode_out"),
    ("std", "PartialEq::eq (equal)"),
    ("std", "PartialEq::eq (unequal)"),
    ("low", "encode_out"),
    ("low", "PartialEq::eq (equal)"),
    ("low", "PartialEq::eq (unequal)"),
];

/// How far below the call the stack is painted and checked: more than the deepest operation
/// here (key generation checked against an encoding, by value, for FrodoKEM-1344, which holds two
/// keys and returns a third, about 250 KB without its wipe).
const DEPTH: usize = 512 * 1024;
/// The gap between the frame that takes the copy and the operation's first frame.
const PAD: usize = 16 * 1024;
const PAINT: u8 = 0xA5;
/// The top of the stack below the call that the zero criterion leaves to the comparison: the
/// frames of the closure, the trait methods and the entry point that holds the wipe, which lie
/// above the wipe's reach.
const TOP_SLICE: usize = 1024;
/// The least zero run a guard leaves directly below the frames above it, whatever its size: the
/// 128 bytes it clears under its entry point.
const GUARD_RUN: usize = 128;
/// The headroom a wipe must have over the deepest the operation leaves without it, as a share
/// of that depth below the call.
const MARGIN_PERCENT: usize = 25;

#[inline(never)]
fn paint() {
    let mut frame = [PAINT; DEPTH + PAD];
    black_box(&mut frame);
}

/// Runs `f` with its frames starting `PAD` below this one, so that the frame of [`snapshot`]
/// does not land on them. `f` is the tail call, so that what it returns by value is written
/// straight to where the caller of [`measure`] keeps it.
#[inline(never)]
fn run_deep<T>(f: impl FnOnce() -> T) -> T {
    let mut pad = [0u8; PAD];
    black_box(&mut pad);
    f()
}

/// Copies the `DEPTH` bytes below this frame into `buf`, lowest address first.
#[inline(never)]
fn snapshot(buf: &mut [u8]) {
    let marker = 0u8;
    let top = black_box(&raw const marker as usize) & !15;
    let base = top - DEPTH;
    for (i, b) in buf.iter_mut().enumerate() {
        // SAFETY: none that Rust would recognise: this reads the stack below the current
        // frame, which no live object owns. It is what this program exists to do. The pages
        // are mapped, `paint` having written every byte of them, and nothing else writes below
        // the stack pointer of a thread that takes no signal.
        *b = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
}

#[inline(never)]
fn measure<T>(buf: &mut [u8], f: impl FnOnce() -> T) -> T {
    paint();
    let result = run_deep(f);
    snapshot(buf);
    result
}

/// The deep leak the control looks for: [`leak`] 4 KiB below the call, under the top slice.
#[inline(never)]
fn leak_deep(value: &[u8; 10]) {
    let pad = [0u8; 4096];
    black_box(&pad);
    leak(value);
}

/// The leak the controls look for, left in a frame as it is.
#[inline(never)]
fn leak(value: &[u8; 10]) {
    let mut local = *value;
    black_box(&mut local);
}

/// An RNG that writes what it is asked for and then reports one byte fewer: a short draw, which
/// the library refuses after the bytes are in its buffer.
struct ShortRng(u8);

impl RNG for ShortRng {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("not drawn"))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        for (j, b) in out.iter_mut().enumerate() {
            *b = (j as u8).wrapping_mul(29).wrapping_add(self.0);
        }
        Ok(out.len() - 1)
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("not drawn"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// A named secret, as the bytes it would be in memory.
type Values = Vec<(String, Vec<u8>)>;

/// How a line is checked.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Runs under a wipe and returns nothing secret by value: the zero criterion, the depth
    /// check and the comparison.
    Wiped,
    /// Runs under a wipe and returns a value by value, which the library writes to the caller's
    /// slot, above the region: held as `Wiped`, with nothing of the value allowed below the call.
    ByValue,
    /// Touches nothing secret, for the reason given: the comparison alone, over key sets that
    /// differ only in 𝑠.
    Public(&'static str),
}

/// What one run of a line gives the checks: the secrets to search for, and what it makes public,
/// which the comparison allows.
struct Out {
    values: Values,
    public: Vec<u8>,
}

struct Scan {
    buf: Vec<u8>,
    first: Vec<u8>,
    failures: usize,
    measuring: bool,
    /// From `FRODOKEM_STACK_DEPTHS`: the depth each wiped operation writes to without its wipe,
    /// the greatest of those the file gives it.
    depths: Option<HashMap<String, usize>>,
    consumed: HashSet<String>,
    keys: usize,
    /// From `FRODOKEM_STACK_ONLY`: the one line to run, by its exact label.
    only: Option<String>,
    /// From `FRODOKEM_STACK_SETS`: the parameter sets to run, each as `FORM NAME`.
    sets: Option<Vec<String>>,
    /// The lines whose slot was excepted with every key set, those whose zeros reached past the
    /// top slice with no word below them and nothing written there with every key set, the
    /// lines whose wipe has a size, and those of them whose zeros end inside the top slice with
    /// every key set.
    excepted: HashSet<String>,
    wordless: HashSet<String>,
    sized: HashSet<String>,
    shallow_sized: HashSet<String>,
    /// A capture with an excepted slot, and its zero interval's reach, for the controls.
    sample: Option<(Vec<u8>, usize)>,
    /// The measuring run's inner-wipe exception ([`inner_word`]): whether it is applied
    /// (`FRODOKEM_STACK_NO_EXCEPTION` unset), the lines it excepted, the distinct (run, low 12
    /// bits of the address) pairs, and a capture it excepted, for its controls.
    inner_on: bool,
    inner_lines: usize,
    inner_pairs: std::collections::BTreeSet<(usize, u64)>,
    inner_sample: Option<Vec<u8>>,
}

impl Scan {
    fn new(keys: usize) -> Self {
        let depths = std::env::var("FRODOKEM_STACK_DEPTHS").ok().map(|path| {
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                println!("error: FRODOKEM_STACK_DEPTHS={path:?}: {e}");
                std::process::exit(4)
            });
            let mut depths: HashMap<String, usize> = HashMap::new();
            for line in text.lines() {
                let Some(rest) = line.strip_prefix("depth ") else { continue };
                // The depth taken is the residue, the deepest byte left neither zero nor the
                // paint: what the wipe must clear. Zero bytes written below it, the wipe's own
                // among them, need no clearing.
                let parsed = rest.split_once(": used ").and_then(|(name, numbers)| {
                    let residue = numbers.split_once(" residue ")?.1;
                    Some((name.to_string(), residue.split_whitespace().next()?.parse().ok()?))
                });
                let Some((name, used)) = parsed else {
                    println!("error: FRODOKEM_STACK_DEPTHS: a line that does not parse: {line}");
                    std::process::exit(4)
                };
                // A depth this program cannot have measured: it reads `DEPTH - PAD` bytes below
                // the call and no further.
                if used > DEPTH - PAD {
                    println!(
                        "error: FRODOKEM_STACK_DEPTHS: {name}: {used} bytes, deeper than the {} \
                         this harness reads",
                        DEPTH - PAD
                    );
                    std::process::exit(4)
                }
                let d = depths.entry(name).or_insert(0);
                *d = (*d).max(used);
            }
            if depths.is_empty() {
                println!("error: FRODOKEM_STACK_DEPTHS names a file with no depths in it");
                std::process::exit(4)
            }
            depths
        });
        Self {
            buf: vec![0u8; DEPTH],
            first: vec![0u8; DEPTH],
            failures: 0,
            measuring: std::env::var_os("FRODOKEM_STACK_MEASURE").is_some(),
            depths,
            consumed: HashSet::new(),
            keys,
            only: std::env::var("FRODOKEM_STACK_ONLY").ok(),
            sets: std::env::var("FRODOKEM_STACK_SETS").ok().map(|list| {
                let sets: Vec<String> = list.split(',').map(str::to_string).collect();
                for set in &sets {
                    let known = set.split_once(' ').is_some_and(|(form, name)| {
                        ["std", "low"].contains(&form) && SET_NAMES.contains(&name)
                    });
                    if !known {
                        println!("error: FRODOKEM_STACK_SETS: {set:?} is not FORM NAME");
                        std::process::exit(4)
                    }
                }
                sets
            }),
            excepted: HashSet::new(),
            wordless: HashSet::new(),
            shallow_sized: HashSet::new(),
            sized: HashSet::new(),
            sample: None,
            inner_on: std::env::var_os("FRODOKEM_STACK_NO_EXCEPTION").is_none(),
            inner_lines: 0,
            inner_pairs: Default::default(),
            inner_sample: None,
        }
    }

    /// Whether the lines of parameter set `name` in form `form` (`std` or `low`) are run.
    fn selected(&self, form: &str, name: &str) -> bool {
        self.sets.as_ref().is_none_or(|sets| sets.iter().any(|s| *s == format!("{form} {name}")))
    }

    fn fail(&mut self, line: String) {
        println!("FAIL {line}");
        self.failures += 1;
    }

    /// Paints, runs `f` and copies the stack out, with the registers zero ([`scrubbed`]).
    fn run<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let mut result = None;
        let buf = &mut self.buf;
        scrubbed::call(|| {
            paint();
            result = Some(measure(buf, f));
        });
        result.unwrap()
    }

    /// How many bytes below the call the byte at `i` lies.
    fn below(i: usize) -> usize {
        (DEPTH - i).saturating_sub(PAD)
    }

    /// The index of the byte `depth` bytes below the call.
    fn at(depth: usize) -> usize {
        DEPTH - PAD - depth
    }

    /// The deepest byte below the call the last run wrote (not the paint), the deepest it left
    /// neither zero nor the paint, and the zero interval that holds the first zero byte at or
    /// below the top slice, as the depths of its bottom and top: how far the wipe reaches and
    /// where it began, which may be above the top slice. A zero byte below that interval, past
    /// paint or anything else, does not count to the reach. The start is inferred from the top
    /// of the zero run, not known: zero bytes the frames above the wipe left adjoining it (a
    /// zero word, the zero high bytes of an address) count to it, so it may lie a few bytes to
    /// some tens of bytes above where the wipe's frame begins.
    fn extent(&self) -> (usize, usize, usize, usize) {
        let used = self.buf.iter().position(|b| *b != PAINT).map(Self::below).unwrap_or(0);
        let residue =
            self.buf.iter().position(|b| *b != PAINT && *b != 0).map(Self::below).unwrap_or(0);
        let mut i = Self::at(TOP_SLICE);
        while i > 0 && self.buf[i] != 0 {
            i -= 1;
        }
        if self.buf[i] != 0 {
            return (used, residue, 0, 0);
        }
        // Where the wipe begins: the top of this zero run, which may lie above the top slice.
        let mut j = i;
        while j + 1 < Self::at(0) && self.buf[j + 1] == 0 {
            j += 1;
        }
        let top = Self::below(j);
        while i > 0 && self.buf[i - 1] == 0 {
            i -= 1;
        }
        (used, residue, Self::below(i), top)
    }

    /// The first run of at least [`GUARD_RUN`] zero bytes below the call whose top lies within
    /// the top slice, as the depths of its deepest byte and its top, or (0, 0): the reach of a
    /// sized wipe whose zeros end above the top slice, where [`Self::extent`] finds none. A run
    /// in the frames above the wipe would be found first and give a shallower reach, never a
    /// deeper one. [`Self::extent`] is tried first, so a shallow sized operation that itself left
    /// a zero byte below the top slice would be given the run holding it as its reach, not this;
    /// none does on the builds this has run on.
    fn near_extent(&self) -> (usize, usize) {
        let mut d = 0;
        while d < TOP_SLICE {
            if self.buf[Self::at(d)] != 0 {
                d += 1;
                continue;
            }
            let mut e = d;
            while e < DEPTH - PAD && self.buf[Self::at(e + 1)] == 0 {
                e += 1;
            }
            if e + 1 - d >= GUARD_RUN {
                return (e, d);
            }
            d = e + 1;
        }
        (0, 0)
    }

    /// The search: for each of `values`, how many of its 8-byte words lie in the stack used.
    fn search(&self, values: &Values) -> Vec<String> {
        let lowest = self.buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
        let mut windows: HashSet<&[u8]> = HashSet::new();
        for i in lowest..DEPTH.saturating_sub(7) {
            windows.insert(&self.buf[i..i + 8]);
        }
        let mut found = Vec::new();
        for (name, image) in values {
            let mut words: Vec<&[u8]> = image.chunks_exact(8).collect();
            words.retain(|w| w.iter().any(|b| *b != w[0]));
            let hits = words.iter().filter(|w| windows.contains(*w)).count();
            if hits > 0 {
                found.push(format!("{name}: {hits} of {} words", words.len()));
            }
        }
        found
    }

    /// The zero criterion over the last run (`judge`), with the wipe's zeros reaching `reach`.
    fn zero_violations(
        &self,
        reach: usize,
        expected: Option<(usize, u64)>,
    ) -> (usize, usize, Option<(usize, u64)>) {
        judge(&self.buf, reach, expected)
    }

    /// The bytes in which the last run's stack is not the first key set's, leaving out pieces
    /// of `public` and `public_first` ([`public::public_run`]), and how far below the call the
    /// furthest of them is.
    fn differences(&self, public_first: &[u8], public: &[u8]) -> (usize, usize) {
        let lowest = |buf: &[u8]| buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
        let start = lowest(&self.first).min(lowest(&self.buf));
        let both = public_first.len() == public.len() && !public.is_empty();
        let (mut count, mut furthest) = (0, 0);
        let mut i = start;
        while i < DEPTH {
            if self.first[i] == self.buf[i] {
                i += 1;
                continue;
            }
            let mut end = i;
            while end < DEPTH && self.first[end] != self.buf[end] {
                end += 1;
            }
            if !(both
                && public::public_run(&self.first, &self.buf, i, end, public_first, public, &[]))
            {
                if detail() {
                    println!(
                        "       {} bytes differ {} bytes below the call",
                        end - i,
                        Self::below(i)
                    );
                }
                count += end - i;
                furthest = furthest.max(Self::below(i));
            }
            i = end;
        }
        (count, furthest)
    }

    /// The measuring run's depth for a line whose key sets' inner-wipe words are `words` and
    /// whose deepest residue over them is `residue`: on x86-64, with the exception on and
    /// [`inner_line`] excepting the line, the deepest residue above the run; otherwise
    /// `residue`. Reports what it excepted, and fails if it would except off x86-64. Returns the
    /// depth and the note the depth line carries.
    fn inner_exception(
        &mut self,
        operation: &str,
        words: &[Result<InnerWord, String>],
        residue: usize,
    ) -> (usize, String) {
        let Some(line) = inner_line(words) else { return (residue, String::new()) };
        if !cfg!(target_arch = "x86_64") {
            self.fail(format!(
                "exception {operation}: the inner-wipe exception would fire off x86-64, at \
                 {:#x}",
                line[0].value
            ));
            return (residue, String::new());
        }
        let span = |f: fn(&InnerWord) -> usize| {
            let (lo, hi) = (line.iter().map(f).min().unwrap(), line.iter().map(f).max().unwrap());
            if lo == hi { format!("{lo}") } else { format!("{lo}-{hi}") }
        };
        let (below, run, paint) = (span(|w| w.below), span(|w| w.run), span(|w| w.paint_words));
        let counted = line.iter().map(|w| w.residue_above).max().unwrap();
        let value = line[0].value;
        if !self.inner_on {
            println!(
                "exception off {operation}: would except one word {below} bytes below the call, \
                 {value:#x}, under {paint} paint words and {run} zero bytes; residue {residue}"
            );
            return (residue, String::new());
        }
        self.inner_lines += 1;
        for w in &line {
            self.inner_pairs.insert((w.run, w.value & 0xfff));
        }
        if self.inner_sample.is_none() {
            self.inner_sample = Some(self.buf.clone());
        }
        println!(
            "excepted {operation}: one word {below} bytes below the call, {value:#x} (file address \
             {}), a return address into this program's code, the same with {} of {} key sets, \
             under {paint} paint words and {run} zero bytes; residue {counted} above the run, \
             {residue} with it",
            file_address(value).map_or("unknown".to_string(), |a| format!("{a:#x}")),
            line.len(),
            self.keys
        );
        (counted, format!(" excepted {below} value {value:#x} run {run} raw {residue}"))
    }

    /// Runs one line over every key set: `f` sets up and runs the operation for key set `i`.
    fn line(&mut self, operation: &str, kind: Kind, mut f: impl FnMut(&mut Scan, usize) -> Out) {
        if self.only.as_ref().is_some_and(|only| only != operation) {
            return;
        }
        let wiped = !matches!(kind, Kind::Public(_));
        let sized = wiped
            && !ZERO_SIZE_OPS
                .iter()
                .any(|(form, op)| operation.ends_with(&format!(" {form} {op}")));
        let mut first_public = Vec::new();
        let (mut used, mut residue, mut reach, mut wipe_top) = (0, 0, usize::MAX, 0);
        // Each key set's reach and start, for the depth check, which judges each on its own.
        let mut extents: Vec<(usize, usize)> = Vec::new();
        let (mut zero_keys, mut zero_bad, mut zero_deepest) = (0, 0, 0);
        // The excepted slot (`slot::slot`) the line's first key set had, and how many had it.
        let (mut edge, mut edge_keys): (Option<(usize, u64)>, usize) = (None, 0);
        // How many key sets left zeros ending inside the top slice, where no slot is looked for,
        // and how many left zeros past it with no word and nothing written below them.
        let mut shallow_keys = 0;
        let mut wordless_keys = 0;
        let (mut diff_keys, mut diff_count, mut diff_furthest) = (0, 0, 0);
        let mut found: Vec<String> = Vec::new();
        // Each key set's inner-wipe word (`inner_word`), and how many key sets of a checking
        // run against depths had one, which must be none.
        let mut inner: Vec<Result<InnerWord, String>> = Vec::new();
        let mut inner_outside = 0;
        for i in 0..self.keys {
            let out = f(self, i);
            if wiped {
                let word = inner_word(&self.buf, INNER_WIPE_RUNS);
                inner_outside +=
                    usize::from(!self.measuring && self.depths.is_some() && word.is_ok());
                inner.push(word);
                let (u, r, z, t) = self.extent();
                used = used.max(u);
                residue = residue.max(r);
                reach = reach.min(z);
                wipe_top = wipe_top.max(t);
                // A sized wipe whose zeros end above the top slice is measured from the call.
                let shallow = sized && z == 0;
                shallow_keys += usize::from(shallow);
                let (z, t) = if shallow { self.near_extent() } else { (z, t) };
                extents.push((z, t));
                if !self.measuring {
                    // The slot is looked for only below a wipe that reaches past the top slice.
                    let slot_reach = if shallow { 0 } else { z };
                    let (bad, deepest, slot) = self.zero_violations(slot_reach, edge);
                    if slot.is_some() && bad == 0 && self.sample.is_none() && z > TOP_SLICE {
                        self.sample = Some((self.buf.clone(), z));
                    }
                    if slot.is_some() {
                        edge = slot;
                        edge_keys += 1;
                    } else if !shallow && z > 0 && bad == 0 {
                        wordless_keys += 1;
                    }
                    if bad > 0 {
                        zero_keys += 1;
                        zero_bad = zero_bad.max(bad);
                        zero_deepest = zero_deepest.max(deepest);
                        if found.is_empty() {
                            found = self.search(&out.values);
                        }
                    }
                }
            }
            if i == 0 {
                self.first.copy_from_slice(&self.buf);
                first_public = out.public;
            } else if !self.measuring {
                let (count, furthest) = self.differences(&first_public, &out.public);
                if count > 0 {
                    diff_keys += 1;
                    diff_count = diff_count.max(count);
                    diff_furthest = diff_furthest.max(furthest);
                }
            }
        }
        if self.measuring {
            if wiped {
                let (counted, note) = self.inner_exception(operation, &inner, residue);
                println!(
                    "depth {operation}: used {used} residue {counted} zero-to {reach} zero-from \
                     {wipe_top}{note}"
                );
            }
            return;
        }
        if inner_outside > 0 {
            self.fail(format!(
                "exception {operation}: with {inner_outside} of {} key sets the inner-wipe \
                 exception would fire outside the measuring run",
                self.keys
            ));
        }
        let keys = self.keys;
        let by_value = if kind == Kind::ByValue {
            "; a by-value form: the caller's result slot lies above the region and is not read"
        } else {
            ""
        };
        if wiped {
            // A line is excepted only if every key set had the same slot; it is then counted.
            if edge.is_some() && edge_keys == keys {
                self.excepted.insert(operation.to_string());
            }
            if sized && wordless_keys == keys {
                self.wordless.insert(operation.to_string());
                // For check_frodokem_stack.sh, which requires this line's wipe-off control.
                println!("record wordless {operation}");
            }
            if sized {
                self.sized.insert(operation.to_string());
                // Shallow only if every key set's zeros end inside the top slice: a line deep
                // with some key sets is counted, and must then have its slot with all of them.
                if shallow_keys == keys {
                    self.shallow_sized.insert(operation.to_string());
                }
            }
            let excepted = match edge {
                Some((below, value)) => format!(
                    "; excepted under rule S with {edge_keys} of {keys} key sets: one word \
                     {below} bytes below the wipe's array that reads as a return address into \
                     this program's code, {value:#x}{}",
                    if below == 16 {
                        ", the 8 bytes between it and the array untouched"
                    } else {
                        ""
                    }
                ),
                None => String::new(),
            };
            if zero_keys == 0 {
                println!(
                    "ok   zero {operation}: zero or untouched below {TOP_SLICE} bytes{by_value}{excepted}"
                );
            } else {
                self.fail(format!(
                    "zero {operation}: with {zero_keys} of {keys} key sets, up to {zero_bad} bytes \
                     below the top slice neither wiped nor untouched, the deepest {zero_deepest} \
                     bytes under the call; secrets found: {}",
                    if found.is_empty() { "none named".to_string() } else { found.join(", ") }
                ));
            }
            match self.depths.as_ref().map(|d| d.get(operation).copied()) {
                None => {}
                Some(None) => {
                    self.fail(format!("depth {operation}: no depth was measured for it"));
                }
                Some(Some(depth)) if depth <= TOP_SLICE && !sized => {
                    self.consumed.insert(operation.to_string());
                    println!(
                        "ok   depth {operation}: shallow: without its wipe it leaves nothing below \
                         the top slice (to {depth} bytes), so the comparison decides it"
                    );
                }
                Some(Some(depth)) => {
                    self.consumed.insert(operation.to_string());
                    // Every key set must reach the requirement, which is measured from the
                    // call; the least reach over the key sets decides. The start is printed as
                    // a diagnostic only.
                    let needed = required_reach(depth);
                    let (z, t, failing) = least_reach(needed, &extents);
                    let slack = z as i64 - needed as i64;
                    // A sized wipe must be seen to run: where the control leaves nothing, the
                    // requirement is 0 and a reach of 0 would meet it.
                    let unwiped = extents.iter().filter(|&&(z, _)| z == 0).count();
                    if unwiped > 0 {
                        self.fail(format!(
                            "wiped {operation}: with {unwiped} of {keys} key sets no zero run of \
                             {GUARD_RUN} bytes or more lies below the call, though its wipe has a \
                             size"
                        ));
                    }
                    // The record `check_frodokem_stack.sh` reads, one per sized line: the least
                    // reach over the key sets, the requirement and the slack, then the label.
                    println!("record reach {z} need {needed} slack {slack} line {operation}");
                    if failing == 0 {
                        println!(
                            "ok   depth {operation}: slack {slack} bytes: the least reach over \
                             {keys} key sets is {z} bytes, at least {needed} ({depth} unwiped \
                             and {MARGIN_PERCENT}% of it, rounded up); that key set's zeros \
                             begin {t} bytes below the call"
                        );
                    } else {
                        self.fail(format!(
                            "depth {operation}: with {failing} of {keys} key sets the wipe falls \
                             short; the least reach is {z} bytes, under {needed} ({depth} \
                             unwiped and {MARGIN_PERCENT}% of it, rounded up), slack {slack}; \
                             that key set's zeros begin {t} bytes below the call"
                        ));
                    }
                }
            }
        }
        let decided = match kind {
            Kind::Public(why) => format!("; public only: {why}"),
            _ => by_value.to_string(),
        };
        if diff_keys == 0 {
            println!("ok   same {operation}: the same stack over {keys} key sets{decided}");
        } else {
            self.fail(format!(
                "same {operation}: with {diff_keys} of {} key sets, up to {diff_count} bytes \
                 differ from the first's, the furthest {diff_furthest} bytes below the call",
                keys - 1
            ));
        }
    }
}

/// How far below the call a wipe must reach for an operation that leaves anything down to
/// `depth` bytes below the call without it: that depth and `MARGIN_PERCENT` of it, rounded up.
fn required_reach(depth: usize) -> usize {
    depth + (depth * MARGIN_PERCENT).div_ceil(100)
}

/// The least reach over a line's key sets, each a (reach, start) pair from [`Scan::extent`],
/// with that key set's start, and how many key sets reach less than `needed`. No key sets at
/// all count as one falling short.
fn least_reach(needed: usize, extents: &[(usize, usize)]) -> (usize, usize, usize) {
    let (z, t) = extents.iter().copied().min_by_key(|&(z, _)| z).unwrap_or((0, 0));
    let failing = extents.iter().filter(|&&(z, _)| z < needed).count();
    (z, t, failing.max(usize::from(extents.is_empty())))
}

/// The zero runs, in bytes, that a `wipe_frame` nested inside a FrodoKEM operation leaves in the
/// control build: one per instance linked into this harness other than FrodoKEM's own, whose
/// sizes the control sets to zero. Keccak's (`wipe_frame::<u64, 0, 96>`, `WIPED_STACK_WORDS` in
/// `crypto/digest/src/sha3/keccak.rs`) is the one; `MARGIN_WORDS` is zero in every copy the script
/// builds, so its frame is its 96 words.
const INNER_WIPE_RUNS: &[usize] = &[96 * 8];

/// The deepest word a control capture leaves when it is the return address of the `memcpy` call
/// by which a nested wipe writes its frame on x86-64, and the residue above that wipe's zeros.
#[derive(Clone, Copy, PartialEq, Debug)]
struct InnerWord {
    /// How many bytes below the call the word lies, and its value.
    below: usize,
    value: u64,
    /// Paint words between it and the zero run (0 or 1), and the run's length in bytes.
    paint_words: usize,
    run: usize,
    /// The deepest byte above the run that is neither zero nor the paint, as a depth below the
    /// call, or 0.
    residue_above: usize,
}

/// The inner-wipe exception over one capture: the deepest byte that is neither zero nor the
/// paint must lie in a word that (i) is a return address into this program's code by rule S's
/// test (`slot::is_return_address`); (iv) has only the paint in the word below it; and (iii) has
/// directly above it at most one paint word and then a run of zero words whose length is one of
/// `runs`. Rule (ii), the same value with every key set, is [`inner_line`]'s. Applied once per
/// capture: a second nested wipe's word above the run is residue. Returns why not, if not.
fn inner_word(buf: &[u8], runs: &[usize]) -> Result<InnerWord, String> {
    let marked = |k: usize| buf[k] != 0 && buf[k] != PAINT;
    let k = (0..buf.len()).find(|&k| marked(k)).ok_or("nothing left")?;
    let word = k & !7;
    let is =
        |at: usize, byte: u8| buf.get(at..at + 8).is_some_and(|w| w.iter().all(|b| *b == byte));
    if word < 8 || !is(word - 8, PAINT) {
        return Err("the word below it is not the paint".into());
    }
    let value = u64::from_le_bytes(buf[word..word + 8].try_into().unwrap());
    slot::is_return_address(value)?;
    let mut p = word + 8;
    let paint_words = usize::from(is(p, PAINT));
    p += 8 * paint_words;
    let mut q = p;
    while is(q, 0) {
        q += 8;
    }
    if !runs.contains(&(q - p)) {
        return Err(format!("a zero run of {} bytes above it, not a listed wipe's", q - p));
    }
    let residue_above = (q..buf.len()).find(|&k| marked(k)).map(Scan::below).unwrap_or(0);
    Ok(InnerWord { below: Scan::below(word), value, paint_words, run: q - p, residue_above })
}

/// `value` as an address in this program's file, for `nm` or `addr2line`: less the lowest address
/// at which `/proc/self/maps` maps the file `/proc/self/exe` names at offset 0, its load base. None
/// where that cannot be read.
fn file_address(value: u64) -> Option<u64> {
    let exe = std::fs::canonicalize("/proc/self/exe").ok()?;
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    let base = maps
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let lo = u64::from_str_radix(f.first()?.split('-').next()?, 16).ok()?;
            (f.get(2)? == &"00000000" && std::path::Path::new(f.get(5)?) == exe).then_some(lo)
        })
        .min()?;
    value.checked_sub(base)
}

/// One line's exception, over its key sets' [`inner_word`] results: the words, if every key set
/// has one and all have the same value (rule ii); otherwise none, and the line is counted whole.
fn inner_line(words: &[Result<InnerWord, String>]) -> Option<Vec<InnerWord>> {
    let words: Vec<InnerWord> = words.iter().map(|w| w.clone().ok()).collect::<Option<_>>()?;
    (!words.is_empty() && words.iter().all(|w| w.value == words[0].value)).then_some(words)
}

/// The zero criterion over `buf`, a painted capture whose wipe's zero interval reaches `reach`
/// bytes down: how many bytes below the top slice are neither zero, the paint nor the excepted
/// slot (`slot::slot`, at the offset and with the value `expected`, an earlier key set's, if
/// given), and the deepest of them; and the slot, as (bytes below the boundary, value), if it
/// was excepted.
fn judge(
    buf: &[u8],
    reach: usize,
    expected: Option<(usize, u64)>,
) -> (usize, usize, Option<(usize, u64)>) {
    let slot = (reach > 0)
        .then(|| slot::slot(buf, Scan::at(reach), PAINT).ok())
        .flatten()
        .filter(|s| expected.is_none_or(|x| (s.below, s.value) == x));
    let written = |k: usize| {
        buf[k] != 0 && buf[k] != PAINT && !slot.is_some_and(|s| (s.word..s.word + 8).contains(&k))
    };
    let below: Vec<usize> = (0..Scan::at(TOP_SLICE)).filter(|&k| written(k)).collect();
    (
        below.len(),
        below.first().map(|&k| Scan::below(k)).unwrap_or(0),
        slot.map(|s| (s.below, s.value)),
    )
}

/// The count of excepted lines (`slot`): on x86-64 the lines whose wipe has a size and reaches
/// past the top slice must each be excepted, or `wordless` (no word, and nothing written below
/// the top slice, with every key set: a compiler that reaches the wipe without a call leaves no
/// return address there), elsewhere none excepted. A line with the word with some key sets and
/// not others is neither, and fails. A sized line in `shallow`, its zeros ending inside the top
/// slice with every key set, is counted neither way: whether a wipe that small zeroes its array
/// through a call is the compiler's, and the word would lie in the top slice, which the zero
/// criterion does not judge. Returns the lines excepted and the lines wordless.
fn count_check(
    excepted: &HashSet<String>,
    wordless: &HashSet<String>,
    sized: &HashSet<String>,
    shallow: &HashSet<String>,
) -> Result<(usize, usize), String> {
    let x86 = cfg!(target_arch = "x86_64");
    let expected: HashSet<String> =
        if x86 { sized.difference(shallow).cloned().collect() } else { HashSet::new() };
    let wordless: HashSet<String> = if x86 {
        wordless.difference(shallow).filter(|l| !excepted.contains(*l)).cloned().collect()
    } else {
        HashSet::new()
    };
    let excepted: HashSet<String> = excepted.difference(shallow).cloned().collect();
    let counted: HashSet<String> = excepted.union(&wordless).cloned().collect();
    let mut wrong: Vec<String> = counted
        .symmetric_difference(&expected)
        .map(|l| {
            format!(
                "{l} {}",
                if counted.contains(l) {
                    "excepted wrongly"
                } else {
                    "not excepted, and not without a word with every key set"
                }
            )
        })
        .collect();
    wrong.sort();
    if wrong.is_empty() { Ok((excepted.len(), wordless.len())) } else { Err(wrong.join("; ")) }
}

/// The slot rule's controls, through `judge` and `count_check` as the lines use them, on a real
/// capture with an excepted slot: each change must make the line fail.
fn slot_controls(scan: &mut Scan) {
    // With the wipe's frame written as one object (stack_wipe.rs), rustc 1.88 and 1.100 on
    // x86-64 leave no slot word below any line, so there may be no capture to run the capture
    // controls on; the count's own controls run regardless. The slot rule stays for a compiler
    // that leaves the word.
    let Some((buf, reach)) = scan.sample.clone() else {
        println!(
            "ok   slot controls: no line had a slot excepted ({}), so the capture controls have no \
             capture to run on",
            if cfg!(target_arch = "x86_64") { "x86-64" } else { "not x86-64" }
        );
        count_controls(scan);
        return;
    };
    let (bad, _, slot) = judge(&buf, reach, None);
    let Some((below, value)) = slot.filter(|_| bad == 0) else {
        scan.fail("slot controls: the sample's slot is not excepted".into());
        return;
    };
    let word = Scan::at(reach).div_ceil(8) * 8 - below;
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = buf.clone();
        f(&mut b);
        b
    };
    let put = |b: &mut Vec<u8>, at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    // An address in the program's code with no call before it: the first after `main`'s entry
    // that the rule's own call check refuses (a function's first byte can follow a call, when
    // the function before it ends in one).
    let main_entry = (main as fn() as usize as u64..)
        .take(4096)
        .find(|&v| slot::is_return_address(v).is_err_and(|e| e.contains("not a call")))
        .expect("no address in main's first 4 KiB without a call before it");
    // Each case: its name, the capture, and the slot the line's first key set had.
    type Case<'a> = (&'a str, Vec<u8>, Option<(usize, u64)>);
    let cases: Vec<Case> = vec![
        ("a word not in the program's code", with(&|b| put(b, word, 0x1122_3344_5566_7788)), None),
        ("a code address not preceded by a call", with(&|b| put(b, word, main_entry)), None),
        // The line's own slot is the first key set's: a word at the other offset the rule
        // allows is refused against it, as a later key set's would be.
        (
            "the right word at the other offset the rule allows",
            with(&|b| {
                b[word..word + 8].fill(PAINT);
                if below == 8 { put(b, word - 8, value) } else { put(b, word + 8, value) }
            }),
            Some((below, value)),
        ),
        (
            "the right word outside the 16 bytes below the array",
            with(&|b| {
                b[word..word + 8].fill(PAINT);
                put(b, word - 16, value);
            }),
            None,
        ),
        ("a second word", with(&|b| b[word - 1] = 0x01), None),
        (
            "a changed byte in the gap beside the slot",
            with(&|b| if below == 16 { b[word + 8] = 0x01 } else { b[word - 2] = 0x02 }),
            None,
        ),
        ("a value differing from another key set's", buf.clone(), Some((below, value ^ 1))),
    ];
    for (what, b, expected) in cases {
        if judge(&b, reach, expected).0 > 0 {
            println!("ok   slot control, {what}: the line fails");
        } else {
            scan.fail(format!("slot control, {what}: the line passes"));
        }
    }
    // The rule's sources unreadable: it fails closed, refusing the sample's own slot.
    let unread = slot::read_own_text("/nonexistent", "/nonexistent");
    match slot::slot_in(&unread, &buf, Scan::at(reach), PAINT) {
        Err(why) if why.starts_with("the mappings") => {
            println!("ok   slot control, its sources unreadable: the slot is refused ({why})")
        }
        other => scan.fail(format!("slot control, its sources unreadable: {other:?}")),
    }
    // The word taken away, as a compiler that reaches the wipe without a call leaves it: the
    // capture passes with no slot, and is counted as a line without a word. The same with a
    // word that is not a return address put beside it must still fail, so that the class
    // without a word cannot hide a write.
    let removed = with(&|b| b[word..word + 8].fill(PAINT));
    match judge(&removed, reach, None) {
        (0, _, None) => {
            println!("ok   slot control, the word removed: the line passes with no word")
        }
        other => scan.fail(format!("slot control, the word removed: the line gives {other:?}")),
    }
    let removed_and_written = with(&|b| {
        b[word..word + 8].fill(PAINT);
        put(b, word - 8, 0x1122_3344_5566_7788);
    });
    if judge(&removed_and_written, reach, None).0 > 0 {
        println!(
            "ok   slot control, the word removed and another word written below it: the line fails"
        );
    } else {
        scan.fail(
            "slot control, the word removed and another word written below it: the line passes"
                .into(),
        );
    }
    // A shallow key set's slot is not looked for: the sample's own word, judged as a capture
    // whose zeros end inside the top slice, is not excepted.
    if judge(&buf, 0, None).2.is_none() {
        println!("ok   slot control, a capture judged shallow: no slot is looked for");
    } else {
        scan.fail("slot control, a capture judged shallow: its slot is excepted".into());
    }
    count_controls(scan);
}

/// The inner-wipe exception's summary and controls, at the end of the measuring run. Off x86-64
/// any line excepted has already failed; on x86-64 a count of zero passes. The controls run on a
/// capture the exception excepted, which must still be excepted as it is; each change must make
/// it refuse. With no such capture they run on a made-up one, where the refusals show nothing
/// and are reported as such.
fn inner_controls(scan: &mut Scan) {
    let pairs: Vec<String> =
        scan.inner_pairs.iter().map(|(run, low)| format!("({run}, {low:#05x})")).collect();
    println!(
        "ok   exception: {} lines excepted on {}{}; (zero run, address low 12 bits) seen: {}",
        scan.inner_lines,
        if cfg!(target_arch = "x86_64") { "x86-64" } else { "a target other than x86-64" },
        if scan.inner_on { "" } else { ", the exception off (FRODOKEM_STACK_NO_EXCEPTION)" },
        if pairs.is_empty() { "none".to_string() } else { pairs.join(", ") }
    );
    let run = INNER_WIPE_RUNS[0];
    let (buf, real) = match scan.inner_sample.clone() {
        Some(b) => (b, true),
        None => {
            // Paint, a zero run of the listed length, and below it one paint word and a word
            // holding `main`'s address, which no rule S test takes for a return address.
            let mut b = vec![PAINT; DEPTH];
            let w = DEPTH / 2;
            b[w + 16..w + 16 + run].fill(0);
            b[w..w + 8].copy_from_slice(&(main as fn() as usize as u64).to_le_bytes());
            (b, false)
        }
    };
    let word = buf.iter().position(|b| *b != 0 && *b != PAINT).unwrap() & !7;
    let value = u64::from_le_bytes(buf[word..word + 8].try_into().unwrap());
    let base = inner_word(&buf, INNER_WIPE_RUNS);
    if real && base.is_err() {
        scan.fail(format!("exception control: the excepted capture is refused: {base:?}"));
        return;
    }
    let top = word + 8 + 8 * base.as_ref().map_or(1, |w| w.paint_words);
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = buf.clone();
        f(&mut b);
        b
    };
    let put = |b: &mut Vec<u8>, at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "a constant word not in the program's code",
            with(&|b| put(b, word, 0x1122_3344_5566_7788)),
        ),
        ("the code address with no zero run above it", with(&|b| b[top..top + run].fill(PAINT))),
        (
            "the code address under a zero run of an unlisted length",
            with(&|b| b[top + run - 8..top + run].fill(PAINT)),
        ),
        ("two words below the zero run", with(&|b| put(b, word - 8, value))),
    ];
    let note = if real { "" } else { " (a made-up capture: no line was excepted here)" };
    for (what, b) in cases {
        match inner_word(&b, INNER_WIPE_RUNS) {
            Err(why) => println!("ok   exception control, {what}: counted ({why}){note}"),
            Ok(w) => scan.fail(format!("exception control, {what}: excepted, {w:?}")),
        }
    }
    // Rule (ii): a word that differs between key sets, as a key-dependent value would.
    let w = base.unwrap_or(InnerWord { below: 0, value, paint_words: 1, run, residue_above: 0 });
    let differing = [Ok(w), Ok(InnerWord { value: w.value ^ 0x10, ..w })];
    if inner_line(&differing).is_none() {
        println!("ok   exception control, a word that differs between key sets: counted{note}");
    } else {
        scan.fail("exception control, a word that differs between key sets: excepted".into());
    }
    if real {
        println!("ok   exception control, the excepted capture as it is: excepted");
    }
}

/// The count's controls, on made-up line sets through `count_check`.
fn count_controls(scan: &mut Scan) {
    // The count, over deep sized lines "a" and "b" and a shallow sized line "s": a line wrongly
    // excepted, and a deep line whose slot was missing for one key set and so neither excepted
    // nor without a word with every key set, must each fail it; a deep line without its word
    // with every key set is counted as such; a shallow line excepted or not must not change it.
    let set = |l: &[&str]| -> HashSet<String> { l.iter().map(|s| s.to_string()).collect() };
    let (sized, shallow) = (set(&["a", "b", "s"]), set(&["s"]));
    type CountCase<'a> = (&'a str, &'a [&'a str], &'a [&'a str], Option<(usize, usize)>);
    let count_cases: [CountCase; 5] = [
        ("a line excepted that has no sized wipe", &["a", "b", "c"], &[], None),
        ("a line not excepted, its slot missing for one key set", &["a"], &[], None),
        ("a deep sized line without its word with every key set", &["a"], &["b"], Some((1, 1))),
        ("a shallow sized line given a planted exception", &["a", "b", "s"], &[], Some((2, 0))),
        ("a shallow sized line with no word", &["a", "b"], &[], Some((2, 0))),
    ];
    for (what, excepted, wordless, gives) in count_cases {
        let result = count_check(&set(excepted), &set(wordless), &sized, &shallow);
        match (cfg!(target_arch = "x86_64"), gives, result) {
            (true, None, Err(_)) => println!("ok   slot control, {what}: the count fails"),
            (true, Some(n), Ok(m)) if n == m => {
                println!("ok   slot control, {what}: the count gives {m:?}")
            }
            (true, _, other) => {
                scan.fail(format!("slot control, {what}: the count gives {other:?}"))
            }
            (false, _, _) => {}
        }
    }
}

/// Whether `STACK_DETAIL` is set: then where each difference lies is printed too.
fn detail() -> bool {
    std::env::var_os("STACK_DETAIL").is_some()
}

/// SHAKE256(`parts`) to `len` bytes.
fn shake256(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = SHAKE256::new();
    for part in parts {
        h.do_update(part);
    }
    h.into_squeezer().do_output_out(&mut out);
    out
}

/// A fixture: `len` bytes of SHAKE256 over the run's seed, the parameter set, a tag and the key
/// set.
fn fixture(master: &[u8], set: &str, tag: &str, i: usize, len: usize) -> Vec<u8> {
    shake256(
        &[b"frodokem_stack_harness", master, set.as_bytes(), tag.as_bytes(), &i.to_le_bytes()],
        len,
    )
}

/// Coefficient `idx` of a packed matrix: 16 bits, most significant first (Sections 7.2, 7.4).
fn unpacked(packed: &[u8], idx: usize) -> u16 {
    u16::from_be_bytes([packed[2 * idx], packed[2 * idx + 1]])
}

/// 𝐷𝑒𝑐𝑜𝑑𝑒(C − B′S) (Section 8.3, steps 1-4), as the 𝐵-bit values: what 𝑢′ a ciphertext gives
/// under the key whose S^T is `s_t`.
fn decoded_values(ct: &[u8], s_t: &[i16], n: usize, b: usize) -> Vec<u16> {
    let (c1, c2) = ct.split_at(2 * 8 * n);
    let shift = 16 - b;
    (0..64)
        .map(|idx| {
            let (i, c) = (idx / 8, idx % 8);
            let mut m = unpacked(c2, idx);
            for k in 0..n {
                m = m.wrapping_sub(unpacked(c1, i * n + k).wrapping_mul(s_t[c * n + k] as u16));
            }
            (m.wrapping_add(1 << (shift - 1)) >> shift) & ((1 << b) - 1)
        })
        .collect()
}

/// The image of a public key in memory: its encoding, 𝑠𝑒𝑒𝑑A ‖ 𝑏, which the key holds as it is,
/// 𝑏 packed.
fn pk_image(pk_enc: &[u8]) -> Vec<u8> {
    pk_enc.to_vec()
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
    if !scan.selected("std", name) {
        return;
    }
    let (sec, se) = (P::SEC_LEN, P::SEED_SE_LEN);
    let keys = scan.keys;
    let n = (PK - 16) / 16;
    let b_bits = if n == 976 { 3 } else { 4 };
    // Everything secret, once for each key set. Everything an operation is handed lives on the
    // heap and is refilled for each run, so that the runs differ in their secrets and in no
    // address.
    let seeds: Vec<Vec<u8>> = (0..keys).map(|i| fixture(master, name, "seed", i, KG)).collect();
    let rnds: Vec<Vec<u8>> = (0..keys).map(|i| fixture(master, name, "rnd", i, ENC)).collect();
    let firsts: Vec<Vec<u8>> = (0..keys).map(|i| fixture(master, name, "first", i, ENC)).collect();
    // Key sets that differ only in 𝑠, for the operations that touch nothing secret: their public
    // keys, S^T and 𝑝𝑘ℎ are the first key set's.
    let s_only: Vec<Vec<u8>> =
        (0..keys).map(|i| [&seeds[i][..sec], &seeds[0][sec..]].concat()).collect();
    let pair_of = |seed: &[u8]| {
        let km = KeyMaterial::<KG>::from_bytes_as_type(seed, KeyType::Seed).unwrap();
        FrodoKEMPrivateKey::<P>::from_seed(&km).unwrap()
    };
    let pairs: Vec<_> = seeds.iter().map(|s| pair_of(s)).collect();
    let encodings: Vec<Vec<u8>> = pairs.iter().map(|p| p.1.encode().to_vec()).collect();
    let pk_encodings: Vec<Vec<u8>> = pairs.iter().map(|p| p.0.encode().to_vec()).collect();
    let s_only_encodings: Vec<Vec<u8>> =
        s_only.iter().map(|s| pair_of(s).1.encode().to_vec()).collect();
    let pk_images: Vec<Vec<u8>> = pk_encodings.iter().map(|e| pk_image(e)).collect();
    let s_t = |i: usize| -> Vec<i16> {
        encodings[i][sec + PK..SK - sec]
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect()
    };
    // What the search looks for of a key: 𝑠, 𝑠𝑒𝑒𝑑𝑆𝐸, 𝑧 and S^T (Section 8.1, step 10).
    let key_values = |i: usize| -> Values {
        let (s, rest) = seeds[i].split_at(sec);
        let (seed_se, z) = rest.split_at(se);
        vec![
            ("s".into(), s.to_vec()),
            ("seedSE".into(), seed_se.to_vec()),
            ("z".into(), z.to_vec()),
            ("S^T".into(), encodings[i][sec + PK..SK - sec].to_vec()),
        ]
    };
    // And of an encapsulation to key set `i`'s key with randomness `rnd`: 𝑢, its 𝑠𝑒𝑒𝑑𝑆𝐸 and
    // 𝑘 (Section 8.2, steps 2-3).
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
            pairs[i].0.encaps_with_randomness(&fixed).unwrap();
        (c.to_vec(), s.ref_to_bytes().to_vec())
    };
    // Each key set's ciphertext, its first-call ciphertext, and the two rejected ones: the top
    // bit of a coefficient of 𝑐1's first row flipped, which changes 𝑢′, chosen as the first
    // whose column of S has an odd entry (the flip adds 2^15 S[𝑘][𝑐] to M[0][𝑐]); and the low
    // bit of one of its last row's coefficients, which keeps 𝑢′, the last whose flip does. Both
    // are checked by computing 𝐷𝑒𝑐𝑜𝑑𝑒(C − B′S).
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

    let mut sk = Box::new(FrodoKEMPrivateKey::<P>::zeroized());
    let mut other = Box::new(FrodoKEMPrivateKey::<P>::zeroized());
    let mut pk = Box::new(pairs[0].0.clone());
    let mut rng = Box::new(rng_of(&seeds[0]));
    let mut rng2 = Box::new(rng_of(&seeds[0]));
    let mut short = Box::new(ShortRng(0));
    let mut seed =
        Box::new(KeyMaterial::<KG>::from_bytes_as_type(&seeds[0], KeyType::Seed).unwrap());
    let mut encoded = Box::new([0u8; SK]);
    let mut wrong_length = Box::new(vec![0u8; SK - 1]);
    let mut ct = Box::new([0u8; CT]);
    let mut ct2 = Box::new([0u8; CT]);
    let mut ss = Box::new(KeyMaterial::<SS>::new());
    let mut fixed_rnd = Box::new(KeyMaterial::<ENC>::new());
    let label = |what: &str| format!("{name} std {what}");
    let none = |values: Values, public: Vec<u8>| Out { values, public };

    // ---- Key generation and decoding into a key the caller holds. ----
    scan.line(&label("keygen_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&seeds[i]);
        scan.run(|| FrodoKEMPrivateKey::<P>::generate_out(&mut *rng, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("keygen_out (short rng)"), Kind::Wiped, |scan, i| {
        *short = ShortRng(i as u8);
        assert!(scan.run(|| FrodoKEMPrivateKey::<P>::generate_out(&mut *short, &mut sk)).is_err());
        none(Vec::new(), Vec::new())
    });
    scan.line(&label("keygen_from_seed_out"), Kind::Wiped, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        scan.run(|| FrodoKEMPrivateKey::<P>::from_seed_out(&seed, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("KeyPairGenerator::generate_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&seeds[i]);
        scan.run(|| FrodoKEMPrivateKey::<P>::generate_out(&mut *rng, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("KeyPairFromSeed::from_seed_out"), Kind::Wiped, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        scan.run(|| FrodoKEMPrivateKey::<P>::from_seed_out(&seed, &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("from_bytes_out"), Kind::Wiped, |scan, i| {
        encoded.copy_from_slice(&encodings[i]);
        scan.run(|| FrodoKEMPrivateKey::<P>::from_bytes_out(&encoded[..], &mut sk)).unwrap();
        assert_eq!(sk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    // Decoding refused after the public key is decoded and hashed: 𝑝𝑘ℎ damaged.
    scan.line(&label("from_bytes_out (bad pkh)"), Kind::Wiped, |scan, i| {
        encoded.copy_from_slice(&encodings[i]);
        encoded[SK - 1] ^= 1;
        assert!(
            scan.run(|| FrodoKEMPrivateKey::<P>::from_bytes_out(&encoded[..], &mut sk)).is_err()
        );
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("from_bytes_out (wrong length)"), Kind::Wiped, |scan, i| {
        wrong_length.copy_from_slice(&encodings[i][..SK - 1]);
        assert!(
            scan.run(|| FrodoKEMPrivateKey::<P>::from_bytes_out(&wrong_length[..], &mut sk))
                .is_err()
        );
        none(key_values(i), Vec::new())
    });

    // ---- The private key's encoding and comparison. ----
    scan.line(&label("encode_out"), Kind::Wiped, |scan, i| {
        *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
        assert_eq!(scan.run(|| sk.encode_out(&mut encoded)), SK);
        assert_eq!(encoded.to_vec(), encodings[i]);
        none(key_values(i), Vec::new())
    });
    scan.line(&label("PartialEq::eq (equal)"), Kind::Wiped, |scan, i| {
        *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
        *other = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
        assert!(scan.run(|| *sk == *other));
        none(key_values(i), Vec::new())
    });
    scan.line(&label("PartialEq::eq (unequal)"), Kind::Wiped, |scan, i| {
        *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
        let j = (i + 1) % keys;
        *other = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[j]).unwrap();
        assert!(!scan.run(|| *sk == *other));
        none(key_values(i), Vec::new())
    });

    // ---- What touches nothing secret, over key sets that differ only in 𝑠. ----
    scan.line(
        &label("pk (copy)"),
        Kind::Public("copies the public key the private key holds, after reading pkh"),
        |scan, i| {
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&s_only_encodings[i]).unwrap();
            let public = Box::new(scan.run(|| sk.pk().unwrap().clone()));
            black_box(&public);
            none(Vec::new(), pk_images[0].clone())
        },
    );
    scan.line(
        &label("pub_key"),
        Kind::Public("the same copy, through KeyPairGenerator"),
        |scan, i| {
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&s_only_encodings[i]).unwrap();
            let public = Box::new(scan.run(|| sk.pub_key()).unwrap());
            black_box(&public);
            none(Vec::new(), pk_images[0].clone())
        },
    );
    scan.line(
        &label("keypair_consistency_check"),
        Kind::Public("hashes the public key and compares it with pkh"),
        |scan, i| {
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&s_only_encodings[i]).unwrap();
            *pk = pairs[0].0.clone();
            scan.run(|| FrodoKEM::<P>::keypair_consistency_check(&pk, &sk)).unwrap();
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
    // A later call: two encapsulations in one region, the first with other randomness, searched
    // after the second for both.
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
            scan.run(|| pk.encaps_with_randomness(&fixed_rnd)).unwrap();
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
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
            ct.copy_from_slice(ct_of(i));
            scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps_out(&*sk, &ct, (), &mut ss))
                .unwrap();
            assert_eq!(ss.ref_to_bytes(), &expected(i)[..]);
            none(decaps_values(i), decaps_public(i))
        });
        // A later call: two decapsulations in one region, the first of another valid
        // ciphertext, searched after the second for both.
        scan.line(&label(&format!("decaps_out ({what}, later call)")), Kind::Wiped, |scan, i| {
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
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
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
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
                *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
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
            *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
            ct.copy_from_slice(ct_of(i));
            let secret = Box::new(
                scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps(&*sk, &ct, ())).unwrap(),
            );
            assert_eq!(secret.ref_to_bytes(), &expected(i)[..]);
            Out { values: decaps_values(i), public: decaps_public(i) }
        });
    }

    // ---- What returns a key or its encoding by value. ----
    let pair_out =
        |i: usize| -> Out { Out { values: key_values(i), public: pk_images[i].clone() } };
    scan.line(&label("keygen (rng, by value)"), Kind::ByValue, |scan, i| {
        *rng = rng_of(&seeds[i]);
        let pair = Box::new(scan.run(|| FrodoKEMPrivateKey::<P>::generate(&mut *rng)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), encodings[i]);
        pair_out(i)
    });
    // The by-value forms' refusals: nothing is returned, so nothing may be left below the call.
    // What is observed is the stack below the call, not the caller's result slot.
    scan.line(&label("keygen (short rng, by value)"), Kind::ByValue, |scan, i| {
        *short = ShortRng(i as u8);
        assert!(scan.run(|| FrodoKEMPrivateKey::<P>::generate(&mut *short)).is_err());
        none(Vec::new(), Vec::new())
    });
    scan.line(&label("from_bytes (bad pkh, by value)"), Kind::ByValue, |scan, i| {
        encoded.copy_from_slice(&encodings[i]);
        encoded[SK - 1] ^= 1;
        assert!(scan.run(|| FrodoKEMPrivateKey::<P>::from_bytes(&encoded[..])).is_err());
        none(key_values(i), pk_images[i].clone())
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
        *sk = FrodoKEMPrivateKey::<P>::zeroized();
        ct.copy_from_slice(&cts[i].0);
        assert!(scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps(&*sk, &ct, ())).is_err());
        none(Vec::new(), [&cts[i].0[..], &pk_encodings[i][..]].concat())
    });
    scan.line(&label("keygen_from_seed (by value)"), Kind::ByValue, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        let pair = Box::new(scan.run(|| FrodoKEMPrivateKey::<P>::from_seed(&seed)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), encodings[i]);
        pair_out(i)
    });
    scan.line(&label("KeyPairGenerator::generate (rng, by value)"), Kind::ByValue, |scan, i| {
        *rng = rng_of(&seeds[i]);
        let pair = Box::new(scan.run(|| FrodoKEMPrivateKey::<P>::generate(&mut *rng)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), encodings[i]);
        pair_out(i)
    });
    scan.line(&label("KeyPairFromSeed::from_seed (by value)"), Kind::ByValue, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        let pair = Box::new(scan.run(|| FrodoKEMPrivateKey::<P>::from_seed(&seed)).unwrap());
        assert_eq!(pair.1.encode().to_vec(), encodings[i]);
        pair_out(i)
    });
    scan.line(&label("keygen_from_seed_and_encoded (by value)"), Kind::ByValue, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        encoded.copy_from_slice(&encodings[i]);
        let pair = Box::new(
            scan.run(|| FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded)).unwrap(),
        );
        assert_eq!(pair.1.encode().to_vec(), encodings[i]);
        pair_out(i)
    });
    // Refused: the seed against another key set's encoding. Nothing is returned, so nothing
    // of either key may be left below the call; the caller's result slot is not observed.
    scan.line(&label("keygen_from_seed_and_encoded (mismatch)"), Kind::Wiped, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        let j = (i + 1) % keys;
        encoded.copy_from_slice(&encodings[j]);
        let result = scan.run(|| FrodoKEM::<P>::keygen_from_seed_and_encoded(&seed, &encoded));
        assert!(result.is_err());
        let mut values = key_values(i);
        values.extend(key_values(j).into_iter().map(|(k, v)| (format!("{k} (encoding)"), v)));
        none(values, [&pk_images[j][..], &encodings[j][sec..sec + PK]].concat())
    });
    scan.line(&label("from_bytes (by value)"), Kind::ByValue, |scan, i| {
        encoded.copy_from_slice(&encodings[i]);
        let key = Box::new(scan.run(|| FrodoKEMPrivateKey::<P>::from_bytes(&encoded[..])).unwrap());
        assert_eq!(key.encode().to_vec(), encodings[i]);
        Out { values: key_values(i), public: Vec::new() }
    });
    scan.line(&label("Clone (by value)"), Kind::ByValue, |scan, i| {
        *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
        let copy = Box::new(scan.run(|| (*sk).clone()));
        assert_eq!(copy.encode().to_vec(), encodings[i]);
        Out { values: key_values(i), public: Vec::new() }
    });
    scan.line(&label("encode (by value)"), Kind::ByValue, |scan, i| {
        *sk = FrodoKEMPrivateKey::<P>::from_bytes(&encodings[i]).unwrap();
        let bytes: Box<[u8; SK]> = Box::new(scan.run(|| sk.encode()));
        assert_eq!(bytes.to_vec(), encodings[i]);
        Out { values: key_values(i), public: Vec::new() }
    });

    // ---- The expanded keys, which hold A on the heap and read it. A is made outside the run.
    let xpks: Vec<FrodoKEMPublicKeyExpanded<P>> =
        pairs.iter().map(|p| FrodoKEMPublicKeyExpanded::from(&p.0)).collect();
    let xsks: Vec<FrodoKEMPrivateKeyExpanded<P>> =
        pairs.iter().map(|p| FrodoKEMPrivateKeyExpanded::from(&p.1)).collect();
    let mut xsk = FrodoKEMPrivateKeyExpanded::<P>::zeroized();
    scan.line(&label("expanded generate_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&seeds[i]);
        scan.run(|| FrodoKEMPrivateKeyExpanded::<P>::generate_out(&mut *rng, &mut xsk)).unwrap();
        assert_eq!(xsk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("expanded generate_out (short rng)"), Kind::Wiped, |scan, i| {
        *short = ShortRng(i as u8);
        let result =
            scan.run(|| FrodoKEMPrivateKeyExpanded::<P>::generate_out(&mut *short, &mut xsk));
        assert!(result.is_err());
        none(Vec::new(), Vec::new())
    });
    scan.line(&label("expanded from_seed_out"), Kind::Wiped, |scan, i| {
        *seed = KeyMaterial::<KG>::from_bytes_as_type(&seeds[i], KeyType::Seed).unwrap();
        scan.run(|| FrodoKEMPrivateKeyExpanded::<P>::from_seed_out(&seed, &mut xsk)).unwrap();
        assert_eq!(xsk.encode().to_vec(), encodings[i]);
        none(key_values(i), pk_images[i].clone())
    });
    scan.line(&label("expanded Clone"), Kind::Wiped, |scan, i| {
        let copy = scan.run(|| xsks[i].clone());
        assert_eq!(copy.encode().to_vec(), encodings[i]);
        none(key_values(i), Vec::new())
    });
    scan.line(&label("expanded encaps_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&rnds[i]);
        scan.run(|| {
            EncapsulatingKey::<(), CT, SS>::encaps_out(&xpks[i], &mut *rng, (), &mut ct, &mut ss)
        })
        .unwrap();
        assert_eq!(ct.to_vec(), cts[i].0);
        none(encaps_values(i, &rnds[i]), encaps_public(i, &ct[..]))
    });
    scan.line(&label("expanded encaps_out (short rng)"), Kind::Wiped, |scan, i| {
        *short = ShortRng(i as u8);
        let result = scan.run(|| {
            EncapsulatingKey::<(), CT, SS>::encaps_out(&xpks[i], &mut *short, (), &mut ct, &mut ss)
        });
        assert!(result.is_err());
        none(Vec::new(), [&pk_encodings[i][..], &pk_images[i][..]].concat())
    });
    scan.line(&label("expanded encapsulator encaps_out (rng)"), Kind::Wiped, |scan, i| {
        *rng = rng_of(&rnds[i]);
        scan.run(|| {
            let worker = EncapsulatingKey::<(), CT, SS>::create_encapsulator(&xpks[i], ()).unwrap();
            worker.encaps_out(&mut *rng, &mut ct, &mut ss)
        })
        .unwrap();
        assert_eq!(ct.to_vec(), cts[i].0);
        none(encaps_values(i, &rnds[i]), encaps_public(i, &ct[..]))
    });
    scan.line(&label("expanded encapsulator encaps (rng, by value)"), Kind::ByValue, |scan, i| {
        *rng = rng_of(&rnds[i]);
        let (c, s) = scan
            .run(|| {
                let worker =
                    EncapsulatingKey::<(), CT, SS>::create_encapsulator(&xpks[i], ()).unwrap();
                worker.encaps(&mut *rng)
            })
            .unwrap();
        assert_eq!(c.to_vec(), cts[i].0);
        black_box(&s);
        Out { values: encaps_values(i, &rnds[i]), public: encaps_public(i, &c[..]) }
    });
    scan.line(
        &label("expanded EncapsulatingKey::encaps (rng, by value)"),
        Kind::ByValue,
        |scan, i| {
            *rng = rng_of(&rnds[i]);
            let (c, s) = scan
                .run(|| EncapsulatingKey::<(), CT, SS>::encaps(&xpks[i], &mut *rng, ()))
                .unwrap();
            assert_eq!(c.to_vec(), cts[i].0);
            black_box(&s);
            Out { values: encaps_values(i, &rnds[i]), public: encaps_public(i, &c[..]) }
        },
    );
    scan.line(
        &label("expanded encaps_with_randomness (hazmat, by value)"),
        Kind::ByValue,
        |scan, i| {
            *fixed_rnd = KeyMaterial::<ENC>::from_bytes_as_type(&rnds[i], KeyType::Seed).unwrap();
            let (c, s): ([u8; CT], KeyMaterial<SS>) =
                scan.run(|| xpks[i].encaps_with_randomness(&fixed_rnd)).unwrap();
            assert_eq!(c.to_vec(), cts[i].0);
            black_box(&s);
            Out { values: encaps_values(i, &rnds[i]), public: encaps_public(i, &c[..]) }
        },
    );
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
        scan.line(&label(&format!("expanded decaps_out ({what})")), Kind::Wiped, |scan, i| {
            ct.copy_from_slice(ct_of(i));
            scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps_out(&xsks[i], &ct, (), &mut ss))
                .unwrap();
            assert_eq!(ss.ref_to_bytes(), &expected(i)[..]);
            none(decaps_values(i), decaps_public(i))
        });
        scan.line(
            &label(&format!("expanded decapsulator decaps_out ({what})")),
            Kind::Wiped,
            |scan, i| {
                ct.copy_from_slice(ct_of(i));
                scan.run(|| {
                    let worker =
                        DecapsulatingKey::<(), CT, SS>::create_decapsulator(&xsks[i], ()).unwrap();
                    worker.decaps_out(&ct, &mut ss)
                })
                .unwrap();
                assert_eq!(ss.ref_to_bytes(), &expected(i)[..]);
                none(decaps_values(i), decaps_public(i))
            },
        );
        scan.line(
            &label(&format!("expanded decapsulator decaps ({what}, by value)")),
            Kind::ByValue,
            |scan, i| {
                ct.copy_from_slice(ct_of(i));
                let secret = Box::new(
                    scan.run(|| {
                        let worker =
                            DecapsulatingKey::<(), CT, SS>::create_decapsulator(&xsks[i], ())
                                .unwrap();
                        worker.decaps(&ct)
                    })
                    .unwrap(),
                );
                assert_eq!(secret.ref_to_bytes(), &expected(i)[..]);
                Out { values: decaps_values(i), public: decaps_public(i) }
            },
        );
        scan.line(
            &label(&format!("expanded decaps ({what}, by value)")),
            Kind::ByValue,
            |scan, i| {
                ct.copy_from_slice(ct_of(i));
                let secret = Box::new(
                    scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps(&xsks[i], &ct, ())).unwrap(),
                );
                assert_eq!(secret.ref_to_bytes(), &expected(i)[..]);
                Out { values: decaps_values(i), public: decaps_public(i) }
            },
        );
    }
    scan.line(&label("expanded decaps (unfilled key, by value)"), Kind::ByValue, |scan, i| {
        xsk = FrodoKEMPrivateKeyExpanded::<P>::zeroized();
        ct.copy_from_slice(&cts[i].0);
        assert!(scan.run(|| DecapsulatingKey::<(), CT, SS>::decaps(&xsk, &ct, ())).is_err());
        none(Vec::new(), [&cts[i].0[..], &pk_encodings[i][..]].concat())
    });
}

macro_rules! standard_form {
    ($scan:expr, $master:expr, $p:ty) => {
        standard_form::<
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

/// The controls, each of which a working check must catch.
fn controls(scan: &mut Scan) {
    let below_slice = |scan: &Scan| {
        (0..DEPTH)
            .filter(|&i| Scan::below(i) > TOP_SLICE && scan.buf[i] != 0 && scan.buf[i] != PAINT)
            .count()
    };
    // Both runs from one call site, as every line's are: two closures would be two
    // instantiations of `Scan::run` and its callees, whose return addresses differ.
    let mut bad = 0;
    for k in 0..2 {
        scan.run(|| {});
        bad += below_slice(scan);
        if k == 0 {
            scan.first.copy_from_slice(&scan.buf);
        }
    }
    if bad == 0 {
        println!("ok   control, nothing run: nothing below the top slice");
    } else {
        scan.fail(format!("control, nothing run: {bad} bytes below the top slice"));
    }
    if scan.differences(&[], &[]).0 == 0 {
        println!("ok   control, nothing run twice: the same stack");
    } else {
        scan.fail("control, nothing run twice: the stacks differ".into());
    }
    // Four coefficients of S^T for two keys, left in a frame shallow (in the top slice, where
    // the comparison decides) and deep (under it, where the zero criterion does too). These
    // controls require a violation or a difference somewhere; they do not attribute it to the
    // planted range.
    let pieces =
        [[1u8, 0, 2, 0, 0xfe, 0xff, 3, 0, 0, 0], [0xfd, 0xff, 4, 0, 1, 0, 0xfb, 0xff, 0, 0]];
    for (depth, deep) in [("shallow", false), ("deep", true)] {
        for (k, piece) in pieces.iter().enumerate() {
            let planted = Box::new(*piece);
            scan.run(|| if deep { leak_deep(&planted) } else { leak(&planted) });
            if k == 0 {
                scan.first.copy_from_slice(&scan.buf);
            }
        }
        if deep {
            if below_slice(scan) > 0 {
                println!(
                    "ok   control, four coefficients left deep: the zero criterion fails (not \
                     attributed to the planted bytes)"
                );
            } else {
                scan.fail(
                    "control, four coefficients left deep: the zero criterion misses them, so a \
                     pass proves nothing"
                        .into(),
                );
            }
        }
        if scan.differences(&[], &[]).0 > 0 {
            println!(
                "ok   control, two keys' coefficients left {depth}: the comparison finds a \
                 difference (not attributed to the planted bytes)"
            );
        } else {
            scan.fail(format!(
                "control, two keys' coefficients left {depth}: the comparison misses them"
            ));
        }
    }
    // Eight public bytes and a two-byte secret after them, in each of two runs: the public bytes
    // are pieces of the public images given and the secret is not, although it is short enough
    // for the allowance of a last piece that carries on in the image. The comparison must fail.
    // Like the coefficients' control, it does not attribute the difference to the planted range.
    let images: [Vec<u8>; 2] = [
        (0u8..16).map(|b| b.wrapping_mul(17).wrapping_add(3)).collect(),
        (0u8..16).map(|b| b.wrapping_mul(23).wrapping_add(9)).collect(),
    ];
    let secrets = [[0x5au8, 0x3c], [0xc3u8, 0x96]];
    for k in 0..2 {
        let mut planted = [0u8; 10];
        planted[..8].copy_from_slice(&images[k][..8]);
        planted[8..].copy_from_slice(&secrets[k]);
        let planted = Box::new(planted);
        scan.run(|| leak_deep(&planted));
        if k == 0 {
            scan.first.copy_from_slice(&scan.buf);
        }
    }
    let (count, _) = scan.differences(&images[0], &images[1]);
    if count > 0 {
        println!(
            "ok   control, a two-byte secret after public bytes: the comparison finds {count} \
             bytes it does not allow (not attributed to the planted bytes)"
        );
    } else {
        scan.fail(
            "control, a two-byte secret after public bytes: the comparison allows it as public"
                .into(),
        );
    }
    for (what, held) in public::controls() {
        if held {
            println!("ok   control, the comparison's rule, {what}");
        } else {
            scan.fail(format!("control, the comparison's rule, {what}: it did not"));
        }
    }
}

/// With the `fips` feature: every self-test the operations here reach, run before anything is
/// measured. A gate runs its self-test on first use, and that run would be measured as part of
/// the operation that made it. FrodoKEM has none of its own.
#[cfg(feature = "fips")]
fn self_tests() {
    use bouncycastle_core::fips::{SelfTestError, SelfTestStatus};
    use bouncycastle_digest::sha3;
    use bouncycastle_symmetric::aes;
    type SelfTest = (&'static str, fn() -> Result<(), SelfTestError>, fn() -> SelfTestStatus);
    let all: [SelfTest; 2] = [
        ("SHA-3", sha3::self_test, sha3::self_test_status),
        ("AES", aes::self_test, aes::self_test_status),
    ];
    for (name, self_test, _) in all {
        self_test().unwrap_or_else(|e| panic!("the self-test of {name} failed: {e:?}"));
    }
    for (name, _, status) in all {
        assert_eq!(status(), SelfTestStatus::Passed, "the self-test of {name} has not passed");
    }
    println!("built with `fips`: the self-tests have passed, the gates are measured");
}

fn main() {
    use bouncycastle_pqc::frodokem::*;
    #[cfg(feature = "fips")]
    self_tests();
    let keys: usize = match std::env::var("FRODOKEM_STACK_KEYS") {
        Ok(k) => match k.parse::<usize>() {
            Ok(k) if k >= 2 => k,
            _ => {
                println!("error: FRODOKEM_STACK_KEYS={k:?} is not a number of key sets, 2 or more");
                std::process::exit(4)
            }
        },
        Err(_) => 16,
    };
    let master: Vec<u8> = match std::env::var("FRODOKEM_STACK_SEED") {
        Ok(hex) => match (0..hex.len() / 2)
            .map(|i| hex.get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
            .collect::<Option<Vec<u8>>>()
        {
            Some(m) if hex.len() % 2 == 0 && !m.is_empty() => m,
            _ => {
                println!("error: FRODOKEM_STACK_SEED={hex:?} is not hex");
                std::process::exit(4)
            }
        },
        Err(_) => b"default".to_vec(),
    };
    let mut scan = Scan::new(keys);
    let hex: String = master.iter().map(|b| format!("{b:02x}")).collect();
    println!("key sets: {keys}; fixture seed: {hex} (FRODOKEM_STACK_SEED)");

    if !scan.measuring {
        controls(&mut scan);
    }
    standard_form!(&mut scan, &master, FrodoKEM976SHAKEParams);
    standard_form!(&mut scan, &master, FrodoKEM1344SHAKEParams);
    standard_form!(&mut scan, &master, eFrodoKEM976SHAKEParams);
    standard_form!(&mut scan, &master, eFrodoKEM1344SHAKEParams);
    standard_form!(&mut scan, &master, FrodoKEM976AESParams);
    standard_form!(&mut scan, &master, FrodoKEM1344AESParams);
    standard_form!(&mut scan, &master, eFrodoKEM976AESParams);
    standard_form!(&mut scan, &master, eFrodoKEM1344AESParams);
    low::low_form_of!(&mut scan, &master, FrodoKEM976SHAKEParams);
    low::low_form_of!(&mut scan, &master, FrodoKEM1344SHAKEParams);
    low::low_form_of!(&mut scan, &master, eFrodoKEM976SHAKEParams);
    low::low_form_of!(&mut scan, &master, eFrodoKEM1344SHAKEParams);
    low::low_form_of!(&mut scan, &master, FrodoKEM976AESParams);
    low::low_form_of!(&mut scan, &master, FrodoKEM1344AESParams);
    low::low_form_of!(&mut scan, &master, eFrodoKEM976AESParams);
    low::low_form_of!(&mut scan, &master, eFrodoKEM1344AESParams);

    if scan.measuring {
        inner_controls(&mut scan);
        println!("failures: {}", scan.failures);
        if scan.failures > 0 {
            std::process::exit(1);
        }
        return;
    }
    slot_controls(&mut scan);
    match count_check(&scan.excepted, &scan.wordless, &scan.sized, &scan.shallow_sized) {
        Ok((n, w)) => println!(
            "ok   slot count: {n} lines excepted, {w} without a word, {} lines with a sized wipe, \
             {} of them ending inside the top slice, where no word is expected{}",
            scan.sized.len(),
            scan.shallow_sized.len(),
            if cfg!(target_arch = "x86_64") { "" } else { "; none is on this target" }
        ),
        Err(wrong) => scan.fail(format!("slot count: {wrong}")),
    }
    if let Some(depths) = scan.depths.clone().filter(|_| scan.only.is_none()) {
        let of_a_set_run = |label: &String| {
            let mut words = label.splitn(3, ' ');
            let (name, form) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
            scan.selected(form, name)
        };
        let mut unused: Vec<&String> =
            depths.keys().filter(|k| !scan.consumed.contains(*k) && of_a_set_run(k)).collect();
        unused.sort();
        for label in unused {
            scan.fail(format!("depth {label}: in the depths file, but no operation took it"));
        }
    }
    println!("failures: {}", scan.failures);
    if scan.failures > 0 {
        std::process::exit(1);
    }
    // A run of fewer than 16 key sets, or of one line, passes nothing: exit 2, not 0, so that
    // nothing that checks for 0 takes it for a pass.
    let mut partial = Vec::new();
    if scan.keys < 16 {
        partial.push(format!("{} key sets, fewer than 16", scan.keys));
    }
    if let Some(only) = &scan.only {
        partial.push(format!("FRODOKEM_STACK_ONLY={only:?}"));
    }
    if let Some(sets) = &scan.sets {
        partial.push(format!("FRODOKEM_STACK_SETS={:?}", sets.join(",")));
    }
    if scan.depths.is_none() {
        partial.push("no FRODOKEM_STACK_DEPTHS, so no depth check".to_string());
    }
    if !partial.is_empty() {
        println!("not a full run: {}", partial.join("; "));
        std::process::exit(2);
    }
}
