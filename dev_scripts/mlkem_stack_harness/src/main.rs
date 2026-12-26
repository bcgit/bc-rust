//! What ML-KEM's two forms (`bouncycastle_pqc::mlkem`, and `bouncycastle_pqc::mlkem_lowmemory`
//! in [`low`]) and X25519MLKEM768 (`bouncycastle_hybrid::x25519mlkem768`, in [`hybrid`]) leave
//! on the dead stack, for `../check_mlkem_stack.sh`. For each operation the stack below the call
//! is painted, the operation run with everything it is handed and everything it fills on the
//! heap, and the dead stack copied out. Each operation runs twice, at the same addresses, over
//! two key sets whose seeds and draws differ, and two checks are made of the copies:
//!
//! - The search: the 8-byte words of every secret the operation handled must not be there: the
//!   seed's 𝑑 and 𝑧, the noise seed 𝜎, 𝐬̂ as dkPKE encodes it and as the coefficients a key
//!   holds, the encapsulation randomness 𝑚, (𝐾, 𝑟) = G(𝑚 ‖ H(ek)), the implicit-rejection value
//!   𝐾̄ = J(𝑧 ‖ 𝑐), and what a KDF derived. They are computed here, with SHA-3, and checked
//!   against the operation's own output before they are searched for.
//! - The comparison: the two copies must be the same, to the byte below the call, but for pieces
//!   of what the operation makes public, a ciphertext or a public key
//!   ([`public::public_run`]). That needs no known value, so it reaches the intermediates the
//!   search has no name for: the noise, the unreduced products, a row of 𝐬̂ before it is reduced.
//!
//! Each operation runs with the callee- and caller-saved registers zero ([`scrubbed`]), so that a
//! word this program computed with is not saved to the stack by the operation's first frames.
//!
//! Settings: `STACK_DETAIL` prints where each word found lies and each run of differing bytes,
//! and `MLKEM_STACK_ONLY` runs the lines whose label contains it, and the controls.
//!
//! With the argument `measure` (or `MLKEM_STACK_MEASURE` set) no line fails, and each is
//! reported with what its wipe must reach: the same search and comparison made of the stack as
//! it was before the operation's own wipe ([`before_wipe`]), counted from where that wipe
//! starts, and then the deepest of each constant's operations, as the `least` lines. The wipes
//! below the operation's own are done by then, so a least is what is left for the outer wipe
//! with the inner ones at their present sizes. Without an argument the stack before the wipe is
//! kept as well, and a line whose operation has a wipe fails when none is seen, the lines
//! [`not_seen`] names apart. With the argument `depths` nothing is kept and no line fails for
//! that, and each line's depth of stack written is printed, for the script to compare with a
//! measuring run's.
//!
//! Controls: nothing run must leave nothing, and the same stack twice; a copy of 𝑑 left in a
//! frame must be found, and copies of two must differ.
//!
//! Built with the `fips` feature, the same operations run through the FIPS 140-3 gates, every
//! self-test having passed first, and each key generation ends with its pair-wise consistency
//! test, an encapsulation to the new key and a decapsulation with it, whose (𝐾, 𝑟) is searched
//! for as well ([`pct_values`] says what that search can and cannot find).
//!
//!   target/release/mlkem_stack_harness
//!
//! One line per operation, `ok` or `FAIL`; the exit status is 1 if anything failed.
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{
    Hash, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, XOF, XOFSqueezer,
};
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::{SHA3_256, SHA3_512, SHAKE128, SHAKE256};
use bouncycastle_pqc::mlkem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::mlkem::{
    KDFParams, KeyLen, MLKEM512, MLKEM512PrivateKey, MLKEM512PrivateKeyExpanded,
    MLKEM512PublicKeyExpanded, MLKEM768, MLKEM768PrivateKey, MLKEM768PrivateKeyExpanded,
    MLKEM768PublicKeyExpanded, MLKEM1024, MLKEM1024PrivateKey, MLKEM1024PrivateKeyExpanded,
    MLKEM1024PublicKeyExpanded, MLKEMPrivateKeyTrait, MLKEMTrait,
};
use bouncycastle_pqc::mlkem::{
    MLKEM512_CT_LEN, MLKEM512_PK_LEN, MLKEM512_SK_LEN, MLKEM768_CT_LEN, MLKEM768_PK_LEN,
    MLKEM768_SK_LEN, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN,
};
use bouncycastle_utils::stack_wipe::MARGIN_WORDS;
use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::hint::black_box;

mod hybrid;
mod low;
#[path = "../../stack_public_run.rs"]
mod public;
#[path = "../../stack_scrubbed_call.rs"]
mod scrubbed;

/// How far below the call the stack is painted and searched. The deepest operation here uses
/// under 64 KiB.
const DEPTH: usize = 256 * 1024;
/// The gap between the frame that takes the copy and the operation's first frame.
const PAD: usize = 16 * 1024;
const PAINT: u8 = 0xA5;

/// The fixed RNG's seed: the draws of one operation, one after another.
const SEED_LEN: usize = 128;
type Rng = FixedSeedRNG<[u8; SEED_LEN]>;

#[inline(never)]
fn paint() {
    let mut frame = [PAINT; DEPTH + PAD];
    black_box(&mut frame);
}

/// Runs `f` with its frames starting `PAD` below this one, so that the frame of [`snapshot`]
/// does not land on them. `f` is the tail call, so that what it returns by value is written
/// straight to where the caller of [`measure`] keeps it, a live frame above everything
/// searched, and is not staged in a frame that is then dead.
#[inline(never)]
fn run_deep<T>(f: impl FnOnce() -> T) -> T {
    let mut pad = [0u8; PAD];
    black_box(&mut pad);
    f()
}

/// The address the region a run is copied from ends at: `DEPTH` above its first byte.
static REGION_TOP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An address in a frame directly below the caller's, as [`snapshot`]'s is: where the copied
/// region ends, known before the operation runs.
#[inline(never)]
fn region_top() -> usize {
    let marker = 0u8;
    black_box(&raw const marker as usize) & !15
}

/// Copies the `DEPTH` bytes below `top` into `buf`, lowest address first.
#[inline(never)]
fn snapshot(buf: &mut [u8], top: usize) {
    let base = top - DEPTH;
    for (i, b) in buf.iter_mut().enumerate() {
        // SAFETY: none that Rust would recognise: this reads the stack below the caller's
        // frame, which no live object owns but this function's own. It is what this program
        // exists to do. The pages are mapped, `paint` having written every byte of them, and
        // on x86-64 and arm64 Linux nothing else writes below the stack pointer of a thread
        // that takes no signal.
        *b = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
}

#[inline(never)]
fn measure<T>(buf: &mut [u8], keeping: bool, f: impl FnOnce() -> T) -> T {
    paint();
    let top = region_top();
    REGION_TOP.store(top, std::sync::atomic::Ordering::Relaxed);
    before_wipe::arm(keeping);
    let result = run_deep(f);
    before_wipe::disarm();
    snapshot(buf, top);
    result
}

/// The leak the second control looks for: a copy of `value` in a frame, left as it is.
#[inline(never)]
fn leak(value: &[u8; 32]) {
    let mut local = *value;
    black_box(&mut local);
}

/// A named secret, as the bytes it would be in memory.
type Values = Vec<(String, Vec<u8>)>;

/// What one run of an operation handled: the secrets to search for, and what it made public,
/// which the comparison lets differ.
struct Out {
    values: Values,
    public: Vec<u8>,
}

/// The painted stack's copy, the copy before it, and the count of what failed.
struct Scan {
    buf: Vec<u8>,
    before: Vec<u8>,
    failures: usize,
    /// The argument `measure` or `MLKEM_STACK_MEASURE`: every line is reported with its depths
    /// and none fails.
    measuring: bool,
    /// The argument `depths`: each line's depth of stack written is printed before its result.
    depths: bool,
    /// `MLKEM_STACK_ONLY`: the lines to run.
    only: Option<String>,
    /// How far below the call the deepest word [`Self::search`] last found lies.
    deepest_found: usize,
    /// When measuring: each wipe constant's form, name and deepest reading per parameter set.
    leasts: BTreeMap<(String, &'static str), [Option<usize>; 3]>,
}

impl Scan {
    fn new() -> Self {
        Self {
            buf: vec![0u8; DEPTH],
            before: vec![0u8; DEPTH],
            failures: 0,
            measuring: std::env::var_os("MLKEM_STACK_MEASURE").is_some()
                || std::env::args().nth(1).as_deref() == Some("measure"),
            depths: std::env::args().nth(1).as_deref() == Some("depths"),
            only: std::env::var("MLKEM_STACK_ONLY").ok(),
            deepest_found: 0,
            leasts: BTreeMap::new(),
        }
    }

    /// Paints, runs `f` and copies the stack out. What `f` returns comes back by value. Run with
    /// the registers zero ([`scrubbed`]), and painted from that frame down as well as from
    /// [`measure`]'s, so that the slots `measure`'s own frame leaves unwritten hold the paint
    /// and not what an earlier call of this program's left there.
    fn run<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let mut result = None;
        let buf = &mut self.buf;
        let keeping = !self.depths;
        scrubbed::call(|| {
            paint();
            result = Some(measure(buf, keeping, f));
        });
        result.unwrap()
    }

    /// How far below the call the last run wrote.
    fn used(&self) -> usize {
        let lowest = self.buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
        (DEPTH - lowest).saturating_sub(PAD)
    }

    /// Whether a zeroing was the last thing the last run did to its stack, and at the call:
    /// whether the stack before it is the stack the run left, but for what the zeroing's wipe
    /// covers, and no frame lies between the call and where that wipe starts. So it was the
    /// operation's own wipe, and not an inner one, a frame's initialisation, or one of two.
    /// Not told from it: an inner wipe that starts within 160 bytes of the call, and a
    /// zero-initialisation of 256 bytes or more at the top of the first frame, when nothing
    /// is written after either.
    fn settled(&self, before: &before_wipe::Before) -> bool {
        before.start == 0
            && (0..DEPTH - PAD).all(|i| before.wiped.contains(&i) || before.stack[i] == self.buf[i])
    }

    /// How far below the call the last run left a byte that is neither zero nor the paint.
    fn residue(&self) -> usize {
        let lowest = self.buf.iter().position(|b| *b != PAINT && *b != 0).unwrap_or(DEPTH);
        (DEPTH - lowest).saturating_sub(PAD)
    }

    /// For each of `values` found in the stack the last run used: how many of its words were
    /// found and how many it has.
    fn search(&mut self, values: &Values) -> Vec<String> {
        let lowest = self.buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
        // Every 8 bytes of the used region, at every offset, with the deepest place it is at: a
        // secret need not lie aligned.
        let mut windows: HashMap<&[u8], usize> = HashMap::new();
        for i in lowest..DEPTH.saturating_sub(7) {
            windows.entry(&self.buf[i..i + 8]).or_insert(i);
        }
        let mut found = Vec::new();
        let mut deepest = 0;
        for (name, image) in values {
            let words = words_of(image);
            let hits = words.iter().filter_map(|w| windows.get(*w)).count();
            for at in words.iter().filter_map(|w| windows.get(*w)) {
                deepest = deepest.max((DEPTH - PAD).saturating_sub(*at));
            }
            if hits > 0 {
                found.push(format!("{name}: {hits} of {} words", words.len()));
            }
        }
        if detail() {
            self.where_found(values);
        }
        self.deepest_found = deepest;
        found
    }

    /// With `STACK_DETAIL` set: how far below the call each word of `values` that was found lies,
    /// negative for a word above it, in the frames of this program that run the operation.
    fn where_found(&self, values: &Values) {
        for (name, image) in values {
            for word in words_of(image) {
                for at in (0..DEPTH - 7).filter(|at| self.buf[*at..at + 8] == *word) {
                    let below = (DEPTH - PAD) as isize - at as isize;
                    println!("       {name}: a word {below} bytes below the call");
                }
            }
        }
    }

    /// Keeps the last run's copy, to compare the next run's with.
    fn keep(&mut self) {
        self.before.copy_from_slice(&self.buf);
    }

    /// The bytes below the call in which the last run's stack is not the kept run's, leaving
    /// out those that are pieces of `public` in the one and the same pieces of `public_before`
    /// in the other ([`public::public_run`]), and how far below the call the furthest of them is.
    fn differences(&self, public_before: &[u8], public: &[u8]) -> (usize, usize) {
        let lowest = |buf: &[u8]| buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
        let start = lowest(&self.before).min(lowest(&self.buf));
        let (mut count, mut furthest) = (0, 0);
        let mut i = start;
        while i < DEPTH {
            if self.before[i] == self.buf[i] {
                i += 1;
                continue;
            }
            let mut end = i;
            while end < DEPTH && self.before[end] != self.buf[end] {
                end += 1;
            }
            let explained =
                public::public_run(&self.before, &self.buf, i, end, public_before, public, &[]);
            let deep_end = end.min(DEPTH - PAD);
            if !explained && deep_end > i {
                if detail() {
                    let (from, to) = (i & !7, (deep_end + 7).min(DEPTH) & !7);
                    println!(
                        "       {} bytes differ {} bytes below the call: {:02x?} / {:02x?}",
                        deep_end - i,
                        (DEPTH - i).saturating_sub(PAD),
                        &self.before[from..to.max(from + 8).min(from + 32)],
                        &self.buf[from..to.max(from + 8).min(from + 32)]
                    );
                }
                count += deep_end - i;
                furthest = furthest.max((DEPTH - i).saturating_sub(PAD));
            }
            i = end;
        }
        (count, furthest)
    }

    /// One operation: `f` runs it over key set 0 and then 1 through [`Self::run`] and says what
    /// each run handled. None of a run's secrets may be on the stack it used, and the two stacks
    /// must be the same but for what the runs made public.
    fn line(&mut self, label: &str, mut f: impl FnMut(&mut Scan, usize) -> Out) {
        if self.only.as_ref().is_some_and(|only| !label.contains(only.as_str())) {
            return;
        }
        let (form, constant) = cover(label);
        let first = f(self, 0);
        let kept = before_wipe::take();
        let mut tops = vec![kept.as_ref().map(|before| before.top)];
        let before_first = kept.filter(|before| self.settled(before));
        let mut found = self.search(&first.values);
        let mut deepest = self.deepest_found;
        let (mut used, mut residue) = (self.used(), self.residue());
        self.keep();
        let second = f(self, 1);
        let kept = before_wipe::take();
        tops.push(kept.as_ref().map(|before| before.top));
        let before_second = kept.filter(|before| self.settled(before));
        found.extend(self.search(&second.values));
        deepest = deepest.max(self.deepest_found);
        used = used.max(self.used());
        residue = residue.max(self.residue());
        assert_eq!(first.public.len(), second.public.len());
        let (count, mut furthest) = self.differences(&first.public, &second.public);

        if self.depths {
            println!("depth {label}: used {used}");
        }
        if self.measuring {
            // The same of the two stacks as they were before the operation's own wipe, with
            // every wipe below it done. What that wipe must reach is counted from where it
            // starts.
            let mut least = None;
            if constant == "no wipe" {
                least = Some(furthest.max(deepest));
                println!("depth {label}: used {used}, left {residue}; no wipe of its own");
            } else if let (Some(mut a), Some(mut b)) = (before_first, before_second) {
                let start = a.start.min(b.start);
                std::mem::swap(&mut self.before, &mut a.stack);
                std::mem::swap(&mut self.buf, &mut b.stack);
                furthest = self.differences(&first.public, &second.public).1;
                self.search(&second.values);
                deepest = self.deepest_found;
                std::mem::swap(&mut self.buf, &mut b.stack);
                std::mem::swap(&mut self.buf, &mut self.before);
                self.search(&first.values);
                deepest = deepest.max(self.deepest_found);
                std::mem::swap(&mut self.buf, &mut self.before);
                std::mem::swap(&mut self.before, &mut a.stack);
                least = Some(furthest.max(deepest).saturating_sub(start));
                println!(
                    "depth {label}: used {used}, left {residue}; before its wipe differs \
                     {furthest}, deepest secret {deepest}, wipe starts {start} below the call \
                     (its zeroing's top {tops:?}); {constant} of {form} must reach {}",
                    furthest.max(deepest).saturating_sub(start)
                );
            } else {
                println!(
                    "depth {label}: used {used}, left {residue}; NOT SEEN: the stack was not, \
                     after a zeroing through memset or memcpy, as the run left it (the last \
                     zeroing's top {tops:?}): {constant} of {form} is not measured"
                );
            }
            let set = ["512", "768", "1024"].iter().position(|k| label.contains(k)).unwrap_or(0);
            let row = self.leasts.entry((form.to_string(), constant)).or_insert([Some(0); 3]);
            // One operation whose wipe was not seen leaves its constant unmeasured.
            row[set] = row[set].zip(least).map(|(deepest, least)| deepest.max(least));
            return;
        }
        // An operation that has a wipe must be seen to end with it, or a wipe that was taken
        // out would pass wherever its frames happen to be left clean. [`Self::settled`] says
        // what else is taken for one.
        if constant != "no wipe"
            && !self.depths
            && (before_first.is_none() || before_second.is_none())
        {
            let Some(reason) = not_seen(label) else {
                println!(
                    "FAIL {label}: no wipe by {constant} of {form} was seen: the stack was \
                     not, after a zeroing at the call through memset or memcpy, as the run \
                     left it; the top of the last zeroing in each run, in bytes below the \
                     call: {tops:?}"
                );
                self.failures += 1;
                return;
            };
            println!("note {label}: no wipe by {constant} of {form} was seen: {reason}");
        }
        if found.is_empty() && count == 0 {
            println!(
                "ok   {label}: none of its secrets in the {used} bytes of stack it used, the \
                 same over two keys"
            );
            return;
        }
        let mut what = Vec::new();
        if !found.is_empty() {
            what.push(format!("left in the {used} bytes of stack it used: {}", found.join(", ")));
        }
        if count > 0 {
            what.push(format!(
                "{count} bytes of stack differ with the secrets, the furthest {furthest} bytes \
                 below the call"
            ));
        }
        println!("FAIL {label}: {}", what.join("; "));
        self.failures += 1;
    }

    /// A control that must come out as `expected` says: `ok` if it did.
    fn control(&mut self, label: &str, passed: bool, otherwise: &str) {
        if passed {
            println!("ok   {label}");
        } else {
            println!("FAIL {label}: {otherwise}");
            self.failures += 1;
        }
    }
}

/// The stack as it was before the operation's own wipe, for a measuring run
/// (`check_mlkem_stack.sh measure`) to size the wipe by and for the check to see that there is
/// one. A wipe overwrites its frame through `memset` or `memcpy`, and this program is linked
/// with its own of both ([`memset`], [`memcpy`]), which copy the stack before they zero a piece
/// of it. Nothing of the library differs for that, and the program that measures is the program
/// that checks, so an operation's frames are where the check has them.
mod before_wipe {
    use super::{DEPTH, PAD, REGION_TOP};
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

    /// The region below the call as it was before a zeroing, how far below the call the wipe
    /// that zeroing is part of starts, and the part of the region that wipe and the calls that
    /// make it write, as indices.
    pub struct Before {
        pub stack: Vec<u8>,
        pub start: usize,
        /// How far below the call the top of the zeroing lies.
        pub top: usize,
        pub wiped: core::ops::Range<usize>,
    }

    pub static ARMED: AtomicBool = AtomicBool::new(false);
    static INTO: AtomicPtr<u64> = AtomicPtr::new(core::ptr::null_mut());
    /// What the zeroing that was kept covers, or zeros.
    static KEPT: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

    /// From here to [`disarm`], unless this is a run for the depths alone, the stack is kept as
    /// it was before the last zeroing of 256 bytes or more of it below the call. That is the
    /// operation's own wipe when the operation ends with one, which [`super::Scan::settled`]
    /// checks.
    pub fn arm(keeping: bool) {
        if !keeping {
            return;
        }
        if INTO.load(Ordering::Relaxed).is_null() {
            let copy = Box::leak(vec![0u64; DEPTH / 8].into_boxed_slice());
            INTO.store(copy.as_mut_ptr(), Ordering::Relaxed);
        }
        KEPT[0].store(0, Ordering::Relaxed);
        KEPT[1].store(0, Ordering::Relaxed);
        ARMED.store(true, Ordering::Relaxed);
    }

    pub fn disarm() {
        ARMED.store(false, Ordering::Relaxed);
    }

    /// What the last run kept, if it zeroed anything. The wipe starts above the frame it
    /// zeroes by that frame's return address, saved registers and padding, and the frames of
    /// `memset` and of what it calls here are below it: 160 and 256 bytes are allowed, which
    /// puts the start no lower than it is and what must be reached no less.
    pub fn take() -> Option<Before> {
        let (dest, end) = (KEPT[0].swap(0, Ordering::Relaxed), KEPT[1].swap(0, Ordering::Relaxed));
        if end == 0 {
            return None;
        }
        let top = REGION_TOP.load(Ordering::Relaxed);
        let base = top - DEPTH;
        let into = INTO.load(Ordering::Relaxed);
        // SAFETY: `arm` allocated DEPTH / 8 words there and nothing frees them.
        let words = unsafe { core::slice::from_raw_parts(into, DEPTH / 8) };
        let stack = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let start = (end + 160).min(top);
        Some(Before {
            stack,
            start: (top - start).saturating_sub(PAD),
            top: (top - PAD).saturating_sub(end),
            wiped: dest.saturating_sub(256).max(base) - base..start - base,
        })
    }

    /// Called before `len` bytes at `dest` are zeroed, while armed. Inlined, and calling
    /// nothing: see [`super::memset`].
    #[inline(always)]
    pub fn zeroing(dest: usize, len: usize) {
        let top = REGION_TOP.load(Ordering::Relaxed);
        let end = dest + len;
        // Not the stack below the call, where an operation's frames are.
        if dest < top - DEPTH || end > top - PAD {
            return;
        }
        // A frame that is made of zeros and then zeroed is zeroed twice: the first counts.
        // SAFETY: as `snapshot`'s.
        if (dest..end).all(|at| unsafe { core::ptr::read_volatile(at as *const u8) } == 0) {
            return;
        }
        KEPT[0].store(dest, Ordering::Relaxed);
        KEPT[1].store(end, Ordering::Relaxed);
        let from = (top - DEPTH) as *const u64;
        let into = INTO.load(Ordering::Relaxed);
        for i in 0..DEPTH / 8 {
            // SAFETY: as `snapshot`'s for the read, which is of the painted stack, this
            // thread's live frames included; `arm` allocated what is written.
            unsafe { into.add(i).write(core::ptr::read_volatile(from.add(i))) };
        }
    }
}

/// `memset` for the whole program, in place of the C library's, so that a measuring run sees
/// each wipe before it is done (see [`before_wipe`]). Written with volatile stores, which the
/// compiler does not turn back into a call of `memset`.
///
/// It and [`memcpy`] call nothing, so that they are leaves that save no register, as the C
/// library's are: a callee-saved register pushed here would lie directly below the frame a wipe
/// has just zeroed, with whatever the library had in it (a byte of X25519MLKEM768's share,
/// with `fips`). `../check_mlkem_stack.sh` reads the two from the binary and fails on a use of
/// the stack in either.
///
/// # Safety
///
/// `memset`'s: `dest` is valid for writes of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dest: *mut c_void, byte: i32, len: usize) -> *mut c_void {
    let to = dest.cast::<u8>();
    if byte == 0 && len >= 256 && before_wipe::ARMED.load(std::sync::atomic::Ordering::Relaxed) {
        before_wipe::zeroing(dest as usize, len);
    }
    let mut i = 0;
    while i < len {
        // SAFETY: the caller's.
        unsafe { to.add(i).write_volatile(byte as u8) };
        i += 1;
    }
    dest
}

/// `memcpy` likewise: a wipe may be a copy of a constant of zeros.
///
/// # Safety
///
/// `memcpy`'s: `src` is valid for reads and `dest` for writes of `len` bytes, and the two do
/// not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, len: usize) -> *mut c_void {
    let (to, from) = (dest.cast::<u8>(), src.cast::<u8>());
    if len >= 256 && before_wipe::ARMED.load(std::sync::atomic::Ordering::Relaxed) {
        let mut zeros = true;
        let mut i = 0;
        while i < len && zeros {
            // SAFETY: the caller's.
            zeros = unsafe { from.add(i).read_volatile() } == 0;
            i += 1;
        }
        if zeros {
            before_wipe::zeroing(dest as usize, len);
        }
    }
    let mut i = 0;
    while i < len {
        // SAFETY: the caller's.
        unsafe { to.add(i).write_volatile(from.add(i).read()) };
        i += 1;
    }
    dest
}

/// The wipe that covers the operation a line is labelled with: the file its constants are in,
/// and their name (`<name>_WIPE_VECS` and `<name>_WIPE_WORDS`, or the second alone). A line of
/// an operation that has no wipe of its own names none, and so does one that does not end with
/// its wipe: the HKDF pairing into the caller's buffer, which derives after the wipe of the
/// encapsulation or decapsulation it is made of.
fn cover(label: &str) -> (&'static str, &'static str) {
    if label.starts_with("X25519MLKEM768") {
        let constant = match label {
            l if l.contains("generate (by value)") => "GENERATE_PAIR",
            l if l.contains("clone") => "CLONE",
            l if l.contains("encaps (by value)") => "ENCAPS_PAIR",
            l if l.contains("decaps (by value)") => "DECAPS_PAIR",
            l if l.contains("generate_out") => "GENERATE",
            l if l.contains("encaps_out") => "ENCAPS",
            l if l.contains("decaps_out") => "DECAPS",
            _ => return ("hybrid/src/x25519mlkem768/mod.rs", "no wipe"),
        };
        return ("hybrid/src/x25519mlkem768/mod.rs", constant);
    }
    let low = label.contains(" low ");
    let what =
        label.split_once(if low { " low " } else { " std " }).map_or(label, |(_, what)| what);
    let form = if low { "pqc/src/mlkem_lowmemory/mlkem.rs" } else { "pqc/src/mlkem/mlkem.rs" };
    let kdf = "pqc/src/mlkem_common/kdf.rs";
    let constant = match (what, low) {
        ("encaps (HKDF, by value)" | "expanded encaps (HKDF, by value)", _) => {
            return (kdf, "ENCAPS_PAIR");
        }
        ("decaps (HKDF, by value)" | "expanded decaps (HKDF, by value)", _) => {
            return (kdf, "DECAPS_PAIR");
        }
        ("generate_out" | "from_seed_out", _) => "KEYGEN",
        ("generate (by value)" | "from_seed (by value)", _) => "KEYGEN_PAIR",
        ("new (by value)" | "from_keymaterial (by value)", true) => "NEW",
        ("keygen_from_seed_and_encoded (by value)", _) => "CHECKED_KEYGEN",
        ("from_bytes (by value)", _) | ("sk_decode (by value)", true) => "DECODE",
        ("sk_decode (by value)", false) => "SK_DECODE",
        ("encode (by value)", _) | ("expanded encode (by value)", false) => "ENCODE_PAIR",
        ("clone" | "clone (decoded key)", false) => "CLONE",
        ("with_preferred_format", false) => "WITH_FORMAT",
        ("PartialEq::eq (equal)" | "PartialEq::eq (unequal)", false) => "COMPARE",
        ("pk (by value)" | "encode_full_sk_out", true) => "PK",
        ("encode_full_sk (by value)", true) => "FULL_ENCODE_PAIR",
        ("expanded encode_full_sk_out", true) => "EXPANDED_FULL_ENCODE",
        ("expanded encode_full_sk (by value)", true) => "EXPANDED_FULL_ENCODE_PAIR",
        ("expanded from (by value)", _) => "EXPAND",
        ("expanded from_keymaterial (by value)", true) => "EXPANDED_KEYGEN",
        ("expanded from_bytes (by value)", _) | ("expanded sk_decode (by value)", true) => {
            "EXPANDED_DECODE"
        }
        ("expanded sk_decode (by value)", false) => "EXPANDED_SK_DECODE",
        ("expanded clone", _) => "EXPANDED_CLONE",
        ("encaps_out", _) => "ENCAPS",
        ("encaps (by value)" | "encaps_with_randomness (by value)", _) => "ENCAPS_PAIR",
        ("expanded encaps_out", false) => "EXPANDED_ENCAPS",
        ("expanded encaps (by value)" | "expanded encaps_with_randomness (by value)", false) => {
            "EXPANDED_ENCAPS_PAIR"
        }
        ("decaps_out" | "decaps (by value)" | "decaps_out (rejected)", _) => "DECAPS",
        ("expanded decaps_out" | "expanded decaps (by value)", false) => "EXPANDED_DECAPS",
        ("expanded decaps_out" | "expanded decaps (by value)", true) => "DECAPS",
        ("decaps_from_seed (by value)", _) => "DECAPS_FROM_SEED",
        _ => return (form, "no wipe"),
    };
    (form, constant)
}

/// The lines whose wipe is not seen, and why: every other line with a wipe fails without one.
fn not_seen(label: &str) -> Option<&'static str> {
    match label {
        "ML-KEM-512 low encode (by value)"
        | "ML-KEM-768 low encode (by value)"
        | "ML-KEM-1024 low encode (by value)"
            if MARGIN_WORDS == 0 =>
        {
            Some("without the margin its wipe is 256 bytes, which may be zeroed without `memset`")
        }
        _ => None,
    }
}

/// The 8-byte words of `image` that are searched for: its aligned words, its last 8 bytes where
/// they are not one of those, and none that is one repeated byte (a zero coefficient pair,
/// padding), which says nothing when found.
fn words_of(image: &[u8]) -> Vec<&[u8]> {
    let mut words: Vec<&[u8]> = image.chunks_exact(8).collect();
    if image.len() > 8 && image.len() % 8 != 0 {
        words.push(&image[image.len() - 8..]);
    }
    words.retain(|w| w.iter().any(|b| *b != w[0]));
    words
}

/// Whether `STACK_DETAIL` is set: then where each finding lies is printed too, for sizing a wipe.
fn detail() -> bool {
    std::env::var_os("STACK_DETAIL").is_some()
}

/// `len` bytes of SHAKE256 over `label`: the harness's own source of distinct, fixed secrets.
fn bytes_of(label: &str, len: usize) -> Vec<u8> {
    shake256(&[b"mlkem_stack_harness", label.as_bytes()], len)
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

fn shake128(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = SHAKE128::new();
    for part in parts {
        h.do_update(part);
    }
    h.into_squeezer().do_output_out(&mut out);
    out
}

fn sha3_256(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = SHA3_256::default();
    for part in parts {
        h.do_update(part);
    }
    let mut out = vec![0u8; 32];
    h.do_final_out(&mut out);
    out
}

fn sha3_512(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = SHA3_512::default();
    for part in parts {
        h.do_update(part);
    }
    let mut out = vec![0u8; 64];
    h.do_final_out(&mut out);
    out
}

/// A fixed RNG whose draws are `draws`, one after another.
fn rng_of(draws: &[&[u8]]) -> Rng {
    let mut seed = [0u8; SEED_LEN];
    let all = draws.concat();
    seed[..all.len()].copy_from_slice(&all);
    FixedSeedRNG::new(seed)
}

/// A 64-byte key generation seed, 𝑑 ‖ 𝑧, typed as one.
fn seed_of(bytes: &[u8]) -> KeyMaterial<64> {
    KeyMaterial::<64>::from_bytes_as_type(bytes, KeyType::Seed).unwrap()
}

/// 32 bytes of encapsulation randomness, typed as a seed.
fn randomness_of(bytes: &[u8]) -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(bytes, KeyType::Seed).unwrap()
}

/// The polynomials of a ByteEncode12 encoding (FIPS 203 Algorithm 5) as the `i16` coefficients a
/// key holds in memory.
fn coefficient_image(encoded: &[u8]) -> Vec<u8> {
    let mut image = Vec::with_capacity(encoded.len() / 3 * 4);
    for t in encoded.chunks_exact(3) {
        let lo = u16::from(t[0]) | (u16::from(t[1] & 0x0f) << 8);
        let hi = u16::from(t[1] >> 4) | (u16::from(t[2]) << 4);
        image.extend_from_slice(&lo.to_le_bytes());
        image.extend_from_slice(&hi.to_le_bytes());
    }
    image
}

/// One key set of a parameter set: the seed, the key's encodings, a ciphertext made to it and
/// the secrets on the way, each computed from FIPS 203's definitions.
struct KeySet {
    seed: Vec<u8>,
    /// The FIPS 203 encoding of the private key, dkPKE ‖ ek ‖ H(ek) ‖ 𝑧.
    sk: Vec<u8>,
    pk: Vec<u8>,
    m: Vec<u8>,
    ct: Vec<u8>,
    /// A ciphertext not made to the key: `ct` with one bit of 𝑐2 changed.
    ct_rejected: Vec<u8>,
    /// What decapsulation of `ct_rejected` returns, 𝐾̄ = J(𝑧 ‖ 𝑐).
    ss_rejected: Vec<u8>,
    ss: Vec<u8>,
    key_values: Values,
    /// `key_values` and, with the `fips` feature, what the pair-wise consistency test of a key
    /// generation handles.
    generated_values: Values,
    decaps_values: Values,
    /// What the key makes public, as the comparison lets it differ: ek's encoding, 𝐭̂ as
    /// coefficients, 𝜌 and H(ek).
    pk_image: Vec<u8>,
}

impl KeySet {
    /// The set of `seed` and `m`, given the key's encodings and the ciphertext and shared secret
    /// of an encapsulation to it with `m`, which are checked against FIPS 203's definitions.
    fn new(k: usize, seed: &[u8], m: &[u8], sk: &[u8], pk: &[u8], ct: &[u8], ss: &[u8]) -> Self {
        let (d, z) = seed.split_at(32);
        // Algorithm 13, step 1: (𝜌, 𝜎) ← G(𝑑 ‖ 𝑘).
        let g = sha3_512(&[d, &[k as u8]]);
        let (rho, sigma) = g.split_at(32);
        assert_eq!(&pk[384 * k..], rho, "not the key of this seed");
        let dk_pke = &sk[..384 * k];
        assert_eq!(&sk[384 * k..768 * k + 32], pk);
        // Algorithm 16, step 3: dk ← (dkPKE ‖ ek ‖ H(ek) ‖ 𝑧).
        let h = sha3_256(&[pk]);
        assert_eq!(&sk[768 * k + 32..768 * k + 64], &h[..]);
        assert_eq!(&sk[768 * k + 64..], z);
        let mut ct_rejected = ct.to_vec();
        *ct_rejected.last_mut().unwrap() ^= 0x10;
        // Algorithm 18, step 7: 𝐾̄ ← J(𝑧 ‖ 𝑐).
        let k_bar = shake256(&[z, ct], 32);
        let ss_rejected = shake256(&[z, &ct_rejected], 32);

        let named = |pairs: &[(&str, &[u8])]| -> Values {
            pairs.iter().map(|(name, bytes)| (name.to_string(), bytes.to_vec())).collect()
        };
        let key_values = named(&[
            ("d", d),
            ("z", z),
            ("sigma", sigma),
            ("dkPKE", dk_pke),
            ("s-hat", &coefficient_image(dk_pke)),
        ]);
        let mut generated_values = key_values.clone();
        // Algorithm 13, step 5: 𝐀̂[𝑖, 𝑗] ← SampleNTT(𝜌 ‖ 𝑗 ‖ 𝑖), of which the XOF's first four
        // blocks are looked for. They are public, and they are what the deepest frames of a
        // key generation hold: the name a wipe that falls short of them is reported under.
        for i in 0..k {
            for j in 0..k {
                let name = format!("the XOF output of A-hat[{i}][{j}] (public)");
                generated_values.push((name, shake128(&[rho, &[j as u8, i as u8]], 4 * 168)));
            }
        }
        #[cfg(feature = "fips")]
        generated_values.extend(pct_values(&h));
        let mut decaps_values = key_values.clone();
        decaps_values.extend(encaps_values_of(pk, m, ss));
        decaps_values.extend(named(&[("K-bar", &k_bar)]));
        let pk_image = [pk, &coefficient_image(&pk[..384 * k]), &h].concat();
        Self {
            seed: seed.to_vec(),
            sk: sk.to_vec(),
            pk: pk.to_vec(),
            m: m.to_vec(),
            ct: ct.to_vec(),
            ct_rejected,
            ss_rejected,
            ss: ss.to_vec(),
            key_values,
            generated_values,
            decaps_values,
            pk_image,
        }
    }

    /// The key's public image and a ciphertext to it.
    fn public_with(&self, ct: &[u8]) -> Vec<u8> {
        [&self.pk_image[..], ct].concat()
    }
}

/// 𝑚 of the pair-wise consistency test's encapsulation, a copy of the library's, which is
/// private to it (`mlkem_common::self_test_gate::PCT_M`): the search for the test's (𝐾, 𝑟)
/// depends on the two being the same, which [`pct_controls`] checks; the comparison of the two
/// runs does not.
#[cfg(feature = "fips")]
const PCT_M: &[u8; 32] = b"ML-KEM pairwise consistency test";

/// (𝐾, 𝑟) ← G(𝑚 ‖ H(ek)) of the pair-wise consistency test's encapsulation to the key whose
/// hash is `h` (FIPS 203 Algorithm 17, step 1), and of its decapsulation (Algorithm 18, step 6).
///
/// The library holds both in a `Secret`, which zeroizes itself, as it does the test's
/// ciphertext and the PRF's output, and SHA-3 wipes the frames G ran in: so neither is on the
/// stack whatever the size of key generation's wipe, and the search for them guards that. What
/// a key generation wipe that is too small leaves of the test is its arithmetic, which has no
/// name and which the comparison of the two runs finds, and the matrix's XOF output.
#[cfg(feature = "fips")]
fn pct_values(h: &[u8]) -> Values {
    let kr = sha3_512(&[PCT_M, h]);
    vec![
        ("the PCT's K".to_string(), kr[..32].to_vec()),
        ("the PCT's r".to_string(), kr[32..].to_vec()),
    ]
}

/// With the `fips` feature, the controls of the search for the pair-wise consistency test's
/// values: that [`PCT_M`] is the library's, by its source and by the library's own
/// encapsulation of it, and that a copy of the test's 𝐾 left in a frame is found under its
/// name.
#[cfg(feature = "fips")]
fn pct_controls(scan: &mut Scan) {
    let source = include_str!("../../../crypto/pqc/src/mlkem_common/self_test_gate.rs");
    let declared = format!(
        "pub(crate) const PCT_M: [u8; 32] = *b\"{}\";",
        std::str::from_utf8(PCT_M).unwrap()
    );
    scan.control(
        "control, the harness's PCT_M is the library's",
        source.matches(&declared).count() == 1,
        "mlkem_common/self_test_gate.rs does not declare PCT_M as the harness has it",
    );

    let (pk, _sk) = MLKEM512PrivateKey::from_seed(&seed_of(&bytes_of("PCT control", 64))).unwrap();
    let (_ct, ss): ([u8; MLKEM512_CT_LEN], _) =
        pk.encaps_with_randomness(&randomness_of(PCT_M)).unwrap();
    let encoded: [u8; MLKEM512_PK_LEN] = pk.encode();
    let values = pct_values(&sha3_256(&[&encoded]));
    scan.control(
        "control, the PCT's K is what the library encapsulates with PCT_M",
        values[0].1 == ss.ref_to_bytes(),
        "the harness does not derive the test's K as the library does",
    );

    let mut k = Box::new([0u8; 32]);
    k.copy_from_slice(&values[0].1);
    scan.run(|| leak(&k));
    let found = scan.search(&values);
    scan.control(
        "control, a copy of the PCT's K left in a frame",
        found.len() == 1 && found[0].starts_with("the PCT's K"),
        "not found under its name",
    );
}

/// With the `fips` feature: every self-test the operations here reach, run before anything is
/// measured. A gate runs its self-test on first use, and that run would be measured as part of
/// the operation that made it.
#[cfg(feature = "fips")]
fn self_tests() {
    use bouncycastle_core::fips::{SelfTestError, SelfTestStatus};
    use bouncycastle_digest::{hkdf, hmac, sha2, sha3};
    use bouncycastle_pqc::{mlkem, mlkem_lowmemory};
    type SelfTest = (&'static str, fn() -> Result<(), SelfTestError>, fn() -> SelfTestStatus);
    let all: [SelfTest; 7] = [
        ("SHA-256", sha2::sha256_self_test, sha2::sha256_self_test_status),
        ("SHA-512", sha2::sha512_self_test, sha2::sha512_self_test_status),
        ("HMAC", hmac::self_test, hmac::self_test_status),
        ("SHA-3", sha3::self_test, sha3::self_test_status),
        ("HKDF", hkdf::self_test, hkdf::self_test_status),
        ("ML-KEM", mlkem::self_test, mlkem::self_test_status),
        ("ML-KEM (low-memory)", mlkem_lowmemory::self_test, mlkem_lowmemory::self_test_status),
    ];
    for (name, self_test, _) in all {
        self_test().unwrap_or_else(|e| panic!("the self-test of {name} failed: {e:?}"));
    }
    // After all of them, since one self-test runs others: none may be left for a measured call.
    for (name, _, status) in all {
        assert_eq!(status(), SelfTestStatus::Passed, "the self-test of {name} has not passed");
    }
    println!("built with `fips`: the self-tests have passed, the gates and the PCTs are measured");
}

/// The secrets of an encapsulation to the key encoded as `pk` with `m`, whose shared secret is
/// `ss`: 𝑚 and (𝐾, 𝑟) = G(𝑚 ‖ H(ek)) (FIPS 203 Algorithm 17, step 1).
fn encaps_values_of(pk: &[u8], m: &[u8], ss: &[u8]) -> Values {
    let kr = sha3_512(&[m, &sha3_256(&[pk])]);
    assert_eq!(&kr[..32], ss, "not the shared secret of this 𝑚");
    vec![
        ("m".to_string(), m.to_vec()),
        ("K".to_string(), kr[..32].to_vec()),
        ("r".to_string(), kr[32..].to_vec()),
    ]
}

/// `values` and one more.
fn with(values: &Values, name: &str, bytes: &[u8]) -> Values {
    let mut values = values.clone();
    values.push((name.to_string(), bytes.to_vec()));
    values
}

/// `bouncycastle_pqc::mlkem` for one parameter set: the private key generated, decoded, encoded,
/// copied, compared and expanded, encapsulation to the plain and the expanded public key, and
/// decapsulation with the plain and the expanded private key. A macro, the parameter trait the
/// key types are generic over being private to the module.
macro_rules! std_form {
    (
        $scan:expr, $name:literal, $k:literal, $alg:ty, $sk:ty, $ske:ty, $pke:ty,
        $PK:expr, $SK:expr, $CT:expr, $hash:ty, $kdf_len:literal
    ) => {{
        const PK: usize = $PK;
        const SK: usize = $SK;
        const CT: usize = $CT;
        const KDF: usize = $kdf_len;
        let scan: &mut Scan = &mut $scan;
        let label = |what: &str| format!("{} std {what}", $name);

        let sets: Vec<KeySet> = (0..2)
            .map(|i| {
                let seed = bytes_of(&format!("{} seed {i}", $name), 64);
                let m = bytes_of(&format!("{} m {i}", $name), 32);
                let (pk, sk) = <$sk>::from_seed(&seed_of(&seed)).unwrap();
                let (ct, ss): ([u8; CT], _) =
                    pk.encaps_with_randomness(&randomness_of(&m)).unwrap();
                let sk: [u8; SK] = sk.encode();
                let pk: [u8; PK] = pk.encode();
                KeySet::new($k, &seed, &m, &sk, &pk, &ct, ss.ref_to_bytes())
            })
            .collect();
        let key_of = |i: usize| <$sk>::from_seed(&seed_of(&sets[i].seed)).unwrap();
        let decoded_of = |i: usize| <$sk as PrivateKey<SK>>::from_bytes(&sets[i].sk).unwrap();
        let salt = KeyMaterial::<32>::from_bytes_as_type(&[0x11u8; 32], KeyType::MACKey).unwrap();
        let hkdf = HKDFDescription::<$hash>::new().with_salt(&salt).unwrap();
        // What the HKDF pairing derives from each set's 𝐾, from a run of it.
        let derived: Vec<Vec<u8>> = (0..2)
            .map(|i| {
                let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
                let ss: KeyMaterial<KDF> = DecapsulatingKey::<_, CT, KDF>::decaps(
                    &key_of(i).1,
                    sets[i].ct[..].try_into().unwrap(),
                    params,
                )
                .unwrap();
                ss.ref_to_bytes().to_vec()
            })
            .collect();

        // Everything an operation is handed or fills, on the heap.
        let mut rng = Box::new(rng_of(&[]));
        let mut seed = Box::new(seed_of(&sets[0].seed));
        let mut m = Box::new(randomness_of(&sets[0].m));
        let mut sk = Box::new(<$sk>::zeroized());
        let mut other = Box::new(<$sk>::zeroized());
        let mut ske = Box::new(<$ske>::from(&key_of(0).1));
        let mut pk = Box::new(key_of(0).0);
        let mut pke = Box::new(<$pke>::from(&key_of(0).0));
        let mut encoded = Box::new([0u8; SK]);
        let mut ct = Box::new([0u8; CT]);
        let mut ss = Box::new(KeyMaterial::<32>::new());
        let mut ss_kdf = Box::new(KeyMaterial::<KDF>::new());

        // ---- Key generation. ----
        scan.line(&label("generate_out"), |scan, i| {
            *rng = rng_of(&[&sets[i].seed]);
            scan.run(|| <$sk>::generate_out(&mut *rng, &mut sk)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&*sk)[..], sets[i].sk[..]);
            Out { values: sets[i].generated_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("generate (by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].seed]);
            let (public, private) = scan.run(|| <$sk>::generate(&mut *rng)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&private)[..], sets[i].sk[..]);
            assert_eq!(PublicKey::<PK>::encode(&public)[..], sets[i].pk[..]);
            Out { values: sets[i].generated_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("from_seed_out"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            scan.run(|| <$sk>::from_seed_out(&seed, &mut sk)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&*sk)[..], sets[i].sk[..]);
            Out { values: sets[i].generated_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("from_seed (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            let (_, private) = scan.run(|| <$sk>::from_seed(&seed)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&private)[..], sets[i].sk[..]);
            Out { values: sets[i].generated_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("keygen_from_seed_and_encoded (by value)"), |scan, i| {
            *seed = seed_of(&sets[i].seed);
            encoded.copy_from_slice(&sets[i].sk);
            let (_, private) =
                scan.run(|| <$alg>::keygen_from_seed_and_encoded(&seed, &encoded)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&private)[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });

        // ---- Decoding, encoding, copying and comparing a private key. ----
        scan.line(&label("from_bytes (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].sk);
            let private = scan.run(|| <$sk as PrivateKey<SK>>::from_bytes(&encoded[..])).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&private)[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("sk_decode (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].sk);
            let private = scan.run(|| <$sk>::sk_decode(&encoded)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&private)[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("encode_out"), |scan, i| {
            *sk = key_of(i).1;
            scan.run(|| PrivateKey::<SK>::encode_out(&*sk, &mut encoded));
            assert_eq!(encoded[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("encode (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let bytes: [u8; SK] = scan.run(|| PrivateKey::<SK>::encode(&*sk));
            assert_eq!(bytes[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("seed (by value)"), |scan, i| {
            *sk = key_of(i).1;
            let bytes = scan.run(|| sk.seed()).unwrap();
            assert_eq!(bytes.ref_to_bytes(), &sets[i].seed[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("clone"), |scan, i| {
            *sk = key_of(i).1;
            let copy = scan.run(|| (*sk).clone());
            assert!(copy == *sk);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("clone (decoded key)"), |scan, i| {
            *sk = decoded_of(i);
            let copy = scan.run(|| (*sk).clone());
            assert!(copy == *sk);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("with_preferred_format"), |scan, i| {
            *sk = key_of(i).1;
            let copy = scan
                .run(|| sk.with_preferred_format(bouncycastle_pqc::PreferredKeyFormat::SeedOnly))
                .unwrap();
            assert!(copy == *sk);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("PartialEq::eq (equal)"), |scan, i| {
            *sk = key_of(i).1;
            *other = decoded_of(i);
            assert!(scan.run(|| *sk == *other));
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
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
            assert_eq!(PrivateKey::<SK>::encode(&expanded)[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("expanded from_bytes (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].sk);
            let expanded = scan.run(|| <$ske as PrivateKey<SK>>::from_bytes(&encoded[..])).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&expanded)[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("expanded sk_decode (by value)"), |scan, i| {
            encoded.copy_from_slice(&sets[i].sk);
            let expanded = scan.run(|| <$ske>::sk_decode(&encoded)).unwrap();
            assert_eq!(PrivateKey::<SK>::encode(&expanded)[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("expanded clone"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            let copy = scan.run(|| (*ske).clone());
            assert!(copy == *ske);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("expanded encode_out"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            scan.run(|| PrivateKey::<SK>::encode_out(&*ske, &mut encoded));
            assert_eq!(encoded[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });
        scan.line(&label("expanded encode (by value)"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            let bytes: [u8; SK] = scan.run(|| PrivateKey::<SK>::encode(&*ske));
            assert_eq!(bytes[..], sets[i].sk[..]);
            Out { values: sets[i].key_values.clone(), public: sets[i].pk_image.clone() }
        });

        // ---- Encapsulation: to one key, over two draws of 𝑚. ----
        *pk = key_of(0).0;
        *pke = <$pke>::from(&*pk);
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
        scan.line(&label("expanded encaps_out"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            scan.run(|| pke.encaps_out(&mut *rng, (), &mut ct, &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &encaps_ss[i][..]);
            Out { values: encaps_values[i].clone(), public: encaps_public(i) }
        });
        scan.line(&label("expanded encaps (by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            let (c, s): ([u8; CT], KeyMaterial<32>) =
                scan.run(|| pke.encaps(&mut *rng, ())).unwrap();
            assert_eq!(c[..], encaps_ct[i][..]);
            assert_eq!(s.ref_to_bytes(), &encaps_ss[i][..]);
            Out { values: encaps_values[i].clone(), public: encaps_public(i) }
        });
        scan.line(&label("expanded encaps_with_randomness (by value)"), |scan, i| {
            *m = randomness_of(&sets[i].m);
            let (c, s): ([u8; CT], KeyMaterial<32>) =
                scan.run(|| pke.encaps_with_randomness(&m)).unwrap();
            assert_eq!(c[..], encaps_ct[i][..]);
            assert_eq!(s.ref_to_bytes(), &encaps_ss[i][..]);
            Out { values: encaps_values[i].clone(), public: encaps_public(i) }
        });
        scan.line(&label("expanded encaps (HKDF, by value)"), |scan, i| {
            *rng = rng_of(&[&sets[i].m]);
            let params = KDFParams::new(&hkdf, b"info", KeyLen::<KDF>);
            let (c, s): ([u8; CT], KeyMaterial<KDF>) =
                scan.run(|| pke.encaps(&mut *rng, params)).unwrap();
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
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public_with(&sets[i].ct) }
        });
        scan.line(&label("decaps (by value)"), |scan, i| {
            *sk = key_of(i).1;
            ct.copy_from_slice(&sets[i].ct);
            let s: KeyMaterial<32> = scan.run(|| sk.decaps(&ct, ())).unwrap();
            assert_eq!(s.ref_to_bytes(), &sets[i].ss[..]);
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public_with(&sets[i].ct) }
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
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public_with(&sets[i].ct) }
        });
        scan.line(&label("expanded decaps_out"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            ct.copy_from_slice(&sets[i].ct);
            scan.run(|| ske.decaps_out(&ct, (), &mut ss)).unwrap();
            assert_eq!(ss.ref_to_bytes(), &sets[i].ss[..]);
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public_with(&sets[i].ct) }
        });
        scan.line(&label("expanded decaps (by value)"), |scan, i| {
            *ske = <$ske>::from(&key_of(i).1);
            ct.copy_from_slice(&sets[i].ct);
            let s: KeyMaterial<32> = scan.run(|| ske.decaps(&ct, ())).unwrap();
            assert_eq!(s.ref_to_bytes(), &sets[i].ss[..]);
            Out { values: sets[i].decaps_values.clone(), public: sets[i].public_with(&sets[i].ct) }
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

fn main() {
    if let Some(mode) = std::env::args().nth(1) {
        if mode != "measure" && mode != "depths" {
            eprintln!("usage: mlkem_stack_harness [measure|depths]");
            std::process::exit(2);
        }
    }
    #[cfg(feature = "fips")]
    self_tests();
    let mut scan = Scan::new();
    let mut key = Box::new([0u8; 32]);

    // The controls.
    let named = |d: &[u8]| -> Values { vec![("d".to_string(), d.to_vec())] };
    let mut clean = true;
    for _ in 0..2 {
        scan.keep();
        scan.run(|| {});
        clean &= scan.search(&named(&bytes_of("control 0", 32))).is_empty();
    }
    let same = scan.differences(&[], &[]).0 == 0;
    scan.control("control, nothing run", clean, "something found");
    scan.control("control, nothing run twice", same, "the stacks differ");
    let mut found = true;
    for i in 0..2 {
        let d = bytes_of(&format!("control {i}"), 32);
        key.copy_from_slice(&d);
        scan.keep();
        scan.run(|| leak(&key));
        found &= scan.search(&named(&d)).len() == 1;
    }
    let differ = scan.differences(&[], &[]).0 > 0;
    scan.control(
        "control, a copy of d left in a frame",
        found,
        "not found, so an operation that leaves nothing proves nothing",
    );
    scan.control(
        "control, copies of two keys left in a frame",
        differ,
        "not found, so an operation that leaves the same stack proves nothing",
    );
    for (what, held) in public::controls() {
        scan.control(&format!("control, the comparison's rule, {what}"), held, "it did not");
    }
    #[cfg(feature = "fips")]
    pct_controls(&mut scan);

    std_form!(
        scan,
        "ML-KEM-512",
        2,
        MLKEM512,
        MLKEM512PrivateKey,
        MLKEM512PrivateKeyExpanded,
        MLKEM512PublicKeyExpanded,
        MLKEM512_PK_LEN,
        MLKEM512_SK_LEN,
        MLKEM512_CT_LEN,
        SHA256,
        32
    );
    std_form!(
        scan,
        "ML-KEM-768",
        3,
        MLKEM768,
        MLKEM768PrivateKey,
        MLKEM768PrivateKeyExpanded,
        MLKEM768PublicKeyExpanded,
        MLKEM768_PK_LEN,
        MLKEM768_SK_LEN,
        MLKEM768_CT_LEN,
        SHA512,
        64
    );
    std_form!(
        scan,
        "ML-KEM-1024",
        4,
        MLKEM1024,
        MLKEM1024PrivateKey,
        MLKEM1024PrivateKeyExpanded,
        MLKEM1024PublicKeyExpanded,
        MLKEM1024_PK_LEN,
        MLKEM1024_SK_LEN,
        MLKEM1024_CT_LEN,
        SHA512,
        64
    );
    low::run(&mut scan);
    hybrid::run(&mut scan);

    if scan.measuring {
        println!(
            "\nleast reach of each wipe, in bytes below the call, for ML-KEM-512, -768 and -1024 \
             (None: a wipe of it was not seen), and that with a quarter more:"
        );
        for ((form, constant), least) in &scan.leasts {
            let show = |row: [Option<usize>; 3]| {
                row.map(|l| l.map_or("None".to_string(), |l| l.to_string())).join(", ")
            };
            let more = least.map(|l| l.map(|l| l + l.div_ceil(4)));
            println!(
                "least {form} {constant}: [{}], with a quarter more [{}]",
                show(*least),
                show(more)
            );
        }
    }
    std::process::exit(if scan.failures == 0 { 0 } else { 1 });
}
