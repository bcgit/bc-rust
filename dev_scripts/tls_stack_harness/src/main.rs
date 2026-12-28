//! What the TLS key exchange (`bouncycastle_tls::group`) leaves on the dead stack, for
//! `../check_tls_stack.sh`, over each of its groups: X25519MLKEM768, x25519, secp256r1,
//! secp384r1, curveSM2, mlkem512, mlkem768 and mlkem1024. For each operation the stack below
//! the call is painted, the operation run with its results going to the heap or to a live frame
//! above, the dead stack copied out, and the copy searched for the 8-byte words of every secret
//! the operation handled: the RNG's output, the private half of the share (an X25519 scalar as
//! drawn and clamped, an EC scalar as bytes and limbs, ML-KEM's seeds `d` and `z` and the
//! coefficients of its secret vector), the shared secret (for ECDH with the `y` of the shared
//! point, for ML-KEM with the message `m` and the encryption randomness `r`). The RNG is a
//! fixed one, so the values are computed here and checked against the operation's own output
//! before they are searched for.
//!
//! The operations are a client's generation of its share (by value and into a slot it holds,
//! typed and for a group chosen at run time), the writing of its `key_exchange`, the
//! agreement that consumes it, and the server's half, which makes its share and the secret.
//!
//! A client's connection is then run ([`connection`]) over each group and each kind of suite:
//! `ClientConnection::new`, and `process` of a ServerHello, after which the handshake traffic
//! keys and IVs are searched for as well, and the connection itself for the shares it dropped.
//!
//! Whole connections are then run ([`whole`]), a client's and a server's against each other
//! under each suite: a full handshake, a resumed one, one resumed after a HelloRetryRequest
//! and one whose ends have a device derive their secrets, each with its tickets, a key update
//! and an exported key, and every call of either end over a painted stack that is searched
//! for every secret of the connection. The connection's own memory is searched after each
//! call and once it is dropped, for what it should no longer hold.
//!
//! Each operation is also run twice, at the same addresses, over different secrets (two draws
//! of the RNG), and the two copies compared: but for what the operation hands out, they must
//! be the same. A whole connection's call that seals or opens a record is searched for the
//! record's nonce and the limbs of its key as well, the AEAD wiping its own frames.
//!
//! Not run: a client's authentication with a certificate, in the handshake or after it, a
//! handshake that fails anywhere but at the record of the client's Finished, `end_of_input`,
//! and a key update or a flight that waits for room.
//!
//! Each operation runs with the callee- and caller-saved registers zero ([`scrubbed`]). With
//! `STACK_DETAIL` set, each finding is also printed with how far below the call it lies
//! (negative above it, in this program's frames), which is what a wipe is sized from, and a
//! differing run too short to be taken for public with whether it is a piece of what is.
//!
//! Controls: nothing run must leave nothing, and the same stack twice; a copy of a key left in
//! a frame must be found, and copies of two keys must differ.
//!
//!   target/release/tls_stack_harness
//!
//! One line per operation, `ok` or `FAIL`; the exit status is 1 if anything failed.
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{AEADInPlaceEncryptionKey, FromKeyMaterial};
use bouncycastle_core::traits::{Hash, KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHA3_256, SHA3_512};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::curve::{Array, Curve, FieldElement, JacobianPoint, SecretScalar};
use bouncycastle_ec::eccdh::ECCDHPublicKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_pkix::x509::ServerName;
use bouncycastle_pqc::mlkem::{MLKEM512PrivateKey, MLKEM768PrivateKey, MLKEM1024PrivateKey};
use bouncycastle_symmetric::aes::{AES128Key, AES256Key};
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::{CCM, GCM};
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::client::{ClientConfig, ClientConnection};
use bouncycastle_tls::codec::Writer;
use bouncycastle_tls::codepoint::{CipherSuite, ProtocolVersion, SignatureScheme};
use bouncycastle_tls::connection::ConnectionBuffers;
use bouncycastle_tls::connection::Endpoint;
use bouncycastle_tls::device::SuiteHash;
use bouncycastle_tls::group::{
    AnyClientKeyShare, ClientKeyShare, CurveSM2, ECCDH, Group, MLKEM512, MLKEM768, MLKEM1024, P256,
    P384, SharedSecret, SupportedGroup, X25519, X25519MLKEM768, any_server_share_out,
    server_share_out,
};
use bouncycastle_tls::handshake;
use bouncycastle_tls::handshake::extensions::KeyShareEntry;
use bouncycastle_tls::handshake::messages::{
    Certificate, ClientHello, EncryptedExtensions, ServerHello,
};
use bouncycastle_tls::hazmat::key_schedule::{EarlySecret, PreSharedKey};
use bouncycastle_tls::hazmat::record::RecordSealer;
use bouncycastle_tls::record::{self, ContentType};
use bouncycastle_tls::verify::{DEFAULT_SIGNATURE_SCHEMES, ServerCertificateVerifier};
use bouncycastle_utils::secret::ZeroizablePrimitive;
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use std::collections::{HashMap, HashSet};
use std::hint::black_box;

#[path = "../../stack_public_run.rs"]
mod public;
#[path = "../../stack_scrubbed_call.rs"]
mod scrubbed;
mod whole;

/// How far below the call the stack is painted and searched. The deepest operation here, ML-KEM-1024's
/// key generation, uses under 64 KiB.
const DEPTH: usize = 256 * 1024;
/// The gap between the frame that takes the copy and the operation's first frame.
const PAD: usize = 16 * 1024;
const PAINT: u8 = 0xA5;
/// How far below the call a difference between two runs is put down to the operation's first
/// frames and not counted. None is: with the registers zeroed ([`Scan::run`]),
/// every input in one buffer for both runs, and what an operation hands out, as it lies in
/// memory, named in its public image, no row differs there on x86-64 (rustc 1.100, 1.97 and
/// 1.88) or arm64 (rustc 1.100 and 1.97).
const SAVED_REGISTERS: usize = 0;

/// The fixed RNG's seed: an operation's draws, of at most 96 octets, at its start.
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

/// Copies the `DEPTH` bytes below this frame into `buf`, lowest address first.
#[inline(never)]
fn snapshot(buf: &mut [u8]) {
    let marker = 0u8;
    let top = black_box(&raw const marker as usize) & !15;
    let base = top - DEPTH;
    for (i, b) in buf.iter_mut().enumerate() {
        // SAFETY: none that Rust would recognise: this reads the stack below the current
        // frame, which no live object owns. It is what this program exists to do. The pages
        // are mapped, `paint` having written every byte of them, and on x86-64 and arm64 Linux
        // nothing else writes below the stack pointer of a thread that takes no signal.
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

/// The leak the second control looks for: a copy of `value` in a frame, left as it is.
#[inline(never)]
fn leak(value: &[u8; 32]) {
    let mut local = *value;
    black_box(&mut local);
}

/// A named secret, as the bytes it would be in memory.
type Values = Vec<(String, Vec<u8>)>;

/// A big-endian integer as its limbs lie in memory: the bytes in the other order.
fn limb_image(be: &[u8]) -> Vec<u8> {
    be.iter().rev().copied().collect()
}

/// An integer given as big-endian bytes: as those bytes and as limbs.
fn push_integer(values: &mut Values, name: &str, be: &[u8]) {
    values.push((format!("{name} (bytes)"), be.to_vec()));
    values.push((format!("{name} (limbs)"), limb_image(be)));
}

/// The painted stack's copy, the copy before it, and the count of what failed.
struct Scan {
    buf: Vec<u8>,
    before: Vec<u8>,
    failures: usize,
}

impl Scan {
    fn new() -> Self {
        Self { buf: vec![0u8; DEPTH], before: vec![0u8; DEPTH], failures: 0 }
    }

    /// Paints, runs `f` and copies the stack out. What `f` returns comes back by value. Run with
    /// the registers zero ([`scrubbed`]), and painted from that frame down as well
    /// as from [`measure`]'s, so that the slots `measure`'s own frame leaves unwritten hold the
    /// paint and not what an earlier call of this program's left there.
    fn run<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let mut result = None;
        let buf = &mut self.buf;
        scrubbed::call(|| {
            paint();
            result = Some(measure(buf, f));
        });
        result.unwrap()
    }

    /// Runs `f` over a painted stack, with the registers zero, and takes no copy of it.
    fn placed(&mut self, f: impl FnOnce()) {
        scrubbed::call(|| {
            paint();
            run_deep(f);
        });
    }

    /// The bytes of stack the last run used, and for each of `values`, how many of its words
    /// were found in them and how many it has.
    fn search(&self, values: &Values) -> (usize, Vec<(String, usize, usize)>) {
        let lowest = self.buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
        let used = (DEPTH - lowest).saturating_sub(PAD);
        // Every 8 bytes of the used region, at every offset: a secret need not lie aligned.
        let mut windows: HashSet<&[u8]> = HashSet::new();
        for i in lowest..DEPTH.saturating_sub(7) {
            windows.insert(&self.buf[i..i + 8]);
        }
        let mut counts = Vec::new();
        for (name, image) in values {
            // The value's 8-byte words, and its last 8 bytes where they are not one of those.
            let mut words: Vec<&[u8]> = image.chunks_exact(8).collect();
            if image.len() > 8 && image.len() % 8 != 0 {
                words.push(&image[image.len() - 8..]);
            }
            // A word of one repeated byte (a zero limb, padding) says nothing when found.
            words.retain(|w| w.iter().any(|b| *b != w[0]));
            let hits = words.iter().filter(|w| windows.contains(*w)).count();
            counts.push((name.clone(), hits, words.len()));
        }
        (used, counts)
    }

    /// After an operation: none of `values` may be on the stack it used.
    fn clean(&mut self, operation: &str, values: &Values) {
        let (used, counts) = self.search(values);
        let found: Vec<String> = counts
            .iter()
            .filter(|(_, hits, _)| *hits > 0)
            .map(|(name, hits, words)| format!("{name}: {hits} of {words} words"))
            .collect();
        if detail() {
            self.where_found(values);
        }
        if found.is_empty() {
            println!("ok   {operation}: none of its secrets in the {used} bytes of stack it used");
        } else {
            println!(
                "FAIL {operation}: left in the {used} bytes of stack it used: {}",
                found.join(", ")
            );
            self.failures += 1;
        }
    }

    /// With `STACK_DETAIL` set: how far below the call each word of `values` that was found lies,
    /// negative for a word above it, in the frames of this program that run the operation.
    fn where_found(&self, values: &Values) {
        for (name, image) in values {
            for word in image.chunks_exact(8).filter(|w| w.iter().any(|b| *b != w[0])) {
                for at in (0..DEPTH - 7).filter(|at| self.buf[*at..at + 8] == *word) {
                    let below = (DEPTH - PAD) as isize - at as isize;
                    println!("       {name}: a word {below} bytes below the call");
                }
            }
        }
    }

    /// After the leak control: every word of `values` must be found.
    fn leaked(&mut self, operation: &str, values: &Values) {
        let (_, counts) = self.search(values);
        if counts.iter().all(|(_, hits, words)| *words > 0 && hits == words) {
            println!("ok   {operation}: found");
        } else {
            println!(
                "FAIL {operation}: not found, so an operation that leaves nothing proves nothing"
            );
            self.failures += 1;
        }
    }

    /// None of `values` may be in `image`, the bytes of an object the operation left: searched
    /// as the stack is.
    fn absent(&mut self, what: &str, image: &[u8], values: &Values) {
        let found: Vec<&str> = values
            .iter()
            .filter(|(_, value)| {
                value
                    .chunks_exact(8)
                    .filter(|w| w.iter().any(|b| *b != w[0]))
                    .any(|w| image.windows(8).any(|at| at == w))
            })
            .map(|(name, _)| name.as_str())
            .collect();
        if found.is_empty() {
            println!("ok   {what}: none of the secrets in its {} bytes", image.len());
        } else {
            println!("FAIL {what}: left in its {} bytes: {}", image.len(), found.join(", "));
            self.failures += 1;
        }
    }

    /// Those of `values` that are in `image` more often than it may hold them: once for one of
    /// `held`, and not at all for another.
    fn kept(image: &[u8], values: &Values, held: &[Vec<u8>]) -> Vec<String> {
        let mut words: HashMap<&[u8], usize> = HashMap::new();
        for word in image.windows(8) {
            *words.entry(word).or_default() += 1;
        }
        values
            .iter()
            .filter_map(|(name, value)| {
                let allowed = usize::from(held.contains(value));
                let most = value
                    .chunks_exact(8)
                    .filter(|w| w.iter().any(|b| *b != w[0]))
                    .map(|w| words.get(w).copied().unwrap_or(0))
                    .max()?;
                match most {
                    most if most <= allowed => None,
                    1 => Some(name.clone()),
                    most => Some(format!("{name} ({most} times)")),
                }
            })
            .collect()
    }

    /// `image` is the bytes of an object that holds `held` and no other of `values`: none of
    /// the others may be in it, and none of `held` twice, a second copy being one that was
    /// moved from and not cleared.
    fn holds(&mut self, what: &str, image: &[u8], values: &Values, held: &[Vec<u8>]) {
        let found = Self::kept(image, values, held);
        if found.is_empty() {
            println!(
                "ok   {what}: none of the secrets it does not hold in its {} bytes",
                image.len()
            );
        } else {
            println!("FAIL {what}: left in its {} bytes: {}", image.len(), found.join(", "));
            self.failures += 1;
            for (name, value) in values.iter().filter(|_| detail()) {
                let words = || value.chunks_exact(8).filter(|w| w.iter().any(|b| *b != w[0]));
                let at: Vec<usize> = (0..image.len().saturating_sub(7))
                    .filter(|at| words().any(|w| image[*at..*at + 8] == *w))
                    .collect();
                if !at.is_empty() {
                    println!("       {name}: a word of it at {at:?}");
                }
            }
        }
    }

    /// Which bytes of `image` are of one of `held`: of the whole of it, or of one of its
    /// 64-bit words, which is how a key's state lies among its lengths and flags. A 32-bit
    /// piece of one with three non-zero octets or more is marked as well, since a key laid out
    /// at 4-byte alignment shares words with a tag or its strength, and a length or a flag
    /// has fewer.
    fn held_bytes(image: &[u8], held: &[Vec<u8>]) -> Vec<bool> {
        let mut marked = vec![false; image.len()];
        let words: HashSet<&[u8]> = held
            .iter()
            .flat_map(|value| value.chunks_exact(8))
            .filter(|w| w.iter().any(|b| *b != w[0]))
            .collect();
        for at in 0..image.len().saturating_sub(7) {
            if words.contains(&image[at..at + 8]) {
                marked[at..at + 8].fill(true);
            }
        }
        for value in held.iter().filter(|value| value.len() >= 8) {
            for at in 0..=image.len().saturating_sub(value.len()) {
                if image[at..].starts_with(value) {
                    marked[at..at + value.len()].fill(true);
                }
            }
        }
        let pieces: HashSet<&[u8]> = held
            .iter()
            .flat_map(|value| value.chunks_exact(4))
            .filter(|piece| piece.iter().filter(|b| **b != 0).count() >= 3)
            .collect();
        for at in 0..image.len().saturating_sub(3) {
            if pieces.contains(&image[at..at + 4]) {
                marked[at..at + 4].fill(true);
            }
        }
        marked
    }

    /// After the same object of two runs over different secrets, `before` and `image`: its
    /// memory must be the same both times, but for what it then held, `held_before` and
    /// `held`, and for what is public of each run. A known value is not needed for this, so
    /// it reaches what a vacated place or a padding byte was left with. An address of this
    /// program's heap is reported on a `left` line and not failed.
    #[allow(clippy::too_many_arguments)]
    fn same_memory(
        &mut self,
        what: &str,
        before: &[u8],
        image: &[u8],
        held_before: &[Vec<u8>],
        held: &[Vec<u8>],
        values: [&Values; 2],
        public_before: &[u8],
        public: &[u8],
    ) {
        assert_eq!(before.len(), image.len());
        let (marked_before, marked) =
            (Self::held_bytes(before, held_before), Self::held_bytes(image, held));
        let differs = |at: usize| before[at] != image[at] && !(marked_before[at] && marked[at]);
        let is_public = |i: usize, end: usize| {
            public::public_run(before, image, i, end, public_before, public, &[])
        };
        // An address of this program's heap, which is not at one place in the two runs: both
        // words have the upper half of an allocation made here.
        let heap = Box::new(0u8);
        let upper = (&raw const *heap as u64) >> 32;
        let word = |image: &[u8], at: usize| {
            u64::from_le_bytes(image[at & !7..(at & !7) + 8].try_into().unwrap())
        };
        let address = |i: usize, end: usize| {
            let (was, is) = (word(before, i), word(image, i));
            (end - 1) & !7 == i & !7 && was >> 32 == upper && is >> 32 == upper
        };
        let (mut found, mut left) = (Vec::new(), Vec::new());
        let mut i = 0;
        while i < image.len() {
            if !differs(i) {
                i += 1;
                continue;
            }
            let end = (i..image.len()).find(|at| !differs(*at)).unwrap_or(image.len());
            // A run may begin with the last octets of one public value, fewer than a piece.
            let explained = is_public(i, end)
                || (1..4.min(end - i)).any(|k| is_public(i, i + k) && is_public(i + k, end));
            if explained {
            } else if address(i, end) {
                left.push((i, end));
            } else {
                found.push((i, end));
            }
            i = end;
        }
        let print = |runs: &[(usize, usize)]| {
            for &(i, end) in runs {
                let (from, to) = (i & !7, (end.div_ceil(8) * 8).min(image.len()));
                println!(
                    "       {} bytes at {i}: {:02x?} / {:02x?}, in the words {:02x?} / {:02x?}",
                    end - i,
                    &before[i..end],
                    &image[i..end],
                    &before[from..to],
                    &image[from..to]
                );
                // Four bytes or more of a secret are no accident.
                for (run, bytes) in [&before[i..end], &image[i..end]].into_iter().enumerate() {
                    for (name, value) in values[run].iter().filter(|_| bytes.len() >= 4) {
                        if let Some(at) = value.windows(bytes.len()).position(|w| w == bytes) {
                            println!("       run {run}: octets {at}.. of {name}");
                        }
                    }
                }
            }
        };
        let count = |runs: &[(usize, usize)]| runs.iter().map(|(i, end)| end - i).sum::<usize>();
        if !left.is_empty() {
            // Not failed: the library allocates nothing, so the address is this program's.
            println!(
                "left {what}: {} bytes of its memory differ, as an address of this program's \
                 heap",
                count(&left)
            );
            if detail() {
                print(&left);
            }
        }
        if found.is_empty() {
            println!("ok   {what}: the same memory over different secrets");
        } else {
            println!("FAIL {what}: {} bytes of its memory differ with the secrets", count(&found));
            self.failures += 1;
            if detail() {
                print(&found);
            }
        }
    }

    /// Keeps the last run's copy, to compare the next run's with.
    fn keep(&mut self) {
        self.before.copy_from_slice(&self.buf);
    }

    /// The bytes in which the last run's stack is not the kept run's, leaving out those that
    /// are pieces of `public` in the one and the same pieces of `public_before` in the other
    /// ([`public::public_run`]), and how far below the call the furthest of them is.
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
            // The first frames of a call save the registers they go on to use, and what those
            // held is this program's own: a loop's pointer, a length. Only the bytes of the run
            // within SAVED_REGISTERS of the call are put down to that.
            let deep_end = end.min((DEPTH - PAD).saturating_sub(SAVED_REGISTERS));
            if !explained && deep_end > i {
                if detail() {
                    let (from, to) = (i & !7, (deep_end + 7).min(DEPTH) & !7);
                    println!(
                        "       {} bytes differ {} bytes below the call: {:02x?} / {:02x?}",
                        deep_end - i,
                        (DEPTH - i).saturating_sub(PAD),
                        &self.before[from..to.max(from + 8)],
                        &self.buf[from..to.max(from + 8)]
                    );
                    // A run too short to be taken for public may still be a piece of it.
                    let (was, is) = (&self.before[i..deep_end], &self.buf[i..deep_end]);
                    let places = (0..=public.len().saturating_sub(is.len()))
                        .filter(|&at| public[at..].starts_with(is))
                        .filter(|&at| public_before[at..].starts_with(was))
                        .count();
                    if places > 0 {
                        println!(
                            "       which are in what is public of each run, at {places} places"
                        );
                    }
                }
                count += deep_end - i;
                furthest = furthest.max((DEPTH - i).saturating_sub(PAD));
            }
            i = end;
        }
        (count, furthest)
    }

    /// After the same operation run twice, at the same addresses, over different secrets: the
    /// stack it used must be the same both times, but for what it handed out, `public_before`
    /// the first time and `public` the second. A known value is not needed for this, so it
    /// reaches the intermediates that [`Self::clean`] has no name for.
    fn same(&mut self, operation: &str, public_before: &[u8], public: &[u8]) {
        assert_eq!(public_before.len(), public.len());
        match self.differences(public_before, public) {
            (0, _) => println!("ok   {operation}: the same stack over different secrets"),
            (count, furthest) => {
                println!(
                    "FAIL {operation}: {count} bytes of stack differ with the secrets, the \
                     furthest {furthest} bytes below the call"
                );
                self.failures += 1;
            }
        }
    }

    /// After the leak control run twice: the two copies must differ.
    fn differs(&mut self, operation: &str) {
        if self.differences(&[], &[]).0 > 0 {
            println!("ok   {operation}: found");
        } else {
            println!(
                "FAIL {operation}: not found, so an operation that leaves the same stack proves \
                 nothing"
            );
            self.failures += 1;
        }
    }
}

/// What is overwritten after the credentials are generated, in 64-bit words: 256 kB, which is
/// more than the 49 kB below `main` their keys' encodings were found at.
const CREDENTIALS_WIPED_WORDS: usize = 32768;

/// Whether `STACK_DETAIL` is set: then where each finding lies is printed too, for sizing a wipe.
fn detail() -> bool {
    std::env::var_os("STACK_DETAIL").is_some()
}

/// `len` bytes of SHA-512 in counter mode over `label`: the harness's own source of distinct,
/// fixed secrets.
fn bytes_of(label: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for counter in 0u32.. {
        if out.len() >= len {
            break;
        }
        let mut hash = SHA512::default();
        hash.do_update(label.as_bytes());
        hash.do_update(&counter.to_be_bytes());
        let mut block = [0u8; 64];
        hash.do_final_out(&mut block);
        out.extend_from_slice(&block);
    }
    out.truncate(len);
    out
}

/// A fixed RNG whose first draw is `draw`.
fn rng_of(draw: &[u8]) -> Rng {
    let mut seed = [0u8; SEED_LEN];
    seed[..draw.len()].copy_from_slice(draw);
    FixedSeedRNG::new(seed)
}

/// An EC point's encoding as what [`Scan::same`] lets differ: the encoding and the limbs of its
/// coordinates.
fn point_image(encoded: &[u8]) -> Vec<u8> {
    let half = (encoded.len() - 1) / 2;
    [encoded, &limb_image(&encoded[1..1 + half]), &limb_image(&encoded[1 + half..])].concat()
}

/// The bytes of `value` as it lies in memory.
fn memory_image<T>(value: &T) -> Vec<u8> {
    // SAFETY: `value` is a live, initialized `T` of `size_of::<T>()` bytes; a padding byte read
    // here is only ever compared.
    unsafe { core::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
        .to_vec()
}

/// What the harness knows of a group: the secrets its operations handle, from the RNG's draws,
/// and what they hand out.
trait Probe: Group<Secret: Default> + Sized {
    const NAME: &'static str;
    const ANY: SupportedGroup;
    /// How many octets of the RNG a client's share draws.
    const CLIENT_DRAW_LEN: usize;

    /// The private half of a client's share generated from `draw`, with the draw.
    fn client_values(draw: &[u8]) -> Values;
    /// The private half a server's response draws from `draw`, where it has one.
    fn server_values(draw: &[u8]) -> Values;
    /// What either side's agreement handles besides its private half, `secret` being what the
    /// operation gave: checked against the values computed here.
    fn agreement_values(
        client_draw: &[u8],
        server_draw: &[u8],
        client_share: &[u8],
        server_share: &[u8],
        secret: &[u8],
    ) -> Values;
    /// The client's share, of `draw`, as it may lie in memory: what two runs may differ in.
    fn client_image(draw: &[u8], share: &[u8]) -> Vec<u8>;
    /// The server's share likewise.
    fn server_image(share: &[u8]) -> Vec<u8>;
}

/// An X25519 private key from 32 octets of the RNG: as drawn and as clamped.
fn x25519_values(draw: &[u8]) -> Values {
    let clamped = X25519PrivateKey::from_bytes(&draw[..32]).unwrap().encode();
    vec![
        ("X25519 RNG output".into(), draw[..32].to_vec()),
        ("X25519 private key (clamped)".into(), clamped.to_vec()),
    ]
}

impl Probe for X25519 {
    const NAME: &'static str = "x25519";
    const ANY: SupportedGroup = SupportedGroup::X25519;
    const CLIENT_DRAW_LEN: usize = 32;

    fn client_values(draw: &[u8]) -> Values {
        x25519_values(draw)
    }

    fn server_values(draw: &[u8]) -> Values {
        x25519_values(draw)
    }

    fn agreement_values(_: &[u8], _: &[u8], _: &[u8], _: &[u8], secret: &[u8]) -> Values {
        vec![("shared secret".into(), secret.to_vec())]
    }

    fn client_image(_: &[u8], share: &[u8]) -> Vec<u8> {
        share.to_vec()
    }

    fn server_image(share: &[u8]) -> Vec<u8> {
        share.to_vec()
    }
}

/// An EC private key from the RNG's draw: `d`, as bytes and limbs, and the draw.
fn ec_values<C, const SK: usize>(draw: &[u8]) -> (Values, [u8; SK])
where
    C: Curve<ScalarBytes = [u8; SK]>,
{
    let wide = &draw[..C::EXTRA_BITS_DRAW_LEN];
    let d = C::reduce_wide_bits_mod_n_minus_1(wide).to_be_bytes();
    let mut values = Values::new();
    push_integer(&mut values, "d", &d);
    push_integer(&mut values, "RNG output", wide);
    (values, d)
}

/// `[d]Q`, for the private key `d` and the encoded public key `q`: its `x`, which is the shared
/// secret, and its `y`, each as bytes and as limbs, and in Montgomery form.
fn shared_point_values<C, const SK: usize, const PK: usize, const FE: usize>(
    values: &mut Values,
    d: &[u8; SK],
    q: &[u8; PK],
) where
    C: Curve<ScalarBytes = [u8; SK], PkUncompressed = [u8; PK], FeBytes = [u8; FE]>,
{
    let (x, y) = C::decode(q).unwrap();
    let p = C::multiply_point(&C::Scalar::from_be_bytes(d), &C::Point::from_affine(x, y));
    let (px, py) = p.to_affine().unwrap();
    push_integer(values, "Z", &C::fe_be_bytes_from_limbs(&px.to_limbs()));
    push_integer(values, "Z y", &C::fe_be_bytes_from_limbs(&py.to_limbs()));
    let mut two = C::Limbs::ZEROED;
    two.as_mut()[0] = 2;
    let (two, mut r) = (C::Fe::from_limbs(two), C::Fe::from_limbs(C::Limbs::ZEROED));
    let mut one = C::Limbs::ZEROED;
    one.as_mut()[0] = 1;
    r = r.add(&C::Fe::from_limbs(one));
    for _ in 0..64 * C::Limbs::LEN {
        r = r.mul(&two);
    }
    for (part, v) in [("", px), (" y", py)] {
        let mont = C::fe_be_bytes_from_limbs(&v.mul(&r).to_limbs());
        push_integer(values, &format!("Z{part} (Montgomery)"), &mont);
    }
}

/// The name and the run-time form of a curve's group.
trait NamedCurve {
    const GROUP_NAME: &'static str;
    const GROUP: SupportedGroup;
}

impl NamedCurve for P256 {
    const GROUP_NAME: &'static str = "secp256r1";
    const GROUP: SupportedGroup = SupportedGroup::Secp256r1;
}

impl NamedCurve for P384 {
    const GROUP_NAME: &'static str = "secp384r1";
    const GROUP: SupportedGroup = SupportedGroup::Secp384r1;
}

impl NamedCurve for CurveSM2 {
    const GROUP_NAME: &'static str = "curveSM2";
    const GROUP: SupportedGroup = SupportedGroup::CurveSM2;
}

impl<C, const SK: usize, const PK: usize, const FE: usize> Probe for ECCDH<C>
where
    C: NamedCurve + Curve<ScalarBytes = [u8; SK], PkUncompressed = [u8; PK], FeBytes = [u8; FE]>,
    ECCDH<C>: Group<Secret = KeyMaterial<FE>>,
{
    const NAME: &'static str = C::GROUP_NAME;
    const ANY: SupportedGroup = C::GROUP;
    const CLIENT_DRAW_LEN: usize = C::EXTRA_BITS_DRAW_LEN;

    fn client_values(draw: &[u8]) -> Values {
        ec_values::<C, SK>(draw).0
    }

    fn server_values(draw: &[u8]) -> Values {
        ec_values::<C, SK>(draw).0
    }

    fn agreement_values(
        client_draw: &[u8],
        _: &[u8],
        _: &[u8],
        server_share: &[u8],
        secret: &[u8],
    ) -> Values {
        let d = ec_values::<C, SK>(client_draw).1;
        let mut values = Values::new();
        shared_point_values::<C, SK, PK, FE>(&mut values, &d, server_share.try_into().unwrap());
        assert_eq!(values[0].1, secret, "not its Z");
        values
    }

    fn client_image(_: &[u8], share: &[u8]) -> Vec<u8> {
        Self::server_image(share)
    }

    fn server_image(share: &[u8]) -> Vec<u8> {
        let key = ECCDHPublicKey::<C>::from_bytes(share).unwrap();
        [point_image(share), memory_image(&key)].concat()
    }
}

/// What the harness asks of an ML-KEM parameter set.
trait Kem {
    const NAME: &'static str;
    const ANY: SupportedGroup;
    /// The octets of the encoded decapsulation key that are the secret vector: 384 k.
    const S_LEN: usize;
    /// The encoded decapsulation key of the 64 octets `d || z`, and that key and its
    /// encapsulation key as they lie in memory.
    fn key_pair(seed: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>);
}

impl Kem for MLKEM512 {
    const NAME: &'static str = "mlkem512";
    const ANY: SupportedGroup = SupportedGroup::MLKEM512;
    const S_LEN: usize = 384 * 2;

    fn key_pair(seed: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (pk, sk) = MLKEM512PrivateKey::generate(&mut rng_of(&seed[..64])).unwrap();
        (sk.encode().to_vec(), memory_image(&sk), memory_image(&pk))
    }
}

impl Kem for MLKEM768 {
    const NAME: &'static str = "mlkem768";
    const ANY: SupportedGroup = SupportedGroup::MLKEM768;
    const S_LEN: usize = 384 * 3;

    fn key_pair(seed: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (pk, sk) = MLKEM768PrivateKey::generate(&mut rng_of(&seed[..64])).unwrap();
        (sk.encode().to_vec(), memory_image(&sk), memory_image(&pk))
    }
}

impl Kem for MLKEM1024 {
    const NAME: &'static str = "mlkem1024";
    const ANY: SupportedGroup = SupportedGroup::MLKEM1024;
    const S_LEN: usize = 384 * 4;

    fn key_pair(seed: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (pk, sk) = MLKEM1024PrivateKey::generate(&mut rng_of(&seed[..64])).unwrap();
        (sk.encode().to_vec(), memory_image(&sk), memory_image(&pk))
    }
}

/// An ML-KEM decapsulation key from the RNG's 64 octets: the seeds `d` and `z`, and the
/// secret vector as the key holds it, sixteen bits to a coefficient. The key need not hold a
/// coefficient reduced, so the vector is found in the key as it lies in memory, as the
/// coefficients that are those of its encoding mod q.
fn kem_client_values<K: Kem>(draw: &[u8]) -> Values {
    const Q: i32 = 3329;
    let (encoded, in_memory, _) = K::key_pair(draw);
    // ByteDecode12 (FIPS 203 Algorithm 6) of the encoded vector: two coefficients to three
    // octets.
    let mut s = Vec::new();
    for three in encoded[..K::S_LEN].chunks_exact(3) {
        let (a, b, c) = (three[0] as i32, three[1] as i32, three[2] as i32);
        s.push(a | (b & 0x0F) << 8);
        s.push(b >> 4 | c << 4);
    }
    let held = in_memory
        .windows(2 * s.len())
        .find(|held| {
            held.chunks_exact(2)
                .zip(&s)
                .all(|(c, s)| (i16::from_le_bytes([c[0], c[1]]) as i32 - s).rem_euclid(Q) == 0)
        })
        .expect("the key's secret vector");
    vec![
        ("ML-KEM d".into(), draw[..32].to_vec()),
        ("ML-KEM z".into(), draw[32..64].to_vec()),
        ("ML-KEM secret vector".into(), held.to_vec()),
    ]
}

/// What an ML-KEM encapsulation to `ek` draws and derives: the message `m`, and `(K, r)`,
/// SHA3-512 over `m || SHA3-256(ek)` (FIPS 203 Algorithm 17, ML-KEM.Encaps_internal, step 1).
/// `K` is the secret both sides have, which `secret` is checked to be.
fn kem_agreement_values(server_draw: &[u8], ek: &[u8], secret: &[u8]) -> Values {
    let m = &server_draw[..32];
    let mut h = [0u8; 32];
    let mut hash = SHA3_256::new();
    hash.do_update(ek);
    hash.do_final_out(&mut h);
    let mut g = [0u8; 64];
    let mut hash = SHA3_512::new();
    hash.do_update(m);
    hash.do_update(&h);
    hash.do_final_out(&mut g);
    assert_eq!(&g[..32], secret, "not its K");
    vec![
        ("ML-KEM m".into(), m.to_vec()),
        ("ML-KEM K".into(), g[..32].to_vec()),
        ("ML-KEM r".into(), g[32..].to_vec()),
    ]
}

/// An ML-KEM client share as two runs may differ in it: the encapsulation key, encoded and as
/// the key generated from `draw` holds it, and its hash.
fn kem_client_image<K: Kem>(draw: &[u8], share: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 32];
    let mut hash = SHA3_256::new();
    hash.do_update(share);
    hash.do_final_out(&mut h);
    [share, &K::key_pair(draw).2, &h].concat()
}

macro_rules! kem_probe {
    ($group:ty) => {
        impl Probe for $group {
            const NAME: &'static str = <$group as Kem>::NAME;
            const ANY: SupportedGroup = <$group as Kem>::ANY;
            const CLIENT_DRAW_LEN: usize = 64;

            fn client_values(draw: &[u8]) -> Values {
                kem_client_values::<$group>(draw)
            }

            fn server_values(_: &[u8]) -> Values {
                Values::new()
            }

            fn agreement_values(
                _: &[u8],
                server_draw: &[u8],
                client_share: &[u8],
                _: &[u8],
                secret: &[u8],
            ) -> Values {
                kem_agreement_values(server_draw, client_share, secret)
            }

            fn client_image(draw: &[u8], share: &[u8]) -> Vec<u8> {
                kem_client_image::<$group>(draw, share)
            }

            fn server_image(share: &[u8]) -> Vec<u8> {
                share.to_vec()
            }
        }
    };
}

kem_probe!(MLKEM512);
kem_probe!(MLKEM768);
kem_probe!(MLKEM1024);

/// The length of the ML-KEM-768 half of X25519MLKEM768's client share, the encapsulation key.
const HYBRID_EK_LEN: usize = 1184;

/// The ML-KEM-768 values first, then X25519's: the order the hybrid draws and concatenates in.
impl Probe for X25519MLKEM768 {
    const NAME: &'static str = "X25519MLKEM768";
    const ANY: SupportedGroup = SupportedGroup::X25519MLKEM768;
    const CLIENT_DRAW_LEN: usize = 64 + 32;

    fn client_values(draw: &[u8]) -> Values {
        [kem_client_values::<MLKEM768>(draw), x25519_values(&draw[64..])].concat()
    }

    fn server_values(draw: &[u8]) -> Values {
        x25519_values(&draw[32..])
    }

    fn agreement_values(
        _: &[u8],
        server_draw: &[u8],
        client_share: &[u8],
        _: &[u8],
        secret: &[u8],
    ) -> Values {
        let ek = &client_share[..HYBRID_EK_LEN];
        let mut values = kem_agreement_values(server_draw, ek, &secret[..32]);
        values.push(("X25519 shared secret".into(), secret[32..].to_vec()));
        values.push(("shared secret".into(), secret.to_vec()));
        values
    }

    fn client_image(draw: &[u8], share: &[u8]) -> Vec<u8> {
        let (ek, x25519) = share.split_at(HYBRID_EK_LEN);
        [kem_client_image::<MLKEM768>(draw, ek), x25519.to_vec()].concat()
    }

    fn server_image(share: &[u8]) -> Vec<u8> {
        share.to_vec()
    }
}

/// One exchange over `G`, outside any measurement: what its two draws give.
struct Exchange {
    client_draw: Vec<u8>,
    server_draw: Vec<u8>,
    client_share: Vec<u8>,
    server_share: Vec<u8>,
    secret: Vec<u8>,
}

impl Exchange {
    fn new<G: Probe>(client_draw: &[u8], server_draw: &[u8]) -> Self {
        let client = ClientKeyShare::<G>::generate(&mut rng_of(client_draw)).unwrap();
        let mut client_share = vec![0u8; G::CLIENT_SHARE_LEN];
        client.share_out(&mut client_share).unwrap();
        let mut server_share = vec![0u8; G::SERVER_SHARE_LEN];
        let mut secret = G::Secret::default();
        server_share_out::<G>(
            &mut rng_of(server_draw),
            &client_share,
            &mut server_share,
            &mut secret,
        )
        .unwrap();
        Exchange {
            client_draw: client_draw.to_vec(),
            server_draw: server_draw.to_vec(),
            client_share,
            server_share,
            secret: secret.ref_to_bytes().to_vec(),
        }
    }

    /// What the client's side of the agreement handles.
    fn client_values<G: Probe>(&self) -> Values {
        [G::client_values(&self.client_draw), self.agreement_values::<G>()].concat()
    }

    /// What the server's side handles.
    fn server_values<G: Probe>(&self) -> Values {
        [G::server_values(&self.server_draw), self.agreement_values::<G>()].concat()
    }

    fn agreement_values<G: Probe>(&self) -> Values {
        G::agreement_values(
            &self.client_draw, &self.server_draw, &self.client_share, &self.server_share,
            &self.secret,
        )
    }
}

/// Zeroes the stack below, so that the padding of a value this program then builds and moves
/// (the unused part of an `AnyClientKeyShare` of a small group) holds nothing an earlier
/// computation of the expected values left there.
#[inline(never)]
fn scrub() {
    let mut frame = [0u8; DEPTH];
    black_box(&mut frame);
}

/// A slot on the heap, every byte zero, for a share that an operation takes by value: the
/// same address in every run.
fn zeroed_slot<T>() -> Box<Option<T>> {
    let mut slot = Box::<Option<T>>::new_uninit();
    // SAFETY: the allocation is of `size_of::<Option<T>>()` bytes, all written before `write`
    // makes the value.
    unsafe { slot.as_mut_ptr().cast::<u8>().write_bytes(0, size_of::<Option<T>>()) };
    Box::write(slot, None)
}

/// Every operation of the key exchange over `G`, typed and for a group chosen at run time.
/// Each run's inputs are copied to the same buffers, so that no pointer differs between two
/// runs.
fn group<G: Probe>(scan: &mut Scan) {
    let op = |name: &str| format!("{} {name}", G::NAME);
    let draws =
        |who: &str| [0, 1].map(|i| bytes_of(&format!("{} {who} draw {i}", G::NAME), SEED_LEN));
    let (client_draws, server_draws) = (draws("client"), draws("server"));
    // Two clients answered by one draw of the server's, and one client by two.
    let clients = [0, 1].map(|i| Exchange::new::<G>(&client_draws[i], &server_draws[0]));
    let servers = [0, 1].map(|i| Exchange::new::<G>(&client_draws[0], &server_draws[i]));
    let client_images =
        [0, 1].map(|i| G::client_image(&clients[i].client_draw, &clients[i].client_share));
    let both_images = |exchanges: &[Exchange; 2]| {
        [0, 1].map(|i| {
            let x = &exchanges[i];
            [G::server_image(&x.server_share), G::client_image(&x.client_draw, &x.client_share)]
                .concat()
        })
    };
    let mut rng = Box::new(rng_of(&client_draws[0]));
    let mut client_share = vec![0u8; G::CLIENT_SHARE_LEN].into_boxed_slice();
    let mut server_share = vec![0u8; G::SERVER_SHARE_LEN].into_boxed_slice();
    let mut secret = Box::new(G::Secret::default());
    let mut any_secret = Box::new(SharedSecret::default());
    let mut typed = zeroed_slot::<ClientKeyShare<G>>();
    let mut any = zeroed_slot::<AnyClientKeyShare>();

    // A client's share, by value.
    for x in &clients {
        scan.keep();
        *rng = rng_of(&x.client_draw);
        let generated = scan.run(|| ClientKeyShare::<G>::generate(&mut *rng)).unwrap();
        generated.share_out(&mut client_share).unwrap();
        assert_eq!(*client_share, x.client_share[..], "not the draw's share");
        scan.clean(&op("ClientKeyShare::generate"), &G::client_values(&x.client_draw));
    }
    scan.same(&op("ClientKeyShare::generate"), &client_images[0], &client_images[1]);
    for x in &clients {
        scan.keep();
        *rng = rng_of(&x.client_draw);
        let generated = scan.run(|| AnyClientKeyShare::generate(G::ANY, &mut *rng)).unwrap();
        generated.share_out(&mut client_share).unwrap();
        assert_eq!(*client_share, x.client_share[..], "not the draw's share");
        scan.clean(&op("AnyClientKeyShare::generate"), &G::client_values(&x.client_draw));
    }
    scan.same(&op("AnyClientKeyShare::generate"), &client_images[0], &client_images[1]);

    // Into a slot on the heap, as a connection holds it, and the share written from there.
    // The slot is empty each time, as a connection's is: dropping a share already in it
    // writes zeros below everything else the call uses, which only the second of two runs
    // over one slot would do.
    for x in &clients {
        *any = None;
        scan.keep();
        *rng = rng_of(&x.client_draw);
        scan.run(|| AnyClientKeyShare::generate_out(G::ANY, &mut *rng, &mut any)).unwrap();
        (*any).as_ref().unwrap().share_out(&mut client_share).unwrap();
        assert_eq!(*client_share, x.client_share[..], "not the draw's share");
        scan.clean(&op("AnyClientKeyShare::generate_out"), &G::client_values(&x.client_draw));
    }
    scan.same(&op("AnyClientKeyShare::generate_out"), &client_images[0], &client_images[1]);
    // Over a share the slot already holds, the other client's, which the call drops: its
    // secrets are searched for with those of the share that is made.
    for (i, x) in clients.iter().enumerate() {
        let dropped = &clients[1 - i].client_draw;
        AnyClientKeyShare::generate_out(G::ANY, &mut rng_of(dropped), &mut any).unwrap();
        scan.keep();
        *rng = rng_of(&x.client_draw);
        scan.run(|| AnyClientKeyShare::generate_out(G::ANY, &mut *rng, &mut any)).unwrap();
        (*any).as_ref().unwrap().share_out(&mut client_share).unwrap();
        assert_eq!(*client_share, x.client_share[..], "not the draw's share");
        let mut values = G::client_values(&x.client_draw);
        values.extend(G::client_values(dropped));
        scan.clean(&op("AnyClientKeyShare::generate_out, over a share"), &values);
    }
    scan.same(
        &op("AnyClientKeyShare::generate_out, over a share"),
        &client_images[0],
        &client_images[1],
    );
    for x in &clients {
        AnyClientKeyShare::generate_out(G::ANY, &mut rng_of(&x.client_draw), &mut any).unwrap();
        scan.keep();
        assert_eq!(
            scan.run(|| (*any).as_ref().unwrap().share_out(&mut client_share)),
            Ok(G::CLIENT_SHARE_LEN)
        );
        assert_eq!(*client_share, x.client_share[..], "not the draw's share");
        scan.clean(&op("AnyClientKeyShare::share_out"), &G::client_values(&x.client_draw));
    }
    scan.same(&op("AnyClientKeyShare::share_out"), &client_images[0], &client_images[1]);
    for x in &clients {
        *typed = Some(ClientKeyShare::<G>::generate(&mut rng_of(&x.client_draw)).unwrap());
        scan.keep();
        assert_eq!(
            scan.run(|| (*typed).as_ref().unwrap().share_out(&mut client_share)),
            Ok(G::CLIENT_SHARE_LEN)
        );
        assert_eq!(*client_share, x.client_share[..], "not the draw's share");
        scan.clean(&op("ClientKeyShare::share_out"), &G::client_values(&x.client_draw));
    }
    scan.same(&op("ClientKeyShare::share_out"), &client_images[0], &client_images[1]);

    // The client's agreement, which takes the share by value: it is moved here from the heap,
    // into a frame of this program's below the call, where the operation's drop of it wipes
    // its private half.
    let images = both_images(&clients);
    for x in &clients {
        scrub();
        *typed = Some(ClientKeyShare::<G>::generate(&mut rng_of(&x.client_draw)).unwrap());
        server_share.copy_from_slice(&x.server_share);
        scan.keep();
        assert_eq!(
            scan.run(|| typed.take().unwrap().shared_secret_out(&server_share, &mut secret)),
            Ok(G::SHARED_SECRET_LEN)
        );
        assert_eq!(secret.ref_to_bytes(), &x.secret[..], "not the exchange's secret");
        scan.clean(&op("ClientKeyShare::shared_secret_out"), &x.client_values::<G>());
    }
    scan.same(&op("ClientKeyShare::shared_secret_out"), &images[0], &images[1]);
    for x in &clients {
        scrub();
        AnyClientKeyShare::generate_out(G::ANY, &mut rng_of(&x.client_draw), &mut any).unwrap();
        server_share.copy_from_slice(&x.server_share);
        scan.keep();
        assert_eq!(
            scan.run(|| {
                let share = any.take().unwrap();
                share.shared_secret_out(G::NAMED_GROUP, &server_share, &mut any_secret)
            }),
            Ok(G::SHARED_SECRET_LEN)
        );
        assert_eq!(any_secret.ref_to_bytes(), &x.secret[..], "not the exchange's secret");
        scan.clean(&op("AnyClientKeyShare::shared_secret_out"), &x.client_values::<G>());
    }
    scan.same(&op("AnyClientKeyShare::shared_secret_out"), &images[0], &images[1]);

    // The server's half.
    let images = both_images(&servers);
    for x in &servers {
        client_share.copy_from_slice(&x.client_share);
        scan.keep();
        *rng = rng_of(&x.server_draw);
        assert_eq!(
            scan.run(|| {
                server_share_out::<G>(&mut *rng, &client_share, &mut server_share, &mut secret)
            }),
            Ok(G::SERVER_SHARE_LEN)
        );
        assert_eq!(*server_share, x.server_share[..], "not the draw's share");
        assert_eq!(secret.ref_to_bytes(), &x.secret[..], "not the exchange's secret");
        scan.clean(&op("server_share_out"), &x.server_values::<G>());
    }
    scan.same(&op("server_share_out"), &images[0], &images[1]);
    for x in &servers {
        client_share.copy_from_slice(&x.client_share);
        scan.keep();
        *rng = rng_of(&x.server_draw);
        assert_eq!(
            scan.run(|| {
                any_server_share_out(
                    G::ANY,
                    &mut *rng,
                    &client_share,
                    &mut server_share,
                    &mut any_secret,
                )
            }),
            Ok(G::SERVER_SHARE_LEN)
        );
        assert_eq!(*server_share, x.server_share[..], "not the draw's share");
        assert_eq!(any_secret.ref_to_bytes(), &x.secret[..], "not the exchange's secret");
        scan.clean(&op("any_server_share_out"), &x.server_values::<G>());
    }
    scan.same(&op("any_server_share_out"), &images[0], &images[1]);
}

/// A group as one of a connection's key shares: what [`connection`] asks of it.
struct Share {
    group: SupportedGroup,
    draw_len: usize,
    exchange: fn(&[u8], &[u8]) -> Exchange,
    client_values: fn(&Exchange) -> Values,
    /// The private half of a client's share, of its draw.
    private: fn(&[u8]) -> Values,
    client_image: fn(&[u8], &[u8]) -> Vec<u8>,
}

impl Share {
    fn of<G: Probe>() -> Self {
        Share {
            group: G::ANY,
            draw_len: G::CLIENT_DRAW_LEN,
            exchange: Exchange::new::<G>,
            client_values: Exchange::client_values::<G>,
            private: G::client_values,
            client_image: G::client_image,
        }
    }
}

/// A verifier that is never asked: no handshake gets as far as a certificate here.
struct Unasked;

impl ServerCertificateVerifier for Unasked {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &DEFAULT_SIGNATURE_SCHEMES
    }

    fn verify_certificates(&self, _: &Certificate<'_>, _: &ServerName<'_>) -> Result<(), TLSError> {
        Err(TLSError::BadCertificate("no certificate is verified here"))
    }

    fn verify_signature(
        &self,
        _: &[u8],
        _: SignatureScheme,
        _: &[u8],
        _: &[u8],
    ) -> Result<(), TLSError> {
        Err(TLSError::SignatureMismatch)
    }
}

/// The RNG's octets for a connection: the ClientHello's random and session id, 32 octets
/// each, and then each share's draw.
const CONNECTION_SEED_LEN: usize = 512;
/// Where the first share's draw starts.
const SHARES_AT: usize = 64;

/// A handshake message, written by `write`.
fn message(write: impl FnOnce(&mut Writer<'_>) -> Result<(), TLSError>) -> Vec<u8> {
    let mut out = vec![0u8; 1 << 14];
    let mut writer = Writer::new(&mut out);
    write(&mut writer).unwrap();
    let len = writer.len();
    out.truncate(len);
    out
}

/// A buffer on the heap that outlives every connection made over it, at one address.
fn buffer(len: usize) -> *mut [u8] {
    Box::into_raw(vec![0u8; len].into_boxed_slice())
}

/// A client connection of `config`, whose suite `suite` has the hash `H` and the AEAD key
/// `K` and whose key shares are `shares`: made, which generates the shares and returns the
/// connection by value, and given a ServerHello that selects the first share, on which it
/// agrees and derives the handshake keys. Searched for after the first are the private
/// halves of every share; after the second those, the shared secret and the handshake
/// traffic keys and IVs, on the stack and in the connection, whose shares are then dropped.
/// The keys are those of the server's direction under which the client then takes an
/// EncryptedExtensions.
fn connection<H, K, const KEY_LEN: usize>(
    scan: &mut Scan,
    name: &str,
    config: &ClientConfig<'_>,
    suite: CipherSuite,
    shares: &[Share],
) where
    H: HKDFParams + Hash + Default,
    K: FromKeyMaterial<KEY_LEN> + AEADInPlaceEncryptionKey<KEY_LEN, 12, 16>,
{
    let op = |what: &str| format!("connection, {name}: {what}");
    let (incoming, outgoing, handshake) = (buffer(17000), buffer(17000), buffer(32768));
    let mut rng = Box::new(FixedSeedRNG::new([0u8; CONNECTION_SEED_LEN]));
    let mut slot = zeroed_slot::<ClientConnection<'_, '_>>();
    // What each of the two operations hands out, and the stack it left, of each run.
    let (mut made, mut made_stacks) = (Vec::new(), Vec::new());
    let (mut agreed, mut agreed_stacks) = (Vec::new(), Vec::new());
    for i in 0..2 {
        let seed: [u8; CONNECTION_SEED_LEN] =
            bytes_of(&format!("{name} connection {i}"), CONNECTION_SEED_LEN).try_into().unwrap();
        let server_draw = bytes_of(&format!("{name} connection server {i}"), SEED_LEN);
        // Each share's exchange, as the server would answer it.
        let mut at = SHARES_AT;
        let mut exchanges = Vec::new();
        for share in shares {
            exchanges.push((share.exchange)(&seed[at..at + share.draw_len], &server_draw));
            at += share.draw_len;
        }
        let mut values = Values::new();
        let mut image = Vec::new();
        for (share, x) in shares.iter().zip(&exchanges) {
            values.extend((share.client_values)(x));
            image.extend((share.client_image)(&x.client_draw, &x.client_share));
        }

        // Made: the shares are generated in it and it is returned by value.
        *slot = None;
        scrub();
        *rng = FixedSeedRNG::new(seed);
        let client = scan.run(|| {
            // SAFETY: the three buffers are live allocations, and the connection that
            // borrowed them in the run before has been dropped.
            let buffers = unsafe {
                ConnectionBuffers {
                    incoming: &mut *incoming,
                    outgoing: &mut *outgoing,
                    handshake: &mut *handshake,
                }
            };
            ClientConnection::new(config, buffers, &mut *rng)
        });
        *slot = Some(client.unwrap());
        let client = (*slot).as_mut().unwrap();
        let mut hello_record = Vec::new();
        let mut piece = [0u8; 4096];
        while client.wants_write() {
            let n = client.write_tls_out(&mut piece);
            hello_record.extend_from_slice(&piece[..n]);
        }
        let (_, client_hello) = record::read_plaintext(&hello_record).unwrap();
        let decoded = ClientHello::decode(&client_hello[handshake::HEADER_LEN..]).unwrap();
        let sent: Vec<Vec<u8>> = decoded
            .extensions
            .key_shares()
            .unwrap()
            .iter()
            .map(|entry| entry.key_exchange.to_vec())
            .collect();
        let expected: Vec<Vec<u8>> = exchanges.iter().map(|x| x.client_share.clone()).collect();
        assert_eq!(sent, expected, "not the draws' shares");
        scan.clean(&op("ClientConnection::new"), &values);
        made.push([&hello_record[..], &image].concat());
        made_stacks.push(scan.buf.clone());

        // The ServerHello, which selects the first share.
        let x = &exchanges[0];
        let server_hello = message(|out| {
            ServerHello::write(out, &[0x5A; 32], decoded.legacy_session_id, suite, |e| {
                e.selected_version(ProtocolVersion::TLS_1_3)?;
                e.key_share(KeyShareEntry {
                    group: shares[0].group.named_group(),
                    key_exchange: &x.server_share,
                })
            })
        });
        let mut server_record = vec![0u8; record::HEADER_LEN + server_hello.len()];
        record::write_plaintext_out(ContentType::Handshake, &server_hello, &mut server_record)
            .unwrap();
        assert_eq!(client.read_tls(&server_record), server_record.len());

        // The handshake keys, from the secret as the server has it.
        let mut transcript = H::default();
        transcript.do_update(client_hello);
        transcript.do_update(&server_hello);
        let mut hash = vec![0u8; H::OUTPUT_LEN];
        transcript.do_final_out(&mut hash);
        let mut secret = SharedSecret::default();
        let mut unused = vec![0u8; x.server_share.len()];
        any_server_share_out(
            shares[0].group,
            &mut rng_of(&x.server_draw),
            &x.client_share,
            &mut unused,
            &mut secret,
        )
        .unwrap();
        let handshake_secret =
            EarlySecret::<H>::without_psk().unwrap().into_handshake_secret(&secret).unwrap();
        let of_client = handshake_secret.client_traffic_secret(&hash).unwrap();
        let of_server = handshake_secret.server_traffic_secret(&hash).unwrap();
        let (server_key, server_iv) =
            (of_server.key::<KEY_LEN>().unwrap(), of_server.iv().unwrap());
        let client_key = of_client.key::<KEY_LEN>().unwrap();
        values.push(("client handshake key".into(), client_key.ref_to_bytes().to_vec()));
        values.push(("client handshake IV".into(), of_client.iv().unwrap().to_vec()));
        values.push(("server handshake key".into(), server_key.ref_to_bytes().to_vec()));
        values.push(("server handshake IV".into(), server_iv.to_vec()));

        let status = scan.run(|| (*slot).as_mut().unwrap().process(&mut *rng));
        assert!(status.is_ok(), "the ServerHello was refused: {status:?}");
        scan.clean(&op("process, of the ServerHello"), &values);
        // The shares' private halves, the selected one's and the others', are gone from the
        // connection too; its keys are what it keeps.
        let mut gone = Values::new();
        for (share, x) in shares.iter().zip(&exchanges) {
            gone.extend((share.client_values)(x));
        }
        scan.absent(&op("the connection after the ServerHello"), &memory_image(&*slot), &gone);
        agreed.push([&hello_record[..], &image, &server_hello, &hash, &x.server_share].concat());
        agreed_stacks.push(scan.buf.clone());

        // An EncryptedExtensions under the server's handshake key, which the client takes
        // only if its keys are the ones searched for.
        let extensions = message(|out| EncryptedExtensions::write(out, |_| Ok(())));
        let mut sealer =
            RecordSealer::new(K::from_key_material_allow_weak(&server_key).unwrap(), &server_iv);
        let mut sealed = vec![0u8; record::HEADER_LEN + extensions.len() + 17];
        let n = sealer.seal_out(ContentType::Handshake, &extensions, 0, &mut sealed).unwrap();
        let client = (*slot).as_mut().unwrap();
        assert_eq!(client.read_tls(&sealed[..n]), n);
        let status = client.process(&mut *rng);
        assert!(status.is_ok(), "not the client's handshake keys: {status:?}");
    }
    *slot = None;
    scan.before.copy_from_slice(&made_stacks[0]);
    scan.buf.copy_from_slice(&made_stacks[1]);
    scan.same(&op("ClientConnection::new"), &made[0], &made[1]);
    scan.before.copy_from_slice(&agreed_stacks[0]);
    scan.buf.copy_from_slice(&agreed_stacks[1]);
    scan.same(&op("process, of the ServerHello"), &agreed[0], &agreed[1]);
}

fn main() {
    let mut scan = Scan::new();
    let mut key = Box::new([0u8; 32]);

    // The controls.
    for _ in 0..2 {
        scan.run(|| {});
        scan.clean("control, nothing run", &vec![("key".into(), bytes_of("control 0", 32))]);
        scan.keep();
    }
    scan.same("control, nothing run twice", &[], &[]);
    for i in 0..2 {
        let d = bytes_of(&format!("control {i}"), 32);
        key.copy_from_slice(&d);
        scan.keep();
        scan.run(|| leak(&key));
        scan.leaked("control, a copy of a key left in a frame", &vec![("key".into(), d)]);
    }
    scan.differs("control, copies of two keys left in a frame");
    for (what, held) in public::controls() {
        if held {
            println!("ok   control, the comparison's rule, {what}");
        } else {
            println!("FAIL control, the comparison's rule, {what}");
            scan.failures += 1;
        }
    }
    // And of the search of an object's memory: a key it holds once is no finding, and one it
    // does not hold, or holds twice, is.
    let d = bytes_of("control 0", 32);
    let values: Values = vec![("key".into(), d.clone())];
    let held = [d.clone()];
    let found = [
        Scan::kept(&d, &values, &held).is_empty(),
        !Scan::kept(&d, &values, &[]).is_empty(),
        !Scan::kept(&[&d[..], &d[..]].concat(), &values, &held).is_empty(),
    ];
    if found == [true; 3] {
        println!("ok   control, a key in an object's memory: found where it is not held once");
    } else {
        println!(
            "FAIL control, a key in an object's memory: {found:?}, so a clean one proves nothing"
        );
        scan.failures += 1;
    }

    // The Early Secret under a pre-shared key, by value: the result is kept in the `Result`
    // it came in, and nothing of it is handed out on the stack.
    for i in 0..2 {
        let psk = Box::new(
            PreSharedKey::<SHA256>::from_bytes(
                &bytes_of(&format!("psk {i}"), 32),
                SecurityStrength::_128bit,
            )
            .unwrap(),
        );
        scan.keep();
        let early = Box::new(scan.run(|| EarlySecret::with_psk(&psk)));
        assert!(early.is_ok());
    }
    scan.same("EarlySecret::with_psk (by value)", &[], &[]);

    group::<X25519>(&mut scan);
    group::<ECCDH<P256>>(&mut scan);
    group::<ECCDH<P384>>(&mut scan);
    group::<ECCDH<CurveSM2>>(&mut scan);
    group::<MLKEM512>(&mut scan);
    group::<MLKEM768>(&mut scan);
    group::<MLKEM1024>(&mut scan);
    group::<X25519MLKEM768>(&mut scan);

    let verifier = Unasked;
    let standard = |groups: &'static [SupportedGroup]| {
        ClientConfig::new("example.com", &verifier).unwrap().with_groups(groups, groups).unwrap()
    };
    let aes = CipherSuite::TLS_AES_128_GCM_SHA256;
    type Aes = AES128Key<GCM>;
    let config = standard(&[SupportedGroup::X25519]);
    connection::<SHA256, Aes, 16>(&mut scan, "x25519", &config, aes, &[Share::of::<X25519>()]);
    let config = standard(&[SupportedGroup::Secp256r1]);
    connection::<SHA256, Aes, 16>(
        &mut scan,
        "secp256r1",
        &config,
        aes,
        &[Share::of::<ECCDH<P256>>()],
    );
    let config = standard(&[SupportedGroup::Secp384r1]);
    connection::<SHA256, Aes, 16>(
        &mut scan,
        "secp384r1",
        &config,
        aes,
        &[Share::of::<ECCDH<P384>>()],
    );
    let config = ClientConfig::shangmi("example.com", &verifier).unwrap();
    connection::<SM3, SM4Key<GCM>, 16>(
        &mut scan,
        "curveSM2",
        &config,
        CipherSuite::TLS_SM4_GCM_SM3,
        &[Share::of::<ECCDH<CurveSM2>>()],
    );
    // The other suites, whose key schedule and record keys are of other types.
    let config = standard(&[SupportedGroup::Secp384r1]);
    connection::<SHA384, AES256Key<GCM>, 32>(
        &mut scan,
        "secp384r1, TLS_AES_256_GCM_SHA384",
        &config,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        &[Share::of::<ECCDH<P384>>()],
    );
    let config = standard(&[SupportedGroup::X25519]);
    connection::<SHA256, ChaCha20Poly1305Key, 32>(
        &mut scan,
        "x25519, TLS_CHACHA20_POLY1305_SHA256",
        &config,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        &[Share::of::<X25519>()],
    );
    let config = ClientConfig::shangmi("example.com", &verifier).unwrap();
    connection::<SM3, SM4Key<CCM<12, 16>>, 16>(
        &mut scan,
        "curveSM2, TLS_SM4_CCM_SM3",
        &config,
        CipherSuite::TLS_SM4_CCM_SM3,
        &[Share::of::<ECCDH<CurveSM2>>()],
    );
    let config = standard(&[SupportedGroup::MLKEM512]);
    connection::<SHA256, Aes, 16>(&mut scan, "mlkem512", &config, aes, &[Share::of::<MLKEM512>()]);
    let config = standard(&[SupportedGroup::MLKEM768]);
    connection::<SHA256, Aes, 16>(&mut scan, "mlkem768", &config, aes, &[Share::of::<MLKEM768>()]);
    let config = standard(&[SupportedGroup::MLKEM1024]);
    connection::<SHA256, Aes, 16>(
        &mut scan,
        "mlkem1024",
        &config,
        aes,
        &[Share::of::<MLKEM1024>()],
    );
    // The default key shares, and as many shares as a ClientHello has room for.
    let config = standard(&[SupportedGroup::X25519MLKEM768, SupportedGroup::X25519]);
    connection::<SHA256, Aes, 16>(
        &mut scan,
        "X25519MLKEM768 and x25519",
        &config,
        aes,
        &[Share::of::<X25519MLKEM768>(), Share::of::<X25519>()],
    );
    let config = standard(&[
        SupportedGroup::MLKEM1024,
        SupportedGroup::MLKEM768,
        SupportedGroup::MLKEM512,
        SupportedGroup::X25519MLKEM768,
    ]);
    connection::<SHA256, Aes, 16>(
        &mut scan,
        "four shares",
        &config,
        aes,
        &[
            Share::of::<MLKEM1024>(),
            Share::of::<MLKEM768>(),
            Share::of::<MLKEM512>(),
            Share::of::<X25519MLKEM768>(),
        ],
    );

    // Whole connections, under each suite.
    // Wiped after, so that what generating the keys left does not lie under the connections.
    let credentials = in_wiped_frame::<CREDENTIALS_WIPED_WORDS, _>(whole::Credentials::generate);
    type Sm4Ccm = SM4Key<CCM<12, 16>>;
    let (sha256, sha384, sm3) = (SuiteHash::SHA256, SuiteHash::SHA384, SuiteHash::SM3);
    whole::connections::<Aes, 16>(&mut scan, &credentials, aes, sha256);
    let suite = CipherSuite::TLS_AES_256_GCM_SHA384;
    whole::connections::<AES256Key<GCM>, 32>(&mut scan, &credentials, suite, sha384);
    let suite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256;
    whole::connections::<ChaCha20Poly1305Key, 32>(&mut scan, &credentials, suite, sha256);
    let suite = CipherSuite::TLS_SM4_GCM_SM3;
    whole::connections::<SM4Key<GCM>, 16>(&mut scan, &credentials, suite, sm3);
    let suite = CipherSuite::TLS_SM4_CCM_SM3;
    whole::connections::<Sm4Ccm, 16>(&mut scan, &credentials, suite, sm3);

    std::process::exit(if scan.failures == 0 { 0 } else { 1 });
}
