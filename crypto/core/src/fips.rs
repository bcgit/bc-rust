//! Types shared by the FIPS 140-3 cryptographic algorithm self-tests (CASTs).
//!
//! Only present with the `fips` cargo feature. [`SelfTestStatusCell`] runs one algorithm's
//! known-answer test and records the result; [`SelfTestStatus`] is what it records,
//! [`SelfTestedAlgorithm`] names the algorithm, and [`SelfTestError`] is what a self-test reports.
//! Each algorithm crate keeps its cell in a private `static`, so only that crate can record a
//! pass for its algorithm. (The module integrity check of a validated build takes its table
//! from its caller and compares it with a value of its own:
//! `bouncycastle_digest::integrity::module_integrity_self_test` says why.) `bouncycastle-fips`
//! runs the self-tests and documents the requirements they implement.
//!
//! The one piece of state kept here is the module error state ([`enter_error_state`],
//! [`error_state`]): a failure of any self-test stops every service of the module, so every
//! gate reads the same flag, which can be set and never cleared.
//!
//! # The two kinds of gate
//!
//! * A **self-tested algorithm** is gated on its own [`SelfTestStatusCell`], which reads
//!   [`SelfTestStatus::Failed`] in the error state; what exists already stops through
//!   [`assert_operational`].
//! * A **service with no self-test of its own** (SM3, BLAKE2, a KDF over a hash from another
//!   crate, ...) is gated module-wide: it is admitted unless the module is in the error state
//!   ([`check_operational`], [`assert_service_operational`]), and, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, only once the software integrity test has passed (and
//!   with `--cfg bouncycastle_fips_validated` too, the module integrity check, which the
//!   application's start-up call runs).
//!   This crate cannot see those tests, so a constructor of such a service calls
//!   `bouncycastle_digest::integrity::module_gate`, which makes both checks; the checks here
//!   are for the steps of an object that already exists, which only the error state can stop.
//!
//! The feature needs a target with atomic compare-and-swap on bytes (`target_has_atomic = "8"`),
//! which `thumbv6m` and some other small cores lack.
//!
//! # Waiting on a running self-test
//!
//! A call that finds an algorithm's self-test running in another context waits for that run to
//! finish ([`SelfTestStatusCell::run`]); so does the first use of a service of that algorithm.
//! The wait has no time limit, and a run can be long: the software integrity test HMACs the
//! whole file of the program, and the ECDSA self-test signs and verifies. A pre-operational
//! self-test that runs again ([`SelfTestStatusCell::new_pre_operational`]) is waited on in the
//! same way ([`SelfTestStatusCell::wait`]): every service made while it runs waits for it.
//!
//! * With the `std` feature the waiting thread yields (`std::thread::yield_now`) between checks,
//!   so the thread that runs the self-test gets the processor. A thread that the scheduler never
//!   pre-empts in favour of the running one (a real-time priority above it, on one core) is in
//!   the case below.
//! * **Without `std` the wait can only spin, so call `bouncycastle_fips::power_on_self_tests()`
//!   before interrupts are enabled or tasks are started.** On one core, an interrupt handler or a
//!   higher-priority task that pre-empts a context in the middle of a self-test, and then calls a
//!   service of that algorithm, spins for ever: the context it waits for never runs again. Once
//!   every self-test has passed, no service waits. `bouncycastle_fips::run_self_tests()`, the
//!   periodic re-run, leaves the services available while it runs, but a second call to it waits
//!   for the first: do not call it from a context that can pre-empt another one that calls it.
//!
//! # Known answers the compiler cannot evaluate
//!
//! A self-test's inputs and expected answers are constants, so a compiler that evaluated the
//! algorithm on them could replace the whole test with `true`, and the program would report a
//! pass for a test that never ran. Every known-answer test therefore reads its vectors through
//! [`opaque`], which hands it a reference that has been through a volatile store and load: the
//! compiler does not know which vectors the test is given, so it can neither compute the answers
//! ahead of time nor leave the vectors out of the program.
//!
//! What that rests on, in the words of the standard library's documentation (Rust 1.98):
//!
//! * a volatile access is "guaranteed to not be elided or reordered", and "will actually access
//!   memory". That is why [`opaque`] is built on one;
//! * it promises nothing more: inside an allocation a volatile read otherwise "behaves exactly
//!   like `read`", so the language does not say that the compiler may assume nothing about the
//!   value read. That LLVM carries no facts about a value across a volatile access is what it is
//!   observed to do, not a promise. Reading the vectors themselves with `read_volatile` would
//!   rest on the same observation, and would copy up to several kilobytes of them to the stack;
//! * `core::hint::black_box` is weaker: it is "best-effort", and "must not be relied upon to
//!   control critical program behavior".
//!
//! So the result is also tested, on a program as it is shipped: `bouncycastle-fips`'s
//! `release_known_answer_tests` builds one in release with LTO, finds every vector in the binary,
//! and checks that changing it there, an input or an expected answer, makes the self-test fail.
//! That the vectors are in the program is not enough: a self-test may still run its algorithm
//! and compare the result with a second copy of the expected answer that the compiler has made,
//! and changing the vector in the binary then changes nothing.

#[cfg(bouncycastle_fips_validated)]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(target_has_atomic = "8"))]
compile_error!(
    "the `fips` feature of bouncycastle-core needs atomic compare-and-swap on bytes, \
     which this target does not have"
);

// The fault-induction cfg names the known-answer test to corrupt. Without a value it would
// corrupt none, and a test run under it would pass for having tested nothing.
#[cfg(bouncycastle_fips_corrupt_kat)]
compile_error!(
    "`--cfg bouncycastle_fips_corrupt_kat` needs a value, the algorithm whose known answer is to \
     be wrong: `--cfg 'bouncycastle_fips_corrupt_kat=\"sha256\"'` (or \"sha512\", \"aes\", \
     \"pbkdf2\", \"kbkdf\", \"hash_drbg\", \"hmac_drbg\", \"ctr_drbg\", \"ecdsa\", \"ed25519\", \
     \"ed448\", \"rsa\", \"slhdsa\", \"lms\", \"mlkem\", \"mlkem_lowmemory\", \"mldsa\", \
     \"mldsa_lowmemory\")"
);

// Defined in `bouncycastle-utils` so that `SuspendableError` can carry it; this is its home path.
pub use bouncycastle_utils::fips::SelfTestStatus;

/// `vectors`, through a volatile store and load of the reference
/// (`bouncycastle_utils::ct::value_barrier`), so that the compiler does not know what it points
/// to and cannot evaluate a known-answer test over it when the program is compiled. Every
/// known-answer test reads its inputs and its expected answers through this; the
/// [module docs](self#known-answers-the-compiler-cannot-evaluate) say why, and what it rests on.
///
/// Only the reference is copied, whatever the size of the vectors. It is `'static` so that it
/// names the vectors in the program's read-only data and not a copy on the stack.
#[inline]
pub fn opaque<T>(vectors: &'static T) -> &'static T {
    bouncycastle_utils::ct::value_barrier(vectors)
}

/// One algorithm's self-test status, for a private `static` in the crate that implements the
/// algorithm. The only way to [`SelfTestStatus::Passed`] is a [`SelfTestStatusCell::run`] whose
/// known-answer test returned `true`, so the crate that owns the `static` decides what passing
/// means.
///
/// Starts as [`SelfTestStatus::NotRun`]. The first run reads [`SelfTestStatus::Running`]. A re-run
/// of a cryptographic algorithm self-test that has passed ([`Self::new`]) keeps reading
/// [`SelfTestStatus::Passed`] until it finishes, so the algorithm stays available while its
/// periodic self-test runs, as FIPS 140-3 IG 10.3.E Resolution 5 permits. A re-run of a
/// pre-operational self-test ([`Self::new_pre_operational`]) reads [`SelfTestStatus::Running`],
/// as its first run does: the same Resolution excepts those, and AS03.07 inhibits data output
/// while one is performed (`bouncycastle-fips`'s crate docs quote both). Once the module is in
/// the error state ([`error_state`]) every cell reads [`SelfTestStatus::Failed`], whichever
/// algorithm failed.
#[derive(Debug)]
pub struct SelfTestStatusCell {
    status: AtomicU8,
    algorithm: SelfTestedAlgorithm,
    /// Whether a re-run reads `Running` rather than `Passed`.
    pre_operational: bool,
}

impl SelfTestStatusCell {
    /// A cell for `algorithm`'s cryptographic algorithm self-test, holding
    /// [`SelfTestStatus::NotRun`]. A re-run of it reads [`SelfTestStatus::Passed`] while it runs.
    pub const fn new(algorithm: SelfTestedAlgorithm) -> Self {
        Self {
            status: AtomicU8::new(SelfTestStatus::NotRun.as_u8()),
            algorithm,
            pre_operational: false,
        }
    }

    /// A cell for `algorithm`'s pre-operational self-test (the software integrity test, the
    /// module integrity check), holding
    /// [`SelfTestStatus::NotRun`]. Every run of it reads [`SelfTestStatus::Running`], a re-run
    /// after a pass included, so a gate that admits only in [`SelfTestStatus::Passed`] and waits
    /// in `Running` ([`Self::wait`]) holds its services while the test is performed.
    pub const fn new_pre_operational(algorithm: SelfTestedAlgorithm) -> Self {
        Self {
            status: AtomicU8::new(SelfTestStatus::NotRun.as_u8()),
            algorithm,
            pre_operational: true,
        }
    }

    /// The current status: [`SelfTestStatus::Failed`] in the module error state, otherwise where
    /// this algorithm's self-test stands. A status written by a run on one thread is seen by
    /// every later `get` on any thread.
    pub fn get(&self) -> SelfTestStatus {
        if error_state().is_some() {
            return SelfTestStatus::Failed;
        }
        match self.status.load(Ordering::Acquire) {
            RERUNNING => SelfTestStatus::Passed,
            // Only this type writes `status`, and only `as_u8` values or RERUNNING, so `from_u8`
            // cannot fail; `Failed` is the safe reading should that ever stop being true.
            stored => SelfTestStatus::from_u8(stored).unwrap_or(SelfTestStatus::Failed),
        }
    }

    /// Runs `kat`, the algorithm's known-answer test, and records the result: `true` moves the
    /// status to [`SelfTestStatus::Passed`]; `false`, or a panic out of `kat`, moves it to
    /// [`SelfTestStatus::Failed`] and puts the whole module in the error state
    /// ([`enter_error_state`]) naming this cell's algorithm. Only one thread runs it at a time: a
    /// call made while another thread's run is in progress waits for that run to finish and
    /// reports its result, without running `kat` itself. The wait has no time limit; see the
    /// [module docs](self#waiting-on-a-running-self-test) for what that asks of a build without
    /// `std`.
    ///
    /// # Errors
    /// * [`SelfTestError::KnownAnswerMismatch`] if `kat` returned `false`.
    /// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running `kat`, if
    ///   the module is in the error state, or if it entered the error state while `kat` (or the
    ///   run waited for) ran, whichever algorithm failed.
    pub fn run(&self, kat: impl FnOnce() -> bool) -> Result<(), SelfTestError> {
        if !self.claim()? {
            // Another thread's run finished while this call waited: its result is this call's.
            return self.wait();
        }
        // Until `forget` disarms it, dropping the guard -- which only happens if `kat` unwinds --
        // records a failure, so a panicking KAT cannot leave the status at Running, which no
        // later run could claim and the gates would refuse for good without saying why.
        let guard = FailOnUnwind(self);
        let passed = kat();
        core::mem::forget(guard);
        if !passed {
            self.fail();
            return Err(SelfTestError::KnownAnswerMismatch(self.algorithm));
        }
        self.status.store(SelfTestStatus::Passed.as_u8(), Ordering::Release);
        // Not `Ok(())`: the module may have entered the error state while `kat` ran. Not the
        // status either, which another thread's re-run may already have moved on from `Passed`.
        match error_state() {
            Some(_) => Err(SelfTestError::NotPassed(self.algorithm, SelfTestStatus::Failed)),
            None => Ok(()),
        }
    }

    /// Waits while the status reads [`SelfTestStatus::Running`], then reports where the
    /// self-test stands: the gate of a service for a run in progress on another thread, the
    /// re-run of a pre-operational self-test included. It runs nothing itself, and returns at
    /// once on any other status. The wait is that of [`Self::run`], with no time limit; see the
    /// [module docs](self#waiting-on-a-running-self-test).
    ///
    /// # Errors
    /// [`SelfTestError::NotPassed`] with the status, [`SelfTestStatus::NotRun`] or
    /// [`SelfTestStatus::Failed`], unless it is [`SelfTestStatus::Passed`].
    pub fn wait(&self) -> Result<(), SelfTestError> {
        loop {
            match self.get() {
                SelfTestStatus::Running => wait_a_turn(),
                SelfTestStatus::Passed => return Ok(()),
                other => return Err(SelfTestError::NotPassed(self.algorithm, other)),
            }
        }
    }

    /// Claims the run, atomically, so that two threads calling [`Self::run`] at once do not both
    /// run the KAT: NotRun becomes Running, and Passed becomes RERUNNING, or Running again for a
    /// pre-operational self-test. `Ok(true)` once claimed;
    /// `Ok(false)` if another thread's run was in progress, after waiting for it to finish.
    /// Failed, and the module error state, refuse.
    fn claim(&self) -> Result<bool, SelfTestError> {
        const NOT_RUN: u8 = SelfTestStatus::NotRun.as_u8();
        const RUNNING: u8 = SelfTestStatus::Running.as_u8();
        const PASSED: u8 = SelfTestStatus::Passed.as_u8();
        loop {
            if error_state().is_some() {
                return Err(SelfTestError::NotPassed(self.algorithm, SelfTestStatus::Failed));
            }
            let current = self.status.load(Ordering::Acquire);
            let claimed = match current {
                NOT_RUN => RUNNING,
                PASSED if self.pre_operational => RUNNING,
                PASSED => RERUNNING,
                RUNNING | RERUNNING => {
                    // The wait ends when the run does, whatever its result: `run` stores Passed
                    // or Failed when `kat` returns, and its guard stores Failed if `kat` panics.
                    // It is not short -- the software integrity test and the ECDSA self-test run
                    // in such a cell -- and it has no time limit: see the module docs for what
                    // that asks of a build without `std`.
                    while matches!(self.status.load(Ordering::Acquire), RUNNING | RERUNNING) {
                        wait_a_turn();
                    }
                    return Ok(false);
                }
                _ => return Err(SelfTestError::NotPassed(self.algorithm, SelfTestStatus::Failed)),
            };
            if self
                .status
                .compare_exchange_weak(current, claimed, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(true);
            }
        }
    }

    /// Records a failure of this algorithm: its own status, and the module error state.
    fn fail(&self) {
        self.status.store(SelfTestStatus::Failed.as_u8(), Ordering::Release);
        enter_error_state(self.algorithm);
    }
}

/// One turn of the wait on another context's run. With `std`, gives the processor up, so that
/// the thread running the self-test gets it.
#[cfg(feature = "std")]
fn wait_a_turn() {
    std::thread::yield_now();
}

/// One turn of the wait on another context's run. Without `std` there is no scheduler to yield
/// to and no way to block, so this only tells the processor that the caller is spinning.
#[cfg(not(feature = "std"))]
fn wait_a_turn() {
    core::hint::spin_loop();
}

/// The stored value of a re-run of a self-test that had passed, which [`SelfTestStatusCell::get`]
/// reports as [`SelfTestStatus::Passed`]. Outside the range of [`SelfTestStatus::as_u8`].
const RERUNNING: u8 = 4;

/// Records a failure if dropped; see [`SelfTestStatusCell::run`].
struct FailOnUnwind<'a>(&'a SelfTestStatusCell);

impl Drop for FailOnUnwind<'_> {
    fn drop(&mut self) {
        self.0.fail();
    }
}

/// An algorithm that has its own self-test, named as FIPS 140-3 IG 10.3.A names the CASTs.
///
/// One algorithm's self-test covers every mode and key size of it the library offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelfTestedAlgorithm {
    /// SHA-1 (FIPS 180-4), which has a CAST of its own (IG 10.3.A Resolution 2).
    SHA1,
    /// SHA-256 (FIPS 180-4), which also covers SHA-224 (IG 10.3.A Resolution 2).
    SHA256,
    /// SHA-512 (FIPS 180-4), which also covers SHA-384, SHA-512/224 and SHA-512/256 (IG 10.3.A
    /// Resolution 2).
    SHA512,
    /// HMAC (FIPS 198-1), over SHA-1 and every SHA-2 and SHA-3 hash (IG 10.3.A Resolution 4).
    HMAC,
    /// The software integrity test (ISO/IEC 19790:2012 Section 7.10.2.2): HMAC-SHA-512 of the
    /// program's file against the value the post-link tool wrote. A pre-operational
    /// self-test rather than a CAST; it runs only in a program built with
    /// `--cfg bouncycastle_fips_integrity`, before the first service of every algorithm.
    SoftwareIntegrity,
    /// The module integrity check of a validated build: the module HMAC over the embedded table
    /// of the module's source HMACs against the published constant. A pre-operational self-test
    /// rather than a CAST; it runs once, in `bouncycastle_fips::power_on_self_tests()`,
    /// `pre_operational_self_tests()` or `run_self_tests()`, whichever is called first, in a
    /// program built with `--cfg bouncycastle_fips_validated`. No gate runs it: until it has
    /// passed, every gate of such a program refuses. The constant is compiled into
    /// `bouncycastle-digest`, whose public `integrity::module_integrity_self_test` those calls
    /// run over the module's table; over any other rows it fails.
    ModuleIntegrity,
    /// SHA-3 (FIPS 202), which covers every function on the one Keccak-p sponge: SHA3-224 to
    /// SHA3-512, SHAKE128 and SHAKE256, and the SP 800-185 functions (IG 10.3.A Resolution 3).
    SHA3,
    /// AES (FIPS 197), in every mode and key size.
    AES,
    /// Three-key Triple-DES, TDEA (SP 800-67 Rev. 2), in every mode. Two-key TDEA, which this
    /// library offers for legacy decryption only, is outside the self-test.
    TDES,
    /// Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (SP 800-232), which share one sponge
    /// (IG 10.3.A Resolution 17, Note31).
    AsconHash,
    /// Ascon-AEAD128 (SP 800-232), encryption and decryption (IG 10.3.A Resolution 17).
    AsconAEAD,
    /// HKDF (RFC 5869), the two-step KDF of SP 800-56C Rev. 2 Section 5 with HMAC for both
    /// steps, over every approved hash (IG 10.3.A Resolution 8).
    HKDF,
    /// The concatenation KDF, the one-step KDF of SP 800-56C Rev. 2 Section 4 with a hash as
    /// its auxiliary function, over every approved hash (IG 10.3.A Resolution 8).
    ConcatKDF,
    /// The ANSI X9.63 KDF (SEC 1 v2 Section 3.6.1), over every SHA-2 hash (IG D.F
    /// Additional Comment 11).
    X963KDF,
    /// PBKDF2 (RFC 8018, SP 800-132), the derivation of the Master Key, over every approved hash
    /// (IG 10.3.A Resolution 8).
    PBKDF2,
    /// The SP 800-108 KDFs: Counter, Feedback and Double-Pipeline Mode, over HMAC and CMAC, and
    /// the KDF Using KMAC (IG 10.3.A Resolution 8).
    KBKDF,
    /// Hash_DRBG (SP 800-90A Rev. 1 Section 10.1.1): instantiate, reseed and generate, over SHA-256
    /// and SHA-512 (IG 10.3.A Resolution 6).
    #[allow(non_camel_case_types)]
    Hash_DRBG,
    /// HMAC_DRBG (SP 800-90A Rev. 1 Section 10.1.2): instantiate, reseed and generate, over SHA-256
    /// and SHA-512. A DRBG algorithm of its own, with a self-test separate from Hash_DRBG's
    /// (IG 10.3.A Resolution 6).
    #[allow(non_camel_case_types)]
    HMAC_DRBG,
    /// CTR_DRBG (SP 800-90A Rev. 1 Section 10.2.1): instantiate, reseed and generate, with and
    /// without the derivation function, over AES-128, AES-192 and AES-256. A DRBG algorithm of its
    /// own, with a self-test separate from the other two's (IG 10.3.A Resolution 6).
    #[allow(non_camel_case_types)]
    CTR_DRBG,
    /// ECDSA (FIPS 186-5): signature generation with a random and with a deterministic `k`, and
    /// verification (IG 10.3.A Resolution 10), on every curve and hash the library offers in the
    /// module.
    ECDSA,
    /// Ed25519 (FIPS 186-5, RFC 8032): signature generation and verification (IG 10.3.A Resolution
    /// 10), which cover Ed25519ph as well (Note11) and not Ed448 (Note12).
    Ed25519,
    /// Ed448 (FIPS 186-5, RFC 8032): signature generation and verification (IG 10.3.A Resolution
    /// 10), which cover Ed448ph as well (Note11) and not Ed25519 (Note12).
    Ed448,
    /// The ECC CDH primitive (SP 800-56A Rev. 3 Section 5.7.1.2), on every curve the library offers
    /// in the module (IG 10.3.A Resolution 11, IG D.F).
    #[allow(non_camel_case_types)]
    ECC_CDH,
    /// RSA signatures (FIPS 186-5, RFC 8017): signature generation and verification with
    /// RSASSA-PKCS1-v1_5 at RSA-2048 (IG 10.3.A Resolution 10, Note13, Note14), which cover
    /// RSASSA-PSS and every modulus size. RSA key generation waits for it, and its pair-wise
    /// consistency test reports a failure under this name. RSAES-OAEP and RSASVE wait for it too,
    /// running the same exponentiations (IG D.G, IG D.F).
    RSA,
    /// SLH-DSA (FIPS 205): key generation, signature generation and verification, on a SHA2 and
    /// on a SHAKE parameter set (IG 10.3.A Resolution 16, Note29), which cover every parameter
    /// set and HashSLH-DSA (Notes 27, 28 and 30).
    SLHDSA,
    /// LMS and HSS (SP 800-208, RFC 8554): signature verification, on an HSS signature over
    /// SHA-256 and one over SHAKE256/256, which cover LMS and every parameter set, those over
    /// SHA-256/192 and SHAKE256/192 included (IG 10.3.A Resolution 5, Note5).
    LMS,
    /// ML-KEM (FIPS 203) as `bouncycastle-pqc`'s `mlkem` implements it: key generation,
    /// encapsulation and decapsulation, the last on a ciphertext that is accepted and on one
    /// that is implicitly rejected (IG 10.3.A Resolution 14, Note21), on one parameter set,
    /// which covers all three (Note22).
    MLKEM,
    /// ML-KEM as `bouncycastle-pqc`'s `mlkem_lowmemory` implements it, with the same self-tests:
    /// a second implementation of the algorithm is self-tested separately (IG 10.3.A
    /// GeneralNote1).
    MLKEMLowMemory,
    /// ML-DSA (FIPS 204) as `bouncycastle-pqc`'s `mldsa` implements it: key generation,
    /// signature generation, on a vector whose signing takes each check of the rejection
    /// sampling loop (IG 10.3.A Resolution 15, Note23), and signature verification, on one
    /// parameter set, which covers all three (Note26) and HashML-DSA (Notes 24 and 25).
    MLDSA,
    /// ML-DSA as `bouncycastle-pqc`'s `mldsa_lowmemory` implements it, with the same self-tests:
    /// a second implementation of the algorithm is self-tested separately (IG 10.3.A
    /// GeneralNote1).
    MLDSALowMemory,
}

impl SelfTestedAlgorithm {
    /// Every self-tested algorithm, in the order the self-tests run: SHA-1 and the SHA-2 hashes
    /// first, so that HMAC, and any later self-test built on a hash, runs over a hash that has
    /// passed; then the software integrity test, whose HMAC-SHA-512 must first pass its
    /// self-test, and which must pass before any other algorithm is offered. The
    /// KDFs and the DRBGs, built on the hashes, HMAC and AES, follow them, then ECDSA, which hashes
    /// and keys an HMAC, Ed25519, which hashes with SHA-512, Ed448, which hashes with SHAKE256,
    /// ECC CDH, RSA, which hashes with SHA-256, SLH-DSA, which hashes with SHA-2 and SHAKE256 and keys an HMAC,
    /// LMS, which hashes with SHA-256 and SHAKE256, and the two implementations of ML-KEM and
    /// of ML-DSA, which hash with SHA-3.
    pub const ALL: [Self; 30] = [
        Self::SHA1,
        Self::SHA256,
        Self::SHA512,
        Self::HMAC,
        Self::SoftwareIntegrity,
        Self::ModuleIntegrity,
        Self::SHA3,
        Self::AES,
        Self::TDES,
        Self::AsconHash,
        Self::AsconAEAD,
        Self::HKDF,
        Self::ConcatKDF,
        Self::X963KDF,
        Self::PBKDF2,
        Self::KBKDF,
        Self::Hash_DRBG,
        Self::HMAC_DRBG,
        Self::CTR_DRBG,
        Self::ECDSA,
        Self::Ed25519,
        Self::Ed448,
        Self::ECC_CDH,
        Self::RSA,
        Self::SLHDSA,
        Self::LMS,
        Self::MLKEM,
        Self::MLKEMLowMemory,
        Self::MLDSA,
        Self::MLDSALowMemory,
    ];

    /// The algorithm's position in [`Self::ALL`].
    const fn index(self) -> u8 {
        match self {
            Self::SHA1 => 0,
            Self::SHA256 => 1,
            Self::SHA512 => 2,
            Self::HMAC => 3,
            Self::SoftwareIntegrity => 4,
            Self::ModuleIntegrity => 5,
            Self::SHA3 => 6,
            Self::AES => 7,
            Self::TDES => 8,
            Self::AsconHash => 9,
            Self::AsconAEAD => 10,
            Self::HKDF => 11,
            Self::ConcatKDF => 12,
            Self::X963KDF => 13,
            Self::PBKDF2 => 14,
            Self::KBKDF => 15,
            Self::Hash_DRBG => 16,
            Self::HMAC_DRBG => 17,
            Self::CTR_DRBG => 18,
            Self::ECDSA => 19,
            Self::Ed25519 => 20,
            Self::Ed448 => 21,
            Self::ECC_CDH => 22,
            Self::RSA => 23,
            Self::SLHDSA => 24,
            Self::LMS => 25,
            Self::MLKEM => 26,
            Self::MLKEMLowMemory => 27,
            Self::MLDSA => 28,
            Self::MLDSALowMemory => 29,
        }
    }

    /// The algorithm's name as the self-test reports it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SHA1 => "SHA-1",
            Self::SHA256 => "SHA-256",
            Self::SHA512 => "SHA-512",
            Self::HMAC => "HMAC",
            Self::SoftwareIntegrity => "software integrity",
            Self::ModuleIntegrity => "module integrity",
            Self::SHA3 => "SHA-3",
            Self::AES => "AES",
            Self::TDES => "Triple-DES",
            Self::AsconHash => "Ascon-Hash256",
            Self::AsconAEAD => "Ascon-AEAD128",
            Self::HKDF => "HKDF",
            Self::ConcatKDF => "one-step KDF",
            Self::X963KDF => "ANSI X9.63 KDF",
            Self::PBKDF2 => "PBKDF2",
            Self::KBKDF => "KBKDF",
            Self::Hash_DRBG => "Hash_DRBG",
            Self::HMAC_DRBG => "HMAC_DRBG",
            Self::CTR_DRBG => "CTR_DRBG",
            Self::ECDSA => "ECDSA",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::ECC_CDH => "ECC CDH",
            Self::RSA => "RSA",
            Self::SLHDSA => "SLH-DSA",
            Self::LMS => "LMS",
            Self::MLKEM => "ML-KEM",
            Self::MLKEMLowMemory => "ML-KEM (low-memory)",
            Self::MLDSA => "ML-DSA",
            Self::MLDSALowMemory => "ML-DSA (low-memory)",
        }
    }
}

/// Why a self-test, or a service waiting on one, could not go ahead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelfTestError {
    /// The algorithm's self-test computed a value other than its known answer.
    KnownAnswerMismatch(SelfTestedAlgorithm),
    /// The algorithm's self-test has not passed: it is in the given status, which is never
    /// [`SelfTestStatus::Passed`].
    NotPassed(SelfTestedAlgorithm, SelfTestStatus),
}

impl SelfTestError {
    /// The status a gate refuses with after this error, never [`SelfTestStatus::Passed`]:
    /// [`SelfTestStatus::Failed`] for a failed self-test, and otherwise the status in the error.
    /// A gate takes it from here and not from the algorithm's own cell, which another thread may
    /// have moved on since.
    pub const fn status(self) -> SelfTestStatus {
        match self {
            Self::KnownAnswerMismatch(_) => SelfTestStatus::Failed,
            Self::NotPassed(_, status) => status,
        }
    }
}

/// The module error state: `NO_ERROR`, or the index in [`SelfTestedAlgorithm::ALL`] of the
/// algorithm whose failure entered it. Private, and written only by [`enter_error_state`], which
/// never clears it.
static ERROR_STATE: AtomicU8 = AtomicU8::new(NO_ERROR);
const NO_ERROR: u8 = u8::MAX;

/// Puts the whole module in the error state for the rest of the life of the process, naming
/// `cause` as the algorithm whose self-test failed. From then on every self-tested algorithm
/// reports [`SelfTestStatus::Failed`], refuses to create services, and refuses to run its
/// self-test again; only a restart of the program leaves the error state.
///
/// Only the first cause is kept: once the module is in the error state, a later call changes
/// nothing. Nothing can take the module out of the error state, so any code may call this to stop
/// the module, and none can use it to start one.
///
/// **Not an operator service of the module.** It takes in and gives out no data, and an
/// application has no reason to call it: a self-test that fails enters the error state by
/// itself. It is public for the crates that implement the module's algorithms, which report a
/// failed conditional self-test (a pair-wise consistency test) through it. To see what a real
/// self-test failure does, use a fault-induction build
/// (`--cfg bouncycastle_fips_corrupt_kat`, in the `bouncycastle-fips` crate docs) rather than
/// this function.
pub fn enter_error_state(cause: SelfTestedAlgorithm) {
    // Losing the exchange means an earlier failure is already recorded, which is the one kept.
    let _ =
        ERROR_STATE.compare_exchange(NO_ERROR, cause.index(), Ordering::AcqRel, Ordering::Acquire);
}

/// The algorithm whose failure put the module in the error state, or `None` if it is not in it.
pub fn error_state() -> Option<SelfTestedAlgorithm> {
    // Only `enter_error_state` writes ERROR_STATE, and only NO_ERROR (which `ALL.get` maps to
    // None) or an index into ALL.
    SelfTestedAlgorithm::ALL.get(usize::from(ERROR_STATE.load(Ordering::Acquire))).copied()
}

/// The check an operation of a self-tested algorithm makes before it produces output, so that
/// keys and workers that already exist stop when the module enters the error state (data output
/// is inhibited in it: AS03.07, quoted in the `bouncycastle-fips` crate docs, "Requirements").
///
/// # Panics
/// If the module is in the error state, naming `algorithm` and the algorithm whose failure
/// entered it. The operations this guards return no error for it, so a panic is the only refusal
/// they can give.
pub fn assert_operational(algorithm: SelfTestedAlgorithm) {
    assert_service_operational(algorithm.name());
}

/// [`assert_operational`] for a service with no self-test of its own, named by `service`: the
/// check each of its operations makes before it takes in or gives out data, so that what was
/// made before the module entered the error state stops in it.
///
/// It is the error-state half of the module-wide gate only. A constructor of such a service
/// calls `bouncycastle_digest::integrity::module_gate` (or `require_module_gate`) instead,
/// which also waits on the software integrity test; see [the module docs](self#the-two-kinds-of-gate).
///
/// # Panics
/// If the module is in the error state, naming `service` and the algorithm whose failure entered
/// it.
pub fn assert_service_operational(service: &str) {
    if let Some(cause) = error_state() {
        refuse_in_error_state(service, cause);
    }
}

/// The panic of [`assert_service_operational`], out of line so that the check itself is one load
/// and a branch.
#[cold]
#[inline(never)]
fn refuse_in_error_state(service: &str, cause: SelfTestedAlgorithm) -> ! {
    panic!(
        "{service} cannot be used: the module is in the FIPS 140-3 error state since the {} \
         self-test failed",
        cause.name()
    );
}

/// [`assert_service_operational`] for a call that can return the refusal.
///
/// # Errors
/// [`SelfTestStatus::Failed`] if the module is in the error state, for the caller to wrap in its
/// own error's `SelfTestNotPassed`.
pub fn check_operational() -> Result<(), SelfTestStatus> {
    match error_state() {
        Some(_) => Err(SelfTestStatus::Failed),
        None => Ok(()),
    }
}

/// Whether [`note_started`] has been called.
#[cfg(bouncycastle_fips_validated)]
static STARTED: AtomicBool = AtomicBool::new(false);

/// Records that the module integrity check of a program built with
/// `--cfg bouncycastle_fips_validated` has passed. `bouncycastle_digest::integrity`, which runs
/// that check, calls it, and it is public for that crate alone. **It opens no gate**: every gate
/// reads the check's own status there. Called before the check has passed, its one effect is
/// that the provided `FromKeyMaterial::generate` draws from its RNG before the gate of the key
/// it makes refuses. In any other build it does nothing.
pub fn note_started() {
    #[cfg(bouncycastle_fips_validated)]
    STARTED.store(true, Ordering::Release);
}

/// [`check_operational`] for a constructor in this crate that draws from an RNG ahead of the
/// gate of what it makes: in a program built with `--cfg bouncycastle_fips_validated` it also
/// refuses until the start-up call has passed ([`note_started`]), so that nothing is drawn
/// before it. It is no gate: what the constructor makes has its own.
///
/// # Errors
/// [`SelfTestStatus::Failed`] if the module is in the error state, or [`SelfTestStatus::NotRun`]
/// in a validated build with no start-up call yet, for the caller to wrap in its own error's
/// `SelfTestNotPassed`.
pub(crate) fn check_started() -> Result<(), SelfTestStatus> {
    check_operational()?;
    #[cfg(bouncycastle_fips_validated)]
    if !STARTED.load(Ordering::Acquire) {
        return Err(SelfTestStatus::NotRun);
    }
    Ok(())
}

// The error state stores a cause as its index, and a process can enter the error state only once,
// so an integration test can round-trip one cause per test binary; this checks every index.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_gives_back_the_same_vectors() {
        static VECTORS: [u8; 4] = [1, 2, 3, 4];
        assert!(core::ptr::eq(opaque(&VECTORS), &VECTORS));
    }

    #[test]
    fn index_is_the_position_in_all() {
        for (i, algorithm) in SelfTestedAlgorithm::ALL.iter().enumerate() {
            assert_eq!(usize::from(algorithm.index()), i, "{}", algorithm.name());
        }
    }
}
