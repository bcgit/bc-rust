//! Argon2id, the memory-hard password hashing and password-based key derivation function of
//! RFC 9106: a tag from a password, a salt, a memory size `m`, a number of passes `t` and a
//! degree of parallelism `p`, and, where a deployment has them, a secret value and associated
//! data. Argon2d and Argon2i are not implemented.
//!
//! [`Argon2id`] holds the [`Argon2Params`] and the optional inputs; the password, the salt and the
//! length of the tag are what a derivation is given. The derivation needs about `m` KiB of working
//! memory ([`Argon2Params::work_len`]): [`Argon2id::derive_key_with_memory_out`] takes that memory
//! from the caller, and with the `alloc` feature [`Argon2id::derive_key_out`] allocates it, up to
//! a limit the instance carries. As PBKDF2, it is not a [`KDF`](bouncycastle_core::traits::KDF).
//!
//! # Usage Examples
//!
//! Storing a password's hash and checking a password against it, with the RFC's parameters for
//! where memory is limited:
//!
//! ```
//! # #[cfg(feature = "alloc")] {
//! use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
//! use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
//! use bouncycastle_utils::ct::ct_eq_bytes;
//!
//! // A password is bytes of unknown entropy, and is typed so.
//! let password = KeyMaterial::<64>::from_bytes_as_type(b"correct horse battery staple", KeyType::Unknown).unwrap();
//! let salt = [0x5Au8; 16]; // from an RNG, a new one for each password
//!
//! let argon2 = Argon2id::new(Argon2Params::SECOND_RECOMMENDED);
//! # let argon2 = Argon2id::new(Argon2Params::new(64, 3, 4).unwrap());
//! let mut tag = KeyMaterial::<32>::new();
//! argon2.derive_key_out(&password, &salt, 32, &mut tag).unwrap();
//! // Stored: the salt, the tag and the parameters, which a later login needs.
//! let stored = tag.ref_to_bytes().to_vec();
//!
//! // At a login: derive again under what was stored, and compare in constant time.
//! let mut again = KeyMaterial::<32>::new();
//! argon2.derive_key_out(&password, &salt, stored.len(), &mut again).unwrap();
//! assert!(ct_eq_bytes(again.ref_to_bytes(), &stored));
//! # }
//! ```
//!
//! With a secret value and associated data, and on threads, which give the same tag:
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use bouncycastle_core::key_material::{KeyMaterial, KeyType};
//! use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
//! use std::num::NonZeroUsize;
//!
//! let password = KeyMaterial::<64>::from_bytes_as_type(b"correct horse battery staple", KeyType::Unknown).unwrap();
//! // Kept apart from the stored tags, in an HSM or the application's configuration.
//! let pepper = KeyMaterial::<32>::from_bytes_as_type(&[0x33; 32], KeyType::MACKey).unwrap();
//! let params = Argon2Params::new(1024, 3, 4).unwrap(); // m = 1 MiB, t = 3, p = 4
//!
//! let argon2 = Argon2id::new(params).with_secret(&pepper).unwrap().with_associated_data(b"example.com");
//! let mut tag = KeyMaterial::<32>::new();
//! argon2.derive_key_out(&password, &[0x5A; 16], 32, &mut tag).unwrap();
//!
//! let threaded = argon2.with_max_threads(NonZeroUsize::new(4).unwrap());
//! let mut same = KeyMaterial::<32>::new();
//! threaded.derive_key_out(&password, &[0x5A; 16], 32, &mut same).unwrap();
//! assert!(tag == same);
//! # }
//! ```
//!
//! With working memory the caller owns:
//!
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
//! use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
//!
//! let password = KeyMaterial::<64>::from_bytes_as_type(b"correct horse battery staple", KeyType::Unknown).unwrap();
//! let params = Argon2Params::new(64, 3, 1).unwrap();
//! let mut work = vec![0u8; params.work_len()];
//! let mut key = KeyMaterial::<32>::new();
//! let written = Argon2id::new(params)
//!     .derive_key_with_memory_out(&password, &[0x5A; 16], 32, &mut work, &mut key)
//!     .unwrap();
//! assert_eq!(written, 32);
//! // The library cannot vouch for a password's entropy, so it does not vouch for the key's.
//! assert_eq!(key.key_type(), KeyType::Unknown);
//! ```
//!
//! # Choosing the parameters
//!
//! RFC 9106 Section 4 recommends, for a 128-bit salt and a 256-bit tag:
//!
//! - [`Argon2Params::FIRST_RECOMMENDED`], `t = 1`, `p = 4` and 2 GiB, "if a uniformly safe option
//!   that is not tailored to your application or hardware is acceptable";
//! - [`Argon2Params::SECOND_RECOMMENDED`], `t = 3`, `p = 4` and 64 MiB, "if much less memory is
//!   available".
//!
//! Otherwise it has `p = 4`, then `m` as the most memory each call can afford, then `t` as the
//! most passes that keep the running time within what each call can afford, `m` being reduced if
//! one pass is already too slow. The time to judge by is the one with the threads the deployment
//! will use: `p` is part of the function, and an attacker computes the lanes in parallel whether
//! or not the defender does, so a defender who waits for four lanes in turn on one thread has
//! settled for a quarter of the work.
//!
//! # Threads
//!
//! The `p` lanes of a slice can be computed in parallel. By default a derivation computes them in
//! turn on the calling thread and starts no other. With the `std` feature
//! `Argon2id::with_max_threads` lets it start more, for the length of the call; the tag does not
//! depend on how many. Each worker's stack is wiped as the caller's is. The threads are started
//! again for each slice, so they pay only from some MiB upward: with `t = 3` and `p = 4`, four
//! threads took longer than one at 1 MiB, two thirds of the time at 4 MiB and half at 16 MiB.
//!
//! # Storing a tag
//!
//! The encoded string `$argon2id$v=19$...` that other implementations store is neither written nor
//! read here: an application stores the salt, the parameters and the tag in a form of its own, and
//! the version this computes is the RFC's, `0x13` (19).
//!
//! # Memory Usage
//!
//! The working memory is [`Argon2Params::work_len`] bytes, `m` KiB rounded down to a multiple of
//! `4 * p` KiB. It is the caller's buffer, or with [`Argon2id::derive_key_out`] a heap allocation;
//! either way it is wiped before the derivation returns. Beside it a derivation on one thread uses
//! 7,744 bytes of stack, whatever the parameters (x86-64, release, rustc 1.100.0, valgrind massif
//! over `bench_argon2_mem_usage`), and each thread it starts about as much of its own.
//!
//! # The `fips` feature
//!
//! Argon2 has no FIPS 140-3 self-test, and is not an approved service. With the crate's
//! off-by-default `fips` cargo feature a derivation passes the module-wide gate of such a service,
//! as [`crate::blake2`]'s hashes do, before anything else and again before it writes its tag: in
//! the FIPS 140-3 error state, or, in a program built with `--cfg bouncycastle_fips_integrity`,
//! before the software integrity test has passed, it returns `KDFError::SelfTestNotPassed` with
//! the output zeroized. The 14-byte minimum that the feature puts on the passwords of PBKDF2 and
//! scrypt is a condition of their approved use, so it does not apply here.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - **A password is not a key.** As with PBKDF2, the tag is typed `Unknown`, with no strength,
//!   whatever the password was typed as: the parameters raise the price of each guess and add no
//!   entropy. A caller deriving from a real key wants HKDF or KBKDF.
//! - **The parameters decide the cost to an attacker and to you.** Only the limits of RFC 9106
//!   Section 3.1 are enforced, and the least it allows (8 KiB, one pass) protects nothing.
//! - **Parameters from an untrusted source are a denial of service.** With caller-supplied memory
//!   the buffer bounds the memory; the allocating [`Argon2id::derive_key_out`] refuses parameters
//!   needing more than its instance's limit ([`DEFAULT_MAX_WORK_LEN`] unless set). Nothing bounds
//!   `t`, and so the time: check it before use.
//! - **Which memory is read depends on the password** from the third slice of the first pass on;
//!   the first two slices are read in an order the parameters alone fix (Section 3.4.1.3). That
//!   is the function's design, and it is visible to an attacker who can observe the cache.
//! - **The salt** "SHOULD be unique for each password", and 16 bytes is recommended (Section
//!   3.1). No minimum is enforced. The password's encoding is the caller's: the function takes
//!   octets.
//! - **Compare a stored tag in constant time**, with `bouncycastle_utils::ct::ct_eq_bytes` or by
//!   comparing two [`KeyMaterial`](bouncycastle_core::key_material::KeyMaterial)s.

use crate::blake2::Blake2bCore;
use crate::service_gate;
use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_core::hazmat::{do_hazardous_operations, finish_token};
use bouncycastle_core::key_material::{KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_utils::secret::{Secret, zeroize_in_place};
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use core::num::NonZeroUsize;

/// The name of the algorithm.
pub const ARGON2ID_NAME: &str = "Argon2id";

/// The working memory [`Argon2id::derive_key_out`] allocates at most, unless an instance is given
/// another limit: 256 MiB. [`Argon2Params::FIRST_RECOMMENDED`] needs more.
pub const DEFAULT_MAX_WORK_LEN: usize = 1 << 28;

/// A block of the memory, in bytes (RFC 9106 Section 3.2 step 2).
const BLOCK_LEN: usize = 1024;

/// A block as the memory holds it.
type Block = [u8; BLOCK_LEN];

/// A block as 64-bit words, little-endian (Section 3.5's registers, two words each).
type Words = [u64; BLOCK_LEN / 8];

/// The slices the memory is partitioned into (Section 3.4).
const SL: usize = 4;

/// The version number `v` (Section 3.1).
const VERSION: u32 = 0x13;

/// The type `y` of Argon2id (Section 3.1).
const TYPE_ID: u32 = 2;

/// The shortest tag (Section 3.1).
const MIN_TAG_LEN: usize = 4;

/// The stack [`fill_segment`] and the calls under it use, in 64-bit words: a quarter over the 679
/// that are needed to leave nothing (`dev_scripts/symmetric_stack_harness`, x86-64, rustc 1.88 and
/// 1.100.0).
const SEGMENT_WIPED_STACK_WORDS: usize = 850;

/// As [`SEGMENT_WIPED_STACK_WORDS`], for the steps before the fill and for those after it: a
/// quarter over 338.
const HASH_WIPED_STACK_WORDS: usize = 424;

/// Argon2's cost parameters (RFC 9106 Section 3.1): the memory size `m` in KiB, the number of
/// passes `t` and the degree of parallelism `p`, checked against the RFC's limits when made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    m: u32,
    t: u32,
    p: u32,
    work_len: usize,
}

impl Argon2Params {
    /// Section 4's FIRST RECOMMENDED option, "suggested as a default setting for all
    /// environments" (Section 7.4): `t = 1`, `p = 4` and `m = 2^21`, 2 GiB, with a 16-byte salt and
    /// a 32-byte tag. That is more than [`DEFAULT_MAX_WORK_LEN`]: an instance that allocates it is
    /// made with [`Argon2id::with_max_work_len`].
    pub const FIRST_RECOMMENDED: Self = Self { m: 1 << 21, t: 1, p: 4, work_len: 1 << 31 };

    /// Section 4's SECOND RECOMMENDED option, "suggested as a default setting for
    /// memory-constrained environments" (Section 7.4): `t = 3`, `p = 4` and `m = 2^16`, 64 MiB,
    /// with a 16-byte salt and a 32-byte tag.
    pub const SECOND_RECOMMENDED: Self = Self { m: 1 << 16, t: 3, p: 4, work_len: 1 << 26 };

    /// The parameters `m` in KiB, `t` and `p`.
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] unless `p` is "from 1 to 2^(24)-1", `m` is at least `8 * p` and
    /// `t` is at least 1 (Section 3.1), or if the working memory they need,
    /// [`Argon2Params::work_len`], does not fit a `usize`.
    pub fn new(m: u32, t: u32, p: u32) -> Result<Self, KDFError> {
        if p == 0 || p >= 1 << 24 {
            return Err(KDFError::InvalidLength("p must be from 1 to 2^24 - 1"));
        }
        if m < 8 * p {
            return Err(KDFError::InvalidLength("m must be at least 8 * p"));
        }
        if t == 0 {
            return Err(KDFError::InvalidLength("t must be at least 1"));
        }
        // Section 3.2 step 2: m' = 4 * p * floor (m / 4p) blocks.
        let blocks = m - m % (4 * p);
        let work_len = usize::try_from(u64::from(blocks) * BLOCK_LEN as u64).map_err(|_| {
            KDFError::InvalidLength("the working memory does not fit this platform")
        })?;
        Ok(Self { m, t, p, work_len })
    }

    /// The memory size `m`, in KiB, as it was given.
    pub fn m(&self) -> u32 {
        self.m
    }

    /// The number of passes `t`.
    pub fn t(&self) -> u32 {
        self.t
    }

    /// The degree of parallelism `p`, the number of lanes.
    pub fn p(&self) -> u32 {
        self.p
    }

    /// The bytes of working memory a derivation under these parameters needs: `m` KiB, `m`
    /// rounded down to a multiple of `4 * p`.
    pub fn work_len(&self) -> usize {
        self.work_len
    }

    /// The blocks in a segment, the part of a lane in one slice: `q / SL = m' / (SL * p)`.
    fn segment_blocks(&self) -> usize {
        // Fits: work_len, a multiple of it, does.
        self.work_len / BLOCK_LEN / (SL * self.p as usize)
    }
}

/// Argon2id (RFC 9106), holding the cost parameters and the optional secret value and associated
/// data, which are a deployment's and serve any number of passwords.
///
/// The password `P`, the salt `S` and the length of the tag are what a derivation is given.
#[derive(Clone, Copy)]
pub struct Argon2id<'a> {
    params: Argon2Params,
    max_work_len: usize,
    max_threads: NonZeroUsize,
    secret: &'a [u8],
    associated_data: &'a [u8],
}

impl Algorithm for Argon2id<'_> {
    const ALG_NAME: &'static str = ARGON2ID_NAME;
    /// RFC 9106 Section 7.1: "To distinguish the output of the keyed Argon2 from random, a minimum
    /// of (2^(128),2^length(K)) calls to BLAKE2b are needed."
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl<'a> Argon2id<'a> {
    /// Argon2id with the cost parameters `params`, no secret value and no associated data, on the
    /// calling thread alone.
    pub fn new(params: Argon2Params) -> Self {
        Self {
            params,
            max_work_len: DEFAULT_MAX_WORK_LEN,
            max_threads: NonZeroUsize::MIN,
            secret: &[],
            associated_data: &[],
        }
    }

    /// This instance with the secret value `K` (Section 3.1), often called a pepper: a tag cannot
    /// be checked, nor a password guessed from it, without it.
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] if `secret` is empty. To RFC 9106 an empty secret value and none
    /// are the same function, so a secret that failed to load would give tags made without one and
    /// say nothing; leave this call out to have none.
    pub fn with_secret(mut self, secret: &'a dyn KeyMaterialTrait) -> Result<Self, KDFError> {
        self.secret = secret.ref_to_bytes();
        if self.secret.is_empty() {
            return Err(KDFError::InvalidLength("the secret value is empty"));
        }
        Ok(self)
    }

    /// This instance with the associated data `X` (Section 3.1), which the tag is bound to.
    /// Empty data is as none.
    pub fn with_associated_data(mut self, associated_data: &'a [u8]) -> Self {
        self.associated_data = associated_data;
        self
    }

    /// This instance with `max_work_len` as the most working memory [`Argon2id::derive_key_out`]
    /// will allocate, in place of [`DEFAULT_MAX_WORK_LEN`]. It does not bound
    /// [`Argon2id::derive_key_with_memory_out`], whose memory is the caller's.
    pub fn with_max_work_len(mut self, max_work_len: usize) -> Self {
        self.max_work_len = max_work_len;
        self
    }

    /// This instance computing its lanes on at most `max_threads` threads, the calling one
    /// included, and never more than the `p` there are lanes. The others are started and joined
    /// within each derivation, which runs on those it gets when the system will not start them
    /// all. The tag is the same whatever the number.
    /// [`std::thread::available_parallelism`] gives the number a machine has.
    #[cfg(feature = "std")]
    pub fn with_max_threads(mut self, max_threads: NonZeroUsize) -> Self {
        self.max_threads = max_threads;
        self
    }

    /// The cost parameters.
    pub fn params(&self) -> Argon2Params {
        self.params
    }

    /// The most working memory [`Argon2id::derive_key_out`] will allocate.
    pub fn max_work_len(&self) -> usize {
        self.max_work_len
    }

    /// The most threads a derivation runs on: 1 unless it was given another number.
    pub fn max_threads(&self) -> NonZeroUsize {
        self.max_threads
    }

    /// RFC 9106 Section 3.2: a tag of `len` bytes from the password and `salt`, written to the
    /// front of `dk`, which is zeroized first, using `work` as the working memory. Returns the
    /// number of bytes written, `len`. A tag of one length is not a prefix of a longer one.
    ///
    /// `work` must be at least [`Argon2Params::work_len`] bytes; that much of it is used, and
    /// wiped before this returns, whichever way it returns. The output is typed as PBKDF2's is:
    /// `Unknown`, with no strength.
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] if `work` is too short, if `len` is under 4, over `2^32 - 1` or
    /// over `dk`'s capacity, or if the password, the salt, the secret value or the associated data
    /// is longer than `2^32 - 1` bytes; `dk` is left zeroized. With the `fips` feature,
    /// `KDFError::SelfTestNotPassed` if the FIPS 140-3 module-wide gate refuses, checked first, or
    /// if the module enters the error state during the derivation.
    pub fn derive_key_with_memory_out(
        &self,
        password: &dyn KeyMaterialTrait,
        salt: &[u8],
        len: usize,
        work: &mut [u8],
        dk: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, KDFError> {
        // The `_out` rule: nothing stale survives, whichever way this returns.
        dk.zeroize();
        service_gate::admit_derivation()?;

        let Some(work) = work.get_mut(..self.params.work_len) else {
            return Err(KDFError::InvalidLength("the working memory is shorter than work_len"));
        };
        // The blocks are derived from the password, so the memory is wiped on every path, a
        // panic's included.
        let memory = Memory(work.as_chunks_mut().0);
        let derived = self.derive_in(password.ref_to_bytes(), salt, len, memory.0, dk);
        if derived.is_err() {
            dk.zeroize();
        }
        derived
    }

    /// The derivation over the `m'` blocks of `memory`, which the caller wipes.
    fn derive_in(
        &self,
        password: &[u8],
        salt: &[u8],
        len: usize,
        memory: &mut [Block],
        dk: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, KDFError> {
        self.check_request(password, salt, len, dk)?;
        let p = self.params.p as usize;
        let segment_blocks = self.params.segment_blocks();

        // Steps 1, 3 and 4. Step 2's memory is the caller's.
        in_wiped_frame::<HASH_WIPED_STACK_WORDS, _>(|| {
            let h_0 = self.h_0(password, salt, len);
            // B[i][0] and B[i][1], the first two blocks of lane i's segment in slice 0.
            for (i, segment) in memory.chunks_exact_mut(segment_blocks).take(p).enumerate() {
                for (j, block) in segment.iter_mut().take(2).enumerate() {
                    // B[i][j] = H'^(1024)(H_0 || LE32(j) || LE32(i))
                    let (j, i) = (le32(j), le32(i));
                    h_prime(&[&h_0[..], &j, &i], block);
                }
            }
        });

        // Steps 5 and 6: t passes, "slicewise": every lane's segment of a slice before the next.
        let workers = self.max_threads.get().min(p);
        for pass in 0..self.params.t {
            for slice in 0..SL {
                fill_slice(&self.params, pass, slice, memory, workers);
            }
        }

        service_gate::kdf_operational()?;
        in_wiped_frame::<HASH_WIPED_STACK_WORDS, _>(|| {
            tag_into(memory, segment_blocks, p, len, dk)
        })?;
        Ok(len)
    }

    /// The checks of Section 3.1 that need no work done, and the output buffer's.
    fn check_request(
        &self,
        password: &[u8],
        salt: &[u8],
        len: usize,
        dk: &dyn KeyMaterialTrait,
    ) -> Result<(), KDFError> {
        let too_long = |len: usize| u32::try_from(len).is_err();
        if len < MIN_TAG_LEN {
            return Err(KDFError::InvalidLength("the tag must be at least 4 bytes"));
        }
        if too_long(len) {
            return Err(KDFError::InvalidLength("the tag must be at most 2^32 - 1 bytes"));
        }
        if len > dk.capacity() {
            return Err(KDFError::InvalidLength("the output buffer cannot hold the tag"));
        }
        if [password, salt, self.secret, self.associated_data].iter().any(|s| too_long(s.len())) {
            return Err(KDFError::InvalidLength("an input is longer than 2^32 - 1 bytes"));
        }
        Ok(())
    }

    /// Section 3.2 step 1, over lengths [`Argon2id::check_request`] has admitted:
    ///
    /// ```text
    /// H_0 = H^(64)(LE32(p) || LE32(T) || LE32(m) || LE32(t) ||
    ///         LE32(v) || LE32(y) || LE32(length(P)) || P ||
    ///         LE32(length(S)) || S ||  LE32(length(K)) || K ||
    ///         LE32(length(X)) || X)
    /// ```
    fn h_0(&self, password: &[u8], salt: &[u8], len: usize) -> Secret<[u8; 64]> {
        let Argon2Params { m, t, p, .. } = self.params;
        let (k, x) = (self.secret, self.associated_data);
        let mut h_0 = Secret::<[u8; 64]>::new();
        h(
            &[
                &p.to_le_bytes(),
                &le32(len),
                &m.to_le_bytes(),
                &t.to_le_bytes(),
                &VERSION.to_le_bytes(),
                &TYPE_ID.to_le_bytes(),
                &le32(password.len()),
                password,
                &le32(salt.len()),
                salt,
                &le32(k.len()),
                k,
                &le32(x.len()),
                x,
            ],
            &mut h_0[..],
        );
        h_0
    }

    /// [`Argon2id::derive_key_with_memory_out`] in working memory allocated for the call and wiped
    /// after it.
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] if the parameters need more than [`Argon2id::max_work_len`]
    /// bytes of working memory, and for the lengths [`Argon2id::derive_key_with_memory_out`]
    /// refuses; [`KDFError::GenericError`] if the working memory cannot be allocated. `dk` is left
    /// zeroized. With the `fips` feature, `KDFError::SelfTestNotPassed` as for
    /// [`Argon2id::derive_key_with_memory_out`].
    #[cfg(feature = "alloc")]
    pub fn derive_key_out(
        &self,
        password: &dyn KeyMaterialTrait,
        salt: &[u8],
        len: usize,
        dk: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, KDFError> {
        dk.zeroize();
        service_gate::admit_derivation()?;
        if self.params.work_len > self.max_work_len {
            return Err(KDFError::InvalidLength(
                "the parameters need more working memory than this instance allows",
            ));
        }
        // Before the allocation, which a request that will be refused should not cost.
        self.check_request(password.ref_to_bytes(), salt, len, dk)?;
        // Fallibly: `vec![0; n]` aborts the process when the memory is not there, and the limit
        // is the caller's to raise.
        let mut work = alloc::vec::Vec::new();
        work.try_reserve_exact(self.params.work_len)
            .map_err(|_| KDFError::GenericError("the working memory could not be allocated"))?;
        work.resize(self.params.work_len, 0u8);
        self.derive_key_with_memory_out(password, salt, len, &mut work, dk)
    }
}

/// The working memory of a derivation, wiped when it is dropped, by a return or by a panic.
struct Memory<'a>(&'a mut [Block]);

impl Drop for Memory<'_> {
    fn drop(&mut self) {
        for block in self.0.iter_mut() {
            zeroize_in_place(block);
        }
    }
}

/// `LE32(a)` (RFC 9106 Section 2) of a length or an index below 2^32.
fn le32(a: usize) -> [u8; 4] {
    (a as u32).to_le_bytes()
}

/// `H^x` (RFC 9106 Section 3.2): unkeyed BLAKE2b with a digest of `out.len()` bytes, 1 to 64, over
/// the concatenation of `parts`.
fn h(parts: &[&[u8]], out: &mut [u8]) {
    let mut blake2b = Blake2bCore::new_unkeyed(out.len());
    for part in parts {
        blake2b.update(part);
    }
    blake2b.finalize(&finish_token(), out);
}

/// `H'^T(A)` (RFC 9106 Section 3.3), with `T = out.len()` and `A` the concatenation of `a`, which
/// is at most three parts.
fn h_prime(a: &[&[u8]], out: &mut [u8]) {
    let t = le32(out.len());
    // LE32(T)||A
    let mut input: [&[u8]; 4] = [&[]; 4];
    input[0] = &t;
    input[1..=a.len()].copy_from_slice(a);

    if out.len() <= 64 {
        // H'^T(A) = H^T(LE32(T)||A)
        return h(&input, out);
    }
    // r = ceil(T/32)-2, and the tag is W_1 || W_2 || ... || W_r || V_{r+1}.
    let r = out.len().div_ceil(32) - 2;
    let (w, last) = out.split_at_mut(32 * r);
    // V_1 = H^(64)(LE32(T)||A)
    let mut v = Secret::<[u8; 64]>::new();
    h(&input, &mut v[..]);
    for (i, w_i) in w.chunks_exact_mut(32).enumerate() {
        if i > 0 {
            // V_i = H^(64)(V_{i-1})
            let previous = v.clone();
            h(&[&previous[..]], &mut v[..]);
        }
        // W_i is the first 32 bytes of V_i.
        w_i.copy_from_slice(&v[..32]);
    }
    // V_{r+1} = H^(T-32*r)(V_{r})
    h(&[&v[..]], last);
}

/// RFC 9106 Section 3.2 steps 7 and 8: the tag of `len` bytes, written straight to `dk`.
fn tag_into(
    memory: &[Block],
    segment_blocks: usize,
    p: usize,
    len: usize,
    dk: &mut dyn KeyMaterialTrait,
) -> Result<(), KeyMaterialError> {
    // C = B[0][q-1] XOR B[1][q-1] XOR ... XOR B[p-1][q-1], the last block of each lane's segment
    // in the last slice.
    let mut c = Secret::<Block>::new();
    for segment in memory.chunks_exact(segment_blocks).skip((SL - 1) * p) {
        for (c, b) in c.iter_mut().zip(&segment[segment_blocks - 1]) {
            *c ^= b;
        }
    }
    do_hazardous_operations(dk, |dk| {
        // The tag is H'^T(C).
        h_prime(&[&c[..]], &mut dk.ref_to_bytes_mut()?[..len]);
        // A key derived from a password claims nothing, whatever the password was typed as.
        dk.set_key_len(len)?;
        dk.set_key_type(KeyType::Unknown)?;
        dk.set_security_strength(SecurityStrength::None)
    })
}

/// What is fixed for the segments of one slice, and the blocks they may read.
struct Slice<'m> {
    params: Argon2Params,
    /// The pass number `r` and the slice number `sl` (Section 3.4.1.2).
    pass: u32,
    sl: usize,
    /// The blocks in a segment.
    segment_blocks: usize,
    /// The slices before this one and after it. Each holds lane 0's segment, then lane 1's and so
    /// on.
    before: &'m [Block],
    after: &'m [Block],
}

impl Slice<'_> {
    /// The block `offset` into the segment of `lane` in the slice `sl`, which is not this one.
    fn block(&self, sl: usize, lane: usize, offset: usize) -> &Block {
        let (blocks, sl) =
            if sl < self.sl { (self.before, sl) } else { (self.after, sl - self.sl - 1) };
        &blocks[(sl * self.params.p as usize + lane) * self.segment_blocks + offset]
    }
}

/// Section 3.2 steps 5 and 6 for the slice `sl` of a pass: every lane's segment of it, on
/// `workers` threads.
///
/// The memory is laid out slice by slice, and in a slice lane by lane, rather than as the rows of
/// Section 3.4's Figure 9. "Segments of the same slice can be computed in parallel and do not
/// reference blocks from each other. All other blocks can be referenced": so the slice divides into
/// segments each of which one thread writes, and what lies before and after it every thread reads.
fn fill_slice(params: &Argon2Params, pass: u32, sl: usize, memory: &mut [Block], workers: usize) {
    let segment_blocks = params.segment_blocks();
    let slice_blocks = segment_blocks * params.p as usize;
    let (before, rest) = memory.split_at_mut(sl * slice_blocks);
    let (current, after) = rest.split_at_mut(slice_blocks);
    let slice = Slice { params: *params, pass, sl, segment_blocks, before, after };
    for_each_lane(current.chunks_exact_mut(segment_blocks).enumerate(), workers, |(l, segment)| {
        in_wiped_frame::<SEGMENT_WIPED_STACK_WORDS, _>(|| fill_segment(&slice, l, segment));
    });
}

/// Calls `work` on each of `lanes`, on at most `workers` threads, this one among them.
///
/// The threads take the lanes from a queue, so each lane is worked on once however many threads
/// there are, and this thread takes lanes until none is left: a thread that cannot be started
/// costs time and nothing else. A panic in any of them is a panic here, after they have all
/// stopped.
fn for_each_lane<T: Send>(
    lanes: impl Iterator<Item = T> + Send,
    workers: usize,
    work: impl Fn(T) + Sync,
) {
    #[cfg(feature = "std")]
    if workers > 1 {
        use std::sync::{Mutex, PoisonError};

        let queue = Mutex::new(lanes);
        let take_lanes = || {
            loop {
                // A statement of its own, so that the lock is not held while the lane is worked on.
                let lane = queue.lock().unwrap_or_else(PoisonError::into_inner).next();
                match lane {
                    Some(lane) => work(lane),
                    None => return,
                }
            }
        };
        std::thread::scope(|scope| {
            for _ in 1..workers {
                if std::thread::Builder::new().spawn_scoped(scope, take_lanes).is_err() {
                    break;
                }
            }
            take_lanes();
        });
        return;
    }
    #[cfg(not(feature = "std"))]
    let _ = workers;
    lanes.for_each(work);
}

/// The working values of [`g`], for a caller to hold across its calls and wipe once.
struct GState {
    r: Secret<Words>,
    z: Secret<Words>,
}

/// The blocks of one segment: lane `l`'s in the slice `slice`.
fn fill_segment(slice: &Slice<'_>, l: usize, segment: &mut [Block]) {
    let &Slice { params, pass, sl, segment_blocks, .. } = slice;
    let p = params.p as usize;
    let mut state = GState { r: Secret::new(), z: Secret::new() };

    // Section 3.4.1.3: "If the pass number is 0 and the slice number is 0 or 1, then compute J_1
    // and J_2 as for Argon2i, else compute J_1 and J_2 as for Argon2d."
    let as_argon2i = pass == 0 && sl < 2;
    let mut addresses = [0u8; BLOCK_LEN];

    // Slice 0 of the first pass starts with the two blocks steps 3 and 4 made.
    let first = if pass == 0 && sl == 0 { 2 } else { 0 };
    for index in first..segment_blocks {
        let (done, rest) = segment.split_at_mut(index);
        // B[i][j-1], for the first block of a segment the last of the slice before: of the last
        // slice, step 6's B[i][q-1], for the first column.
        let previous = match done.last() {
            Some(previous) => previous,
            None => slice.block((sl + SL - 1) % SL, l, segment_blocks - 1),
        };

        // J_1 || J_2, eight bytes of the address blocks or of B[i][j-1].
        let j = if as_argon2i {
            if index == first || index % (BLOCK_LEN / 8) == 0 {
                address_block(slice, l, index / (BLOCK_LEN / 8) + 1, &mut state, &mut addresses);
            }
            word(&addresses, index % (BLOCK_LEN / 8))
        } else {
            word(previous, 0)
        };
        let (j_1, j_2) = (j & 0xFFFF_FFFF, j >> 32);

        // Section 3.4.2: "The value of l = J_2 mod p gives the index of the lane from which the
        // block will be taken. For the first pass (r=0) and the first slice (sl=0), the block is
        // taken from the current lane."
        let ref_lane = if pass == 0 && sl == 0 { l } else { (j_2 % p as u64) as usize };

        // |W|, W being the blocks of the segments of lane l "computed and finished", at most the
        // last SL - 1 = 3, and with them, in the current lane, those of this segment so far. In
        // the current lane B[i][j-1] is excluded; in another the last of W is when B[i][j] "is the
        // first block of a segment".
        let finished = if pass == 0 { sl } else { SL - 1 };
        let w = if ref_lane == l {
            finished * segment_blocks + index - 1
        } else {
            finished * segment_blocks - usize::from(index == 0)
        };
        // x = J_1^2 / 2^(32); y = (|W| * x) / 2^(32); zz = |W| - 1 - y
        let x = (j_1 * j_1) >> 32;
        let y = (w as u64 * x) >> 32;
        let zz = w - 1 - y as usize;
        // The zz-th of W, oldest first: the finished segments from the one after this slice, or on
        // the first pass from slice 0, and then this one.
        let (segments_on, offset) = (zz / segment_blocks, zz % segment_blocks);
        let reference = if segments_on == finished {
            &done[offset]
        } else {
            let oldest = if pass == 0 { 0 } else { sl + 1 };
            slice.block((oldest + segments_on) % SL, ref_lane, offset)
        };

        // B[i][j] = G(B[i][j-1], B[l][z]), and after the first pass XOR B[i][j].
        g(previous, reference, &mut state, &mut rest[0], pass > 0);
    }
}

/// The `i`-th address block of lane `l`'s segment (RFC 9106 Section 3.4.1.2), `i` from 1:
/// `G(ZERO(1024),G(ZERO(1024), Z || LE64(i) || ZERO(968) ))`. Its 8-byte values are the segment's
/// `J_1 || J_2` in order; where the segment is not a multiple of 128 blocks long, the last address
/// block is used in part.
fn address_block(slice: &Slice<'_>, l: usize, i: usize, state: &mut GState, out: &mut Block) {
    let Argon2Params { t, .. } = slice.params;
    let blocks = (slice.params.work_len / BLOCK_LEN) as u64;
    // Z= ( LE64(r) || LE64(l) || LE64(sl) || LE64(m') || LE64(t) || LE64(y) )
    let z =
        [slice.pass.into(), l as u64, slice.sl as u64, blocks, t.into(), TYPE_ID.into(), i as u64];
    let mut input = [0u8; BLOCK_LEN];
    for (bytes, value) in input.as_chunks_mut().0.iter_mut().zip(z) {
        *bytes = value.to_le_bytes();
    }
    let zero = &[0u8; BLOCK_LEN];
    let mut inner = [0u8; BLOCK_LEN];
    g(zero, &input, state, &mut inner, false);
    g(zero, &inner, state, out, false);
}

/// The `i`-th 64-bit word of a block.
fn word(block: &Block, i: usize) -> u64 {
    u64::from_le_bytes(block.as_chunks().0[i])
}

/// The compression function `G(X, Y)` (RFC 9106 Section 3.5) into `out`, or, with `xor`, XORed
/// into it.
fn g(x: &Block, y: &Block, state: &mut GState, out: &mut Block, xor: bool) {
    let (r, z): (&mut Words, &mut Words) = (&mut state.r, &mut state.z);
    // R = X XOR Y
    for ((r, x), y) in r.iter_mut().zip(x.as_chunks().0).zip(y.as_chunks().0) {
        *r = u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
    }
    // R as an 8x8 matrix of 16-byte registers, two words each. P on each row gives Q:
    // ( Q_0,  Q_1,  Q_2, ... ,  Q_7) <- P( R_0,  R_1,  R_2, ... ,  R_7), and so on.
    *z = *r;
    for row in z.as_chunks_mut::<16>().0 {
        permutation_p(row);
    }
    // P on each column of Q gives Z:
    // ( Z_0,  Z_8, Z_16, ... , Z_56) <- P( Q_0,  Q_8, Q_16, ... , Q_56), and so on.
    for column in 0..8 {
        let mut v = [0u64; 16];
        for (i, s) in v.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            *s = [z[16 * i + 2 * column], z[16 * i + 2 * column + 1]];
        }
        permutation_p(&mut v);
        for (i, s) in v.as_chunks::<2>().0.iter().enumerate() {
            [z[16 * i + 2 * column], z[16 * i + 2 * column + 1]] = *s;
        }
    }
    // Z XOR R
    for ((z, r), out) in z.iter().zip(r.iter()).zip(out.as_chunks_mut().0) {
        let old = if xor { u64::from_le_bytes(*out) } else { 0 };
        *out = (z ^ r ^ old).to_le_bytes();
    }
}

/// The permutation P (RFC 9106 Section 3.6): BLAKE2b's round, `crate::blake2`'s, with GB in place
/// of its mixing function and no message words.
#[inline(always)]
fn permutation_p(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);

    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

/// GB (RFC 9106 Section 3.6, Figure 19).
#[inline(always)]
fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    // a = (a + b + 2 * trunc(a) * trunc(b)) mod 2^(64)
    v[a] = add_mul(v[a], v[b]);
    // d = (d XOR a) >>> 32
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    // c = (c + d + 2 * trunc(c) * trunc(d)) mod 2^(64)
    v[c] = add_mul(v[c], v[d]);
    // b = (b XOR c) >>> 24
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    // a = (a + b + 2 * trunc(a) * trunc(b)) mod 2^(64)
    v[a] = add_mul(v[a], v[b]);
    // d = (d XOR a) >>> 16
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    // c = (c + d + 2 * trunc(c) * trunc(d)) mod 2^(64)
    v[c] = add_mul(v[c], v[d]);
    // b = (b XOR c) >>> 63
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// `(x + y + 2 * trunc(x) * trunc(y)) mod 2^(64)`, `trunc` keeping the low 32 bits.
#[inline(always)]
fn add_mul(x: u64, y: u64) -> u64 {
    let product = (x & 0xFFFF_FFFF).wrapping_mul(y & 0xFFFF_FFFF);
    x.wrapping_add(y).wrapping_add(product.wrapping_mul(2))
}

#[cfg(test)]
mod tests {
    //! RFC 9106 Section 5.3's interim values, which the tag does not show one by one, and the
    //! faults that cannot be made through the public functions: lanes out of order, a read of the
    //! slice being written, threads that do not run at once, a panic in a lane and a module that
    //! fails during a derivation.
    extern crate std;
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::vec;
    use std::vec::Vec;

    const PARAMS: Argon2Params = Argon2Params { m: 32, t: 3, p: 4, work_len: 32 * BLOCK_LEN };

    /// Section 5.3's H_0.
    fn h_0() -> Secret<[u8; 64]> {
        let secret = bouncycastle_core::key_material::KeyMaterial::<8>::from_bytes_as_type(
            &[3; 8],
            KeyType::MACKey,
        )
        .unwrap();
        Argon2id::new(PARAMS)
            .with_secret(&secret)
            .unwrap()
            .with_associated_data(&[4; 12])
            .h_0(&[1; 32], &[2; 16], 32)
    }

    /// Section 5.3's memory with each lane's first two blocks made.
    fn started() -> Vec<Block> {
        let mut memory = vec![[0u8; BLOCK_LEN]; 32];
        for (i, segment) in memory.chunks_exact_mut(2).take(4).enumerate() {
            for (j, block) in segment.iter_mut().enumerate() {
                h_prime(&[&h_0()[..], &le32(j), &le32(i)], block);
            }
        }
        memory
    }

    #[test]
    fn the_pre_hashing_digest() {
        let expected = [
            0x28, 0x89, 0xde, 0x48, 0x7e, 0xb4, 0x2a, 0xe5, 0x00, 0xc0, 0x00, 0x7e, 0xd9, 0x25,
            0x2f, 0x10, 0x69, 0xea, 0xde, 0xc4, 0x0d, 0x57, 0x65, 0xb4, 0x85, 0xde, 0x6d, 0xc2,
            0x43, 0x7a, 0x67, 0xb8, 0x54, 0x6a, 0x2f, 0x0a, 0xcc, 0x1a, 0x08, 0x82, 0xdb, 0x8f,
            0xcf, 0x74, 0x71, 0x4b, 0x47, 0x2e, 0x94, 0xdf, 0x42, 0x1a, 0x5d, 0xa1, 0x11, 0x2f,
            0xfa, 0x11, 0x43, 0x43, 0x70, 0xa1, 0xe9, 0x97,
        ];
        assert_eq!(h_0()[..], expected);
    }

    /// Words 0 to 3 of block 0 and 124 to 127 of block 31, which is lane 3's last and the last of
    /// this layout too, after each pass.
    #[test]
    fn the_blocks_after_each_pass() {
        let expected: [[u64; 8]; 3] = [
            [
                0x6b2e09f10671bd43, 0xf69f5c27918a21be, 0xdea7810ea41290e1, 0x6787f7171870f893,
                0x377fa81666dc7f2b, 0x50e586398a9c39c8, 0x6f732732a550924a, 0x81f88b28683ea8e5,
            ],
            [
                0x3653ec9d01583df9, 0x69ef53a72d1e1fd3, 0x35635631744ab54f, 0x599512e96a37ab6e,
                0x4d4b435cea35caa6, 0xc582210d99ad1359, 0xd087971b36fd6d77, 0xa55222a93754c692,
            ],
            [
                0x942363968ce597a4, 0xa22448c0bdad5760, 0xa5f80662b6fa8748, 0xa0f9b9ce392f719f,
                0xd723359b485f509b, 0xcb78824f42375111, 0x35bc8cc6e83b1875, 0x0b012846a40f346a,
            ],
        ];
        let mut memory = started();
        for (pass, expected) in expected.iter().enumerate() {
            for sl in 0..SL {
                fill_slice(&PARAMS, pass as u32, sl, &mut memory, 1);
            }
            for i in 0..4 {
                assert_eq!(word(&memory[0], i), expected[i], "pass {pass}, block 0 [{i}]");
                assert_eq!(
                    word(&memory[31], 124 + i),
                    expected[4 + i],
                    "pass {pass}, block 31 [{}]",
                    124 + i
                );
            }
        }
    }

    /// Section 3.2 step 5: a slice's blocks are computed "for all lanes (in an arbitrary order of
    /// lanes)"; slices in another order give other blocks.
    #[test]
    fn lanes_go_in_any_order_and_slices_do_not() {
        let fill = |order: [usize; 4], backwards: bool| {
            let mut memory = started();
            for sl in order {
                if !backwards {
                    fill_slice(&PARAMS, 0, sl, &mut memory, 1);
                    continue;
                }
                let (before, rest) = memory.split_at_mut(8 * sl);
                let (current, after) = rest.split_at_mut(8);
                let slice = Slice { params: PARAMS, pass: 0, sl, segment_blocks: 2, before, after };
                for (l, segment) in current.chunks_exact_mut(2).enumerate().rev() {
                    fill_segment(&slice, l, segment);
                }
            }
            memory
        };
        let memory = fill([0, 1, 2, 3], false);
        assert!(memory == fill([0, 1, 2, 3], true));
        assert!(memory != fill([0, 2, 1, 3], false));
    }

    /// What a segment reads it asks [`Slice::block`] for, which has no block of the slice being
    /// written: asked for one, whichever lane's, it panics, in an optimised build too.
    #[test]
    fn a_block_of_the_slice_being_written_cannot_be_read() {
        let memory = started();
        for sl in 0..SL {
            let (before, rest) = memory.split_at(8 * sl);
            let slice =
                Slice { params: PARAMS, pass: 1, sl, segment_blocks: 2, before, after: &rest[8..] };
            for other in 0..SL {
                for (lane, offset) in [(0, 0), (1, 1), (3, 1)] {
                    let read = catch_unwind(AssertUnwindSafe(|| *slice.block(other, lane, offset)));
                    assert_eq!(read.is_ok(), other != sl, "{sl} {other} {lane} {offset}");
                }
            }
        }
    }

    /// Each lane is worked on once, whatever the number of threads.
    #[test]
    fn each_lane_is_worked_on_once() {
        for workers in 1..7 {
            let mut lanes = [0u32; 5];
            for_each_lane(lanes.iter_mut(), workers, |lane| *lane += 1);
            assert_eq!(lanes, [1; 5], "{workers} workers");
        }
    }

    /// What [`lanes_are_worked_on_at_once`] sees of the lanes.
    #[derive(Default)]
    struct Seen {
        now: usize,
        most: usize,
        over: bool,
    }

    /// As many lanes are worked on at once as there are workers, no fewer and no more, and without
    /// `std`, which has no threads, one. A lane is not left until that many are in, and then for a
    /// moment in which one more could come. Only a fault waits out the longer time: where the
    /// threads are slow to run, the lanes wait for them.
    #[test]
    fn lanes_are_worked_on_at_once() {
        use std::sync::{Condvar, Mutex};
        use std::time::Duration;

        for workers in 1..6 {
            let at_once = if cfg!(feature = "std") { workers } else { 1 };
            let (seen, changed) = (Mutex::new(Seen::default()), Condvar::new());
            for_each_lane(0..workers + 2, workers, |_| {
                let mut state = seen.lock().unwrap();
                state.now += 1;
                state.most = state.most.max(state.now);
                changed.notify_all();
                for (enough, wait) in [(at_once, 60_000), (at_once + 1, 100)] {
                    let wait = Duration::from_millis(wait);
                    let short = |s: &mut Seen| !s.over && s.most < enough;
                    state = changed.wait_timeout_while(state, wait, short).unwrap().0;
                }
                // The lanes that come after these have nothing to wait for.
                state.over = true;
                state.now -= 1;
                changed.notify_all();
            });
            assert_eq!(seen.into_inner().unwrap().most, at_once, "{workers} workers");
        }
    }

    /// The environment variable that tells the test below that it is the process it runs.
    #[cfg(feature = "fips")]
    const FAILS: &str = "BC_ARGON2_TEST_MODULE_FAILS";

    /// A module that fails once a derivation has passed the gate gives no tag: `derive_in` is what
    /// runs after that gate. The error state is for the life of a process, so the test runs itself
    /// again in one of its own.
    #[cfg(feature = "fips")]
    #[test]
    fn a_failure_during_a_derivation_gives_no_tag() {
        use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, enter_error_state};
        use bouncycastle_core::key_material::KeyMaterial;

        if std::env::var_os(FAILS).is_some() {
            let mut memory = vec![[0u8; BLOCK_LEN]; 32];
            let mut tag = KeyMaterial::<32>::new();
            enter_error_state(SelfTestedAlgorithm::AES);
            assert_eq!(
                Argon2id::new(PARAMS).derive_in(&[1; 32], &[2; 16], 32, &mut memory, &mut tag),
                Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed))
            );
            assert_eq!((tag.key_type(), tag.key_len()), (KeyType::Zeroized, 0));
            assert!(memory[31] != [0; BLOCK_LEN], "refused after the fill, not before it");
            return;
        }
        let name = "argon2::tests::a_failure_during_a_derivation_gives_no_tag";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(FAILS, "1")
            .output()
            .unwrap();
        let said = std::string::String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && said.contains("1 passed"), "{said}");
    }

    /// A panic in a lane is a panic of the derivation, whichever thread it is in, and the memory
    /// is wiped on the way out.
    #[test]
    fn a_panic_in_a_lane_is_a_panic_with_the_memory_wiped() {
        for workers in 1..4 {
            for bad in 0..4 {
                let mut blocks = vec![[0xEEu8; BLOCK_LEN]; 4];
                let run = catch_unwind(AssertUnwindSafe(|| {
                    let memory = Memory(&mut blocks);
                    for_each_lane(memory.0.iter_mut().enumerate(), workers, |(i, block)| {
                        block.fill(0xAA);
                        assert!(i != bad, "the fault of this test");
                    });
                }));
                assert!(run.is_err(), "{workers} workers, lane {bad}");
                assert!(blocks.iter().flatten().all(|b| *b == 0), "{workers} workers, lane {bad}");
            }
        }
    }
}
