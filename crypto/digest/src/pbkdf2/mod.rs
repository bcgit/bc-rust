//! PBKDF2, the password-based key derivation function of RFC 8018 (PKCS #5 v2.1) Section 5.2,
//! over HMAC: `DK = PBKDF2(P, S, c, dkLen)`, a derived key of any length from a password, a
//! salt and an iteration count.
//!
//! [`PBKDF2<H>`] is the function over any hash that implements
//! [`HMACParams`]; the aliases [`PBKDF2_HMAC_SHA256`] and the like name the instantiations over
//! the SHA-2 and SHA-3 hashes. It is not a [`KDF`](bouncycastle_core::traits::KDF): it takes
//! no fixed info, and its output is a password's, not a shared secret's.
//!
//! # Usage Examples
//!
//! A key from a password, [`PBKDF2::derive_key_out`]:
//!
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
//! use bouncycastle_digest::pbkdf2::PBKDF2_HMAC_SHA256;
//! use core::num::NonZeroU32;
//!
//! // A password is bytes of unknown entropy, and is typed so.
//! let password = KeyMaterial::<64>::from_bytes_as_type(b"correct horse battery staple", KeyType::Unknown).unwrap();
//! let salt = [0x5Au8; 16]; // from an RNG, stored beside what the key protects
//! let iterations = NonZeroU32::new(600_000).unwrap();
//!
//! let mut key = KeyMaterial::<32>::new();
//! let written = PBKDF2_HMAC_SHA256::derive_key_out(&password, &salt, iterations, 32, &mut key).unwrap();
//! assert_eq!(written, 32);
//! // The library cannot vouch for a password's entropy, so it does not vouch for the key's.
//! assert_eq!(key.key_type(), KeyType::Unknown);
//! ```
//!
//! # Memory Usage
//!
//! The function holds no state. A derivation keys HMAC once with the password and
//! keeps two hash-output blocks of 64 bytes in [`Secret`]s on the stack,
//! writing straight into the caller's buffer. Peak stack, in bytes, whatever the iteration
//! count (x86-64, release, rustc 1.97.0-nightly, the deepest frame chain of
//! `bench_pbkdf2_mem_usage`):
//!
//! | PRF | Stack |
//! |---|---|
//! | HMAC-SHA256 | 4248 |
//! | HMAC-SHA512 | 5352 |
//! | HMAC-SHA3-256 | 7848 |
//!
//! [`Secret`]: bouncycastle_utils::secret::Secret
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, PBKDF2 carries its FIPS 140-3 power-on
//! self-test (CAST), `self_test()`, and `self_test_status()`. This is a self-test, not a validated
//! module; the `bouncycastle-fips` crate documents the requirements, and `self_test()` names the
//! vector it embeds.
//!
//! * The PBKDF2s over the SHA-2 and SHA-3 hashes are gated: none derives until the self-test has
//!   passed. If it has not run, the first derivation runs it (others made meanwhile wait for that
//!   run) and goes ahead only if it passes; otherwise [`PBKDF2::derive_key_out`],
//!   [`hazmat::pbkdf2_into`] and [`hazmat::derive_key_allow_weak_out`] return
//!   `KDFError::SelfTestNotPassed` with the status, and leave the output zeroized.
//! * PBKDF2 over SHA-1 passes the same gate but is still a non-approved service, as SHA-1 is
//!   ([`crate::sha1`], "The `fips` feature"): `bouncycastle_fips::approved` does not offer it.
//! * PBKDF2 over SM3, RIPEMD-160 or a hash from another crate is not approved and has no
//!   self-test. It passes the gate of its HMAC, which for such a hash is the module-wide gate
//!   (`integrity::module_gate`): the same calls return the same error in the error state, and, in
//!   a program built with `--cfg bouncycastle_fips_integrity`, unless the software integrity test
//!   has passed.
//! * The HMAC and hash underneath have gates of their own, which a gated PBKDF2 runs after its own:
//!   it also waits for their self-tests, and a refusal by either is the same error.
//! * A failure of any self-test puts the module in the error state
//!   (`bouncycastle_core::fips::error_state()`) for the rest of the process: nothing is derived,
//!   and a derivation that is running panics in its next HMAC.
//! * An application normally enables it through `bouncycastle-fips`. It may leave the self-test
//!   to the first use of PBKDF2, or run every self-test up front with
//!   `bouncycastle_fips::power_on_self_tests()` first thing in `main`.
//!
//! ## Using PBKDF2 in approved mode
//!
//! What NIST SP 800-132 and FIPS 140-3 IG D.N ask for, for the module's Security Policy and its
//! users. **The module enforces the password's length and nothing else of it**, and cannot tell a
//! derivation that meets the rest from one that does not:
//!
//! * **Storage only.** IG D.N: "keys derived from passwords, as shown in SP 800-132, may only be
//!   used in storage applications", which is protecting data at rest, not data in transit. Its
//!   Additional Comment 2 also approves PBKDF2 for hashing the passwords of the module's own
//!   operators; the module authenticates none and does not claim that use.
//! * **SP 800-132 Section 5.4, Option 1a**, is the option claimed: "the MK (or a segment of the MK)
//!   is used directly as the DPK". What a derivation returns is the Master Key (MK), and the caller
//!   uses it as the Data Protection Key (DPK). The module has no service that derives a DPK from an
//!   MK (Option 1b) or protects a DPK under one (Options 2a and 2b).
//! * **The salt is the caller's.** Section 5.1: "All or a portion of the salt shall be generated
//!   using an approved Random Bit Generator", and that portion "shall be at least 128 bits".
//!   `bouncycastle-rng`'s Hash_DRBG is one.
//! * **The iteration count is the caller's.** Section 5.2: it "shall be selected as large as
//!   possible, as long as the time required to generate the key using the entered password is
//!   acceptable for the users", and "A minimum iteration count of 1,000 is recommended." IG D.N has
//!   the Security Policy justify the count used.
//! * **The derived key is at least 112 bits** (Section 5: "The kLen value shall be at least 112 bits
//!   in length").
//! * **The password is at least 14 bytes.** IG D.N has the Security Policy give the length of a
//!   password and "an upper bound for the probability of having this parameter guessed at random",
//!   and leaves the length to the module: "The decision on the minimum length of a password used
//!   for key derivation is the vendor's". 14 bytes is the module's own figure, the 112 bits it
//!   asks of an HMAC key; SP 800-132 gives none (Appendix A.1: "Passwords shorter than 10
//!   characters are usually considered to be weak"). With the `fips` feature
//!   [`PBKDF2::derive_key_out`] and [`hazmat::pbkdf2_into`] refuse a shorter one with
//!   `KeyMaterialError::SecurityStrength`. The length is all that is checked: the password's
//!   strength is the key's, and how hard it is to guess is the policy's to bound.
//! * **A shorter password reads, and protects nothing new.**
//!   [`hazmat::derive_key_allow_weak_out`] takes a password of any length, for decrypting or
//!   verifying what exists. It is not an approved way to derive a key that encrypts, wraps or
//!   authenticates.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - **A password is not a key.** The derived key is typed `Unknown`, with no strength,
//!   whatever the password was typed as: iterating does not add entropy, it raises
//!   the cost of each guess (RFC 8018 Section 4.2: "an iteration count of c will increase the
//!   security strength of a password by log2(c) bits against trial-based attacks"). A caller
//!   who uses the result as a cipher key vouches for the password, through
//!   `bouncycastle_core::hazmat::do_hazardous_operations`; one deriving from a real key wants
//!   HKDF or KBKDF.
//! - **The salt and the iteration count are the caller's to choose, and nothing here enforces
//!   a minimum**, nor, without the `fips` feature, one for the password. NIST SP 800-132's are
//!   under "Using PBKDF2 in approved mode" above, with the least length of a key. A new salt for
//!   each key is what stops one dictionary serving every user.
//! - **A long password gains nothing.** RFC 8018 Appendix B.1.1: a password longer than the
//!   hash's block is hashed first, so the search space for the derived key is bounded by the
//!   hash output, whatever `dkLen` is.
//! - **A derived key longer than one hash output costs the attacker no more than one block**:
//!   each block is computed independently, so a guess is checked against the first.
//! - The password's encoding is the caller's: the function takes octets.

use crate::hmac::{HMACKey, HMACParams, LARGEST_HASHER_BLOCK_LEN, hazmat as hmac_hazmat};
use crate::sha2::{SHA224, SHA256, SHA384, SHA512};
use crate::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use bouncycastle_core::errors::KDFError;
#[cfg(feature = "fips")]
use bouncycastle_core::errors::KeyMaterialError;
use bouncycastle_core::hazmat::{do_hazardous_operations, finish_token};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_utils::const_str::ConstStr;
use bouncycastle_utils::secret::Secret;
use core::marker::PhantomData;
use core::num::NonZeroU32;

#[cfg(feature = "fips")]
mod self_test;

#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

/// The largest HMAC output this module's block buffers hold: 64 bytes, HMAC-SHA512's. A hash
/// with a longer output is refused at compile time.
pub(in crate::pbkdf2) const MAX_HMAC_OUTPUT_LEN: usize = 64;

/// The shortest password an ordinary derivation takes with the `fips` feature: 112 bits, the
/// least strength the module takes an HMAC key at.
#[cfg(feature = "fips")]
const FIPS_MIN_PASSWORD_LEN: usize = 14;

/// The password rule of an ordinary derivation, PBKDF2's or scrypt's, for a password of `len`
/// bytes. It refuses nothing without the `fips` feature. It is public for a crate that keys
/// what protects from a password by another derivation and has no `fips` feature of its own to
/// ask, as `bouncycastle-pkix` does; what reads existing data does not call it.
///
/// # Errors
/// With the `fips` feature, [`KDFError::KeyMaterialError`] with
/// `KeyMaterialError::SecurityStrength` for a password under 14 bytes.
#[inline(always)]
pub fn admit_password(len: usize) -> Result<(), KDFError> {
    #[cfg(feature = "fips")]
    if len < FIPS_MIN_PASSWORD_LEN {
        return Err(KeyMaterialError::SecurityStrength(
            "with the fips feature, a key is derived from a password of at least 112 bits (14 bytes)",
        )
        .into());
    }
    #[cfg(not(feature = "fips"))]
    let _ = len;
    Ok(())
}

/// PBKDF2 over HMAC-SHA224.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA224 = PBKDF2<SHA224>;
/// PBKDF2 over HMAC-SHA256.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA256 = PBKDF2<SHA256>;
/// PBKDF2 over HMAC-SHA384.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA384 = PBKDF2<SHA384>;
/// PBKDF2 over HMAC-SHA512.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA512 = PBKDF2<SHA512>;
/// PBKDF2 over HMAC-SHA3-224.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA3_224 = PBKDF2<SHA3_224>;
/// PBKDF2 over HMAC-SHA3-256.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA3_256 = PBKDF2<SHA3_256>;
/// PBKDF2 over HMAC-SHA3-384.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA3_384 = PBKDF2<SHA3_384>;
/// PBKDF2 over HMAC-SHA3-512.
#[allow(non_camel_case_types)]
pub type PBKDF2_HMAC_SHA3_512 = PBKDF2<SHA3_512>;

/// PBKDF2 (RFC 8018 Section 5.2) with HMAC over the hash `H` as the pseudorandom function.
pub struct PBKDF2<H: HMACParams> {
    _hash: PhantomData<H>,
}

impl<H: HMACParams> Algorithm for PBKDF2<H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    /// HMAC's over the hash: the function cannot exceed what its PRF provides.
    const MAX_SECURITY_STRENGTH: SecurityStrength = H::HMAC_MAX_SECURITY_STRENGTH;
}

impl<H: HMACParams> PBKDF2<H> {
    const NAME: ConstStr<40> = ConstStr::concat(&["PBKDF2-", H::HMAC_ALG_NAME]);

    /// The most bytes one derivation produces: `(2^32 - 1) * hLen` (RFC 8018 Section 5.2 step
    /// 1), or `usize::MAX` where that does not fit.
    pub const MAX_LEN: usize = {
        let max = H::OUTPUT_LEN as u128 * 0xFFFF_FFFF;
        if max > usize::MAX as u128 { usize::MAX } else { max as usize }
    };

    /// The scratch buffers are sized for the library's hashes; a foreign `HMACParams` hash past
    /// either bound is a compile error.
    const CHECKS: () = {
        assert!(H::BLOCK_LEN <= LARGEST_HASHER_BLOCK_LEN);
        assert!(H::OUTPUT_LEN <= MAX_HMAC_OUTPUT_LEN);
        assert!(H::OUTPUT_LEN > 0);
    };

    /// The FIPS 140-3 gate of a PBKDF2. Over a hash whose HMAC is self-tested
    /// (`HMACParams::FIPS_GATED`: SHA-1, SHA-2 and SHA-3) it admits once the PBKDF2 self-test has
    /// passed, and then the HMAC's and the hash's, running each on first use, and otherwise gives
    /// the status for the caller to wrap. Over any other hash it is the HMAC's gate alone, which
    /// for such a hash is the module-wide gate of a service with no self-test of its own. The
    /// self-test's own PBKDF2 passes ungated.
    #[cfg(feature = "fips")]
    pub(crate) fn require_self_test_passed() -> Result<(), bouncycastle_core::fips::SelfTestStatus>
    {
        if H::FIPS_GATED {
            self_test::require_passed()?;
        }
        crate::hmac::require_self_tests_passed::<H>()
    }

    /// RFC 8018 Section 5.2: `dkLen = len` bytes of derived key from the password, the salt
    /// and the iteration count ("c, a positive integer" is the type's), written to the front of `dk`, which is zeroized first. Returns
    /// the number of bytes written, `len`.
    ///
    /// The output is typed `Unknown`, with no strength, whatever `password` is typed as (the
    /// module docs' Security Considerations).
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] if `len` is zero, exceeds [`PBKDF2::MAX_LEN`] ("derived key
    /// too long", step 1) or exceeds `dk`'s capacity; `dk` is left zeroized.
    /// With the `fips` feature, `KDFError::SelfTestNotPassed` with the status if PBKDF2's, HMAC's
    /// or the hash's FIPS 140-3 self-test has not passed (see "The `fips` feature" in the module
    /// docs), checked first, and, checked last, [`KDFError::KeyMaterialError`] with
    /// `KeyMaterialError::SecurityStrength` for a password under 14 bytes, which
    /// [`hazmat::derive_key_allow_weak_out`] takes; `dk` is left zeroized.
    pub fn derive_key_out(
        password: &(impl KeyMaterialTrait + ?Sized),
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
        dk: &mut (impl KeyMaterialTrait + ?Sized),
    ) -> Result<usize, KDFError> {
        Self::derive(password, salt, iterations, len, dk, false)
    }

    /// [`PBKDF2::derive_key_out`], and with `allow_weak` [`hazmat::derive_key_allow_weak_out`],
    /// which scrypt's last step is as well.
    pub(crate) fn derive(
        password: &(impl KeyMaterialTrait + ?Sized),
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
        dk: &mut (impl KeyMaterialTrait + ?Sized),
        allow_weak: bool,
    ) -> Result<usize, KDFError> {
        let () = Self::CHECKS;

        // The `_out` rule: nothing stale survives, whichever way this returns.
        dk.zeroize();

        // The FIPS 140-3 gate, before anything else is checked or derived.
        #[cfg(feature = "fips")]
        Self::require_self_test_passed().map_err(KDFError::SelfTestNotPassed)?;

        if len == 0 {
            return Err(KDFError::InvalidLength("a zero-length derivation is refused"));
        }
        // Step 1: "If dkLen > (2^32 - 1) * hLen, output "derived key too long" and stop."
        if len > Self::MAX_LEN {
            return Err(KDFError::InvalidLength("derived key too long"));
        }
        if len > dk.capacity() {
            return Err(KDFError::InvalidLength("the output buffer cannot hold dkLen bytes"));
        }
        if !allow_weak {
            admit_password(password.key_len())?;
        }

        let key = Self::prf_key(&[password])?;
        // Each block is written to `dk` as it is finished; nothing after the checks above fails.
        let filled = do_hazardous_operations(dk, |dk| {
            let out = dk.ref_to_bytes_mut()?;
            Self::fill(&key, salt, iterations, &mut out[..len]);
            Ok(())
        });
        // A key derived from a password claims nothing, whatever the password was typed as.
        let labelled = filled.and_then(|()| {
            do_hazardous_operations(dk, |dk| {
                dk.set_key_len(len)?;
                dk.set_key_type(KeyType::Unknown)?;
                dk.set_security_strength(SecurityStrength::None)
            })
        });
        if labelled.is_err() {
            dk.zeroize();
        }
        labelled?;
        Ok(len)
    }

    /// [`hazmat::pbkdf2_into`], and with `allow_weak` without its password rule, which is how
    /// scrypt, having asked the rule itself, runs its first step.
    pub(crate) fn derive_into(
        keys: &[&dyn KeyMaterialTrait],
        salt: &[u8],
        iterations: NonZeroU32,
        out: &mut [u8],
        allow_weak: bool,
    ) -> Result<usize, KDFError> {
        let () = Self::CHECKS;
        out.fill(0);
        // The FIPS 140-3 gate, as `PBKDF2::derive_key_out`'s.
        #[cfg(feature = "fips")]
        Self::require_self_test_passed().map_err(KDFError::SelfTestNotPassed)?;
        if out.is_empty() {
            return Err(KDFError::InvalidLength("a zero-length derivation is refused"));
        }
        if keys.is_empty() {
            return Err(KDFError::InvalidLength("a derivation from no keys is refused"));
        }
        if out.len() > Self::MAX_LEN {
            return Err(KDFError::InvalidLength("derived key too long"));
        }
        if !allow_weak {
            admit_password(keys.iter().fold(0usize, |n, k| n.saturating_add(k.key_len())))?;
        }
        let key = Self::prf_key(keys)?;
        Self::fill(&key, salt, iterations, out);
        Ok(out.len())
    }

    /// The PRF, HMAC, keyed with the password, the concatenation of `keys` (Appendix B.1.1).
    fn prf_key<K: KeyMaterialTrait + ?Sized>(keys: &[&K]) -> Result<HMACKey<H>, KDFError> {
        let h_len = H::OUTPUT_LEN;
        let total = keys.iter().fold(0usize, |n, k| n.saturating_add(k.key_len()));
        // [`HMACKey`] takes one `MACKey`, so the password is copied and re-typed here; RFC 2104
        // Section 3 replaces a key longer than a block by its hash, which is done over the keys
        // in order when their concatenation is that long, so the copy keys HMAC exactly as the
        // password would.
        let mut p = Secret::<[u8; LARGEST_HASHER_BLOCK_LEN]>::new();
        let p_len = if total > H::BLOCK_LEN {
            let mut hash = H::default();
            for key in keys {
                hash.do_update(key.ref_to_bytes());
            }
            hash.finish_into(&finish_token(), &mut p[..h_len])
        } else {
            let mut at = 0;
            for key in keys {
                let bytes = key.ref_to_bytes();
                p[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
            }
            at
        };
        let mut mac_key = KeyMaterial::<LARGEST_HASHER_BLOCK_LEN>::from_bytes_as_type(
            &p[..p_len],
            KeyType::MACKey,
        )?;
        // A password claims no strength, whatever it was typed as, and neither does its copy.
        mac_key.set_security_strength(SecurityStrength::None)?;
        // The pads are absorbed once, here; each PRF call costs two compressions.
        Ok(HMACKey::<H>::from_key_material_allow_weak(&mac_key)?)
    }

    /// Steps 2 to 4 of Section 5.2: `out`, all of it, with `dkLen = out.len()` octets of derived
    /// key under `key`, the PRF keyed with the password.
    fn fill(key: &HMACKey<H>, salt: &[u8], iterations: NonZeroU32, out: &mut [u8]) {
        let h_len = H::OUTPUT_LEN;
        // T_i and U_j are key material, so both blocks zeroize on drop.
        #[allow(non_snake_case)]
        let mut T = Secret::<[u8; MAX_HMAC_OUTPUT_LEN]>::new();
        #[allow(non_snake_case)]
        let mut U = Secret::<[u8; MAX_HMAC_OUTPUT_LEN]>::new();
        // Step 2: l = CEIL(dkLen / hLen) blocks, the last giving r = dkLen - (l - 1) * hLen
        // octets. Step 3: T_i = F(P, S, c, i) for i = 1 to l; l fits a u32 (step 1).
        // The callers refuse a longer `out` ("derived key too long"); the counter would stop there.
        debug_assert!(out.len().div_ceil(h_len) <= u32::MAX as usize);
        for (i, block) in (1u32..=u32::MAX).zip(out.chunks_mut(h_len)) {
            // U_1 = PRF(P, S || INT(i)), "INT (i) is a four-octet encoding of the integer i,
            // most significant octet first".
            let mut hmac = hmac_hazmat::inner_state(key);
            hmac.do_update(salt);
            hmac.do_update(&i.to_be_bytes());
            hmac_hazmat::finish_out(key, &mut hmac, &mut U[..h_len]);
            T[..h_len].copy_from_slice(&U[..h_len]);
            // U_j = PRF(P, U_{j-1}) for j = 2 to c, and F = U_1 xor U_2 xor ... xor U_c.
            for _ in 1..iterations.get() {
                let mut hmac = hmac_hazmat::inner_state(key);
                hmac.do_update(&U[..h_len]);
                hmac_hazmat::finish_out(key, &mut hmac, &mut U[..h_len]);
                for (t, u) in T[..h_len].iter_mut().zip(U[..h_len].iter()) {
                    *t ^= u;
                }
            }
            // Step 4: DK = T_1 || T_2 || ... || T_l<0..r-1>.
            block.copy_from_slice(&T[..block.len()]);
        }
    }
}

pub mod hazmat {
    //! PBKDF2 into a plain byte buffer, for a construction that uses it as a step and holds
    //! the result itself: scrypt's first step fills its working memory this way (RFC 7914
    //! Section 6). And PBKDF2 from a password of any length under the `fips` feature. See
    //! [`bouncycastle_core::hazmat`] for what the path means.
    //!
    //! # 🚨 Security Considerations 🚨
    //!
    //! The output of [`pbkdf2_into`] is key material in a buffer that carries no type, no
    //! strength and no zeroization: the caller wipes it. Use [`PBKDF2`] unless
    //! a `KeyMaterial` cannot hold what is being derived.
    //!
    //! [`derive_key_allow_weak_out`] is for reading what a short password already protects. A key
    //! that will protect something new is derived with [`PBKDF2::derive_key_out`].

    use super::{KDFError, PBKDF2};
    use crate::hmac::HMACParams;
    use bouncycastle_core::key_material::KeyMaterialTrait;
    use core::num::NonZeroU32;

    /// [`PBKDF2::derive_key_out`] over HMAC with `H`, without its `fips` rule for the password's
    /// length: the key of data that exists, to decrypt or verify it, whatever password it was
    /// made under (the module docs' "Using PBKDF2 in approved mode"). Without the `fips` feature
    /// the two are the same function.
    ///
    /// # Errors
    /// As [`PBKDF2::derive_key_out`], less the password's.
    pub fn derive_key_allow_weak_out<H: HMACParams>(
        password: &(impl KeyMaterialTrait + ?Sized),
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
        dk: &mut (impl KeyMaterialTrait + ?Sized),
    ) -> Result<usize, KDFError> {
        PBKDF2::<H>::derive(password, salt, iterations, len, dk, true)
    }

    /// RFC 8018 Section 5.2 over HMAC with `H`: `out`, all of it, with `dkLen = out.len()`
    /// octets of derived key from the password, the concatenation of `keys`, the salt and the
    /// iteration count. `out` is cleared first. Returns the number of bytes written,
    /// `out.len()`.
    ///
    /// # Errors
    /// [`KDFError::InvalidLength`] if `out` is empty or longer than `(2^32 - 1) * hLen`, or if
    /// `keys` is empty; `out` is left cleared. With the `fips` feature,
    /// `KDFError::SelfTestNotPassed` as for [`PBKDF2::derive_key_out`], checked first, and its
    /// refusal of a password under 14 bytes, checked last.
    pub fn pbkdf2_into<H: HMACParams>(
        keys: &[&dyn KeyMaterialTrait],
        salt: &[u8],
        iterations: NonZeroU32,
        out: &mut [u8],
    ) -> Result<usize, KDFError> {
        PBKDF2::<H>::derive_into(keys, salt, iterations, out, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bouncycastle_core::symmetric_key::KeyStrength;

    /// The PRF's key and the derived key claim nothing, even for a password typed as a key
    /// at its length's strength.
    #[test]
    fn a_password_and_what_is_derived_from_it_claim_nothing() {
        let password = KeyMaterial::<64>::from_bytes_as_type(&[0x70; 48], KeyType::MACKey).unwrap();
        assert_eq!(password.security_strength(), SecurityStrength::_256bit);
        let key = PBKDF2::<SHA256>::prf_key(&[&password]).unwrap();
        assert_eq!(key.security_strength(), SecurityStrength::None);

        let mut dk = KeyMaterial::<32>::new();
        let iterations = NonZeroU32::new(2).unwrap();
        PBKDF2::<SHA256>::derive_key_out(&password, b"salt", iterations, 32, &mut dk).unwrap();
        assert_eq!(dk.key_type(), KeyType::Unknown);
        assert_eq!(dk.security_strength(), SecurityStrength::None);
        assert_eq!(dk.key_len(), 32);
    }
}
