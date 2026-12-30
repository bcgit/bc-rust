//! The FIPS 140-3 cryptographic algorithm self-tests (CASTs) for Ascon, and the two statuses that
//! gate it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the Ascon ones and nothing else. FIPS 140-3 IG 10.3.A Resolution 17 asks for a CAST
//! of Ascon-AEAD128 encryption and one of decryption, and a CAST of each of Ascon-Hash256,
//! Ascon-XOF128 and Ascon-CXOF128. Note31: "If a cryptographic module implements Ascon-Hash256
//! and/or Ascon-XOF128 in addition to Ascon-CXOF128, and the "Absorbing" and "Squeezing" steps
//! are shared among these implementations, then a CAST for Ascon-CXOF128 is sufficient to meet
//! the CAST requirement for Ascon-Hash256 and/or Ascon-XOF128." The three share one `Sponge`
//! here, so one status, [`HASH_STATUS`], gates them all, and its self-test runs Ascon-CXOF128 and
//! Ascon-Hash256. [`AEAD_STATUS`] gates Ascon-AEAD128.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`HASH_KAT`], [`AEAD_KAT`]); no file is read. The hash vectors were
//! copied from, and checked against, the NIST ACVP-Server sample vectors
//! (`gen-val/json-files/<algorithm>/internalProjection.json`) at release v1.1.0.43,
//! <https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.43>. Cite the release with the ids: the
//! sample files' `tcId`s change between releases.
//!
//! * `Ascon-Hash256-SP800-232`, `tgId` 1, `tcId` 52: `msg` and `md`.
//! * `Ascon-CXOF128-SP800-232`, `tgId` 1, `tcId` 10: `msg`, `cs` and the first 32 bytes of its
//!   28897-bit `md`. The squeeze does not depend on the output length (SP 800-232 Section 5.4:
//!   "it is not necessary to know the output length L at the time that the final block is
//!   squeezed"), so those bytes are the 256-bit output; the file has no byte-aligned case that
//!   short.
//!
//! The AEAD vector is the Ascon designers' known answer for Ascon-AEAD128 (NIST SP 800-232),
//! `crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt`, `Count = 149`, of
//! <https://github.com/ascon/ascon-c> at commit `446347f21b209f3921c65ece70027c366cbe1693`:
//! `Key`, `Nonce`, `AD`, `PT`, and `CT`, which is the 4-byte ciphertext followed by the 16-byte
//! tag. The ACVP sample file has no case with byte-aligned data and the full 128-bit tag, the only
//! tag length this library offers, so it could not serve. The encryption CAST compares C and all
//! of T; the decryption CAST decrypts that C under the tag the encryption produced, which
//! Resolution 17 allows ("The initial value for C and T shall be the results of a valid
//! Ascon-AEAD128 encryption given K, N, A, and P"), and compares P.
//!
//! # How the KATs reach Ascon before Ascon is available
//!
//! The KATs drive the same `Hash`, `XOF` and AEAD worker APIs an application would, on the same
//! types, but make them with crate-private ungated constructors (`new_ungated`,
//! `with_customization_ungated`, `from_key_words_ungated`) that skip the gate and the error-state
//! check. So no Ascon object of the public API exists before its self-test has passed, and the
//! module entering the error state mid-run fails the KAT's answer rather than panicking out of
//! it. The AEAD KAT starts from the key words, past `AsconAEAD128Key::from_key_material`, whose
//! checks of the key's type and strength it does not need.
//!
//! # The statuses
//!
//! Private to this module: only [`hash_self_test`] and [`aead_self_test`] can move them to
//! `Passed`, and only by producing the known answers. A failure puts the whole module in the
//! error state through `bouncycastle_core::fips::enter_error_state`, which every self-tested
//! algorithm's gate reads, for the life of the process.
//!
//! A hash or XOF can be made or resumed only while [`HASH_STATUS`] reads `Passed`, and an
//! Ascon-AEAD128 key only while [`AEAD_STATUS`] does. The first one asked for before any run
//! starts its self-test, so each CAST still runs before the first use of its algorithm, and one
//! asked for during the first run waits for it. The hash and XOF constructors return no `Result`
//! that could carry the refusal, so there it panics ([`require_hash_passed`]); the key
//! constructor returns it ([`require_aead_passed`]). A re-run reads `Passed` while it runs (IG
//! 10.3.E Resolution 5), so the algorithms stay available through one.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Hash, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor, XOF, XOFSqueezer,
};

use crate::ascon::permutation::load_u64_le;
use crate::ascon::{Ascon_AEAD128, AsconCXOF128, AsconHash256};
use crate::{Decrypting, Encrypting};

/// The Ascon-Hash256 self-test status, gating Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128.
/// Only [`hash_self_test`] runs it.
static HASH_STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AsconHash);
/// The Ascon-AEAD128 self-test status. Only [`aead_self_test`] runs it.
static AEAD_STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AsconAEAD);

/// The hash-family known answers; see the module docs for their sources.
#[derive(Clone, Copy)]
struct HashKat {
    hash256_msg: [u8; 16],
    hash256_md: [u8; 32],
    cxof128_msg: [u8; 8],
    cxof128_cs: [u8; 2],
    cxof128_md: [u8; 32],
}

/// The known answers [`hash_self_test`] checks.
const HASH_KAT: HashKat = HashKat {
    // ACVP-Server v1.1.0.43, Ascon-Hash256-SP800-232, tgId 1, tcId 52: msg, md.
    hash256_msg: [
        0x8f, 0x54, 0x3f, 0x18, 0x68, 0x3d, 0x3b, 0x2f, //
        0xd0, 0x72, 0x2b, 0xec, 0x60, 0x9c, 0xf3, 0x2c,
    ],
    hash256_md: [
        0x4f, 0x43, 0xb1, 0x13, 0xef, 0x4f, 0xad, 0x75, //
        0x25, 0x4a, 0xf6, 0xfd, 0xb4, 0x35, 0xa5, 0x87, //
        0x46, 0x2f, 0x98, 0xa4, 0xfc, 0x70, 0xa6, 0x64, //
        0xfa, 0x35, 0xb7, 0x94, 0x63, 0x6f, 0x94, 0xce,
    ],
    // ACVP-Server v1.1.0.43, Ascon-CXOF128-SP800-232, tgId 1, tcId 10: msg, cs, and the first
    // 32 bytes of md (outLen 28897).
    cxof128_msg: [0x88, 0xea, 0xc6, 0x0e, 0x47, 0xfd, 0x19, 0xc6],
    cxof128_cs: [0x76, 0x6c],
    cxof128_md: [
        0x08, 0x19, 0x89, 0x80, 0x4e, 0xcf, 0x74, 0x18, //
        0xd6, 0x38, 0xdf, 0xbb, 0xee, 0x5e, 0xae, 0x65, //
        0xfa, 0x5d, 0x18, 0xfe, 0x39, 0x8b, 0x41, 0x97, //
        0xa9, 0x18, 0x3b, 0x21, 0x95, 0xee, 0x5d, 0xaf,
    ],
};

/// The AEAD known answer: key, nonce, associated data, plaintext, ciphertext and tag.
#[derive(Clone, Copy)]
struct AeadKat {
    key: [u8; 16],
    nonce: [u8; 16],
    ad: [u8; 16],
    pt: [u8; 4],
    ct: [u8; 4],
    tag: [u8; 16],
}

/// The known answer [`aead_self_test`] checks.
const AEAD_KAT: AeadKat = AeadKat {
    // ascon-c 446347f2, crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt, Count = 149: Key,
    // Nonce, AD, PT, and CT, whose first 4 bytes are the ciphertext and last 16 the tag.
    key: [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, //
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ],
    nonce: [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, //
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ],
    ad: [
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, //
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    ],
    pt: [0x20, 0x21, 0x22, 0x23],
    ct: [0x63, 0x73, 0xeb, 0xb2],
    tag: [
        0x64, 0xa4, 0xb3, 0x14, 0x25, 0x63, 0x06, 0xfb, //
        0x9a, 0x16, 0xaf, 0x41, 0x55, 0xc8, 0x8a, 0x20,
    ],
};

/// Runs the Ascon-Hash256 self-test, which covers Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128:
/// Ascon-CXOF128 and Ascon-Hash256 of ACVP messages against their compiled-in outputs. If it has
/// not run when the first of those objects is made or resumed, that constructor runs it, and
/// panics if it fails. It may be run again at any time; once it has passed, the functions stay
/// available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if an output differs. The module is then in the error
///   state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running this self-test waits for that run and reports its
/// result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::traits::HashOneShot;
/// use bouncycastle_symmetric::ascon::{AsconHash256, hash_self_test, hash_self_test_status};
///
/// hash_self_test().expect("the Ascon-Hash256 self-test passes");
/// assert_eq!(hash_self_test_status(), SelfTestStatus::Passed);
/// let digest = AsconHash256::hash(b"abc");
/// ```
pub fn hash_self_test() -> Result<(), SelfTestError> {
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    HASH_STATUS.run(|| hash_kat_matches(opaque(&HASH_KAT)))
}

/// Runs the Ascon-AEAD128 self-test: authenticated encryption of a known answer, checking the
/// ciphertext and the tag, then authenticated decryption of that ciphertext under the tag the
/// encryption produced, checking the plaintext. If it has not
/// run when the first `AsconAEAD128Key` is made, the key constructor runs it, and makes the key
/// only if it passes; after a failure the constructor returns
/// [`SymmetricCipherError::SelfTestNotPassed`]. Otherwise as [`hash_self_test`].
///
/// # Errors
/// As [`hash_self_test`].
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
/// use bouncycastle_symmetric::ascon::{AsconAEAD128Key, aead_self_test, aead_self_test_status};
///
/// aead_self_test().expect("the Ascon-AEAD128 self-test passes");
/// assert_eq!(aead_self_test_status(), SelfTestStatus::Passed);
///
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = AsconAEAD128Key::from_key_material(&material).expect("Ascon-AEAD128 is available");
/// ```
pub fn aead_self_test() -> Result<(), SelfTestError> {
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    AEAD_STATUS.run(|| aead_kat_matches(opaque(&AEAD_KAT)))
}

/// Where the Ascon-Hash256 self-test, which gates Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128,
/// stands. They can be made only in [`SelfTestStatus::Passed`], which a re-run of a passed
/// self-test keeps reading while it runs. [`SelfTestStatus::Failed`] once any self-tested
/// algorithm has failed.
pub fn hash_self_test_status() -> SelfTestStatus {
    HASH_STATUS.get()
}

/// Where the Ascon-AEAD128 self-test stands. As [`hash_self_test_status`], for Ascon-AEAD128 keys.
pub fn aead_self_test_status() -> SelfTestStatus {
    AEAD_STATUS.get()
}

/// The gate every new Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 sponge is made through
/// (`Sponge::from_state`). Panics unless the Ascon-Hash256 self-test has passed; see [`passed`].
///
/// # Panics
/// Unless the self-test has passed: the constructors return no `Result` that could carry it.
pub(crate) fn require_hash_passed() {
    if let Err(status) = hash_passed() {
        if let Some(help) = bouncycastle_digest::integrity::start_up_help() {
            panic!("Ascon-Hash256 cannot be used: {help}");
        }
        panic!("Ascon-Hash256 cannot be used: its FIPS 140-3 self-test is {status:?}");
    }
}

/// The same gate for a call that can return the refusal: every `from_suspended` of an
/// Ascon-Hash256, Ascon-XOF128 or Ascon-CXOF128 hash or squeezer, through
/// `Sponge::admit_resumed`.
///
/// # Errors
/// The status unless the Ascon-Hash256 self-test has passed, for the caller to wrap in
/// `SuspendableError::SelfTestNotPassed`; see [`passed`].
pub(crate) fn hash_passed() -> Result<(), SelfTestStatus> {
    passed(&HASH_STATUS, hash_self_test)
}

/// The gate in `AsconAEAD128Key::from_key_material`, every Ascon-AEAD128 key's constructor.
///
/// # Errors
/// [`SymmetricCipherError::SelfTestNotPassed`] with the status unless the Ascon-AEAD128
/// self-test has passed; see [`passed`].
pub(crate) fn require_aead_passed() -> Result<(), SymmetricCipherError> {
    passed(&AEAD_STATUS, aead_self_test).map_err(SymmetricCipherError::SelfTestNotPassed)
}

/// Admits only in `Passed`. On first use (`NotRun`) it runs the self-test itself, and while
/// another thread's first run is in progress (`Running`) it waits for that run; either way it
/// then admits or refuses on the result. `Failed`, and the module error state, refuse without
/// running anything. The KATs' objects do not come through the gates, so the run this starts
/// never re-enters them.
fn passed(
    cell: &SelfTestStatusCell,
    self_test: fn() -> Result<(), SelfTestError>,
) -> Result<(), SelfTestStatus> {
    match cell.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => bouncycastle_digest::integrity::module_gate(),
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => bouncycastle_digest::integrity::module_gate(),
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(e.status()),
        },
        SelfTestStatus::Failed => Err(SelfTestStatus::Failed),
    }
}

/// [`hash_self_test`]'s known-answer test over the given answers: `true` only if both checks
/// produce their answers. Separate from the run so that the unit tests can check that a wrong
/// answer fails without putting the test process in the error state.
fn hash_kat_matches(kat: &HashKat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    cxof128_matches(kat) && hash256_matches(kat)
}

/// IG 10.3.A Resolution 17, Ascon-CXOF128 (and so, by Note31, Ascon-XOF128 and Ascon-Hash256):
/// the first 32 bytes of Ascon-CXOF128 of `kat.cxof128_msg` under `kat.cxof128_cs`.
fn cxof128_matches(kat: &HashKat) -> bool {
    let Ok(mut xof) = AsconCXOF128::with_customization_ungated(&kat.cxof128_cs) else {
        return false;
    };
    xof.do_update(&kat.cxof128_msg);
    let mut md = [0u8; 32];
    xof.into_squeezer().do_output_final_out(&mut md) == md.len() && md == kat.cxof128_md
}

/// Ascon-Hash256 of `kat.hash256_msg`.
fn hash256_matches(kat: &HashKat) -> bool {
    let mut hash = AsconHash256::new_ungated();
    hash.do_update(&kat.hash256_msg);
    let mut md = [0u8; 32];
    hash.do_final_out(&mut md) == md.len() && md == kat.hash256_md
}

/// [`aead_self_test`]'s known-answer test over the given answer, as [`hash_kat_matches`].
fn aead_kat_matches(kat: &AeadKat) -> bool {
    // The decryption check takes the tag the encryption produced, so a failed encryption fails
    // both.
    match aead_encrypt(kat) {
        Some(tag) => aead_decrypt_matches(kat, &tag),
        None => false,
    }
}

/// IG 10.3.A Resolution 17, Ascon-AEAD128 encryption: `Some` of the tag if the ciphertext is
/// `kat.ct` and the tag is `kat.tag`, else `None`.
fn aead_encrypt(kat: &AeadKat) -> Option<[u8; 16]> {
    let key = [load_u64_le(&kat.key, 0), load_u64_le(&kat.key, 8)];
    let mut enc = Ascon_AEAD128::<Encrypting>::from_key_words_ungated(&key, &kat.nonce);
    let mut ct = [0u8; 4];
    let mut tail = [0u8; 16];
    if enc.do_update_aad(&kat.ad).is_err() || enc.do_encrypt_out(&kat.pt, &mut ct) != Ok(ct.len()) {
        return None;
    }
    // Ascon-AEAD128 holds nothing back, so the detached final writes no ciphertext.
    let Ok((0, tag)) = enc.do_encrypt_final_detached_out(&mut tail) else {
        return None;
    };
    (ct == kat.ct && tag == kat.tag).then_some(tag)
}

/// IG 10.3.A Resolution 17, Ascon-AEAD128 decryption: `kat.ct` under `tag`, the tag the
/// encryption produced, is accepted and decrypts to `kat.pt`.
fn aead_decrypt_matches(kat: &AeadKat, tag: &[u8; 16]) -> bool {
    let key = [load_u64_le(&kat.key, 0), load_u64_le(&kat.key, 8)];
    let mut dec = Ascon_AEAD128::<Decrypting>::from_key_words_ungated(&key, &kat.nonce);
    // The decryptor holds back up to a tag's worth of input; the detached final releases it.
    let mut released = [0u8; 4];
    let mut held = [0u8; 16];
    dec.do_update_aad(&kat.ad).is_ok()
        && dec.do_decrypt_out(&kat.ct, &mut released) == Ok(0)
        && dec.do_decrypt_final_detached_out(tag, &mut held) == Ok(kat.pt.len())
        && held[..kat.pt.len()] == kat.pt
}

// None of these tests touches the statuses or the module error state, which are process-global
// and shared with every other unit test of the crate: they check the answers through the checks.
// The statuses, the gates and the error state are tested by the `ascon_fips_*` integration
// tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answers_pass() {
        assert!(cxof128_matches(&HASH_KAT));
        assert!(hash256_matches(&HASH_KAT));
        assert!(hash_kat_matches(&HASH_KAT));
        assert!(aead_encrypt(&AEAD_KAT).is_some());
        assert!(aead_kat_matches(&AEAD_KAT));
    }

    // Each check rejects a flipped bit in every byte of every value it compares or consumes, so no
    // byte of a vector is dead weight, and the KAT as a whole fails whichever check fails.
    #[test]
    fn every_changed_hash_byte_fails_its_check_and_the_kat() {
        type Field = fn(&mut HashKat) -> &mut [u8];
        let fields: [(&str, Field); 5] = [
            ("hash256_msg", |k| &mut k.hash256_msg),
            ("hash256_md", |k| &mut k.hash256_md),
            ("cxof128_msg", |k| &mut k.cxof128_msg),
            ("cxof128_cs", |k| &mut k.cxof128_cs),
            ("cxof128_md", |k| &mut k.cxof128_md),
        ];
        for (name, field) in fields {
            for i in 0..field(&mut HASH_KAT.clone()).len() {
                let mut bad = HASH_KAT;
                field(&mut bad)[i] ^= 1;
                let cxof = name.starts_with("cxof");
                assert_eq!(
                    [cxof128_matches(&bad), hash256_matches(&bad)],
                    [!cxof, cxof],
                    "{name}[{i}]"
                );
                assert!(!hash_kat_matches(&bad), "{name}[{i}]");
            }
        }
    }

    // The same for the AEAD vector. Every value but the plaintext is consumed or compared by the
    // encryption, which then fails both checks; the plaintext is consumed by the encryption and
    // compared by the decryption.
    #[test]
    fn every_changed_aead_byte_fails_the_kat() {
        type Field = fn(&mut AeadKat) -> &mut [u8];
        let fields: [(&str, Field); 6] = [
            ("key", |k| &mut k.key),
            ("nonce", |k| &mut k.nonce),
            ("ad", |k| &mut k.ad),
            ("pt", |k| &mut k.pt),
            ("ct", |k| &mut k.ct),
            ("tag", |k| &mut k.tag),
        ];
        for (name, field) in fields {
            for i in 0..field(&mut AEAD_KAT.clone()).len() {
                let mut bad = AEAD_KAT;
                field(&mut bad)[i] ^= 1;
                assert!(aead_encrypt(&bad).is_none(), "{name}[{i}]");
                assert!(!aead_kat_matches(&bad), "{name}[{i}]");
            }
        }
    }

    // The decryption check on its own, given the right tag: it rejects any other tag bit, ciphertext
    // byte or expected plaintext byte, so it is not carried by the encryption check.
    #[test]
    fn the_decryption_check_rejects_a_changed_input() {
        let tag = aead_encrypt(&AEAD_KAT).expect("the encryption check passes");
        assert!(aead_decrypt_matches(&AEAD_KAT, &tag));
        for i in 0..tag.len() {
            let mut bad_tag = tag;
            bad_tag[i] ^= 0x80;
            assert!(!aead_decrypt_matches(&AEAD_KAT, &bad_tag), "tag[{i}]");
        }
        type Field = fn(&mut AeadKat) -> &mut [u8];
        let fields: [(&str, Field); 5] = [
            ("key", |k| &mut k.key),
            ("nonce", |k| &mut k.nonce),
            ("ad", |k| &mut k.ad),
            ("pt", |k| &mut k.pt),
            ("ct", |k| &mut k.ct),
        ];
        for (name, field) in fields {
            for i in 0..field(&mut AEAD_KAT.clone()).len() {
                let mut bad = AEAD_KAT;
                field(&mut bad)[i] ^= 1;
                assert!(!aead_decrypt_matches(&bad, &tag), "{name}[{i}]");
            }
        }
    }
}
