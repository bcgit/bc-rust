//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for AES, and the status that gates
//! every AES key on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the AES ones and nothing else. Three known-answer tests, in this order:
//!
//! * AES-GCM-128 authenticated encryption and authenticated decryption (FIPS 140-3 IG 10.3.A
//!   Resolution 1.a, 1.b and 1.d(i), and the forward cipher of 1.c);
//! * AES-CBC-128 decryption (the inverse cipher of 1.c, which GCM never uses).
//!
//! AES-128 is the smallest AES key length (§7.10.3.2 [10.29]).
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`]); no file is read. Each was copied from, and checked against,
//! its NIST source:
//!
//! * GCM: CAVP *GCM Test Vectors* (`gcmtestvectors.zip`, from
//!   <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes>),
//!   file `gcmEncryptExtIV128.rsp`, group `[Keylen = 128] [IVlen = 96] [PTlen = 128]
//!   [AADlen = 128] [Taglen = 128]`, `Count = 0`: Key, IV, PT, AAD, CT and Tag. Encryption
//!   checks CT and Tag; decryption of the same CT and Tag checks PT.
//! * CBC: NIST SP 800-38A (December 2001), Appendix F.2.2 "CBC-AES128.Decrypt": Key, IV, the four
//!   Ciphertext blocks and the four Plaintext blocks.
//!
//! # How the KAT reaches AES before AES is available
//!
//! The KAT drives the same key API an application would (`FromKeyMaterial`, the `_nonce` and
//! `_out` one-shots), the same mode code ([`GCM`], [`CBC`]) and the same AES rounds, but over
//! [`KatAES128`], a private permutation that forwards to [`AES128Internal`] without the gate in its
//! `KeyExpansion` impl or the error-state check in its block calls. So no key of the public types
//! exists before the self-test has passed, and the module entering the error state mid-run fails
//! the KAT's answer rather than panicking out of it.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answers. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads, so
//! that one algorithm's failure stops all of them at once, for the life of the process.
//!
//! AES keys can be created only while the status reads `Passed` ([`require_passed`]). The first
//! key asked for before any run starts the self-test itself, so the CAST still runs before the
//! first use of AES, and a key asked for during the first run waits for it; either key is made
//! only if the run passes. After a failure no key is made. A re-run reads `Passed` while it runs
//! (IG 10.3.E Resolution 5 lets a repeated CAST run in the background), so keys stay available
//! through one.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm,
};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, Mode};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, BlockDecryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::Algorithm;

use crate::BlockCipherKey;
use crate::aes::bitslice::Block;
use crate::aes::hazmat::AES128Internal;
use crate::modes::{Blocks, CBC, GCM, ModeNames};

/// The AES self-test status. Only [`self_test`] runs it, so only the AES KAT can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);

/// One set of the AES known-answer values; see the module docs for their sources.
#[derive(Clone, Copy)]
struct Kat {
    gcm_key: [u8; 16],
    gcm_iv: [u8; 12],
    gcm_pt: [u8; 16],
    gcm_aad: [u8; 16],
    gcm_ct: [u8; 16],
    gcm_tag: [u8; 16],
    cbc_key: [u8; 16],
    cbc_iv: [u8; 16],
    cbc_ct: [u8; 64],
    cbc_pt: [u8; 64],
}

/// The known answers [`self_test`] checks.
const KAT: Kat = Kat {
    // CAVP gcmEncryptExtIV128.rsp, [Keylen = 128] [IVlen = 96] [PTlen = 128] [AADlen = 128]
    // [Taglen = 128], Count = 0: Key, IV, PT, AAD, CT, Tag.
    gcm_key: [
        0xc9, 0x39, 0xcc, 0x13, 0x39, 0x7c, 0x1d, 0x37, //
        0xde, 0x6a, 0xe0, 0xe1, 0xcb, 0x7c, 0x42, 0x3c,
    ],
    gcm_iv: [
        0xb3, 0xd8, 0xcc, 0x01, 0x7c, 0xbb, 0x89, 0xb3, //
        0x9e, 0x0f, 0x67, 0xe2,
    ],
    gcm_pt: [
        0xc3, 0xb3, 0xc4, 0x1f, 0x11, 0x3a, 0x31, 0xb7, //
        0x3d, 0x9a, 0x5c, 0xd4, 0x32, 0x10, 0x30, 0x69,
    ],
    gcm_aad: [
        0x24, 0x82, 0x56, 0x02, 0xbd, 0x12, 0xa9, 0x84, //
        0xe0, 0x09, 0x2d, 0x3e, 0x44, 0x8e, 0xda, 0x5f,
    ],
    gcm_ct: [
        0x93, 0xfe, 0x7d, 0x9e, 0x9b, 0xfd, 0x10, 0x34, //
        0x8a, 0x56, 0x06, 0xe5, 0xca, 0xfa, 0x73, 0x54,
    ],
    gcm_tag: [
        0x00, 0x32, 0xa1, 0xdc, 0x85, 0xf1, 0xc9, 0x78, //
        0x69, 0x25, 0xa2, 0xe7, 0x1d, 0x82, 0x72, 0xdd,
    ],
    // SP 800-38A Appendix F.2.2, CBC-AES128.Decrypt: Key, IV, Ciphertext blocks 1-4,
    // Plaintext blocks 1-4.
    cbc_key: [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, //
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    ],
    cbc_iv: [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, //
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ],
    cbc_ct: [
        0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, //
        0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d, //
        0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, //
        0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2, //
        0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, //
        0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16, //
        0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09, //
        0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
    ],
    cbc_pt: [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, //
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, //
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, //
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, //
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, //
        0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, //
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, //
        0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    ],
};

/// The answers [`self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="aes"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the GCM tag is
/// wrong, so that the self-test fails as it would on a fault in the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "aes"))]
const SELF_TEST_KAT: Kat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "aes")]
const SELF_TEST_KAT: Kat = {
    let mut kat = KAT;
    kat.gcm_tag[0] ^= 0x01;
    kat
};

/// Runs the AES self-test: AES-GCM-128 encryption and decryption and AES-CBC-128 decryption
/// against compiled-in known answers (sources in the module docs of `aes::self_test`, which
/// cite CAVP `gcmEncryptExtIV128.rsp` Count 0 and SP 800-38A F.2.2). If it has not run when the
/// first AES key is made, the key constructor runs it, and makes the key only if it passes; after
/// a failure every AES key constructor returns [`SymmetricCipherError::SelfTestNotPassed`]. It
/// may be run again at any time; once it has passed, keys stay available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if any answer differs. The module is then in the
///   error state, and AES in [`SelfTestStatus::Failed`], until the program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the AES self-test waits for that run and
/// reports its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial128, KeyType};
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
/// use bouncycastle_symmetric::aes::{AES128Key, self_test, self_test_status};
/// use bouncycastle_symmetric::modes::GCM;
///
/// self_test().expect("the AES self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = AES128Key::<GCM>::from_key_material(&material).expect("AES is available");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(&SELF_TEST_KAT))
}

/// Where the AES self-test stands. AES keys can be created only in [`SelfTestStatus::Passed`],
/// which a re-run of a passed self-test keeps reading while it runs. [`SelfTestStatus::Failed`]
/// once any self-tested algorithm has failed, not only AES.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every AES key constructor passes through (the `KeyExpansion` impls in
/// `hazmat::ecb`, and `AES128Internal::new_from_raw_key`). It admits a key only in `Passed`. On first use (`NotRun`) it runs the AES
/// self-test itself, and while another thread's first run is in progress (`Running`) it waits for
/// that run; either way it then admits or refuses on the result. `Failed`, and the module error
/// state, refuse without running anything.
///
/// The KAT builds its keys over [`KatAES128`], which does not come through here, so the run this
/// starts never re-enters the gate.
pub(crate) fn require_passed() -> Result<(), SymmetricCipherError> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => bouncycastle_digest::integrity::module_gate()
            .map_err(SymmetricCipherError::SelfTestNotPassed),
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => bouncycastle_digest::integrity::module_gate()
                .map_err(SymmetricCipherError::SelfTestNotPassed),
            // `Failed`: the run failed, or the module entered the error state meanwhile.
            Err(_) => Err(SymmetricCipherError::SelfTestNotPassed(STATUS.get())),
        },
        SelfTestStatus::Failed => {
            Err(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
        }
    }
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    gcm_encrypt_matches(kat) && gcm_decrypt_matches(kat) && cbc_decrypt_matches(kat)
}

/// AES-128 for the KAT's keys only: [`AES128Internal`] without the gate in its `KeyExpansion`
/// impl and without the error-state check in its `BlockPermutation` impl, so that the self-test
/// can build keys before AES is available. Each method forwards to the same AES-128 code every
/// `AES128Key` runs.
#[derive(Clone)]
struct KatAES128(AES128Internal);

impl Algorithm for KatAES128 {
    const ALG_NAME: &'static str = AES128Internal::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = AES128Internal::MAX_SECURITY_STRENGTH;
}

impl ModeNames for KatAES128 {
    const CBC_ALG_NAME: &'static str = AES128Internal::CBC_ALG_NAME;
    const CCM_ALG_NAME: &'static str = AES128Internal::CCM_ALG_NAME;
    const CFB_ALG_NAME: &'static str = AES128Internal::CFB_ALG_NAME;
    const CFB8_ALG_NAME: &'static str = AES128Internal::CFB8_ALG_NAME;
    const CMAC_ALG_NAME: &'static str = AES128Internal::CMAC_ALG_NAME;
    const CTR_ALG_NAME: &'static str = AES128Internal::CTR_ALG_NAME;
    const ECB_ALG_NAME: &'static str = AES128Internal::ECB_ALG_NAME;
    const GCM_ALG_NAME: &'static str = AES128Internal::GCM_ALG_NAME;
    const GMAC_ALG_NAME: &'static str = AES128Internal::GMAC_ALG_NAME;
    const OFB_ALG_NAME: &'static str = AES128Internal::OFB_ALG_NAME;
}

impl KeyExpansion<16> for KatAES128 {
    fn new(key: &KeyMaterial<16>) -> Result<Self, SymmetricCipherError> {
        // The inherent constructor: the key checks and expansion, without `require_passed`.
        AES128Internal::new(key).map(Self)
    }
}

// The inherent block methods, which the gated `BlockPermutation` impl of `AES128Internal` wraps.
impl BlockPermutation<16> for KatAES128 {
    fn encrypt_block(&self, block: &mut Block) {
        self.0.encrypt_block(block)
    }
    fn decrypt_block(&self, block: &mut Block) {
        self.0.decrypt_block(block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        self.0.encrypt_2blocks(blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [Block; 2]) {
        self.0.decrypt_2blocks(blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [Block; 4]) {
        self.0.encrypt_4blocks(blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [Block; 4]) {
        self.0.decrypt_4blocks(blocks)
    }
    /// Nothing: the self-test's own permutation must run whatever the state of the module, and
    /// the provided body is the error-state check.
    fn assert_operational(&self) {}
}

/// A KAT key for the mode `M` from 16 bytes of the KAT, through the same `FromKeyMaterial`
/// checks as an `AES128Key<M>`; `None` if it is refused, which fails the KAT.
fn key<M: Mode<KatAES128>>(bytes: &[u8; 16]) -> Option<BlockCipherKey<KatAES128, M>> {
    let material =
        KeyMaterial::<16>::from_bytes_as_type(bytes, KeyType::SymmetricCipherKey).ok()?;
    BlockCipherKey::<KatAES128, M>::from_key_material(&material).ok()
}

/// IG 10.3.A 1.a: authenticated encryption, which gives both the ciphertext and the tag.
fn gcm_encrypt_matches(kat: &Kat) -> bool {
    let Some(key) = key::<GCM>(&kat.gcm_key) else { return false };
    let mut ct = [0u8; 16];
    match key.encrypt_detached_nonce_out(&kat.gcm_iv, &kat.gcm_aad, &kat.gcm_pt, &mut ct) {
        Ok((written, tag)) => written == ct.len() && ct == kat.gcm_ct && tag == kat.gcm_tag,
        Err(_) => false,
    }
}

/// IG 10.3.A 1.b: authenticated decryption of the same vector, the tag accepted and the
/// plaintext recovered.
fn gcm_decrypt_matches(kat: &Kat) -> bool {
    let Some(key) = key::<GCM>(&kat.gcm_key) else { return false };
    let mut pt = [0u8; 16];
    match key.decrypt_detached_out(&kat.gcm_iv, &kat.gcm_aad, &kat.gcm_ct, &kat.gcm_tag, &mut pt) {
        Ok(written) => written == pt.len() && pt == kat.gcm_pt,
        Err(_) => false,
    }
}

/// IG 10.3.A 1.c: the inverse cipher, which GCM never uses.
fn cbc_decrypt_matches(kat: &Kat) -> bool {
    let Some(key) = key::<CBC<Blocks>>(&kat.cbc_key) else { return false };
    let mut data = kat.cbc_ct;
    match key.decrypt_inplace(&kat.cbc_iv, &mut data) {
        Ok(written) => written == data.len() && data == kat.cbc_pt,
        Err(_) => false,
    }
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate: they check the answers through `kat_matches` and
// the checks it makes. The status, the gate and the error state are tested by the `aes_fips_*`
// integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answers_pass() {
        assert!(gcm_encrypt_matches(&KAT));
        assert!(gcm_decrypt_matches(&KAT));
        assert!(cbc_decrypt_matches(&KAT));
        assert!(kat_matches(&KAT));
    }

    // Each check rejects a flipped bit in every byte of every value it compares or consumes, so no
    // byte of a vector is dead weight, and the KAT as a whole fails whichever check fails.
    #[test]
    fn every_changed_byte_fails_its_checks_and_the_kat() {
        type Field = fn(&mut Kat) -> &mut [u8];
        let fields: [(&str, Field); 10] = [
            ("gcm_key", |k| &mut k.gcm_key),
            ("gcm_iv", |k| &mut k.gcm_iv),
            ("gcm_pt", |k| &mut k.gcm_pt),
            ("gcm_aad", |k| &mut k.gcm_aad),
            ("gcm_ct", |k| &mut k.gcm_ct),
            ("gcm_tag", |k| &mut k.gcm_tag),
            ("cbc_key", |k| &mut k.cbc_key),
            ("cbc_iv", |k| &mut k.cbc_iv),
            ("cbc_ct", |k| &mut k.cbc_ct),
            ("cbc_pt", |k| &mut k.cbc_pt),
        ];
        for (name, field) in fields {
            for i in 0..field(&mut KAT.clone()).len() {
                let mut bad = KAT;
                field(&mut bad)[i] ^= 1;
                let results = [
                    gcm_encrypt_matches(&bad),
                    gcm_decrypt_matches(&bad),
                    cbc_decrypt_matches(&bad),
                ];
                // Every GCM value is consumed or compared by both GCM checks.
                let expected = if name.starts_with("gcm") {
                    [false, false, true]
                } else {
                    [true, true, false]
                };
                assert_eq!(results, expected, "{name}[{i}]");
                assert!(!kat_matches(&bad), "{name}[{i}]");
            }
        }
    }
}
