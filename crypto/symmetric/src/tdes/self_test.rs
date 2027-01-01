//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for three-key Triple-DES, and the
//! status that gates every three-key TDEA key on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the Triple-DES row and nothing else:
//!
//! * TDEA-CBC encryption of NIST CAVP `TCBCMMT3.rsp` (CAVS 18.0, TDES Multi-block Message Test
//!   for CBC, from `tdesmmt.zip`), `[ENCRYPT]`, `COUNT = 1` (FIPS 140-3 IG 10.3.A Resolution
//!   1.a);
//! * TDEA-CBC decryption of the same file, `[DECRYPT]`, `COUNT = 1` (Resolution 1.b, and the
//!   decryption-only CAST of Note1);
//! * TDEA-CMAC generation of NIST ACVP `CMAC-TDES` vector set `vsId = 4014545` (keying option 1,
//!   three-key), `tgId = 6` (`gen`, `msgLen = 288`, `macLen = 64`), `tcId = 41` (Resolution
//!   1.d(i): "A CAST for Triple-DES CMAC is required if this mode is implemented");
//! * TDEA-CMAC verification of the same vector set, `tgId = 15` (`ver`, `msgLen = 288`,
//!   `macLen = 64`), `tcId = 173` (`testPassed = true`): the tag is accepted, and the same tag
//!   with its last bit flipped is rejected (verification is the legacy use of IG C.M).
//!
//! Each CBC case is two blocks of three-key TDEA (`Key1`, `Key2`, `Key3` distinct), so the CBC
//! chaining is exercised as well as the TDEA forward and inverse operations. Each CMAC message is
//! 36 bytes, so its last block is partial and CMAC's padded-block subkey `K2` is exercised along
//! with the subkey derivation. The vectors are compiled in as constants ([`KAT`]); no vector file
//! is read. They were copied from, and checked against, the copies in the `bc-test-data`
//! repository -- `crypto/aes_tdes_vectors/TDES/TCBCMMT3.rsp` and
//! `crypto/aes_tdes_vectors/CMAC/CMAC-TDES.4014545.{req,rsp}.json` -- which the suites in
//! `tests/tdes/tdes_cavp_mmt_tests.rs` and `tests/tdes/tdes_cmac_bc-test-data.rs` also run.
//!
//! The KAT drives the same key API an application would (`FromKeyMaterial`, `encrypt_iv_out`,
//! `decrypt_out`, `mac`, `verify`), the same CBC and CMAC mode code and the same TDEA rounds, but
//! over [`KatTDES`], a private permutation that forwards to [`TDESInternal`] without the gates. So
//! no key of the public types exists before the self-test has passed, and the module entering the
//! error state during a run fails the KAT's answer rather than panicking out of it.
//!
//! # Scope: three-key TDEA only
//!
//! The CAST and the gate cover three-key TDEA ([`TDESInternal`], so every
//! [`TDES3Key`](crate::tdes::TDES3Key) and every `BlockCipherKey<TDESInternal, _>`, CMAC and TKW
//! included). Two-key TDEA ([`TDES2Internal`](crate::tdes::hazmat::TDES2Internal) and
//! [`TDES2Key`](crate::tdes::TDES2Key)) is **outside** both, and this self-test says nothing
//! about it. Two-key TDEA is disallowed for encryption and legacy-use only for decryption (SP
//! 800-131A Rev 2 Table 1), which this library already enforces by making it decrypt-only; it is
//! not an approved service and has no self-test. It is a service of the module all the same, so
//! it is behind the module-wide gate (`bouncycastle_digest::integrity::module_gate`): a two-key
//! key is made before this self-test has run and without running it, but not in the error state,
//! where one that already exists panics at its next block.
//!
//! # The status
//!
//! [`STATUS`] is private to this crate: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answers. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads, so
//! that one algorithm's failure stops all of them at once. The error state is permanent for the
//! life of the process.
//!
//! Three-key TDEA keys can be created only while the status reads `Passed` ([`require_passed`]).
//! The first key asked for before any run starts the self-test itself, so the CAST still runs
//! before the first use of three-key TDEA, and a key asked for during the first run waits for it;
//! either key is made only if the run passes. After a failure no key is made. A re-run reads
//! `Passed` while it runs (IG 10.3.E Resolution 5 lets a repeated CAST run in the background), so
//! keys stay available through one.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, SymmetricIVEncryptionKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, MACGenerationKey, MACVerificationKey, SymmetricDecryptionKey,
};
use bouncycastle_core::traits::Algorithm;

use crate::BlockCipherKey;
use crate::modes::{CBC, CMAC, ModeNames};
use crate::padding::NoPadding;
use crate::tdes::hazmat::TDESInternal;
use crate::tdes::{BLOCK_LEN, KEY_LEN};

/// The Triple-DES self-test status. Only [`self_test`] runs it, so only the TDES KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::TDES);

/// The length of each known-answer message: two TDEA blocks.
const MSG_LEN: usize = 2 * BLOCK_LEN;

/// One CBC known-answer case: `KEY1 || KEY2 || KEY3`, `IV`, `PLAINTEXT`, `CIPHERTEXT`.
#[derive(Clone, Copy)]
struct CbcCase {
    key: [u8; KEY_LEN],
    iv: [u8; BLOCK_LEN],
    pt: [u8; MSG_LEN],
    ct: [u8; MSG_LEN],
}

/// The length of each CMAC known-answer message: 288 bits, four and a half TDEA blocks.
const CMAC_MSG_LEN: usize = 36;

/// One CMAC known-answer case: `key` (`key1 || key2 || key3`), `message`, `mac`.
#[derive(Clone, Copy)]
struct CmacCase {
    key: [u8; KEY_LEN],
    msg: [u8; CMAC_MSG_LEN],
    tag: [u8; BLOCK_LEN],
}

/// The Triple-DES known answers; see the module docs for their source.
#[derive(Clone, Copy)]
struct Kat {
    encrypt: CbcCase,
    decrypt: CbcCase,
    cmac_generate: CmacCase,
    cmac_verify: CmacCase,
}

/// The known answers [`self_test`] checks.
const KAT: Kat = Kat {
    // NIST CAVP TCBCMMT3.rsp (CAVS 18.0), [ENCRYPT], COUNT = 1.
    encrypt: CbcCase {
        key: [
            0x6d, 0x0d, 0x67, 0xda, 0x68, 0xab, 0x16, 0x6d, // KEY1
            0x1f, 0x43, 0xc7, 0x20, 0x4c, 0x4c, 0x2a, 0xa4, // KEY2
            0xc8, 0x1a, 0x52, 0x85, 0x15, 0xf1, 0xdf, 0xf2, // KEY3
        ],
        iv: [0x68, 0xe6, 0x3a, 0x07, 0xb2, 0x2e, 0x33, 0xeb],
        pt: [
            0x43, 0x46, 0xc4, 0xe8, 0x13, 0x80, 0x62, 0x6f, //
            0xa0, 0xb2, 0x77, 0x6d, 0x30, 0xa4, 0xfc, 0x05,
        ],
        ct: [
            0x52, 0x74, 0xbe, 0x18, 0x3f, 0x5d, 0xfb, 0x6b, //
            0x01, 0x8f, 0x22, 0xb3, 0x22, 0xf0, 0x39, 0x2d,
        ],
    },
    // NIST CAVP TCBCMMT3.rsp (CAVS 18.0), [DECRYPT], COUNT = 1.
    decrypt: CbcCase {
        key: [
            0x10, 0x8a, 0xc8, 0xf7, 0xdc, 0x51, 0x32, 0xbf, // KEY1
            0xa2, 0x6e, 0x62, 0x2c, 0xc7, 0x3e, 0x79, 0x8a, // KEY2
            0x2f, 0xa8, 0x97, 0x5b, 0x58, 0xbc, 0xe9, 0x10, // KEY3
        ],
        iv: [0x7e, 0x23, 0xc6, 0x5a, 0x97, 0xaa, 0x01, 0x7a],
        pt: [
            0xf1, 0xa9, 0xad, 0x10, 0xef, 0xfe, 0xad, 0x21, //
            0xff, 0xf6, 0x65, 0x28, 0x51, 0xef, 0xe7, 0x97,
        ],
        ct: [
            0xfc, 0x54, 0xd2, 0x74, 0x30, 0x4a, 0x81, 0xfc, //
            0x16, 0x54, 0x69, 0x6c, 0x87, 0xfa, 0xc6, 0xa5,
        ],
    },
    // NIST ACVP CMAC-TDES vsId = 4014545, tgId = 6 (gen, msgLen = 288, macLen = 64), tcId = 41.
    cmac_generate: CmacCase {
        key: [
            0xf7, 0x9b, 0x54, 0x94, 0x9d, 0x92, 0x1a, 0x8f, // key1
            0x86, 0x86, 0x80, 0x34, 0xc1, 0x3e, 0x2c, 0xda, // key2
            0xda, 0xbc, 0x76, 0xad, 0x70, 0x4a, 0x0d, 0x7c, // key3
        ],
        msg: [
            0x69, 0xa2, 0xb6, 0x5e, 0x17, 0xfa, 0x7a, 0xa3, //
            0xd5, 0x5f, 0x73, 0x42, 0x0a, 0xe4, 0xf6, 0x67, //
            0x32, 0xfe, 0x57, 0x7a, 0x11, 0x5f, 0x93, 0x00, //
            0x62, 0xbd, 0x24, 0x87, 0xdc, 0x5c, 0x03, 0xa5, //
            0xcc, 0x17, 0x2b, 0xfb,
        ],
        tag: [0xa5, 0xa0, 0x3d, 0x71, 0x8f, 0xfd, 0xda, 0x43],
    },
    // NIST ACVP CMAC-TDES vsId = 4014545, tgId = 15 (ver, msgLen = 288, macLen = 64), tcId = 173,
    // testPassed = true.
    cmac_verify: CmacCase {
        key: [
            0xb3, 0x92, 0x2a, 0x3d, 0x89, 0x68, 0x6e, 0x6b, // key1
            0x89, 0x58, 0x32, 0x1f, 0xf1, 0xbc, 0x7f, 0x29, // key2
            0x68, 0x83, 0x85, 0x91, 0xcb, 0xf2, 0xab, 0xda, // key3
        ],
        msg: [
            0x27, 0x94, 0x00, 0xeb, 0xe5, 0xa1, 0x63, 0xee, //
            0xda, 0x90, 0xa5, 0x07, 0x50, 0x74, 0x37, 0x2c, //
            0x60, 0x71, 0xce, 0x4d, 0x9a, 0x17, 0x70, 0xe5, //
            0xed, 0xf4, 0x62, 0xe2, 0xd3, 0xa8, 0x67, 0x7c, //
            0x9b, 0x1c, 0x15, 0xf5,
        ],
        tag: [0x39, 0x75, 0x96, 0xd4, 0x54, 0xee, 0x27, 0x0b],
    },
};

/// Runs the Triple-DES self-test against compiled-in known answers.
///
/// It covers three-key TDEA-CBC encryption and decryption, and three-key TDEA-CMAC generation
/// and verification. If it has not run when the first three-key TDEA key is made, the key
/// constructor runs it, and makes the key only if it passes; after a failure every three-key TDEA
/// key constructor returns [`SymmetricCipherError::SelfTestNotPassed`]. It may be run again at any
/// time; once it has passed, keys stay available while it runs again. Two-key TDEA is not
/// covered; see the [module docs](crate::tdes#fips-140-3-self-test).
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests. A failure of any of them puts all of them in the error state.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if any answer differs. The module is then in the
///   error state, and Triple-DES in [`SelfTestStatus::Failed`], until the program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state.
///
/// A call made while another thread is running the Triple-DES self-test waits for that run and
/// reports its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_symmetric::tdes::{self_test, self_test_status, TDES3Key};
/// use bouncycastle_symmetric::modes::CBC;
/// use bouncycastle_symmetric::padding::PKCS7;
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::FromKeyMaterial;
///
/// self_test().expect("the Triple-DES self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let bytes: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
/// let material = KeyMaterial::<24>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
///     .expect("a 24-byte symmetric cipher key");
/// let key = TDES3Key::<CBC<PKCS7>>::from_key_material(&material).expect("TDES is available");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&KAT)))
}

/// Where the Triple-DES self-test stands. Three-key TDEA keys can be created only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only Triple-DES.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every three-key TDEA key constructor passes through (`TDESInternal`'s
/// `KeyExpansion::new`). It admits a key only in `Passed`. On first use (`NotRun`) it runs the
/// Triple-DES self-test itself, and while another thread's first run is in progress (`Running`) it
/// waits for that run; either way it then admits or refuses on the result. `Failed`, and the
/// module error state, refuse without running anything.
///
/// The KAT builds its keys over [`KatTDES`], which does not come through here, so the run this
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
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(SymmetricCipherError::SelfTestNotPassed(e.status())),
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
    // The four checks in the order of the module docs; `&&` stops at the first failure, which is
    // all the result reports.
    cbc_encrypt_matches(&kat.encrypt)
        && cbc_decrypt_matches(&kat.decrypt)
        && cmac_generate_matches(&kat.cmac_generate)
        && cmac_verify_matches(&kat.cmac_verify)
}

/// The KAT's key type: [`KatTDES`] under CBC with no padding, as `TDES3Key<CBC<NoPadding>>` is
/// over [`TDESInternal`].
type KatKey = BlockCipherKey<KatTDES, CBC<NoPadding>>;

/// The case's key, built without the gate. `None` if the material or the key is refused, which
/// for the constant keys above only an implementation fault can cause.
fn kat_key(case: &CbcCase) -> Option<KatKey> {
    let material =
        KeyMaterial::<KEY_LEN>::from_bytes_as_type(&case.key, KeyType::SymmetricCipherKey).ok()?;
    KatKey::from_key_material(&material).ok()
}

/// Whether TDEA-CBC encryption of the case's plaintext gives its ciphertext.
fn cbc_encrypt_matches(case: &CbcCase) -> bool {
    let Some(key) = kat_key(case) else { return false };
    let mut out = [0u8; MSG_LEN];
    matches!(key.encrypt_iv_out(&case.iv, &case.pt, &mut out), Ok(MSG_LEN)) && out == case.ct
}

/// Whether TDEA-CBC decryption of the case's ciphertext gives its plaintext.
fn cbc_decrypt_matches(case: &CbcCase) -> bool {
    let Some(key) = kat_key(case) else { return false };
    let mut out = [0u8; MSG_LEN];
    matches!(key.decrypt_out(&case.iv, &case.ct, &mut out), Ok(MSG_LEN)) && out == case.pt
}

/// The KAT's CMAC key type: [`KatTDES`] under CMAC, as `BlockCipherKey<TDESInternal, CMAC<8>>` is
/// over [`TDESInternal`].
type KatCmacKey = BlockCipherKey<KatTDES, CMAC<BLOCK_LEN>>;

/// The case's CMAC key, built without the gate; `None` as for [`kat_key`].
fn kat_cmac_key(case: &CmacCase) -> Option<KatCmacKey> {
    let material = KeyMaterial::<KEY_LEN>::from_bytes_as_type(&case.key, KeyType::MACKey).ok()?;
    KatCmacKey::from_key_material(&material).ok()
}

/// Whether TDEA-CMAC generation over the case's message gives its tag.
fn cmac_generate_matches(case: &CmacCase) -> bool {
    let Some(key) = kat_cmac_key(case) else { return false };
    key.mac(&case.msg) == case.tag
}

/// Whether TDEA-CMAC verification accepts the case's tag over its message, and rejects that tag
/// with its last bit flipped, so that a verifier accepting every tag cannot pass.
fn cmac_verify_matches(case: &CmacCase) -> bool {
    let Some(key) = kat_cmac_key(case) else { return false };
    let mut wrong = case.tag;
    wrong[BLOCK_LEN - 1] ^= 0x01;
    key.verify(&case.msg, &case.tag).is_ok() && key.verify(&case.msg, &wrong).is_err()
}

/// Three-key TDEA for the KAT's keys only: [`TDESInternal`] without the gate in its
/// `KeyExpansion` impl or the error-state check in its `BlockPermutation` impl, so that the
/// self-test can build a key before Triple-DES is available. Each method forwards to the same TDEA
/// code every `TDES3Key` runs.
#[derive(Clone)]
struct KatTDES(TDESInternal);

impl Algorithm for KatTDES {
    const ALG_NAME: &'static str = TDESInternal::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = TDESInternal::MAX_SECURITY_STRENGTH;
}

impl KeyExpansion<KEY_LEN> for KatTDES {
    fn new(key: &KeyMaterial<KEY_LEN>) -> Result<Self, SymmetricCipherError> {
        TDESInternal::expand_bundle(key, Self::MAX_SECURITY_STRENGTH).map(Self)
    }
}

impl BlockPermutation<BLOCK_LEN> for KatTDES {
    fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        self.0.encrypt_block_ungated(block)
    }
    fn decrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        self.0.decrypt_block_ungated(block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 2]) {
        blocks.iter_mut().for_each(|b| self.encrypt_block(b))
    }
    fn decrypt_2blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 2]) {
        blocks.iter_mut().for_each(|b| self.decrypt_block(b))
    }
    fn encrypt_4blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 4]) {
        blocks.iter_mut().for_each(|b| self.encrypt_block(b))
    }
    fn decrypt_4blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 4]) {
        blocks.iter_mut().for_each(|b| self.decrypt_block(b))
    }
    /// Nothing: the self-test's own permutation must run whatever the state of the module, and
    /// the provided body is the error-state check.
    fn assert_operational(&self) {}
}

impl ModeNames for KatTDES {
    const CBC_ALG_NAME: &'static str = TDESInternal::CBC_ALG_NAME;
    const CCM_ALG_NAME: &'static str = TDESInternal::CCM_ALG_NAME;
    const CFB_ALG_NAME: &'static str = TDESInternal::CFB_ALG_NAME;
    const CFB8_ALG_NAME: &'static str = TDESInternal::CFB8_ALG_NAME;
    const CMAC_ALG_NAME: &'static str = TDESInternal::CMAC_ALG_NAME;
    const CTR_ALG_NAME: &'static str = TDESInternal::CTR_ALG_NAME;
    const ECB_ALG_NAME: &'static str = TDESInternal::ECB_ALG_NAME;
    const GCM_ALG_NAME: &'static str = TDESInternal::GCM_ALG_NAME;
    const GMAC_ALG_NAME: &'static str = TDESInternal::GMAC_ALG_NAME;
    const OFB_ALG_NAME: &'static str = TDESInternal::OFB_ALG_NAME;
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate: they check the answers through `kat_matches` and
// the checks it makes. The status, the gate and the error state are tested by the `tdes_fips_*`
// integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    // A wrong answer in any one of the four checks, the last included, fails the whole KAT.
    #[test]
    fn a_wrong_answer_in_any_check_fails_the_kat() {
        assert!(kat_matches(&KAT));
        let wrongs: [fn(&mut Kat); 4] = [
            |k| k.encrypt.ct[MSG_LEN - 1] ^= 0x01,
            |k| k.decrypt.pt[MSG_LEN - 1] ^= 0x01,
            |k| k.cmac_generate.tag[BLOCK_LEN - 1] ^= 0x01,
            |k| k.cmac_verify.tag[0] ^= 0x80,
        ];
        for (i, wrong) in wrongs.into_iter().enumerate() {
            let mut kat = KAT;
            wrong(&mut kat);
            assert!(!kat_matches(&kat), "check {i}");
        }
    }

    #[test]
    fn the_kat_keys_are_three_distinct_components() {
        // Without touching STATUS: the gate-free constructor accepts every key, which it would
        // not if two components were equal (that would be single DES or two-key TDEA).
        for case in [KAT.encrypt, KAT.decrypt] {
            assert!(kat_key(&case).is_some());
        }
        for case in [KAT.cmac_generate, KAT.cmac_verify] {
            assert!(kat_cmac_key(&case).is_some());
        }
    }

    // Each check on its own, without touching STATUS: the right answers pass and a changed one
    // fails, so no check in `kat_matches` passes regardless of its answer.
    #[test]
    fn each_check_passes_its_answer_and_fails_a_changed_one() {
        assert!(cbc_encrypt_matches(&KAT.encrypt));
        assert!(cbc_decrypt_matches(&KAT.decrypt));
        assert!(cmac_generate_matches(&KAT.cmac_generate));
        assert!(cmac_verify_matches(&KAT.cmac_verify));

        let mut c = KAT.encrypt;
        c.ct[0] ^= 0x80;
        assert!(!cbc_encrypt_matches(&c));
        let mut c = KAT.decrypt;
        c.pt[0] ^= 0x80;
        assert!(!cbc_decrypt_matches(&c));
        let mut c = KAT.cmac_generate;
        c.tag[0] ^= 0x80;
        assert!(!cmac_generate_matches(&c));
        let mut c = KAT.cmac_generate;
        c.msg[CMAC_MSG_LEN - 1] ^= 0x01;
        assert!(!cmac_generate_matches(&c));
        let mut c = KAT.cmac_verify;
        c.tag[0] ^= 0x80;
        assert!(!cmac_verify_matches(&c));
    }
}
