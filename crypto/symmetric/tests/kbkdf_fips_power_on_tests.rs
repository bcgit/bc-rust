//! With the `fips` feature: the first derivation of an SP 800-108 KDF in an iterated mode over an
//! approved PRF runs the KBKDF self-test, and goes ahead once it has passed; several threads
//! deriving at once all wait for the one run; the modes over an HMAC that is not approved, and the
//! KDF Using KMAC, do not run it; on-demand re-runs pass again while the KDFs stay usable. One test
//! in its own binary, as the self-test status is process-global.

#[path = "kbkdf_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::{hmac, sha2, sha3};
use bouncycastle_symmetric::aes;
use bouncycastle_symmetric::kbkdf::{KDF_Counter_CMAC_AES128, self_test, self_test_status};
use fips_helpers::{assert_every_gated_kdf_derives, assert_every_other_kdf_derives};
use std::sync::Barrier;

/// CAVP `KDFCTR_gen.rsp`, `[PRF=CMAC_AES128]`, `[CTRLOCATION=BEFORE_FIXED]`, `[RLEN=8_BITS]`,
/// `COUNT=0`: KI, FixedInputData and KO. Another PRF than the self-test's.
const KI: &str = "dff1e50ac0b69dc40f1051d46c2b069c";
const FIXED: &str = "c16e6e02c5a3dcc8d78b9ac1306877761310455b4e41469951d9e6c2245a064b33fd8c3b\
                     01203a7824485bf0a64060c4648b707d2607935699316ea5";
const KO: &str = "8be8f0869b3c0ba97b71863d1b9f7813";

fn assert_the_right_answer() {
    use bouncycastle_symmetric::kbkdf::{CounterPosition, CounterSize};
    let k_in = KeyMaterial::<16>::from_bytes_as_type(
        &hex::decode(KI).unwrap(),
        KeyType::CryptographicRandom,
    )
    .unwrap();
    let kdf = KDF_Counter_CMAC_AES128::new()
        .with_counter(CounterSize::_8bit, CounterPosition::BeforeFixedInput);
    let out = kdf.derive_key::<16>(&k_in, &hex::decode(FIXED).unwrap()).unwrap();
    assert_eq!(out.ref_to_bytes(), hex::decode(KO).unwrap());
}

#[test]
fn derives_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // The KDFs it does not gate do not run it. The KMAC ones run the SHA-3 self-test, on which
    // they rest.
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);
    assert_every_other_kdf_derives();
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own KDF bypasses
    // the gate, so the run does not wait on itself), the others wait for it, and every gated KDF
    // derives only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_gated_kdf_derives();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    // The PRFs' own self-tests ran too.
    assert_eq!(sha2::sha256_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(hmac::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(aes::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);

    // A gated KDF gives the right answer, before and after an on-demand re-run.
    assert_the_right_answer();
    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_the_right_answer();

    // The KDFs stay available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..50 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..10 {
                assert_every_gated_kdf_derives();
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
