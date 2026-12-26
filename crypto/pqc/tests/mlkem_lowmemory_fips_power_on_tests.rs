//! With the `fips` feature: what computes nothing runs no self-test; the first use of
//! `pqc::mlkem_lowmemory` runs the SHA-3 self-test and its own, and is admitted once they have
//! passed; several threads using it first at once all wait for the one run; on-demand re-runs pass
//! again while it stays usable. One test in its own binary, as the self-test status is
//! process-global.

#[path = "mlkem_lowmemory_fips_common/mod.rs"]
mod mlkem_lowmemory_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator};
use bouncycastle_pqc::mlkem_lowmemory::{
    MLKEM512SeedPrivateKey, MLKEM768SeedPrivateKey, self_test, self_test_status,
};
use mlkem_lowmemory_fips_common::{
    Ct, assert_every_service_admitted, assert_ungated_services_run, keys, keys_made_without_a_gate,
    keys_made_without_mlkem, rng, seed, workers,
};
use std::sync::Barrier;

#[test]
fn mlkem_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // What computes nothing runs nothing: a private key's copies, comparisons and printing.
    assert_ungated_services_run(&keys_made_without_a_gate());
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(bouncycastle_digest::sha3::self_test_status(), SelfTestStatus::NotRun);
    // Decoding a public key takes its hash, which runs the SHA-3 self-test and not ML-KEM's;
    // its encoding, copies, comparisons and printing then run nothing more.
    assert_ungated_services_run(&keys_made_without_mlkem());
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(bouncycastle_digest::sha3::self_test_status(), SelfTestStatus::Passed);

    // First use, from several threads at once: one runs the self-test (the KAT calls the
    // functions below the gate, so the run does not wait on itself), the others wait for it, and
    // every service is given only after it has passed, SHA-3's self-test having run first.
    let start = Barrier::new(3);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            assert!(MLKEM512SeedPrivateKey::generate(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(MLKEM768SeedPrivateKey::from_seed(&seed()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            let pk = keys_made_without_mlkem().pk.unwrap();
            assert!(pk.create_encapsulator(()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
    });
    assert_eq!(bouncycastle_digest::sha3::self_test_status(), SelfTestStatus::Passed);
    // The other implementation of ML-KEM has its own self-test, which this one's use did not run.
    assert_eq!(bouncycastle_pqc::mlkem::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);
    assert_every_service_admitted();
    assert_ungated_services_run(&keys());

    // Workers made before an on-demand re-run still work after it.
    let keys = keys();
    let made = workers(&keys);
    assert_eq!(self_test(), Ok(()));
    let (ct, ss): (Ct, _) =
        bouncycastle_core::traits::KEMEncapsulator::encaps(&made.encapsulator, &mut rng()).unwrap();
    assert!(
        bouncycastle_core::traits::KEMDecapsulator::decaps(&made.decapsulator, &ct).unwrap() == ss
    );

    // ML-KEM stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..3 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..3 {
                let (ct, ss): (Ct, _) = keys.pk().encaps(&mut rng(), ()).unwrap();
                assert!(keys.sk.decaps(&ct, ()).unwrap() == ss);
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
