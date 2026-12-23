//! With the `fips` feature: ECC CDH outside the module (secp256k1) never runs the ECC CDH
//! self-test; the first use of ECC CDH in the module runs it, and is admitted once it has
//! passed; several threads using it first at once all wait for the one run; on-demand re-runs
//! pass again while ECC CDH stays usable. One test in its own binary, as the self-test status is
//! process-global.

#[path = "eccdh_fips_common/mod.rs"]
mod eccdh_fips_common;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::{KeyAgreement, KeyPairGenerator};
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, self_test, self_test_status};
use eccdh_fips_common::{
    assert_every_service_admitted, assert_outside_the_module_admitted, assert_private_keys_encode,
    p256_peer, p256_sk, rng,
};
use std::sync::Barrier;

#[test]
fn eccdh_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // Outside the module, nothing runs the self-test: secp256k1 and the SM2 curve. Nor does
    // encoding a decoded private key in the module, which is not gated.
    assert_outside_the_module_admitted();
    assert_private_keys_encode();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT calls the
    // primitive, not the gate, so the run does not wait on itself), the others wait for it, and
    // every pair is made only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert!(ECCDHPrivateKey::<P256>::generate(&mut rng()).is_ok());
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(error_state(), None);
    // The DHKEM over P-256 among them: its encapsulation draws a pair that passes the pair-wise
    // consistency test.
    assert_every_service_admitted();
    assert!(EncapsulatingKey::<(), 65, 32>::encaps(&p256_peer(), &mut rng(), ()).is_ok());

    // A worker made before an on-demand re-run still agrees after it, and the same as the
    // one-shot.
    let sk = p256_sk();
    let held = AgreementKey::<RawSharedSecret, 32>::create_agreement(&sk, RawSharedSecret).unwrap();
    assert_eq!(self_test(), Ok(()));
    let z = held.agree(&p256_peer()).unwrap();
    assert!(z.equals(&sk.agree(&p256_peer(), RawSharedSecret).unwrap()));

    // ECC CDH stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..20 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..20 {
                assert!(p256_sk().agree(&p256_peer(), RawSharedSecret).is_ok());
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
