//! `bouncycastle-pkix`'s proof of possession of an ECDH key (RFC 6955 Section 6) over the algorithm
//! crates' `fips` features: no FIPS standard covers it, and it is not refused; what it is computed
//! with are the library's services, which run their self-tests first and refuse in the error state.
//! One test, as the statuses are the process's.

use bouncycastle_core::errors::KeyAgreementError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, enter_error_state};
use bouncycastle_core::hex;
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::operator::ecdh_pop::ECDHPopRecipient;
use bouncycastle_pkix::operator::key_agree::KeyAgreeHash;
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
use bouncycastle_pkix::x509::Certificate;

/// A P-256 certificate of "RA" by "CA", and the request of the key whose octets are 0x11 to it,
/// whose are 0x22, with SHA-256, as Python computes it. The certificate is not signed.
const CERTIFICATE: &str = concat!(
    "3081c23081a8020107300a06082a8648ce3d040302300d310b300906035504030c024341301e170d32353031",
    "30313030303030305a170d3335303130313030303030305a300d310b300906035504030c0252413059301306",
    "072a8648ce3d020106082a8648ce3d03010703420004d65a93977caa3d1b081852ff57a79e465f1660577304",
    "baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285300a",
    "06082a8648ce3d0403020309003006020101020101",
);
const REQUEST: &str = concat!(
    "3081bc30730201003011310f300d06035504030c06636c69656e743059301306072a8648ce3d020106082a86",
    "48ce3d030107034200040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a",
    "7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794a000300a06082b0601050507061a",
    "03390030363012300d310b300906035504030c0243410201070420776c66fbcb90bf7d5787d3617181de3cf6",
    "573c154cc21c97a22f7a2c24362156",
);

#[test]
fn the_proof_is_made_and_checked_by_self_tested_services() {
    let statuses = || {
        [bouncycastle_ec::eccdh::self_test_status(), bouncycastle_digest::hmac::self_test_status()]
    };
    let key = |octet: u8| ECCDHPrivateKey::<P256>::from_bytes(&[octet; 32]).unwrap();
    let (certificate, expected) =
        (hex::decode(CERTIFICATE).unwrap(), hex::decode(REQUEST).unwrap());
    let certificate = Certificate::from_der(&certificate).unwrap();
    let recipient = ECDHPopRecipient::from_certificate(&certificate).unwrap();
    let request = CertificationRequest::from_der(&expected).unwrap();
    let make = || {
        let info = request.info();
        CertificationRequestBuilder::new(info.subject.clone(), info.subject_pk_info.clone())
            .finish_with_ecdh_pop(&key(0x11), &recipient, KeyAgreeHash::SHA256)
    };
    let verify = || request.ecdh_pop().unwrap().unwrap().verify(&recipient, &key(0x22)).map(|_| ());

    assert_eq!(statuses(), [SelfTestStatus::NotRun; 2]);
    assert_eq!(make().unwrap(), expected);
    assert_eq!(statuses(), [SelfTestStatus::Passed; 2]);
    assert_eq!(verify(), Ok(()));

    enter_error_state(SelfTestedAlgorithm::TDES);
    for refused in [make().map(|_| ()), verify()] {
        let Err(PKIXError::KeyAgreement(KeyAgreementError::SelfTestNotPassed(_))) = refused else {
            panic!("{refused:?}")
        };
    }
}
