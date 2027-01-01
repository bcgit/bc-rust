//! Helpers shared by the `lms_fips_*` test binaries, each of which is one process-global
//! scenario: every gated LMS and HSS service, asked for and either refused or run, and every
//! call no gate covers.

#![allow(dead_code)]

#[path = "../lms_common/mod.rs"]
mod lms_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_pqc::lms::{
    HSS_MAX_SIG_LEN, HSSPublicKey, HSSVerifier, LMS_MAX_SIG_LEN, LMSPublicKey, LMSVerifier,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// An HSS key, a message and its signature, and the LMS ones at the last level of it.
pub struct Vector {
    pub hss: HSSPublicKey,
    pub hss_sig: Vec<u8>,
    pub lms: LMSPublicKey,
    pub lms_sig: Vec<u8>,
    pub msg: Vec<u8>,
}

/// One vector over each of the four hash functions: RFC 8554's Test Case 1, of two levels, and
/// RFC 9858's four, of one. Reading them computes no hash and asks no gate.
pub fn vectors() -> Vec<Vector> {
    let cases = std::iter::once(lms_common::rfc8554_test_case_1())
        .chain((1..=4).map(lms_common::rfc9858_test_case));
    cases
        .map(|case| {
            let hss = HSSPublicKey::from_bytes(&case.pk).unwrap();
            // The LMS key above the message's signature: the one level's own, or the one
            // signed just ahead of the last signature, which is of the same parameter sets.
            let sig_len = hss.lms_public_key().sig_len();
            let sig_at = case.sig.len() - sig_len;
            let lms = match hss.levels() {
                1 => hss.lms_public_key().clone(),
                _ => LMSPublicKey::from_bytes(&case.sig[sig_at - 56..sig_at]).unwrap(),
            };
            Vector {
                hss,
                lms,
                lms_sig: case.sig[sig_at..].to_vec(),
                hss_sig: case.sig,
                msg: case.msg,
            }
        })
        .collect()
}

/// The message of a panic `f` must raise.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => panic!("the call did not panic"),
        Err(payload) => payload,
    };
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => payload.downcast::<&'static str>().map(|m| m.to_string()).unwrap(),
    }
}

/// Every service that returns a `Result`, asked for once over `vector`, with its name. Those
/// named as of a bad signature are handed one that is refused for its length, before a hash.
pub fn services(vector: &Vector) -> Vec<(&'static str, Result<(), SignatureError>)> {
    let Vector { hss, hss_sig, lms, lms_sig, msg } = vector;
    let (hss_long, lms_long) = (vec![0u8; HSS_MAX_SIG_LEN + 1], vec![0u8; LMS_MAX_SIG_LEN + 1]);
    vec![
        ("HSS verify", hss.verify(msg, (), hss_sig)),
        ("HSS create_verifier_for", hss.create_verifier_for(hss_sig, ()).map(drop)),
        ("LMS verify", lms.verify(msg, (), lms_sig)),
        ("LMS create_verifier_for", lms.create_verifier_for(lms_sig, ()).map(drop)),
        ("HSS verify, bad", hss.verify(msg, (), &hss_long)),
        ("HSS create_verifier_for, bad", hss.create_verifier_for(&hss_long, ()).map(drop)),
        ("LMS verify, bad", lms.verify(msg, (), &lms_long)),
        ("LMS create_verifier_for, bad", lms.create_verifier_for(&lms_long, ()).map(drop)),
    ]
}

/// Every service is refused with `status`, ahead of anything wrong with what it was given.
pub fn assert_every_service_refused(status: SelfTestStatus) {
    for vector in vectors() {
        for (name, result) in services(&vector) {
            assert_eq!(result, Err(SignatureError::SelfTestNotPassed(status)), "{name}");
        }
    }
}

/// Every service runs, over each hash function: a signature verifies, whole and in pieces, and
/// is refused over another message.
pub fn assert_every_service_admitted() {
    for vector in vectors() {
        for (name, result) in services(&vector) {
            match name.ends_with("bad") {
                true => assert!(matches!(result, Err(SignatureError::LengthError(_))), "{name}"),
                false => assert_eq!(result, Ok(()), "{name}"),
            }
        }
        let Vector { hss, hss_sig, lms, lms_sig, msg } = &vector;
        let no = Err(SignatureError::SignatureVerificationFailed);
        assert_eq!(hss.verify(b"another", (), hss_sig), no);
        assert_eq!(lms.verify(b"another", (), lms_sig), no);
        let (first, rest) = msg.split_at(7);
        let mut workers = workers(&vector);
        for piece in [first, rest] {
            workers.0.do_update(piece);
            workers.1.do_update(piece);
        }
        assert_eq!(workers.0.do_verify_final(), Ok(()));
        assert_eq!(workers.1.do_verify_final(), Ok(()));
    }
}

/// A verifier of each kind over `vector`.
pub fn workers(vector: &Vector) -> (HSSVerifier<'_>, LMSVerifier<'_>) {
    (
        vector.hss.create_verifier_for(&vector.hss_sig, ()).unwrap(),
        vector.lms.create_verifier_for(&vector.lms_sig, ()).unwrap(),
    )
}

/// What a key shows of itself, by every call that computes no hash: no gate covers them.
pub fn ungated(vector: &Vector) -> String {
    let Vector { hss, lms, .. } = vector;
    let (mut hss_out, mut lms_out) = ([0u8; 60], [0u8; 56]);
    let hss_len = hss.encode_out(&mut hss_out);
    let lms_len = lms.encode_out(&mut lms_out);
    assert!(HSSPublicKey::from_bytes(&hss_out[..hss_len]).unwrap() == *hss);
    assert!(LMSPublicKey::from_bytes(&lms_out[..lms_len]).unwrap() == *lms);
    assert!(hss.clone() == *hss && lms.clone() == *lms);
    format!(
        "{hss:?} {hss} {lms:?} {lms} {hss_out:?} {lms_out:?} {} {} {}",
        hss.levels(),
        hss.hash().name(),
        lms.sig_len(),
    )
}
