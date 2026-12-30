//! LMS and HSS verification against bc-test-data's `pqc/crypto/lms`:
//!
//! * `testcase_1.txt` and `testcase_2.txt`, the two test cases of RFC 8554, Appendix F, the
//!   second with its final LMS public key and signature set out again, which the bare LMS
//!   verification is run on;
//! * `rfc9858_testcase_1.txt` to `_4.txt`, the four test vectors of RFC 9858, Appendix A, each
//!   one level, so each also an LMS public key and signature after its first four bytes;
//! * `depth_1.txt`, ten keys of one to three levels with a signature each, and
//!   `expansion.txt`, 205 signatures under one two-level key, both from bc-java, whose tests
//!   regenerate the keys and signatures from the files' `Rand` lines. Nothing here does: the
//!   signatures are verified.
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), found as
//! the test framework's `test_data_loaders` describes. If it is not present the tests fail.

mod lms_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_pqc::lms::{HSSPublicKey, LMSHash, LMSPublicKey};
use lms_common::{HSSVector, depth_cases, rfc_blocks, rfc8554_test_case_1, rfc9858_test_case};

/// The signature verifies, whole and in pieces, and not over another message.
fn check_hss(name: &str, pk: &HSSPublicKey, msg: &[u8], sig: &[u8]) {
    pk.verify(msg, (), sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let mut verifier = pk.create_verifier_for(sig, ()).unwrap();
    for piece in msg.chunks(7) {
        verifier.do_update(piece);
    }
    verifier.do_verify_final().unwrap_or_else(|e| panic!("{name}, in pieces: {e:?}"));
    let mut other = msg.to_vec();
    other.push(0);
    assert_eq!(
        pk.verify(&other, (), sig),
        Err(SignatureError::SignatureVerificationFailed),
        "{name}: another message"
    );
}

/// The same for an LMS public key and signature.
fn check_lms(name: &str, pk: &LMSPublicKey, msg: &[u8], sig: &[u8]) {
    pk.verify(msg, (), sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let mut verifier = pk.create_verifier_for(sig, ()).unwrap();
    for piece in msg.chunks(7) {
        verifier.do_update(piece);
    }
    verifier.do_verify_final().unwrap_or_else(|e| panic!("{name}, in pieces: {e:?}"));
    let mut other = msg.to_vec();
    other.push(0);
    assert_eq!(
        pk.verify(&other, (), sig),
        Err(SignatureError::SignatureVerificationFailed),
        "{name}: another message"
    );
}

#[test]
fn rfc8554_appendix_f_test_case_1() {
    let HSSVector { pk, msg, sig } = rfc8554_test_case_1();
    assert_eq!((pk.len(), msg.len(), sig.len()), (60, 162, 2644));
    let pk = HSSPublicKey::from_bytes(&pk).unwrap();
    assert_eq!(pk.levels(), 2);
    assert_eq!(pk.lms_public_key().lms_parameters().name(), "LMS_SHA256_M32_H5");
    assert_eq!(pk.lms_public_key().lmots_parameters().name(), "LMOTS_SHA256_N32_W8");
    check_hss("RFC 8554 test case 1", &pk, &msg, &sig);
}

#[test]
fn rfc8554_appendix_f_test_case_2() {
    let blocks = rfc_blocks("testcase_2.txt");
    assert_eq!(blocks.len(), 5, "testcase_2.txt: expected 5 blocks");
    let (pk, msg, sig) = (&blocks[0], &blocks[1], &blocks[2]);
    assert_eq!((pk.len(), msg.len(), sig.len()), (60, 131, 3860));
    let pk = HSSPublicKey::from_bytes(pk).unwrap();
    assert_eq!(pk.levels(), 2);
    assert_eq!(pk.lms_public_key().lms_parameters().name(), "LMS_SHA256_M32_H10");
    assert_eq!(pk.lms_public_key().lmots_parameters().name(), "LMOTS_SHA256_N32_W4");
    check_hss("RFC 8554 test case 2", &pk, msg, sig);

    // The LMS public key and signature at the last level, set out again in the file: the end
    // of the HSS signature.
    let (lms_pk, lms_sig) = (&blocks[3], &blocks[4]);
    assert_eq!((lms_pk.len(), lms_sig.len()), (56, 1292));
    assert!(sig.ends_with(lms_sig));
    let lms_pk = LMSPublicKey::from_bytes(lms_pk).unwrap();
    assert_eq!(lms_pk.lms_parameters().name(), "LMS_SHA256_M32_H5");
    assert_eq!(lms_pk.lmots_parameters().name(), "LMOTS_SHA256_N32_W8");
    check_lms("RFC 8554 test case 2, final LMS signature", &lms_pk, msg, lms_sig);
}

/// The four vectors of RFC 9858, Appendix A, with the parameter sets and lengths each is of.
#[test]
fn rfc9858_appendix_a() {
    let expected = [
        (1, LMSHash::SHA256_192, "LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W8", 784),
        (2, LMSHash::SHAKE256_192, "LMS_SHAKE_M24_H5", "LMOTS_SHAKE_N24_W8", 784),
        (3, LMSHash::SHAKE256_256, "LMS_SHAKE_M32_H5", "LMOTS_SHAKE_N32_W8", 1296),
        (4, LMSHash::SHA256_192, "LMS_SHA256_M24_H20", "LMOTS_SHA256_N24_W4", 1744),
    ];
    let mut verified = 0;
    for (number, hash, lms, lmots, sig_len) in expected {
        let name = format!("RFC 9858 test vector {number}");
        let HSSVector { pk, msg, sig } = rfc9858_test_case(number);
        assert_eq!(sig.len(), sig_len, "{name}");
        let hss_pk = HSSPublicKey::from_bytes(&pk).unwrap();
        assert_eq!(hss_pk.levels(), 1, "{name}");
        assert_eq!(hss_pk.hash(), hash, "{name}");
        assert_eq!(hss_pk.lms_public_key().lms_parameters().name(), lms, "{name}");
        assert_eq!(hss_pk.lms_public_key().lmots_parameters().name(), lmots, "{name}");
        check_hss(&name, &hss_pk, &msg, &sig);

        // One level: u32str(L) and u32str(Nspk) aside, an LMS public key and signature.
        let lms_pk = LMSPublicKey::from_bytes(&pk[4..]).unwrap();
        assert_eq!(&lms_pk, hss_pk.lms_public_key(), "{name}");
        assert_eq!(lms_pk.sig_len(), sig_len - 4, "{name}");
        check_lms(&name, &lms_pk, &msg, &sig[4..]);
        verified += 1;
    }
    assert_eq!(verified, 4);
}

#[test]
fn bc_java_depth_1() {
    let cases = depth_cases("depth_1.txt");
    assert_eq!(cases.len(), 10, "depth_1.txt: expected 10 cases");
    let mut levels = [0usize; 4];
    for (i, case) in cases.iter().enumerate() {
        let name = format!("depth_1.txt case {i}");
        assert_eq!(case.sigs.len(), 1, "{name}: expected one signature");
        let pk = HSSPublicKey::from_bytes(&case.pk).unwrap();
        assert_eq!(pk.levels(), case.depth, "{name}");
        assert_eq!(case.lms_types.len(), case.depth as usize, "{name}");
        assert_eq!(case.lmots_types.len(), case.depth as usize, "{name}");
        // The key is of the first tree's sets.
        assert_eq!(pk.lms_public_key().lms_parameters().typecode(), case.lms_types[0], "{name}");
        assert_eq!(
            pk.lms_public_key().lmots_parameters().typecode(),
            case.lmots_types[0],
            "{name}"
        );
        check_hss(&name, &pk, &case.msg, &case.sigs[0]);
        levels[case.depth as usize] += 1;
    }
    assert_eq!(levels, [0, 6, 3, 1], "depth_1.txt: cases of one, two and three levels");
}

#[test]
fn bc_java_expansion() {
    let cases = depth_cases("expansion.txt");
    assert_eq!(cases.len(), 1, "expansion.txt: expected one key");
    let case = &cases[0];
    assert_eq!(case.sigs.len(), 205, "expansion.txt: expected 205 signatures");
    let pk = HSSPublicKey::from_bytes(&case.pk).unwrap();
    assert_eq!(pk.levels(), 2);
    for (i, sig) in case.sigs.iter().enumerate() {
        assert_eq!(sig.len(), 6868, "expansion.txt signature {i}");
        pk.verify(&case.msg, (), sig)
            .unwrap_or_else(|e| panic!("expansion.txt signature {i}: {e:?}"));
    }
    // The signatures are of every fifth leaf, so no two are alike and the last is not the
    // first's tree.
    assert_ne!(case.sigs[0], case.sigs[204]);
    check_hss("expansion.txt signature 204", &pk, &case.msg, &case.sigs[204]);
}
