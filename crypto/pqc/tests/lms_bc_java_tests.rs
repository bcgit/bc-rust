//! LMS and HSS signatures made by bc-java and verified here, when `BC_JAVA_CLASSPATH` names its
//! provider jar and `java` (11 or later, which runs a source file) is on the path
//! (`tests/bc_java/LmsInterop.java`): every hash function of SP 800-208 with every Winternitz
//! width, a taller tree, and two and three levels of differing parameter sets. bc-test-data's
//! `bc_java_hss.txt` holds one run's keys and signatures; the keys here are new in each run.
//!
//! The library has no signer to give bc-java anything to verify, so this goes one way.

mod lms_common;

use std::process::{Command, Output};

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hex;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_pqc::lms::{HSSPublicKey, LMSPublicKey};
use lms_common::{DepthCase, bc_java_levels, parse_depth_cases};

const MESSAGE: &[u8] = b"signed by bc-java, verified by bc-rust";

/// The signatures bc-java makes with each key: of leaves 0, 1 and 2, so that the path to the
/// root is taken from a left node and from a right one.
const SIGNATURES: usize = 3;

/// `LmsInterop.java` with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/LmsInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

/// The keys and signatures bc-java made for `keys`, or `None` without a class path.
fn bc_java_signs(keys: &[&str]) -> Option<Vec<DepthCase>> {
    let mut args = vec!["sign".to_owned(), hex::encode(MESSAGE), SIGNATURES.to_string()];
    args.extend(keys.iter().map(|key| (*key).to_owned()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = bc_java(&args)?;
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let cases = parse_depth_cases("bc-java", &String::from_utf8(output.stdout).unwrap());
    assert_eq!(cases.len(), keys.len(), "bc-java: a case for each key");
    Some(cases)
}

#[test]
fn bc_java_signatures_verify() {
    let key_levels = bc_java_levels();
    assert_eq!(key_levels.len(), 4 * 7);
    // `<LMS typecode>:<LM-OTS typecode>` for each level.
    let keys: Vec<String> = key_levels
        .iter()
        .map(|levels| {
            let levels = levels.iter().map(|(lms, lmots)| format!("{lms}:{lmots}"));
            levels.collect::<Vec<_>>().join(",")
        })
        .collect();
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let Some(cases) = bc_java_signs(&keys) else { return };

    let mut verified = 0;
    for ((key, levels), case) in keys.iter().zip(&key_levels).zip(&cases) {
        assert_eq!(case.levels(), *levels, "{key}");
        let pk = HSSPublicKey::from_bytes(&case.pk).unwrap_or_else(|e| panic!("{key}: {e:?}"));
        assert_eq!(pk.levels() as usize, levels.len(), "{key}");
        let top = pk.lms_public_key();
        assert_eq!(
            (top.lms_parameters().typecode(), top.lmots_parameters().typecode()),
            levels[0],
            "{key}"
        );
        assert_eq!(case.msg, MESSAGE);
        assert_eq!(case.sigs.len(), SIGNATURES, "{key}");
        for (leaf, sig) in case.sigs.iter().enumerate() {
            pk.verify(MESSAGE, (), sig).unwrap_or_else(|e| panic!("{key}, leaf {leaf}: {e:?}"));
            let mut verifier = pk.create_verifier_for(sig, ()).unwrap();
            for piece in MESSAGE.chunks(5) {
                verifier.do_update(piece);
            }
            verifier.do_verify_final().unwrap();
            assert_eq!(case.message_leaf(sig), leaf as u32, "{key}");

            let failed = Err(SignatureError::SignatureVerificationFailed);
            assert_eq!(pk.verify(b"another message", (), sig), failed, "{key}");
            let mut changed = sig.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_eq!(pk.verify(MESSAGE, (), &changed), failed, "{key}");

            if levels.len() == 1 {
                let lms = LMSPublicKey::from_bytes(&case.pk[4..]).unwrap();
                lms.verify(MESSAGE, (), &sig[4..]).unwrap();
                assert_eq!(lms.verify(MESSAGE, (), &changed[4..]), failed, "{key}");
            }
            verified += 1;
        }
    }
    assert_eq!(verified, 28 * SIGNATURES);
}

/// SP 800-208, Section 4 allows one hash function in an HSS instance. bc-java makes keys of
/// two, and verifies its signatures with them; here the key of a tree whose LM-OTS keys use
/// another function is no key, and the signature of an instance whose lower tree uses another
/// is refused for that.
#[test]
fn bc_java_keys_of_two_hash_functions_are_refused() {
    // LMS_SHA256_M32_H5 over LMOTS_SHAKE_N32_W8, and LMS_SHA256_M32_H5 over
    // LMOTS_SHA256_N32_W8 above LMS_SHAKE_M32_H5 over LMOTS_SHAKE_N32_W8.
    let Some(cases) = bc_java_signs(&["5:12", "5:4,15:12"]) else { return };
    assert!(HSSPublicKey::from_bytes(&cases[0].pk).is_err());
    assert!(LMSPublicKey::from_bytes(&cases[0].pk[4..]).is_err());

    let pk = HSSPublicKey::from_bytes(&cases[1].pk).unwrap();
    for sig in &cases[1].sigs {
        let result = pk.verify(MESSAGE, (), sig);
        assert!(
            matches!(result, Err(SignatureError::DecodingError(text)) if text.contains("level 0")),
            "{result:?}"
        );
        assert!(pk.create_verifier_for(sig, ()).is_err());
    }
}
