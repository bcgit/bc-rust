//! What LMS and HSS verification accepts and refuses, on signatures built from those of RFC
//! 8554, RFC 9858 and bc-java in bc-test-data's `pqc/crypto/lms`: the message in pieces, and
//! every way a signature, a key or a message can be wrong.
//!
//! No test signs. A signature that must be refused is a valid one with bytes changed, cut or
//! added, so where a refusal is to be for one reason and not for failing to verify, the test
//! names the error.

mod lms_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_pqc::lms::{HSS_MAX_SIG_LEN, HSSPublicKey, LMS_MAX_SIG_LEN, LMSPublicKey};
use lms_common::{HSSVector, depth_cases, rfc8554_test_case_1, rfc9858_test_case};

const FAILED: Result<(), SignatureError> = Err(SignatureError::SignatureVerificationFailed);

fn hss(pk: &[u8]) -> HSSPublicKey {
    HSSPublicKey::from_bytes(pk).unwrap()
}

/// The one-shot's answer, which the streaming role must give as well, where the verifier is
/// made or at its final.
fn verify(pk: &HSSPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
    let one_shot = pk.verify(msg, (), sig);
    let pieces = pk.create_verifier_for(sig, ()).and_then(|mut verifier| {
        verifier.do_update(msg);
        verifier.do_verify_final()
    });
    assert_eq!(pieces, one_shot);
    one_shot
}

fn verify_lms(pk: &LMSPublicKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
    let one_shot = pk.verify(msg, (), sig);
    let pieces = pk.create_verifier_for(sig, ()).and_then(|mut verifier| {
        verifier.do_update(msg);
        verifier.do_verify_final()
    });
    assert_eq!(pieces, one_shot);
    one_shot
}

fn is_decoding_error(result: Result<(), SignatureError>, about: &str) -> bool {
    matches!(result, Err(SignatureError::DecodingError(text)) if text.contains(about))
}

fn is_length_error(result: Result<(), SignatureError>) -> bool {
    matches!(result, Err(SignatureError::LengthError(_)))
}

/// Where the parts of RFC 8554 Test Case 1's signature are: two levels of
/// LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8, an LMS signature being q, the LM-OTS typecode,
/// C, 34 y, the LMS typecode and 5 path values.
mod case_1 {
    pub const LMS_SIG_LEN: usize = 12 + 32 * 35 + 32 * 5;
    pub const SIG_0: usize = 4;
    pub const PUB_1: usize = SIG_0 + LMS_SIG_LEN;
    pub const SIG_1: usize = PUB_1 + 56;
    pub const LEN: usize = SIG_1 + LMS_SIG_LEN;
    /// Within an LMS signature.
    pub const Q: usize = 0;
    pub const LMOTS_TYPE: usize = 4;
    pub const C: usize = 8;
    pub const Y: usize = 40;
    pub const LMS_TYPE: usize = 8 + 32 * 35;
    pub const PATH: usize = LMS_TYPE + 4;
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// The message in pieces of every size, with empty pieces among them, through a worker in a
/// box, and what the worker says of a wrong message and of none.
#[test]
fn the_message_in_pieces() {
    for HSSVector { pk, msg, sig } in [rfc8554_test_case_1(), rfc9858_test_case(2)] {
        let pk = hss(&pk);
        for size in [1, 2, 31, 64, 65, msg.len()] {
            let mut verifier = pk.create_verifier_for(&sig, ()).unwrap();
            for piece in msg.chunks(size) {
                verifier.do_update(piece);
                verifier.do_update(&[]);
            }
            verifier.do_verify_final().unwrap();
        }
        let mut verifier = pk.create_verifier_for(&sig, ()).unwrap();
        verifier.do_update(&msg);
        let verifier: Box<dyn SignatureFirstVerifier + '_> = Box::new(verifier);
        verifier.do_verify_final_boxed().unwrap();

        let mut verifier = pk.create_verifier_for(&sig, ()).unwrap();
        verifier.do_update(b"this is the wrong message");
        assert_eq!(verifier.do_verify_final(), FAILED);
        assert_eq!(pk.create_verifier_for(&sig, ()).unwrap().do_verify_final(), FAILED);
        // A message given twice is another message.
        let mut verifier = pk.create_verifier_for(&sig, ()).unwrap();
        verifier.do_update(&msg);
        verifier.do_update(&msg);
        assert_eq!(verifier.do_verify_final(), FAILED);

        // The same through the LMS key of the last level, which for one level is the key's.
        if pk.levels() == 1 {
            let lms = pk.lms_public_key();
            let mut verifier = lms.create_verifier_for(&sig[4..], ()).unwrap();
            for piece in msg.chunks(5) {
                verifier.do_update(piece);
            }
            let verifier: Box<dyn SignatureFirstVerifier + '_> = Box::new(verifier);
            verifier.do_verify_final_boxed().unwrap();
            assert_eq!(lms.create_verifier_for(&sig[4..], ()).unwrap().do_verify_final(), FAILED);
        }
    }
}

/// An empty message has a signature like any other: RFC 9858's first vector does not verify
/// over it, which is all that can be said without a signer.
#[test]
fn the_empty_message_is_a_message() {
    let HSSVector { pk, sig, .. } = rfc9858_test_case(1);
    assert_eq!(verify(&hss(&pk), b"", &sig), FAILED);
}

/// RFC 8554, Section 6.3: "if Nspk+1 is not equal to the number of levels L in pub: return
/// INVALID".
#[test]
fn nspk_is_one_less_than_the_levels() {
    let HSSVector { pk, msg, sig } = rfc8554_test_case_1();
    verify(&hss(&pk), &msg, &sig).unwrap();
    for nspk in [0, 2, 3, 7, 8, 0x0100_0001, u32::MAX] {
        let mut changed = sig.clone();
        put_u32(&mut changed, 0, nspk);
        assert!(is_decoding_error(verify(&hss(&pk), &msg, &changed), "Nspk"), "Nspk {nspk}");
    }
    // The same signature under the key with another L.
    for levels in [1, 3, 8] {
        let mut other = pk.clone();
        put_u32(&mut other, 0, levels);
        assert!(is_decoding_error(verify(&hss(&other), &msg, &sig), "Nspk"), "L {levels}");
    }
    // One level: the signature of the last level alone, under its key as an HSS key, verifies
    // with Nspk of 0 and with no other.
    let mut pk_1 = 1u32.to_be_bytes().to_vec();
    pk_1.extend_from_slice(&sig[case_1::PUB_1..case_1::SIG_1]);
    let mut sig_1 = 0u32.to_be_bytes().to_vec();
    sig_1.extend_from_slice(&sig[case_1::SIG_1..]);
    verify(&hss(&pk_1), &msg, &sig_1).unwrap();
    put_u32(&mut sig_1, 0, 1);
    assert!(is_decoding_error(verify(&hss(&pk_1), &msg, &sig_1), "Nspk"));
}

/// A signature cut short anywhere is refused for its length, before any hash is computed, and
/// so is one with anything after it.
#[test]
fn a_signature_of_another_length_is_refused() {
    let mut vectors = vec![rfc8554_test_case_1(), rfc9858_test_case(4), rfc9858_test_case(3)];
    // Three levels.
    let case = depth_cases("depth_1.txt").pop().unwrap();
    assert_eq!(case.depth, 3);
    vectors.push(HSSVector { pk: case.pk, msg: case.msg, sig: case.sigs[0].clone() });

    for HSSVector { pk, msg, sig } in vectors {
        let pk = hss(&pk);
        verify(&pk, &msg, &sig).unwrap();
        for len in 0..sig.len() {
            assert!(is_length_error(verify(&pk, &msg, &sig[..len])), "{len} of {}", sig.len());
        }
        for extra in [1, 2, 4, 56, 1292, sig.len()] {
            let mut longer = sig.clone();
            longer.resize(sig.len() + extra, 0);
            assert!(is_length_error(verify(&pk, &msg, &longer)), "{extra} more");
            // Not zeros either: the signature again.
            longer[sig.len()..].copy_from_slice(&sig[..extra]);
            assert!(is_length_error(verify(&pk, &msg, &longer)), "{extra} more");
        }
        // Longer than any signature of the algorithm, whatever it holds.
        assert!(is_length_error(verify(&pk, &msg, &vec![0u8; HSS_MAX_SIG_LEN + 1])));
        assert!(is_length_error(verify(&pk, &msg, &vec![0xFFu8; HSS_MAX_SIG_LEN + 1])));

        if pk.levels() == 1 {
            let (lms, sig) = (pk.lms_public_key(), &sig[4..]);
            assert_eq!(sig.len(), lms.sig_len());
            verify_lms(lms, &msg, sig).unwrap();
            for len in 0..sig.len() {
                assert!(is_length_error(verify_lms(lms, &msg, &sig[..len])), "LMS, {len}");
            }
            for extra in [1, 4, 24, 32] {
                let mut longer = sig.to_vec();
                longer.resize(sig.len() + extra, 0);
                assert!(is_length_error(verify_lms(lms, &msg, &longer)), "LMS, {extra} more");
            }
            assert!(is_length_error(verify_lms(lms, &msg, &vec![0u8; LMS_MAX_SIG_LEN + 1])));
        }
    }
}

/// RFC 8554, Algorithm 6a, steps 2c and 2g: the signature's typecodes are the public key's.
/// The sets tried include those with the lengths of the key's own, under which every part of
/// the signature would be where it was.
#[test]
fn a_signature_of_another_parameter_set_is_refused() {
    let HSSVector { pk, msg, sig } = rfc8554_test_case_1();
    let pk = hss(&pk);
    for level in [case_1::SIG_0, case_1::SIG_1] {
        // LMOTS_SHA256_N32_W8 is 4. 0xC is LMOTS_SHAKE_N32_W8; 0, 0x11 and the private-use
        // identifiers are no set at all.
        for lmots_type in [0xC, 3, 8, 0, 0x11, 0x0400_0000, 0xDDDD_DDDD, u32::MAX] {
            let mut changed = sig.clone();
            put_u32(&mut changed, level + case_1::LMOTS_TYPE, lmots_type);
            assert!(
                is_decoding_error(verify(&pk, &msg, &changed), "LM-OTS parameter set"),
                "LM-OTS typecode {lmots_type:#x} at {level}"
            );
        }
        // LMS_SHA256_M32_H5 is 5. 0xF is LMS_SHAKE_M32_H5.
        for lms_type in [0xF, 6, 0xA, 0, 4, 0x19, 0x0500_0000, 0xDDDD_DDDD, u32::MAX] {
            let mut changed = sig.clone();
            put_u32(&mut changed, level + case_1::LMS_TYPE, lms_type);
            assert!(
                is_decoding_error(verify(&pk, &msg, &changed), "LMS parameter set"),
                "LMS typecode {lms_type:#x} at {level}"
            );
        }
    }
    // The same of a bare LMS signature.
    let HSSVector { pk, msg, sig } = rfc9858_test_case(3);
    let (pk, sig) = (LMSPublicKey::from_bytes(&pk[4..]).unwrap(), &sig[4..]);
    verify_lms(&pk, &msg, sig).unwrap();
    // LMOTS_SHAKE_N32_W8, 0xC, to LMOTS_SHA256_N32_W8.
    let mut changed = sig.to_vec();
    put_u32(&mut changed, case_1::LMOTS_TYPE, 4);
    assert!(is_decoding_error(verify_lms(&pk, &msg, &changed), "LM-OTS parameter set"));
    // LMS_SHAKE_M32_H5, 0xF, to LMS_SHA256_M32_H5.
    let mut changed = sig.to_vec();
    put_u32(&mut changed, case_1::LMS_TYPE, 5);
    assert!(is_decoding_error(verify_lms(&pk, &msg, &changed), "LMS parameter set"));
}

/// RFC 8554, Algorithm 6a, step 2i: "If q >= 2^h ... return INVALID."
#[test]
fn q_is_a_leaf_of_the_tree() {
    // h of 5 at both levels: the leaves are 0 to 31.
    let HSSVector { pk, msg, sig } = rfc8554_test_case_1();
    let pk = hss(&pk);
    for level in [case_1::SIG_0, case_1::SIG_1] {
        let q = u32::from_be_bytes(sig[level..level + 4].try_into().unwrap());
        assert!(q < 32);
        for bad in [32, 32 + q, 64 + q, 33, 1 << 25, 1 << 26, (1 << 31) + q, u32::MAX] {
            let mut changed = sig.clone();
            put_u32(&mut changed, level + case_1::Q, bad);
            assert!(is_decoding_error(verify(&pk, &msg, &changed), "q is not a leaf"), "q {bad}");
        }
        // Another leaf of the tree is a leaf, and not the one that signed.
        for other in [(q + 1) % 32, 31 - q, q ^ 16] {
            let mut changed = sig.clone();
            put_u32(&mut changed, level + case_1::Q, other);
            assert_eq!(verify(&pk, &msg, &changed), FAILED, "q {other}");
        }
    }
    // h of 20.
    let HSSVector { pk, msg, sig } = rfc9858_test_case(4);
    let pk = hss(&pk);
    for (bad, refused) in [((1 << 20) - 1, false), (1 << 20, true), ((1 << 20) + 1, true)] {
        let mut changed = sig.clone();
        put_u32(&mut changed, 4, bad);
        let result = verify(&pk, &msg, &changed);
        if refused {
            assert!(is_decoding_error(result, "q is not a leaf"), "q {bad}");
        } else {
            assert_eq!(result, FAILED, "q {bad}");
        }
    }
}

/// SP 800-208, Section 4: "the hash function used for the tree at level 0 shall be used for
/// every LMS tree at every other level", and within a tree for its LM-OTS keys.
#[test]
fn one_hash_function_throughout_an_hss_instance() {
    let HSSVector { pk, msg, sig } = rfc8554_test_case_1();
    let pk = hss(&pk);
    let other_hash = "hash function is not that of the tree at level 0";
    // pub[1] as a key of SHAKE256/256: LMS_SHAKE_M32_H5 with LMOTS_SHAKE_N32_W8, of the
    // lengths of the key it replaces, so that nothing else in the signature moves.
    let mut changed = sig.clone();
    put_u32(&mut changed, case_1::PUB_1, 0xF);
    put_u32(&mut changed, case_1::PUB_1 + 4, 0xC);
    assert!(is_decoding_error(verify(&pk, &msg, &changed), other_hash));
    // pub[1] as a key of SHA-256/192, LMS_SHA256_M24_H5 with LMOTS_SHA256_N24_W8, and a
    // signature of its length after it.
    let mut changed = sig[..case_1::PUB_1].to_vec();
    changed.extend_from_slice(&[0, 0, 0, 0xA, 0, 0, 0, 8]);
    changed.extend_from_slice(&[0x55; 16 + 24]);
    changed.extend_from_slice(&[0x55; 12 + 24 * 27 + 24 * 5]);
    assert!(is_decoding_error(verify(&pk, &msg, &changed), other_hash));
    // pub[1] with a tree of SHA-256 over LM-OTS keys of SHAKE256/256.
    let mut changed = sig.clone();
    put_u32(&mut changed, case_1::PUB_1 + 4, 0xC);
    assert!(is_decoding_error(verify(&pk, &msg, &changed), "LMS and LM-OTS hash functions"));
    // pub[1] of no parameter set of SP 800-208.
    for lms_type in [0, 4, 0x19, 0xDDDD_DDDD] {
        let mut changed = sig.clone();
        put_u32(&mut changed, case_1::PUB_1, lms_type);
        assert!(is_decoding_error(verify(&pk, &msg, &changed), "a public key is not of an LMS"));
    }
    for lmots_type in [0, 0x11, 0xDDDD_DDDD] {
        let mut changed = sig.clone();
        put_u32(&mut changed, case_1::PUB_1 + 4, lmots_type);
        assert!(is_decoding_error(verify(&pk, &msg, &changed), "not an LM-OTS parameter set"));
    }
    // pub[1] of another set of the same hash function, LMS_SHA256_M32_H10, is a key, and the
    // signature below it is not of its set.
    let mut changed = sig.clone();
    put_u32(&mut changed, case_1::PUB_1, 6);
    assert!(is_decoding_error(verify(&pk, &msg, &changed), "not the LMS parameter set"));
}

/// Every signed public key of an HSS signature is verified: a change to the signature of
/// pub[1], or to pub[1], is refused where the verifier is made, and a change to the last
/// signature at its final.
#[test]
fn every_level_is_verified() {
    let HSSVector { pk, msg, sig } = rfc8554_test_case_1();
    assert_eq!(sig.len(), case_1::LEN);
    let pk = hss(&pk);
    let hashed = [
        case_1::C,
        case_1::C + 31,
        case_1::Y,
        case_1::Y + 32 * 34 - 1,
        case_1::PATH,
        case_1::PATH + 32 * 5 - 1,
    ];
    for at in hashed {
        let mut changed = sig.clone();
        changed[case_1::SIG_0 + at] ^= 0x80;
        assert_eq!(verify(&pk, &msg, &changed), FAILED, "sig[0] byte {at}");
        assert_eq!(pk.create_verifier_for(&changed, ()).err(), FAILED.err(), "sig[0] byte {at}");

        let mut changed = sig.clone();
        changed[case_1::SIG_1 + at] ^= 0x80;
        assert_eq!(verify(&pk, &msg, &changed), FAILED, "sig[1] byte {at}");
        let mut verifier = pk.create_verifier_for(&changed, ()).unwrap();
        verifier.do_update(&msg);
        assert_eq!(verifier.do_verify_final(), FAILED, "sig[1] byte {at}");
    }
    // pub[1]: its I and each end of its T[1].
    for at in [8, 23, 24, 55] {
        let mut changed = sig.clone();
        changed[case_1::PUB_1 + at] ^= 1;
        assert_eq!(pk.create_verifier_for(&changed, ()).err(), FAILED.err(), "pub[1] byte {at}");
    }
    // The two signatures the other way round: each is a signature, of something else.
    let mut swapped = sig.clone();
    swapped[case_1::SIG_0..case_1::PUB_1].copy_from_slice(&sig[case_1::SIG_1..]);
    swapped[case_1::SIG_1..].copy_from_slice(&sig[case_1::SIG_0..case_1::PUB_1]);
    assert_eq!(verify(&pk, &msg, &swapped), FAILED);
}

/// The bits to change of a string of `bits`: one in `stride`, or with debug assertions on,
/// where a hash costs some twenty times as much, one in `debug_stride`. An odd stride takes
/// the sweep through every bit position of a byte.
fn swept(bits: usize, stride: usize, debug_stride: usize) -> impl Iterator<Item = usize> {
    assert!(stride % 2 == 1 && debug_stride % 2 == 1);
    (0..bits).step_by(if cfg!(debug_assertions) { debug_stride } else { stride })
}

/// No signature with a bit changed verifies, under HSS or as an LMS signature: every bit of
/// RFC 9858's fourth vector (one level, W4), and bits throughout bc-java's three-level
/// signature.
#[test]
fn a_changed_bit_of_the_signature_is_refused() {
    let HSSVector { pk, msg, sig } = rfc9858_test_case(4);
    let pk = hss(&pk);
    let mut changed = sig.clone();
    let mut tried = 0;
    for bit in swept(sig.len() * 8, 1, 61) {
        changed[bit / 8] ^= 0x80 >> (bit % 8);
        assert!(pk.verify(&msg, (), &changed).is_err(), "bit {bit}");
        changed[bit / 8] ^= 0x80 >> (bit % 8);
        tried += 1;
    }
    assert_eq!(changed, sig);
    assert_eq!(tried, if cfg!(debug_assertions) { 229 } else { 1744 * 8 });
    for bit in swept((sig.len() - 4) * 8, 7, 61) {
        changed[4 + bit / 8] ^= 0x80 >> (bit % 8);
        assert!(verify_lms(pk.lms_public_key(), &msg, &changed[4..]).is_err(), "LMS, bit {bit}");
        changed[4 + bit / 8] ^= 0x80 >> (bit % 8);
    }

    let case = depth_cases("depth_1.txt").pop().unwrap();
    assert_eq!((case.depth, case.sigs[0].len()), (3, 9272));
    let (pk, sig) = (hss(&case.pk), &case.sigs[0]);
    let mut changed = sig.clone();
    for bit in swept(sig.len() * 8, 61, 487) {
        changed[bit / 8] ^= 0x80 >> (bit % 8);
        assert!(verify(&pk, &case.msg, &changed).is_err(), "bit {bit}");
        changed[bit / 8] ^= 0x80 >> (bit % 8);
    }
}

/// No signature verifies under a key with a bit changed, where the changed key is a key at
/// all, and none over a message with a bit changed: every bit of the key and message of RFC
/// 9858's fourth vector, and bits throughout those of two W8 vectors, SHAKE256 and two levels.
#[test]
fn a_changed_bit_of_the_key_or_the_message_is_refused() {
    let vectors =
        [(rfc9858_test_case(4), 1), (rfc9858_test_case(3), 13), (rfc8554_test_case_1(), 13)];
    for (HSSVector { pk, msg, sig }, stride) in vectors {
        verify(&hss(&pk), &msg, &sig).unwrap();
        let (mut keys, mut not_keys) = (0, 0);
        for bit in swept(pk.len() * 8, stride, 13) {
            let mut changed = pk.clone();
            changed[bit / 8] ^= 0x80 >> (bit % 8);
            // A change to L or a typecode may leave no key.
            let Ok(changed) = HSSPublicKey::from_bytes(&changed) else {
                assert!(bit < 96, "bit {bit} is of I or T[1]");
                not_keys += 1;
                continue;
            };
            let result = changed.verify(&msg, (), &sig);
            assert!(result.is_err(), "key bit {bit}");
            // I and T[1] are hashed and compared, and a change to either is a failure to
            // verify.
            if bit >= 96 {
                assert_eq!(result, FAILED, "key bit {bit}");
            }
            keys += 1;
        }
        assert!(keys >= (pk.len() - 12) * 8 / if cfg!(debug_assertions) { 13 } else { stride });
        assert!(not_keys > 0);

        let pk = hss(&pk);
        for bit in swept(msg.len() * 8, stride, 13) {
            let mut changed = msg.clone();
            changed[bit / 8] ^= 0x80 >> (bit % 8);
            assert_eq!(pk.verify(&changed, (), &sig), FAILED, "message bit {bit}");
        }
        assert_eq!(verify(&pk, &msg[..msg.len() - 1], &sig), FAILED);
    }
}

/// An LMS signature is not an HSS signature, nor the other way about, under the same tree.
#[test]
fn lms_and_hss_signatures_are_not_one_anothers() {
    for number in 1..=4 {
        let HSSVector { pk, msg, sig } = rfc9858_test_case(number);
        let hss_pk = hss(&pk);
        let lms_pk = LMSPublicKey::from_bytes(&pk[4..]).unwrap();
        verify(&hss_pk, &msg, &sig).unwrap();
        verify_lms(&lms_pk, &msg, &sig[4..]).unwrap();
        // The HSS signature, with its Nspk, as an LMS signature, and the LMS signature, without
        // one, as an HSS signature: four bytes too long and four too short, with q where a
        // typecode or Nspk is looked for.
        assert!(is_decoding_error(verify_lms(&lms_pk, &msg, &sig), "LM-OTS parameter set"));
        assert!(is_decoding_error(verify(&hss_pk, &msg, &sig[4..]), "Nspk"));
        // With a q of 0, which is the Nspk of one level, the typecodes are in the wrong place.
        let mut first_leaf = sig[4..].to_vec();
        put_u32(&mut first_leaf, 0, 0);
        assert!(is_decoding_error(verify(&hss_pk, &msg, &first_leaf), "LM-OTS parameter set"));
        assert!(is_length_error(verify(&hss_pk, &msg, &[])));
        assert!(is_length_error(verify_lms(&lms_pk, &msg, &[])));
    }
    // A signature of one key is not one of another key of the same sets.
    let (first, second) = (rfc9858_test_case(1), rfc8554_test_case_1());
    assert!(verify(&hss(&second.pk), &first.msg, &first.sig).is_err());
    let mut other = first.pk.clone();
    other[51] ^= 1;
    assert_eq!(verify(&hss(&other), &first.msg, &first.sig), FAILED);
}
