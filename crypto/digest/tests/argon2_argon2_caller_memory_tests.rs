//! Argon2id over working memory the caller supplies: the part of the module that exists with and
//! without the `alloc` feature, so this file runs in both configurations. RFC 9106 Section 5.3's
//! vector, BC Java's answers, the limits of Section 3.1 and the wiping of the memory.

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;
use bouncycastle_digest::argon2::{ARGON2ID_NAME, Argon2Params, Argon2id, DEFAULT_MAX_WORK_LEN};

#[path = "argon2_common/mod.rs"]
mod common;
use common::{
    RFC_9106_PASSWORD, RFC_9106_SALT, RFC_9106_TAG, password, rfc_9106, rfc_9106_secret, stale,
};
#[path = "argon2_vectors/mod.rs"]
mod vectors;
use vectors::{VECTORS, input};

/// With memory one byte longer than needed and dirty: what is used is wiped, what is not is left
/// alone.
#[test]
fn rfc_9106_section_5_3() {
    let secret = rfc_9106_secret();
    let argon2 = rfc_9106(&secret);
    let work_len = argon2.params().work_len();
    let mut work = vec![0xEEu8; work_len + 1];
    let mut tag = stale::<32>();
    let written = argon2.derive_key_with_memory_out(
        &password(&RFC_9106_PASSWORD),
        &RFC_9106_SALT,
        32,
        &mut work,
        &mut tag,
    );
    assert_eq!(written, Ok(32));
    assert_eq!(tag.ref_to_bytes(), hex_decode(RFC_9106_TAG).unwrap());
    assert!(work[..work_len].iter().all(|b| *b == 0));
    assert_eq!(work[work_len], 0xEE);
}

/// Lanes 1, 2, 3, 4 and 8, passes 1 to 4, memory that is and is not a multiple of 4p, tags either
/// side of 64 bytes and up to 1024, an empty password, and segments past one address block.
#[test]
fn bc_java_answers() {
    for (i, (m, t, p, [pw_len, s_len, k_len, x_len], expected)) in VECTORS.iter().enumerate() {
        let expected = hex_decode(expected).unwrap();
        let params = Argon2Params::new(*m, *t, *p).unwrap();
        let (k, x) = (input(2, *k_len), input(3, *x_len));
        let k = KeyMaterial::<200>::from_bytes_as_type(&k, KeyType::Unknown).unwrap();
        let mut argon2 = Argon2id::new(params);
        if *k_len > 0 {
            argon2 = argon2.with_secret(&k).unwrap();
        }
        // Associated data of no length is left out of half of the rows that have it, and given
        // empty in the others.
        if *x_len > 0 || i % 2 == 0 {
            argon2 = argon2.with_associated_data(&x);
        }
        let mut work = vec![0xEEu8; params.work_len()];
        let mut tag = KeyMaterial::<1024>::new();
        let written = argon2.derive_key_with_memory_out(
            &password(&input(0, *pw_len)),
            &input(1, *s_len),
            expected.len(),
            &mut work,
            &mut tag,
        );
        assert_eq!(written, Ok(expected.len()), "row {i}");
        assert_eq!(tag.ref_to_bytes(), expected, "row {i}");
        assert!(work.iter().all(|b| *b == 0), "row {i}");
    }
}

/// Section 3.1: p "from 1 to 2^(24)-1", m "from 8*p to 2^(32)-1", t "from 1 to 2^(32)-1".
#[test]
fn the_parameter_limits() {
    let refused = |m, t, p, what| {
        assert_eq!(Argon2Params::new(m, t, p), Err(KDFError::InvalidLength(what)), "{m} {t} {p}");
    };
    let bad_p = "p must be from 1 to 2^24 - 1";
    refused(8, 1, 0, bad_p);
    refused(u32::MAX, 1, 1 << 24, bad_p);
    refused(u32::MAX, 1, u32::MAX, bad_p);
    let bad_m = "m must be at least 8 * p";
    refused(0, 1, 1, bad_m);
    refused(7, 1, 1, bad_m);
    refused(31, 1, 4, bad_m);
    refused(8 * ((1 << 24) - 1) - 1, 1, (1 << 24) - 1, bad_m);
    refused(8, 0, 1, "t must be at least 1");

    for (m, t, p) in [(8, 1, 1), (32, 1, 4), (8, u32::MAX, 1)] {
        let params = Argon2Params::new(m, t, p).unwrap();
        assert_eq!((params.m(), params.t(), params.p()), (m, t, p));
        assert_eq!(params.work_len(), m as usize * 1024);
    }
    // m' = 4 * p * floor (m / 4p), and m itself is kept, being an input of H_0.
    for (m, blocks) in [(32, 32), (47, 32), (48, 48), (49, 48)] {
        let params = Argon2Params::new(m, 1, 4).unwrap();
        assert_eq!((params.m(), params.work_len()), (m, blocks * 1024));
    }
    #[cfg(target_pointer_width = "64")]
    {
        let most = Argon2Params::new(u32::MAX, 1, (1 << 24) - 1).unwrap();
        let (m, p) = (u64::from(u32::MAX), (1u64 << 24) - 1);
        assert_eq!(most.work_len() as u64, m / (4 * p) * (4 * p) * 1024);
    }
}

/// Section 4's two options.
#[test]
fn the_recommended_parameters() {
    let [first, second] = [Argon2Params::FIRST_RECOMMENDED, Argon2Params::SECOND_RECOMMENDED];
    assert_eq!(first, Argon2Params::new(1 << 21, 1, 4).unwrap());
    assert_eq!(first.work_len(), 2 * 1024 * 1024 * 1024);
    assert_eq!(second, Argon2Params::new(1 << 16, 3, 4).unwrap());
    assert_eq!(second.work_len(), 64 * 1024 * 1024);
}

#[test]
fn bad_requests_are_refused_with_the_buffer_zeroized() {
    let p = password(b"a password");
    let params = Argon2Params::new(8, 1, 1).unwrap();
    let argon2 = Argon2id::new(params);
    let mut work = vec![0xEEu8; params.work_len()];

    let mut tag = stale::<64>();
    let short = params.work_len() - 1;
    assert_eq!(
        argon2.derive_key_with_memory_out(&p, b"salt", 32, &mut work[..short], &mut tag),
        Err(KDFError::InvalidLength("the working memory is shorter than work_len"))
    );
    assert_eq!((tag.key_type(), tag.key_len()), (KeyType::Zeroized, 0));

    // Section 3.1: "from 4 to 2^(32)-1".
    let mut cases = vec![
        (0, "the tag must be at least 4 bytes"),
        (3, "the tag must be at least 4 bytes"),
        (65, "the output buffer cannot hold the tag"),
    ];
    #[cfg(target_pointer_width = "64")]
    cases.extend([
        (u32::MAX as usize, "the output buffer cannot hold the tag"),
        (u32::MAX as usize + 1, "the tag must be at most 2^32 - 1 bytes"),
    ]);
    for (len, what) in cases {
        work.fill(0xEE);
        let mut tag = stale::<64>();
        assert_eq!(
            argon2.derive_key_with_memory_out(&p, b"salt", len, &mut work, &mut tag),
            Err(KDFError::InvalidLength(what)),
            "{len}"
        );
        assert_eq!((tag.key_type(), tag.key_len()), (KeyType::Zeroized, 0), "{len}");
        assert!(work.iter().all(|b| *b == 0), "the working memory is wiped on a refusal too");
    }
    for len in [4, 64] {
        let mut tag = stale::<64>();
        assert_eq!(
            argon2.derive_key_with_memory_out(&p, b"salt", len, &mut work, &mut tag),
            Ok(len)
        );
        assert_eq!(tag.key_len(), len);
    }
    // The memory limit is the allocating path's: it does not bound memory the caller supplies.
    assert_eq!(
        argon2.with_max_work_len(1).derive_key_with_memory_out(&p, b"s", 32, &mut work, &mut tag),
        Ok(32)
    );
}

/// An empty secret value is the same function as none, and refused so that one that failed to load
/// is noticed.
#[test]
fn an_empty_secret_is_refused() {
    let argon2 = Argon2id::new(Argon2Params::new(8, 1, 1).unwrap());
    let refused = |secret: &dyn KeyMaterialTrait| {
        assert_eq!(
            argon2.with_secret(secret).err(),
            Some(KDFError::InvalidLength("the secret value is empty"))
        );
    };
    refused(&KeyMaterial::<32>::new());
    refused(&KeyMaterial::<0>::new());
    let one = KeyMaterial::<1>::from_bytes_as_type(&[1], KeyType::MACKey).unwrap();
    assert!(argon2.with_secret(&one).is_ok());
}

/// Section 3.1: the salt, the secret value and the associated data "MUST have a length not greater
/// than 2^(32)-1 bytes". The 2^32 bytes are refused unread, so no memory is touched for them.
#[cfg(target_pointer_width = "64")]
#[test]
fn an_input_of_2_to_the_32_bytes_is_refused() {
    let long = vec![0u8; 1 << 32];
    let p = password(b"a password");
    let argon2 = Argon2id::new(Argon2Params::new(8, 1, 1).unwrap());
    let mut work = [0u8; 8192];
    for (argon2, salt) in [(argon2, &long[..]), (argon2.with_associated_data(&long), b"salt")] {
        let mut tag = stale::<32>();
        assert_eq!(
            argon2.derive_key_with_memory_out(&p, salt, 32, &mut work, &mut tag),
            Err(KDFError::InvalidLength("an input is longer than 2^32 - 1 bytes"))
        );
        assert_eq!(tag.key_len(), 0);
    }
}

/// Each input and each parameter changes the tag, `m` where the memory it gives is the same, and
/// so does the length, a shorter tag being no prefix.
#[test]
fn every_input_counts() {
    let k = KeyMaterial::<4>::from_bytes_as_type(b"salt", KeyType::MACKey).unwrap();
    let derive = |argon2: Argon2id<'_>, pw: &[u8], salt: &[u8], len: usize| {
        let mut work = vec![0u8; argon2.params().work_len()];
        let mut tag = KeyMaterial::<64>::new();
        argon2.derive_key_with_memory_out(&password(pw), salt, len, &mut work, &mut tag).unwrap();
        tag.ref_to_bytes()[..32].to_vec()
    };
    let new = |m, t, p| Argon2id::new(Argon2Params::new(m, t, p).unwrap());
    let base = new(16, 2, 1);
    let tags = [
        derive(base, b"password", b"salt", 32),
        derive(base, b"Password", b"salt", 32),
        derive(base, b"password", b"Salt", 32),
        derive(base, b"passwords", b"alt", 32),
        derive(base, b"password", b"", 32),
        derive(base.with_secret(&k).unwrap(), b"password", b"", 32),
        derive(base.with_associated_data(b"salt"), b"password", b"", 32),
        derive(base, b"password", b"salt", 33),
        derive(base, b"password", b"salt", 64),
        derive(new(17, 2, 1), b"password", b"salt", 32),
        derive(new(20, 2, 1), b"password", b"salt", 32),
        derive(new(16, 3, 1), b"password", b"salt", 32),
        derive(new(16, 2, 2), b"password", b"salt", 32),
    ];
    for (i, tag) in tags.iter().enumerate() {
        assert!(!tags[..i].contains(tag), "{i}");
    }
    assert_eq!(tags[0], derive(base, b"password", b"salt", 32));
}

/// The tag is `Unknown`, with no strength, whatever the password is typed as.
#[test]
fn the_output_claims_nothing_whatever_the_input() {
    let argon2 = Argon2id::new(Argon2Params::new(8, 1, 1).unwrap());
    let mut k = KeyMaterial::<64>::from_bytes_as_type(&[0x33; 64], KeyType::SharedSecret).unwrap();
    do_hazardous_operations(&mut k, |k| k.set_security_strength(SecurityStrength::_256bit))
        .unwrap();
    let mut tag = stale::<64>();
    argon2.derive_key_with_memory_out(&k, b"salt", 64, &mut [0; 8192], &mut tag).unwrap();
    assert_eq!(
        (tag.key_type(), tag.security_strength()),
        (KeyType::Unknown, SecurityStrength::None)
    );
}

#[test]
fn names_and_parameters() {
    assert_eq!(Argon2id::ALG_NAME, "Argon2id");
    assert_eq!(ARGON2ID_NAME, "Argon2id");
    assert_eq!(Argon2id::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(DEFAULT_MAX_WORK_LEN, 256 * 1024 * 1024);

    let params = Argon2Params::new(100, 2, 3).unwrap();
    let argon2 = Argon2id::new(params);
    assert_eq!(argon2.params(), params);
    assert_eq!(argon2.max_work_len(), DEFAULT_MAX_WORK_LEN);
    assert_eq!(argon2.max_threads().get(), 1, "no thread is started unasked");
    assert_eq!(argon2.with_max_work_len(1 << 20).max_work_len(), 1 << 20);
}
