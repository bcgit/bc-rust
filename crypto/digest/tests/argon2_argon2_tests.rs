//! Argon2id in working memory it allocates: the same answers, and the limit on that memory. What
//! the two forms share is in `argon2_argon2_caller_memory_tests`.

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::argon2::{Argon2Params, Argon2id};

#[path = "argon2_common/mod.rs"]
mod common;
use common::{
    RFC_9106_PASSWORD, RFC_9106_SALT, RFC_9106_TAG, password, rfc_9106, rfc_9106_secret, stale,
};

#[test]
fn rfc_9106_section_5_3() {
    let secret = rfc_9106_secret();
    let argon2 = rfc_9106(&secret);
    let mut tag = stale::<32>();
    let p = password(&RFC_9106_PASSWORD);
    assert_eq!(argon2.derive_key_out(&p, &RFC_9106_SALT, 32, &mut tag), Ok(32));
    assert_eq!(tag.ref_to_bytes(), hex_decode(RFC_9106_TAG).unwrap());
}

#[test]
fn the_limit_on_the_memory_allocated() {
    let p = password(b"a password");
    let over = "the parameters need more working memory than this instance allows";
    let cleared = |tag: &KeyMaterial<32>| (tag.key_type(), tag.key_len()) == (KeyType::Zeroized, 0);

    let params = Argon2Params::new(8, 1, 1).unwrap();
    let argon2 = Argon2id::new(params).with_max_work_len(params.work_len() - 1);
    let mut tag = stale::<32>();
    assert_eq!(argon2.derive_key_out(&p, b"s", 32, &mut tag), Err(KDFError::InvalidLength(over)));
    assert!(cleared(&tag));
    let argon2 = argon2.with_max_work_len(params.work_len());
    assert_eq!(argon2.derive_key_out(&p, b"s", 32, &mut tag), Ok(32));

    // The default limit, which the first recommended option needs more than.
    for params in [Argon2Params::FIRST_RECOMMENDED, Argon2Params::new((1 << 18) + 4, 1, 1).unwrap()]
    {
        let mut tag = stale::<32>();
        assert_eq!(
            Argon2id::new(params).derive_key_out(&p, b"s", 32, &mut tag),
            Err(KDFError::InvalidLength(over))
        );
        assert!(cleared(&tag));
    }
}

/// A request that will be refused does not reach the allocation, which for these parameters cannot
/// be made and is itself an error, not an abort. Whether 4 TiB can be reserved is the system's to
/// say, so where it can the derivation is not run.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_bad_request_is_refused_before_the_allocation() {
    let params = Argon2Params::new(u32::MAX, 1, 1).unwrap();
    let argon2 = Argon2id::new(params).with_max_work_len(usize::MAX);
    let p = password(b"a password");
    for (len, what) in
        [(3, "the tag must be at least 4 bytes"), (33, "the output buffer cannot hold the tag")]
    {
        let mut tag = stale::<32>();
        assert_eq!(
            argon2.derive_key_out(&p, b"s", len, &mut tag),
            Err(KDFError::InvalidLength(what))
        );
        assert_eq!(tag.key_len(), 0);
    }
    if Vec::<u8>::new().try_reserve_exact(params.work_len()).is_err() {
        let mut tag = stale::<32>();
        assert_eq!(
            argon2.derive_key_out(&p, b"s", 32, &mut tag),
            Err(KDFError::GenericError("the working memory could not be allocated"))
        );
        assert_eq!(tag.key_len(), 0, "the buffer is cleared when the allocation fails");
    }
}
