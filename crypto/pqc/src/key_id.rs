//! What an ML-KEM, ML-DSA, SLH-DSA or FrodoKEM key's `Debug` shows as its identifier.

use bouncycastle_core::key_id::{KEY_ID_LEN, fmt_private_key_with_id};
use bouncycastle_core::traits::XOFOneShot;
use bouncycastle_digest::sha3::SHAKE128;
use core::fmt;

/// A private key's `Debug`: `key_type`, then in brackets the first 20 bytes of SHAKE128 over
/// `pk_hash`, the hash of the public key that the key holds (ML-KEM's `H(ek)`, FIPS 203
/// Algorithm 16; ML-DSA's `tr`, FIPS 204 Algorithm 6; SLH-DSA's PK.root, the hypertree's root;
/// FrodoKEM's `pkh`), in
/// hex, or `no key` where that hash is all zero, which is a key never filled.
pub(crate) fn fmt_private_key(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    pk_hash: &[u8],
) -> fmt::Result {
    if pk_hash.iter().all(|&b| b == 0) {
        return fmt_private_key_with_id(f, key_type, None);
    }
    let mut id = [0u8; KEY_ID_LEN];
    SHAKE128::xof_out(pk_hash, &mut id);
    fmt_private_key_with_id(f, key_type, Some(&id))
}

/// A public key's `Debug`, where the algorithm has a hash of the public key: `key_type`, then in
/// brackets the identifier [`fmt_private_key`] shows for the matching private key.
pub(crate) fn fmt_public_key(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    pk_hash: &[u8],
) -> fmt::Result {
    fmt_private_key(f, key_type, pk_hash)
}
