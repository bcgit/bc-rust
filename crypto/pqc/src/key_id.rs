//! What an ML-KEM, ML-DSA, SLH-DSA or FrodoKEM private key's `Debug` shows as its identifier, and
//! a FrodoKEM, ML-KEM or ML-DSA public key's.

use bouncycastle_core::key_id::{KEY_ID_LEN, fmt_private_key_with_id};
use core::fmt;

/// A private key's `Debug`: `key_type`, then in brackets a 20-byte identifier in hex, or `no key`
/// where `pk_hash` is all zero, which is a key never filled. `pk_hash` is the hash of the public
/// key that the key holds (ML-KEM's `H(ek)`, FIPS 203 Algorithm 16; ML-DSA's `tr`, FIPS 204
/// Algorithm 6; SLH-DSA's PK.root, the hypertree's root; FrodoKEM's `pkh`).
///
/// The identifier is an XOR fold, as [`bouncycastle_core::key_id::public_key_id`] is, of the
/// running XOR of `pk_hash`: byte `i` of the identifier is the XOR of `x[j]` for every `j` equal
/// to `i` modulo 20, `x[j]` being the XOR of bytes `0..=j` of `pk_hash`. A plain fold of a hash
/// of 32 bytes or fewer would show a run of its bytes, which the private key's encoding holds
/// too. It runs no hash, so that it answers in every state of the FIPS module.
pub(crate) fn fmt_private_key(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    pk_hash: &[u8],
) -> fmt::Result {
    if pk_hash.iter().all(|&b| b == 0) {
        return fmt_private_key_with_id(f, key_type, None);
    }
    let mut id = [0u8; KEY_ID_LEN];
    let mut running = 0u8;
    for (i, byte) in pk_hash.iter().enumerate() {
        running ^= byte;
        id[i % KEY_ID_LEN] ^= running;
    }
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

/// A public key's `Debug`: `key_type`, then in brackets
/// [`public_key_id`](bouncycastle_core::key_id::public_key_id) of the key's encoding, which
/// `encoding` yields in order, a piece at a time. It runs no hash, so it answers in every state
/// of the FIPS module, and so it is not the identifier the matching private key shows, which
/// is folded from the hash of the public key that the private key holds.
pub(crate) fn fmt_public_key_encoding(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    encoding: impl FnOnce(&mut dyn FnMut(&[u8])),
) -> fmt::Result {
    let mut id = [0u8; KEY_ID_LEN];
    let mut at = 0usize;
    encoding(&mut |piece: &[u8]| {
        for byte in piece {
            id[at % KEY_ID_LEN] ^= byte;
            at += 1;
        }
    });
    fmt_private_key_with_id(f, key_type, Some(&id))
}
