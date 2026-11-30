//! What a private key shows of itself: its type and a short identifier of its public key, never
//! anything secret. Every private key's `Debug` is [`fmt_private_key`], or
//! [`fmt_private_key_with_id`] where the key type derives the identifier with a hash of its own.

use core::fmt;

/// The length of a key identifier, in bytes.
pub const KEY_ID_LEN: usize = 20;

/// A short identifier for a key pair, for logs: `public`, the public key's standard encoding,
/// folded to 20 bytes by XOR, byte `i` of the input into byte `i mod 20` of the identifier.
/// Anyone holding the public key computes the same value.
///
/// # 🚨 Security Considerations 🚨
/// It tells keys apart in a log and no more. It is not a cryptographic hash: two keys with one
/// identifier are cheap to find, and for some key types a key with a chosen identifier is
/// trivial. Never authenticate a key by it.
pub fn public_key_id(public: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut id = [0u8; KEY_ID_LEN];
    for (i, byte) in public.iter().enumerate() {
        id[i % KEY_ID_LEN] ^= byte;
    }
    id
}

/// A private key's `Debug`: `key_type`, the type's name with its algorithm where it has
/// parameters, then in brackets the [`public_key_id`] of `public` in hex, or `no key` where the
/// key holds none (one made to be filled and not yet filled). `public` is what the key type
/// documents: the public key's encoding, or for RSA the modulus.
///
/// # Errors
/// The formatter's.
pub fn fmt_private_key(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    public: Option<&[u8]>,
) -> fmt::Result {
    fmt_private_key_with_id(f, key_type, public.map(public_key_id).as_ref())
}

/// [`fmt_private_key`] for a key type that derives its identifier itself, with a hash its
/// algorithm already has: `id` is shown as it is given. It is derived from public values only.
///
/// # Errors
/// The formatter's.
pub fn fmt_private_key_with_id(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    id: Option<&[u8; KEY_ID_LEN]>,
) -> fmt::Result {
    write!(f, "{key_type}")?;
    match id {
        None => f.write_str("(no key)"),
        Some(id) => {
            f.write_str("(")?;
            for byte in id {
                write!(f, "{byte:02x}")?;
            }
            f.write_str(")")
        }
    }
}
