//! What a private key made of two component keys shows as its identifier.

use bouncycastle_core::key_id::{KEY_ID_LEN, fmt_private_key_with_id};
use core::fmt::{self, Write};

/// An identifier in hex between its brackets, the end of what a private key's `Debug` writes
/// (`core::key_id::fmt_private_key_with_id`).
const SHOWN_ID_LEN: usize = 2 * KEY_ID_LEN + 2;

/// The last [`SHOWN_ID_LEN`] bytes written to it.
struct Tail([u8; SHOWN_ID_LEN]);

impl Write for Tail {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &byte in s.as_bytes() {
            self.0.copy_within(1.., 0);
            if let Some(last) = self.0.last_mut() {
                *last = byte;
            }
        }
        Ok(())
    }
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// The identifier `key`, a component's private key, shows in its `Debug`, or `None` where it
/// shows `no key`.
fn component_id(key: &dyn fmt::Debug) -> Option<[u8; KEY_ID_LEN]> {
    let mut tail = Tail([0u8; SHOWN_ID_LEN]);
    write!(tail, "{key:?}").ok()?;
    // Both brackets, so that an identifier of another length is not read as this one.
    let (b'(', rest) = tail.0.split_first()? else {
        return None;
    };
    let (b')', hex) = rest.split_last()? else {
        return None;
    };
    let mut id = [0u8; KEY_ID_LEN];
    for (byte, pair) in id.iter_mut().zip(hex.chunks_exact(2)) {
        let (&[high, low], _) = pair.split_first_chunk::<2>()?;
        *byte = (hex_digit(high)? << 4) | hex_digit(low)?;
    }
    Some(id)
}

/// The `Debug` of a private key that holds the private keys `first` and `second`: `key_type`,
/// then in brackets the XOR of the identifiers the two show, or `no key` where either holds
/// none.
///
/// The components' `Debug` is the one route to their public halves that passes no gate of the
/// `fips` feature and runs no hash (their `pub_key` is a gated service), so this prints the same
/// in every state of the FIPS 140-3 module, and runs no self-test.
pub(crate) fn fmt_private_key(
    f: &mut fmt::Formatter<'_>,
    key_type: impl fmt::Display,
    first: &dyn fmt::Debug,
    second: &dyn fmt::Debug,
) -> fmt::Result {
    let id = match (component_id(first), component_id(second)) {
        (Some(mut id), Some(other)) => {
            for (byte, other) in id.iter_mut().zip(other) {
                *byte ^= other;
            }
            Some(id)
        }
        _ => None,
    };
    fmt_private_key_with_id(f, key_type, id.as_ref())
}
