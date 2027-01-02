//! A [`Transaction`] as octets, for a program that stops and goes on with the operation later.

use super::{MAX_PEER_VALUE_LEN, NONCE_LEN, PeerValue, Transaction};
use crate::asn1::{Error, ErrorKind};
use crate::cmp::error::CMPError;

/// The form written here, and the only one read.
const VERSION: u8 = 1;

/// # Storing an operation
///
/// [`to_stored_out`](Self::to_stored_out) writes an operation as octets, and
/// [`from_stored`](Self::from_stored) goes on with it, so that a client or a server that restarts
/// loses none. What that takes is the caller's:
///
/// * **Nobody else can write the octets.** They carry no MAC and no checksum: whoever changes them
///   decides which messages are accepted next.
/// * **There is one copy of an operation, and it is replaced** in the same step as what the message
///   led to (the certificate issued, the request queued). A copy from before a message accepts that
///   message a second time. It is stored after [`accept`](Self::accept) and after a nonce is
///   [renewed](Self::renew_nonce), before the message with that nonce is sent.
/// * **It is deleted at the end**, and the `transactionID` is remembered as used for as long as a
///   message of the operation can still come.
/// * **Time is the caller's to keep**: there is none in the octets, and they do not expire.
///
/// The octets are the format's version, the `transactionID`, this side's last `senderNonce`, the
/// peer's, and the nonce of a request whose response was delayed, each of which goes over the wire
/// in the clear: **there is no secret in them**, but a nonce that was not sent yet can be
/// read there. What the operation also needs is not in them and is kept beside them: which side this
/// is, the request, its key and whether it asked for `implicitConfirm`, who the peer has to be and
/// how it protects its messages, and a certificate that waits for its confirmation. The key of
/// KEM-based message protection is a secret and has no stored form, so that an operation under it
/// does not go on from these octets alone.
impl Transaction {
    /// The most octets of a stored operation.
    pub const MAX_STORED_LEN: usize = 4 + 2 * MAX_PEER_VALUE_LEN + 2 * NONCE_LEN;

    /// Writes the operation, as it is now, into the front of `out`, and returns the length, of at
    /// most [`MAX_STORED_LEN`](Self::MAX_STORED_LEN).
    /// [What the caller owes the octets](Self#storing-an-operation) goes with it.
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if `out` is too short, with nothing written.
    pub fn to_stored_out(&self, out: &mut [u8]) -> Result<usize, CMPError> {
        // By name and without `..`: a field added to an operation is stored here, or is known not
        // to have to be.
        let Transaction { transaction_id, sender_nonce, peer_nonce, delayed_nonce } = self;
        let id = transaction_id.as_bytes();
        let peer = peer_nonce.as_ref().map(PeerValue::as_bytes).unwrap_or_default();
        let delayed = delayed_nonce.as_ref().map(|nonce| &nonce[..]).unwrap_or_default();
        let parts: [&[u8]; 7] = [
            &[VERSION, length(id)],
            id,
            sender_nonce,
            &[length(peer)],
            peer,
            &[u8::from(delayed_nonce.is_some())],
            delayed,
        ];
        let required = parts.iter().map(|part| part.len()).sum();
        let mut rest = out
            .get_mut(..required)
            .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        for part in parts {
            let (here, after) = rest.split_at_mut(part.len());
            here.copy_from_slice(part);
            rest = after;
        }
        Ok(required)
    }

    /// As [`to_stored_out`](Self::to_stored_out), into a `Vec`.
    #[cfg(feature = "alloc")]
    pub fn to_stored(&self) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0; Self::MAX_STORED_LEN];
        // No operation is longer than that.
        let len = self.to_stored_out(&mut out).unwrap_or_default();
        out.truncate(len);
        out
    }

    /// The operation in `stored`, which is the one with `transaction_id`: that of the message that
    /// came in, or that the caller has kept it under.
    ///
    /// **That the octets are the last that were written for it is not checked**, and cannot be:
    /// [what the caller owes them](Self#storing-an-operation) is what keeps a message from being
    /// accepted twice.
    ///
    /// # Errors
    /// [`CMPError::StoredTransaction`] for another operation's, for octets that were cut or added
    /// to, for those of another version of the form, and for what no operation can be.
    pub fn from_stored(stored: &[u8], transaction_id: &[u8]) -> Result<Self, CMPError> {
        let transaction = read(stored).ok_or(CMPError::StoredTransaction)?;
        if transaction.transaction_id() != transaction_id {
            return Err(CMPError::StoredTransaction);
        }
        Ok(transaction)
    }
}

/// The length of an identifier or nonce, which is at most [`MAX_PEER_VALUE_LEN`].
fn length(value: &[u8]) -> u8 {
    const { assert!(MAX_PEER_VALUE_LEN <= 0xFF) };
    u8::try_from(value.len()).unwrap_or(u8::MAX)
}

fn read(stored: &[u8]) -> Option<Transaction> {
    let (&[VERSION, id_len], rest) = stored.split_first_chunk()? else {
        return None;
    };
    let (id, rest) = rest.split_at_checked(id_len.into())?;
    let transaction_id = PeerValue::new(id)?;
    let (&sender_nonce, rest) = rest.split_first_chunk()?;
    let (&peer_len, rest) = rest.split_first()?;
    let (peer, rest) = rest.split_at_checked(peer_len.into())?;
    let peer_nonce = match peer.len() {
        // Nothing was received: this side started the operation, with an identifier of its own.
        0 if id.len() == NONCE_LEN => None,
        NONCE_LEN.. => Some(PeerValue::new(peer)?),
        _ => return None,
    };
    let delayed_nonce = match rest.split_first()? {
        (0, []) => None,
        (1, nonce) => Some(nonce.try_into().ok()?),
        _ => return None,
    };
    Some(Transaction { transaction_id, sender_nonce, peer_nonce, delayed_nonce })
}
