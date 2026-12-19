//! The [`TicketProtector`] of this crate: tickets under AES-256-GCM.

use super::{MAX_TICKET_STATE_LEN, TicketProtector};
use crate::TLSError;
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::RNG;
use bouncycastle_symmetric::aes::AES256Key;
use bouncycastle_symmetric::modes::GCM;
use core::sync::atomic::{AtomicU32, Ordering};

/// The length of the identifier a ticket key is given, which its tickets begin with.
pub const TICKET_KEY_ID_LEN: usize = 8;

/// The length of AES-256-GCM's key.
const KEY_LEN: usize = 32;
/// The length of the IV, the whole of it random (SP 800-38D Section 8.2.2).
const IV_LEN: usize = 12;
/// The length of the tag.
const TAG_LEN: usize = 16;

/// How much longer than its state a ticket of [`AESGCMTicketProtector`] is: the key's
/// identifier, the IV and the tag.
pub const TICKET_OVERHEAD: usize = TICKET_KEY_ID_LEN + IV_LEN + TAG_LEN;

/// The longest ticket of [`AESGCMTicketProtector`].
pub const MAX_TICKET_LEN: usize = MAX_TICKET_STATE_LEN + TICKET_OVERHEAD;

/// The tickets that may be sealed under one key by all that hold it together: with IVs
/// from an RBG, "The total number of invocations of the authenticated encryption function
/// shall not exceed 2^32, including all IV lengths and all instances of the authenticated
/// encryption function with the given key" (SP 800-38D Section 8.3).
pub const MAX_SEALS_PER_KEY: u64 = 1 << 32;

/// The tickets an [`AESGCMTicketProtector`] seals under its key unless it is
/// [told otherwise](AESGCMTicketProtector::with_seal_limit): a sixteenth of
/// [`MAX_SEALS_PER_KEY`], which leaves the rest to the other servers that hold the key
/// and to this one started again.
pub const DEFAULT_SEAL_LIMIT: u32 = 1 << 28;

const _: () = assert!(DEFAULT_SEAL_LIMIT as u64 * 16 == MAX_SEALS_PER_KEY);

/// A ticket key and the identifier its tickets carry.
struct TicketKey {
    id: [u8; TICKET_KEY_ID_LEN],
    key: AES256Key<GCM>,
}

impl TicketKey {
    fn new(id: [u8; TICKET_KEY_ID_LEN], key: &KeyMaterial<KEY_LEN>) -> Result<Self, TLSError> {
        // The strict form: a key that is not a cipher key of 256 bits of strength is
        // refused.
        let key = AES256Key::<GCM>::from_key_material(key).map_err(|error| {
            TLSError::TicketProtection(match error {
                SymmetricCipherError::KeyMaterialError(_) => "the key is not an AES-256 key",
                // Among these, the AES self-test not having passed, under the cipher's
                // `fips` feature.
                _ => "the cipher refused the key",
            })
        })?;
        Ok(TicketKey { id, key })
    }
}

/// A [`TicketProtector`] under AES-256-GCM (SP 800-38D). A ticket is the key's
/// identifier, a random IV, the state encrypted, and the tag, which is over the
/// identifier as well: [`TICKET_OVERHEAD`] octets more than the state.
///
/// The keys are the caller's, as are their identifiers: an identifier is in every ticket
/// in the clear, says which key to open with, and is not made from the key. The
/// protector seals under its key and opens under that and, if it has
/// [one](Self::with_previous), the key before it, a different key, so that a key is
/// replaced without the tickets under it being lost: a server that is to change its key
/// makes a protector of the new key with the old one as its previous, and a
/// [`ServerConfig`](crate::server::ServerConfig) with it for the connections from then
/// on, while those there are keep the configuration they have. There being one key
/// before, a key is kept for a ticket's lifetime at least before the next replaces it,
/// or the tickets of the key before it stop opening while they are still good.
///
/// # 🚨 Security Considerations 🚨
/// - **A key seals a limited number of tickets**, [`MAX_SEALS_PER_KEY`] among all that
///   hold it. A protector counts its own and seals no more than its
///   [limit](Self::with_seal_limit), after which a server sends no tickets and its
///   connections go on. The count is the protector's: it starts again with a protector
///   made of the same key, in this process or another, and so the limits of all the
///   protectors ever made of a key are to add up to [`MAX_SEALS_PER_KEY`] at most.
/// - **Nothing says that a key is spent but [`seals_left`](Self::seals_left)**, which a
///   server is to watch. Every handshake a client completes takes a seal for each of its
///   tickets, a resumed one as a full one, so [`DEFAULT_SEAL_LIMIT`] is 2^27 handshakes at
///   the two tickets a server sends unless told otherwise. A key is replaced while it has
///   the seals left for the handshakes there will be until the next replacement.
/// - **Whoever holds a ticket key can open every ticket sealed under it** and resume its
///   sessions, and can make tickets a server takes. A key is from an approved RBG at 256
///   bits, kept as any long-term secret is, and replaced often: a ticket is good for its
///   lifetime, so a key and the one before it are held for twice that at least.
/// - **The IVs are the RNG's**, the one the connection was given: "an output string of
///   r(i) bits from an approved RBG with a sufficient security strength" (SP 800-38D
///   Section 8.2.2), and servers that share a key have RBGs seeded apart.
/// - On a target with no atomic compare-and-swap the count is read and then written:
///   seals made in an interruption between the two are not counted; give such a target a
///   lower limit if seals can nest.
pub struct AESGCMTicketProtector {
    current: TicketKey,
    previous: Option<TicketKey>,
    /// The tickets sealed under `current` by this protector.
    sealed: AtomicU32,
    seal_limit: u32,
}

impl AESGCMTicketProtector {
    /// A protector that seals and opens under `key`, whose tickets carry `id`.
    ///
    /// # Errors
    /// [`TLSError::TicketProtection`] if `key` is not a symmetric cipher key of 256 bits
    /// of security strength, or if the cipher refuses it for another reason, as it does
    /// under its `fips` feature when the AES self-test has not passed.
    pub fn new(id: [u8; TICKET_KEY_ID_LEN], key: &KeyMaterial<KEY_LEN>) -> Result<Self, TLSError> {
        Ok(AESGCMTicketProtector {
            current: TicketKey::new(id, key)?,
            previous: None,
            sealed: AtomicU32::new(0),
            seal_limit: DEFAULT_SEAL_LIMIT,
        })
    }

    /// Also opens the tickets that carry `id`, under `key`: the key before this one,
    /// which is to be another key than it.
    ///
    /// # Errors
    /// [`TLSError::TicketProtection`] as [`new`](Self::new), and
    /// [`TLSError::InvalidInput`] if `id` is this protector's own key's.
    pub fn with_previous(
        mut self,
        id: [u8; TICKET_KEY_ID_LEN],
        key: &KeyMaterial<KEY_LEN>,
    ) -> Result<Self, TLSError> {
        if id == self.current.id {
            return Err(TLSError::InvalidInput("two ticket keys have one identifier"));
        }
        self.previous = Some(TicketKey::new(id, key)?);
        Ok(self)
    }

    /// Seals `limit` tickets at most under the key, for a key that other servers hold
    /// too or that this one has sealed under before: see [`MAX_SEALS_PER_KEY`]. A limit
    /// of 0 is a protector that only opens.
    pub const fn with_seal_limit(mut self, limit: u32) -> Self {
        self.seal_limit = limit;
        self
    }

    /// The tickets this protector has still to seal before it seals no more.
    pub fn seals_left(&self) -> u32 {
        self.seal_limit.saturating_sub(self.sealed.load(Ordering::Relaxed))
    }

    /// Takes one of the seals the key has left, if it has one.
    fn take_seal(&self) -> bool {
        #[cfg(target_has_atomic = "32")]
        return count_exchanged(&self.sealed, self.seal_limit);
        #[cfg(not(target_has_atomic = "32"))]
        return count_stored(&self.sealed, self.seal_limit);
    }

    /// The key whose tickets carry `id`.
    fn key(&self, id: &[u8]) -> Option<&TicketKey> {
        core::iter::once(&self.current).chain(self.previous.as_ref()).find(|key| key.id == *id)
    }
}

/// Adds one to `sealed` if it is below `limit`, and says whether it did: a
/// compare-and-swap, so that no two seals take the same one.
#[cfg(target_has_atomic = "32")]
fn count_exchanged(sealed: &AtomicU32, limit: u32) -> bool {
    let mut count = sealed.load(Ordering::Relaxed);
    while count < limit {
        let next = count.wrapping_add(1);
        match sealed.compare_exchange_weak(count, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => count = now,
        }
    }
    false
}

/// [`count_exchanged`] for a target with no atomic compare-and-swap: the count is read
/// and then written.
#[cfg(any(not(target_has_atomic = "32"), test))]
fn count_stored(sealed: &AtomicU32, limit: u32) -> bool {
    let count = sealed.load(Ordering::Relaxed);
    if count < limit {
        sealed.store(count.wrapping_add(1), Ordering::Relaxed);
    }
    count < limit
}

/// The keys' identifiers and the count: nothing of the keys.
impl core::fmt::Debug for AESGCMTicketProtector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AESGCMTicketProtector")
            .field("current", &self.current.id)
            .field("previous", &self.previous.as_ref().map(|key| key.id))
            .field("seals_left", &self.seals_left())
            .finish()
    }
}

impl TicketProtector for AESGCMTicketProtector {
    fn seal_out(
        &self,
        rng: &mut dyn RNG,
        state: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, TLSError> {
        if state.len() > MAX_TICKET_STATE_LEN {
            return Err(TLSError::InvalidInput("a ticket's state is over its longest"));
        }
        let required = state.len() + TICKET_OVERHEAD;
        let out = out.get_mut(..required).ok_or(TLSError::OutputTooShort { required })?;
        // Counted before the key is used, and whether or not the sealing then fails.
        if !self.take_seal() {
            return Ok(None);
        }
        let (id, rest) = out.split_at_mut(TICKET_KEY_ID_LEN);
        let (iv, rest) = rest.split_at_mut(IV_LEN);
        let (body, tag) = rest.split_at_mut(state.len());
        id.copy_from_slice(&self.current.id);
        body.copy_from_slice(state);
        match self.current.key.encrypt_detached_inplace(rng, id, body) {
            Ok((nonce, _, sealed)) => {
                iv.copy_from_slice(&nonce);
                tag.copy_from_slice(&sealed);
                Ok(Some(required))
            }
            Err(error) => {
                // The state is not left where the ticket was to be.
                out.fill(0);
                Err(TLSError::TicketProtection(match error {
                    SymmetricCipherError::RNGError(_) => "the RNG failed",
                    _ => "the AEAD refused the ticket",
                }))
            }
        }
    }

    fn open_out(&self, ticket: &[u8], out: &mut [u8]) -> Result<Option<usize>, TLSError> {
        // A ticket of another length than one of these has, or under an identifier that
        // is no key's here, is someone else's.
        let Some(len) = ticket.len().checked_sub(TICKET_OVERHEAD) else {
            return Ok(None);
        };
        if len > MAX_TICKET_STATE_LEN {
            return Ok(None);
        }
        let out = out.get_mut(..len).ok_or(TLSError::OutputTooShort { required: len })?;
        let (id, rest) = ticket.split_at(TICKET_KEY_ID_LEN);
        let (iv, rest) = rest.split_at(IV_LEN);
        let (body, tag) = rest.split_at(len);
        let (Some(key), Ok(iv), Ok(tag)) =
            (self.key(id), <&[u8; IV_LEN]>::try_from(iv), <&[u8; TAG_LEN]>::try_from(tag))
        else {
            return Ok(None);
        };
        out.copy_from_slice(body);
        match key.key.decrypt_detached_inplace(iv, id, out, tag) {
            Ok(_) => Ok(Some(len)),
            // Not sealed under the key, or not as it was sealed.
            Err(SymmetricCipherError::AEADTagCheckFailed) => {
                out.fill(0);
                Ok(None)
            }
            Err(_) => {
                out.fill(0);
                Err(TLSError::TicketProtection("the AEAD refused the ticket"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::count_stored;
    use core::sync::atomic::{AtomicU32, Ordering};

    /// The count of a target with no compare-and-swap goes up by one a seal to the limit
    /// and no further, at the largest limit too.
    #[test]
    fn a_stored_count_stops_at_its_limit() {
        let sealed = AtomicU32::new(0);
        assert!(!count_stored(&sealed, 0));
        assert_eq!(sealed.load(Ordering::Relaxed), 0);
        for taken in 1..=3 {
            assert!(count_stored(&sealed, 3));
            assert_eq!(sealed.load(Ordering::Relaxed), taken);
        }
        assert!(!count_stored(&sealed, 3));
        assert_eq!(sealed.load(Ordering::Relaxed), 3);

        let sealed = AtomicU32::new(u32::MAX - 1);
        assert!(count_stored(&sealed, u32::MAX));
        assert!(!count_stored(&sealed, u32::MAX));
        assert_eq!(sealed.load(Ordering::Relaxed), u32::MAX);
    }
}
