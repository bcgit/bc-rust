//! The transcript hash (RFC 9846 Section 4.1), which "is computed by hashing the
//! concatenation of each included handshake message, including the handshake message
//! header carrying the handshake message type and length fields, but not including record
//! layer headers".

use crate::codepoint::HandshakeType;
use crate::hazmat::key_schedule::MAX_HASH_LEN;
use crate::shangmi::Profile;
use bouncycastle_core::traits::Hash;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_digest::sm3::SM3;

/// The hash of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteHash {
    /// SHA-256.
    SHA256,
    /// SHA-384.
    SHA384,
    /// SM3 (RFC 8998 Section 3.5).
    SM3,
}

impl SuiteHash {
    /// `Hash.length`.
    // The length of a hash's output, which is never empty.
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(self) -> usize {
        match self {
            SuiteHash::SHA256 | SuiteHash::SM3 => 32,
            SuiteHash::SHA384 => 48,
        }
    }
}

/// The handshake's messages, hashed as they are sent and received. The hash is the cipher
/// suite's, which a ClientHello is sent before the choice of, so until
/// [`select`](Self::select) the messages go into every hash a suite of the configuration's
/// profile has, and into no other: a connection that is not of RFC 8998's profile does
/// not run SM3, and one of it runs nothing else.
// One connection holds one of these by value, and there is no heap to box the larger in.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Transcript {
    /// The hashes of RFC 9846's suites.
    Standard {
        /// SHA-256, until another hash is selected.
        sha256: Option<SHA256>,
        /// SHA-384, until another hash is selected.
        sha384: Option<SHA384>,
    },
    /// The hash of RFC 8998's suites, until another hash is selected.
    ShangMi(Option<SM3>),
}

impl Transcript {
    /// No messages, under every hash of `profile`'s suites.
    pub(crate) fn new(profile: Profile) -> Self {
        match profile {
            Profile::Standard => Transcript::Standard {
                sha256: Some(SHA256::default()),
                sha384: Some(SHA384::default()),
            },
            Profile::ShangMi => Transcript::ShangMi(Some(SM3::default())),
        }
    }

    /// The transcript as it stands, to go on apart from this one: what an authentication
    /// after the handshake is over, which is "just the messages through the end of the
    /// main handshake" and its own (Section 4.1).
    pub(crate) fn fork(&self) -> Self {
        match self {
            Transcript::Standard { sha256, sha384 } => {
                Transcript::Standard { sha256: sha256.clone(), sha384: sha384.clone() }
            }
            Transcript::ShangMi(sm3) => Transcript::ShangMi(sm3.clone()),
        }
    }

    /// No hash: what stands in a transcript's place while it is written to elsewhere.
    pub(crate) const fn none() -> Self {
        Transcript::ShangMi(None)
    }

    /// Keeps the one hash of the suite that was selected.
    pub(crate) fn select(&mut self, hash: SuiteHash) {
        match self {
            Transcript::Standard { sha256, sha384 } => {
                if hash != SuiteHash::SHA256 {
                    *sha256 = None;
                }
                if hash != SuiteHash::SHA384 {
                    *sha384 = None;
                }
            }
            Transcript::ShangMi(sm3) => {
                if hash != SuiteHash::SM3 {
                    *sm3 = None;
                }
            }
        }
    }

    /// Puts `message_hash` in the place of the messages so far, which are a first
    /// ClientHello, and keeps the hash of the suite a HelloRetryRequest selects: "when the
    /// server responds to a ClientHello with a HelloRetryRequest, the value of ClientHello1
    /// is replaced with a special synthetic handshake message of handshake type
    /// "message_hash" containing Hash(ClientHello1)" (Section 4.1).
    pub(crate) fn hello_retry(&mut self, hash: SuiteHash) {
        self.select(hash);
        let mut first = [0u8; MAX_HASH_LEN];
        let n = self.current_out(&mut first);
        match self {
            Transcript::Standard { sha256: Some(kept), .. } => *kept = SHA256::default(),
            Transcript::Standard { sha384: Some(kept), .. } => *kept = SHA384::default(),
            Transcript::ShangMi(Some(kept)) => *kept = SM3::default(),
            Transcript::Standard { .. } | Transcript::ShangMi(None) => {}
        }
        self.update(&[HandshakeType::MESSAGE_HASH.0, 0, 0, hash.len() as u8]);
        self.update(&first[..n]);
    }

    /// Writes the hash under `hash` of the messages so far and then `more` into the front
    /// of `out` and returns its length, or `None` if `hash` is not kept; the transcript
    /// goes on without `more`. It is what a binder is over, `more` being a ClientHello up
    /// to its binders, under the hash of the binder's pre-shared key (Section 4.3.11.2).
    pub(crate) fn hash_with_out(
        &self,
        hash: SuiteHash,
        more: &[u8],
        out: &mut [u8; MAX_HASH_LEN],
    ) -> Option<usize> {
        out.fill(0);
        match (hash, self) {
            (SuiteHash::SHA256, Transcript::Standard { sha256: Some(kept), .. }) => {
                let mut hash = kept.clone();
                hash.do_update(more);
                Some(hash.do_final_out(&mut out[..32]))
            }
            (SuiteHash::SHA384, Transcript::Standard { sha384: Some(kept), .. }) => {
                let mut hash = kept.clone();
                hash.do_update(more);
                Some(hash.do_final_out(&mut out[..48]))
            }
            (SuiteHash::SM3, Transcript::ShangMi(Some(kept))) => {
                let mut hash = kept.clone();
                hash.do_update(more);
                Some(hash.do_final_out(&mut out[..32]))
            }
            _ => None,
        }
    }

    /// Takes a handshake message, its four-octet header included.
    pub(crate) fn update(&mut self, message: &[u8]) {
        match self {
            Transcript::Standard { sha256, sha384 } => {
                if let Some(hash) = sha256 {
                    hash.do_update(message);
                }
                if let Some(hash) = sha384 {
                    hash.do_update(message);
                }
            }
            Transcript::ShangMi(sm3) => {
                if let Some(hash) = sm3 {
                    hash.do_update(message);
                }
            }
        }
    }

    /// Writes `Transcript-Hash` of the messages so far into the front of `out` and returns
    /// its length; the transcript goes on. Before [`select`](Self::select) it is SHA-256's,
    /// or SM3's in RFC 8998's profile.
    pub(crate) fn current_out(&self, out: &mut [u8; MAX_HASH_LEN]) -> usize {
        out.fill(0);
        match self {
            Transcript::Standard { sha256: Some(hash), .. } => {
                hash.clone().do_final_out(&mut out[..32])
            }
            Transcript::Standard { sha384: Some(hash), .. } => {
                hash.clone().do_final_out(&mut out[..48])
            }
            Transcript::ShangMi(Some(hash)) => hash.clone().do_final_out(&mut out[..32]),
            Transcript::Standard { .. } | Transcript::ShangMi(None) => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transcript_runs_the_hashes_of_its_profile_and_no_other() {
        let mut out = [0u8; MAX_HASH_LEN];
        let mut standard = Transcript::new(Profile::Standard);
        standard.update(b"abc");
        assert!(matches!(standard, Transcript::Standard { sha256: Some(_), sha384: Some(_) }));
        assert_eq!(standard.hash_with_out(SuiteHash::SHA256, b"", &mut out), Some(32));
        assert_eq!(standard.hash_with_out(SuiteHash::SHA384, b"", &mut out), Some(48));
        assert_eq!(standard.hash_with_out(SuiteHash::SM3, b"", &mut out), None);
        // A hash that is not the profile's leaves nothing to go on with.
        standard.select(SuiteHash::SM3);
        assert_eq!(standard.current_out(&mut out), 0);

        let mut shangmi = Transcript::new(Profile::ShangMi);
        shangmi.update(b"abc");
        assert!(matches!(shangmi, Transcript::ShangMi(Some(_))));
        assert_eq!(shangmi.hash_with_out(SuiteHash::SHA256, b"", &mut out), None);
        assert_eq!(shangmi.hash_with_out(SuiteHash::SHA384, b"", &mut out), None);
        // SM3("abc"), GB/T 32905-2016's first example as `bouncycastle-digest` has it.
        let mut sm3 = SM3::default();
        sm3.do_update(b"abc");
        let mut expected = [0u8; 32];
        sm3.do_final_out(&mut expected);
        assert_eq!(shangmi.current_out(&mut out), 32);
        assert_eq!(out[..32], expected);
        shangmi.select(SuiteHash::SHA256);
        assert_eq!(shangmi.current_out(&mut out), 0);
    }
}
