//! The secret a client and a server share.

use bouncycastle_digest::pbkdf2::admit_password;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::cmc::error::CMCError;
#[cfg(doc)]
use crate::cmc::oid::{ID_CCT_PKI_DATA, ID_CCT_PKI_RESPONSE};
use crate::operator::mac::DEFAULT_MAX_ITERATIONS;
use crate::operator::{MAX_PASSWORD_LEN, Password};

/// The secret a client and a server share, with the identifier that names it: what a PKI Request
/// or Response in an authenticated-data is made and verified with (feature `pbe`), and, as a
/// [`ProofMAC`](crate::cmc::ProofMAC), the identity proof and the POP link of a request.
///
/// The password of an authenticated-data's recipient is "a concatenation of the identifier (encoded
/// as UTF-8) and the shared-secret" (RFC 10002 Section 3.2). A wrapper from here goes to
/// `AuthenticatedDataBuilder::add_password_recipient`, as the message's only recipient; the
/// builder's content type is [`ID_CCT_PKI_DATA`] or [`ID_CCT_PKI_RESPONSE`].
///
/// Both are the caller's, borrowed: the secret is copied only while a key is derived from it, and
/// that copy is zeroized.
///
/// The join has no mark where the identifier ends: "ab" with the secret "c" and "a" with "bc" are
/// one key. Only an Identification control tells them apart, and it is checked where a request has
/// one: a request without it, and every response, is verified by the key alone. Identifiers of one
/// length, or none that begins another, leave nothing to tell apart.
///
/// It claims no security strength. Where `bouncycastle-digest` is built with its `fips` feature
/// a secret of fewer than 14 octets makes no message and no proof, whatever the length of the
/// identifier, which is public; it still verifies one.
///
/// # 🚨 Security Considerations 🚨
///
/// Anyone who has a message can test guesses at the secret offline, at the cost the iteration count
/// sets, or that of a hash and an HMAC if it has an identity proof: "the shared-secret should be
/// generated using good random number techniques" (RFC 10002 Section 10). Everyone who has the
/// secret can make messages under it, the server among them: "Whenever possible, the SignedData
/// structure should be used in preference".
pub struct SharedSecret<'a> {
    pub(in crate::cmc) identifier: &'a str,
    secret: &'a [u8],
    pub(in crate::cmc) max_iterations: u32,
}

impl<'a> SharedSecret<'a> {
    /// The shared secret that `identifier` names, which may be empty.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for an empty `secret`, and for an identifier and secret of
    /// more than [`MAX_PASSWORD_LEN`] octets together.
    pub fn new(identifier: &'a str, secret: &'a [u8]) -> Result<Self, CMCError> {
        if secret.is_empty() {
            return Err(CMCError::InvalidForCreation("a shared secret is not empty"));
        }
        if identifier.len().saturating_add(secret.len()) > MAX_PASSWORD_LEN {
            return Err(TOO_LONG);
        }
        Ok(SharedSecret { identifier, secret, max_iterations: DEFAULT_MAX_ITERATIONS })
    }

    /// The most iterations of PBKDF2 a message may ask for to be verified, in place of
    /// [`DEFAULT_MAX_ITERATIONS`]: the work is done before anything is authenticated. For the POP
    /// links of a message it is the limit of [`ProofMAC::max_iterations`](crate::cmc::ProofMAC).
    pub fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Calls `f` with the identifier and the secret after it, as the password they are.
    #[cfg(feature = "pbe")]
    pub(in crate::cmc) fn with_password<T>(
        &self,
        f: impl FnOnce(&Password) -> Result<T, CMCError>,
    ) -> Result<T, CMCError> {
        Self::with_joined(self.identifier.as_bytes(), self.secret, f)
    }

    /// Calls `f` with `first` and `second` after it, as a password.
    pub(in crate::cmc) fn with_joined<T>(
        first: &[u8],
        second: &[u8],
        f: impl FnOnce(&Password) -> Result<T, CMCError>,
    ) -> Result<T, CMCError> {
        let mut joined = Secret::<[u8; MAX_PASSWORD_LEN]>::new();
        let (front, rest) = joined.split_at_mut_checked(first.len()).ok_or(TOO_LONG)?;
        front.copy_from_slice(first);
        rest.get_mut(..second.len()).ok_or(TOO_LONG)?.copy_from_slice(second);
        let len = first.len() + second.len();
        // Used where it is returned to, and zeroized there: `?` would copy it into this frame.
        match Password::from_bytes(joined.get(..len).unwrap_or_default()) {
            Ok(ref password) => f(password),
            Err(e) => Err(e.into()),
        }
    }

    /// The identifier.
    pub fn identifier(&self) -> &'a str {
        self.identifier
    }

    /// The secret.
    pub(in crate::cmc) fn secret(&self) -> &'a [u8] {
        self.secret
    }

    /// The `fips` rule for a password, asked of the secret: PBKDF2 asks it of the identifier and
    /// the secret together.
    pub(in crate::cmc) fn admit(&self) -> Result<(), PKIXError> {
        Ok(admit_password(self.secret.len())?)
    }
}

const TOO_LONG: CMCError =
    CMCError::InvalidForCreation("an identifier and its shared secret are of 128 octets at most");

impl core::fmt::Debug for SharedSecret<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret")
    }
}
