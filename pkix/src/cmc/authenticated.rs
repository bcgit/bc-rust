//! A PKI Request or Response in an authenticated-data, under a shared secret.

use bouncycastle_core::errors::{MACError, SymmetricCipherError};
use bouncycastle_digest::pbkdf2::admit_password;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::Config;
use crate::cmc::error::CMCError;
use crate::cmc::message::{PKIData, PKIResponse};
use crate::cmc::oid::{ID_CCT_PKI_DATA, ID_CCT_PKI_RESPONSE};
use crate::cmc::proofs::Identification;
use crate::cmc::signed::{content_of, unauthenticated_pki_data};
use crate::cms::{AuthenticatedData, CMSError, RecipientInfo};
use crate::operator::aes::{AESAlgorithm, AESKeyLen};
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, HMACInputVerifierProvider, InputMACVerifierProvider, MACHash,
};
use crate::operator::pbe::{PBKDF2_AESKeyWrapper, PBKDF2_PWRI_KEKKeyWrapper, PBKDF2KeyUnwrapper};
use crate::operator::{MAX_PASSWORD_LEN, Password};

/// The secret a client and a server share, with the identifier that names it: what a PKI Request
/// or Response in an authenticated-data is made and verified with.
///
/// The password of its recipient is "a concatenation of the identifier (encoded as UTF-8) and
/// the shared-secret" (RFC 10002 Section 3.2). A wrapper from here goes to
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
/// a secret of fewer than 14 octets makes no message, whatever the length of the identifier,
/// which is public; it still verifies one.
///
/// # 🚨 Security Considerations 🚨
///
/// Anyone who has a message can test guesses at the secret offline, at the cost the iteration
/// count sets: "the shared-secret should be generated using good random number techniques" (RFC
/// 10002 Section 10). Everyone who has the secret can make messages under it, the server among
/// them: "Whenever possible, the SignedData structure should be used in preference".
pub struct SharedSecret<'a> {
    identifier: &'a str,
    secret: &'a [u8],
    max_iterations: u32,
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
    /// [`DEFAULT_MAX_ITERATIONS`]: the work is done before anything is authenticated.
    pub fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Calls `f` with the identifier and the secret after it, as the password they are.
    fn with_password<T>(
        &self,
        f: impl FnOnce(&Password) -> Result<T, CMCError>,
    ) -> Result<T, CMCError> {
        let mut joined = Secret::<[u8; MAX_PASSWORD_LEN]>::new();
        let (front, rest) = joined.split_at_mut_checked(self.identifier.len()).ok_or(TOO_LONG)?;
        front.copy_from_slice(self.identifier.as_bytes());
        rest.get_mut(..self.secret.len()).ok_or(TOO_LONG)?.copy_from_slice(self.secret);
        let len = self.identifier.len() + self.secret.len();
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

    /// A key wrapper for a message's recipient with the AES key wrap, which RFC 10004 Section 5.1
    /// requires of an implementation that has password recipients. The arguments are those of
    /// [`PBKDF2_AESKeyWrapper::new`].
    ///
    /// # Errors
    /// [`CMCError::CMS`] with what [`PBKDF2_AESKeyWrapper::new`] refuses, and with the `fips`
    /// feature's refusal of a secret under 14 octets.
    pub fn aes_key_wrapper<'s, H: MACHash, const KEK_LEN: usize>(
        &self,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<PBKDF2_AESKeyWrapper<'s, H, KEK_LEN>, CMCError>
    where
        AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
    {
        self.admit()?;
        self.with_password(|password| {
            Ok(PBKDF2_AESKeyWrapper::new(password, salt, iterations, scratch)?)
        })
    }

    /// As [`aes_key_wrapper`](Self::aes_key_wrapper) with `id-alg-PWRI-KEK`, the one of the
    /// two that bc-java reads.
    ///
    /// # Errors
    /// Those of [`aes_key_wrapper`](Self::aes_key_wrapper).
    pub fn pwri_kek_key_wrapper<'s, H: MACHash, const KEK_LEN: usize>(
        &self,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<PBKDF2_PWRI_KEKKeyWrapper<'s, H, KEK_LEN>, CMCError>
    where
        AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
    {
        self.admit()?;
        self.with_password(|password| {
            Ok(PBKDF2_PWRI_KEKKeyWrapper::new(password, salt, iterations, scratch)?)
        })
    }

    /// The `fips` rule for a password, asked of the secret: PBKDF2 asks it of the identifier and
    /// the secret together.
    fn admit(&self) -> Result<(), PKIXError> {
        Ok(admit_password(self.secret.len())?)
    }

    /// Verifies `authenticated_data` and gives its content, of type `content_type`.
    fn verify<'m, P: InputMACVerifierProvider>(
        &self,
        authenticated_data: &AuthenticatedData<'m>,
        content_type: &crate::asn1::OID<'_>,
        provider: &P,
    ) -> Result<&'m [u8], CMCError> {
        content_of(&authenticated_data.encap_content_info, content_type)?;
        // Another recipient would have the MAC key without having the secret (RFC 10002 Section
        // 10: "If two entities are placed in a single message, the entities can generate new
        // messages that have a valid MAC").
        let mut recipients = authenticated_data.recipients();
        let (Some(recipient), None) = (recipients.next(), recipients.next()) else {
            return Err(CMCError::RecipientCount);
        };
        let recipient = recipient?;
        // Section 3.2: "The Password Recipient Info option of RecipientInfo MUST be used."
        let RecipientInfo::Password(password_recipient) = &recipient else {
            return Err(CMCError::RecipientNotPassword);
        };
        let kdf = password_recipient.key_derivation_algorithm.clone();
        self.with_password(|password| {
            let unwrapper =
                PBKDF2KeyUnwrapper::new(password).with_max_iterations(self.max_iterations);
            if kdf.is_some_and(|kdf| unwrapper.exceeds_max_iterations(&kdf)) {
                return Err(CMCError::TooManyIterations);
            }
            authenticated_data.verify_with(&recipient.into(), &unwrapper, provider).map_err(refusal)
        })
    }
}

/// What a wrong secret or a changed message gives, in one error: a key that does not unwrap, a
/// MAC that does not verify, or content that is not what the MAC covers the digest of.
fn refusal(e: CMSError) -> CMCError {
    match e {
        CMSError::MessageDigestMismatch
        | CMSError::PKIX(
            PKIXError::Cipher(SymmetricCipherError::DecryptionFailed)
            | PKIXError::MAC(MACError::VerificationFailed),
        ) => CMCError::SharedSecretRefused,
        e => e.into(),
    }
}

const TOO_LONG: CMCError =
    CMCError::InvalidForCreation("an identifier and its shared secret are of 128 octets at most");

/// A Full PKI Request whose MAC verified under a [`SharedSecret`]: it was made by someone who has
/// the secret.
pub struct SharedSecretRequest<'a> {
    content: &'a [u8],
}

impl<'a> SharedSecretRequest<'a> {
    /// The identifier in the request's Identification control, **before anything is
    /// authenticated**: to look up the secret to verify with, and for nothing else. `None` if
    /// there is no such control, where the secret is known in another way.
    ///
    /// # Errors
    /// [`CMCError::ContentType`] if the content is not a `PKIData`, and those of
    /// [`PKIData::from_ber_allow_any_body_part_id`] and [`PKIData::control`].
    pub fn unauthenticated_identification(
        authenticated_data: &AuthenticatedData<'a>,
    ) -> Result<Option<Identification<'a>>, CMCError> {
        unauthenticated_pki_data(&authenticated_data.encap_content_info)?.control()
    }

    /// Verifies the MAC of `authenticated_data` under `secret`, with the algorithms of
    /// [`HMACInputVerifierProvider::new`]. An Identification control in the request must have
    /// the secret's identifier.
    ///
    /// # Errors
    /// [`CMCError::ContentType`] if the content is not a `PKIData`, [`CMCError::RecipientCount`]
    /// unless there is one recipient, [`CMCError::RecipientNotPassword`] if it is of another
    /// kind, [`CMCError::TooManyIterations`] over the limit of `secret`,
    /// [`CMCError::SharedSecretRefused`] for a wrong secret or a changed message,
    /// [`CMCError::CMS`] with what else [`AuthenticatedData::verify_with`] refuses,
    /// [`CMCError::IdentificationMismatch`], and then those of
    /// [`unauthenticated_identification`](Self::unauthenticated_identification).
    pub fn verify(
        authenticated_data: &AuthenticatedData<'a>,
        secret: &SharedSecret<'_>,
    ) -> Result<Self, CMCError> {
        Self::verify_with(authenticated_data, secret, &HMACInputVerifierProvider::new())
    }

    /// [`verify`](Self::verify) with the MAC algorithms of `provider`.
    ///
    /// # Errors
    /// Those of [`verify`](Self::verify).
    pub fn verify_with<P: InputMACVerifierProvider>(
        authenticated_data: &AuthenticatedData<'a>,
        secret: &SharedSecret<'_>,
        provider: &P,
    ) -> Result<Self, CMCError> {
        let content = secret.verify(authenticated_data, &ID_CCT_PKI_DATA, provider)?;
        // "ab" with the secret "c" makes the key "a" with "bc" does.
        match Self::unauthenticated_identification(authenticated_data)? {
            Some(Identification(identifier)) if identifier.as_str() != secret.identifier => {
                Err(CMCError::IdentificationMismatch)
            }
            _ => Ok(SharedSecretRequest { content }),
        }
    }

    /// The encoding of the `PKIData`, for a message that [`pki_data`](Self::pki_data) refuses.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// The request.
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_with`].
    pub fn pki_data(&self) -> Result<PKIData<'a>, CMCError> {
        PKIData::from_ber_with(self.content, &Config::BER)
    }
}

/// A Full PKI Response whose MAC verified under a [`SharedSecret`]: it was made by someone who
/// has the secret. The identifier is not checked but as part of the key ([`SharedSecret`]).
pub struct SharedSecretResponse<'a> {
    content: &'a [u8],
}

impl<'a> SharedSecretResponse<'a> {
    /// Verifies the MAC of `authenticated_data` under `secret`, as
    /// [`SharedSecretRequest::verify`] does.
    ///
    /// # Errors
    /// Those of [`SharedSecretRequest::verify`] before the identifier's, for content that is not
    /// a `PKIResponse`.
    pub fn verify(
        authenticated_data: &AuthenticatedData<'a>,
        secret: &SharedSecret<'_>,
    ) -> Result<Self, CMCError> {
        Self::verify_with(authenticated_data, secret, &HMACInputVerifierProvider::new())
    }

    /// [`verify`](Self::verify) with the MAC algorithms of `provider`.
    ///
    /// # Errors
    /// Those of [`verify`](Self::verify).
    pub fn verify_with<P: InputMACVerifierProvider>(
        authenticated_data: &AuthenticatedData<'a>,
        secret: &SharedSecret<'_>,
        provider: &P,
    ) -> Result<Self, CMCError> {
        let content = secret.verify(authenticated_data, &ID_CCT_PKI_RESPONSE, provider)?;
        Ok(SharedSecretResponse { content })
    }

    /// The encoding of the `PKIResponse`, for a message that
    /// [`pki_response`](Self::pki_response) refuses.
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// The response.
    ///
    /// # Errors
    /// Those of [`PKIResponse::from_ber_with`].
    pub fn pki_response(&self) -> Result<PKIResponse<'a>, CMCError> {
        PKIResponse::from_ber_with(self.content, &Config::BER)
    }
}

impl core::fmt::Debug for SharedSecret<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret")
    }
}

impl core::fmt::Debug for SharedSecretRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SharedSecretRequest(<{} octets>)", self.content.len())
    }
}

impl core::fmt::Debug for SharedSecretResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SharedSecretResponse(<{} octets>)", self.content.len())
    }
}
