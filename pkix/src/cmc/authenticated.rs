//! A PKI Request or Response in an authenticated-data, under a shared secret.

use bouncycastle_core::errors::{KeyMaterialError, MACError, RNGError, SymmetricCipherError};
use bouncycastle_core::traits::{RNG, RNGExt};
use bouncycastle_digest::sha2::SHA256;

use crate::PKIXError;
use crate::asn1::{Config, OID};
use crate::cmc::error::CMCError;
use crate::cmc::message::{PKIData, PKIResponse};
use crate::cmc::oid::{ID_CCT_PKI_DATA, ID_CCT_PKI_RESPONSE};
use crate::cmc::proofs::Identification;
use crate::cmc::shared_secret::SharedSecret;
use crate::cmc::signed::{MADE_HERE, content_of, unauthenticated_pki_data};
use crate::cms::{AuthenticatedData, AuthenticatedDataBuilder, CMSError, RecipientInfo};
use crate::operator::aes::{AESAlgorithm, AESKeyLen};
use crate::operator::mac::{
    HMACInputVerifierProvider, HMACOutputCalculator, InputMACVerifierProvider, MACHash,
    params_scratch_len,
};
use crate::operator::pbe::{PBKDF2_AESKeyWrapper, PBKDF2_PWRI_KEKKeyWrapper, PBKDF2KeyUnwrapper};

impl SharedSecret<'_> {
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

    /// `pki_data`, the encoding of a [`PKIData`], in an authenticated-data under this secret,
    /// written into `out`, which is zeroized first and left so on an error; the octets written.
    ///
    /// The caller chooses `key_wrap` and `iterations`: whoever holds the message can try secrets
    /// against it, at the cost of the iterations for each, and the reader refuses more of them than
    /// its limit, which here is
    /// [`DEFAULT_MAX_ITERATIONS`](crate::operator::mac::DEFAULT_MAX_ITERATIONS) if no other is
    /// set. Fewer than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS) make no message: that is a floor
    /// and not advice.
    ///
    /// The rest is fixed: one password recipient with PBKDF2 over HMAC with SHA-256, 16 octets of
    /// salt from `rng` and an AES-256 key, and HMAC with SHA-256 under a key from `rng`. For others
    /// there are [`aes_key_wrapper`](Self::aes_key_wrapper),
    /// [`pwri_kek_key_wrapper`](Self::pwri_kek_key_wrapper) and the
    /// [`AuthenticatedDataBuilder`](crate::cms::AuthenticatedDataBuilder).
    ///
    /// # Errors
    /// Those of [`PKIData::from_ber_with`], for content that is no `PKIData` too,
    /// [`CMCError::IdentificationMismatch`] if it has an [`Identification`] that is not the
    /// secret's identifier, [`CMCError::RNG`] if `rng` fails or gives too few octets at any of
    /// its draws, those of the key wrappers, which refuse too few iterations, and a
    /// [`CMCError::CMS`] if `rng` is of a lower security strength than HMAC with SHA-256 or `out`
    /// is too small.
    pub fn protect_pki_data_out(
        &self,
        pki_data: &[u8],
        key_wrap: SharedSecretKeyWrap,
        iterations: u32,
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, CMCError> {
        out.fill(0);
        self.check_pki_data(pki_data)?;
        let (content_type, key) = (ID_CCT_PKI_DATA, Derive { key_wrap, iterations });
        self.protect(content_type, key, rng, |builder| builder.finish_out(pki_data, out))
    }

    /// [`protect_pki_data_out`](Self::protect_pki_data_out) into a `Vec`.
    ///
    /// # Errors
    /// Those of [`protect_pki_data_out`](Self::protect_pki_data_out), less the length's.
    #[cfg(feature = "alloc")]
    pub fn protect_pki_data(
        &self,
        pki_data: &[u8],
        key_wrap: SharedSecretKeyWrap,
        iterations: u32,
        rng: &mut dyn RNG,
    ) -> Result<alloc::vec::Vec<u8>, CMCError> {
        self.check_pki_data(pki_data)?;
        let (content_type, key) = (ID_CCT_PKI_DATA, Derive { key_wrap, iterations });
        self.protect(content_type, key, rng, |builder| builder.finish(pki_data))
    }

    /// As [`protect_pki_data_out`](Self::protect_pki_data_out) for `pki_response`, the encoding of
    /// a [`PKIResponse`].
    ///
    /// # Errors
    /// Those of [`protect_pki_data_out`](Self::protect_pki_data_out), less the `Identification`'s,
    /// for a `PKIResponse`.
    pub fn protect_pki_response_out(
        &self,
        pki_response: &[u8],
        key_wrap: SharedSecretKeyWrap,
        iterations: u32,
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, CMCError> {
        out.fill(0);
        PKIResponse::from_ber_with(pki_response, &MADE_HERE)?;
        let (content_type, key) = (ID_CCT_PKI_RESPONSE, Derive { key_wrap, iterations });
        self.protect(content_type, key, rng, |builder| builder.finish_out(pki_response, out))
    }

    /// [`protect_pki_response_out`](Self::protect_pki_response_out) into a `Vec`.
    ///
    /// # Errors
    /// Those of [`protect_pki_response_out`](Self::protect_pki_response_out), less the length's.
    #[cfg(feature = "alloc")]
    pub fn protect_pki_response(
        &self,
        pki_response: &[u8],
        key_wrap: SharedSecretKeyWrap,
        iterations: u32,
        rng: &mut dyn RNG,
    ) -> Result<alloc::vec::Vec<u8>, CMCError> {
        PKIResponse::from_ber_with(pki_response, &MADE_HERE)?;
        let (content_type, key) = (ID_CCT_PKI_RESPONSE, Derive { key_wrap, iterations });
        self.protect(content_type, key, rng, |builder| builder.finish(pki_response))
    }

    /// What [`SharedSecretRequest::verify`] would refuse in the content.
    fn check_pki_data(&self, pki_data: &[u8]) -> Result<(), CMCError> {
        match PKIData::from_ber_with(pki_data, &MADE_HERE)?.control()? {
            Some(Identification(identifier)) if identifier.as_str() != self.identifier => {
                Err(CMCError::IdentificationMismatch)
            }
            _ => Ok(()),
        }
    }

    /// Gives `finish` a builder with the one recipient.
    fn protect<T>(
        &self,
        content_type: OID<'static>,
        key: Derive,
        rng: &mut dyn RNG,
        finish: impl FnOnce(Builder<'_>) -> Result<T, CMSError>,
    ) -> Result<T, CMCError> {
        let mut salt = [0; SALT_LEN];
        rng.next_bytes_exact_out(&mut salt)?;
        let (mut parameters, mut scratch) =
            ([0; params_scratch_len(SALT_LEN)], [0; RECIPIENT_SCRATCH_LEN]);
        let calculator = HMACOutputCalculator::new(rng).map_err(draw_failed)?;
        let mut builder =
            Builder::new_bounded(&mut scratch, calculator).with_content_type(content_type);
        match key.key_wrap {
            SharedSecretKeyWrap::AES => {
                let wrapper =
                    self.aes_key_wrapper::<SHA256, 32>(&salt, key.iterations, &mut parameters)?;
                builder.add_password_recipient(&wrapper, rng).map_err(draw_failed)?;
            }
            SharedSecretKeyWrap::PWRI_KEK => {
                let wrapper = self
                    .pwri_kek_key_wrapper::<SHA256, 32>(&salt, key.iterations, &mut parameters)?;
                builder.add_password_recipient(&wrapper, rng).map_err(draw_failed)?;
            }
        }
        Ok(finish(builder)?)
    }

    /// Verifies `authenticated_data` and gives its content, of type `content_type`.
    fn verify<'m, P: InputMACVerifierProvider>(
        &self,
        authenticated_data: &AuthenticatedData<'m>,
        content_type: &OID<'_>,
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

/// How [`SharedSecret::protect_pki_data_out`] and its siblings wrap the MAC key under the one that
/// is derived from the secret. The reader has to have the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum SharedSecretKeyWrap {
    /// The AES key wrap, `id-aes256-wrap`, which RFC 10004 Section 5.1 requires of an
    /// implementation that has password recipients.
    AES,
    /// `id-alg-PWRI-KEK` (RFC 3211) over AES-256 in CBC, the one of the two that bc-java reads.
    PWRI_KEK,
}

/// How the key for the MAC key is made and used.
struct Derive {
    key_wrap: SharedSecretKeyWrap,
    iterations: u32,
}

type Builder<'s> = AuthenticatedDataBuilder<'s, HMACOutputCalculator<SHA256>, 1>;

const SALT_LEN: usize = 16;

/// The one recipient and the attributes of a message that is made here.
const RECIPIENT_SCRATCH_LEN: usize = 512;

/// An error of a step that draws from the RNG: the RNG's own where it is that. A key that could
/// not be drawn has the RNG's error as a text.
fn draw_failed(e: impl Into<CMSError>) -> CMCError {
    match e.into() {
        CMSError::PKIX(PKIXError::MAC(MACError::KeyMaterialError(
            KeyMaterialError::GenericError(what),
        ))) => CMCError::RNG(RNGError::GenericError(what)),
        CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::RNGError(e))) => CMCError::RNG(e),
        e => e.into(),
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
