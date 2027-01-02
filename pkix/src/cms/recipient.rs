//! A message's recipient entry as the caller's own, and the one way to recover the
//! content key from it.

use crate::PKIXError;
use crate::asn1::SetOfIter;
#[cfg(feature = "pbe")]
use crate::operator::pbe::PBKDF2KeyUnwrapper;
use crate::operator::{KEMKeyUnwrapper, KeyAgreeKeyUnwrapper, KeyUnwrapper};

#[cfg(feature = "pbe")]
use crate::cms::enveloped_data::password_recipient_key;
use crate::cms::enveloped_data::{
    KeyAgreeRecipientInfo, RecipientEncryptedKey, RecipientIdentifier, RecipientInfo,
    kem_recipient_key, key_agree_recipient_key, recipient_key,
};
use crate::cms::error::CMSError;

/// The recipient entry a message is opened as: one of its [`RecipientInfo`]s and, for a
/// key agreement entry, which holds a key for each of several recipients, the one that
/// is the caller's.
///
/// `recipient_for`, `recipient_for_kek` and `password_recipients` on a message find it;
/// one walked to by hand is made with `from`, or [`key_agree`](Self::key_agree) for key
/// agreement.
#[derive(Clone, Debug)]
pub struct Recipient<'a> {
    info: RecipientInfo<'a>,
    encrypted_key: Option<RecipientEncryptedKey<'a>>,
}

impl<'a> Recipient<'a> {
    /// The key agreement entry `info` with `encrypted_key`, one of its
    /// [`recipient_encrypted_keys`](KeyAgreeRecipientInfo::recipient_encrypted_keys).
    pub fn key_agree(
        info: KeyAgreeRecipientInfo<'a>,
        encrypted_key: RecipientEncryptedKey<'a>,
    ) -> Self {
        Recipient { info: RecipientInfo::KeyAgree(info), encrypted_key: Some(encrypted_key) }
    }

    /// The message's entry.
    pub fn info(&self) -> &RecipientInfo<'a> {
        &self.info
    }
}

/// The entry as it is. A key agreement entry made this way names none of its encrypted
/// keys, and opening a message as it is [`CMSError::UnsupportedRecipient`].
impl<'a> From<RecipientInfo<'a>> for Recipient<'a> {
    fn from(info: RecipientInfo<'a>) -> Self {
        Recipient { info, encrypted_key: None }
    }
}

/// The first of `infos` that names the certificate `rid` does: a key-transport or KEM
/// entry by its `rid`, a key agreement entry by one of its encrypted keys.
pub(in crate::cms) fn recipient_for<'a>(
    infos: SetOfIter<'a, RecipientInfo<'a>>,
    rid: &RecipientIdentifier<'_>,
) -> Result<Recipient<'a>, CMSError> {
    for info in infos {
        let info = info?;
        let encrypted_key = match &info {
            RecipientInfo::KeyTrans(key_trans) if key_trans.rid == *rid => None,
            RecipientInfo::KeyAgree(key_agree) => match key_agree.encrypted_key_for(rid)? {
                Some(key) => Some(key),
                None => continue,
            },
            RecipientInfo::Other(_) if info.kem()?.is_some_and(|kem| kem.rid == *rid) => None,
            _ => continue,
        };
        return Ok(Recipient { info, encrypted_key });
    }
    Err(CMSError::NoRecipient)
}

/// The one recipient of `infos`, and for key agreement the one key in it: what is encrypted
/// to show possession of a key is for that key alone.
pub(crate) fn sole_recipient<'a>(
    mut infos: SetOfIter<'a, RecipientInfo<'a>>,
) -> Result<Recipient<'a>, CMSError> {
    let (Some(info), None) = (infos.next(), infos.next()) else {
        return Err(CMSError::UnsupportedRecipient);
    };
    let info = match info? {
        RecipientInfo::KeyAgree(info) => info,
        info => return Ok(info.into()),
    };
    let mut keys = info.recipient_encrypted_keys.iter();
    let (Some(key), None) = (keys.next(), keys.next()) else {
        return Err(CMSError::UnsupportedRecipient);
    };
    let key = key?;
    Ok(Recipient::key_agree(info, key))
}

/// The first of `infos` that is for the key-encryption key `key_identifier` names.
pub(in crate::cms) fn recipient_for_kek<'a>(
    infos: SetOfIter<'a, RecipientInfo<'a>>,
    key_identifier: &[u8],
) -> Result<Recipient<'a>, CMSError> {
    for info in infos {
        let info = info?;
        if matches!(&info, RecipientInfo::KEK(kek) if kek.kekid.key_identifier.as_bytes() == key_identifier)
        {
            return Ok(info.into());
        }
    }
    Err(CMSError::NoRecipient)
}

/// Those of `infos` that are password recipients, which nothing in the message tells
/// apart, in order.
pub(in crate::cms) fn password_recipients<'a>(
    infos: SetOfIter<'a, RecipientInfo<'a>>,
) -> impl Iterator<Item = Result<Recipient<'a>, CMSError>> {
    infos.filter_map(|info| match info {
        Ok(info @ RecipientInfo::Password(_)) => Some(Ok(info.into())),
        Ok(_) => None,
        Err(e) => Some(Err(e.into())),
    })
}

/// [`RecipientKeyUnwrapper`]'s kind for a [`KeyUnwrapper`]: key-transport and
/// key-encryption-key entries.
#[derive(Debug)]
pub struct ByKeyUnwrapper;

/// [`RecipientKeyUnwrapper`]'s kind for a [`KEMKeyUnwrapper`]: KEM entries (RFC 9629).
#[derive(Debug)]
pub struct ByKEMKeyUnwrapper;

/// [`RecipientKeyUnwrapper`]'s kind for a [`KeyAgreeKeyUnwrapper`]: key agreement entries.
#[derive(Debug)]
pub struct ByKeyAgreeKeyUnwrapper;

/// [`RecipientKeyUnwrapper`]'s kind for a [`PBKDF2KeyUnwrapper`]: password entries.
#[cfg(feature = "pbe")]
#[derive(Debug)]
pub struct ByPasswordKeyUnwrapper;

/// What recovers a content key from a [`Recipient`]: every [`KeyUnwrapper`],
/// [`KEMKeyUnwrapper`] and [`KeyAgreeKeyUnwrapper`], and with the `pbe` feature a
/// `PBKDF2KeyUnwrapper`, each for the entries of its kind and refusing the others as
/// [`CMSError::UnsupportedRecipient`].
///
/// `Kind` is inferred for a type that is of one kind; one that implements two of the
/// traits names it (`decrypt_out::<_, _, ByKEMKeyUnwrapper>`).
pub trait RecipientKeyUnwrapper<Kind>: sealed::ContentKey<Kind> {}

impl<Kind, U: sealed::ContentKey<Kind>> RecipientKeyUnwrapper<Kind> for U {}

pub(in crate::cms) mod sealed {
    use super::{CMSError, Recipient};
    use crate::PKIXError;

    pub trait ContentKey<Kind> {
        /// Recovers the content key of `recipient` and returns what `use_key` makes of it.
        /// `content_cipher` is the content cipher's refusal of a key that is not one of
        /// its own, for a kind of entry whose unwrapping does not settle that.
        fn content_key<T>(
            &self,
            recipient: &Recipient<'_>,
            content_cipher: impl FnOnce(&[u8]) -> Result<(), PKIXError>,
            use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
        ) -> Result<T, CMSError>;
    }
}

impl<U: KeyUnwrapper> sealed::ContentKey<ByKeyUnwrapper> for U {
    fn content_key<T>(
        &self,
        recipient: &Recipient<'_>,
        _content_cipher: impl FnOnce(&[u8]) -> Result<(), PKIXError>,
        use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
    ) -> Result<T, CMSError> {
        recipient_key(&recipient.info, self, use_key)
    }
}

impl<U: KEMKeyUnwrapper> sealed::ContentKey<ByKEMKeyUnwrapper> for U {
    fn content_key<T>(
        &self,
        recipient: &Recipient<'_>,
        _content_cipher: impl FnOnce(&[u8]) -> Result<(), PKIXError>,
        use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
    ) -> Result<T, CMSError> {
        kem_recipient_key(&recipient.info, self, use_key)
    }
}

impl<U: KeyAgreeKeyUnwrapper> sealed::ContentKey<ByKeyAgreeKeyUnwrapper> for U {
    fn content_key<T>(
        &self,
        recipient: &Recipient<'_>,
        _content_cipher: impl FnOnce(&[u8]) -> Result<(), PKIXError>,
        use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
    ) -> Result<T, CMSError> {
        match (&recipient.info, &recipient.encrypted_key) {
            (RecipientInfo::KeyAgree(info), Some(encrypted_key)) => {
                key_agree_recipient_key(info, encrypted_key, self, use_key)
            }
            _ => Err(CMSError::UnsupportedRecipient),
        }
    }
}

#[cfg(feature = "pbe")]
impl sealed::ContentKey<ByPasswordKeyUnwrapper> for PBKDF2KeyUnwrapper<'_> {
    fn content_key<T>(
        &self,
        recipient: &Recipient<'_>,
        content_cipher: impl FnOnce(&[u8]) -> Result<(), PKIXError>,
        use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
    ) -> Result<T, CMSError> {
        password_recipient_key(&recipient.info, self, content_cipher, use_key)
    }
}
