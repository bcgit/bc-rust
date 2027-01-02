//! Where a message carries a KEM ciphertext, or asks for one: RFC 9810 Sections 5.1.1.5 and
//! 5.3.19.18.

use crate::asn1::Config;
use crate::cmp::body::{KemCiphertextInfo, PKIBody};
use crate::cmp::error::CMPError;
use crate::cmp::header::InfoTypeAndValue;
use crate::cmp::message::PKIMessage;
use crate::cmp::oid::ID_IT_KEM_CIPHERTEXT_INFO;
use crate::cmp::status::PKIFailureInfo;

/// Calls `each` with every `id-it-KemCiphertextInfo` of the message: of the general information of
/// its header, and of its body if that is a `genm` or a `genp`.
fn for_each_entry<'a>(
    message: &PKIMessage<'a>,
    mut each: impl FnMut(InfoTypeAndValue<'a>) -> Result<(), CMPError>,
) -> Result<(), CMPError> {
    let body = match message.body() {
        PKIBody::genm(entries) | PKIBody::genp(entries) => Some(entries),
        _ => None,
    };
    for entry in message.header().general_info.iter().chain(body).flat_map(|info| info.iter()) {
        let entry = entry?;
        if entry.info_type == ID_IT_KEM_CIPHERTEXT_INFO {
            each(entry)?;
        }
    }
    Ok(())
}

impl<'a> KemCiphertextInfo<'a> {
    /// The ciphertext that `message` brings its recipient, in the general information of its
    /// header or in the body of a `genm` or `genp`, if it has one.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badDataFormat` for two of them, which leave it open what the
    /// key is made from, and [`CMPError::ASN1`] if one does not decode.
    pub fn from_message(message: &PKIMessage<'a>) -> Result<Option<Self>, CMPError> {
        let mut found = None;
        for_each_entry(message, |entry| {
            let Some(value) = &entry.info_value else { return Ok(()) };
            let info = value.decode_as::<Self>(&Config::BER)?;
            if found.replace(info).is_some() {
                return Err(CMPError::Validation {
                    fail_info: PKIFailureInfo::badDataFormat,
                    what: "two KEM ciphertexts",
                });
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Whether the sender of `message` asks for a ciphertext for its KEM key: with a
    /// [`kem_ciphertext_request`] in either place.
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if an entry does not decode.
    pub fn is_requested_by(message: &PKIMessage<'a>) -> Result<bool, CMPError> {
        let mut requested = false;
        for_each_entry(message, |entry| {
            requested |= entry.info_value.is_none();
            Ok(())
        })?;
        Ok(requested)
    }
}

/// What asks the recipient for a ciphertext for the sender's KEM key, so that the sender can protect
/// its next messages: `{id-it 24}` with no value, as the body of a `genm` or in the general
/// information of a header. The sender's KEM certificate goes in `extraCerts`.
pub const fn kem_ciphertext_request() -> InfoTypeAndValue<'static> {
    InfoTypeAndValue::new(ID_IT_KEM_CIPHERTEXT_INFO)
}
