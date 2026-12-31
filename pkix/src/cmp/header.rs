//! The PKI message header, RFC 9810 Section 5.1.1.

use crate::asn1::{
    Any, Asn1, Config, ContentCodec, Decode, Encode, Error, FixedTag, GeneralizedTime, OID,
    OctetString, Rules, SequenceOf, Tag, ValueError,
};
use crate::cmp::error::CMPError;
use crate::tsp::PKIFreeText;
use crate::x509::{AlgorithmIdentifier, GeneralName};

/// The `pvno` of a [`PKIHeader`] (RFC 9810 Section 5.1.1). Another value does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(non_camel_case_types)]
pub enum Pvno {
    /// RFC 2510's version.
    cmp1999 = 1,
    /// RFC 4210's version, and the one to use unless a `cmp2021` feature is needed (Section
    /// 7).
    cmp2000 = 2,
    /// The version that RFC 9480 and RFC 9810 add: EnvelopedData, `hashAlg` in a
    /// certificate confirmation, `RootCaKeyUpdateContent`.
    cmp2021 = 3,
}

impl FixedTag for Pvno {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for Pvno {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            1 => Ok(Pvno::cmp1999),
            2 => Ok(Pvno::cmp2000),
            3 => Ok(Pvno::cmp2021),
            _ => Err(ValueError::IntegerOutOfRange),
        }
    }

    fn content_len(&self) -> usize {
        1
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        (*self as u8).encode_content(out)
    }
}

/// `PKIHeader` (RFC 9810 Section 5.1.1). The module's tags are explicit.
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIHeader<'a> {
    /// The protocol version.
    pub pvno: Pvno,
    /// "Identifies the sender": the name that, with `senderKID`, finds the key the
    /// protection is verified with. An empty directory name is the "NULL-DN" of a sender
    /// that has none.
    pub sender: GeneralName<'a>,
    /// "Identifies the intended recipient."
    pub recipient: GeneralName<'a>,
    /// "Time of production of this message."
    #[asn1(explicit = 0)]
    pub message_time: Option<GeneralizedTime>,
    /// "Algorithm used for calculation of protection bits."
    #[asn1(explicit = 1)]
    pub protection_alg: Option<AlgorithmIdentifier<'a>>,
    /// "To identify specific keys used for protection."
    #[asn1(explicit = 2)]
    pub sender_kid: Option<OctetString<'a>>,
    /// The recipient's key identifier.
    #[asn1(explicit = 3)]
    pub recip_kid: Option<OctetString<'a>>,
    /// "Identifies the transaction, i.e., this will be the same in corresponding request,
    /// response, certConf, and pkiconf messages."
    #[asn1(explicit = 4)]
    pub transaction_id: Option<OctetString<'a>>,
    /// The nonce "inserted by the creator of this message".
    #[asn1(explicit = 5)]
    pub sender_nonce: Option<OctetString<'a>>,
    /// "A nonce previously inserted in a related message by the intended recipient of this
    /// message."
    #[asn1(explicit = 6)]
    pub recip_nonce: Option<OctetString<'a>>,
    /// "Context-specific instructions (this field is intended for human consumption)."
    #[asn1(explicit = 7)]
    pub free_text: Option<PKIFreeText<'a>>,
    /// "Context-specific information (this field is not primarily intended for human
    /// consumption)."
    #[asn1(explicit = 8, constraint = "SIZE (1..MAX)")]
    pub general_info: Option<SequenceOf<'a, InfoTypeAndValue<'a>>>,
}

impl<'a> PKIHeader<'a> {
    /// A header with the three required fields. `protectionAlg` is set by the
    /// [`PKIMessageBuilder`](crate::cmp::PKIMessageBuilder) method that protects the message.
    pub const fn new(pvno: Pvno, sender: GeneralName<'a>, recipient: GeneralName<'a>) -> Self {
        PKIHeader {
            pvno,
            sender,
            recipient,
            message_time: None,
            protection_alg: None,
            sender_kid: None,
            recip_kid: None,
            transaction_id: None,
            sender_nonce: None,
            recip_nonce: None,
            free_text: None,
            general_info: None,
        }
    }

    /// With the time the message is made.
    pub fn with_message_time(mut self, time: GeneralizedTime) -> Self {
        self.message_time = Some(time);
        self
    }

    /// With the identifier of the sender's protection key.
    pub fn with_sender_kid(mut self, kid: &'a [u8]) -> Self {
        self.sender_kid = Some(OctetString::new(kid));
        self
    }

    /// With the identifier of the recipient's key.
    pub fn with_recip_kid(mut self, kid: &'a [u8]) -> Self {
        self.recip_kid = Some(OctetString::new(kid));
        self
    }

    /// With the transaction's identifier: "it is RECOMMENDED that the clients fill the
    /// transactionID field with 128 bits of (pseudo-)random data".
    pub fn with_transaction_id(mut self, id: &'a [u8]) -> Self {
        self.transaction_id = Some(OctetString::new(id));
        self
    }

    /// With this message's nonce, which "will typically be 128 bits of (pseudo-)random data
    /// generated by the sender".
    pub fn with_sender_nonce(mut self, nonce: &'a [u8]) -> Self {
        self.sender_nonce = Some(OctetString::new(nonce));
        self
    }

    /// With the nonce of the message this one answers.
    pub fn with_recip_nonce(mut self, nonce: &'a [u8]) -> Self {
        self.recip_nonce = Some(OctetString::new(nonce));
        self
    }

    /// With text for a person to read.
    pub fn with_free_text(mut self, text: PKIFreeText<'a>) -> Self {
        self.free_text = Some(text);
        self
    }

    /// With `info` as the general information, which must not be empty.
    pub fn with_general_info(mut self, info: &'a [InfoTypeAndValue<'a>]) -> Self {
        self.general_info = Some(SequenceOf::from_slice(info));
        self
    }

    /// The general information of type `id`, if it is there: `Some(None)` for one with no
    /// value.
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if an entry does not decode.
    pub fn general_info(&self, id: &OID<'_>) -> Result<Option<Option<Any<'a>>>, CMPError> {
        let Some(info) = &self.general_info else { return Ok(None) };
        for entry in info.iter() {
            let entry = entry?;
            if entry.info_type == *id {
                return Ok(Some(entry.info_value));
            }
        }
        Ok(None)
    }
}

/// `InfoTypeAndValue ::= SEQUENCE { infoType OBJECT IDENTIFIER, infoValue ANY DEFINED BY
/// infoType OPTIONAL }` (RFC 9810 Section 5.3.19), in a header's general information and in
/// general messages and responses.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct InfoTypeAndValue<'a> {
    /// What `info_value` is.
    pub info_type: OID<'a>,
    /// The value, as encoded; a general message asking for one leaves it out.
    pub info_value: Option<Any<'a>>,
}

impl<'a> InfoTypeAndValue<'a> {
    /// An entry of type `info_type` with no value.
    pub const fn new(info_type: OID<'a>) -> Self {
        InfoTypeAndValue { info_type, info_value: None }
    }

    /// An entry of type `info_type` whose value is the DER of `value`, encoded into
    /// `scratch`.
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if `scratch` is too small or the value cannot be encoded.
    pub fn with_value(
        info_type: OID<'a>,
        value: &impl Encode,
        scratch: &'a mut [u8],
    ) -> Result<Self, CMPError> {
        let len = crate::asn1::encode_to_slice(value, &mut *scratch)?.len();
        let encoded: &'a [u8] = scratch;
        let value = Any::from_der(encoded.get(..len).unwrap_or_default())?;
        Ok(InfoTypeAndValue { info_type, info_value: Some(value) })
    }

    /// The value decoded as a `T` under DER, however the message was read, if there is one.
    /// [`Any::decode_as`] of `info_value` reads it under another configuration.
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if the value is not a DER `T`.
    pub fn value_as<T: Decode<'a>>(&self) -> Result<Option<T>, CMPError> {
        match &self.info_value {
            Some(value) => Ok(Some(value.decode_as::<T>(&Config::DER)?)),
            None => Ok(None),
        }
    }
}
