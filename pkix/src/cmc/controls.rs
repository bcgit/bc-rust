//! What the controls have in common, and those that are neither a status (`status.rs`) nor a
//! proof (`proofs.rs`).

use bouncycastle_core::traits::{RNG, RNGExt};

use crate::asn1::codec::Header;
use crate::asn1::{
    Any, Asn1, Class, Config, Decode, DecodeValue, Encode, EncodeValue, Error, ErrorKind, FixedTag,
    GeneralizedTime, Implicit, Int, OID, OctetString, SequenceOf, SetOf, SliceReader, Tag,
    UTF8String, Writer,
};
use crate::cms::IssuerAndSerialNumber;
use crate::crmf::{CertTemplate, PKIPublicationInfo};
use crate::x509::signature::random_positive;
use crate::x509::{
    AlgorithmIdentifier, CRLReason, Extension, GeneralName, GeneralNames, Name, ReasonFlags,
};

use crate::cmc::body_part::{BodyPartID, BodyPartList, BodyPartPath, BodyPartReference};
use crate::cmc::error::CMCError;
use crate::cmc::message::{TaggedAttribute, TaggedRequest};
use crate::cmc::oid;
use crate::cmc::proofs::secrets_match;

/// The octets of a nonce or a transaction identifier that is made here. Those of a peer may be of
/// any length.
pub const NONCE_LEN: usize = 16;

/// Where RFC 10002 lets a [`Control`] be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ControlPlace {
    /// The `controlSequence` of a [`PKIData`](crate::cmc::PKIData) or of a
    /// [`PKIResponse`](crate::cmc::PKIResponse): RFC 10002 forbids neither, whichever of them
    /// it describes the control in.
    Message,
    /// The `controlSequence` of a [`PKIData`](crate::cmc::PKIData) only.
    PKIData,
    /// The `controlSequence` of a [`PKIResponse`](crate::cmc::PKIResponse) only.
    PKIResponse,
    /// A certification request: the attributes of a PKCS #10 one or the controls of a CRMF
    /// one.
    CertificationRequest,
}

/// The value of a control, as the type that RFC 10002 gives it.
///
/// A control is found by its type with `control` or `controls` of
/// [`PKIData`](crate::cmc::PKIData::control), [`PKIResponse`](crate::cmc::PKIResponse::control)
/// and [`TaggedRequest`](TaggedRequest::control), read from a [`TaggedAttribute`] with
/// [`value`](TaggedAttribute::value), and added to a message with
/// [`PKIDataBuilder::add_control`](crate::cmc::PKIDataBuilder::add_control) or its namesake. A
/// control that is defined elsewhere is handled in the same way once its value has this trait:
///
/// ```
/// use bouncycastle_pkix::asn1::{Asn1, OID, oid};
/// use bouncycastle_pkix::cmc::{Control, PKIData, PKIDataBuilder};
///
/// /// A priority, from 1.
/// #[derive(Asn1, Debug, PartialEq)]
/// #[asn1(transparent)]
/// struct Priority(u8);
///
/// impl Control<'_> for Priority {
///     const ATTR_TYPE: OID<'static> = oid!("1.3.6.1.4.1.22554.999.1");
/// }
///
/// let mut scratch = [0u8; 64];
/// let mut builder = PKIDataBuilder::new(&mut scratch);
/// builder.add_control(&Priority(3))?;
/// let request = PKIData::from_der(builder.finish()?)?;
/// assert_eq!(request.control::<Priority>()?, Some(Priority(3)));
/// # Ok::<(), bouncycastle_pkix::cmc::CMCError>(())
/// ```
///
/// RFC 10002 says of few controls whether a message may have several. `control` refuses a second
/// one of any, and who accepts them, or has to, reads them with `controls`.
///
/// RFC 10002's controls, by the last arc of their identifiers:
///
/// | | Type | Sent in |
/// | --- | --- | --- |
/// | 1 | [`CMCStatusInfo`](crate::cmc::CMCStatusInfo) | a response, and a client's answer to one |
/// | 2 | [`Identification`](crate::cmc::Identification) | a request |
/// | 3 | [`IdentityProof`](crate::cmc::IdentityProof), read only | a request |
/// | 4 | [`DataReturn`] | both |
/// | 5 | [`TransactionId`] | both |
/// | 6 | [`SenderNonce`] | both |
/// | 7 | [`RecipientNonce`] | both |
/// | 8 | [`AddExtensions`] | a request |
/// | 9 | [`EncryptedPOP`](crate::cmc::EncryptedPOP) | a response |
/// | 10 | [`DecryptedPOP`](crate::cmc::DecryptedPOP) | a request |
/// | 11 | [`LraPopWitness`](crate::cmc::LraPopWitness) | a request |
/// | 15 | [`GetCert`] | a request |
/// | 16 | [`GetCRL`] | a request |
/// | 17 | [`RevokeRequest`] | a request |
/// | 18 | [`RegInfo`] | a request |
/// | 19 | [`ResponseInfo`] | a response |
/// | 21 | [`QueryPending`] | a request |
/// | 22 | [`PopLinkRandom`](crate::cmc::PopLinkRandom) | a request |
/// | 23 | [`PopLinkWitness`](crate::cmc::PopLinkWitness), read only | a certification request |
/// | 24 | [`CMCCertId`] | both |
/// | 25 | [`CMCStatusInfoV2`](crate::cmc::CMCStatusInfoV2) | a response, and a client's answer to one |
/// | 26 | [`PublishTrustAnchors`] | a response, or the `PKIData` an [`AuthPublish`] names |
/// | 27 | [`AuthPublish`] | both |
/// | 28 | [`BatchRequests`] | a request |
/// | 29 | [`BatchResponses`] | a response |
/// | 30 | [`CMCPublicationInfo`] | a request |
/// | 31 | [`ModCertTemplate`] | a request |
/// | 32 | [`ControlsProcessed`] | a request |
/// | 33 | [`PopLinkWitnessV2`](crate::cmc::PopLinkWitnessV2) | a certification request |
/// | 34 | [`IdentityProofV2`](crate::cmc::IdentityProofV2) | a request |
/// | 35 | [`RaIdentityWitness`] | a request only |
/// | 36 | [`ChangeSubjectName`] | a certification request only |
/// | 37 | [`ResponseBody`] | a response only |
pub trait Control<'a>: Decode<'a> {
    /// The identifier of the control.
    const ATTR_TYPE: OID<'static>;

    /// Where the control may be. One that is looked for, or added, elsewhere is an error.
    const PLACE: ControlPlace = ControlPlace::Message;

    /// Refuses a value that decodes and that RFC 10002 does not let a sender make.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`], which says what is wrong with it.
    fn check_for_creation(&self) -> Result<(), CMCError> {
        Ok(())
    }
}

/// The one value of a control of several forms, in the part numbered `id`.
fn one_value<'a, T: Decode<'a>>(
    values: &SetOf<'a, Any<'a>>,
    id: BodyPartID,
) -> Result<T, CMCError> {
    // What was built here and not decoded has no configuration, and may hold BER.
    let config = values.encoded().map_or(Config::BER, |reader| reader.config().clone());
    let mut values = values.iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(CMCError::ControlValueCount(id));
    };
    value
        .and_then(|value| value.decode_as::<T>(&config))
        .map_err(|e| CMCError::InvalidControlValue(id, e))
}

impl<'a> TaggedAttribute<'a> {
    /// The value, if this is the control `T`, decoded under the rules the message was read
    /// under. `None` is a control of another type, which the caller is to try as the other
    /// types it processes, and then to treat as not recognized.
    ///
    /// Where the control is, is not looked at ([`Control::PLACE`]).
    ///
    /// # Errors
    /// [`CMCError::ControlValueCount`] if it has no value or several, and
    /// [`CMCError::InvalidControlValue`] if the value does not decode, both with the number of
    /// the control.
    pub fn value<T: Control<'a>>(&self) -> Result<Option<T>, CMCError> {
        if self.attr_type != T::ATTR_TYPE {
            return Ok(None);
        }
        one_value(&self.attr_values, self.body_part_id).map(Some)
    }
}

/// The controls `T` of a message's `controls`, which are of a message of the kind `place`, once all
/// of them have been read.
pub(in crate::cmc) fn controls<'a, T: Control<'a>>(
    controls: &SequenceOf<'a, TaggedAttribute<'a>>,
    place: ControlPlace,
) -> Result<impl Iterator<Item = (BodyPartID, T)> + use<'a, T>, CMCError> {
    let read = |control: Result<TaggedAttribute<'a>, CMCError>| {
        let control = control?;
        let value = one_value::<T>(&control.attr_values, control.body_part_id)?;
        Ok::<_, CMCError>((control.body_part_id, value))
    };
    for control in of_type::<T>(controls, place) {
        read(control)?;
    }
    // Each was read above.
    Ok(of_type::<T>(controls, place).filter_map(move |control| read(control).ok()))
}

/// The control `T` of a message's `controls`, if it is there once.
pub(in crate::cmc) fn control<'a, T: Control<'a>>(
    controls: &SequenceOf<'a, TaggedAttribute<'a>>,
    place: ControlPlace,
) -> Result<Option<T>, CMCError> {
    let mut found = of_type::<T>(controls, place);
    let Some(control) = found.next().transpose()? else { return Ok(None) };
    if let Some(again) = found.next().transpose()? {
        return Err(CMCError::RepeatedControl(again.body_part_id));
    }
    one_value(&control.attr_values, control.body_part_id).map(Some)
}

fn of_type<'a, T: Control<'a>>(
    controls: &SequenceOf<'a, TaggedAttribute<'a>>,
    place: ControlPlace,
) -> impl Iterator<Item = Result<TaggedAttribute<'a>, CMCError>> + use<'a, T> {
    let controls = controls.iter();
    #[cfg(test)]
    let controls = controls.inspect(|_| crate::cmc::body_part::tests::count_a_read());
    controls.filter_map(move |control| match control {
        Ok(control) if control.attr_type != T::ATTR_TYPE => None,
        Ok(control) if !may_be_in::<T>(place) => {
            Some(Err(CMCError::MisplacedControl(control.body_part_id)))
        }
        control => Some(control.map_err(CMCError::from)),
    })
}

fn may_be_in<'a, T: Control<'a>>(message: ControlPlace) -> bool {
    T::PLACE == ControlPlace::Message || T::PLACE == message
}

/// Refuses a control that may not be added to a message of the kind `message`.
pub(in crate::cmc) fn check_for_creation<'a, T: Control<'a>>(
    control: &T,
    message: ControlPlace,
) -> Result<(), CMCError> {
    if !may_be_in::<T>(message) {
        return Err(CMCError::InvalidForCreation(match T::PLACE {
            ControlPlace::CertificationRequest => {
                "a control that goes in a certification request is not one of a message's"
            }
            ControlPlace::PKIResponse => "a control of a PKIResponse is not in a PKIData",
            _ => "a control of a PKIData is not in a PKIResponse",
        }));
    }
    control.check_for_creation()
}

impl<'a> TaggedRequest<'a> {
    /// The control `T` of this certification request, for one whose [`Control::PLACE`] is
    /// there: an attribute of a PKCS #10 request or a control of a CRMF one. A request of
    /// another kind has none that is known.
    ///
    /// # Errors
    /// With the request's number: [`CMCError::RepeatedControl`] if it is there twice,
    /// [`CMCError::ControlValueCount`] if it has no value or several,
    /// [`CMCError::InvalidControlValue`] if the value does not decode and
    /// [`CMCError::MisplacedControl`] for a `T` that is a message's. [`CMCError::ASN1`] if the
    /// attributes or controls do not decode.
    pub fn control<T: Control<'a>>(&self) -> Result<Option<T>, CMCError> {
        let id = self.body_part_id()?;
        let mut found = None;
        let mut take = |value: Result<T, CMCError>| {
            if T::PLACE != ControlPlace::CertificationRequest {
                return Err(CMCError::MisplacedControl(id));
            }
            match found.replace(value?) {
                Some(_) => Err(CMCError::RepeatedControl(id)),
                None => Ok(()),
            }
        };
        match self {
            TaggedRequest::tcr(request) => {
                let info = &request.certification_request.certification_request_info.value;
                for attribute in info.attributes() {
                    let attribute = attribute?;
                    if attribute.r#type == T::ATTR_TYPE {
                        take(one_value(&attribute.values, id))?;
                    }
                }
            }
            TaggedRequest::crm(request) => {
                if let Some(controls) = &request.cert_request().controls {
                    let config =
                        controls.0.encoded().map_or(Config::BER, |reader| reader.config().clone());
                    for control in controls.iter() {
                        let control = control?;
                        if control.r#type == T::ATTR_TYPE {
                            let value = control.value.decode_as::<T>(&config);
                            take(value.map_err(|e| CMCError::InvalidControlValue(id, e)))?;
                        }
                    }
                }
            }
            TaggedRequest::orm(_) => {}
        }
        Ok(found)
    }
}

/// `DataReturn ::= OCTET STRING` (RFC 10002 Section 6.4): data of the client's, opaque to the
/// server, which "MUST return it as part of the PKI Response".
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct DataReturn<'a>(pub OctetString<'a>);

impl<'a> Control<'a> for DataReturn<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_DATA_RETURN;
}

/// `TransactionId ::= INTEGER` (RFC 10002 Section 6.6): chosen by the client, and the same in
/// every message of the transaction.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct TransactionId<'a>(pub Int<'a>);

impl<'a> TransactionId<'a> {
    /// A new identifier, positive and 126 bits of it from `rng`, whose octets are written into
    /// `octets`. A client keeps them until the transaction is complete: over them,
    /// [`Int::new`] is this number.
    ///
    /// # Errors
    /// [`CMCError::RNG`] if `rng` fails, with `octets` all zero.
    pub fn from_rng(rng: &mut dyn RNG, octets: &'a mut [u8; NONCE_LEN]) -> Result<Self, CMCError> {
        octets.fill(0);
        *octets = random_positive(rng)?;
        Ok(TransactionId(Int::new(octets)?))
    }
}

impl<'a> Control<'a> for TransactionId<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_TRANSACTION_ID;
}

/// `SenderNonce ::= OCTET STRING` (RFC 10002 Section 6.6): the sender's own, which the answer
/// has as its [`RecipientNonce`].
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct SenderNonce<'a>(pub OctetString<'a>);

impl<'a> SenderNonce<'a> {
    /// A new nonce from `rng`, which is written into `octets`: the sender keeps them, to compare
    /// with the [`RecipientNonce`] of the answer.
    ///
    /// # Errors
    /// [`CMCError::RNG`] if `rng` fails, with `octets` all zero.
    pub fn from_rng(rng: &mut dyn RNG, octets: &'a mut [u8; NONCE_LEN]) -> Result<Self, CMCError> {
        rng.next_bytes_exact_out(octets)?;
        Ok(SenderNonce(OctetString::new(octets)))
    }
}

impl<'a> Control<'a> for SenderNonce<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_SENDER_NONCE;
}

/// `RecipientNonce ::= OCTET STRING` (RFC 10002 Section 6.6): the [`SenderNonce`] of the
/// message this one answers, which its receiver compares with the one it sent.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct RecipientNonce<'a>(pub OctetString<'a>);

impl<'a> Control<'a> for RecipientNonce<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_RECIPIENT_NONCE;
}

/// The most octets of a transaction identifier or nonce that [`StoredTransactionId`] and
/// [`StoredNonce`] hold. RFC 10002 sets no limit, and those made here have [`NONCE_LEN`].
pub const MAX_STORED_LEN: usize = 64;

/// Octets of a peer's choosing, with zeros after them: equal where they are, and as a key of a map.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct StoredOctets {
    octets: [u8; MAX_STORED_LEN],
    len: usize,
}

impl StoredOctets {
    fn new(value: &[u8]) -> Result<Self, CMCError> {
        let mut octets = [0; MAX_STORED_LEN];
        octets.get_mut(..value.len()).ok_or(CMCError::TooLongToStore)?.copy_from_slice(value);
        Ok(StoredOctets { octets, len: value.len() })
    }

    fn as_bytes(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }
}

impl core::fmt::Debug for StoredOctets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_bytes().fmt(f)
    }
}

/// A [`TransactionId`] that owns its octets: what a server keeps of a transaction while a request
/// is pending, to know the client's next message by. It may be the key of a map, but the client
/// chose it, and two clients may choose one: a server looks it up among those of the client that
/// the message verified as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoredTransactionId(StoredOctets);

impl StoredTransactionId {
    /// A copy of `transaction_id`.
    ///
    /// # Errors
    /// [`CMCError::TooLongToStore`] if it has more than [`MAX_STORED_LEN`] octets.
    pub fn new(transaction_id: &TransactionId<'_>) -> Result<Self, CMCError> {
        StoredOctets::new(transaction_id.0.as_bytes()).map(StoredTransactionId)
    }

    /// The contents of the INTEGER, as [`Int::new`] takes them.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether it is `transaction_id`.
    pub fn matches(&self, transaction_id: &TransactionId<'_>) -> bool {
        self.as_bytes() == transaction_id.0.as_bytes()
    }
}

/// A nonce that owns its octets: the one a message was sent with, kept to compare with the
/// [`RecipientNonce`] of the next one, or the other side's [`SenderNonce`], kept to give back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoredNonce(StoredOctets);

impl StoredNonce {
    /// A copy of `nonce`, of one's own or of the other side's.
    ///
    /// # Errors
    /// [`CMCError::TooLongToStore`] if it has more than [`MAX_STORED_LEN`] octets.
    pub fn new(nonce: &SenderNonce<'_>) -> Result<Self, CMCError> {
        StoredOctets::new(nonce.0.as_bytes()).map(StoredNonce)
    }

    /// Its octets.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether a message gives it back as `recipient_nonce`.
    pub fn matches(&self, recipient_nonce: &RecipientNonce<'_>) -> bool {
        self.as_bytes() == recipient_nonce.0.as_bytes()
    }

    /// The control that gives it back to the side that sent it.
    pub fn to_recipient_nonce(&self) -> RecipientNonce<'_> {
        RecipientNonce(OctetString::new(self.as_bytes()))
    }
}

/// `AddExtensions ::= SEQUENCE { pkiDataReference BodyPartID, certReferences SEQUENCE OF
/// BodyPartID, extensions SEQUENCE OF Extension }` (RFC 10002 Section 6.5.2): extensions an RA
/// adds to certification requests. Deprecated for [`ModCertTemplate`]. A request may have
/// several.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AddExtensions<'a> {
    /// The `cmsSequence` member with the message the certification requests are in, or 0 for
    /// this message.
    pub pki_data_reference: BodyPartID,
    /// The certification requests, by their numbers in that message.
    pub cert_references: SequenceOf<'a, BodyPartID>,
    /// The extensions, which are not checked for one that is there twice.
    pub extensions: SequenceOf<'a, Extension<'a>>,
}

impl<'a> Control<'a> for AddExtensions<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_ADD_EXTENSIONS;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        for reference in self.cert_references.iter() {
            if reference? == BodyPartID::CURRENT {
                return Err(CMCError::InvalidForCreation(
                    "a certReferences of AddExtensions names certification requests, and 0 is none",
                ));
            }
        }
        Ok(())
    }
}

/// `ModCertTemplate ::= SEQUENCE { pkiDataReference BodyPartPath, certReferences BodyPartList,
/// replace BOOLEAN DEFAULT TRUE, certTemplate CertTemplate }` (RFC 10002 Section 6.5.1): what
/// an RA changes in certification requests. A request may have several; those of an outer
/// message override those of one nested in it.
#[derive(Asn1, Clone, Debug)]
pub struct ModCertTemplate<'a> {
    /// The path to the message the certification requests are in; 0 alone is this message.
    pub pki_data_reference: BodyPartPath<'a>,
    /// The certification requests, by their numbers in that message: PKCS #10 or CRMF.
    pub cert_references: BodyPartList<'a>,
    /// Whether the fields of the template replace those of the requests, or remove them.
    #[asn1(default = true)]
    pub replace: bool,
    /// The fields, of which those that are absent are left alone. "Each extension is treated
    /// as a single field."
    pub cert_template: CertTemplate<'a>,
}

impl<'a> Control<'a> for ModCertTemplate<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_MOD_CERT_TEMPLATE;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        for reference in self.cert_references.iter() {
            if reference? == BodyPartID::CURRENT {
                return Err(CMCError::InvalidForCreation(
                    "a certReferences of ModCertTemplate names certification requests, and 0 is none",
                ));
            }
        }
        Ok(())
    }
}

/// `GetCert ::= SEQUENCE { issuerName GeneralName, serialNumber INTEGER }` (RFC 10002 Section
/// 6.9): asks for a certificate that has been issued.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct GetCert<'a> {
    /// The issuer.
    pub issuer_name: GeneralName<'a>,
    /// The certificate's serial number.
    pub serial_number: Int<'a>,
}

impl<'a> Control<'a> for GetCert<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_GET_CERT;
}

/// `GetCRL ::= SEQUENCE { issuerName Name, cRLName GeneralName OPTIONAL, time GeneralizedTime
/// OPTIONAL, reasons ReasonFlags OPTIONAL }` (RFC 10002 Section 6.10): asks for a CRL.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct GetCRL<'a> {
    /// The issuer of the CRL.
    pub issuer_name: Name<'a>,
    /// The name of the CRL's distribution point.
    pub crl_name: Option<GeneralName<'a>>,
    /// Asks for the CRL whose `thisUpdate` is nearest before this, and not the latest.
    pub time: Option<GeneralizedTime>,
    /// The reasons a CRL that covers only some of them is to have.
    pub reasons: Option<ReasonFlags<'a>>,
}

impl<'a> Control<'a> for GetCRL<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_GET_CRL;
}

/// `RevokeRequest ::= SEQUENCE { issuerName Name, serialNumber INTEGER, reason CRLReason,
/// invalidityDate GeneralizedTime OPTIONAL, sharedSecret OCTET STRING OPTIONAL, comment
/// UTF8String OPTIONAL }` (RFC 10002 Section 6.11): asks for a certificate to be revoked.
///
/// `Debug` does not show the shared secret, which is one until the certificate is revoked, and two
/// of these are not compared: [`shared_secret_matches`](Self::shared_secret_matches) compares the
/// secret.
#[derive(Asn1, Clone)]
pub struct RevokeRequest<'a> {
    /// The issuer of the certificate.
    pub issuer_name: Name<'a>,
    /// The certificate's serial number.
    pub serial_number: Int<'a>,
    /// Why, as the requester suggests it.
    pub reason: CRLReason,
    /// The date to go in the CRL entry's Invalidity Date extension, as the requester suggests
    /// it.
    pub invalidity_date: Option<GeneralizedTime>,
    /// "a secret value registered by the EE when the certificate was obtained", for a
    /// requester that has lost the key it would sign with.
    pub shared_secret: Option<OctetString<'a>>,
    /// A comment, for a person to read.
    pub comment: Option<UTF8String<'a>>,
}

impl<'a> RevokeRequest<'a> {
    /// A request for the certificate that `issuer_name` issued under `serial_number`, with none of
    /// the optional fields.
    pub const fn new(issuer_name: Name<'a>, serial_number: Int<'a>, reason: CRLReason) -> Self {
        RevokeRequest {
            issuer_name,
            serial_number,
            reason,
            invalidity_date: None,
            shared_secret: None,
            comment: None,
        }
    }

    /// With the date to suggest for the CRL entry's Invalidity Date extension: a
    /// [`GeneralizedTime`] or a [`Time`](crate::x509::Time).
    pub fn with_invalidity_date(mut self, invalidity_date: impl Into<GeneralizedTime>) -> Self {
        self.invalidity_date = Some(invalidity_date.into());
        self
    }

    /// With the secret that was registered for the certificate. It is sent as it is, and used up
    /// by being sent.
    pub fn with_shared_secret(mut self, shared_secret: &'a [u8]) -> Self {
        self.shared_secret = Some(OctetString::new(shared_secret));
        self
    }

    /// With a comment.
    pub fn with_comment(mut self, comment: &'a str) -> Self {
        self.comment = Some(UTF8String::new(comment));
        self
    }

    /// Whether the request has the shared secret `registered`, the one the server has for the
    /// certificate. Whether the certificate is then revoked, and for what reason, is the server's
    /// policy.
    ///
    /// The time it takes depends on the two lengths, and not on the octets or on where they
    /// differ. A request without a secret does not match, and nothing matches an empty
    /// `registered`. A server that keeps a hash of the secret makes the same hash of
    /// `shared_secret`, and compares the two with [`secrets_match`](crate::cmc::secrets_match).
    pub fn shared_secret_matches(&self, registered: &[u8]) -> bool {
        self.shared_secret
            .as_ref()
            .is_some_and(|secret| secrets_match(secret.as_bytes(), registered))
    }
}

impl core::fmt::Debug for RevokeRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RevokeRequest")
            .field("issuer_name", &self.issuer_name)
            .field("serial_number", &self.serial_number)
            .field("reason", &self.reason)
            .field("invalidity_date", &self.invalidity_date)
            .field("shared_secret", &self.shared_secret.as_ref().map(|_| "<redacted>"))
            .field("comment", &self.comment)
            .finish()
    }
}

impl<'a> Control<'a> for RevokeRequest<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_REVOKE_REQUEST;
}

/// `RegInfo ::= OCTET STRING` (RFC 10002 Section 6.12): what client and server have agreed the
/// client sends.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct RegInfo<'a>(pub OctetString<'a>);

impl<'a> Control<'a> for RegInfo<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_REG_INFO;
}

/// `ResponseInfo ::= OCTET STRING` (RFC 10002 Section 6.12): what client and server have
/// agreed the server sends.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct ResponseInfo<'a>(pub OctetString<'a>);

impl<'a> Control<'a> for ResponseInfo<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_RESPONSE_INFO;
}

/// `QueryPending ::= OCTET STRING` (RFC 10002 Section 6.13): the `pendToken` of a
/// [`PendInfo`](crate::cmc::PendInfo), to ask what has become of the request.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct QueryPending<'a>(pub OctetString<'a>);

impl<'a> Control<'a> for QueryPending<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_QUERY_PENDING;
}

/// `CMCCertId ::= IssuerAndSerialNumber` (RFC 10002 Section 6.14), the value of the Confirm
/// Certificate Acceptance control: the certificate that is accepted, or in a response is to
/// be.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct CMCCertId<'a>(pub IssuerAndSerialNumber<'a>);

impl<'a> Control<'a> for CMCCertId<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_CONFIRM_CERT_ACCEPTANCE;
}

/// `PublishTrustAnchors ::= SEQUENCE { seqNumber INTEGER, hashAlgorithm AlgorithmIdentifier,
/// anchorHashes SEQUENCE OF OCTET STRING }` (RFC 10002 Section 6.15): the trust anchors a
/// client is to use.
///
/// "Incorrect handling of this control allows for an attacker to change the set of trust
/// anchors on the client": Section 6.15 has what is to be checked before one is acted on.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PublishTrustAnchors<'a> {
    /// The place in a sequence of updates, to be greater than that of the last one used.
    pub seq_number: Int<'a>,
    /// The hash algorithm of `anchor_hashes`.
    pub hash_algorithm: AlgorithmIdentifier<'a>,
    /// The hashes of the trust anchors' certificates, which may be in the signed-data around
    /// the message.
    pub anchor_hashes: SequenceOf<'a, OctetString<'a>>,
}

impl<'a> Control<'a> for PublishTrustAnchors<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_TRUSTED_ANCHORS;
}

/// `AuthPublish ::= BodyPartID` (RFC 10002 Section 6.16), the value of the Authenticated Data
/// control: the `cmsSequence` member, an authenticated-data, with a
/// [`PKIData`](crate::cmc::PKIData) whose controls are to be processed if it verifies.
#[derive(Asn1, Clone, Copy, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct AuthPublish(pub BodyPartID);

impl Control<'_> for AuthPublish {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_AUTH_DATA;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        match self.0 {
            BodyPartID::CURRENT => Err(CMCError::InvalidForCreation(
                "an AuthPublish names a member of cmsSequence, and 0 is none",
            )),
            _ => Ok(()),
        }
    }
}

/// The value of the Batch Request control, a `BodyPartList` (RFC 10002 Section 6.17): the
/// `cmsSequence` members that are requests to be processed.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct BatchRequests<'a>(pub BodyPartList<'a>);

impl<'a> Control<'a> for BatchRequests<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_BATCH_REQUESTS;
}

/// The value of the Batch Response control, a `BodyPartList` (RFC 10002 Section 6.17): the
/// `cmsSequence` members that answer a batch's requests.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct BatchResponses<'a>(pub BodyPartList<'a>);

impl<'a> Control<'a> for BatchResponses<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_BATCH_RESPONSES;
}

/// `CMCPublicationInfo ::= SEQUENCE { hashAlg AlgorithmIdentifier, certHashes SEQUENCE OF
/// OCTET STRING, pubInfo PKIPublicationInfo }` (RFC 10002 Section 6.18): certificates to be
/// published, or to be published no longer.
#[derive(Asn1, Clone, Debug)]
pub struct CMCPublicationInfo<'a> {
    /// The hash algorithm of `cert_hashes`.
    pub hash_alg: AlgorithmIdentifier<'a>,
    /// The hashes of the certificates.
    pub cert_hashes: SequenceOf<'a, OctetString<'a>>,
    /// Whether and where they are to be published.
    pub pub_info: PKIPublicationInfo<'a>,
}

impl<'a> Control<'a> for CMCPublicationInfo<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_PUBLISH_CERT;
}

/// `ControlsProcessed ::= SEQUENCE { bodyList SEQUENCE SIZE (1..MAX) OF BodyPartReference }`
/// (RFC 10002 Appendix A.1; Section 6.19 calls it `ControlList`): controls that an RA has
/// processed, which a server after it does not refuse for being unknown to it.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct ControlsProcessed<'a> {
    /// The controls, in this message and in those nested in it.
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub body_list: SequenceOf<'a, BodyPartReference<'a>>,
}

impl ControlsProcessed<'_> {
    /// Whether the control numbered `id` of the message this is in is one of them, for one in a
    /// nested message see [`has_path`](Self::has_path). The whole list is read, which the sender
    /// chose the length of.
    ///
    /// # Errors
    /// [`CMCError::ASN1`] if a reference does not decode, wherever it is in the list.
    pub fn has(&self, id: BodyPartID) -> Result<bool, CMCError> {
        self.has_path(&[id])
    }

    /// Whether the control at `path` is one of them: the numbers of the `cmsSequence` members that
    /// lead to the message it is in, from the message this is in, and its own number last. This is
    /// for a CA that an RA sends a client's request to as it was, nested in its own. The whole list
    /// is read.
    ///
    /// # Errors
    /// Those of [`has`](Self::has).
    pub fn has_path(&self, path: &[BodyPartID]) -> Result<bool, CMCError> {
        let mut found = false;
        for reference in self.body_list.iter() {
            let reference = reference?;
            let (mut listed, mut asked) = (reference.path().0.iter(), path.iter());
            // To its end, whatever it differs in: an error in it is one.
            let mut same = true;
            for id in listed.by_ref() {
                same &= asked.next() == Some(&id?);
            }
            found |= same && asked.next().is_none();
        }
        // 0 is the message, and no control.
        Ok(found && !path.contains(&BodyPartID::CURRENT))
    }
}

impl<'a> Control<'a> for ControlsProcessed<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_CONTROL_PROCESSED;
}

/// The value of the RA Identity Proof Witness control, a `BodyPartPath` (RFC 10002 Section
/// 6.20): the identity proof that an RA has verified, or the request it has verified the
/// identity for by other means. A request may have several.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct RaIdentityWitness<'a>(pub BodyPartPath<'a>);

impl<'a> Control<'a> for RaIdentityWitness<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_RA_IDENTITY_WITNESS;
    const PLACE: ControlPlace = ControlPlace::PKIData;
}

/// The value of the Response Body control, a `BodyPartPath` (RFC 10002 Section 6.21): the
/// `cmsSequence` member with another response that the client "MUST" process with this one.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct ResponseBody<'a>(pub BodyPartPath<'a>);

impl<'a> Control<'a> for ResponseBody<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_RESPONSE_BODY;
    const PLACE: ControlPlace = ControlPlace::PKIResponse;
}

/// `ChangeSubjectName ::= SEQUENCE { subject Name OPTIONAL, subjectAlt [1] GeneralNames
/// OPTIONAL }` (RFC 10002 Section 7.1): the name that the client asks to have in place of the
/// one it has. "At least one of the fields in the sequence MUST be present", and a value with
/// neither does not decode or encode.
///
/// The two are the whole of the name asked for, and one that is absent is not left as it was,
/// as a field of a [`ModCertTemplate`] is: it is taken out of the certificate.
///
/// `subjectAlt` has no tag in RFC 6402. That form is read as well, told from a `Name` by the tag
/// of its first member; `[1]` is always written.
#[derive(Clone, Debug)]
pub struct ChangeSubjectName<'a> {
    /// The subject name. If it is absent, "the name field of the template will be set to an
    /// empty sequence".
    pub subject: Option<Name<'a>>,
    /// The subject alternative name. If it is absent, "the Subject Alternative Name extension is
    /// removed from the certificate template".
    pub subject_alt: Option<GeneralNames<'a>>,
}

/// `subjectAlt` as it is written.
type SubjectAlt<'a> = Implicit<1, GeneralNames<'a>>;

/// What a SEQUENCE with no tag of its own is in a [`ChangeSubjectName`].
enum Untagged<'a> {
    Subject(Name<'a>),
    SubjectAlt(GeneralNames<'a>),
}

impl<'a> Decode<'a> for Untagged<'a> {
    /// The members of a `Name` are SETs, and those of a `GeneralNames` have context-specific
    /// tags. With no members it is a `Name`, a `GeneralNames` having one at least.
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        r.read_tlv_with(Some(Tag::SEQUENCE), |header, contents| match contents.peek_tag()? {
            None | Some(Tag::SET) => Name::decode_value(header, contents).map(Untagged::Subject),
            Some(Tag { class: Class::ContextSpecific, .. }) => {
                GeneralNames::decode_value(header, contents).map(Untagged::SubjectAlt)
            }
            Some(found) => Err(Error::new(
                ErrorKind::UnexpectedTag { expected: Some(Tag::SET), found },
                contents.offset(),
            )),
        })
    }
}

impl FixedTag for ChangeSubjectName<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl<'a> DecodeValue<'a> for ChangeSubjectName<'a> {
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
        let (mut subject, mut subject_alt) = (None, None);
        while contents.peek_tag()? == Some(Tag::SEQUENCE) && subject_alt.is_none() {
            let at = contents.offset();
            match contents.read()? {
                Untagged::Subject(_) if subject.is_some() => {
                    return Err(Error::new(ErrorKind::ConstraintViolated, at));
                }
                Untagged::Subject(name) => subject = Some(name),
                Untagged::SubjectAlt(names) => subject_alt = Some(names),
            }
        }
        if subject_alt.is_none() && contents.peek_tag()?.is_some() {
            subject_alt = Some(contents.read::<SubjectAlt<'_>>()?.0);
        }
        let change = ChangeSubjectName { subject, subject_alt };
        change.check_has_a_name(header.offset())?;
        Ok(change)
    }
}

impl EncodeValue for ChangeSubjectName<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        self.check_has_a_name(0)?;
        let subject_alt = self.subject_alt.as_ref().map_or(Ok(0), SubjectAlt::encoded_len_of)?;
        Ok(self.subject.encoded_len()?.saturating_add(subject_alt))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.subject.encode(w)?;
        self.subject_alt.as_ref().map_or(Ok(()), |names| SubjectAlt::encode_of(names, w))
    }
}

impl ChangeSubjectName<'_> {
    fn check_has_a_name(&self, offset: u64) -> Result<(), Error> {
        match (&self.subject, &self.subject_alt) {
            (None, None) => Err(Error::new(ErrorKind::ConstraintViolated, offset)),
            _ => Ok(()),
        }
    }
}

impl<'a> Control<'a> for ChangeSubjectName<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_CHANGE_SUBJECT_NAME;
    const PLACE: ControlPlace = ControlPlace::CertificationRequest;
}
