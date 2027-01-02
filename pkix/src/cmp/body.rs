//! The PKI message bodies, RFC 9810 Sections 5.1.2, 5.2 and 5.3.

use crate::asn1::{Asn1, BitString, GeneralizedTime, Int, Null, OctetString, SequenceOf};
use crate::cmp::header::InfoTypeAndValue;
use crate::cmp::message::PKIMessages;
use crate::cmp::status::{PKIStatus, PKIStatusInfo};
use crate::cms::EnvelopedData;
use crate::crmf::{
    CertId, CertReqMessages, CertTemplate, Controls, EncryptedKey, PKIPublicationInfo,
};
use crate::pkcs::CertificationRequest;
use crate::tsp::PKIFreeText;
use crate::x509::{
    AlgorithmIdentifier, Certificate, CertificateList, DistributionPointName, Extensions,
    GeneralName, GeneralNames, Time,
};

/// `PKIBody` (RFC 9810 Section 5.1.2), the "message-specific body elements". The module's
/// tags are explicit.
// A message has one body, held where it is decoded; the certificate-carrying forms set the
// size.
#[allow(clippy::large_enum_variant)]
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
#[allow(non_camel_case_types)]
pub enum PKIBody<'a> {
    /// Initialization request.
    #[asn1(explicit = 0)]
    ir(CertReqMessages<'a>),
    /// Initialization response.
    #[asn1(explicit = 1)]
    ip(CertRepMessage<'a>),
    /// Certification request.
    #[asn1(explicit = 2)]
    cr(CertReqMessages<'a>),
    /// Certification response.
    #[asn1(explicit = 3)]
    cp(CertRepMessage<'a>),
    /// A PKCS #10 certification request.
    #[asn1(explicit = 4)]
    p10cr(CertificationRequest<'a>),
    /// Proof-of-possession challenge.
    #[asn1(explicit = 5)]
    popdecc(SequenceOf<'a, Challenge<'a>>),
    /// Proof-of-possession response: "the retrieved INTEGER A ... is returned to the sender
    /// of the corresponding Challenge".
    #[asn1(explicit = 6)]
    popdecr(SequenceOf<'a, Int<'a>>),
    /// Key update request.
    #[asn1(explicit = 7)]
    kur(CertReqMessages<'a>),
    /// Key update response.
    #[asn1(explicit = 8)]
    kup(CertRepMessage<'a>),
    /// Key recovery request.
    #[asn1(explicit = 9)]
    krr(CertReqMessages<'a>),
    /// Key recovery response.
    #[asn1(explicit = 10)]
    krp(KeyRecRepContent<'a>),
    /// Revocation request.
    #[asn1(explicit = 11)]
    rr(SequenceOf<'a, RevDetails<'a>>),
    /// Revocation response.
    #[asn1(explicit = 12)]
    rp(RevRepContent<'a>),
    /// Cross-certification request.
    #[asn1(explicit = 13)]
    ccr(CertReqMessages<'a>),
    /// Cross-certification response.
    #[asn1(explicit = 14)]
    ccp(CertRepMessage<'a>),
    /// CA key update announcement.
    #[asn1(explicit = 15)]
    ckuann(CAKeyUpdContent<'a>),
    /// Certificate announcement.
    #[asn1(explicit = 16)]
    cann(Certificate<'a>),
    /// Revocation announcement.
    #[asn1(explicit = 17)]
    rann(RevAnnContent<'a>),
    /// CRL announcement.
    #[asn1(explicit = 18)]
    crlann(SequenceOf<'a, CertificateList<'a>>),
    /// Confirmation.
    #[asn1(explicit = 19)]
    pkiconf(Null),
    /// Nested messages, each with its own protection (Section 5.1.3.5).
    #[asn1(explicit = 20)]
    nested(PKIMessages<'a>),
    /// General message.
    #[asn1(explicit = 21)]
    genm(SequenceOf<'a, InfoTypeAndValue<'a>>),
    /// General response.
    #[asn1(explicit = 22)]
    genp(SequenceOf<'a, InfoTypeAndValue<'a>>),
    /// Error message.
    #[asn1(explicit = 23)]
    error(ErrorMsgContent<'a>),
    /// Certificate confirmation.
    #[asn1(explicit = 24)]
    certConf(SequenceOf<'a, CertStatus<'a>>),
    /// Polling request.
    #[asn1(explicit = 25)]
    pollReq(SequenceOf<'a, PollReq<'a>>),
    /// Polling response.
    #[asn1(explicit = 26)]
    pollRep(SequenceOf<'a, PollRep<'a>>),
}

impl PKIBody<'_> {
    /// Whether a certificate in a response is encrypted.
    pub(in crate::cmp) fn has_encrypted_certificate(&self) -> bool {
        let (PKIBody::ip(reply) | PKIBody::cp(reply) | PKIBody::kup(reply) | PKIBody::ccp(reply)) =
            self
        else {
            return false;
        };
        reply.response.iter().flatten().any(|response| {
            let pair = response.certified_key_pair.as_ref();
            pair.is_some_and(|pair| {
                matches!(pair.cert_or_enc_cert, CertOrEncCert::EncryptedCert(_))
            })
        })
    }

    /// The body's tag number, 0 for `ir` to 26 for `pollRep`.
    pub const fn kind(&self) -> u8 {
        match self {
            PKIBody::ir(_) => 0,
            PKIBody::ip(_) => 1,
            PKIBody::cr(_) => 2,
            PKIBody::cp(_) => 3,
            PKIBody::p10cr(_) => 4,
            PKIBody::popdecc(_) => 5,
            PKIBody::popdecr(_) => 6,
            PKIBody::kur(_) => 7,
            PKIBody::kup(_) => 8,
            PKIBody::krr(_) => 9,
            PKIBody::krp(_) => 10,
            PKIBody::rr(_) => 11,
            PKIBody::rp(_) => 12,
            PKIBody::ccr(_) => 13,
            PKIBody::ccp(_) => 14,
            PKIBody::ckuann(_) => 15,
            PKIBody::cann(_) => 16,
            PKIBody::rann(_) => 17,
            PKIBody::crlann(_) => 18,
            PKIBody::pkiconf(_) => 19,
            PKIBody::nested(_) => 20,
            PKIBody::genm(_) => 21,
            PKIBody::genp(_) => 22,
            PKIBody::error(_) => 23,
            PKIBody::certConf(_) => 24,
            PKIBody::pollReq(_) => 25,
            PKIBody::pollRep(_) => 26,
        }
    }
}

/// `CertRepMessage ::= SEQUENCE { caPubs [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate
/// OPTIONAL, response SEQUENCE OF CertResponse }` (RFC 9810 Section 5.3.4).
#[derive(Asn1, Clone, Debug)]
pub struct CertRepMessage<'a> {
    /// Certificates the CA publishes with the response; trusted only as the message's
    /// protection allows (Section 5.3.2).
    #[asn1(explicit = 1, constraint = "SIZE (1..MAX)")]
    pub ca_pubs: Option<SequenceOf<'a, Certificate<'a>>>,
    /// One response for each request.
    pub response: SequenceOf<'a, CertResponse<'a>>,
}

impl<'a> CertRepMessage<'a> {
    /// The responses, with no `caPubs`.
    pub const fn new(response: SequenceOf<'a, CertResponse<'a>>) -> Self {
        CertRepMessage { ca_pubs: None, response }
    }
}

/// `CertResponse` (RFC 9810 Section 5.3.4).
#[derive(Asn1, Clone, Debug)]
pub struct CertResponse<'a> {
    /// "To match this response with the corresponding request (a value of -1 is to be used
    /// if certReqId is not specified in the corresponding request, which can only be a
    /// p10cr)."
    pub cert_req_id: Int<'a>,
    /// What became of the request.
    pub status: PKIStatusInfo<'a>,
    /// The certificate, and the private key if the CA generated it.
    pub certified_key_pair: Option<CertifiedKeyPair<'a>>,
    /// "Analogous to the id-regInfo-utf8Pairs string defined for regInfo in CertReqMsg."
    pub rsp_info: Option<OctetString<'a>>,
}

impl<'a> CertResponse<'a> {
    /// The request `cert_req_id` granted, with its certificate in the clear and the status
    /// `accepted`.
    pub const fn accepted(cert_req_id: Int<'a>, certificate: Certificate<'a>) -> Self {
        CertResponse {
            cert_req_id,
            status: PKIStatusInfo::accepted(),
            certified_key_pair: Some(CertifiedKeyPair::certificate(certificate)),
            rsp_info: None,
        }
    }

    /// A response to `cert_req_id` that carries no certificate, with the `status` that says
    /// why: a rejection, or `waiting`.
    pub const fn rejected(cert_req_id: Int<'a>, status: PKIStatusInfo<'a>) -> Self {
        CertResponse { cert_req_id, status, certified_key_pair: None, rsp_info: None }
    }
}

/// `CertifiedKeyPair` (RFC 9810 Section 5.3.4).
#[derive(Asn1, Clone, Debug)]
pub struct CertifiedKeyPair<'a> {
    /// The certificate, in the clear or encrypted.
    pub cert_or_enc_cert: CertOrEncCert<'a>,
    /// The private key, for one generated centrally.
    #[asn1(explicit = 0)]
    pub private_key: Option<EncryptedKey<'a>>,
    /// Where the certificate was published.
    #[asn1(explicit = 1)]
    pub publication_info: Option<PKIPublicationInfo<'a>>,
}

impl<'a> CertifiedKeyPair<'a> {
    /// `certificate` in the clear, with no private key and no publication information.
    pub const fn certificate(certificate: Certificate<'a>) -> Self {
        CertifiedKeyPair {
            cert_or_enc_cert: CertOrEncCert::Certificate(certificate),
            private_key: None,
            publication_info: None,
        }
    }
}

/// `CertOrEncCert ::= CHOICE { certificate [0] CMPCertificate, encryptedCert [1]
/// EncryptedKey }` (RFC 9810 Section 5.3.4).
#[allow(clippy::large_enum_variant)]
#[derive(Asn1, Clone, Debug)]
pub enum CertOrEncCert<'a> {
    /// The certificate.
    #[asn1(explicit = 0)]
    Certificate(Certificate<'a>),
    /// The certificate encrypted to the key it certifies, as an indirect proof of
    /// possession (Section 5.2.8.3.2).
    #[asn1(explicit = 1)]
    EncryptedCert(EncryptedKey<'a>),
}

/// `Challenge` (RFC 9810 Section 5.2.8.3.3), one "per encryption or key agreement key
/// certification request".
#[derive(Asn1, Clone, Debug)]
pub struct Challenge<'a> {
    /// The one-way function: "MUST be present in the first Challenge; MAY be omitted in any
    /// subsequent Challenge".
    pub owf: Option<AlgorithmIdentifier<'a>>,
    /// "The result of applying the OWF to a randomly generated INTEGER, A."
    pub witness: OctetString<'a>,
    /// For `cmp2000`, "the encryption of Rand"; "MUST be an empty OCTET STRING for
    /// cmp2021(3) popdecc messages".
    pub challenge: OctetString<'a>,
    /// For `cmp2021`, "the encrypted value of Rand using CMS EnvelopedData".
    #[asn1(explicit = 0)]
    pub encrypted_rand: Option<EnvelopedData<'a>>,
}

/// `Rand ::= SEQUENCE { int INTEGER, sender GeneralName }` (RFC 9810 Section 5.2.8.3.3),
/// what a [`Challenge`] encrypts.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct Rand<'a> {
    /// "The randomly generated INTEGER A."
    pub int: Int<'a>,
    /// "The sender's name (as included in PKIHeader)."
    pub sender: GeneralName<'a>,
}

/// `KeyRecRepContent` (RFC 9810 Section 5.3.8).
#[derive(Asn1, Clone, Debug)]
pub struct KeyRecRepContent<'a> {
    /// What became of the request.
    pub status: PKIStatusInfo<'a>,
    /// A new signing certificate.
    #[asn1(explicit = 0)]
    pub new_sig_cert: Option<Certificate<'a>>,
    /// CA certificates.
    #[asn1(explicit = 1, constraint = "SIZE (1..MAX)")]
    pub ca_certs: Option<SequenceOf<'a, Certificate<'a>>>,
    /// The recovered key pairs.
    #[asn1(explicit = 2, constraint = "SIZE (1..MAX)")]
    pub key_pair_hist: Option<SequenceOf<'a, CertifiedKeyPair<'a>>>,
}

/// `RevDetails ::= SEQUENCE { certDetails CertTemplate, crlEntryDetails Extensions OPTIONAL }`
/// (RFC 9810 Section 5.3.9).
#[derive(Asn1, Clone, Debug)]
pub struct RevDetails<'a> {
    /// "Allows requester to specify as much as they can about the cert. for which revocation
    /// is requested."
    pub cert_details: CertTemplate<'a>,
    /// "Requested crlEntryExtensions."
    pub crl_entry_details: Option<Extensions<'a>>,
}

impl<'a> RevDetails<'a> {
    /// A request to revoke the certificate `cert_details` describes, with no CRL entry
    /// extensions.
    pub const fn new(cert_details: CertTemplate<'a>) -> Self {
        RevDetails { cert_details, crl_entry_details: None }
    }
}

/// `RevRepContent` (RFC 9810 Section 5.3.10).
#[derive(Asn1, Clone, Debug)]
pub struct RevRepContent<'a> {
    /// "In same order as was sent in RevReqContent."
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub status: SequenceOf<'a, PKIStatusInfo<'a>>,
    /// "IDs for which revocation was requested (same order as status)."
    #[asn1(explicit = 0, constraint = "SIZE (1..MAX)")]
    pub rev_certs: Option<SequenceOf<'a, CertId<'a>>>,
    /// "The resulting CRLs (there may be more than one)."
    #[asn1(explicit = 1, constraint = "SIZE (1..MAX)")]
    pub crls: Option<SequenceOf<'a, CertificateList<'a>>>,
}

impl<'a> RevRepContent<'a> {
    /// The statuses, one for each request in its order, with no certificate identifiers and
    /// no CRLs.
    pub const fn new(status: SequenceOf<'a, PKIStatusInfo<'a>>) -> Self {
        RevRepContent { status, rev_certs: None, crls: None }
    }
}

/// `CAKeyUpdAnnContent` (RFC 9810 Section 5.3.13), deprecated with `cmp2021`.
#[derive(Asn1, Clone, Debug)]
pub struct CAKeyUpdAnnContent<'a> {
    /// "Old pub signed with new priv."
    pub old_with_new: Certificate<'a>,
    /// "New pub signed with old priv."
    pub new_with_old: Certificate<'a>,
    /// "New pub signed with new priv."
    pub new_with_new: Certificate<'a>,
}

/// `CAKeyUpdContent ::= CHOICE { cAKeyUpdAnnV2 CAKeyUpdAnnContent, cAKeyUpdAnnV3 [0]
/// RootCaKeyUpdateContent }` (RFC 9810 Section 5.3.13).
#[derive(Asn1, Clone, Debug)]
pub enum CAKeyUpdContent<'a> {
    /// The deprecated form.
    CAKeyUpdAnnV2(CAKeyUpdAnnContent<'a>),
    /// The `cmp2021` form.
    #[asn1(explicit = 0)]
    CAKeyUpdAnnV3(RootCaKeyUpdateContent<'a>),
}

/// `RootCaKeyUpdateContent` (RFC 9810 Section 5.3.13).
#[derive(Asn1, Clone, Debug)]
pub struct RootCaKeyUpdateContent<'a> {
    /// "New root CA certificate."
    pub new_with_new: Certificate<'a>,
    /// "X.509 certificate containing the new public root CA key signed with the old private
    /// root CA key."
    #[asn1(explicit = 0)]
    pub new_with_old: Option<Certificate<'a>>,
    /// "X.509 certificate containing the old public root CA key signed with the new private
    /// root CA key."
    #[asn1(explicit = 1)]
    pub old_with_new: Option<Certificate<'a>>,
}

/// `RevAnnContent` (RFC 9810 Section 5.3.15).
#[derive(Asn1, Clone, Debug)]
pub struct RevAnnContent<'a> {
    /// The status.
    pub status: PKIStatus,
    /// The certificate.
    pub cert_id: CertId<'a>,
    /// When it will be revoked.
    pub will_be_revoked_at: GeneralizedTime,
    /// Since when it is not to be relied on.
    pub bad_since_date: GeneralizedTime,
    /// "Extra CRL details (e.g., crl number, reason, location, etc.)."
    pub crl_details: Option<Extensions<'a>>,
}

/// `ErrorMsgContent` (RFC 9810 Section 5.3.21).
#[derive(Asn1, Clone, Debug)]
pub struct ErrorMsgContent<'a> {
    /// What went wrong.
    pub pki_status_info: PKIStatusInfo<'a>,
    /// "Implementation-specific error codes."
    pub error_code: Option<Int<'a>>,
    /// "Implementation-specific error details."
    pub error_details: Option<PKIFreeText<'a>>,
}

impl<'a> ErrorMsgContent<'a> {
    /// An error message with `pki_status_info` and nothing else.
    pub const fn new(pki_status_info: PKIStatusInfo<'a>) -> Self {
        ErrorMsgContent { pki_status_info, error_code: None, error_details: None }
    }
}

/// `CertStatus` (RFC 9810 Section 5.3.18), one certificate's confirmation.
#[derive(Asn1, Clone, Debug)]
pub struct CertStatus<'a> {
    /// "The hash of the certificate, using the same hash algorithm as is used to create and
    /// verify the certificate signature", or `hash_alg` if that is given.
    pub cert_hash: OctetString<'a>,
    /// "To match this confirmation with the corresponding req/rep."
    pub cert_req_id: Int<'a>,
    /// Absent for an acceptance, or `accepted`; a `rejection` refuses the certificate.
    pub status_info: Option<PKIStatusInfo<'a>>,
    /// "The hash algorithm to use for calculating certHash", for a certificate whose
    /// signature algorithm names none; `cmp2021` only.
    #[asn1(explicit = 0)]
    pub hash_alg: Option<AlgorithmIdentifier<'a>>,
}

/// One entry of a `PollReqContent ::= SEQUENCE OF SEQUENCE { certReqId INTEGER }` (RFC 9810
/// Section 5.3.22).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PollReq<'a> {
    /// The request asked about, -1 for a request that is not a certificate request.
    pub cert_req_id: Int<'a>,
}

/// One entry of a `PollRepContent ::= SEQUENCE OF SEQUENCE { certReqId INTEGER, checkAfter
/// INTEGER, reason PKIFreeText OPTIONAL }` (RFC 9810 Section 5.3.22).
#[derive(Asn1, Clone, Debug)]
pub struct PollRep<'a> {
    /// The request answered.
    pub cert_req_id: Int<'a>,
    /// "Time in seconds" to wait before asking again.
    pub check_after: Int<'a>,
    /// Why, for a person to read.
    pub reason: Option<PKIFreeText<'a>>,
}

/// `OOBCertHash` (RFC 9810 Section 5.2.5), a root certificate's fingerprint given out of
/// band.
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct OOBCertHash<'a> {
    /// The hash algorithm.
    #[asn1(explicit = 0)]
    pub hash_alg: Option<AlgorithmIdentifier<'a>>,
    /// The certificate.
    #[asn1(explicit = 1)]
    pub cert_id: Option<CertId<'a>>,
    /// "Calculated over the DER encoding of the self-signed certificate with the identifier
    /// certID."
    pub hash_val: BitString<'a>,
}

/// `CertReqTemplateContent ::= SEQUENCE { certTemplate CertTemplate, keySpec Controls
/// OPTIONAL }` (RFC 9810 Section 5.3.19.16).
#[derive(Asn1, Clone, Debug)]
pub struct CertReqTemplateContent<'a> {
    /// "prefilled certTemplate structure elements": "The SubjectPublicKeyInfo field in the
    /// certTemplate MUST NOT be used."
    pub cert_template: CertTemplate<'a>,
    /// "MAY be used to specify supported algorithms."
    pub key_spec: Option<Controls<'a>>,
}

/// `CRLSource ::= CHOICE { dpn [0] DistributionPointName, issuer [1] GeneralNames }` (RFC
/// 9810 Section 5.3.19.17).
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub enum CRLSource<'a> {
    /// The distribution point's name.
    #[asn1(explicit = 0)]
    Dpn(DistributionPointName<'a>),
    /// The CRL's issuer.
    #[asn1(explicit = 1)]
    Issuer(GeneralNames<'a>),
}

/// `CRLStatus ::= SEQUENCE { source CRLSource, thisUpdate Time OPTIONAL }` (RFC 9810 Section
/// 5.3.19.17).
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct CRLStatus<'a> {
    /// Where the CRL comes from.
    pub source: CRLSource<'a>,
    /// The `thisUpdate` of the CRL the requester holds.
    pub this_update: Option<Time>,
}

/// `DHBMParameter ::= SEQUENCE { owf AlgorithmIdentifier, mac AlgorithmIdentifier }` (RFC
/// 9810 Section 5.1.3.2), the parameters of `id-DHBasedMac`. Carried, and not computed
/// here.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub struct DHBMParameter<'a> {
    /// "AlgId for an OWF."
    pub owf: AlgorithmIdentifier<'a>,
    /// "AlgId of the MAC algorithm."
    pub mac: AlgorithmIdentifier<'a>,
}

/// `KemBMParameter` (RFC 9810 Section 5.1.3.4), the parameters of `id-KemBasedMac`, which
/// `KemBasedMacKey` writes and `KemBasedMacVerifier` reads (features `kem` and `mac`).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct KemBMParameter<'a> {
    /// "AlgId of the Key Derivation Function algorithm."
    pub kdf: AlgorithmIdentifier<'a>,
    /// "MAY contain additional algorithm-specific context information."
    #[asn1(explicit = 0)]
    pub kem_context: Option<OctetString<'a>>,
    /// "Defines the length of the keying material output of the KDF", which "SHOULD be the maximum
    /// key length of the MAC function".
    #[asn1(constraint = "1..MAX")]
    pub len: u32,
    /// "AlgId of the MAC algorithm."
    pub mac: AlgorithmIdentifier<'a>,
}

/// `KemCiphertextInfo ::= SEQUENCE { kem AlgorithmIdentifier, ct OCTET STRING }` (RFC 9810
/// Section 5.1.1.5).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct KemCiphertextInfo<'a> {
    /// "AlgId of the KEM algorithm."
    pub kem: AlgorithmIdentifier<'a>,
    /// "Ciphertext output from the Encapsulate function."
    pub ct: OctetString<'a>,
}

/// `KemOtherInfo` (RFC 9810 Section 5.1.3.4), the KDF's context for KEM-based protection.
#[derive(Asn1, Clone, Debug)]
pub struct KemOtherInfo<'a> {
    /// "MUST be \"CMP-KEM\"."
    pub static_string: PKIFreeText<'a>,
    /// "MUST contain the values from the message previously received containing the
    /// ciphertext (ct) in KemCiphertextInfo."
    pub transaction_id: OctetString<'a>,
    /// "MAY contain additional algorithm-specific context information."
    #[asn1(explicit = 0)]
    pub kem_context: Option<OctetString<'a>>,
}
