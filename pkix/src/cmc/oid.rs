//! The object identifiers of RFC 10002 Appendix A.1, each checked arc by arc in
//! `tests/cmc/cmc_oid_tests.rs`. Those of the controls are in the order of their last arc; a
//! control's section is where RFC 10002 says what it means and how it is processed.

use crate::asn1::{OID, oid};

/// `id-cct-PKIData ::= { id-cct 2 }`, with `id-cct ::= { id-pkix 12 }` and `id-pkix ::= {
/// iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5) pkix(7) }`
/// (RFC 10002 Section 3.2.1): the content type of a [`PKIData`](crate::cmc::PKIData).
pub const ID_CCT_PKI_DATA: OID<'static> = oid!("1.3.6.1.5.5.7.12.2");

/// `id-cct-PKIResponse ::= { id-cct 3 }` (Section 4.2.1): the content type of a
/// [`PKIResponse`](crate::cmc::PKIResponse).
pub const ID_CCT_PKI_RESPONSE: OID<'static> = oid!("1.3.6.1.5.5.7.12.3");

/// `id-cmc-statusInfo ::= { id-cmc 1 }`, with `id-cmc ::= { id-pkix 7 }` (Section 6.1.2). Its
/// value is a `CMCStatusInfo`.
pub const ID_CMC_STATUS_INFO: OID<'static> = oid!("1.3.6.1.5.5.7.7.1");

/// `id-cmc-identification ::= { id-cmc 2 }` (Section 6.2.3). Its value is a `UTF8String`.
pub const ID_CMC_IDENTIFICATION: OID<'static> = oid!("1.3.6.1.5.5.7.7.2");

/// `id-cmc-identityProof ::= { id-cmc 3 }` (Section 6.2.2). Its value is an `OCTET STRING`.
pub const ID_CMC_IDENTITY_PROOF: OID<'static> = oid!("1.3.6.1.5.5.7.7.3");

/// `id-cmc-dataReturn ::= { id-cmc 4 }` (Section 6.4). Its value is an `OCTET STRING`.
pub const ID_CMC_DATA_RETURN: OID<'static> = oid!("1.3.6.1.5.5.7.7.4");

/// `id-cmc-transactionId ::= { id-cmc 5 }` (Section 6.6). Its value is an `INTEGER`.
pub const ID_CMC_TRANSACTION_ID: OID<'static> = oid!("1.3.6.1.5.5.7.7.5");

/// `id-cmc-senderNonce ::= { id-cmc 6 }` (Section 6.6). Its value is an `OCTET STRING`.
pub const ID_CMC_SENDER_NONCE: OID<'static> = oid!("1.3.6.1.5.5.7.7.6");

/// `id-cmc-recipientNonce ::= { id-cmc 7 }` (Section 6.6). Its value is an `OCTET STRING`.
pub const ID_CMC_RECIPIENT_NONCE: OID<'static> = oid!("1.3.6.1.5.5.7.7.7");

/// `id-cmc-addExtensions ::= { id-cmc 8 }` (Section 6.5.2). Its value is an `AddExtensions`.
pub const ID_CMC_ADD_EXTENSIONS: OID<'static> = oid!("1.3.6.1.5.5.7.7.8");

/// `id-cmc-encryptedPOP ::= { id-cmc 9 }` (Section 6.7). Its value is an `EncryptedPOP`.
pub const ID_CMC_ENCRYPTED_POP: OID<'static> = oid!("1.3.6.1.5.5.7.7.9");

/// `id-cmc-decryptedPOP ::= { id-cmc 10 }` (Section 6.7). Its value is a `DecryptedPOP`.
pub const ID_CMC_DECRYPTED_POP: OID<'static> = oid!("1.3.6.1.5.5.7.7.10");

/// `id-cmc-lraPOPWitness ::= { id-cmc 11 }` (Section 6.8). Its value is a `LraPopWitness`.
pub const ID_CMC_LRA_POP_WITNESS: OID<'static> = oid!("1.3.6.1.5.5.7.7.11");

/// `id-cmc-getCert ::= { id-cmc 15 }` (Section 6.9). Its value is a `GetCert`.
pub const ID_CMC_GET_CERT: OID<'static> = oid!("1.3.6.1.5.5.7.7.15");

/// `id-cmc-getCRL ::= { id-cmc 16 }` (Section 6.10). Its value is a `GetCRL`.
pub const ID_CMC_GET_CRL: OID<'static> = oid!("1.3.6.1.5.5.7.7.16");

/// `id-cmc-revokeRequest ::= { id-cmc 17 }` (Section 6.11). Its value is a `RevokeRequest`.
pub const ID_CMC_REVOKE_REQUEST: OID<'static> = oid!("1.3.6.1.5.5.7.7.17");

/// `id-cmc-regInfo ::= { id-cmc 18 }` (Section 6.12). Its value is an `OCTET STRING`.
pub const ID_CMC_REG_INFO: OID<'static> = oid!("1.3.6.1.5.5.7.7.18");

/// `id-cmc-responseInfo ::= { id-cmc 19 }` (Section 6.12). Its value is an `OCTET STRING`.
pub const ID_CMC_RESPONSE_INFO: OID<'static> = oid!("1.3.6.1.5.5.7.7.19");

/// `id-cmc-queryPending ::= { id-cmc 21 }` (Section 6.13). Its value is an `OCTET STRING`.
pub const ID_CMC_QUERY_PENDING: OID<'static> = oid!("1.3.6.1.5.5.7.7.21");

/// `id-cmc-popLinkRandom ::= { id-cmc 22 }` (Section 6.3.1.3). Its value is an `OCTET STRING`.
pub const ID_CMC_POP_LINK_RANDOM: OID<'static> = oid!("1.3.6.1.5.5.7.7.22");

/// `id-cmc-popLinkWitness ::= { id-cmc 23 }` (Section 6.3.1.2). Its value is an `OCTET STRING`.
pub const ID_CMC_POP_LINK_WITNESS: OID<'static> = oid!("1.3.6.1.5.5.7.7.23");

/// `id-cmc-confirmCertAcceptance ::= { id-cmc 24 }` (Section 6.14). Its value is a `CMCCertId`.
pub const ID_CMC_CONFIRM_CERT_ACCEPTANCE: OID<'static> = oid!("1.3.6.1.5.5.7.7.24");

/// `id-cmc-statusInfoV2 ::= { id-cmc 25 }` (Section 6.1.1). Its value is a `CMCStatusInfoV2`.
pub const ID_CMC_STATUS_INFO_V2: OID<'static> = oid!("1.3.6.1.5.5.7.7.25");

/// `id-cmc-trustedAnchors ::= { id-cmc 26 }` (Section 6.15). Its value is a
/// `PublishTrustAnchors`.
pub const ID_CMC_TRUSTED_ANCHORS: OID<'static> = oid!("1.3.6.1.5.5.7.7.26");

/// `id-cmc-authData ::= { id-cmc 27 }` (Section 6.16). Its value is an `AuthPublish`.
pub const ID_CMC_AUTH_DATA: OID<'static> = oid!("1.3.6.1.5.5.7.7.27");

/// `id-cmc-batchRequests ::= { id-cmc 28 }` (Section 6.17). Its value is a `BodyPartList`.
pub const ID_CMC_BATCH_REQUESTS: OID<'static> = oid!("1.3.6.1.5.5.7.7.28");

/// `id-cmc-batchResponses ::= { id-cmc 29 }` (Section 6.17). Its value is a `BodyPartList`.
pub const ID_CMC_BATCH_RESPONSES: OID<'static> = oid!("1.3.6.1.5.5.7.7.29");

/// `id-cmc-publishCert ::= { id-cmc 30 }` (Section 6.18). Its value is a `CMCPublicationInfo`.
pub const ID_CMC_PUBLISH_CERT: OID<'static> = oid!("1.3.6.1.5.5.7.7.30");

/// `id-cmc-modCertTemplate ::= { id-cmc 31 }` (Section 6.5.1). Its value is a
/// `ModCertTemplate`.
pub const ID_CMC_MOD_CERT_TEMPLATE: OID<'static> = oid!("1.3.6.1.5.5.7.7.31");

/// `id-cmc-controlProcessed ::= { id-cmc 32 }` (Section 6.19). Its value is a
/// `ControlsProcessed`.
pub const ID_CMC_CONTROL_PROCESSED: OID<'static> = oid!("1.3.6.1.5.5.7.7.32");

/// `id-cmc-popLinkWitnessV2 ::= { id-cmc 33 }` (Section 6.3.1.1). Its value is a
/// `PopLinkWitnessV2`.
///
/// RFC 6402's 2008 module has this arc and that of [`ID_CMC_IDENTITY_PROOF_V2`] exchanged, which
/// is not accepted.
pub const ID_CMC_POP_LINK_WITNESS_V2: OID<'static> = oid!("1.3.6.1.5.5.7.7.33");

/// `id-cmc-identityProofV2 ::= { id-cmc 34 }` (Section 6.2.1). Its value is an
/// `IdentityProofV2`.
pub const ID_CMC_IDENTITY_PROOF_V2: OID<'static> = oid!("1.3.6.1.5.5.7.7.34");

/// `id-cmc-raIdentityWitness ::= { id-cmc 35 }` (Section 6.20). Its value is a `BodyPartPath`.
pub const ID_CMC_RA_IDENTITY_WITNESS: OID<'static> = oid!("1.3.6.1.5.5.7.7.35");

/// `id-cmc-changeSubjectName ::= { id-cmc 36 }` (Section 7.1): not a control but an attribute
/// of a PKCS #10 request or a control of a CRMF one. Its value is a `ChangeSubjectName`.
pub const ID_CMC_CHANGE_SUBJECT_NAME: OID<'static> = oid!("1.3.6.1.5.5.7.7.36");

/// `id-cmc-responseBody ::= { id-cmc 37 }` (Section 6.21). Its value is a `BodyPartPath`.
pub const ID_CMC_RESPONSE_BODY: OID<'static> = oid!("1.3.6.1.5.5.7.7.37");

/// `id-aa-cmc-unsignedData ::= { id-aa 34 }`, with `id-aa ::= { iso(1) member-body(2) us(840)
/// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) id-aa(2) }` (Section 3.2.3): the unsigned or
/// unauthenticated attribute whose values are [`CMCUnsignedData`](crate::cmc::CMCUnsignedData).
pub const ID_AA_CMC_UNSIGNED_DATA: OID<'static> = oid!("1.2.840.113549.1.9.16.2.34");

/// `id-alg-noSignature ::= { id-pkix id-alg(6) 2 }` (Appendix C.1): the algorithm of a
/// certification request whose key cannot sign. It proves nothing: "there is no security
/// associated with this signature type".
pub const ID_ALG_NO_SIGNATURE: OID<'static> = oid!("1.3.6.1.5.5.7.6.2");

/// `id-kp-cmcCA ::= { id-kp 27 }`, with `id-kp ::= { id-pkix 3 }` (Section 9.1): the extended
/// key usage of a CMC CA.
pub const ID_KP_CMC_CA: OID<'static> = oid!("1.3.6.1.5.5.7.3.27");

/// `id-kp-cmcRA ::= { id-kp 28 }` (Section 9.1): the extended key usage of a CMC registration
/// authority.
pub const ID_KP_CMC_RA: OID<'static> = oid!("1.3.6.1.5.5.7.3.28");

/// `id-kp-cmcArchive ::= { id-kp 29 }` (Section 9.1): the extended key usage of a CMC archive
/// server.
pub const ID_KP_CMC_ARCHIVE: OID<'static> = oid!("1.3.6.1.5.5.7.3.29");

/// `id-ad-cmc ::= { id-ad 12 }`, with `id-ad ::= { id-pkix 48 }` (Section 9.2): the subject
/// information access method for where a CA takes CMC requests.
pub const ID_AD_CMC: OID<'static> = oid!("1.3.6.1.5.5.7.48.12");
