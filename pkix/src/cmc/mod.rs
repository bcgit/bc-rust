//! Certificate Management over CMS (RFC 10002): PKI Requests and Responses, on [`crate::asn1`]
//! and [`crate::cms`], with the certification requests, controls and CMS messages in them.
//!
//! A [`PKIDataBuilder`] makes a request's [`PKIData`] from PKCS #10 and [`crate::crmf`]
//! requests and controls, and a [`PKIResponseBuilder`] the [`PKIResponse`] that answers it;
//! either side reads the other's with `from_ber_with`, and looks up what a control refers to
//! by its number with [`PKIData::find`] and [`PKIData::resolve`]. [`Control`] lists the types
//! of the controls.
//!
//! The encoding goes in a signed-data or authenticated-data that [`crate::cms`]'s builders
//! write and its `ContentInfo::from_ber` reads, in BER or DER, under the content type
//! [`ID_CCT_PKI_DATA`](oid::ID_CCT_PKI_DATA) or
//! [`ID_CCT_PKI_RESPONSE`](oid::ID_CCT_PKI_RESPONSE). Verifying one gives a type that says who
//! made it:
//!
//! | Type | Who made the message |
//! | --- | --- |
//! | [`CertificateSignedRequest`], [`CertificateSignedResponse`] | the holders of the keys of certificates the caller has validated |
//! | [`SelfSignedRequest`] | **not known**: whoever holds the key it asks a certificate for |
//! | `SharedSecretRequest`, `SharedSecretResponse` (feature `pbe`) | someone who has the `SharedSecret` |
//! | [`SimplePKIResponse`] | **not known**: nothing in it is authenticated |
//!
//! A Simple PKI Request is a [`CertificationRequest`](crate::pkcs::CertificationRequest) as it
//! is, which shows possession of its key and not who asks: it "MUST NOT be used if a
//! Proof-of-Identity needs to be included" (RFC 10002 Section 3.1).
//!
//! # Usage Examples
//!
//! [`PKIDataBuilder`] has a request built and read. A server going over the controls of one,
//! returning what the client is to have back and answering with a status for each control it
//! does not know, and the client reading the answer:
//!
//! ```
//! use bouncycastle_pkix::asn1::{Config, OctetString};
//! use bouncycastle_pkix::cmc::{
//!     BodyPartReference, CMCFailInfo, CMCStatus, CMCStatusInfoV2, Control, DataReturn,
//!     OtherInfoV2, PKIData, PKIResponse, PKIResponseBuilder, RecipientNonce, SenderNonce,
//!     TransactionId,
//! };
//!
//! # use bouncycastle_pkix::asn1::{Int, Null, oid as new_oid};
//! # use bouncycastle_pkix::cmc::PKIDataBuilder;
//! # let (client_nonce, server_nonce) = ([0x5A; 16], [0xA5; 16]);
//! # let mut client = [0u8; 128];
//! # let mut builder = PKIDataBuilder::new(&mut client);
//! # builder.add_control(&TransactionId(Int::new(&[7])?))?;
//! # builder.add_control(&SenderNonce(OctetString::new(&client_nonce)))?;
//! # let unknown = builder.add_other_control(&new_oid!("1.3.6.1.4.1.22554.999.1"), &Null)?;
//! # let received = builder.finish()?;
//! let request = PKIData::from_ber_with(received, &Config::BER)?;
//! let mut scratch = [0u8; 256];
//! let mut response = PKIResponseBuilder::new(&mut scratch);
//! if let Some(transaction_id) = request.control::<TransactionId>()? {
//!     response.add_control(&transaction_id)?;
//! }
//! if let Some(SenderNonce(nonce)) = request.control()? {
//!     response.add_control(&RecipientNonce(nonce))?;
//!     response.add_control(&SenderNonce(OctetString::new(&server_nonce)))?;
//! }
//! for data_return in request.controls::<DataReturn>() {
//!     response.add_control(&data_return?.1)?;
//! }
//!
//! let known = [TransactionId::ATTR_TYPE, SenderNonce::ATTR_TYPE, DataReturn::ATTR_TYPE];
//! for control in request.control_sequence.iter() {
//!     let control = control?;
//!     if !known.contains(&control.attr_type) {
//!         let body_list = [BodyPartReference::BodyPartID(control.body_part_id)];
//!         let status = CMCStatusInfoV2::new(CMCStatus::FAILED, &body_list)
//!             .with_other_info(OtherInfoV2::failInfo(CMCFailInfo::BAD_REQUEST));
//!         response.add_control(&status)?;
//!     }
//! }
//! let answer = response.finish()?;
//!
//! let response = PKIResponse::from_ber_with(answer, &Config::BER)?;
//! let echoed = response.control::<RecipientNonce>()?;
//! assert_eq!(echoed, Some(RecipientNonce(OctetString::new(&client_nonce))));
//! for status in response.controls::<CMCStatusInfoV2>() {
//!     let (_, status) = status?;
//!     assert_eq!(status.cmc_status, CMCStatus::FAILED);
//!     // The client's own number for the control.
//!     let refused = status.body_list.iter().next().transpose()?;
//!     assert_eq!(refused, Some(BodyPartReference::BodyPartID(unknown)));
//! }
//! # Ok::<(), bouncycastle_pkix::cmc::CMCError>(())
//! ```
//!
//! A client's first request, signed by the key it asks a certificate for, and the CA's Simple
//! PKI Response:
//!
//! ```
//! # #[cfg(all(feature = "ecdsa", feature = "std"))] {
//! use bouncycastle_pkix::cmc::{
//!     PKIDataBuilder, SelfSignedRequest, SimplePKIResponse, sign_with_requested_key,
//! };
//! use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder, SignerAttributes};
//! use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner};
//! # use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
//! # use bouncycastle_digest::sha2::SHA256;
//! # use bouncycastle_ec::{P256, ecdsa::ECDSAPrivateKey};
//! # use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
//! # use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
//! # use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, ExtensionsBuilder};
//! # use bouncycastle_pkix::x509::{NameBuilder, Time, Validity};
//! # use bouncycastle_rng::DefaultRNG;
//! # let mut rng = DefaultRNG::default();
//! # let (pk, key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! # let point = pk.encode();
//! # let spki = ec_subject_public_key_info::<P256>(&point)?;
//! # let (mut a, mut b, mut c) = ([0; 64], [0; 64], [0; 128]);
//! # let name = NameBuilder::new(&mut a).with_common_name("client").finish()?;
//! # let extensions = ExtensionsBuilder::new(&mut b)
//! #     .with_subject_key_identifier_from_key(&spki)
//! #     .finish()?;
//! # let request = CertificationRequestBuilder::new(name.clone(), spki.clone())
//! #     .with_extension_request(&extensions, &mut c)?
//! #     .sign(KeySigner::new(&key, &mut rng)?)?;
//! # let certification_request = CertificationRequest::from_der(&request)?;
//! # let validity = Validity {
//! #     not_before: Time::new(2027, 1, 1, 0, 0, 0)?,
//! #     not_after: Time::new(2028, 1, 1, 0, 0, 0)?,
//! # };
//! # let issued = CertificateBuilder::self_signed(1u64, name, validity, spki)
//! #     .sign(KeySigner::new(&key, &mut rng)?)?;
//! // The client: `certification_request` asks for the subject key identifier extension.
//! let (mut content, mut scratch) = ([0u8; 1024], [0u8; 1024]);
//! let mut builder = PKIDataBuilder::new(&mut content);
//! let id = builder.add_certification_request(&certification_request)?;
//! let pki_data = builder.finish()?;
//! let signer = KeySigner::new(&key, &mut rng)?;
//! let attributes = SignerAttributes::new();
//! let message =
//!     sign_with_requested_key(pki_data, id, signer, &attributes, &mut scratch)?.finish()?;
//!
//! // The CA: possession of one key is shown, and nothing of who sent this.
//! let info = ContentInfo::from_ber(&message, &mut [])?;
//! let request =
//!     SelfSignedRequest::verify(&info.signed_data()?, AnyKeyVerifierProvider::from_spki)?;
//! assert_eq!(request.signing_request().body_part_id()?, id);
//!
//! // Once it has established that in another way: certificates, no content and no signer.
//! let certificates = [Certificate::from_der(&issued)?];
//! let response = SignedDataBuilder::new(&[], &mut [])
//!     .detached()
//!     .with_certificates(&certificates)
//!     .finish()?;
//!
//! // The client validates what it is given: none of it is authenticated.
//! let info = ContentInfo::from_ber(&response, &mut [])?;
//! let response = SimplePKIResponse::from_signed_data(info.signed_data()?)?;
//! assert_eq!(response.unauthenticated_certificates().count(), 1);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A request signed with a key that has a certificate, and the CA's Full PKI Response. Each is a
//! [`SignedDataBuilder`](crate::cms::SignedDataBuilder)'s, and the reader of each decides which
//! certificate it accepts before it verifies:
//!
//! ```
//! # #[cfg(all(feature = "ecdsa", feature = "std"))] {
//! use bouncycastle_pkix::certpath::{CertPath, CertPathValidator, PKIXParameters, TrustAnchor};
//! use bouncycastle_pkix::cmc::{
//!     BodyPartReference, CMCStatus, CMCStatusInfoV2, CertificateSignedRequest,
//!     CertificateSignedResponse, PKIDataBuilder, PKIResponseBuilder, TaggedRequest, oid,
//! };
//! use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder, SignerIdentifier};
//! use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner};
//! # use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
//! # use bouncycastle_digest::sha2::SHA256;
//! # use bouncycastle_ec::{P256, ecdsa::ECDSAPrivateKey};
//! # use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
//! # use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
//! # use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
//! # use bouncycastle_rng::DefaultRNG;
//! # let mut rng = DefaultRNG::default();
//! # let (ca_pk, ca_key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! # let (pk, key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! # let (new_pk, new_key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! # let (ca_point, point, new_point) = (ca_pk.encode(), pk.encode(), new_pk.encode());
//! # let (mut a, mut b) = ([0; 64], [0; 64]);
//! # let ca_name = NameBuilder::new(&mut a).with_common_name("CA").finish()?;
//! # let name = NameBuilder::new(&mut b).with_common_name("client").finish()?;
//! # let validity = Validity::new(Time::from_date(2027, 1, 1)?, Time::from_date(2028, 1, 1)?);
//! # let ca_spki = ec_subject_public_key_info::<P256>(&ca_point)?;
//! # let ca_der = CertificateBuilder::self_signed(1u64, ca_name, validity.clone(), ca_spki)
//! #     .sign(KeySigner::new(&ca_key, &mut rng)?)?;
//! # let ca_certificate = Certificate::from_der(&ca_der)?;
//! # let spki = ec_subject_public_key_info::<P256>(&point)?;
//! # let client_der =
//! #     CertificateBuilder::issued_by(&ca_certificate, 2u64, validity.clone(), name.clone(), spki)
//! #         .sign(KeySigner::new(&ca_key, &mut rng)?)?;
//! # let client_certificate = Certificate::from_der(&client_der)?;
//! # let new_spki = ec_subject_public_key_info::<P256>(&new_point)?;
//! # let request = CertificationRequestBuilder::new(name.clone(), new_spki.clone())
//! #     .sign(KeySigner::new(&new_key, &mut rng)?)?;
//! # let certification_request = CertificationRequest::from_der(&request)?;
//! # let now = Time::from_date(2027, 6, 1)?;
//! # let issued_der =
//! #     CertificateBuilder::issued_by(&ca_certificate, 3u64, validity, name, new_spki)
//! #         .sign(KeySigner::new(&ca_key, &mut rng)?)?;
//! // The client, for a new key, signing with the key of the certificate it has.
//! let mut content = [0u8; 1024];
//! let mut builder = PKIDataBuilder::new(&mut content);
//! builder.add_certification_request(&certification_request)?;
//! let pki_data = builder.finish()?;
//! let (mut scratch, certificates) = ([0u8; 1024], [client_certificate]);
//! let mut builder = SignedDataBuilder::new(pki_data, &mut scratch)
//!     .with_content_type(oid::ID_CCT_PKI_DATA)
//!     .with_certificates(&certificates);
//! let sid = SignerIdentifier::from_certificate(&certificates[0]);
//! builder.add_signer(&sid, KeySigner::new(&key, &mut rng)?)?;
//! let message = builder.finish()?;
//!
//! // The CA takes one signer. The certificate comes from the message and anyone can put one
//! // there, so it is validated first, here with no CRLs to check it against.
//! let info = ContentInfo::from_ber(&message, &mut [])?;
//! let data = info.signed_data()?;
//! let signer = data.signers().next().ok_or("no signer")??;
//! let signers = [data.find_certificate(&signer.sid)?.ok_or("no certificate for the signer")?];
//! let anchors = [TrustAnchor::from_certificate(&ca_certificate)];
//! let params = PKIXParameters::new(&anchors, now).with_revocation_enabled(false);
//! CertPathValidator::new().validate(&CertPath::new(&signers), &params)?;
//! let verified =
//!     CertificateSignedRequest::verify(&data, &signers, AnyKeyVerifierProvider::from_spki)?;
//!
//! // Each request must show possession of its key before a certificate is issued: a PKCS #10
//! // request by its own signature. Whether the client that `signers[0]` names may have what it
//! // asks for is the CA's to decide. Then it issues and answers.
//! let request = verified.pki_data()?;
//! let asked = request.req_sequence.value.iter().next().ok_or("no request")??;
//! let TaggedRequest::tcr(tagged) = &asked else { return Err("not a PKCS #10 request".into()) };
//! let csr = &tagged.certification_request;
//! csr.verify_signature(&AnyKeyVerifierProvider::from_spki(&csr.info().subject_pk_info)?)?;
//! let body_list = [BodyPartReference::BodyPartID(asked.body_part_id()?)];
//! let mut content = [0u8; 256];
//! let mut builder = PKIResponseBuilder::new(&mut content);
//! builder.add_control(&CMCStatusInfoV2::new(CMCStatus::SUCCESS, &body_list))?;
//! let pki_response = builder.finish()?;
//! let (mut scratch, issued) = ([0u8; 1024], [Certificate::from_der(&issued_der)?]);
//! let mut builder = SignedDataBuilder::new(pki_response, &mut scratch)
//!     .with_content_type(oid::ID_CCT_PKI_RESPONSE)
//!     .with_certificates(&issued);
//! let sid = SignerIdentifier::from_certificate(&ca_certificate);
//! builder.add_signer(&sid, KeySigner::new(&ca_key, &mut rng)?)?;
//! let answer = builder.finish()?;
//!
//! // The client has the CA's certificate already, and takes an answer from no other signer.
//! let info = ContentInfo::from_ber(&answer, &mut [])?;
//! let data = info.signed_data()?;
//! let ca = [ca_certificate];
//! let verified = CertificateSignedResponse::verify(&data, &ca, AnyKeyVerifierProvider::from_spki)?;
//! let response = verified.pki_response()?;
//! let status = response.control::<CMCStatusInfoV2>()?.ok_or("no status")?;
//! assert_eq!(status.cmc_status, CMCStatus::SUCCESS);
//! // The certificates are beside the signed content and not under its signature, so the client
//! // validates the one it takes, and checks that it is for the key it asked about.
//! let certificate = data.certificates().next().ok_or("no certificate")??;
//! let asked_for = &certification_request.info().subject_pk_info;
//! assert_eq!(certificate.subject_public_key_info(), asked_for);
//! CertPathValidator::new().validate(&CertPath::new(&[certificate]), &params)?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A request under a shared secret:
//!
//! ```
//! # #[cfg(all(feature = "pbe", feature = "std"))] {
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_pkix::asn1::UTF8String;
//! use bouncycastle_pkix::cmc::{
//!     Identification, PKIDataBuilder, SharedSecret, SharedSecretRequest, oid,
//! };
//! use bouncycastle_pkix::cms::{AuthenticatedDataBuilder, ContentInfo};
//! use bouncycastle_pkix::operator::mac::HMACOutputCalculator;
//! # use bouncycastle_core::traits::RNG;
//! # let mut rng = bouncycastle_rng::DefaultRNG::default();
//! # let octets = b"a shared secret from a good RNG";
//! # let mut salt = [0u8; 16];
//! # rng.next_bytes_out(&mut salt)?;
//! let mut content = [0u8; 256];
//! let mut builder = PKIDataBuilder::new(&mut content);
//! builder.add_control(&Identification(UTF8String::new("client-17")))?;
//! let pki_data = builder.finish()?;
//!
//! let secret = SharedSecret::new("client-17", octets)?;
//! let (mut parameters, mut scratch) = ([0u8; 64], [0u8; 512]);
//! let wrapper = secret.aes_key_wrapper::<SHA256, 16>(&salt, 100_000, &mut parameters)?;
//! let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng)?;
//! let mut builder = AuthenticatedDataBuilder::new(&mut scratch, calculator)
//!     .with_content_type(oid::ID_CCT_PKI_DATA);
//! builder.add_password_recipient(&wrapper, &mut rng)?;
//! let message = builder.finish(pki_data)?;
//!
//! // The server: the identifier finds the secret, and is not to be relied on before that
//! // secret has verified the message.
//! let info = ContentInfo::from_ber(&message, &mut [])?;
//! let data = info.authenticated_data()?;
//! let claimed = SharedSecretRequest::unauthenticated_identification(&data)?;
//! assert_eq!(claimed, Some(Identification(UTF8String::new("client-17"))));
//! let request = SharedSecretRequest::verify(&data, &secret)?;
//! assert_eq!(request.content(), pki_data);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! To encrypt a message (RFC 10002 Section 5), give the octets of its signed-data, the
//! `content.raw()` of the `ContentInfo`, to an
//! [`EnvelopedDataBuilder`](crate::cms::EnvelopedDataBuilder) or
//! [`AuthEnvelopedDataBuilder`](crate::cms::AuthEnvelopedDataBuilder) with the content type
//! [`ID_SIGNED_DATA`](crate::cms::oid::ID_SIGNED_DATA), and read what is decrypted with
//! [`SignedData::from_ber`](crate::cms::SignedData::from_ber). The second signature that the
//! RFC recommends outside the encryption is a signed-data over the octets and type of that.
//!
//! # Memory Usage
//!
//! Nothing allocates unless a `Vec`-returning method or a `_vec_backed` constructor is called.
//! Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `PKIData` | 336 |
//! | `PKIResponse` | 240 |
//! | `TaggedRequest` | 1192 |
//! | `TaggedAttribute` | 104 |
//! | `TaggedContentInfo` | 96 |
//! | `OtherMsg` | 96 |
//! | `BodyPart` | 1192 |
//! | `PKIDataBuilder` | 56 |
//! | `CMCStatusInfoV2` | 192 |
//! | `CMCStatusInfo` | 144 |
//! | `EncryptedPOP` | 1488 |
//! | `ModCertTemplate` | 712 |
//! | `GetCRL` | 208 |
//! | `RevokeRequest` | 152 |
//! | `AddExtensions` | 168 |
//! | `CMCPublicationInfo` | 256 |
//! | `SelfSignedRequest` | 1208 |
//! | `SimplePKIResponse` | 360 |
//! | `SharedSecret` | 40 |
//! | The other verified messages | 16 |
//!
//! A message is decoded in place and borrows from its encoding. Checking that no two parts
//! have one number takes 8 kB of stack where the numbers in a sequence do not ascend. A
//! builder's scratch space holds the whole message.
//!
//! Stack, measured on x86-64 in a release build by rustc 1.100.0, the signatures ECDSA's over P-256:
//!
//! | Operation | Bytes |
//! | --- | --- |
//! | `CertificateSignedRequest::verify` | 28900 |
//! | `SelfSignedRequest::verify` | 36000 |
//! | `SharedSecretRequest::verify` | 17900 |
//! | `sign_with_requested_key` | 17700 |
//! | `SharedSecret`'s key wrappers | 5500 |
//!
//! # 🚨 Security Considerations 🚨
//!
//! A [`PKIData`] or [`PKIResponse`] decoded by itself is not authenticated, and nothing in it is
//! to be relied on before the signature or MAC around it has verified. What is in a
//! [`CMCUnsignedData`] is covered by neither, and nor are the certificates and CRLs of a
//! signed-data. A request that verified may be one sent before: the Sender Nonce and
//! Transaction Identifier controls are for the caller to check.
//!
//! A [`SelfSignedRequest`] identifies nobody. Every signer of a [`CertificateSignedRequest`] has
//! been verified with a certificate that the caller must have validated, and everyone who has a
//! `SharedSecret` can make a message under it.
//!
//! A server must answer a request whose signature does not verify, unless it holds nothing but
//! status controls: "a Full PKI Response containing an Extended CMC Status Info or a CMC Status
//! Info control MUST be returned using a CMCFailInfo with a value of badMessageCheck and a
//! bodyPartID of 0" (RFC 10002 Section 3.2.1.3.4).
//!
//! No control is processed here, and the types of the proofs of identity and of possession are
//! their syntax: none is made or checked. A server must act on every control it is given: "The
//! final server MUST fail the processing of an entire PKIData if any included control is not
//! recognized" and not marked as processed (RFC 10002 Section 3.2.1.1), and "CAs MUST enforce
//! POP checking before issuing any certificate" (RFC 10004 Section 5). A request under
//! [`ID_ALG_NO_SIGNATURE`](oid::ID_ALG_NO_SIGNATURE) has shown nothing about its key.
//!
//! A [`RaIdentityWitness`], [`LraPopWitness`], [`ControlsProcessed`], [`ModCertTemplate`] or
//! [`AddExtensions`] is acted on only if the signer of the layer it is in is an authorized RA: a
//! CA "MUST verify that the RA is fully identified and authorized to make the assertion or
//! modification it is claiming. If it is not identified or authorized, then any request MUST be
//! rejected" (RFC 10002 Section 10).
//!
//! Compare a proof, or the shared secret of a [`RevokeRequest`], in constant time: the types
//! that hold one have no comparison of their own. `Debug` of a [`RevokeRequest`] does not show
//! the secret, and that of the message it is in shows all its octets.
//!
//! A number refers to what is in one message only: the same number names something else in a
//! message nested in it, and a reference may name nothing. Looking one up reads the numbers of
//! all the parts, so following a list costs its references times the parts, and the sender
//! chooses both: bound the length of a list before following it. A message that repeats a
//! number is read only by [`PKIData::from_ber_allow_any_body_part_id`] and its namesake.

#[cfg(feature = "pbe")]
mod authenticated;
mod body_part;
mod controls;
mod create;
mod error;
mod message;
pub mod oid;
mod proofs;
mod signed;
mod status;

#[cfg(feature = "pbe")]
pub use authenticated::{SharedSecret, SharedSecretRequest, SharedSecretResponse};
pub use body_part::{BodyPart, BodyPartID, BodyPartList, BodyPartPath, BodyPartReference};
pub use controls::{
    AddExtensions, AuthPublish, BatchRequests, BatchResponses, CMCCertId, CMCPublicationInfo,
    ChangeSubjectName, Control, ControlPlace, ControlsProcessed, DataReturn, GetCRL, GetCert,
    ModCertTemplate, PublishTrustAnchors, QueryPending, RaIdentityWitness, RecipientNonce, RegInfo,
    ResponseBody, ResponseInfo, RevokeRequest, SenderNonce, TransactionId,
};
pub use create::{PKIDataBuilder, PKIResponseBuilder};
pub use error::CMCError;
pub use message::{
    CMCUnsignedData, OtherMsg, OtherRequest, PKIData, PKIResponse, TaggedAttribute,
    TaggedCertificationRequest, TaggedContentInfo, TaggedRequest,
};
pub use proofs::{
    DecryptedPOP, EncryptedPOP, Identification, IdentityProof, IdentityProofV2, LraPopWitness,
    PopLinkRandom, PopLinkWitness, PopLinkWitnessV2,
};
#[cfg(feature = "alloc")]
pub use signed::sign_with_requested_key_vec_backed;
pub use signed::{
    CertificateSignedRequest, CertificateSignedResponse, MAX_SIGNERS, SelfSignedRequest,
    SimplePKIResponse, sign_with_requested_key,
};
pub use status::{
    CMCFailInfo, CMCStatus, CMCStatusInfo, CMCStatusInfoV2, ExtendedFailInfo, OtherInfo,
    OtherInfoV2, PendInfo,
};
