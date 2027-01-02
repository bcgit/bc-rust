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
//! | `ProvedRequest` (feature `mac`), of a [`PKIData`] from any of them | someone who has the `SharedSecret` made **its certification requests** |
//! | [`NoSignatureRequest`] | **not known**, and it may have been changed since |
//! | [`UnsignedRevocationRequest`] | **not known**: each revocation in it needs its secret compared |
//! | [`SimplePKIResponse`] | **not known**: nothing in it is authenticated |
//!
//! A Simple PKI Request is a [`CertificationRequest`](crate::pkcs::CertificationRequest) as it
//! is, which shows possession of its key and not who asks: it "MUST NOT be used if a
//! Proof-of-Identity needs to be included" (RFC 10002 Section 3.1).
//!
//! # Usage Examples
//!
//! A request with the controls that tie an answer to it; a server giving back what the client is
//! to have and, before it does anything that is asked, refusing a request with a control that it
//! does not recognize; and the client reading the answer:
//!
//! ```
//! use bouncycastle_pkix::asn1::Config;
//! use bouncycastle_pkix::cmc::{
//!     CMCFailInfo, CMCStatus, Control, GetCert, NONCE_LEN, PKIData, PKIDataBuilder, PKIResponse,
//!     PKIResponseBuilder, SenderNonce, TransactionId,
//! };
//!
//! # use bouncycastle_pkix::asn1::{Null, oid as new_oid};
//! # let mut rng = bouncycastle_rng::DefaultRNG::default();
//! // The client keeps `id` and `nonce` until the answer.
//! let (mut id, mut nonce) = ([0; NONCE_LEN], [0; NONCE_LEN]);
//! let mut scratch = [0u8; 128];
//! let id = TransactionId::from_rng(&mut rng, &mut id)?;
//! let nonce = SenderNonce::from_rng(&mut rng, &mut nonce)?;
//! let mut builder = PKIDataBuilder::new(&mut scratch);
//! builder.add_control(&id)?;
//! builder.add_control(&nonce)?;
//! # let unknown = builder.add_other_control(&new_oid!("1.3.6.1.4.1.22554.999.1"), &Null)?;
//! let received = builder.finish()?;
//!
//! // The server, which acts on a GetCert control and on no other.
//! let request = PKIData::from_ber_with(received, &Config::BER)?;
//! let mut scratch = [0u8; 256];
//! let mut response = PKIResponseBuilder::new(&mut scratch);
//! response.add_returned_controls(&request, &mut rng)?;
//! if !response.refuse_unrecognized_controls(&request, &[GetCert::ATTR_TYPE])? {
//!     // Only here is anything done that was asked.
//! }
//! let answer = response.finish()?;
//!
//! let response = PKIResponse::from_ber_with(answer, &Config::BER)?;
//! // An answer to another request is an error.
//! response.check_returned_controls(Some(&id), Some(&nonce))?;
//! // Any status other than success is a refusal, whichever part it names.
//! let refusal = response.first_unsuccessful_status()?.expect("a refusal");
//! assert_eq!(refusal.cmc_status, CMCStatus::FAILED);
//! assert_eq!(refusal.fail_info(), Some(CMCFailInfo::BAD_REQUEST));
//! // The client's own number for the control.
//! assert!(refusal.applies_to(unknown)?);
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
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch)?;
//! let request =
//!     SelfSignedRequest::verify(&info.signed_data()?, AnyKeyVerifierProvider::from_spki)?;
//! assert_eq!(request.signing_request().body_part_id()?, id);
//! // It acts on no control, and refuses a request that has one.
//! let pki_data = request.pki_data_of_unidentified_sender()?;
//! assert_eq!(pki_data.first_unrecognized_control(&[])?, None);
//!
//! // Once it has established that in another way: certificates, no content and no signer.
//! let certificates = [Certificate::from_der(&issued)?];
//! let response = SignedDataBuilder::new_certificates_only(&certificates).finish()?;
//!
//! // The client validates the certificate it is given for its key: nothing authenticates it.
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&response, &mut scratch)?;
//! let response = SimplePKIResponse::from_signed_data(info.signed_data()?)?;
//! let key = &certification_request.info().subject_pk_info;
//! assert!(response.find_unvalidated_certificate_for_key(key)?.is_some());
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A request signed with a key that has a certificate, and the CA's Full PKI Response. The reader
//! of each decides which certificate it accepts before it verifies:
//!
//! ```
//! # #[cfg(all(feature = "ecdsa", feature = "std"))] {
//! use bouncycastle_pkix::certpath::{CertPath, CertPathValidator, PKIXParameters, TrustAnchor};
//! use bouncycastle_pkix::cmc::{
//!     CertificateSignedRequest, CertificateSignedResponse, NONCE_LEN, PKIDataBuilder,
//!     PKIResponseBuilder, SenderNonce, sign_pki_data, sign_pki_response,
//!     unvalidated_sole_signer_certificate,
//! };
//! use bouncycastle_pkix::cms::ContentInfo;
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
//! let mut nonce = [0; NONCE_LEN];
//! let nonce = SenderNonce::from_rng(&mut rng, &mut nonce)?;
//! builder.add_control(&nonce)?;
//! let number = builder.add_certification_request(&certification_request)?;
//! let pki_data = builder.finish()?;
//! let (mut scratch, certificates) = ([0u8; 1024], [client_certificate]);
//! let signer = KeySigner::new(&key, &mut rng)?;
//! let message = sign_pki_data(pki_data, &certificates[0], signer, &mut scratch)?
//!     .with_certificates(&certificates)
//!     .finish()?;
//!
//! // The CA, which takes a message with one signer. The certificate comes from the message and
//! // anyone can put one there, so it is validated first, here with no CRLs to check it against.
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch)?;
//! let data = info.signed_data()?;
//! let client = [unvalidated_sole_signer_certificate(&data)?];
//! let anchors = [TrustAnchor::from_certificate(&ca_certificate)];
//! let params = PKIXParameters::new(&anchors, now).with_revocation_enabled(false);
//! CertPathValidator::new().validate(&CertPath::from_certificate(&client[0]), &params)?;
//! let verified =
//!     CertificateSignedRequest::verify(&data, &client, AnyKeyVerifierProvider::from_spki)?;
//!
//! // All that can refuse the request comes before anything is issued: first, what the answer is to
//! // give back, and the controls, of which this CA acts on none. An error here stands for an
//! // answer with a status, as in the first example.
//! let request = verified.pki_data()?;
//! let mut content = [0u8; 256];
//! let mut builder = PKIResponseBuilder::new(&mut content);
//! builder.add_returned_controls(&request, &mut rng)?;
//! if let Some(id) = request.first_unrecognized_control(&[])? {
//!     return Err(format!("control {id} is not recognized").into());
//! }
//! // This CA takes one request at a time, and refuses a message with several.
//! let mut requests = request.requests()?;
//! let (Some((id, asked)), None) = (requests.next(), requests.next()) else {
//!     return Err("not one request".into());
//! };
//! let csr = asked.certification_request().ok_or("not a PKCS #10 request")?;
//! csr.verify_proof_of_possession(AnyKeyVerifierProvider::from_spki)?;
//! // What the client may have is the CA's to decide: here, a new certificate in its own name.
//! if !csr.info().subject.matches_non_empty(&client[0].tbs().subject) {
//!     return Err("not the client's own name".into());
//! }
//! // The extensions that are asked for need a decision of their own, a subjectAltName above all,
//! // which names the holder as the subject does. This CA issues with none of them.
//! builder.add_success(&[id])?;
//! let pki_response = builder.finish()?;
//! let (mut scratch, issued) = ([0u8; 1024], [Certificate::from_der(&issued_der)?]);
//! let signer = KeySigner::new(&ca_key, &mut rng)?;
//! let answer = sign_pki_response(pki_response, &ca_certificate, signer, &mut scratch)?
//!     .with_certificates(&issued)
//!     .finish()?;
//!
//! // The client has the CA's certificate already, and takes an answer from no other signer.
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&answer, &mut scratch)?;
//! let data = info.signed_data()?;
//! let ca = [ca_certificate];
//! let verified = CertificateSignedResponse::verify(&data, &ca, AnyKeyVerifierProvider::from_spki)?;
//! let response = verified.pki_response()?;
//! response.check_returned_controls(None, Some(&nonce))?;
//! // Any status other than success is a refusal, also one that names another part than `number`.
//! if let Some(status) = response.first_unsuccessful_status()? {
//!     return Err(format!("{}: {:?}", status.cmc_status, status.text()).into());
//! }
//! # assert!(response.statuses().next().ok_or("no status")??.applies_to(number)?);
//! // The certificates are beside the signed content and not under its signature, and in no order.
//! // The client takes the one for the key it asked about, and validates it.
//! let key = &certification_request.info().subject_pk_info;
//! let certificate =
//!     data.find_unvalidated_certificate_for_key(key)?.ok_or("no certificate for the key")?;
//! CertPathValidator::new().validate(&CertPath::from_certificate(&certificate), &params)?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A revocation request from a client that has lost its key, with the secret it registered for
//! the certificate:
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use bouncycastle_pkix::asn1::Int;
//! use bouncycastle_pkix::cmc::{
//!     Control, PKIDataBuilder, RevokeRequest, UnsignedRevocationRequest, oid,
//! };
//! use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder};
//! use bouncycastle_pkix::x509::{CRLReason, NameBuilder};
//! # let secret = [0x5A; 16];
//! # let mut name = [0; 64];
//! # let ca_name = NameBuilder::new(&mut name).with_common_name("CA").finish()?;
//! # let serial_number = Int::new(&[2])?;
//! # let registered = [
//! #     (ca_name.clone(), Int::new(&[1])?, [0xA5; 16]),
//! #     (ca_name.clone(), serial_number.clone(), secret),
//! # ];
//! let mut content = [0u8; 256];
//! let mut builder = PKIDataBuilder::new(&mut content);
//! let revoke = RevokeRequest::new(ca_name, serial_number, CRLReason::KeyCompromise)
//!     .with_shared_secret(&secret);
//! builder.add_control(&revoke)?;
//! let message = SignedDataBuilder::new(builder.finish()?, &mut [])
//!     .with_content_type(oid::ID_CCT_PKI_DATA)
//!     .finish()?;
//!
//! // The CA, whose `registered` has the issuer, serial number and secret of each certificate.
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch)?;
//! let request = UnsignedRevocationRequest::from_signed_data(&info.signed_data()?)?;
//! let pki_data = request.pki_data_of_unidentified_sender()?;
//! if let Some(id) = pki_data.first_unrecognized_control(&[RevokeRequest::ATTR_TYPE])? {
//!     return Err(format!("control {id} is not recognized").into());
//! }
//! // All are checked before the first certificate is revoked.
//! let mut to_revoke = Vec::new();
//! for (id, revoke) in pki_data.controls::<RevokeRequest>()? {
//!     // The secret of the certificate that this control names, and of no other.
//!     let (_, _, secret) = registered
//!         .iter()
//!         .find(|(issuer, serial_number, _)| {
//!             issuer.matches(&revoke.issuer_name) && *serial_number == revoke.serial_number
//!         })
//!         .ok_or("no such certificate")?;
//!     if !revoke.shared_secret_matches(secret) {
//!         return Err(format!("control {id} does not have the secret").into());
//!     }
//!     to_revoke.push((revoke.issuer_name, revoke.serial_number));
//! }
//! # assert_eq!(to_revoke.len(), 1);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A request under a shared secret:
//!
//! ```
//! # #[cfg(all(feature = "pbe", feature = "std"))] {
//! use bouncycastle_pkix::asn1::UTF8String;
//! use bouncycastle_pkix::cmc::{
//!     Identification, PKIDataBuilder, SharedSecret, SharedSecretKeyWrap, SharedSecretRequest,
//! };
//! use bouncycastle_pkix::cms::ContentInfo;
//! # let mut rng = bouncycastle_rng::DefaultRNG::default();
//! # let octets = b"a shared secret from a good RNG";
//! let mut content = [0u8; 256];
//! let mut builder = PKIDataBuilder::new(&mut content);
//! builder.add_control(&Identification(UTF8String::new("client-17")))?;
//! let pki_data = builder.finish()?;
//!
//! let secret = SharedSecret::new("client-17", octets)?;
//! let key_wrap = SharedSecretKeyWrap::AES;
//! let message = secret.protect_pki_data(pki_data, key_wrap, 100_000, &mut rng)?;
//!
//! // The server: the identifier finds the secret, and is not to be relied on before that
//! // secret has verified the message.
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch)?;
//! let data = info.authenticated_data()?;
//! let claimed = SharedSecretRequest::unauthenticated_identification(&data)?;
//! assert_eq!(claimed, Some(Identification(UTF8String::new("client-17"))));
//! let request = SharedSecretRequest::verify(&data, &secret)?;
//! assert_eq!(request.content(), pki_data);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A client's first request again, now with a shared secret: the identity proof says who asks, and
//! the POP link that the one who asks has the key. The link is made first, the identity proof last:
//!
//! ```
//! # #[cfg(all(feature = "mac", feature = "ecdsa", feature = "std"))] {
//! use bouncycastle_pkix::cmc::{
//!     Control, Identification, IdentityProofV2, PKIDataBuilder, POP_LINK_SCRATCH_LEN, PopLink,
//!     PopLinkAlgorithms, PopLinkRandom, PopLinkWitnessV2, ProofHash, ProofVerifier,
//!     SelfSignedRequest, SharedSecret, sign_with_requested_key,
//! };
//! use bouncycastle_pkix::cms::{ContentInfo, SignerAttributes};
//! use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner};
//! use bouncycastle_pkix::pkcs::{
//!     AttributesBuilder, CertificationRequest, CertificationRequestBuilder,
//! };
//! # use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
//! # use bouncycastle_digest::sha2::SHA256;
//! # use bouncycastle_ec::{P256, ecdsa::ECDSAPrivateKey};
//! # use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
//! # use bouncycastle_pkix::x509::{ExtensionsBuilder, NameBuilder};
//! # let mut rng = bouncycastle_rng::DefaultRNG::default();
//! # let (pk, key) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! # let point = pk.encode();
//! # let spki = ec_subject_public_key_info::<P256>(&point)?;
//! # let (mut a, mut b) = ([0; 64], [0; 64]);
//! # let name = NameBuilder::new(&mut a).with_common_name("client").finish()?;
//! # let extensions = ExtensionsBuilder::new(&mut b)
//! #     .with_subject_key_identifier_from_key(&spki)
//! #     .finish()?;
//! # let octets = b"a shared secret from a good RNG";
//! let secret = SharedSecret::new("client-17", octets)?;
//! let mut link = [0; POP_LINK_SCRATCH_LEN];
//! let algorithms = PopLinkAlgorithms::new(ProofHash::SHA256);
//! let link = PopLink::from_rng(&secret, &algorithms, &mut rng, &mut link)?;
//!
//! // The witness is in what the key signs, here beside the extensions that are asked for.
//! let mut attributes = [0u8; 256];
//! let attributes = AttributesBuilder::new(&mut attributes)
//!     .with_extension_request(&extensions)
//!     .with_value(PopLinkWitnessV2::ATTR_TYPE, link.witness())
//!     .finish()?;
//! let request = CertificationRequestBuilder::new(name, spki)
//!     .with_attributes(attributes)
//!     .sign(KeySigner::new(&key, &mut rng)?)?;
//!
//! let (mut content, mut scratch) = ([0u8; 1024], [0u8; 1024]);
//! let mut builder = PKIDataBuilder::new(&mut content);
//! builder.add_control(link.random())?;
//! let id = builder.add_certification_request(&CertificationRequest::from_der(&request)?)?;
//! // After this no certification request can be added.
//! builder.add_identity_proof(&secret, ProofHash::SHA256)?;
//! let signer = KeySigner::new(&key, &mut rng)?;
//! let attributes = SignerAttributes::new();
//! let message =
//!     sign_with_requested_key(builder.finish()?, id, signer, &attributes, &mut scratch)?
//!         .finish()?;
//!
//! // The server. `verify` has the proof of possession of the key that signs the message.
//! let mut scratch = Vec::new();
//! let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch)?;
//! let request =
//!     SelfSignedRequest::verify(&info.signed_data()?, AnyKeyVerifierProvider::from_spki)?;
//! let pki_data = request.pki_data_of_unidentified_sender()?;
//! let acted_on =
//!     [Identification::ATTR_TYPE, IdentityProofV2::ATTR_TYPE, PopLinkRandom::ATTR_TYPE];
//! assert_eq!(pki_data.first_unrecognized_control(&acted_on)?, None);
//! // The claimed identifier finds the secret.
//! let claimed = pki_data.control::<Identification>()?.ok_or("no identification")?;
//! assert_eq!(claimed.0.as_str(), "client-17");
//! let proved = ProofVerifier::new(&secret).verify(&pki_data)?;
//! for (_, asked) in proved.requests()? {
//!     let csr = asked.certification_request().ok_or("not a PKCS #10 request")?;
//!     csr.verify_proof_of_possession(AnyKeyVerifierProvider::from_spki)?;
//!     // Whether `proved.identifier()` may have this subject and these extensions is the CA's to
//!     // decide.
//! }
//! # assert_eq!(proved.identifier(), "client-17");
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A certificate for a key that cannot sign: the client asks without a signature, the server
//! encrypts a value to the key, and the client shows that it could read it:
//!
//! ```
//! # #[cfg(all(feature = "mac", feature = "ecdh", feature = "std"))] {
//! use bouncycastle_pkix::cmc::{
//!     EncryptedPOP, OwnRequest, PKIData, PKIDataBuilder, PKIResponse,
//!     PKIResponseBuilder, PopAnswers, PopChallenge, ProofHash,
//! };
//! use bouncycastle_pkix::cms::{ContentInfo, EnvelopedDataBuilder};
//! use bouncycastle_pkix::operator::aes::{AES256OutputEncryptor, AESMode};
//! use bouncycastle_pkix::operator::key_agree::KeyAgreeRecipientKeyUnwrapper;
//! use bouncycastle_pkix::operator::xdh::{XDH_HKDF, XDHKeyWrapper};
//! use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
//! use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
//! # use bouncycastle_core::traits::KeyPairGenerator;
//! # use bouncycastle_digest::sha2::SHA256;
//! # use bouncycastle_ec::x25519::{X25519, X25519PrivateKey, X25519PublicKey};
//! # use bouncycastle_pkix::x509::NameBuilder;
//! # let mut rng = bouncycastle_rng::DefaultRNG::default();
//! # let (pk, key) = X25519PrivateKey::generate(&mut rng)?;
//! # let (mut a, mut b) = ([0; 64], [0; 64]);
//! # let name = NameBuilder::new(&mut a).with_common_name("client").finish()?;
//! # let spki = pk.to_spki(&mut b)?;
//! // The client, which keeps `first`.
//! let request = CertificationRequestBuilder::new(name, spki).finish_without_signature()?;
//! let mut scratch = [0u8; 512];
//! let mut builder = PKIDataBuilder::new(&mut scratch);
//! let id = builder.add_certification_request(&CertificationRequest::from_der(&request)?)?;
//! let first = builder.finish()?;
//!
//! // The server, which keeps the octets of the request and the value, or derives the value from
//! // a key of its own (`PopChallenge::derived`).
//! let received = PKIData::from_der(first)?;
//! let asked: Vec<_> = received.requests_as_received()?.map(|(_, request)| request).collect();
//! let mut challenges = Vec::new();
//! let mut response = [0u8; 1024];
//! let mut builder = PKIResponseBuilder::new(&mut response);
//! for request in &asked {
//!     let challenge = PopChallenge::from_rng(request, ProofHash::SHA256, &mut rng)?;
//!     let to = X25519PublicKey::from_spki(challenge.subject_public_key_info())?;
//!     let encryptor = AES256OutputEncryptor::new(AESMode::CBC, &mut rng)?;
//!     let mut scratch = Vec::new();
//!     let mut value = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor);
//!     let wrapper = XDHKeyWrapper::<X25519, XDH_HKDF<SHA256>, 32>::new(&to);
//!     value.add_key_agree_recipient(&challenge.recipient_identifier()?, &wrapper, &mut rng)?;
//!     let value = value.finish(challenge.value())?;
//!     builder.add_pop_challenge(&challenge, &ContentInfo::from_ber(&value, &mut [])?)?;
//!     challenges.push(challenge);
//! }
//! let response = builder.finish()?;
//!
//! // The client, whose key may be in a device. An error's `fail_info` is what it answers then.
//! let response = PKIResponse::from_der(response)?;
//! let encrypted = response.control::<EncryptedPOP>()?.ok_or("no challenge")?;
//! let sent = PKIData::from_der(first)?;
//! let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&key);
//! let opened = encrypted.open(OwnRequest::SentIn(&sent), &unwrapper, &mut [])?;
//! let mut scratch = [0u8; 1024];
//! let mut builder = PKIDataBuilder::new(&mut scratch);
//! builder.add_pop_answers(&[opened])?;
//! let second = builder.finish()?;
//!
//! // The server, with the challenges again. Only a request that was challenged is proved.
//! let mut answers = PopAnswers::read(&PKIData::from_der(second)?)?;
//! for challenge in &challenges {
//!     let proved = answers.verify(challenge)?;
//!     assert_eq!(proved.body_part_id(), id);
//! }
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Each of the four messages goes in a signed-data. That of a client with no key that signs is
//! made with `pki_data_without_signature`, and read as a [`NoSignatureRequest`].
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
//! | `Status` | 200 |
//! | `EncryptedPOP` | 1488 |
//! | `ModCertTemplate` | 712 |
//! | `GetCRL` | 208 |
//! | `RevokeRequest` | 152 |
//! | `AddExtensions` | 168 |
//! | `CMCPublicationInfo` | 256 |
//! | `SelfSignedRequest`, `NoSignatureRequest` | 1208 |
//! | `SimplePKIResponse` | 360 |
//! | `SharedSecret` | 40 |
//! | `PopLink` | 208 |
//! | `ProofVerifier`, `ProvedRequest` | 32 |
//! | `PopChallenge` | 224 |
//! | `PopAnswers` | 296 |
//! | `OpenedPopChallenge` | 88 |
//! | `ProvedPossession` | 16 |
//! | `StoredTransactionId`, `StoredNonce` | 72 |
//! | `UnsignedRevocationRequest` and the other verified messages | 16 |
//!
//! A message is decoded in place and borrows from its encoding. Checking that no two parts
//! have one number takes 8 kB of stack where the numbers in a sequence do not ascend. A
//! builder's scratch space holds the whole message.
//!
//! Stack, measured on x86-64 in a release build by rustc 1.100.0, the signatures ECDSA's over P-256:
//!
//! | Operation | Bytes |
//! | --- | --- |
//! | `CertificateSignedRequest::verify` | 29000 |
//! | `SelfSignedRequest::verify` | 39700 |
//! | `NoSignatureRequest::from_signed_data` | 25400 |
//! | `SharedSecretRequest::verify` | 19100 |
//! | `sign_with_requested_key` | 18200 |
//! | `SharedSecret`'s key wrappers | 5500 |
//! | `ProofVerifier::verify` | 23000 |
//! | the same, for PBKDF2 under HMAC-SHA-1 | 25700 |
//! | `PopLink::from_rng`, `PKIDataBuilder::add_identity_proof` | 9800 |
//! | `PopChallenge::from_rng`, `derived` | 6600 |
//! | `PKIResponseBuilder::add_pop_challenge` | 18500 |
//! | `EncryptedPOP::open`, for an X25519 key | 23100 |
//! | the same, for an ML-KEM-768 key | 30300 |
//! | `PKIData::requests_as_received` | 19100 |
//! | `PopAnswers::read`, for answers in the order of their requests; `verify` | 9700 |
//! | `PopAnswers::read`, for another order | 16000 |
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
//! bodyPartID of 0" (RFC 10002 Section 3.2.1.3.4). [`unauthenticated_pki_data`] reads what that
//! answer has to give back, [`PKIData::is_status_only`] is when there is none to give, and
//! [`CMCError::fail_info`] has the reason to give: the RFC's where it fixes one, and otherwise
//! this library's choice.
//!
//! Read and decide on all that a message asks before doing any of it: a later part may be one that
//! the message has to be refused for. [`PKIData::requests`] and [`PKIData::controls`] give nothing
//! before they have read all they have to give, but for the values and lists that their docs name.
//! What is in a message nested in another is asked for by neither
//! ([`PKIData::has_cms_or_other_messages`]).
//!
//! No control is processed here but those of the identity proof and the POP link, by
//! `ProofVerifier`, and those of the proof by decryption, by `PopAnswers` and
//! `EncryptedPOP::open`. A server must recognize every control it is given, or do nothing that the
//! message asks ([`PKIData::first_unrecognized_control`]), and "CAs MUST enforce POP checking
//! before issuing any certificate" (RFC 10004 Section 10). A request under
//! [`ID_ALG_NO_SIGNATURE`](oid::ID_ALG_NO_SIGNATURE) has shown nothing about its key, and is proved
//! by the answer to a challenge alone. An ECDH key's request may have the proof of
//! `operator::ecdh_pop` instead, for the one server that it names.
//!
//! An answer to a challenge says that the holder of the key agreed to **one request**. A client
//! answers for a request that it sent and for no other (`OwnRequest`), or somebody gets a
//! certificate for its key; and a server learns from it nothing about who sent the message.
//!
//! A [`RaIdentityWitness`], [`LraPopWitness`], [`ControlsProcessed`], [`ModCertTemplate`] or
//! [`AddExtensions`] is acted on only if the signer of the layer it is in is an authorized RA: a
//! CA "MUST verify that the RA is fully identified and authorized to make the assertion or
//! modification it is claiming. If it is not identified or authorized, then any request MUST be
//! rejected" (RFC 10002 Section 10).
//!
//! An identity proof and a POP link witness are MACs under a key that one hash makes of the shared
//! secret: anyone who has the message can test guesses at the secret, millions a second. It is to
//! be drawn from an RNG, and not a password that someone chose.
//!
//! Compare the shared secret of a [`RevokeRequest`], or a proof with one computed elsewhere, with
//! the method of its type, such as [`IdentityProofV2::witness_matches`], which takes the same time
//! wherever the octets differ, and what is derived from a secret with [`secrets_match`].
//! `Debug` of a [`RevokeRequest`] does not show the secret, and that of the message it is in shows
//! all its octets.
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
#[cfg(feature = "mac")]
mod pop_challenge;
#[cfg(feature = "mac")]
mod pop_link;
#[cfg(feature = "mac")]
mod proof_mac;
#[cfg(feature = "mac")]
mod proof_verifier;
mod proofs;
#[cfg(feature = "mac")]
mod shared_secret;
mod signed;
mod status;

#[cfg(feature = "pbe")]
pub use authenticated::{SharedSecretKeyWrap, SharedSecretRequest, SharedSecretResponse};
pub use body_part::{BodyPart, BodyPartID, BodyPartList, BodyPartPath, BodyPartReference};
pub use controls::{
    AddExtensions, AuthPublish, BatchRequests, BatchResponses, CMCCertId, CMCPublicationInfo,
    ChangeSubjectName, Control, ControlPlace, ControlsProcessed, DataReturn, GetCRL, GetCert,
    MAX_STORED_LEN, ModCertTemplate, NONCE_LEN, PublishTrustAnchors, QueryPending,
    RaIdentityWitness, RecipientNonce, RegInfo, ResponseBody, ResponseInfo, RevokeRequest,
    SenderNonce, StoredNonce, StoredTransactionId, TransactionId,
};
pub use create::{PKIDataBuilder, PKIResponseBuilder};
pub use error::CMCError;
pub use message::{
    CMCUnsignedData, OtherMsg, OtherRequest, PKIData, PKIResponse, TaggedAttribute,
    TaggedCertificationRequest, TaggedContentInfo, TaggedRequest,
};
#[cfg(feature = "mac")]
pub use pop_challenge::{
    OpenedPopChallenge, OwnRequest, POP_VALUE_LEN, PopAnswers, PopChallenge, ProvedPossession,
};
#[cfg(feature = "mac")]
pub use pop_link::{POP_LINK_RANDOM_LEN, POP_LINK_SCRATCH_LEN, PopLink, PopLinkAlgorithms};
#[cfg(feature = "mac")]
pub use proof_mac::{ProofHash, ProofKeyDerivation, ProofMAC, ProofMACInput};
#[cfg(feature = "mac")]
pub use proof_verifier::{ProofVerifier, ProvedRequest};
pub use proofs::{
    DecryptedPOP, EncryptedPOP, Identification, IdentityProof, IdentityProofV2, LraPopWitness,
    PopLinkRandom, PopLinkWitness, PopLinkWitnessV2, secrets_match,
};
#[cfg(feature = "mac")]
pub use shared_secret::SharedSecret;
#[cfg(feature = "digest")]
pub use signed::pki_data_without_signature;
#[cfg(all(feature = "alloc", feature = "digest"))]
pub use signed::pki_data_without_signature_vec_backed;
pub use signed::{
    CertificateSignedRequest, CertificateSignedResponse, MAX_SIGNERS, NoSignatureRequest,
    SelfSignedRequest, SimplePKIResponse, UnsignedRevocationRequest, sign_pki_data,
    sign_pki_response, sign_with_requested_key, unauthenticated_pki_data,
    unvalidated_signer_certificates, unvalidated_sole_signer_certificate,
};
#[cfg(feature = "alloc")]
pub use signed::{
    sign_pki_data_vec_backed, sign_pki_response_vec_backed, sign_with_requested_key_vec_backed,
};
pub use status::{
    CMCFailInfo, CMCStatus, CMCStatusInfo, CMCStatusInfoV2, ExtendedFailInfo, OtherInfo,
    OtherInfoV2, PendInfo, Status,
};
