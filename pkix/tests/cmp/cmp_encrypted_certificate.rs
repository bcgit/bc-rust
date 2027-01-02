//! A certificate encrypted for the key in it (RFC 9810 Sections 5.2.2, 5.2.8.3.2 and 5.3.4): made
//! and opened for each kind of key that cannot sign, the private key behind a stand-in for a
//! device, and what either side refuses.

use super::ber_common::{ber_of, replace_member};
use super::cmp_common::{
    Contents, Identity, fail_info, in_der_and_ber, in_der_and_ber_less_algorithms, null_dn, rng,
};
use super::cmp_keys::{ECKey, MLKEMKey, RSAKey, Subject, X448Key, X25519Key};

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::{Int, SequenceOf, definite_len};
use bouncycastle_pkix::cmp::lightweight::{
    EnrolmentRequest, encrypted_certificate, implicit_confirm, issued_certificate,
};
use bouncycastle_pkix::cmp::{
    CMPError, CertOrEncCert, CertRepMessage, CertResponse, PKIBody, PKIFailureInfo, PKIHeader,
    PKIMessage, PKIMessageBuilder, PKIStatus, PKIStatusInfo, Pvno,
};
use bouncycastle_pkix::cms::{
    ContentInfo, EnvelopedDataBuilder, IssuerAndSerialNumber, RecipientIdentifier, SignerIdentifier,
};
use bouncycastle_pkix::crmf::EncryptedKey;
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::operator::aes::{AESMode, AESOutputEncryptor};
use bouncycastle_pkix::operator::mac::HMACOutputCalculator;
use bouncycastle_pkix::x509::{Certificate, SubjectPublicKeyInfo};

type Encryptor = AESOutputEncryptor<16>;

fn encryptor() -> Encryptor {
    Encryptor::new(AESMode::CBC, &mut rng()).unwrap()
}

fn header() -> PKIHeader<'static> {
    PKIHeader::new(Pvno::cmp2021, null_dn(), null_dn())
}

fn cp(response: CertResponse<'_>) -> Vec<u8> {
    let responses = [response];
    let body = PKIBody::cp(CertRepMessage::new(SequenceOf::from_slice(&responses)));
    PKIMessageBuilder::new(header(), body).encode().unwrap()
}

/// The certificate for `key`, and a `cp` that has it encrypted to `S`'s key in `to`.
fn answer<S: Subject>(key: &SubjectPublicKeyInfo<'_>, to: &SubjectPublicKeyInfo<'_>) -> Issued {
    let ca = Identity::ca("CA");
    let certificate = Contents { serial: 0x7B, ..Contents::new("client", "CA") }.sign(key, &ca.key);
    let mut out = Vec::new();
    let response = CertResponse::accepted_encrypted_vec_backed(
        Int::small(0),
        &Certificate::from_der(&certificate).unwrap(),
        encryptor(),
        |builder, rid| S::add(to, builder, rid, &mut rng()),
        &mut out,
    );
    let message = cp(response.unwrap());
    Issued { certificate, message }
}

struct Issued {
    certificate: Vec<u8>,
    message: Vec<u8>,
}

/// A `cp` with `content` encrypted to `S`'s key for the recipients `rids`, past the constructor.
fn sealed<S: Subject>(key: &S, content: &[u8], rids: &[RecipientIdentifier<'_>]) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor());
    for rid in rids {
        S::add(&key.spki(), &mut builder, rid, &mut rng()).unwrap();
    }
    let encrypted = builder.finish(content).unwrap();
    let data = ContentInfo::from_ber(&encrypted, &mut []).unwrap().enveloped_data().unwrap();
    let ca = Identity::ca("CA");
    let mut response = CertResponse::accepted(Int::small(0), ca.certificate());
    response.certified_key_pair.as_mut().unwrap().cert_or_enc_cert =
        CertOrEncCert::EncryptedCert(EncryptedKey::EnvelopedData(data));
    cp(response)
}

fn rid_of<'a>(certificate: &Certificate<'a>) -> RecipientIdentifier<'a> {
    SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: certificate.issuer().clone(),
        serial_number: certificate.serial_number().clone(),
    })
}

/// What is said of anything that does not decrypt to a certificate.
const UNREAD: CMPError = CMPError::Validation {
    fail_info: PKIFailureInfo::badMessageCheck,
    what: "no certificate is decrypted",
};

fn opens<S: Subject>() {
    let (key, other) = (S::new(), S::new());
    let issued = answer::<S>(&key.spki(), &key.spki());
    in_der_and_ber_less_algorithms(&issued.message, |message| {
        let encrypted = encrypted_certificate(message, EnrolmentRequest::cr).unwrap();
        let mut out = vec![0xFF; encrypted.max_len() + 3];
        let asked = key.asked();
        let opened = key.open_certificate(&encrypted, &key.spki(), &mut out).unwrap();
        assert!(key.asked() > asked);
        assert_eq!(opened.certificate, Certificate::from_der(&issued.certificate).unwrap());
        assert_eq!(opened.cert_req_id, Int::small(0));
        assert!(!opened.with_mods && !opened.implicit_confirm && opened.private_key.is_none());
        // The padding went with the rest.
        assert!(out[issued.certificate.len()..].iter().all(|octet| *octet == 0));

        // Nobody else, and not with less room.
        let refused = |key: &S, len: usize| {
            let mut out = vec![0xFF; len];
            assert_eq!(key.open_certificate(&encrypted, &key.spki(), &mut out).err(), Some(UNREAD));
            assert!(out.iter().all(|octet| *octet == 0));
        };
        refused(&other, encrypted.max_len());
        refused(&key, issued.certificate.len() - 1);
        refused(&key, 0);
        // It is not taken for one in the clear.
        let bad = PKIFailureInfo::badDataFormat;
        assert_eq!(fail_info(issued_certificate(message, EnrolmentRequest::cr)), bad);
    });
    // A certificate for another key than the request's, encrypted to the request's.
    let issued = answer::<S>(&other.spki(), &key.spki());
    in_der_and_ber_less_algorithms(&issued.message, |message| {
        let encrypted = encrypted_certificate(message, EnrolmentRequest::cr).unwrap();
        let mut out = vec![0xFF; encrypted.max_len()];
        let opened = key.open_certificate(&encrypted, &key.spki(), &mut out);
        assert_eq!(fail_info(opened), PKIFailureInfo::badCertTemplate);
        assert!(out.iter().all(|octet| *octet == 0));
        assert!(key.open_certificate(&encrypted, &other.spki(), &mut out).is_ok());
    });
    // A device that says it has unwrapped the key, and has not.
    let issued = answer::<S>(&key.spki(), &key.spki());
    let message = PKIMessage::from_der(&issued.message).unwrap();
    let encrypted = encrypted_certificate(&message, EnrolmentRequest::cr).unwrap();
    key.silence();
    let asked = key.asked();
    let mut out = vec![0xFF; encrypted.max_len()];
    assert_eq!(key.open_certificate(&encrypted, &key.spki(), &mut out).err(), Some(UNREAD));
    assert!(key.asked() > asked && out.iter().all(|octet| *octet == 0));
}

#[test]
fn for_an_rsa_key() {
    opens::<RSAKey>();
}

#[test]
fn for_an_ecdh_key() {
    opens::<ECKey>();
}

#[test]
fn for_an_x25519_key() {
    opens::<X25519Key>();
}

#[test]
fn for_an_x448_key() {
    opens::<X448Key>();
}

#[test]
fn for_an_mlkem_key() {
    opens::<MLKEMKey>();
}

/// What does not decrypt to a certificate is one error, whatever it was.
#[test]
fn what_is_no_certificate_is_one_error() {
    let key = X25519Key::new();
    let issued = answer::<X25519Key>(&key.spki(), &key.spki());
    let certificate = Certificate::from_der(&issued.certificate).unwrap();
    let rid = rid_of(&certificate);
    let refused = |message: &[u8]| {
        let message = PKIMessage::from_der(message).unwrap();
        let encrypted = encrypted_certificate(&message, EnrolmentRequest::cr).unwrap();
        let mut out = vec![0xFF; encrypted.max_len()];
        assert_eq!(key.open_certificate(&encrypted, &key.spki(), &mut out).err(), Some(UNREAD));
        assert!(out.iter().all(|octet| *octet == 0));
    };
    let whole = &issued.certificate[..];
    for content in [&[][..], b"no certificate", &whole[..whole.len() - 1], &[whole, &[0]].concat()]
    {
        refused(&sealed(&key, content, std::slice::from_ref(&rid)));
    }
    // Two recipients, even if both are this one.
    refused(&sealed(&key, whole, &[rid.clone(), rid.clone()]));
    // An octet of the encrypted certificate, of its padding and of the wrapped key. Each is at the
    // end of something, so that the message still decodes.
    let mut altered = issued.message.clone();
    let end = altered.len() - 1;
    altered[end] ^= 1;
    refused(&altered);
    altered[end] ^= 1;
    altered[end - 64] ^= 1;
    refused(&altered);
}

/// A certificate that was encrypted in BER is read, and its signature is over the DER form. One with
/// a string in segments wants room to put it together in.
#[test]
fn a_certificate_in_ber() {
    fn opens_in_ber<S: Subject>() {
        let key = S::new();
        let ca = Identity::ca("CA");
        let contents = Contents { key_identifier: Some(b"id"), ..Contents::new("client", "CA") };
        let der = contents.sign(&key.spki(), &ca.key);
        let certificate = Certificate::from_der(&der).unwrap();
        let rid = rid_of(&certificate);
        // The signature value, the last member, in two segments, the first of whole octets.
        let segmented = replace_member(&der, &[usize::MAX], &|bits| {
            let (first, last) = bits[3..].split_at(8);
            let mut out = vec![0x23, 0x80, 3, 9, 0];
            out.extend(first);
            out.extend([3, u8::try_from(last.len() + 1).unwrap(), 0]);
            out.extend(last);
            out.extend([0, 0]);
            out
        });
        for (encoded, in_segments) in [(ber_of(&der), false), (segmented, true)] {
            assert!(Certificate::from_der(&encoded).is_err());
            let message = sealed(&key, &encoded, std::slice::from_ref(&rid));
            let message = PKIMessage::from_der(&message).unwrap();
            let encrypted = encrypted_certificate(&message, EnrolmentRequest::cr).unwrap();
            let max_len = encrypted.max_len();
            let mut out = vec![0xFF; max_len];
            let opened = key.open_certificate(&encrypted, &key.spki(), &mut out).map(|_| ());
            assert_eq!(opened.err(), in_segments.then_some(UNREAD));
            assert!(!in_segments || out.iter().all(|octet| *octet == 0));

            let mut out = vec![0xFF; max_len + definite_len(max_len)];
            let opened = key.open_certificate(&encrypted, &key.spki(), &mut out).unwrap();
            assert_eq!(opened.certificate.signature_value, certificate.signature_value);
            assert_eq!(opened.certificate.subject_public_key_info(), &key.spki());
            let issuer = ca.certificate();
            let provider = AnyKeyVerifierProvider::from_certificate(&issuer).unwrap();
            opened.certificate.verify_signature(&provider).unwrap();

            let other = S::new();
            let mut out = vec![0xFF; max_len + definite_len(max_len)];
            let refused = key.open_certificate(&encrypted, &other.spki(), &mut out);
            assert_eq!(fail_info(refused), PKIFailureInfo::badCertTemplate);
            assert!(out.iter().all(|octet| *octet == 0));
        }
    }
    opens_in_ber::<RSAKey>();
    opens_in_ber::<ECKey>();
    opens_in_ber::<X25519Key>();
    opens_in_ber::<MLKEMKey>();
}

/// The client does not look at the recipient's name: it "refers to the certificate that is still
/// encrypted".
#[test]
fn the_recipient_s_name_is_not_looked_at() {
    let key = X25519Key::new();
    let issued = answer::<X25519Key>(&key.spki(), &key.spki());
    let other = Identity::ca("other");
    let named = rid_of(&other.certificate()).clone();
    let message = sealed(&key, &issued.certificate, &[named]);
    let message = PKIMessage::from_der(&message).unwrap();
    let encrypted = encrypted_certificate(&message, EnrolmentRequest::cr).unwrap();
    let mut out = vec![0; encrypted.max_len()];
    assert!(key.open_certificate(&encrypted, &key.spki(), &mut out).is_ok());
}

/// What is wrong with the response is refused as it is for a certificate in the clear, and what
/// does not go with an encrypted one as well.
#[test]
fn the_response_is_checked() {
    let key = X25519Key::new();
    let issued = answer::<X25519Key>(&key.spki(), &key.spki());
    let original = PKIMessage::from_der(&issued.message).unwrap();
    let PKIBody::cp(reply) = original.body() else { panic!() };
    let response = reply.response.iter().next().unwrap().unwrap();
    let open = |response: CertResponse<'_>, request| {
        let message = cp(response);
        let message = PKIMessage::from_der(&message).unwrap();
        encrypted_certificate(&message, request).map(|_| ())
    };
    use EnrolmentRequest::{cr, ir, p10cr};
    assert_eq!(open(response.clone(), cr), Ok(()));
    assert_eq!(fail_info(open(response.clone(), ir)), PKIFailureInfo::badRequest);
    let bad = PKIFailureInfo::badDataFormat;
    assert_eq!(fail_info(open(response.clone(), p10cr)), bad);

    let mut changed = response.clone();
    changed.status = PKIStatusInfo { status: PKIStatus::rejection, ..changed.status };
    assert_eq!(open(changed.clone(), cr), Err(CMPError::Rejected));
    changed.status.status = PKIStatus::waiting;
    assert_eq!(open(changed.clone(), cr), Err(CMPError::Waiting));
    changed.status.status = PKIStatus::grantedWithMods;
    changed.cert_req_id = Int::small(-1);
    let message = cp(changed);
    let message = PKIMessage::from_der(&message).unwrap();
    let encrypted = encrypted_certificate(&message, p10cr).unwrap();
    let mut out = vec![0; encrypted.max_len()];
    let opened = key.open_certificate(&encrypted, &key.spki(), &mut out).unwrap();
    assert!(opened.with_mods);
    assert_eq!(opened.cert_req_id, Int::small(-1));

    // With a private key beside it, in the clear, and with none.
    let mut changed = response.clone();
    let pair = changed.certified_key_pair.as_mut().unwrap();
    let CertOrEncCert::EncryptedCert(encrypted) = pair.cert_or_enc_cert.clone() else { panic!() };
    pair.private_key = Some(encrypted);
    assert_eq!(fail_info(open(changed.clone(), cr)), bad);
    let clear = Certificate::from_der(&issued.certificate).unwrap();
    assert_eq!(fail_info(open(CertResponse::accepted(Int::small(0), clear), cr)), bad);
    changed.certified_key_pair = None;
    assert_eq!(fail_info(open(changed, cr)), bad);
}

/// The confirmation is the proof, so that no message is made that does without, and one that came
/// is not taken.
#[test]
fn an_encrypted_certificate_is_confirmed() {
    let key = X25519Key::new();
    let issued = answer::<X25519Key>(&key.spki(), &key.spki());
    let original = PKIMessage::from_der(&issued.message).unwrap();
    let PKIBody::cp(reply) = original.body() else { panic!() };
    let info = [implicit_confirm()];
    for body in [
        PKIBody::ip(reply.clone()),
        PKIBody::cp(reply.clone()),
        PKIBody::kup(reply.clone()),
        PKIBody::ccp(reply.clone()),
    ] {
        let builder = PKIMessageBuilder::new(header().with_general_info(&info), body);
        let mut out = vec![0xFF; 4096];
        let ca = Identity::ca("CA");
        let mac = || HMACOutputCalculator::<SHA256>::new(&mut rng()).unwrap();
        for made in [
            builder.encode_out(&mut out).map(|_| ()),
            builder.encode().map(|_| ()),
            builder.sign(ca.signer()).map(|_| ()),
            builder.protect_mac(mac()).map(|_| ()),
        ] {
            assert!(matches!(made, Err(CMPError::InvalidForCreation(_))), "{made:?}");
        }
        assert!(out.iter().all(|octet| *octet == 0));
    }
    // A certificate in the clear goes with it.
    let clear = Certificate::from_der(&issued.certificate).unwrap();
    let responses = [CertResponse::accepted(Int::small(0), clear)];
    let clear = PKIBody::cp(CertRepMessage::new(SequenceOf::from_slice(&responses)));
    let clear = PKIMessageBuilder::new(header().with_general_info(&info), clear);
    assert!(clear.encode().is_ok());

    // As another wrote it: id-it-confirmWaitTime, 14, made into 13 after the encoding.
    let mut other = implicit_confirm();
    other.info_type = bouncycastle_pkix::cmp::oid::ID_IT_CONFIRM_WAIT_TIME;
    let info = [other];
    let builder =
        PKIMessageBuilder::new(header().with_general_info(&info), PKIBody::cp(reply.clone()));
    let mut message = builder.encode().unwrap();
    let wait_time = [6, 8, 0x2B, 6, 1, 5, 5, 7, 4, 14];
    let at = message.windows(10).position(|octets| octets == wait_time).unwrap();
    message[at + 9] = 13;
    in_der_and_ber(&message, |message| {
        let refused = encrypted_certificate(message, EnrolmentRequest::cr);
        assert_eq!(fail_info(refused), PKIFailureInfo::badRequest);
    });
}

/// The constructor in the caller's memory, and its refusals: what it returns is for the one
/// recipient, by the certificate's issuer and serial number.
#[test]
fn for_the_certificate_s_holder_alone() {
    let key = MLKEMKey::new();
    let ca = Identity::ca("CA");
    let der = Contents { serial: 0x7B, ..Contents::new("client", "CA") }.sign(&key.spki(), &ca.key);
    let certificate = Certificate::from_der(&der).unwrap();
    let (mut scratch, mut out) = ([0; 4096], [0; 4096]);
    let response = CertResponse::accepted_encrypted(
        Int::small(0),
        &certificate,
        encryptor(),
        |builder, rid| {
            assert_eq!(*rid, rid_of(&certificate));
            MLKEMKey::add(&key.spki(), builder, rid, &mut rng())
        },
        &mut scratch,
        &mut out,
    )
    .unwrap();
    assert_eq!(response.status.status, PKIStatus::accepted);
    let message = cp(response);
    let message = PKIMessage::from_der(&message).unwrap();
    let encrypted = encrypted_certificate(&message, EnrolmentRequest::cr).unwrap();
    let mut opened = vec![0; encrypted.max_len()];
    let opened = key.open_certificate(&encrypted, &key.spki(), &mut opened).unwrap();
    assert_eq!(opened.certificate, certificate);

    let ca = Identity::ca("other");
    let other = rid_of(&ca.certificate()).clone();
    for (count, named) in [(0, None), (2, None), (1, Some(&other)), (2, Some(&other))] {
        let mut out = Vec::new();
        let made = CertResponse::accepted_encrypted_vec_backed(
            Int::small(0),
            &certificate,
            encryptor(),
            |builder, rid| {
                for i in 0..count {
                    let rid = if i == 0 { named.unwrap_or(rid) } else { rid };
                    MLKEMKey::add(&key.spki(), builder, rid, &mut rng())?;
                }
                Ok(())
            },
            &mut out,
        );
        match count {
            0 => assert!(matches!(made, Err(CMPError::ASN1(_)))),
            _ => assert!(matches!(made, Err(CMPError::InvalidForCreation(_)))),
        }
    }
    for (scratch_len, out_len) in [(0, 4096), (der.len(), 4096), (4096, 0), (4096, der.len())] {
        let made = CertResponse::accepted_encrypted(
            Int::small(0),
            &certificate,
            encryptor(),
            |builder, rid| MLKEMKey::add(&key.spki(), builder, rid, &mut rng()),
            &mut scratch[..scratch_len],
            &mut out[..out_len],
        );
        assert!(matches!(made, Err(CMPError::ASN1(_))), "{made:?}");
    }
}
