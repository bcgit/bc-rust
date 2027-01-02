//! `PKIMessage::verify_signed_by_sender` and its parts: the sender, the senderKID, the protection
//! certificate, its path and its key usage, one wrong at a time.
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use super::ber_common::replace_member;
use super::cmp_common::{
    Contents, Identity, fail_info, general_name, in_der_and_ber, null_dn, rng, trusting,
};

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, Int, Null, OID, SequenceOf, oid};
use bouncycastle_pkix::certpath::{CertPath, CertPathReason, X509CertSelector};
use bouncycastle_pkix::cmp::lightweight::{Transaction, error_body};
use bouncycastle_pkix::cmp::{
    CMPError, PKIBody, PKIFailureInfo, PKIHeader, PKIMessage, PKIMessageBuilder, Pvno,
};
use bouncycastle_pkix::operator::mac::{PBMAC1Calculator, PasswordBasedMACCalculator};
use bouncycastle_pkix::operator::{Password, VerifierPolicy};
use bouncycastle_pkix::x509::oid::ECDSA_WITH_SHA384;
use bouncycastle_pkix::x509::{
    CRLBuilder, Certificate, CertificateList, GeneralName, KeyUsage, RevokedCertificate, Time,
};

const CMC_RA: OID<'static> = oid!("1.3.6.1.5.5.7.3.28");
const KEY_ID: &[u8] = b"the client's key";

fn client() -> Contents<'static> {
    Contents {
        key_usage: Some(KeyUsage::digitalSignature),
        key_identifier: Some(KEY_ID),
        ..Contents::new("client", "CA")
    }
}

/// A `pkiconf` under `header`, signed by `signer`, with `certificates`.
fn signed(header: PKIHeader<'_>, signer: &Identity, certificates: &[&Identity]) -> Vec<u8> {
    let certificates: Vec<_> = certificates.iter().map(|c| c.certificate()).collect();
    let builder = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null));
    if certificates.is_empty() {
        return builder.sign(signer.signer()).unwrap();
    }
    builder.with_extra_certs(&certificates).sign(signer.signer()).unwrap()
}

/// As [`signed`], under the header that [`Transaction::header_for_certificate`] gives.
fn signed_by(signer: &Identity, certificates: &[&Identity]) -> Vec<u8> {
    let transaction = Transaction::start(&mut rng()).unwrap();
    let certificate = signer.certificate();
    let header =
        transaction.header_for_certificate(Pvno::cmp2000, &certificate, null_dn()).unwrap();
    signed(header, signer, certificates)
}

/// Whether the two are one certificate, whatever encoding each was read from.
fn same(a: &Certificate<'_>, b: &Certificate<'_>) -> bool {
    a.signature_value == b.signature_value
        && a.subject_public_key_info() == b.subject_public_key_info()
}

fn verify(der: &[u8], ca: &Identity) -> Result<Vec<u8>, CMPError> {
    let message = PKIMessage::from_der(der).unwrap();
    trusting(ca, |params| message.verify_signed_by_sender(&params).map(|c| c.encode().unwrap()))
}

#[test]
fn a_message_signed_by_its_sender() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&ca));
    let der = signed_by(&client, &[&client]);
    in_der_and_ber(&der, |message| {
        let brought = message.protection_certificate().unwrap().unwrap();
        assert!(same(&brought, &client.certificate()));
        assert_eq!(message.header().sender_kid.as_ref().unwrap().as_bytes(), KEY_ID);
        message.check_header_names(&client.certificate()).unwrap();
        trusting(&ca, |params| {
            let signer = message.verify_signed_by_sender(&params).unwrap();
            assert!(same(&signer, &client.certificate()));
            let certificate = client.certificate();
            let path = CertPath::from_certificate(&certificate);
            message.verify_signed_by_sender_with(&path, &params).unwrap();
        });
    });

    // Neither extension is required of a certificate, and then there is no senderKID.
    let plain = Identity::new(&Contents::new("client", "CA"), Some(&ca));
    let der = signed_by(&plain, &[&plain]);
    assert!(PKIMessage::from_der(&der).unwrap().header().sender_kid.is_none());
    assert_eq!(verify(&der, &ca), Ok(plain.certificate.clone()));
}

/// The signature is good and the certificate is the CA's: the name or the key identifier in the
/// header is of somebody else.
#[test]
fn a_good_signature_under_another_name_is_refused() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&ca));
    let transaction = Transaction::start(&mut rng()).unwrap();
    let certificate = client.certificate();
    let header =
        || transaction.header_for_certificate(Pvno::cmp2000, &certificate, null_dn()).unwrap();
    let refused = |header: PKIHeader<'_>| {
        let der = signed(header, &client, &[&client]);
        in_der_and_ber(&der, |message| {
            message
                .verify_signature(
                    &bouncycastle_pkix::operator::AnyKeyVerifierProvider::from_certificate(
                        &client.certificate(),
                    )
                    .unwrap(),
                )
                .unwrap();
            let bad = PKIFailureInfo::badMessageCheck;
            assert_eq!(fail_info(message.check_header_names(&client.certificate())), bad);
            trusting(&ca, |params| {
                assert_eq!(fail_info(message.verify_signed_by_sender(&params)), bad);
                let certificate = client.certificate();
                let path = CertPath::from_certificate(&certificate);
                assert_eq!(fail_info(message.verify_signed_by_sender_with(&path, &params)), bad);
            });
        });
    };
    let mut scratch = Vec::new();
    refused(PKIHeader { sender: general_name(&mut scratch, "the RA"), ..header() });
    refused(PKIHeader { sender: null_dn(), ..header() });
    refused(PKIHeader {
        sender: bouncycastle_pkix::x509::GeneralName::DNSName(
            bouncycastle_pkix::asn1::IA5String::new("client").unwrap(),
        ),
        ..header()
    });
    refused(header().with_sender_kid(b"another key"));
    refused(PKIHeader { sender_kid: None, ..header() });

    // A senderKID that the certificate has nothing to compare with.
    let plain = Identity::new(&Contents::new("client", "CA"), Some(&ca));
    let der = signed(header(), &plain, &[&plain]);
    assert_eq!(fail_info(verify(&der, &ca)), PKIFailureInfo::badMessageCheck);
}

/// No subject is no name: not one to send under, and not one to accept.
#[test]
fn a_certificate_without_a_subject_names_nobody() {
    let ca = Identity::ca("CA");
    let transaction = Transaction::start(&mut rng()).unwrap();
    for subject in ["", " "] {
        let nameless = Identity::new(&Contents::new(subject, "CA"), Some(&ca));
        let certificate = nameless.certificate();
        assert!(matches!(
            transaction.header_for_certificate(Pvno::cmp2000, &certificate, null_dn()),
            Err(CMPError::InvalidForCreation(_))
        ));
        let sender = GeneralName::DirectoryName(certificate.subject().clone());
        let header = transaction.header(Pvno::cmp2000, sender, null_dn());
        let der = signed(header, &nameless, &[&nameless]);
        assert_eq!(fail_info(verify(&der, &ca)), PKIFailureInfo::badMessageCheck);
    }
}

/// The sender is compared with the subject as names are (RFC 5280 Section 7.1).
#[test]
fn a_sender_in_another_case() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&Contents::new("client", "CA"), Some(&ca));
    for (sender, accepted) in [("CLIENT", true), ("  Client ", true), ("cli ent", false)] {
        let mut scratch = Vec::new();
        let header = PKIHeader::new(Pvno::cmp2000, general_name(&mut scratch, sender), null_dn());
        let verified = verify(&signed(header, &client, &[&client]), &ca);
        if accepted {
            assert_eq!(verified, Ok(client.certificate.clone()));
        } else {
            assert_eq!(fail_info(verified), PKIFailureInfo::badMessageCheck);
        }
    }
}

/// What the message is not read as: a certificate behind the first that does not decode, and a
/// signature that is not whole octets.
#[test]
fn a_certificate_or_a_signature_that_is_none() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&ca));
    let der = signed_by(&client, &[&client, &ca]);
    assert_eq!(verify(&der, &ca), Ok(client.certificate.clone()));
    let verify = |der: &[u8]| {
        let message = PKIMessage::from_ber_with(der, &Config::BER)?;
        trusting(&ca, |params| message.verify_signed_by_sender(&params).map(drop))
    };
    let broken = replace_member(&der, &[usize::MAX, 0, 1], &|_| vec![0x30, 0]);
    assert!(matches!(verify(&broken), Err(CMPError::ASN1(_))));
    // PKIMessage ::= SEQUENCE { header, body, protection [0], extraCerts [1] }
    let unused = replace_member(&der, &[2, 0], &|bits| {
        let mut bits = bits.to_vec();
        assert_eq!((bits[0], bits[2]), (3, 0));
        *bits.last_mut().unwrap() &= 0xFE;
        bits[2] = 1;
        bits
    });
    assert_eq!(verify(&unused), Err(CMPError::PKIX(PKIXError::UnusedBitsInSignature)));
}

#[test]
fn the_certificate_is_the_signers() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&ca));
    // The same names, from the same CA, and another key.
    let other = Identity::new(&self::client(), Some(&ca));
    let der = signed_by(&client, &[&other]);
    assert!(matches!(verify(&der, &ca), Err(CMPError::Signature(_))));
    // The protection certificate is the first.
    let der = signed_by(&client, &[&other, &client]);
    assert!(matches!(verify(&der, &ca), Err(CMPError::Signature(_))));

    let mut der = signed_by(&client, &[]);
    assert_eq!(fail_info(verify(&der, &ca)), PKIFailureInfo::signerNotTrusted);
    assert_eq!(PKIMessage::from_der(&der).unwrap().protection_certificate(), Ok(None));
    // The certificate that an earlier message brought.
    let certificate = client.certificate();
    let path = CertPath::from_certificate(&certificate);
    let with_path = |der: &[u8]| {
        let message = PKIMessage::from_der(der).unwrap();
        trusting(&ca, |params| message.verify_signed_by_sender_with(&path, &params))
    };
    assert_eq!(with_path(&der), Ok(()));
    *der.last_mut().unwrap() ^= 1;
    assert!(matches!(with_path(&der), Err(CMPError::Signature(_))));
    let message = signed_by(&client, &[]);
    let message = PKIMessage::from_der(&message).unwrap();
    let empty = CertPath::new(&[]);
    assert_eq!(
        trusting(&ca, |params| fail_info(message.verify_signed_by_sender_with(&empty, &params))),
        PKIFailureInfo::signerNotTrusted
    );
}

#[test]
fn the_key_usage_is_for_signatures() {
    let ca = Identity::ca("CA");
    let usage = |bits| {
        let client = Identity::new(&Contents { key_usage: Some(bits), ..client() }, Some(&ca));
        let der = signed_by(&client, &[&client]);
        let message = PKIMessage::from_der(&der).unwrap();
        let certificate = client.certificate();
        let path = CertPath::from_certificate(&certificate);
        trusting(&ca, |params| {
            let with = message.verify_signed_by_sender_with(&path, &params);
            let built = message.verify_signed_by_sender(&params).map(drop);
            assert_eq!(with, built);
            built
        })
    };
    assert_eq!(usage(KeyUsage::digitalSignature | KeyUsage::keyAgreement), Ok(()));
    for bits in [KeyUsage::keyAgreement, KeyUsage::nonRepudiation, KeyUsage::keyCertSign] {
        assert_eq!(fail_info(usage(bits)), PKIFailureInfo::signerNotTrusted);
    }
}

fn path_reason<T: core::fmt::Debug>(result: Result<T, CMPError>) -> CertPathReason {
    let error = result.unwrap_err();
    let mut bits = [0; 8];
    let PKIBody::error(body) = error_body(&error, &mut bits).unwrap() else { panic!() };
    let fail_info = body.pki_status_info.fail_info.unwrap();
    assert_eq!(fail_info.bits(), PKIFailureInfo::signerNotTrusted);
    match &error {
        CMPError::SignerPath(path) => {
            assert!(error.to_string().starts_with("the signer's path: "));
            assert!(std::error::Error::source(&error).is_some());
            // The reasons are not Clone: the ones looked for here are.
            match path.reason() {
                CertPathReason::NoPath => CertPathReason::NoPath,
                CertPathReason::NoTrustAnchor => CertPathReason::NoTrustAnchor,
                CertPathReason::Expired => CertPathReason::Expired,
                CertPathReason::InvalidSignature => CertPathReason::InvalidSignature,
                CertPathReason::UndeterminedRevocationStatus => {
                    CertPathReason::UndeterminedRevocationStatus
                }
                CertPathReason::Revoked(reason) => CertPathReason::Revoked(*reason),
                CertPathReason::TargetConstraints => CertPathReason::TargetConstraints,
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
}

/// "Self-signed certificates ... MUST NOT be trusted based on their inclusion" (RFC 9483 Section
/// 3.3), and nor is a CA that only the message brings.
#[test]
fn the_path_ends_in_a_trust_anchor() {
    let ca = Identity::ca("CA");
    let own = Identity::new(&Contents::new("client", "client"), None);
    assert_eq!(path_reason(verify(&signed_by(&own, &[&own]), &ca)), CertPathReason::NoPath);
    // Another CA by the trusted one's name.
    let false_ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&false_ca));
    let der = signed_by(&client, &[&client, &false_ca]);
    assert_eq!(path_reason(verify(&der, &ca)), CertPathReason::InvalidSignature);
    let message = PKIMessage::from_der(&der).unwrap();
    let certificate = client.certificate();
    let path = CertPath::from_certificate(&certificate);
    assert_eq!(
        path_reason(trusting(&ca, |p| message.verify_signed_by_sender_with(&path, &p))),
        CertPathReason::InvalidSignature
    );
    let expired = Identity::new(&Contents { years: (2025, 2026), ..self::client() }, Some(&ca));
    let der = signed_by(&expired, &[&expired]);
    assert_eq!(path_reason(verify(&der, &ca)), CertPathReason::Expired);
    // The trust anchor itself, whose certificate the client has.
    assert_eq!(verify(&signed_by(&ca, &[&ca]), &ca), Ok(ca.certificate.clone()));
}

/// The intermediate certificates come from the message, in any order, or from the caller.
#[test]
fn a_path_through_intermediates() {
    let root = Identity::ca("root");
    let middle =
        Identity::new(&Contents { ca: true, ..Contents::new("middle", "root") }, Some(&root));
    let issuing =
        Identity::new(&Contents { ca: true, ..Contents::new("CA", "middle") }, Some(&middle));
    let client = Identity::new(&client(), Some(&issuing));
    for chain in [[&client, &issuing, &middle], [&client, &middle, &issuing]] {
        in_der_and_ber(&signed_by(&client, &chain), |message| {
            trusting(&root, |params| message.verify_signed_by_sender(&params)).unwrap();
        });
    }
    let der = signed_by(&client, &[&client, &issuing]);
    assert_eq!(path_reason(verify(&der, &root)), CertPathReason::NoPath);
    let message = PKIMessage::from_der(&der).unwrap();
    let pool = [middle.certificate()];
    trusting(&root, |params| {
        message.verify_signed_by_sender(&params.with_certificates(&pool)).unwrap();
    });
}

#[test]
fn revocation_is_checked_unless_turned_off() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&Contents { serial: 7, ..client() }, Some(&ca));
    let der = signed_by(&client, &[&client]);
    let message = PKIMessage::from_der(&der).unwrap();
    let under = |crls: &[CertificateList<'_>]| {
        trusting(&ca, |params| {
            message.verify_signed_by_sender(&params.with_revocation_enabled(true).with_crls(crls))
        })
    };
    assert_eq!(path_reason(under(&[])), CertPathReason::UndeterminedRevocationStatus);
    let crl = |revoked: &[RevokedCertificate<'_>]| {
        let certificate = ca.certificate();
        CRLBuilder::new(certificate.subject().clone(), Time::from_date(2026, 12, 1).unwrap())
            .with_next_update(Time::from_date(2027, 2, 1).unwrap())
            .with_revoked_certificates(SequenceOf::from_slice(revoked))
            .sign(ca.signer())
            .unwrap()
    };
    let empty = crl(&[]);
    under(&[CertificateList::from_der(&empty).unwrap()]).unwrap();
    let revoked = crl(&[RevokedCertificate {
        user_certificate: Int::new(&[7]).unwrap(),
        revocation_date: Time::from_date(2026, 11, 1).unwrap(),
        crl_entry_extensions: None,
    }]);
    let result = under(&[CertificateList::from_der(&revoked).unwrap()]);
    assert!(matches!(path_reason(result), CertPathReason::Revoked(_)));
}

/// The caller's constraints hold for the protection certificate, those that name one included.
#[test]
fn the_target_constraints_are_the_callers() {
    let ca = Identity::ca("CA");
    let ra = Identity::new(&Contents { purposes: &[CMC_RA], ..client() }, Some(&ca));
    let client = Identity::new(&client(), Some(&ca));
    let (expected, other) = (ra.certificate(), client.certificate());
    for selector in [
        X509CertSelector::new().with_extended_key_usage(&[CMC_RA]),
        X509CertSelector::new().with_certificate(&expected),
    ] {
        let under = |signer: &Identity, certificate: &Certificate<'_>| {
            let der = signed_by(signer, &[signer]);
            let message = PKIMessage::from_der(&der).unwrap();
            let path = CertPath::from_certificate(certificate);
            trusting(&ca, |params| {
                let params = params.with_target_constraints(selector.clone());
                (
                    message.verify_signed_by_sender(&params).map(drop),
                    message.verify_signed_by_sender_with(&path, &params),
                )
            })
        };
        assert_eq!(under(&ra, &expected), (Ok(()), Ok(())));
        let (built, given) = under(&client, &other);
        assert_eq!(fail_info(built), PKIFailureInfo::signerNotTrusted);
        assert_eq!(path_reason(given), CertPathReason::TargetConstraints);
    }
}

/// The verifier policy is for the message's signature as it is for the certificates'.
#[test]
fn the_verifier_policy_holds_for_the_message() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&ca));
    let der = signed_by(&client, &[&client]);
    let message = PKIMessage::from_der(&der).unwrap();
    let accepted = [ECDSA_WITH_SHA384];
    let result = trusting(&ca, |params| {
        let policy = VerifierPolicy::new().with_signatures(&accepted);
        message.verify_signed_by_sender(&params.with_verifier_policy(policy)).map(drop)
    });
    assert_eq!(result, Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy)));
}

/// RFC 9483 Section 3.5: "The protection MUST be signature-based except ... (failInfo bit:
/// wrongIntegrity)".
#[test]
fn a_mac_and_no_protection_are_no_signature() {
    let ca = Identity::ca("CA");
    let client = Identity::new(&client(), Some(&ca));
    let transaction = Transaction::start(&mut rng()).unwrap();
    let (certificate, chain) = (client.certificate(), [client.certificate()]);
    let header =
        transaction.header_for_certificate(Pvno::cmp2000, &certificate, null_dn()).unwrap();
    let builder = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).with_extra_certs(&chain);
    let secret = Password::from_bytes(b"one-time secret").unwrap();
    let mut scratch = [0; 128];
    let mac =
        PasswordBasedMACCalculator::<SHA256>::new(&secret, &[5; 16], 1000, &mut scratch).unwrap();
    let with_mac = builder.protect_mac(mac).unwrap();
    assert_eq!(fail_info(verify(&with_mac, &ca)), PKIFailureInfo::wrongIntegrity);
    let mut scratch = [0; 128];
    let mac = PBMAC1Calculator::<SHA256>::new(&secret, &[5; 16], 1000, &mut scratch).unwrap();
    let with_mac = builder.protect_mac(mac).unwrap();
    assert_eq!(fail_info(verify(&with_mac, &ca)), PKIFailureInfo::wrongIntegrity);
    assert_eq!(verify(&builder.encode().unwrap(), &ca), Err(CMPError::NotProtected));
}

/// A message under a KEM-based MAC has its sender compared with the holder of the key, which the
/// MAC leaves out.
#[cfg(feature = "mlkem")]
#[test]
fn the_sender_under_a_kem_based_mac() {
    use bouncycastle_core::traits::KeyPairGenerator;
    use bouncycastle_pkix::cmp::{KemBasedMacAlgorithms, KemBasedMacKey, KemBasedMacVerifier};
    use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;

    let ca = Identity::ca("CA");
    let (public_key, key) = MLKEM768PrivateKey::generate(&mut rng()).unwrap();
    let contents = Contents { key_usage: Some(KeyUsage::keyEncipherment), ..client() };
    let der = contents.sign_key(&public_key, &ca.key);
    let holder = Certificate::from_der(&der).unwrap();

    let mut client = Transaction::start(&mut rng()).unwrap();
    let mut scratch = Vec::new();
    let (verifier, ciphertext) = KemBasedMacVerifier::new_vec_backed(
        &mut rng(),
        &public_key,
        &holder,
        client.transaction_id(),
        &mut scratch,
    )
    .unwrap();
    let info = [ciphertext];
    let genp = PKIMessageBuilder::new(
        client.header(Pvno::cmp2021, null_dn(), null_dn()),
        PKIBody::genp(SequenceOf::from_slice(&info)),
    )
    .encode()
    .unwrap();
    let mac_key = KemBasedMacKey::from_message(
        &key,
        &PKIMessage::from_der(&genp).unwrap(),
        &KemBasedMacAlgorithms::new::<SHA256, SHA256>(),
    )
    .unwrap();
    client.renew_nonce(&mut rng()).unwrap();
    let header = || client.header_for_certificate(Pvno::cmp2021, &holder, null_dn()).unwrap();
    let check = |header: PKIHeader<'_>| {
        let builder = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null));
        let message = mac_key.protect(&builder).unwrap();
        assert_eq!(fail_info(verify(&message, &ca)), PKIFailureInfo::wrongIntegrity);
        let message = PKIMessage::from_der(&message).unwrap();
        let verified = verifier.verify(&message).unwrap();
        verified.message().check_header_names(verified.holder())
    };
    assert_eq!(check(header()), Ok(()));
    assert_eq!(check(PKIHeader { sender_kid: None, ..header() }), Ok(()));
    let bad = PKIFailureInfo::badMessageCheck;
    assert_eq!(fail_info(check(header().with_sender_kid(b"another"))), bad);
    assert_eq!(fail_info(check(PKIHeader { sender: null_dn(), ..header() })), bad);
    let mut scratch = Vec::new();
    let posing = PKIHeader { sender: general_name(&mut scratch, "device-18"), ..header() };
    assert_eq!(fail_info(check(posing)), bad);
}
