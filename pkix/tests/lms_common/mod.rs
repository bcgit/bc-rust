//! What is checked of the files `tests/bc_java/LmsInterop.java` writes, for the tests that read
//! them from bc-test-data and the one that has bc-java write them with new keys.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::Encode;
use bouncycastle_pkix::certpath::{
    CertPath, CertPathBuilder, CertPathError, CertPathReason, CertPathValidator,
    PKIXBuilderParameters, PKIXParameters, TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, SignedDataStreamReader, SignerInfo, StreamEvent, oid as cms_oid,
};
use bouncycastle_pkix::operator::lms::HSSKeyVerifierProvider;
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, ContentVerifierProvider, VerifierPolicy, oid as digest_oid,
};
use bouncycastle_pkix::pkcs::CertificationRequest;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::oid::ID_ALG_HSS_LMS_HASHSIG;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, CRLReason, Certificate, CertificateList, Time};
use bouncycastle_pqc::lms::{HSSPublicKey, LMSHash};

/// The content of every message.
pub const CONTENT: &[u8] = b"signed by bc-java";

/// The start of the name of a key's files, its hash function and the names of its parameter sets.
pub const FAMILIES: [(&str, LMSHash, &str, &str); 4] = [
    ("sha256", LMSHash::SHA256, "LMS_SHA256_M32_H5", "LMOTS_SHA256_N32_W8"),
    ("sha256-192", LMSHash::SHA256_192, "LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W8"),
    ("shake256", LMSHash::SHAKE256_256, "LMS_SHAKE_M32_H5", "LMOTS_SHAKE_N32_W8"),
    ("shake256-192", LMSHash::SHAKE256_192, "LMS_SHAKE_M24_H5", "LMOTS_SHAKE_N24_W8"),
];

fn hss() -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier::new(ID_ALG_HSS_LMS_HASHSIG)
}

/// The message's one signer, verified over the content by what `SignedData` offers for it.
pub fn verify_message<P: ContentVerifierProvider>(
    message: &[u8],
    provider: &P,
) -> Result<(), CMSError> {
    let signed = ContentInfo::from_ber(message, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.content().unwrap(), CONTENT);
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, provider)
}

/// The same by the reader that is given the message 100 octets at a time.
pub fn verify_stream<P: ContentVerifierProvider>(
    message: &[u8],
    provider: &P,
) -> Result<(), CMSError> {
    let mut scratch = [0u8; 4096];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut content = Vec::new();
    let (mut start, mut end) = (0, message.len().min(100));
    loop {
        let step = reader.step(&message[start..end], end == message.len())?;
        start += step.consumed;
        match step.event {
            StreamEvent::NeedMore { at_least } => {
                end = (start + at_least.max(end - start + 100)).min(message.len());
            }
            StreamEvent::Header => {}
            StreamEvent::Content(piece) => content.extend_from_slice(piece),
            StreamEvent::End => break,
        }
    }
    assert_eq!(content, CONTENT);
    let trailer = reader.trailer()?;
    let signer = trailer.signers().next().unwrap()?;
    reader.verify_signer(&signer, provider)
}

/// `message` with its one signer's fields as `change` makes them, encoded again.
pub fn with_signer(message: &[u8], change: impl FnOnce(&mut SignerInfo<'_>)) -> Vec<u8> {
    let signed = ContentInfo::from_ber(message, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let encode = |signer: &SignerInfo<'_>| {
        let mut out = vec![0u8; signer.encoded_len().unwrap()];
        bouncycastle_pkix::asn1::encode_to_slice(signer, &mut out).unwrap();
        out
    };
    let (before, mut changed) = (encode(&signer), signer);
    change(&mut changed);
    let after = encode(&changed);
    // The lengths around it are in the signer's own encoding only when it keeps its length.
    assert_eq!(before.len(), after.len());
    let at = message.windows(before.len()).position(|w| w == before).expect("the signer");
    [&message[..at], &after, &message[at + before.len()..]].concat()
}

/// Every key of one and two levels: its certificate and its two messages verify by its own type
/// and by what the certificate says of it, and say which parameter sets they are of.
fn every_key(read: &dyn Fn(&str) -> Vec<u8>) {
    let mut keys = 0;
    for (name, hash, lms, lmots) in FAMILIES {
        for levels in 1..=2u32 {
            let name = format!("{name}-l{levels}");
            let der = read(&format!("{name}.crt"));
            let certificate = Certificate::from_der(&der).unwrap();
            let pk: HSSPublicKey = certificate.public_key().unwrap();
            assert_eq!((pk.levels(), pk.hash()), (levels as _, hash), "{name}");
            assert_eq!(pk.lms_public_key().lms_parameters().name(), lms);
            assert_eq!(pk.lms_public_key().lmots_parameters().name(), lmots);
            // The key is written as it was read.
            let mut scratch = [0u8; HSSPublicKey::SPKI_SCRATCH_LEN];
            assert_eq!(pk.to_spki(&mut scratch).unwrap(), *certificate.subject_public_key_info());

            let typed = HSSKeyVerifierProvider::new(&pk);
            let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
            assert_eq!(certificate.signature_algorithm, hss());
            certificate.verify_signature(&typed).unwrap();
            certificate.verify_signature(&any).unwrap();

            let digest = match hash {
                LMSHash::SHA256 | LMSHash::SHA256_192 => digest_oid::ID_SHA256,
                LMSHash::SHAKE256_256 | LMSHash::SHAKE256_192 => digest_oid::ID_SHAKE256,
            };
            for (file, attributes) in [("attributes", true), ("no-attributes", false)] {
                let message = read(&format!("{name}-{file}.p7s"));
                let signed =
                    ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
                let signer = signed.signers().next().unwrap().unwrap();
                assert_eq!(signer.signed_attrs.is_some(), attributes);
                assert_eq!(signer.signature_algorithm, hss());
                assert_eq!(signer.digest_algorithm, AlgorithmIdentifier::new(digest.clone()));
                verify_message(&message, &typed).unwrap();
                verify_message(&message, &any).unwrap();
                // The message is hashed behind what is in the signature, which follows it: the
                // reader has the content's digest, which the attributes hold, and no more.
                let streamed = [verify_stream(&message, &typed), verify_stream(&message, &any)];
                for result in streamed {
                    match attributes {
                        true => result.unwrap(),
                        false => assert!(matches!(result, Err(CMSError::NoSignedAttributes))),
                    }
                }

                // The content changed by a bit, then the signature.
                let mut bad = message.clone();
                let at = bad.windows(CONTENT.len()).position(|w| w == CONTENT).unwrap();
                bad[at] ^= 0x01;
                let signed = ContentInfo::from_ber(&bad, &mut []).unwrap().signed_data().unwrap();
                let signer = signed.signers().next().unwrap().unwrap();
                match (signed.verify_signer(&signer, &any), attributes) {
                    (Err(CMSError::MessageDigestMismatch), true) => {}
                    (Err(CMSError::Signature(_)), false) => {}
                    (other, _) => panic!("{name}: {other:?}"),
                }
                let mut bad = message.clone();
                *bad.last_mut().unwrap() ^= 0x01;
                assert!(matches!(verify_message(&bad, &any), Err(CMSError::Signature(_))));

                // The digest must be the tree's, whether or not there is one to compare.
                for other in [digest_oid::ID_SHA384, digest_oid::ID_SHA512, digest_oid::ID_SHA256] {
                    if other == digest {
                        continue;
                    }
                    let bad = with_signer(&message, |signer| {
                        signer.digest_algorithm = AlgorithmIdentifier::new(other);
                    });
                    let expected = |result| match result {
                        Err(CMSError::DigestAlgorithmMismatch) => true,
                        // bc-java's messages have the attribute of RFC 6211, looked at first.
                        Err(CMSError::AlgorithmProtectionMismatch) => attributes,
                        _ => false,
                    };
                    assert!(expected(verify_message(&bad, &typed)));
                    assert!(expected(verify_message(&bad, &any)));
                }
            }
            keys += 1;
        }
    }
    assert_eq!(keys, 8);
}

fn year(year: u16) -> Time {
    Time::new(year, 6, 1, 0, 0, 0).unwrap()
}

/// A path of three hash functions, validated and built, with the CRLs of its two issuers, and
/// what RFC 9802 Section 6 has a certificate not assert.
fn chain(read: &dyn Fn(&str) -> Vec<u8>) {
    let (root, ca) = (read("root.crt"), read("ca.crt"));
    let crls = [read("root.crl"), read("ca.crl")];
    let root = Certificate::from_der(&root).unwrap();
    let ca = Certificate::from_der(&ca).unwrap();
    let crls = crls.each_ref().map(|der| CertificateList::from_der(der).unwrap());
    let any = |certificate: &Certificate<'_>| {
        AnyKeyVerifierProvider::from_certificate(certificate).unwrap()
    };
    crls[0].verify_signature(&any(&root)).unwrap();
    crls[1].verify_signature(&any(&ca)).unwrap();
    let key: HSSPublicKey = ca.public_key().unwrap();
    crls[1].verify_signature(&HSSKeyVerifierProvider::new(&key)).unwrap();
    assert!(crls[1].verify_signature(&any(&root)).is_err());

    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2027)).with_crls(&crls);
    let validate = |certificates: &[Certificate<'_>], params: &PKIXParameters<'_, '_>| {
        CertPathValidator::new().validate(&CertPath::new(certificates), params).map(|_| ())
    };
    let under_ca = |name: &str| {
        let der = read(name);
        validate(&[Certificate::from_der(&der).unwrap(), ca.clone()], &params)
    };
    // The reason the target is refused for.
    let refused = |result: Result<(), CertPathError>, reason: CertPathReason| {
        let error = result.unwrap_err();
        assert_eq!((error.reason(), error.index()), (&reason, Some(0)));
    };
    under_ca("ee.crt").unwrap();
    under_ca("ee-no-key-usage.crt").unwrap();
    refused(under_ca("ee-revoked.crt"), CertPathReason::Revoked(CRLReason::KeyCompromise));
    refused(under_ca("refused-ee-key-cert-sign.crt"), CertPathReason::KeyUsageNotForKey);
    refused(under_ca("refused-ee-key-encipherment.crt"), CertPathReason::KeyUsageNotForKey);
    let der = read("refused-ca-key-agreement.crt");
    let path = [Certificate::from_der(&der).unwrap()];
    refused(validate(&path, &params), CertPathReason::KeyUsageNotForKey);

    // A policy that does not list the algorithm refuses the path.
    let params = params.with_verifier_policy(VerifierPolicy::new().with_signatures(&[]));
    refused(validate(std::slice::from_ref(&ca), &params), CertPathReason::AlgorithmConstrained);

    // Found by the builder among the others.
    let ee = read("ee.crt");
    let ee = Certificate::from_der(&ee).unwrap();
    let pool = [root.clone(), ca.clone()];
    let params =
        PKIXParameters::new(&anchors, year(2027)).with_crls(&crls).with_certificates(&pool);
    let params = PKIXBuilderParameters::new(params, X509CertSelector::new().with_certificate(&ee));
    let mut storage = [const { None }; 4];
    let built = CertPathBuilder::new().build(&params, &mut storage).unwrap();
    assert_eq!(built.cert_path().len(), 2);

    // The request, by the key in it and by no other.
    let request = read("ee.p10");
    let request = CertificationRequest::from_der(&request).unwrap();
    let spki = &request.info().subject_pk_info;
    request.verify_signature(&AnyKeyVerifierProvider::from_spki(spki).unwrap()).unwrap();
    assert!(request.verify_signature(&any(&ca)).is_err());
    let key: HSSPublicKey = ee.public_key().unwrap();
    request.verify_signature(&HSSKeyVerifierProvider::new(&key)).unwrap();
}

/// Structures of a form the RFCs do not allow, with a signature that verifies.
fn refused(read: &dyn Fn(&str) -> Vec<u8>) {
    let signer = read("sha512-signer.crt");
    let signer = Certificate::from_der(&signer).unwrap();
    let pk: HSSPublicKey = signer.public_key().unwrap();
    let typed = HSSKeyVerifierProvider::new(&pk);
    let any = AnyKeyVerifierProvider::from_certificate(&signer).unwrap();

    // The key in an OCTET STRING: the certificate verifies under the key itself.
    let der = read("refused-octet-string-key.crt");
    let wrapped = Certificate::from_der(&der).unwrap();
    wrapped.verify_signature(&typed).unwrap();
    assert!(matches!(wrapped.public_key::<HSSPublicKey>(), Err(PKIXError::Signature(_))));
    assert!(matches!(
        AnyKeyVerifierProvider::from_certificate(&wrapped),
        Err(PKIXError::Signature(_))
    ));

    // NULL parameters beside the key, and beside the signature.
    let der = read("refused-key-parameters.crt");
    let null = Certificate::from_der(&der).unwrap();
    null.verify_signature(&typed).unwrap();
    assert!(matches!(null.public_key::<HSSPublicKey>(), Err(PKIXError::AlgorithmMismatch)));
    assert!(matches!(
        AnyKeyVerifierProvider::from_certificate(&null),
        Err(PKIXError::AlgorithmMismatch)
    ));
    let der = read("refused-signature-parameters.crt");
    let null = Certificate::from_der(&der).unwrap();
    assert!(null.signature_algorithm.parameters.is_some());
    assert!(matches!(null.verify_signature(&typed), Err(PKIXError::AlgorithmMismatch)));
    assert!(matches!(null.verify_signature(&any), Err(PKIXError::AlgorithmMismatch)));

    // SHA-512 over the content of a tree over SHA-256, in a message signed with it.
    let (with, without) =
        (read("refused-sha512-attributes.p7s"), read("refused-sha512-no-attributes.p7s"));
    for message in [&with, &without] {
        for result in [verify_message(message, &typed), verify_message(message, &any)] {
            assert!(matches!(result, Err(CMSError::DigestAlgorithmMismatch)), "{result:?}");
        }
    }
    for result in [verify_stream(&with, &typed), verify_stream(&with, &any)] {
        assert!(matches!(result, Err(CMSError::DigestAlgorithmMismatch)), "{result:?}");
    }
    // It is the digest alone that is refused: a caller that accepts it has the message verify.
    let signed = ContentInfo::from_ber(&with, &mut []).unwrap().signed_data().unwrap();
    let info = signed.signers().next().unwrap().unwrap();
    info.verify::<bouncycastle_digest::sha2::SHA512, _>(&cms_oid::ID_DATA, CONTENT, &typed)
        .unwrap();
}

/// A key of two levels whose second tree is over another hash function than its first: the key
/// does not say, and the signature is refused.
fn two_hash_functions(read: &dyn Fn(&str) -> Vec<u8>) {
    let der = read("refused-two-hash-functions.crt");
    let certificate = Certificate::from_der(&der).unwrap();
    let pk: HSSPublicKey = certificate.public_key().unwrap();
    assert_eq!((pk.levels(), pk.hash()), (2, LMSHash::SHA256));
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    for result in [
        certificate.verify_signature(&HSSKeyVerifierProvider::new(&pk)),
        certificate.verify_signature(&any),
    ] {
        assert!(matches!(result, Err(PKIXError::Signature(SignatureError::DecodingError(_)))));
    }
}

/// Every check, `read` giving the octets of a file.
pub fn check(read: &dyn Fn(&str) -> Vec<u8>) {
    every_key(read);
    chain(read);
    refused(read);
    two_hash_functions(read);
}
