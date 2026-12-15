//! Interoperation with OpenSSL's `ts` command, both ways.
//!
//! Responses OpenSSL 3.0.13 made are embedded and read here, each against its query. The
//! other direction, and a live exchange, need the `openssl` program: those tests run it when
//! it is installed and are skipped, with a note, when it is not.
#![cfg(all(feature = "ecdsa", feature = "rsa"))]

#[path = "tsp_common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot, PrivateKey};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, oid};
use bouncycastle_pkix::cms::SignerIdentifier;
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA384, ID_SHA512};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeyVerifierProvider};
use bouncycastle_pkix::pem;
use bouncycastle_pkix::tsp::{
    Accuracy, MessageImprint, PKIStatus, TSPError, TSTInfo, TimeStampReq, TimeStampResp,
    TimeStampToken,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate, GeneralName};
use common::{
    DATA, POLICY, Tsa, TsaPrivateKey, TsaPublicKey, granted, hex, pem_der, seq, tlv, token,
};

/// The P-256 TSA of the fixtures, with its key.
fn openssl_tsa() -> Tsa {
    let certificate = pem_der(common::TSA_EC_CERTIFICATE);
    let pk: TsaPublicKey = Certificate::from_der(&certificate).unwrap().public_key().unwrap();
    let sk = TsaPrivateKey::from_bytes(&hex(common::TSA_EC_PRIVATE_KEY)).unwrap();
    Tsa { certificate, pk, sk }
}

#[test]
fn an_openssl_token_with_the_sha1_signing_certificate_attribute_verifies() {
    let (query, reply) = (hex(common::QUERY_1), hex(common::RESPONSE_1));
    let request = TimeStampReq::from_der(&query).unwrap();
    let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
    assert_eq!(response.status.status, PKIStatus::granted);
    let token = response.validate(&request).unwrap();

    let info = token.tst_info();
    assert_eq!(info.version, 1);
    assert_eq!(info.policy, POLICY);
    info.check_imprint(&ID_SHA256, &SHA256::hash(DATA)).unwrap();
    assert_eq!(
        info.check_imprint(&ID_SHA384, &SHA256::hash(DATA)),
        Err(TSPError::MessageImprintMismatch)
    );
    assert_eq!(info.serial_number, Int::new(&[0x02]).unwrap());
    assert_eq!(info.gen_time, GeneralizedTime::new(2026, 12, 10, 16, 14, 25, 0).unwrap());
    assert_eq!(
        info.accuracy,
        Some(Accuracy { seconds: Some(1), millis: Some(500), micros: Some(100) })
    );
    assert!(info.ordering);
    assert_eq!(info.nonce, request.nonce);
    assert!(info.extensions.is_none());

    // The certificate, as certReq asked, and the TSA's name from it.
    let tsa = openssl_tsa();
    let certificate = Certificate::from_der(&tsa.certificate).unwrap();
    let sid = &token.signer_info().sid;
    assert_eq!(*sid, SignerIdentifier::from_certificate(&certificate));
    assert_eq!(token.signed_data().find_certificate(sid).unwrap(), Some(certificate.clone()));
    assert_eq!(info.tsa, Some(GeneralName::DirectoryName(certificate.tbs().subject.clone())));

    // `ess_cert_id_alg = sha1`: the RFC 2634 attribute, the hash alone.
    assert!(token.signing_certificate_v2().unwrap().is_none());
    let signing = token.signing_certificate().unwrap().unwrap();
    let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].cert_hash.as_bytes(), SHA1::hash(&tsa.certificate));
    assert!(ids[0].issuer_serial.is_none());

    let provider = KeyVerifierProvider::new(&tsa.pk);
    token.verify(&tsa.certificate, &provider).unwrap();
    token.verify_as::<SHA1, _>(&tsa.certificate, &provider).unwrap();
    assert_eq!(
        token.verify_as::<SHA256, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );
    // The CA's certificate is not a TSA's, and the other TSA's is not this token's.
    assert_eq!(
        token.verify(&pem_der(common::CA_CERTIFICATE), &provider),
        Err(TSPError::ExtendedKeyUsage)
    );
    assert_eq!(
        token.verify(&pem_der(common::TSA_RSA_CERTIFICATE), &provider),
        Err(TSPError::SigningCertificateMismatch)
    );
}

#[test]
fn an_openssl_token_with_signing_certificate_v2_verifies() {
    let (query, reply) = (hex(common::QUERY_2), hex(common::RESPONSE_2));
    let request = TimeStampReq::from_der(&query).unwrap();
    let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
    let token = response.validate(&request).unwrap();
    let info = token.tst_info();
    info.check_imprint(&ID_SHA384, &SHA384::hash(DATA)).unwrap();
    assert_eq!(info.serial_number, Int::new(&[0x0B]).unwrap());
    assert_eq!((info.accuracy, info.ordering, &info.nonce, &info.tsa), (None, false, &None, &None));
    // certReq was absent.
    assert!(token.signed_data().certificates.is_none());

    // `ess_cert_id_alg = sha256`: RFC 5035's attribute with the algorithm defaulted.
    let tsa = openssl_tsa();
    assert!(token.signing_certificate().unwrap().is_none());
    let signing = token.signing_certificate_v2().unwrap().unwrap();
    let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].hash_algorithm, AlgorithmIdentifier::new(ID_SHA256));
    assert_eq!(ids[0].cert_hash.as_bytes(), SHA256::hash(&tsa.certificate));

    let provider = KeyVerifierProvider::new(&tsa.pk);
    token.verify(&tsa.certificate, &provider).unwrap();
    token.verify_as::<SHA256, _>(&tsa.certificate, &provider).unwrap();

    // The token on its own, out of the response.
    let raw = response.time_stamp_token.as_ref().unwrap().raw;
    let kept = TimeStampToken::from_ber(raw, &mut []).unwrap();
    assert_eq!(kept.tst_info(), info);
    kept.verify(&tsa.certificate, &provider).unwrap();
}

#[test]
fn an_openssl_rsa_token_with_a_sha512_chain_of_identifiers_verifies() {
    let (query, reply) = (hex(common::QUERY_3), hex(common::RESPONSE_3));
    let request = TimeStampReq::from_der(&query).unwrap();
    let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
    let token = response.validate(&request).unwrap();
    let info = token.tst_info();
    info.check_imprint(&ID_SHA512, &SHA512::hash(DATA)).unwrap();
    // `clock_precision_digits = 3`.
    assert_eq!(info.gen_time, GeneralizedTime::new(2026, 12, 10, 16, 14, 25, 933_000_000).unwrap());

    // `ess_cert_id_chain = yes`: the TSA's identifier, then the CA's with its issuer and
    // serial number.
    let tsa_der = pem_der(common::TSA_RSA_CERTIFICATE);
    let ca_der = pem_der(common::CA_CERTIFICATE);
    let ca = Certificate::from_der(&ca_der).unwrap();
    let signing = token.signing_certificate_v2().unwrap().unwrap();
    let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0].hash_algorithm, AlgorithmIdentifier::new(ID_SHA512));
    assert_eq!(ids[0].cert_hash.as_bytes(), SHA512::hash(&tsa_der));
    assert!(ids[0].issuer_serial.is_none());
    assert_eq!(ids[1].cert_hash.as_bytes(), SHA512::hash(&ca_der));
    let issuer_serial = ids[1].issuer_serial.as_ref().unwrap();
    assert!(issuer_serial.names(&ca));
    assert!(!issuer_serial.names(&Certificate::from_der(&tsa_der).unwrap()));

    // Both certificates travel; the signer's is found by its identifier and its key read
    // from it.
    assert_eq!(token.signed_data().certificates().count(), 2);
    let carried = token.signed_data().find_certificate(&token.signer_info().sid).unwrap().unwrap();
    let mut carried_der = vec![0u8; 2048];
    let len = carried.encode_out(&mut carried_der).unwrap();
    assert_eq!(&carried_der[..len], tsa_der);
    let provider = AnyKeyVerifierProvider::from_certificate(&carried).unwrap();
    token.verify(&tsa_der, &provider).unwrap();
    token.verify_as::<SHA512, _>(&tsa_der, &provider).unwrap();
    assert_eq!(token.verify(&ca_der, &provider), Err(TSPError::ExtendedKeyUsage));
}

#[test]
fn an_openssl_response_is_held_to_its_own_query() {
    let reply = hex(common::RESPONSE_1);
    let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
    // Another digest.
    let other = hex(common::QUERY_3);
    assert_eq!(
        response.validate(&TimeStampReq::from_der(&other).unwrap()).err(),
        Some(TSPError::MessageImprintMismatch)
    );
    // The same digest, with another nonce and with a policy the TSA did not use.
    let digest = SHA256::hash(DATA);
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest));
    response.validate(&request).unwrap();
    let nonce = Int::new(&[0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]).unwrap();
    assert_eq!(
        response.validate(&request.clone().with_nonce(nonce)).err(),
        Some(TSPError::NonceMismatch)
    );
    assert_eq!(
        response.validate(&request.clone().with_policy(oid!("1.2.3.4"))).err(),
        Some(TSPError::PolicyMismatch)
    );
    response.validate(&request.with_policy(POLICY)).unwrap();
}

/// A scratch directory holding the fixtures' CA and TSA as OpenSSL reads them, removed on
/// drop; `None`, with a note, when there is no `openssl` to run.
struct OpenSsl {
    dir: PathBuf,
}

impl OpenSsl {
    fn new(test: &str) -> Option<Self> {
        let found = Command::new("openssl").arg("version").output();
        if !found.is_ok_and(|output| output.status.success()) {
            eprintln!("warning: no openssl program; skipping {test}");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("bc-pkix-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let openssl = OpenSsl { dir };
        openssl.write("ca.pem", common::CA_CERTIFICATE.as_bytes());
        openssl.write("tsa.pem", common::TSA_EC_CERTIFICATE.as_bytes());
        Some(openssl)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    /// Runs `openssl ts` with these arguments in the directory; its output if it succeeded.
    fn ts(&self, arguments: &[&str]) -> Result<String, String> {
        let output =
            Command::new("openssl").arg("ts").args(arguments).current_dir(&self.dir).output();
        let output = output.unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() { Ok(text) } else { Err(text) }
    }

    /// `openssl ts -verify` of `response` against `query`, the TSA's certificate given as
    /// untrusted when the token does not carry it.
    fn verify(&self, query: &Path, response: &[u8], carried: bool) -> Result<String, String> {
        self.write("response.tsr", response);
        let query = query.to_str().unwrap();
        let mut arguments =
            vec!["-verify", "-queryfile", query, "-in", "response.tsr", "-CAfile", "ca.pem"];
        if !carried {
            arguments.extend(["-untrusted", "tsa.pem"]);
        }
        self.ts(&arguments)
    }
}

impl Drop for OpenSsl {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The response the fixtures' TSA gives here to `query`, its certificate identified under
/// `H`.
fn answer<H>(tsa: &Tsa, query: &[u8], serial: u8) -> Vec<u8>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    let request = TimeStampReq::from_der(query).unwrap();
    let serial = [serial];
    let time = GeneralizedTime::new(2026, 12, 11, 9, 30, 0, 500_000_000).unwrap();
    let info = TSTInfo::for_request(&request, POLICY, Int::new(&serial).unwrap(), time)
        .unwrap()
        .with_accuracy(Accuracy { seconds: Some(1), millis: None, micros: Some(250) });
    granted(&token::<H>(tsa, &info, request.cert_req))
}

#[test]
fn openssl_verifies_the_responses_made_here() {
    let Some(openssl) = OpenSsl::new("tsp-verify") else { return };
    let tsa = openssl_tsa();

    // The embedded queries: SHA-256 with a nonce and certReq, SHA-384 without either.
    let with_cert = openssl.write("q1.tsq", &hex(common::QUERY_1));
    let without_cert = openssl.write("q2.tsq", &hex(common::QUERY_2));
    for (query, carried) in [(&with_cert, true), (&without_cert, false)] {
        let query_der = std::fs::read(query).unwrap();
        let responses = [
            answer::<SHA256>(&tsa, &query_der, 1),
            answer::<SHA384>(&tsa, &query_der, 2),
            answer::<SHA512>(&tsa, &query_der, 3),
            answer::<SHA1>(&tsa, &query_der, 4),
        ];
        for (i, response) in responses.iter().enumerate() {
            let verified = openssl.verify(query, response, carried);
            assert!(verified.is_ok_and(|text| text.contains("Verification: OK")), "response {i}");
        }
        // OpenSSL is looking: a response to the other query, and one with a bit of the
        // signature changed, are refused.
        let other = if carried { hex(common::QUERY_2) } else { hex(common::QUERY_1) };
        let wrong = answer::<SHA256>(&tsa, &other, 5);
        assert!(openssl.verify(query, &wrong, carried).is_err());
        let mut changed = responses[0].clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(openssl.verify(query, &changed, carried).is_err());
    }

    // What OpenSSL reads in a response made here.
    openssl.write("response.tsr", &answer::<SHA256>(&tsa, &hex(common::QUERY_1), 0x2A));
    let text = openssl.ts(&["-reply", "-in", "response.tsr", "-text"]).unwrap();
    for line in [
        "Status: Granted.",
        "Policy OID: 1.3.6.1.4.1.22554.5.1",
        "Hash Algorithm: sha256",
        "Serial number: 0x2A",
        "Time stamp: Dec 11 09:30:00.5 2026 GMT",
        "Accuracy: 0x01 seconds, unspecified millis, 0xFA micros",
        "Ordering: no",
    ] {
        assert!(text.contains(line), "{line:?} not in:\n{text}");
    }
}

#[test]
fn openssl_answers_a_request_made_here() {
    let Some(openssl) = OpenSsl::new("tsp-reply") else { return };
    let tsa = openssl_tsa();
    // The TSA's key as SEC 1's ECPrivateKey: version 1, the scalar, [0] prime256v1.
    let scalar = hex(common::TSA_EC_PRIVATE_KEY);
    let curve = tlv(0xA0, &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]));
    let key = seq(&[&tlv(0x02, &[1]), &tlv(0x04, &scalar), &curve]);
    let mut key_pem = vec![0u8; pem::encoded_len("EC PRIVATE KEY", key.len())];
    let len = pem::encode_out("EC PRIVATE KEY", &key, &mut key_pem).unwrap();
    openssl.write("tsa.key", &key_pem[..len]);
    openssl.write("serial", b"2B\n");
    let config = |ess: &str| {
        format!(
            "[ tsa ]\ndefault_tsa = tsa_config\n[ tsa_config ]\ndir = .\nserial = ./serial\n\
             crypto_device = builtin\nsigner_cert = ./tsa.pem\ncerts = ./ca.pem\n\
             signer_key = ./tsa.key\nsigner_digest = sha256\n\
             default_policy = 1.3.6.1.4.1.22554.5.1\ndigests = sha256, sha384, sha512\n\
             ess_cert_id_alg = {ess}\n"
        )
    };

    let digest = SHA512::hash(DATA);
    let nonce = [0x52, 0x11, 0x09, 0x83, 0x74, 0x65, 0x56, 0x47];
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA512, &digest))
        .with_policy(POLICY)
        .with_nonce(Int::new(&nonce).unwrap())
        .with_cert_req(true);
    let mut encoded = [0u8; 160];
    let len = request.encode_out(&mut encoded).unwrap();
    openssl.write("request.tsq", &encoded[..len]);
    let text = openssl.ts(&["-query", "-in", "request.tsq", "-text"]).unwrap();
    for line in ["Version: 1", "Hash Algorithm: sha512", "Nonce: 0x5211098374655647"] {
        assert!(text.contains(line), "{line:?} not in:\n{text}");
    }
    assert!(text.contains("Certificate required: yes"));

    let provider = KeyVerifierProvider::new(&tsa.pk);
    for ess in ["sha1", "sha256", "sha384", "sha512"] {
        openssl.write("tsa.cnf", config(ess).as_bytes());
        let arguments =
            ["-reply", "-config", "tsa.cnf", "-queryfile", "request.tsq", "-out", "reply.tsr"];
        openssl.ts(&arguments).unwrap();
        let reply = std::fs::read(openssl.path("reply.tsr")).unwrap();
        let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
        let token = response.validate(&request).unwrap();
        token.tst_info().check_imprint(&ID_SHA512, &digest).unwrap();
        token.verify(&tsa.certificate, &provider).unwrap();
        assert_eq!(token.signing_certificate().unwrap().is_some(), ess == "sha1", "{ess}");
        assert_eq!(token.signing_certificate_v2().unwrap().is_some(), ess != "sha1", "{ess}");
    }

    // A request for a policy that TSA does not have is rejected, and read as such.
    let refused =
        TimeStampReq::new(MessageImprint::new(ID_SHA512, &digest)).with_policy(oid!("1.2.3.4"));
    let len = refused.encode_out(&mut encoded).unwrap();
    openssl.write("refused.tsq", &encoded[..len]);
    let arguments =
        ["-reply", "-config", "tsa.cnf", "-queryfile", "refused.tsq", "-out", "refused.tsr"];
    let _ = openssl.ts(&arguments);
    let reply = std::fs::read(openssl.path("refused.tsr")).unwrap();
    let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
    assert_eq!(response.validate(&refused).err(), Some(TSPError::NotGranted(PKIStatus::rejection)));
}
