//! Interoperation with bc-java's `org.bouncycastle.tsp`, both ways.
//!
//! Responses bc-java 1.88-SNAPSHOT made to `QUERY_1` as the fixtures' P-256 TSA are embedded
//! and read here; with `BC_JAVA_CLASSPATH` set to its jars, responses made here are
//! validated by it (`tests/bc_java/TspInterop.java`).
#![cfg(feature = "ecdsa")]

#[path = "tsp_common/mod.rs"]
mod common;

use std::process::Command;

use bouncycastle_core::traits::{HashOneShot, PrivateKey};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_pkix::asn1::{GeneralizedTime, Int};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA512};
use bouncycastle_pkix::tsp::{Accuracy, PKIStatus, TSPError, TSTInfo, TimeStampReq, TimeStampResp};
use bouncycastle_pkix::x509::Certificate;
use common::{DATA, POLICY, Tsa, TsaPrivateKey, TsaPublicKey, granted, hex, pem_der, token};

fn fixture_tsa() -> Tsa {
    let certificate = pem_der(common::TSA_EC_CERTIFICATE);
    let pk: TsaPublicKey = Certificate::from_der(&certificate).unwrap().public_key().unwrap();
    let sk = TsaPrivateKey::from_bytes(&hex(common::TSA_EC_PRIVATE_KEY)).unwrap();
    Tsa { certificate, pk, sk }
}

/// `TspInterop.java make .. SHA-1`: the RFC 2634 attribute.
const BC_JAVA_SHA1: &str = "\
308203ac301502010030100c0e4f7065726174696f6e204f6b61793082039106092a864886f70d010702a08203\
823082037e020103310d300b06096086480165030402013074060b2a864886f70d0109100104a0650463306102\
0101060a2b0601040181b01a05013031300d06096086480165030402010500042016934d23c43cdf16d8be4af4\
2643359bef5a6386fbb5f6a8353262315644ccb502013c180f32303236313231313039333030305a020900a96f\
675fbc1e691da08201a13082019d30820143a00302010202021001300a06082a8648ce3d040302301631143012\
06035504030c0b5453502074657374204341301e170d3236313231303136313432355a170d3436313230353136\
313432355a301f311d301b06035504030c145453502074657374205453412028502d323536293059301306072a\
8648ce3d020106082a8648ce3d030107034200043d869e30001d9aaade59e1e9677c5a8f22b82dc1ee2b38337c\
2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcfb433f51aba5c07ade5a504be6d93a973d7a3783076300c\
0603551d130101ff04023000300e0603551d0f0101ff04040302078030160603551d250101ff040c300a06082b\
06010505070308301d0603551d0e04160414539676545343a547e236495b1b8941913fa0342c301f0603551d23\
041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d04030203480030450220\
6bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf2022100d990f501262d4300a0a1\
498a8bbf371bb6e103c088d9b433d20186e977e3b0cc3182014d30820149020101301c30163114301206035504\
030c0b545350207465737420434102021001300b0609608648016503040201a081c2301a06092a864886f70d01\
0903310d060b2a864886f70d0109100104301c06092a864886f70d010905310f170d3236313231313039333030\
305a302806092a864886f70d010934311b3019300b0609608648016503040201a10a06082a8648ce3d04030230\
2b060b2a864886f70d010910020c311c301a301830160414d9bcf2f682cf58e1cf0486857e5acd1c8bf7a79d30\
2f06092a864886f70d0109043122042024763a5463d4bfe40403a451781117b86052ebb18b6868e8493ac23fb9\
cc68db300a06082a8648ce3d04030204483046022100b6b1a1aaec8a5125f6df990bcb143c20b5912ae07b57d8\
a174e0876c31f87421022100c169ca23e179d7a95f8b603f24594eba54aa0e782911ef6da76bdebe43b4c2e7";
/// `TspInterop.java make .. SHA-256`.
const BC_JAVA_SHA256: &str = "\
308203b7301502010030100c0e4f7065726174696f6e204f6b61793082039c06092a864886f70d010702a08203\
8d30820389020103310d300b06096086480165030402013074060b2a864886f70d0109100104a0650463306102\
0101060a2b0601040181b01a05013031300d06096086480165030402010500042016934d23c43cdf16d8be4af4\
2643359bef5a6386fbb5f6a8353262315644ccb502013c180f32303236313231313039333030305a020900a96f\
675fbc1e691da08201a13082019d30820143a00302010202021001300a06082a8648ce3d040302301631143012\
06035504030c0b5453502074657374204341301e170d3236313231303136313432355a170d3436313230353136\
313432355a301f311d301b06035504030c145453502074657374205453412028502d323536293059301306072a\
8648ce3d020106082a8648ce3d030107034200043d869e30001d9aaade59e1e9677c5a8f22b82dc1ee2b38337c\
2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcfb433f51aba5c07ade5a504be6d93a973d7a3783076300c\
0603551d130101ff04023000300e0603551d0f0101ff04040302078030160603551d250101ff040c300a06082b\
06010505070308301d0603551d0e04160414539676545343a547e236495b1b8941913fa0342c301f0603551d23\
041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d04030203480030450220\
6bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf2022100d990f501262d4300a0a1\
498a8bbf371bb6e103c088d9b433d20186e977e3b0cc3182015830820154020101301c30163114301206035504\
030c0b545350207465737420434102021001300b0609608648016503040201a081ce301a06092a864886f70d01\
0903310d060b2a864886f70d0109100104301c06092a864886f70d010905310f170d3236313231313039333030\
305a302806092a864886f70d010934311b3019300b0609608648016503040201a10a06082a8648ce3d04030230\
2f06092a864886f70d0109043122042024763a5463d4bfe40403a451781117b86052ebb18b6868e8493ac23fb9\
cc68db3037060b2a864886f70d010910022f31283026302430220420b69e93dd874a123ea877cc2bc7e0dfd705\
75bdc3aa2a228261877d1e1eefb0d1300a06082a8648ce3d04030204473045022100966d2e20f94deb20816cd4\
d3d4abf82133e65d4c477e69b5051ee2645ed4777f022076242a29e6b98f051f7e22b65e64935be82319093ebc\
469c5f7676200225bf64";
/// `TspInterop.java make .. SHA-512`.
const BC_JAVA_SHA512: &str = "\
308203e4301502010030100c0e4f7065726174696f6e204f6b6179308203c906092a864886f70d010702a08203\
ba308203b6020103310d300b06096086480165030402013074060b2a864886f70d0109100104a0650463306102\
0101060a2b0601040181b01a05013031300d06096086480165030402010500042016934d23c43cdf16d8be4af4\
2643359bef5a6386fbb5f6a8353262315644ccb502013c180f32303236313231313039333030305a020900a96f\
675fbc1e691da08201a13082019d30820143a00302010202021001300a06082a8648ce3d040302301631143012\
06035504030c0b5453502074657374204341301e170d3236313231303136313432355a170d3436313230353136\
313432355a301f311d301b06035504030c145453502074657374205453412028502d323536293059301306072a\
8648ce3d020106082a8648ce3d030107034200043d869e30001d9aaade59e1e9677c5a8f22b82dc1ee2b38337c\
2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcfb433f51aba5c07ade5a504be6d93a973d7a3783076300c\
0603551d130101ff04023000300e0603551d0f0101ff04040302078030160603551d250101ff040c300a06082b\
06010505070308301d0603551d0e04160414539676545343a547e236495b1b8941913fa0342c301f0603551d23\
041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d04030203480030450220\
6bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf2022100d990f501262d4300a0a1\
498a8bbf371bb6e103c088d9b433d20186e977e3b0cc3182018530820181020101301c30163114301206035504\
030c0b545350207465737420434102021001300b0609608648016503040201a081fb301a06092a864886f70d01\
0903310d060b2a864886f70d0109100104301c06092a864886f70d010905310f170d3236313231313039333030\
305a302806092a864886f70d010934311b3019300b0609608648016503040201a10a06082a8648ce3d04030230\
2f06092a864886f70d0109043122042024763a5463d4bfe40403a451781117b86052ebb18b6868e8493ac23fb9\
cc68db3064060b2a864886f70d010910022f315530533051304f300b060960864801650304020304409ad2e9a9\
417291108950b957911d672ce2bca886df7b848018028444a80c7ae03ebb1bc9cbcd2d95797b4d6ab3e052a381\
b8acf461ce470637af050862fd9193300a06082a8648ce3d04030204473045022100ce3d30b1a1180a6b3458ac\
65148b3820556009e35265e989a6885537e0506dd102207b45f5c125ee51a9f1f47dfc5ed27ab9e1743cd3af15\
0e68dafc427eec68ee84";
#[test]
fn bc_java_responses_validate_and_verify() {
    let tsa = fixture_tsa();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    let query = hex(common::QUERY_1);
    let request = TimeStampReq::from_der(&query).unwrap();
    for (i, fixture) in [BC_JAVA_SHA1, BC_JAVA_SHA256, BC_JAVA_SHA512].into_iter().enumerate() {
        let reply = hex(fixture);
        let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
        assert_eq!(response.status.status, PKIStatus::granted, "{i}");
        // bc-java sends a status string.
        let text: Vec<_> =
            response.status.status_string.as_ref().unwrap().iter().map(|t| t.unwrap()).collect();
        assert_eq!(text.len(), 1, "{i}");
        assert_eq!(text[0].as_str(), "Operation Okay", "{i}");
        let token = response.validate(&request).unwrap();
        let info = token.tst_info();
        info.check_imprint(&ID_SHA256, &SHA256::hash(DATA)).unwrap();
        assert_eq!(info.policy, POLICY, "{i}");
        assert_eq!(info.serial_number, Int::new(&[0x3C]).unwrap(), "{i}");
        assert_eq!(info.gen_time, GeneralizedTime::new(2026, 12, 11, 9, 30, 0, 0).unwrap(), "{i}");
        assert_eq!(info.nonce, request.nonce, "{i}");
        token.verify(&tsa.certificate, &provider).unwrap();
        token.verify_by_certificate(&tsa.certificate).unwrap();
        // Another certificate's key does not verify the token.
        assert!(token.verify_by_certificate(&pem_der(common::TSA_RSA_CERTIFICATE)).is_err());
        assert_eq!(
            token.verify(&pem_der(common::TSA_RSA_CERTIFICATE), &provider),
            Err(TSPError::SigningCertificateMismatch),
            "{i}"
        );
    }

    // Which attribute, and how the identifier's algorithm is written.
    let reply = hex(BC_JAVA_SHA1);
    let token = TimeStampResp::from_ber(&reply, &mut []).unwrap().validate(&request).unwrap();
    assert!(token.signing_certificate_v2().unwrap().is_none());
    let signing = token.signing_certificate().unwrap().unwrap();
    let id = signing.certs.iter().next().unwrap().unwrap();
    assert_eq!(id.cert_hash.as_bytes(), SHA1::hash(&tsa.certificate));
    token.verify_as::<SHA1, _>(&tsa.certificate, &provider).unwrap();

    for (fixture, algorithm, hash) in [
        (BC_JAVA_SHA256, ID_SHA256, SHA256::hash(&tsa.certificate).to_vec()),
        (BC_JAVA_SHA512, ID_SHA512, SHA512::hash(&tsa.certificate).to_vec()),
    ] {
        let reply = hex(fixture);
        let token = TimeStampResp::from_ber(&reply, &mut []).unwrap().validate(&request).unwrap();
        assert!(token.signing_certificate().unwrap().is_none());
        let signing = token.signing_certificate_v2().unwrap().unwrap();
        let id = signing.certs.iter().next().unwrap().unwrap();
        assert_eq!(id.hash_algorithm.algorithm, algorithm);
        assert_eq!(id.cert_hash.as_bytes(), hash);
    }
}

/// bc-java validates responses made here, when `BC_JAVA_CLASSPATH` names its jars and
/// `java` (11 or later, which runs a source file) is on the path.
#[test]
fn responses_made_here_validate_with_bc_java() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    let tsa = fixture_tsa();
    let to_hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/TspInterop.java");
    let certificate = to_hex(&tsa.certificate);
    let validate = |query: &str, response: &[u8]| {
        Command::new("java")
            .args(["-cp", &classpath, source, "verify", &certificate, query, &to_hex(response)])
            .output()
            .expect("java")
    };

    for query in [common::QUERY_1, common::QUERY_2] {
        let query_der = hex(query);
        let request = TimeStampReq::from_der(&query_der).unwrap();
        let time = GeneralizedTime::new(2026, 12, 11, 9, 30, 0, 0).unwrap();
        let info = TSTInfo::for_request(&request, POLICY, Int::new(&[0x2A]).unwrap(), time)
            .unwrap()
            .with_accuracy(Accuracy { seconds: Some(1), millis: Some(500), micros: None });
        // bc-java finds the signer's certificate in the token, so it is always carried.
        let responses = [
            granted(&token::<SHA256>(&tsa, &info, true)),
            granted(&token::<SHA384>(&tsa, &info, true)),
            granted(&token::<SHA512>(&tsa, &info, true)),
            granted(&token::<SHA1>(&tsa, &info, true)),
        ];
        for (i, response) in responses.iter().enumerate() {
            let validated = validate(query, response);
            assert!(
                validated.status.success(),
                "{i}: {}",
                String::from_utf8_lossy(&validated.stderr)
            );
            // 2026-12-11T09:30:00Z in milliseconds.
            assert_eq!(String::from_utf8_lossy(&validated.stdout).trim(), "valid: 1796981400000");
        }
        // bc-java is looking: a response to another query, and a changed signature.
        let other = if query == common::QUERY_1 { common::QUERY_2 } else { common::QUERY_1 };
        assert!(!validate(other, &responses[0]).status.success());
        let mut changed = responses[0].clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(!validate(query, &changed).status.success());
    }
}
