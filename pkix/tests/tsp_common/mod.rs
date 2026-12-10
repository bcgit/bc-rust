//! What the time-stamp tests share: a TSA made here (an ECDSA P-256 key and a self-signed
//! certificate with a chosen extended key usage), a DER assembler and an attribute-by-
//! attribute token maker for the tokens no TSA would issue, and the OpenSSL fixtures.
//!
//! The fixtures were made with OpenSSL 3.0.13: `openssl ts -query` over the 39 octets of
//! [`DATA`], answered by `openssl ts -reply` under a CA and two TSA certificates made for
//! the purpose, each response then accepted by `openssl ts -verify`.
#![allow(dead_code)]

use bouncycastle_core::signature_key::OneShotSigningKey;
use bouncycastle_core::traits::{
    AlgorithmOID, HashAlgParams, HashOneShot, KeyPairGenerator, PublicKey,
};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey, der as ecdsa_der};
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, Oid, Utf8String, oid};
use bouncycastle_pkix::cms::oid as cms_oid;
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::pem;
use bouncycastle_pkix::tsp::oid as tsp_oid;
use bouncycastle_pkix::tsp::{
    PKIStatusInfo, TSTInfo, TimeStampReq, TimeStampTokenBuilder, time_stamp_resp_out,
};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, CertificateBuilder, ExtendedKeyUsage, Extension,
    Extensions, Name, Time, Validity, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

/// The TSA's key type in these tests.
pub type TsaPublicKey = ECDSAPublicKey<P256, SHA256>;
/// Its private half.
pub type TsaPrivateKey = ECDSAPrivateKey<P256, SHA256>;

/// A TSA: its certificate's DER and its key pair.
pub struct Tsa {
    pub certificate: Vec<u8>,
    pub pk: TsaPublicKey,
    pub sk: TsaPrivateKey,
}

/// A TSA whose self-signed certificate has the extended key usage RFC 3161 Section 2.3
/// asks for: critical, timeStamping alone.
pub fn tsa() -> Tsa {
    tsa_with_usage(Some((true, &[x509_oid::ID_KP_TIME_STAMPING])))
}

/// A TSA whose certificate has the given extended key usage, as (critical, purposes), or
/// no extensions at all.
pub fn tsa_with_usage(usage: Option<(bool, &[Oid<'static>])>) -> Tsa {
    let mut scratch = [0u8; 64];
    match usage {
        Some((critical, purposes)) => {
            tsa_with_extensions(&[ExtendedKeyUsage::from_slice(purposes)
                .to_extension(critical, &mut scratch)
                .unwrap()])
        }
        None => tsa_with_extensions(&[]),
    }
}

/// A TSA whose self-signed certificate has the given extensions, or none.
pub fn tsa_with_extensions(extensions: &[Extension<'_>]) -> Tsa {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = TsaPrivateKey::generate(&mut rng).unwrap();
    let point = pk.encode();
    let cn = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_COMMON_NAME,
        value: AttributeValue::Utf8String(Utf8String::new("TSP test TSA")),
    }];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let builder = CertificateBuilder::new(
        Int::new(&[0x51, 0x07]).unwrap(),
        name.clone(),
        Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2046, 1, 1, 0, 0, 0).unwrap(),
        },
        name,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    );
    let mut ext_scratch = [0u8; 128];
    let mut certificate = vec![0u8; 1024];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let builder = if extensions.is_empty() {
        builder
    } else {
        builder.with_extensions(Extensions::from_slice(extensions, &mut ext_scratch).unwrap())
    };
    let len = builder.sign_out(signer, &mut certificate).unwrap();
    certificate.truncate(len);
    Tsa { certificate, pk, sk }
}

/// The bytes of a PEM block.
pub fn pem_der(text: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    let mut der = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut der).unwrap();
    der.truncate(len);
    der
}

/// `hex` with white space, as bytes.
pub fn hex(text: &str) -> Vec<u8> {
    bouncycastle_core::hex::decode(text.split_whitespace().collect::<String>()).expect("hex")
}

/// One DER TLV with a definite length, for contents under 65 536 bytes.
pub fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(contents);
    out
}

/// A SEQUENCE of the given parts.
pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// An OBJECT IDENTIFIER TLV.
pub fn oid(id: &Oid<'_>) -> Vec<u8> {
    tlv(0x06, id.as_bytes())
}

/// An `Attribute` with one value.
pub fn attribute(id: &Oid<'_>, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(id), &tlv(0x31, value)])
}

/// The signing-certificate-v2 attribute naming `certificate` by SHA-256, its hash algorithm
/// defaulted.
pub fn signing_certificate_v2(certificate: &[u8]) -> Vec<u8> {
    let hash = tlv(0x04, &SHA256::hash(certificate));
    attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE_V2, &seq(&[&seq(&[&seq(&[&hash])])]))
}

/// What [`handmade_token`] varies.
pub struct Handmade<'a> {
    /// The encapsulated content type.
    pub e_content_type: Oid<'a>,
    /// The encapsulated content, if any.
    pub content: Option<&'a [u8]>,
    /// The signed attributes besides content-type and message-digest, each an `Attribute`
    /// TLV; `None` for a signer with no signed attributes at all.
    pub attributes: Option<Vec<Vec<u8>>>,
    /// How many times the signer appears.
    pub signers: usize,
}

/// A signed-data `ContentInfo` signed by `tsa`, its one `SignerInfo` naming the TSA's
/// certificate by issuer and serial number, put together a TLV at a time.
pub fn handmade_token(tsa: &Tsa, parts: &Handmade<'_>) -> Vec<u8> {
    let content = parts.content.unwrap_or(&[]);
    let sign = |message: &[u8]| {
        let mut raw = [0u8; 64];
        tsa.sk.sign_out(message, (), &mut DefaultRNG::default(), &mut raw).unwrap();
        let mut out = vec![0u8; ecdsa_der::max_len(32)];
        let len = ecdsa_der::encode(&raw, &mut out).unwrap();
        out.truncate(len);
        out
    };
    let cn = seq(&[&oid(&x509_oid::ID_AT_COMMON_NAME), &tlv(0x0C, b"TSP test TSA")]);
    let sid = seq(&[&seq(&[&tlv(0x31, &cn)]), &tlv(0x02, &[0x51, 0x07])]);
    let digest_algorithm = seq(&[&tlv(0x06, &SHA256::OID_DER[2..])]);
    let mut signer = vec![tlv(0x02, &[1]), sid, digest_algorithm.clone()];
    let signature = match &parts.attributes {
        Some(extra) => {
            let mut attributes = vec![
                attribute(&cms_oid::ID_CONTENT_TYPE, &oid(&parts.e_content_type)),
                attribute(&cms_oid::ID_MESSAGE_DIGEST, &tlv(0x04, &SHA256::hash(content))),
            ];
            attributes.extend(extra.iter().cloned());
            attributes.sort();
            let contents = attributes.concat();
            signer.push(tlv(0xA0, &contents));
            sign(&tlv(0x31, &contents))
        }
        None => sign(content),
    };
    signer.push(seq(&[&oid(&x509_oid::ECDSA_WITH_SHA256)]));
    signer.push(tlv(0x04, &signature));
    let signer = tlv(0x30, &signer.concat());

    let mut encap = oid(&parts.e_content_type);
    if let Some(content) = parts.content {
        encap.extend(tlv(0xA0, &tlv(0x04, content)));
    }
    let signed_data = seq(&[
        &tlv(0x02, &[3]),
        &tlv(0x31, &digest_algorithm),
        &tlv(0x30, &encap),
        &tlv(0x31, &signer.repeat(parts.signers)),
    ]);
    seq(&[&oid(&cms_oid::ID_SIGNED_DATA), &tlv(0xA0, &signed_data)])
}

/// The policy the TSAs here issue under.
pub const POLICY: Oid<'static> = oid!("1.3.6.1.4.1.22554.5.1");

/// The time the TSA made here gives.
pub fn gen_time() -> GeneralizedTime {
    GeneralizedTime::new(2026, 12, 11, 9, 30, 0, 0).unwrap()
}

/// The TSA's `TSTInfo` for `request`, serial number 0x2A.
pub fn tst_info<'a>(request: &TimeStampReq<'a>) -> TSTInfo<'a> {
    TSTInfo::for_request(request, POLICY, Int::new(&[0x2A]).unwrap(), gen_time()).unwrap()
}

/// The token `tsa` signs over `info`, its certificate identified under `H` and carried
/// when `include_certificate` is set.
pub fn token<H>(tsa: &Tsa, info: &TSTInfo<'_>, include_certificate: bool) -> Vec<u8>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    let mut rng = DefaultRNG::default();
    let signer = KeySigner::new(&tsa.sk, &mut rng).unwrap();
    let mut out = vec![0u8; 4096];
    let len = TimeStampTokenBuilder::new(&tsa.certificate, info.clone())
        .with_certificate_hash::<H>()
        .with_certificate(include_certificate)
        .sign_out(signer, &mut out)
        .unwrap();
    out.truncate(len);
    out
}

/// A `granted` response carrying `token`.
pub fn granted(token: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; token.len() + 16];
    let len = time_stamp_resp_out(&PKIStatusInfo::granted(), Some(token), &mut out).unwrap();
    out.truncate(len);
    out
}

/// What the fixtures time-stamp.
pub const DATA: &[u8] = b"time-stamped by bouncycastle-pkix tests";

/// The fixtures' CA, ECDSA P-256, self-signed.
pub const CA_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIBcTCCARagAwIBAgIUK/XMkCff4hAQ2ch3+RKttREhTgcwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLVFNQIHRlc3QgQ0EwHhcNMjYxMjEwMTYxNDI1WhcNNDYxMjA1
MTYxNDI1WjAWMRQwEgYDVQQDDAtUU1AgdGVzdCBDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABDDG5yil4nCeiB4AI1+7QXtnj/QeukDhvqht6pmcBcq69pVXJD1N
1L03ufrepZpxS44rsEaC0z+ojMNW8eTgUlejQjBAMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSp6u76XeyurAxdZJNB2GQ/kmTIMDAK
BggqhkjOPQQDAgNJADBGAiEAsnIooZ9WLtMsa+iOV56nTdei2CjrtaM0o5FsqpO4
+HsCIQCWTF6OVMNKQ3CKDUuOlNX2GXqtQhWV22tAOl3zMzVTfQ==
-----END CERTIFICATE-----
";

/// The CA's ECDSA P-256 TSA certificate, serial 0x1001, extended key usage critical and
/// timeStamping alone.
pub const TSA_EC_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnTCCAUOgAwIBAgICEAEwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLVFNQIHRl
c3QgQ0EwHhcNMjYxMjEwMTYxNDI1WhcNNDYxMjA1MTYxNDI1WjAfMR0wGwYDVQQD
DBRUU1AgdGVzdCBUU0EgKFAtMjU2KTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BD2GnjAAHZqq3lnh6Wd8Wo8iuC3B7is4M3wsHrX581bwhhsMyFEg/5hYcj69+I/P
tDP1GrpcB63lpQS+bZOpc9ejeDB2MAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQD
AgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMB0GA1UdDgQWBBRTlnZUU0OlR+I2
SVsbiUGRP6A0LDAfBgNVHSMEGDAWgBSp6u76XeyurAxdZJNB2GQ/kmTIMDAKBggq
hkjOPQQDAgNIADBFAiBruwYIE4ue56+k1FIYohU65GKuPEDBN267IC3cVkk78gIh
ANmQ9QEmLUMAoKFJiou/Nxu24QPAiNm0M9IBhul347DM
-----END CERTIFICATE-----
";

/// The CA's RSA-2048 TSA certificate, serial 0x1002, with the same extensions.
pub const TSA_RSA_CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIICZjCCAgygAwIBAgICEAIwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLVFNQIHRl
c3QgQ0EwHhcNMjYxMjEwMTYxNDI1WhcNNDYxMjA1MTYxNDI1WjAdMRswGQYDVQQD
DBJUU1AgdGVzdCBUU0EgKFJTQSkwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC2v56QwQ/jUdTYQFDGaZp3N4P1k9S9FJMgknN9RLK14JDJ2GJjA2+j7hVM
jvE7RnqfkKLPcMLLhJa1OXelbZthe7P+fpm7dw3e2c6fitOGVAwpLnItu6Wglfam
pVGugO0JwwvoHUJzFGcZr1rOZZhG2ITcnxbzvbgVT48koKTIzhvc3l3udn1SuK9D
dKGLF7CDeq5d3GmEkwEVyDQtoc8P35ZUORAP5WQNte6bg/XiX2zJTpvMuWn09LnH
pqU2OsfhkxM++Kf8xUV680KYBa08djGcXkIUJe1Mf+xcItjvQSibYX7Mj9qJ+KR/
9TV0+bxpfolp3b34ZcNirktSuhLTAgMBAAGjeDB2MAwGA1UdEwEB/wQCMAAwDgYD
VR0PAQH/BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMB0GA1UdDgQWBBSa
JYGg8oc002kvIe3+uXVKVIEuFTAfBgNVHSMEGDAWgBSp6u76XeyurAxdZJNB2GQ/
kmTIMDAKBggqhkjOPQQDAgNIADBFAiBpfCbPh0/ZF4JwbNXiGrqNzCqxK0eCMF9J
UVIqzQi+sAIhANM1oOg4pZLIj8/N5YxNRDxb9J4ZLIw4o/vWamRs/kAW
-----END CERTIFICATE-----
";

/// The private scalar of [`TSA_EC_CERTIFICATE`]'s key.
pub const TSA_EC_PRIVATE_KEY: &str =
    "b9780314afe6df356e686cc3b629d8f042a51b39d549a41897b6efd53db5aecd";

/// `openssl ts -query -data data.txt -sha256 -cert`: a nonce, the certificate requested.
pub const QUERY_1: &str = "\
    30440201013031300d06096086480165030402010500042016934d23c43cdf16d8be4af42643359bef5a6386 \
    fbb5f6a8353262315644ccb5020900a96f675fbc1e691d0101ff";

/// The reply to [`QUERY_1`] by the P-256 TSA with `ess_cert_id_alg = sha1` (the
/// signing-certificate attribute), accuracy, ordering, the TSA's name and its certificate.
pub const RESPONSE_1: &str = "\
    3082052030030201003082051706092a864886f70d010702a082050830820504020103310f300d0609608648 \
    01650304020105003081ab060b2a864886f70d0109100104a0819b048198308195020101060a2b0601040181 \
    b01a05013031300d06096086480165030402010500042016934d23c43cdf16d8be4af42643359bef5a6386fb \
    b5f6a8353262315644ccb5020102180f32303236313231303136313432355a300a020101800201f481016401 \
    01ff020900a96f675fbc1e691da023a421301f311d301b06035504030c145453502074657374205453412028 \
    502d32353629a08203163082019d30820143a00302010202021001300a06082a8648ce3d0403023016311430 \
    1206035504030c0b5453502074657374204341301e170d3236313231303136313432355a170d343631323035 \
    3136313432355a301f311d301b06035504030c145453502074657374205453412028502d3235362930593013 \
    06072a8648ce3d020106082a8648ce3d030107034200043d869e30001d9aaade59e1e9677c5a8f22b82dc1ee \
    2b38337c2c1eb5f9f356f0861b0cc85120ff9858723ebdf88fcfb433f51aba5c07ade5a504be6d93a973d7a3 \
    783076300c0603551d130101ff04023000300e0603551d0f0101ff04040302078030160603551d250101ff04 \
    0c300a06082b06010505070308301d0603551d0e04160414539676545343a547e236495b1b8941913fa0342c \
    301f0603551d23041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d0403 \
    02034800304502206bbb0608138b9ee7afa4d45218a2153ae462ae3c40c1376ebb202ddc56493bf2022100d9 \
    90f501262d4300a0a1498a8bbf371bb6e103c088d9b433d20186e977e3b0cc3082017130820116a003020102 \
    02142bf5cc9027dfe21010d9c877f912adb511214e07300a06082a8648ce3d04030230163114301206035504 \
    030c0b5453502074657374204341301e170d3236313231303136313432355a170d3436313230353136313432 \
    355a30163114301206035504030c0b54535020746573742043413059301306072a8648ce3d020106082a8648 \
    ce3d0301070342000430c6e728a5e2709e881e00235fbb417b678ff41eba40e1bea86dea999c05cabaf69557 \
    243d4dd4bd37b9fadea59a714b8e2bb04682d33fa88cc356f1e4e05257a3423040300f0603551d130101ff04 \
    0530030101ff300e0603551d0f0101ff040403020106301d0603551d0e04160414a9eaeefa5decaeac0c5d64 \
    9341d8643f9264c830300a06082a8648ce3d0403020349003046022100b27228a19f562ed32c6be88e579ea7 \
    4dd7a2d828ebb5a334a3916caa93b8f87b022100964c5e8e54c34a43708a0d4b8e94d5f6197aad421595db6b \
    403a5df33335537d3182012430820120020101301c30163114301206035504030c0b54535020746573742043 \
    4102021001300d06096086480165030402010500a08198301a06092a864886f70d010903310d060b2a864886 \
    f70d0109100104301c06092a864886f70d010905310f170d3236313231303136313432355a302b060b2a8648 \
    86f70d010910020c311c301a301830160414d9bcf2f682cf58e1cf0486857e5acd1c8bf7a79d302f06092a86 \
    4886f70d01090431220420de89a74a712037803ac91f5069b9b64a4441842983785bfdd2225e315977c82b30 \
    0a06082a8648ce3d04030204473045022100f9de631484f695db4cf935d3c948f72a765aba7e8285b3829c16 \
    5b4be65adafe02201855bd2310190beabd6d41ad09ca7122116f1fc9752be924f79e782191316006";

/// `openssl ts -query -data data.txt -sha384 -no_nonce -tspolicy 1.3.6.1.4.1.22554.5.1`.
pub const QUERY_2: &str = "\
    30520201013041300d060960864801650304020205000430dbb9ef954755555bbd1850081ff7e91100ab345b \
    9e31e3df69cd08b7d19994df47f0f6a2e19c310388e1606f49d98c52060a2b0601040181b01a0501";

/// The reply to [`QUERY_2`] by the P-256 TSA with `ess_cert_id_alg = sha256`
/// (signing-certificate-v2, the hash algorithm defaulted), no certificate.
pub const RESPONSE_2: &str = "\
    308201df3003020100308201d606092a864886f70d010702a08201c7308201c3020103310f300d0609608648 \
    01650304020105003079060b2a864886f70d0109100104a06a04683066020101060a2b0601040181b01a0501 \
    3041300d060960864801650304020205000430dbb9ef954755555bbd1850081ff7e91100ab345b9e31e3df69 \
    cd08b7d19994df47f0f6a2e19c310388e1606f49d98c5202010b180f32303236313231303136313432355a31 \
    8201303082012c020101301c30163114301206035504030c0b545350207465737420434102021001300d0609 \
    6086480165030402010500a081a4301a06092a864886f70d010903310d060b2a864886f70d0109100104301c \
    06092a864886f70d010905310f170d3236313231303136313432355a302f06092a864886f70d010904312204 \
    207a9b5dddede0d14a376e780bae37ce518e9160462bcbc6cb6777dafb5fd3cd583037060b2a864886f70d01 \
    0910022f31283026302430220420b69e93dd874a123ea877cc2bc7e0dfd70575bdc3aa2a228261877d1e1eef \
    b0d1300a06082a8648ce3d04030204473045022100867c7e40587fb4b1aa83fc847f76ea38dcc337d7561e1f \
    3d03a4cb6e15ef99070220342bebe4f5e1befb36df4317c83caf5bb6bc6488f5a88e812a2bbbfb2daab490";

/// `openssl ts -query -data data.txt -sha512 -cert`.
pub const QUERY_3: &str = "\
    30640201013051300d06096086480165030402030500044068758e3545843e1228838726ed14fa5f8e1adf18 \
    f85c2ee78dbb2012a6681341f3141c6b4acf1e36c865f125a6ef6f21364794a8d3ce98c3e7c63f58440160fd \
    020900eb917b2cf93b06070101ff";

/// The reply to [`QUERY_3`] by the RSA TSA with `ess_cert_id_alg = sha512` and
/// `ess_cert_id_chain = yes` (two identifiers, the CA's with its issuer and serial number),
/// millisecond time, and both certificates.
pub const RESPONSE_3: &str = "\
    3082075b30030201003082075206092a864886f70d010702a08207433082073f020103310f300d0609608648 \
    016503040201050030819b060b2a864886f70d0109100104a0818b048188308185020101060a2b0601040181 \
    b01a05013051300d06096086480165030402030500044068758e3545843e1228838726ed14fa5f8e1adf18f8 \
    5c2ee78dbb2012a6681341f3141c6b4acf1e36c865f125a6ef6f21364794a8d3ce98c3e7c63f58440160fd02 \
    010c181332303236313231303136313432352e3933335a020900eb917b2cf93b0607a08203df308202663082 \
    020ca00302010202021002300a06082a8648ce3d04030230163114301206035504030c0b5453502074657374 \
    204341301e170d3236313231303136313432355a170d3436313230353136313432355a301d311b3019060355 \
    04030c1254535020746573742054534120285253412930820122300d06092a864886f70d0101010500038201 \
    0f003082010a0282010100b6bf9e90c10fe351d4d84050c6699a773783f593d4bd14932092737d44b2b5e090 \
    c9d86263036fa3ee154c8ef13b467a9f90a2cf70c2cb8496b53977a56d9b617bb3fe7e99bb770dded9ce9f8a \
    d386540c292e722dbba5a095f6a6a551ae80ed09c30be81d4273146719af5ace659846d884dc9f16f3bdb815 \
    4f8f24a0a4c8ce1bdcde5dee767d52b8af4374a18b17b0837aae5ddc6984930115c8342da1cf0fdf96543910 \
    0fe5640db5ee9b83f5e25f6cc94e9bccb969f4f4b9c7a6a5363ac7e193133ef8a7fcc5457af3429805ad3c76 \
    319c5e421425ed4c7fec5c22d8ef41289b617ecc8fda89f8a47ff53574f9bc697e8969ddbdf865c362ae4b52 \
    ba12d30203010001a3783076300c0603551d130101ff04023000300e0603551d0f0101ff0404030207803016 \
    0603551d250101ff040c300a06082b06010505070308301d0603551d0e041604149a2581a0f28734d3692f21 \
    edfeb9754a54812e15301f0603551d23041830168014a9eaeefa5decaeac0c5d649341d8643f9264c830300a \
    06082a8648ce3d04030203480030450220697c26cf874fd91782706cd5e21aba8dcc2ab12b4782305f495152 \
    2acd08beb0022100d335a0e838a592c88fcfcde58c4d443c5bf49e192c8c38a3fbd66a646cfe401630820171 \
    30820116a00302010202142bf5cc9027dfe21010d9c877f912adb511214e07300a06082a8648ce3d04030230 \
    163114301206035504030c0b5453502074657374204341301e170d3236313231303136313432355a170d3436 \
    313230353136313432355a30163114301206035504030c0b54535020746573742043413059301306072a8648 \
    ce3d020106082a8648ce3d0301070342000430c6e728a5e2709e881e00235fbb417b678ff41eba40e1bea86d \
    ea999c05cabaf69557243d4dd4bd37b9fadea59a714b8e2bb04682d33fa88cc356f1e4e05257a3423040300f \
    0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e04160414a9ea \
    eefa5decaeac0c5d649341d8643f9264c830300a06082a8648ce3d0403020349003046022100b27228a19f56 \
    2ed32c6be88e579ea74dd7a2d828ebb5a334a3916caa93b8f87b022100964c5e8e54c34a43708a0d4b8e94d5 \
    f6197aad421595db6b403a5df33335537d318202a6308202a2020101301c30163114301206035504030c0b54 \
    5350207465737420434102021002300d06096086480165030402010500a082015b301a06092a864886f70d01 \
    0903310d060b2a864886f70d0109100104301c06092a864886f70d010905310f170d32363132313031363134 \
    32355a302f06092a864886f70d010904312204204e3b010fc78dbeda8ce49e12496f199d004a19a3f0fc6c80 \
    900f53b5b8d129ef3081ed060b2a864886f70d010910022f3181dd3081da3081d7304f300b06096086480165 \
    0304020304400f8db25b6ee00299f59bcaa75417939c67149ec8d2b6df98457b62d0a27b62f064593d12fc69 \
    a353f16de0d4c892837a8ced6e030cf54d60987665b125e70fa1308183300b06096086480165030402030440 \
    a78e0bcc6f8d3f5d068e151ba5a6fc159967eb9ac100f206b1ce1b38b281856c587e41b7d0d22f6599c0d4fa \
    ae7726f2c8c5ab3f2ca8b7617f6dbe5a2db42e2a3032301aa41830163114301206035504030c0b5453502074 \
    65737420434102142bf5cc9027dfe21010d9c877f912adb511214e07300d06092a864886f70d010101050004 \
    8201008d15f99111ca78db4948b2dc86c702d085a8c8935be7cde8df33b832e23d076d0e3d243069aa236ecf \
    c9ac309322ad38555f6f2c02d2368aa0e4900b7899447617f1ce98f59bacdfab0eeb7ab0d9861d51c1d9629a \
    a16157f622c191efe1f0db95f1dce090498bccbd28b69b457d82ae551907f0b4cec31a2db26e866dadb0affa \
    975d95977b85697e67e25455b829b5bcce2f0080c6a415dd2fa767bfd71261cb2e778acb809a7e3b3e853a0c \
    16aaa6de4258925cb75311c5ee654500a03bb35fa4dcc1b6acd4e99d438d141d2af39e5f31614f458e38eeaf \
    777b5ff45561ccede5f734317da2b44e939f4185e9ec26bfbc8f95515db4f33d652cf59695f7fd";

/// `openssl ts -query -data data.txt -sha256 -tspolicy 1.2.3.4`.
pub const QUERY_4: &str = "\
    30460201013031300d06096086480165030402010500042016934d23c43cdf16d8be4af42643359bef5a6386 \
    fbb5f6a8353262315644ccb506032a0304020900d5af8c485849438e";

/// The reply to [`QUERY_4`]: a rejection, `unacceptedPolicy`, with text.
pub const RESPONSE_4: &str = "\
    3030302e02010230240c2252657175657374656420706f6c696379206973206e6f7420737570706f72746564 \
    2e0303000001";
