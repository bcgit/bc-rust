//! Test data from `bc-test-data`, cloned beside the repository (and reached as
//! `/tmp/bc-test-data` under `cargo mutants`; see CLAUDE.md), and a DER assembler for the
//! hand-made messages.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Once;

const BC_TEST_DATA_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bc-test-data");

static WARNED: Once = Once::new();

/// The text of `bc-test-data/<rel>`, or `None` (after a one-time warning) if bc-test-data is
/// not cloned beside this repository.
pub fn bc_test_data(rel: &str) -> Option<String> {
    let root = PathBuf::from(BC_TEST_DATA_ROOT);
    if !root.is_dir() {
        WARNED.call_once(|| {
            eprintln!("warning: bc-test-data not found at {BC_TEST_DATA_ROOT}; skipping");
        });
        return None;
    }
    let path = root.join(rel);
    Some(std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// The bytes of the first `-----BEGIN <label>-----` block of a PEM text.
pub fn pem_block(text: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).expect("BEGIN line") + begin.len();
    let stop = text[start..].find(&end).expect("END line") + start;
    let body: String = text[start..stop].split_whitespace().collect();
    bouncycastle_core::base64::decode(body).expect("base64")
}

/// The DER of `bc-test-data/pkix/cms/mldsa/SignedData_ML-DSA-<n>.pem` and of the matching
/// certificate in `bc-test-data/pkix/cert/mldsa/ML-DSA-<n>.pem`.
pub fn mldsa_vector(n: u8) -> Option<(Vec<u8>, Vec<u8>)> {
    let message = bc_test_data(&format!("pkix/cms/mldsa/SignedData_ML-DSA-{n}.pem"))?;
    let certificate = bc_test_data(&format!("pkix/cert/mldsa/ML-DSA-{n}.pem"))?;
    Some((pem_block(&message, "CMS"), pem_block(&certificate, "CERTIFICATE")))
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

/// A SET of the given parts, in the given order.
pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

/// An OBJECT IDENTIFIER TLV from its contents.
pub fn oid(contents: &[u8]) -> Vec<u8> {
    tlv(0x06, contents)
}

/// An AlgorithmIdentifier with no parameters.
pub fn algorithm(oid_contents: &[u8]) -> Vec<u8> {
    seq(&[&oid(oid_contents)])
}

/// `hex` with spaces, as bytes.
pub fn hex(text: &str) -> Vec<u8> {
    bouncycastle_core::hex::decode(text.split_whitespace().collect::<String>()).expect("hex")
}

/// The tag and contents of the DER TLV at the front of `der`, and what follows it.
pub fn split(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let (len, header) = match der[1] {
        0x81 => (der[2] as usize, 3),
        0x82 => ((der[2] as usize) << 8 | der[3] as usize, 4),
        short => (short as usize, 2),
    };
    (der[0], &der[header..header + len], &der[header + len..])
}

/// `message`, an enveloped-data or authenticated-enveloped-data `ContentInfo`, with an
/// `originatorInfo` whose two certificates and two CRLs are in descending order, and the
/// four elements as given.
pub fn with_unsorted_originator_info(message: &[u8]) -> (Vec<u8>, [Vec<u8>; 2]) {
    let (_, content_info, _) = split(message);
    let (_, content_type, rest) = split(content_info);
    let (_, explicit, _) = split(rest);
    let (_, data, _) = split(explicit);
    let (_, version, after_version) = split(data);
    // `[1]` is a choice of each set that is kept as encoded.
    let elements = [tlv(0xA1, &tlv(0x02, &[2])), tlv(0xA1, &tlv(0x02, &[1]))];
    let pair = [elements[0].as_slice(), elements[1].as_slice()].concat();
    let originator_info = tlv(0xA0, &[tlv(0xA0, &pair), tlv(0xA1, &pair)].concat());
    let data = seq(&[&tlv(0x02, version), &originator_info, after_version]);
    (seq(&[&oid(content_type), &tlv(0xA0, &data)]), elements)
}

/// `openssl crl2pkcs7 -certfile`: a CRL and its CA certificate in a signed-data.
pub const PKCS7_WITH_CRL: &str = concat!(
    "308202a806092a864886f70d010702a0820299308202950201013100300b06092a864886f70d010701a08201",
    "843082018030820127a00302010202147ed482da19d40625c47c56c4aab5c23014780f30300a06082a8648ce",
    "3d04030230163114301206035504030c0b43524c2074657374204341301e170d323631323130313332373034",
    "5a170d3336313230373133323730345a30163114301206035504030c0b43524c207465737420434130593013",
    "06072a8648ce3d020106082a8648ce3d030107034200042ff98860692dc0a90828181699f76d44874ab90c30",
    "79cdc39425eea56165a6c9898fd29d0a07b4a86839da68e3902a6b62c6cdafe1ab3d1f9c7ce7cc62881c4ba3",
    "533051301d0603551d0e0416041470943030819e4f66cca41a3455bf12700ad4e2aa301f0603551d23041830",
    "16801470943030819e4f66cca41a3455bf12700ad4e2aa300f0603551d130101ff040530030101ff300a0608",
    "2a8648ce3d040302034700304402202162bffbd43eebd25c12dae7ee67e120acf279e4db906ab1f1a7acc3a0",
    "f8db2b02206fee97d756a96058db76337304770b567c5fca0987516efd384b136f94b9cf7ca181f63081f330",
    "819b020101300a06082a8648ce3d04030230163114301206035504030c0b43524c2074657374204341170d32",
    "36313231303133323730345a170d3237303130393133323730345a3023302102021234170d32363132313031",
    "33323730345a300c300a0603551d1504030a0101a02f302d301f0603551d2304183016801470943030819e4f",
    "66cca41a3455bf12700ad4e2aa300a0603551d140403020101300a06082a8648ce3d04030203470030440220",
    "2819bf4d0fc71d5b3c1512f5197dcda0c98c0b3aea2deabee448231ede56ecb2022023d5f0df069b051f6cae",
    "31c98e6a390624aef043f576e8d2d4b1d3e9aaf2ff7f3100",
);

/// `openssl cms -sign -nodetach`: a signed-data with its signer's certificate.
pub const SIGNED_WITH_SIGNING_TIME: &str = concat!(
    "3082035006092a864886f70d010702a08203413082033d020101310d300b0609608648016503040201301d06",
    "092a864886f70d010701a010040e7369676e656420636f6e74656e74a08201843082018030820127a0030201",
    "0202147ed482da19d40625c47c56c4aab5c23014780f30300a06082a8648ce3d040302301631143012060355",
    "04030c0b43524c2074657374204341301e170d3236313231303133323730345a170d33363132303731333237",
    "30345a30163114301206035504030c0b43524c20746573742043413059301306072a8648ce3d020106082a86",
    "48ce3d030107034200042ff98860692dc0a90828181699f76d44874ab90c3079cdc39425eea56165a6c9898f",
    "d29d0a07b4a86839da68e3902a6b62c6cdafe1ab3d1f9c7ce7cc62881c4ba3533051301d0603551d0e041604",
    "1470943030819e4f66cca41a3455bf12700ad4e2aa301f0603551d2304183016801470943030819e4f66cca4",
    "1a3455bf12700ad4e2aa300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020347003044",
    "02202162bffbd43eebd25c12dae7ee67e120acf279e4db906ab1f1a7acc3a0f8db2b02206fee97d756a96058",
    "db76337304770b567c5fca0987516efd384b136f94b9cf7c318201803082017c020101302e30163114301206",
    "035504030c0b43524c207465737420434102147ed482da19d40625c47c56c4aab5c23014780f30300b060960",
    "8648016503040201a081e4301806092a864886f70d010903310b06092a864886f70d010701301c06092a8648",
    "86f70d010905310f170d3236313231303133323833355a302f06092a864886f70d010904312204202023b673",
    "7061214ea84cfc5386280bfa0a67b81bb6ea320d11439d84e9ef757d307906092a864886f70d01090f316c30",
    "6a300b060960864801650304012a300b0609608648016503040116300b0609608648016503040102300a0608",
    "2a864886f70d0307300e06082a864886f70d030202020080300d06082a864886f70d0302020140300706052b",
    "0e030207300d06082a864886f70d0302020128300a06082a8648ce3d04030204473045022025c5903bf6aea9",
    "8ed0dcf567a595b59e7a576fc186b3c18c76f6ed6e82d9a619022100f83eaacbbf38c0a657af847275bc6d8c",
    "f230dc58f7e94bb190b20065b60afaf5",
);
