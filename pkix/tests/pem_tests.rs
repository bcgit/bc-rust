//! The PEM parser and encoder (RFC 7468) against a certificate and a private key OpenSSL
//! 3.0 wrote (`openssl genpkey -algorithm ed25519`, `openssl req -x509`), with their DER
//! from `openssl x509 -outform DER` and `openssl pkey -outform DER`.

use bouncycastle_pkix::pem::{self, PemBlock, PemError, PemParser, label};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::Certificate;

const CERTIFICATE_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBOjCB7aADAgECAhQfRUEfIqSdTLckEjgX1/F8CjXFkjAFBgMrZXAwEzERMA8G
A1UEAwwIcGVtIHRlc3QwHhcNMjYxMjEwMTI1NzEyWhcNMjcwMTA5MTI1NzEyWjAT
MREwDwYDVQQDDAhwZW0gdGVzdDAqMAUGAytlcAMhAAyb/mLqU9OO3bWOcU4peqOO
27xF/gL5+w2+1qUsWQXto1MwUTAdBgNVHQ4EFgQULLexlgxnfEW2YjIw7CZKDZv2
RtcwHwYDVR0jBBgwFoAULLexlgxnfEW2YjIw7CZKDZv2RtcwDwYDVR0TAQH/BAUw
AwEB/zAFBgMrZXADQQBmjtsd3soml9HMf9og4DEFPodxejXKGEfnhi042UuOd33m
V1Wpvv5iK2AijPOWSoi0sE0k3Kjccs7NtpPbBJME
-----END CERTIFICATE-----
";

const KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ1aFqYbj0+I+vlk/AKldHKXrNW0jtWq+lbaNAy9w4hm
-----END PRIVATE KEY-----
";

const CERTIFICATE_DER: &str = concat!(
    "3082013a3081eda00302010202141f45411f22a49d4cb724123817d7f17c0a35c592300506032b6570301331",
    "11300f06035504030c0870656d2074657374301e170d3236313231303132353731325a170d32373031303931",
    "32353731325a30133111300f06035504030c0870656d2074657374302a300506032b65700321000c9bfe62ea",
    "53d38eddb58e714e297aa38edbbc45fe02f9fb0dbed6a52c5905eda3533051301d0603551d0e041604142cb7",
    "b1960c677c45b6623230ec264a0d9bf646d7301f0603551d230418301680142cb7b1960c677c45b6623230ec",
    "264a0d9bf646d7300f0603551d130101ff040530030101ff300506032b6570034100668edb1ddeca2697d1cc",
    "7fda20e031053e87717a35ca1847e7862d38d94b8e777de65755a9befe622b60228cf3964a88b4b04d24dca8",
    "dc72cecdb693db049304",
);

const KEY_DER: &str = concat!(
    "302e020100300506032b6570042204209d5a16a61b8f4f88faf964fc02a5747297acd5b48ed5aafa56da340c",
    "bdc38866",
);

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn decode(block: &PemBlock<'_>) -> Vec<u8> {
    let mut out = vec![0xFFu8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// The encoding through `encode_out`, in a buffer of exactly `encoded_len`.
fn encode(label: &str, data: &[u8]) -> Result<String, PemError> {
    let mut out = vec![0xFFu8; pem::encoded_len(label, data.len())];
    let len = pem::encode_out(label, data, &mut out)?;
    assert_eq!(len, out.len());
    Ok(String::from_utf8(out).unwrap())
}

#[cfg(feature = "alloc")]
#[test]
fn the_allocating_forms_agree() {
    let der = hex(KEY_DER);
    assert_eq!(pem::encode(label::PRIVATE_KEY, &der).unwrap(), KEY_PEM);
    assert_eq!(pem::parse(KEY_PEM.as_bytes()).unwrap().decode().unwrap(), der);
    assert!(matches!(pem::encode("CMS ", &der), Err(PemError::InvalidLabel)));
    let block = pem::parse(b"-----BEGIN CMS-----\nAAA*\n-----END CMS-----\n").unwrap();
    assert!(matches!(block.decode(), Err(PemError::Base64(_))));
}

#[test]
fn openssl_blocks_decode_to_their_der() {
    let certificate = pem::parse(CERTIFICATE_PEM.as_bytes()).unwrap();
    assert_eq!(certificate.label(), label::CERTIFICATE);
    let der = decode(&certificate);
    assert_eq!(der, hex(CERTIFICATE_DER));
    Certificate::from_der(&der).unwrap();

    let key = pem::parse(KEY_PEM.as_bytes()).unwrap();
    assert_eq!(key.label(), label::PRIVATE_KEY);
    let der = decode(&key);
    assert_eq!(der, hex(KEY_DER));
    PrivateKeyInfo::from_der(&der).unwrap();
    // The body is not printed.
    assert_eq!(format!("{key:?}"), "PemBlock { label: \"PRIVATE KEY\", .. }");
}

#[test]
fn the_encoder_writes_what_openssl_wrote() {
    for (text, der, label) in [
        (CERTIFICATE_PEM, CERTIFICATE_DER, label::CERTIFICATE),
        (KEY_PEM, KEY_DER, label::PRIVATE_KEY),
    ] {
        let der = hex(der);
        assert_eq!(pem::encoded_len(label, der.len()), text.len());
        let mut out = vec![0xFFu8; text.len() + 8];
        let len = pem::encode_out(label, &der, &mut out).unwrap();
        assert_eq!(core::str::from_utf8(&out[..len]).unwrap(), text);
        assert!(out[len..].iter().all(|b| *b == 0));

        // One octet short is refused, with the length that is needed, and nothing is left.
        let mut short = vec![0xFFu8; text.len() - 1];
        let error = pem::encode_out(label, &der, &mut short).unwrap_err();
        assert!(matches!(error, PemError::InsufficientSize { required } if required == text.len()));
        assert!(short.iter().all(|b| *b == 0));
    }
}

/// Every length around the 48-octet line and the three-octet group: full lines are 64
/// characters, only the last is shorter, and the data comes back.
#[test]
fn every_length_round_trips_in_strict_form() {
    let data: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
    for len in 0..data.len() {
        let text = encode("CMS", &data[..len]).unwrap();
        assert_eq!(text.len(), pem::encoded_len("CMS", len));
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(lines[0], "-----BEGIN CMS-----");
        assert_eq!(lines[lines.len() - 2], "-----END CMS-----");
        assert_eq!(lines[lines.len() - 1], "");
        let body = &lines[1..lines.len() - 2];
        assert_eq!(body.len(), len.div_ceil(48));
        for (i, line) in body.iter().enumerate() {
            let expected = if i + 1 < body.len() { 64 } else { (len - 48 * i).div_ceil(3) * 4 };
            assert_eq!(line.len(), expected, "line {i} of {len} octets");
        }
        let block = pem::parse(text.as_bytes()).unwrap();
        assert!(block.decoded_max_len() >= len);
        assert_eq!(decode(&block), &data[..len]);
    }
}

#[test]
fn a_text_of_several_blocks_is_read_in_order() {
    let text = format!("subject=CN = pem test\n{CERTIFICATE_PEM}\nand its key:\n{KEY_PEM}trailer");
    let blocks: Vec<_> = PemParser::new(text.as_bytes()).map(|block| block.unwrap()).collect();
    let labels: Vec<&str> = blocks.iter().map(|block| block.label()).collect();
    assert_eq!(labels, [label::CERTIFICATE, label::PRIVATE_KEY]);
    assert_eq!(decode(&blocks[0]), hex(CERTIFICATE_DER));
    assert_eq!(decode(&blocks[1]), hex(KEY_DER));
    assert!(matches!(pem::parse(b"no block here\n"), Err(PemError::NoBlock)));
    assert!(matches!(pem::parse(b""), Err(PemError::NoBlock)));
    assert_eq!(PemParser::new(b"just text").count(), 0);
}

/// RFC 7468 Section 2: parsers "MUST handle different newline conventions", and blanks after
/// a boundary and base64 lines of other lengths are within the standard grammar.
#[test]
fn other_line_conventions_are_read() {
    let der = hex(KEY_DER);
    let crlf = KEY_PEM.replace('\n', "\r\n");
    let cr = KEY_PEM.replace('\n', "\r");
    let blanks = KEY_PEM.replace("-----\n", "----- \t\n");
    let no_last_eol = KEY_PEM.trim_end();
    let short_lines = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIE\n\nIJ1aFqYbj0+I+vlk/AKl \n        dHKXrNW0jtWq+lbaNAy9w4hm\n-----END PRIVATE KEY-----\n";
    for text in [crlf.as_str(), cr.as_str(), blanks.as_str(), no_last_eol, short_lines] {
        let block = pem::parse(text.as_bytes()).unwrap();
        assert_eq!(block.label(), label::PRIVATE_KEY);
        assert_eq!(decode(&block), der, "{text:?}");
    }
    // The empty label is one, and an empty body is no data.
    let block = pem::parse(b"-----BEGIN -----\n-----END -----\n").unwrap();
    assert_eq!((block.label(), decode(&block).len()), ("", 0));
    assert_eq!(encode("", &[]).unwrap(), "-----BEGIN -----\n-----END -----\n");
}

#[test]
fn malformed_boundaries_are_refused() {
    let refused = |text: &str| pem::parse(text.as_bytes()).unwrap_err();
    // The END line is missing, or another block begins first.
    assert!(matches!(refused("-----BEGIN CMS-----\nAAAA\n"), PemError::MissingEnd));
    assert!(matches!(
        refused("-----BEGIN CMS-----\nAAAA\n-----BEGIN CMS-----\nAAAA\n-----END CMS-----\n"),
        PemError::MissingEnd
    ));
    // The labels differ.
    assert!(matches!(
        refused("-----BEGIN CMS-----\nAAAA\n-----END PKCS7-----\n"),
        PemError::LabelMismatch
    ));
    // Four dashes, six dashes, text after the boundary, and labels outside the grammar: a
    // space or hyphen at either end, two together, a control character.
    for line in [
        "-----BEGIN CMS----",
        "-----BEGIN CMS------",
        "-----BEGIN CMS----- x",
        "-----BEGIN  CMS-----",
        "-----BEGIN CMS -----",
        "-----BEGIN X509  CRL-----",
        "-----BEGIN X509--CRL-----",
        "-----BEGIN X509- CRL-----",
        "-----BEGIN C\u{7}MS-----",
        "-----BEGIN CM\u{e9}S-----",
    ] {
        let text = format!("{line}\nAAAA\n-----END CMS-----\n");
        assert!(matches!(refused(&text), PemError::InvalidLabel), "{line:?}");
    }
    assert!(matches!(
        refused("-----BEGIN CMS-----\nAAAA\n-----END CMS----\n"),
        PemError::InvalidLabel
    ));
    // A single hyphen or space inside a label is within it.
    let block = pem::parse(b"-----BEGIN A-B C-----\n-----END A-B C-----\n").unwrap();
    assert_eq!(block.label(), "A-B C");
    // After an error the parser yields nothing more.
    let mut parser =
        PemParser::new(b"-----BEGIN CMS----\n-----BEGIN CMS-----\n-----END CMS-----\n");
    assert!(parser.next().unwrap().is_err());
    assert!(parser.next().is_none());
    // A boundary that does not start its line is text.
    assert!(matches!(refused(" -----BEGIN CMS-----\n-----END CMS-----\n"), PemError::NoBlock));
}

#[test]
fn a_body_that_is_not_base64_is_refused_and_the_output_wiped() {
    for body in [
        // An RFC 1421 header, which RFC 7468 does not permit.
        "Proc-Type: 4,ENCRYPTED\n\nAAAA",
        "AAA*",
        // One symbol of a group.
        "AAAAA",
        // Data after the padding.
        "AA==AAAA",
    ] {
        let text = format!("-----BEGIN CMS-----\n{body}\n-----END CMS-----\n");
        let block = pem::parse(text.as_bytes()).unwrap();
        let mut out = [0xFFu8; 64];
        assert!(matches!(block.decode_out(&mut out), Err(PemError::Base64(_))), "{body:?}");
        assert!(out.iter().all(|b| *b == 0));
    }
    // A buffer shorter than the bound is refused before anything is decoded.
    let block = pem::parse(KEY_PEM.as_bytes()).unwrap();
    let mut out = [0xFFu8; 47];
    let error = block.decode_out(&mut out).unwrap_err();
    assert!(
        matches!(error, PemError::InsufficientSize { required } if required == block.decoded_max_len())
    );
    assert!(out.iter().all(|b| *b == 0));
}

#[test]
fn the_encoder_refuses_a_label_outside_the_grammar() {
    for label in [" CMS", "CMS ", "-CMS", "CMS-", "X509  CRL", "A\nB", "caf\u{e9}"] {
        let mut out = [0xFFu8; 128];
        assert!(matches!(
            pem::encode_out(label, &[1, 2, 3], &mut out),
            Err(PemError::InvalidLabel)
        ));
        assert!(out.iter().all(|b| *b == 0));
    }
}

#[test]
fn errors_display() {
    assert_eq!(PemError::NoBlock.to_string(), "no PEM block");
    assert_eq!(PemError::InvalidLabel.to_string(), "not a PEM boundary or label");
    assert_eq!(PemError::MissingEnd.to_string(), "PEM block without its END line");
    assert_eq!(PemError::LabelMismatch.to_string(), "PEM BEGIN and END labels differ");
    assert_eq!(
        PemError::InsufficientSize { required: 7 }.to_string(),
        "output buffer shorter than 7"
    );
    let block = pem::parse(b"-----BEGIN CMS-----\nAAA*\n-----END CMS-----\n").unwrap();
    let error = block.decode_out(&mut [0u8; 8]).unwrap_err();
    assert!(error.to_string().starts_with("PEM body: "));
}
