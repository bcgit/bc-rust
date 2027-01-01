//! The PEM parser and encoder (RFC 7468) against a certificate and a private key OpenSSL
//! 3.0 wrote (`openssl genpkey -algorithm ed25519`, `openssl req -x509`), with their DER
//! from `openssl x509 -outform DER` and `openssl pkey -outform DER`.

use bouncycastle_pkix::pem::{self, PEMBlock, PEMError, PEMParser, label};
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

fn decode(block: &PEMBlock<'_>) -> Vec<u8> {
    let mut out = vec![0xFFu8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// The encoding through `encode_out`, in a buffer of exactly `encoded_len`.
fn encode(label: &str, data: &[u8]) -> Result<String, PEMError> {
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
    assert_eq!(pem::encode("CMS ", &der), Err(PEMError::InvalidLabel));
    let block = pem::parse(b"-----BEGIN CMS-----\nAAA*\n-----END CMS-----\n").unwrap();
    assert!(matches!(block.decode(), Err(PEMError::Base64(_))));
    // The base64 error is the cause a chain of errors shows.
    let error = block.decode().unwrap_err();
    assert!(core::error::Error::source(&error).is_some());
    assert!(core::error::Error::source(&PEMError::NoBlock).is_none());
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
    assert_eq!(format!("{key:?}"), "PEMBlock { label: \"PRIVATE KEY\", .. }");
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
        assert!(matches!(error, PEMError::InsufficientSize { required } if required == text.len()));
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
    let blocks: Vec<_> = PEMParser::new(text.as_bytes()).map(|block| block.unwrap()).collect();
    let labels: Vec<&str> = blocks.iter().map(|block| block.label()).collect();
    assert_eq!(labels, [label::CERTIFICATE, label::PRIVATE_KEY]);
    assert_eq!(decode(&blocks[0]), hex(CERTIFICATE_DER));
    assert_eq!(decode(&blocks[1]), hex(KEY_DER));
    assert!(matches!(pem::parse(b"no block here\n"), Err(PEMError::NoBlock)));
    assert!(matches!(pem::parse(b""), Err(PEMError::NoBlock)));
    assert_eq!(PEMParser::new(b"just text").count(), 0);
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
    assert!(matches!(refused("-----BEGIN CMS-----\nAAAA\n"), PEMError::MissingEnd));
    assert!(matches!(
        refused("-----BEGIN CMS-----\nAAAA\n-----BEGIN CMS-----\nAAAA\n-----END CMS-----\n"),
        PEMError::MissingEnd
    ));
    // The labels differ.
    assert!(matches!(
        refused("-----BEGIN CMS-----\nAAAA\n-----END PKCS7-----\n"),
        PEMError::LabelMismatch
    ));
    // Four dashes, six dashes, and labels outside the grammar: a space or hyphen at either
    // end, two together, a control character.
    for line in [
        "-----BEGIN CMS----",
        "-----BEGIN CMS------",
        "-----BEGIN  CMS-----",
        "-----BEGIN CMS -----",
        "-----BEGIN X509  CRL-----",
        "-----BEGIN X509--CRL-----",
        "-----BEGIN X509- CRL-----",
        "-----BEGIN C\u{7}MS-----",
        "-----BEGIN CM\u{e9}S-----",
    ] {
        let text = format!("{line}\nAAAA\n-----END CMS-----\n");
        assert!(matches!(refused(&text), PEMError::InvalidLabel), "{line:?}");
    }
    assert!(matches!(
        refused("-----BEGIN CMS-----\nAAAA\n-----END CMS----\n"),
        PEMError::InvalidLabel
    ));
    // Six dashes, and text after the END boundary on its line.
    for end in
        ["-----END CMS------", "-----END CMS----- x", "-----END CMS-----x", "-----END CMS-----\t-"]
    {
        let text = format!("-----BEGIN CMS-----\nAAAA\n{end}\n");
        assert!(matches!(refused(&text), PEMError::InvalidLabel), "{end:?}");
        // Ahead of the labels' not matching.
        let text = format!("-----BEGIN PKCS7-----\nAAAA\n{end}\n");
        assert!(matches!(refused(&text), PEMError::InvalidLabel), "{end:?}");
    }
    // A single hyphen or space inside a label is within it.
    let block = pem::parse(b"-----BEGIN A-B C-----\n-----END A-B C-----\n").unwrap();
    assert_eq!(block.label(), "A-B C");
    // After an error the parser yields nothing more.
    let mut parser =
        PEMParser::new(b"-----BEGIN CMS----\n-----BEGIN CMS-----\n-----END CMS-----\n");
    assert!(parser.next().unwrap().is_err());
    assert!(parser.next().is_none());
    // A boundary that does not start its line is text.
    assert!(matches!(refused(" -----BEGIN CMS-----\n-----END CMS-----\n"), PEMError::NoBlock));
}

#[test]
fn a_body_that_is_not_base64_is_refused_and_the_output_wiped() {
    for body in [
        "AAA*",
        // A colon that is not on the first line is not a header.
        "AAAA\nProc-Type: 4,ENCRYPTED\n\nAAAA",
        // One symbol of a group.
        "AAAAA",
        // Data after the padding.
        "AA==AAAA",
    ] {
        let text = format!("-----BEGIN CMS-----\n{body}\n-----END CMS-----\n");
        let block = pem::parse(text.as_bytes()).unwrap();
        let mut out = [0xFFu8; 64];
        assert!(matches!(block.decode_out(&mut out), Err(PEMError::Base64(_))), "{body:?}");
        assert!(out.iter().all(|b| *b == 0));
    }
    // A buffer shorter than the bound is refused before anything is decoded.
    let block = pem::parse(KEY_PEM.as_bytes()).unwrap();
    let mut out = [0xFFu8; 47];
    let error = block.decode_out(&mut out).unwrap_err();
    assert!(
        matches!(error, PEMError::InsufficientSize { required } if required == block.decoded_max_len())
    );
    assert!(out.iter().all(|b| *b == 0));
}

/// What OpenSSL 3.0.13 wrote for `openssl genrsa -traditional -aes128 1024`, cut to its
/// first and last lines of base64.
const LEGACY_ENCRYPTED_KEY_PEM: &str = "\
-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,94312B93565206C8B19D30DCFC13CF83

Y7vJXJ+lB3wAMr071d2ElwNL3Lt7kFqJls2MkP22wj5P20g0BrkOZf0M5A8sU/CV
-----END RSA PRIVATE KEY-----
";

/// RFC 7468 Section 2: "textual encoding does *not* define or permit headers to be encoded
/// alongside the data". A block with RFC 1421's is refused as that.
#[test]
fn a_block_with_rfc_1421_headers_is_refused_as_one() {
    let headed = |text: &str| {
        assert!(matches!(pem::parse(text.as_bytes()), Err(PEMError::LegacyHeaders)), "{text:?}");
        let mut parser = PEMParser::new(text.as_bytes());
        assert!(matches!(parser.next(), Some(Err(PEMError::LegacyHeaders))));
        assert!(parser.next().is_none());
    };
    headed(LEGACY_ENCRYPTED_KEY_PEM);
    headed(&LEGACY_ENCRYPTED_KEY_PEM.replace('\n', "\r\n"));
    headed(&LEGACY_ENCRYPTED_KEY_PEM.replace('\n', "\r"));
    // At the end of the text with no end of line.
    headed(LEGACY_ENCRYPTED_KEY_PEM.trim_end());
    // After blank lines and blanks, with one header or with nothing else.
    headed("-----BEGIN CMS-----\n\n \t\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END CMS-----\n");
    headed("-----BEGIN CMS----- \nComment:\n-----END CMS-----\n");
    headed("-----BEGIN CMS-----\n  X-Header: 1\nAAAA\n-----END CMS-----\n");

    // Blank lines ahead of the base64 are not headers, nor is a colon outside a block.
    let spaced = KEY_PEM.replace("-----\nMC4", "-----\n\n \nMC4");
    let text = format!("Subject: the key\n{spaced}");
    assert_eq!(decode(&pem::parse(text.as_bytes()).unwrap()), hex(KEY_DER));
    // A block with nothing in it has no first line.
    assert!(pem::parse(b"-----BEGIN CMS-----\n\n-----END CMS-----\n").is_ok());
}

/// What the parser gives for `text`: each block's label, or its error's name.
fn outline(text: &str) -> Vec<String> {
    // More items than the text has lines would be an iterator that does not advance.
    let limit = text.len() + 1;
    let items: Vec<String> = PEMParser::new(text.as_bytes())
        .take(limit + 1)
        .map(|item| match item {
            Ok(block) => block.label().to_string(),
            Err(e) => format!("{e:?}"),
        })
        .collect();
    assert!(items.len() <= limit, "{text:?}");
    items
}

/// RFC 7468 Section 2: "Files MAY contain multiple textual encoding instances." A headed
/// block that has both its boundaries is reported and the blocks after it are read.
#[test]
fn the_blocks_after_one_with_rfc_1421_headers_are_read() {
    let (legacy, key, certificate) = (LEGACY_ENCRYPTED_KEY_PEM, KEY_PEM, CERTIFICATE_PEM);
    // A legacy key ahead of its certificate chain, in each line convention.
    let text = format!("{legacy}{certificate}{certificate}");
    for eol in ["\n", "\r\n", "\r"] {
        let text = text.replace('\n', eol);
        assert_eq!(outline(&text), ["LegacyHeaders", "CERTIFICATE", "CERTIFICATE"], "{eol:?}");
        let blocks: Vec<_> = PEMParser::new(text.as_bytes()).skip(1).collect();
        for block in blocks {
            assert_eq!(decode(&block.unwrap()), hex(CERTIFICATE_DER));
        }
        // The first block is the headed one.
        assert!(matches!(pem::parse(text.as_bytes()), Err(PEMError::LegacyHeaders)));
    }
    // Between two blocks, with text around them, and two in a row.
    let text = format!("{certificate}its key:\n{legacy}\nand another\n{key}");
    assert_eq!(outline(&text), ["CERTIFICATE", "LegacyHeaders", "PRIVATE KEY"]);
    let text = format!("{legacy}{legacy}{key}{legacy}");
    assert_eq!(outline(&text), ["LegacyHeaders", "LegacyHeaders", "PRIVATE KEY", "LegacyHeaders"]);
    // The last thing in the text, with and without its end of line.
    let text = format!("{key}{legacy}");
    assert_eq!(outline(&text), ["PRIVATE KEY", "LegacyHeaders"]);
    assert_eq!(outline(text.trim_end()), ["PRIVATE KEY", "LegacyHeaders"]);

    // A headed block's boundaries are held to what any block's are, and the parser ends
    // there: its END line missing, at the end of the text or at another BEGIN line, which
    // in a headed block as in any other is not part of a body; and its END line's label
    // another, or no label.
    let unended = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n";
    assert_eq!(outline(unended), ["MissingEnd"]);
    assert_eq!(outline("-----BEGIN CMS-----\nProc-Type: 4,ENCRYPTED"), ["MissingEnd"]);
    assert!(matches!(pem::parse(unended.as_bytes()), Err(PEMError::MissingEnd)));
    assert_eq!(outline(&format!("{unended}{certificate}")), ["MissingEnd"]);
    let inside = legacy.replace("\n\n", "\n\n-----BEGIN CERTIFICATE-----\n");
    assert_eq!(outline(&format!("{inside}{certificate}")), ["MissingEnd"]);
    let other_end = legacy.replace("END RSA PRIVATE KEY", "END PRIVATE KEY");
    assert_eq!(outline(&format!("{other_end}{certificate}")), ["LabelMismatch"]);
    let no_end_label = legacy.replace("-----END RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY");
    assert_eq!(outline(&format!("{no_end_label}{certificate}")), ["InvalidLabel"]);

    // Every other error still ends the parser, with blocks after it or not.
    let mismatched = key.replace("END PRIVATE KEY", "END CMS");
    assert_eq!(
        outline(&format!("{legacy}{mismatched}{certificate}")),
        ["LegacyHeaders", "LabelMismatch"]
    );
    assert_eq!(outline(&format!("-----BEGIN CMS----\n{certificate}")), ["InvalidLabel"]);
}

/// No text makes the parser yield without end: every prefix and suffix of blocks of each
/// kind, in each line convention, gives no more items than it has octets.
#[test]
fn the_parser_ends_on_every_cut_of_a_text() {
    let text = format!("{LEGACY_ENCRYPTED_KEY_PEM}{KEY_PEM}{LEGACY_ENCRYPTED_KEY_PEM}");
    for eol in ["\n", "\r\n", "\r"] {
        let text = text.replace('\n', eol);
        for cut in 0..=text.len() {
            outline(&text[..cut]);
            outline(&text[cut..]);
        }
    }
}

/// What OpenSSL writes now for a legacy encrypted key has the headers; skipped if it is
/// not installed.
#[test]
fn an_openssl_legacy_encrypted_key_is_refused_for_its_headers() {
    let genrsa = |args: &[&str]| std::process::Command::new("openssl").args(args).output();
    let Ok(mut made) =
        genrsa(&["genrsa", "-traditional", "-aes128", "-passout", "pass:password", "1024"])
    else {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    };
    // OpenSSL 1.1 has no `-traditional`: the legacy form is the one its genrsa writes.
    if !made.status.success() {
        made = genrsa(&["genrsa", "-aes128", "-passout", "pass:password", "1024"]).unwrap();
    }
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    assert!(made.stdout.starts_with(b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"));
    assert!(matches!(pem::parse(&made.stdout), Err(PEMError::LegacyHeaders)));
}

#[test]
fn the_encoder_refuses_a_label_outside_the_grammar() {
    for label in [" CMS", "CMS ", "-CMS", "CMS-", "X509  CRL", "A\nB", "caf\u{e9}"] {
        let mut out = [0xFFu8; 128];
        assert!(matches!(
            pem::encode_out(label, &[1, 2, 3], &mut out),
            Err(PEMError::InvalidLabel)
        ));
        assert!(out.iter().all(|b| *b == 0));
    }
}

#[test]
fn errors_display() {
    assert_eq!(PEMError::NoBlock.to_string(), "no PEM block");
    assert_eq!(PEMError::InvalidLabel.to_string(), "not a PEM boundary or label");
    assert_eq!(PEMError::MissingEnd.to_string(), "PEM block without its END boundary");
    assert_eq!(PEMError::LabelMismatch.to_string(), "PEM BEGIN and END labels differ");
    assert_eq!(
        PEMError::LegacyHeaders.to_string(),
        "PEM block with RFC 1421 headers, which RFC 7468 does not permit"
    );
    assert_eq!(
        PEMError::InsufficientSize { required: 7 }.to_string(),
        "output buffer shorter than 7"
    );
    let block = pem::parse(b"-----BEGIN CMS-----\nAAA*\n-----END CMS-----\n").unwrap();
    let error = block.decode_out(&mut [0u8; 8]).unwrap_err();
    assert!(error.to_string().starts_with("PEM body: "));
}

/// RFC 7468 Section 3, Figure 2: `laxtextualmsg = *W preeb laxbase64text posteb *W`, a block
/// with no line breaks, or with other whitespace where they were.
#[test]
fn blocks_without_line_breaks_are_read() {
    let (key, certificate) = (KEY_PEM.trim_end(), CERTIFICATE_PEM.trim_end());
    for with in ["", " ", "\t", "  "] {
        let text = key.replace('\n', with);
        for text in
            [text.clone(), format!("{text}\n"), format!("{text} \t\r\n"), format!("text\n{text}")]
        {
            let block = pem::parse(text.as_bytes()).unwrap();
            assert_eq!(block.label(), label::PRIVATE_KEY);
            assert_eq!(decode(&block), hex(KEY_DER), "{text:?}");
            assert_eq!(outline(&text), ["PRIVATE KEY"], "{text:?}");
        }
        // Several, one after another on the line.
        let text =
            [certificate, key, certificate].map(|block| block.replace('\n', with)).join(with);
        assert_eq!(outline(&text), ["CERTIFICATE", "PRIVATE KEY", "CERTIFICATE"], "{with:?}");
        let blocks: Vec<_> = PEMParser::new(text.as_bytes()).map(|block| block.unwrap()).collect();
        assert_eq!(decode(&blocks[0]), hex(CERTIFICATE_DER));
        assert_eq!(decode(&blocks[1]), hex(KEY_DER));
        assert_eq!(decode(&blocks[2]), hex(CERTIFICATE_DER));
    }
    // The line breaks in part: the base64 begun on the BEGIN line, or ended on the END's.
    for text in [
        "-----BEGIN PRIVATE KEY-----MC4CAQAwBQYDK2VwBCIE\nIJ1aFqYbj0+I+vlk/AKldHKXrNW0jtWq+lbaNAy9w4hm\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIE\nIJ1aFqYbj0+I+vlk/AKldHKXrNW0jtWq+lbaNAy9w4hm-----END PRIVATE KEY-----\n",
    ] {
        assert_eq!(decode(&pem::parse(text.as_bytes()).unwrap()), hex(KEY_DER), "{text:?}");
    }
    // No data, and a block after one of no data.
    let block = pem::parse(b"-----BEGIN ----------END -----").unwrap();
    assert_eq!((block.label(), decode(&block).len()), ("", 0));
    assert_eq!(
        outline("-----BEGIN A----------END A----------BEGIN B----------END B-----"),
        ["A", "B"]
    );
}

#[test]
fn malformed_blocks_without_line_breaks_are_refused() {
    // A sixth dash that does not open a boundary; another block begun before the END; the
    // END missing, of another label, or followed by text.
    assert_eq!(outline("-----BEGIN CMS------AAAA-----END CMS-----"), ["InvalidLabel"]);
    assert_eq!(outline("-----BEGIN CMS------END CMS-----"), ["InvalidLabel"]);
    assert_eq!(
        outline("-----BEGIN CMS-----AAAA-----BEGIN CMS-----AAAA-----END CMS-----"),
        ["MissingEnd"]
    );
    assert_eq!(outline("-----BEGIN CMS-----AAAA"), ["MissingEnd"]);
    assert_eq!(outline("-----BEGIN CMS-----AAAA-----END "), ["InvalidLabel"]);
    assert_eq!(outline("-----BEGIN CMS-----AAAA-----END PKCS7-----"), ["LabelMismatch"]);
    assert_eq!(outline("-----BEGIN CMS-----AAAA-----END CMS-----AAAA"), ["InvalidLabel"]);
    assert_eq!(
        outline("-----BEGIN CMS-----AAAA-----END CMS------BEGIN CMS-----"),
        ["InvalidLabel"]
    );
    // Dashes after a boundary that open no boundary, and a second END.
    assert_eq!(outline("-----BEGIN CMS-----------END CMS-----"), ["InvalidLabel"]);
    assert_eq!(outline("-----BEGIN A-----AAAA-----END A----------END A-----"), ["InvalidLabel"]);
    // Dashes in a body that are no boundary are the body's.
    let block = pem::parse(b"-----BEGIN A-----\nAA-----\n-----END A-----").unwrap();
    assert!(matches!(block.decode_out(&mut [0u8; 16]), Err(PEMError::Base64(_))));
    // VT and FF are not blanks.
    assert_eq!(outline("-----BEGIN A-----AAAA-----END A-----\u{b}"), ["InvalidLabel"]);
    assert_eq!(outline("-----BEGIN A-----AAAA-----END A-----\u{c}"), ["InvalidLabel"]);
    // A BEGIN that neither starts a line nor follows an END boundary is text.
    assert_eq!(outline("\t-----BEGIN CMS-----AAAA-----END CMS-----"), Vec::<String>::new());
    assert_eq!(outline("x-----BEGIN CMS-----AAAA-----END CMS-----"), Vec::<String>::new());

    // What follows the BEGIN boundary on its line is the body, base64 or not; and escapes
    // that were not decoded are not line breaks.
    for text in [
        "-----BEGIN CMS----- x\nAAAA\n-----END CMS-----\n",
        "-----BEGIN CMS-----\\nAAAA\\n-----END CMS-----",
    ] {
        let block = pem::parse(text.as_bytes()).unwrap();
        let mut out = [0xFFu8; 16];
        assert!(matches!(block.decode_out(&mut out), Err(PEMError::Base64(_))), "{text:?}");
    }
    assert_eq!(outline("-----BEGIN CMS-----\\nAAAA\\n-----END CMS-----\\n"), ["InvalidLabel"]);
}

/// A headed block is found by its first line, wherever its END boundary is.
#[test]
fn headed_blocks_and_blocks_without_line_breaks() {
    let (legacy, key) = (LEGACY_ENCRYPTED_KEY_PEM.trim_end(), KEY_PEM.replace('\n', ""));
    assert_eq!(
        outline(&format!("{legacy}{key}{legacy}")),
        ["LegacyHeaders", "PRIVATE KEY", "LegacyHeaders"]
    );
    assert_eq!(outline(&format!("{legacy} \t{key}")), ["LegacyHeaders", "PRIVATE KEY"]);
    // A colon after the first line that is not blank is in the body.
    assert_eq!(outline("-----BEGIN CMS-----\n \nAAAA\nx: y\n-----END CMS-----"), ["CMS"]);
    assert_eq!(outline("-----BEGIN CMS-----\n \nx: y\nAAAA\n-----END CMS-----"), ["LegacyHeaders"]);
    assert_eq!(outline("-----BEGIN CMS-----x: y-----END CMS-----"), ["LegacyHeaders"]);
    // A line of one character is not a blank one.
    assert_eq!(outline("-----BEGIN CMS-----\n:\nAAAA\n-----END CMS-----"), ["LegacyHeaders"]);
    assert_eq!(outline("-----BEGIN CMS-----\n \t\n :\nAAAA\n-----END CMS-----"), ["LegacyHeaders"]);

    // A line of many blocks, headed ones among them, is read through.
    let many = format!("{key}-----BEGIN A-----a: b-----END A-----").repeat(500);
    assert_eq!(PEMParser::new(many.as_bytes()).filter(|block| block.is_ok()).count(), 500);
    assert_eq!(PEMParser::new(many.as_bytes()).count(), 1000);

    // Every cut of blocks on one line ends the parser.
    let text = format!("{key}{legacy}{key} {key}");
    for cut in 0..=text.len() {
        outline(&text[..cut]);
        outline(&text[cut..]);
    }
}

/// The parser's work is linear in the text: a line of many blocks is not rescanned for each
/// of them. The bound is some hundred times what a single pass takes unoptimised, and a
/// rescan per block takes longer than it by as much again.
#[test]
fn a_long_line_of_blocks_is_read_in_one_pass() {
    for (block, read) in [
        ("-----BEGIN A-----AAAA-----END A-----", true),
        ("-----BEGIN A-----a: b-----END A-----", false),
    ] {
        let text = block.repeat(50_000);
        let start = std::time::Instant::now();
        let blocks = PEMParser::new(text.as_bytes());
        assert_eq!(blocks.filter(|block| block.is_ok() == read).count(), 50_000);
        let taken = start.elapsed();
        println!("{} octets in {taken:?}", text.len());
        assert!(taken < std::time::Duration::from_secs(5), "{taken:?}");
    }
}

#[test]
fn debug_of_a_parser_shows_no_text() {
    let parser = PEMParser::new(KEY_PEM.as_bytes());
    assert_eq!(format!("{parser:?}"), format!("PEMParser(<{} octets left>)", KEY_PEM.len()));
}
