//! Interoperation with bc-java's `org.bouncycastle.asn1.cmc`, both ways, when
//! `BC_JAVA_CLASSPATH` names its provider, util and pkix jars and `java` (11 or later, which
//! runs a source file) is on the path (`tests/bc_java/CmcInterop.java`).

use std::process::Command;

use bouncycastle_pkix::asn1::{Any, Int, Null, OctetString, UTF8String, oid as new_oid};
use bouncycastle_pkix::cmc::{PKIDataBuilder, PKIResponseBuilder, oid};
use bouncycastle_pkix::cms::ContentInfo;
use bouncycastle_pkix::crmf::CertReqMsg;
use bouncycastle_pkix::pkcs::CertificationRequest;

use super::cmc_common;
use cmc_common::{CERT_REQ_MSG, PKCS10, from_hex, reencode, refusal, to_hex};

/// The lines `CmcInterop.java` prints with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Vec<String>> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/CmcInterop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap().lines().map(str::to_string).collect())
}

/// Each structure bc-java writes is read here and written again octet for octet, a control of
/// RFC 5272 or RFC 6402 as RFC 10002 has it, and what RFC 10002 does not allow is refused.
#[test]
fn structures_made_by_bc_java_are_read_and_written_here() {
    let Some(lines) = bc_java(&["make"]) else { return };
    let (mut round_trips, mut earlier, mut refusals) = (0, 0, 0);
    for line in &lines {
        let fields: Vec<&str> = line.split(' ').collect();
        let [structure, case, hex] = fields[..] else { panic!("{line}") };
        let encoding = from_hex(hex);
        if structure.starts_with("Refused") {
            let of = match structure {
                "RefusedControl" => "Control",
                _ => case.split_once('-').unwrap().0,
            };
            assert_eq!(reencode(of, &encoding), Err(refusal(case)), "{case}");
            refusals += 1;
        } else if structure == "EarlierControl" {
            let now = lines.iter().find_map(|l| l.strip_prefix(&format!("Control {case} ")));
            assert_eq!(reencode("Control", &encoding), Ok(from_hex(now.unwrap())), "{case}");
            earlier += 1;
        } else {
            assert_eq!(reencode(structure, &encoding), Ok(encoding), "{structure} {case}");
            round_trips += 1;
        }
    }
    assert_eq!((round_trips, earlier, refusals), (97, 3, 25));
}

/// bc-java reads each control's value as it is written here, and writes it again octet for
/// octet.
#[test]
fn controls_written_here_are_read_by_bc_java() {
    let Some(lines) = bc_java(&["make"]) else { return };
    let controls: Vec<String> = lines
        .iter()
        .filter(|line| line.starts_with("Control "))
        .map(|line| {
            to_hex(&reencode("Control", &from_hex(line.rsplit(' ').next().unwrap())).unwrap())
        })
        .collect();
    assert_eq!(controls.len(), 54);
    let args: Vec<&str> = controls.iter().flat_map(|control| ["Control", control]).collect();
    assert_eq!(bc_java(&[&["reencode"], &args[..]].concat()).unwrap(), controls);
}

/// bc-java reads what the builders write, and writes it again octet for octet.
#[test]
fn messages_made_here_are_read_by_bc_java() {
    let other = new_oid!("1.3.6.1.4.1.22554.999.1");
    let (pkcs10, crmf) = (from_hex(PKCS10), from_hex(CERT_REQ_MSG));
    let data = Any::from_der(&[0x04, 0x02, 0x01, 0x02]).unwrap();
    let data = ContentInfo { content_type: new_oid!("1.2.840.113549.1.7.1"), content: data };

    let mut scratch = [0u8; 1024];
    let mut request = PKIDataBuilder::new(&mut scratch);
    request.add_content_info(&data).unwrap();
    request.add_other_msg(&other, &Null).unwrap();
    request.add_certification_request(&CertificationRequest::from_der(&pkcs10).unwrap()).unwrap();
    request.add_cert_req_msg(&CertReqMsg::from_der(&crmf).unwrap()).unwrap();
    request.add_other_request(&other, &UTF8String::new("other")).unwrap();
    request.add_other_control(&oid::ID_CMC_TRANSACTION_ID, &Int::new(&[7]).unwrap()).unwrap();
    request.add_other_control(&oid::ID_CMC_SENDER_NONCE, &OctetString::new(&[0x5A; 200])).unwrap();
    let request = to_hex(request.finish().unwrap());

    let mut scratch = [0u8; 512];
    let mut response = PKIResponseBuilder::new(&mut scratch);
    response.add_other_msg(&other, &Null).unwrap();
    response.add_content_info(&data).unwrap();
    response
        .add_other_control(&oid::ID_CMC_RECIPIENT_NONCE, &OctetString::new(&[0x5A; 200]))
        .unwrap();
    let response = to_hex(response.finish().unwrap());

    let empty = to_hex(PKIResponseBuilder::new(&mut [0u8; 8]).finish().unwrap());
    let args = ["reencode", "PKIData", &request, "PKIResponse", &response, "PKIResponse", &empty];
    let Some(lines) = bc_java(&args) else { return };
    assert_eq!(lines, [request, response, empty]);
}
