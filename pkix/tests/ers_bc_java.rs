//! Interoperation with bc-java's `org.bouncycastle.tsp.ers`, both ways, when
//! `BC_JAVA_CLASSPATH` names its provider, util and pkix jars and `java` (11 or later,
//! which runs a source file) is on the path (`tests/bc_java/ErsInterop.java`).
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

#[path = "ber_common/mod.rs"]
mod ber_common;
#[path = "tsp_common/mod.rs"]
mod common;

use std::process::{Command, Output};

use bouncycastle_core::traits::PrivateKey;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, OID};
use bouncycastle_pkix::ers::{ArchiveTimeStampBuilder, ERSError, EvidenceRecord};
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA512};
use bouncycastle_pkix::tsp::{MessageImprint, TSTInfo, TimeStampReq};
use bouncycastle_pkix::x509::Certificate;
use common::{POLICY, Tsa, TsaPrivateKey, hex, pem_der, token};

fn fixture_tsa() -> Tsa {
    let certificate = pem_der(common::TSA_EC_CERTIFICATE);
    let pk = Certificate::from_der(&certificate).unwrap().public_key().unwrap();
    let sk = TsaPrivateKey::from_bytes(&hex(common::TSA_EC_PRIVATE_KEY)).unwrap();
    Tsa { certificate, pk, sk }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `ErsInterop.java` with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/ErsInterop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

/// The TSA's token over `digest`, carrying its certificate, which bc-java looks for.
fn time_stamp(tsa: &Tsa, algorithm: OID<'static>, digest: &[u8], minute: u8) -> Vec<u8> {
    let request = TimeStampReq::new(MessageImprint::new(algorithm, digest));
    let time = GeneralizedTime::new(2026, 12, 11, 9, minute, 0, 0).unwrap();
    let serial = [minute + 1];
    let info = TSTInfo::for_request(&request, POLICY, Int::new(&serial).unwrap(), time).unwrap();
    token::<SHA256>(tsa, &info, true)
}

/// bc-java accepts the records made here: an object's and a group's in one tree, the
/// object's after one time-stamp renewal and after two, and after a hash-tree renewal to
/// SHA-512.
#[test]
fn records_made_here_validate_with_bc_java() {
    let tsa = fixture_tsa();
    let certificate = to_hex(&tsa.certificate);
    let group: [&[u8]; 3] = [b"contract", b"annex", b"signature"];
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_object(&b"one"[..]).unwrap();
    let object_index = builder.add_data_object(&b"two"[..]).unwrap();
    let group_index = builder.add_data_group(&group).unwrap();
    builder.add_data_object(&b"four"[..]).unwrap();
    builder.add_data_object(&b"five"[..]).unwrap();
    let token = time_stamp(&tsa, ID_SHA256, &builder.root_hash().unwrap(), 0);

    let validate = |record: &[u8], objects: &[&[u8]]| {
        let record = to_hex(record);
        let mut args = vec!["verify".to_string(), certificate.clone(), record];
        args.extend(objects.iter().map(|object| to_hex(object)));
        bc_java(&args.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let accepted = |record: &[u8], objects: &[&[u8]]| {
        let Some(output) = validate(record, objects) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "valid");
    };

    let for_group = builder.evidence_record(group_index, &token).unwrap();
    accepted(&for_group, &group);
    let first = builder.evidence_record(object_index, &token).unwrap();
    accepted(&first, &[b"two"]);
    // bc-java is looking: another object is refused.
    if let Some(output) = validate(&first, &[b"three"]) {
        assert!(!output.status.success());
    }

    let record = EvidenceRecord::from_ber(&first, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let second = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 1)).unwrap();
    accepted(&second, &[b"two"]);

    // A third archive time-stamp is over the second alone (RFC 4998 Section 5.2).
    let record = EvidenceRecord::from_ber(&second, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let third = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 2)).unwrap();
    accepted(&third, &[b"two"]);

    let record = EvidenceRecord::from_ber(&third, &mut []).unwrap();
    let object = [&b"two"[..]];
    let h = record.hash_tree_renewal_hash(&ID_SHA512, &object).unwrap();
    let fourth =
        record.renew_hash_tree(&ID_SHA512, &object, &time_stamp(&tsa, ID_SHA512, &h, 3)).unwrap();
    accepted(&fourth, &[b"two"]);
}

/// The records bc-java makes, the initial one and after each kind of renewal, are
/// evidence here for the object they were made for, and their time-stamps verify.
#[test]
fn records_made_by_bc_java_verify_here() {
    let tsa = fixture_tsa();
    let Some(output) = bc_java(&["make", &to_hex(&tsa.certificate), common::TSA_EC_PRIVATE_KEY])
    else {
        return;
    };
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let records: Vec<Vec<u8>> = String::from_utf8_lossy(&output.stdout).lines().map(hex).collect();
    assert_eq!(records.len(), 3);
    let shapes: [&[usize]; 3] = [&[1], &[2], &[2, 1]];
    for (der, shape) in records.iter().zip(shapes) {
        let record = EvidenceRecord::from_ber(der, &mut []).unwrap();
        let chains: Vec<usize> =
            record.archive_time_stamp_chains().map(|chain| chain.unwrap().value.len()).collect();
        assert_eq!(chains, shape);
        record.verify_data_objects(&[&b"two"[..]]).unwrap();
        assert_eq!(
            record.verify_data_objects(&[&b"three"[..]]),
            Err(ERSError::DataObjectNotCovered)
        );
        for chain in record.archive_time_stamp_chains() {
            for archive_time_stamp in chain.unwrap().value.iter() {
                let token = archive_time_stamp.unwrap().time_stamp_token().unwrap();
                token.verify_by_certificate(&tsa.certificate).unwrap();
            }
        }
    }
}

/// A record made here and put into BER, every length indefinite or in the long form, is
/// evidence to bc-java as it is here: both hash the DER encoding of a time-stamp and of
/// the chains, so the renewals made over the DER record still cover the one in BER.
#[test]
fn a_record_in_ber_validates_with_bc_java_and_here() {
    let tsa = fixture_tsa();
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_object(&b"one"[..]).unwrap();
    let index = builder.add_data_object(&b"two"[..]).unwrap();
    let token = time_stamp(&tsa, ID_SHA256, &builder.root_hash().unwrap(), 0);
    let first = builder.evidence_record(index, &token).unwrap();
    let record = EvidenceRecord::from_ber(&first, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let second = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 1)).unwrap();
    let record = EvidenceRecord::from_ber(&second, &mut []).unwrap();
    let object = [&b"two"[..]];
    let h = record.hash_tree_renewal_hash(&ID_SHA512, &object).unwrap();
    let third =
        record.renew_hash_tree(&ID_SHA512, &object, &time_stamp(&tsa, ID_SHA512, &h, 2)).unwrap();

    for der in [&second, &third] {
        let ber = ber_common::ber_of(der);
        assert_ne!(&ber, der);
        EvidenceRecord::from_ber(&ber, &mut []).unwrap().verify_data_objects(&object).unwrap();
        let args = ["verify", &to_hex(&tsa.certificate), &to_hex(&ber), &to_hex(b"two")];
        let Some(output) = bc_java(&args) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "valid");
    }
}
