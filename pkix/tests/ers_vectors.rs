//! Evidence records made by others, from bc-test-data/tsp: those of an ERS test tool over
//! the 19 octets of `BIN.bin` (one archive time-stamp, a time-stamp renewal, and hash-tree
//! renewals), and the BSI TR-ESOR C.2 records, three good and three spoiled, whose data
//! object is not in the repository and which are checked for consistency alone.
#![cfg(feature = "rsa")]

use std::path::PathBuf;

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::cms::CMSError;
use bouncycastle_pkix::ers::{ERSError, EvidenceRecord, MAX_HASH_LIST_LEN};
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA384, ID_SHA512};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, VerifierPolicy};
use bouncycastle_pkix::tsp::TSPError;
use bouncycastle_pkix::x509::oid as x509_oid;

const TOOL: &str = "20170316_Testdaten/Testdaten_ERS-Testool/rfc4998";
const BSI: &str = "20170316_Testdaten/BSI TR-ESOR C.2 TestData";

/// `bc-test-data/tsp/<rel>`, or `None` if bc-test-data is not cloned beside the repository.
fn read(rel: &str) -> Option<Vec<u8>> {
    let root = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../bc-test-data/tsp"));
    if !root.is_dir() {
        eprintln!("warning: bc-test-data not found at {}; skipping", root.display());
        return None;
    }
    let path = root.join(rel);
    Some(std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// The number of archive time-stamps in each chain.
fn shape(record: &EvidenceRecord<'_>) -> Vec<usize> {
    record.archive_time_stamp_chains().map(|chain| chain.unwrap().value.len()).collect()
}

/// The test tool's records are evidence for `BIN.bin` and for nothing else, they encode
/// back to what was read, and every time-stamp's signature verifies under the certificate
/// its token carries.
#[test]
fn the_test_tool_records_verify() {
    let cases: [(&str, &str, &[usize]); 5] = [
        ("BIN_ER.ers", "BIN.bin", &[1]),
        ("1Chain1ATS/BIN_ER.ers", "1Chain1ATS/BIN.bin", &[1]),
        ("1Chain2ATS/BIN_ER.ers", "1Chain2ATS/BIN.bin", &[2]),
        ("1Chain2ATS/testRenewal.ers", "1Chain2ATS/BIN.bin", &[2, 1]),
        ("2Chains3ATS/BIN_ER.ers", "2Chains3ATS/BIN.bin", &[2, 1]),
    ];
    for (record, data, chains) in cases {
        let at = |rel: &str| match rel.contains('/') {
            true => format!("{TOOL}/{rel}"),
            false => rel.to_string(),
        };
        let (Some(der), Some(data)) = (read(&at(record)), read(&at(data))) else { return };
        let record_name = record;
        let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
        assert_eq!(record.version, 1, "{record_name}");
        assert_eq!(shape(&record), chains, "{record_name}");
        #[cfg(feature = "alloc")]
        assert_eq!(record.encode().unwrap(), der, "{record_name}");

        record.verify_data_objects(&[&data[..]]).unwrap();
        record.verify_data_objects::<&[u8]>(&[]).unwrap();
        // The first list has the hash value of another object beside this one's.
        #[cfg(feature = "alloc")]
        assert_eq!(record.verify_data_group(&[&data[..]]), Err(ERSError::NotTheDataGroup));
        let mut other = data.clone();
        other[0] ^= 1;
        assert_eq!(record.verify_data_objects(&[&other[..]]), Err(ERSError::DataObjectNotCovered));
        assert_eq!(
            record.verify_data_objects(&[&data[..], &other[..]]),
            Err(ERSError::DataObjectNotCovered)
        );

        for (chain_index, chain) in record.archive_time_stamp_chains().enumerate() {
            for archive_time_stamp in chain.unwrap().value.iter() {
                let token = archive_time_stamp.unwrap().time_stamp_token().unwrap();
                let signed_data = token.signed_data();
                let certificate =
                    signed_data.find_certificate(&token.signer_info().sid).unwrap().unwrap();
                let mut certificate_der = vec![0u8; 4096];
                let len = certificate.encode_out(&mut certificate_der).unwrap();
                let certificate_der = &certificate_der[..len];
                let verified = token.verify_by_certificate(certificate_der);
                // The hash-tree renewal of `testRenewal.ers` has a time-stamp signed with
                // RSA over SHA-1, which a verifier accepts only under a policy that
                // allows it.
                match (record_name, chain_index) {
                    ("1Chain2ATS/testRenewal.ers", 1) => {
                        assert_eq!(
                            verified,
                            Err(TSPError::CMS(CMSError::PKIX(PKIXError::NotAcceptedByPolicy))),
                            "{record_name}"
                        );
                        let allowing = AnyKeyVerifierProvider::from_certificate(&certificate)
                            .unwrap()
                            .with_policy(VerifierPolicy::new().allow_sha1_with_rsa())
                            .unwrap();
                        token.verify(certificate_der, &allowing).unwrap();
                        // A list of signatures has to name it as well.
                        let listed = [x509_oid::SHA256_WITH_RSA_ENCRYPTION];
                        let narrowed = AnyKeyVerifierProvider::from_certificate(&certificate)
                            .unwrap()
                            .with_policy(
                                VerifierPolicy::new()
                                    .allow_sha1_with_rsa()
                                    .with_signatures(&listed),
                            )
                            .unwrap();
                        assert!(token.verify(certificate_der, &narrowed).is_err());
                    }
                    _ => verified.unwrap(),
                }
            }
        }
    }
}

/// What the records' archive time-stamps say of themselves: the digest algorithm of each
/// chain, among the record's `digestAlgorithms`, and the last one.
#[test]
fn the_test_tool_records_name_their_algorithms() {
    let Some(der) = read(&format!("{TOOL}/2Chains3ATS/BIN_ER.ers")) else { return };
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    let named: Vec<_> =
        record.digest_algorithms.iter().map(|algorithm| algorithm.unwrap().algorithm).collect();
    assert_eq!(named, [ID_SHA256, ID_SHA512]);
    let used: Vec<_> = record
        .archive_time_stamp_chains()
        .map(|chain| {
            let first = chain.unwrap().value.iter().next().unwrap().unwrap();
            first.hashtree_digest_algorithm().unwrap().algorithm
        })
        .collect();
    assert_eq!(used, [ID_SHA256, ID_SHA512]);
    let last = record.last_archive_time_stamp().unwrap();
    assert_eq!(last.digest_algorithm.unwrap().algorithm, ID_SHA512);
    assert_eq!(last.reduced_hashtree.unwrap().len(), 3);
}

/// The BSI records: the good ones are consistent from the first time-stamp to the last,
/// and each spoiled one is refused for what was spoiled.
#[test]
fn the_bsi_records_are_told_apart() {
    let cases: [(&str, &[usize], Result<(), ERSError>); 6] = [
        ("ER_OK_INIT.ers", &[1], Ok(())),
        ("ER_OK_CHAIN.ers", &[2], Ok(())),
        ("ER_OK_SEQ.ers", &[2, 1], Ok(())),
        ("ER_NOK_INIT.ers", &[1], Err(ERSError::RootHashMismatch)),
        ("ER_NOK_CHAIN.ers", &[2], Err(ERSError::TimeStampNotCovered)),
        ("ER_NOK_SEQ.ers", &[2, 1], Err(ERSError::RootHashMismatch)),
    ];
    for (name, chains, expected) in cases {
        let Some(der) = read(&format!("{BSI}/{name}")) else { return };
        let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
        assert_eq!(shape(&record), chains, "{name}");
        assert_eq!(record.verify_data_objects::<&[u8]>(&[]), expected, "{name}");
    }
    // The third chain is under SHA-384, and the data the records cover is not `BIN.bin`.
    let (Some(der), Some(data)) = (read(&format!("{BSI}/ER_OK_SEQ.ers")), read("BIN.bin")) else {
        return;
    };
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    let last = record.last_archive_time_stamp().unwrap();
    assert_eq!(last.hashtree_digest_algorithm().unwrap().algorithm, ID_SHA384);
    assert_eq!(record.verify_data_objects(&[&data[..]]), Err(ERSError::DataObjectNotCovered));
}

/// A record that is cut short, or followed by anything, does not decode; one whose
/// time-stamp is not a signed-data is refused when the time-stamp is read.
#[test]
fn a_damaged_record_is_refused() {
    let Some(der) = read("BIN_ER.ers") else { return };
    assert!(matches!(
        EvidenceRecord::from_ber(&der[..der.len() - 1], &mut []),
        Err(ERSError::ASN1(_))
    ));
    let mut longer = der.clone();
    longer.push(0);
    assert!(matches!(EvidenceRecord::from_ber(&longer, &mut []), Err(ERSError::ASN1(_))));

    // id-signedData's last arc, 2, made 1: id-data.
    let signed_data = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    let at = der.windows(signed_data.len()).position(|w| w == signed_data).unwrap();
    let mut spoiled = der.clone();
    spoiled[at + signed_data.len() - 1] = 0x01;
    let record = EvidenceRecord::from_ber(&spoiled, &mut []).unwrap();
    assert!(matches!(record.verify_data_objects::<&[u8]>(&[]), Err(ERSError::TSP(_))));
    let last = record.last_archive_time_stamp().unwrap();
    assert!(matches!(last.time_stamp_token(), Err(ERSError::TSP(TSPError::CMS(_)))));
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    match len {
        0..0x80 => out.push(len as u8),
        0x80..0x100 => out.extend([0x81, len as u8]),
        _ => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(contents);
    out
}

/// A hash value list of [`MAX_HASH_LIST_LEN`] values is hashed in every build, and a longer
/// one only with `alloc`: under a test-tool record's time-stamp, either gets as far as
/// finding that its root is not the time-stamped one.
#[test]
fn a_long_list_needs_alloc() {
    let Some(der) = read(&format!("{TOOL}/1Chain1ATS/BIN_ER.ers")) else { return };
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    let stamped = record.last_archive_time_stamp().unwrap();
    let algorithm = stamped.hashtree_digest_algorithm().unwrap().algorithm;
    let len = [(ID_SHA256, 32), (ID_SHA384, 48), (ID_SHA512, 64)]
        .into_iter()
        .find_map(|(id, len)| (id == algorithm).then_some(len))
        .unwrap();
    let with_list_of = |count: usize| {
        let values: Vec<u8> = (0..count).flat_map(|i| tlv(0x04, &vec![i as u8; len])).collect();
        let lists = tlv(0xA2, &tlv(0x30, &values));
        let archive_time_stamp = tlv(0x30, &[&lists[..], stamped.time_stamp.raw].concat());
        let algorithms = tlv(0x30, &tlv(0x30, &tlv(0x06, algorithm.as_bytes())));
        let chains = tlv(0x30, &tlv(0x30, &archive_time_stamp));
        tlv(0x30, &[tlv(0x02, &[1]), algorithms, chains].concat())
    };
    let verify = |count: usize| {
        let der = with_list_of(count);
        EvidenceRecord::from_ber(&der, &mut []).unwrap().verify_data_objects::<&[u8]>(&[])
    };
    assert_eq!(verify(MAX_HASH_LIST_LEN), Err(ERSError::RootHashMismatch));
    let longer = match cfg!(feature = "alloc") {
        true => ERSError::RootHashMismatch,
        false => ERSError::HashListTooLong,
    };
    assert_eq!(verify(MAX_HASH_LIST_LEN + 1), Err(longer));
}
