//! bc-java's encodings of CMC's structures, kept in bc-test-data's `pkix/cmc`, which has the
//! program that wrote them (`tests/bc_java/CmcInterop.java`).

use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pkix::asn1::{
    Config, GeneralizedTime, Int, OID, OctetString, decode_from_slice, oid as new_oid,
};
use bouncycastle_pkix::cmc::*;
use bouncycastle_pkix::crmf::{PublicationAction, PublicationMethod};
use bouncycastle_pkix::x509::{CRLReason, GeneralName, Name};

use super::cmc_common;
use cmc_common::{from_hex, reencode, refusal};

/// The `<case> <hex>` lines of `structure`'s file, which are `count`.
fn cases(structure: &str, count: usize) -> Vec<(String, Vec<u8>)> {
    let file = format!("{structure}.txt");
    let cases: Vec<_> = bc_test_data("pkix/cmc", &file)
        .lines()
        .map(|line| {
            let (case, hex) = line.split_once(' ').unwrap_or_else(|| panic!("{file}: {line}"));
            (case.to_string(), from_hex(hex))
        })
        .collect();
    assert_eq!(cases.len(), count, "{file}: expected {count} cases");
    cases
}

#[test]
fn each_structure_is_read_and_written_again() {
    for (structure, count) in [
        ("BodyPartID", 10),
        ("BodyPartPath", 3),
        ("BodyPartReference", 2),
        ("TaggedAttribute", 8),
        ("TaggedCertificationRequest", 2),
        ("TaggedRequest", 4),
        ("TaggedContentInfo", 2),
        ("OtherMsg", 2),
        ("CMCUnsignedData", 2),
        ("PKIData", 5),
        ("PKIResponse", 3),
        ("Control", 54),
    ] {
        for (case, encoding) in cases(structure, count) {
            assert_eq!(reencode(structure, &encoding), Ok(encoding), "{structure} {case}");
        }
    }
}

/// A control as RFC 5272 or RFC 6402 had it is read, and written as RFC 10002 has it.
#[test]
fn an_earlier_form_is_read_and_written_as_the_present_one() {
    let controls = cases("Control", 54);
    for (case, encoding) in cases("EarlierControl", 3) {
        let (_, now) = controls.iter().find(|(name, _)| *name == case).unwrap();
        assert_ne!(&encoding, now, "{case}");
        assert_eq!(reencode("Control", &encoding).as_ref(), Ok(now), "{case}");
    }
}

#[test]
fn what_rfc_10002_does_not_allow_is_refused() {
    for (case, encoding) in cases("Refused", 10) {
        let structure = case.split_once('-').unwrap().0;
        assert_eq!(reencode(structure, &encoding), Err(refusal(&case)), "{case}");
    }
    for (case, encoding) in cases("RefusedControl", 15) {
        assert_eq!(reencode("Control", &encoding), Err(refusal(&case)), "{case}");
    }
}

/// The control of `case` in `controls`, as a `T`.
fn read<'a, T: Control<'a>>(controls: &'a [(String, Vec<u8>)], case: &str) -> T {
    let (_, encoding) = controls.iter().find(|(name, _)| name == case).unwrap();
    let control = decode_from_slice::<TaggedAttribute<'_>>(encoding, &Config::DER).unwrap();
    control.value::<T>().unwrap().unwrap()
}

/// What each field holds of what `CmcInterop.java` put in it: two fields of one type in each
/// other's place would be read and written again octet for octet.
#[test]
fn each_field_has_its_value() {
    let controls = cases("Control", 54);
    let controls = &controls[..];
    let run = |first: u8, len: u8| (first..first + len).collect::<Vec<u8>>();
    let (sha256, hmac): (OID<'_>, OID<'_>) =
        (new_oid!("2.16.840.1.101.3.4.2.1"), new_oid!("1.2.840.113549.2.9"));
    let (serial, uri) = (Int::new(&[0x12, 0x34]).unwrap(), "http://example.org/crl");
    let time = from_hex("180f32303237303230333034303530365a");
    let time = decode_from_slice::<GeneralizedTime>(&time, &Config::DER).unwrap();
    let is_issuer = |name: &Name<'_>| name.to_string().contains("ca.example.org");
    let id = BodyPartID;
    let reference = |n| Ok(BodyPartReference::BodyPartID(BodyPartID(n)));

    let status: CMCStatusInfo<'_> = read(controls, "statusInfo-failed");
    assert_eq!(status.cmc_status, CMCStatus::FAILED);
    assert!(status.body_list.iter().eq([Ok(id(201)), Ok(id(102))]));
    assert_eq!(status.status_string.unwrap().as_str(), "no");
    assert_eq!(status.other_info, Some(OtherInfo::failInfo(CMCFailInfo::BAD_IDENTITY)));
    let status: CMCStatusInfoV2<'_> = read(controls, "statusInfoV2-path");
    assert_eq!(status.cmc_status, CMCStatus::PARTIAL);
    let path = [id(2), id(201)];
    let path = Ok(BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&path)));
    assert!(status.body_list.iter().eq([path, reference(3)]));
    assert_eq!(status.status_string.unwrap().as_str(), "more later");
    let Some(OtherInfoV2::pendInfo(pend)) = status.other_info else { panic!() };
    assert_eq!((pend.pend_token.as_bytes(), pend.pend_time), (&b"pend"[..], time.clone()));
    let status: CMCStatusInfoV2<'_> = read(controls, "statusInfoV2-extended");
    let Some(OtherInfoV2::extendedFailInfo(info)) = status.other_info else { panic!() };
    assert_eq!(info.fail_info_oid, new_oid!("1.3.6.1.4.1.22554.999.1"));
    assert_eq!(info.fail_info_value.raw(), [2, 1, 7]);

    let add: AddExtensions<'_> = read(controls, "addExtensions");
    assert_eq!(add.pki_data_reference, id(2));
    assert!(add.cert_references.iter().eq([Ok(id(201)), Ok(id(301))]));
    assert!(add.extensions.iter().next().unwrap().unwrap().critical);

    let pop: EncryptedPOP<'_> = read(controls, "encryptedPOP-crm");
    assert_eq!(pop.request.value.body_part_id(), Ok(id(201)));
    let (_, request) = &cases("TaggedRequest", 4)[1];
    assert_eq!(pop.request.raw, request);
    assert_eq!(pop.cms.content_type, new_oid!("1.2.840.113549.1.7.3"));
    assert_eq!((&pop.the_pop_alg_id.algorithm, &pop.witness_alg_id.algorithm), (&hmac, &sha256));
    assert_eq!(pop.witness.as_bytes(), run(0x60, 32));
    let pop: DecryptedPOP<'_> = read(controls, "decryptedPOP");
    assert_eq!((pop.body_part_id, &pop.the_pop_alg_id.algorithm), (id(201), &hmac));
    assert_eq!(pop.the_pop.as_bytes(), run(0x61, 32));
    let witness: LraPopWitness<'_> = read(controls, "lraPOPWitness");
    assert_eq!(witness.pki_data_bodyid, BodyPartID::CURRENT);
    assert!(witness.body_ids.iter().eq([Ok(id(201)), Ok(id(301))]));
    let proof: IdentityProofV2<'_> = read(controls, "identityProofV2");
    assert_eq!((&proof.proof_alg_id.algorithm, &proof.mac_alg_id.algorithm), (&sha256, &hmac));
    assert_eq!(proof.witness.as_bytes(), run(5, 32));
    let link: PopLinkWitnessV2<'_> = read(controls, "popLinkWitnessV2");
    assert_eq!(
        (&link.key_gen_algorithm.algorithm, &link.mac_algorithm.algorithm),
        (&sha256, &hmac)
    );
    assert_eq!(link.witness.as_bytes(), run(4, 32));
    assert_eq!(read::<IdentityProof<'_>>(controls, "identityProof").0.as_bytes(), run(0x40, 20));
    assert_eq!(read::<PopLinkWitness<'_>>(controls, "popLinkWitness").0.as_bytes(), run(0x41, 20));

    let get: GetCert<'_> = read(controls, "getCert");
    assert!(matches!(&get.issuer_name, GeneralName::DirectoryName(name) if is_issuer(name)));
    assert_eq!(get.serial_number, serial);
    let get: GetCRL<'_> = read(controls, "getCRL-all");
    assert!(is_issuer(&get.issuer_name));
    assert!(format!("{:?}", get.crl_name.unwrap()).contains(uri));
    assert_eq!(get.time, Some(time.clone()));
    // keyCompromise (1) and superseded (4).
    let reasons = get.reasons.unwrap();
    assert!((0..9).filter(|bit| reasons.0.is_set(*bit)).eq([1, 4]));
    let revoke: RevokeRequest<'_> = read(controls, "revokeRequest-all");
    assert!(is_issuer(&revoke.issuer_name));
    assert_eq!((revoke.serial_number, revoke.reason), (serial.clone(), CRLReason::KeyCompromise));
    assert_eq!(revoke.invalidity_date, Some(time));
    assert_eq!(revoke.shared_secret, Some(OctetString::new(b"secret")));
    assert_eq!(revoke.comment.unwrap().as_str(), "lost");
    let accepted: CMCCertId<'_> = read(controls, "confirmCertAcceptance");
    assert!(is_issuer(&accepted.0.issuer));
    assert_eq!(accepted.0.serial_number, serial);

    let anchors: PublishTrustAnchors<'_> = read(controls, "trustedAnchors");
    assert_eq!(anchors.seq_number, Int::new(&[9]).unwrap());
    assert_eq!(anchors.hash_algorithm.algorithm, sha256);
    let (first, second) = (run(1, 32), run(2, 32));
    assert!(anchors.anchor_hashes.iter().eq([&first, &second].map(|h| Ok(OctetString::new(h)))));
    let publish: CMCPublicationInfo<'_> = read(controls, "publishCert");
    assert_eq!(publish.hash_alg.algorithm, sha256);
    assert!(publish.cert_hashes.iter().eq([Ok(OctetString::new(&run(3, 32)))]));
    assert_eq!(publish.pub_info.action, PublicationAction::pleasePublish);
    let location = publish.pub_info.pub_infos.unwrap().iter().next().unwrap().unwrap();
    assert_eq!(location.pub_method, PublicationMethod::web);
    let change: ModCertTemplate<'_> = read(controls, "modCertTemplate-remove");
    assert!(change.pki_data_reference.iter().eq([Ok(id(1)), Ok(id(2))]));
    assert!(change.cert_references.iter().eq([Ok(id(201)), Ok(id(301))]));
    assert!(!change.replace);
    assert!(change.cert_template.subject.unwrap().to_string().contains("new.example.org"));
    assert!(read::<ModCertTemplate<'_>>(controls, "modCertTemplate").replace);
    let processed: ControlsProcessed<'_> = read(controls, "controlProcessed");
    assert_eq!(processed.body_list.iter().next(), Some(reference(101)));
    let change: ChangeSubjectName<'_> = read(controls, "changeSubjectName");
    assert!(change.subject.unwrap().to_string().contains("new.example.org"));
    assert_eq!(change.subject_alt.unwrap().0.len(), 1);
}
