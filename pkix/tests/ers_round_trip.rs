//! An archive made here, end to end: data objects and groups under one time-stamp, an
//! evidence record for each, both renewals, and what verification refuses.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

#[path = "ber_common/mod.rs"]
mod ber_common;
#[path = "tsp_common/mod.rs"]
mod common;

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_pkix::asn1::{GeneralizedTime, Int, OID};
use bouncycastle_pkix::ers::{
    ArchiveTimeStamp, ArchiveTimeStampBuilder, DataObject, ERSError, EvidenceRecord,
};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA256, ID_SHA512};
use bouncycastle_pkix::tsp::{MessageImprint, TSTInfo, TimeStampReq};
use common::{POLICY, Tsa, seq, tlv, token, tsa};

/// The TSA's token over `digest` under `algorithm`, at `minute` past nine.
fn time_stamp(tsa: &Tsa, algorithm: OID<'static>, digest: &[u8], minute: u8) -> Vec<u8> {
    let request = TimeStampReq::new(MessageImprint::new(algorithm, digest));
    let time = GeneralizedTime::new(2026, 12, 11, 9, minute, 0, 0).unwrap();
    let serial = [minute + 1];
    let info = TSTInfo::for_request(&request, POLICY, Int::new(&serial).unwrap(), time);
    token::<SHA256>(tsa, &info.unwrap(), false)
}

const OBJECTS: [&[u8]; 5] = [b"one", b"two", b"three", b"four", b"five"];

/// A tree over one to five objects: each object's record is evidence for it and for no
/// other, encodes as it was read, and carries a token the TSA's certificate verifies.
#[test]
fn each_object_of_a_tree_has_its_record() {
    let tsa = tsa();
    for count in 1..=OBJECTS.len() {
        let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
        for (index, object) in OBJECTS.iter().take(count).enumerate() {
            assert_eq!(builder.add_data_object(*object).unwrap(), index);
        }
        let root = builder.root_hash().unwrap();
        assert_eq!(root.len(), 32);
        let token = time_stamp(&tsa, ID_SHA256, &root, 0);
        for (index, object) in OBJECTS.iter().take(count).enumerate() {
            let der = builder.evidence_record(index, &token).unwrap();
            let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
            assert_eq!(record.encode().unwrap(), der);
            let mut out = vec![0xFFu8; der.len() + 3];
            assert_eq!(record.encode_out(&mut out).unwrap(), der.len());
            assert_eq!(&out[der.len()..], [0, 0, 0]);
            assert!(matches!(record.encode_out(&mut out[..der.len() - 1]), Err(ERSError::ASN1(_))));

            record.verify_data_objects(&[*object]).unwrap();
            assert_eq!(
                record.verify_data_objects(&[&b"absent"[..]]),
                Err(ERSError::DataObjectNotCovered)
            );
            // The first list of an object in a tree has the node beside it, here another
            // object's hash value: the record is evidence for that one too.
            if count > 1 && (index ^ 1) < count {
                record.verify_data_objects(&[OBJECTS[index ^ 1]]).unwrap();
            }

            let last = record.last_archive_time_stamp().unwrap();
            assert_eq!(last.encode().unwrap(), builder.archive_time_stamp(index, &token).unwrap());
            last.time_stamp_token().unwrap().verify_by_certificate(&tsa.certificate).unwrap();
            // Alone under the time-stamp, an object needs no hash tree, and is then the
            // whole of its group.
            assert_eq!(last.reduced_hashtree.is_none(), count == 1);
            assert_eq!(last.digest_algorithm.is_none(), count == 1);
            match count {
                1 => record.verify_data_group(&[*object]).unwrap(),
                _ => {
                    assert_eq!(record.verify_data_group(&[*object]), Err(ERSError::NotTheDataGroup))
                }
            }
        }
    }
}

/// With one object the root is its hash, and with two the hash of both in ascending order.
#[test]
fn the_root_is_what_rfc_4998_section_4_2_says() {
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_object(&b"one"[..]).unwrap();
    assert_eq!(builder.root_hash().unwrap(), SHA256::hash(b"one"));
    builder.add_data_object(&b"two"[..]).unwrap();
    let mut pair = [SHA256::hash(b"one"), SHA256::hash(b"two")];
    pair.sort();
    assert_eq!(builder.root_hash().unwrap(), SHA256::hash(&pair.concat()));
}

/// A group beside single objects: the group's record is evidence for all of its members
/// and for any of them, shows that they are the whole group, and refuses a group with one
/// more or one fewer.
#[test]
fn a_group_is_verified_as_a_group() {
    let tsa = tsa();
    let group: [&[u8]; 3] = [b"contract", b"annex", b"signature"];
    for others in 0..3usize {
        let mut builder = ArchiveTimeStampBuilder::new(ID_SHA512).unwrap();
        OBJECTS.iter().take(others).for_each(|object| {
            builder.add_data_object(*object).unwrap();
        });
        let index = builder.add_data_group(&group).unwrap();
        assert_eq!(index, others);
        let token = time_stamp(&tsa, ID_SHA512, &builder.root_hash().unwrap(), 0);
        let der = builder.evidence_record(index, &token).unwrap();
        let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();

        record.verify_data_group(&group).unwrap();
        record.verify_data_group(&[group[2], group[0], group[1]]).unwrap();
        record.verify_data_objects(&group[..1]).unwrap();
        assert_eq!(record.verify_data_group(&group[..2]), Err(ERSError::NotTheDataGroup));
        let more = [group[0], group[1], group[2], b"other"];
        assert_eq!(record.verify_data_group(&more), Err(ERSError::DataObjectNotCovered));
        let first = record.last_archive_time_stamp().unwrap().reduced_hashtree.unwrap();
        assert_eq!(first.iter().next().unwrap().unwrap().len(), 3);
    }
    // A group of one is an object.
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_group(&[&b"one"[..]]).unwrap();
    assert_eq!(builder.root_hash().unwrap(), SHA256::hash(b"one"));
}

/// An object that is read in pieces, and one that cannot be read.
struct Pieces(&'static [u8], bool);

impl DataObject for Pieces {
    fn for_each_piece(&self, each: &mut dyn FnMut(&[u8])) -> Result<(), ERSError> {
        self.0.chunks(2).for_each(each);
        if self.1 { Err(ERSError::DataObjectUnreadable) } else { Ok(()) }
    }
}

#[test]
fn a_data_object_is_read_in_pieces() {
    let tsa = tsa();
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_object(Pieces(b"a longer object", false)).unwrap();
    builder.add_data_object(b"two".to_vec()).unwrap();
    builder.add_data_object(*b"three").unwrap();
    assert_eq!(
        builder.add_data_object(Pieces(b"unreadable", true)),
        Err(ERSError::DataObjectUnreadable)
    );
    assert_eq!(
        builder.add_data_group(&[Pieces(b"unreadable", true)]),
        Err(ERSError::DataObjectUnreadable)
    );
    let token = time_stamp(&tsa, ID_SHA256, &builder.root_hash().unwrap(), 0);
    let der = builder.evidence_record(0, &token).unwrap();
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    record.verify_data_objects(&[&b"a longer object"[..]]).unwrap();
    record.verify_data_objects(&[Pieces(b"a longer object", false)]).unwrap();
    assert_eq!(
        record.verify_data_objects(&[Pieces(b"a longer object", true)]),
        Err(ERSError::DataObjectUnreadable)
    );
    let der = builder.evidence_record(1, &token).unwrap();
    EvidenceRecord::from_ber(&der, &mut [])
        .unwrap()
        .verify_data_objects(&[b"two".to_vec()])
        .unwrap();
    let der = builder.evidence_record(2, &token).unwrap();
    EvidenceRecord::from_ber(&der, &mut []).unwrap().verify_data_objects(&[*b"three"]).unwrap();
}

/// What the builder refuses.
#[test]
fn the_builder_refuses_what_it_cannot_make() {
    let tsa = tsa();
    // MD5.
    let md5 = bouncycastle_pkix::asn1::oid!("1.2.840.113549.2.5");
    assert!(matches!(ArchiveTimeStampBuilder::new(md5), Err(ERSError::UnsupportedDigestAlgorithm)));
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    assert!(matches!(builder.root_hash(), Err(ERSError::InvalidForCreation(_))));
    assert!(matches!(builder.add_data_group::<&[u8]>(&[]), Err(ERSError::InvalidForCreation(_))));
    builder.add_data_object(OBJECTS[0]).unwrap();
    builder.add_data_object(OBJECTS[1]).unwrap();
    let root = builder.root_hash().unwrap();
    let good = time_stamp(&tsa, ID_SHA256, &root, 0);
    assert!(matches!(builder.evidence_record(2, &good), Err(ERSError::InvalidForCreation(_))));
    // A token over something else, a token under another hash, and what is no token.
    let over_other = time_stamp(&tsa, ID_SHA256, &SHA256::hash(b"other"), 0);
    assert_eq!(builder.evidence_record(0, &over_other), Err(ERSError::RootHashMismatch));
    let under_other = time_stamp(&tsa, ID_SHA512, &SHA512::hash(b"other"), 0);
    assert_eq!(builder.evidence_record(0, &under_other), Err(ERSError::DigestAlgorithmMismatch));
    assert!(matches!(builder.archive_time_stamp(0, &good[..9]), Err(ERSError::ASN1(_))));
    let not_signed = seq(&[&tlv(0x06, &[0x2A, 0x03]), &tlv(0xA0, &tlv(0x05, &[]))]);
    assert!(matches!(builder.archive_time_stamp(0, &not_signed), Err(ERSError::TSP(_))));
}

/// The record of `OBJECTS[1]` in a tree of three, time-stamped at minute 0.
fn initial(tsa: &Tsa) -> Vec<u8> {
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    OBJECTS.iter().take(3).for_each(|object| {
        builder.add_data_object(*object).unwrap();
    });
    let token = time_stamp(tsa, ID_SHA256, &builder.root_hash().unwrap(), 0);
    builder.evidence_record(1, &token).unwrap()
}

fn shape(record: &EvidenceRecord<'_>) -> Vec<usize> {
    record.archive_time_stamp_chains().map(|chain| chain.unwrap().value.len()).collect()
}

/// Time-stamp renewal, twice: each new archive time-stamp is over the time-stamp before
/// it and joins the chain, and the record stays evidence for the object.
#[test]
fn time_stamp_renewal_extends_the_chain() {
    let tsa = tsa();
    let first = initial(&tsa);
    let record = EvidenceRecord::from_ber(&first, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let before = record.last_archive_time_stamp().unwrap();
    assert_eq!(h, SHA256::hash(before.time_stamp.raw));

    let second = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 1)).unwrap();
    let record = EvidenceRecord::from_ber(&second, &mut []).unwrap();
    assert_eq!(shape(&record), [2]);
    record.verify_data_objects(&[OBJECTS[1]]).unwrap();
    let last = record.last_archive_time_stamp().unwrap();
    assert!(last.reduced_hashtree.is_none() && last.digest_algorithm.is_none());
    assert_eq!(last.hashtree_digest_algorithm().unwrap().algorithm, ID_SHA256);

    let h = record.time_stamp_renewal_hash().unwrap();
    let third = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 2)).unwrap();
    let record = EvidenceRecord::from_ber(&third, &mut []).unwrap();
    assert_eq!(shape(&record), [3]);
    assert_eq!(record.digest_algorithms.len(), 1);
    record.verify_data_objects(&[OBJECTS[1]]).unwrap();
    assert_eq!(record.verify_data_objects(&[OBJECTS[2]]), Err(ERSError::DataObjectNotCovered));

    // A token over the time-stamp before the last, or under another hash, is refused.
    let stale = time_stamp(&tsa, ID_SHA256, &h, 3);
    let renewed = EvidenceRecord::from_ber(&third, &mut []).unwrap();
    let h = renewed.time_stamp_renewal_hash().unwrap();
    assert_ne!(stale, time_stamp(&tsa, ID_SHA256, &h, 3));
    assert_eq!(renewed.renew_time_stamp(&stale), Err(ERSError::RootHashMismatch));
    let other = time_stamp(&tsa, ID_SHA512, &SHA512::hash(b"x"), 3);
    assert_eq!(renewed.renew_time_stamp(&other), Err(ERSError::DigestAlgorithmMismatch));
}

/// Hash-tree renewal to SHA-512 after a time-stamp renewal, then a time-stamp renewal of
/// the new chain: the time-stamped value is H(H(d) + H(chains)), the record names both
/// algorithms, and it stays evidence for the object and no other.
#[test]
fn hash_tree_renewal_begins_a_chain() {
    let tsa = tsa();
    let first = initial(&tsa);
    let record = EvidenceRecord::from_ber(&first, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let second = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 1)).unwrap();
    let record = EvidenceRecord::from_ber(&second, &mut []).unwrap();

    let object = [OBJECTS[1]];
    let h = record.hash_tree_renewal_hash(&ID_SHA512, &object).unwrap();
    // The chains so far, as the ArchiveTimeStampSequence they are in the record.
    let sequence = record.archive_time_stamp_sequence.clone();
    let mut chains = vec![0u8; second.len()];
    let chains = bouncycastle_pkix::asn1::encode_to_slice(&sequence, &mut chains).unwrap().to_vec();
    assert!(second.ends_with(&chains));
    let expected = SHA512::hash(&[SHA512::hash(OBJECTS[1]), SHA512::hash(&chains)].concat());
    assert_eq!(h, expected);

    let third =
        record.renew_hash_tree(&ID_SHA512, &object, &time_stamp(&tsa, ID_SHA512, &h, 2)).unwrap();
    let record = EvidenceRecord::from_ber(&third, &mut []).unwrap();
    assert_eq!(shape(&record), [2, 1]);
    let named: Vec<_> =
        record.digest_algorithms.iter().map(|algorithm| algorithm.unwrap().algorithm).collect();
    assert_eq!(named, [ID_SHA256, ID_SHA512]);
    record.verify_data_objects(&object).unwrap();
    record.verify_data_group(&object).unwrap_err();
    assert_eq!(record.verify_data_objects(&[OBJECTS[0]]), Err(ERSError::DataObjectNotCovered));

    let h = record.time_stamp_renewal_hash().unwrap();
    let last = record.last_archive_time_stamp().unwrap();
    assert_eq!(h, SHA512::hash(last.time_stamp.raw));
    let fourth = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA512, &h, 3)).unwrap();
    let record = EvidenceRecord::from_ber(&fourth, &mut []).unwrap();
    assert_eq!(shape(&record), [2, 2]);
    assert_eq!(record.digest_algorithms.len(), 2);
    record.verify_data_objects(&object).unwrap();

    // What a hash-tree renewal refuses: no objects, an object the record is not evidence
    // for, an unknown hash, and a token over another object's value.
    let none: [&[u8]; 0] = [];
    assert!(matches!(
        record.hash_tree_renewal_hash(&ID_SHA512, &none),
        Err(ERSError::InvalidForCreation(_))
    ));
    assert_eq!(
        record.hash_tree_renewal_hash(&ID_SHA512, &[OBJECTS[0]]),
        Err(ERSError::DataObjectNotCovered)
    );
    let md5 = bouncycastle_pkix::asn1::oid!("1.2.840.113549.2.5");
    assert_eq!(
        record.hash_tree_renewal_hash(&md5, &object),
        Err(ERSError::UnsupportedDigestAlgorithm)
    );
    let stale = time_stamp(&tsa, ID_SHA512, &expected, 4);
    assert_eq!(
        record.renew_hash_tree(&ID_SHA512, &object, &stale),
        Err(ERSError::RootHashMismatch)
    );
}

/// A group's hash-tree renewal: the new chain's first list is the members' new values.
#[test]
fn hash_tree_renewal_of_a_group() {
    let tsa = tsa();
    let group: [&[u8]; 3] = [b"contract", b"annex", b"signature"];
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_object(OBJECTS[0]).unwrap();
    let index = builder.add_data_group(&group).unwrap();
    let token = time_stamp(&tsa, ID_SHA256, &builder.root_hash().unwrap(), 0);
    let first = builder.evidence_record(index, &token).unwrap();
    let record = EvidenceRecord::from_ber(&first, &mut []).unwrap();

    let h = record.hash_tree_renewal_hash(&ID_SHA512, &group).unwrap();
    let second =
        record.renew_hash_tree(&ID_SHA512, &group, &time_stamp(&tsa, ID_SHA512, &h, 1)).unwrap();
    let record = EvidenceRecord::from_ber(&second, &mut []).unwrap();
    assert_eq!(shape(&record), [1, 1]);
    record.verify_data_group(&group).unwrap();
    record.verify_data_objects(&group[1..2]).unwrap();
    assert_eq!(record.verify_data_objects(&[OBJECTS[0]]), Err(ERSError::DataObjectNotCovered));
    let lists = record.last_archive_time_stamp().unwrap().reduced_hashtree.unwrap();
    assert_eq!(lists.len(), 1);
    assert_eq!(lists.iter().next().unwrap().unwrap().len(), 3);
}

/// The DER of a record of one chain of the given archive time-stamps.
fn record_of(version: u8, archive_time_stamps: &[&[u8]]) -> Vec<u8> {
    let algorithms = seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())])]);
    let chain = seq(archive_time_stamps);
    seq(&[&tlv(0x02, &[version]), &algorithms, &seq(&[&chain])])
}

/// An archive time-stamp of the given parts.
fn ats(algorithm: Option<&OID<'_>>, lists: Option<&[&[&[u8]]]>, token: &[u8]) -> Vec<u8> {
    let mut parts = Vec::new();
    if let Some(algorithm) = algorithm {
        parts.push(tlv(0xA0, &tlv(0x06, algorithm.as_bytes())));
    }
    if let Some(lists) = lists {
        let lists: Vec<Vec<u8>> = lists
            .iter()
            .map(|list| tlv(0x30, &list.iter().map(|v| tlv(0x04, v)).collect::<Vec<_>>().concat()))
            .collect();
        parts.push(tlv(0xA2, &lists.concat()));
    }
    parts.push(token.to_vec());
    tlv(0x30, &parts.concat())
}

/// The reduced hash tree of RFC 4998 Section 4.2's example, rht(d2) over three lists with
/// a group and odd levels, put together by hand: lists of two, one and three values, in an
/// order that is not ascending, lead to the root.
#[test]
fn a_hand_made_tree_of_uneven_lists_verifies() {
    let tsa = tsa();
    let h = |data: &[u8]| SHA256::hash(data).to_vec();
    let node = |values: &[&[u8]]| {
        let mut sorted = values.to_vec();
        sorted.sort();
        SHA256::hash(&sorted.concat()).to_vec()
    };
    let (h1, h2, h3) = (h(b"d1"), h(b"d2"), h(b"d3"));
    let (h4, h5) = (h(b"d4"), h(b"d5"));
    let h12 = node(&[&h1, &h2]);
    let h123 = node(&[&h12, &h3]);
    let root = node(&[&h123, &h4, &h5]);
    let token = time_stamp(&tsa, ID_SHA256, &root, 0);

    let lists: [&[&[u8]]; 3] = [&[&h2, &h1], &[&h3], &[&h5, &h4]];
    let der = record_of(1, &[&ats(Some(&ID_SHA256), Some(&lists), &token)]);
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    record.verify_data_objects(&[&b"d2"[..]]).unwrap();
    record.verify_data_group(&[&b"d1"[..], &b"d2"[..]]).unwrap();
    assert_eq!(record.verify_data_objects(&[&b"d3"[..]]), Err(ERSError::DataObjectNotCovered));

    // A first list of one value is that value, added to the next list; it is not taken
    // for a group of one, which the list of the group d1, d2 cut in two would pass for.
    let lists: [&[&[u8]]; 3] = [&[&h2], &[&h1], &[&h3]];
    let token_123 = time_stamp(&tsa, ID_SHA256, &h123, 0);
    let der = record_of(1, &[&ats(None, Some(&lists), &token_123)]);
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    record.verify_data_objects(&[&b"d2"[..]]).unwrap();
    assert_eq!(record.verify_data_group(&[&b"d2"[..]]), Err(ERSError::NotTheDataGroup));

    // Equal values in a list are each hashed.
    let twice = SHA256::hash(&[h1.clone(), h1.clone()].concat());
    let token_twice = time_stamp(&tsa, ID_SHA256, &twice, 0);
    let lists: [&[&[u8]]; 1] = [&[&h1, &h1]];
    let der = record_of(1, &[&ats(None, Some(&lists), &token_twice)]);
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    record.verify_data_objects(&[&b"d1"[..]]).unwrap();
    // As a group, each object is matched to a value of its own.
    record.verify_data_group(&[&b"d1"[..], &b"d1"[..]]).unwrap();
    assert_eq!(record.verify_data_group(&[&b"d1"[..]]), Err(ERSError::NotTheDataGroup));
    let der =
        record_of(1, &[&ats(None, Some(&[&[&h2, &h1]]), &time_stamp(&tsa, ID_SHA256, &h12, 0))]);
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    record.verify_data_group(&[&b"d2"[..], &b"d1"[..]]).unwrap();
    assert_eq!(record.verify_data_group(&[&b"d1"[..], &b"d1"[..]]), Err(ERSError::NotTheDataGroup));
    // No objects are not a group, with a tree or without.
    let none: [&[u8]; 0] = [];
    record.verify_data_objects(&none).unwrap();
    assert_eq!(record.verify_data_group(&none), Err(ERSError::NotTheDataGroup));
    let der = record_of(1, &[&ats(None, None, &time_stamp(&tsa, ID_SHA256, &h1, 0))]);
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    record.verify_data_group(&[&b"d1"[..]]).unwrap();
    assert_eq!(record.verify_data_group(&none), Err(ERSError::NotTheDataGroup));

    // A value that is not of the digest's length is not a hash value.
    for odd in [&h1[..31], &[][..], &[h1.clone(), vec![0]].concat()[..]] {
        let node = SHA256::hash(&[&h1[..], odd].concat());
        let token = time_stamp(&tsa, ID_SHA256, &node, 0);
        let der = record_of(1, &[&ats(None, Some(&[&[&h1, odd]]), &token)]);
        let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
        assert_eq!(record.verify_data_objects(&[&b"d1"[..]]), Err(ERSError::HashValueLength));
        assert_eq!(record.verify_data_objects(&none), Err(ERSError::HashValueLength));
    }
}

/// A renewal whose token is earlier than the last time-stamp, or of a record that does not
/// verify, is refused, and a new tree is not made under SHA-1.
#[test]
fn a_renewal_gives_a_record_that_verifies() {
    let tsa = tsa();
    let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256).unwrap();
    builder.add_data_object(OBJECTS[0]).unwrap();
    let token = time_stamp(&tsa, ID_SHA256, &builder.root_hash().unwrap(), 30);
    let der = builder.evidence_record(0, &token).unwrap();
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();

    let h = record.time_stamp_renewal_hash().unwrap();
    assert_eq!(
        record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 10)),
        Err(ERSError::TimeStampOrder)
    );
    record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 31)).unwrap();

    // The time of a chain's first time-stamp is held against the chain before.
    let objects = [OBJECTS[0]];
    let h = record.hash_tree_renewal_hash(&ID_SHA512, &objects).unwrap();
    assert_eq!(
        record.renew_hash_tree(&ID_SHA512, &objects, &time_stamp(&tsa, ID_SHA512, &h, 10)),
        Err(ERSError::TimeStampOrder)
    );
    record.renew_hash_tree(&ID_SHA512, &objects, &time_stamp(&tsa, ID_SHA512, &h, 31)).unwrap();

    let version_2 = record_of(2, &[&ats(None, None, &token)]);
    let record = EvidenceRecord::from_ber(&version_2, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    assert_eq!(
        record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 31)),
        Err(ERSError::UnsupportedVersion)
    );

    assert!(matches!(ArchiveTimeStampBuilder::new(ID_SHA1), Err(ERSError::InvalidForCreation(_))));
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    assert!(matches!(
        record.hash_tree_renewal_hash(&ID_SHA1, &objects),
        Err(ERSError::InvalidForCreation(_))
    ));
}

/// Each thing verification refuses, in a record put together by hand.
#[test]
fn verification_refuses_each_fault() {
    let tsa = tsa();
    let h1 = SHA256::hash(b"d1").to_vec();
    let h2 = SHA256::hash(b"d2").to_vec();
    let mut pair = [h1.clone(), h2.clone()];
    pair.sort();
    let root = SHA256::hash(&pair.concat());
    let token = time_stamp(&tsa, ID_SHA256, &root, 5);
    let lists: [&[&[u8]]; 1] = [&[&h1, &h2]];
    let good = ats(Some(&ID_SHA256), Some(&lists), &token);
    let d1 = [&b"d1"[..]];
    let verify =
        |der: &[u8]| EvidenceRecord::from_ber(der, &mut []).unwrap().verify_data_objects(&d1);
    assert_eq!(verify(&record_of(1, &[&good])), Ok(()));

    assert_eq!(verify(&record_of(2, &[&good])), Err(ERSError::UnsupportedVersion));
    assert_eq!(verify(&record_of(0, &[&good])), Err(ERSError::UnsupportedVersion));
    // No chain, and a chain of nothing.
    let algorithms = seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())])]);
    let empty = seq(&[&tlv(0x02, &[1]), &algorithms, &seq(&[])]);
    assert_eq!(verify(&empty), Err(ERSError::NoArchiveTimeStamp));
    let record = EvidenceRecord::from_ber(&empty, &mut []).unwrap();
    assert_eq!(record.last_archive_time_stamp().unwrap_err(), ERSError::NoArchiveTimeStamp);
    assert_eq!(record.time_stamp_renewal_hash(), Err(ERSError::NoArchiveTimeStamp));
    assert_eq!(verify(&record_of(1, &[])), Err(ERSError::NoArchiveTimeStamp));
    let no_stamps = record_of(1, &[]);
    let record = EvidenceRecord::from_ber(&no_stamps, &mut []).unwrap();
    assert_eq!(record.last_archive_time_stamp().unwrap_err(), ERSError::NoArchiveTimeStamp);

    // The hash tree's algorithm is not the time-stamp's.
    let other = ats(Some(&ID_SHA512), Some(&lists), &token);
    assert_eq!(verify(&record_of(1, &[&other])), Err(ERSError::DigestAlgorithmMismatch));
    // The time-stamp's algorithm is one this module does not compute.
    let md5 = bouncycastle_pkix::asn1::oid!("1.2.840.113549.2.5");
    let md5_token = time_stamp(&tsa, md5.clone(), &[0u8; 16], 5);
    let unknown = ats(None, Some(&lists), &md5_token);
    assert_eq!(verify(&record_of(1, &[&unknown])), Err(ERSError::UnsupportedDigestAlgorithm));

    // No list, a list of no values, and a value longer than any hash.
    let none: [&[&[u8]]; 0] = [];
    let no_list = ats(None, Some(&none), &token);
    assert_eq!(verify(&record_of(1, &[&no_list])), Err(ERSError::EmptyHashtree));
    let second_empty: [&[&[u8]]; 2] = [&[&h1, &h2], &[]];
    let empty_list = ats(None, Some(&second_empty), &token);
    assert_eq!(verify(&record_of(1, &[&empty_list])), Err(ERSError::EmptyHashtree));
    let long = [0u8; 65];
    let one_long: [&[&[u8]]; 1] = [&[&long]];
    let too_long = ats(None, Some(&one_long), &token);
    let nothing: [&[u8]; 0] = [];
    let record_der = record_of(1, &[&too_long]);
    let record = EvidenceRecord::from_ber(&record_der, &mut []).unwrap();
    assert_eq!(record.verify_data_objects(&nothing), Err(ERSError::HashValueLength));

    // The lists do not lead to what the time-stamp is over.
    let h3 = SHA256::hash(b"d3").to_vec();
    let wrong: [&[&[u8]]; 2] = [&[&h1, &h2], &[&h3]];
    let off_root = ats(None, Some(&wrong), &token);
    assert_eq!(verify(&record_of(1, &[&off_root])), Err(ERSError::RootHashMismatch));
    // With no lists, the time-stamp is over the object's hash itself.
    let bare = ats(None, None, &token);
    assert_eq!(verify(&record_of(1, &[&bare])), Err(ERSError::DataObjectNotCovered));
    let direct = ats(None, None, &time_stamp(&tsa, ID_SHA256, &h1, 5));
    assert_eq!(verify(&record_of(1, &[&direct])), Ok(()));

    // A second archive time-stamp that is over something other than the first's
    // time-stamp, one that is earlier than the first, and one under another algorithm.
    let renewal =
        |minute: u8| ats(None, None, &time_stamp(&tsa, ID_SHA256, &SHA256::hash(&token), minute));
    assert_eq!(verify(&record_of(1, &[&good, &renewal(5)])), Ok(()));
    assert_eq!(verify(&record_of(1, &[&good, &renewal(6)])), Ok(()));
    assert_eq!(verify(&record_of(1, &[&good, &renewal(4)])), Err(ERSError::TimeStampOrder));
    let unrelated = ats(None, None, &time_stamp(&tsa, ID_SHA256, &h3, 6));
    assert_eq!(verify(&record_of(1, &[&good, &unrelated])), Err(ERSError::TimeStampNotCovered));
    let sha512 = ats(None, None, &time_stamp(&tsa, ID_SHA512, &SHA512::hash(&token), 6));
    assert_eq!(verify(&record_of(1, &[&good, &sha512])), Err(ERSError::DigestAlgorithmMismatch));
    // The first of a pair is not evidence for the object, though the pair is consistent.
    assert_eq!(
        EvidenceRecord::from_ber(&record_of(1, &[&good, &renewal(6)]), &mut [])
            .unwrap()
            .verify_data_objects(&[&b"d3"[..]]),
        Err(ERSError::DataObjectNotCovered)
    );

    // An archive time-stamp alone decodes and encodes; its attributes and the record's
    // optional fields are kept.
    let read = ArchiveTimeStamp::from_ber(&good, &mut []).unwrap();
    assert_eq!(read.encode().unwrap(), good);
    let mut out = [0xFFu8; 2048];
    assert_eq!(read.encode_out(&mut out).unwrap(), good.len());
    assert!(out[good.len()..].iter().all(|&b| b == 0));
    assert!(matches!(ArchiveTimeStamp::from_ber(&good[1..], &mut []), Err(ERSError::ASN1(_))));
}

/// `cryptoInfos` and `encryptionInfo` are read, kept by a renewal and written back.
#[test]
fn the_optional_fields_survive_a_renewal() {
    let tsa = tsa();
    let h1 = SHA256::hash(b"d1");
    let token = time_stamp(&tsa, ID_SHA256, &h1, 0);
    let attribute = seq(&[&tlv(0x06, &[0x2A, 0x03]), &tlv(0x31, &tlv(0x05, &[]))]);
    let crypto_infos = tlv(0xA0, &attribute);
    let encryption_info = tlv(0xA1, &[tlv(0x06, &[0x2A, 0x04]), tlv(0x0C, b"how")].concat());
    let algorithms = seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())])]);
    let attributes = tlv(0xA1, &attribute);
    let archive_time_stamp = tlv(0x30, &[attributes, token.clone()].concat());
    let der = seq(&[
        &tlv(0x02, &[1]),
        &algorithms,
        &crypto_infos,
        &encryption_info,
        &seq(&[&seq(&[&archive_time_stamp])]),
    ]);
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    assert_eq!(record.encode().unwrap(), der);
    assert_eq!(record.crypto_infos.as_ref().unwrap().len(), 1);
    let info = record.encryption_info.as_ref().unwrap();
    assert_eq!(info.encryption_info_type, bouncycastle_pkix::asn1::oid!("1.2.4"));
    assert_eq!(record.last_archive_time_stamp().unwrap().attributes.unwrap().len(), 1);
    record.verify_data_group(&[&b"d1"[..]]).unwrap();

    let h = record.time_stamp_renewal_hash().unwrap();
    let renewed = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 1)).unwrap();
    let renewed = EvidenceRecord::from_ber(&renewed, &mut []).unwrap();
    assert_eq!(renewed.crypto_infos, record.crypto_infos);
    assert_eq!(renewed.encryption_info, record.encryption_info);
    let first = renewed.archive_time_stamp_chains().next().unwrap().unwrap();
    let first = first.value.iter().next().unwrap().unwrap();
    assert_eq!(first.encode().unwrap(), archive_time_stamp);
    renewed.verify_data_group(&[&b"d1"[..]]).unwrap();
}

/// What is hashed of a record is the DER encoding of its time-stamps and chains, so a
/// record in another encoding is evidence as its DER is, and is renewed as it is.
#[test]
fn a_record_in_ber_is_verified_and_renewed_over_its_der_form() {
    let tsa = tsa();
    let first = initial(&tsa);
    let record = EvidenceRecord::from_ber(&first, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let second = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA256, &h, 1)).unwrap();
    let record = EvidenceRecord::from_ber(&second, &mut []).unwrap();
    let object = [OBJECTS[1]];
    let h = record.hash_tree_renewal_hash(&ID_SHA512, &object).unwrap();
    let third =
        record.renew_hash_tree(&ID_SHA512, &object, &time_stamp(&tsa, ID_SHA512, &h, 2)).unwrap();
    let record = EvidenceRecord::from_ber(&third, &mut []).unwrap();
    let h = record.time_stamp_renewal_hash().unwrap();
    let der = record.renew_time_stamp(&time_stamp(&tsa, ID_SHA512, &h, 3)).unwrap();
    let in_der = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    assert_eq!(shape(&in_der), [2, 2]);

    let ber = ber_common::ber_of(&der);
    let in_ber = EvidenceRecord::from_ber(&ber, &mut []).unwrap();
    assert_ne!(
        in_ber.last_archive_time_stamp().unwrap().time_stamp.raw,
        in_der.last_archive_time_stamp().unwrap().time_stamp.raw
    );
    in_ber.verify_data_objects(&object).unwrap();
    assert_eq!(in_ber.verify_data_objects(&[OBJECTS[0]]), Err(ERSError::DataObjectNotCovered));
    assert_eq!(
        in_ber.time_stamp_renewal_hash().unwrap(),
        in_der.time_stamp_renewal_hash().unwrap()
    );
    assert_eq!(
        in_ber.hash_tree_renewal_hash(&ID_SHA256, &object).unwrap(),
        in_der.hash_tree_renewal_hash(&ID_SHA256, &object).unwrap()
    );

    // Written again it is evidence still: its time-stamps are written as they were read.
    let again = in_ber.encode().unwrap();
    EvidenceRecord::from_ber(&again, &mut []).unwrap().verify_data_objects(&object).unwrap();

    // Each renewal of it gives a record that is evidence still.
    let h = in_ber.time_stamp_renewal_hash().unwrap();
    let renewed = in_ber.renew_time_stamp(&time_stamp(&tsa, ID_SHA512, &h, 4)).unwrap();
    let renewed = EvidenceRecord::from_ber(&renewed, &mut []).unwrap();
    assert_eq!(shape(&renewed), [2, 3]);
    renewed.verify_data_objects(&object).unwrap();
    let h = in_ber.hash_tree_renewal_hash(&ID_SHA256, &object).unwrap();
    let token = time_stamp(&tsa, ID_SHA256, &h, 4);
    let renewed = in_ber.renew_hash_tree(&ID_SHA256, &object, &token).unwrap();
    let renewed = EvidenceRecord::from_ber(&renewed, &mut []).unwrap();
    assert_eq!(shape(&renewed), [2, 2, 1]);
    renewed.verify_data_objects(&object).unwrap();

    // A changed octet of a time-stamp that a later one covers is seen.
    let mut changed = ber.clone();
    let token = in_ber.archive_time_stamp_chains().next().unwrap().unwrap();
    let first_token = token.value.iter().next().unwrap().unwrap().time_stamp.raw;
    let at = ber.windows(first_token.len()).position(|w| w == first_token).unwrap();
    changed[at + first_token.len() / 2] ^= 1;
    match EvidenceRecord::from_ber(&changed, &mut []) {
        Ok(record) => assert!(record.verify_data_objects(&object).is_err()),
        Err(error) => assert!(matches!(error, ERSError::ASN1(_) | ERSError::TSP(_))),
    }
}

/// The first time-stamp of `record` with `count` more digest algorithms, the SET of them
/// out of order: a token that is not in the DER form, and takes work to put into it.
fn with_unsorted_digest_algorithms(record: &[u8], count: u16) -> Vec<u8> {
    // The record's chains, the first chain, its first archive time-stamp, its timeStamp, the
    // content of the ContentInfo, the SignedData, and its digestAlgorithms.
    let path = [usize::MAX, 0, 0, usize::MAX, 1, 0, 1];
    ber_common::replace_member(record, &path, &|set| {
        let mut members = Vec::new();
        for i in (0..count).rev() {
            let [high, low] = [u8::try_from(i >> 7).unwrap(), u8::try_from(i & 0x7F).unwrap()];
            members.extend([0x30, 0x06, 0x06, 0x04, 0x55, 0x04, high, low]);
        }
        members.extend_from_slice(&set[2..]);
        let len = u16::try_from(members.len()).unwrap().to_be_bytes();
        [&[0x31, 0x82, len[0], len[1]][..], &members].concat()
    })
}

/// A hash-tree renewal hashes every chain before it, in the DER form, so a record's
/// verification writes the DER form of its first chain once for each chain after it. The
/// work of that is the record's, not each chain's: a record with a token that is costly to
/// put into the DER form is renewed and verified while it is within it, and refused after.
#[test]
fn the_work_of_the_der_form_is_bounded_over_a_whole_record() {
    let tsa = tsa();
    let object = [OBJECTS[1]];
    // A few algorithms out of order cost little, chain after chain.
    let mut record = with_unsorted_digest_algorithms(&initial(&tsa), 4);
    for minute in 1..6 {
        let read = EvidenceRecord::from_ber(&record, &mut []).unwrap();
        read.verify_data_objects(&object).unwrap();
        let h = read.hash_tree_renewal_hash(&ID_SHA256, &object).unwrap();
        let token = time_stamp(&tsa, ID_SHA256, &h, minute);
        record = read.renew_hash_tree(&ID_SHA256, &object, &token).unwrap();
    }
    let read = EvidenceRecord::from_ber(&record, &mut []).unwrap();
    assert_eq!(shape(&read), [1, 1, 1, 1, 1, 1]);
    read.verify_data_objects(&object).unwrap();

    // Many cost more each time than a record of their length is allowed in all.
    let mut record = with_unsorted_digest_algorithms(&initial(&tsa), 70);
    let mut chains = 1;
    let refused = loop {
        let read = EvidenceRecord::from_ber(&record, &mut []).unwrap();
        let renewed = read.hash_tree_renewal_hash(&ID_SHA256, &object).and_then(|h| {
            let token = time_stamp(&tsa, ID_SHA256, &h, chains);
            read.renew_hash_tree(&ID_SHA256, &object, &token)
        });
        match renewed {
            Ok(renewed) => (record, chains) = (renewed, chains + 1),
            Err(error) => break error,
        }
        assert!(chains < 40);
    };
    let ERSError::ASN1(error) = refused else { panic!("{refused:?}") };
    assert_eq!(error.kind(), &bouncycastle_pkix::asn1::ErrorKind::CapacityExceeded);
    assert!(chains > 1);
}

/// An OCTET STRING in two segments of a constructed one, its content unchanged.
fn in_segments(octets: &[u8]) -> Vec<u8> {
    let header = if octets[1] < 0x80 { 2 } else { 2 + usize::from(octets[1] & 0x7F) };
    let (front, back) = octets[header..].split_at((octets.len() - header) / 2);
    let piece = |tag: u8, content: &[u8]| {
        let len = u16::try_from(content.len()).unwrap().to_be_bytes();
        [&[tag, 0x82, len[0], len[1]][..], content].concat()
    };
    piece(0x24, &[piece(0x04, front), piece(0x04, back)].concat())
}

/// A record whose time-stamp has a string in segments needs the scratch, and a `Vec` is made
/// the length for it; so an archive time-stamp alone.
#[test]
fn a_record_with_a_string_in_segments_is_read_into_a_vec() {
    let tsa = tsa();
    let object = [OBJECTS[1]];
    let der = initial(&tsa);
    // The record's chains, the first chain, its first archive time-stamp, its timeStamp, the
    // content of the ContentInfo, the SignedData, its encapContentInfo, the eContent.
    let path = [usize::MAX, 0, 0, usize::MAX, 1, 0, 2, 1, 0];
    let segmented = ber_common::replace_member(&der, &path, &in_segments);
    assert_ne!(segmented, der);

    assert!(EvidenceRecord::from_ber(&segmented, &mut []).is_err());
    let mut scratch = vec![0xA5u8; 3];
    let read = EvidenceRecord::from_ber_vec_backed(&segmented, &mut scratch).unwrap();
    read.verify_data_objects(&object).unwrap();
    assert_eq!(shape(&read), [1]);

    let mut whole = vec![0u8; der.len()];
    let record = EvidenceRecord::from_ber(&der, &mut []).unwrap();
    let len = record.last_archive_time_stamp().unwrap().encode_out(&mut whole).unwrap();
    let segmented =
        ber_common::replace_member(&whole[..len], &[usize::MAX, 1, 0, 2, 1, 0], &in_segments);
    assert!(ArchiveTimeStamp::from_ber(&segmented, &mut []).is_err());
    let mut scratch = Vec::new();
    ArchiveTimeStamp::from_ber_vec_backed(&segmented, &mut scratch).unwrap();
    assert_eq!(scratch.len(), bouncycastle_pkix::asn1::definite_len(segmented.len()));
}

/// The record of `initial` with its one chain `count` times over, in DER or with each
/// chain's length in four octets, which is not.
fn with_chains(tsa: &Tsa, count: usize, der: bool) -> Vec<u8> {
    let first = initial(tsa);
    let read = EvidenceRecord::from_ber(&first, &mut []).unwrap();
    let chain = read.archive_time_stamp_chains().next().unwrap().unwrap().raw;
    assert_eq!(chain[..2], [0x30, 0x82]);
    let long = [&[0x30, 0x84, 0, 0][..], &chain[2..]].concat();
    let chain = if der { chain } else { &long };
    let algorithms = seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())])]);
    // A SEQUENCE of any length the tests reach.
    let sequence = |contents: Vec<u8>| {
        let len = u32::try_from(contents.len()).unwrap().to_be_bytes();
        let skip = len.iter().take_while(|octet| **octet == 0).count();
        let mut out = vec![0x30, 0x80 | u8::try_from(4 - skip).unwrap()];
        out.extend_from_slice(&len[skip..]);
        out.extend(contents);
        out
    };
    let chains = sequence(chain.repeat(count));
    sequence([&tlv(0x02, &[1])[..], &algorithms, &chains].concat())
}

/// Each chain is hashed with every chain before it (RFC 4998 Section 5.2, step 3), which
/// is work in the square of their number: a record is verified while that is within what
/// its length allows, and refused after, in time that grows with its length.
#[test]
fn the_work_of_hashing_the_chains_is_bounded_over_a_whole_record() {
    let tsa = tsa();
    let none: [&[u8]; 0] = [];
    let verify = |count: usize, der: bool| {
        let record = with_chains(&tsa, count, der);
        EvidenceRecord::from_ber(&record, &mut []).unwrap().verify_data_objects(&none)
    };
    // Chains that are not DER are read again to write their DER form, and fewer fit.
    for (der, fit) in [(true, 64), (false, 32)] {
        assert_eq!(verify(1, der), Ok(()));
        assert_eq!(verify(fit, der), Ok(()));
        for count in [128, 2000] {
            let ERSError::ASN1(error) = verify(count, der).unwrap_err() else { panic!("{count}") };
            assert_eq!(error.kind(), &bouncycastle_pkix::asn1::ErrorKind::CapacityExceeded);
        }
    }
}
