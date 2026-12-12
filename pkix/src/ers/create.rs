//! Generation and renewal, RFC 4998 Sections 4.2 and 5.2.

use alloc::vec::Vec;

use crate::asn1::{DerFormWork, Encode, OctetString, Oid, SequenceOf, WithRaw, encode_to_slice};
use crate::cms::ContentInfo;
use crate::operator::oid::ID_SHA1;
use crate::tsp::TimeStampToken;
use crate::x509::AlgorithmIdentifier;

use crate::ers::error::ErsError;
use crate::ers::hashtree::{DataObject, HashValue, data_object_hash, hash, hash_der_form, start};
use crate::ers::record::{ArchiveTimeStamp, ArchiveTimeStampChain, EvidenceRecord};

/// A hash for a new hash tree: one the module computes, and not SHA-1, which is computed
/// for the trees that were made with it.
fn tree_hash(algorithm: &Oid<'_>) -> Result<(), ErsError> {
    start(algorithm)?;
    if *algorithm == ID_SHA1 {
        return Err(ErsError::InvalidForCreation("a new hash tree under SHA-1"));
    }
    Ok(())
}

/// The DER of `value`.
fn encoded<T: Encode>(value: &T) -> Result<Vec<u8>, ErsError> {
    crate::operator::written(value.encoded_len()?, |out| {
        Ok::<_, ErsError>(encode_to_slice(value, out)?.len())
    })
}

/// The hash of `values` in binary ascending order, concatenated.
fn sorted_hash(algorithm: &Oid<'_>, values: &[HashValue]) -> Result<HashValue, ErsError> {
    let mut sorted: Vec<&[u8]> = values.iter().map(HashValue::as_bytes).collect();
    sorted.sort_unstable();
    hash(algorithm, &sorted)
}

/// `time_stamp_token`, which must be an RFC 3161 token over `root` under `algorithm`:
/// "The hash algorithm in the timestamp request MUST be the same as the hash algorithm of
/// the hash tree, or the digestAlgorithm field of the ArchiveTimeStamp MUST be present"
/// (RFC 4998 Section 4.2, step 5); here it is always the same.
fn time_stamp<'t>(
    time_stamp_token: &'t [u8],
    algorithm: &Oid<'_>,
    root: &HashValue,
) -> Result<WithRaw<'t, ContentInfo<'t>>, ErsError> {
    // The token is kept as it is given, and an evidence record is DER.
    let value: ContentInfo<'t> =
        crate::asn1::decode_from_slice(time_stamp_token, &crate::asn1::Config::DER)
            .map_err(crate::tsp::TspError::from)?;
    let token = TimeStampToken::from_content_info(&value)?;
    let imprint = &token.tst_info().message_imprint;
    if imprint.hash_algorithm.algorithm != *algorithm {
        return Err(ErsError::DigestAlgorithmMismatch);
    }
    if imprint.hashed_message.as_bytes() != root.as_bytes() {
        return Err(ErsError::RootHashMismatch);
    }
    Ok(WithRaw { value, raw: time_stamp_token })
}

/// The DER of an archive time-stamp with `lists` as its reduced hash tree, none if there
/// are no lists, and `digestAlgorithm` given where there is a tree.
fn archive_time_stamp(
    algorithm: &Oid<'_>,
    lists: &[Vec<HashValue>],
    time_stamp: WithRaw<'_, ContentInfo<'_>>,
) -> Result<Vec<u8>, ErsError> {
    let values: Vec<Vec<OctetString<'_>>> = lists
        .iter()
        .map(|list| list.iter().map(|value| OctetString::new(value.as_bytes())).collect())
        .collect();
    let lists: Vec<_> = values.iter().map(|list| SequenceOf::from_slice(list)).collect();
    let tree = !lists.is_empty();
    encoded(&ArchiveTimeStamp {
        digest_algorithm: tree.then(|| AlgorithmIdentifier::new(algorithm.clone())),
        attributes: None,
        reduced_hashtree: tree.then(|| SequenceOf::from_slice(&lists)),
        time_stamp,
    })
}

struct Leaf {
    /// The hash values of the data objects: one, or a group's in ascending order.
    members: Vec<HashValue>,
    /// The leaf's node in the tree.
    node: HashValue,
}

/// Builds the initial archive time-stamps for a set of data objects and data object
/// groups under one time-stamp (RFC 4998 Section 4.2): a hash tree over them, whose root
/// the caller has time-stamped, reduced to one archive time-stamp for each.
///
/// ```no_run
/// use bouncycastle_pkix::ers::ArchiveTimeStampBuilder;
/// use bouncycastle_pkix::operator::oid::ID_SHA256;
/// use bouncycastle_pkix::tsp::{MessageImprint, TimeStampReq};
///
/// # fn time_stamp(request: &TimeStampReq<'_>) -> Vec<u8> { unimplemented!() }
/// # let (contract, annex, signature) = (b"1", b"2", b"3");
/// let mut builder = ArchiveTimeStampBuilder::new(ID_SHA256)?;
/// let contract_index = builder.add_data_object(&contract[..])?;
/// let signed_index = builder.add_data_group(&[&annex[..], &signature[..]])?;
/// let root = builder.root_hash()?;
/// let token = time_stamp(&TimeStampReq::new(MessageImprint::new(ID_SHA256, &root)));
/// let for_contract = builder.evidence_record(contract_index, &token)?;
/// let for_signed = builder.evidence_record(signed_index, &token)?;
/// # let _ = (for_contract, for_signed);
/// # Ok::<(), bouncycastle_pkix::ers::ErsError>(())
/// ```
pub struct ArchiveTimeStampBuilder {
    algorithm: Oid<'static>,
    leaves: Vec<Leaf>,
}

impl ArchiveTimeStampBuilder {
    /// A builder of a hash tree under the hash `digest_algorithm` names (one of
    /// [`operator::oid`](crate::operator::oid)'s, say), with nothing in it yet.
    ///
    /// # Errors
    /// [`ErsError::UnsupportedDigestAlgorithm`], and [`ErsError::InvalidForCreation`] for
    /// SHA-1.
    pub fn new(digest_algorithm: Oid<'static>) -> Result<Self, ErsError> {
        tree_hash(&digest_algorithm)?;
        Ok(ArchiveTimeStampBuilder { algorithm: digest_algorithm, leaves: Vec::new() })
    }

    /// Adds a data object, and returns the index its archive time-stamp is asked for by.
    ///
    /// # Errors
    /// [`ErsError::DataObjectUnreadable`] from the object.
    pub fn add_data_object<D: DataObject>(&mut self, object: D) -> Result<usize, ErsError> {
        let node = data_object_hash(&self.algorithm, &object, None)?;
        self.leaves.push(Leaf { members: alloc::vec![node], node });
        Ok(self.leaves.len() - 1)
    }

    /// Adds a data object group, objects that belong together and share one archive
    /// time-stamp, and returns the index it is asked for by.
    ///
    /// # Errors
    /// [`ErsError::InvalidForCreation`] for a group of no objects, and
    /// [`ErsError::DataObjectUnreadable`] from an object.
    pub fn add_data_group<D: DataObject>(&mut self, objects: &[D]) -> Result<usize, ErsError> {
        if objects.is_empty() {
            return Err(ErsError::InvalidForCreation("a data object group of no objects"));
        }
        let mut members = Vec::with_capacity(objects.len());
        for object in objects {
            members.push(data_object_hash(&self.algorithm, object, None)?);
        }
        // "For each data group containing more than one document, its respective
        // document hashes are binary sorted in ascending order, concatenated, and
        // hashed" (Section 4.2, step 3).
        members.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let node = match members.as_slice() {
            [only] => *only,
            members => sorted_hash(&self.algorithm, members)?,
        };
        self.leaves.push(Leaf { members, node });
        Ok(self.leaves.len() - 1)
    }

    /// The tree's rows, from the leaves' nodes to the root: each node the hash of the two
    /// below it "in binary ascending order", a row's odd last node carried up as it is.
    fn rows(&self) -> Result<Vec<Vec<HashValue>>, ErsError> {
        if self.leaves.is_empty() {
            return Err(ErsError::InvalidForCreation("a hash tree over no data objects"));
        }
        let mut rows = alloc::vec![self.leaves.iter().map(|leaf| leaf.node).collect::<Vec<_>>()];
        while let Some(row) = rows.last().filter(|row| row.len() > 1) {
            let mut above = Vec::with_capacity(row.len().div_ceil(2));
            for pair in row.chunks(2) {
                above.push(match pair {
                    [only] => *only,
                    pair => sorted_hash(&self.algorithm, pair)?,
                });
            }
            rows.push(above);
        }
        Ok(rows)
    }

    /// The root hash value, which the caller has time-stamped: the `hashedMessage` of a
    /// time-stamp request whose `hashAlgorithm` is the builder's.
    ///
    /// # Errors
    /// [`ErsError::InvalidForCreation`] if nothing was added.
    pub fn root_hash(&self) -> Result<Vec<u8>, ErsError> {
        let rows = self.rows()?;
        let root = rows.last().and_then(|row| row.first());
        Ok(root.map(|root| root.as_bytes().to_vec()).unwrap_or_default())
    }

    /// The DER `ArchiveTimeStamp` of the object or group added as `index`, with
    /// `time_stamp_token`, the DER time-stamp token over [`root_hash`](Self::root_hash).
    ///
    /// The reduced hash tree's first list is the group's hash values, or an object's with
    /// the node beside it; each list after has the one node beside the path. An object
    /// that is alone under the time-stamp has no reduced hash tree.
    ///
    /// # Errors
    /// [`ErsError::InvalidForCreation`] for an index that was not returned,
    /// [`ErsError::Tsp`] if the token is not one, [`ErsError::DigestAlgorithmMismatch`]
    /// and [`ErsError::RootHashMismatch`] if it is over something else.
    pub fn archive_time_stamp(
        &self,
        index: usize,
        time_stamp_token: &[u8],
    ) -> Result<Vec<u8>, ErsError> {
        let rows = self.rows()?;
        let leaf = self.leaves.get(index).ok_or(ErsError::InvalidForCreation("no such index"))?;
        let root = rows.last().and_then(|row| row.first()).ok_or(ErsError::EmptyHashtree)?;
        let time_stamp = time_stamp(time_stamp_token, &self.algorithm, root)?;

        // Section 4.2's reduction: "Select all hash values, which have the same father
        // node as h ... Repeat this step for the father node of all hashes until the root
        // hash is reached. The father nodes themselves are not saved in the hash lists".
        let mut lists: Vec<Vec<HashValue>> = Vec::new();
        if leaf.members.len() > 1 {
            lists.push(leaf.members.clone());
        }
        let mut position = index;
        for row in rows.iter().take(rows.len() - 1) {
            if let (Some(node), Some(beside)) = (row.get(position), row.get(position ^ 1)) {
                if lists.is_empty() {
                    let mut first = alloc::vec![*node, *beside];
                    first.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                    lists.push(first);
                } else {
                    lists.push(alloc::vec![*beside]);
                }
            }
            position /= 2;
        }
        archive_time_stamp(&self.algorithm, &lists, time_stamp)
    }

    /// The DER `EvidenceRecord` of the object or group added as `index`: version 1, with
    /// one chain of the one [`archive_time_stamp`](Self::archive_time_stamp).
    ///
    /// # Errors
    /// As [`archive_time_stamp`](Self::archive_time_stamp).
    pub fn evidence_record(
        &self,
        index: usize,
        time_stamp_token: &[u8],
    ) -> Result<Vec<u8>, ErsError> {
        let initial = self.archive_time_stamp(index, time_stamp_token)?;
        let chain = [ArchiveTimeStamp::from_ber(&initial, &mut [])?];
        let chains = [WithRaw { value: SequenceOf::from_slice(&chain), raw: &[][..] }];
        let algorithms = [AlgorithmIdentifier::new(self.algorithm.clone())];
        encoded(&EvidenceRecord {
            version: 1,
            digest_algorithms: SequenceOf::from_slice(&algorithms),
            crypto_infos: None,
            encryption_info: None,
            archive_time_stamp_sequence: SequenceOf::from_slice(&chains),
        })
    }
}

impl<'a> EvidenceRecord<'a> {
    /// The record with `added`, a DER `ArchiveTimeStamp`, at the end of its last chain or
    /// as a chain of its own, and `algorithm` among `digestAlgorithms`, which is "the
    /// union of all digestAlgorithm values from the ArchiveTimestamps".
    fn with_archive_time_stamp(
        &self,
        added: &[u8],
        new_chain: bool,
        algorithm: &Oid<'_>,
    ) -> Result<Vec<u8>, ErsError> {
        let added = ArchiveTimeStamp::from_ber(added, &mut [])?;
        let mut chains: Vec<WithRaw<'_, ArchiveTimeStampChain<'_>>> = Vec::new();
        for chain in self.archive_time_stamp_chains() {
            chains.push(chain?);
        }
        let mut last: Vec<ArchiveTimeStamp<'_>> = Vec::new();
        if !new_chain {
            let chain = chains.pop().ok_or(ErsError::NoArchiveTimeStamp)?;
            for archive_time_stamp in chain.value.iter() {
                last.push(archive_time_stamp?);
            }
        }
        last.push(added);
        chains.push(WithRaw { value: SequenceOf::from_slice(&last), raw: &[] });

        let mut algorithms: Vec<AlgorithmIdentifier<'_>> = Vec::new();
        for known in self.digest_algorithms.iter() {
            algorithms.push(known?);
        }
        if !algorithms.iter().any(|known| known.algorithm == *algorithm) {
            algorithms.push(AlgorithmIdentifier::new(algorithm.clone()));
        }
        encoded(&EvidenceRecord {
            version: self.version,
            digest_algorithms: SequenceOf::from_slice(&algorithms),
            crypto_infos: self.crypto_infos.clone(),
            encryption_info: self.encryption_info.clone(),
            archive_time_stamp_sequence: SequenceOf::from_slice(&chains),
        })
    }

    /// What a time-stamp renewal has time-stamped: the hash of the DER form of the most recent
    /// archive time-stamp's `timeStamp`, under that archive time-stamp's
    /// [`hashtree_digest_algorithm`](ArchiveTimeStamp::hashtree_digest_algorithm), which
    /// is the `hashAlgorithm` of the request.
    ///
    /// # Errors
    /// [`ErsError::NoArchiveTimeStamp`], [`ErsError::UnsupportedDigestAlgorithm`], and
    /// [`ErsError::Tsp`] if the last time-stamp is not an RFC 3161 token.
    pub fn time_stamp_renewal_hash(&self) -> Result<Vec<u8>, ErsError> {
        Ok(self.time_stamp_renewal(&self.der_form_work(1)?)?.1.as_bytes().to_vec())
    }

    fn time_stamp_renewal(&self, work: &DerFormWork) -> Result<(Oid<'a>, HashValue), ErsError> {
        let last = self.last_archive_time_stamp()?;
        let algorithm = last.hashtree_digest_algorithm()?.algorithm;
        // "In the case of Timestamp Renewal, the content of the timeStamp field of the
        // old Archive Timestamp has to be hashed and timestamped by a new Archive
        // Timestamp" (Section 5.2), under the chain's algorithm.
        // Its DER form, as the chains of a hash-tree renewal are hashed: the same
        // whatever encoding the record was read in.
        let h = hash_der_form(&algorithm, last.time_stamp.raw, work)?;
        Ok((algorithm, h))
    }

    /// Time-stamp renewal (RFC 4998 Section 5.2): the DER of this record with a new
    /// archive time-stamp at the end of its last chain, made of `time_stamp_token`, the
    /// DER time-stamp token over [`time_stamp_renewal_hash`](Self::time_stamp_renewal_hash).
    /// It has no reduced hash tree: "the timestamp only simply covers the previous
    /// timestamp."
    ///
    /// # Errors
    /// As [`time_stamp_renewal_hash`](Self::time_stamp_renewal_hash); [`ErsError::Tsp`] if
    /// the token is not one; [`ErsError::DigestAlgorithmMismatch`] and
    /// [`ErsError::RootHashMismatch`] if it is over something else; and those of
    /// [`verify_data_objects`](Self::verify_data_objects) with no objects, which the
    /// renewed record must pass ([`ErsError::TimeStampOrder`] for a token earlier than the
    /// last time-stamp).
    pub fn renew_time_stamp(&self, time_stamp_token: &[u8]) -> Result<Vec<u8>, ErsError> {
        let work = self.der_form_work(1)?;
        let (algorithm, h) = self.time_stamp_renewal(&work)?;
        let time_stamp = time_stamp(time_stamp_token, &algorithm, &h)?;
        let added = archive_time_stamp(&algorithm, &[], time_stamp)?;
        let renewed = self.with_archive_time_stamp(&added, false, &algorithm)?;
        let no_objects: [&[u8]; 0] = [];
        EvidenceRecord::from_ber(&renewed, &mut [])?.verify_within(&no_objects, false, &work)?;
        Ok(renewed)
    }

    /// What a hash-tree renewal under the hash `digest_algorithm` names has time-stamped,
    /// for the data `objects` the record is evidence for: with one object `h' = H(h + ha)`,
    /// and with several the hash of theirs in ascending order.
    ///
    /// # Errors
    /// Those of [`verify_data_objects`](Self::verify_data_objects), which the record must
    /// pass for `objects` as it stands, [`ErsError::InvalidForCreation`] with no objects
    /// or for SHA-1, and [`ErsError::UnsupportedDigestAlgorithm`].
    pub fn hash_tree_renewal_hash<D: DataObject>(
        &self,
        digest_algorithm: &Oid<'_>,
        objects: &[D],
    ) -> Result<Vec<u8>, ErsError> {
        let work = self.der_form_work(1)?;
        Ok(self.hash_tree_renewal(digest_algorithm, objects, &work)?.1.as_bytes().to_vec())
    }

    /// The new first list and its node.
    fn hash_tree_renewal<D: DataObject>(
        &self,
        algorithm: &Oid<'_>,
        objects: &[D],
        work: &DerFormWork,
    ) -> Result<(Vec<HashValue>, HashValue), ErsError> {
        if objects.is_empty() {
            return Err(ErsError::InvalidForCreation("a hash-tree renewal over no data objects"));
        }
        tree_hash(algorithm)?;
        self.verify_within(objects, false, work)?;
        // Section 5.2, steps 2 to 5: h(i) = H(d(i)), ha(i) = H(atsc(i)) over every chain
        // so far, h(i)' = H(h(i) + ha(i)), and "The first hash value list in the reduced
        // hash tree should only contain h(i)'", or a group's.
        let count = self.archive_time_stamp_sequence.len();
        let ha = self.previous_chains_hash(algorithm, count, work)?;
        let mut list = Vec::with_capacity(objects.len());
        for object in objects {
            list.push(data_object_hash(algorithm, object, Some(&ha))?);
        }
        list.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let node = match list.as_slice() {
            [only] => *only,
            list => sorted_hash(algorithm, list)?,
        };
        Ok((list, node))
    }

    /// Hash-tree renewal (RFC 4998 Section 5.2): the DER of this record with a new chain
    /// of one archive time-stamp, made of `time_stamp_token`, the DER time-stamp token
    /// over [`hash_tree_renewal_hash`](Self::hash_tree_renewal_hash) for the same
    /// algorithm and objects.
    ///
    /// # Errors
    /// As [`hash_tree_renewal_hash`](Self::hash_tree_renewal_hash); [`ErsError::Tsp`] if
    /// the token is not one; [`ErsError::DigestAlgorithmMismatch`] and
    /// [`ErsError::RootHashMismatch`] if it is over something else; and
    /// [`ErsError::TimeStampOrder`] for a token earlier than the last time-stamp.
    pub fn renew_hash_tree<D: DataObject>(
        &self,
        digest_algorithm: &Oid<'_>,
        objects: &[D],
        time_stamp_token: &[u8],
    ) -> Result<Vec<u8>, ErsError> {
        // The record is verified as it stands and as it is renewed.
        let work = self.der_form_work(2)?;
        let (list, node) = self.hash_tree_renewal(digest_algorithm, objects, &work)?;
        let time_stamp = time_stamp(time_stamp_token, digest_algorithm, &node)?;
        let lists = if list.len() > 1 { alloc::vec![list] } else { Vec::new() };
        let added = archive_time_stamp(digest_algorithm, &lists, time_stamp)?;
        let renewed = self.with_archive_time_stamp(&added, true, digest_algorithm)?;
        EvidenceRecord::from_ber(&renewed, &mut [])?.verify_within(objects, false, &work)?;
        Ok(renewed)
    }
}
