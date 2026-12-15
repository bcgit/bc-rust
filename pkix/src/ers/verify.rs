//! Verification, RFC 4998 Sections 4.3 and 5.3.

use crate::asn1::codec::Length;
use crate::asn1::{DerFormWork, GeneralizedTime, OID};
use crate::tsp::TimeStampToken;

use crate::ers::error::ERSError;
use crate::ers::hashtree::{
    DataObject, HashValue, contains, data_object_hash, der_form_len, finish, hash_der_form,
    node_hash, start, update_der_form,
};
use crate::ers::record::{ArchiveTimeStamp, EvidenceRecord};

/// An archive time-stamp with what verifying it reads more than once.
struct Stamp<'a> {
    archive_time_stamp: ArchiveTimeStamp<'a>,
    token: TimeStampToken<'a>,
    algorithm: OID<'a>,
}

impl<'a> Stamp<'a> {
    /// # Errors
    /// [`ERSError::DigestAlgorithmMismatch`] unless, as "digestAlgorithm must correspond to
    /// hashAlgorithm field" of the time-stamp's message imprint (Section 4.3, step 4), the
    /// two name one algorithm: the identifiers are compared, the parameters are not.
    /// Section 4.2, step 5 would let a `digestAlgorithm` that is present differ from the
    /// time-stamp's; the verification step is the one followed.
    fn new(archive_time_stamp: ArchiveTimeStamp<'a>) -> Result<Self, ERSError> {
        let token = archive_time_stamp.time_stamp_token()?;
        let algorithm = archive_time_stamp.hashtree_digest_algorithm()?.algorithm;
        if token.tst_info().message_imprint.hash_algorithm.algorithm != algorithm {
            return Err(ERSError::DigestAlgorithmMismatch);
        }
        Ok(Stamp { archive_time_stamp, token, algorithm })
    }

    /// What the time-stamp is over.
    fn imprint(&self) -> &[u8] {
        self.token.tst_info().message_imprint.hashed_message.as_bytes()
    }

    /// Whether `value` is in the first list of hash values (Section 4.3, step 2), or,
    /// there being no lists, is what the time-stamp is over.
    fn covers(&self, value: &HashValue) -> Result<bool, ERSError> {
        match &self.archive_time_stamp.reduced_hashtree {
            Some(lists) => {
                let first = lists.iter().next().ok_or(ERSError::EmptyHashtree)??;
                contains(&first, value.as_bytes())
            }
            None => Ok(value.as_bytes() == self.imprint()),
        }
    }

    /// That the first list's hash values, or with no lists what the time-stamp is over,
    /// are `objects`, the data objects' hash values, each as often as it is there.
    ///
    /// A first list of one value under further lists is refused: its value is passed on
    /// unhashed, so the list of a group of several, cut in two, would read the same.
    #[cfg(feature = "alloc")]
    fn check_group(&self, objects: &mut [HashValue]) -> Result<(), ERSError> {
        let mut values: alloc::vec::Vec<&[u8]> = alloc::vec::Vec::new();
        match &self.archive_time_stamp.reduced_hashtree {
            Some(lists) => {
                let first = lists.iter().next().ok_or(ERSError::EmptyHashtree)??;
                if first.len() == 1 && lists.len() > 1 {
                    return Err(ERSError::NotTheDataGroup);
                }
                for value in first.iter() {
                    values.push(value?.as_bytes());
                }
            }
            None => values.push(self.imprint()),
        }
        values.sort_unstable();
        objects.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        if values.len() != objects.len()
            || values.iter().zip(objects.iter()).any(|(value, object)| *value != object.as_bytes())
        {
            return Err(ERSError::NotTheDataGroup);
        }
        Ok(())
    }

    /// Section 4.3, steps 3 and 4: each list's node "MUST become a member of the next
    /// higher list of hash values", and the last node, the root, "must correspond to
    /// hashedMessage".
    fn check_root(&self) -> Result<(), ERSError> {
        let Some(lists) = &self.archive_time_stamp.reduced_hashtree else { return Ok(()) };
        let mut node: Option<HashValue> = None;
        for list in lists.iter() {
            node = Some(node_hash(&self.algorithm, &list?, node.as_ref())?);
        }
        let root = node.ok_or(ERSError::EmptyHashtree)?;
        if root.as_bytes() != self.imprint() {
            return Err(ERSError::RootHashMismatch);
        }
        Ok(())
    }
}

/// A time as something that orders.
fn instant(time: &GeneralizedTime) -> (u16, u8, u8, u8, u8, u8, u32) {
    (time.year(), time.month(), time.day(), time.hour(), time.minute(), time.second(), time.nanos())
}

impl EvidenceRecord<'_> {
    /// `ha`, the hash under `algorithm` of the first `count` chains as one DER
    /// `ArchiveTimeStampSequence`: "atsc(i) is the encoded ArchiveTimeStampSequence, the
    /// concatenation of all previous Archive Timestamp Chains ... The
    /// ArchiveTimeStampChains used are DER encoded, i.e., they contain sequence and length
    /// tags" (RFC 4998 Section 5.2, step 3).
    pub(in crate::ers) fn previous_chains_hash(
        &self,
        algorithm: &OID<'_>,
        count: usize,
        work: &DerFormWork,
    ) -> Result<HashValue, ERSError> {
        let mut contents_len = 0u64;
        for chain in self.archive_time_stamp_chains().take(count) {
            contents_len = contents_len.saturating_add(der_form_len(chain?.raw, work)?);
        }
        // The SEQUENCE's identifier and length octets, then the DER form of the chains,
        // which is the chains as they are in a record that is DER.
        let length = Length::Definite(contents_len);
        let mut header = [0u8; 10];
        let header_len = 1 + length.encoded_len();
        if let Some((tag, rest)) = header.split_first_mut() {
            *tag = 0x30;
            length.encode(rest)?;
        }
        let mut digest = start(algorithm)?;
        digest.do_update(header.get(..header_len).unwrap_or(&[]));
        for chain in self.archive_time_stamp_chains().take(count) {
            update_der_form(&mut digest, chain?.raw, work)?;
        }
        Ok(finish(&digest))
    }

    /// The work the DER forms of the record's chains and time-stamps may take in one
    /// call that verifies the record `verifications` times, each of which hashes the
    /// chains before each chain again: what the DER form of the whole would be allowed,
    /// that many times.
    pub(in crate::ers) fn der_form_work(
        &self,
        verifications: usize,
    ) -> Result<DerFormWork, ERSError> {
        let mut len = 0usize;
        for chain in self.archive_time_stamp_chains() {
            len = len.saturating_add(chain?.raw.len());
        }
        Ok(DerFormWork::for_len(len.saturating_mul(verifications)))
    }

    /// Verifies that the record is evidence for each of `objects`: that its hash trees and
    /// time-stamps lead, renewal by renewal, from the objects to the most recent
    /// time-stamp (RFC 4998 Sections 4.3 and 5.3). With no objects, each hash tree is
    /// checked against its time-stamp, and each chain's links and the times; nothing then
    /// ties a chain to the chains before it, which only a data object's hash value does.
    ///
    /// No signature is verified and no clock is read. The caller verifies each
    /// time-stamp's signature against a TSA certificate it trusts, as of the time of the
    /// time-stamp that follows, and the last as of now: see the module's security
    /// considerations.
    ///
    /// # Errors
    /// - [`ERSError::UnsupportedVersion`], [`ERSError::NoArchiveTimeStamp`],
    ///   [`ERSError::EmptyHashtree`] and [`ERSError::ASN1`] for a record that is not
    ///   well formed, and [`ERSError::TSP`] for a time-stamp that is not an RFC 3161 token.
    /// - [`ERSError::UnsupportedDigestAlgorithm`] and [`ERSError::DigestAlgorithmMismatch`],
    ///   the latter also when a chain's archive time-stamps use different algorithms.
    /// - [`ERSError::DataObjectNotCovered`] if the first archive time-stamp of a chain
    ///   does not cover an object.
    /// - [`ERSError::TimeStampNotCovered`] if an archive time-stamp does not cover the
    ///   time-stamp of the one before it in its chain.
    /// - [`ERSError::RootHashMismatch`] if a time-stamp is not over its hash tree's root.
    /// - [`ERSError::TimeStampOrder`] if a time-stamp is earlier than the one before it.
    /// - [`ERSError::DataObjectUnreadable`] from an object.
    /// - [`ERSError::ASN1`] with
    ///   [`ErrorKind::CapacityExceeded`](crate::asn1::ErrorKind::CapacityExceeded) for a
    ///   record that asks for more work than its length allows: each chain is hashed with
    ///   every chain before it, which about 64 chains of one length stay within, and fewer
    ///   that are not DER.
    pub fn verify_data_objects<D: DataObject>(&self, objects: &[D]) -> Result<(), ERSError> {
        self.verify(objects, false)
    }

    /// As [`verify_data_objects`](Self::verify_data_objects), and that the record relates
    /// to `objects` as a group: that the first hash value list of the initial archive
    /// time-stamp holds their hash values and no other.
    ///
    /// A first list of one hash value under further lists is not accepted as a group of
    /// one: a list's single value is passed on unhashed, so a larger group's list can be
    /// rewritten to look like it.
    ///
    /// # Errors
    /// As [`verify_data_objects`](Self::verify_data_objects), and
    /// [`ERSError::NotTheDataGroup`], which is also the answer for no objects.
    #[cfg(feature = "alloc")]
    pub fn verify_data_group<D: DataObject>(&self, objects: &[D]) -> Result<(), ERSError> {
        self.verify(objects, true)
    }

    fn verify<D: DataObject>(&self, objects: &[D], group: bool) -> Result<(), ERSError> {
        self.verify_within(objects, group, &self.der_form_work(1)?)
    }

    /// The verification, out of `work`.
    pub(in crate::ers) fn verify_within<D: DataObject>(
        &self,
        objects: &[D],
        group: bool,
        work: &DerFormWork,
    ) -> Result<(), ERSError> {
        if self.version != 1 {
            return Err(ERSError::UnsupportedVersion);
        }
        if self.archive_time_stamp_sequence.is_empty() {
            return Err(ERSError::NoArchiveTimeStamp);
        }
        #[cfg(feature = "alloc")]
        let mut group_hashes: alloc::vec::Vec<HashValue> = alloc::vec::Vec::new();
        #[cfg(not(feature = "alloc"))]
        let _ = group;
        let mut previous_time: Option<GeneralizedTime> = None;
        for (chain_index, chain) in self.archive_time_stamp_chains().enumerate() {
            let chain = chain?.value;
            if chain.is_empty() {
                return Err(ERSError::NoArchiveTimeStamp);
            }
            // What the archive time-stamp before, in this chain, has as its timeStamp.
            let mut previous_time_stamp: Option<&[u8]> = None;
            let mut chain_algorithm: Option<OID<'_>> = None;
            for archive_time_stamp in chain.iter() {
                let stamp = Stamp::new(archive_time_stamp?)?;
                // "Within an ArchiveTimeStampChain, all reducedHashtrees of the contained
                // ArchiveTimeStamps MUST use the same Hash-Algorithm" (Section 5.1).
                let algorithm = chain_algorithm.get_or_insert_with(|| stamp.algorithm.clone());
                if *algorithm != stamp.algorithm {
                    return Err(ERSError::DigestAlgorithmMismatch);
                }
                // "ArchiveTimeStampChain and ArchiveTimeStampSequence MUST be ordered
                // ascending by time of timestamp" (Section 5.1).
                let time = &stamp.token.tst_info().gen_time;
                if previous_time.as_ref().is_some_and(|before| instant(time) < instant(before)) {
                    return Err(ERSError::TimeStampOrder);
                }
                previous_time = Some(time.clone());

                match previous_time_stamp {
                    // Section 5.3, steps 1 and 3: a chain's first archive time-stamp
                    // covers the data objects, in a later chain each with the hash of
                    // the chains before.
                    None => {
                        let ha = match chain_index {
                            0 => None,
                            count => {
                                Some(self.previous_chains_hash(&stamp.algorithm, count, work)?)
                            }
                        };
                        for object in objects {
                            let h = data_object_hash(&stamp.algorithm, object, ha.as_ref())?;
                            if !stamp.covers(&h)? {
                                return Err(ERSError::DataObjectNotCovered);
                            }
                            #[cfg(feature = "alloc")]
                            if group && chain_index == 0 {
                                group_hashes.push(h);
                            }
                        }
                        // "verify that each first Archive Timestamp of the first
                        // ArchiveTimeStampChain ... does not contain other hash values
                        // in its first hash value list".
                        #[cfg(feature = "alloc")]
                        if group && chain_index == 0 {
                            stamp.check_group(&mut group_hashes)?;
                        }
                    }
                    // Section 5.3, step 2: "The first hash value list of each
                    // ArchiveTimeStamp MUST contain the hash value of the timestamp of
                    // the Archive Timestamp before."
                    Some(time_stamp) => {
                        let h = hash_der_form(&stamp.algorithm, time_stamp, work)?;
                        if !stamp.covers(&h)? {
                            return Err(ERSError::TimeStampNotCovered);
                        }
                    }
                }
                stamp.check_root()?;
                previous_time_stamp = Some(stamp.archive_time_stamp.time_stamp.raw);
            }
        }
        Ok(())
    }
}
