//! The syntax, RFC 4998 Sections 3.1, 4.1, 5.1 and 6.1.

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, Config, Encode, NO_IMPLICIT_STRINGS, OID, OctetString, SequenceOf, SequenceOfIter,
    SetOf, SliceReader, Tag, WithRaw, definite_out, encode_to_slice, has_constructed_strings,
};
use crate::cms::ContentInfo;
use crate::tsp::TimeStampToken;
use crate::x509::AlgorithmIdentifier;

use crate::ers::error::ERSError;

/// `PartialHashtree ::= SEQUENCE OF OCTET STRING` (RFC 4998 Section 4.1): the hash values
/// under one node of a hash tree.
pub type PartialHashtree<'a> = SequenceOf<'a, OctetString<'a>>;

/// `ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp` (RFC 4998 Section 5.1): an
/// archive time-stamp and those that renewed its time-stamp, in order of time.
pub type ArchiveTimeStampChain<'a> = SequenceOf<'a, ArchiveTimeStamp<'a>>;

/// `ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain` (RFC 4998 Section 5.1):
/// the chains, a new one for each renewal of the hash tree, each with its encoding.
pub type ArchiveTimeStampSequence<'a> = SequenceOf<'a, WithRaw<'a, ArchiveTimeStampChain<'a>>>;

/// `EvidenceRecord` (RFC 4998 Section 3.1): the proof that data objects existed at a time,
/// kept good by renewal.
///
/// One is read with [`from_ber`](Self::from_ber) and checked against the data with
/// [`verify_data_objects`](Self::verify_data_objects) or
/// [`verify_data_group`](Self::verify_data_group).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRecord<'a> {
    /// `INTEGER { v1(1) }`.
    pub version: u8,
    /// "a sequence of all the hash algorithms used to hash the data object over the
    /// archival period".
    pub digest_algorithms: SequenceOf<'a, AlgorithmIdentifier<'a>>,
    /// `[0] CryptoInfos OPTIONAL`, attributes "useful in the validation of the
    /// archiveTimeStampSequence", each as encoded. No time-stamp protects them.
    #[asn1(implicit = 0)]
    pub crypto_infos: Option<SequenceOf<'a, Any<'a>>>,
    /// `[1] EncryptionInfo OPTIONAL`.
    #[asn1(implicit = 1)]
    pub encryption_info: Option<EncryptionInfo<'a>>,
    /// The archive time-stamp chains.
    pub archive_time_stamp_sequence: ArchiveTimeStampSequence<'a>,
}

/// `EncryptionInfo ::= SEQUENCE { encryptionInfoType OBJECT IDENTIFIER, encryptionInfoValue
/// ANY DEFINED BY encryptionInfoType }` (RFC 4998 Section 6.1): what is needed to encrypt
/// the data objects again into the octets that were archived.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncryptionInfo<'a> {
    /// The kind of information.
    pub encryption_info_type: OID<'a>,
    /// The information, as encoded.
    pub encryption_info_value: Any<'a>,
}

/// `ArchiveTimeStamp` (RFC 4998 Section 4.1): a time-stamp and the lists of hash values
/// that lead from a data object to what the time-stamp is over.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct ArchiveTimeStamp<'a> {
    /// `[0] AlgorithmIdentifier OPTIONAL`, the hash tree's digest algorithm. "If the
    /// optional field digestAlgorithm is not present, the digest algorithm of the
    /// timestamp MUST be used."
    #[asn1(implicit = 0)]
    pub digest_algorithm: Option<AlgorithmIdentifier<'a>>,
    /// `[1] Attributes OPTIONAL`, each as encoded.
    #[asn1(implicit = 1)]
    pub attributes: Option<SetOf<'a, Any<'a>>>,
    /// `[2] SEQUENCE OF PartialHashtree OPTIONAL`. "If the optional field reducedHashtree
    /// is not present, the ArchiveTimestamp simply contains an ordinary timestamp."
    #[asn1(implicit = 2)]
    pub reduced_hashtree: Option<SequenceOf<'a, PartialHashtree<'a>>>,
    /// The time-stamp, with its encoding, which a renewal hashes.
    pub time_stamp: WithRaw<'a, ContentInfo<'a>>,
}

/// Decodes the whole of `ber` as one `T`, in which a time-stamp token is `depth` values
/// down: a token is a CMS message, which is BER. `scratch` is used as
/// [`ContentInfo::from_ber`] uses its own, for a value with a string in segments, and is
/// zeroized first; a token's signed attributes stay as they were read.
fn decode_whole<'a, T: crate::asn1::Decode<'a>>(
    ber: &'a [u8],
    scratch: &'a mut [u8],
    depth: usize,
) -> Result<T, ERSError> {
    fn read<'a, T: crate::asn1::Decode<'a>>(ber: &'a [u8]) -> Result<T, ERSError> {
        let mut reader = SliceReader::new(ber, &Config::BER);
        let value = reader.read::<T>()?;
        reader.finish()?;
        Ok(value)
    }
    scratch.fill(0);
    if !has_constructed_strings(ber, &Config::BER, NO_IMPLICIT_STRINGS)? {
        return read(ber);
    }
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let signed = |path: &[Identifier]| {
        path.split_at_checked(depth).is_some_and(|(above, token)| {
            above.iter().all(|id| *id == sequence) && crate::cms::signed_attributes(token)
        })
    };
    let len = definite_out(ber, scratch, &Config::BER, NO_IMPLICIT_STRINGS, &signed)?;
    read(scratch.get(..len).unwrap_or_default())
}

/// Writes the encoding of `value` into the front of `out`, zeroized first, and returns its
/// length.
fn encode_whole<T: Encode>(value: &T, out: &mut [u8]) -> Result<usize, ERSError> {
    out.fill(0);
    Ok(encode_to_slice(value, out)?.len())
}

impl<'a> EvidenceRecord<'a> {
    /// Decodes an `EvidenceRecord`, the whole of `ber`: the time-stamp tokens in it are
    /// CMS messages, which are BER. `scratch` is used as [`ContentInfo::from_ber`] uses
    /// its own, for a record with a string in segments, and is zeroized first:
    /// [`definite_len`](crate::asn1::definite_len) of the record's length serves. A record
    /// with no such string needs none, and `&mut []` serves.
    ///
    /// # Errors
    /// [`ERSError::ASN1`] for anything the BER rules refuse and trailing bytes.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, ERSError> {
        // The record, the sequence of chains, a chain and an archive time-stamp.
        decode_whole(ber, scratch, 4)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length `ber` needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, ERSError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// Writes the encoding into the front of `out`, zeroized first, and returns its
    /// length. It is DER but for what is held as it was encoded, the content of each
    /// time-stamp among it, which is written as it was read.
    ///
    /// # Errors
    /// [`ERSError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if `out` is
    /// too small.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, ERSError> {
        encode_whole(self, out)
    }

    /// The encoding, as [`encode_out`](Self::encode_out) writes it.
    ///
    /// # Errors
    /// [`ERSError::ASN1`] if a field does not encode.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, ERSError> {
        crate::operator::written(self.encoded_len()?, |out| self.encode_out(out))
    }

    /// The chains, in order.
    pub fn archive_time_stamp_chains(
        &self,
    ) -> SequenceOfIter<'a, WithRaw<'a, ArchiveTimeStampChain<'a>>> {
        self.archive_time_stamp_sequence.iter()
    }

    /// The most recent archive time-stamp, the last of the last chain: the one whose
    /// time-stamp and algorithms have to be good when the record is relied on.
    ///
    /// # Errors
    /// [`ERSError::NoArchiveTimeStamp`] if there is none, and [`ERSError::ASN1`].
    pub fn last_archive_time_stamp(&self) -> Result<ArchiveTimeStamp<'a>, ERSError> {
        let chain =
            self.archive_time_stamp_chains().last().ok_or(ERSError::NoArchiveTimeStamp)??;
        Ok(chain.value.iter().last().ok_or(ERSError::NoArchiveTimeStamp)??)
    }
}

impl<'a> ArchiveTimeStamp<'a> {
    /// Decodes an `ArchiveTimeStamp`, the whole of `ber`, as
    /// [`EvidenceRecord::from_ber`] reads a record.
    ///
    /// # Errors
    /// [`ERSError::ASN1`] for anything the BER rules refuse and trailing bytes.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, ERSError> {
        decode_whole(ber, scratch, 1)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length `ber` needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, ERSError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// Writes the encoding into the front of `out`, zeroized first, and returns its
    /// length. It is DER but for what is held as it was encoded, the content of each
    /// time-stamp among it, which is written as it was read.
    ///
    /// # Errors
    /// [`ERSError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if `out` is
    /// too small.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, ERSError> {
        encode_whole(self, out)
    }

    /// The encoding, as [`encode_out`](Self::encode_out) writes it.
    ///
    /// # Errors
    /// [`ERSError::ASN1`] if a field does not encode.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, ERSError> {
        crate::operator::written(self.encoded_len()?, |out| self.encode_out(out))
    }

    /// The time-stamp as an RFC 3161 token, for its time and for verifying its signature
    /// against the TSA's certificate.
    ///
    /// # Errors
    /// [`ERSError::TSP`] if `timeStamp` is not a time-stamp token.
    pub fn time_stamp_token(&self) -> Result<TimeStampToken<'a>, ERSError> {
        Ok(TimeStampToken::from_content_info(&self.time_stamp.value)?)
    }

    /// The hash tree's digest algorithm: `digestAlgorithm`, or without it the time-stamp's.
    ///
    /// # Errors
    /// As [`time_stamp_token`](Self::time_stamp_token), where the field is absent.
    pub fn hashtree_digest_algorithm(&self) -> Result<AlgorithmIdentifier<'a>, ERSError> {
        match &self.digest_algorithm {
            Some(algorithm) => Ok(algorithm.clone()),
            None => Ok(self.time_stamp_token()?.tst_info().message_imprint.hash_algorithm.clone()),
        }
    }
}
