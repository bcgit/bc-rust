//! The Evidence Record Syntax (RFC 4998): proof that data objects existed at a time, kept
//! good as algorithms and certificates age, on [`crate::tsp`]'s time-stamp tokens.
//!
//! A relying party reads an [`EvidenceRecord`] and checks it against the data with
//! [`EvidenceRecord::verify_data_objects`] or [`EvidenceRecord::verify_data_group`], then
//! verifies the time-stamps it relies on. An archive collects data objects in an
//! [`ArchiveTimeStampBuilder`], has the root of its hash tree time-stamped and takes an
//! evidence record for each object; later it renews the record, with
//! [`EvidenceRecord::renew_time_stamp`] before a time-stamp's algorithms or certificate
//! fail and with [`EvidenceRecord::renew_hash_tree`] before the hash algorithm does.
//! `verify_data_objects` works without an allocator; `verify_data_group`, creation and
//! renewal need the `alloc` feature. The time-stamps themselves are requested and made
//! with [`crate::tsp`].
//!
//! # Usage Examples
//!
//! Verifying a record against the archived data, then its most recent time-stamp against
//! the TSA's certificate:
//!
//! ```no_run
//! use bouncycastle_pkix::ers::EvidenceRecord;
//!
//! # let (record, data, tsa_certificate) = ([0u8; 0], [0u8; 0], [0u8; 0]);
//! let record = EvidenceRecord::from_ber(&record, &mut [])?;
//! record.verify_data_objects(&[&data[..]])?;
//! let last = record.last_archive_time_stamp()?;
//! last.time_stamp_token()?.verify_by_certificate(&tsa_certificate)?;
//! # Ok::<(), bouncycastle_pkix::ers::ERSError>(())
//! ```
//!
//! [`ArchiveTimeStampBuilder`] has an example of creation.
//!
//! # Memory Usage
//!
//! Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `EvidenceRecord` | 336 |
//! | `ArchiveTimeStamp` | 352 |
//!
//! Verifying adds one decoded `TimeStampToken` and one hash state at a time. With `alloc`
//! it also holds a `Vec` of references to the hash values of the list being hashed, and
//! `verify_data_group` one hash value for each object; without, nothing is allocated.
//!
//! # 🚨 Security Considerations 🚨
//!
//! `verify_data_objects` and `verify_data_group` check hash values and the order of the
//! time-stamps' times. They verify no signature and read no clock. A record is evidence
//! only if, as well (RFC 4998 Section 5.3), each time-stamp's signature verifies against a
//! TSA certificate the application trusts and that was valid at the time of the next
//! time-stamp, the last one being valid now, and each chain's hash algorithm was still
//! secure when the next chain began. [`ArchiveTimeStamp::time_stamp_token`] gives each
//! token for that; which TSAs, certificates and algorithms to accept, and until when, is
//! the application's policy.
//!
//! `cryptoInfos` and `encryptionInfo` are covered by no time-stamp. A record's
//! `digestAlgorithms` is not checked against the algorithms its archive time-stamps use.
//!
//! A record that verifies for a data object shows that the object existed when the first
//! time-stamp was made. The first hash value list may hold the hash values of other
//! objects, a group's or those beside the object in the archive's tree, and the record
//! verifies for each of them; [`EvidenceRecord::verify_data_group`] shows that the objects
//! given are all of them, and does not accept a single object under a tree as a group of
//! one.
//!
//! With `alloc`, each list of hash values is sorted. Without it the values are ordered by
//! repeated search, quadratic in the list's length, so a list of more than
//! [`MAX_HASH_LIST_LEN`] values is refused ([`ERSError::HashListTooLong`]): a record for a
//! larger group of data objects verifies only with `alloc`.

#[cfg(feature = "alloc")]
mod create;
mod error;
mod hashtree;
pub mod oid;
mod record;
mod verify;

#[cfg(feature = "alloc")]
pub use create::ArchiveTimeStampBuilder;
pub use error::ERSError;
pub use hashtree::{DataObject, MAX_HASH_LIST_LEN};
pub use record::{
    ArchiveTimeStamp, ArchiveTimeStampChain, ArchiveTimeStampSequence, EncryptionInfo,
    EvidenceRecord, PartialHashtree,
};
