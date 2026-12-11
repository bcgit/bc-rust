//! The sizes of the decoded types, pinned for the module docs' Memory Usage table (a 64-bit
//! target).
#![cfg(feature = "digest")]

use core::mem::size_of;

use bouncycastle_pkix::ers::{ArchiveTimeStamp, EvidenceRecord};

#[test]
#[cfg(target_pointer_width = "64")]
fn decoded_type_sizes() {
    assert_eq!(size_of::<EvidenceRecord<'_>>(), 336);
    assert_eq!(size_of::<ArchiveTimeStamp<'_>>(), 352);
}
