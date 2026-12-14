//! The sizes of the decoded types, pinned for the module docs' Memory Usage table (a 64-bit
//! target).

use core::mem::size_of;

use bouncycastle_pkix::crmf::{CertReqMsg, CertTemplate, Controls, ProofOfPossession, RegInfo};

#[test]
#[cfg(target_pointer_width = "64")]
fn decoded_type_sizes() {
    assert_eq!(size_of::<CertReqMsg<'_>>(), 1192);
    assert_eq!(size_of::<CertTemplate<'_>>(), 544);
    assert_eq!(size_of::<ProofOfPossession<'_>>(), 456);
    assert_eq!(size_of::<Controls<'_>>(), 80);
    assert_eq!(size_of::<RegInfo<'_>>(), 80);
}
