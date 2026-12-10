//! The sizes of the decoded types, pinned for the module docs' Memory Usage table (a 64-bit
//! target).

use core::mem::size_of;

use bouncycastle_pkix::tsp::{TSTInfo, TimeStampReq, TimeStampResp, TimeStampToken};

#[test]
#[cfg(target_pointer_width = "64")]
fn decoded_type_sizes() {
    assert_eq!(size_of::<TimeStampToken<'_>>(), 1184);
    assert_eq!(size_of::<TSTInfo<'_>>(), 352);
    assert_eq!(size_of::<TimeStampResp<'_>>(), 216);
    assert_eq!(size_of::<TimeStampReq<'_>>(), 224);
}
