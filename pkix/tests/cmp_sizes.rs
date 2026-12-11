//! The sizes of the decoded types, pinned for the module docs' Memory Usage table (a 64-bit
//! target).

use core::mem::size_of;

use bouncycastle_pkix::cmp::lightweight::Transaction;
use bouncycastle_pkix::cmp::{PKIBody, PKIHeader, PKIMessage, PKIMessageBuilder};

#[test]
#[cfg(target_pointer_width = "64")]
fn decoded_type_sizes() {
    assert_eq!(size_of::<PKIMessage<'_>>(), 2688);
    assert_eq!(size_of::<PKIMessageBuilder<'_>>(), 2632);
    assert_eq!(size_of::<PKIBody<'_>>(), 2024);
    assert_eq!(size_of::<PKIHeader<'_>>(), 528);
    assert_eq!(size_of::<Transaction>(), 192);
}
