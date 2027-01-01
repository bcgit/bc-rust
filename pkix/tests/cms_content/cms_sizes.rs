//! The sizes of the decoded types, pinned for the module docs' Memory Usage table (a 64-bit
//! target).

use core::mem::size_of;

use bouncycastle_pkix::cms::{Attribute, ContentInfo, SignedAttributes, SignedData, SignerInfo};

#[test]
#[cfg(target_pointer_width = "64")]
fn decoded_type_sizes() {
    for (name, size) in [
        ("SignedData", size_of::<SignedData<'_>>()),
        ("SignerInfo", size_of::<SignerInfo<'_>>()),
        ("ContentInfo", size_of::<ContentInfo<'_>>()),
        ("SignedAttributes", size_of::<SignedAttributes<'_>>()),
        ("Attribute", size_of::<Attribute<'_>>()),
    ] {
        println!("{name}: {size}");
    }
    assert_eq!(size_of::<SignerInfo<'_>>(), 488);
    assert_eq!(size_of::<SignedData<'_>>(), 360);
    assert_eq!(size_of::<SignedAttributes<'_>>(), 112);
    assert_eq!(size_of::<Attribute<'_>>(), 96);
    assert_eq!(size_of::<ContentInfo<'_>>(), 88);
}
