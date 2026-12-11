//! The sizes of the module's types, pinned for its docs' Memory Usage table (a 64-bit
//! target).
#![cfg(feature = "pbe")]

use core::mem::size_of;

use bouncycastle_pkix::pkcs12::{PFX, PfxBuilder, Pkcs12Password, SafeBag, SafeContentsBuilder};

#[test]
#[cfg(target_pointer_width = "64")]
fn type_sizes() {
    assert_eq!(size_of::<Pkcs12Password>(), 416);
    assert_eq!(size_of::<PFX<'_>>(), 224);
    assert_eq!(size_of::<SafeBag<'_>>(), 168);
    assert_eq!(size_of::<SafeContentsBuilder<'_>>(), 64);
    assert_eq!(size_of::<PfxBuilder<'_>>(), 64);
}
