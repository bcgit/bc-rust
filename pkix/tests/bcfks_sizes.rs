//! The sizes of the module's types, pinned for its docs' Memory Usage table (a 64-bit
//! target).
#![cfg(feature = "bcfks")]

use core::mem::size_of;

use bouncycastle_pkix::bcfks::{
    BCFKSBuilder, BCFKSDecryptor, BCFKSProtection, ObjectData, ObjectStore, ObjectStoreData,
    VerifiedObjectStore,
};

#[test]
#[cfg(target_pointer_width = "64")]
fn type_sizes() {
    assert_eq!(size_of::<ObjectStore<'_>>(), 272);
    assert_eq!(size_of::<VerifiedObjectStore<'_>>(), 216);
    assert_eq!(size_of::<ObjectStoreData<'_>>(), 216);
    assert_eq!(size_of::<BCFKSBuilder<'_>>(), 104);
    assert_eq!(size_of::<ObjectData<'_>>(), 80);
    assert_eq!(size_of::<BCFKSProtection<'_>>(), 64);
    assert_eq!(size_of::<BCFKSDecryptor<'_>>(), 48);
}
