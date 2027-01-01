//! The sizes of the decoded types, pinned for the module docs' Memory Usage table (a 64-bit
//! target).

use core::mem::size_of;

use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, BasicConstraints, Certificate, Extension, Extensions, KeyUsage, Name,
    SubjectPublicKeyInfo, TBSCertificate, Validity,
};

#[test]
#[cfg(target_pointer_width = "64")]
fn decoded_type_sizes() {
    let sizes = [
        ("Certificate", size_of::<Certificate<'_>>()),
        ("TBSCertificate", size_of::<TBSCertificate<'_>>()),
        ("Name", size_of::<Name<'_>>()),
        ("Extensions", size_of::<Extensions<'_>>()),
        ("Extension", size_of::<Extension<'_>>()),
        ("AlgorithmIdentifier", size_of::<AlgorithmIdentifier<'_>>()),
        ("SubjectPublicKeyInfo", size_of::<SubjectPublicKeyInfo<'_>>()),
        ("Validity", size_of::<Validity>()),
        ("BasicConstraints", size_of::<BasicConstraints>()),
        ("KeyUsage", size_of::<KeyUsage<'_>>()),
    ];
    for (name, size) in sizes {
        println!("{name}: {size}");
    }
    assert_eq!(size_of::<Certificate<'_>>(), 672);
    assert_eq!(size_of::<TBSCertificate<'_>>(), 544);
    assert_eq!(size_of::<Name<'_>>(), 80);
    assert_eq!(size_of::<Extensions<'_>>(), 80);
    assert_eq!(size_of::<BasicConstraints>(), 12);
    assert_eq!(size_of::<KeyUsage<'_>>(), 24);
}
