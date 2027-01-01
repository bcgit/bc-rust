//! One signature algorithm at a time through keys, certificates, paths and CMS.

#[cfg(feature = "mldsa_composite")]
#[path = "../cms_common/mod.rs"]
mod cms_common;
#[cfg(feature = "lms")]
#[path = "../lms_common/mod.rs"]
mod lms_common;
#[cfg(any(
    all(feature = "eddsa", feature = "std"),
    feature = "lms",
    all(feature = "sm2", feature = "std")
))]
#[path = "../scratch_common/mod.rs"]
mod scratch_common;
#[cfg(any(
    all(feature = "eddsa", feature = "std"),
    feature = "lms",
    all(feature = "slhdsa", feature = "std")
))]
#[path = "../x509_common/mod.rs"]
mod x509_common;

mod eddsa;
mod lms;
mod lms_bc_java;
mod lms_key_usage;
mod mldsa_composite;
mod slhdsa;
mod slhdsa_bc_java;
mod sm2;
