//! The sizes of the path validation types, pinned for the module docs' Memory Usage section
//! (a 64-bit target).
#![cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]

use core::mem::size_of;

use bouncycastle_pkix::certpath::{
    CertPath, PKIXBuilderParameters, PKIXCertPathValidatorResult, PKIXParameters, PolicyNode,
    PolicyTree, TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::x509::Certificate;

#[test]
#[cfg(target_pointer_width = "64")]
fn type_sizes() {
    assert_eq!(size_of::<Certificate<'_>>(), 672);
    assert_eq!(size_of::<CertPath<'_, '_>>(), 32);
    assert_eq!(size_of::<TrustAnchor<'_>>(), 1024);
    assert_eq!(size_of::<X509CertSelector<'_, '_>>(), 208);
    // The verifier policy's SM2 signer's identifier.
    let sm2 = if cfg!(feature = "sm2") { 16 } else { 0 };
    assert_eq!(size_of::<PKIXParameters<'_, '_>>(), 376 + sm2);
    assert_eq!(size_of::<PKIXBuilderParameters<'_, '_>>(), 392 + sm2);
    assert_eq!(size_of::<PolicyNode<'_>>(), 120);
    assert_eq!(size_of::<PolicyTree<'_>>(), 7688);
    assert_eq!(size_of::<PKIXCertPathValidatorResult<'_, '_, '_>>(), 7840);
}
