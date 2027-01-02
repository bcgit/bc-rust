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
    #[cfg(feature = "digest")]
    assert_eq!(size_of::<bouncycastle_pkix::cmp::lightweight::CertHash>(), 88);
    #[cfg(feature = "mac")]
    {
        use bouncycastle_pkix::cmp::{PopAnswer, PopChallenge, PopChallenges};
        assert_eq!(size_of::<PopChallenge<'_, '_>>(), 80);
        assert_eq!(size_of::<PopChallenges<'_, '_>>(), 88);
        assert_eq!(size_of::<PopAnswer>(), 136);
    }
    #[cfg(all(feature = "mac", feature = "mlkem"))]
    {
        use bouncycastle_core::key_material::KeyMaterial;
        use bouncycastle_pkix::cmp::{KemBasedMacKey, KemBasedMacVerifier};
        use bouncycastle_pkix::x509::Certificate;
        assert_eq!(size_of::<KemBasedMacKey>(), 488);
        type Verifier<'c, 'a> = KemBasedMacVerifier<KeyMaterial<32>, &'c Certificate<'a>>;
        assert_eq!(size_of::<Verifier<'_, '_>>(), 128);
    }
}
