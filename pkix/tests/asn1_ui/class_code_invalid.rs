use bouncycastle_pkix::asn1::{ExplicitTagged, FixedTag, ImplicitTagged, Tag};

// Universal (0) and out-of-range (4) class codes fail when the tag is evaluated.
const UNIVERSAL: Tag = <ExplicitTagged<0, 2, u8> as FixedTag>::TAG;
const OUT_OF_RANGE: Tag = <ImplicitTagged<4, 2, u8> as FixedTag>::TAG;

fn main() {
    let _ = (UNIVERSAL, OUT_OF_RANGE);
}
