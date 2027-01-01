//! The sizes of the types, pinned for the module docs' Memory Usage table (a 64-bit target).

use core::mem::size_of;

use bouncycastle_pkix::cmc::{
    BodyPart, OtherMsg, PKIData, PKIDataBuilder, PKIResponse, TaggedAttribute, TaggedContentInfo,
    TaggedRequest,
};

#[test]
#[cfg(target_pointer_width = "64")]
fn type_sizes() {
    let sizes = [
        size_of::<PKIData<'_>>(),
        size_of::<PKIResponse<'_>>(),
        size_of::<TaggedRequest<'_>>(),
        size_of::<TaggedAttribute<'_>>(),
        size_of::<TaggedContentInfo<'_>>(),
        size_of::<OtherMsg<'_>>(),
        size_of::<BodyPart<'_>>(),
        size_of::<PKIDataBuilder<'_>>(),
    ];
    assert_eq!(sizes, [336, 240, 1192, 104, 96, 96, 1192, 56]);
}
