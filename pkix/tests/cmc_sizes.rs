//! The sizes of the types, pinned for the module docs' Memory Usage table (a 64-bit target).

use core::mem::size_of;

use bouncycastle_pkix::cmc::{
    AddExtensions, BodyPart, CMCPublicationInfo, CMCStatusInfo, CMCStatusInfoV2, EncryptedPOP,
    GetCRL, ModCertTemplate, OtherMsg, PKIData, PKIDataBuilder, PKIResponse, RevokeRequest,
    TaggedAttribute, TaggedContentInfo, TaggedRequest,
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
    let controls = [
        size_of::<CMCStatusInfoV2<'_>>(),
        size_of::<CMCStatusInfo<'_>>(),
        size_of::<EncryptedPOP<'_>>(),
        size_of::<ModCertTemplate<'_>>(),
        size_of::<GetCRL<'_>>(),
        size_of::<RevokeRequest<'_>>(),
        size_of::<AddExtensions<'_>>(),
        size_of::<CMCPublicationInfo<'_>>(),
    ];
    assert_eq!(controls, [192, 144, 1488, 712, 208, 152, 168, 256]);
}
