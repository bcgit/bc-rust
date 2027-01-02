//! The sizes of the types, pinned for the module docs' Memory Usage table (a 64-bit target).

use core::mem::size_of;

use bouncycastle_pkix::cmc::{
    AddExtensions, BodyPart, CMCPublicationInfo, CMCStatusInfo, CMCStatusInfoV2, EncryptedPOP,
    GetCRL, ModCertTemplate, OtherMsg, PKIData, PKIDataBuilder, PKIResponse, RevokeRequest, Status,
    StoredNonce, StoredTransactionId, TaggedAttribute, TaggedContentInfo, TaggedRequest,
};
use bouncycastle_pkix::cmc::{
    CertificateSignedRequest, CertificateSignedResponse, NoSignatureRequest, SelfSignedRequest,
    SimplePKIResponse, UnsignedRevocationRequest,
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
        size_of::<Status<'_>>(),
        size_of::<EncryptedPOP<'_>>(),
        size_of::<ModCertTemplate<'_>>(),
        size_of::<GetCRL<'_>>(),
        size_of::<RevokeRequest<'_>>(),
        size_of::<AddExtensions<'_>>(),
        size_of::<CMCPublicationInfo<'_>>(),
    ];
    assert_eq!(controls, [192, 144, 200, 1488, 712, 208, 152, 168, 256]);
    assert_eq!([size_of::<StoredTransactionId>(), size_of::<StoredNonce>()], [72; 2]);
    let verified = [
        size_of::<CertificateSignedRequest<'_>>(),
        size_of::<CertificateSignedResponse<'_>>(),
        size_of::<SelfSignedRequest<'_>>(),
        size_of::<SimplePKIResponse<'_>>(),
        size_of::<UnsignedRevocationRequest<'_>>(),
        size_of::<NoSignatureRequest<'_>>(),
    ];
    assert_eq!(verified, [16, 16, 1208, 360, 16, 1208]);
}

#[test]
#[cfg(all(target_pointer_width = "64", feature = "pbe"))]
fn shared_secret_sizes() {
    use bouncycastle_pkix::cmc::{SharedSecret, SharedSecretRequest, SharedSecretResponse};
    let sizes = [
        size_of::<SharedSecret<'_>>(),
        size_of::<SharedSecretRequest<'_>>(),
        size_of::<SharedSecretResponse<'_>>(),
    ];
    assert_eq!(sizes, [40, 16, 16]);
}

#[test]
#[cfg(all(target_pointer_width = "64", feature = "mac"))]
fn proof_sizes() {
    use bouncycastle_pkix::cmc::{
        POP_LINK_SCRATCH_LEN, PopLink, ProofVerifier, ProvedRequest, SharedSecret,
    };
    let sizes = [
        size_of::<PopLink<'_>>(),
        size_of::<ProofVerifier<'_, SharedSecret<'_>>>(),
        size_of::<ProvedRequest<'_, '_, '_>>(),
    ];
    assert_eq!(sizes, [208, 32, 32]);
    assert_eq!(POP_LINK_SCRATCH_LEN, 272);
    use bouncycastle_pkix::cmc::{OpenedPopChallenge, PopAnswers, PopChallenge, ProvedPossession};
    let sizes = [
        size_of::<PopChallenge<'_, '_>>(),
        size_of::<PopAnswers<'_>>(),
        size_of::<OpenedPopChallenge<'_, '_>>(),
        size_of::<ProvedPossession<'_, '_>>(),
    ];
    assert_eq!(sizes, [224, 296, 88, 16]);
}
