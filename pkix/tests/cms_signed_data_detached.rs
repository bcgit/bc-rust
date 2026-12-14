//! An external signature from the one-buffer builder (RFC 5652 Section 5.2): the message
//! has no `eContent`, the same version and the same signers as one that carries its
//! content, and verifies over the content given beside it and over no other.
#![cfg(all(feature = "ecdsa", feature = "std"))]

#[path = "cms_signer_common/mod.rs"]
mod common;

use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, SignedDataBuilder, SignerAttributes, SignerIdentifier, oid,
};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::{Certificate, Time};
use bouncycastle_rng::DefaultRNG;
use common::{CONTENT, ec_certificate, ec_key};

#[test]
fn a_detached_message_verifies_over_the_content_beside_it() {
    let (pk, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let certificates = [certificate.clone()];
    let attributes =
        SignerAttributes::new().with_signing_time(Time::new(2026, 12, 14, 9, 0, 0).unwrap());
    let key_id = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"detached-key"));

    for (sid, version) in [(SignerIdentifier::from_certificate(&certificate), 1), (key_id, 3)] {
        let message = |detached: bool| {
            let mut scratch = Vec::new();
            let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch)
                .with_certificates(&certificates);
            if detached {
                builder = builder.detached();
            }
            builder.add_signer_with_attributes(&sid, signer(), &attributes).unwrap();
            builder.finish().unwrap()
        };
        let (attached, detached) = (message(false), message(true));

        let info = ContentInfo::from_ber(&detached, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        assert_eq!(signed.content(), None);
        assert_eq!(signed.encap_content_info.e_content_type, oid::ID_DATA);
        // Sections 5.1 and 5.2: the version does not depend on the content being there.
        assert_eq!(signed.version, version);
        let attached_info = ContentInfo::from_ber(&attached, &mut []).unwrap();
        assert_eq!(attached_info.signed_data().unwrap().version, version);

        let signer_info = signed.signers().next().unwrap().unwrap();
        let provider = KeyVerifierProvider::new(&pk);
        signed.verify_signer_detached(&signer_info, CONTENT, &provider).unwrap();
        assert_eq!(
            signed.verify_signer_detached(&signer_info, b"what the signer did not sign", &provider),
            Err(CMSError::MessageDigestMismatch)
        );
        assert_eq!(
            signed.verify_signer(&signer_info, &provider),
            Err(CMSError::NoEncapsulatedContent)
        );
        // The digest is the content's, as in the message that carries it.
        let attached_signed = attached_info.signed_data().unwrap();
        let attached_signer = attached_signed.signers().next().unwrap().unwrap();
        assert_eq!(
            signer_info.signed_attrs.as_ref().unwrap().message_digest().unwrap(),
            attached_signer.signed_attrs.as_ref().unwrap().message_digest().unwrap()
        );
    }
}
