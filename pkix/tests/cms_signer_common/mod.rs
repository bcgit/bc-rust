//! A P-256 signer with its certificate, and one-signer messages from the one-buffer
//! builder and from the stream writer, for the tests of what a signer carries.
#![allow(dead_code)]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSA, ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Int, UTF8String};
use bouncycastle_pkix::cms::{
    CMSError, SignedDataBuilder, SignedDataStreamBuilder, SignedDataStreamWriter, SignerAttributes,
    SignerIdentifier,
};
use bouncycastle_pkix::operator::{ContentSigner, KeySigner, PKIXSignatureAlgorithm};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, SubjectPublicKeyInfo, TBSCertificate, Time, Validity,
    Version, oid as x509_oid, sign_tbs_certificate_out,
};
use bouncycastle_rng::DefaultRNG;

pub const CONTENT: &[u8] = b"what the signer signed";

/// A P-256 key pair.
pub fn ec_key() -> (ECDSAPublicKey<P256, SHA256>, ECDSAPrivateKey<P256, SHA256>) {
    ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap()
}

/// A certificate's DER for `spki`, named `cn` and signed by `signer` as its own issuer.
pub fn certificate_for<S: ContentSigner>(
    cn: &str,
    spki: SubjectPublicKeyInfo<'_>,
    signer: S,
) -> Vec<u8> {
    let cn = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new(cn)),
    }];
    let mut name_scratch = [0u8; 64];
    let name = bouncycastle_pkix::x509::Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let tbs = TBSCertificate {
        version: Version::V3,
        serial_number: Int::new(&[0x42]).unwrap(),
        signature: signer.algorithm_identifier(),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        },
        subject: name,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let mut der = vec![0u8; 4096];
    let len = sign_tbs_certificate_out(&tbs, signer, &mut der).unwrap();
    der.truncate(len);
    der
}

/// A self-signed P-256 certificate's DER, for `sk`.
pub fn ec_certificate(
    pk: &ECDSAPublicKey<P256, SHA256>,
    sk: &ECDSAPrivateKey<P256, SHA256>,
) -> Vec<u8> {
    assert_eq!(ECDSA::<P256, SHA256>::algorithm_identifier().parameters, None);
    let point = pk.encode();
    let signer = KeySigner::new(sk, &mut DefaultRNG::default()).unwrap();
    certificate_for(
        "CMS attribute signer",
        ec_subject_public_key_info::<P256>(&point).unwrap(),
        signer,
    )
}

/// The message the one-buffer builder makes over [`CONTENT`] for one signer.
pub fn built<S: ContentSigner>(
    sid: &SignerIdentifier<'_>,
    signer: S,
    attributes: &SignerAttributes<'_>,
) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    builder.add_signer_with_attributes(sid, signer, attributes)?;
    builder.finish()
}

/// The message the stream writer makes over [`CONTENT`] for one signer, in a buffer of
/// `room` octets for the signer.
pub fn streamed_in<S: ContentSigner>(
    sid: &SignerIdentifier<'_>,
    signer: S,
    attributes: &SignerAttributes<'_>,
    room: usize,
) -> Result<Vec<u8>, CMSError> {
    let mut builder = SignedDataStreamBuilder::<1>::new_bounded();
    builder.add_signer(sid, &signer)?;
    let mut out = vec![0u8; room.max(256)];
    let mut message = Vec::new();
    let (len, mut writer) = builder.start_stream_out(&mut out)?;
    message.extend_from_slice(&out[..len]);
    let len = writer.update_out(CONTENT, &mut out)?;
    message.extend_from_slice(&out[..len]);
    let len = writer.signer_over_content_with_attributes_out(
        sid,
        signer,
        attributes,
        &mut out[..room],
    )?;
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out[..SignedDataStreamWriter::FINISH_LEN])?;
    message.extend_from_slice(&out[..len]);
    Ok(message)
}

/// [`streamed_in`] with room to spare.
pub fn streamed<S: ContentSigner>(
    sid: &SignerIdentifier<'_>,
    signer: S,
    attributes: &SignerAttributes<'_>,
) -> Result<Vec<u8>, CMSError> {
    streamed_in(sid, signer, attributes, 16384)
}

/// An RSA-2048 key as RSASSA-PSS with SHA-256's, and a certificate for it under
/// `rsaEncryption`, signed with the same key as `sha256WithRSAEncryption`.
#[cfg(feature = "rsa")]
pub mod rsa {
    use bouncycastle_core::traits::KeyPairGenerator;
    use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256};
    use bouncycastle_modexp::rsa::{RSAPrivateKey, RSAPublicKey};
    use bouncycastle_pkix::operator::DeterministicKeySigner;
    use bouncycastle_pkix::x509::algorithms::{rsa_public_key_out, rsa_subject_public_key_info};
    use bouncycastle_rng::DefaultRNG;

    pub type PssPublicKey = RSAPublicKey<RSA2048_PSS_SHA256>;
    pub type PssPrivateKey = RSAPrivateKey<RSA2048_PSS_SHA256>;

    pub fn pss_key_and_certificate() -> (PssPublicKey, PssPrivateKey, Vec<u8>) {
        let (pk, sk) = PssPrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        let mut pk_der = [0u8; 300];
        let pk_len = rsa_public_key_out(pk.components(), &mut pk_der).unwrap();
        let issuer = sk.components().key::<RSA2048_PKCS1_v1_5_SHA256>();
        let der = super::certificate_for(
            "CMS RSA-PSS signer",
            rsa_subject_public_key_info(&pk_der[..pk_len]).unwrap(),
            DeterministicKeySigner::new(&issuer).unwrap(),
        );
        (pk, sk, der)
    }
}
