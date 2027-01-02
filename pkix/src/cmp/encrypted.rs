//! What a CMP message has encrypted for one recipient (RFC 9810 Section 5.2.2): a certificate for
//! the key that is in it (Section 5.2.8.3.2).

use crate::asn1::Int;
use crate::cmp::body::{CertOrEncCert, CertResponse, CertifiedKeyPair};
use crate::cmp::error::CMPError;
use crate::cmp::status::PKIStatusInfo;
use crate::cms::{
    CMSError, ContentInfo, EnvelopedData, EnvelopedDataBuilder, IssuerAndSerialNumber,
    RecipientIdentifier, SignerIdentifier, sole_recipient,
};
use crate::crmf::EncryptedKey;
use crate::operator::OutputEncryptor;
use crate::x509::Certificate;

/// `content` encrypted for `rid`, whom `add_recipient` adds, as the `EnvelopedData` in `out`.
pub(in crate::cmp) fn encrypt_out<'b, E: OutputEncryptor>(
    content: &[u8],
    rid: &RecipientIdentifier<'_>,
    encryptor: E,
    add_recipient: impl FnOnce(
        &mut EnvelopedDataBuilder<'_, E>,
        &RecipientIdentifier<'_>,
    ) -> Result<(), CMSError>,
    scratch: &mut [u8],
    out: &'b mut [u8],
) -> Result<EnvelopedData<'b>, CMPError> {
    let mut builder = EnvelopedDataBuilder::new(scratch, encryptor);
    add_recipient(&mut builder, rid).map_err(cms_error)?;
    let len = builder.finish_out(content, out).map_err(cms_error)?;
    read_encrypted(out.get(..len).unwrap_or_default(), rid)
}

/// As [`encrypt_out`], with `out` made the length it needs.
#[cfg(feature = "alloc")]
pub(in crate::cmp) fn encrypt_vec_backed<'b, E: OutputEncryptor>(
    content: &[u8],
    rid: &RecipientIdentifier<'_>,
    encryptor: E,
    add_recipient: impl FnOnce(
        &mut EnvelopedDataBuilder<'_, E>,
        &RecipientIdentifier<'_>,
    ) -> Result<(), CMSError>,
    out: &'b mut alloc::vec::Vec<u8>,
) -> Result<EnvelopedData<'b>, CMPError> {
    let mut scratch = alloc::vec::Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor);
    add_recipient(&mut builder, rid).map_err(cms_error)?;
    *out = builder.finish(content).map_err(cms_error)?;
    read_encrypted(out, rid)
}

/// Reads what a builder wrote, which is refused unless it is for `rid` and no other: "It contains
/// only one RecipientInfo structure because the content is encrypted only for one recipient"
/// (Section 5.2.2).
fn read_encrypted<'b>(
    encoded: &'b [u8],
    rid: &RecipientIdentifier<'_>,
) -> Result<EnvelopedData<'b>, CMPError> {
    let data = ContentInfo::from_ber(encoded, &mut []).and_then(|info| info.enveloped_data());
    let data = data.map_err(cms_error)?;
    if data.recipient_for(rid).is_err() || sole_recipient(data.recipients()).is_err() {
        return Err(CMPError::InvalidForCreation(
            "one recipient is added, under the identifier that is given",
        ));
    }
    Ok(data)
}

/// An error of the builder, or of the operators under it.
fn cms_error(error: CMSError) -> CMPError {
    match error {
        CMSError::PKIX(e) => e.into(),
        CMSError::ASN1(e) => e.into(),
        e => CMPError::CMS(e),
    }
}

fn identifier<'a>(certificate: &Certificate<'a>) -> RecipientIdentifier<'a> {
    SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: certificate.issuer().clone(),
        serial_number: certificate.serial_number().clone(),
    })
}

impl<'a> CertResponse<'a> {
    /// The request `cert_req_id` granted, with `certificate` **encrypted for the key that is in
    /// it** and the status `accepted`: the answer to a request whose proof of possession is
    /// `encrCert`, for a key that cannot sign. The client shows that it has the private key by the
    /// hash of the certificate, which it has to decrypt first (RFC 9810 Section 5.2.8.3.2).
    ///
    /// `add_recipient` adds the one recipient, under the identifier that it is given, with the
    /// wrapper **made from the public key of the certificate**, which is not checked here:
    ///
    /// * RSA: `|builder, rid| builder.add_key_trans_recipient(rid, &wrapper, &mut rng)`;
    /// * ML-KEM: [`add_kem_recipient`](EnvelopedDataBuilder::add_kem_recipient);
    /// * ECDH, X25519 or X448:
    ///   [`add_key_agree_recipient`](EnvelopedDataBuilder::add_key_agree_recipient).
    ///
    /// `encryptor` has a new key of its own. The `EnvelopedData` is written into `out`; `scratch`
    /// takes the certificate, and its encryption and the recipient's entry after it.
    ///
    /// Until a `certConf` with the right hash has arrived there is no proof, so:
    ///
    /// * "the CA MUST NOT publish the certificate" before it does, and revokes one that is not
    ///   confirmed;
    /// * the response has no `implicitConfirm`, whatever the request asked. A
    ///   [`PKIMessageBuilder`](crate::cmp::PKIMessageBuilder) does not write one with both;
    /// * the header's `pvno` is `cmp2021`, for the `EnvelopedData` (Section 7).
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] if `add_recipient` added none, another or a second,
    /// [`CMPError::ASN1`] if `scratch` or `out` is too small, and the builder's, the encryptor's
    /// and the wrapper's.
    pub fn accepted_encrypted<E: OutputEncryptor>(
        cert_req_id: Int<'a>,
        certificate: &Certificate<'_>,
        encryptor: E,
        add_recipient: impl FnOnce(
            &mut EnvelopedDataBuilder<'_, E>,
            &RecipientIdentifier<'_>,
        ) -> Result<(), CMSError>,
        scratch: &mut [u8],
        out: &'a mut [u8],
    ) -> Result<Self, CMPError> {
        let rid = identifier(certificate);
        let len = certificate.encode_out(scratch)?;
        let (content, scratch) = scratch.split_at_mut_checked(len).unwrap_or_default();
        let data = encrypt_out(content, &rid, encryptor, add_recipient, scratch, out)?;
        Ok(Self::encrypted(cert_req_id, data))
    }

    /// As [`accepted_encrypted`](Self::accepted_encrypted), with `out` made the length it needs.
    ///
    /// # Errors
    /// Those of [`accepted_encrypted`](Self::accepted_encrypted), less those for a short buffer.
    #[cfg(feature = "alloc")]
    pub fn accepted_encrypted_vec_backed<E: OutputEncryptor>(
        cert_req_id: Int<'a>,
        certificate: &Certificate<'_>,
        encryptor: E,
        add_recipient: impl FnOnce(
            &mut EnvelopedDataBuilder<'_, E>,
            &RecipientIdentifier<'_>,
        ) -> Result<(), CMSError>,
        out: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, CMPError> {
        let rid = identifier(certificate);
        let data = encrypt_vec_backed(&certificate.encode()?, &rid, encryptor, add_recipient, out)?;
        Ok(Self::encrypted(cert_req_id, data))
    }

    fn encrypted(cert_req_id: Int<'a>, data: EnvelopedData<'a>) -> Self {
        CertResponse {
            cert_req_id,
            status: PKIStatusInfo::accepted(),
            certified_key_pair: Some(CertifiedKeyPair {
                cert_or_enc_cert: CertOrEncCert::EncryptedCert(EncryptedKey::EnvelopedData(data)),
                private_key: None,
                publication_info: None,
            }),
            rsp_info: None,
        }
    }
}
