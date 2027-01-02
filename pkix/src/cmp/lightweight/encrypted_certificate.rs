//! A certificate that comes encrypted for the key that is in it (RFC 9810 Section 5.2.8.3.2).

use super::{EnrolmentRequest, IssuedCertificate, granted_key_pair, has_implicit_confirm, refused};
use crate::PKIXError;
use crate::asn1::Int;
use crate::cmp::body::CertOrEncCert;
use crate::cmp::error::CMPError;
use crate::cmp::message::PKIMessage;
use crate::cmp::status::PKIFailureInfo;
use crate::cms::{EnvelopedData, RecipientKeyUnwrapper, sole_recipient};
use crate::crmf::EncryptedKey;
use crate::operator::InputDecryptorProvider;
#[cfg(feature = "aes")]
use crate::operator::aes::AESInputDecryptorProvider;
use crate::x509::{Certificate, SubjectPublicKeyInfo};

/// A certificate that the CA has granted and encrypted, from [`encrypted_certificate`]. What is in
/// it is not known, nor whether it can be read: [`open_with`](Self::open_with) gives the
/// [`IssuedCertificate`].
#[derive(Clone, Debug)]
pub struct EncryptedCertificate<'a> {
    data: EnvelopedData<'a>,
    /// Whether the response's `certReqId` is -1, a `p10cr`'s, or 0.
    p10cr: bool,
    with_mods: bool,
}

/// The encrypted certificate of the response to `request`, where
/// [`issued_certificate`](super::issued_certificate) is for one in the clear: the answer to a
/// request whose proof of possession is `encrCert`. What that checks of the response is checked
/// here, **the certificate itself by [`EncryptedCertificate::open_with`]**.
///
/// The certificate's hash in the `certConf` is the proof that the client has the private key, so a
/// response that grants `implicitConfirm` along with it, and would have none, is refused.
///
/// The EnvelopedData says by itself which form it is, so that it is taken under `cmp2000` as well,
/// where RFC 9810 Section 5.2.2 has `cmp2021`; `PopChallenges`, whose two forms the `pvno` tells
/// apart, holds a message to it.
///
/// # Errors
/// Those of [`issued_certificate`](super::issued_certificate), with [`CMPError::Validation`] for a
/// certificate in the clear or in the deprecated `EncryptedValue`, one with a private key beside it,
/// and for `implicitConfirm`.
pub fn encrypted_certificate<'a>(
    message: &PKIMessage<'a>,
    request: EnrolmentRequest,
) -> Result<EncryptedCertificate<'a>, CMPError> {
    let granted = granted_key_pair(message, request)?;
    let CertOrEncCert::EncryptedCert(EncryptedKey::EnvelopedData(data)) =
        granted.pair.cert_or_enc_cert
    else {
        return Err(refused(PKIFailureInfo::badDataFormat, "no certificate in an EnvelopedData"));
    };
    if granted.pair.private_key.is_some() {
        return Err(refused(PKIFailureInfo::badDataFormat, "encrypted, and with a private key"));
    }
    if has_implicit_confirm(message)? {
        return Err(refused(PKIFailureInfo::badRequest, "encrypted, and not to be confirmed"));
    }
    let p10cr = request == EnrolmentRequest::p10cr;
    Ok(EncryptedCertificate { data, p10cr, with_mods: granted.with_mods })
}

impl EncryptedCertificate<'_> {
    /// [`open_with`](Self::open_with) with the content-encryption algorithms of
    /// [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// Those of [`open_with`](Self::open_with).
    #[cfg(feature = "aes")]
    pub fn open<'b, U, Kind>(
        &self,
        requested_key: &SubjectPublicKeyInfo<'_>,
        unwrapper: &U,
        out: &'b mut [u8],
    ) -> Result<IssuedCertificate<'b>, CMPError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.open_with(requested_key, unwrapper, &AESInputDecryptorProvider::new(), out)
    }

    /// Decrypts the certificate, in DER or BER, into `out`, which is as long as
    /// [`max_len`](Self::max_len) says,
    /// with `unwrapper`, over the private key of the request, which may be in a device. It is
    /// returned only if it is for `requested_key`, the public key that the request asked a
    /// certificate for; on every error `out` is all zero.
    ///
    /// A certificate with a string in segments, which BER allows, is written again with its strings
    /// whole in what `out` has beyond the encrypted certificate:
    /// [`definite_len`](crate::asn1::definite_len) of `max_len` more serves. Its signature is
    /// verified over the DER form ([`Certificate::from_ber`]).
    ///
    /// The name of the recipient is not looked at: "the client MAY ignore it" (RFC 9810 Section
    /// 5.2.8.3.2). The rest is as for a certificate that came in the clear: that it has the names
    /// asked for and chains to a trust anchor is the caller's to establish before confirming it.
    /// It is confirmed by its hash, **and that is owed**: without it the CA has no proof, and
    /// revokes it.
    ///
    /// **Open none but from a message that verified.** All that can go wrong up to there being a
    /// certificate is one error, so that no answer tells anybody which it was.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badMessageCheck` if no certificate comes of the decryption,
    /// for whatever reason, a short `out` among them, or there are more recipients than one, and
    /// with `badCertTemplate` if the certificate is for another key.
    pub fn open_with<'b, U, P, Kind>(
        &self,
        requested_key: &SubjectPublicKeyInfo<'_>,
        unwrapper: &U,
        provider: &P,
        out: &'b mut [u8],
    ) -> Result<IssuedCertificate<'b>, CMPError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider,
    {
        let unread = || refused(PKIFailureInfo::badMessageCheck, "no certificate is decrypted");
        out.fill(0);
        let len = sole_recipient(self.data.recipients())
            .and_then(|recipient| self.data.decrypt_with_out(&recipient, unwrapper, provider, out))
            .map_err(|_| unread())?;
        let error = match certificate(out, len) {
            Ok(certificate) if certificate.subject_public_key_info() == requested_key => None,
            Ok(_) => {
                Some(refused(PKIFailureInfo::badCertTemplate, "a certificate for another key"))
            }
            Err(_) => Some(unread()),
        };
        if let Some(error) = error {
            out.fill(0);
            return Err(error);
        }
        let certificate = certificate(out, len)?;
        Ok(IssuedCertificate {
            certificate,
            private_key: None,
            cert_req_id: Int::small(if self.p10cr { -1 } else { 0 }),
            with_mods: self.with_mods,
            implicit_confirm: false,
        })
    }

    /// The length of `out` that [`open_with`](Self::open_with) needs, that of the encrypted
    /// certificate, unless that has a string in segments.
    pub fn max_len(&self) -> usize {
        let content = self.data.encrypted_content_info.encrypted_content.as_ref();
        content.map_or(0, |content| content.as_bytes().len())
    }
}

/// The certificate of `len` octets at the front of `out`, with the rest of `out` to put the strings
/// together in.
fn certificate(out: &mut [u8], len: usize) -> Result<Certificate<'_>, PKIXError> {
    let (encoded, scratch) = out.split_at_mut_checked(len).unwrap_or_default();
    Certificate::from_ber(encoded, scratch)
}
