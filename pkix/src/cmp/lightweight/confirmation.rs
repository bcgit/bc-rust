//! The confirmation of a certificate (RFC 9483 Section 4.1.1, `certConf`).

use bouncycastle_core::traits::Hash;
use bouncycastle_digest::sm3::SM3;
use bouncycastle_utils::ct::ct_eq_bytes;

use super::refused;
use super::rejection::{Outcome, outcome};
use crate::any_digest::AnyDigest;
use crate::asn1::{Asn1, Config, Int, OID, OctetString, oid};
use crate::cmp::body::CertStatus;
use crate::cmp::error::CMPError;
use crate::cmp::header::Pvno;
use crate::cmp::status::{PKIFailureInfo, PKIStatusInfo};
use crate::operator::MAX_DIGEST_LEN;
use crate::operator::oid::{
    ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512, ID_SHAKE128, ID_SHAKE256, ID_SM3,
};
use crate::x509::oid::{
    ECDSA_WITH_SHA224, ECDSA_WITH_SHA256, ECDSA_WITH_SHA384, ECDSA_WITH_SHA512, ID_ED448,
    ID_ED25519, ID_RSASSA_PSS, ID_RSASSA_PSS_SHAKE128, ID_RSASSA_PSS_SHAKE256,
    SHA1_WITH_RSA_ENCRYPTION, SHA224_WITH_RSA_ENCRYPTION, SHA256_WITH_RSA_ENCRYPTION,
    SHA384_WITH_RSA_ENCRYPTION, SHA512_WITH_RSA_ENCRYPTION, SM2_WITH_SM3,
};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate};

/// The hash of a certificate in the DER form, as a `certConf` has it: what [`cert_hash`] makes.
#[derive(Clone, Debug)]
pub struct CertHash {
    hash: [u8; MAX_DIGEST_LEN],
    len: usize,
    hash_alg: Option<OID<'static>>,
}

impl CertHash {
    /// The hash.
    pub fn as_bytes(&self) -> &[u8] {
        self.hash.get(..self.len).unwrap_or_default()
    }

    /// The hash algorithm, if it has to be named.
    pub fn hash_alg(&self) -> Option<AlgorithmIdentifier<'static>> {
        self.hash_alg.clone().map(AlgorithmIdentifier::new)
    }

    /// The `pvno` of the `certConf`: "MUST be 3 to indicate CMP v3 in certConf messages when using
    /// the hashAlg field", and `cmp2000` otherwise.
    pub fn pvno(&self) -> Pvno {
        if self.hash_alg.is_some() { Pvno::cmp2021 } else { Pvno::cmp2000 }
    }
}

/// The hash of `certificate` for its confirmation, over its DER form, and with what: the hash that
/// its signature algorithm names, in the identifier or in the parameters (RFC 9810 Section 5.3.18),
/// or for Ed25519 and Ed448 the one that RFC 9481 Section 3.3 gives it. Where neither says one, as
/// for ML-DSA and SLH-DSA, or this crate does not know the algorithm, it is SHA-512, which the
/// confirmation then names, and that takes `cmp2021` ([`CertHash::pvno`]). A Composite ML-DSA or a
/// HashSLH-DSA algorithm is one of these, although its name has a hash in it, the pre-hash's.
///
/// The certificate is not checked: confirm none that is not for the key and the names asked for.
///
/// # Errors
/// [`PKIXError::NoSignedBytes`](crate::PKIXError::NoSignedBytes) in a [`CMPError::PKIX`] for a
/// certificate that was not decoded, [`CMPError::Validation`] with `badAlg` for RSASSA-PSS over a
/// hash that is not served, and [`CMPError::ASN1`] or [`CMPError::PKIX`] if the certificate or the
/// parameters are not in the form they have to be.
pub fn cert_hash(certificate: &Certificate<'_>) -> Result<CertHash, CMPError> {
    match hash_of_signature(&certificate.signature_algorithm)? {
        Some(rule) => hash_under(&rule, certificate, None),
        None => hash_under(&ID_SHA512, certificate, Some(ID_SHA512)),
    }
}

/// The `CertStatus` of a `certConf` that accepts the issued certificate with this `cert_hash`, of
/// [`cert_hash`](cert_hash()) (RFC 9483 Section 4.1.1), with the status `accepted`. `cert_req_id`
/// is the response's, "to match this confirmation with the corresponding req/rep" (RFC 9810
/// Appendix F, `CertStatus`). The header's `pvno` is [`CertHash::pvno`].
pub fn cert_status<'a>(cert_hash: &'a CertHash, cert_req_id: Int<'a>) -> CertStatus<'a> {
    CertStatus {
        cert_hash: OctetString::new(cert_hash.as_bytes()),
        cert_req_id,
        status_info: Some(PKIStatusInfo::accepted()),
        hash_alg: cert_hash.hash_alg(),
    }
}

impl CertStatus<'_> {
    /// Whether this accepts `certificate`, the one that was issued: `false` if it says `rejection`,
    /// whatever its hash, and otherwise `true` only with the certificate's hash. `pvno` is that of
    /// the message it came in.
    ///
    /// **This is one entry of a message**: that the message verified and is of the operation is
    /// [`PKIMessage`](crate::cmp::PKIMessage)'s and [`Transaction`](super::Transaction)'s, and that
    /// it has this entry and no other, and that the `cert_req_id` is that of the response, is for
    /// the caller to check. A `certConf` without an entry for a certificate rejects it.
    ///
    /// Where the signature algorithm has no hash of its own, a `hash_alg` is due, and
    /// [`cert_status`] writes it. Without it RFC 9810 Section 5.3.18 leaves open what the hash is,
    /// and that which bc-java sends by default is taken, **one for each algorithm**, which still has
    /// to be the hash of this certificate:
    ///
    /// | Signature algorithm | Hash |
    /// | --- | --- |
    /// | ML-DSA | SHA-512 |
    /// | Composite ML-DSA, HashSLH-DSA | the one in the algorithm's name |
    /// | SLH-DSA-SHA2-128s, -128f | SHA-256 |
    /// | SLH-DSA-SHA2-192s, -192f, -256s, -256f | SHA-512 |
    /// | SLH-DSA-SHAKE-128s, -128f | SHAKE128 |
    /// | SLH-DSA-SHAKE-192s, -192f, -256s, -256f | SHAKE256 |
    ///
    /// SHAKE128 has 32 octets here and SHAKE256 64 (RFC 9481 Section 2.2).
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badCertId` for the hash of another certificate, with `badAlg`
    /// without a `hash_alg` for any other signature algorithm that has no hash of its own known
    /// here, and for HashML-DSA, which is not for certificates (RFC 9881 Section 8.3), or with one
    /// that is not SHA-2, SHA-3 or SHAKE, with `badDataFormat` for a `hash_alg` under another `pvno`
    /// than `cmp2021`, a `failInfo` with an acceptance, and any other status; and those of [`cert_hash`](cert_hash()).
    pub fn confirms(&self, pvno: Pvno, certificate: &Certificate<'_>) -> Result<bool, CMPError> {
        if self.hash_alg.is_some() && pvno != Pvno::cmp2021 {
            return Err(refused(PKIFailureInfo::badDataFormat, "hashAlg is for cmp2021"));
        }
        match self.status_info.as_ref().map(outcome).transpose()? {
            None | Some(Outcome::Granted { with_mods: false }) => {}
            Some(Outcome::Rejected) => return Ok(false),
            _ => return Err(refused(PKIFailureInfo::badDataFormat, "no status of a certConf")),
        }
        let expected = match &self.hash_alg {
            Some(named) => hash_under(named_hash(named)?, certificate, None)?,
            None => {
                let signature = &certificate.signature_algorithm;
                let rule = hash_of_signature(signature)?.or_else(|| unnamed_hash(signature));
                let rule = rule.ok_or(refused(PKIFailureInfo::badAlg, "no hashAlg"))?;
                hash_under(&rule, certificate, None)?
            }
        };
        if !ct_eq_bytes(self.cert_hash.as_bytes(), expected.as_bytes()) {
            return Err(refused(PKIFailureInfo::badCertId, "the hash of another certificate"));
        }
        Ok(true)
    }
}

/// The hash that is assumed where the signature algorithm has none and no `hashAlg` says it: what
/// bc-java's `DefaultDigestAlgorithmIdentifierFinder` has for it. That is SHA-512 for ML-DSA, the
/// hash in the name of a Composite ML-DSA (RFC 10073 Section 6) or a HashSLH-DSA algorithm (RFC
/// 9909 Section 3), and for a pure SLH-DSA one what goes with its family and its strength.
fn unnamed_hash(signature: &AlgorithmIdentifier<'_>) -> Option<OID<'static>> {
    // `sigAlgs`, 2.16.840.1.101.3.4.3, and id-pkix's `alg`, 1.3.6.1.5.5.7.6.
    const SIG_ALGS: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    const PKIX_ALG: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06];
    let algorithm = signature.algorithm.as_bytes();
    if let Some([arc]) = algorithm.strip_prefix(SIG_ALGS) {
        return match arc {
            // id-ml-dsa-44, -65 and -87.
            17..=19 => Some(ID_SHA512),
            // id-slh-dsa-sha2-128s and -128f; id-hash-slh-dsa-.. the same.
            20 | 21 | 35 | 36 => Some(ID_SHA256),
            // -sha2-192s to -sha2-256f.
            22..=25 | 37..=40 => Some(ID_SHA512),
            // -shake-128s and -128f.
            26 | 27 | 41 | 42 => Some(ID_SHAKE128),
            // -shake-192s to -shake-256f.
            28..=31 | 43..=46 => Some(ID_SHAKE256),
            _ => None,
        };
    }
    match algorithm.strip_prefix(PKIX_ALG) {
        // id-MLDSA44-RSA2048-PSS-SHA256, -RSA2048-PKCS15-SHA256 and -ECDSA-P256-SHA256.
        Some([37 | 38 | 40]) => Some(ID_SHA256),
        // id-MLDSA87-Ed448-SHAKE256.
        Some([51]) => Some(ID_SHAKE256),
        // The other 14, id-MLDSA..-SHA512.
        Some([37..=54]) => Some(ID_SHA512),
        _ => None,
    }
}

/// The algorithm of a `hashAlg`, which is no weaker than the hashes signatures are made with now.
fn named_hash<'h, 'a>(hash: &'h AlgorithmIdentifier<'a>) -> Result<&'h OID<'a>, CMPError> {
    let plain = matches!(hash.parameters, None | Some(AlgorithmParameters::Null(_)));
    if !plain || [ID_SHA1, ID_SM3].contains(&hash.algorithm) {
        return Err(refused(PKIFailureInfo::badAlg, "the hashAlg is not accepted"));
    }
    Ok(&hash.algorithm)
}

fn hash_under(
    algorithm: &OID<'_>,
    certificate: &Certificate<'_>,
    hash_alg: Option<OID<'static>>,
) -> Result<CertHash, CMPError> {
    let mut hash = [0; MAX_DIGEST_LEN];
    let len = if *algorithm == ID_SM3 {
        let mut sm3 = SM3::new();
        certificate.write_der_form(&mut |piece| sm3.do_update(piece))?;
        sm3.do_final_out(&mut hash)
    } else {
        let digest = AnyDigest::new(algorithm);
        let mut digest = digest.ok_or(refused(PKIFailureInfo::badAlg, "the hash is not served"))?;
        certificate.write_der_form(&mut |piece| digest.do_update(piece))?;
        digest.digest_out(&mut hash)
    };
    Ok(CertHash { hash, len, hash_alg })
}

/// `RSASSA-PSS-params` (RFC 4055 Section 3.1), for its hash: "hashAlgorithm [0] HashAlgorithm
/// DEFAULT sha1Identifier".
#[derive(Asn1, Clone, Debug)]
struct PSSParams<'a> {
    #[asn1(explicit = 0)]
    hash_algorithm: Option<AlgorithmIdentifier<'a>>,
    #[asn1(explicit = 1)]
    mask_gen_algorithm: Option<AlgorithmIdentifier<'a>>,
    #[asn1(explicit = 2)]
    salt_length: Option<Int<'a>>,
    #[asn1(explicit = 3)]
    trailer_field: Option<Int<'a>>,
}

/// `id-ecdsa-with-shake128` and `id-ecdsa-with-shake256` (RFC 9481 Section 3.2), under which
/// nothing is signed or verified here.
const ID_ECDSA_WITH_SHAKE128: OID<'static> = oid!("1.3.6.1.5.5.7.6.32");
const ID_ECDSA_WITH_SHAKE256: OID<'static> = oid!("1.3.6.1.5.5.7.6.33");

/// The hash that goes with a certificate signed under `signature`, if there is one.
fn hash_of_signature<'a>(signature: &AlgorithmIdentifier<'a>) -> Result<Option<OID<'a>>, CMPError> {
    const RULES: [(OID<'static>, OID<'static>); 16] = [
        (ECDSA_WITH_SHA224, ID_SHA224),
        (ECDSA_WITH_SHA256, ID_SHA256),
        (ECDSA_WITH_SHA384, ID_SHA384),
        (ECDSA_WITH_SHA512, ID_SHA512),
        // RFC 9481 Section 3.2.
        (ID_ECDSA_WITH_SHAKE128, ID_SHAKE128),
        (ID_ECDSA_WITH_SHAKE256, ID_SHAKE256),
        (SHA1_WITH_RSA_ENCRYPTION, ID_SHA1),
        (SHA224_WITH_RSA_ENCRYPTION, ID_SHA224),
        (SHA256_WITH_RSA_ENCRYPTION, ID_SHA256),
        (SHA384_WITH_RSA_ENCRYPTION, ID_SHA384),
        (SHA512_WITH_RSA_ENCRYPTION, ID_SHA512),
        // RFC 8692 Section 3.
        (ID_RSASSA_PSS_SHAKE128, ID_SHAKE128),
        (ID_RSASSA_PSS_SHAKE256, ID_SHAKE256),
        // "MUST be SHA512 if the certificate to be confirmed has been signed using Ed25519 or
        // SHAKE256 with d=512 if the certificate to be confirmed has been signed using Ed448" (RFC
        // 9481 Section 3.3).
        (ID_ED25519, ID_SHA512),
        (ID_ED448, ID_SHAKE256),
        (SM2_WITH_SM3, ID_SM3),
    ];
    if signature.algorithm == ID_RSASSA_PSS {
        let Some(AlgorithmParameters::Unknown(params)) = &signature.parameters else {
            return Err(refused(PKIFailureInfo::badAlg, "RSASSA-PSS without its parameters"));
        };
        let params: PSSParams<'a> = params.decode_as(&Config::BER)?;
        return Ok(Some(params.hash_algorithm.map_or(ID_SHA1, |hash| hash.algorithm)));
    }
    Ok(RULES.iter().find(|(named, _)| *named == signature.algorithm).map(|(_, hash)| hash.clone()))
}
