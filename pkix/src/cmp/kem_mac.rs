//! Protection under a key that a KEM establishes, RFC 9810 Section 5.1.3.4. Its "Alice" has the KEM
//! key and protects, and is [`KemBasedMacKey`]; its "Bob" made the ciphertext and verifies, and is
//! [`KemBasedMacVerifier`]. Neither type does the other's part.

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::RNG;

use crate::PKIXError;
use crate::asn1::{Any, Config, Error, ErrorKind, OID, OctetString, UTF8String, encode_to_slice};
#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
use crate::certpath::CertPath;
use crate::cmp::body::{KemBMParameter, KemCiphertextInfo, KemOtherInfo};
use crate::cmp::error::CMPError;
use crate::cmp::header::InfoTypeAndValue;
use crate::cmp::lightweight::PeerValue;
use crate::cmp::message::{PKIMessage, PKIMessageBuilder};
use crate::cmp::oid::{ID_IT_KEM_CIPHERTEXT_INFO, ID_KEM_BASED_MAC};
use crate::cmp::status::PKIFailureInfo;
use crate::operator::check_shared_secret;
use crate::operator::kem::{HKDFHash, KEMKDF, KEMKDFHash, KEMPrivateKey, KEMPublicKey};
use crate::operator::mac::{
    DerivedKeyCalculator, HMACVerifier, MACHash, MACVerifierProvider, MAX_MAC_LEN, NamedHash,
    hmac_identifier,
};
use crate::tsp::PKIFreeText;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};
#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
use crate::x509::{Certificate, KeyUsage, algorithms::SubjectPublicKey};

/// The longest `kemContext` that is written or read here.
pub const MAX_KEM_CONTEXT_LEN: usize = 256;

/// The longest key (the `len` of [`KemBMParameter`]) that a message may ask of a
/// [`KemBasedMacVerifier`]: the block of HMAC with SHA-384 and SHA-512. The shortest is the
/// output of the message's HMAC, or 32 octets where that is longer: the length is the sender's to name,
/// and a MAC under a key of a few octets is forged by trying each key.
pub const MAX_KEM_MAC_KEY_LEN: usize = 128;

/// The shortest key accepted for an HMAC with as long an output or a longer one.
const MIN_LEN: usize = 32;

/// Room for a [`KemBMParameter`] with the longest context: 61 octets beside it.
const PARAMETERS_CAPACITY: usize = MAX_KEM_CONTEXT_LEN + 72;

/// Room for a [`KemOtherInfo`] with the longest transaction identifier and context: 25 octets
/// beside them.
const OTHER_INFO_CAPACITY: usize =
    crate::cmp::lightweight::MAX_PEER_VALUE_LEN + MAX_KEM_CONTEXT_LEN + 32;

const fn refused(fail_info: u32, what: &'static str) -> CMPError {
    CMPError::Validation { fail_info, what }
}

/// The transaction identifier of the message with the ciphertext: "the transactionID MUST be set".
/// An empty one tells no operation from another.
fn transaction_id(id: Option<&[u8]>) -> Result<PeerValue, CMPError> {
    id.filter(|id| !id.is_empty())
        .and_then(PeerValue::new)
        .ok_or(refused(PKIFailureInfo::badDataFormat, "no transactionID of 1 to 64 octets"))
}

/// Whether a message's `transactionID` is that of the message with the ciphertext: a key is for "the
/// current PKI management operation" and no other.
fn in_transaction(id: &PeerValue, message: Option<&OctetString<'_>>) -> bool {
    message.map(OctetString::as_bytes) == Some(id.as_bytes())
}

/// The DER of the `KemOtherInfo`, the KDF's context, at the front of `out`.
fn other_info<'o>(
    transaction_id: &PeerValue,
    kem_context: Option<OctetString<'_>>,
    out: &'o mut [u8; OTHER_INFO_CAPACITY],
) -> Result<&'o [u8], Error> {
    // "staticString MUST be "CMP-KEM"."
    let static_string = [UTF8String::new("CMP-KEM")];
    let info = KemOtherInfo {
        static_string: PKIFreeText::from_slice(&static_string),
        transaction_id: OctetString::new(transaction_id.as_bytes()),
        kem_context,
    };
    encode_to_slice(&info, out)
}

/// What a [`KemBasedMacKey`] protects with: HKDF over a hash as the KDF and HMAC over one as the
/// MAC, under a key as long as the HMAC's output. The side that has the KEM key chooses them, and
/// every message says which they are.
///
/// The key's length "SHOULD be the maximum key length of the MAC function" (RFC 9810 Appendix F).
/// HMAC has no maximum, and for a key longer than its output "the extra length would not
/// significantly increase the function strength" (RFC 2104 Section 3): the output's length is
/// written.
///
/// RFC 9810 leaves the KDF open and RFC 9481 names none that takes a context; HKDF without a salt is
/// the one that RFC 9936 has for ML-KEM. HKDF credits a key no more strength than its hash's half:
/// 128 bits with SHA-256, 192 with SHA-384 and 256 with SHA-512.
#[derive(Clone, Debug)]
pub struct KemBasedMacAlgorithms<'a> {
    kdf: KEMKDFHash,
    kdf_id: OID<'static>,
    mac_id: OID<'static>,
    kem_context: Option<&'a [u8]>,
}

impl KemBasedMacAlgorithms<'static> {
    /// HKDF over `K` and HMAC over `M`, with no `kemContext`.
    pub const fn new<K: HKDFHash, M: MACHash>() -> Self {
        KemBasedMacAlgorithms {
            kdf: K::HASH,
            kdf_id: K::HKDF,
            mac_id: M::HMAC_ID,
            kem_context: None,
        }
    }
}

impl KemBasedMacAlgorithms<'_> {
    /// With `kem_context` as the "additional algorithm-specific context information", of
    /// [`MAX_KEM_CONTEXT_LEN`] octets at most. No KEM here has any.
    pub const fn with_kem_context(self, kem_context: &[u8]) -> KemBasedMacAlgorithms<'_> {
        KemBasedMacAlgorithms {
            kdf: self.kdf,
            kdf_id: self.kdf_id,
            mac_id: self.mac_id,
            kem_context: Some(kem_context),
        }
    }
}

/// The key that the holder of a KEM private key protects its messages with, for **one PKI management
/// operation**: made from the ciphertext that the other side sent, and by nothing else than the
/// message it came in.
///
/// The ciphertext needs no authentication: whoever made it is who can verify, and one that somebody
/// else made gives messages that the recipient refuses. For the same reason the key **verifies
/// nothing**: everybody who has the certificate can make a ciphertext and have the key. The other
/// side's messages are verified by other means, which can be a KEM key of its own, for which this
/// side makes a ciphertext with a [`KemBasedMacVerifier`].
///
/// The key is wiped when it is dropped. The private key may be in a device: it is asked for the
/// derived key alone ([`KEMPrivateKey::derive_kek_out`]).
pub struct KemBasedMacKey {
    transaction_id: PeerValue,
    mac: NamedHash,
    ssk: KeyMaterial<MAX_MAC_LEN>,
    /// The DER of the [`KemBMParameter`], the same for every message under the key.
    parameters: [u8; PARAMETERS_CAPACITY],
    parameters_len: usize,
}

/// Has `sk` derive a key of `LEN` octets into `ssk`, and refuses what is not one.
fn derive_ssk<K: KEMPrivateKey + ?Sized, const LEN: usize>(
    sk: &K,
    ct: &[u8],
    kdf: &KEMKDF<'_>,
    ssk: &mut KeyMaterial<MAX_MAC_LEN>,
) -> Result<(), PKIXError> {
    let mut derived = KeyMaterial::<LEN>::new();
    sk.derive_kek_out(ct, kdf, &mut derived)?;
    // A device that says it derived a key and wrote none, or a part of one.
    check_shared_secret(&derived)?;
    if derived.key_len() != LEN {
        return Err(KDFError::from(KeyMaterialError::InvalidLength).into());
    }
    *ssk = KeyMaterial::from_key(&derived).map_err(KDFError::from)?;
    Ok(())
}

impl KemBasedMacKey {
    /// The key from the ciphertext in `message`, in its general information or as the answer to a
    /// `genm`, for the operation that `message` is in.
    ///
    /// Decapsulate nothing that is not expected: a server verifies the request with the ciphertext
    /// first, where it is protected, and a client gives the `genp` to
    /// [`Transaction::accept_kem_ciphertext`](crate::cmp::lightweight::Transaction::accept_kem_ciphertext)
    /// first. A ciphertext that was not made for `sk` may give a key all the same, which then
    /// verifies nowhere: ML-KEM does not report it.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `wrongIntegrity` if `message` has no ciphertext and with
    /// `badDataFormat` if it has two, or a `transactionID` that is not of 1 to 64 octets;
    /// [`PKIXError::AlgorithmMismatch`] in a [`CMPError::PKIX`] for a ciphertext of another KEM than
    /// `sk`'s; [`CMPError::InvalidForCreation`] for a context that is too long; and
    /// [`CMPError::Decapsulation`] for whatever `sk` reports, and for a key that is empty, all zero
    /// or of another length than asked for, as a device that failed may leave it.
    pub fn from_message<K: KEMPrivateKey + ?Sized>(
        sk: &K,
        message: &PKIMessage<'_>,
        algorithms: &KemBasedMacAlgorithms<'_>,
    ) -> Result<Self, CMPError> {
        // RFC 9810 Appendix F, `wrongIntegrity`: "KEM ciphertext missing for MAC-based
        // protection of response".
        let ciphertext = KemCiphertextInfo::from_message(message)?
            .ok_or(refused(PKIFailureInfo::wrongIntegrity, "no KEM ciphertext"))?;
        let id = message.header().transaction_id.as_ref().map(OctetString::as_bytes);
        let transaction_id = transaction_id(id)?;
        if ciphertext.kem != sk.kem_algorithm() {
            return Err(PKIXError::AlgorithmMismatch.into());
        }
        if algorithms.kem_context.is_some_and(|context| context.len() > MAX_KEM_CONTEXT_LEN) {
            return Err(CMPError::InvalidForCreation("a kemContext is of 256 octets at most"));
        }
        let kem_context = algorithms.kem_context.map(OctetString::new);
        let mac_algorithm = hmac_identifier(algorithms.mac_id.clone());
        let mac = NamedHash::hmac(&mac_algorithm)?;
        let parameters = KemBMParameter {
            kdf: AlgorithmIdentifier::new(algorithms.kdf_id.clone()),
            kem_context: kem_context.clone(),
            len: mac.output_len() as u32,
            mac: mac_algorithm,
        };
        let mut key = KemBasedMacKey {
            transaction_id,
            mac,
            ssk: KeyMaterial::new(),
            parameters: [0; PARAMETERS_CAPACITY],
            parameters_len: 0,
        };
        key.parameters_len = encode_to_slice(&parameters, &mut key.parameters)?.len();

        let mut info = [0u8; OTHER_INFO_CAPACITY];
        let info = other_info(&key.transaction_id, kem_context, &mut info)?;
        let kdf = KEMKDF::HKDF { hash: algorithms.kdf, info };
        let (ct, ssk) = (ciphertext.ct.as_bytes(), &mut key.ssk);
        match mac {
            NamedHash::SHA224 => derive_ssk::<K, 28>(sk, ct, &kdf, ssk),
            NamedHash::SHA256 => derive_ssk::<K, 32>(sk, ct, &kdf, ssk),
            NamedHash::SHA384 => derive_ssk::<K, 48>(sk, ct, &kdf, ssk),
            NamedHash::SHA512 | NamedHash::SHA3_512 => derive_ssk::<K, 64>(sk, ct, &kdf, ssk),
        }
        .map_err(CMPError::Decapsulation)?;
        Ok(key)
    }

    /// Protects `message` under `id-KemBasedMac` and writes its DER into the front of `out`,
    /// zeroized first and left so on every error, returning its length. Its header has the
    /// operation's `transactionID`, as
    /// [`Transaction::header`](crate::cmp::lightweight::Transaction::header) gives it.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] if the header has another `transactionID` than the message
    /// with the ciphertext, and those of [`PKIMessageBuilder::protect_mac_out`].
    pub fn protect_out(
        &self,
        message: &PKIMessageBuilder<'_>,
        out: &mut [u8],
    ) -> Result<usize, CMPError> {
        out.fill(0);
        let mut scratch = [0u8; PARAMETERS_CAPACITY];
        message.protect_mac_out(self.calculator_for(message, &mut scratch)?, out)
    }

    /// As [`protect_out`](Self::protect_out), into a buffer sized here.
    ///
    /// # Errors
    /// As [`protect_out`](Self::protect_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn protect(
        &self,
        message: &PKIMessageBuilder<'_>,
    ) -> Result<alloc::vec::Vec<u8>, CMPError> {
        let mut scratch = [0u8; PARAMETERS_CAPACITY];
        message.protect_mac(self.calculator_for(message, &mut scratch)?)
    }
}

impl core::fmt::Debug for KemBasedMacKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemBasedMacKey")
            .field("transaction_id", &self.transaction_id.as_bytes())
            .finish_non_exhaustive()
    }
}

impl KemBasedMacKey {
    /// The MAC of `message`, if it is of the operation.
    fn calculator_for<'s>(
        &self,
        message: &PKIMessageBuilder<'_>,
        scratch: &'s mut [u8; PARAMETERS_CAPACITY],
    ) -> Result<DerivedKeyCalculator<'s>, CMPError> {
        if !in_transaction(&self.transaction_id, message.header().transaction_id.as_ref()) {
            return Err(CMPError::InvalidForCreation(
                "a KEM-based MAC key is for the operation its ciphertext came in",
            ));
        }
        *scratch = self.parameters;
        let scratch: &'s [u8] = scratch;
        let parameters = Any::from_der(scratch.get(..self.parameters_len).unwrap_or_default())?;
        let algorithm = AlgorithmIdentifier {
            algorithm: ID_KEM_BASED_MAC,
            parameters: Some(AlgorithmParameters::Unknown(parameters)),
        };
        Ok(self.mac.hmac_calculator(&mut self.ssk.clone(), algorithm)?)
    }
}

/// A length of `scratch` that serves [`KemBasedMacVerifier::new`] for a KEM whose ciphertext has
/// `ciphertext_len` octets.
pub const fn kem_ciphertext_scratch_len(ciphertext_len: usize) -> usize {
    // The ciphertext, and the DER of a KemCiphertextInfo with it and an identifier.
    2 * ciphertext_len + 64
}

/// The shared secret that this side made for the holder of a KEM key, for **one PKI management
/// operation**, and what verifies that holder's messages in it.
///
/// A message that [`verify`](Self::verify)s was protected by someone who could decapsulate the
/// ciphertext made here, in the operation with this `transactionID`. That is the holder of the
/// private key, and who that is, is for what made the public key trusted to say: the certificate,
/// for a verifier made for one (`for_certificate`), or the `holder` given with a bare key. **A
/// key that is not authentic authenticates nobody**: whoever sent it has its private key.
///
/// It **protects nothing**: the other side cannot tell who made a ciphertext. This side's messages
/// are protected by other means, which can be a KEM key of its own, with a [`KemBasedMacKey`].
///
/// The shared secret is wiped when the verifier is dropped.
pub struct KemBasedMacVerifier<S, W> {
    shared_secret: S,
    transaction_id: PeerValue,
    holder: W,
}

impl<S, W: core::fmt::Debug> core::fmt::Debug for KemBasedMacVerifier<S, W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemBasedMacVerifier")
            .field("transaction_id", &self.transaction_id.as_bytes())
            .field("holder", &self.holder)
            .finish_non_exhaustive()
    }
}

impl<S: KeyMaterialTrait, W> KemBasedMacVerifier<S, W> {
    /// Encapsulates to `public_key`, which the caller knows by other means to be `holder`'s, for
    /// the operation `transaction_id`, and returns with the verifier the `id-it-KemCiphertextInfo`
    /// that is to be sent in it: as the body of a `genp`, or in the general information of a
    /// header.
    ///
    /// `transaction_id` is that of the message the ciphertext goes in, which a client draws
    /// ([`Transaction::transaction_id`](crate::cmp::lightweight::Transaction::transaction_id)).
    /// `scratch` is of [`kem_ciphertext_scratch_len`] octets. Every operation has a call of its
    /// own: "Bob MUST NOT reuse the ss and ct for other PKI management operations" (RFC 9810
    /// Section 5.1.3.4).
    ///
    /// For the key of a certificate it is `for_certificate`, which wants a validated path. A server
    /// that has to keep the verifier until the client's next message gives it a
    /// [holder of its own](Self::with_holder).
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badDataFormat` for a `transaction_id` that is not of 1 to 64
    /// octets, [`CMPError::ASN1`] if `scratch` is too short, and [`CMPError::PKIX`] for what
    /// `public_key` reports and for a shared secret that is empty or all zero.
    pub fn new<'s, K>(
        rng: &mut dyn RNG,
        public_key: &K,
        holder: W,
        transaction_id: &[u8],
        scratch: &'s mut [u8],
    ) -> Result<(Self, InfoTypeAndValue<'s>), CMPError>
    where
        K: KEMPublicKey<SharedSecret = S> + ?Sized,
    {
        let transaction_id = self::transaction_id(Some(transaction_id))?;
        let required = kem_ciphertext_scratch_len(public_key.ciphertext_len());
        let (ct, scratch) = scratch
            .split_at_mut_checked(public_key.ciphertext_len())
            .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        let shared_secret = public_key.encaps_out(rng, ct)?;
        check_shared_secret(&shared_secret)?;
        let info = KemCiphertextInfo { kem: public_key.kem_algorithm(), ct: OctetString::new(ct) };
        let info = InfoTypeAndValue::with_value(ID_IT_KEM_CIPHERTEXT_INFO, &info, scratch)?;
        Ok((KemBasedMacVerifier { shared_secret, transaction_id, holder }, info))
    }

    /// [`new`](Self::new), with the scratch sized here.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed<'s, K>(
        rng: &mut dyn RNG,
        public_key: &K,
        holder: W,
        transaction_id: &[u8],
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<(Self, InfoTypeAndValue<'s>), CMPError>
    where
        K: KEMPublicKey<SharedSecret = S> + ?Sized,
    {
        scratch.resize(kem_ciphertext_scratch_len(public_key.ciphertext_len()), 0);
        Self::new(rng, public_key, holder, transaction_id, scratch)
    }

    /// Who can have protected a message that verifies here.
    pub fn holder(&self) -> &W {
        &self.holder
    }

    /// The same verifier with `holder` in place of the one it has, such as a copy of the
    /// certificate that it was made for, to keep it longer than the message that brought that:
    /// `let copy = verifier.holder().encode()?; verifier.with_holder(copy)`.
    ///
    /// **That the new holder is who the old one was cannot be checked here**, and it is who every
    /// message that verifies is then said to be from. The shared secret moves into the verifier
    /// returned, which wipes it, and this one's place in the caller's memory is not wiped, as it is
    /// not where a verifier is moved otherwise.
    pub fn with_holder<V>(self, holder: V) -> KemBasedMacVerifier<S, V> {
        let KemBasedMacVerifier { shared_secret, transaction_id, holder: _ } = self;
        KemBasedMacVerifier { shared_secret, transaction_id, holder }
    }

    /// Checks the protection of `message`, over its header and body as
    /// [`PKIMessage::verify_signature`] has them, and returns it with who protected it.
    ///
    /// The KDF is HKDF with SHA-256, SHA-384 or SHA-512 and the MAC is HMAC with SHA-224, SHA-256,
    /// SHA-384, SHA-512 or SHA3-512, as the message names them. Nothing else of the message is
    /// checked: the nonces are
    /// [`Transaction::accept`](crate::cmp::lightweight::Transaction::accept)'s, and its `sender`,
    /// `senderKID` and certificates are claims, which the MAC does not connect with the
    /// [`holder`](Self::holder). Where that is a certificate,
    /// [`PKIMessage::check_header_names`] compares the first two with it.
    ///
    /// # Errors
    /// - [`CMPError::NotProtected`] for a message without protection;
    /// - [`CMPError::Validation`] with `wrongIntegrity` for one protected in another way, and with
    ///   `badRequest` for one of another `transactionID`;
    /// - [`CMPError::PKIX`] with [`PKIXError::AlgorithmMismatch`] for a KDF or a MAC that is not
    ///   one of these, and with [`PKIXError::NotAcceptedByPolicy`] for a `kemContext` over
    ///   [`MAX_KEM_CONTEXT_LEN`] octets or a key length out of the range [`MAX_KEM_MAC_KEY_LEN`]
    ///   gives;
    /// - [`CMPError::MAC`] if the MAC does not verify, and [`CMPError::ASN1`] if the parameters do
    ///   not decode.
    pub fn verify<'v, 'm, 'a>(
        &'v self,
        message: &'m PKIMessage<'a>,
    ) -> Result<KemAuthenticatedMessage<'v, 'm, 'a, W>, CMPError> {
        let header = message.header();
        if !message.is_protected() {
            return Err(CMPError::NotProtected);
        }
        // RFC 9810 Appendix F, `wrongIntegrity`: "KEM ciphertext missing .., or not valid
        // integrity of message received (password based instead of signature or vice versa)".
        if header.protection_alg.as_ref().is_some_and(|alg| alg.algorithm != ID_KEM_BASED_MAC) {
            return Err(refused(PKIFailureInfo::wrongIntegrity, "not a KEM-based MAC"));
        }
        if !in_transaction(&self.transaction_id, header.transaction_id.as_ref()) {
            return Err(refused(PKIFailureInfo::badRequest, "another transactionID"));
        }
        message.verify_mac(&DerivedKeyProvider {
            shared_secret: &self.shared_secret,
            transaction_id: &self.transaction_id,
        })?;
        Ok(KemAuthenticatedMessage { holder: &self.holder, message })
    }
}

#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
impl<'c, 'a, S: KeyMaterialTrait> KemBasedMacVerifier<S, &'c Certificate<'a>> {
    fn certified_key<K: SubjectPublicKey>(
        path: &'c CertPath<'_, 'a>,
    ) -> Result<(K, &'c Certificate<'a>), PKIXError> {
        let target = path.target().filter(|_| path.is_validated());
        let certificate = target.ok_or(PKIXError::NotAcceptedByPolicy)?;
        if !certificate.key_usage_allows(KeyUsage::keyEncipherment)? {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        Ok((certificate.public_key()?, certificate))
    }

    /// [`new`](Self::new) for the key of the certificate that `path`, a validated path, is for,
    /// which is then the [`holder`](Self::holder). Whether its subject is who this side means to
    /// deal with is the caller's to check.
    ///
    /// The verifier borrows `path`, and with it the message that the certificate came in. A server
    /// keeps it for the client's next message with [`with_holder`](Self::with_holder) and a copy of
    /// the certificate.
    ///
    /// # Errors
    /// As [`new`](Self::new), and [`CMPError::PKIX`] with [`PKIXError::NotAcceptedByPolicy`] if
    /// `path` is not validated or the certificate's key usage has no `keyEncipherment`, which a KEM
    /// key's has (RFC 9935 Section 5 for ML-KEM), and with what reading its key as a `K` reports.
    pub fn for_certificate<'s, K>(
        rng: &mut dyn RNG,
        path: &'c CertPath<'_, 'a>,
        transaction_id: &[u8],
        scratch: &'s mut [u8],
    ) -> Result<(Self, InfoTypeAndValue<'s>), CMPError>
    where
        K: KEMPublicKey<SharedSecret = S> + SubjectPublicKey,
    {
        let (key, certificate) = Self::certified_key::<K>(path)?;
        Self::new(rng, &key, certificate, transaction_id, scratch)
    }

    /// [`for_certificate`](Self::for_certificate), with the scratch sized here.
    ///
    /// # Errors
    /// As [`for_certificate`](Self::for_certificate), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn for_certificate_vec_backed<'s, K>(
        rng: &mut dyn RNG,
        path: &'c CertPath<'_, 'a>,
        transaction_id: &[u8],
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<(Self, InfoTypeAndValue<'s>), CMPError>
    where
        K: KEMPublicKey<SharedSecret = S> + SubjectPublicKey,
    {
        let (key, certificate) = Self::certified_key::<K>(path)?;
        Self::new_vec_backed(rng, &key, certificate, transaction_id, scratch)
    }
}

/// A message whose KEM-based MAC a [`KemBasedMacVerifier`] has verified: its header and body are as
/// the [`holder`](Self::holder) of the KEM private key protected them. Its `extraCerts` are not
/// covered.
#[derive(Debug)]
pub struct KemAuthenticatedMessage<'v, 'm, 'a, W> {
    holder: &'v W,
    message: &'m PKIMessage<'a>,
}

impl<'v, 'm, 'a, W> KemAuthenticatedMessage<'v, 'm, 'a, W> {
    /// Who protected the message: the certificate the ciphertext was made for, or what was given
    /// with a bare key.
    pub fn holder(&self) -> &'v W {
        self.holder
    }

    /// The message.
    pub fn message(&self) -> &'m PKIMessage<'a> {
        self.message
    }
}

/// The HMAC of a message under the key that its own parameters derive from a shared secret.
struct DerivedKeyProvider<'k> {
    shared_secret: &'k dyn KeyMaterialTrait,
    transaction_id: &'k PeerValue,
}

impl MACVerifierProvider for DerivedKeyProvider<'_> {
    type Verifier<'p>
        = HMACVerifier<'p>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<HMACVerifier<'p>, PKIXError> {
        let parameters = match &algorithm.parameters {
            Some(AlgorithmParameters::Unknown(any)) if algorithm.algorithm == ID_KEM_BASED_MAC => {
                any.decode_as::<KemBMParameter<'_>>(&Config::BER)?
            }
            _ => return Err(PKIXError::AlgorithmMismatch),
        };
        let hash = KEMKDFHash::of_hkdf(&parameters.kdf)?;
        let mac = NamedHash::hmac(&parameters.mac)?;
        let len = parameters.len as usize;
        let context_len = parameters.kem_context.as_ref().map_or(0, |c| c.as_bytes().len());
        let accepted = mac.output_len().min(MIN_LEN)..=MAX_KEM_MAC_KEY_LEN;
        if !accepted.contains(&len) || context_len > MAX_KEM_CONTEXT_LEN {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let mut info = [0u8; OTHER_INFO_CAPACITY];
        let info = other_info(self.transaction_id, parameters.kem_context, &mut info)?;
        let mut ssk = KeyMaterial::<MAX_KEM_MAC_KEY_LEN>::new();
        KEMKDF::HKDF { hash, info }.derive_len_out(self.shared_secret, len, &mut ssk)?;
        mac.hmac_verifier(&mut ssk, value)
    }
}
