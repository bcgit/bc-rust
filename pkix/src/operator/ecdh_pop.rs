//! Proof of possession of an ECDH key by a static key agreement (RFC 6955 Section 6): for a key
//! that cannot sign, a MAC over the certification request under a key that comes of the agreement
//! of the key to be certified with the key in the certificate of a recipient, a CA or an RA.
//!
//! **It proves possession to that recipient and to nobody else.** "An appropriate value can be
//! produced by either party" (RFC 6955 Section 7): the recipient could have made the proof itself,
//! so whoever is shown it by the recipient, as a CA behind an RA is, has the recipient's word and
//! no proof. It is no signature, and no
//! [`ContentVerifierProvider`](crate::operator::ContentVerifierProvider) here takes its
//! identifiers: [`ECDHPop`] is the one way to check it.
//!
//! The requester has the recipient's certificate, **which it has validated**, and makes the request
//! with [`CertificationRequestBuilder::finish_with_ecdh_pop_out`][pkcs10] or
//! [`CertReqMsgBuilder::ecdh_pop_out`][crmf]. The recipient reads the proof with
//! [`CertificationRequest::ecdh_pop`][read10] or [`CertReqMsg::ecdh_pop`][readcrmf], finds its
//! certificate and key by [`ECDHPop::issuer_and_serial`], and calls [`ECDHPop::verify`]. Each
//! side's key is an [`ECDHPopPrivateKey`], which may be in a device.
//!
//! ```
//! use bouncycastle_pkix::operator::ecdh_pop::ECDHPopRecipient;
//! use bouncycastle_pkix::operator::key_agree::KeyAgreeHash;
//! use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
//! # use bouncycastle_core::traits::KeyPairGenerator;
//! # use bouncycastle_digest::sha2::SHA256;
//! # use bouncycastle_ec::P256;
//! # use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
//! # use bouncycastle_ec::eccdh::ECCDHPrivateKey;
//! # use bouncycastle_pkix::asn1::Int;
//! # use bouncycastle_pkix::operator::KeySigner;
//! # use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
//! # use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
//! # let mut rng = bouncycastle_rng::DefaultRNG::default();
//! # let (_, ca) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
//! # let (recipient_pk, recipient_key) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
//! # let (pk, key) = ECCDHPrivateKey::<P256>::generate(&mut rng)?;
//! # let (mut a, mut b, mut c, mut d) = ([0; 64], [0; 64], [0; 128], [0; 128]);
//! # let issuer = NameBuilder::new(&mut a).with_common_name("CA").finish()?;
//! # let name = NameBuilder::new(&mut b).with_common_name("example").finish()?;
//! # let validity = Validity {
//! #     not_before: Time::from_unix_seconds(1_750_000_000)?,
//! #     not_after: Time::from_unix_seconds(1_900_000_000)?,
//! # };
//! # let spki = recipient_pk.to_spki(&mut c)?;
//! # let certificate = CertificateBuilder::new(Int::new(&[7])?, issuer, validity, name.clone(), spki)
//! #     .sign(KeySigner::new(&ca, &mut rng)?)?;
//! # let certificate = Certificate::from_der(&certificate)?;
//! # let spki = pk.to_spki(&mut d)?;
//! // The requester, with the recipient's certificate.
//! let recipient = ECDHPopRecipient::from_certificate(&certificate)?;
//! let request = CertificationRequestBuilder::new(name, spki)
//!     .finish_with_ecdh_pop(&key, &recipient, KeyAgreeHash::SHA256)?;
//!
//! // The recipient, with its certificate and its key.
//! let request = CertificationRequest::from_der(&request)?;
//! let proof = request.ecdh_pop()?.ok_or("another kind of proof")?;
//! assert_eq!(&proof.issuer_and_serial().serial_number, certificate.serial_number());
//! let proved = proof.verify(&recipient, &recipient_key)?;
//! assert_eq!(proved.subject_public_key_info(), &request.info().subject_pk_info);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What is supported
//!
//! The seven curves of [`ecdh`](crate::operator::ecdh), both keys on the same one, and the four
//! algorithms of RFC 6955 Section 6.1, over SHA-224 to SHA-512. X25519 and X448 keys have no such
//! algorithm ([`PKIXError::UnsupportedKeyAlgorithm`]): theirs is the proof by decrypting, in CMC
//! `cmc::PopChallenge`. Sections 4 and 5, for finite field Diffie-Hellman, are not supported.
//!
//! The `issuerAndSerial` of the proof is always written, and **a proof without it is refused**: it
//! is omitted "if the public key did not come from a certificate", and the names that the key is
//! derived with are then from nowhere that the RFC says. A recipient with an empty subject or
//! issuer is refused too: RFC 4211 Section 4.3 puts "the alternative name" in its place, without
//! saying which or how it is encoded.
//!
//! # Memory Usage
//!
//! Nothing allocates but the `Vec`-returning methods. `ECDHPopRecipient` is 240 bytes on a 64-bit
//! target, `ECDHPop` 256 and `ProvedToRecipient` 112. Peak stack in a release build for x86-64,
//! with the library's keys:
//!
//! | Curve and hash | A request made | `ECDHPop::verify` |
//! | --- | --- | --- |
//! | P-256, SHA-256 | 9900 | 8200 |
//! | P-384, SHA-384 | 11700 | 9900 |
//! | P-521, SHA-512 | 14900 | 13200 |
//!
//! # 🚨 Security Considerations 🚨
//!
//! For FIPS purposes this is a proof of possession that no FIPS standard covers, a
//! "non-cryptographic" technique, and no approved service is claimed for it: the MAC is used for
//! nothing but the comparison, and neither the shared secret nor the key made of it, `Hash(subject
//! | ZZ | issuer)`, can be had from here. With the `fips` features the agreement, the hash and the
//! HMAC are the library's own services, each behind its self-test, and the proof is made and
//! checked as without.
//!
//! Whoever has the recipient's private key can make a proof for any key. And the agreement is
//! static on both sides, so a requester and a recipient have the same secret each time: a proof
//! can be sent again, and says nothing of when it was made or by whom it was sent.
//! Who the requester is, is for the protocol around the request.
//!
//! A certificate is issued for the name and the extensions of the request that the proof is over,
//! or for what the CA puts in their place, and the key alone is what is proved.
//!
//! [pkcs10]: crate::pkcs::CertificationRequestBuilder::finish_with_ecdh_pop_out
//! [crmf]: crate::crmf::CertReqMsgBuilder::ecdh_pop_out
//! [read10]: crate::pkcs::CertificationRequest::ecdh_pop
//! [readcrmf]: crate::crmf::CertReqMsg::ecdh_pop

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KeyMaterialError, MACError, SignatureError};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_core::traits::PublicKey;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_utils::ct::{ct_eq_bytes, ct_eq_zero_bytes};
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::{
    Any, Asn1, Config, Encode, OID, OctetString, SliceReader, Tag, decode_from_slice,
    encode_to_slice, is_der_form, is_der_form_with, write_der_form_with,
};
use crate::cms::IssuerAndSerialNumber;
use crate::operator::ContentSigner;
use crate::operator::MAX_DIGEST_LEN;
use crate::operator::key_agree::{KeyAgreeHash, KeyAgreePrivateKey};
use crate::operator::mac::{MACHash, MAX_MAC_LEN};
use crate::operator::oid;
use crate::x509::algorithms::NamedCurve;
use crate::x509::oid::ID_EC_PUBLIC_KEY;
use crate::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, KeyUsage, SubjectPublicKeyInfo,
};

/// `DhSigStatic ::= SEQUENCE { issuerAndSerial IssuerAndSerialNumber OPTIONAL, hashValue
/// MessageDigest }` (RFC 6955 Section 4.1), whose DER is the value of the proof.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct DhSigStatic<'a> {
    /// "the issuer name and serial number of the certificate from which the public key was
    /// obtained"
    pub issuer_and_serial: Option<IssuerAndSerialNumber<'a>>,
    /// The MAC.
    pub hash_value: OctetString<'a>,
}

const ALGORITHMS: [(OID<'static>, KeyAgreeHash); 4] = [
    (oid::ID_ALG_ECDH_POP_STATIC_SHA224_HMAC_SHA224, KeyAgreeHash::SHA224),
    (oid::ID_ALG_ECDH_POP_STATIC_SHA256_HMAC_SHA256, KeyAgreeHash::SHA256),
    (oid::ID_ALG_ECDH_POP_STATIC_SHA384_HMAC_SHA384, KeyAgreeHash::SHA384),
    (oid::ID_ALG_ECDH_POP_STATIC_SHA512_HMAC_SHA512, KeyAgreeHash::SHA512),
];

/// The identifier of the proof over `hash`. "The parameters MUST be absent."
fn identifier(hash: KeyAgreeHash) -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier::new(match hash {
        KeyAgreeHash::SHA224 => oid::ID_ALG_ECDH_POP_STATIC_SHA224_HMAC_SHA224,
        KeyAgreeHash::SHA256 => oid::ID_ALG_ECDH_POP_STATIC_SHA256_HMAC_SHA256,
        KeyAgreeHash::SHA384 => oid::ID_ALG_ECDH_POP_STATIC_SHA384_HMAC_SHA384,
        KeyAgreeHash::SHA512 => oid::ID_ALG_ECDH_POP_STATIC_SHA512_HMAC_SHA512,
    })
}

fn output_len(hash: KeyAgreeHash) -> usize {
    match hash {
        KeyAgreeHash::SHA224 => 28,
        KeyAgreeHash::SHA256 => 32,
        KeyAgreeHash::SHA384 => 48,
        KeyAgreeHash::SHA512 => 64,
    }
}

/// What a proof's MAC is made from, everything but the shared secret and all of it readable: `K =
/// Hash(leading_info | ZZ | trailing_info)`, then `HMAC(K, text)` over the same hash (RFC 6955
/// Section 6, step 3).
pub struct ECDHPopMAC<'a> {
    /// The hash, of the derivation and of the HMAC.
    pub hash: KeyAgreeHash,
    /// The DER of the subject of the recipient's certificate.
    pub leading_info: &'a [u8],
    /// The DER of its issuer.
    pub trailing_info: &'a [u8],
    /// The length of the shared secret, for a curve that is known here.
    zz_len: Option<usize>,
    text: Text<'a>,
}

/// The length of the shared secret over the curve that `key` names: that of an element of its field
/// (SP 800-56A Rev. 3 Section 5.7.1.2).
fn shared_secret_len(key: &AlgorithmIdentifier<'_>) -> Option<usize> {
    fn of<C: NamedCurve>(curve: &OID<'_>) -> Option<usize> {
        (*curve == C::OID).then_some(C::FE_LEN)
    }
    let Some(AlgorithmParameters::OID(curve)) = &key.parameters else { return None };
    of::<P256>(curve)
        .or_else(|| of::<P384>(curve))
        .or_else(|| of::<P521>(curve))
        .or_else(|| of::<Secp256K1>(curve))
        .or_else(|| of::<Bp256r1>(curve))
        .or_else(|| of::<Bp384r1>(curve))
        .or_else(|| of::<Bp512r1>(curve))
}

/// The request by its encoding, which is MACed in its DER form.
#[derive(Clone, Copy)]
struct Text<'a> {
    encoding: &'a [u8],
    /// Whether an element, by its depth and its tag, is a SET under an IMPLICIT tag.
    sets: fn(usize, Tag) -> bool,
}

impl core::fmt::Debug for ECDHPopMAC<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ECDHPopMAC").field("hash", &self.hash).finish_non_exhaustive()
    }
}

impl ECDHPopMAC<'_> {
    /// Hands `sink` the octets that the MAC is over, in pieces: the DER of the
    /// `CertificationRequestInfo`, or of the `CertRequest`.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for a request in BER that has no DER form here.
    pub fn write_text(&self, sink: &mut dyn FnMut(&[u8])) -> Result<(), PKIXError> {
        let Text { encoding, sets } = self.text;
        if is_der_form_with(encoding, &Config::BER, &sets) {
            sink(encoding);
            return Ok(());
        }
        Ok(write_der_form_with(encoding, &Config::BER, &sets, sink)?)
    }

    /// Writes the MAC to the front of `out` and gives its length, from the shared secret `zz`: what
    /// an [`ECDHPopPrivateKey`] in software does once it has agreed. The key of the MAC is as
    /// strong as `zz`, and no stronger than the hash.
    ///
    /// # Errors
    /// Those of [`write_text`](Self::write_text), and [`PKIXError::MAC`] if the HMAC refuses its
    /// key or `zz` is no shared secret of the curve: one that was never filled or is all zero,
    /// which would make a key that anybody can compute, or one of another length. `out` is then
    /// zeroized.
    pub fn compute_out(
        &self,
        zz: &dyn KeyMaterialTrait,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError> {
        match self.hash {
            KeyAgreeHash::SHA224 => self.compute::<SHA224>(zz, out),
            KeyAgreeHash::SHA256 => self.compute::<SHA256>(zz, out),
            KeyAgreeHash::SHA384 => self.compute::<SHA384>(zz, out),
            KeyAgreeHash::SHA512 => self.compute::<SHA512>(zz, out),
        }
    }

    fn compute<H: MACHash>(
        &self,
        zz: &dyn KeyMaterialTrait,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError> {
        out.fill(0);
        let mut k = KeyMaterial::<MAX_MAC_LEN>::new();
        self.derive_k::<H>(zz, &mut k)?;
        let mut hmac = H::any_hmac(HMACKey::<H>::from_key_material_allow_weak(&k)?);
        self.write_text(&mut |piece| hmac.do_update(piece))?;
        Ok(hmac.finish_out(out))
    }

    /// `K = Hash(leading_info | ZZ | trailing_info)`, as strong as `zz` and no stronger than the
    /// hash.
    fn derive_k<H: MACHash>(
        &self,
        zz: &dyn KeyMaterialTrait,
        k: &mut KeyMaterial<MAX_MAC_LEN>,
    ) -> Result<(), MACError> {
        let octets = zz.ref_to_bytes();
        if zz.key_type() == KeyType::Zeroized || ct_eq_zero_bytes(octets) {
            return Err(KeyMaterialError::ActingOnZeroizedKey.into());
        }
        if self.zz_len.is_some_and(|len| len != octets.len()) {
            return Err(KeyMaterialError::InvalidLength.into());
        }
        let mut digest = Secret::<[u8; MAX_MAC_LEN]>::new();
        let digest = digest.get_mut(..H::OUTPUT_LEN).unwrap_or_default();
        let mut hash = H::default();
        hash.do_update(self.leading_info);
        hash.do_update(octets);
        hash.do_update(self.trailing_info);
        hash.do_final_out(digest);
        k.set_bytes_as_type(digest, KeyType::MACKey)?;
        // Which says the strength of the length, and that is more than the hash has: 256 bits for
        // SHA-256's 128 and for SHA-384's 192.
        let (secret, hash) = (zz.security_strength(), H::MAX_SECURITY_STRENGTH);
        k.set_security_strength(if secret < hash { secret } else { hash })?;
        Ok(())
    }
}

/// An ECDH private key that makes the proof, the requester's, or checks it, the recipient's: in
/// software, or in a device, which is given the peer's key and the [`ECDHPopMAC`] and gives the MAC
/// and no octets of any key. A device that gives the shared secret and not the MAC calls
/// [`ECDHPopMAC::compute_out`] with it.
///
/// It is implemented for the ECC CDH private keys. [`KeyAgreePrivateKey`] is another trait because
/// the derivations that a CMS message names are others.
pub trait ECDHPopPrivateKey {
    /// The key's algorithm, as in its `SubjectPublicKeyInfo`: `id-ecPublicKey` with the
    /// `namedCurve`.
    fn algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// Agrees with `peer`, a SEC 1 point, and writes `mac` under the key derived from the shared
    /// secret to the front of `out`: gives its length, which is the hash's.
    ///
    /// # Errors
    /// A `peer` that is **not a point of the curve**, which an implementation has to refuse, or
    /// that gives no shared secret, and those of the MAC.
    fn pop_mac_out(
        &self,
        peer: &[u8],
        mac: &ECDHPopMAC<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError>;
}

impl<C, const Z_LEN: usize, const PK_LEN: usize> ECDHPopPrivateKey for ECCDHPrivateKey<C>
where
    C: NamedCurve + Curve<FeBytes = [u8; Z_LEN], PkUncompressed = [u8; PK_LEN]>,
{
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        KeyAgreePrivateKey::algorithm(self)
    }

    fn pop_mac_out(
        &self,
        peer: &[u8],
        mac: &ECDHPopMAC<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError> {
        let peer = <ECCDHPublicKey<C> as PublicKey<PK_LEN>>::from_bytes(peer)?;
        let mut zz = KeyMaterial::<Z_LEN>::new();
        AgreementKey::<RawSharedSecret, Z_LEN>::agree_out(self, &peer, RawSharedSecret, &mut zz)?;
        mac.compute_out(&zz, out)
    }
}

/// [`ECDHPopPrivateKey::pop_mac_out`], held to the length of the hash, and to having written
/// something: a MAC of zeros, which a device that failed unnoticed leaves, is one that anybody can
/// send. What it wrote after the MAC does not count. `out` is zeroized on any error.
fn whole_mac_out<K: ECDHPopPrivateKey + ?Sized>(
    key: &K,
    peer: &[u8],
    mac: &ECDHPopMAC<'_>,
    out: &mut [u8; MAX_MAC_LEN],
) -> Result<usize, PKIXError> {
    out.fill(0);
    let result = match key.pop_mac_out(peer, mac, out) {
        Ok(len) if len != output_len(mac.hash) => {
            Err(MACError::InvalidLength("a MAC of another length than its hash's").into())
        }
        Ok(len) if ct_eq_zero_bytes(out.get(..len).unwrap_or_default()) => {
            Err(MACError::GenericError("the key gave no MAC").into())
        }
        Ok(len) => return Ok(len),
        Err(e) => Err(e),
    };
    out.fill(0);
    result
}

/// Whom a proof is made to, by the certificate of its key: the key, and the names that the MAC's
/// key is derived with, to the octet as the certificate has them.
#[derive(Clone, Debug)]
pub struct ECDHPopRecipient<'a> {
    subject: &'a [u8],
    issuer: &'a [u8],
    issuer_and_serial: IssuerAndSerialNumber<'a>,
    key: SubjectPublicKeyInfo<'a>,
}

impl<'a> ECDHPopRecipient<'a> {
    /// The recipient that `certificate` is of. **Nothing says here that it is to be trusted**: a
    /// requester validates it first, or proves its key to somebody else.
    ///
    /// # Errors
    /// [`PKIXError::UnsupportedKeyAlgorithm`] if its key is not an `id-ecPublicKey`, an X25519 key
    /// for one; [`PKIXError::PopRecipient`] if its key usage does not allow key agreement or allows
    /// it to encipher or to decipher only, if its subject or issuer is empty, or if one is not in
    /// DER; and [`PKIXError::NoSignedBytes`] for a certificate that was built and not decoded.
    pub fn from_certificate(certificate: &Certificate<'a>) -> Result<Self, PKIXError> {
        let key = certificate.subject_public_key_info().clone();
        if key.algorithm.algorithm != ID_EC_PUBLIC_KEY {
            return Err(PKIXError::UnsupportedKeyAlgorithm);
        }
        let usage = certificate.extensions().map(|e| e.key_usage()).transpose()?.flatten();
        if usage.is_some_and(|usage| {
            !usage.has(KeyUsage::keyAgreement)
                || usage.has(KeyUsage::encipherOnly)
                || usage.has(KeyUsage::decipherOnly)
        }) {
            return Err(PKIXError::PopRecipient("its key usage is not for a key agreement's MAC"));
        }
        let (issuer, subject) = names(certificate.tbs_certificate.raw)?;
        for (name, raw) in [(certificate.issuer(), issuer), (certificate.subject(), subject)] {
            if name.is_empty() {
                return Err(PKIXError::PopRecipient("its subject or its issuer is empty"));
            }
            if !is_der_form(raw, &Config::BER) {
                return Err(PKIXError::PopRecipient("its subject or its issuer is not in DER"));
            }
        }
        let issuer_and_serial = IssuerAndSerialNumber {
            issuer: certificate.issuer().clone(),
            serial_number: certificate.serial_number().clone(),
        };
        Ok(ECDHPopRecipient { subject, issuer, issuer_and_serial, key })
    }

    /// The issuer and the serial number of the certificate, which a proof names the recipient by.
    pub fn issuer_and_serial(&self) -> &IssuerAndSerialNumber<'a> {
        &self.issuer_and_serial
    }

    /// Whether `key`, a requester's, is on the curve of this recipient's key and of `own`, the
    /// private key at hand.
    fn check_curve(
        &self,
        key: &SubjectPublicKeyInfo<'_>,
        own: &AlgorithmIdentifier<'_>,
    ) -> Result<(), PKIXError> {
        if key.algorithm.algorithm != ID_EC_PUBLIC_KEY {
            return Err(PKIXError::UnsupportedKeyAlgorithm);
        }
        if key.algorithm != self.key.algorithm {
            return Err(PKIXError::PopRecipient(
                "its key is on another curve than the requester's",
            ));
        }
        if key.algorithm != *own {
            return Err(PKIXError::PopRecipient("the private key is on another curve"));
        }
        Ok(())
    }

    fn mac<'m>(&'m self, hash: KeyAgreeHash, text: Text<'m>) -> ECDHPopMAC<'m> {
        let zz_len = shared_secret_len(&self.key.algorithm);
        ECDHPopMAC { hash, leading_info: self.subject, trailing_info: self.issuer, zz_len, text }
    }
}

/// The issuer and the subject of a `TBSCertificate`, each by its octets.
fn names(tbs: &[u8]) -> Result<(&[u8], &[u8]), PKIXError> {
    if tbs.is_empty() {
        return Err(PKIXError::NoSignedBytes);
    }
    let whole: Any<'_> = decode_from_slice(tbs, &Config::BER)?;
    let mut fields: SliceReader<'_> = whole.contents_reader(&Config::BER);
    // `[0] version DEFAULT v1, serialNumber, signature, issuer, validity, subject`.
    if fields.read::<Any<'_>>()?.tag() == Tag::context(0) {
        fields.read::<Any<'_>>()?;
    }
    fields.read::<Any<'_>>()?;
    let issuer = fields.read::<Any<'_>>()?.raw();
    fields.read::<Any<'_>>()?;
    Ok((issuer, fields.read::<Any<'_>>()?.raw()))
}

/// Writes the DER of a [`DhSigStatic`] in place of a signature, for the key `requester`. It is not
/// public: with it a certificate could be made that looks signed.
pub(crate) struct PopSigner<'p, K: ?Sized> {
    key: &'p K,
    recipient: &'p ECDHPopRecipient<'p>,
    hash: KeyAgreeHash,
    mac: Result<([u8; MAX_MAC_LEN], usize), PKIXError>,
}

impl<'p, K: ECDHPopPrivateKey + ?Sized> PopSigner<'p, K> {
    pub(crate) fn new(
        requester: &SubjectPublicKeyInfo<'_>,
        key: &'p K,
        recipient: &'p ECDHPopRecipient<'p>,
        hash: KeyAgreeHash,
    ) -> Result<Self, PKIXError> {
        recipient.check_curve(requester, &key.algorithm())?;
        Ok(PopSigner { key, recipient, hash, mac: Err(PKIXError::NoSignedBytes) })
    }

    fn value<'v>(&'v self, mac: &'v [u8]) -> DhSigStatic<'v> {
        DhSigStatic {
            issuer_and_serial: Some(self.recipient.issuer_and_serial.clone()),
            hash_value: OctetString::new(mac),
        }
    }
}

impl<K: ECDHPopPrivateKey + ?Sized> ContentSigner for PopSigner<'_, K> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        identifier(self.hash)
    }

    fn max_signature_value_len(&self) -> usize {
        // A length that cannot be had is an error of `do_final_out`.
        self.value(&[0; MAX_MAC_LEN]).encoded_len().unwrap_or(0)
    }

    /// Takes the whole of the request at once, as [`sign_encoded`](crate::operator::sign_encoded)
    /// gives it.
    fn do_update(&mut self, data: &[u8]) {
        let text = Text { encoding: data, sets: |_, _| false };
        let mut mac = [0; MAX_MAC_LEN];
        let peer = self.recipient.key.subject_public_key.data();
        self.mac = match self.mac {
            Err(PKIXError::NoSignedBytes) => {
                whole_mac_out(self.key, peer, &self.recipient.mac(self.hash, text), &mut mac)
                    .map(|len| (mac, len))
            }
            _ => Err(SignatureError::GenericError("the request came in pieces").into()),
        };
    }

    fn do_final_out(mut self, out: &mut [u8]) -> Result<usize, PKIXError> {
        let (mac, len) = core::mem::replace(&mut self.mac, Err(PKIXError::NoSignedBytes))?;
        let value = self.value(mac.get(..len).unwrap_or_default());
        Ok(encode_to_slice(&value, out)?.len())
    }

    /// There is none: it is for a `SignerInfo`, which this does not sign.
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        Err(PKIXError::AlgorithmMismatch)
    }

    fn content_digest_out(
        &self,
        _content: &[u8],
        _out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Err(PKIXError::AlgorithmMismatch)
    }
}

/// A proof as a request has it, **not checked**: it names the recipient that can, by
/// [`verify`](Self::verify).
#[derive(Clone)]
pub struct ECDHPop<'a> {
    hash: KeyAgreeHash,
    issuer_and_serial: IssuerAndSerialNumber<'a>,
    mac: &'a [u8],
    text: Text<'a>,
    requester: SubjectPublicKeyInfo<'a>,
}

impl core::fmt::Debug for ECDHPop<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ECDHPop")
            .field("hash", &self.hash)
            .field("issuer_and_serial", &self.issuer_and_serial)
            .finish_non_exhaustive()
    }
}

impl<'a> ECDHPop<'a> {
    /// The proof `value` under `algorithm` over `encoding`, for `requester`, or `None` if
    /// `algorithm` is not one of these.
    pub(crate) fn read(
        algorithm: &AlgorithmIdentifier<'_>,
        value: &crate::asn1::BitString<'a>,
        encoding: &'a [u8],
        sets: fn(usize, Tag) -> bool,
        requester: &SubjectPublicKeyInfo<'a>,
    ) -> Result<Option<Self>, PKIXError> {
        let found = ALGORITHMS.iter().find(|(id, _)| *id == algorithm.algorithm);
        let Some((_, hash)) = found else { return Ok(None) };
        if algorithm.parameters.is_some() {
            return Err(PKIXError::AlgorithmMismatch);
        }
        if value.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature);
        }
        if encoding.is_empty() {
            return Err(PKIXError::NoSignedBytes);
        }
        let value: DhSigStatic<'a> = decode_from_slice(value.data(), &Config::DER)?;
        let Some(issuer_and_serial) = value.issuer_and_serial else {
            return Err(PKIXError::PopRecipient("the proof does not name it"));
        };
        Ok(Some(ECDHPop {
            hash: *hash,
            issuer_and_serial,
            mac: value.hash_value.as_bytes(),
            text: Text { encoding, sets },
            requester: requester.clone(),
        }))
    }

    /// The certificate of the recipient, by which it finds its key.
    pub fn issuer_and_serial(&self) -> &IssuerAndSerialNumber<'a> {
        &self.issuer_and_serial
    }

    /// The hash, for a recipient that does not take them all.
    pub fn hash(&self) -> KeyAgreeHash {
        self.hash
    }

    /// Checks the proof as its recipient: `recipient` is of the certificate that
    /// [`issuer_and_serial`](Self::issuer_and_serial) names, and `key` the private key of it.
    ///
    /// # Errors
    /// [`PKIXError::PopRecipient`] for the certificate of another, or if the requester's key, the
    /// certificate's and `key` are not on one curve; [`PKIXError::UnsupportedKeyAlgorithm`] if the
    /// requester's is not an `id-ecPublicKey`; that of `key` for a point that is not on the curve;
    /// and [`PKIXError::MAC`] with [`MACError::VerificationFailed`] if the requester has not shown
    /// that it has the key.
    pub fn verify<K: ECDHPopPrivateKey + ?Sized>(
        &self,
        recipient: &ECDHPopRecipient<'_>,
        key: &K,
    ) -> Result<ProvedToRecipient<'a>, PKIXError> {
        if self.issuer_and_serial != recipient.issuer_and_serial {
            return Err(PKIXError::PopRecipient("the proof names another"));
        }
        recipient.check_curve(&self.requester, &key.algorithm())?;
        let peer = self.requester.subject_public_key.data();
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let len = whole_mac_out(key, peer, &recipient.mac(self.hash, self.text), &mut mac)?;
        if !ct_eq_bytes(self.mac, mac.get(..len).unwrap_or_default()) {
            return Err(MACError::VerificationFailed.into());
        }
        Ok(ProvedToRecipient { requester: self.requester.clone() })
    }
}

/// That whoever made a request had the private key of the public key in it, as **the recipient of
/// the proof** has checked. It is no proof for another: a CA that is given the request by an RA has
/// the RA's word for it, in CMC an [`LraPopWitness`](crate::cmc::LraPopWitness).
#[derive(Clone, Debug)]
pub struct ProvedToRecipient<'a> {
    requester: SubjectPublicKeyInfo<'a>,
}

impl<'a> ProvedToRecipient<'a> {
    /// The public key that a certificate may be issued for.
    pub fn subject_public_key_info(&self) -> &SubjectPublicKeyInfo<'a> {
        &self.requester
    }
}

#[cfg(test)]
mod tests {
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::PrivateKey;

    use super::*;

    const NOTHING: Text<'static> = Text { encoding: &[5, 0], sets: |_, _| false };

    fn mac(hash: KeyAgreeHash, zz_len: Option<usize>) -> ECDHPopMAC<'static> {
        ECDHPopMAC {
            hash,
            leading_info: b"subject",
            trailing_info: b"issuer",
            zz_len,
            text: NOTHING,
        }
    }

    /// The strength of the MAC's key over the shared secret of two keys on `C`.
    fn strength<C, H: MACHash, const Z_LEN: usize, const PK_LEN: usize>() -> SecurityStrength
    where
        C: Curve<FeBytes = [u8; Z_LEN], PkUncompressed = [u8; PK_LEN]>,
        ECCDHPrivateKey<C>: PrivateKey<Z_LEN>,
    {
        let key = |last| {
            let mut octets = [0; Z_LEN];
            octets[Z_LEN - 1] = last;
            <ECCDHPrivateKey<C> as PrivateKey<Z_LEN>>::from_bytes(&octets).unwrap()
        };
        let peer = key(5).pub_key().unwrap();
        let zz = AgreementKey::<RawSharedSecret, Z_LEN>::agree(&key(3), &peer, RawSharedSecret);
        let mut k = KeyMaterial::new();
        mac(KeyAgreeHash::SHA256, Some(Z_LEN)).derive_k::<H>(&zz.unwrap(), &mut k).unwrap();
        assert_eq!((k.key_len(), k.key_type()), (H::OUTPUT_LEN, KeyType::MACKey));
        k.security_strength()
    }

    /// The MAC's key is as strong as the weaker of the shared secret and the hash.
    #[test]
    fn the_strength_of_the_key() {
        assert_eq!(strength::<P256, SHA224, 32, 65>(), SecurityStrength::_112bit);
        assert_eq!(strength::<P256, SHA512, 32, 65>(), SecurityStrength::_128bit);
        assert_eq!(strength::<P384, SHA512, 48, 97>(), SecurityStrength::_192bit);
        assert_eq!(strength::<P521, SHA224, 66, 133>(), SecurityStrength::_112bit);
        assert_eq!(strength::<P521, SHA256, 66, 133>(), SecurityStrength::_128bit);
        assert_eq!(strength::<P521, SHA384, 66, 133>(), SecurityStrength::_192bit);
        assert_eq!(strength::<P521, SHA512, 66, 133>(), SecurityStrength::_256bit);
    }

    /// A field element of each curve, in octets.
    #[test]
    fn the_length_of_the_shared_secret() {
        let of = |curve| {
            shared_secret_len(&AlgorithmIdentifier {
                algorithm: ID_EC_PUBLIC_KEY,
                parameters: Some(AlgorithmParameters::OID(curve)),
            })
        };
        let curves = [
            (P256::OID, 32),
            (P384::OID, 48),
            (P521::OID, 66),
            (Secp256K1::OID, 32),
            (Bp256r1::OID, 32),
            (Bp384r1::OID, 48),
            (Bp512r1::OID, 64),
        ];
        for (curve, len) in curves {
            assert_eq!(of(curve.clone()), Some(len), "{curve}");
        }
        assert_eq!(of(ID_EC_PUBLIC_KEY), None);
        assert_eq!(shared_secret_len(&AlgorithmIdentifier::new(ID_EC_PUBLIC_KEY)), None);
    }

    /// A secret that anybody knows makes no MAC, and what the buffer had is gone.
    #[test]
    fn what_is_no_shared_secret() {
        let of = |octets: &[u8]| {
            KeyMaterial::<66>::from_bytes_as_type(octets, KeyType::CryptographicRandom).unwrap()
        };
        let empty = KeyMaterial::<66>::new();
        for hash in ALGORITHMS.map(|(_, hash)| hash) {
            let refused = |zz: &KeyMaterial<66>, zz_len, why| {
                let mut out = [0x55; MAX_MAC_LEN];
                let result = mac(hash, zz_len).compute_out(zz, &mut out);
                assert_eq!(result, Err(MACError::KeyMaterialError(why).into()));
                assert_eq!(out, [0; MAX_MAC_LEN]);
            };
            refused(&empty, Some(32), KeyMaterialError::ActingOnZeroizedKey);
            refused(&empty, None, KeyMaterialError::ActingOnZeroizedKey);
            for len in [1, 31, 33, 66] {
                refused(&of(&[7; 66][..len]), Some(32), KeyMaterialError::InvalidLength);
            }
            let mut out = [0x55; MAX_MAC_LEN];
            let len = mac(hash, Some(32)).compute_out(&of(&[7; 32]), &mut out).unwrap();
            assert_eq!(len, output_len(hash));
            assert!(out[len..].iter().all(|octet| *octet == 0));
        }
    }

    /// Zeros that are typed as a secret, as a device may hand them over.
    #[test]
    fn a_secret_of_zeros() {
        use bouncycastle_core::hazmat::do_hazardous_operations;

        let mut zz =
            KeyMaterial::<32>::from_bytes_as_type(&[7; 32], KeyType::CryptographicRandom).unwrap();
        do_hazardous_operations(&mut zz, |zz| {
            zz.ref_to_bytes_mut()?.fill(0);
            Ok::<(), KeyMaterialError>(())
        })
        .unwrap();
        assert_eq!(zz.key_type(), KeyType::CryptographicRandom);
        let result = mac(KeyAgreeHash::SHA256, Some(32)).compute_out(&zz, &mut [0; MAX_MAC_LEN]);
        let why = KeyMaterialError::ActingOnZeroizedKey;
        assert_eq!(result, Err(MACError::KeyMaterialError(why).into()));
    }

    /// The buffer is zero when the key is asked, and after an error whatever the key wrote.
    #[test]
    fn the_buffer_before_and_after() {
        struct Fails;
        impl ECDHPopPrivateKey for Fails {
            fn algorithm(&self) -> AlgorithmIdentifier<'static> {
                AlgorithmIdentifier::new(ID_EC_PUBLIC_KEY)
            }

            fn pop_mac_out(
                &self,
                _peer: &[u8],
                _mac: &ECDHPopMAC<'_>,
                out: &mut [u8; MAX_MAC_LEN],
            ) -> Result<usize, PKIXError> {
                assert_eq!(*out, [0; MAX_MAC_LEN]);
                out.fill(0xAA);
                Err(PKIXError::UnsupportedKeyAlgorithm)
            }
        }
        let mut out = [0x55; MAX_MAC_LEN];
        let result = whole_mac_out(&Fails, &[], &mac(KeyAgreeHash::SHA256, None), &mut out);
        assert_eq!(result, Err(PKIXError::UnsupportedKeyAlgorithm));
        assert_eq!(out, [0; MAX_MAC_LEN]);
    }
}
