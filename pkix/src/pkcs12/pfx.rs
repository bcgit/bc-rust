//! The structures of RFC 7292 and what a reader does with them.

use core::cell::Cell;
use core::num::NonZeroU32;

use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, BMPString, Config, ImplicitStrings, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ, OID,
    OctetString, SequenceOf, SetOf, SliceReader, Tag, Tolerance, Tolerances, definite_len,
    has_constructed_strings, is_der_form, reencode, wrap_out, write_der_form,
};
use crate::cms::oid::{ID_DATA, ID_ENCRYPTED_DATA};
use crate::cms::{Attribute, ContentInfo, EncryptedData};
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_PBMAC1, MACVerifierProvider, MAX_MAC_LEN,
    PasswordMACVerifierProvider,
};
use crate::operator::oid::{ID_SHA1, ID_SHA3_512, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
use crate::operator::pbe::{DEFAULT_SCRYPT_MEMORY_LIMIT, ID_PBES2, PBES2Decryptor};
use crate::operator::{ContentVerifier, PasswordDecryptor, zeroized_on_error};
use crate::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use crate::x509::name_match::names_match;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateList};

use crate::pkcs12::kdf::{self, pkcs_12PbeParams};
use crate::pkcs12::oid::{
    ID_CERT_BAG, ID_CRL_BAG, ID_FRIENDLY_NAME, ID_KEY_BAG, ID_LOCAL_KEY_ID,
    ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC, ID_PKCS8_SHROUDED_KEY_BAG, ID_SAFE_CONTENTS_BAG,
    ID_SECRET_BAG, ID_X509_CERTIFICATE, ID_X509_CRL,
};
use crate::pkcs12::{PKCS12Error, PKCS12Password};

/// BER: "ASN.1 and BER-encoding ensure platform independence" (RFC 7292 Section 4). With
/// it, a bag's attributes in any order and `iterations` encoded at its default.
pub(in crate::pkcs12) const READ: Config = Config::BER.with_tolerances(
    Tolerances::NONE.with(Tolerance::UnsortedSetOf).with(Tolerance::EncodedDefault),
);

fn read_all<'a, T: crate::asn1::Decode<'a>>(
    ber: &'a [u8],
    config: &Config,
) -> Result<T, PKCS12Error> {
    let mut reader = SliceReader::new(ber, config);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

/// `ber` as the types here read it, which borrow their strings: itself if it has no string
/// in the constructed form, and if it has one, its re-encoding at the front of `scratch`.
/// With it, what of `scratch` is left.
fn definite<'a>(
    ber: &'a [u8],
    scratch: &'a mut [u8],
    implicit: ImplicitStrings<'_>,
) -> Result<(&'a [u8], &'a mut [u8]), PKCS12Error> {
    if !has_constructed_strings(ber, &READ, implicit)? {
        return Ok((ber, scratch));
    }
    let len = reencode(ber, scratch, &READ, implicit, NO_VALUES_AS_READ)?;
    let (written, rest) = scratch.split_at_mut(len);
    Ok((written, rest))
}

/// In an `EncryptedData`, the `encryptedContent [0] IMPLICIT OCTET STRING` of its
/// `EncryptedContentInfo`, which a BER writer puts in segments.
pub(in crate::pkcs12) fn encrypted_content(path: &[Identifier]) -> bool {
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let content = Identifier { tag: Tag::context(0), constructed: true };
    path == [sequence, sequence, content]
}

/// The `AuthenticatedSafe` in `octets` with the strings of each `SafeContents` and of each
/// `EncryptedData` in one piece: `octets` if they are so already, and if not, written
/// again into `scratch`.
fn definite_safes<'a>(octets: &'a [u8], scratch: &'a mut [u8]) -> Result<&'a [u8], PKCS12Error> {
    let (safes, scratch) = definite(octets, scratch, NO_IMPLICIT_STRINGS)?;
    let entries: SequenceOf<'a, ContentInfo<'a>> = read_all(safes, &READ)?;
    let mut again = false;
    for entry in entries.iter() {
        let entry = entry?;
        again |= if entry.content_type == ID_DATA {
            let contents = entry.content.decode_as::<OctetString<'a>>(&READ)?;
            has_constructed_strings(contents.as_bytes(), &READ, NO_IMPLICIT_STRINGS)?
        } else if entry.content_type == ID_ENCRYPTED_DATA {
            has_constructed_strings(entry.content.raw(), &READ, &encrypted_content)?
        } else {
            false
        };
    }
    if !again {
        return Ok(safes);
    }
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let explicit = Identifier { tag: Tag::context(0), constructed: true };
    let string = Identifier { tag: Tag::OCTET_STRING, constructed: false };
    let len = wrap_out(sequence, scratch, |out| {
        let mut pos = 0usize;
        for entry in entries.iter() {
            let entry = entry?;
            let room = out.get_mut(pos..).unwrap_or_default();
            pos += wrap_out(sequence, room, |out| {
                let id = crate::asn1::encode_to_slice(&entry.content_type, out)?.len();
                let room = out.get_mut(id..).unwrap_or_default();
                let content = wrap_out(explicit, room, |out| {
                    if entry.content_type == ID_DATA {
                        let contents = entry.content.decode_as::<OctetString<'a>>(&READ)?;
                        wrap_out(string, out, |out| {
                            reencode(
                                contents.as_bytes(),
                                out,
                                &READ,
                                NO_IMPLICIT_STRINGS,
                                NO_VALUES_AS_READ,
                            )
                        })
                    } else if entry.content_type == ID_ENCRYPTED_DATA {
                        reencode(
                            entry.content.raw(),
                            out,
                            &READ,
                            &encrypted_content,
                            NO_VALUES_AS_READ,
                        )
                    } else {
                        reencode(
                            entry.content.raw(),
                            out,
                            &READ,
                            NO_IMPLICIT_STRINGS,
                            NO_VALUES_AS_READ,
                        )
                    }
                })?;
                Ok::<_, PKCS12Error>(id + content)
            })?;
        }
        Ok::<_, PKCS12Error>(pos)
    })?;
    let (written, _) = scratch.split_at_mut(len);
    Ok(written)
}

/// `PFX ::= SEQUENCE { version INTEGER {v3(3)}(v3,...), authSafe ContentInfo, macData
/// MacData OPTIONAL }` (RFC 7292 Section 4), "the outer integrity wrapper".
#[derive(Clone)]
pub struct PFX<'a> {
    /// "The version shall be v3 for this version of this document."
    pub version: u8,
    /// A `ContentInfo` "whose contentType is signedData in public-key integrity mode and
    /// data in password integrity mode".
    pub auth_safe: ContentInfo<'a>,
    /// "Present only in password integrity".
    pub mac_data: Option<MacData<'a>>,
    /// In password integrity mode, the `AuthenticatedSafe` as
    /// [`authenticated_safe`](Self::authenticated_safe) reads it.
    safes: Option<&'a [u8]>,
    /// The length of the file this was read from.
    ber_len: usize,
}

/// The fields of a [`PFX`] as they are encoded.
#[derive(Asn1)]
struct PfxFields<'a> {
    version: u8,
    auth_safe: ContentInfo<'a>,
    mac_data: Option<MacData<'a>>,
}

/// `MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT
/// 1 }` (RFC 7292 Section 4). With PBMAC1 the salt and the count are in the MAC's own
/// parameters, and the two here "MUST be ignored" (RFC 9879 Section 4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct MacData<'a> {
    /// The MAC's algorithm and value.
    pub mac: DigestInfo<'a>,
    /// The salt of the key derivation.
    pub mac_salt: OctetString<'a>,
    /// Its iteration count: "The default is for historical reasons and its use is
    /// deprecated." RFC 9879's test vectors encode the default, which is read.
    #[asn1(default = 1, tolerate(encoded_default))]
    pub iterations: u32,
}

/// `DigestInfo ::= SEQUENCE { digestAlgorithm DigestAlgorithmIdentifier, digest Digest }`
/// (PKCS #7, RFC 2315 Section 9.4), which in a [`MacData`] names the MAC's hash, or
/// `id-PBMAC1` with its parameters, and holds the MAC.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct DigestInfo<'a> {
    /// The hash HMAC is over, or `id-PBMAC1`.
    pub digest_algorithm: AlgorithmIdentifier<'a>,
    /// The MAC.
    pub digest: OctetString<'a>,
}

impl<'a> PFX<'a> {
    /// Decodes a `PFX`, the whole of `ber`. Nothing is verified:
    /// [`verify_mac`](Self::verify_mac) comes before any use of what the file holds.
    ///
    /// A file whose strings are each in one piece, as DER has them, is read where it is,
    /// and `scratch` may be empty. One with a string in segments, as BER allows and some
    /// writers' default is, is written again into `scratch` with its strings whole, and
    /// read there: [`ber_scratch_len`](Self::ber_scratch_len) is a length that serves.
    /// `scratch` is zeroized first and left so on every error. Each `SafeContents` that
    /// is not encrypted is read here too, so one that does not decode is refused before
    /// the MAC can be verified.
    ///
    /// # Errors
    /// [`PKCS12Error::ASN1`] for anything the BER rules refuse and trailing bytes, with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) for a
    /// `scratch` that is too short, and [`PKCS12Error::UnsupportedVersion`] for a version
    /// other than 3.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, PKCS12Error> {
        fn read<'a>(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<PFX<'a>, PKCS12Error> {
            let (file, scratch) = definite(ber, scratch, NO_IMPLICIT_STRINGS)?;
            let PfxFields { version, auth_safe, mac_data } = read_all(file, &READ)?;
            if version != 3 {
                return Err(PKCS12Error::UnsupportedVersion);
            }
            let safes = if auth_safe.content_type == ID_DATA {
                let octets = auth_safe.content.decode_as::<OctetString<'a>>(&READ)?;
                Some(definite_safes(octets.as_bytes(), scratch)?)
            } else {
                None
            };
            Ok(PFX { version, auth_safe, mac_data, safes, ber_len: ber.len() })
        }
        scratch.fill(0);
        // Once to learn whether it reads, when `scratch` can still be cleared, and once
        // for the value that borrows it.
        if let Err(e) = read(ber, &mut *scratch) {
            scratch.fill(0);
            return Err(e);
        }
        read(ber, scratch)
    }

    /// A length of `scratch` that serves [`from_ber`](Self::from_ber) for any file of
    /// `ber_len` octets: three times [`definite_len`] of it.
    pub const fn ber_scratch_len(ber_len: usize) -> usize {
        definite_len(ber_len).saturating_mul(3).saturating_add(128)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length the file needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKCS12Error> {
        scratch.clear();
        scratch.resize(Self::ber_scratch_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// A length of `out` that serves
    /// [`private_key_info_out`](Self::private_key_info_out), from the length of the file
    /// this was read from: room for an encrypted `SafeContents` opened, for one with a
    /// string in segments written again ([`definite_len`]), and for the key.
    pub const fn private_key_info_out_len(&self) -> usize {
        definite_len(self.ber_len).saturating_add(self.ber_len.saturating_mul(2))
    }

    /// As [`private_key_info_out`](Self::private_key_info_out), into a `Vec` made the
    /// length it needs. What the `Vec` held is zeroized before it is lengthened, and
    /// clearing it after use is the caller's.
    ///
    /// # Errors
    /// As [`private_key_info_out`](Self::private_key_info_out).
    #[cfg(feature = "alloc")]
    pub fn private_key_info_vec_backed<'o>(
        &self,
        friendly_name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &'o mut alloc::vec::Vec<u8>,
    ) -> Result<PrivateKeyInfo<'o>, PKCS12Error> {
        out.fill(0);
        out.clear();
        out.resize(self.private_key_info_out_len(), 0);
        self.private_key_info_out(friendly_name, decryptor, out)
    }

    /// The private key of the entry a user knows as `friendly_name`, from a key bag or a
    /// shrouded one, which `decryptor` opens: the first such entry in the file's order,
    /// in a `SafeContents` that is plain or one `decryptor` opens; a `SafeContents` nested
    /// in a bag is not searched. What the key bag holds is written to `out` and read
    /// there; [`private_key_info_out_len`](Self::private_key_info_out_len) serves. `out`
    /// is zeroized first and left so on every error, on success holds the key alone, and
    /// clearing it after use is the caller's.
    ///
    /// # Errors
    /// [`PKCS12Error::KeyNotFound`] if no key has the name, those of
    /// [`authenticated_safe`](Self::authenticated_safe), [`SafeContents::decrypt_out`]
    /// and [`EncryptedPrivateKeyInfo::decrypt_out`], and [`PKCS12Error::ASN1`] for a key
    /// that does not decode, which is how a wrong password may show.
    pub fn private_key_info_out<'o>(
        &self,
        friendly_name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &'o mut [u8],
    ) -> Result<PrivateKeyInfo<'o>, PKCS12Error> {
        out.fill(0);
        let (start, len) = match self.find_key(friendly_name, decryptor, out) {
            Ok(found) => found,
            Err(e) => {
                out.fill(0);
                return Err(e);
            }
        };
        // What precedes the key is the `SafeContents` it was found in.
        let (opened, key) = out.split_at_mut(start);
        opened.fill(0);
        let (key, rest) = key.split_at_mut(len.min(key.len()));
        rest.fill(0);
        Ok(PrivateKeyInfo::from_ber_with(key, &READ)?)
    }

    /// The friendly name of each key bag that has one, in the file's order and each name
    /// once, sought where [`private_key_info_out`](Self::private_key_info_out) seeks a
    /// key. An encrypted `SafeContents` is opened in `scratch`, for which
    /// [`private_key_info_out_len`](Self::private_key_info_out_len) serves, and which is
    /// zeroized before and after.
    ///
    /// # Errors
    /// Those of [`authenticated_safe`](Self::authenticated_safe),
    /// [`SafeContents::decrypt_out`] and [`SafeContents::from_ber`], and
    /// [`PKCS12Error::ASN1`] for a bag or a name that does not decode.
    #[cfg(feature = "alloc")]
    pub fn key_friendly_names(
        &self,
        decryptor: &impl PasswordDecryptor,
        scratch: &mut [u8],
    ) -> Result<alloc::vec::Vec<alloc::string::String>, PKCS12Error> {
        scratch.fill(0);
        let mut names = alloc::vec::Vec::new();
        let walked = self.first_in_safe_contents(decryptor, scratch, |safe, _| {
            for bag in safe.iter() {
                let bag = bag?;
                if bag.bag_id != ID_KEY_BAG && bag.bag_id != ID_PKCS8_SHROUDED_KEY_BAG {
                    continue;
                }
                if let Some(name) = bag.friendly_name()? {
                    let name = name.chars().collect::<Result<alloc::string::String, _>>()?;
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
            Ok(None::<()>)
        });
        scratch.fill(0);
        walked.map(|_| names)
    }

    /// Where in `out` the key named `name` was written, and its length.
    fn find_key(
        &self,
        name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<(usize, usize), PKCS12Error> {
        self.first_in_safe_contents(decryptor, out, |safe, rest| {
            safe.key_out(name, decryptor, rest)
        })?
        .ok_or(PKCS12Error::KeyNotFound)
    }

    /// Gives `visit` each `SafeContents` of the file in turn, plain or opened by
    /// `decryptor` into `out`, with what of `out` is free after it, until it returns
    /// something: that, and where in `out` what it was given began.
    fn first_in_safe_contents<T>(
        &self,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
        mut visit: impl FnMut(&SafeContents<'_>, &mut [u8]) -> Result<Option<T>, PKCS12Error>,
    ) -> Result<Option<(usize, T)>, PKCS12Error> {
        for info in self.authenticated_safe()?.iter() {
            match info? {
                SafeContentsInfo::Plain(safe) => {
                    if let Some(found) = visit(&safe, out)? {
                        return Ok(Some((0, found)));
                    }
                }
                SafeContentsInfo::Encrypted(encrypted) => {
                    let start = SafeContents::decrypt_out(&encrypted, decryptor, out)?;
                    let (opened, rest) = out.split_at_mut(start.min(out.len()));
                    // One with a string in segments is written again after itself.
                    let again = if has_constructed_strings(opened, &READ, NO_IMPLICIT_STRINGS)? {
                        definite_len(start).min(rest.len())
                    } else {
                        0
                    };
                    let (scratch, rest) = rest.split_at_mut(again);
                    let safe = SafeContents::from_ber(opened, scratch)?;
                    if let Some(found) = visit(&safe, rest)? {
                        return Ok(Some((start + again, found)));
                    }
                }
                SafeContentsInfo::Other(_) => {}
            }
        }
        Ok(None)
    }

    /// The certificate with the friendly name `friendly_name` and those that issued it, as
    /// far as the file has them: the first certificate bag of that name, or failing one,
    /// the first with the `localKeyId` of a key bag of that name, then its issuer, and so
    /// on to a certificate that is self-issued or whose issuer the file does not have, or
    /// to [`MAX_CHAIN_LEN`](Self::MAX_CHAIN_LEN) certificates. A key's `localKeyId` is
    /// followed if it is of 64 octets or fewer.
    ///
    /// The issuer of a certificate is another in the file whose subject is its issuer
    /// name (RFC 5280 Section 7.1): the first whose subject key identifier is the key
    /// identifier of its authority key identifier, and failing one, the first in which
    /// the two do not differ, either being absent. An extension that does not decode
    /// counts as absent.
    ///
    /// No signature is checked and nothing is validated: this is the file's account of
    /// the chain, which `certpath` judges. The certificates are sought
    /// where keys are, so every encrypted `SafeContents` is opened, and one `decryptor`
    /// cannot open fails the search. They are written to `out`, one DER after another,
    /// which is read there; [`certificate_chain_out_len`](Self::certificate_chain_out_len)
    /// serves. `out` is zeroized first
    /// and left so on every error, and on success holds the chain alone.
    ///
    /// # Errors
    /// [`PKCS12Error::CertificateNotFound`] if no certificate is found by the name, those
    /// of [`authenticated_safe`](Self::authenticated_safe),
    /// [`SafeContents::decrypt_out`] and [`SafeContents::from_ber`], the last being how
    /// a wrong password usually shows, and [`PKCS12Error::ASN1`] for a certificate bag
    /// or a named certificate that does not decode and, with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize), for an
    /// `out` that is too short.
    pub fn certificate_chain_out<'o>(
        &self,
        friendly_name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &'o mut [u8],
    ) -> Result<CertificateChain<'o>, PKCS12Error> {
        out.fill(0);
        match self.chain(friendly_name, decryptor, out) {
            Ok((len, count)) => {
                let (der, rest) = out.split_at_mut(len.min(out.len()));
                rest.fill(0);
                Ok(CertificateChain { der, count })
            }
            Err(e) => {
                out.fill(0);
                Err(e)
            }
        }
    }

    /// A length of `out` that serves
    /// [`certificate_chain_out`](Self::certificate_chain_out): four times the length of
    /// the file this was read from.
    pub const fn certificate_chain_out_len(&self) -> usize {
        self.ber_len.saturating_mul(4)
    }

    /// As [`certificate_chain_out`](Self::certificate_chain_out), into a `Vec` made the
    /// length it needs. What the `Vec` held is not kept.
    ///
    /// # Errors
    /// As [`certificate_chain_out`](Self::certificate_chain_out), less the short `out`.
    #[cfg(feature = "alloc")]
    pub fn certificate_chain_vec_backed<'o>(
        &self,
        friendly_name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &'o mut alloc::vec::Vec<u8>,
    ) -> Result<CertificateChain<'o>, PKCS12Error> {
        out.fill(0);
        out.clear();
        out.resize(self.certificate_chain_out_len(), 0);
        self.certificate_chain_out(friendly_name, decryptor, out)
    }

    /// The most certificates [`certificate_chain_out`](Self::certificate_chain_out) gives.
    pub const MAX_CHAIN_LEN: usize = 32;

    /// Writes the chain to the front of `out`; its length, and how many certificates.
    fn chain(
        &self,
        name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<(usize, usize), PKCS12Error> {
        let mut found = self.certificates(&Leaf::Name(name), decryptor, out)?;
        if let (None, Some((id, id_len))) = (found.leaf, found.key_id) {
            let id = id.get(..id_len).unwrap_or_default();
            found = self.certificates(&Leaf::KeyId(id), decryptor, out)?;
        }
        let (start, len) = found.leaf.ok_or(PKCS12Error::CertificateNotFound)?;
        // Every certificate of the file is at the front of `out`; the chain is put
        // together after them, and then moved down.
        let (pool, chain) = out.split_at_mut(found.pool_len.min(out.len()));
        let pool = &*pool;
        let (mut chain_len, mut count) = (0usize, 0usize);
        let mut current = pool.get(start..start.saturating_add(len)).unwrap_or_default();
        // Each step reads every certificate of the file, so the steps are bounded.
        while count < Self::MAX_CHAIN_LEN {
            let end = chain_len.saturating_add(current.len());
            let required = found.pool_len.saturating_add(end);
            chain
                .get_mut(chain_len..end)
                .ok_or_else(|| insufficient(required))?
                .copy_from_slice(current);
            chain_len = end;
            count += 1;
            let certificate = Certificate::from_ber_with(current, &READ)?;
            let so_far = chain.get(..chain_len).unwrap_or_default();
            match issuer_of(&certificate, pool, so_far) {
                Some(issuer) => current = issuer,
                None => break,
            }
        }
        let from = found.pool_len;
        out.copy_within(from..from.saturating_add(chain_len), 0);
        Ok((chain_len, count))
    }

    /// Writes the DER of every X.509 certificate in the file to the front of `out`, one
    /// after another, and says where the one `leaf` asks for is.
    fn certificates(
        &self,
        leaf: &Leaf<'_>,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<Gathered, PKCS12Error> {
        out.fill(0);
        let mut found = Gathered { pool_len: 0, leaf: None, key_id: None };
        for info in self.authenticated_safe()?.iter() {
            match info? {
                SafeContentsInfo::Plain(safe) => safe.gather(leaf, out, &mut found)?,
                SafeContentsInfo::Encrypted(encrypted) => {
                    // Opened past where its own certificates can reach: they are no
                    // longer than it is.
                    let content = &encrypted.encrypted_content_info.encrypted_content;
                    let encrypted_len = content.as_ref().map_or(0, |c| c.as_bytes().len());
                    let at = found.pool_len.saturating_add(encrypted_len);
                    let required = at.saturating_add(encrypted_len);
                    let (pool, opened) = out
                        .split_at_mut_checked(at)
                        .filter(|(_, opened)| opened.len() >= encrypted_len)
                        .ok_or_else(|| insufficient(required))?;
                    let result = (|| {
                        let len = SafeContents::decrypt_out(&encrypted, decryptor, opened)?;
                        let (opened, rest) = opened.split_at_mut(len.min(opened.len()));
                        let again = if has_constructed_strings(opened, &READ, NO_IMPLICIT_STRINGS)?
                        {
                            definite_len(len).min(rest.len())
                        } else {
                            0
                        };
                        let (scratch, _) = rest.split_at_mut(again);
                        SafeContents::from_ber(opened, scratch)?.gather(leaf, pool, &mut found)
                    })();
                    // It may have held keys.
                    opened.fill(0);
                    result?;
                }
                SafeContentsInfo::Other(_) => {}
            }
        }
        Ok(found)
    }

    /// The octets the MAC is over, "the contents of the Data" (Section 5.1 step 5B): the
    /// encoded `AuthenticatedSafe`.
    fn auth_safe_octets(&self) -> Result<&'a [u8], PKCS12Error> {
        if self.auth_safe.content_type != ID_DATA {
            return Err(PKCS12Error::NotPasswordIntegrity);
        }
        Ok(self.auth_safe.content.decode_as::<OctetString<'a>>(&READ)?.as_bytes())
    }

    /// Verifies the file's MAC under `password`, accepting up to
    /// [`DEFAULT_MAX_ITERATIONS`]: with PBMAC1 (RFC 9879) under HMAC with SHA-2 or SHA3-512,
    /// or keyed by the derivation of RFC 7292 Appendix B under HMAC with SHA-1 or one of
    /// those.
    ///
    /// # Errors
    /// [`PKCS12Error::NoMAC`] if there is none, [`PKCS12Error::NotPasswordIntegrity`] if
    /// the content is not data, and as [`PKCS12Error::PKIX`]:
    /// [`PKIXError::MAC`] if the MAC does not verify, which is how a wrong password shows,
    /// [`PKIXError::AlgorithmMismatch`] for an algorithm not served (SHA-512/224 and
    /// SHA-512/256 among them) or a count of zero, and
    /// [`PKIXError::NotAcceptedByPolicy`] for a count above the limit, a salt above
    /// [`MAX_SALT_LEN`](crate::pkcs12::MAX_SALT_LEN) or PBMAC1 parameters that are refused:
    /// a `keyLength` that is absent, or is not the output length of the MAC's hash
    /// (RFC 9879 Section 5).
    pub fn verify_mac(&self, password: &PKCS12Password) -> Result<(), PKCS12Error> {
        self.verify_mac_with_max_iterations(password, DEFAULT_MAX_ITERATIONS)
    }

    /// Whether the file has a `macData`, which is optional (RFC 7292 Section 4): without
    /// one nothing vouches for the contents, and [`verify_mac`](Self::verify_mac) gives
    /// [`PKCS12Error::NoMAC`].
    pub const fn has_mac(&self) -> bool {
        self.mac_data.is_some()
    }

    /// As [`verify_mac`](Self::verify_mac), accepting up to `max_iterations`: the work the
    /// file may ask for.
    ///
    /// # Errors
    /// Those of [`verify_mac`](Self::verify_mac).
    pub fn verify_mac_with_max_iterations(
        &self,
        password: &PKCS12Password,
        max_iterations: u32,
    ) -> Result<(), PKCS12Error> {
        self.verify_mac_checked(password, max_iterations, false)
    }

    /// As [`verify_mac_with_max_iterations`](Self::verify_mac_with_max_iterations), for a
    /// file whose PBMAC1 `keyLength`, of 20 to 256 octets, is not the output length of the
    /// MAC's hash, as Bouncy Castle Java 1.84 and 1.85 wrote 256. A file whose `keyLength`
    /// has been changed may then verify
    /// ([`with_output_key_length_required`](PasswordMACVerifierProvider::with_output_key_length_required)
    /// has when); its contents are still those the MAC was made over.
    ///
    /// A key above 64 octets is counted against `max_iterations` at its iteration count
    /// times the blocks of PRF output it takes: 256 octets under HMAC with SHA-256 are
    /// eight, so a file of 200 000 iterations needs a limit of 1 600 000.
    ///
    /// # Errors
    /// Those of [`verify_mac`](Self::verify_mac).
    pub fn verify_mac_allow_any_key_length(
        &self,
        password: &PKCS12Password,
        max_iterations: u32,
    ) -> Result<(), PKCS12Error> {
        self.verify_mac_checked(password, max_iterations, true)
    }

    fn verify_mac_checked(
        &self,
        password: &PKCS12Password,
        max_iterations: u32,
        any_key_length: bool,
    ) -> Result<(), PKCS12Error> {
        let data = self.auth_safe_octets()?;
        let mac_data = self.mac_data.as_ref().ok_or(PKCS12Error::NoMAC)?;
        let algorithm = &mac_data.mac.digest_algorithm;
        let value = mac_data.mac.digest.as_bytes();
        if algorithm.algorithm == ID_PBMAC1 {
            let provider = PasswordMACVerifierProvider::new(password.as_utf8())
                .with_max_iterations(max_iterations)
                .with_key_length_required();
            let provider = if any_key_length {
                provider.with_any_key_length_accepted()
            } else {
                provider.with_output_key_length_required()
            };
            let mut verifier = provider.verifier(algorithm, value)?;
            verifier.do_update(data);
            return Ok(verifier.do_verify_final()?);
        }
        if !matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_))) {
            return Err(PKIXError::AlgorithmMismatch.into());
        }
        if mac_data.iterations > max_iterations {
            return Err(PKIXError::NotAcceptedByPolicy.into());
        }
        let iterations =
            NonZeroU32::new(mac_data.iterations).ok_or(PKIXError::AlgorithmMismatch)?;
        let (bmp, salt) = (password.bmp(), mac_data.mac_salt.as_bytes());
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let id = &algorithm.algorithm;
        let len = if *id == ID_SHA256 {
            kdf::mac_out::<SHA256>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA1 {
            kdf::mac_out::<SHA1>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA384 {
            kdf::mac_out::<SHA384>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA512 {
            kdf::mac_out::<SHA512>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA224 {
            kdf::mac_out::<SHA224>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA3_512 {
            kdf::mac_out::<SHA3_512>(bmp, salt, iterations, data, &mut mac)?
        } else {
            return Err(PKIXError::AlgorithmMismatch.into());
        };
        if value.len() == len && ct_eq_bytes(mac.get(..len).unwrap_or_default(), value) {
            Ok(())
        } else {
            Err(PKIXError::MAC(bouncycastle_core::errors::MACError::VerificationFailed).into())
        }
    }

    /// In password integrity mode, the encoding of the `AuthenticatedSafe`, its strings
    /// each in one piece.
    pub(in crate::pkcs12) fn safes(&self) -> Option<&'a [u8]> {
        self.safes
    }

    /// The `AuthenticatedSafe` the file holds.
    ///
    /// # Errors
    /// [`PKCS12Error::NotPasswordIntegrity`] if the content is not data, and
    /// [`PKCS12Error::ASN1`] if it does not decode.
    pub fn authenticated_safe(&self) -> Result<AuthenticatedSafe<'a>, PKCS12Error> {
        let safes = self.safes.ok_or(PKCS12Error::NotPasswordIntegrity)?;
        Ok(AuthenticatedSafe(read_all(safes, &READ)?))
    }
}

/// The longest `localKeyId` a key is matched to its certificate by.
const MAX_KEY_ID_LEN: usize = 64;

/// Which certificate a chain starts at.
enum Leaf<'n> {
    /// The one with this friendly name.
    Name(&'n str),
    /// The one with this `localKeyId`.
    KeyId(&'n [u8]),
}

/// What a pass over the file's certificates found.
struct Gathered {
    /// The length of the certificates written so far.
    pool_len: usize,
    /// Where the certificate asked for is among them, and its length.
    leaf: Option<(usize, usize)>,
    /// The `localKeyId` of a key with the name asked for.
    key_id: Option<([u8; MAX_KEY_ID_LEN], usize)>,
}

fn insufficient(required: usize) -> PKCS12Error {
    crate::asn1::Error::new(crate::asn1::ErrorKind::InsufficientSize { required }, 0).into()
}

/// The first value of `der`, as encoded, and what follows it.
fn first_value(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let value = SliceReader::new(der, &READ).read::<Any<'_>>().ok()?;
    der.split_at_checked(value.raw().len())
}

/// The certificate among those of `pool`, one DER after another, that issued
/// `certificate` and is not in `chain` already: one its authority key identifier names
/// before one found by name alone.
fn issuer_of<'p>(certificate: &Certificate<'_>, pool: &'p [u8], chain: &[u8]) -> Option<&'p [u8]> {
    let tbs = certificate.tbs();
    // A self-issued certificate ends a chain.
    if names_match(&tbs.issuer, &tbs.subject) {
        return None;
    }
    let authority = tbs
        .extensions
        .as_ref()
        .and_then(|extensions| extensions.authority_key_identifier().ok().flatten())
        .and_then(|authority| authority.key_identifier);
    let find = |by_key: bool| {
        let mut rest = pool;
        while let Some((der, after)) = first_value(rest).filter(|(der, _)| !der.is_empty()) {
            rest = after;
            let Ok(candidate) = Certificate::from_ber_with(der, &READ) else { continue };
            if !names_match(&candidate.tbs().subject, &tbs.issuer) {
                continue;
            }
            let subject_key = candidate
                .tbs()
                .extensions
                .as_ref()
                .and_then(|extensions| extensions.subject_key_identifier().ok().flatten());
            let fits = match (&authority, &subject_key) {
                (Some(authority), Some(subject_key)) => {
                    authority.as_bytes() == subject_key.as_bytes()
                }
                _ => !by_key,
            };
            if !fits {
                continue;
            }
            let mut seen = chain;
            let mut in_chain = false;
            while let Some((member, after)) = first_value(seen).filter(|(m, _)| !m.is_empty()) {
                in_chain |= member == der;
                seen = after;
            }
            if !in_chain {
                return Some(der);
            }
        }
        None
    };
    authority.as_ref().and_then(|_| find(true)).or_else(|| find(false))
}

/// The certificates [`PFX::certificate_chain_out`] found: the one asked for, then its
/// issuer, and so on.
#[derive(Clone, Copy, Debug)]
pub struct CertificateChain<'o> {
    der: &'o [u8],
    count: usize,
}

impl<'o> CertificateChain<'o> {
    /// How many certificates there are: at least one.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Never: a chain has the certificate asked for.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The certificates as encoded, one after another.
    pub const fn as_bytes(&self) -> &'o [u8] {
        self.der
    }

    /// The encoding of each certificate, the one asked for first.
    pub fn iter_der(&self) -> impl Iterator<Item = &'o [u8]> + 'o {
        let mut rest = self.der;
        core::iter::from_fn(move || {
            let (der, after) = first_value(rest).filter(|(der, _)| !der.is_empty())?;
            rest = after;
            Some(der)
        })
    }

    /// The certificates, the one asked for first.
    pub fn iter(&self) -> impl Iterator<Item = Result<Certificate<'o>, PKCS12Error>> + 'o {
        self.iter_der().map(|der| Ok(Certificate::from_ber_with(der, &READ)?))
    }
}

/// `AuthenticatedSafe ::= SEQUENCE OF ContentInfo` (RFC 7292 Section 4.1), each holding a
/// [`SafeContents`]: data if it is not encrypted, encrypted-data if it is encrypted under a
/// password, and enveloped-data if under a public key.
#[derive(Clone)]
pub struct AuthenticatedSafe<'a>(SequenceOf<'a, ContentInfo<'a>>);

/// One element of an [`AuthenticatedSafe`].
#[derive(Clone)]
pub enum SafeContentsInfo<'a> {
    /// A `SafeContents` that is not encrypted.
    Plain(SafeContents<'a>),
    /// One encrypted under a password, which [`SafeContents::decrypt_out`] opens.
    Encrypted(EncryptedData<'a>),
    /// Content of another type, as encoded: enveloped-data, which is not served.
    Other(ContentInfo<'a>),
}

impl<'a> AuthenticatedSafe<'a> {
    /// The elements, in the file's order.
    pub fn iter(&self) -> impl Iterator<Item = Result<SafeContentsInfo<'a>, PKCS12Error>> + 'a {
        self.0.iter().map(|info| {
            let info = info?;
            if info.content_type == ID_DATA {
                let octets = info.content.decode_as::<OctetString<'a>>(&READ)?;
                Ok(SafeContentsInfo::Plain(SafeContents(read_all(octets.as_bytes(), &READ)?)))
            } else if info.content_type == ID_ENCRYPTED_DATA {
                Ok(SafeContentsInfo::Encrypted(info.content.decode_as(&READ)?))
            } else {
                Ok(SafeContentsInfo::Other(info))
            }
        })
    }
}

/// `SafeContents ::= SEQUENCE OF SafeBag` (RFC 7292 Section 4.2).
#[derive(Clone)]
pub struct SafeContents<'a>(SequenceOf<'a, SafeBag<'a>>);

impl<'a> SafeContents<'a> {
    /// Decodes a `SafeContents`, the whole of `ber`, which is what
    /// [`decrypt_out`](Self::decrypt_out) leaves. `scratch` is used as
    /// [`PFX::from_ber`] uses its own, for one with a string in segments, and
    /// [`definite_len`] of `ber`'s length serves; it then holds what `ber` held, and is
    /// left zeroized on every error.
    ///
    /// # Errors
    /// [`PKCS12Error::ASN1`] if it does not decode; what a wrong password leaves of an
    /// encrypted one, when the padding happened to be valid, is reported so.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, PKCS12Error> {
        fn read<'a>(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<SafeContents<'a>, PKCS12Error> {
            let (contents, _) = definite(ber, scratch, NO_IMPLICIT_STRINGS)?;
            Ok(SafeContents(read_all(contents, &READ)?))
        }
        scratch.fill(0);
        if let Err(e) = read(ber, &mut *scratch) {
            scratch.fill(0);
            return Err(e);
        }
        read(ber, scratch)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length `ber` needs. What
    /// the `Vec` held is zeroized before it is lengthened; it then holds what `ber` held,
    /// which may be a private key, and clearing it after use is the caller's.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKCS12Error> {
        scratch.fill(0);
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// Writes the `PrivateKeyInfo` of the first key bag named `name` to the front of
    /// `out`, and returns its length.
    fn key_out(
        &self,
        name: &str,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<Option<usize>, PKCS12Error> {
        for bag in self.iter() {
            let bag = bag?;
            if !bag.is_named(name) {
                continue;
            }
            let len = match bag.value()? {
                BagValue::ShroudedKey(key) => key.decrypt_out(decryptor, out)?,
                BagValue::Key(_) => {
                    out.fill(0);
                    let key = bag.bag_value.raw();
                    let short = crate::asn1::ErrorKind::InsufficientSize { required: key.len() };
                    out.get_mut(..key.len())
                        .ok_or(crate::asn1::Error::new(short, 0))?
                        .copy_from_slice(key);
                    key.len()
                }
                _ => continue,
            };
            PrivateKeyInfo::from_ber_with(out.get(..len).unwrap_or_default(), &READ)?;
            return Ok(Some(len));
        }
        Ok(None)
    }

    /// Adds the DER of each X.509 certificate here to `pool` at `found.pool_len`, and
    /// notes the one `leaf` asks for and the `localKeyId` of a key it names.
    fn gather(
        &self,
        leaf: &Leaf<'_>,
        pool: &mut [u8],
        found: &mut Gathered,
    ) -> Result<(), PKCS12Error> {
        for bag in self.iter() {
            let bag = bag?;
            if bag.bag_id == ID_KEY_BAG || bag.bag_id == ID_PKCS8_SHROUDED_KEY_BAG {
                if let (Leaf::Name(name), None) = (leaf, found.key_id)
                    && bag.is_named(name)
                    && let Ok(Some(id)) = bag.local_key_id()
                {
                    let mut kept = [0u8; MAX_KEY_ID_LEN];
                    if let Some(dst) = kept.get_mut(..id.len()) {
                        dst.copy_from_slice(id);
                        found.key_id = Some((kept, id.len()));
                    }
                }
                continue;
            }
            if bag.bag_id != ID_CERT_BAG {
                continue;
            }
            // A certificate of another type, or one that is not one value, is no part
            // of a chain.
            let Ok(der) = bag.bag_value.decode_as::<CertBag<'_>>(&READ)?.x509_certificate_der()
            else {
                continue;
            };
            if first_value(der).is_none_or(|(value, rest)| value.is_empty() || !rest.is_empty()) {
                continue;
            }
            let (start, end) = (found.pool_len, found.pool_len.saturating_add(der.len()));
            pool.get_mut(start..end).ok_or_else(|| insufficient(end))?.copy_from_slice(der);
            found.pool_len = end;
            let asked_for = match leaf {
                Leaf::Name(name) => bag.is_named(name),
                Leaf::KeyId(id) => matches!(bag.local_key_id(), Ok(Some(found)) if found == *id),
            };
            if asked_for && found.leaf.is_none() {
                found.leaf = Some((start, der.len()));
            }
        }
        Ok(())
    }

    /// Decrypts an encrypted `SafeContents` with `decryptor` into the front of `out`,
    /// which must be at least as long as the encrypted content, and returns the length of
    /// what [`from_ber`](Self::from_ber) then reads there; `out` is zeroized first and left
    /// so on every error.
    ///
    /// # Errors
    /// [`PKCS12Error::TypeMismatch`] if the encrypted content is not data or is not in the
    /// file, and those of [`PasswordDecryptor::decrypt_out`], as
    /// [`PKCS12Error::PKIX`].
    pub fn decrypt_out(
        encrypted: &EncryptedData<'_>,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<usize, PKCS12Error> {
        out.fill(0);
        let info = &encrypted.encrypted_content_info;
        if info.content_type != ID_DATA {
            return Err(PKCS12Error::TypeMismatch);
        }
        let content = info.encrypted_content.as_ref().ok_or(PKCS12Error::TypeMismatch)?;
        Ok(decryptor.decrypt_out(&info.content_encryption_algorithm, content.as_bytes(), out)?)
    }

    /// Decrypts an encrypted `SafeContents` with `decryptor` and reads it, in `scratch`,
    /// which is made the length that needs: [`decrypt_out`](Self::decrypt_out), then
    /// [`from_ber`](Self::from_ber). What the `Vec` held is zeroized before it is
    /// lengthened; it then holds what was decrypted, which may be a private key, and
    /// clearing it after use is the caller's.
    ///
    /// # Errors
    /// Those of [`decrypt_out`](Self::decrypt_out) and [`from_ber`](Self::from_ber), less
    /// the ones for a short buffer; `scratch` is left zeroized.
    #[cfg(feature = "alloc")]
    pub fn decrypt_vec_backed(
        encrypted: &EncryptedData<'_>,
        decryptor: &impl PasswordDecryptor,
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKCS12Error> {
        let content = encrypted.encrypted_content_info.encrypted_content.as_ref();
        let encrypted_len = content.map_or(0, |content| content.as_bytes().len());
        scratch.fill(0);
        scratch.clear();
        scratch.resize(encrypted_len.saturating_add(definite_len(encrypted_len)), 0);
        let len = match Self::decrypt_out(encrypted, decryptor, scratch) {
            Ok(len) => len,
            Err(e) => {
                scratch.fill(0);
                return Err(e);
            }
        };
        let opened_len = encrypted_len.min(len);
        // Once to learn whether it reads, when `scratch` can still be cleared, and once
        // for the value that borrows it.
        let (opened, rest) = scratch.split_at_mut(opened_len);
        if let Err(e) = SafeContents::from_ber(opened, rest) {
            scratch.fill(0);
            return Err(e);
        }
        let (opened, rest) = scratch.split_at_mut(opened_len);
        Self::from_ber(opened, rest)
    }

    /// [`decrypt_out`](Self::decrypt_out) into a buffer sized here, returning what
    /// [`from_ber`](Self::from_ber) then reads. It may hold a private key, and is wiped
    /// when dropped.
    ///
    /// # Errors
    /// As [`decrypt_out`](Self::decrypt_out).
    #[cfg(feature = "alloc")]
    pub fn decrypt(
        encrypted: &EncryptedData<'_>,
        decryptor: &impl PasswordDecryptor,
    ) -> Result<bouncycastle_core::key_material::SecretVec, PKCS12Error> {
        let content = encrypted.encrypted_content_info.encrypted_content.as_ref();
        let len = content.map_or(0, |content| content.as_bytes().len());
        let mut out = bouncycastle_core::key_material::SecretVec::new(len);
        let len = Self::decrypt_out(encrypted, decryptor, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// The bags, in the file's order.
    pub fn iter(&self) -> impl Iterator<Item = Result<SafeBag<'a>, PKCS12Error>> + 'a {
        self.0.iter().map(|bag| Ok(bag?))
    }
}

/// `SafeBag ::= SEQUENCE { bagId BAG-TYPE.&id, bagValue [0] EXPLICIT BAG-TYPE.&Type,
/// bagAttributes SET OF PKCS12Attribute OPTIONAL }` (RFC 7292 Section 4.2).
#[derive(Asn1, Clone)]
pub struct SafeBag<'a> {
    /// The type of the bag.
    pub bag_id: OID<'a>,
    /// Its value, as encoded; [`value`](Self::value) types it.
    #[asn1(explicit = 0)]
    pub bag_value: Any<'a>,
    /// The attributes: "Other attributes are allowed" than the two with methods here.
    #[asn1(tolerate(unsorted_set_of))]
    pub bag_attributes: Option<SetOf<'a, Attribute<'a>>>,
}

/// What a [`SafeBag`] holds.
#[derive(Clone)]
pub enum BagValue<'a> {
    /// `KeyBag ::= PrivateKeyInfo`: a private key that is not encrypted.
    Key(PrivateKeyInfo<'a>),
    /// `PKCS8ShroudedKeyBag ::= EncryptedPrivateKeyInfo`.
    ShroudedKey(EncryptedPrivateKeyInfo<'a>),
    /// A certificate.
    Cert(CertBag<'a>),
    /// A CRL.
    CRL(CRLBag<'a>),
    /// "Miscellaneous personal secrets".
    Secret(SecretBag<'a>),
    /// A nested `SafeContents`.
    SafeContents(SafeContents<'a>),
    /// A bag of a type not known here, as encoded: "it should ignore any object
    /// identifiers that it is not familiar with" (Section 5.2).
    Other(Any<'a>),
}

impl<'a> SafeBag<'a> {
    /// The bag's value, by its type.
    ///
    /// # Errors
    /// [`PKCS12Error::ASN1`] if the value is not what `bagId` says.
    pub fn value(&self) -> Result<BagValue<'a>, PKCS12Error> {
        let (id, value) = (&self.bag_id, &self.bag_value);
        Ok(if *id == ID_KEY_BAG {
            BagValue::Key(value.decode_as(&READ)?)
        } else if *id == ID_PKCS8_SHROUDED_KEY_BAG {
            BagValue::ShroudedKey(value.decode_as(&READ)?)
        } else if *id == ID_CERT_BAG {
            BagValue::Cert(value.decode_as(&READ)?)
        } else if *id == ID_CRL_BAG {
            BagValue::CRL(value.decode_as(&READ)?)
        } else if *id == ID_SECRET_BAG {
            BagValue::Secret(value.decode_as(&READ)?)
        } else if *id == ID_SAFE_CONTENTS_BAG {
            BagValue::SafeContents(SafeContents(value.decode_as(&READ)?))
        } else {
            BagValue::Other(value.clone())
        })
    }

    /// Whether the bag's `friendlyName` is `name`, as its UTF-16 code units, which is how
    /// a writer that goes beyond the Basic Multilingual Plane puts it; one that is no
    /// BMPString matches nothing.
    fn is_named(&self, name: &str) -> bool {
        let Ok(Some(found)) = self.attribute(&ID_FRIENDLY_NAME) else { return false };
        let units = found.contents().chunks(2).map(|unit| match unit {
            [high, low] => Some(u16::from_be_bytes([*high, *low])),
            _ => None,
        });
        found.header().tag() == Tag::BMP_STRING && units.eq(name.encode_utf16().map(Some))
    }

    /// The one value of the attribute `id`, if the bag has it.
    fn attribute(&self, id: &OID<'_>) -> Result<Option<Any<'a>>, PKCS12Error> {
        let Some(attributes) = &self.bag_attributes else { return Ok(None) };
        for attribute in attributes.iter() {
            let attribute = attribute?;
            if attribute.attr_type == *id {
                let mut values = attribute.attr_values.iter();
                return match (values.next(), values.next()) {
                    (Some(value), None) => Ok(Some(value?)),
                    _ => Err(PKCS12Error::AttributeValueCount),
                };
            }
        }
        Ok(None)
    }

    /// The `friendlyName` attribute (RFC 2985 Section 5.5.1), the name a user knows the
    /// entry by.
    ///
    /// # Errors
    /// [`PKCS12Error::AttributeValueCount`] unless it has one value ("friendlyName
    /// attributes must have a single attribute value"), [`PKCS12Error::ASN1`] if that is
    /// not a BMPString.
    pub fn friendly_name(&self) -> Result<Option<BMPString<'a>>, PKCS12Error> {
        Ok(match self.attribute(&ID_FRIENDLY_NAME)? {
            Some(value) => Some(value.decode_as(&READ)?),
            None => None,
        })
    }

    /// The `localKeyId` attribute (RFC 2985 Section 5.5.2), which a key and its
    /// certificate share.
    ///
    /// # Errors
    /// [`PKCS12Error::AttributeValueCount`] unless it has one value,
    /// [`PKCS12Error::ASN1`] if that is not an OCTET STRING.
    pub fn local_key_id(&self) -> Result<Option<&'a [u8]>, PKCS12Error> {
        Ok(match self.attribute(&ID_LOCAL_KEY_ID)? {
            Some(value) => Some(value.decode_as::<OctetString<'a>>(&READ)?.as_bytes()),
            None => None,
        })
    }
}

/// `CertBag ::= SEQUENCE { certId BAG-TYPE.&id, certValue [0] EXPLICIT BAG-TYPE.&Type }`
/// (RFC 7292 Section 4.2.3).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CertBag<'a> {
    /// The type of certificate.
    pub cert_id: OID<'a>,
    /// The certificate, in the form its type has.
    #[asn1(explicit = 0)]
    pub cert_value: Any<'a>,
}

impl<'a> CertBag<'a> {
    /// The DER of an `x509Certificate`, a "DER-encoded X.509 certificate stored in OCTET
    /// STRING".
    ///
    /// # Errors
    /// [`PKCS12Error::TypeMismatch`] for another type of certificate,
    /// [`PKCS12Error::ASN1`] if the value is not an OCTET STRING.
    pub fn x509_certificate_der(&self) -> Result<&'a [u8], PKCS12Error> {
        if self.cert_id != ID_X509_CERTIFICATE {
            return Err(PKCS12Error::TypeMismatch);
        }
        Ok(self.cert_value.decode_as::<OctetString<'a>>(&READ)?.as_bytes())
    }

    /// The `x509Certificate`, decoded.
    ///
    /// # Errors
    /// Those of [`x509_certificate_der`](Self::x509_certificate_der) and of
    /// [`Certificate::from_der`].
    pub fn x509_certificate(&self) -> Result<Certificate<'a>, PKCS12Error> {
        Ok(Certificate::from_der(self.x509_certificate_der()?)?)
    }
}

/// `CRLBag ::= SEQUENCE { crlId BAG-TYPE.&id, crltValue [0] EXPLICIT BAG-TYPE.&Type }`
/// (RFC 7292 Section 4.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CRLBag<'a> {
    /// The type of CRL.
    pub crl_id: OID<'a>,
    /// The CRL, in the form its type has.
    #[asn1(explicit = 0)]
    pub crl_value: Any<'a>,
}

impl<'a> CRLBag<'a> {
    /// The DER of an `x509CRL`, a "DER-encoded X.509 CRL stored in OCTET STRING".
    ///
    /// # Errors
    /// [`PKCS12Error::TypeMismatch`] for another type of CRL, [`PKCS12Error::ASN1`] if
    /// the value is not an OCTET STRING.
    pub fn x509_crl_der(&self) -> Result<&'a [u8], PKCS12Error> {
        if self.crl_id != ID_X509_CRL {
            return Err(PKCS12Error::TypeMismatch);
        }
        Ok(self.crl_value.decode_as::<OctetString<'a>>(&READ)?.as_bytes())
    }

    /// The `x509CRL`, decoded.
    ///
    /// # Errors
    /// Those of [`x509_crl_der`](Self::x509_crl_der) and of [`CertificateList::from_der`].
    pub fn x509_crl(&self) -> Result<CertificateList<'a>, PKCS12Error> {
        Ok(CertificateList::from_der(self.x509_crl_der()?)?)
    }
}

/// `SecretBag ::= SEQUENCE { secretTypeId BAG-TYPE.&id, secretValue [0] EXPLICIT
/// BAG-TYPE.&Type }` (RFC 7292 Section 4.2.5). The standard defines no secret types.
#[derive(Asn1, Clone, PartialEq, Eq)]
pub struct SecretBag<'a> {
    /// The type of secret.
    pub secret_type_id: OID<'a>,
    /// The secret, as encoded.
    #[asn1(explicit = 0)]
    pub secret_value: Any<'a>,
}

impl core::fmt::Debug for SecretBag<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretBag")
            .field("secret_type_id", &self.secret_type_id)
            .field("secret_value_len", &self.secret_value.raw().len())
            .finish()
    }
}

// What a file holds may be a private key, in a bag or in a `SafeContents` that is not
// encrypted, so these print the shape of a value and none of its content.

impl core::fmt::Debug for PFX<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PFX")
            .field("version", &self.version)
            .field("content_type", &self.auth_safe.content_type)
            .field("mac_data", &self.mac_data)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for AuthenticatedSafe<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedSafe").field("len", &self.0.len()).finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SafeContentsInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SafeContentsInfo::Plain(safe) => f.debug_tuple("Plain").field(safe).finish(),
            SafeContentsInfo::Encrypted(encrypted) => f
                .debug_tuple("Encrypted")
                .field(&encrypted.encrypted_content_info.content_encryption_algorithm.algorithm)
                .finish(),
            SafeContentsInfo::Other(info) => {
                f.debug_tuple("Other").field(&info.content_type).finish()
            }
        }
    }
}

impl core::fmt::Debug for SafeContents<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SafeContents").field("len", &self.0.len()).finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SafeBag<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SafeBag")
            .field("bag_id", &self.bag_id)
            .field("bag_value_len", &self.bag_value.raw().len())
            .field("has_attributes", &self.bag_attributes.is_some())
            .finish()
    }
}

impl core::fmt::Debug for BagValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BagValue::Key(key) => f.debug_tuple("Key").field(key).finish(),
            BagValue::ShroudedKey(key) => {
                f.debug_tuple("ShroudedKey").field(&key.encryption_algorithm.algorithm).finish()
            }
            BagValue::Cert(bag) => f.debug_tuple("Cert").field(&bag.cert_id).finish(),
            BagValue::CRL(bag) => f.debug_tuple("CRL").field(&bag.crl_id).finish(),
            BagValue::Secret(bag) => f.debug_tuple("Secret").field(bag).finish(),
            BagValue::SafeContents(safe) => f.debug_tuple("SafeContents").field(safe).finish(),
            BagValue::Other(value) => f.debug_tuple("Other").field(&value.raw().len()).finish(),
        }
    }
}

/// The [`PasswordDecryptor`] for what a PKCS #12 file encrypts under its password: PBES2
/// as [`PBES2Decryptor`] serves it, and `pbeWithSHAAnd3-KeyTripleDES-CBC` (RFC 7292
/// Appendix C), which older files use. One is made by [`PKCS12Password::decryptor`]. Its
/// iterations are counted as [`PBES2Decryptor`] counts them, scrypt among them.
#[derive(Debug)]
pub struct PKCS12Decryptor<'p> {
    password: &'p PKCS12Password,
    max_iterations: u32,
    scrypt_memory_limit: usize,
    /// What is left of the iterations of all its decryptions.
    total_iterations: Cell<u64>,
}

/// The most iterations a [`PKCS12Decryptor`] makes over all it decrypts unless told
/// otherwise: a file may have any number of parts encrypted under the password, each
/// with a count of its own, and a reader opens a part once for each thing looked for in
/// it.
pub const DEFAULT_MAX_TOTAL_ITERATIONS: u64 = 64 * DEFAULT_MAX_ITERATIONS as u64;

/// The most iterations a `PFXCredentialStore` makes
/// in opening a file whose MAC has verified: sixteen times
/// [`DEFAULT_MAX_TOTAL_ITERATIONS`], for a file of many keys. Each encrypted part of
/// the file and each key the store reads is opened once, and counted once.
pub const STORE_MAX_TOTAL_ITERATIONS: u64 = 16 * DEFAULT_MAX_TOTAL_ITERATIONS;

impl PKCS12Password {
    /// A decryptor under this password, accepting up to [`DEFAULT_MAX_ITERATIONS`] in
    /// one decryption and [`DEFAULT_MAX_TOTAL_ITERATIONS`] over all of them.
    pub const fn decryptor(&self) -> PKCS12Decryptor<'_> {
        PKCS12Decryptor {
            password: self,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            scrypt_memory_limit: DEFAULT_SCRYPT_MEMORY_LIMIT,
            total_iterations: Cell::new(DEFAULT_MAX_TOTAL_ITERATIONS),
        }
    }
}

impl PKCS12Decryptor<'_> {
    /// Accepts up to `max_iterations` in one decryption: the work one encrypted part of a
    /// file may ask of this decryptor.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Gives scrypt's `N` blocks up to `limit` octets in one decryption, and its `p`
    /// blocks, where [`DEFAULT_SCRYPT_MEMORY_LIMIT`] is the default. scrypt's working memory
    /// is allocated: without the `alloc` feature a part encrypted under it is refused.
    pub const fn with_scrypt_memory_limit(mut self, limit: usize) -> Self {
        self.scrypt_memory_limit = limit;
        self
    }

    /// Accepts up to `max_total_iterations` over every decryption from here on: the work
    /// the files read with this decryptor may ask of it.
    pub const fn with_max_total_iterations(mut self, max_total_iterations: u64) -> Self {
        self.total_iterations = Cell::new(max_total_iterations);
        self
    }

    /// Takes a decryption of `iterations` out of the total.
    ///
    /// # Errors
    /// [`PKIXError::NotAcceptedByPolicy`] for more than one decryption may have, or than
    /// are left.
    fn spend(&self, iterations: u64) -> Result<(), PKIXError> {
        if iterations > u64::from(self.max_iterations) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let left = self.total_iterations.get().checked_sub(iterations);
        self.total_iterations.set(left.ok_or(PKIXError::NotAcceptedByPolicy)?);
        Ok(())
    }

    fn decrypt_3des(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let parameters = parameters.decode_as::<pkcs_12PbeParams<'_>>(&READ)?;
        self.spend(u64::from(parameters.iterations))?;
        let iterations =
            NonZeroU32::new(parameters.iterations).ok_or(PKIXError::AlgorithmMismatch)?;
        let salt = parameters.salt.as_bytes();
        kdf::decrypt_3des_out(self.password.bmp(), salt, iterations, ciphertext, out)
    }
}

/// The longest PBES2 parameters that are not DER a [`PKCS12Decryptor`] reads: those of
/// PBKDF2 with a salt of some hundred octets.
const PBES2_DER_FORM_LEN: usize = 512;

/// `id-PBES2` with the parameters of `algorithm` in the DER form, written to `out`: `None`
/// if they are
/// in it already, are not a value under BER or are longer than `out`, when they are read
/// as they are.
fn der_form_of_parameters<'o>(
    algorithm: &AlgorithmIdentifier<'_>,
    out: &'o mut [u8; PBES2_DER_FORM_LEN],
) -> Option<AlgorithmIdentifier<'o>> {
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
        return None;
    };
    if is_der_form(parameters.raw(), &READ) {
        return None;
    }
    let mut len = 0usize;
    let mut fits = true;
    write_der_form(parameters.raw(), &READ, &mut |piece| {
        let end = len.saturating_add(piece.len());
        match out.get_mut(len..end) {
            Some(to) => to.copy_from_slice(piece),
            None => fits = false,
        }
        len = end;
    })
    .ok()?;
    let parameters = Any::from_der(out.get(..len).filter(|_| fits)?).ok()?;
    Some(AlgorithmIdentifier {
        algorithm: ID_PBES2,
        parameters: Some(AlgorithmParameters::Unknown(parameters)),
    })
}

impl PasswordDecryptor for PKCS12Decryptor<'_> {
    fn decrypt_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        if algorithm.algorithm == ID_PBES2 {
            // A file may be BER, its PBES2 parameters with it: a string in segments is read
            // from the DER form.
            let mut der = [0u8; PBES2_DER_FORM_LEN];
            let in_der_form = der_form_of_parameters(algorithm, &mut der);
            let algorithm = in_der_form.as_ref().unwrap_or(algorithm);
            let spent = PBES2Decryptor::work(algorithm).and_then(|n| self.spend(n));
            if let Err(e) = spent {
                out.fill(0);
                return Err(e);
            }
            PBES2Decryptor::new(self.password.as_utf8())
                .with_max_iterations(self.max_iterations)
                .with_scrypt_memory_limit(self.scrypt_memory_limit)
                .decrypt_out(algorithm, ciphertext, out)
        } else if algorithm.algorithm == ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC {
            zeroized_on_error(out, |out| self.decrypt_3des(algorithm, ciphertext, out))
        } else {
            out.fill(0);
            Err(PKIXError::AlgorithmMismatch)
        }
    }
}
