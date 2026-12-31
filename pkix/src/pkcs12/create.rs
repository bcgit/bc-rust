//! Writing a PKCS #12 file: the bags of a `SafeContents`, then the file over one or more
//! of those, and the MAC calculators that protect it.

use core::marker::PhantomData;
use core::num::NonZeroU32;

use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, Encode, Error as Asn1Error, ErrorKind, ImplicitStrings, NO_IMPLICIT_STRINGS,
    NO_VALUES_AS_READ, OID, OctetString, SliceReader, Tag, Writer, definite_len, encode_to_slice,
    header_len, reencode,
};
use crate::cms::oid::{ID_DATA, ID_ENCRYPTED_DATA};
use crate::cms::{CMSError, ContentInfo, EncryptedData};
use crate::operator::PasswordEncryptor;
use crate::operator::mac::{
    MACCalculator, MACHash, MAX_MAC_LEN, MIN_ITERATIONS, PBMAC1Calculator,
    admit_protecting_password, with_null,
};
use crate::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;

use crate::pkcs12::kdf::{self, MAX_SALT_LEN};
use crate::pkcs12::oid::{
    ID_CERT_BAG, ID_CRL_BAG, ID_FRIENDLY_NAME, ID_KEY_BAG, ID_LOCAL_KEY_ID,
    ID_ORACLE_TRUSTED_KEY_USAGE, ID_PKCS8_SHROUDED_KEY_BAG, ID_SAFE_CONTENTS_BAG, ID_SECRET_BAG,
    ID_X509_CERTIFICATE, ID_X509_CRL,
};
use crate::pkcs12::pfx::{DigestInfo, MacData, PFX, READ, SecretBag, encrypted_content};
use crate::pkcs12::{PKCS12Error, PKCS12Password};

const SEQUENCE: Identifier = Identifier { tag: Tag::SEQUENCE, constructed: true };
const SET: Identifier = Identifier { tag: Tag::SET, constructed: true };
const EXPLICIT_0: Identifier = Identifier { tag: Tag::context(0), constructed: true };

fn too_small(required: usize) -> PKCS12Error {
    PKCS12Error::ASN1(Asn1Error::new(ErrorKind::InsufficientSize { required }, 0))
}

/// A header and the content it is over.
fn with_header(tag: Tag, constructed: bool, content_len: usize) -> usize {
    header_len(tag, constructed, content_len).saturating_add(content_len)
}

fn from_cms(e: CMSError) -> PKCS12Error {
    match e {
        CMSError::ASN1(e) => PKCS12Error::ASN1(e),
        CMSError::PKIX(e) => e.into(),
        _ => PKCS12Error::InvalidForCreation("the content could not be encrypted"),
    }
}

/// The MAC of a file being written: what goes into its [`MacData`].
///
/// `'s` is the lifetime of the algorithm's parameters and of the salt.
#[allow(non_camel_case_types)]
pub trait PFX_MACCalculator<'s> {
    /// The `digestAlgorithm` of the `DigestInfo`: the hash HMAC is over, or `id-PBMAC1`
    /// with its parameters.
    fn digest_algorithm(&self) -> AlgorithmIdentifier<'s>;

    /// `macSalt`.
    fn mac_salt(&self) -> &'s [u8];

    /// `iterations`.
    fn iterations(&self) -> u32;

    /// The MAC over `auth_safe`, the encoded `AuthenticatedSafe`, written to the front of
    /// `out`; returns its length.
    ///
    /// # Errors
    /// [`PKIXError::KDF`] or [`PKIXError::MAC`] if the derivation or the MAC refuses.
    fn mac_out(self, auth_safe: &[u8], out: &mut [u8; MAX_MAC_LEN]) -> Result<usize, PKIXError>;
}

/// The MAC of RFC 7292: HMAC over `H`, keyed by the derivation of Appendix B. It is the
/// one every reader has; [`PKCS12_PBMAC1`] is the one RFC 9879 replaces it with.
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct PKCS12_MAC<'s, H: MACHash> {
    password: &'s PKCS12Password,
    salt: &'s [u8],
    iterations: NonZeroU32,
    _hash: PhantomData<H>,
}

impl<'s, H: MACHash> PKCS12_MAC<'s, H> {
    /// A calculator keyed from `password` with `salt` and `iterations`.
    ///
    /// # Errors
    /// [`PKCS12Error::InvalidForCreation`] for fewer than [`MIN_ITERATIONS`] iterations,
    /// zero included,
    /// or a salt that is empty or longer than [`MAX_SALT_LEN`], and as [`PKCS12Error::PKIX`],
    /// [`PKIXError::KDF`] for a password the build refuses to protect under (the module docs).
    pub fn new(
        password: &'s PKCS12Password,
        salt: &'s [u8],
        iterations: u32,
    ) -> Result<Self, PKCS12Error> {
        let iterations = NonZeroU32::new(iterations)
            .filter(|count| count.get() >= MIN_ITERATIONS)
            .ok_or(PKCS12Error::InvalidForCreation("fewer than MIN_ITERATIONS iterations"))?;
        if salt.is_empty() || salt.len() > MAX_SALT_LEN {
            return Err(PKCS12Error::InvalidForCreation("a salt of this length"));
        }
        admit_protecting_password(password.as_utf8())?;
        Ok(PKCS12_MAC { password, salt, iterations, _hash: PhantomData })
    }
}

impl<'s, H: MACHash> PFX_MACCalculator<'s> for PKCS12_MAC<'s, H> {
    fn digest_algorithm(&self) -> AlgorithmIdentifier<'s> {
        with_null(H::HASH_ID)
    }

    fn mac_salt(&self) -> &'s [u8] {
        self.salt
    }

    fn iterations(&self) -> u32 {
        self.iterations.get()
    }

    fn mac_out(self, auth_safe: &[u8], out: &mut [u8; MAX_MAC_LEN]) -> Result<usize, PKIXError> {
        kdf::mac_out::<H>(self.password.bmp(), self.salt, self.iterations, auth_safe, out)
    }
}

/// The MAC of RFC 9879: PBMAC1, with PBKDF2 under HMAC over `H` and HMAC over `H`. The
/// file's `macSalt` and `iterations`, which a reader "MUST" ignore, repeat PBKDF2's.
#[allow(non_camel_case_types)]
pub struct PKCS12_PBMAC1<'s, H: MACHash> {
    calculator: PBMAC1Calculator<'s, H>,
    salt: &'s [u8],
    iterations: u32,
}

impl<'s, H: MACHash> PKCS12_PBMAC1<'s, H> {
    /// A calculator keyed from `password` with `salt` and `iterations` of PBKDF2. The
    /// parameters are encoded into `scratch`, which must hold them:
    /// [`params_scratch_len`](crate::operator::mac::params_scratch_len) of the salt's length
    /// serves.
    ///
    /// # Errors
    /// [`PKCS12Error::InvalidForCreation`] for an empty salt, and those of
    /// [`PBMAC1Calculator::new`].
    pub fn new(
        password: &PKCS12Password,
        salt: &'s [u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKCS12Error> {
        if salt.is_empty() {
            return Err(PKCS12Error::InvalidForCreation("an empty salt"));
        }
        let calculator = PBMAC1Calculator::new(password.as_utf8(), salt, iterations, scratch)?;
        Ok(PKCS12_PBMAC1 { calculator, salt, iterations })
    }

    /// [`new`](Self::new) with its parameters in a `Vec` that is lengthened to what they
    /// need: an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &PKCS12Password,
        salt: &'s [u8],
        iterations: u32,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKCS12Error> {
        Self::new(password, salt, iterations, crate::operator::mac::params_scratch(salt, scratch))
    }
}

impl<H: MACHash> core::fmt::Debug for PKCS12_PBMAC1<'_, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PKCS12_PBMAC1")
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

impl<'s, H: MACHash> PFX_MACCalculator<'s> for PKCS12_PBMAC1<'s, H> {
    fn digest_algorithm(&self) -> AlgorithmIdentifier<'s> {
        self.calculator.algorithm_identifier()
    }

    fn mac_salt(&self) -> &'s [u8] {
        self.salt
    }

    fn iterations(&self) -> u32 {
        self.iterations
    }

    fn mac_out(
        mut self,
        auth_safe: &[u8],
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, PKIXError> {
        self.calculator.do_update(auth_safe);
        self.calculator.do_final_out(out)
    }
}

/// The attributes of a bag being written, each optional: the two RFC 7292 names, and the
/// one the JDK knows a trusted certificate by.
#[derive(Clone, Copy, Debug, Default)]
pub struct BagAttributes<'a> {
    friendly_name: Option<&'a str>,
    local_key_id: Option<&'a [u8]>,
    trusted_key_usage: Option<&'a [OID<'a>]>,
}

/// The encoded length of either PKCS #9 attribute's identifier.
const ATTRIBUTE_ID_LEN: usize = 11;

impl<'a> BagAttributes<'a> {
    /// No attributes.
    pub const fn none() -> Self {
        BagAttributes { friendly_name: None, local_key_id: None, trusted_key_usage: None }
    }

    /// With `friendlyName`, the name a user knows the entry by: a BMPString of at least
    /// one character and without U+0000, at which a reader that takes the name for a C
    /// string ends it.
    pub const fn with_friendly_name(mut self, name: &'a str) -> Self {
        self.friendly_name = Some(name);
        self
    }

    /// With `localKeyId`, which a key and its certificate share.
    pub const fn with_local_key_id(mut self, id: &'a [u8]) -> Self {
        self.local_key_id = Some(id);
        self
    }

    /// With Oracle's trusted-key-usage attribute
    /// ([`ID_ORACLE_TRUSTED_KEY_USAGE`](crate::pkcs12::oid::ID_ORACLE_TRUSTED_KEY_USAGE)),
    /// whose values are `purposes`, at least one key purpose: the JDK's PKCS #12 key store
    /// lists a certificate that is no key's as an entry only if its bag has this.
    pub const fn with_trusted_key_usage(mut self, purposes: &'a [OID<'a>]) -> Self {
        self.trusted_key_usage = Some(purposes);
        self
    }

    /// The lengths of the three attributes' encodings, zero for one that is absent.
    fn lens(&self) -> Result<[usize; 3], PKCS12Error> {
        let attribute = |id_len: usize, value_len: usize| {
            let set = with_header(Tag::SET, true, value_len);
            with_header(Tag::SEQUENCE, true, id_len.saturating_add(set))
        };
        let name = match self.friendly_name {
            None => 0,
            Some(name) => {
                if name.is_empty() || name.chars().any(|c| u32::from(c) > 0xFFFF) {
                    return Err(PKCS12Error::InvalidForCreation(
                        "a friendlyName that is empty or not a BMPString",
                    ));
                }
                if name.contains('\0') {
                    return Err(PKCS12Error::InvalidForCreation("a friendlyName with U+0000"));
                }
                let units = name.chars().count() * 2;
                attribute(ATTRIBUTE_ID_LEN, with_header(Tag::BMP_STRING, false, units))
            }
        };
        let id = self.local_key_id.map_or(0, |id| {
            attribute(ATTRIBUTE_ID_LEN, with_header(Tag::OCTET_STRING, false, id.len()))
        });
        let usage = match self.trusted_key_usage {
            None => 0,
            Some([]) => {
                return Err(PKCS12Error::InvalidForCreation("a trusted key usage of no purpose"));
            }
            Some(purposes) => {
                let mut values = 0usize;
                for purpose in purposes {
                    values = values.saturating_add(Encode::encoded_len(purpose)?);
                }
                attribute(Encode::encoded_len(&ID_ORACLE_TRUSTED_KEY_USAGE)?, values)
            }
        };
        Ok([name, id, usage])
    }

    /// The length of `bagAttributes`, zero if there are none.
    fn encoded_len(&self) -> Result<usize, PKCS12Error> {
        let content: usize = self.lens()?.iter().sum();
        Ok(if content == 0 { 0 } else { with_header(Tag::SET, true, content) })
    }

    /// Writes `bagAttributes` to the front of `out`, in DER's order for a SET OF, and
    /// returns its length.
    fn write(&self, out: &mut [u8]) -> Result<usize, PKCS12Error> {
        let lens = self.lens()?;
        let content: usize = lens.iter().sum();
        if content == 0 {
            return Ok(0);
        }
        let mut writer = Writer::new(&mut *out);
        writer.write_header(SET, content as u64)?;
        let start = writer.position();
        if let Some(name) = self.friendly_name {
            let units = name.chars().count() * 2;
            let set_len = with_header(Tag::BMP_STRING, false, units);
            writer.write_header(
                SEQUENCE,
                (ATTRIBUTE_ID_LEN + with_header(Tag::SET, true, set_len)) as u64,
            )?;
            writer.write(&ID_FRIENDLY_NAME)?;
            writer.write_header(SET, set_len as u64)?;
            writer.write_header(
                Identifier { tag: Tag::BMP_STRING, constructed: false },
                units as u64,
            )?;
            for unit in name.encode_utf16() {
                writer.write_bytes(&unit.to_be_bytes())?;
            }
        }
        if let Some(id) = self.local_key_id {
            let value = OctetString::new(id);
            let set_len = Encode::encoded_len(&value)?;
            writer.write_header(
                SEQUENCE,
                (ATTRIBUTE_ID_LEN + with_header(Tag::SET, true, set_len)) as u64,
            )?;
            writer.write(&ID_LOCAL_KEY_ID)?;
            writer.write_header(SET, set_len as u64)?;
            writer.write(&value)?;
        }
        if let Some(purposes) = self.trusted_key_usage {
            let id_len = Encode::encoded_len(&ID_ORACLE_TRUSTED_KEY_USAGE)?;
            let mut set_len = 0usize;
            for purpose in purposes {
                set_len = set_len.saturating_add(Encode::encoded_len(purpose)?);
            }
            writer
                .write_header(SEQUENCE, (id_len + with_header(Tag::SET, true, set_len)) as u64)?;
            writer.write(&ID_ORACLE_TRUSTED_KEY_USAGE)?;
            writer.write_header(SET, set_len as u64)?;
            // In DER's order for a SET OF, which for identifiers is by length and then
            // by content: each time the least of those after the last written, one of two
            // that are the same by its place.
            let key = |at: usize| {
                let purpose = purposes.get(at)?.as_bytes();
                Some((purpose.len(), purpose, at))
            };
            let mut last = None;
            for _ in purposes {
                let next = (0..purposes.len()).filter_map(key).filter(|k| Some(*k) > last).min();
                if let Some((_, _, at)) = next
                    && let Some(purpose) = purposes.get(at)
                {
                    writer.write(purpose)?;
                }
                last = next;
            }
        }
        let end = writer.position();
        // DER orders a SET OF by its elements' encodings: neighbours change places until
        // none must, which three passes over the three see to. One that is absent is
        // empty, and goes to the front.
        fn in_order(pair: &mut [u8], first: &mut usize, second: &mut usize) {
            if let Some((one, other)) = pair.split_at_checked(*first)
                && one > other
            {
                pair.rotate_left(*first);
                core::mem::swap(first, second);
            }
        }
        let all = out.get_mut(start..end).unwrap_or_default();
        let [mut first, mut second, mut third] = lens;
        in_order(all.get_mut(..first + second).unwrap_or_default(), &mut first, &mut second);
        in_order(all.get_mut(first..).unwrap_or_default(), &mut second, &mut third);
        in_order(all.get_mut(..first + second).unwrap_or_default(), &mut first, &mut second);
        Ok(end)
    }
}

/// `CertBag` and `CRLBag` as written: the type and the DER in an OCTET STRING.
#[derive(Asn1)]
struct OctetsBag<'a> {
    id: OID<'a>,
    #[asn1(explicit = 0)]
    value: OctetString<'a>,
}

/// The room left before a bag's value for the header that goes in front of it once its
/// length is known: the bag's SEQUENCE, its type and the `[0]`.
const BAG_GAP: usize = 32;

/// Builds a `SafeContents` (RFC 7292 Section 4.2) a bag at a time, in one scratch buffer.
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after
/// it do nothing.
///
/// A fixed scratch must be 32 octets longer than the result, the room a bag's value is
/// written past before its header is known; a failed [`finish`](Self::finish) leaves it
/// zeroized.
///
/// A key added by [`with_key`](Self::with_key) is in the result as it is: such a
/// `SafeContents` goes into the file encrypted
/// ([`PFXBuilder::with_encrypted_safe_contents`]), and the scratch is the caller's to
/// clear. Give that builder a fixed scratch: a `Vec` that grows leaves what it held in
/// memory it has freed.
#[derive(Debug)]
pub struct SafeContentsBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the bags from its start.
    len: usize,
    error: Option<PKCS12Error>,
}

impl<'s> SafeContentsBuilder<'s> {
    /// No bags yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        SafeContentsBuilder { scratch: Scratch::Fixed(scratch), len: 0, error: None }
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the bags need: an empty
    /// one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        SafeContentsBuilder { scratch: Scratch::Growing(scratch), len: 0, error: None }
    }

    /// Adds a bag of type `bag_id` whose value `value` writes to the front of the slice it
    /// is given, returning its length; `room` is the most it needs.
    fn bag(
        mut self,
        bag_id: &OID<'static>,
        attributes: &BagAttributes<'_>,
        room: usize,
        value: impl FnOnce(&mut [u8]) -> Result<usize, PKCS12Error>,
    ) -> Self {
        if self.error.is_none() {
            match self.write_bag(bag_id, attributes, room, value) {
                Ok(written) => self.len += written,
                Err(e) => {
                    // A value that was a private key may be part written.
                    self.scratch.get_mut(self.len..).unwrap_or_default().fill(0);
                    self.error = Some(e);
                }
            }
        }
        self
    }

    fn write_bag(
        &mut self,
        bag_id: &OID<'static>,
        attributes: &BagAttributes<'_>,
        room: usize,
        value: impl FnOnce(&mut [u8]) -> Result<usize, PKCS12Error>,
    ) -> Result<usize, PKCS12Error> {
        let attributes_len = attributes.encoded_len()?;
        let needed = BAG_GAP.saturating_add(room).saturating_add(attributes_len);
        self.scratch.reserve(self.len, needed);
        let work = self.scratch.get_mut(self.len..).unwrap_or_default();
        let value_len = value(work.get_mut(BAG_GAP..).ok_or_else(|| too_small(needed))?)?;
        let id_len = Encode::encoded_len(bag_id)?;
        let content = id_len
            .saturating_add(with_header(Tag::context(0), true, value_len))
            .saturating_add(attributes_len);
        let header = header_len(Tag::SEQUENCE, true, content)
            .saturating_add(id_len)
            .saturating_add(header_len(Tag::context(0), true, value_len));
        let value_end = BAG_GAP.saturating_add(value_len);
        let end = header.saturating_add(value_len);
        if header > BAG_GAP || value_end > work.len() {
            return Err(too_small(needed));
        }
        work.copy_within(BAG_GAP..value_end, header);
        work.get_mut(end..value_end).unwrap_or_default().fill(0);
        let mut writer = Writer::new(work.get_mut(..header).unwrap_or_default());
        writer.write_header(SEQUENCE, content as u64)?;
        writer.write(bag_id)?;
        writer.write_header(EXPLICIT_0, value_len as u64)?;
        let written = attributes.write(work.get_mut(end..).unwrap_or_default())?;
        Ok(end.saturating_add(written))
    }

    /// With a `keyBag`: `key`, not encrypted.
    pub fn with_key(self, key: &PrivateKeyInfo<'_>, attributes: &BagAttributes<'_>) -> Self {
        let room = key.encoded_len().unwrap_or(0);
        self.bag(&ID_KEY_BAG, attributes, room, |out| Ok(key.encode_out(out)?))
    }

    /// With a `pkcs8ShroudedKeyBag`: `key`, encrypted with `encryptor`.
    pub fn with_shrouded_key<'e>(
        self,
        key: &PrivateKeyInfo<'_>,
        encryptor: impl PasswordEncryptor<'e>,
        attributes: &BagAttributes<'_>,
    ) -> Self {
        // The encrypted key, and after it the encoding that is encrypted.
        let room = key.encrypt_out_len(&encryptor).unwrap_or(0);
        self.bag(&ID_PKCS8_SHROUDED_KEY_BAG, attributes, room, |out| {
            Ok(key.encrypt_out(encryptor, out.get_mut(..room).ok_or_else(|| too_small(room))?)?)
        })
    }

    /// With a `pkcs8ShroudedKeyBag` holding a key that is already encrypted.
    pub fn with_encrypted_key(
        self,
        key: &EncryptedPrivateKeyInfo<'_>,
        attributes: &BagAttributes<'_>,
    ) -> Self {
        let room = Encode::encoded_len(key).unwrap_or(0);
        self.bag(&ID_PKCS8_SHROUDED_KEY_BAG, attributes, room, |out| {
            Ok(encode_to_slice(key, out)?.len())
        })
    }

    /// The octets of a fixed scratch that [`with_shrouded_key`](Self::with_shrouded_key)
    /// needs past the bags before it, for `key` under an encryptor made as `encryptor`
    /// was: the bag, and the room it is put together in. A scratch of the sum over its
    /// bags holds a `SafeContents` of one bag or more; one of none is two octets.
    ///
    /// # Errors
    /// [`PKCS12Error::ASN1`] if a value cannot be encoded, and
    /// [`PKCS12Error::InvalidForCreation`] for attributes that cannot be written.
    pub fn shrouded_key_scratch_len<'e>(
        key: &PrivateKeyInfo<'_>,
        encryptor: &impl PasswordEncryptor<'e>,
        attributes: &BagAttributes<'_>,
    ) -> Result<usize, PKCS12Error> {
        Self::bag_scratch_len(key.encrypt_out_len(encryptor)?, attributes)
    }

    /// As [`shrouded_key_scratch_len`](Self::shrouded_key_scratch_len), for
    /// [`with_certificate`](Self::with_certificate).
    ///
    /// # Errors
    /// As [`shrouded_key_scratch_len`](Self::shrouded_key_scratch_len).
    pub fn certificate_scratch_len(
        certificate_der: &[u8],
        attributes: &BagAttributes<'_>,
    ) -> Result<usize, PKCS12Error> {
        let bag = OctetsBag { id: ID_X509_CERTIFICATE, value: OctetString::new(certificate_der) };
        Self::bag_scratch_len(Encode::encoded_len(&bag)?, attributes)
    }

    /// The octets of a fixed scratch that a bag needs past the bags before it, its value
    /// asking for `room`.
    pub(in crate::pkcs12) fn bag_scratch_len(
        room: usize,
        attributes: &BagAttributes<'_>,
    ) -> Result<usize, PKCS12Error> {
        Ok(BAG_GAP.saturating_add(room).saturating_add(attributes.encoded_len()?))
    }

    fn octets_bag(
        self,
        bag_id: &OID<'static>,
        id: OID<'static>,
        der: &[u8],
        attributes: &BagAttributes<'_>,
    ) -> Self {
        let bag = OctetsBag { id, value: OctetString::new(der) };
        let room = Encode::encoded_len(&bag).unwrap_or(0);
        self.bag(bag_id, attributes, room, |out| Ok(encode_to_slice(&bag, out)?.len()))
    }

    /// With a `certBag` holding an `x509Certificate`: `certificate_der`, the DER of an
    /// X.509 certificate.
    pub fn with_certificate(self, certificate_der: &[u8], attributes: &BagAttributes<'_>) -> Self {
        self.octets_bag(&ID_CERT_BAG, ID_X509_CERTIFICATE, certificate_der, attributes)
    }

    /// With a `crlBag` holding an `x509CRL`: `crl_der`, the DER of an X.509 CRL.
    pub fn with_crl(self, crl_der: &[u8], attributes: &BagAttributes<'_>) -> Self {
        self.octets_bag(&ID_CRL_BAG, ID_X509_CRL, crl_der, attributes)
    }

    /// With a `secretBag` of type `secret_type_id`, whose value is `secret_value_der`, one
    /// DER value.
    pub fn with_secret(
        self,
        secret_type_id: OID<'_>,
        secret_value_der: &[u8],
        attributes: &BagAttributes<'_>,
    ) -> Self {
        let room = with_header(
            Tag::SEQUENCE,
            true,
            Encode::encoded_len(&secret_type_id).unwrap_or(0).saturating_add(with_header(
                Tag::context(0),
                true,
                secret_value_der.len(),
            )),
        );
        self.bag(&ID_SECRET_BAG, attributes, room, |out| {
            let secret_value = Any::from_der(secret_value_der)?;
            Ok(encode_to_slice(&SecretBag { secret_type_id, secret_value }, out)?.len())
        })
    }

    /// With a `safeContentsBag`: `safe_contents_der`, what another builder's
    /// [`finish`](Self::finish) gave.
    pub fn with_safe_contents(
        self,
        safe_contents_der: &[u8],
        attributes: &BagAttributes<'_>,
    ) -> Self {
        let len = safe_contents_der.len();
        self.bag(&ID_SAFE_CONTENTS_BAG, attributes, len, |out| {
            out.get_mut(..len).ok_or_else(|| too_small(len))?.copy_from_slice(safe_contents_der);
            Ok(len)
        })
    }

    /// The DER `SafeContents`, borrowed from the scratch.
    ///
    /// # Errors
    /// The first step's that failed: [`PKCS12Error::ASN1`] if the scratch is too small or a
    /// value cannot be encoded, [`PKCS12Error::InvalidForCreation`] for a `friendlyName`
    /// that is not a BMPString or has U+0000 in it, and an encryptor's errors as
    /// [`PKCS12Error::PKIX`].
    pub fn finish(mut self) -> Result<&'s [u8], PKCS12Error> {
        if let Some(e) = self.error {
            self.scratch.fill(0);
            return Err(e);
        }
        let header = header_len(Tag::SEQUENCE, true, self.len);
        let total = header.saturating_add(self.len);
        self.scratch.reserve(self.len, header);
        if total > self.scratch.len() {
            self.scratch.fill(0);
            return Err(too_small(total));
        }
        self.scratch.copy_within(..self.len, header);
        Writer::new(self.scratch.get_mut(..header).unwrap_or_default())
            .write_header(SEQUENCE, self.len as u64)?;
        Ok(self.scratch.into_slice().get(..total).unwrap_or_default())
    }
}

/// A `ContentInfo` of type data, as written.
#[derive(Asn1)]
struct DataInfo<'a> {
    content_type: OID<'a>,
    #[asn1(explicit = 0)]
    content: OctetString<'a>,
}

/// The room left before a file's content for its outermost header.
const PFX_GAP: usize = 8;

/// Builds a [`PFX`](crate::pkcs12::PFX) in password integrity mode over one or more
/// `SafeContents`, each encrypted under a password or not, in one scratch buffer that
/// holds the `AuthenticatedSafe` as it grows. The first step that fails is reported by the
/// build, and the steps after it do nothing.
#[derive(Debug)]
pub struct PFXBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the `ContentInfo`s from its start.
    len: usize,
    error: Option<PKCS12Error>,
}

impl<'s> PFXBuilder<'s> {
    /// Nothing yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        PFXBuilder { scratch: Scratch::Fixed(scratch), len: 0, error: None }
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the contents need: an
    /// empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        PFXBuilder { scratch: Scratch::Growing(scratch), len: 0, error: None }
    }

    fn content(
        mut self,
        room: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, PKCS12Error>,
    ) -> Self {
        if self.error.is_none() {
            self.scratch.reserve(self.len, room);
            match write(self.scratch.get_mut(self.len..).unwrap_or_default()) {
                Ok(written) => self.len += written,
                Err(e) => self.error = Some(e),
            }
        }
        self
    }

    /// With `safe_contents_der`, what [`SafeContentsBuilder::finish`] gave, as it is:
    /// "CI_i holding content type Data" (Section 5.1 step 2A).
    pub fn with_safe_contents(self, safe_contents_der: &[u8]) -> Self {
        let info = DataInfo { content_type: ID_DATA, content: OctetString::new(safe_contents_der) };
        let room = Encode::encoded_len(&info).unwrap_or(0);
        self.content(room, |out| Ok(encode_to_slice(&info, out)?.len()))
    }

    /// With every `SafeContents` of `pfx`, a file in password integrity mode, in its
    /// order and as it is there: one that is encrypted stays so, under the password it
    /// had, and none is opened. The lengths about each are written again in the definite
    /// form; a `SafeContents` that is not encrypted is copied as it is.
    /// What vouched for `pfx` is not carried over: the file built has the MAC its build
    /// gives it, so [`PFX::verify_mac`] comes before this for a file that is not trusted.
    ///
    /// The build reports [`PKCS12Error::NotPasswordIntegrity`] for a file in the other
    /// mode.
    pub fn with_pfx(mut self, pfx: &PFX<'_>) -> Self {
        fn entries<'a>(safes: &'a [u8]) -> Result<SliceReader<'a>, PKCS12Error> {
            let mut reader = SliceReader::new(safes, &READ);
            let all: Any<'a> = reader.read()?;
            reader.finish()?;
            Ok(all.contents_reader(&READ))
        }
        // In a `ContentInfo` of type encrypted-data, the content under its `[0]`.
        let implicit = |path: &[Identifier]| {
            path.get(..2)
                == Some(&[SEQUENCE, Identifier { tag: Tag::context(0), constructed: true }])
                && path.get(2..).is_some_and(encrypted_content)
        };
        let mut reader =
            match pfx.safes().ok_or(PKCS12Error::NotPasswordIntegrity).and_then(entries) {
                Ok(reader) => reader,
                Err(e) => {
                    self.error.get_or_insert(e);
                    return self;
                }
            };
        while self.error.is_none() && !reader.is_empty() {
            self = match reader.read::<Any<'_>>() {
                Ok(info) => self.content(definite_len(info.raw().len()), |out| {
                    // Only encrypted-data has its content under an IMPLICIT tag.
                    let of_type: ContentInfo<'_> = info.decode_as(&READ)?;
                    let strings: ImplicitStrings<'_> = if of_type.content_type == ID_ENCRYPTED_DATA
                    {
                        &implicit
                    } else {
                        NO_IMPLICIT_STRINGS
                    };
                    Ok(reencode(info.raw(), out, &READ, strings, NO_VALUES_AS_READ)?)
                }),
                Err(e) => {
                    self.error = Some(e.into());
                    self
                }
            };
        }
        self
    }

    /// With `safe_contents_der` encrypted with `encryptor`: "CI_i of type EncryptedData"
    /// (Section 5.1 step 2B).
    pub fn with_encrypted_safe_contents<'e>(
        self,
        safe_contents_der: &[u8],
        encryptor: impl PasswordEncryptor<'e>,
    ) -> Self {
        let len = safe_contents_der.len();
        let room = EncryptedData::encrypted_len(&ID_DATA, len, &encryptor, true).unwrap_or(0);
        self.content(room, |out| {
            let out = out.get_mut(..room).ok_or_else(|| too_small(room))?;
            EncryptedData::encrypt_content_info_out(&ID_DATA, safe_contents_der, encryptor, out)
                .map_err(from_cms)
        })
    }

    /// Writes the DER `PFX` into the front of `out`, zeroized first and left so on every
    /// error, with the MAC `mac` computes over its `AuthenticatedSafe`, and returns its
    /// length: the contents, the MAC's parameters and salt, and about a hundred and fifty
    /// octets more.
    ///
    /// # Errors
    /// The first step's that failed, [`PKCS12Error::ASN1`] if `out` is too small, and the
    /// calculator's errors as [`PKCS12Error::PKIX`].
    pub fn finish_out<'m>(
        self,
        mac: impl PFX_MACCalculator<'m>,
        out: &mut [u8],
    ) -> Result<usize, PKCS12Error> {
        self.write(Some(mac), out)
    }

    /// As [`finish_out`](Self::finish_out) with no MAC: nothing then vouches for the file's
    /// contents, and [`PFX::verify_mac`](crate::pkcs12::PFX::verify_mac) refuses it.
    ///
    /// # Errors
    /// Those of [`finish_out`](Self::finish_out), less the calculator's.
    pub fn finish_unprotected_out(self, out: &mut [u8]) -> Result<usize, PKCS12Error> {
        self.write(None::<NoMac>, out)
    }

    /// As [`finish_out`](Self::finish_out), allocating the result: the file is the `Vec`
    /// returned, and the builder's scratch held only what it was put together from.
    ///
    /// # Errors
    /// Those of [`finish_out`](Self::finish_out), less the small buffer.
    #[cfg(feature = "alloc")]
    pub fn finish<'m>(
        self,
        mac: impl PFX_MACCalculator<'m>,
    ) -> Result<alloc::vec::Vec<u8>, PKCS12Error> {
        let room = Encode::encoded_len(&mac.digest_algorithm())?
            .saturating_add(mac.mac_salt().len())
            .saturating_add(MAX_MAC_LEN);
        let mut out = alloc::vec![0u8; self.len.saturating_add(room).saturating_add(128)];
        let len = self.finish_out(mac, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// As [`finish_unprotected_out`](Self::finish_unprotected_out), allocating the result.
    ///
    /// # Errors
    /// Those of [`finish_unprotected_out`](Self::finish_unprotected_out), less the small
    /// buffer.
    #[cfg(feature = "alloc")]
    pub fn finish_unprotected(self) -> Result<alloc::vec::Vec<u8>, PKCS12Error> {
        let mut out = alloc::vec![0u8; self.len.saturating_add(128)];
        let len = self.finish_unprotected_out(&mut out)?;
        out.truncate(len);
        Ok(out)
    }

    fn write<'m>(
        self,
        mac: Option<impl PFX_MACCalculator<'m>>,
        out: &mut [u8],
    ) -> Result<usize, PKCS12Error> {
        out.fill(0);
        let result = match self.error {
            Some(e) => Err(e),
            None => write_pfx(self.scratch.get(..self.len).unwrap_or_default(), mac, out),
        };
        if result.is_err() {
            out.fill(0);
        }
        result
    }
}

/// The calculator of a file with no MAC, which is never called.
enum NoMac {}

impl PFX_MACCalculator<'static> for NoMac {
    fn digest_algorithm(&self) -> AlgorithmIdentifier<'static> {
        match *self {}
    }

    fn mac_salt(&self) -> &'static [u8] {
        match *self {}
    }

    fn iterations(&self) -> u32 {
        match *self {}
    }

    fn mac_out(self, _: &[u8], _: &mut [u8; MAX_MAC_LEN]) -> Result<usize, PKIXError> {
        match self {}
    }
}

/// Section 5.1 steps 3 to 5: `infos`, the `ContentInfo`s, as an `AuthenticatedSafe` in a
/// `ContentInfo` of type data, and the MAC over "the contents of the Data".
fn write_pfx<'m>(
    infos: &[u8],
    mac: Option<impl PFX_MACCalculator<'m>>,
    out: &mut [u8],
) -> Result<usize, PKCS12Error> {
    let auth_safe_len = with_header(Tag::SEQUENCE, true, infos.len());
    let octets_len = with_header(Tag::OCTET_STRING, false, auth_safe_len);
    let info_content = Encode::encoded_len(&ID_DATA)?.saturating_add(with_header(
        Tag::context(0),
        true,
        octets_len,
    ));
    let needed = PFX_GAP.saturating_add(with_header(Tag::SEQUENCE, true, info_content));
    let body = out.get_mut(PFX_GAP..).ok_or_else(|| too_small(needed))?;
    let (auth_safe_start, auth_safe_end) = {
        let mut writer = Writer::new(&mut *body);
        writer.write(&3u8)?;
        writer.write_header(SEQUENCE, info_content as u64)?;
        writer.write(&ID_DATA)?;
        writer.write_header(EXPLICIT_0, octets_len as u64)?;
        writer.write_header(
            Identifier { tag: Tag::OCTET_STRING, constructed: false },
            auth_safe_len as u64,
        )?;
        let start = writer.position();
        writer.write_header(SEQUENCE, infos.len() as u64)?;
        writer.write_bytes(infos)?;
        (start, writer.position())
    };
    let mut body_len = auth_safe_end;
    if let Some(mac) = mac {
        let digest_algorithm = mac.digest_algorithm();
        let (mac_salt, iterations) = (mac.mac_salt(), mac.iterations());
        let mut value = Secret::<[u8; MAX_MAC_LEN]>::new();
        let auth_safe = body.get(auth_safe_start..auth_safe_end).unwrap_or_default();
        let value_len = mac.mac_out(auth_safe, &mut value)?;
        if value_len == 0 || value_len > MAX_MAC_LEN {
            return Err(PKCS12Error::InvalidForCreation("a MAC of this length"));
        }
        let mac_data = MacData {
            mac: DigestInfo {
                digest_algorithm,
                digest: OctetString::new(value.get(..value_len).unwrap_or_default()),
            },
            mac_salt: OctetString::new(mac_salt),
            iterations,
        };
        let mut writer = Writer::new(body.get_mut(auth_safe_end..).unwrap_or_default());
        writer.write(&mac_data)?;
        body_len = body_len.saturating_add(writer.position());
    }
    let mut header = [0u8; PFX_GAP];
    let header_len = {
        let mut writer = Writer::new(&mut header);
        writer.write_header(SEQUENCE, body_len as u64)?;
        writer.position()
    };
    let body_end = PFX_GAP.saturating_add(body_len);
    let total = header_len.saturating_add(body_len);
    out.copy_within(PFX_GAP..body_end, header_len);
    out.get_mut(total..body_end).unwrap_or_default().fill(0);
    out.get_mut(..header_len)
        .unwrap_or_default()
        .copy_from_slice(header.get(..header_len).unwrap_or_default());
    Ok(total)
}
