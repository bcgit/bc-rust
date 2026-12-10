//! `PrivateKeyInfo`, PKCS #8 as RFC 5958 Section 2 gives it.

use core::fmt;

use crate::PkixError;
use crate::asn1::{Asn1, BitString, Config, OctetString, SetOf, SliceReader, encode_to_slice};
use crate::cms::Attribute;
use crate::x509::AlgorithmIdentifier;

/// `OneAsymmetricKey ::= SEQUENCE { version Version, privateKeyAlgorithm
/// PrivateKeyAlgorithmIdentifier, privateKey PrivateKey, attributes [0] Attributes OPTIONAL,
/// ..., [[2: publicKey [1] PublicKey OPTIONAL ]], ... }`, with `PrivateKeyInfo ::=
/// OneAsymmetricKey` (RFC 5958 Section 2; the module's tags are IMPLICIT).
///
/// A value borrows the DER it was read from, private key included: the key is as exposed as
/// that buffer is, and clearing it is the caller's. `Debug` prints the algorithm and the
/// lengths, never the key, and there is no `PartialEq`, which would compare the key in
/// variable time.
///
/// Decoding and encoding hold the version to the fields: "If publicKey is present, then
/// version is set to v2 else version is set to v1". A `v2` value without a public key is
/// accepted, the text for it being "should".
#[derive(Asn1, Clone)]
#[asn1(validate = version_covers_fields)]
pub struct PrivateKeyInfo<'a> {
    /// `Version ::= INTEGER { v1(0), v2(1) }`.
    pub version: u8,
    /// The key's algorithm, with whatever parameters the algorithm gives a key pair.
    pub private_key_algorithm: AlgorithmIdentifier<'a>,
    /// The private key, in the encoding the algorithm defines.
    pub private_key: OctetString<'a>,
    /// `[0] Attributes`: information about the key. RFC 5958's module takes `Attribute` from
    /// the CMS module, so these are CMS attributes.
    #[asn1(implicit = 0)]
    pub attributes: Option<SetOf<'a, Attribute<'a>>>,
    /// `[1] PublicKey`: the public key, in the encoding the algorithm defines; `v2` only.
    #[asn1(implicit = 1)]
    pub public_key: Option<BitString<'a>>,
}

fn version_covers_fields(key: &PrivateKeyInfo<'_>) -> bool {
    key.version <= 1 && (key.public_key.is_none() || key.version == 1)
}

impl<'a> PrivateKeyInfo<'a> {
    /// A `v1` value: the algorithm and `private_key`, the key in the algorithm's encoding,
    /// with no attributes and no public key.
    pub const fn new(
        private_key_algorithm: AlgorithmIdentifier<'a>,
        private_key: &'a [u8],
    ) -> Self {
        PrivateKeyInfo {
            version: 0,
            private_key_algorithm,
            private_key: OctetString::new(private_key),
            attributes: None,
            public_key: None,
        }
    }

    /// With attributes, which a caller holding a slice of them makes with
    /// [`SetOf::from_slice`] after [`sort_der_set_of`](crate::asn1::sort_der_set_of).
    pub fn with_attributes(mut self, attributes: SetOf<'a, Attribute<'a>>) -> Self {
        self.attributes = Some(attributes);
        self
    }

    /// With the public key, which makes the value `v2`.
    pub fn with_public_key(mut self, public_key: BitString<'a>) -> Self {
        self.public_key = Some(public_key);
        self.version = 1;
        self
    }

    /// Decodes a DER `PrivateKeyInfo`, the whole of `der`.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] for anything the strict DER rules refuse, a version that does not
    /// cover the fields present, and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, PkixError> {
        Self::from_der_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration: RFC 5958
    /// Section 2 has generators use DER and says "receivers MUST support BER".
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` allows.
    pub fn from_der_with(der: &'a [u8], config: &Config) -> Result<Self, PkixError> {
        let mut reader = SliceReader::new(der, config);
        let key = reader.read::<Self>()?;
        reader.finish()?;
        Ok(key)
    }

    /// The length of the DER encoding.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PkixError> {
        use crate::asn1::Encode;
        Ok(Encode::encoded_len(self)?)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first and left so on an
    /// error, and returns its length.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `out` is shorter than [`encoded_len`](Self::encoded_len) or a
    /// value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PkixError> {
        out.fill(0);
        match encode_to_slice(self, out).map(<[u8]>::len) {
            Ok(len) => Ok(len),
            Err(e) => {
                out.fill(0);
                Err(e.into())
            }
        }
    }
}

impl fmt::Debug for PrivateKeyInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKeyInfo")
            .field("version", &self.version)
            .field("private_key_algorithm", &self.private_key_algorithm)
            .field("private_key_len", &self.private_key.as_bytes().len())
            .field("has_attributes", &self.attributes.is_some())
            .field("has_public_key", &self.public_key.is_some())
            .finish()
    }
}
