//! Where a signer's credentials come from when they are found at run time: a [`CredentialStore`] of [`Credential`]s, each a private key, as a
//! [`PrivateKeyHandle`], and the certificate chain that goes with it.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::traits::RNG;

use crate::PKIXError;
use crate::asn1::{Any, Config, Error, ErrorKind, SliceReader};
use crate::operator::named_signature::NamedSignature;
use crate::operator::{ContentSigner, MAX_DIGEST_LEN};
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;

/// A private key as a store hands it out: what it can do, and nothing of what it is. The
/// key may be in memory (`AnyPrivateKey`) or in a token or
/// an HSM, so the trait has no way to the key's octets; a key that can be written out says
/// so by its own type's
/// [`ExportablePrivateKey`](crate::pkcs::algorithms::ExportablePrivateKey).
///
/// The trait can be used as `dyn PrivateKeyHandle`, which is how a [`Credential`] holds its
/// key, so it signs a message that is whole, and that is all that is reached through a
/// `Credential`. A key that also signs a message in pieces is a
/// [`StreamingPrivateKeyHandle`], and one that decrypts implements the recipient key trait
/// of what it does (`KeyTransportPrivateKey`, `KeyAgreePrivateKey`, `KEMPrivateKey`); those
/// are reached through the key's own type, as a store hands it out.
///
/// A handle is `Sync`: several threads may sign with one key at once, and a TLS connection,
/// which holds its [`Credential`], may move from thread to thread. Where the device does not
/// allow that, as a PKCS #11 session does not, the handle has a lock or a pool of sessions.
pub trait PrivateKeyHandle: Sync {
    /// The key's algorithm, as its certificate's `SubjectPublicKeyInfo` carries it:
    /// `id-ecPublicKey` with the `namedCurve`, `rsaEncryption`, `id-Ed25519` and so on.
    fn algorithm(&self) -> AlgorithmIdentifier<'static>;

    /// The most octets [`sign_out`](Self::sign_out) writes under any algorithm the key signs
    /// with: a `signature` of this length is never too short.
    fn max_signature_len(&self) -> usize;

    /// Signs `message` under `algorithm`, a signature algorithm identifier as the signer
    /// would write it, parameters included, drawing from `rng` what the algorithm needs.
    /// It writes the signature value, as a certificate or a CMS `SignerInfo` carries it, to
    /// the front of `signature`, and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if the key does not sign under `algorithm`;
    /// [`PKIXError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if
    /// `signature` is shorter than the algorithm's longest value, which may be found only
    /// once the key has signed; and what the key meets in signing, a
    /// [`PKIXError::Signature`] from a key in memory.
    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError>;

    /// The signature algorithm this key signs under when the caller names none: as
    /// provided, [`default_signature_algorithm`] for [`algorithm`](Self::algorithm). A key
    /// that signs under something else, or only under one algorithm, gives its own.
    ///
    /// # Errors
    /// [`PKIXError::UnsupportedKeyAlgorithm`] if there is none for the key.
    fn signature_algorithm(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        default_signature_algorithm(&self.algorithm())
    }
}

// A `Credential` holds its key as `dyn PrivateKeyHandle`.
const _: fn(&dyn PrivateKeyHandle) = |_| ();

/// The signature algorithm a key of `key_algorithm`, its `SubjectPublicKeyInfo`'s identifier,
/// signs under when nothing else chooses one, by the crate's features:
/// - an EC key on a named curve: ECDSA with the SHA-2 hash of the curve's size, SHA-256 for
///   P-256, secp256k1 and brainpoolP256r1, SHA-384 for P-384 and brainpoolP384r1, SHA-512
///   for P-521 and brainpoolP512r1;
/// - an EC key on the SM2 curve: SM2 with SM3;
/// - Ed25519, Ed448, ML-DSA-44, -65 and -87 and the twelve SLH-DSA parameter sets, with no
///   parameters: the key's own identifier;
/// - `rsaEncryption`, and `id-RSASSA-PSS` with no parameters: RSASSA-PSS with SHA-256, MGF1
///   over SHA-256 and a salt of 32 octets;
/// - `id-RSASSA-PSS` with parameters: RSASSA-PSS with the hash they name, if that is
///   SHA-224, SHA-256, SHA-384 or SHA-512, MGF1 is over it too, and the salt they ask for
///   is no longer than the hash; the signature's salt is of the hash's length (RFC 4055
///   Section 3.3).
///
/// # Errors
/// [`PKIXError::UnsupportedKeyAlgorithm`] for any other key.
pub fn default_signature_algorithm(
    key_algorithm: &AlgorithmIdentifier<'_>,
) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
    #[cfg(feature = "ecdsa")]
    if let Some(algorithm) = defaults::ecdsa(key_algorithm) {
        return Ok(algorithm);
    }
    #[cfg(feature = "eddsa")]
    if let Some(algorithm) = defaults::eddsa(key_algorithm) {
        return Ok(algorithm);
    }
    #[cfg(feature = "mldsa")]
    if let Some(algorithm) = defaults::mldsa(key_algorithm) {
        return Ok(algorithm);
    }
    #[cfg(feature = "rsa")]
    if let Some(algorithm) = defaults::rsa(key_algorithm) {
        return Ok(algorithm);
    }
    #[cfg(feature = "slhdsa")]
    if let Some(algorithm) = defaults::slhdsa(key_algorithm) {
        return Ok(algorithm);
    }
    let _ = key_algorithm;
    Err(PKIXError::UnsupportedKeyAlgorithm)
}

#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
mod defaults {
    #[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "slhdsa"))]
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::x509::AlgorithmIdentifier;
    #[cfg(any(feature = "ecdsa", feature = "rsa"))]
    use crate::x509::oid;

    #[cfg(feature = "ecdsa")]
    pub(super) fn ecdsa(key: &AlgorithmIdentifier<'_>) -> Option<AlgorithmIdentifier<'static>> {
        use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
        use bouncycastle_ec::ecdsa::ECDSA;
        use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};

        use crate::x509::AlgorithmParameters;
        use crate::x509::algorithms::NamedCurve;

        fn id<A: PKIXSignatureAlgorithm<N>, const N: usize>() -> AlgorithmIdentifier<'static> {
            A::algorithm_identifier()
        }
        let Some(AlgorithmParameters::OID(curve)) = &key.parameters else {
            return None;
        };
        if key.algorithm != oid::ID_EC_PUBLIC_KEY {
            return None;
        }
        Some(if *curve == P256::OID {
            id::<ECDSA<P256, SHA256>, 64>()
        } else if *curve == Secp256K1::OID {
            id::<ECDSA<Secp256K1, SHA256>, 64>()
        } else if *curve == Bp256r1::OID {
            id::<ECDSA<Bp256r1, SHA256>, 64>()
        } else if *curve == P384::OID {
            id::<ECDSA<P384, SHA384>, 96>()
        } else if *curve == Bp384r1::OID {
            id::<ECDSA<Bp384r1, SHA384>, 96>()
        } else if *curve == P521::OID {
            id::<ECDSA<P521, SHA512>, 132>()
        } else if *curve == Bp512r1::OID {
            id::<ECDSA<Bp512r1, SHA512>, 128>()
        } else {
            #[cfg(feature = "sm2")]
            if *curve == oid::SM2P256V1 {
                use bouncycastle_ec::sm2::{SIG_LEN, SM2};
                return Some(id::<SM2, SIG_LEN>());
            }
            return None;
        })
    }

    /// `A`'s identifier if `key` is that identifier whole, for an algorithm whose key and
    /// signature are identified alike, with no parameters.
    #[cfg(any(feature = "eddsa", feature = "mldsa", feature = "slhdsa"))]
    fn own<A: PKIXSignatureAlgorithm<N>, const N: usize>(
        key: &AlgorithmIdentifier<'_>,
    ) -> Option<AlgorithmIdentifier<'static>> {
        let algorithm = A::algorithm_identifier();
        (*key == algorithm).then_some(algorithm)
    }

    // RFC 8410 Section 3: "For all of the OIDs, the parameters MUST be absent."
    #[cfg(feature = "eddsa")]
    pub(super) fn eddsa(key: &AlgorithmIdentifier<'_>) -> Option<AlgorithmIdentifier<'static>> {
        use bouncycastle_ec::ed448::Ed448;
        use bouncycastle_ec::ed25519::Ed25519;

        own::<Ed25519, 64>(key).or_else(|| own::<Ed448, 114>(key))
    }

    // RFC 9881 Section 2: "The contents of the parameters component for each algorithm MUST
    // be absent."
    #[cfg(feature = "mldsa")]
    pub(super) fn mldsa(key: &AlgorithmIdentifier<'_>) -> Option<AlgorithmIdentifier<'static>> {
        use bouncycastle_pqc::mldsa::{
            MLDSA44, MLDSA44_SIG_LEN, MLDSA65, MLDSA65_SIG_LEN, MLDSA87, MLDSA87_SIG_LEN,
        };

        own::<MLDSA44, MLDSA44_SIG_LEN>(key)
            .or_else(|| own::<MLDSA65, MLDSA65_SIG_LEN>(key))
            .or_else(|| own::<MLDSA87, MLDSA87_SIG_LEN>(key))
    }

    // RFC 9909 Section 5: "The parameters field of the AlgorithmIdentifier for the SLH-DSA
    // public key MUST be absent."
    #[cfg(feature = "slhdsa")]
    pub(super) fn slhdsa(key: &AlgorithmIdentifier<'_>) -> Option<AlgorithmIdentifier<'static>> {
        use bouncycastle_pqc::slhdsa::{
            SLHDSA_SHA2_128f, SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128s, SLHDSA_SHA2_128s_SIG_LEN,
            SLHDSA_SHA2_192f, SLHDSA_SHA2_192f_SIG_LEN, SLHDSA_SHA2_192s, SLHDSA_SHA2_192s_SIG_LEN,
            SLHDSA_SHA2_256f, SLHDSA_SHA2_256f_SIG_LEN, SLHDSA_SHA2_256s, SLHDSA_SHA2_256s_SIG_LEN,
            SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128f_SIG_LEN, SLHDSA_SHAKE_128s,
            SLHDSA_SHAKE_128s_SIG_LEN, SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192f_SIG_LEN,
            SLHDSA_SHAKE_192s, SLHDSA_SHAKE_192s_SIG_LEN, SLHDSA_SHAKE_256f,
            SLHDSA_SHAKE_256f_SIG_LEN, SLHDSA_SHAKE_256s, SLHDSA_SHAKE_256s_SIG_LEN,
        };

        own::<SLHDSA_SHA2_128s, SLHDSA_SHA2_128s_SIG_LEN>(key)
            .or_else(|| own::<SLHDSA_SHA2_128f, SLHDSA_SHA2_128f_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHA2_192s, SLHDSA_SHA2_192s_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHA2_192f, SLHDSA_SHA2_192f_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHA2_256s, SLHDSA_SHA2_256s_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHA2_256f, SLHDSA_SHA2_256f_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHAKE_128s, SLHDSA_SHAKE_128s_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128f_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHAKE_192s, SLHDSA_SHAKE_192s_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192f_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHAKE_256s, SLHDSA_SHAKE_256s_SIG_LEN>(key))
            .or_else(|| own::<SLHDSA_SHAKE_256f, SLHDSA_SHAKE_256f_SIG_LEN>(key))
    }

    #[cfg(feature = "rsa")]
    pub(super) fn rsa(key: &AlgorithmIdentifier<'_>) -> Option<AlgorithmIdentifier<'static>> {
        use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
        use bouncycastle_modexp::rsa::Conventional;

        use crate::operator::algorithms::{pss_identifier, pss_key_allows};

        // RFC 4055 Section 3.3: a key under `rsaEncryption`, or under `id-RSASSA-PSS` with
        // no parameters, limits nothing ("no parameter validation is needed"), and
        // `pss_key_allows` takes the second. With parameters, "all parameters in the
        // signature structure algorithm identifier MUST match the parameters in the key
        // structure algorithm identifier except the saltLength field", which "MUST be
        // greater or equal to that in the key parameters field".
        if key.algorithm == oid::RSA_ENCRYPTION || pss_key_allows::<SHA256, Conventional>(key) {
            Some(pss_identifier::<SHA256, Conventional>())
        } else if pss_key_allows::<SHA384, Conventional>(key) {
            Some(pss_identifier::<SHA384, Conventional>())
        } else if pss_key_allows::<SHA512, Conventional>(key) {
            Some(pss_identifier::<SHA512, Conventional>())
        } else if pss_key_allows::<SHA224, Conventional>(key) {
            Some(pss_identifier::<SHA224, Conventional>())
        } else {
            None
        }
    }
}

/// A [`ContentSigner`] over a [`PrivateKeyHandle`], for a key reached through a
/// [`Credential`]: what is signed is gathered in the caller's scratch, and the key signs it
/// whole at the end. The scratch must hold everything the structure signs, a
/// `TBSCertificate` or a CMS signer's attributes.
///
/// The CMS digest is the one the crate pairs with the signature algorithm: ECDSA's and
/// RSA's own hash, RSASSA-PSS's from its parameters, SHA-512 for Ed25519 and ML-DSA,
/// SHAKE256 for Ed448, and for SLH-DSA the parameter set's of RFC 9814 Section 4.
///
/// ```
/// # #[cfg(all(feature = "ecdsa", feature = "std"))] {
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_pkix::operator::{AnyPrivateKey, ContentSigner, HandleSigner, PrivateKeyHandle};
/// use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
/// let mut info = [0u8; 256];
/// let key = AnyPrivateKey::from_private_key_info(&sk.to_private_key_info(&mut info).unwrap());
/// let key: &dyn PrivateKeyHandle = &key.unwrap();
///
/// let mut scratch = [0u8; 64];
/// let algorithm = key.signature_algorithm().unwrap();
/// let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
/// signer.do_update(b"to be signed");
/// let mut value = [0u8; 80];
/// let len = signer.do_final_out(&mut value).unwrap();
/// assert_eq!(value[0], 0x30); // a DER Ecdsa-Sig-Value
/// # let _ = len;
/// # }
/// ```
pub struct HandleSigner<'k> {
    key: &'k dyn PrivateKeyHandle,
    named: NamedSignature,
    rng: &'k mut dyn RNG,
    message: Scratch<'k>,
    /// What has been given, which is more than `message` holds once it has overflowed.
    len: usize,
}

impl<'k> HandleSigner<'k> {
    /// A signer over `key` under `algorithm`, a signature algorithm identifier as the
    /// signer will write it ([`PrivateKeyHandle::signature_algorithm`] is the key's own
    /// choice), drawing from `rng` what the algorithm needs and gathering what it signs at
    /// the front of `scratch`. The key is not asked whether it signs under `algorithm`
    /// until the final call, which is also what reports a scratch too short for what was
    /// signed: [`ErrorKind::InsufficientSize`] whose `required` is the length of what was
    /// given to sign, the scratch's and not its `out`'s.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `algorithm` is not one of these, each under the
    /// feature that has it: ECDSA, RSASSA-PKCS1-v1_5 and RSASSA-PSS with SHA-224, SHA-256,
    /// SHA-384 or SHA-512, Ed25519, Ed448, ML-DSA-44, -65 and -87, and the twelve SLH-DSA
    /// parameter sets. RSASSA-PSS is with
    /// MGF1 over the message hash and a salt of the hash's length: not with another MGF1
    /// hash or salt length, and not in its SHAKE forms.
    pub fn new(
        key: &'k dyn PrivateKeyHandle,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        scratch: &'k mut [u8],
    ) -> Result<Self, PKIXError> {
        Self::over(key, algorithm, rng, Scratch::Fixed(scratch))
    }

    /// As [`new`](Self::new), gathering what it signs at the front of a `Vec` that is
    /// lengthened as it needs.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        key: &'k dyn PrivateKeyHandle,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        scratch: &'k mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        Self::over(key, algorithm, rng, Scratch::Growing(scratch))
    }

    fn over(
        key: &'k dyn PrivateKeyHandle,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        message: Scratch<'k>,
    ) -> Result<Self, PKIXError> {
        let named = NamedSignature::of(algorithm).ok_or(PKIXError::AlgorithmMismatch)?;
        Ok(HandleSigner { key, named, rng, message, len: 0 })
    }
}

impl ContentSigner for HandleSigner<'_> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.named.algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        self.key.max_signature_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.message.reserve(self.len, data.len());
        let end = self.len.saturating_add(data.len());
        if let Some(to) = self.message.get_mut(self.len..end) {
            to.copy_from_slice(data);
        }
        self.len = end;
    }

    /// [`ErrorKind::InsufficientSize`] with what was needed if the scratch did not hold
    /// what was signed, [`SignatureError::LengthError`] in a [`PKIXError::Signature`] if the
    /// key reports a signature longer than `out` or than its
    /// [`max_signature_len`](PrivateKeyHandle::max_signature_len), and otherwise as
    /// [`PrivateKeyHandle::sign_out`]. `out` is zero after any of them, and past the
    /// signature otherwise.
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.fill(0);
        let required = self.len;
        let message = self
            .message
            .get(..required)
            .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        sign_whole(self.key, &self.named, self.rng, message, out)
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        self.named.digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(self.named.content_digest_out(content, out))
    }
}

/// Has `key` sign `message`, the whole of what is signed, under `named`: the final call of
/// a signer that gathers what it signs. `out` is zero after any error.
pub(in crate::operator) fn sign_whole(
    key: &dyn PrivateKeyHandle,
    named: &NamedSignature,
    rng: &mut dyn RNG,
    message: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError> {
    let signed = key.sign_out(message, &named.algorithm_identifier(), rng, out);
    // The length is the key's word, and a caller slices `out` by it.
    let within = |len: &usize| *len <= out.len() && *len <= key.max_signature_len();
    let result = match signed {
        Ok(len) if within(&len) => return Ok(len),
        Ok(_) => Err(PKIXError::Signature(SignatureError::LengthError(
            "the key reported a signature longer than its buffer or its longest",
        ))),
        Err(e) => Err(e),
    };
    // What a key that failed, or misreported, wrote is not a signature.
    out.fill(0);
    result
}

/// A [`PrivateKeyHandle`] that also signs what it is given in pieces, as a
/// [`ContentSigner`]: for content too long to hold, a CMS message's say.
pub trait StreamingPrivateKeyHandle: PrivateKeyHandle {
    /// The signer [`signer`](Self::signer) makes.
    type Signer<'k>: ContentSigner
    where
        Self: 'k;

    /// The key's signer under `algorithm`, a signature algorithm identifier as the signer
    /// will write it, drawing from `rng` what the algorithm needs.
    ///
    /// `scratch` is where a key whose signature is over the whole of what is signed and
    /// not a digest of it (Ed25519, Ed448, SLH-DSA) gathers that; a signer reports from its final
    /// call what it needed if that was more. A key that digests as it goes does not use
    /// it, and it may be empty for one.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if the key does not sign under `algorithm`, and what
    /// the key meets in making a signer, a [`PKIXError::Signature`] from a key in memory.
    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        scratch: &'k mut [u8],
    ) -> Result<Self::Signer<'k>, PKIXError>;
}

/// One entry of a [`CredentialStore`]: a private key and its certificate chain, the key's
/// own certificate first, then its issuer, and so on, as far as the store has them. The
/// chain is the store's account of it: nothing in it has been validated, which is
/// `certpath`'s to do.
pub struct Credential<'s> {
    key: &'s dyn PrivateKeyHandle,
    certificates: &'s [u8],
}

impl<'s> Credential<'s> {
    /// A credential of `key` and `certificates`, the DER of each certificate one after
    /// another, the key's own first; empty if the store has none for the key.
    pub const fn new(key: &'s dyn PrivateKeyHandle, certificates: &'s [u8]) -> Self {
        Credential { key, certificates }
    }

    /// The private key.
    pub const fn key(&self) -> &'s dyn PrivateKeyHandle {
        self.key
    }

    /// The chain as encoded, one certificate after another.
    pub const fn certificates_der(&self) -> &'s [u8] {
        self.certificates
    }

    /// The encoding of each certificate of the chain, the key's own first. It ends at
    /// anything that is not an encoded value.
    pub fn iter_der(&self) -> impl Iterator<Item = &'s [u8]> + 's {
        let mut rest = self.certificates;
        core::iter::from_fn(move || {
            let value = SliceReader::new(rest, &Config::BER).read::<Any<'_>>().ok()?;
            let (der, after) = rest.split_at_checked(value.raw().len())?;
            rest = after;
            (!der.is_empty()).then_some(der)
        })
    }
}

impl Clone for Credential<'_> {
    fn clone(&self) -> Self {
        *self
    }
}

impl Copy for Credential<'_> {}

/// Nothing of the key: the length of the chain.
impl core::fmt::Debug for Credential<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credential").field("certificates", &self.iter_der().count()).finish()
    }
}

/// A set of private keys with their certificate chains, each under an alias: a PKCS #12
/// file read into memory (`PFXCredentialStore`), or the keys of a token or an HSM. An
/// entry is a key; certificates that are trusted and not owned are not credentials, and
/// are `TrustAnchor`s.
///
/// The trait can be used as `dyn CredentialStore`, so that which kind of store a program
/// has is decided when it runs.
pub trait CredentialStore {
    /// Gives `visit` the alias of each entry, each once, in the store's order. `visit` does
    /// not call the store.
    ///
    /// # Errors
    /// What a store may meet in listing its entries, a device that has gone, say; `visit`
    /// may have been given some of them by then.
    fn for_each_alias(&self, visit: &mut dyn FnMut(&str)) -> Result<(), PKIXError>;

    /// The entry under `alias`, if there is one. What is returned borrows from the store,
    /// so a store over a device holds its keys' handles and chains once it has found them,
    /// where they do not move: found when it is made, or kept behind a cell per entry.
    ///
    /// # Errors
    /// What a store may meet in reaching an entry.
    fn credential(&self, alias: &str) -> Result<Option<Credential<'_>>, PKIXError>;
}
