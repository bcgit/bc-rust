//! Where a signer's credentials come from when they are found at run time: a [`CredentialStore`] of [`Credential`]s, each a private key, as a
//! [`PrivateKeyHandle`], and the certificate chain that goes with it.

use bouncycastle_core::traits::RNG;

use crate::PKIXError;
use crate::asn1::{Any, Config, SliceReader};
use crate::operator::ContentSigner;
use crate::x509::AlgorithmIdentifier;

/// A private key as a store hands it out: what it can do, and nothing of what it is. The
/// key may be in memory ([`AnyPrivateKey`](crate::operator::AnyPrivateKey)) or in a token or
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
pub trait PrivateKeyHandle {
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
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        message: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, PKIXError>;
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
    /// not a digest of it (Ed25519, Ed448) gathers that; a signer reports from its final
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
/// [`certpath`](crate::certpath)'s to do.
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
/// are [`TrustAnchor`](crate::certpath::TrustAnchor)s.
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
