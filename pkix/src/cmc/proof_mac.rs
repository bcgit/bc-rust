//! The MAC that an identity proof and a POP link witness are, RFC 10002 Sections 6.2 and 6.3.1.

use core::num::NonZeroU32;

use bouncycastle_core::errors::MACError;
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::traits::HashAlgParams;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_utils::ct::ct_eq_zero_bytes;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::OID;
use crate::cmc::error::CMCError;
use crate::cmc::proofs::secrets_match;
use crate::cmc::shared_secret::SharedSecret;
use crate::cms::CMSError;
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_HMAC_WITH_SHA1, MAX_MAC_LEN, NamedHash, hmac_sha1_out,
    pbkdf2_sha1_key_allow_weak_out, sha1_key_out,
};
use crate::operator::oid::ID_SHA1;
use crate::x509::AlgorithmIdentifier;

/// The hash of a proof: of the one that makes the MAC key from the shared secret and of the HMAC,
/// which here are the same one where a proof is made and may be two where one is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum ProofHash {
    /// SHA-224.
    SHA224,
    /// SHA-256, which RFC 10004 Section 5.1 requires everyone to support.
    SHA256,
    /// SHA-384.
    SHA384,
    /// SHA-512.
    SHA512,
    /// SHA3-512.
    SHA3_512,
}

impl ProofHash {
    pub(in crate::cmc) const ALL: &'static [ProofHash] = &[
        ProofHash::SHA224,
        ProofHash::SHA256,
        ProofHash::SHA384,
        ProofHash::SHA512,
        ProofHash::SHA3_512,
    ];

    pub(in crate::cmc) const fn named(self) -> NamedHash {
        match self {
            ProofHash::SHA224 => NamedHash::SHA224,
            ProofHash::SHA256 => NamedHash::SHA256,
            ProofHash::SHA384 => NamedHash::SHA384,
            ProofHash::SHA512 => NamedHash::SHA512,
            ProofHash::SHA3_512 => NamedHash::SHA3_512,
        }
    }
}

/// How the key of a proof's MAC is made from the shared secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProofKeyDerivation<'a> {
    /// The key is this hash of the octets, by its identifier.
    Hash(OID<'static>),
    /// The key is PBKDF2's, with the octets as the password.
    PBKDF2 {
        /// The salt.
        salt: &'a [u8],
        /// The iteration count, which for a proof that is read is the sender's to choose, up to
        /// [`ProofMAC::max_iterations`].
        iterations: NonZeroU32,
        /// The HMAC that is the pseudorandom function, by its identifier.
        prf: OID<'static>,
        /// The length of the key in octets.
        key_len: usize,
    },
}

impl ProofKeyDerivation<'_> {
    /// The calls of the pseudorandom function for the key: PBKDF2 makes `iterations` for each block
    /// of its output. 0 for a hash.
    pub(in crate::cmc) fn work(&self) -> u32 {
        let ProofKeyDerivation::PBKDF2 { iterations, prf, key_len, .. } = self else { return 0 };
        let blocks = mac_len(prf).map_or(usize::MAX, |len| key_len.div_ceil(len));
        iterations.get().saturating_mul(u32::try_from(blocks).unwrap_or(u32::MAX))
    }
}

/// The length of the MAC of an HMAC by its identifier, if it is one of those here.
fn mac_len(hmac: &OID<'static>) -> Option<usize> {
    if *hmac == ID_HMAC_WITH_SHA1 {
        return Some(SHA1::OUTPUT_LEN);
    }
    NamedHash::hmac(&AlgorithmIdentifier::new(hmac.clone())).ok().map(NamedHash::output_len)
}

/// What a [`ProofMAC`] computes: the MAC of `message` under the key that `key_derivation` makes of
/// the shared secret **followed by** `after_secret`, with nothing between.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ProofMACInput<'a> {
    /// What makes the key.
    pub key_derivation: ProofKeyDerivation<'a>,
    /// What comes after the secret in the octets that the key is made of: the identifier, or
    /// nothing.
    pub after_secret: &'a [u8],
    /// The HMAC, by its identifier: that of
    /// [`ID_HMAC_WITH_SHA256`](crate::operator::mac::ID_HMAC_WITH_SHA256), for one.
    pub mac: OID<'static>,
    /// What the MAC is over: the octets of a `reqSequence` with their tag and length, or those of
    /// the POP Link Random's value.
    pub message: &'a [u8],
}

/// Who has a shared secret and computes the MACs of the proofs made with it. [`SharedSecret`] does,
/// over a secret in memory; an implementation for a secret that stays in a device hands the device
/// what the input says, all of which can be read.
///
/// SHA-1 ([`ID_SHA1`](crate::operator::oid::ID_SHA1) and
/// [`ID_HMAC_WITH_SHA1`](crate::operator::mac::ID_HMAC_WITH_SHA1)) is asked for only by
/// [`verify`](Self::verify), for a [`ProofVerifier`](crate::cmc::ProofVerifier) that was told to
/// take the version 1 proofs or PBKDF2 with HMAC-SHA-1, whose `prf` is then the latter identifier.
pub trait ProofMAC {
    /// The identifier that names the secret, or the empty string for one without.
    fn identifier(&self) -> &str;

    /// The most iterations of PBKDF2 that the witnesses of one message may ask for together, each
    /// count multiplied by the blocks of the pseudorandom function's output in the key. A
    /// [`ProofVerifier`](crate::cmc::ProofVerifier) refuses more before it calls
    /// [`verify`](Self::verify).
    fn max_iterations(&self) -> u32 {
        DEFAULT_MAX_ITERATIONS
    }

    /// Writes the MAC to put in a message to the front of `out`, which is zeroized first, and
    /// gives its length, which is the HMAC's whole output: a message is not made with any other.
    ///
    /// # Errors
    /// The implementation's: for an algorithm it does not have,
    /// [`PKIXError::AlgorithmMismatch`] in a [`CMCError::CMS`].
    fn mac_out(
        &self,
        input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError>;

    /// Whether `witness` is the MAC, the whole of it and not its start, **compared in a time that
    /// does not depend on where it differs**. It is [`mac_out`](Self::mac_out)'s unless it is
    /// implemented, as it is for a secret that may verify and not make proofs.
    ///
    /// # Errors
    /// Those of [`mac_out`](Self::mac_out). That the MAC is another is none.
    fn verify(&self, input: &ProofMACInput<'_>, witness: &[u8]) -> Result<bool, CMCError> {
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let len = whole_mac_out(self, input, &mut mac)?;
        Ok(secrets_match(witness, mac.get(..len).unwrap_or_default()))
    }
}

/// [`ProofMAC::mac_out`], held to the length that the HMAC of `input` has, and to having written
/// something: a MAC of zeros, which a device that failed unnoticed leaves, is one that anybody can
/// send. What it wrote after the MAC does not count. `out` is zeroized on any error.
pub(in crate::cmc) fn whole_mac_out<M: ProofMAC + ?Sized>(
    secret: &M,
    input: &ProofMACInput<'_>,
    out: &mut [u8; MAX_MAC_LEN],
) -> Result<usize, CMCError> {
    out.fill(0);
    let result = match secret.mac_out(input, out) {
        Ok(len) if mac_len(&input.mac) != Some(len) => Err(WRONG_LENGTH),
        Ok(len) if ct_eq_zero_bytes(out.get(..len).unwrap_or_default()) => Err(NO_MAC),
        Ok(len) => return Ok(len),
        Err(e) => Err(e),
    };
    out.fill(0);
    result
}

const NO_MAC: CMCError =
    CMCError::CMS(CMSError::PKIX(PKIXError::MAC(MACError::GenericError("a ProofMAC gave no MAC"))));

const WRONG_LENGTH: CMCError = CMCError::CMS(CMSError::PKIX(PKIXError::MAC(
    MACError::InvalidLength("a ProofMAC gave a MAC of another length than its HMAC's output"),
)));

/// A MAC made with it has SHA-2 or SHA-3, and with the `fips` feature of `bouncycastle-digest` a
/// secret of 14 octets or more; one is verified with less and with SHA-1. The key is as strong as
/// the secret, and claims nothing.
impl ProofMAC for SharedSecret<'_> {
    fn identifier(&self) -> &str {
        self.identifier
    }

    fn max_iterations(&self) -> u32 {
        self.max_iterations
    }

    fn mac_out(
        &self,
        input: &ProofMACInput<'_>,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        out.fill(0);
        self.admit()?;
        self.compute(input, Purpose::Make, out)
    }

    fn verify(&self, input: &ProofMACInput<'_>, witness: &[u8]) -> Result<bool, CMCError> {
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let len = self.compute(input, Purpose::Verify, &mut mac)?;
        Ok(secrets_match(witness, mac.get(..len).unwrap_or_default()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Make,
    Verify,
}

impl SharedSecret<'_> {
    fn compute(
        &self,
        input: &ProofMACInput<'_>,
        purpose: Purpose,
        out: &mut [u8; MAX_MAC_LEN],
    ) -> Result<usize, CMCError> {
        let mut key = KeyMaterial::<MAX_MAC_LEN>::new();
        self.key_out(input, purpose, &mut key)?;
        Ok(if input.mac == ID_HMAC_WITH_SHA1 && purpose == Purpose::Verify {
            hmac_sha1_out(&key, input.message, out)
        } else {
            NamedHash::hmac(&AlgorithmIdentifier::new(input.mac.clone()))?
                .hmac_out(&mut key, input.message, out)
        }?)
    }

    /// The MAC key. It is made of a token and claims no strength, whatever its length.
    fn key_out(
        &self,
        input: &ProofMACInput<'_>,
        purpose: Purpose,
        key: &mut KeyMaterial<MAX_MAC_LEN>,
    ) -> Result<(), CMCError> {
        let secret = self.secret();
        match &input.key_derivation {
            ProofKeyDerivation::Hash(hash) if *hash == ID_SHA1 && purpose == Purpose::Verify => {
                sha1_key_out(secret, input.after_secret, key)?;
            }
            ProofKeyDerivation::Hash(hash) => {
                let hash = NamedHash::hash(&AlgorithmIdentifier::new(hash.clone()))?;
                hash.key_out(secret, input.after_secret, key)?;
            }
            ProofKeyDerivation::PBKDF2 { salt, iterations, prf, key_len }
                if *prf == ID_HMAC_WITH_SHA1 && purpose == Purpose::Verify =>
            {
                Self::with_joined(secret, input.after_secret, |password| {
                    let octets = password.octets();
                    Ok(pbkdf2_sha1_key_allow_weak_out(octets, salt, *iterations, *key_len, key)?)
                })?;
            }
            ProofKeyDerivation::PBKDF2 { salt, iterations, prf, key_len } => {
                let prf = NamedHash::hmac(&AlgorithmIdentifier::new(prf.clone()))?;
                Self::with_joined(secret, input.after_secret, |password| {
                    let octets = password.octets();
                    Ok(match purpose {
                        Purpose::Make => {
                            prf.pbkdf2_key_out(octets, salt, *iterations, *key_len, key)
                        }
                        Purpose::Verify => {
                            prf.pbkdf2_key_allow_weak_out(octets, salt, *iterations, *key_len, key)
                        }
                    }?)
                })?;
            }
        }
        Ok(())
    }
}
