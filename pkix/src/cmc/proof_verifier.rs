//! Verifying the identity proof and the POP links of a request, RFC 10002 Sections 6.2 and 6.3.1.

use core::num::NonZeroU32;

use crate::PKIXError;
use crate::asn1::Config;
use crate::cmc::body_part::BodyPartID;
use crate::cmc::controls::Control;
use crate::cmc::error::CMCError;
use crate::cmc::message::{PKIData, TaggedRequest};
use crate::cmc::proof_mac::{ProofHash, ProofKeyDerivation, ProofMAC, ProofMACInput};
use crate::cmc::proofs::{
    Identification, IdentityProof, IdentityProofV2, PopLinkRandom, PopLinkWitness, PopLinkWitnessV2,
};
use crate::operator::mac::{
    ID_HMAC_WITH_SHA1, ID_PBKDF2, MAX_MAC_LEN, MIN_PBMAC1_KEY_LEN, NamedHash, PBKDF2_params,
    PBKDF2Salt,
};
use crate::operator::oid::ID_SHA1;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// Verifies what a client makes with a secret it shares with the server: the identity proof of a
/// [`PKIData`] and the POP links of its certification requests.
///
/// The secret is a [`SharedSecret`](crate::cmc::SharedSecret), found by the
/// [`Identification`] that the request claims, or another [`ProofMAC`]. SHA-2 and SHA3-512 are
/// accepted for the hash and the HMAC of a proof, and PBKDF2 for the key of a POP link up to
/// [`ProofMAC::max_iterations`] for the message; SHA-1 is not, unless it is allowed for one of its
/// two uses.
pub struct ProofVerifier<'v, M: ProofMAC + ?Sized> {
    secret: &'v M,
    hashes: &'v [ProofHash],
    version_1: bool,
    pbkdf2_with_sha1: bool,
    identifier_in_pop_link_key: bool,
}

impl<'v, M: ProofMAC + ?Sized> ProofVerifier<'v, M> {
    /// A verifier of the proofs made with `secret`.
    pub const fn new(secret: &'v M) -> Self {
        ProofVerifier {
            secret,
            hashes: ProofHash::ALL,
            version_1: false,
            pbkdf2_with_sha1: false,
            identifier_in_pop_link_key: false,
        }
    }

    /// Accepts `hashes` alone, for the key, for the HMAC and for the HMAC in PBKDF2 of a version 2
    /// proof, where [`allow_pbkdf2_with_sha1`](Self::allow_pbkdf2_with_sha1) adds to them.
    pub const fn with_hashes(mut self, hashes: &'v [ProofHash]) -> Self {
        self.hashes = hashes;
        self
    }

    /// Accepts the version 1 proofs too, [`IdentityProof`] and [`PopLinkWitness`], for which SHA-1
    /// is fixed, each where the message or the request has no version 2 one.
    pub const fn allow_version_1_with_sha1(mut self) -> Self {
        self.version_1 = true;
        self
    }

    /// Accepts PBKDF2 with HMAC-SHA-1 for the key of a [`PopLinkWitnessV2`], whatever
    /// [`with_hashes`](Self::with_hashes) has: it is what RFC 8018 has an absent `prf` stand for,
    /// and RFC 10002's module keeps that default. The HMAC of the witness is still not SHA-1's, and
    /// the version 1 proofs are not accepted by this.
    pub const fn allow_pbkdf2_with_sha1(mut self) -> Self {
        self.pbkdf2_with_sha1 = true;
        self
    }

    /// Takes the key of a [`PopLinkWitnessV2`] to be made of the secret and the message's
    /// [`Identification`] after it, **and not of the secret alone as RFC 10002 has it**
    /// ([`PopLinkAlgorithms::with_identifier_in_key`](crate::cmc::PopLinkAlgorithms::with_identifier_in_key)).
    /// Dogtag PKI writes this form. Only the one form is accepted, whichever it is.
    pub const fn with_identifier_in_pop_link_key(mut self) -> Self {
        self.identifier_in_pop_link_key = true;
        self
    }

    /// Verifies that `request` has an identity proof made with the secret, and that every
    /// certification request in it is linked to the same secret ([`verify_pop_links`]). What that
    /// shows, and what not, is in [`ProvedRequest`].
    ///
    /// An [`Identification`] in the message must be the secret's identifier, and is then in the key
    /// of the proof.
    ///
    /// # Errors
    /// [`CMCError::IdentificationMismatch`]; [`CMCError::NoIdentityProof`];
    /// [`CMCError::NoCertificationRequest`] for a message without one, whose proof would be over
    /// nothing and could be put in any other; [`CMCError::IdentityProofAlgorithm`] for a proof by
    /// an algorithm that is not accepted; [`CMCError::IdentityProofRefused`]; those of
    /// [`verify_pop_links`], of [`PKIData::control`] and of [`ProofMAC::verify`]; and a
    /// [`CMCError::CMS`] with [`PKIXError::NoSignedBytes`] for a `PKIData` that was not decoded.
    ///
    /// [`verify_pop_links`]: Self::verify_pop_links
    pub fn verify<'m, 'a>(
        &self,
        request: &'m PKIData<'a>,
    ) -> Result<ProvedRequest<'m, 'a, 'v>, CMCError> {
        let identity_proof = self.identity_proof(request)?;
        self.verify_pop_links(request)?;
        Ok(ProvedRequest {
            request,
            identifier: self.secret.identifier(),
            identity_proof,
            has_pop_links: true,
        })
    }

    /// As [`verify`](Self::verify) for a `request` that need not have POP links: those of one that
    /// has a [`PopLinkRandom`] or a witness are verified all the same. Without them **nothing says
    /// that who proved the identity has the keys**, and the server is to establish that otherwise,
    /// as by comparing each request's subject with the one that goes with the secret (RFC 10002
    /// Section 6.3.2). [`ProvedRequest::has_pop_links`] says which it was.
    ///
    /// # Errors
    /// Those of [`verify`](Self::verify).
    pub fn verify_allow_no_pop_links<'m, 'a>(
        &self,
        request: &'m PKIData<'a>,
    ) -> Result<ProvedRequest<'m, 'a, 'v>, CMCError> {
        let identity_proof = self.identity_proof(request)?;
        let has_pop_links = has_pop_links(request)?;
        if has_pop_links {
            self.verify_pop_links(request)?;
        }
        Ok(ProvedRequest {
            request,
            identifier: self.secret.identifier(),
            identity_proof,
            has_pop_links,
        })
    }

    /// Verifies that every certification request in `request` has a witness, where its own proof of
    /// possession covers it, and that each is a MAC made with the secret over the message's
    /// [`PopLinkRandom`]. By itself it is for a message whose sender is known by something else
    /// than an identity proof, as by the MAC of an authenticated-data under the same secret.
    ///
    /// The proofs of possession themselves are **not verified here**, and without them a witness
    /// shows nothing: it can be copied from one request into another. **A CRMF request without any
    /// proof of possession (`popo`) passes**, as does one whose proof is to follow in an answer to
    /// a challenge: the caller is to have that proof, over this same request, before it issues
    /// anything for the key.
    ///
    /// The random string may be shorter than the 512 bits that a client SHOULD make it (RFC 10002
    /// Section 6.3.1.1), and not empty. Whether it has been in an
    /// earlier message is not looked at.
    ///
    /// # Errors
    /// [`CMCError::NoPopLinkRandom`], [`CMCError::NoCertificationRequest`] and, with the number of
    /// the first certification request that it is about:
    /// [`CMCError::MissingPopLinkWitness`], also for a request of a kind that is not known here;
    /// [`CMCError::PopLinkWitnessNotCovered`] for a CRMF request whose proof of possession is over
    /// something else than the request, or is the word of an RA; [`CMCError::PopLinkAlgorithm`];
    /// and [`CMCError::PopLinkWitnessRefused`], which is also what a peer gets that puts the
    /// identifier in the key ([`with_identifier_in_pop_link_key`]). Then
    /// [`CMCError::TooManyIterations`], and those of [`PKIData::requests`], [`PKIData::control`],
    /// [`TaggedRequest::control`] and [`ProofMAC::verify`].
    ///
    /// [`with_identifier_in_pop_link_key`]: Self::with_identifier_in_pop_link_key
    pub fn verify_pop_links(&self, request: &PKIData<'_>) -> Result<(), CMCError> {
        if request.req_sequence.value.is_empty() {
            return Err(CMCError::NoCertificationRequest);
        }
        let identifier = self.identification(request)?;
        let random = request
            .control::<PopLinkRandom<'_>>()?
            .filter(|random| !random.0.as_bytes().is_empty())
            .ok_or(CMCError::NoPopLinkRandom)?;
        let mut iterations_left = self.secret.max_iterations();
        let mut verified: Option<PopLinkWitnessV2<'_>> = None;
        for (id, request) in request.requests()? {
            let Some(witness) = request.control::<PopLinkWitnessV2<'_>>()? else {
                self.verify_version_1(id, &request, random.0.as_bytes())?;
                continue;
            };
            if !request.pop_covers_controls() {
                return Err(CMCError::PopLinkWitnessNotCovered(id));
            }
            // Every request has a copy of one witness: what was verified is not computed again.
            if verified.as_ref() == Some(&witness) {
                continue;
            }
            let key_derivation = self
                .key_derivation(&witness.key_gen_algorithm, &witness.mac_algorithm)
                .ok_or(CMCError::PopLinkAlgorithm(id))?;
            iterations_left = iterations_left
                .checked_sub(key_derivation.work())
                .ok_or(CMCError::TooManyIterations)?;
            let after_secret =
                if self.identifier_in_pop_link_key { identifier.as_bytes() } else { &[] };
            let input = ProofMACInput {
                key_derivation,
                after_secret,
                mac: self
                    .mac(&witness.mac_algorithm)
                    .ok_or(CMCError::PopLinkAlgorithm(id))?
                    .hmac_id(),
                message: random.0.as_bytes(),
            };
            if !self.secret.verify(&input, witness.witness.as_bytes())? {
                return Err(CMCError::PopLinkWitnessRefused(id));
            }
            verified = Some(witness);
        }
        Ok(())
    }

    fn verify_version_1(
        &self,
        id: BodyPartID,
        request: &TaggedRequest<'_>,
        random: &[u8],
    ) -> Result<(), CMCError> {
        let Some(PopLinkWitness(witness)) = request.control()? else {
            return Err(CMCError::MissingPopLinkWitness(id));
        };
        if !self.version_1 {
            return Err(CMCError::PopLinkAlgorithm(id));
        }
        if !request.pop_covers_controls() {
            return Err(CMCError::PopLinkWitnessNotCovered(id));
        }
        // Section 6.3.1.2: "SHA-1 is used as the key generation algorithm. HMAC-SHA1 is used as
        // the MAC algorithm."
        if !self.secret.verify(&version_1(&[], random), witness.as_bytes())? {
            return Err(CMCError::PopLinkWitnessRefused(id));
        }
        Ok(())
    }

    /// Verifies the identity proof and gives the number of its control.
    fn identity_proof(&self, request: &PKIData<'_>) -> Result<BodyPartID, CMCError> {
        // Section 6.2.3: where there is an Identification, "the hash of the concatenation of the
        // shared-secret and the UTF-8 identity value (without the type and length bytes) are
        // hashed rather than just the shared-secret".
        let after_secret = self.identification(request)?.as_bytes();
        let version_2 = sole::<IdentityProofV2<'_>>(request)?;
        let (id, input, witness) = if let Some((id, proof)) = version_2 {
            let hash =
                self.hash(&proof.proof_alg_id).ok_or(CMCError::IdentityProofAlgorithm(id))?;
            let mac = self.mac(&proof.mac_alg_id).ok_or(CMCError::IdentityProofAlgorithm(id))?;
            let input = ProofMACInput {
                key_derivation: ProofKeyDerivation::Hash(hash.hash_id()),
                after_secret,
                mac: mac.hmac_id(),
                message: request.req_sequence.raw,
            };
            (id, input, proof.witness)
        } else if let Some((id, IdentityProof(witness))) = sole(request)? {
            if !self.version_1 {
                return Err(CMCError::IdentityProofAlgorithm(id));
            }
            (id, version_1(after_secret, request.req_sequence.raw), witness)
        } else {
            return Err(CMCError::NoIdentityProof);
        };
        if request.req_sequence.value.is_empty() {
            return Err(CMCError::NoCertificationRequest);
        }
        if request.req_sequence.raw.is_empty() {
            return Err(PKIXError::NoSignedBytes.into());
        }
        if !self.secret.verify(&input, witness.as_bytes())? {
            return Err(CMCError::IdentityProofRefused);
        }
        Ok(id)
    }

    /// The identifier that the message has, or the empty string for none.
    fn identification<'a>(&self, request: &PKIData<'a>) -> Result<&'a str, CMCError> {
        match request.control()? {
            None => Ok(""),
            Some(Identification(identifier)) if identifier.as_str() == self.secret.identifier() => {
                Ok(identifier.as_str())
            }
            Some(_) => Err(CMCError::IdentificationMismatch),
        }
    }

    fn accepted(&self, hash: NamedHash) -> Option<NamedHash> {
        self.hashes.iter().any(|accepted| accepted.named() == hash).then_some(hash)
    }

    fn hash(&self, algorithm: &AlgorithmIdentifier<'_>) -> Option<NamedHash> {
        self.accepted(NamedHash::hash(algorithm).ok()?)
    }

    fn mac(&self, algorithm: &AlgorithmIdentifier<'_>) -> Option<NamedHash> {
        self.accepted(NamedHash::hmac(algorithm).ok()?)
    }

    /// How `algorithm` makes a key for `mac`, if that is accepted.
    fn key_derivation<'a>(
        &self,
        algorithm: &AlgorithmIdentifier<'a>,
        mac: &AlgorithmIdentifier<'_>,
    ) -> Option<ProofKeyDerivation<'a>> {
        if algorithm.algorithm != ID_PBKDF2 {
            return Some(ProofKeyDerivation::Hash(self.hash(algorithm)?.hash_id()));
        }
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return None;
        };
        let parameters = parameters.decode_as::<PBKDF2_params<'a>>(&Config::BER).ok()?;
        let PBKDF2Salt::Specified(salt) = &parameters.salt else { return None };
        // RFC 8018 Appendix A.2: "prf AlgorithmIdentifier {{PBKDF2-PRFs}} DEFAULT
        // algid-hmacWithSHA1".
        let prf = match &parameters.prf {
            Some(prf) if !is_hmac_sha1(prf) => self.mac(prf)?.hmac_id(),
            _ if self.pbkdf2_with_sha1 => ID_HMAC_WITH_SHA1,
            _ => return None,
        };
        // No text says what an absent length stands for; here it is that of the MAC's output.
        // The sender chooses it, and a MAC under a key of a few octets is forged by trying each.
        let key_len = match parameters.key_length {
            Some(len) => usize::try_from(len).ok()?,
            None => self.mac(mac)?.output_len(),
        };
        (MIN_PBMAC1_KEY_LEN..=MAX_MAC_LEN).contains(&key_len).then_some(
            ProofKeyDerivation::PBKDF2 {
                salt: salt.as_bytes(),
                iterations: NonZeroU32::new(parameters.iteration_count)?,
                prf,
                key_len,
            },
        )
    }
}

impl<M: ProofMAC + ?Sized> core::fmt::Debug for ProofVerifier<'_, M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProofVerifier")
            .field("hashes", &self.hashes)
            .field("version_1", &self.version_1)
            .field("pbkdf2_with_sha1", &self.pbkdf2_with_sha1)
            .field("identifier_in_pop_link_key", &self.identifier_in_pop_link_key)
            .finish_non_exhaustive()
    }
}

/// A request whose identity proof verified under a shared secret: someone who has the secret made
/// it **for these certification requests**, in this order and as they are encoded.
///
/// That is all it covers. Every other part of the message, the controls and what is nested in
/// it, is known only by what signs or MACs the whole. It says nothing of when: a proof verifies
/// as often as it is sent, and a server that has no other protection takes a secret once. And it
/// does not say that the sender has the private keys:
///
/// * each request's own proof of possession is to be verified, as by
///   [`CertificationRequest::verify_proof_of_possession`](crate::pkcs::CertificationRequest::verify_proof_of_possession):
///   "CAs MUST enforce POP checking before issuing any certificate" (RFC 10004 Section 10);
/// * that whoever made that proof is who has the secret, and did not find another's request and
///   claim it, is shown by the POP links, if it [has them](Self::has_pop_links).
///
/// What names and extensions the holder of this secret may have is the server's to decide.
pub struct ProvedRequest<'m, 'a, 'v> {
    request: &'m PKIData<'a>,
    identifier: &'v str,
    identity_proof: BodyPartID,
    has_pop_links: bool,
}

impl<'a, 'v> ProvedRequest<'_, 'a, 'v> {
    /// The identifier of the secret that the proof was made with. If the message names one, it is
    /// this; if it names none, this is the server's own name for the secret it tried, which may be
    /// empty.
    pub const fn identifier(&self) -> &'v str {
        self.identifier
    }

    /// The number of the control with the identity proof: what an RA refers to in a
    /// [`RaIdentityWitness`](crate::cmc::RaIdentityWitness).
    pub const fn identity_proof(&self) -> BodyPartID {
        self.identity_proof
    }

    /// Whether every certification request has a witness made with the same secret. It is no proof
    /// of possession, and a CRMF request that has none has a witness all the same
    /// ([`ProofVerifier::verify_pop_links`]).
    pub const fn has_pop_links(&self) -> bool {
        self.has_pop_links
    }

    /// The certification requests that the proof is over, as [`PKIData::requests`] gives them.
    ///
    /// # Errors
    /// Those of [`PKIData::requests`].
    pub fn requests(
        &self,
    ) -> Result<impl Iterator<Item = (BodyPartID, TaggedRequest<'a>)> + use<'a>, CMCError> {
        self.request.requests()
    }
}

impl core::fmt::Debug for ProvedRequest<'_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvedRequest")
            .field("identifier", &self.identifier)
            .field("identity_proof", &self.identity_proof)
            .field("has_pop_links", &self.has_pop_links)
            .finish_non_exhaustive()
    }
}

/// Whether `algorithm` is HMAC with SHA-1, with NULL parameters or none.
fn is_hmac_sha1(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    algorithm.algorithm == ID_HMAC_WITH_SHA1
        && matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_)))
}

/// The MAC of a version 1 proof.
const fn version_1<'a>(after_secret: &'a [u8], message: &'a [u8]) -> ProofMACInput<'a> {
    ProofMACInput {
        key_derivation: ProofKeyDerivation::Hash(ID_SHA1),
        after_secret,
        mac: ID_HMAC_WITH_SHA1,
        message,
    }
}

/// The control `T` with its number, if it is there once.
fn sole<'a, T: Control<'a>>(request: &PKIData<'a>) -> Result<Option<(BodyPartID, T)>, CMCError> {
    let mut controls = request.controls::<T>()?;
    let first = controls.next();
    match controls.next() {
        Some((id, _)) => Err(CMCError::RepeatedControl(id)),
        None => Ok(first),
    }
}

/// Whether the message has a [`PopLinkRandom`], or a witness in any certification request.
fn has_pop_links(message: &PKIData<'_>) -> Result<bool, CMCError> {
    if message.control::<PopLinkRandom<'_>>()?.is_some() {
        return Ok(true);
    }
    for request in message.req_sequence.value.iter() {
        if request?.has_pop_link_witness()? {
            return Ok(true);
        }
    }
    Ok(false)
}
