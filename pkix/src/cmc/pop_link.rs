//! Making the POP link of a request, RFC 10002 Section 6.3.1.1.

use bouncycastle_core::traits::{RNG, RNGExt};

use crate::asn1::OctetString;
use crate::cmc::error::CMCError;
use crate::cmc::proof_mac::{
    ProofHash, ProofKeyDerivation, ProofMAC, ProofMACInput, whole_mac_out,
};
use crate::cmc::proofs::{PopLinkRandom, PopLinkWitnessV2};
use crate::operator::mac::{
    ID_PBKDF2, MAX_MAC_LEN, PBKDF2_params, PBKDF2Salt, creation_iterations, hmac_identifier,
    identifier_in, params_scratch_len,
};
use crate::x509::AlgorithmIdentifier;

/// The octets of the random string of a [`PopLink`]: "R, which SHOULD be at least 512 bits in
/// length" (RFC 10002 Section 6.3.1.1).
pub const POP_LINK_RANDOM_LEN: usize = 64;

const SALT_LEN: usize = 16;

/// The length of a [`PopLink`]'s scratch space.
pub const POP_LINK_SCRATCH_LEN: usize =
    POP_LINK_RANDOM_LEN + MAX_MAC_LEN + params_scratch_len(SALT_LEN);

/// How a [`PopLink`] is made from the shared secret: a hash, which also is the HMAC's.
#[derive(Clone, Copy, Debug)]
pub struct PopLinkAlgorithms {
    hash: ProofHash,
    iterations: Option<u32>,
    identifier_in_key: bool,
}

impl PopLinkAlgorithms {
    /// The key is `hash` of the shared secret.
    pub const fn new(hash: ProofHash) -> Self {
        PopLinkAlgorithms { hash, iterations: None, identifier_in_key: false }
    }

    /// The key is derived by PBKDF2 under HMAC over the hash with `iterations`, which each guess at
    /// the secret then costs. Support for it is a MAY in RFC 10004 Section 5.1, and the
    /// reader refuses more iterations than its limit.
    ///
    /// **An identity proof in the same message undoes it**: its key is one hash of the same secret,
    /// and is as easy to guess at as ever. It is of use where the message has none, in an
    /// authenticated-data.
    pub const fn with_pbkdf2(mut self, iterations: u32) -> Self {
        self.iterations = Some(iterations);
        self
    }

    /// The key is made of the secret and the identifier after it, where **RFC 10002 has the secret
    /// alone**: its Section 6.2.3 adds the identifier to the key of the identity proof and of
    /// nothing else. Dogtag PKI makes and verifies this form; any other peer refuses it, unless
    /// told to take it
    /// ([`ProofVerifier::with_identifier_in_pop_link_key`](crate::cmc::ProofVerifier::with_identifier_in_pop_link_key)).
    pub const fn with_identifier_in_key(mut self) -> Self {
        self.identifier_in_key = true;
        self
    }
}

/// The link between who asks and who has the key that is asked about: a random string and the
/// MAC of it under the shared secret. It is made **before** the certification requests, since each
/// of them is signed with the witness in it, and one is for all the requests of a message:
///
/// * [`witness`](Self::witness) goes in every one, before it is signed: in a PKCS #10 request by
///   [`AttributesBuilder::with_value`](crate::pkcs::AttributesBuilder::with_value), in a CRMF one
///   by [`ControlsBuilder::with_value`](crate::crmf::ControlsBuilder::with_value), under
///   [`PopLinkWitnessV2::ATTR_TYPE`](crate::cmc::Control::ATTR_TYPE);
/// * [`random`](Self::random) goes in the message, by
///   [`PKIDataBuilder::add_control`](crate::cmc::PKIDataBuilder::add_control).
///
/// [`PKIDataBuilder::finish`](crate::cmc::PKIDataBuilder::finish) refuses a message in which one of
/// them is missing.
#[derive(Clone, Debug)]
pub struct PopLink<'s> {
    random: PopLinkRandom<'s>,
    witness: PopLinkWitnessV2<'s>,
}

impl<'s> PopLink<'s> {
    /// A new link, for a message under construction, with what it is made of in `scratch`. Nothing
    /// in there is secret: it is what the message has.
    ///
    /// # Errors
    /// [`CMCError::RNG`] if `rng` fails, those of [`ProofMAC::mac_out`], the `fips` feature's
    /// refusal of a [`SharedSecret`](crate::cmc::SharedSecret) under 14 octets among them,
    /// [`PKIXError::MAC`](crate::PKIXError::MAC) for a MAC that is not of the HMAC's length, and a
    /// [`CMCError::CMS`] for fewer iterations than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS).
    pub fn from_rng<M: ProofMAC + ?Sized>(
        secret: &M,
        algorithms: &PopLinkAlgorithms,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8; POP_LINK_SCRATCH_LEN],
    ) -> Result<Self, CMCError> {
        scratch.fill(0);
        let (random, rest) = scratch.split_at_mut(POP_LINK_RANDOM_LEN);
        let (witness, parameters) = rest.split_at_mut(MAX_MAC_LEN);
        let hash = algorithms.hash.named();
        let mut salt = [0; SALT_LEN];
        let (key_gen_algorithm, key_derivation) = match algorithms.iterations {
            None => {
                let id = hash.hash_id();
                (AlgorithmIdentifier::new(id.clone()), ProofKeyDerivation::Hash(id))
            }
            Some(iterations) => {
                let iterations = creation_iterations(iterations)?;
                rng.next_bytes_exact_out(&mut salt)?;
                let encoded = PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(&salt)),
                    iteration_count: iterations.get(),
                    key_length: u32::try_from(hash.output_len()).ok(),
                    prf: Some(hmac_identifier(hash.hmac_id())),
                };
                let derivation = ProofKeyDerivation::PBKDF2 {
                    salt: &salt,
                    iterations,
                    prf: hash.hmac_id(),
                    key_len: hash.output_len(),
                };
                (identifier_in(ID_PBKDF2, &encoded, parameters)?, derivation)
            }
        };
        rng.next_bytes_exact_out(random)?;
        let mut mac = [0; MAX_MAC_LEN];
        let after_secret =
            if algorithms.identifier_in_key { secret.identifier().as_bytes() } else { &[] };
        let input =
            ProofMACInput { key_derivation, after_secret, mac: hash.hmac_id(), message: random };
        let len = whole_mac_out(secret, &input, &mut mac)?;
        witness.copy_from_slice(&mac);
        Ok(PopLink {
            random: PopLinkRandom(OctetString::new(random)),
            witness: PopLinkWitnessV2 {
                key_gen_algorithm,
                mac_algorithm: hmac_identifier(hash.hmac_id()),
                witness: OctetString::new(witness.get(..len).unwrap_or_default()),
            },
        })
    }

    /// The control of the message.
    pub const fn random(&self) -> &PopLinkRandom<'s> {
        &self.random
    }

    /// The control of every certification request in it.
    pub const fn witness(&self) -> &PopLinkWitnessV2<'s> {
        &self.witness
    }
}
