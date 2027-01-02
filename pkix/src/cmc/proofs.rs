//! The syntax of the proofs of identity and of possession, RFC 10002 Sections 6.2, 6.3, 6.7
//! and 6.8.

use bouncycastle_utils::ct::ct_eq_bytes;

use crate::asn1::{
    Asn1, Decode, Error, OID, OctetString, SequenceOf, SliceReader, UTF8String, WithRaw,
};
use crate::cms::ContentInfo;
use crate::cms::oid::{ID_CT_AUTH_ENVELOPED_DATA, ID_ENVELOPED_DATA};
use crate::crmf::{Controls, POPOPrivKey, ProofOfPossession, SubsequentMessage};
use crate::x509::AlgorithmIdentifier;

use crate::cmc::body_part::BodyPartID;
use crate::cmc::controls::{Control, ControlPlace};
use crate::cmc::create::check_crm;
use crate::cmc::error::CMCError;
use crate::cmc::message::TaggedRequest;
use crate::cmc::oid;

/// Whether `received` is `expected`, in a time that depends on their lengths alone. It is for what
/// a server derives from a secret itself: the hash of the `shared_secret` of a
/// [`RevokeRequest`](crate::cmc::RevokeRequest), where the server keeps a hash and not the secret.
/// For what is compared as the message has it, the types have methods that make this comparison.
///
/// Nothing is an empty `expected`: a store that has no value for the sender must not admit an
/// empty one.
pub fn secrets_match(received: &[u8], expected: &[u8]) -> bool {
    !expected.is_empty() && ct_eq_bytes(received, expected)
}

/// `Identification ::= UTF8String` (RFC 10002 Section 6.2.3): says which shared secret the
/// client's proofs are made with, and is hashed with it.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct Identification<'a>(pub UTF8String<'a>);

impl<'a> Control<'a> for Identification<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_IDENTIFICATION;
}

/// `IdentityProof ::= OCTET STRING` (RFC 10002 Section 6.2.2): the older form of
/// [`IdentityProofV2`], in which "the hash algorithm is fixed to SHA-1 and the MAC algorithm
/// is fixed to HMAC-SHA1". It is read and not written: the type does not encode.
#[derive(Clone, Debug)]
pub struct IdentityProof<'a>(pub OctetString<'a>);

impl IdentityProof<'_> {
    /// Whether the proof is `computed`, compared as [`IdentityProofV2::witness_matches`] does.
    pub fn matches(&self, computed: &[u8]) -> bool {
        secrets_match(self.0.as_bytes(), computed)
    }
}

impl<'a> Decode<'a> for IdentityProof<'a> {
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        r.read().map(IdentityProof)
    }
}

impl<'a> Control<'a> for IdentityProof<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_IDENTITY_PROOF;
}

/// `IdentityProofV2 ::= SEQUENCE { proofAlgID AlgorithmIdentifier, macAlgID
/// AlgorithmIdentifier, witness OCTET STRING }` (RFC 10002 Section 6.2.1): the client's proof
/// that it has the secret it shares with the server. With the `mac` feature
/// `PKIDataBuilder::add_identity_proof` makes one and `ProofVerifier` verifies it.
#[derive(Asn1, Clone, Debug)]
pub struct IdentityProofV2<'a> {
    /// The hash algorithm that makes the MAC key from the shared secret.
    pub proof_alg_id: AlgorithmIdentifier<'a>,
    /// The MAC algorithm.
    pub mac_alg_id: AlgorithmIdentifier<'a>,
    /// The MAC, over the request's `reqSequence` as it was encoded
    /// ([`PKIData::req_sequence`](crate::cmc::PKIData::req_sequence)).
    pub witness: OctetString<'a>,
}

impl IdentityProofV2<'_> {
    /// Whether the witness is `computed`, the MAC the server made with the secret it holds.
    ///
    /// The time it takes depends on the two lengths, and not on the octets or on where they
    /// differ. An empty `computed` is no MAC, and matches nothing.
    pub fn witness_matches(&self, computed: &[u8]) -> bool {
        secrets_match(self.witness.as_bytes(), computed)
    }
}

impl<'a> Control<'a> for IdentityProofV2<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_IDENTITY_PROOF_V2;
}

/// `PopLinkRandom ::= OCTET STRING` (RFC 10002 Section 6.3.1.3): the random string that the
/// certification requests' [`PopLinkWitnessV2`] are MACs over. `Debug` shows its length only.
#[derive(Asn1, Clone)]
#[asn1(transparent)]
pub struct PopLinkRandom<'a>(pub OctetString<'a>);

impl core::fmt::Debug for PopLinkRandom<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PopLinkRandom(<{} octets>)", self.0.as_bytes().len())
    }
}

impl<'a> Control<'a> for PopLinkRandom<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_POP_LINK_RANDOM;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        if self.0.as_bytes().is_empty() {
            return Err(CMCError::InvalidForCreation("a POP link random has octets"));
        }
        Ok(())
    }
}

/// `PopLinkWitness ::= OCTET STRING` (RFC 10002 Section 6.3.1.2): the older form of
/// [`PopLinkWitnessV2`], for which "SHA-1 is used as the key generation algorithm. HMAC-SHA1
/// is used as the MAC algorithm." It is read and not written: the type does not encode.
#[derive(Clone, Debug)]
pub struct PopLinkWitness<'a>(pub OctetString<'a>);

impl PopLinkWitness<'_> {
    /// Whether the witness is `computed`, compared as [`IdentityProofV2::witness_matches`] does.
    pub fn matches(&self, computed: &[u8]) -> bool {
        secrets_match(self.0.as_bytes(), computed)
    }
}

impl<'a> Decode<'a> for PopLinkWitness<'a> {
    fn decode(r: &mut SliceReader<'a>) -> Result<Self, Error> {
        r.read().map(PopLinkWitness)
    }
}

impl<'a> Control<'a> for PopLinkWitness<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_POP_LINK_WITNESS;
    const PLACE: ControlPlace = ControlPlace::CertificationRequest;
}

/// `PopLinkWitnessV2 ::= SEQUENCE { keyGenAlgorithm AlgorithmIdentifier, macAlgorithm
/// AlgorithmIdentifier, witness OCTET STRING }` (RFC 10002 Section 6.3.1.1): shows that the
/// certification request it is in, and whose proof of possession covers it, was made by one
/// who has the shared secret. Read with [`TaggedRequest::control`]. With the `mac` feature
/// `PopLink` makes one and `ProofVerifier` verifies it.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PopLinkWitnessV2<'a> {
    /// The algorithm that makes the MAC key from the shared secret.
    pub key_gen_algorithm: AlgorithmIdentifier<'a>,
    /// The MAC algorithm.
    pub mac_algorithm: AlgorithmIdentifier<'a>,
    /// The MAC, over the message's [`PopLinkRandom`].
    pub witness: OctetString<'a>,
}

impl PopLinkWitnessV2<'_> {
    /// Whether the witness is `computed`, compared as [`IdentityProofV2::witness_matches`] does.
    pub fn witness_matches(&self, computed: &[u8]) -> bool {
        secrets_match(self.witness.as_bytes(), computed)
    }
}

impl<'a> Control<'a> for PopLinkWitnessV2<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_POP_LINK_WITNESS_V2;
    const PLACE: ControlPlace = ControlPlace::CertificationRequest;
}

impl TaggedRequest<'_> {
    /// Whether the certification request has a POP link witness of either version, whatever its
    /// value is.
    pub(in crate::cmc) fn has_pop_link_witness(&self) -> Result<bool, CMCError> {
        let is_witness = |id: &OID<'_>| {
            [oid::ID_CMC_POP_LINK_WITNESS_V2, oid::ID_CMC_POP_LINK_WITNESS].contains(id)
        };
        match self {
            TaggedRequest::tcr(request) => {
                for attribute in request.certification_request.info().attributes() {
                    if is_witness(&attribute?.r#type) {
                        return Ok(true);
                    }
                }
            }
            TaggedRequest::crm(request) => {
                for control in request.cert_request().controls.iter().flat_map(Controls::iter) {
                    if is_witness(&control?.r#type) {
                        return Ok(true);
                    }
                }
            }
            TaggedRequest::orm(_) => {}
        }
        Ok(false)
    }

    /// Whether the request's proof of possession is over its controls or attributes, or is still to
    /// come and may be. A PKCS #10 request's signature is over its attributes, and where there is
    /// none the answer to the server's challenge is over the whole request.
    pub(in crate::cmc) fn pop_covers_controls(&self) -> bool {
        let TaggedRequest::crm(request) = self else { return true };
        match &request.popo {
            // RFC 4211 Section 4.1: "If poposkInput is present, the signature is computed over the
            // DER-encoded value of poposkInput."
            Some(ProofOfPossession::Signature(pop)) => pop.poposk_input.is_none(),
            Some(
                ProofOfPossession::KeyEncipherment(proof) | ProofOfPossession::KeyAgreement(proof),
            ) => matches!(
                proof,
                // The server's challenge is answered with a MAC over the request (RFC 10002 Section
                // 6.7). Of the MACs under an agreed key RFC 4211 Section 4.2 has "(over the
                // DER-encoded value of the certReq parameter in CertReqMsg".
                POPOPrivKey::SubsequentMessage(SubsequentMessage::challengeResp)
                    | POPOPrivKey::DH_MAC(_)
                    | POPOPrivKey::AgreeMAC(_)
            ),
            Some(ProofOfPossession::RAVerified(_)) => false,
            None => true,
        }
    }
}

/// `EncryptedPOP ::= SEQUENCE { request TaggedRequest, cms ContentInfo, thePOPAlgID
/// AlgorithmIdentifier, witnessAlgID AlgorithmIdentifier, witness OCTET STRING }` (RFC 10002
/// Section 6.7): a server's challenge to a client whose key does not sign. `PopChallenge` (feature
/// `mac`) is how a server makes one, and `EncryptedPOP::open` how a client answers it.
#[derive(Asn1, Clone, Debug)]
pub struct EncryptedPOP<'a> {
    /// The certification request the challenge is about, with its octets as they were received:
    /// the proof in a [`DecryptedPOP`] is a MAC over them. As a control of its own this is written
    /// from the value; `PKIResponseBuilder::add_pop_challenge` writes the octets.
    pub request: WithRaw<'a, TaggedRequest<'a>>,
    /// The POP Proof Value, encrypted to the request's key: an enveloped-data or an
    /// authenticated-enveloped-data. One that is neither is read, and not added to a message.
    pub cms: ContentInfo<'a>,
    /// The MAC algorithm the client is to use.
    pub the_pop_alg_id: AlgorithmIdentifier<'a>,
    /// The hash algorithm of `witness`.
    pub witness_alg_id: AlgorithmIdentifier<'a>,
    /// The hash of the POP Proof Value.
    pub witness: OctetString<'a>,
}

impl EncryptedPOP<'_> {
    /// Whether the witness is `computed`, the hash the client made of the value it decrypted,
    /// compared as [`IdentityProofV2::witness_matches`] does.
    pub fn witness_matches(&self, computed: &[u8]) -> bool {
        secrets_match(self.witness.as_bytes(), computed)
    }
}

impl<'a> Control<'a> for EncryptedPOP<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_ENCRYPTED_POP;

    fn check_for_creation(&self) -> Result<(), CMCError> {
        if ![ID_ENVELOPED_DATA, ID_CT_AUTH_ENVELOPED_DATA].contains(&self.cms.content_type) {
            return Err(CMCError::InvalidForCreation(
                "the cms of an EncryptedPOP is an EnvelopedData or an AuthEnvelopedData",
            ));
        }
        match &self.request.value {
            TaggedRequest::crm(request) => check_crm(request),
            _ => Ok(()),
        }
    }
}

/// `DecryptedPOP ::= SEQUENCE { bodyPartID BodyPartID, thePOPAlgID AlgorithmIdentifier, thePOP
/// OCTET STRING }` (RFC 10002 Section 6.7): the client's answer to an [`EncryptedPOP`], which
/// `PKIDataBuilder::add_pop_answers` writes and `PopAnswers::verify` checks (feature `mac`).
/// `Debug` does not show the proof.
#[derive(Asn1, Clone)]
pub struct DecryptedPOP<'a> {
    /// The certification request, in the message this control is in.
    pub body_part_id: BodyPartID,
    /// The MAC algorithm, that of the challenge.
    pub the_pop_alg_id: AlgorithmIdentifier<'a>,
    /// The proof: a MAC over the request, keyed with the POP Proof Value.
    pub the_pop: OctetString<'a>,
}

impl DecryptedPOP<'_> {
    /// Whether the proof is `computed`, the MAC the server made with the value it encrypted,
    /// compared as [`IdentityProofV2::witness_matches`] does.
    pub fn the_pop_matches(&self, computed: &[u8]) -> bool {
        secrets_match(self.the_pop.as_bytes(), computed)
    }
}

impl core::fmt::Debug for DecryptedPOP<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptedPOP")
            .field("body_part_id", &self.body_part_id)
            .field("the_pop_alg_id", &self.the_pop_alg_id)
            .field("the_pop", &"<redacted>")
            .finish()
    }
}

impl<'a> Control<'a> for DecryptedPOP<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_DECRYPTED_POP;
}

/// `LraPopWitness ::= SEQUENCE { pkiDataBodyid BodyPartID, bodyIds SEQUENCE OF BodyPartID }`
/// (RFC 10002 Section 6.8), the value of the RA POP Witness control: certification requests
/// whose proof of possession an RA has checked, for one by decryption as a `ProvedPossession`
/// says.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct LraPopWitness<'a> {
    /// The `cmsSequence` member with the message the certification requests are in, or 0 for
    /// this message.
    pub pki_data_bodyid: BodyPartID,
    /// The certification requests, by their numbers in that message.
    pub body_ids: SequenceOf<'a, BodyPartID>,
}

impl<'a> Control<'a> for LraPopWitness<'a> {
    const ATTR_TYPE: OID<'static> = oid::ID_CMC_LRA_POP_WITNESS;
}
