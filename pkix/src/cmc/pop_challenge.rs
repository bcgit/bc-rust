//! Possession of a key that cannot sign, shown by decrypting: RFC 10002 Section 6.7.

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{KeyStrength, MACGenerationKey};
use bouncycastle_core::traits::{RNG, RNGExt};
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::{Error, Int, OID, SequenceOf, SetOfIter, SliceReader, WithRaw};
use crate::cmc::body_part::{BodyPartID, Members, Numbered, Search, check_distinct, first_member};
use crate::cmc::controls::Control;
use crate::cmc::create::check_crm;
use crate::cmc::error::CMCError;
use crate::cmc::message::{PKIData, TaggedAttribute, TaggedRequest};
use crate::cmc::proof_mac::ProofHash;
use crate::cmc::proofs::{DecryptedPOP, EncryptedPOP};
use crate::cmc::signed::requested_key;
use crate::cms::oid::{ID_CT_AUTH_ENVELOPED_DATA, ID_DATA, ID_ENVELOPED_DATA};
use crate::cms::{
    AuthEnvelopedData, CMSError, ContentInfo, EnvelopedData, IssuerAndSerialNumber, Recipient,
    RecipientIdentifier, RecipientInfo, RecipientKeyUnwrapper, SignerIdentifier,
};
#[cfg(feature = "aes")]
use crate::operator::aes::AESInputDecryptorProvider;
use crate::operator::mac::{MAX_MAC_LEN, NamedHash};
use crate::operator::{InputAEADDecryptorProvider, InputDecryptorProvider};
use crate::x509::{Name, SubjectPublicKeyInfo};

/// The octets of the POP Proof Value of a [`PopChallenge`] that is made here.
pub const POP_VALUE_LEN: usize = 32;

/// The octets of a POP Proof Value that are the MAC key: "If the POP Proof Value is greater than
/// 64 bytes, only the first 64 bytes of the POP Proof Value is used as the secret." No hash here
/// has a shorter block, so HMAC takes them as they are. Of a longer key it would take the hash,
/// which is the witness, and public.
const MAC_KEY_LEN: usize = 64;

/// The fewest octets of a POP Proof Value that [`EncryptedPOP::open_with`] answers for.
const MIN_OPENED_LEN: usize = 16;

/// The most octets of an encrypted POP Proof Value that [`EncryptedPOP::open_with`] decrypts.
const MAX_ENCRYPTED_LEN: usize = 256;

/// A server's challenge to whoever asks a certificate for a key that cannot sign: the POP Proof
/// Value, which only the holder of the private key can read, **for one certification request**.
///
/// 1. The server makes one for each request, which is taken as it was received
///    ([`PKIData::requests_as_received`]), encrypts [`value`](Self::value) to the
///    [key in the request](Self::subject_public_key_info) with an
///    [`EnvelopedDataBuilder`](crate::cms::EnvelopedDataBuilder) or an
///    [`AuthEnvelopedDataBuilder`](crate::cms::AuthEnvelopedDataBuilder), for the one recipient
///    [`recipient_identifier`](Self::recipient_identifier), and answers with
///    [`PKIResponseBuilder::add_pop_challenge`](crate::cmc::PKIResponseBuilder::add_pop_challenge).
/// 2. The client decrypts it ([`EncryptedPOP::open_with`]) and sends the same request again with the
///    proof ([`PKIDataBuilder::add_pop_answers`](crate::cmc::PKIDataBuilder::add_pop_answers)).
/// 3. The server has the challenge again and [verifies](PopAnswers::verify) the answer.
///
/// For step 3 a server keeps the value and the request's octets, with the transaction
/// ([`from_kept_value`](Self::from_kept_value)), or neither, and derives the value again from a key
/// of its own ([`derived`](Self::derived)).
///
/// "Servers SHOULD reject all certification requests contained within a PKIData if any required
/// POP is missing for any element within the PKIData": each request needs its own.
pub struct PopChallenge<'r, 'a> {
    request: &'r WithRaw<'a, TaggedRequest<'a>>,
    key: SubjectPublicKeyInfo<'a>,
    identifier: Option<crate::asn1::OctetString<'a>>,
    id: BodyPartID,
    /// `id` as the octets of an INTEGER.
    serial: [u8; 5],
    hash: ProofHash,
    value: KeyMaterial<MAC_KEY_LEN>,
}

impl<'r, 'a> PopChallenge<'r, 'a> {
    /// A challenge with a new value of [`POP_VALUE_LEN`] octets from `rng`. `hash` is the witness's
    /// and the HMAC's of the proof; RFC 10004 Section 5.1 requires everyone to support SHA-256.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for a request that is neither a PKCS #10 nor a CRMF one, a
    /// CRMF one that [`PKIDataBuilder::add_cert_req_msg`][crm] refuses, or an `rng` of less than
    /// 128 bits of strength, [`PKIXError::NoSignedBytes`] in a [`CMCError::CMS`] for a request that
    /// was not decoded, [`CMCError::InvalidRequestExtensions`] and [`CMCError::RNG`].
    ///
    /// [crm]: crate::cmc::PKIDataBuilder::add_cert_req_msg
    pub fn from_rng(
        request: &'r WithRaw<'a, TaggedRequest<'a>>,
        hash: ProofHash,
        rng: &mut dyn RNG,
    ) -> Result<Self, CMCError> {
        strong(rng.security_strength())?;
        let mut value = Secret::<[u8; POP_VALUE_LEN]>::new();
        rng.next_bytes_exact_out(&mut *value)?;
        Self::new(request, hash, &*value)
    }

    /// The challenge whose value a server has kept since it made it. `request` is the one that was
    /// challenged, decoded from its octets, which are kept with the value, **and not the one that
    /// comes with the answer**: whether that is the same, [`PopAnswers::verify`] finds out. A
    /// value is for one answer: forget it then.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for a value that is not of 32 to 64 octets or is all zero,
    /// and for the request those of [`from_rng`](Self::from_rng).
    pub fn from_kept_value(
        request: &'r WithRaw<'a, TaggedRequest<'a>>,
        hash: ProofHash,
        value: &[u8],
    ) -> Result<Self, CMCError> {
        Self::new(request, hash, value)
    }

    /// The challenge whose value is the MAC of the request's octets under `key`, a key of the
    /// server's for this alone: nothing is kept for a client, and the same call with the request
    /// that comes with the answer gives the value again. Section 6.7 has HMAC-SHA256 for the
    /// example, which is an [`HMACKey`](bouncycastle_digest::hmac::HMACKey) over SHA-256; the key
    /// may be in a device.
    ///
    /// Who has the key can answer every challenge: it is drawn from an RNG, and changed "on a
    /// regular basis", the one before it "kept for a short time afterwards" for the answers that
    /// are on their way. An answer is then verified under each.
    ///
    /// **The value is the same each time**, for one request and one key. An answer verifies for as
    /// long as the key does, as often as it is sent and from whoever sends it, and shows that the
    /// holder of the private key answered once since the key was new. What a copy of it can ask
    /// for is the same certificate again. A nonce of the server's in the MAC would change nothing,
    /// being sent back by the client and so copied with the rest; a server that is to take each
    /// answer once has to remember something: the value, the nonce or the key it has certified.
    ///
    /// # Errors
    /// [`CMCError::InvalidForCreation`] for a `key` of less than 128 bits of strength, or a MAC
    /// that is all zero or not whole, as a device that failed may leave it, and for the request
    /// those of [`from_rng`](Self::from_rng).
    pub fn derived<K: MACGenerationKey<POP_VALUE_LEN> + KeyStrength + ?Sized>(
        request: &'r WithRaw<'a, TaggedRequest<'a>>,
        hash: ProofHash,
        key: &K,
    ) -> Result<Self, CMCError> {
        strong(key.security_strength())?;
        let mut value = Secret::<[u8; POP_VALUE_LEN]>::new();
        if key.mac_out(request.raw, &mut value) != POP_VALUE_LEN {
            return Err(CMCError::InvalidForCreation("the key gave a part of a MAC"));
        }
        Self::new(request, hash, &*value)
    }

    fn new(
        request: &'r WithRaw<'a, TaggedRequest<'a>>,
        hash: ProofHash,
        value: &[u8],
    ) -> Result<Self, CMCError> {
        if request.raw.is_empty() {
            return Err(PKIXError::NoSignedBytes.into());
        }
        if let TaggedRequest::crm(request) = &request.value {
            check_crm(request)?;
        }
        let Some(requested) = requested_key(&request.value)? else {
            return Err(CMCError::InvalidForCreation(
                "a challenge is for the key of a PKCS #10 or a CRMF request",
            ));
        };
        if !(POP_VALUE_LEN..=MAC_KEY_LEN).contains(&value.len())
            || value.iter().fold(0, |all, octet| all | octet) == 0
        {
            return Err(CMCError::InvalidForCreation(
                "a POP Proof Value is of 32 to 64 octets, and not all zero",
            ));
        }
        let id = request.value.body_part_id()?;
        let mut serial = [0; 5];
        if let Some(octets) = serial.last_chunk_mut() {
            *octets = id.0.to_be_bytes();
        }
        Ok(PopChallenge {
            request,
            key: requested.key,
            identifier: requested.identifier,
            id,
            serial,
            hash,
            value: mac_key(value)?,
        })
    }

    /// The request that is challenged.
    pub fn request(&self) -> &'r WithRaw<'a, TaggedRequest<'a>> {
        self.request
    }

    /// The POP Proof Value: a secret, to encrypt and, by a server that keeps it, to store.
    pub fn value(&self) -> &[u8] {
        self.value.ref_to_bytes()
    }

    /// The key to encrypt the value to, **and to no other**: what the answer shows is possession of
    /// the key it was encrypted to.
    pub fn subject_public_key_info(&self) -> &SubjectPublicKeyInfo<'a> {
        &self.key
    }

    /// How the one recipient of the encrypted value is named: by the subject key identifier if the
    /// request asks for that extension, and otherwise with "the IssuerName ... encoded as NULL and
    /// the SerialNumber as the bodyPartID". A `Name` has no NULL: it is the empty one, as the
    /// "NULL-DN" of the examples in Appendix B.
    ///
    /// # Errors
    /// None: every [`BodyPartID`] is an INTEGER.
    pub fn recipient_identifier(&self) -> Result<RecipientIdentifier<'_>, CMCError> {
        if let Some(identifier) = &self.identifier {
            return Ok(SignerIdentifier::SubjectKeyIdentifier(identifier.clone()));
        }
        // The fewest octets, the first bit of them being the sign's.
        let mut octets = self.serial.as_slice();
        while let [0, rest @ ..] = octets
            && rest.first().is_some_and(|next| next & 0x80 == 0)
        {
            octets = rest;
        }
        Ok(SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: Name(SequenceOf::from_slice(&[])),
            serial_number: Int::new(octets)?,
        }))
    }

    pub(in crate::cmc) fn body_part_id(&self) -> BodyPartID {
        self.id
    }

    pub(in crate::cmc) fn hash(&self) -> NamedHash {
        self.hash.named()
    }

    /// Refuses a `cms` that is not the value encrypted to this request's key alone, as far as that
    /// shows.
    pub(in crate::cmc) fn check_encrypted(&self, cms: &ContentInfo<'_>) -> Result<(), CMCError> {
        let recipient = self.recipient_identifier()?;
        let (found, content_type, sole) = if cms.content_type == ID_CT_AUTH_ENVELOPED_DATA {
            let data = cms.auth_enveloped_data()?;
            let content_type = data.auth_encrypted_content_info.content_type.clone();
            (data.recipient_for(&recipient), content_type, sole_recipient(data.recipients()))
        } else {
            let data = cms.enveloped_data()?;
            let content_type = data.encrypted_content_info.content_type.clone();
            (data.recipient_for(&recipient), content_type, sole_recipient(data.recipients()))
        };
        if found.is_err() || sole.is_err() || content_type != ID_DATA {
            return Err(CMCError::InvalidForCreation(
                "a POP Proof Value is id-data, encrypted to the recipient of the challenge alone",
            ));
        }
        Ok(())
    }

    /// The witness, at the front of `out`.
    pub(in crate::cmc) fn witness_out(&self, out: &mut [u8; MAX_MAC_LEN]) -> usize {
        self.hash().digest_out(self.value(), out)
    }
}

/// `Debug` shows neither the value nor the request.
impl core::fmt::Debug for PopChallenge<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PopChallenge")
            .field("body_part_id", &self.id)
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

/// The answers to a server's challenges in one message, for [`verify`](Self::verify) to go through.
///
/// Where the challenges come in the order of the requests in the message, as
/// [`PKIData::requests_as_received`] gives them, and the answers are in the same order, as
/// [`PKIDataBuilder::add_pop_answers`][add] writes them, verifying them all goes over the message
/// once. Any other order is allowed for and limited, since the sender chooses it: what is out of
/// order, or is not there, is searched for, and after 16 MB gone over, as for about 450 answers in
/// the reverse order, there is [`CMCError::TooManyBodyParts`].
///
/// **How many requests a server takes in a message is its own to limit**, by the length of the
/// message before it decodes it, or by their count before it challenges the first: each costs it an
/// encryption to a public key, and the sender need not show who they are.
///
/// [add]: crate::cmc::PKIDataBuilder::add_pop_answers
pub struct PopAnswers<'a> {
    requests: Search<'a>,
    controls: Search<'a>,
    /// The octets that may still be read.
    left: u64,
}

/// The octets that are read beyond one pass before there are too many.
const MAX_SEARCHED: u64 = 1 << 24;

/// What the [`DecryptedPOP`]s among these controls are about.
struct AnsweredIDs<'c, 'a>(&'c SequenceOf<'a, TaggedAttribute<'a>>);

impl Members for AnsweredIDs<'_, '_> {
    fn count(&self) -> usize {
        self.0.iter().flatten().filter(|c| c.attr_type == DecryptedPOP::ATTR_TYPE).count()
    }

    fn for_each_number(
        &self,
        each: &mut dyn FnMut(BodyPartID) -> Result<(), CMCError>,
    ) -> Result<(), CMCError> {
        for control in self.0.iter() {
            #[cfg(test)]
            crate::cmc::body_part::tests::count_a_read();
            if let Some(answer) = control?.value::<DecryptedPOP<'_>>()? {
                each(answer.body_part_id)?;
            }
        }
        Ok(())
    }
}

/// Reads the next control, and if it is a [`DecryptedPOP`], of its value only what it is about:
/// what else a control has may be long, and is not gone over for each search.
fn answered_id(reader: &mut SliceReader<'_>) -> Result<Option<BodyPartID>, Error> {
    reader.read_sequence(|control| {
        control.read::<BodyPartID>()?;
        let answer = control.read::<OID<'_>>()? == DecryptedPOP::ATTR_TYPE;
        let id = answer.then(|| {
            control.read_set(|values| {
                let id = values.read_sequence(first_member)?;
                values.read_contents()?;
                Ok(id)
            })
        });
        control.read_contents()?;
        id.transpose()
    })
}

impl<'a> PopAnswers<'a> {
    /// Reads all the answers in `message`.
    ///
    /// # Errors
    /// [`CMCError::RepeatedControl`], with the number of the second, for two proofs for one
    /// request, and [`CMCError::ReservedBodyPartID`] for one that is for the number 0;
    /// [`CMCError::TooManyBodyParts`] for more than 4096 whose requests' numbers do not ascend;
    /// those of [`PKIData::controls`] and [`PKIData::check_body_part_ids`]; and
    /// [`PKIXError::NoSignedBytes`] in a [`CMCError::CMS`] for a message that was not decoded.
    pub fn read(message: &PKIData<'a>) -> Result<Self, CMCError> {
        message.check_body_part_ids()?;
        // For its errors, which have the number of the control.
        drop(message.controls::<DecryptedPOP<'_>>()?);
        check_distinct(&AnsweredIDs(&message.control_sequence)).map_err(|e| match e {
            CMCError::RepeatedBodyPartID(id) => {
                let answers = message.control_sequence.iter().flatten().filter(|control| {
                    let answer = control.value::<DecryptedPOP<'_>>();
                    answer.is_ok_and(|answer| answer.is_some_and(|a| a.body_part_id == id))
                });
                answers.last().map_or(e, |second| CMCError::RepeatedControl(second.body_part_id))
            }
            e => e,
        })?;
        let (requests, controls) = (&message.req_sequence.value, &message.control_sequence);
        let (Some(requests), Some(controls)) = (Search::new(requests), Search::new(controls))
        else {
            return Err(PKIXError::NoSignedBytes.into());
        };
        let left = requests.octets().saturating_add(controls.octets()).saturating_add(MAX_SEARCHED);
        Ok(PopAnswers { requests, controls, left })
    }

    /// Verifies that the message has the proof of possession for **the request that was
    /// challenged**: a [`DecryptedPOP`] for that request, which is in the message again under the
    /// same number and, to the octet, as it was. An answer about one request proves nothing of
    /// another, for another key, subject or extensions, and is refused if the request has changed.
    ///
    /// What it shows, and what not, is in [`ProvedPossession`]. "Servers SHOULD reject all
    /// certification requests contained within a PKIData if any required POP is missing": the
    /// requests of the message that were not challenged are for the caller to see.
    ///
    /// # Errors
    /// With the number of the request: [`CMCError::ChallengedRequestChanged`] if the message does
    /// not have it as it was challenged, [`CMCError::NoDecryptedPOP`], and
    /// [`CMCError::DecryptedPOPRefused`] if the proof does not verify or is by another algorithm
    /// than the challenge asked for. [`CMCError::TooManyBodyParts`] if too much was searched for
    /// out of order, and then for every later challenge. "If the values do not match, the server
    /// MUST NOT issue the certificate."
    pub fn verify<'r, 'c>(
        &mut self,
        challenge: &PopChallenge<'r, 'c>,
    ) -> Result<ProvedPossession<'r, 'c>, CMCError> {
        let (id, request) = (challenge.id, challenge.request);
        let again = self.requests.find(&mut self.left, &mut |reader| {
            let (raw, number) = reader.read_with_raw(TaggedRequest::read_number)?;
            Ok((number == id).then_some(raw))
        })?;
        if again != Some(request.raw) {
            return Err(CMCError::ChallengedRequestChanged(id));
        }
        let answer = self.controls.find(&mut self.left, &mut |reader| {
            let mut control = reader.clone();
            if answered_id(reader)? != Some(id) {
                return Ok(None);
            }
            control.read::<TaggedAttribute<'a>>()?.value::<DecryptedPOP<'a>>()
        })?;
        let answer = answer.ok_or(CMCError::NoDecryptedPOP(id))?;
        let hash = challenge.hash();
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let len = hash.hmac_out(&mut challenge.value.clone(), request.raw, &mut mac)?;
        if NamedHash::hmac(&answer.the_pop_alg_id).ok() != Some(hash)
            || !answer.the_pop_matches(mac.get(..len).unwrap_or_default())
        {
            return Err(CMCError::DecryptedPOPRefused(id));
        }
        Ok(ProvedPossession { id, request })
    }
}

impl core::fmt::Debug for PopAnswers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PopAnswers").finish_non_exhaustive()
    }
}

/// A certification request whose [`PopChallenge`] was answered: someone who has the private key
/// made the proof, **for this request**, its key, subject and extensions.
///
/// It is not known who that is, nor that it is who sent the message: whoever has seen an answer can
/// send the request and the proof again, among other controls. An identity proof with a POP link in
/// the request, or the signature or MAC on the message, is what ties the two together.
///
/// An RA that has one of these may say so to its CA, by [`body_part_id`](Self::body_part_id) in an
/// [`LraPopWitness`](crate::cmc::LraPopWitness).
#[derive(Clone, Copy)]
pub struct ProvedPossession<'r, 'a> {
    id: BodyPartID,
    request: &'r WithRaw<'a, TaggedRequest<'a>>,
}

impl<'r, 'a> ProvedPossession<'r, 'a> {
    /// The request.
    pub fn request(&self) -> &'r TaggedRequest<'a> {
        &self.request.value
    }

    /// The request's number, in both messages.
    pub fn body_part_id(&self) -> BodyPartID {
        self.id
    }
}

impl core::fmt::Debug for ProvedPossession<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvedPossession").field("body_part_id", &self.id).finish_non_exhaustive()
    }
}

/// How a client knows that the certification request in an [`EncryptedPOP`] is its own. **To answer
/// for another's is to prove that one's key is in it**: anyone can put a public key in a request
/// with their own name, and pass the server's challenge on to who has the private key.
#[derive(Clone, Copy, Debug)]
pub enum OwnRequest<'s, 'a> {
    /// It is, to the octet, the one of its number in this message, which the client sent.
    SentIn(&'s PKIData<'a>),
    /// The client has kept no copy, and the caller has looked at the request's key, subject and
    /// extensions.
    CheckedByCaller,
}

/// A challenge that the client could decrypt and that has the right witness, from
/// [`EncryptedPOP::open_with`]. [`PKIDataBuilder::add_pop_answers`][add] answers it.
///
/// [add]: crate::cmc::PKIDataBuilder::add_pop_answers
pub struct OpenedPopChallenge<'c, 'a> {
    encrypted: &'c EncryptedPOP<'a>,
    id: BodyPartID,
    mac: NamedHash,
    value: KeyMaterial<MAC_KEY_LEN>,
}

impl<'c, 'a> OpenedPopChallenge<'c, 'a> {
    /// The request that the challenge is about.
    pub fn request(&self) -> &'c WithRaw<'a, TaggedRequest<'a>> {
        &self.encrypted.request
    }

    pub(in crate::cmc) fn body_part_id(&self) -> BodyPartID {
        self.id
    }

    /// Calls `f` with the answer.
    pub(in crate::cmc) fn with_answer<T>(
        &self,
        f: impl FnOnce(&DecryptedPOP<'_>) -> Result<T, CMCError>,
    ) -> Result<T, CMCError> {
        let mut mac = [0; MAX_MAC_LEN];
        let raw = self.encrypted.request.raw;
        let len = self.mac.hmac_out(&mut self.value.clone(), raw, &mut mac)?;
        f(&DecryptedPOP {
            body_part_id: self.id,
            the_pop_alg_id: self.encrypted.the_pop_alg_id.clone(),
            the_pop: crate::asn1::OctetString::new(mac.get(..len).unwrap_or_default()),
        })
    }
}

/// `Debug` shows neither the value nor the request.
impl core::fmt::Debug for OpenedPopChallenge<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedPopChallenge").field("body_part_id", &self.id).finish_non_exhaustive()
    }
}

impl<'a> EncryptedPOP<'a> {
    /// [`open_with`](Self::open_with) with the content-encryption algorithms of
    /// [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// Those of [`open_with`](Self::open_with).
    #[cfg(feature = "aes")]
    pub fn open<U, Kind>(
        &self,
        own: OwnRequest<'_, '_>,
        unwrapper: &U,
        scratch: &mut [u8],
    ) -> Result<OpenedPopChallenge<'_, 'a>, CMCError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.open_with(own, unwrapper, &AESInputDecryptorProvider::new(), scratch)
    }

    /// Decrypts the POP Proof Value with `unwrapper`, over the private key of the request, which
    /// may be in a device, and compares its hash with the witness. `scratch` is as
    /// [`ContentInfo::from_ber`] has it: empty will do for a server that writes the encrypted
    /// value's strings whole.
    ///
    /// **Open no challenge but from a response that verified**: to open one is to decrypt what
    /// somebody sent, and to answer it is to say so. All that can go wrong from the decryption on
    /// is one error, so that an answer tells nobody which it was. In its place a value that did not
    /// decrypt has as many zeros hashed as its encryption has octets, which with a padding is more
    /// than the value has, and one that was not tried, for its recipients or its form, has none:
    /// the time is near and not the same. Tell the server no more than the
    /// [`fail_info`](CMCError::fail_info): "the client MUST abort the enrollment process ... by
    /// sending a request containing an Extended CMC Status Info or a CMC Status Info control with
    /// CMCFailInfo value of popFailed".
    ///
    /// # Errors
    /// With the number of the request: [`CMCError::ChallengeNotForOwnRequest`];
    /// [`CMCError::ChallengeAlgorithm`] for a hash of the witness or a MAC of the proof that is not
    /// one of [`ProofHash`]'s, **KMAC and SHAKE among them**, before anything is decrypted; and
    /// [`CMCError::ChallengeRefused`] if the value does not decrypt, for whatever reason, is of
    /// less than 16 octets or of more than 256 encrypted, has more recipients than one, or does not
    /// have the hash that the witness is.
    pub fn open_with<U, P, Kind>(
        &self,
        own: OwnRequest<'_, '_>,
        unwrapper: &U,
        provider: &P,
        scratch: &mut [u8],
    ) -> Result<OpenedPopChallenge<'_, 'a>, CMCError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider + InputAEADDecryptorProvider,
    {
        let id = self.request.value.body_part_id()?;
        if self.request.raw.is_empty() {
            return Err(PKIXError::NoSignedBytes.into());
        }
        if let OwnRequest::SentIn(message) = own
            && message.request_as_received(id)?.is_none_or(|sent| sent.raw != self.request.raw)
        {
            return Err(CMCError::ChallengeNotForOwnRequest(id));
        }
        let hash = NamedHash::hash(&self.witness_alg_id);
        let hash = hash.map_err(|_| CMCError::ChallengeAlgorithm(id))?;
        let mac = NamedHash::hmac(&self.the_pop_alg_id);
        let mac = mac.map_err(|_| CMCError::ChallengeAlgorithm(id))?;

        let mut value = Secret::<[u8; MAX_ENCRYPTED_LEN]>::new();
        let decrypted = self.decrypt_out(unwrapper, provider, scratch, &mut value);
        // Nothing is left of a value that did not decrypt: as many zeros are hashed.
        let (len, decrypted) = match decrypted {
            Ok(len) => (len, true),
            Err(len) => (len, false),
        };
        let value = value.get(..len).unwrap_or_default();
        let mut witness = [0; MAX_MAC_LEN];
        let witness_len = hash.digest_out(value, &mut witness);
        let matches = self.witness_matches(witness.get(..witness_len).unwrap_or_default());
        if !(matches & decrypted & (len >= MIN_OPENED_LEN)) {
            return Err(CMCError::ChallengeRefused(id));
        }
        let value = mac_key(value.get(..MAC_KEY_LEN).unwrap_or(value))?;
        Ok(OpenedPopChallenge { encrypted: self, id, mac, value })
    }

    /// Decrypts the value to the front of `out` and gives its length, or for an error that of its
    /// encryption, and `out` is then all zero.
    fn decrypt_out<U, P, Kind>(
        &self,
        unwrapper: &U,
        provider: &P,
        scratch: &mut [u8],
        out: &mut [u8; MAX_ENCRYPTED_LEN],
    ) -> Result<usize, usize>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider + InputAEADDecryptorProvider,
    {
        let encoded = self.cms.content.raw();
        let (result, encrypted) = if self.cms.content_type == ID_ENVELOPED_DATA {
            let Ok(data) = EnvelopedData::from_ber(encoded, scratch) else { return Err(0) };
            let Ok(recipient) = sole_recipient(data.recipients()) else { return Err(0) };
            let info = &data.encrypted_content_info;
            if info.content_type != ID_DATA {
                return Err(0);
            }
            let result = data.decrypt_with_out(&recipient, unwrapper, provider, out);
            (result, info.encrypted_content.as_ref().map_or(0, |octets| octets.as_bytes().len()))
        } else if self.cms.content_type == ID_CT_AUTH_ENVELOPED_DATA {
            let Ok(data) = AuthEnvelopedData::from_ber(encoded, scratch) else { return Err(0) };
            let Ok(recipient) = sole_recipient(data.recipients()) else { return Err(0) };
            let info = &data.auth_encrypted_content_info;
            if info.content_type != ID_DATA {
                return Err(0);
            }
            let result = data.decrypt_with_out(&recipient, unwrapper, provider, out);
            (result, info.encrypted_content.as_ref().map_or(0, |octets| octets.as_bytes().len()))
        } else {
            return Err(0);
        };
        result.map_err(|_| encrypted.min(MAX_ENCRYPTED_LEN))
    }
}

/// Refuses what is not as strong as the weakest key that may be made.
fn strong(strength: SecurityStrength) -> Result<(), CMCError> {
    if strength < SecurityStrength::_128bit {
        return Err(CMCError::InvalidForCreation(
            "a POP Proof Value is drawn from an RNG, or derived with a key, of 128 bits or more",
        ));
    }
    Ok(())
}

/// A POP Proof Value, or its first 64 octets, as the HMAC's key.
fn mac_key(value: &[u8]) -> Result<KeyMaterial<MAC_KEY_LEN>, CMCError> {
    let key = KeyMaterial::from_bytes_as_type(value, KeyType::MACKey);
    key.map_err(|e| PKIXError::MAC(e.into()).into())
}

/// The one recipient of `infos`, and for key agreement the one key in it: to give the value to
/// anyone else is to let them answer.
fn sole_recipient<'a>(
    mut infos: SetOfIter<'a, RecipientInfo<'a>>,
) -> Result<Recipient<'a>, CMSError> {
    let (Some(info), None) = (infos.next(), infos.next()) else {
        return Err(CMSError::UnsupportedRecipient);
    };
    let info = match info? {
        RecipientInfo::KeyAgree(info) => info,
        info => return Ok(info.into()),
    };
    let mut keys = info.recipient_encrypted_keys.iter();
    let (Some(key), None) = (keys.next(), keys.next()) else {
        return Err(CMSError::UnsupportedRecipient);
    };
    let key = key?;
    Ok(Recipient::key_agree(info, key))
}
