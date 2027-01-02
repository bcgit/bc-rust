//! Possession of a key that cannot sign, shown by decrypting a number: RFC 9810 Section
//! 5.2.8.3.3.

use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{KeyStrength, MACGenerationKey};
use bouncycastle_core::traits::{RNG, RNGExt};
use bouncycastle_utils::ct::{ct_eq_bytes, ct_eq_zero_bytes};
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::{
    Config, Int, OctetString, SequenceOf, SequenceOfIter, decode_from_slice, encode_to_slice,
};
use crate::cmp::body::{Challenge, PKIBody, Rand};
use crate::cmp::encrypted;
use crate::cmp::error::CMPError;
use crate::cmp::header::Pvno;
use crate::cmp::message::PKIMessage;
use crate::cmp::status::PKIFailureInfo;
use crate::cms::{
    CMSError, EnvelopedDataBuilder, IssuerAndSerialNumber, RecipientIdentifier,
    RecipientKeyUnwrapper, SignerIdentifier, sole_recipient,
};
use crate::crmf::{CertReqMsg, POPOPrivKey, ProofOfPossession, SubsequentMessage};
#[cfg(feature = "aes")]
use crate::operator::aes::AESInputDecryptorProvider;
use crate::operator::mac::{MAX_MAC_LEN, NamedHash};
use crate::operator::oid::ID_SHA256;
use crate::operator::{InputDecryptorProvider, OutputEncryptor};
use crate::x509::{AlgorithmIdentifier, Certificate, GeneralName, Name, SubjectPublicKeyInfo};

/// The octets of the number of a [`PopChallenge`].
pub const POP_NUMBER_LEN: usize = 32;

/// The octets of a SHA-256 hash, the witness's.
const WITNESS_LEN: usize = 32;

/// The most octets of a [`Rand`], or of its encryption under a content-encryption algorithm.
const MAX_RAND_LEN: usize = 1024;

/// The most octets of a number that is sent back.
const MAX_ANSWER_LEN: usize = 128;

/// The start of what the MAC of [`PopChallenge::derived`] is over, so that the key gives no other
/// use of it a value.
const DERIVED_LABEL: &[u8; 32] = b"bouncycastle cmp popdecc number ";

fn refused(fail_info: u32, what: &'static str) -> CMPError {
    CMPError::Validation { fail_info, what }
}

/// The CA's or RA's challenge to whoever asks a certificate for a key that cannot sign: a random
/// number, which only the holder of the private key can read, **for one request**, whose proof of
/// possession is `challengeResp`.
///
/// 1. The server makes one for each request of the message that asks for it by `challengeResp`, and
///    for no other, and sends the [challenges](Self::challenge), in the order of those requests, in
///    a `popdecc`.
/// 2. The client [opens](PopChallenges) them and sends the numbers back in a `popdecr`.
/// 3. The server has its challenges again and [verifies](Self::verify_answers) the answer. What is
///    then shown is that someone who has the private keys of these requests has answered, in the
///    operation that the message is of; that it is the one who asked follows from the protection
///    of the two messages, which is the caller's to compare.
///
/// For step 3 the server keeps the request, which the answer does not have in it, and with it the
/// [`number`](Self::number), a secret, for [`from_kept_number`](Self::from_kept_number), or no
/// secret, and [derives](Self::derived) the number again. **A challenge is for one answer**,
/// whether it was right or wrong: the operation is over if it was wrong.
pub struct PopChallenge<'r, 'a> {
    request: &'r CertReqMsg<'a>,
    key: &'r SubjectPublicKeyInfo<'a>,
    number: Secret<[u8; POP_NUMBER_LEN]>,
    witness: [u8; WITNESS_LEN],
}

impl<'r, 'a> PopChallenge<'r, 'a> {
    /// A challenge with a new number from `rng`.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badPOP` for a request whose proof of possession is not
    /// `challengeResp`, and with `badCertTemplate` for one without a public key,
    /// [`CMPError::InvalidForCreation`] for an `rng` of less than 128 bits of strength, and
    /// [`CMPError::RNG`].
    pub fn from_rng(request: &'r CertReqMsg<'a>, rng: &mut dyn RNG) -> Result<Self, CMPError> {
        strong(rng.security_strength())?;
        let mut number = Secret::<[u8; POP_NUMBER_LEN]>::new();
        rng.next_bytes_exact_out(&mut *number).map_err(CMPError::RNG)?;
        Self::new(request, number)
    }

    /// The challenge whose [`number`](Self::number) a server has kept since it made it, with the
    /// `request` that it was for.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] for a number that is all zero, and for the request those of
    /// [`from_rng`](Self::from_rng).
    pub fn from_kept_number(
        request: &'r CertReqMsg<'a>,
        number: &[u8; POP_NUMBER_LEN],
    ) -> Result<Self, CMPError> {
        let mut kept = Secret::<[u8; POP_NUMBER_LEN]>::new();
        kept.copy_from_slice(number);
        Self::new(request, kept)
    }

    /// The challenge whose number is a MAC under `key`, a key of the server's for this alone, of
    /// `message`, the one that `request` came in, of the request and of its `position` among all the
    /// requests of the message, from 0: the same call gives the number again, so that no secret has
    /// to be kept for a client. **The message has to be**, and as it was received: the answer has the
    /// numbers in it and nothing of the request. The key may be in a device.
    ///
    /// A `request` that is not in `message`, or not in that `position`, is not noticed. Two requests
    /// of a message may be the same octets, and the position is then what gives each its own number.
    ///
    /// Who has the key can answer every challenge: it is drawn from an RNG, and changed from time
    /// to time. The number is the same each time for one message, so that what keeps an answer from
    /// being used twice is that an operation is over when it has been answered, and that the
    /// message is not taken again ([`Transaction`](crate::cmp::lightweight::Transaction)).
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] for a `key` of less than 128 bits of strength, or a MAC
    /// that is all zero or not whole, as a device that failed may leave it,
    /// [`PKIXError::NoSignedBytes`] in a [`CMPError::PKIX`] for a message or a request that was not
    /// decoded, and for the request those of [`from_rng`](Self::from_rng).
    pub fn derived<K: MACGenerationKey<POP_NUMBER_LEN> + KeyStrength + ?Sized>(
        message: &PKIMessage<'_>,
        request: &'r CertReqMsg<'a>,
        position: usize,
        key: &K,
    ) -> Result<Self, CMPError> {
        strong(key.security_strength())?;
        // The label, the hashes of the header, which has the transaction in it, of the body and of
        // the request, and the position, which tells this challenge from that of an equal request.
        let mut input = [[0; WITNESS_LEN]; 5];
        input[0] = *DERIVED_LABEL;
        for (to, from) in input[4].iter_mut().rev().zip(position.to_le_bytes()) {
            *to = from;
        }
        let (header, body) = message.raw_parts();
        for (octets, hash) in [header, body, request.cert_req.raw].iter().zip(&mut input[1..4]) {
            if octets.is_empty() {
                return Err(PKIXError::NoSignedBytes.into());
            }
            *hash = sha256(octets);
        }
        let mut number = Secret::<[u8; POP_NUMBER_LEN]>::new();
        if key.mac_out(input.as_flattened(), &mut number) != POP_NUMBER_LEN {
            return Err(CMPError::InvalidForCreation("the key gave a part of a MAC"));
        }
        Self::new(request, number)
    }

    fn new(
        request: &'r CertReqMsg<'a>,
        mut number: Secret<[u8; POP_NUMBER_LEN]>,
    ) -> Result<Self, CMPError> {
        let (Some(ProofOfPossession::KeyEncipherment(proof))
        | Some(ProofOfPossession::KeyAgreement(proof))) = &request.popo
        else {
            return Err(refused(PKIFailureInfo::badPOP, "the proof is not by a challenge"));
        };
        if !matches!(proof, POPOPrivKey::SubsequentMessage(SubsequentMessage::challengeResp)) {
            return Err(refused(PKIFailureInfo::badPOP, "the proof is not by a challenge"));
        }
        let key = request.cert_template().public_key.as_ref();
        let key = key.ok_or(refused(PKIFailureInfo::badCertTemplate, "no public key"))?;
        if ct_eq_zero_bytes(&*number) {
            return Err(CMPError::InvalidForCreation("the number is all zero"));
        }
        // Positive, and as an INTEGER never of fewer octets.
        number[0] = number[0] & 0x7F | 0x40;
        let mut encoded = Secret::<[u8; POP_NUMBER_LEN + 2]>::new();
        let witness = sha256(encode_to_slice(&Int::new(&*number)?, &mut *encoded)?);
        Ok(PopChallenge { request, key, number, witness })
    }

    /// The request that is challenged.
    pub fn request(&self) -> &'r CertReqMsg<'a> {
        self.request
    }

    /// The key of the request, to encrypt to, **and to no other**: what the answer shows is
    /// possession of the key that the number was encrypted to.
    pub fn subject_public_key_info(&self) -> &'r SubjectPublicKeyInfo<'a> {
        self.key
    }

    /// The number: a secret until it has come back, for a server that keeps it.
    pub fn number(&self) -> &[u8; POP_NUMBER_LEN] {
        &self.number
    }

    /// The `Challenge` for a `popdecc` whose `pvno` is `cmp2021`, the number encrypted for the key
    /// of the request by `add_recipient`, which is as
    /// [`CertResponse::accepted_encrypted`](crate::cmp::CertResponse::accepted_encrypted) has it
    /// and is given "a NULL-DN as issuer and the certReqId as serialNumber" for the recipient.
    /// `sender` is the sender of the `popdecc`, as in its header: the client refuses another's, and
    /// the NULL-DN.
    /// The witness is the SHA-256 hash of the number, as a DER INTEGER.
    ///
    /// # Errors
    /// [`CMPError::InvalidForCreation`] if `add_recipient` added none, another or a second
    /// recipient, or for a `sender` too long to be read by a client here, of about 950 octets;
    /// [`CMPError::ASN1`] if `scratch` or `out` is too small; and the builder's, the encryptor's
    /// and the wrapper's.
    pub fn challenge<'c, E: OutputEncryptor>(
        &'c self,
        sender: &GeneralName<'_>,
        encryptor: E,
        add_recipient: impl FnOnce(
            &mut EnvelopedDataBuilder<'_, E>,
            &RecipientIdentifier<'_>,
        ) -> Result<(), CMSError>,
        scratch: &mut [u8],
        out: &'c mut [u8],
    ) -> Result<Challenge<'c>, CMPError> {
        let mut rand = Secret::<[u8; MAX_RAND_LEN]>::new();
        let rand = self.rand_out(sender, &mut rand)?;
        let rid = self.recipient_identifier();
        let data = encrypted::encrypt_out(rand, &rid, encryptor, add_recipient, scratch, out)?;
        Ok(Challenge { encrypted_rand: Some(data), ..self.unencrypted() })
    }

    /// As [`challenge`](Self::challenge), with `out` made the length it needs.
    ///
    /// # Errors
    /// Those of [`challenge`](Self::challenge), less those for a short buffer.
    #[cfg(feature = "alloc")]
    pub fn challenge_vec_backed<'c, E: OutputEncryptor>(
        &'c self,
        sender: &GeneralName<'_>,
        encryptor: E,
        add_recipient: impl FnOnce(
            &mut EnvelopedDataBuilder<'_, E>,
            &RecipientIdentifier<'_>,
        ) -> Result<(), CMSError>,
        out: &'c mut alloc::vec::Vec<u8>,
    ) -> Result<Challenge<'c>, CMPError> {
        let mut rand = Secret::<[u8; MAX_RAND_LEN]>::new();
        let rand = self.rand_out(sender, &mut rand)?;
        let rid = self.recipient_identifier();
        let data = encrypted::encrypt_vec_backed(rand, &rid, encryptor, add_recipient, out)?;
        Ok(Challenge { encrypted_rand: Some(data), ..self.unencrypted() })
    }

    /// The `Challenge` for a `popdecc` whose `pvno` is `cmp2000`, the deprecated form: the octets
    /// that `encrypt` writes for the [`Rand`] it is given, under the key of the request. How, RFC
    /// 9810 leaves to the "private key type", and nothing in the message says it. A [`Rand`] has to
    /// fit the key, name and all: an RSA-2048 key takes 190 octets with OAEP and SHA-256.
    ///
    /// # Errors
    /// Those of `encrypt`, [`CMPError::InvalidForCreation`] if it wrote nothing or zeros, and for
    /// `sender` as [`challenge`](Self::challenge).
    pub fn challenge_cmp2000<'c>(
        &'c self,
        sender: &GeneralName<'_>,
        encrypt: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, PKIXError>,
        out: &'c mut [u8],
    ) -> Result<Challenge<'c>, CMPError> {
        let mut rand = Secret::<[u8; MAX_RAND_LEN]>::new();
        let rand = self.rand_out(sender, &mut rand)?;
        out.fill(0);
        let len = encrypt(rand, out)?;
        let encrypted = out.get(..len).unwrap_or_default();
        if ct_eq_zero_bytes(encrypted) {
            return Err(CMPError::InvalidForCreation("nothing was encrypted"));
        }
        Ok(Challenge { challenge: OctetString::new(encrypted), ..self.unencrypted() })
    }

    fn unencrypted(&self) -> Challenge<'_> {
        Challenge {
            owf: Some(AlgorithmIdentifier::new(ID_SHA256)),
            witness: OctetString::new(&self.witness),
            challenge: OctetString::new(&[]),
            encrypted_rand: None,
        }
    }

    fn recipient_identifier(&self) -> RecipientIdentifier<'a> {
        SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: Name(SequenceOf::from_slice(&[])),
            serial_number: self.request.cert_request().cert_req_id.clone(),
        })
    }

    fn rand_out<'s>(
        &self,
        sender: &GeneralName<'_>,
        out: &'s mut [u8; MAX_RAND_LEN],
    ) -> Result<&'s [u8], CMPError> {
        // With room for the padding of a block cipher.
        let room = out.get_mut(..MAX_RAND_LEN - 16).unwrap_or_default();
        let rand = Rand { int: Int::new(&*self.number)?, sender: sender.clone() };
        encode_to_slice(&rand, room)
            .map_err(|_| CMPError::InvalidForCreation("the sender's name is too long"))
    }

    /// Verifies that `message`, whose protection has verified and which the
    /// [`Transaction`](crate::cmp::lightweight::Transaction) has accepted, is the `popdecr` with
    /// the number of **each** of `challenges`, those of the operation, in their order.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badRequest` for a message that is no `popdecr`, and with
    /// `badPOP` for more or fewer numbers than challenges, or a number that is another, without
    /// saying which; [`CMPError::InvalidForCreation`] for no challenges, which would show nothing.
    pub fn verify_answers(
        challenges: &[PopChallenge<'_, '_>],
        message: &PKIMessage<'_>,
    ) -> Result<(), CMPError> {
        let PKIBody::popdecr(numbers) = message.body() else {
            return Err(refused(PKIFailureInfo::badRequest, "not a popdecr"));
        };
        if challenges.is_empty() {
            return Err(CMPError::InvalidForCreation("no challenges"));
        }
        let mut all = numbers.len() == challenges.len();
        for (number, challenge) in numbers.iter().zip(challenges) {
            all &= number.is_ok_and(|n| ct_eq_bytes(n.as_bytes(), &*challenge.number));
        }
        if !all {
            return Err(refused(PKIFailureInfo::badPOP, "not the numbers of the challenges"));
        }
        Ok(())
    }
}

/// `Debug` does not show the number.
impl core::fmt::Debug for PopChallenge<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PopChallenge")
            .field("cert_req_id", &self.request.cert_request().cert_req_id)
            .finish_non_exhaustive()
    }
}

/// The challenges in a `popdecc`, for the client to open one after the other, each with the private
/// key of its request.
///
/// **Who protected the message is the caller's to have established**, and to say: with their
/// certificate for [`read`](Self::read), or with the name of the CA that a secret is shared with for
/// [`read_under_shared_secret`](Self::read_under_shared_secret). Each refuses a message whose header
/// names another `sender`, which no check of the protection by itself notices, and a challenge opens
/// only for the sender that is named in it. Without the first, a CA that the client trusts could pass
/// on another's challenge, under the other's name, and be given the number.
///
/// **Open none but from a message that verified as the CA's or RA's** and that the
/// [`Transaction`](crate::cmp::lightweight::Transaction) has accepted, so that it answers a request
/// of the client's own: "implementations should be very careful about decrypting arbitrary
/// "ciphertext" and revealing recovered "plaintext"" (RFC 9810 Section 8.2). What is returned is
/// the number of a [`Rand`] that has the sender of this message in it, and the witness's.
pub struct PopChallenges<'m, 'a> {
    message: &'m PKIMessage<'a>,
    challenges: SequenceOfIter<'a, Challenge<'a>>,
    /// The hash of the last one, which is the next one's as well if that names none.
    hash: Option<NamedHash>,
}

impl<'m, 'a> PopChallenges<'m, 'a> {
    /// The challenges in `message`, **whose protection has verified with `sender`'s key, `sender`
    /// being a certificate that was validated**: neither is checked here. That the header names
    /// `sender` is, by [`check_header_names`](PKIMessage::check_header_names).
    ///
    /// * After `PKIMessage::verify_signed_by_sender`, `sender` is the certificate it returned; after
    ///   `verify_signed_by_sender_with`, the target of the path.
    /// * After `KemBasedMacVerifier::verify`, it is the certificate that the verifier was made for,
    ///   the holder of `for_certificate`. A holder that `with_holder` put in its place is the
    ///   caller's word: it has to be that certificate, or a copy of it. For a KEM key that is known
    ///   without a certificate it is [`read_under_shared_secret`](Self::read_under_shared_secret),
    ///   with the name of the one who has the key.
    ///
    /// The challenges are in the order of the client's requests: "One Challenge per
    /// encryption or key agreement key certification request" (RFC 9810 Appendix F). `requests` is
    /// how many requests of the client's message have `challengeResp` for their proof of possession;
    /// the others in it, one for a signing key say, are not counted.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badRequest` for a message that is no `popdecc`, and with
    /// `badDataFormat` for more or fewer challenges, or none; [`CMPError::NotProtected`] for a
    /// message without protection; and those of
    /// [`check_header_names`](PKIMessage::check_header_names).
    pub fn read(
        message: &'m PKIMessage<'a>,
        sender: &Certificate<'_>,
        requests: usize,
    ) -> Result<Self, CMPError> {
        message.is_mac_protected()?;
        message.check_header_names(sender)?;
        Self::from_sender(message, requests)
    }

    /// As [`read`](Self::read), for a `message` **whose protection has verified with a secret that
    /// the client shares with `ca` and with nobody else**, which is not checked here: that the
    /// header's `sender` is `ca` is. `ca` is the name that the client knows that CA or RA by, and
    /// not one taken from the message.
    ///
    /// # Errors
    /// Those of [`read`](Self::read), with `badMessageCheck` for another `sender`, and for a `ca`
    /// that is the NULL-DN, which names nobody, and with `wrongIntegrity` for a message whose
    /// protection is no MAC, such as a signed one, which is for [`read`](Self::read).
    pub fn read_under_shared_secret(
        message: &'m PKIMessage<'a>,
        ca: &GeneralName<'_>,
        requests: usize,
    ) -> Result<Self, CMPError> {
        if !message.is_mac_protected()? {
            return Err(refused(PKIFailureInfo::wrongIntegrity, "not protected by a MAC"));
        }
        if !is_same(ca, &message.header().sender) {
            return Err(refused(PKIFailureInfo::badMessageCheck, "the sender is not the CA"));
        }
        Self::from_sender(message, requests)
    }

    fn from_sender(message: &'m PKIMessage<'a>, requests: usize) -> Result<Self, CMPError> {
        let PKIBody::popdecc(challenges) = message.body() else {
            return Err(refused(PKIFailureInfo::badRequest, "not a popdecc"));
        };
        if challenges.is_empty() || challenges.len() != requests {
            return Err(refused(PKIFailureInfo::badDataFormat, "not one challenge a request"));
        }
        Ok(PopChallenges { message, challenges: challenges.iter(), hash: None })
    }

    /// [`open_next_with`](Self::open_next_with) with the content-encryption algorithms of
    /// [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// Those of [`open_next_with`](Self::open_next_with).
    #[cfg(feature = "aes")]
    pub fn open_next<U, Kind>(&mut self, unwrapper: &U) -> Result<PopAnswer, CMPError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.open_next_with(unwrapper, &AESInputDecryptorProvider::new())
    }

    /// Opens the next challenge of a message whose `pvno` is `cmp2021` with `unwrapper`, over the
    /// private key of the request, which may be in a device. The name of the recipient is not
    /// looked at.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badDataFormat` if there is none left or it is not in the form
    /// of the `pvno`, with `badAlg` for a hash that is not SHA-224, SHA-256, SHA-384, SHA-512 or
    /// SHA3-512, or none in the first, and with `badPOP` for **all that can go wrong from the
    /// decryption on**: it does not decrypt, has more recipients than one, is no [`Rand`], is
    /// another sender's or does not have the hash that the witness is. [`CMPError::ASN1`] if the
    /// challenge does not decode.
    pub fn open_next_with<U, P, Kind>(
        &mut self,
        unwrapper: &U,
        provider: &P,
    ) -> Result<PopAnswer, CMPError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider,
    {
        let (challenge, hash) = self.next()?;
        let (Some(data), true, true) = (
            &challenge.encrypted_rand,
            challenge.challenge.as_bytes().is_empty(),
            self.message.header().pvno == Pvno::cmp2021,
        ) else {
            return Err(refused(PKIFailureInfo::badDataFormat, "not in the form of cmp2021"));
        };
        self.opened(&challenge, hash, |out| {
            let recipient = sole_recipient(data.recipients()).ok()?;
            data.decrypt_with_out(&recipient, unwrapper, provider, out).ok()
        })
    }

    /// Opens the next challenge of a message whose `pvno` is `cmp2000`, where it is the octets that
    /// `decrypt` decrypts into the buffer it is given, of 1024 octets and zero, returning the
    /// length. How they are encrypted is not in the message, and has to be known. RFC 9810 lets a
    /// sender shorten a name that the key has no room for: such a one is refused.
    ///
    /// # Errors
    /// Those of [`open_next_with`](Self::open_next_with), an error of `decrypt` being one of the
    /// decryption.
    pub fn open_next_cmp2000(
        &mut self,
        decrypt: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, PKIXError>,
    ) -> Result<PopAnswer, CMPError> {
        let (challenge, hash) = self.next()?;
        let encrypted = challenge.challenge.as_bytes();
        if challenge.encrypted_rand.is_some()
            || encrypted.is_empty()
            || self.message.header().pvno != Pvno::cmp2000
        {
            return Err(refused(PKIFailureInfo::badDataFormat, "not in the form of cmp2000"));
        }
        self.opened(&challenge, hash, |out| decrypt(encrypted, out).ok())
    }

    fn next(&mut self) -> Result<(Challenge<'a>, NamedHash), CMPError> {
        let challenge = self.challenges.next();
        let challenge =
            challenge.ok_or(refused(PKIFailureInfo::badDataFormat, "no challenge is left"))??;
        if let Some(owf) = &challenge.owf {
            self.hash = NamedHash::hash(owf).ok();
        }
        let hash = self
            .hash
            .ok_or(refused(PKIFailureInfo::badAlg, "no hash of the witness that is served"))?;
        Ok((challenge, hash))
    }

    /// The answer, if `decrypt` gives the length of a `Rand` at the front of its buffer and it is
    /// what `challenge` says.
    fn opened(
        &self,
        challenge: &Challenge<'_>,
        hash: NamedHash,
        decrypt: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<PopAnswer, CMPError> {
        let mut rand = Secret::<[u8; MAX_RAND_LEN]>::new();
        let answer = decrypt(&mut *rand).and_then(|len| {
            let rand: Rand<'_> = decode_from_slice(rand.get(..len)?, &Config::BER).ok()?;
            let number = rand.int.as_bytes();
            let mut answer = PopAnswer { number: Secret::new(), len: number.len() };
            answer.number.get_mut(..number.len())?.copy_from_slice(number);
            let mut encoded = Secret::<[u8; MAX_ANSWER_LEN + 3]>::new();
            let encoded = encode_to_slice(&rand.int, &mut *encoded).ok()?;
            let mut witness = [0; MAX_MAC_LEN];
            let witness_len = hash.digest_out(encoded, &mut witness);
            let matches = challenge.witness.as_bytes() == witness.get(..witness_len)?;
            (matches && is_same(&rand.sender, &self.message.header().sender)).then_some(answer)
        });
        answer.ok_or(refused(PKIFailureInfo::badPOP, "the challenge does not open"))
    }
}

impl core::fmt::Debug for PopChallenges<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PopChallenges").finish_non_exhaustive()
    }
}

/// The number of a challenge that was opened, for the `popdecr`:
/// `PKIBody::popdecr(SequenceOf::from_slice(&[answer.number()]))`, with the others of the message
/// in the order of the challenges. It goes to the sender of the challenge and to nobody else.
pub struct PopAnswer {
    /// At its front, the contents of an [`Int`].
    number: Secret<[u8; MAX_ANSWER_LEN]>,
    len: usize,
}

impl PopAnswer {
    /// The number.
    pub fn number(&self) -> Int<'_> {
        Int::from_contents(self.number.get(..self.len).unwrap_or_default())
    }
}

/// `Debug` does not show the number.
impl core::fmt::Debug for PopAnswer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PopAnswer").finish_non_exhaustive()
    }
}

/// Whether `sender`, a message's, is the one that is `named`, and somebody. Either may be in BER.
fn is_same(named: &GeneralName<'_>, sender: &GeneralName<'_>) -> bool {
    match (named, sender) {
        (GeneralName::DirectoryName(named), GeneralName::DirectoryName(sender)) => {
            named.matches_non_empty(sender)
        }
        _ => named == sender,
    }
}

/// Refuses what is not as strong as the weakest key that may be made.
fn strong(strength: SecurityStrength) -> Result<(), CMPError> {
    if strength < SecurityStrength::_128bit {
        return Err(CMPError::InvalidForCreation(
            "the number of a challenge is drawn from an RNG, or derived with a key, of 128 bits",
        ));
    }
    Ok(())
}

fn sha256(data: &[u8]) -> [u8; WITNESS_LEN] {
    let mut hash = [0; MAX_MAC_LEN];
    NamedHash::SHA256.digest_out(data, &mut hash);
    hash.first_chunk().copied().unwrap_or_default()
}
