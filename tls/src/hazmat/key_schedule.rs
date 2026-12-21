//! The key schedule of RFC 9846 Section 7: the three secrets of Section 7.1, what is derived
//! from each, the traffic keys of Section 7.3, the Finished key of Section 4.5.3, the
//! update of Section 7.2 and the exporter of Section 7.5, over the cipher suite's hash `H`.
//!
//! Every Extract and Expand is [`HKDF`]'s, and the Finished MAC is [`HMACKey`]'s. The
//! order of the schedule is in the types: an [`EarlySecret`] becomes a [`HandshakeSecret`],
//! which becomes a [`MainSecret`], each consumed by the step that follows it, and each
//! wiped when it is dropped.
//!
//! # 🚨 Security Considerations 🚨
//!
//! The transcript hashes are the caller's: nothing here knows which messages a hash is
//! over, and a secret derived over the wrong ones is a wrong secret that looks like a right
//! one.
//!
//! Every secret is as strong as the key exchange, capped by the hash, and a traffic key
//! ([`TrafficSecret::key_out`]) carries that strength, not its length's: a suite's AEAD key
//! is made from it with `from_key_material_allow_weak`, and reports it. Under a
//! [`PreSharedKey`] the secrets from the Handshake Secret on are as strong as the weaker of
//! the key and the key exchange: the key is what authenticates the handshake, and it is as
//! strong as the connection it came from.
//!
//! A [`PreSharedKey`] is made from bytes and a strength that the caller states
//! ([`PreSharedKey::from_bytes`]). Nothing here can check the statement: it is to be the
//! strength the key had when it was derived ([`ResumptionSecret::ticket_psk`]), kept beside
//! the bytes wherever they were kept, and whoever could alter the one could alter the other.
//!
//! A secret returned by value is wiped where it comes to rest, not where it was built: the
//! frames these functions ran in are not wiped, but for [`EarlySecret::with_psk`]'s.

use crate::TLSError;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey};
use bouncycastle_digest::hkdf::{HKDF, HKDFParams, hazmat as hkdf_hazmat};
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use core::marker::PhantomData;

/// The longest hash output a secret here is sized for, HKDF's own bound.
pub const MAX_HASH_LEN: usize = 64;

/// The length of a traffic IV for every cipher suite of RFC 9846: Section 5.3's
/// `iv_length`, "the larger of 8 bytes and N_MIN", is 12 for AES-GCM and for
/// ChaCha20-Poly1305.
pub const IV_LEN: usize = 12;

/// The prefix Section 7.1 puts before every label.
const LABEL_PREFIX: &[u8] = b"tls13 ";

/// A secret of the schedule: `Hash.length` bytes.
type SecretBytes = KeyMaterial<MAX_HASH_LEN>;

fn refused(what: &'static str) -> TLSError {
    TLSError::KeySchedule(what)
}

/// The longest `HkdfLabel`: its length, and a label and a context of 255 octets each
/// under their length octets.
pub const MAX_HKDF_LABEL_LEN: usize = 2 + 1 + 255 + 1 + 255;

/// Writes the `HkdfLabel` of RFC 9846 Section 7.1 for `label`, `context` and `length` to
/// the front of `out` and returns its length: the info of the HKDF-Expand that
/// `HKDF-Expand-Label(Secret, Label, Context, Length)` is, for a
/// [device](crate::device::HandshakeDevice) that holds the secret. `label` is without its
/// "tls13 " prefix, which is written.
///
/// # Errors
/// [`TLSError::KeySchedule`] if `label` is empty or longer than 249 bytes, or `context`
/// longer than 255; [`TLSError::OutputTooShort`] if `out` does not hold the structure,
/// which [`MAX_HKDF_LABEL_LEN`] octets do.
pub fn hkdf_label_out(
    label: &[u8],
    context: &[u8],
    length: u16,
    out: &mut [u8],
) -> Result<usize, TLSError> {
    out.fill(0);
    if label.is_empty() {
        return Err(refused("the label is empty"));
    }
    let label_len = u8::try_from(LABEL_PREFIX.len() + label.len())
        .map_err(|_| refused("the label is longer than 249 bytes"))?;
    let context_len =
        u8::try_from(context.len()).map_err(|_| refused("the context is longer than 255 bytes"))?;
    let parts: [&[u8]; 6] =
        [&length.to_be_bytes(), &[label_len], LABEL_PREFIX, label, &[context_len], context];
    let required = parts.iter().map(|part| part.len()).sum();
    let mut rest = out.get_mut(..required).ok_or(TLSError::OutputTooShort { required })?;
    for part in parts {
        let (written, after) = rest.split_at_mut(part.len());
        written.copy_from_slice(part);
        rest = after;
    }
    Ok(required)
}

/// `HKDF-Expand-Label(Secret, Label, Context, Length)` of RFC 9846 Section 7.1 over `H`,
/// with `Length` the length of `out`, which it fills. Returns `Length`.
///
/// # Errors
/// [`TLSError::KeySchedule`] if `label` is empty or longer than 249 bytes, or `context`
/// longer than 255, which `label<7..255>` and `context<0..255>` do not hold; if `out` is
/// empty or longer than 255 times the hash's output; or if `secret` is one HKDF refuses as
/// a key, being shorter than the hash's output or all zero. `out` is then left zero.
pub fn hkdf_expand_label_out<H: HKDFParams>(
    secret: &(impl KeyMaterialTrait + ?Sized),
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<usize, TLSError> {
    out.fill(0);
    // struct {
    //     uint16 length = Length;
    //     opaque label<7..255> = "tls13 " + Label;
    //     opaque context<0..255> = Context;
    // } HkdfLabel;
    let length = u16::try_from(out.len()).map_err(|_| refused("the length is over 2^16 - 1"))?;
    // The prefix is six of the label's least of seven.
    if label.is_empty() {
        return Err(refused("the label is empty"));
    }
    let label_len = u8::try_from(LABEL_PREFIX.len() + label.len())
        .map_err(|_| refused("the label is longer than 249 bytes"))?;
    let context_len =
        u8::try_from(context.len()).map_err(|_| refused("the context is longer than 255 bytes"))?;
    // Handed to HKDF as its parts, which are the structure's encoding in order.
    let hkdf_label: [&[u8]; 6] =
        [&length.to_be_bytes(), &[label_len], LABEL_PREFIX, label, &[context_len], context];
    // HKDF-Expand(Secret, HkdfLabel, Length)
    hkdf_hazmat::expand_bytes_out::<H>(secret, &hkdf_label, out)
        .map_err(|_| refused("HKDF-Expand refused the secret or the length"))
}

/// [`hkdf_expand_label_out`] of `len` bytes into `out`, typed `key_type` at `strength`:
/// HKDF's hazmat Expand types nothing, and what is derived here is typed by the caller's
/// rule. `out` is left zeroized by an error.
fn expand_into<H: HKDFParams>(
    secret: &SecretBytes,
    label: &[u8],
    context: &[u8],
    len: usize,
    key_type: KeyType,
    strength: SecurityStrength,
    out: &mut (impl KeyMaterialTrait + ?Sized),
) -> Result<usize, TLSError> {
    out.zeroize();
    let mut expanded = Err(refused("the output does not hold the length"));
    // Written where it is kept; the buffer is typed once it is full.
    let typed = do_hazardous_operations(out, |out| {
        let Some(bytes) = out.ref_to_bytes_mut()?.get_mut(..len) else {
            return Ok(());
        };
        expanded = hkdf_expand_label_out::<H>(secret, label, context, bytes);
        if expanded.is_err() {
            return Ok(());
        }
        out.set_key_len(len)?;
        out.set_key_type(key_type)?;
        out.set_security_strength(strength)
    });
    if typed.is_err() {
        expanded = Err(refused("the output could not be typed"));
    }
    if expanded.is_err() {
        out.zeroize();
    }
    expanded
}

/// [`hkdf_expand_label_out`] of `Hash.length` bytes, as a secret of the schedule: a
/// [`KeyType::MACKey`], which is what it is used as (an HKDF PRK or salt, or an HMAC key),
/// no stronger than the secret it was expanded from.
///
/// A `secret` that no key was credited to, which HKDF-Extract leaves
/// [`KeyType::Unknown`], is refused: nothing here gives a type to what had none.
fn expand_secret<H: HKDFParams>(
    secret: &SecretBytes,
    label: &[u8],
    context: &[u8],
) -> Result<SecretBytes, TLSError> {
    if !secret.is_full_entropy() {
        return Err(refused("the secret was derived from no key"));
    }
    let mut derived = SecretBytes::new();
    expand_into::<H>(
        secret,
        label,
        context,
        H::OUTPUT_LEN,
        KeyType::MACKey,
        secret.security_strength(),
        &mut derived,
    )?;
    Ok(derived)
}

/// `Derive-Secret(Secret, Label, Messages)` of Section 7.1, with `transcript_hash` as
/// `Transcript-Hash(Messages)`.
fn derive_secret<H: HKDFParams>(
    secret: &SecretBytes,
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<SecretBytes, TLSError> {
    if transcript_hash.len() != H::OUTPUT_LEN {
        return Err(refused("the transcript hash is not of the hash's length"));
    }
    // HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), Hash.length)
    expand_secret::<H>(secret, label, transcript_hash)
}

/// `Transcript-Hash("")`, the hash of no bytes, in the front of `out`; returns its length.
fn empty_transcript_hash<H: HKDFParams>(out: &mut [u8; MAX_HASH_LEN]) -> usize {
    H::hash_out(&[], &mut out[..H::OUTPUT_LEN])
}

/// `Derive-Secret(., "derived", "")`, the salt of the next Extract.
fn derived<H: HKDFParams>(secret: &SecretBytes) -> Result<SecretBytes, TLSError> {
    let mut empty = [0u8; MAX_HASH_LEN];
    let len = empty_transcript_hash::<H>(&mut empty);
    derive_secret::<H>(secret, b"derived", &empty[..len])
}

/// `Derive-Secret(., "derived", "")` of the Early Secret, typed [`KeyType::MACKey`] with no
/// strength: a salt HKDF takes and credits nothing for, so that the Handshake Secret is
/// credited the key exchange alone. Without a PSK the Early Secret is `HKDF-Extract(0, 0)`,
/// a constant of the hash that anyone can compute, and so is what is derived from it: this
/// is the one place a secret that came of no key is typed. With one, the PSK's strength is
/// a cap on the Handshake Secret's and not a credit to it
/// ([`EarlySecret::into_handshake_secret`]).
fn derived_uncredited<H: HKDFParams>(early: &SecretBytes) -> Result<SecretBytes, TLSError> {
    let mut empty = [0u8; MAX_HASH_LEN];
    let len = empty_transcript_hash::<H>(&mut empty);
    let mut derived = SecretBytes::new();
    expand_into::<H>(
        early,
        b"derived",
        &empty[..len],
        H::OUTPUT_LEN,
        KeyType::MACKey,
        SecurityStrength::None,
        &mut derived,
    )?;
    Ok(derived)
}

/// `HKDF-Extract(salt, ikm)`.
enum Ikm<'a, K: KeyMaterialTrait + ?Sized> {
    /// A key, which HKDF credits: the PRK is as strong as it.
    Key(&'a K),
    /// The schedule's "0", which is no key.
    Zeros,
}

fn extract<H: HKDFParams, K: KeyMaterialTrait + ?Sized>(
    salt: &(impl KeyMaterialTrait + ?Sized),
    ikm: Ikm<'_, K>,
) -> Result<SecretBytes, TLSError> {
    const { assert!(H::OUTPUT_LEN <= MAX_HASH_LEN) };
    let mut hkdf = HKDF::<H>::new();
    hkdf.do_extract_init(salt).map_err(|_| refused("HKDF-Extract refused the salt"))?;
    match ikm {
        Ikm::Key(key) => hkdf.do_extract_update_key(key),
        Ikm::Zeros => hkdf.do_extract_update_bytes(&[0u8; MAX_HASH_LEN][..H::OUTPUT_LEN]),
    }
    .map_err(|_| refused("HKDF-Extract refused the IKM"))?;
    let mut prk = SecretBytes::new();
    hkdf.do_extract_final_out(&mut prk).map_err(|_| refused("HKDF-Extract gave no PRK"))?;
    Ok(prk)
}

/// Lowers the strength `secret` carries to `cap`, if it carries more.
fn cap_strength(secret: &mut SecretBytes, cap: SecurityStrength) -> Result<(), TLSError> {
    let strength = SecurityStrength::weaker_of(secret.security_strength(), cap);
    do_hazardous_operations(secret, |secret| secret.set_security_strength(strength))
        .map_err(|_| refused("the secret's strength could not be lowered"))
}

/// A secret of the schedule that was derived elsewhere, of `bytes` at `strength`, which the
/// caller states: it carries that, or what half the hash's output holds if that is less.
fn stated<H: HKDFParams>(
    bytes: &[u8],
    strength: SecurityStrength,
) -> Result<SecretBytes, TLSError> {
    const { assert!(H::OUTPUT_LEN <= MAX_HASH_LEN) };
    if bytes.len() != H::OUTPUT_LEN {
        return Err(refused("a secret is not of the hash's length"));
    }
    if strength == SecurityStrength::None {
        return Err(refused("a secret with no strength"));
    }
    // Typed as a key the bytes are credited their whole length, which is the most they
    // can carry; what they do carry is no more than was stated.
    let mut secret = SecretBytes::from_bytes_as_type(bytes, KeyType::MACKey)
        .map_err(|_| refused("the secret is not a key"))?;
    // All zero, it is typed as no key.
    if !secret.is_full_entropy() {
        return Err(refused("the secret is all zero"));
    }
    let ceiling = SecurityStrength::from_bytes(H::OUTPUT_LEN / 2);
    cap_strength(&mut secret, SecurityStrength::weaker_of(strength, ceiling))?;
    Ok(secret)
}

/// What a pre-shared key was established by, which is the label of its binder key: "the
/// label is "ext binder" for external PSKs (those provisioned outside of TLS) and "res
/// binder" for resumption PSKs (those provisioned as the resumption secret of a previous
/// handshake). The different labels prevent the substitution of one type of PSK for the
/// other" (Section 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PSKKind {
    /// The PSK of a ticket (Section 4.7.1).
    Resumption,
    /// A PSK provisioned outside of TLS.
    External,
}

impl PSKKind {
    const fn binder_label(self) -> &'static [u8] {
        match self {
            PSKKind::Resumption => b"res binder",
            PSKKind::External => b"ext binder",
        }
    }
}

/// A pre-shared key for the hash `H`: `Hash.length` bytes and the strength they carry,
/// wiped when it is dropped.
pub struct PreSharedKey<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> PreSharedKey<H> {
    /// The key of `bytes`, which were kept from [`bytes`](Self::bytes), at `strength`,
    /// which was kept from [`security_strength`](Self::security_strength): see the Security
    /// Considerations of [this module](self). The key carries `strength`, or what
    /// its length or half the hash's output holds if that is less.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `bytes` is not `Hash.length` bytes or is all zero, or
    /// `strength` is [`SecurityStrength::None`].
    pub fn from_bytes(bytes: &[u8], strength: SecurityStrength) -> Result<Self, TLSError> {
        const { assert!(H::OUTPUT_LEN <= MAX_HASH_LEN) };
        if bytes.len() != H::OUTPUT_LEN {
            return Err(refused("a pre-shared key is not of the hash's length"));
        }
        if strength == SecurityStrength::None {
            return Err(refused("a pre-shared key with no strength"));
        }
        // Typed as a key the bytes are credited their whole length, which is the most they
        // can carry; what they do carry is no more than was stated.
        let mut psk = SecretBytes::from_bytes_as_type(bytes, KeyType::MACKey)
            .map_err(|_| refused("the pre-shared key is not a key"))?;
        // All zero, it is typed as no key.
        if !psk.is_full_entropy() {
            return Err(refused("the pre-shared key is all zero"));
        }
        let ceiling = SecurityStrength::from_bytes(H::OUTPUT_LEN / 2);
        cap_strength(&mut psk, SecurityStrength::weaker_of(strength, ceiling))?;
        Ok(PreSharedKey(psk, PhantomData))
    }

    /// The strength the key carries: that of the connection it was derived on.
    pub fn security_strength(&self) -> SecurityStrength {
        self.0.security_strength()
    }

    /// The key's `Hash.length` bytes, to be kept in a session's record or sealed in a
    /// ticket, with its [strength](Self::security_strength) beside them.
    pub fn bytes(&self) -> &[u8] {
        self.0.ref_to_bytes()
    }
}

/// What the stack wipe overwrites after [`EarlySecret::with_psk`], in 64-bit words: 1408
/// bytes. The least that `dev_scripts/tls_stack_harness` passes with, the wipe's margin
/// taken out, is over 1024 bytes and no more than 1088 (x86-64 release builds by rustc
/// 1.88, 1.100 and 1.97 nightly; arm64 is not measured).
const WITH_PSK_STACK_WORDS: usize = 176;

/// The Early Secret of Section 7.1.
pub struct EarlySecret<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> EarlySecret<H> {
    /// The Early Secret of a handshake with no PSK, `HKDF-Extract(0, 0)`: "if PSK is not
    /// in use, Early Secret will still be HKDF-Extract(0, 0)".
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if HKDF refuses a step, which it does not for a hash of
    /// its own.
    pub fn without_psk() -> Result<Self, TLSError> {
        // "0" is Hash.length zero bytes. As a salt that is HKDF's absent one, which HMAC
        // pads to the same key; as the IKM it is the bytes.
        Ok(EarlySecret(extract::<H, KeyMaterial0>(&KeyMaterial0::new(), Ikm::Zeros)?, PhantomData))
    }

    /// The Early Secret under `psk`, `HKDF-Extract(0, PSK)`, as strong as the key.
    ///
    /// # Errors
    /// As [`without_psk`](Self::without_psk).
    pub fn with_psk(psk: &PreSharedKey<H>) -> Result<Self, TLSError> {
        // In a wiped frame: the secret is made in a frame below and moved out, which leaves
        // it there with what HKDF-Extract made on the way.
        in_wiped_frame::<WITH_PSK_STACK_WORDS, _>(|| {
            let secret = extract::<H, _>(&KeyMaterial0::new(), Ikm::Key(&psk.0))?;
            // A PreSharedKey is typed, has a strength and is `Hash.length` bytes, which HKDF
            // credits; the check is of what was built here.
            if !secret.is_full_entropy() {
                return Err(refused("the pre-shared key is no key HKDF credits"));
            }
            Ok(EarlySecret(secret, PhantomData))
        })
    }

    /// `binder_key`, `Derive-Secret(., "ext binder" | "res binder", "")`, for a PSK of
    /// `kind`.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] for an Early Secret [without a
    /// PSK](Self::without_psk), which has no binder.
    pub fn binder_key(&self, kind: PSKKind) -> Result<BinderKey<H>, TLSError> {
        let mut empty = [0u8; MAX_HASH_LEN];
        let len = empty_transcript_hash::<H>(&mut empty);
        Ok(BinderKey(TrafficSecret::derive(&self.0, kind.binder_label(), &empty[..len])?))
    }

    /// The Handshake Secret, `HKDF-Extract(Derive-Secret(., "derived", ""), (EC)DHE)`, with
    /// `shared_secret` the key exchange's output (Section 7.4), whose strength the secrets
    /// that follow carry; under a PSK, the weaker of that and the PSK's.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `shared_secret` is empty, zeroized, untyped or carries
    /// no strength, or is too short for HKDF to credit (under half the hash's output): a
    /// key exchange gives none of these, so it is a fault of the caller's and not the
    /// peer's.
    pub fn into_handshake_secret(
        self,
        shared_secret: &(impl KeyMaterialTrait + ?Sized),
    ) -> Result<HandshakeSecret<H>, TLSError> {
        // An Early Secret is typed only by `with_psk`, and then carries the PSK's strength.
        let psk_strength = self.0.is_full_entropy().then(|| self.0.security_strength());
        let mut secret =
            extract::<H, _>(&derived_uncredited::<H>(&self.0)?, Ikm::Key(shared_secret))?;
        // HKDF credits a key that is typed, has a strength and is at least half the hash's
        // output long, and types the PRK of any other `Unknown`.
        if !secret.is_full_entropy() {
            return Err(refused("the shared secret is no key HKDF credits"));
        }
        // The PSK authenticates the handshake and the key exchange keeps it secret from
        // whoever learns the PSK later: the secrets claim what both hold.
        if let Some(psk_strength) = psk_strength {
            cap_strength(&mut secret, psk_strength)?;
        }
        Ok(HandshakeSecret(secret, PhantomData))
    }
}

/// The `binder_key` of Section 7.1: the Base Key of a PSK's binder, which "is computed in
/// the same way as the Finished message (Section 4.5.3) but with the BaseKey being the
/// binder_key" (Section 4.3.11.2).
pub struct BinderKey<H>(TrafficSecret<H>);

impl<H: HKDFParams> BinderKey<H> {
    /// The `PskBinderEntry`, with `transcript_hash` over the ClientHello "up to and
    /// including the PreSharedKeyExtension.identities field", after a first ClientHello
    /// and its HelloRetryRequest if there were those.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `transcript_hash` is not of the hash's length.
    pub fn binder<const N: usize>(&self, transcript_hash: &[u8]) -> Result<[u8; N], TLSError>
    where
        H: HMACParams<MACKey = KeyMaterial<N>>,
    {
        self.0.finished_verify_data(transcript_hash)
    }

    /// Checks a `PskBinderEntry` as it was received, in constant time.
    ///
    /// # Errors
    /// - [`TLSError::BinderMismatch`] if `binder` is not the one the PSK gives over
    ///   `transcript_hash`, one of another length included: "If this value is not present
    ///   or does not validate, the server MUST abort the handshake" (Section 4.3.11).
    /// - [`TLSError::KeySchedule`] if `transcript_hash` is not of the hash's length.
    pub fn verify_binder<const N: usize>(
        &self,
        transcript_hash: &[u8],
        binder: &[u8],
    ) -> Result<(), TLSError>
    where
        H: HMACParams<MACKey = KeyMaterial<N>>,
    {
        if transcript_hash.len() != N {
            return Err(refused("the transcript hash is not of the hash's length"));
        }
        let binder: &[u8; N] = binder.try_into().map_err(|_| TLSError::BinderMismatch)?;
        self.0.finished_key()?.verify(transcript_hash, binder).map_err(|_| TLSError::BinderMismatch)
    }
}

/// The Handshake Secret of Section 7.1.
pub struct HandshakeSecret<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> HandshakeSecret<H> {
    /// The strength the secret carries: the key exchange's, capped by the hash and by a
    /// PSK's.
    pub fn security_strength(&self) -> SecurityStrength {
        self.0.security_strength()
    }

    /// `client_handshake_traffic_secret`, with `transcript_hash` over
    /// `ClientHello...ServerHello`.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `transcript_hash` is not of the hash's length.
    pub fn client_traffic_secret(
        &self,
        transcript_hash: &[u8],
    ) -> Result<TrafficSecret<H>, TLSError> {
        TrafficSecret::derive(&self.0, b"c hs traffic", transcript_hash)
    }

    /// `server_handshake_traffic_secret`, with `transcript_hash` over
    /// `ClientHello...ServerHello`.
    ///
    /// # Errors
    /// As [`client_traffic_secret`](Self::client_traffic_secret).
    pub fn server_traffic_secret(
        &self,
        transcript_hash: &[u8],
    ) -> Result<TrafficSecret<H>, TLSError> {
        TrafficSecret::derive(&self.0, b"s hs traffic", transcript_hash)
    }

    /// The Main Secret, `HKDF-Extract(Derive-Secret(., "derived", ""), 0)`.
    ///
    /// # Errors
    /// As [`EarlySecret::without_psk`].
    pub fn into_main_secret(self) -> Result<MainSecret<H>, TLSError> {
        self.main_secret()
    }

    /// [`into_main_secret`](Self::into_main_secret) of a secret that stays where it is, for
    /// its holder to drop there.
    pub(crate) fn main_secret(&self) -> Result<MainSecret<H>, TLSError> {
        Ok(MainSecret(
            extract::<H, KeyMaterial0>(&derived::<H>(&self.0)?, Ikm::Zeros)?,
            PhantomData,
        ))
    }
}

/// The Main Secret of Section 7.1.
pub struct MainSecret<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> MainSecret<H> {
    /// The strength the secret carries: the Handshake Secret's.
    pub fn security_strength(&self) -> SecurityStrength {
        self.0.security_strength()
    }

    /// `resumption_secret`, with `transcript_hash` over `ClientHello...client Finished`.
    ///
    /// # Errors
    /// As [`client_traffic_secret`](Self::client_traffic_secret).
    pub fn resumption_secret(
        &self,
        transcript_hash: &[u8],
    ) -> Result<ResumptionSecret<H>, TLSError> {
        Ok(ResumptionSecret(
            derive_secret::<H>(&self.0, b"res master", transcript_hash)?,
            PhantomData,
        ))
    }

    /// `client_application_traffic_secret_0`, with `transcript_hash` over
    /// `ClientHello...server Finished`.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `transcript_hash` is not of the hash's length.
    pub fn client_traffic_secret(
        &self,
        transcript_hash: &[u8],
    ) -> Result<TrafficSecret<H>, TLSError> {
        TrafficSecret::derive(&self.0, b"c ap traffic", transcript_hash)
    }

    /// `server_application_traffic_secret_0`, with `transcript_hash` over
    /// `ClientHello...server Finished`.
    ///
    /// # Errors
    /// As [`client_traffic_secret`](Self::client_traffic_secret).
    pub fn server_traffic_secret(
        &self,
        transcript_hash: &[u8],
    ) -> Result<TrafficSecret<H>, TLSError> {
        TrafficSecret::derive(&self.0, b"s ap traffic", transcript_hash)
    }

    /// `exporter_secret`, with `transcript_hash` over
    /// `ClientHello...server Finished`.
    ///
    /// # Errors
    /// As [`client_traffic_secret`](Self::client_traffic_secret).
    pub fn exporter_secret(&self, transcript_hash: &[u8]) -> Result<ExporterSecret<H>, TLSError> {
        Ok(ExporterSecret(
            derive_secret::<H>(&self.0, b"exp master", transcript_hash)?,
            PhantomData,
        ))
    }
}

/// The `resumption_secret` of Section 7.1, which the PSKs of a connection's tickets are
/// made from.
pub struct ResumptionSecret<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> ResumptionSecret<H> {
    /// "The PSK associated with the ticket", `HKDF-Expand-Label(resumption_secret,
    /// "resumption", ticket_nonce, Hash.length)` (Section 4.7.1), as strong as the
    /// connection's secrets.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `ticket_nonce` is longer than 255 bytes, which
    /// `opaque ticket_nonce<0..255>` does not hold.
    pub fn ticket_psk(&self, ticket_nonce: &[u8]) -> Result<PreSharedKey<H>, TLSError> {
        Ok(PreSharedKey(expand_secret::<H>(&self.0, b"resumption", ticket_nonce)?, PhantomData))
    }
}

/// A traffic secret: a side's handshake traffic secret, or its application traffic secret
/// of some generation.
pub struct TrafficSecret<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> TrafficSecret<H> {
    /// The strength the secret carries: the key exchange's, capped by the hash.
    pub fn security_strength(&self) -> SecurityStrength {
        self.0.security_strength()
    }

    /// The traffic secret of `bytes`, which a
    /// [`HandshakeDevice`](crate::device::HandshakeDevice) derived, at `strength`, which
    /// is the key exchange's: the secret carries that, or what half the hash's output
    /// holds if that is less. Nothing here can check either.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `bytes` is not `Hash.length` bytes or is all zero, or
    /// `strength` is [`SecurityStrength::None`].
    pub fn from_bytes(bytes: &[u8], strength: SecurityStrength) -> Result<Self, TLSError> {
        Ok(TrafficSecret(stated::<H>(bytes, strength)?, PhantomData))
    }

    fn derive(
        secret: &SecretBytes,
        label: &[u8],
        transcript_hash: &[u8],
    ) -> Result<Self, TLSError> {
        Ok(TrafficSecret(derive_secret::<H>(secret, label, transcript_hash)?, PhantomData))
    }

    /// `[sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)` (Section
    /// 7.3) into `key`, as a [`KeyType::SymmetricCipherKey`] of `key_length` bytes. Returns
    /// `key_length`.
    ///
    /// The key carries this secret's strength, or what its length holds if that is less: a
    /// 32-byte key of a 128-bit key exchange is a 128-bit key, which a cipher takes through
    /// `from_key_material_allow_weak` and then reports.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `key_length` is zero or more than `key` holds. `key` is
    /// then left zeroized.
    pub fn key_out(
        &self,
        key_length: usize,
        key: &mut (impl KeyMaterialTrait + ?Sized),
    ) -> Result<usize, TLSError> {
        let strength = SecurityStrength::weaker_of(
            self.0.security_strength(),
            SecurityStrength::from_bytes(key_length),
        );
        let key_type = KeyType::SymmetricCipherKey;
        expand_into::<H>(&self.0, b"key", &[], key_length, key_type, strength, key)
    }

    /// [`key_out`](Self::key_out) for a key whose length is its type's.
    ///
    /// # Errors
    /// As [`key_out`](Self::key_out) for a `key_length` of `KEY_LEN`.
    pub fn key<const KEY_LEN: usize>(&self) -> Result<KeyMaterial<KEY_LEN>, TLSError> {
        let mut key = KeyMaterial::<KEY_LEN>::new();
        self.key_out(KEY_LEN, &mut key)?;
        Ok(key)
    }

    /// `[sender]_write_iv = HKDF-Expand-Label(Secret, "iv", "", iv_length)` (Section 7.3),
    /// wiped when it is dropped.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if HKDF refuses the step, which it does not for a secret
    /// made here.
    pub fn iv(&self) -> Result<Secret<[u8; IV_LEN]>, TLSError> {
        let mut iv = Secret::<[u8; IV_LEN]>::new();
        hkdf_expand_label_out::<H>(&self.0, b"iv", &[], &mut *iv)?;
        Ok(iv)
    }

    /// `finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)` (Section
    /// 4.5.3), with this secret as the Base Key, as HMAC's key.
    fn finished_key(&self) -> Result<HMACKey<H>, TLSError> {
        let key = expand_secret::<H>(&self.0, b"finished", &[])?;
        // Without HMAC's check of the key's strength against the hash's: the key is as
        // strong as the key exchange, which a suite's hash may exceed (X25519 under SHA-384).
        HMACKey::<H>::from_key_material_allow_weak(&key)
            .map_err(|_| refused("HMAC refused the finished key"))
    }

    /// The `verify_data` of this side's Finished, `HMAC(finished_key, Transcript-Hash(..))`
    /// (Section 4.5.3), with `transcript_hash` over the handshake up to the Finished.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `transcript_hash` is not of the hash's length.
    pub fn finished_verify_data<const N: usize>(
        &self,
        transcript_hash: &[u8],
    ) -> Result<[u8; N], TLSError>
    where
        H: HMACParams<MACKey = KeyMaterial<N>>,
    {
        if transcript_hash.len() != N {
            return Err(refused("the transcript hash is not of the hash's length"));
        }
        Ok(self.finished_key()?.mac(transcript_hash))
    }

    /// Checks the `verify_data` of this side's Finished as it was received, in constant
    /// time.
    ///
    /// # Errors
    /// - [`TLSError::FinishedMismatch`] if `verify_data` is not the handshake's:
    ///   "Recipients of Finished messages MUST verify that the contents are correct and if
    ///   incorrect MUST terminate the connection with a "decrypt_error" alert".
    /// - [`TLSError::Decode`] if it is not `Hash.length` bytes, which `opaque
    ///   verify_data[Hash.length]` is: `decode_error` is for where "the length of the
    ///   message was incorrect" (Section 6.2).
    /// - [`TLSError::KeySchedule`] if `transcript_hash` is not of the hash's length.
    pub fn verify_finished<const N: usize>(
        &self,
        transcript_hash: &[u8],
        verify_data: &[u8],
    ) -> Result<(), TLSError>
    where
        H: HMACParams<MACKey = KeyMaterial<N>>,
    {
        if transcript_hash.len() != N {
            return Err(refused("the transcript hash is not of the hash's length"));
        }
        let verify_data: &[u8; N] = verify_data
            .try_into()
            .map_err(|_| TLSError::Decode("a Finished is not of the hash's length"))?;
        self.finished_key()?
            .verify(transcript_hash, verify_data)
            .map_err(|_| TLSError::FinishedMismatch)
    }

    /// The next generation of an application traffic secret, `HKDF-Expand-Label(
    /// application_traffic_secret_N, "traffic upd", "", Hash.length)` (Section 7.2). This
    /// one is consumed: "implementations SHOULD delete
    /// client_/server_application_traffic_secret_N and its associated traffic keys".
    ///
    /// # Errors
    /// As [`iv`](Self::iv).
    pub fn into_next_generation(self) -> Result<Self, TLSError> {
        self.next_generation()
    }

    /// [`into_next_generation`](Self::into_next_generation) of a secret that stays where it
    /// is, for its holder to drop there.
    pub(crate) fn next_generation(&self) -> Result<Self, TLSError> {
        Ok(TrafficSecret(expand_secret::<H>(&self.0, b"traffic upd", &[])?, PhantomData))
    }

    /// A copy, for a holder that moves the secret from one place to another and drops it
    /// where it was.
    pub(crate) fn copy(&self) -> Self {
        TrafficSecret(self.0.clone(), PhantomData)
    }
}

/// The `exporter_secret` of Section 7.1, which exported keying material is made
/// from.
pub struct ExporterSecret<H>(SecretBytes, PhantomData<H>);

impl<H: HKDFParams> ExporterSecret<H> {
    /// The exporter secret of `bytes`, as [`TrafficSecret::from_bytes`] makes a traffic
    /// secret of them.
    ///
    /// # Errors
    /// As [`TrafficSecret::from_bytes`].
    pub fn from_bytes(bytes: &[u8], strength: SecurityStrength) -> Result<Self, TLSError> {
        Ok(ExporterSecret(stated::<H>(bytes, strength)?, PhantomData))
    }

    /// `TLS-Exporter(label, context_value, key_length)` of Section 7.5, `key_length` being
    /// the length of `out`, which it fills: `HKDF-Expand-Label(Derive-Secret(Secret, label,
    /// ""), "exporter", Hash(context_value), key_length)`. No context is an empty one.
    /// Returns `key_length`.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] if `label` is empty or longer than 249 bytes, or `out` is
    /// empty or longer than 255 times the hash's output. `out` is then left zero.
    pub fn export_out(
        &self,
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TLSError> {
        out.fill(0);
        let secret = self.label_secret(label)?;
        let mut hash = [0u8; MAX_HASH_LEN];
        let len = H::hash_out(context, &mut hash[..H::OUTPUT_LEN]);
        hkdf_expand_label_out::<H>(&secret, b"exporter", &hash[..len], out)
    }

    /// [`export_out`](Self::export_out) of `len` bytes into a key, which is typed
    /// [`KeyType::CryptographicRandom`], as HKDF types what it derives from a key, at the
    /// strength of this secret or of `len` bytes, whichever is the less. Returns `len`.
    ///
    /// # Errors
    /// As [`export_out`](Self::export_out), `len` being the length, and if `out` does not
    /// hold `len` bytes. `out` is then left zeroized.
    pub fn export_key_out(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
        out: &mut (impl KeyMaterialTrait + ?Sized),
    ) -> Result<usize, TLSError> {
        out.zeroize();
        let secret = self.label_secret(label)?;
        let mut hash = [0u8; MAX_HASH_LEN];
        let hash_len = H::hash_out(context, &mut hash[..H::OUTPUT_LEN]);
        let strength = SecurityStrength::weaker_of(
            secret.security_strength(),
            SecurityStrength::from_bytes(len),
        );
        let key_type = KeyType::CryptographicRandom;
        expand_into::<H>(&secret, b"exporter", &hash[..hash_len], len, key_type, strength, out)
    }

    /// `Derive-Secret(Secret, label, "")`, over the hash of no messages.
    fn label_secret(&self, label: &[u8]) -> Result<SecretBytes, TLSError> {
        let mut hash = [0u8; MAX_HASH_LEN];
        let len = empty_transcript_hash::<H>(&mut hash);
        derive_secret::<H>(&self.0, label, &hash[..len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bouncycastle_digest::sha2::SHA256;

    /// A secret HKDF-Extract credited no key to is not expanded into a typed one: the
    /// public schedule refuses such a secret before it gets here, so the check is reached
    /// only from inside.
    #[test]
    fn a_secret_of_no_key_is_not_expanded_into_a_typed_one() {
        let early = EarlySecret::<SHA256>::without_psk().unwrap().0;
        assert_eq!(early.key_type(), KeyType::Unknown);
        assert_eq!(early.security_strength(), SecurityStrength::None);
        assert!(expand_secret::<SHA256>(&early, b"c hs traffic", &[0; 32]).is_err());
        assert!(derived::<SHA256>(&early).is_err());
        assert!(TrafficSecret::<SHA256>::derive(&early, b"c hs traffic", &[0; 32]).is_err());
        // The one typed exception, which claims nothing.
        let salt = derived_uncredited::<SHA256>(&early).unwrap();
        assert_eq!(salt.key_type(), KeyType::MACKey);
        assert_eq!(salt.security_strength(), SecurityStrength::None);
        // The same bytes typed are a secret that expands.
        let typed =
            KeyMaterial::<MAX_HASH_LEN>::from_bytes_as_type(early.ref_to_bytes(), KeyType::MACKey)
                .unwrap();
        let expanded = expand_secret::<SHA256>(&typed, b"c hs traffic", &[0; 32]).unwrap();
        assert_eq!(expanded.key_type(), KeyType::MACKey);
        assert_eq!(expanded.security_strength(), typed.security_strength());
    }
}
