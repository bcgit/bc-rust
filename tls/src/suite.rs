//! The cipher suites (RFC 9846 Appendix B.4): each an AEAD and a hash, and here the keys of
//! one connection under it, from the key exchange's secret to the traffic keys in use.

use crate::TLSError;
use crate::codepoint::CipherSuite;
use crate::group::SharedSecret;
use crate::handshake::transcript::SuiteHash;
use crate::hazmat::key_schedule::{
    EarlySecret, ExporterSecret, HandshakeSecret, MAX_HASH_LEN, MainSecret, PSKKind, PreSharedKey,
    ResumptionSecret, TrafficSecret,
};
use crate::hazmat::record::{NONCE_LEN, RecordOpener, RecordSealer, TAG_LEN};
use crate::record::ContentType;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_digest::hkdf::HKDFParams;
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_symmetric::aes::{AES128Key, AES256Key};
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::{CCM, GCM};
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_utils::stack_wipe::{in_wiped_frame, wipe_stack_below};

/// What the stack wipe overwrites after a binder is made, in 64-bit words: 2560 bytes. The
/// least that `dev_scripts/tls_stack_harness` passes with, the wipe's margin taken out, is
/// 2048 bytes (x86-64 release builds by rustc 1.88, 1.100 and 1.97 nightly).
const BINDER_STACK_WORDS: usize = 320;

/// The suites this crate has, in the order a configuration offers them by default.
pub(crate) const SUPPORTED_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
];

/// The suites of RFC 8998's profile, in the order a ShangMi configuration offers them. They
/// are in no other configuration: "The cipher suites, signature algorithm, and key exchange
/// mechanism defined in this document are not recommended by the IETF" (RFC 8998 Section
/// 1), and each is Recommended "No" in its registry (Section 4).
pub(crate) const SHANGMI_SUITES: [CipherSuite; 2] =
    [CipherSuite::TLS_SM4_GCM_SM3, CipherSuite::TLS_SM4_CCM_SM3];

/// The records a write key protects after those its limit counts: the KeyUpdate that
/// changes it, and one alert. Each limit is this much under what its key may protect.
pub(crate) const RECORDS_PAST_LIMIT: u64 = 2;

/// The records of data and of flights AES-GCM protects under one key before the key is
/// updated: with those after them, under the "2^24.5 full-size records (about 24 million)"
/// Section 5.5 gives as its limit.
pub(crate) const AES_GCM_RECORD_LIMIT: u64 = 1 << 24;
// Under 2^24.5, as its square is under 2^49.
const _: () = assert!(
    (AES_GCM_RECORD_LIMIT + RECORDS_PAST_LIMIT) * (AES_GCM_RECORD_LIMIT + RECORDS_PAST_LIMIT)
        < 1 << 49
);

/// The same for ChaCha20-Poly1305: "the record sequence number would wrap before the
/// safety limit is reached" (Section 5.5), so the key is updated before it does. A key has
/// `u64::MAX` sequence numbers, the last one not being used.
pub(crate) const CHACHA20_POLY1305_RECORD_LIMIT: u64 = u64::MAX - RECORDS_PAST_LIMIT;

/// The same for SM4-GCM. Neither RFC 8998 nor Section 5.5 gives a limit for it, the
/// analysis Section 5.5 rests on being "under the assumption that the underlying
/// primitive (AES or ChaCha20) has no weaknesses". AES-GCM's is taken, GCM's bounds being
/// in the block length, which is SM4's too, and holds under the same assumption of SM4.
pub(crate) const SM4_GCM_RECORD_LIMIT: u64 = AES_GCM_RECORD_LIMIT;

/// The same for SM4-CCM. No limit is given for it either; what RFC 9147 derives for CCM
/// over a 128-bit block cipher with a 128-bit tag is taken, "a limit of 2^23 packets can
/// be used to obtain the same confidentiality protection as the limits specified in TLS"
/// (Section 4.5.3), which is the bound itself: "endpoints cannot protect more than 2^23
/// packets with the same set of keys" (Appendix B.1). So the records after the limit are
/// taken off it.
pub(crate) const SM4_CCM_RECORD_LIMIT: u64 = (1 << 23) - RECORDS_PAST_LIMIT;
// A record is within what CCM takes under a 12-octet nonce: "The max plaintext length is
// 2^(24) - 1 octets" (RFC 8998 Section 3.5.2).
const _: () = assert!(crate::record::MAX_FRAGMENT_LEN + 1 < 1 << 24);

/// The hash of `suite`, if it is one of this crate's.
pub(crate) const fn suite_hash(suite: CipherSuite) -> Option<SuiteHash> {
    match suite {
        CipherSuite::TLS_AES_128_GCM_SHA256 | CipherSuite::TLS_CHACHA20_POLY1305_SHA256 => {
            Some(SuiteHash::SHA256)
        }
        CipherSuite::TLS_AES_256_GCM_SHA384 => Some(SuiteHash::SHA384),
        CipherSuite::TLS_SM4_GCM_SM3 | CipherSuite::TLS_SM4_CCM_SM3 => Some(SuiteHash::SM3),
        _ => None,
    }
}

/// Which end of the connection the keys are held by: the client writes under the client's
/// traffic secrets and reads under the server's, and the server the other way about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The client.
    Client,
    /// The server.
    Server,
}

/// What [`forget`] overwrites below it before it clears a slot, in 64-bit words: 256 bytes,
/// over a quarter more than the frame the assignment takes for the largest value it is
/// used on, a client's offer of 184 bytes (184 bytes on x86-64 and 176 on arm64 under
/// rustc 1.88; under 1.100 and 1.97 nightly it reads no stack, and the wipe is for 1.88).
const FORGET_STACK_WORDS: usize = 32;

/// [`forget_within`] for a value of up to 256 bytes: a secret of the key schedule, or a
/// client's offer.
pub(crate) fn forget<T>(slot: &mut Option<T>) {
    forget_within::<FORGET_STACK_WORDS, T>(slot);
}

/// Drops what `slot` holds where it lies, which clears a secret, and leaves it empty.
///
/// The `None` written is a tag, and a compiler may write a payload with it out of a
/// temporary it never filled (rustc 1.88 does on x86-64), which is whatever that stack last
/// held. So the stack below is overwritten first, `WORDS` words that cover [`clear`]'s
/// frame ([`forget_words`]), and the assignment is made in a frame of its own there.
#[inline(never)]
pub(crate) fn forget_within<const WORDS: usize, T>(slot: &mut Option<T>) {
    const { assert!(size_of::<Option<T>>() <= WORDS * 8) };
    if slot.is_some() {
        wipe_stack_below::<WORDS>();
        clear(slot);
        // Keeps `clear` from being a tail call, which would run it in this frame's place.
        core::hint::black_box(());
    }
}

/// [`forget_within`]'s assignment.
#[inline(never)]
fn clear<T>(slot: &mut Option<T>) {
    *slot = None;
}

/// The words [`forget_within`] is given for a slot of `size` bytes: the frame the
/// assignment takes, which is the slot and 31 bytes on x86-64 under rustc 1.88 (read from
/// the assembly: no row of the stack check fails without the wipe), and a quarter over.
pub(crate) const fn forget_words(size: usize) -> usize {
    ((size + 32) * 5).div_ceil(32)
}

/// A resumption pre-shared key, for the hash of the suite it was established under.
pub(crate) enum AnyPSK {
    /// For a suite of SHA-256.
    SHA256(PreSharedKey<SHA256>),
    /// For a suite of SHA-384.
    SHA384(PreSharedKey<SHA384>),
    /// For a suite of SM3.
    SM3(PreSharedKey<SM3>),
}

impl AnyPSK {
    /// The key of `bytes` for `hash`, at `strength`: see [`PreSharedKey::from_bytes`].
    pub(crate) fn new(
        hash: SuiteHash,
        bytes: &[u8],
        strength: SecurityStrength,
    ) -> Result<Self, TLSError> {
        Ok(match hash {
            SuiteHash::SHA256 => AnyPSK::SHA256(PreSharedKey::from_bytes(bytes, strength)?),
            SuiteHash::SHA384 => AnyPSK::SHA384(PreSharedKey::from_bytes(bytes, strength)?),
            SuiteHash::SM3 => AnyPSK::SM3(PreSharedKey::from_bytes(bytes, strength)?),
        })
    }

    /// Writes the key's binder over `transcript_hash`, which is under the key's hash,
    /// into the front of `out` and returns its length.
    pub(crate) fn binder_out(
        &self,
        transcript_hash: &[u8],
        out: &mut [u8; MAX_HASH_LEN],
    ) -> Result<usize, TLSError> {
        out.fill(0);
        // In a frame whose stack is overwritten afterwards, as the handshake keys'
        // derivation is: the Early Secret and the binder key are returned by value. A
        // server checks a binder in the frame its ClientHello's handling is wiped with.
        in_wiped_frame::<BINDER_STACK_WORDS, _>(|| match self {
            AnyPSK::SHA256(psk) => {
                let key = EarlySecret::with_psk(psk)?.binder_key(PSKKind::Resumption)?;
                out[..32].copy_from_slice(&key.binder::<32>(transcript_hash)?);
                Ok(32)
            }
            AnyPSK::SHA384(psk) => {
                let key = EarlySecret::with_psk(psk)?.binder_key(PSKKind::Resumption)?;
                out[..48].copy_from_slice(&key.binder::<48>(transcript_hash)?);
                Ok(48)
            }
            AnyPSK::SM3(psk) => {
                let key = EarlySecret::with_psk(psk)?.binder_key(PSKKind::Resumption)?;
                out[..32].copy_from_slice(&key.binder::<32>(transcript_hash)?);
                Ok(32)
            }
        })
    }

    /// Checks a binder a client sent for the key, in constant time: see
    /// [`BinderKey::verify_binder`](crate::hazmat::key_schedule::BinderKey::verify_binder).
    pub(crate) fn verify_binder(
        &self,
        transcript_hash: &[u8],
        binder: &[u8],
    ) -> Result<(), TLSError> {
        match self {
            AnyPSK::SHA256(psk) => EarlySecret::with_psk(psk)?
                .binder_key(PSKKind::Resumption)?
                .verify_binder::<32>(transcript_hash, binder),
            AnyPSK::SHA384(psk) => EarlySecret::with_psk(psk)?
                .binder_key(PSKKind::Resumption)?
                .verify_binder::<48>(transcript_hash, binder),
            AnyPSK::SM3(psk) => EarlySecret::with_psk(psk)?
                .binder_key(PSKKind::Resumption)?
                .verify_binder::<32>(transcript_hash, binder),
        }
    }

    /// The key's bytes, for a ticket's state or a session's record.
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            AnyPSK::SHA256(psk) => psk.bytes(),
            AnyPSK::SHA384(psk) => psk.bytes(),
            AnyPSK::SM3(psk) => psk.bytes(),
        }
    }

    /// The strength the key carries, which is kept beside its bytes.
    pub(crate) fn security_strength(&self) -> SecurityStrength {
        match self {
            AnyPSK::SHA256(psk) => psk.security_strength(),
            AnyPSK::SHA384(psk) => psk.security_strength(),
            AnyPSK::SM3(psk) => psk.security_strength(),
        }
    }
}

/// A hash a suite has, as what picks its pre-shared key out of an [`AnyPSK`].
pub(crate) trait PSKHash: Sized {
    /// The key, if it is for this hash.
    fn psk(psk: &AnyPSK) -> Option<&PreSharedKey<Self>>;

    /// A key of this hash, as one of any.
    fn any(psk: PreSharedKey<Self>) -> AnyPSK;
}

impl PSKHash for SHA256 {
    fn psk(psk: &AnyPSK) -> Option<&PreSharedKey<Self>> {
        match psk {
            AnyPSK::SHA256(psk) => Some(psk),
            _ => None,
        }
    }

    fn any(psk: PreSharedKey<Self>) -> AnyPSK {
        AnyPSK::SHA256(psk)
    }
}

impl PSKHash for SHA384 {
    fn psk(psk: &AnyPSK) -> Option<&PreSharedKey<Self>> {
        match psk {
            AnyPSK::SHA384(psk) => Some(psk),
            _ => None,
        }
    }

    fn any(psk: PreSharedKey<Self>) -> AnyPSK {
        AnyPSK::SHA384(psk)
    }
}

impl PSKHash for SM3 {
    fn psk(psk: &AnyPSK) -> Option<&PreSharedKey<Self>> {
        match psk {
            AnyPSK::SM3(psk) => Some(psk),
            _ => None,
        }
    }

    fn any(psk: PreSharedKey<Self>) -> AnyPSK {
        AnyPSK::SM3(psk)
    }
}

/// What a connection does with its keys, whatever the suite.
pub(crate) trait Protection {
    /// Derives the handshake traffic secrets from the pre-shared key, if the handshake
    /// is a resumed one, the key exchange's secret and
    /// `Transcript-Hash(ClientHello...ServerHello)`, and puts both directions under them.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] for a pre-shared key that is not for the suite's hash,
    /// with the errors of the steps.
    fn start_handshake(
        &mut self,
        psk: Option<&AnyPSK>,
        shared_secret: &SharedSecret,
        transcript_hash: &[u8],
    ) -> Result<(), TLSError>;

    /// Puts both directions under the handshake traffic secrets `client` and `server`,
    /// which a device derived from a key exchange of `strength`.
    ///
    /// # Errors
    /// Those of [`TrafficSecret::from_bytes`].
    fn start_handshake_under(
        &mut self,
        client: &[u8],
        server: &[u8],
        strength: SecurityStrength,
    ) -> Result<(), TLSError>;

    /// [`start_application`](Self::start_application) with the application traffic
    /// secrets `client` and `server` and the exporter secret, if there is to be one, as a
    /// device derived them.
    ///
    /// # Errors
    /// Those of [`TrafficSecret::from_bytes`].
    fn start_application_under(
        &mut self,
        client: &[u8],
        server: &[u8],
        exporter: Option<&[u8]>,
    ) -> Result<(), TLSError>;

    /// Checks the peer's Finished over the transcript up to it.
    fn verify_peer_finished(
        &self,
        transcript_hash: &[u8],
        verify_data: &[u8],
    ) -> Result<(), TLSError>;

    /// Writes this side's `verify_data` over the transcript up to its Finished.
    fn own_finished_out(
        &self,
        transcript_hash: &[u8],
        out: &mut [u8; MAX_HASH_LEN],
    ) -> Result<usize, TLSError>;

    /// Derives the application traffic secrets from
    /// `Transcript-Hash(ClientHello...server Finished)` and puts the direction the server
    /// writes in under its one; the client's is held until
    /// [`finish_handshake`](Self::finish_handshake). A server calls it once its Finished
    /// has been protected.
    fn start_application(&mut self, transcript_hash: &[u8]) -> Result<(), TLSError>;

    /// Puts the direction the client writes in under its application traffic secret, its
    /// Finished having gone, or come, under the handshake's. With
    /// `Transcript-Hash(ClientHello...client Finished)` the resumption secret is kept,
    /// for [`ticket_psk`](Self::ticket_psk); the Main Secret is not, either way.
    fn finish_handshake(&mut self, client_finished_hash: Option<&[u8]>) -> Result<(), TLSError>;

    /// The pre-shared key of the ticket with `ticket_nonce` (Section 4.7.1), as strong as
    /// the connection's secrets.
    ///
    /// # Errors
    /// [`TLSError::KeySchedule`] where the resumption secret was not kept, or has been
    /// forgotten.
    fn ticket_psk(&self, ticket_nonce: &[u8]) -> Result<AnyPSK, TLSError>;

    /// Clears the resumption secret: no ticket's key is derived after it.
    fn forget_resumption(&mut self);

    /// `TLS-Exporter(label, context, len)` of Section 7.5 from the exporter secret,
    /// as a key: see [`ExporterSecret::export_key_out`].
    fn export_key_out(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
        out: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, TLSError>;

    /// Whether there is an exporter secret: there is none before the server's Finished,
    /// once it is forgotten, or where a device derived the secrets and gave none.
    fn has_exporter(&self) -> bool;

    /// Clears the exporter secret: nothing is exported after it.
    fn forget_exporter(&mut self);

    /// Moves the direction read to the next generation of its secret (Section 7.2).
    fn update_read(&mut self) -> Result<(), TLSError>;

    /// Moves the direction written to the next generation of its secret.
    fn update_write(&mut self) -> Result<(), TLSError>;

    /// Whether `records` more records are more than the key written under is still to
    /// protect: of one, whether it has protected as many as it is to.
    fn write_key_is_short_of(&self, records: u64) -> bool;

    /// Whether records read are protected yet.
    fn reads_protected(&self) -> bool;

    /// Whether records written are protected yet.
    fn writes_protected(&self) -> bool;

    /// Opens a protected record: see [`RecordOpener::open_inplace`].
    fn open_inplace(&mut self, record: &mut [u8]) -> Result<(ContentType, usize), TLSError>;

    /// Protects a record: see [`RecordSealer::seal_out`].
    fn seal_out(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TLSError>;
}

/// The keys of a connection under one suite: `H` its hash and `K` its AEAD's key.
pub(crate) struct SuiteKeys<H, K, const KEY_LEN: usize, const HASH_LEN: usize> {
    role: Role,
    strength: SecurityStrength,
    /// From the ServerHello to the server's Finished.
    handshake: Option<HandshakeSecret<H>>,
    /// The secret the direction written is under, and its key.
    write_secret: Option<TrafficSecret<H>>,
    sealer: Option<RecordSealer<K>>,
    /// The secret the direction read is under, and its key.
    read_secret: Option<TrafficSecret<H>>,
    opener: Option<RecordOpener<K>>,
    /// The client's application traffic secret, while its direction is still under the
    /// handshake's.
    pending: Option<TrafficSecret<H>>,
    /// The exporter secret, from the server's Finished on.
    exporter: Option<ExporterSecret<H>>,
    /// The Main Secret, from the server's Finished to the client's.
    main: Option<MainSecret<H>>,
    /// The resumption secret, from the client's Finished on, where tickets are in use.
    resumption: Option<ResumptionSecret<H>>,
    /// The records of data and of flights a write key protects before it is updated.
    pub(crate) record_limit: u64,
}

impl<H, K, const KEY_LEN: usize, const HASH_LEN: usize> SuiteKeys<H, K, KEY_LEN, HASH_LEN>
where
    H: HKDFParams + HMACParams<MACKey = KeyMaterial<HASH_LEN>>,
    K: FromKeyMaterial<KEY_LEN>
        + AEADInPlaceEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>
        + AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>,
{
    // Not inlined: inlined into the arms of a match over the suites it becomes one run of
    // stores over every suite's layout, some from a register only another arm sets, and
    // the bytes of a `None` that this suite's fields do not cover keep them.
    #[inline(never)]
    fn new(role: Role, record_limit: u64) -> Self {
        SuiteKeys {
            role,
            strength: SecurityStrength::None,
            handshake: None,
            write_secret: None,
            sealer: None,
            read_secret: None,
            opener: None,
            pending: None,
            exporter: None,
            main: None,
            resumption: None,
            record_limit,
        }
    }

    /// The AEAD key of a traffic secret. The key is as strong as the secret, which for a
    /// 256-bit cipher under a 128-bit key exchange is less than its length: it is made
    /// through the weak form and reports what it is.
    fn key(secret: &TrafficSecret<H>) -> Result<K, TLSError> {
        let material = secret.key::<KEY_LEN>()?;
        K::from_key_material_allow_weak(&material)
            .map_err(|_| TLSError::KeySchedule("the AEAD refused the traffic key"))
    }

    fn sealer(secret: &TrafficSecret<H>) -> Result<RecordSealer<K>, TLSError> {
        Ok(RecordSealer::new(Self::key(secret)?, &*secret.iv()?))
    }

    fn opener(secret: &TrafficSecret<H>) -> Result<RecordOpener<K>, TLSError> {
        Ok(RecordOpener::new(Self::key(secret)?, &*secret.iv()?))
    }

    fn set_write(&mut self, secret: TrafficSecret<H>) -> Result<(), TLSError> {
        self.sealer = Some(Self::sealer(&secret)?);
        self.write_secret = Some(secret);
        Ok(())
    }

    fn set_read(&mut self, secret: TrafficSecret<H>) -> Result<(), TLSError> {
        self.opener = Some(Self::opener(&secret)?);
        self.read_secret = Some(secret);
        Ok(())
    }

    /// Puts both directions under the handshake traffic secrets.
    fn set_handshake(
        &mut self,
        client: TrafficSecret<H>,
        server: TrafficSecret<H>,
    ) -> Result<(), TLSError> {
        match self.role {
            Role::Client => {
                self.set_write(client)?;
                self.set_read(server)
            }
            Role::Server => {
                self.set_write(server)?;
                self.set_read(client)
            }
        }
    }

    /// Puts what the server writes under its application traffic secret, and keeps the
    /// client's for when its Finished has gone.
    fn set_application(
        &mut self,
        client: TrafficSecret<H>,
        server: TrafficSecret<H>,
    ) -> Result<(), TLSError> {
        match self.role {
            Role::Client => self.set_read(server)?,
            Role::Server => self.set_write(server)?,
        }
        self.pending = Some(client);
        Ok(())
    }
}

const NO_KEYS: TLSError = TLSError::KeySchedule("the keys of the step are not there");

/// The size of a stack wipe that the AES-GCM keys' frames decide: `portable` where
/// `bouncycastle-symmetric` is built without its hardware AES engine, and with it the size
/// for the target's. It is that crate's build that says which
/// ([`HARDWARE_ENGINE`](bouncycastle_symmetric::aes::HARDWARE_ENGINE)), not a feature of this
/// one, so the sizes hold whatever else in the dependency graph turns its `asm` feature on.
const fn by_engine(portable: usize, x86_64: usize, aarch64: usize) -> usize {
    if !bouncycastle_symmetric::aes::HARDWARE_ENGINE {
        portable
    } else if cfg!(target_arch = "x86_64") {
        x86_64
    } else {
        aarch64
    }
}

/// What the stack wipe overwrites after the handshake keys are derived, in 64-bit words:
/// 3072 bytes. The least that `dev_scripts/tls_stack_harness` passes with, the wipe's
/// margin taken out, is 2432 bytes (x86-64 release builds by rustc 1.88, 1.100 and 1.97
/// nightly).
///
/// On x86-64 where `bouncycastle-symmetric` has its hardware AES engine, which gives the
/// AES-GCM keys their GHASH powers and CPU proof and so makes the frames that install the
/// record keys deeper: 5120 bytes, over a quarter more than the deepest of `set_read`'s and `set_write`'s
/// frames and the `TrafficSecret` frame under it, which ends 4080 bytes below the wipe's
/// frame for TLS_AES_256_GCM_SHA384 with the CPU asked at run time under rustc 1.100.1 (3776
/// under 1.88; 3248 and 3088 with the CPU's AES declared), read from the assembly. The same
/// holds for each step below, with its own figures.
///
/// On AArch64 with the hardware AES engine, by the same reading: 4160 bytes, over a
/// quarter more than 3280, the deepest of the four builds read: rustc 1.88 on macOS, the CPU's AES
/// declared (3232 under 1.100.1; 2864 and 2848 on arm64 Linux under 1.88 and 1.100.1, asked at run
/// time).
const START_HANDSHAKE_STACK_WORDS: usize = by_engine(384, 640, 520);

/// The same after each of the other steps, each with the least the harness passes with,
/// measured as that one was. The handshake keys from a device's secrets: 2816 bytes, the
/// least 2240.
///
/// On x86-64 with the hardware AES engine: 4608 bytes, over a quarter more
/// than 3664 (rustc 1.88; 3616 under 1.100.1; 3136 and 2624 declared).
///
/// On AArch64 with the hardware AES engine: 3968 bytes, over a quarter more
/// than 3152, the deepest, rustc 1.88 on macOS (2720 under 1.100.1; 2720 and 2336 on arm64 Linux).
const START_HANDSHAKE_UNDER_STACK_WORDS: usize = by_engine(352, 576, 496);

/// The application keys as they are derived: 3072 bytes, the least 2368.
///
/// On x86-64 with the hardware AES engine: 4864 bytes, over a quarter more than
/// 3872 (rustc 1.100.1; 3712 under 1.88; 3184 and 2880 declared).
///
/// On AArch64 with the hardware AES engine: 4032 bytes, over a quarter more than
/// 3200, the deepest, rustc 1.88 on macOS (3008 under 1.100.1; 2768 and 2624 on arm64 Linux).
const START_APPLICATION_STACK_WORDS: usize = by_engine(384, 608, 504);

/// The application keys from a device's secrets: 2816 bytes, the least 2176.
///
/// On x86-64 with the hardware AES engine: 4544 bytes, over a quarter
/// more than 3632 (rustc 1.88; 3600 under 1.100.1; 3104 and 2608 declared).
///
/// On AArch64 with the hardware AES engine: 3904 bytes, over a quarter more
/// than 3120, the deepest, rustc 1.88 on macOS (2736 under 1.100.1; 2688 and 2352 on arm64 Linux).
const START_APPLICATION_UNDER_STACK_WORDS: usize = by_engine(352, 568, 488);

/// The end of the handshake: 2816 bytes, the least 2176.
///
/// On x86-64 with the hardware AES engine: 4224 bytes, over a quarter more than
/// 3376 (rustc 1.100.1; 3360 under 1.88; 2832 and 2384 declared).
///
/// On AArch64 with the hardware AES engine: 3584 bytes, over a quarter more than
/// 2832, the deepest, rustc 1.88 on macOS (2496 under 1.100.1; 2416 and 2112 on arm64 Linux).
const FINISH_HANDSHAKE_STACK_WORDS: usize = by_engine(352, 528, 448);

/// A Finished, checked or written: 1856 bytes, the least 1472 (x86-64, rustc 1.100; 768
/// under 1.88 and 1.97 nightly; arm64 is not measured). In the handshake the wipes that
/// follow reach it; a Finished after the handshake has none to follow.
const FINISHED_STACK_WORDS: usize = 232;

/// An exported key: 512 bytes, the least 320.
const EXPORT_STACK_WORDS: usize = 64;

/// A key update, of either direction: 2560 bytes, the least 1984.
///
/// On x86-64 with the hardware AES engine: 4224 bytes, over a quarter more than 3376
/// (rustc 1.88; 3248 under 1.100.1; 2848 and 2256 declared).
///
/// On AArch64 with the hardware AES engine: 3584 bytes, over a quarter more than 2848, the
/// deepest, rustc 1.88 on macOS (2336 under 1.100.1; 2432 and 1952 on arm64 Linux).
const UPDATE_STACK_WORDS: usize = by_engine(320, 528, 448);

impl<H, K, const KEY_LEN: usize, const HASH_LEN: usize> Protection
    for SuiteKeys<H, K, KEY_LEN, HASH_LEN>
where
    H: HKDFParams + HMACParams<MACKey = KeyMaterial<HASH_LEN>> + PSKHash,
    K: FromKeyMaterial<KEY_LEN>
        + AEADInPlaceEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>
        + AEADInPlaceDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN>,
{
    fn start_handshake(
        &mut self,
        psk: Option<&AnyPSK>,
        shared_secret: &SharedSecret,
        transcript_hash: &[u8],
    ) -> Result<(), TLSError> {
        // In a frame whose stack is overwritten afterwards: each secret of the schedule
        // is returned by value, and moved to where it is kept, which leaves copies.
        in_wiped_frame::<START_HANDSHAKE_STACK_WORDS, _>(|| {
            let early = match psk {
                None => EarlySecret::<H>::without_psk()?,
                Some(psk) => EarlySecret::with_psk(H::psk(psk).ok_or(TLSError::KeySchedule(
                    "the pre-shared key is not for the suite's hash",
                ))?)?,
            };
            let handshake = early.into_handshake_secret(shared_secret)?;
            let client = handshake.client_traffic_secret(transcript_hash)?;
            let server = handshake.server_traffic_secret(transcript_hash)?;
            self.strength = handshake.security_strength();
            self.set_handshake(client, server)?;
            self.handshake = Some(handshake);
            Ok(())
        })
    }

    fn start_handshake_under(
        &mut self,
        client: &[u8],
        server: &[u8],
        strength: SecurityStrength,
    ) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`.
        in_wiped_frame::<START_HANDSHAKE_UNDER_STACK_WORDS, _>(|| {
            let client = TrafficSecret::from_bytes(client, strength)?;
            let server = TrafficSecret::from_bytes(server, strength)?;
            self.strength = client.security_strength();
            self.set_handshake(client, server)
        })
    }

    fn start_application_under(
        &mut self,
        client: &[u8],
        server: &[u8],
        exporter: Option<&[u8]>,
    ) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`.
        in_wiped_frame::<START_APPLICATION_UNDER_STACK_WORDS, _>(|| {
            let strength = self.strength;
            let client = TrafficSecret::from_bytes(client, strength)?;
            let server = TrafficSecret::from_bytes(server, strength)?;
            if let Some(exporter) = exporter {
                self.exporter = Some(ExporterSecret::from_bytes(exporter, strength)?);
            }
            self.set_application(client, server)
        })
    }

    fn verify_peer_finished(
        &self,
        transcript_hash: &[u8],
        verify_data: &[u8],
    ) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`: the finished key is derived here.
        in_wiped_frame::<FINISHED_STACK_WORDS, _>(|| {
            self.read_secret.as_ref().ok_or(NO_KEYS)?.verify_finished(transcript_hash, verify_data)
        })
    }

    fn own_finished_out(
        &self,
        transcript_hash: &[u8],
        out: &mut [u8; MAX_HASH_LEN],
    ) -> Result<usize, TLSError> {
        out.fill(0);
        // In a wiped frame, as in `verify_peer_finished`.
        in_wiped_frame::<FINISHED_STACK_WORDS, _>(|| {
            let secret = self.write_secret.as_ref().ok_or(NO_KEYS)?;
            let verify_data = secret.finished_verify_data::<HASH_LEN>(transcript_hash)?;
            out.get_mut(..HASH_LEN).ok_or(NO_KEYS)?.copy_from_slice(&verify_data);
            Ok(HASH_LEN)
        })
    }

    fn start_application(&mut self, transcript_hash: &[u8]) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`.
        in_wiped_frame::<START_APPLICATION_STACK_WORDS, _>(|| {
            // A secret is dropped where it is held, here and below: one moved out of its
            // place would leave its octets there ([`forget`]).
            let main: MainSecret<H> = self.handshake.as_ref().ok_or(NO_KEYS)?.main_secret()?;
            forget(&mut self.handshake);
            let client = main.client_traffic_secret(transcript_hash)?;
            let server = main.server_traffic_secret(transcript_hash)?;
            self.exporter = Some(main.exporter_secret(transcript_hash)?);
            self.set_application(client, server)?;
            self.main = Some(main);
            Ok(())
        })
    }

    fn finish_handshake(&mut self, client_finished_hash: Option<&[u8]>) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`.
        in_wiped_frame::<FINISH_HANDSHAKE_STACK_WORDS, _>(|| {
            // The Main Secret is not here when a device derived from it.
            let resumption = client_finished_hash.map(|hash| {
                self.main.as_ref().ok_or(NO_KEYS).and_then(|main| main.resumption_secret(hash))
            });
            forget(&mut self.main);
            if let Some(resumption) = resumption {
                self.resumption = Some(resumption?);
            }
            let secret = self.pending.as_ref().ok_or(NO_KEYS)?.copy();
            forget(&mut self.pending);
            match self.role {
                Role::Client => self.set_write(secret),
                Role::Server => self.set_read(secret),
            }
        })
    }

    fn ticket_psk(&self, ticket_nonce: &[u8]) -> Result<AnyPSK, TLSError> {
        Ok(H::any(self.resumption.as_ref().ok_or(NO_KEYS)?.ticket_psk(ticket_nonce)?))
    }

    fn forget_resumption(&mut self) {
        forget(&mut self.resumption);
    }

    fn export_key_out(
        &self,
        label: &[u8],
        context: &[u8],
        len: usize,
        out: &mut dyn KeyMaterialTrait,
    ) -> Result<usize, TLSError> {
        // In a wiped frame, as in `start_handshake`: the secret of the label is returned
        // by value.
        in_wiped_frame::<EXPORT_STACK_WORDS, _>(|| {
            self.exporter.as_ref().ok_or(NO_KEYS)?.export_key_out(label, context, len, out)
        })
    }

    fn has_exporter(&self) -> bool {
        self.exporter.is_some()
    }

    fn forget_exporter(&mut self) {
        forget(&mut self.exporter);
    }

    fn update_read(&mut self) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`.
        in_wiped_frame::<UPDATE_STACK_WORDS, _>(|| {
            let next = self.read_secret.as_ref().ok_or(NO_KEYS)?.next_generation()?;
            self.set_read(next)
        })
    }

    fn update_write(&mut self) -> Result<(), TLSError> {
        // In a wiped frame, as in `start_handshake`.
        in_wiped_frame::<UPDATE_STACK_WORDS, _>(|| {
            let next = self.write_secret.as_ref().ok_or(NO_KEYS)?.next_generation()?;
            // The sealer in use stays until the next one has been made: a step that fails
            // leaves records, the failure's alert among them, protected.
            self.set_write(next)
        })
    }

    fn write_key_is_short_of(&self, records: u64) -> bool {
        self.sealer.as_ref().is_some_and(|sealer| {
            sealer.records_sealed().saturating_add(records) > self.record_limit
        })
    }

    fn reads_protected(&self) -> bool {
        self.opener.is_some()
    }

    fn writes_protected(&self) -> bool {
        self.sealer.is_some()
    }

    fn open_inplace(&mut self, record: &mut [u8]) -> Result<(ContentType, usize), TLSError> {
        self.opener.as_mut().ok_or(NO_KEYS)?.open_inplace(record)
    }

    fn seal_out(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TLSError> {
        self.sealer.as_mut().ok_or(NO_KEYS)?.seal_out(content_type, content, 0, out)
    }
}

/// The keys of a connection, under the suite that was selected.
// The variants differ by the size of an AES-128 and an AES-256 key schedule; boxing the
// larger would need an allocator.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Keys {
    /// TLS_AES_128_GCM_SHA256.
    AES128GCM(SuiteKeys<SHA256, AES128Key<GCM>, 16, 32>),
    /// TLS_AES_256_GCM_SHA384.
    AES256GCM(SuiteKeys<SHA384, AES256Key<GCM>, 32, 48>),
    /// TLS_CHACHA20_POLY1305_SHA256.
    ChaCha20Poly1305(SuiteKeys<SHA256, ChaCha20Poly1305Key, 32, 32>),
    /// TLS_SM4_GCM_SM3: RFC 8998 Section 3.5.1's AEAD_SM4_GCM.
    SM4GCM(SuiteKeys<SM3, SM4Key<GCM>, 16, 32>),
    /// TLS_SM4_CCM_SM3: RFC 8998 Section 3.5.2's AEAD_SM4_CCM, "The nonce length n is 12.
    /// The tag length t is 16. The value of q is 3", which is what a 12-octet nonce
    /// leaves of a block.
    SM4CCM(SuiteKeys<SM3, SM4Key<CCM<NONCE_LEN, TAG_LEN>>, 16, 32>),
}

/// What [`Keys::new_in`] overwrites below it before the keys are made, in 64-bit words:
/// 1440 bytes, over a quarter more than the frame the keys are put together in, which ends
/// 1120 bytes below `new_in`'s under rustc 1.88, 1.100 and 1.97 nightly (x86-64, read
/// from the assembly; arm64 is not measured). [`SuiteKeys::new`] has no frame.
///
/// On x86-64 with the hardware AES engine, whose AES-GCM keys hold their GHASH powers (`H` to
/// `H^16`) and CPU proof, which make `Option<Keys>` 1640 bytes (the CPU's AES declared) or
/// 1648 (asked at run time): 4000 bytes, over a quarter more than the frame
/// the keys are put together in, which ends 3184 bytes below `new_in`'s with the CPU asked
/// at run time under rustc 1.100.1 (3168 under 1.88; 1648 under both with the CPU's AES
/// declared), read from the assembly.
///
/// On AArch64 with the hardware AES engine, whose AES-GCM keys hold their GHASH powers (`H`
/// to `H^8`), which make `Option<Keys>` 1376 bytes (the CPU's AES declared) or 1384 (asked
/// at run time): 3328 bytes, over a quarter more than the frame the keys are put
/// together in, which ends 2656 bytes below `new_in`'s with the CPU asked at run time under
/// rustc 1.88 and 1.100.1 (1408 with the CPU's AES declared), read from the assembly
/// (aarch64-apple-darwin).
const NEW_KEYS_STACK_WORDS: usize = by_engine(180, 500, 416);

// No padding in a suite's sealer or opener.
const _: () = {
    let () = RecordSealer::<AES128Key<GCM>>::NO_PADDING;
    let () = RecordOpener::<AES128Key<GCM>>::NO_PADDING;
    let () = RecordSealer::<AES256Key<GCM>>::NO_PADDING;
    let () = RecordOpener::<AES256Key<GCM>>::NO_PADDING;
    let () = RecordSealer::<ChaCha20Poly1305Key>::NO_PADDING;
    let () = RecordOpener::<ChaCha20Poly1305Key>::NO_PADDING;
    let () = RecordSealer::<SM4Key<GCM>>::NO_PADDING;
    let () = RecordOpener::<SM4Key<GCM>>::NO_PADDING;
    let () = RecordSealer::<SM4Key<CCM<NONCE_LEN, TAG_LEN>>>::NO_PADDING;
    let () = RecordOpener::<SM4Key<CCM<NONCE_LEN, TAG_LEN>>>::NO_PADDING;
};

impl Keys {
    /// The keys, none derived yet, of `suite`, if it is one of this crate's.
    pub(crate) fn new(suite: CipherSuite, role: Role) -> Option<Self> {
        Some(match suite {
            CipherSuite::TLS_AES_128_GCM_SHA256 => {
                Keys::AES128GCM(SuiteKeys::new(role, AES_GCM_RECORD_LIMIT))
            }
            CipherSuite::TLS_AES_256_GCM_SHA384 => {
                Keys::AES256GCM(SuiteKeys::new(role, AES_GCM_RECORD_LIMIT))
            }
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256 => {
                Keys::ChaCha20Poly1305(SuiteKeys::new(role, CHACHA20_POLY1305_RECORD_LIMIT))
            }
            CipherSuite::TLS_SM4_GCM_SM3 => {
                Keys::SM4GCM(SuiteKeys::new(role, SM4_GCM_RECORD_LIMIT))
            }
            CipherSuite::TLS_SM4_CCM_SM3 => {
                Keys::SM4CCM(SuiteKeys::new(role, SM4_CCM_RECORD_LIMIT))
            }
            _ => return None,
        })
    }

    /// [`Self::new`] in `slot`, where a connection keeps its keys. The keys are put together
    /// in a frame and copied to the slot whole, every suite's at the largest's size, and what
    /// of them is never written, the bytes of each `None` and what a smaller suite's leave,
    /// is that frame as it lay. So the stack below is overwritten first, and the keys are
    /// made in a frame of its own there, as [`forget_within`] clears a slot.
    #[inline(never)]
    pub(crate) fn new_in(
        slot: &mut Option<Self>,
        suite: CipherSuite,
        role: Role,
    ) -> Option<&mut Self> {
        const { assert!(size_of::<Option<Keys>>() <= NEW_KEYS_STACK_WORDS * 8) };
        wipe_stack_below::<NEW_KEYS_STACK_WORDS>();
        let keys = Self::made_in(slot, suite, role);
        // Keeps `made_in` from being a tail call, which would run it in this frame's place.
        core::hint::black_box(());
        keys
    }

    /// [`Self::new_in`]'s construction.
    #[inline(never)]
    fn made_in(slot: &mut Option<Self>, suite: CipherSuite, role: Role) -> Option<&mut Self> {
        Some(match suite {
            CipherSuite::TLS_AES_128_GCM_SHA256 => {
                slot.insert(Keys::AES128GCM(SuiteKeys::new(role, AES_GCM_RECORD_LIMIT)))
            }
            CipherSuite::TLS_AES_256_GCM_SHA384 => {
                slot.insert(Keys::AES256GCM(SuiteKeys::new(role, AES_GCM_RECORD_LIMIT)))
            }
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256 => slot.insert(Keys::ChaCha20Poly1305(
                SuiteKeys::new(role, CHACHA20_POLY1305_RECORD_LIMIT),
            )),
            CipherSuite::TLS_SM4_GCM_SM3 => {
                slot.insert(Keys::SM4GCM(SuiteKeys::new(role, SM4_GCM_RECORD_LIMIT)))
            }
            CipherSuite::TLS_SM4_CCM_SM3 => {
                slot.insert(Keys::SM4CCM(SuiteKeys::new(role, SM4_CCM_RECORD_LIMIT)))
            }
            _ => return None,
        })
    }

    /// The suite's hash.
    pub(crate) const fn hash(&self) -> SuiteHash {
        match self {
            Keys::AES128GCM(_) | Keys::ChaCha20Poly1305(_) => SuiteHash::SHA256,
            Keys::AES256GCM(_) => SuiteHash::SHA384,
            Keys::SM4GCM(_) | Keys::SM4CCM(_) => SuiteHash::SM3,
        }
    }

    /// The suite's code point.
    pub(crate) const fn suite(&self) -> CipherSuite {
        match self {
            Keys::AES128GCM(_) => CipherSuite::TLS_AES_128_GCM_SHA256,
            Keys::AES256GCM(_) => CipherSuite::TLS_AES_256_GCM_SHA384,
            Keys::ChaCha20Poly1305(_) => CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            Keys::SM4GCM(_) => CipherSuite::TLS_SM4_GCM_SM3,
            Keys::SM4CCM(_) => CipherSuite::TLS_SM4_CCM_SM3,
        }
    }

    /// The strength of what the keys come from, once there is that: the key exchange's,
    /// capped by the suite's hash, or the pre-shared key's if a resumed handshake's is the
    /// weaker.
    pub(crate) const fn security_strength(&self) -> SecurityStrength {
        match self {
            Keys::AES128GCM(keys) => keys.strength,
            Keys::AES256GCM(keys) => keys.strength,
            Keys::ChaCha20Poly1305(keys) => keys.strength,
            Keys::SM4GCM(keys) => keys.strength,
            Keys::SM4CCM(keys) => keys.strength,
        }
    }

    /// The keys, as what every suite does with them, to read from.
    pub(crate) fn protection_ref(&self) -> &dyn Protection {
        match self {
            Keys::AES128GCM(keys) => keys,
            Keys::AES256GCM(keys) => keys,
            Keys::ChaCha20Poly1305(keys) => keys,
            Keys::SM4GCM(keys) => keys,
            Keys::SM4CCM(keys) => keys,
        }
    }

    /// The keys, as what every suite does with them.
    pub(crate) fn protection(&mut self) -> &mut dyn Protection {
        match self {
            Keys::AES128GCM(keys) => keys,
            Keys::AES256GCM(keys) => keys,
            Keys::ChaCha20Poly1305(keys) => keys,
            Keys::SM4GCM(keys) => keys,
            Keys::SM4CCM(keys) => keys,
        }
    }
}
