//! The key exchange of RFC 9846 Sections 4.3.8 and 7.4, over one interface for a
//! Diffie-Hellman group and a KEM: the client generates a key share and keeps its private
//! half ([`ClientKeyShare`]); the server, given that share, produces its own and the
//! shared secret ([`server_share_out`]); the client, given the server's share, produces
//! the same secret ([`ClientKeyShare::shared_secret_out`]).
//!
//! | [`Group`] | `NamedGroup` | client share | server share | secret | strength |
//! |---|---|---|---|---|---|
//! | [`X25519MLKEM768`] | 0x11EC | 1216 | 1120 | 64 | 128 |
//! | [`X25519`] | `x25519` | 32 | 32 | 32 | 128 |
//! | [`ECCDH<P256>`](ECCDH) | `secp256r1` | 65 | 65 | 32 | 128 |
//! | [`ECCDH<P384>`](ECCDH) | `secp384r1` | 97 | 97 | 48 | 192 |
//! | [`ECCDH<CurveSM2>`](ECCDH) | `curveSM2` | 65 | 65 | 32 | 128 |
//! | [`MLKEM512`] | `mlkem512` | 800 | 768 | 32 | 128 |
//! | [`MLKEM768`] | `mlkem768` | 1184 | 1088 | 32 | 192 |
//! | [`MLKEM1024`] | `mlkem1024` | 1568 | 1568 | 32 | 256 |
//!
//! A group is named by the algorithm's own marker, and what a share holds is that
//! algorithm's: for X25519MLKEM768 the three values of
//! [`bouncycastle_hybrid::x25519mlkem768`], and for the ML-KEM groups of
//! draft-ietf-tls-mlkem-11 the encapsulation key and the ciphertext of
//! [`bouncycastle_pqc::mlkem`], "directly encoded with fixed lengths as in \[FIPS203\]"
//! (Section 4.2), the shared secret going "in place of the (EC)DHE shared secret"
//! (Section 4.3). curveSM2 is RFC 8998's group, for a configuration of its profile
//! ([`shangmi`](crate::shangmi)) and no other. secp521r1, x448, the finite-field groups
//! and the other hybrids of RFC 10024 are not here.
//!
//! The typed forms above take the group as a type. A handshake learns its group from the
//! peer, so [`AnyClientKeyShare`] and [`any_server_share_out`] take a [`SupportedGroup`]
//! at run time and give the secret as a [`SharedSecret`], whatever its length.
//! [`DEFAULT_SUPPORTED_GROUPS`] and [`DEFAULT_KEY_SHARES`] are a client's default offer,
//! which the ML-KEM groups and curveSM2 are not in: a configuration names the first to
//! have them, and is one of the profile to have the second.
//!
//! ```
//! use bouncycastle_core::key_material::KeyMaterial;
//! use bouncycastle_rng::DefaultRNG;
//! use bouncycastle_tls::group::{ClientKeyShare, Group, X25519, server_share_out};
//!
//! let mut rng = DefaultRNG::default();
//! // The client: a key share, and the `key_exchange` it sends.
//! let client = ClientKeyShare::<X25519>::generate(&mut rng).unwrap();
//! let mut client_share = [0u8; X25519::CLIENT_SHARE_LEN];
//! client.share_out(&mut client_share).unwrap();
//!
//! // The server: its own `key_exchange`, and the secret.
//! let mut server_share = [0u8; X25519::SERVER_SHARE_LEN];
//! let mut server_secret = KeyMaterial::<32>::new();
//! server_share_out::<X25519>(&mut rng, &client_share, &mut server_share, &mut server_secret)
//!     .unwrap();
//!
//! // The client: the same secret, from the server's share.
//! let mut client_secret = KeyMaterial::<32>::new();
//! client.shared_secret_out(&server_share, &mut client_secret).unwrap();
//! assert_eq!(client_secret, server_secret);
//! ```
//!
//! # 🚨 Security Considerations 🚨
//!
//! - The shared secret is typed [`KeyType::SharedSecret`](bouncycastle_core::key_material::KeyType)
//!   at the strength its algorithm states, which is what the key schedule's secrets and
//!   the traffic keys after it then carry: 128 bits for the hybrid, which is what holds
//!   whichever of its halves stands. An ML-KEM group's secret is as ML-KEM types it,
//!   `CryptographicRandom` at the parameter set's strength: 128 bits for ML-KEM-512
//!   under any cipher suite, and for ML-KEM-1024 what the suite's hash carries of 256.
//! - "The key_exchange values for each KeyShareEntry MUST be generated independently"
//!   (Section 4.3.8): a [`ClientKeyShare`] is made from the RNG, cannot be copied, and is
//!   consumed by the one agreement it makes. The server's private half does not leave
//!   [`server_share_out`].
//! - A peer's share is checked as each group requires before it is used; see the
//!   functions. The secp256r1, secp384r1 and curveSM2 shares are the uncompressed form only
//!   (Section 4.3.8.2), though the key type under them reads a compressed point too.
//! - An ECDH secret that is all zero, which a valid point can give (x = 0), is refused as
//!   [`TLSError::KeyExchange`]: the peer broke no rule, Section 7.4.2 requiring the check
//!   of X25519 and X448 only, and the key schedule has no use for the value.
//! - A group's RNG must be as strong as [`Group::RNG_STRENGTH`], which for the hybrid is
//!   ML-KEM-768's 192 bits and not the 128 its secret claims, and for an ML-KEM group its
//!   parameter set's strength: a side whose RNG is weaker leaves that group out of what
//!   it offers or selects ([`SupportedGroup::rng_strength`]).
//! - An ML-KEM group stands on ML-KEM alone, where the hybrid holds while either of its
//!   halves does. "Implementers must evaluate their specific security, performance, and
//!   operational constraints when deciding whether to deploy standalone ML-KEM or a
//!   hybrid construction" (draft-ietf-tls-mlkem-11 Section 5).
//! - The stack that an operation on a private half or a shared secret used is overwritten
//!   when it returns, the server's half and the generating and writing of a share
//!   included, to a depth measured for each group in a release build
//!   (`dev_scripts/check_tls_stack.sh`). That is best effort, and it is of the frames below
//!   the call: a move wipes nothing, so a share returned by value
//!   ([`ClientKeyShare::generate`], [`AnyClientKeyShare::generate`]) or passed by value
//!   (the two `shared_secret_out`) is the caller's to place, and what the caller's frames
//!   hold of it stays until it is overwritten. [`AnyClientKeyShare::generate_out`] makes
//!   a share where it is kept.
//! - Which groups may be negotiated and that a share's group is one that was offered are
//!   the state machine's to check, not this module's.

use core::fmt::{self, Debug, Formatter};

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::{KEMError, KeyAgreementError};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, KeyPairGenerator, PublicKey, RNG};
use bouncycastle_ec::curve::Curve;
pub use bouncycastle_ec::eccdh::ECCDH;
use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
pub use bouncycastle_ec::x25519::X25519;
use bouncycastle_ec::x25519::{self, X25519PrivateKey, X25519PublicKey};
pub use bouncycastle_ec::{CurveSM2, P256, P384};
pub use bouncycastle_hybrid::x25519mlkem768::X25519MLKEM768;
use bouncycastle_hybrid::x25519mlkem768::{
    self, X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey,
};
use bouncycastle_pqc::mlkem::{
    MLKEM_SS_LEN, MLKEM512_CT_LEN, MLKEM512_PK_LEN, MLKEM512PrivateKey, MLKEM512PublicKey,
    MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768PrivateKey, MLKEM768PublicKey, MLKEM1024_CT_LEN,
    MLKEM1024_PK_LEN, MLKEM1024PrivateKey, MLKEM1024PublicKey, MLKEMPrivateKeyTrait,
    MLKEMPublicKeyTrait,
};
pub use bouncycastle_pqc::mlkem::{MLKEM512, MLKEM768, MLKEM1024};
use bouncycastle_utils::secret::ZeroizablePrimitive;
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;

use crate::TLSError;
use crate::codepoint::NamedGroup;
use crate::suite::{forget_within, forget_words};

/// The longest client share of the groups here, ML-KEM-1024's.
pub const MAX_CLIENT_SHARE_LEN: usize = MLKEM1024_PK_LEN;
/// The longest server share of the groups here, ML-KEM-1024's.
pub const MAX_SERVER_SHARE_LEN: usize = MLKEM1024_CT_LEN;
/// The longest shared secret of the groups here, X25519MLKEM768's.
pub const MAX_SHARED_SECRET_LEN: usize = x25519mlkem768::SS_LEN;

const _: () = assert!(
    MAX_CLIENT_SHARE_LEN >= x25519mlkem768::PK_LEN
        && MAX_SERVER_SHARE_LEN >= x25519mlkem768::CT_LEN
        && MAX_SHARED_SECRET_LEN >= MLKEM_SS_LEN
);

/// The shared secret of a group chosen at run time: as many octets as the group gives,
/// typed and labelled as the group's own secret is.
pub type SharedSecret = KeyMaterial<MAX_SHARED_SECRET_LEN>;

mod sealed {
    use super::*;

    /// What a group does, over its algorithm's own key type. The share buffers are of the
    /// group's exact lengths when these are called.
    pub trait Exchange {
        /// The client's private half.
        type Key;
        /// The secret, at its own length.
        type Secret: KeyMaterialTrait;
        /// How the algorithm types its secret.
        const SECRET_TYPE: KeyType;
        /// What the stack wipe overwrites after an operation of the group on a private
        /// half or a secret: an array of 64-bit words.
        type WipedStack: ZeroizablePrimitive;

        fn zeroized() -> Self::Key;
        fn generate_out(rng: &mut dyn RNG, key: &mut Self::Key) -> Result<(), TLSError>;
        fn client_share(key: &Self::Key, share: &mut [u8]) -> Result<(), TLSError>;
        fn client_agree(
            key: &Self::Key,
            server_share: &[u8],
            secret: &mut Self::Secret,
        ) -> Result<(), TLSError>;
        fn server_agree(
            rng: &mut dyn RNG,
            client_share: &[u8],
            server_share: &mut [u8],
            secret: &mut Self::Secret,
        ) -> Result<(), TLSError>;
    }

    /// A curve TLS 1.3 names as a group.
    pub trait NamedCurve: Curve {
        const NAMED_GROUP: NamedGroup;
    }
}

/// A key exchange group, named by its algorithm's marker: [`X25519MLKEM768`], [`X25519`],
/// [`ECCDH<P256>`](ECCDH), [`ECCDH<P384>`](ECCDH), [`ECCDH<CurveSM2>`](ECCDH), [`MLKEM512`],
/// [`MLKEM768`] and [`MLKEM1024`]. `G::Secret`, in the functions over a
/// group, is the group's shared secret: a `KeyMaterial<N>` of [`SHARED_SECRET_LEN`]
/// octets.
///
/// [`SHARED_SECRET_LEN`]: Self::SHARED_SECRET_LEN
pub trait Group: sealed::Exchange {
    /// The group's codepoint.
    const NAMED_GROUP: NamedGroup;
    /// The length of the `key_exchange` a client sends.
    const CLIENT_SHARE_LEN: usize;
    /// The length of the `key_exchange` a server sends.
    const SERVER_SHARE_LEN: usize;
    /// The length of the shared secret.
    const SHARED_SECRET_LEN: usize;
    /// The strength the shared secret is labelled with.
    const SECURITY_STRENGTH: SecurityStrength;
    /// The strength the RNG of either side must have, which is the algorithm's to state
    /// and can be above [`SECURITY_STRENGTH`](Self::SECURITY_STRENGTH).
    const RNG_STRENGTH: SecurityStrength;
}

/// The local half of an exchange failed for a reason that is not the peer's.
const fn local(what: &'static str) -> TLSError {
    TLSError::KeyExchange(what)
}

/// A secret the key schedule cannot take: an ECDH secret that is all zero comes back
/// `Zeroized`, with no error from the agreement. A secret is otherwise typed as its
/// algorithm types it: a shared secret, or for ML-KEM, whose K is uniform, random.
fn usable<G: Group>(secret: &G::Secret) -> Result<(), TLSError> {
    if secret.key_type() == G::SECRET_TYPE {
        Ok(())
    } else {
        Err(local("the exchange gave an all-zero shared secret"))
    }
}

/// The buffer's first `len` octets, cleared, for a share to be written to.
fn share_buffer(out: &mut [u8], len: usize) -> Result<&mut [u8], TLSError> {
    out.fill(0);
    out.get_mut(..len).ok_or(TLSError::OutputTooShort { required: len })
}

/// A client's key share for the group `G`: the private half of one exchange. It is made
/// from the RNG, is not `Clone`, and is consumed by the agreement.
pub struct ClientKeyShare<G: Group> {
    key: G::Key,
}

impl<G: Group> ClientKeyShare<G> {
    /// A new key share, generated from `rng`.
    ///
    /// # Errors
    /// [`TLSError::KeyExchange`] if the RNG fails or is weaker than
    /// [`Group::RNG_STRENGTH`].
    pub fn generate(rng: &mut dyn RNG) -> Result<Self, TLSError> {
        // Built in the wiped frame, `Result` and all: the move out of it leaves a copy of
        // the key there.
        in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| {
            let mut share = Self::unfilled();
            G::generate_out(rng, &mut share.key)?;
            Ok(share)
        })
    }

    /// A share with no key yet, for [`fill`](Self::fill).
    fn unfilled() -> Self {
        ClientKeyShare { key: G::zeroized() }
    }

    /// Generates the key where the share is, in a frame whose stack is overwritten
    /// afterwards.
    fn fill(&mut self, rng: &mut dyn RNG) -> Result<(), TLSError> {
        in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| G::generate_out(rng, &mut self.key))
    }

    /// The `key_exchange` of this share's `KeyShareEntry`, [`Group::CLIENT_SHARE_LEN`]
    /// octets, at the front of `out`; returns that length. The whole of `out` is cleared
    /// first, so a caller writing into a message passes the slice the share goes in.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`] if `out` is shorter.
    pub fn share_out(&self, out: &mut [u8]) -> Result<usize, TLSError> {
        let share = share_buffer(out, G::CLIENT_SHARE_LEN)?;
        // The public half is read out of the key, or computed from it.
        in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| G::client_share(&self.key, share))?;
        Ok(G::CLIENT_SHARE_LEN)
    }

    /// The shared secret with the server whose `key_exchange` is `server_share`, into
    /// `shared_secret`, which is zeroized first and left so on an error; returns the
    /// secret's length.
    ///
    /// # Errors
    /// [`TLSError::IllegalParameter`] for a share the group refuses:
    /// - of another length than [`Group::SERVER_SHARE_LEN`]. For X25519MLKEM768 "the
    ///   client MUST check if the ciphertext length matches the selected group and abort
    ///   with an illegal_parameter alert if it fails" (RFC 10024 Section 4.2), and for an
    ///   ML-KEM group "the client MUST check if the ciphertext length matches the selected
    ///   parameter set, and abort with an illegal_parameter alert if it fails"
    ///   (draft-ietf-tls-mlkem-11 Section 4.2); for the
    ///   others the field is among the "errors which conform to the formal protocol
    ///   syntax but are otherwise incorrect" (RFC 9846 Section 6.2), a
    ///   `key_exchange<1..2^16-1>` of a length its group does not have.
    /// - for secp256r1, secp384r1 and curveSM2, not the `UncompressedPointRepresentation` of a
    ///   point on the curve: "peers MUST validate each other's public value Q by ensuring
    ///   that the point is a valid point on the elliptic curve" (RFC 9846 Section
    ///   4.3.8.2).
    /// - for X25519, alone or in the hybrid, one that gives the all-zero secret:
    ///   "Implementations MUST check whether the computed Diffie-Hellman shared secret is
    ///   the all-zero value and abort if so" (RFC 9846 Section 7.4.2), which RFC 10024
    ///   Section 4.3 ends "with an illegal_parameter alert".
    ///
    /// [`TLSError::KeyExchange`], ended with `internal_error`, for anything else: "If
    /// ML-KEM decapsulation fails for any other reason, the connection MUST be aborted
    /// with an internal_error alert" (RFC 10024 Section 4.2, and in the same words
    /// draft-ietf-tls-mlkem-11 Section 4.2), and a secret of one of those three curves that is
    /// all zero, which a valid share can give.
    pub fn shared_secret_out(
        self,
        server_share: &[u8],
        shared_secret: &mut G::Secret,
    ) -> Result<usize, TLSError> {
        in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| {
            self.agree_out(server_share, shared_secret)
        })
    }

    /// [`shared_secret_out`](Self::shared_secret_out) with the share where it is, for a
    /// caller that wipes the stack this used.
    fn agree_out(
        &self,
        server_share: &[u8],
        shared_secret: &mut G::Secret,
    ) -> Result<usize, TLSError> {
        shared_secret.zeroize();
        if server_share.len() != G::SERVER_SHARE_LEN {
            return Err(TLSError::IllegalParameter("a server key share of the wrong length"));
        }
        let agreed = G::client_agree(&self.key, server_share, shared_secret)
            .and_then(|()| usable::<G>(shared_secret));
        if let Err(e) = agreed {
            shared_secret.zeroize();
            return Err(e);
        }
        Ok(G::SHARED_SECRET_LEN)
    }
}

/// The group's codepoint, and nothing of the key.
impl<G: Group> Debug for ClientKeyShare<G> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "ClientKeyShare({:#06x})", G::NAMED_GROUP.0)
    }
}

/// The server's half of an exchange over the group `G`: its `key_exchange`,
/// [`Group::SERVER_SHARE_LEN`] octets, at the front of `server_share`, and the shared
/// secret with the client whose `key_exchange` is `client_share`. Both outputs are cleared
/// first, the whole of `server_share` with them, and left so on an error; returns the
/// share's length. The server's private half is generated from `rng` and does not outlive
/// the call.
///
/// # Errors
/// [`TLSError::IllegalParameter`] for a client share the group refuses, as
/// [`ClientKeyShare::shared_secret_out`] does a server's, and for X25519MLKEM768 one whose
/// ML-KEM half fails the encapsulation key check of FIPS 203 Section 7.2 (RFC 10024
/// Section 4.2), and likewise an ML-KEM group's share (draft-ietf-tls-mlkem-11 Section
/// 4.2). [`TLSError::OutputTooShort`] if
/// `server_share` is too short, and [`TLSError::KeyExchange`] if the RNG fails or is
/// weaker than [`Group::RNG_STRENGTH`], or a secp256r1, secp384r1 or curveSM2 secret is all zero.
pub fn server_share_out<G: Group>(
    rng: &mut dyn RNG,
    client_share: &[u8],
    server_share: &mut [u8],
    shared_secret: &mut G::Secret,
) -> Result<usize, TLSError> {
    in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| {
        respond_out::<G>(rng, client_share, server_share, shared_secret)
    })
}

/// [`server_share_out`], for a caller that wipes the stack this used.
fn respond_out<G: Group>(
    rng: &mut dyn RNG,
    client_share: &[u8],
    server_share: &mut [u8],
    shared_secret: &mut G::Secret,
) -> Result<usize, TLSError> {
    shared_secret.zeroize();
    let share = share_buffer(server_share, G::SERVER_SHARE_LEN)?;
    if client_share.len() != G::CLIENT_SHARE_LEN {
        return Err(TLSError::IllegalParameter("a client key share of the wrong length"));
    }
    let agreed = G::server_agree(rng, client_share, share, shared_secret)
        .and_then(|()| usable::<G>(shared_secret));
    if let Err(e) = agreed {
        share.fill(0);
        shared_secret.zeroize();
        return Err(e);
    }
    Ok(G::SERVER_SHARE_LEN)
}

/*** x25519 ***/

/// What the stack wipe overwrites after an operation of x25519 on a private half or a
/// secret, in 64-bit words: 320 bytes, which is of this module's frames alone, X25519
/// wiping its own: the copies of its key that a share built by value leaves, and the shared
/// secret on its way out. The least that `dev_scripts/tls_stack_harness` passes with, the
/// wipe's margin taken out, is 256 bytes (x86-64 release builds by rustc 1.88, 1.100 and
/// 1.97 nightly, as are the figures below), and the same on arm64 (rustc 1.88.0 and
/// 1.100.1). That equals the wipe's own margin, so the harness passes with this at 0: only a
/// run with the margin out shows the size is enough.
const X25519_STACK_WORDS: usize = 40;

/// An agreement's failure: no shared secret is the peer's share, anything else is local.
fn agreement_error(error: KeyAgreementError) -> TLSError {
    match error {
        KeyAgreementError::AgreementFailed => {
            TLSError::IllegalParameter("the key share gives no shared secret")
        }
        _ => local("the key agreement could not be computed"),
    }
}

impl sealed::Exchange for X25519 {
    type Key = X25519PrivateKey;
    type Secret = KeyMaterial<{ x25519::SS_LEN }>;
    const SECRET_TYPE: KeyType = KeyType::SharedSecret;
    type WipedStack = [u64; X25519_STACK_WORDS];

    fn zeroized() -> X25519PrivateKey {
        X25519PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, key: &mut X25519PrivateKey) -> Result<(), TLSError> {
        X25519PrivateKey::generate_out(rng, key).map_err(|_| local("X25519 key generation failed"))
    }

    fn client_share(key: &X25519PrivateKey, share: &mut [u8]) -> Result<(), TLSError> {
        let public = key.pub_key().map_err(|_| local("an X25519 key that was not generated"))?;
        share.copy_from_slice(public.as_bytes());
        Ok(())
    }

    fn client_agree(
        key: &X25519PrivateKey,
        server_share: &[u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        // "32 bytes for X25519" (RFC 9846 Section 4.3.8.2): any 32 octets are a u-coordinate.
        let peer = X25519PublicKey::from_bytes(server_share)
            .map_err(|_| TLSError::IllegalParameter("an X25519 key share is 32 octets"))?;
        key.agree_out(&peer, RawSharedSecret, secret).map_err(agreement_error)?;
        Ok(())
    }

    fn server_agree(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        let mut key = Self::zeroized();
        Self::generate_out(rng, &mut key)?;
        Self::client_agree(&key, client_share, secret)?;
        Self::client_share(&key, server_share)
    }
}

impl Group for X25519 {
    const NAMED_GROUP: NamedGroup = NamedGroup::X25519;
    const CLIENT_SHARE_LEN: usize = x25519::PK_LEN;
    const SERVER_SHARE_LEN: usize = x25519::PK_LEN;
    const SHARED_SECRET_LEN: usize = x25519::SS_LEN;
    const SECURITY_STRENGTH: SecurityStrength = X25519::MAX_SECURITY_STRENGTH;
    const RNG_STRENGTH: SecurityStrength = X25519::MAX_SECURITY_STRENGTH;
}

/*** secp256r1, secp384r1 and curveSM2 ***/

/// `legacy_form = 4` of `UncompressedPointRepresentation` (RFC 9846 Section 4.3.8.2).
const UNCOMPRESSED: u8 = 4;

/// The same for secp256r1, secp384r1 and curveSM2: 1024 bytes, which is of this module's
/// frames alone, ECC CDH wiping its own. The least the harness passes with is 384 bytes.
const ECDHE_STACK_WORDS: usize = 128;

impl sealed::NamedCurve for P256 {
    const NAMED_GROUP: NamedGroup = NamedGroup::SECP256R1;
}

impl sealed::NamedCurve for P384 {
    const NAMED_GROUP: NamedGroup = NamedGroup::SECP384R1;
}

/// curveSM2 is ECDHE as the other curves' is, "Elliptic Curve Diffie-Hellman Ephemeral
/// (ECDHE) over the SM2 elliptic curve" (RFC 8998 Section 1), and not SM2's own key
/// exchange: "an SM2 key exchange protocol SHALL NOT be used in the key exchange steps
/// defined in Section 3.3" (Section 3.4). The RFC gives the share no encoding of its own;
/// it is the `UncompressedPointRepresentation` of the other curves, which is what Bouncy
/// Castle Java's TLS sends.
impl sealed::NamedCurve for CurveSM2 {
    const NAMED_GROUP: NamedGroup = NamedGroup::CURVE_SM2;
}

/// The peer's point from its share, whose length the caller has checked: the uncompressed
/// form only, on the curve.
fn ecdhe_peer<C, const PK_LEN: usize>(share: &[u8]) -> Result<ECCDHPublicKey<C>, TLSError>
where
    C: Curve<PkUncompressed = [u8; PK_LEN]>,
{
    // "TLS 1.3 removes this feature in favor of a single point format for each curve". A
    // compressed point is already refused by its length, and the key's decoding takes no
    // other form octet at this one: the rule is stated here so that it does not rest on
    // what that decoding accepts.
    if share.len() != PK_LEN || share.first() != Some(&UNCOMPRESSED) {
        return Err(TLSError::IllegalParameter("a key share that is not an uncompressed point"));
    }
    // "(1) verify that Q is not the point at infinity (O), (2) verify that for Q = (x, y)
    // both integers x and y are in the correct interval, and (3) ensure that (x, y) is a
    // correct solution to the elliptic curve equation": the key's decoding.
    ECCDHPublicKey::<C>::from_bytes(share)
        .map_err(|_| TLSError::IllegalParameter("a key share that is not a point on the curve"))
}

impl<C, const PK_LEN: usize, const SS_LEN: usize> sealed::Exchange for ECCDH<C>
where
    C: sealed::NamedCurve + Curve<PkUncompressed = [u8; PK_LEN], FeBytes = [u8; SS_LEN]>,
{
    type Key = ECCDHPrivateKey<C>;
    type Secret = KeyMaterial<SS_LEN>;
    const SECRET_TYPE: KeyType = KeyType::SharedSecret;
    type WipedStack = [u64; ECDHE_STACK_WORDS];

    fn zeroized() -> Self::Key {
        ECCDHPrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, key: &mut Self::Key) -> Result<(), TLSError> {
        ECCDHPrivateKey::<C>::generate_out(rng, key)
            .map_err(|_| local("ECDH key generation failed"))
    }

    fn client_share(key: &Self::Key, share: &mut [u8]) -> Result<(), TLSError> {
        let public = key.pub_key().map_err(|_| local("an ECDH key that was not generated"))?;
        share.copy_from_slice(&public.encode());
        Ok(())
    }

    /// "The shared secret Z is the x-coordinate of the ECDH shared secret elliptic curve
    /// point represented as an octet string ... leading zeros found in this octet string
    /// MUST NOT be truncated" (RFC 9846 Section 7.4.2): ECC CDH's `Z`.
    fn client_agree(
        key: &Self::Key,
        server_share: &[u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        let peer = ecdhe_peer::<C, PK_LEN>(server_share)?;
        key.agree_out(&peer, RawSharedSecret, secret).map_err(agreement_error)?;
        Ok(())
    }

    fn server_agree(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        let peer = ecdhe_peer::<C, PK_LEN>(client_share)?;
        let mut key = Self::zeroized();
        Self::generate_out(rng, &mut key)?;
        key.agree_out(&peer, RawSharedSecret, secret).map_err(agreement_error)?;
        Self::client_share(&key, server_share)
    }
}

impl<C, const PK_LEN: usize, const SS_LEN: usize> Group for ECCDH<C>
where
    C: sealed::NamedCurve + Curve<PkUncompressed = [u8; PK_LEN], FeBytes = [u8; SS_LEN]>,
{
    const NAMED_GROUP: NamedGroup = C::NAMED_GROUP;
    const CLIENT_SHARE_LEN: usize = PK_LEN;
    const SERVER_SHARE_LEN: usize = PK_LEN;
    const SHARED_SECRET_LEN: usize = SS_LEN;
    const SECURITY_STRENGTH: SecurityStrength = ECCDH::<C>::MAX_SECURITY_STRENGTH;
    const RNG_STRENGTH: SecurityStrength = C::RNG_STRENGTH;
}

/*** X25519MLKEM768 ***/

/// The same for X25519MLKEM768: 9216 bytes, which is of this module's frames alone, ML-KEM
/// and X25519 wiping their own: the copies of its key that a share built by value leaves.
/// [`AnyClientKeyShare::generate`] sets it: the least the harness passes with on x86-64 is
/// 6592 bytes, and on arm64 (rustc 1.88.0 and 1.100.1) nothing is found more than 6768
/// bytes below the harness's call with no wipe here, and the size passes with the margin
/// out.
const X25519MLKEM768_STACK_WORDS: usize = 1152;

impl sealed::Exchange for X25519MLKEM768 {
    type Key = X25519MLKEM768PrivateKey;
    type Secret = KeyMaterial<{ x25519mlkem768::SS_LEN }>;
    const SECRET_TYPE: KeyType = KeyType::SharedSecret;
    type WipedStack = [u64; X25519MLKEM768_STACK_WORDS];

    fn zeroized() -> Self::Key {
        X25519MLKEM768PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, key: &mut Self::Key) -> Result<(), TLSError> {
        X25519MLKEM768PrivateKey::generate_out(rng, key)
            .map_err(|_| local("X25519MLKEM768 key generation failed"))
    }

    fn client_share(key: &Self::Key, share: &mut [u8]) -> Result<(), TLSError> {
        let public =
            key.pub_key().map_err(|_| local("an X25519MLKEM768 key that was not generated"))?;
        let share = <&mut [u8; x25519mlkem768::PK_LEN]>::try_from(share)
            .map_err(|_| local("a share buffer of the wrong length"))?;
        public.encode_out(share);
        Ok(())
    }

    fn client_agree(
        key: &Self::Key,
        server_share: &[u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        let ciphertext = <&[u8; x25519mlkem768::CT_LEN]>::try_from(server_share)
            .map_err(|_| TLSError::IllegalParameter("a server key share of the wrong length"))?;
        key.decaps_out(ciphertext, RawSharedSecret, secret).map_err(|e| match e {
            // The X25519 half's all-zero secret is the one decapsulation failure the KEM
            // reports: ML-KEM rejects implicitly.
            KEMError::DecapsulationFailed => {
                TLSError::IllegalParameter("the key share gives no shared secret")
            }
            _ => local("the decapsulation could not be computed"),
        })?;
        Ok(())
    }

    fn server_agree(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        // The key's decoding makes the encapsulation key check of FIPS 203 Section 7.2. Its
        // error does not say whose the refusal is, so the ML-KEM half is asked again for one
        // that does.
        let peer = X25519MLKEM768PublicKey::from_bytes(client_share).map_err(|_| {
            let mlkem = client_share
                .get(..MLKEM768_PK_LEN)
                .and_then(|mlkem| <&[u8; MLKEM768_PK_LEN]>::try_from(mlkem).ok());
            match mlkem.map(MLKEM768PublicKey::pk_decode) {
                Some(Err(e)) => share_refused(&e),
                _ => SHARE_FAILS_CHECK,
            }
        })?;
        let ciphertext = <&mut [u8; x25519mlkem768::CT_LEN]>::try_from(server_share)
            .map_err(|_| local("a share buffer of the wrong length"))?;
        peer.encaps_out(rng, RawSharedSecret, ciphertext, secret).map_err(|e| match e {
            KEMError::InvalidPublicKey(_) => {
                TLSError::IllegalParameter("the key share gives no shared secret")
            }
            _ => local("the encapsulation could not be computed"),
        })?;
        Ok(())
    }
}

impl Group for X25519MLKEM768 {
    const NAMED_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;
    const CLIENT_SHARE_LEN: usize = x25519mlkem768::PK_LEN;
    const SERVER_SHARE_LEN: usize = x25519mlkem768::CT_LEN;
    const SHARED_SECRET_LEN: usize = x25519mlkem768::SS_LEN;
    const SECURITY_STRENGTH: SecurityStrength = X25519MLKEM768::MAX_SECURITY_STRENGTH;
    const RNG_STRENGTH: SecurityStrength = x25519mlkem768::RNG_STRENGTH;
}

/*** mlkem512, mlkem768 and mlkem1024 ***/

/// The same for mlkem512: 6144 bytes, which is of this module's frames alone, ML-KEM wiping
/// its own: the copies of its key that a share built by value leaves, and the shared secret
/// on its way out. [`AnyClientKeyShare::generate`] sets these three: the least the harness
/// passes with on x86-64 is 4416 bytes, and on arm64 (rustc 1.88.0 and 1.100.1) nothing is
/// found more than 4610 bytes below the harness's call with no wipe here.
const MLKEM512_STACK_WORDS: usize = 768;
/// The same for mlkem768: 9216 bytes, the least 6464 and on arm64 nothing more than 6658 below.
const MLKEM768_STACK_WORDS: usize = 1152;
/// The same for mlkem1024: 11264 bytes, the least 8512 and on arm64 nothing more than 8706 below.
const MLKEM1024_STACK_WORDS: usize = 1408;

/// "For the client's share, the key_exchange value contains the pk output of the
/// corresponding ML-KEM parameter set's KeyGen algorithm" (draft-ietf-tls-mlkem-11
/// Section 4.2): the encapsulation key, encoded from where its key holds it to where it
/// is sent from.
fn mlkem_client_share<K, const PK_LEN: usize>(
    public: Result<&K, KEMError>,
    share: &mut [u8],
) -> Result<(), TLSError>
where
    K: PublicKey<PK_LEN>,
{
    let public = public.map_err(|_| local("an ML-KEM key that was not generated"))?;
    let share = <&mut [u8; PK_LEN]>::try_from(share)
        .map_err(|_| local("a share buffer of the wrong length"))?;
    public.encode_out(share);
    Ok(())
}

/// The client's secret of the server's share, the ciphertext.
fn mlkem_client_agree<K, const CT_LEN: usize>(
    key: &K,
    server_share: &[u8],
    secret: &mut KeyMaterial<MLKEM_SS_LEN>,
) -> Result<(), TLSError>
where
    K: DecapsulatingKey<(), CT_LEN, MLKEM_SS_LEN>,
{
    // "the client MUST check if the ciphertext length matches the selected parameter set,
    // and abort with an illegal_parameter alert if it fails".
    let ciphertext = <&[u8; CT_LEN]>::try_from(server_share)
        .map_err(|_| TLSError::IllegalParameter("a server key share of the wrong length"))?;
    // "If ML-KEM decapsulation fails for any other reason, the connection MUST be aborted
    // with an internal_error alert". A ciphertext that is not one of this key's is not a
    // failure: ML-KEM rejects implicitly, and gives a secret the server does not have.
    key.decaps_out(ciphertext, (), secret)
        .map_err(|_| local("the decapsulation could not be computed"))?;
    Ok(())
}

/// What a client's share that is not an ML-KEM encapsulation key is refused with.
const SHARE_FAILS_CHECK: TLSError =
    TLSError::IllegalParameter("a key share that fails the encapsulation key check");

/// Whose the refusal `e` to decode an encapsulation key is: decoding takes the key's hash,
/// which the FIPS 140-3 module under `bouncycastle-pqc`'s `fips` feature refuses once it is
/// not operational, and that is this side's failure and not the peer's share.
fn share_refused(e: &KEMError) -> TLSError {
    match e {
        KEMError::DecodingError(_) => SHARE_FAILS_CHECK,
        _ => local("the key share could not be decoded"),
    }
}

/// An ML-KEM encapsulation key's decoding with the error that [`share_refused`] reads, which
/// [`PublicKey::from_bytes`]'s does not carry.
trait DecodeShare<const PK_LEN: usize>: Sized {
    fn decode_share(share: &[u8; PK_LEN]) -> Result<Self, KEMError>;
}

impl DecodeShare<MLKEM512_PK_LEN> for MLKEM512PublicKey {
    fn decode_share(share: &[u8; MLKEM512_PK_LEN]) -> Result<Self, KEMError> {
        Self::pk_decode(share)
    }
}

impl DecodeShare<MLKEM768_PK_LEN> for MLKEM768PublicKey {
    fn decode_share(share: &[u8; MLKEM768_PK_LEN]) -> Result<Self, KEMError> {
        Self::pk_decode(share)
    }
}

impl DecodeShare<MLKEM1024_PK_LEN> for MLKEM1024PublicKey {
    fn decode_share(share: &[u8; MLKEM1024_PK_LEN]) -> Result<Self, KEMError> {
        Self::pk_decode(share)
    }
}

/// "For the server's share, the key_exchange value contains the ct output of the
/// corresponding ML-KEM parameter set's Encaps algorithm": the ciphertext, made where it
/// is sent from, and its secret, from the randomness of this one call.
fn mlkem_server_agree<K, const PK_LEN: usize, const CT_LEN: usize>(
    rng: &mut dyn RNG,
    client_share: &[u8],
    server_share: &mut [u8],
    secret: &mut KeyMaterial<MLKEM_SS_LEN>,
) -> Result<(), TLSError>
where
    K: DecodeShare<PK_LEN> + EncapsulatingKey<(), CT_LEN, MLKEM_SS_LEN>,
{
    // The key's decoding makes the encapsulation key check of FIPS 203 Section 7.2: the
    // length, and the modulus check.
    let share = <&[u8; PK_LEN]>::try_from(client_share).map_err(|_| SHARE_FAILS_CHECK)?;
    let peer = K::decode_share(share).map_err(|e| share_refused(&e))?;
    let ciphertext = <&mut [u8; CT_LEN]>::try_from(server_share)
        .map_err(|_| local("a share buffer of the wrong length"))?;
    peer.encaps_out(rng, (), ciphertext, secret)
        .map_err(|_| local("the encapsulation could not be computed"))?;
    Ok(())
}

impl sealed::Exchange for MLKEM512 {
    type Key = MLKEM512PrivateKey;
    type Secret = KeyMaterial<MLKEM_SS_LEN>;
    const SECRET_TYPE: KeyType = KeyType::CryptographicRandom;
    type WipedStack = [u64; MLKEM512_STACK_WORDS];

    fn zeroized() -> Self::Key {
        MLKEM512PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, key: &mut Self::Key) -> Result<(), TLSError> {
        <MLKEM512PrivateKey as KeyPairGenerator>::generate_out(rng, key)
            .map_err(|_| local("ML-KEM-512 key generation failed"))
    }

    fn client_share(key: &Self::Key, share: &mut [u8]) -> Result<(), TLSError> {
        mlkem_client_share::<_, MLKEM512_PK_LEN>(key.pk(), share)
    }

    fn client_agree(
        key: &Self::Key,
        server_share: &[u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        mlkem_client_agree::<_, MLKEM512_CT_LEN>(key, server_share, secret)
    }

    fn server_agree(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        mlkem_server_agree::<MLKEM512PublicKey, MLKEM512_PK_LEN, MLKEM512_CT_LEN>(
            rng, client_share, server_share, secret,
        )
    }
}

impl Group for MLKEM512 {
    const NAMED_GROUP: NamedGroup = NamedGroup::MLKEM512;
    const CLIENT_SHARE_LEN: usize = MLKEM512_PK_LEN;
    const SERVER_SHARE_LEN: usize = MLKEM512_CT_LEN;
    const SHARED_SECRET_LEN: usize = MLKEM_SS_LEN;
    const SECURITY_STRENGTH: SecurityStrength = MLKEM512::MAX_SECURITY_STRENGTH;
    const RNG_STRENGTH: SecurityStrength = MLKEM512::MAX_SECURITY_STRENGTH;
}

impl sealed::Exchange for MLKEM768 {
    type Key = MLKEM768PrivateKey;
    type Secret = KeyMaterial<MLKEM_SS_LEN>;
    const SECRET_TYPE: KeyType = KeyType::CryptographicRandom;
    type WipedStack = [u64; MLKEM768_STACK_WORDS];

    fn zeroized() -> Self::Key {
        MLKEM768PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, key: &mut Self::Key) -> Result<(), TLSError> {
        <MLKEM768PrivateKey as KeyPairGenerator>::generate_out(rng, key)
            .map_err(|_| local("ML-KEM-768 key generation failed"))
    }

    fn client_share(key: &Self::Key, share: &mut [u8]) -> Result<(), TLSError> {
        mlkem_client_share::<_, MLKEM768_PK_LEN>(key.pk(), share)
    }

    fn client_agree(
        key: &Self::Key,
        server_share: &[u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        mlkem_client_agree::<_, MLKEM768_CT_LEN>(key, server_share, secret)
    }

    fn server_agree(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        mlkem_server_agree::<MLKEM768PublicKey, MLKEM768_PK_LEN, MLKEM768_CT_LEN>(
            rng, client_share, server_share, secret,
        )
    }
}

impl Group for MLKEM768 {
    const NAMED_GROUP: NamedGroup = NamedGroup::MLKEM768;
    const CLIENT_SHARE_LEN: usize = MLKEM768_PK_LEN;
    const SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN;
    const SHARED_SECRET_LEN: usize = MLKEM_SS_LEN;
    const SECURITY_STRENGTH: SecurityStrength = MLKEM768::MAX_SECURITY_STRENGTH;
    const RNG_STRENGTH: SecurityStrength = MLKEM768::MAX_SECURITY_STRENGTH;
}

impl sealed::Exchange for MLKEM1024 {
    type Key = MLKEM1024PrivateKey;
    type Secret = KeyMaterial<MLKEM_SS_LEN>;
    const SECRET_TYPE: KeyType = KeyType::CryptographicRandom;
    type WipedStack = [u64; MLKEM1024_STACK_WORDS];

    fn zeroized() -> Self::Key {
        MLKEM1024PrivateKey::zeroized()
    }

    fn generate_out(rng: &mut dyn RNG, key: &mut Self::Key) -> Result<(), TLSError> {
        <MLKEM1024PrivateKey as KeyPairGenerator>::generate_out(rng, key)
            .map_err(|_| local("ML-KEM-1024 key generation failed"))
    }

    fn client_share(key: &Self::Key, share: &mut [u8]) -> Result<(), TLSError> {
        mlkem_client_share::<_, MLKEM1024_PK_LEN>(key.pk(), share)
    }

    fn client_agree(
        key: &Self::Key,
        server_share: &[u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        mlkem_client_agree::<_, MLKEM1024_CT_LEN>(key, server_share, secret)
    }

    fn server_agree(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        secret: &mut Self::Secret,
    ) -> Result<(), TLSError> {
        mlkem_server_agree::<MLKEM1024PublicKey, MLKEM1024_PK_LEN, MLKEM1024_CT_LEN>(
            rng, client_share, server_share, secret,
        )
    }
}

impl Group for MLKEM1024 {
    const NAMED_GROUP: NamedGroup = NamedGroup::MLKEM1024;
    const CLIENT_SHARE_LEN: usize = MLKEM1024_PK_LEN;
    const SERVER_SHARE_LEN: usize = MLKEM1024_CT_LEN;
    const SHARED_SECRET_LEN: usize = MLKEM_SS_LEN;
    const SECURITY_STRENGTH: SecurityStrength = MLKEM1024::MAX_SECURITY_STRENGTH;
    const RNG_STRENGTH: SecurityStrength = MLKEM1024::MAX_SECURITY_STRENGTH;
}

/*** A group chosen at run time ***/

/// A group this crate exchanges keys over, for a handshake that learns its group from the
/// peer. A codepoint that is none of these is not a `SupportedGroup`
/// ([`from_named_group`](Self::from_named_group)), so the run-time forms cannot be asked
/// for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SupportedGroup {
    /// X25519MLKEM768 (RFC 10024).
    X25519MLKEM768,
    /// `x25519`.
    X25519,
    /// `secp256r1`.
    Secp256r1,
    /// `secp384r1`.
    Secp384r1,
    /// `curveSM2` (RFC 8998), for a configuration of its profile.
    CurveSM2,
    /// `mlkem512` (draft-ietf-tls-mlkem-11).
    MLKEM512,
    /// `mlkem768` (draft-ietf-tls-mlkem-11).
    MLKEM768,
    /// `mlkem1024` (draft-ietf-tls-mlkem-11).
    MLKEM1024,
}

/// The default `supported_groups` of either role, "ordered from most preferred to least
/// preferred" (RFC 9846 Section 4.3.7): the hybrid first, then x25519, secp256r1 and
/// secp384r1. The ML-KEM groups are not among them, their entries in the TLS Supported
/// Groups registry being marked Recommended "N" (draft-ietf-tls-mlkem-11 Section 6): a
/// configuration that wants one names it. Nor is curveSM2, Recommended "No" (RFC 8998
/// Section 4), which is the one group of a configuration of that profile.
pub const DEFAULT_SUPPORTED_GROUPS: [SupportedGroup; 4] = [
    SupportedGroup::X25519MLKEM768,
    SupportedGroup::X25519,
    SupportedGroup::Secp256r1,
    SupportedGroup::Secp384r1,
];

/// The groups a client sends a key share for by default, in the order of
/// [`DEFAULT_SUPPORTED_GROUPS`] as Section 4.3.8 requires: the hybrid and x25519, so that
/// one flight serves a server with the hybrid and one without. A server that wants
/// secp256r1 or secp384r1 asks for it with a HelloRetryRequest.
pub const DEFAULT_KEY_SHARES: [SupportedGroup; 2] =
    [SupportedGroup::X25519MLKEM768, SupportedGroup::X25519];

impl SupportedGroup {
    /// Every group a configuration that is not of RFC 8998's profile may have: those of
    /// [`DEFAULT_SUPPORTED_GROUPS`] in their order, then the ML-KEM groups. curveSM2 is
    /// not among them: it is the one group of that profile
    /// ([`shangmi::GROUPS`](crate::shangmi::GROUPS)) and of no other configuration.
    pub const ALL: [SupportedGroup; 7] = [
        SupportedGroup::X25519MLKEM768,
        SupportedGroup::X25519,
        SupportedGroup::Secp256r1,
        SupportedGroup::Secp384r1,
        SupportedGroup::MLKEM512,
        SupportedGroup::MLKEM768,
        SupportedGroup::MLKEM1024,
    ];

    /// The group of a codepoint, if it is one of these.
    pub const fn from_named_group(group: NamedGroup) -> Option<Self> {
        match group {
            NamedGroup::X25519MLKEM768 => Some(SupportedGroup::X25519MLKEM768),
            NamedGroup::X25519 => Some(SupportedGroup::X25519),
            NamedGroup::SECP256R1 => Some(SupportedGroup::Secp256r1),
            NamedGroup::SECP384R1 => Some(SupportedGroup::Secp384r1),
            NamedGroup::CURVE_SM2 => Some(SupportedGroup::CurveSM2),
            NamedGroup::MLKEM512 => Some(SupportedGroup::MLKEM512),
            NamedGroup::MLKEM768 => Some(SupportedGroup::MLKEM768),
            NamedGroup::MLKEM1024 => Some(SupportedGroup::MLKEM1024),
            _ => None,
        }
    }

    /// The group's codepoint.
    pub const fn named_group(self) -> NamedGroup {
        match self {
            SupportedGroup::X25519MLKEM768 => X25519MLKEM768::NAMED_GROUP,
            SupportedGroup::X25519 => X25519::NAMED_GROUP,
            SupportedGroup::Secp256r1 => ECCDH::<P256>::NAMED_GROUP,
            SupportedGroup::Secp384r1 => ECCDH::<P384>::NAMED_GROUP,
            SupportedGroup::CurveSM2 => ECCDH::<CurveSM2>::NAMED_GROUP,
            SupportedGroup::MLKEM512 => MLKEM512::NAMED_GROUP,
            SupportedGroup::MLKEM768 => MLKEM768::NAMED_GROUP,
            SupportedGroup::MLKEM1024 => MLKEM1024::NAMED_GROUP,
        }
    }

    /// The length of the `key_exchange` a client sends.
    pub const fn client_share_len(self) -> usize {
        match self {
            SupportedGroup::X25519MLKEM768 => X25519MLKEM768::CLIENT_SHARE_LEN,
            SupportedGroup::X25519 => X25519::CLIENT_SHARE_LEN,
            SupportedGroup::Secp256r1 => ECCDH::<P256>::CLIENT_SHARE_LEN,
            SupportedGroup::Secp384r1 => ECCDH::<P384>::CLIENT_SHARE_LEN,
            SupportedGroup::CurveSM2 => ECCDH::<CurveSM2>::CLIENT_SHARE_LEN,
            SupportedGroup::MLKEM512 => MLKEM512::CLIENT_SHARE_LEN,
            SupportedGroup::MLKEM768 => MLKEM768::CLIENT_SHARE_LEN,
            SupportedGroup::MLKEM1024 => MLKEM1024::CLIENT_SHARE_LEN,
        }
    }

    /// The length of the `key_exchange` a server sends.
    pub const fn server_share_len(self) -> usize {
        match self {
            SupportedGroup::X25519MLKEM768 => X25519MLKEM768::SERVER_SHARE_LEN,
            SupportedGroup::X25519 => X25519::SERVER_SHARE_LEN,
            SupportedGroup::Secp256r1 => ECCDH::<P256>::SERVER_SHARE_LEN,
            SupportedGroup::Secp384r1 => ECCDH::<P384>::SERVER_SHARE_LEN,
            SupportedGroup::CurveSM2 => ECCDH::<CurveSM2>::SERVER_SHARE_LEN,
            SupportedGroup::MLKEM512 => MLKEM512::SERVER_SHARE_LEN,
            SupportedGroup::MLKEM768 => MLKEM768::SERVER_SHARE_LEN,
            SupportedGroup::MLKEM1024 => MLKEM1024::SERVER_SHARE_LEN,
        }
    }

    /// The length of the shared secret.
    pub const fn shared_secret_len(self) -> usize {
        match self {
            SupportedGroup::X25519MLKEM768 => X25519MLKEM768::SHARED_SECRET_LEN,
            SupportedGroup::X25519 => X25519::SHARED_SECRET_LEN,
            SupportedGroup::Secp256r1 => ECCDH::<P256>::SHARED_SECRET_LEN,
            SupportedGroup::Secp384r1 => ECCDH::<P384>::SHARED_SECRET_LEN,
            SupportedGroup::CurveSM2 => ECCDH::<CurveSM2>::SHARED_SECRET_LEN,
            SupportedGroup::MLKEM512 => MLKEM512::SHARED_SECRET_LEN,
            SupportedGroup::MLKEM768 => MLKEM768::SHARED_SECRET_LEN,
            SupportedGroup::MLKEM1024 => MLKEM1024::SHARED_SECRET_LEN,
        }
    }

    /// The strength the shared secret is labelled with.
    pub const fn security_strength(self) -> SecurityStrength {
        match self {
            SupportedGroup::X25519MLKEM768 => X25519MLKEM768::SECURITY_STRENGTH,
            SupportedGroup::X25519 => X25519::SECURITY_STRENGTH,
            SupportedGroup::Secp256r1 => ECCDH::<P256>::SECURITY_STRENGTH,
            SupportedGroup::Secp384r1 => ECCDH::<P384>::SECURITY_STRENGTH,
            SupportedGroup::CurveSM2 => ECCDH::<CurveSM2>::SECURITY_STRENGTH,
            SupportedGroup::MLKEM512 => MLKEM512::SECURITY_STRENGTH,
            SupportedGroup::MLKEM768 => MLKEM768::SECURITY_STRENGTH,
            SupportedGroup::MLKEM1024 => MLKEM1024::SECURITY_STRENGTH,
        }
    }

    /// The strength the RNG of either side must have: [`Group::RNG_STRENGTH`].
    pub const fn rng_strength(self) -> SecurityStrength {
        match self {
            SupportedGroup::X25519MLKEM768 => X25519MLKEM768::RNG_STRENGTH,
            SupportedGroup::X25519 => X25519::RNG_STRENGTH,
            SupportedGroup::Secp256r1 => ECCDH::<P256>::RNG_STRENGTH,
            SupportedGroup::Secp384r1 => ECCDH::<P384>::RNG_STRENGTH,
            SupportedGroup::CurveSM2 => ECCDH::<CurveSM2>::RNG_STRENGTH,
            SupportedGroup::MLKEM512 => MLKEM512::RNG_STRENGTH,
            SupportedGroup::MLKEM768 => MLKEM768::RNG_STRENGTH,
            SupportedGroup::MLKEM1024 => MLKEM1024::RNG_STRENGTH,
        }
    }
}

/// Whether `group` is one this crate exchanges keys over.
pub const fn is_supported(group: NamedGroup) -> bool {
    SupportedGroup::from_named_group(group).is_some()
}

/// A client's key share for a group chosen at run time: a [`ClientKeyShare`] of that
/// group. It is as large as the largest of them, ML-KEM-1024's.
#[allow(clippy::large_enum_variant)] // no allocator to box an ML-KEM key with
pub enum AnyClientKeyShare {
    /// A share for X25519MLKEM768.
    X25519MLKEM768(ClientKeyShare<X25519MLKEM768>),
    /// A share for `x25519`.
    X25519(ClientKeyShare<X25519>),
    /// A share for `secp256r1`.
    Secp256r1(ClientKeyShare<ECCDH<P256>>),
    /// A share for `secp384r1`.
    Secp384r1(ClientKeyShare<ECCDH<P384>>),
    /// A share for `curveSM2`.
    CurveSM2(ClientKeyShare<ECCDH<CurveSM2>>),
    /// A share for `mlkem512`.
    MLKEM512(ClientKeyShare<MLKEM512>),
    /// A share for `mlkem768`.
    MLKEM768(ClientKeyShare<MLKEM768>),
    /// A share for `mlkem1024`.
    MLKEM1024(ClientKeyShare<MLKEM1024>),
}

impl AnyClientKeyShare {
    /// A new key share for `group`, as [`ClientKeyShare::generate`].
    ///
    /// # Errors
    /// As [`ClientKeyShare::generate`].
    pub fn generate(group: SupportedGroup, rng: &mut dyn RNG) -> Result<Self, TLSError> {
        // The share and the value it is returned in are built in the wiped frame: each
        // move of the key on the way leaves a copy of it there.
        fn generate<G: Group>(
            rng: &mut dyn RNG,
            any: fn(ClientKeyShare<G>) -> AnyClientKeyShare,
        ) -> Result<AnyClientKeyShare, TLSError> {
            in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| {
                let mut share = ClientKeyShare::<G>::unfilled();
                G::generate_out(rng, &mut share.key)?;
                Ok(any(share))
            })
        }
        match group {
            SupportedGroup::X25519MLKEM768 => generate(rng, Self::X25519MLKEM768),
            SupportedGroup::X25519 => generate(rng, Self::X25519),
            SupportedGroup::Secp256r1 => generate(rng, Self::Secp256r1),
            SupportedGroup::Secp384r1 => generate(rng, Self::Secp384r1),
            SupportedGroup::CurveSM2 => generate(rng, Self::CurveSM2),
            SupportedGroup::MLKEM512 => generate(rng, Self::MLKEM512),
            SupportedGroup::MLKEM768 => generate(rng, Self::MLKEM768),
            SupportedGroup::MLKEM1024 => generate(rng, Self::MLKEM1024),
        }
    }

    /// A new key share for `group` in `out`, generated where it is: a key share is as
    /// large as an ML-KEM-1024 key, and is not moved once made. `out` is `None` on an
    /// error.
    ///
    /// # Errors
    /// As [`ClientKeyShare::generate`].
    pub fn generate_out(
        group: SupportedGroup,
        rng: &mut dyn RNG,
        out: &mut Option<Self>,
    ) -> Result<(), TLSError> {
        Self::unfilled_out(group, out);
        let filled = match out {
            Some(Self::X25519MLKEM768(share)) => share.fill(rng),
            Some(Self::X25519(share)) => share.fill(rng),
            Some(Self::Secp256r1(share)) => share.fill(rng),
            Some(Self::Secp384r1(share)) => share.fill(rng),
            Some(Self::CurveSM2(share)) => share.fill(rng),
            Some(Self::MLKEM512(share)) => share.fill(rng),
            Some(Self::MLKEM768(share)) => share.fill(rng),
            Some(Self::MLKEM1024(share)) => share.fill(rng),
            None => Ok(()),
        };
        if filled.is_err() {
            Self::forget(out);
        }
        filled
    }

    /// An unfilled share for `group` in `out`, in a frame of its own: the copies it is
    /// built through are gone from the stack before the share is filled.
    #[inline(never)]
    fn unfilled_out(group: SupportedGroup, out: &mut Option<Self>) {
        *out = Some(match group {
            SupportedGroup::X25519MLKEM768 => Self::X25519MLKEM768(ClientKeyShare::unfilled()),
            SupportedGroup::X25519 => Self::X25519(ClientKeyShare::unfilled()),
            SupportedGroup::Secp256r1 => Self::Secp256r1(ClientKeyShare::unfilled()),
            SupportedGroup::Secp384r1 => Self::Secp384r1(ClientKeyShare::unfilled()),
            SupportedGroup::CurveSM2 => Self::CurveSM2(ClientKeyShare::unfilled()),
            SupportedGroup::MLKEM512 => Self::MLKEM512(ClientKeyShare::unfilled()),
            SupportedGroup::MLKEM768 => Self::MLKEM768(ClientKeyShare::unfilled()),
            SupportedGroup::MLKEM1024 => Self::MLKEM1024(ClientKeyShare::unfilled()),
        });
    }

    /// The share's group.
    pub const fn group(&self) -> SupportedGroup {
        match self {
            Self::X25519MLKEM768(_) => SupportedGroup::X25519MLKEM768,
            Self::X25519(_) => SupportedGroup::X25519,
            Self::Secp256r1(_) => SupportedGroup::Secp256r1,
            Self::Secp384r1(_) => SupportedGroup::Secp384r1,
            Self::CurveSM2(_) => SupportedGroup::CurveSM2,
            Self::MLKEM512(_) => SupportedGroup::MLKEM512,
            Self::MLKEM768(_) => SupportedGroup::MLKEM768,
            Self::MLKEM1024(_) => SupportedGroup::MLKEM1024,
        }
    }

    /// As [`ClientKeyShare::share_out`].
    ///
    /// # Errors
    /// As [`ClientKeyShare::share_out`].
    pub fn share_out(&self, out: &mut [u8]) -> Result<usize, TLSError> {
        match self {
            Self::X25519MLKEM768(share) => share.share_out(out),
            Self::X25519(share) => share.share_out(out),
            Self::Secp256r1(share) => share.share_out(out),
            Self::Secp384r1(share) => share.share_out(out),
            Self::CurveSM2(share) => share.share_out(out),
            Self::MLKEM512(share) => share.share_out(out),
            Self::MLKEM768(share) => share.share_out(out),
            Self::MLKEM1024(share) => share.share_out(out),
        }
    }

    /// As [`ClientKeyShare::shared_secret_out`], with the server's share as its
    /// `KeyShareEntry` gives it: `selected` is the entry's group and `server_share` its
    /// `key_exchange`. The secret is [`SupportedGroup::shared_secret_len`] octets of
    /// `shared_secret`.
    ///
    /// # Errors
    /// As [`ClientKeyShare::shared_secret_out`], and [`TLSError::IllegalParameter`] if
    /// `selected` is not this share's group, before the share is read: "This value MUST be
    /// in the same group as the KeyShareEntry value offered by the client that the server
    /// has selected" (RFC 9846 Section 4.3.8), a field "inconsistent with other fields"
    /// (Section 6.2).
    pub fn shared_secret_out(
        self,
        selected: NamedGroup,
        server_share: &[u8],
        shared_secret: &mut SharedSecret,
    ) -> Result<usize, TLSError> {
        self.agree_out(selected, server_share, shared_secret)
    }

    /// [`shared_secret_out`](Self::shared_secret_out) with the share in `slot`, where a
    /// connection holds it: the share is not moved, and is dropped where it is, which
    /// wipes its private half there. `slot` is `None` afterwards.
    ///
    /// # Errors
    /// As [`shared_secret_out`](Self::shared_secret_out), and [`TLSError::KeyExchange`]
    /// for a slot with no share.
    pub(crate) fn take_shared_secret_out(
        slot: &mut Option<Self>,
        selected: NamedGroup,
        server_share: &[u8],
        shared_secret: &mut SharedSecret,
    ) -> Result<usize, TLSError> {
        let agreed = match slot {
            Some(share) => share.agree_out(selected, server_share, shared_secret),
            None => {
                shared_secret.zeroize();
                Err(local("no key share to agree with"))
            }
        };
        Self::forget(slot);
        agreed
    }

    /// Drops the share in `slot` where it is, which wipes its private half there, and
    /// leaves the slot empty ([`forget_within`]).
    pub(crate) fn forget(slot: &mut Option<Self>) {
        forget_within::<{ forget_words(size_of::<Option<AnyClientKeyShare>>()) }, _>(slot);
    }

    /// [`shared_secret_out`](Self::shared_secret_out) with the share where it is.
    fn agree_out(
        &self,
        selected: NamedGroup,
        server_share: &[u8],
        shared_secret: &mut SharedSecret,
    ) -> Result<usize, TLSError> {
        // The group's own secret is made in the wiped frame, and moved from there into
        // `out`.
        fn agree<G: Group>(
            share: &ClientKeyShare<G>,
            server_share: &[u8],
            out: &mut SharedSecret,
        ) -> Result<usize, TLSError>
        where
            G::Secret: Default,
        {
            in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| {
                let mut secret = G::Secret::default();
                let len = share.agree_out(server_share, &mut secret)?;
                // The bytes with their type and the strength the algorithm stated.
                secret.truncate(out);
                Ok(len)
            })
        }
        shared_secret.zeroize();
        if selected != self.group().named_group() {
            return Err(TLSError::IllegalParameter(
                "a server key share for a group that is not the client share's",
            ));
        }
        let agreed = match self {
            Self::X25519MLKEM768(share) => agree(share, server_share, shared_secret),
            Self::X25519(share) => agree(share, server_share, shared_secret),
            Self::Secp256r1(share) => agree(share, server_share, shared_secret),
            Self::Secp384r1(share) => agree(share, server_share, shared_secret),
            Self::CurveSM2(share) => agree(share, server_share, shared_secret),
            Self::MLKEM512(share) => agree(share, server_share, shared_secret),
            Self::MLKEM768(share) => agree(share, server_share, shared_secret),
            Self::MLKEM1024(share) => agree(share, server_share, shared_secret),
        };
        if agreed.is_err() {
            shared_secret.zeroize();
        }
        agreed
    }
}

/// The group's codepoint, and nothing of the key.
impl Debug for AnyClientKeyShare {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "AnyClientKeyShare({:#06x})", self.group().named_group().0)
    }
}

/// [`server_share_out`] for a group chosen at run time, the secret being
/// [`SupportedGroup::shared_secret_len`] octets of `shared_secret`.
///
/// # Errors
/// As [`server_share_out`].
pub fn any_server_share_out(
    group: SupportedGroup,
    rng: &mut dyn RNG,
    client_share: &[u8],
    server_share: &mut [u8],
    shared_secret: &mut SharedSecret,
) -> Result<usize, TLSError> {
    fn respond<G: Group>(
        rng: &mut dyn RNG,
        client_share: &[u8],
        server_share: &mut [u8],
        out: &mut SharedSecret,
    ) -> Result<usize, TLSError>
    where
        G::Secret: Default,
    {
        // The group's own secret is made in the wiped frame, and moved from there into
        // `out`.
        in_wiped_frame_scaled::<G::WipedStack, 1, 0, _>(|| {
            let mut secret = G::Secret::default();
            let len = respond_out::<G>(rng, client_share, server_share, &mut secret)?;
            // The bytes with their type and the strength the algorithm stated.
            secret.truncate(out);
            Ok(len)
        })
    }
    shared_secret.zeroize();
    let responded = match group {
        SupportedGroup::X25519MLKEM768 => {
            respond::<X25519MLKEM768>(rng, client_share, server_share, shared_secret)
        }
        SupportedGroup::X25519 => respond::<X25519>(rng, client_share, server_share, shared_secret),
        SupportedGroup::Secp256r1 => {
            respond::<ECCDH<P256>>(rng, client_share, server_share, shared_secret)
        }
        SupportedGroup::Secp384r1 => {
            respond::<ECCDH<P384>>(rng, client_share, server_share, shared_secret)
        }
        SupportedGroup::CurveSM2 => {
            respond::<ECCDH<CurveSM2>>(rng, client_share, server_share, shared_secret)
        }
        SupportedGroup::MLKEM512 => {
            respond::<MLKEM512>(rng, client_share, server_share, shared_secret)
        }
        SupportedGroup::MLKEM768 => {
            respond::<MLKEM768>(rng, client_share, server_share, shared_secret)
        }
        SupportedGroup::MLKEM1024 => {
            respond::<MLKEM1024>(rng, client_share, server_share, shared_secret)
        }
    };
    if responded.is_err() {
        shared_secret.zeroize();
    }
    responded
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A group takes a secret of the type its algorithm gives, and of no other.
    #[test]
    fn a_secret_is_usable_only_as_its_group_types_it() {
        fn check<G: Group<Secret = KeyMaterial<N>>, const N: usize>(own: KeyType) {
            assert_eq!(G::SECRET_TYPE, own);
            let types = [
                KeyType::Unknown,
                KeyType::CryptographicRandom,
                KeyType::Seed,
                KeyType::MACKey,
                KeyType::SymmetricCipherKey,
                KeyType::SharedSecret,
            ];
            for key_type in types {
                let secret = KeyMaterial::<N>::from_bytes_as_type(&[7; N], key_type).unwrap();
                assert_eq!(usable::<G>(&secret).is_ok(), key_type == own, "{key_type:?}");
            }
            let refused = local("the exchange gave an all-zero shared secret");
            assert_eq!(usable::<G>(&KeyMaterial::<N>::default()), Err(refused));
        }
        check::<X25519, { x25519::SS_LEN }>(KeyType::SharedSecret);
        check::<ECCDH<P256>, 32>(KeyType::SharedSecret);
        check::<ECCDH<P384>, 48>(KeyType::SharedSecret);
        check::<ECCDH<CurveSM2>, 32>(KeyType::SharedSecret);
        check::<X25519MLKEM768, { x25519mlkem768::SS_LEN }>(KeyType::SharedSecret);
        check::<MLKEM512, MLKEM_SS_LEN>(KeyType::CryptographicRandom);
        check::<MLKEM768, MLKEM_SS_LEN>(KeyType::CryptographicRandom);
        check::<MLKEM1024, MLKEM_SS_LEN>(KeyType::CryptographicRandom);
    }

    /// A slot with no share in it is refused, and what the caller's secret held is gone.
    #[test]
    fn an_empty_slot_is_refused_and_the_secret_cleared() {
        let filled = || SharedSecret::from_bytes_as_type(&[7; 32], KeyType::SharedSecret).unwrap();
        let mut secret = filled();
        let mut slot = None;
        let agreed = AnyClientKeyShare::take_shared_secret_out(
            &mut slot,
            NamedGroup::X25519,
            &[9; 32],
            &mut secret,
        );
        assert_eq!(agreed, Err(local("no key share to agree with")));
        assert!(slot.is_none());
        assert_eq!(secret.key_type(), KeyType::Zeroized);
        assert_eq!(secret.key_len(), 0);
        assert_ne!(filled().key_len(), 0);
    }
}
