//! A device that does the key exchange and the key schedule of a handshake, so that the
//! ephemeral private key, the shared secret and the Handshake and Main Secrets of RFC 9846
//! Section 7.1 are never in this process: [`HandshakeDevice`], which an application
//! implements over its token or HSM and gives to a configuration
//! ([`ClientConfig::with_handshake_device`](crate::client::ClientConfig::with_handshake_device),
//! [`ServerConfig::with_handshake_device`](crate::server::ServerConfig::with_handshake_device)).
//!
//! What the device returns are the traffic secrets. The record keys, the Finished keys and
//! the keys of a KeyUpdate are derived from those here, as they are without a device, and
//! records are protected here.
//!
//! # Usage
//!
//! One device serves every connection of a configuration, and what it holds for a
//! connection it names by a [`DeviceHandle`], which the connection keeps and hands back:
//!
//! 1. a client has a key generated for each key share it sends
//!    ([`generate_key`](HandshakeDevice::generate_key)), reads its public half
//!    ([`client_share_out`](HandshakeDevice::client_share_out)), and agrees with the
//!    server's share ([`client_agree`](HandshakeDevice::client_agree)); a server does all of
//!    it in one call ([`server_agree_out`](HandshakeDevice::server_agree_out));
//! 2. [`handshake_secrets_out`](HandshakeDevice::handshake_secrets_out) at the ServerHello;
//! 3. [`application_secrets_out`](HandshakeDevice::application_secrets_out) at the server's
//!    Finished.
//!
//! Every handle is [released](HandshakeDevice::release) once: when the connection has no
//! further use for it, fails, is closed or is dropped.
//!
//! The derivations are those of [`hazmat::key_schedule`](crate::hazmat::key_schedule), for
//! a handshake without a pre-shared key, each an HKDF-Extract or an HKDF-Expand over the
//! cipher suite's hash whose info is an
//! [`HkdfLabel`](crate::hazmat::key_schedule::hkdf_label_out): the methods name the steps.
//! A device has to give a derived secret as bytes, and the Main Secret is an Extract
//! whose input keying material is `Hash.length` octets of zero, which the device has to
//! take as a key.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - The traffic secrets are in this process, and with them every record of the
//!   connection: a device keeps the key exchange and the secrets above them out of it, and
//!   not the connection's data.
//! - Nothing here can check what a device did. The connection's
//!   [strength](crate::connection::Endpoint::security_strength) is the group's capped
//!   by the hash, as it is without a device, on the device's word that the exchange was
//!   the group's and its randomness as strong.
//! - The checks of a peer's share are the device's, but for its length: that a point is on
//!   its curve, that an ML-KEM encapsulation key or ciphertext is one, and that an ECDH
//!   secret is not all zero.
//! - A connection of a configuration with a device is not resumed and gives no tickets:
//!   a session's key comes of the Main Secret, which the device keeps.
//! - Without [`exports`](HandshakeDevice::exports), which is off unless the device turns it
//!   on, a connection exports no keying material.
//! - A call to the device blocks the call it is made in, as a signature made by a device
//!   does: a client's constructor, `process`, and for a release `close` and the drop.

use crate::TLSError;
use crate::client::MAX_KEY_SHARES;
use crate::group::SupportedGroup;
use crate::hazmat::key_schedule::MAX_HASH_LEN;
use crate::suite::Keys;
use bouncycastle_utils::secret::Secret;

pub use crate::handshake::transcript::SuiteHash;

/// A device's name for something it holds for a connection: a key share's private key, a
/// shared secret or a Handshake Secret. Its value is the device's alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceHandle(pub u64);

/// A device that holds a handshake's key exchange and key schedule: see [this
/// module](self).
///
/// # Errors
/// Each method returns [`TLSError::KeyExchange`] for a failure of the device, which ends
/// the handshake with `internal_error`, and the agreements
/// [`TLSError::IllegalParameter`] for a peer's share the group refuses. A method that
/// fails has left nothing for the connection to release.
pub trait HandshakeDevice: Sync {
    /// Whether the device does the key exchange of `group`. A group it does not is left
    /// out of what a connection offers or selects, as one the RNG is too weak for is.
    fn serves(&self, group: SupportedGroup) -> bool;

    /// Whether [`application_secrets_out`](Self::application_secrets_out) gives the
    /// `exporter_secret`.
    fn exports(&self) -> bool {
        false
    }

    /// Generates a client's key for `group` and returns its handle.
    fn generate_key(&self, group: SupportedGroup) -> Result<DeviceHandle, TLSError>;

    /// Writes the `key_exchange` of `key`, a key of `group`, to `share`, which is
    /// [`client_share_len`](SupportedGroup::client_share_len) octets.
    fn client_share_out(
        &self,
        group: SupportedGroup,
        key: DeviceHandle,
        share: &mut [u8],
    ) -> Result<(), TLSError>;

    /// The shared secret of `key` with the server's `key_exchange`, which is
    /// [`server_share_len`](SupportedGroup::server_share_len) octets: its handle. `key` is
    /// released by the connection after the call.
    fn client_agree(
        &self,
        group: SupportedGroup,
        key: DeviceHandle,
        server_share: &[u8],
    ) -> Result<DeviceHandle, TLSError>;

    /// A server's half of the exchange with the client's `key_exchange`: writes the
    /// server's to `server_share`, which is
    /// [`server_share_len`](SupportedGroup::server_share_len) octets, and returns the
    /// shared secret's handle.
    fn server_agree_out(
        &self,
        group: SupportedGroup,
        client_share: &[u8],
        server_share: &mut [u8],
    ) -> Result<DeviceHandle, TLSError>;

    /// Derives the Handshake Secret from `shared_secret`
    /// ([`EarlySecret::without_psk`](crate::hazmat::key_schedule::EarlySecret::without_psk),
    /// then [`into_handshake_secret`](crate::hazmat::key_schedule::EarlySecret::into_handshake_secret))
    /// and returns its handle, and writes `client_handshake_traffic_secret` to `client`
    /// and `server_handshake_traffic_secret` to `server`
    /// ([`HandshakeSecret`](crate::hazmat::key_schedule::HandshakeSecret)), each
    /// `Hash.length` octets of `hash`, the cipher suite's, over `transcript_hash`.
    /// `shared_secret` is released by the connection after the call.
    fn handshake_secrets_out(
        &self,
        hash: SuiteHash,
        shared_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
    ) -> Result<DeviceHandle, TLSError>;

    /// Derives the Main Secret from `handshake_secret`
    /// ([`into_main_secret`](crate::hazmat::key_schedule::HandshakeSecret::into_main_secret)),
    /// writes `client_application_traffic_secret_0` to `client`,
    /// `server_application_traffic_secret_0` to `server` and, where there is one to
    /// write to, `exporter_secret` to `exporter`
    /// ([`MainSecret`](crate::hazmat::key_schedule::MainSecret)), each over
    /// `transcript_hash`, and keeps nothing. `handshake_secret` is released by the
    /// connection after the call.
    fn application_secrets_out(
        &self,
        hash: SuiteHash,
        handshake_secret: DeviceHandle,
        transcript_hash: &[u8],
        client: &mut [u8],
        server: &mut [u8],
        exporter: Option<&mut [u8]>,
    ) -> Result<(), TLSError>;

    /// Destroys what `handle` names. Called once for every handle a method returned.
    fn release(&self, handle: DeviceHandle);
}

/// A traffic secret on its way from the device to the keys.
type TrafficBytes = Secret<[u8; MAX_HASH_LEN]>;

const NO_SECRET: TLSError = TLSError::KeySchedule("the device holds no secret for the step");

/// What a device holds for one connection, released when it is dropped.
pub(crate) struct Held<'c> {
    device: &'c dyn HandshakeDevice,
    /// The client's key shares.
    keys: [Option<(SupportedGroup, DeviceHandle)>; MAX_KEY_SHARES],
    /// The shared secret from the agreement to the Handshake Secret, and then that.
    secret: Option<DeviceHandle>,
}

impl<'c> Held<'c> {
    pub(crate) fn new(device: &'c dyn HandshakeDevice) -> Self {
        Held { device, keys: [None; MAX_KEY_SHARES], secret: None }
    }

    pub(crate) fn serves(&self, group: SupportedGroup) -> bool {
        self.device.serves(group)
    }

    /// Has the key of the client's share `index` generated, for `group`.
    pub(crate) fn generate_key(
        &mut self,
        index: usize,
        group: SupportedGroup,
    ) -> Result<(), TLSError> {
        let slot = self.keys.get_mut(index).ok_or(NO_SECRET)?;
        if let Some((_, key)) = slot.take() {
            self.device.release(key);
        }
        *slot = Some((group, self.device.generate_key(group)?));
        Ok(())
    }

    /// The group of the client's share `index`, if there is that share.
    pub(crate) fn key_group(&self, index: usize) -> Option<SupportedGroup> {
        self.keys.get(index).copied().flatten().map(|(group, _)| group)
    }

    /// Whether the client has a share for `group`.
    pub(crate) fn has_key_for(&self, group: SupportedGroup) -> bool {
        self.keys.iter().flatten().any(|(held, _)| *held == group)
    }

    /// Writes the `key_exchange` of the client's share `index` to the front of `out` and
    /// returns its length.
    pub(crate) fn share_out(&self, index: usize, out: &mut [u8]) -> Result<usize, TLSError> {
        let (group, key) = self.keys.get(index).copied().flatten().ok_or(NO_SECRET)?;
        let len = group.client_share_len();
        out.fill(0);
        let share = out.get_mut(..len).ok_or(TLSError::OutputTooShort { required: len })?;
        self.device.client_share_out(group, key, share)?;
        Ok(len)
    }

    /// The client's agreement with the server's share for `group`, which is to be one a
    /// share was sent for. Every key share is released.
    pub(crate) fn client_agree(
        &mut self,
        group: SupportedGroup,
        server_share: &[u8],
    ) -> Result<(), TLSError> {
        let key = self.keys.iter().flatten().find(|(held, _)| *held == group).map(|(_, key)| *key);
        let key =
            key.ok_or(TLSError::IllegalParameter("a key share for a group none was sent for"))?;
        if server_share.len() != group.server_share_len() {
            return Err(TLSError::IllegalParameter("a server key share of the wrong length"));
        }
        let agreed = self.device.client_agree(group, key, server_share);
        self.drop_keys();
        self.set_secret(agreed?);
        Ok(())
    }

    /// The server's half of the exchange: its share into the front of `out`, whose
    /// length is returned.
    pub(crate) fn server_agree_out(
        &mut self,
        group: SupportedGroup,
        client_share: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TLSError> {
        if client_share.len() != group.client_share_len() {
            return Err(TLSError::IllegalParameter("a client key share of the wrong length"));
        }
        let len = group.server_share_len();
        out.fill(0);
        let share = out.get_mut(..len).ok_or(TLSError::OutputTooShort { required: len })?;
        let agreed = self.device.server_agree_out(group, client_share, share)?;
        self.set_secret(agreed);
        Ok(len)
    }

    fn set_secret(&mut self, secret: DeviceHandle) {
        if let Some(old) = self.secret.replace(secret) {
            self.device.release(old);
        }
    }

    /// Puts `keys` under the handshake traffic secrets, the exchange having been
    /// `group`'s, whose strength they are given.
    pub(crate) fn start_handshake(
        &mut self,
        group: SupportedGroup,
        keys: &mut Keys,
        transcript_hash: &[u8],
    ) -> Result<(), TLSError> {
        let shared = self.secret.take().ok_or(NO_SECRET)?;
        let n = transcript_hash.len().min(MAX_HASH_LEN);
        // Each is wiped where it is dropped.
        let (mut client, mut server) = (TrafficBytes::new(), TrafficBytes::new());
        let (client, server) = (&mut client[..n], &mut server[..n]);
        let derived =
            self.device.handshake_secrets_out(keys.hash(), shared, transcript_hash, client, server);
        self.device.release(shared);
        self.secret = Some(derived?);
        keys.protection().start_handshake_under(client, server, group.security_strength())
    }

    /// Puts `keys` under the application traffic secrets, as
    /// [`Protection::start_application`](crate::suite::Protection::start_application)
    /// does.
    pub(crate) fn start_application(
        &mut self,
        keys: &mut Keys,
        transcript_hash: &[u8],
    ) -> Result<(), TLSError> {
        let handshake = self.secret.take().ok_or(NO_SECRET)?;
        let n = transcript_hash.len().min(MAX_HASH_LEN);
        let exports = self.device.exports();
        let (mut client, mut server) = (TrafficBytes::new(), TrafficBytes::new());
        let mut exporter = TrafficBytes::new();
        let (client, server, exporter) = (&mut client[..n], &mut server[..n], &mut exporter[..n]);
        let derived = self.device.application_secrets_out(
            keys.hash(),
            handshake,
            transcript_hash,
            client,
            server,
            exports.then_some(&mut *exporter),
        );
        self.device.release(handshake);
        derived?;
        keys.protection().start_application_under(client, server, exports.then_some(&*exporter))
    }

    /// Releases every key share of the client's.
    pub(crate) fn drop_keys(&mut self) {
        for slot in &mut self.keys {
            if let Some((_, key)) = slot.take() {
                self.device.release(key);
            }
        }
    }

    /// Releases everything the device holds for the connection.
    pub(crate) fn release_all(&mut self) {
        self.drop_keys();
        if let Some(secret) = self.secret.take() {
            self.device.release(secret);
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.release_all();
    }
}
