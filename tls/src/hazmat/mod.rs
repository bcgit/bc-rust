//! The protocol's internals, public so that they can be tested against RFC 8448 and used
//! by a caller building a handshake of its own. See [`bouncycastle_core::hazmat`] for what
//! the path means: nothing here checks that it is called in the handshake's order or with
//! the handshake's inputs.

pub mod key_schedule;
pub mod record;
