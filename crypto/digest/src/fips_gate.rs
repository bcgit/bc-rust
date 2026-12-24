//! What the FIPS 140-3 gates of this crate share: the panic of a constructor that cannot return a
//! refusal, and the token that keeps the hash-gate hooks of the HMAC and KDF parameter traits
//! crate-private. Only compiled with the `fips` cargo feature.

use bouncycastle_core::fips::{SelfTestStatus, error_state};

/// An argument of the `fips_hash_gate` hooks on [`HMACParams`](crate::hmac::HMACParams),
/// [`ConcatKDFParams`](crate::concatkdf::ConcatKDFParams) and
/// [`X963KDFParams`](crate::x963kdf::X963KDFParams). It is public in a private module, so no other
/// crate can name it: another crate's hash cannot override a hook, and keeps its default, the
/// module-wide gate; only this crate's hashes run their self-test through it.
pub struct HashGateToken(());

impl HashGateToken {
    /// The token, for this crate's calls to a hook.
    pub(crate) const fn new() -> Self {
        Self(())
    }
}

/// The panic of a gate whose caller returns no `Result`: `family` cannot be used, because its
/// self-test is in `status` or, when that is the cause, because the module is in the error state,
/// naming the algorithm whose failure entered it, or because a validated build has had no start-up
/// call ([`crate::integrity::start_up_help`]).
///
/// # Panics
/// Always.
#[cold]
pub(crate) fn refuse(family: &str, status: SelfTestStatus) -> ! {
    match error_state() {
        Some(cause) => panic!(
            "{family} cannot be used: the module is in the FIPS 140-3 error state since the {} \
             self-test failed",
            cause.name()
        ),
        None => match crate::integrity::start_up_help() {
            Some(help) => panic!("{family} cannot be used: {help}"),
            None => panic!("{family} cannot be used: its FIPS 140-3 self-test is {status:?}"),
        },
    }
}
