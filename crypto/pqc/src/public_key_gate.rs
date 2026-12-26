//! The FIPS 140-3 gate of the decoding of an ML-KEM, ML-DSA or FrodoKEM public key. The key
//! holds the hash of its encoding, which decoding computes with SHA-3: a gated service, whose
//! own gate panics on a refusal. Only compiled with the `fips` cargo feature.

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_digest::{integrity, sha3};

/// Admits the hash a public key's decoding runs, for a decoder to refuse with its own error
/// where SHA-3 would panic: the SHA-3 self-test, run here if it has not passed, and then the
/// module-wide gate. It does not wait for the self-test of the key's algorithm, which decoding
/// a public key does not run.
///
/// # Errors
/// The status, never `Passed`: `Failed` in the error state, or if the SHA-3 self-test or the
/// software integrity test fails, and `NotRun` in a validated build with no start-up call yet.
#[inline]
pub(crate) fn admit() -> Result<(), SelfTestStatus> {
    if error_state().is_none() && sha3::self_test_status() != SelfTestStatus::Passed {
        sha3::self_test().map_err(|e| e.status())?;
    }
    integrity::module_gate()
}
