//! A TLS server in the FIPS 140-3 error state does not blame the client for a key share it can
//! no longer decode: decoding an ML-KEM encapsulation key takes its hash, which the module
//! refuses, and that is a failure of this side (an internal_error alert), where a share that
//! fails the encapsulation key check is the client's (illegal_parameter). Its own test binary,
//! as the error state is process-global and permanent.

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::AlertDescription;
use bouncycastle_tls::group::{MLKEM512, MLKEM768, MLKEM1024, X25519MLKEM768, server_share_out};

const FAILS_CHECK: TLSError =
    TLSError::IllegalParameter("a key share that fails the encapsulation key check");
const NOT_DECODED: TLSError = TLSError::KeyExchange("the key share could not be decoded");

/// The server's half over each ML-KEM group and the hybrid, given `share(len)` as the client's
/// share of `len` octets. A refusal comes before anything is drawn from `rng`.
fn server_halves(
    rng: &mut HashDRBG_SHA512,
    share: impl Fn(usize) -> Vec<u8>,
) -> [Result<usize, TLSError>; 4] {
    let mut out = [0u8; 1568];
    let mut secret = KeyMaterial::<32>::new();
    let mut hybrid_secret = KeyMaterial::<64>::new();
    [
        server_share_out::<MLKEM512>(rng, &share(800), &mut out, &mut secret),
        server_share_out::<MLKEM768>(rng, &share(1184), &mut out, &mut secret),
        server_share_out::<MLKEM1024>(rng, &share(1568), &mut out, &mut secret),
        server_share_out::<X25519MLKEM768>(rng, &share(1216), &mut out, &mut hybrid_secret),
    ]
}

#[test]
fn a_share_the_failed_module_cannot_decode_is_not_the_clients_fault() {
    // Every 12-bit coefficient is 0x111, which is below q; 0xFFF is not.
    let good = |len: usize| vec![0x11u8; len];
    let not_reduced = |len: usize| {
        let mut share = good(len);
        share[..2].fill(0xFF);
        share
    };
    // Made while the module admits it: a DRBG is not instantiated in the error state.
    let rng = &mut HashDRBG_SHA512::new_from_os();
    for agreed in server_halves(rng, good) {
        assert!(agreed.is_ok(), "{agreed:?}");
    }
    for refused in server_halves(rng, not_reduced) {
        assert_eq!(refused, Err(FAILS_CHECK));
    }

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    for shares in [&good as &dyn Fn(usize) -> Vec<u8>, &not_reduced] {
        for refused in server_halves(rng, shares) {
            assert_eq!(refused, Err(NOT_DECODED));
            assert_eq!(NOT_DECODED.alert(), Some(AlertDescription::InternalError));
        }
    }
    // A share of the wrong length is still the client's: nothing is decoded to find that.
    for refused in server_halves(rng, |len| good(len - 1)) {
        assert!(matches!(refused, Err(TLSError::IllegalParameter(_))), "{refused:?}");
    }
}
