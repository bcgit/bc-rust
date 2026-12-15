//! Project Wycheproof's `aria_gcm_test.json` through `ARIA*Key<GCM>`, via the shared runner: the
//! 96-bit-IV cases in both directions, the other IV lengths counted as outside `GCMWorker`'s shape,
//! and the valid empty-message cases run again as GMAC known answers through `ARIA*Key<GMAC>`.
//! Requires the Wycheproof repository, found as the test framework's `test_data_loaders` describes;
//! absent, the tests fail.

use bouncycastle_cipher_test_framework::wycheproof;
use bouncycastle_symmetric::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};

#[test]
fn wycheproof_aria_gcm_known_answer_tests() {
    let counts = wycheproof::gcm::<ARIA128Internal, 16>("aria_gcm_test.json", "ARIA-GCM");
    let counts = counts + wycheproof::gcm::<ARIA192Internal, 24>("aria_gcm_test.json", "ARIA-GCM");
    let counts = counts + wycheproof::gcm::<ARIA256Internal, 32>("aria_gcm_test.json", "ARIA-GCM");
    assert!(counts.run() > 0, "expected the 96-bit-IV groups to be dispatchable");
    assert!(counts.valid > 0, "expected at least some valid cases to be run");
    assert!(counts.invalid > 0, "expected at least some invalid (tag-failure) cases to be run");
    assert!(
        counts.unsupported > 0,
        "expected the other-IV-length cases to be outside GCMWorker's shape"
    );
}

#[test]
fn wycheproof_empty_message_cases_are_gmac_known_answers() {
    let run = wycheproof::gmac_from_empty_gcm_cases::<ARIA128Internal, 16>("aria_gcm_test.json");
    let run =
        run + wycheproof::gmac_from_empty_gcm_cases::<ARIA192Internal, 24>("aria_gcm_test.json");
    let run =
        run + wycheproof::gmac_from_empty_gcm_cases::<ARIA256Internal, 32>("aria_gcm_test.json");
    assert!(run >= 3, "expected at least one empty-message case per key length, ran {run}");
}
