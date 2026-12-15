//! Project Wycheproof's `aes_ccm_test.json` through `AES*Key<CCM<N, T>>`, via the shared runner.
//! The set is adversarial: most of its nonce and tag sizes are outside SP 800-38C A.1's sets and so
//! have no key type to run under, and are counted rather than dropped. Requires the Wycheproof
//! repository, found as the test framework's `test_data_loaders` describes; absent, the test fails.

use bouncycastle_cipher_test_framework::wycheproof;
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};

#[test]
fn wycheproof_aes_ccm_known_answer_tests() {
    let counts = wycheproof::ccm::<AES128Internal, 16>("aes_ccm_test.json");
    let counts = counts + wycheproof::ccm::<AES192Internal, 24>("aes_ccm_test.json");
    let counts = counts + wycheproof::ccm::<AES256Internal, 32>("aes_ccm_test.json");
    assert!(counts.run() > 0, "expected at least some cases to be within A.1's dispatchable sets");
    assert!(counts.valid > 0, "expected at least some valid cases to be run");
    assert!(counts.invalid > 0, "expected at least some invalid (tag-failure) cases to be run");
    assert!(
        counts.unsupported > 0,
        "expected most of this adversarial set to be outside A.1's sets"
    );
}
