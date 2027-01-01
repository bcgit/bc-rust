//! Project Wycheproof's `aria_cmac_test.json` through `ARIA*Key<CMAC>`, via the shared runner:
//! every tag through the worker the key hands out and through the key's own one-shots. Requires the
//! Wycheproof repository, found as the test framework's `test_data_loaders` describes; absent,
//! the test fails.

use bouncycastle_cipher_test_framework::wycheproof;
use bouncycastle_symmetric::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};

#[test]
fn wycheproof_aria_cmac() {
    let counts = wycheproof::cmac::<ARIA128Internal, 16>("aria_cmac_test.json");
    let counts = counts + wycheproof::cmac::<ARIA192Internal, 24>("aria_cmac_test.json");
    let counts = counts + wycheproof::cmac::<ARIA256Internal, 32>("aria_cmac_test.json");
    // "InvalidKeySize": no `ARIA*Key<CMAC>` takes those, since the key length is in the type.
    let bad_key = wycheproof::cases_with_other_key_lengths("aria_cmac_test.json", &[16, 24, 32]);
    assert_eq!(counts.run() + bad_key, 311, "expected all 311 Wycheproof ARIA-CMAC cases to run");
}
