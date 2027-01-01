//! Project Wycheproof's `aes_cmac_test.json` through `AES*Key<CMAC>`, via the shared runner: every
//! tag through the worker the key hands out and through the key's own one-shots. Requires the
//! Wycheproof repository, found as the test framework's `test_data_loaders` describes; absent,
//! the test fails.

use bouncycastle_cipher_test_framework::wycheproof;
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};

#[test]
fn wycheproof_aes_cmac() {
    let counts = wycheproof::cmac::<AES128Internal, 16>("aes_cmac_test.json");
    let counts = counts + wycheproof::cmac::<AES192Internal, 24>("aes_cmac_test.json");
    let counts = counts + wycheproof::cmac::<AES256Internal, 32>("aes_cmac_test.json");
    // "InvalidKeySize": no `AES*Key<CMAC>` takes those, since the key length is in the type.
    let bad_key = wycheproof::cases_with_other_key_lengths("aes_cmac_test.json", &[16, 24, 32]);
    assert_eq!(counts.run() + bad_key, 311, "expected all 311 Wycheproof AES-CMAC cases to run");
}
