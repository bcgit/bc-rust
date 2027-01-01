//! Project Wycheproof's `camellia_wrap_test.json` (KW) through `Camellia*Key<KW>`, via the shared
//! runner. Requires the Wycheproof repository, found as the test framework's `test_data_loaders`
//! describes; absent, the tests fail.

use bouncycastle_cipher_test_framework::wycheproof;
use bouncycastle_symmetric::camellia::hazmat::{
    Camellia128Internal, Camellia192Internal, Camellia256Internal,
};
use bouncycastle_symmetric::modes::KW;

#[test]
fn wycheproof_camellia_kw() {
    let count = wycheproof::key_wrap::<Camellia128Internal, KW, 16>("camellia_wrap_test.json");
    let count =
        count + wycheproof::key_wrap::<Camellia192Internal, KW, 24>("camellia_wrap_test.json");
    let count =
        count + wycheproof::key_wrap::<Camellia256Internal, KW, 32>("camellia_wrap_test.json");
    println!("Wycheproof Camellia-KW: {count} cases");
    assert_eq!(count, 159, "expected all 159 Wycheproof Camellia key-wrap cases to run");
}
