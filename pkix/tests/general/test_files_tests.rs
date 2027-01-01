//! Every file under `tests/` is in a test program.

use bouncycastle_core_test_framework::test_files::assert_every_test_file_is_built;

#[test]
fn every_test_file_is_built() {
    assert_every_test_file_is_built(env!("CARGO_MANIFEST_DIR"));
}
