//! The tests of what is at the crate root: the prelude, directions, weak keys and the toy cipher,
//! one test program.

#[path = "../common/toy_block_cipher.rs"]
mod toy_block_cipher;

mod allow_weak_key_tests;
mod direction_tests;
mod prelude_tests;
mod test_files_tests;
mod toy_block_cipher_tests;
