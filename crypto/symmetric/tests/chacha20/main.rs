//! The ChaCha20, Poly1305 and ChaCha20-Poly1305 tests, one test program.

#[path = "../chacha20_poly1305_aead_common/mod.rs"]
mod common;

#[path = "chacha20_chacha20_bc-test-data.rs"]
mod chacha20_chacha20_bc_test_data;
mod chacha20_chacha20_tests;
#[path = "chacha20_poly1305_aead_chacha20_poly1305_bc-test-data.rs"]
mod chacha20_poly1305_aead_chacha20_poly1305_bc_test_data;
mod chacha20_poly1305_aead_chacha20_poly1305_tests;
mod chacha20_poly1305_aead_chacha20_poly1305_wycheproof;
#[path = "poly1305_poly1305_bc-test-data.rs"]
mod poly1305_poly1305_bc_test_data;
mod poly1305_poly1305_tests;
