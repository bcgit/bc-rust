//! One binary per algorithm family, each running one operation so that the stack it uses can be
//! measured. [`measure`] has the method the massif figures are made by and names the binaries
//! that use it; the other binaries' tables are frame-chain or stack-paint figures.
//! [`block_cipher_mem_usage`] is the harness the block cipher binaries share.

// The bins name the shared harness through the crate, and are modules of this lib as well, so
// the crate has to be nameable from inside itself.
extern crate self as mem_usage_benches;

pub mod block_cipher_mem_usage;
pub mod measure;

mod bench_aes_mem_usage;
mod bench_any_private_key_mem_usage;
mod bench_argon2_mem_usage;
mod bench_aria_mem_usage;
mod bench_ascon_mem_usage;
mod bench_blake2_mem_usage;
mod bench_blake3_mem_usage;
mod bench_camellia_mem_usage;
mod bench_ccm_mem_usage;
mod bench_chacha20_mem_usage;
mod bench_chacha20_poly1305_mem_usage;
mod bench_eccdh_mem_usage;
mod bench_ecdsa_mem_usage;
mod bench_ed25519_mem_usage;
mod bench_ed448_mem_usage;
mod bench_frodokem_mem_usage;
mod bench_gcm_siv_mem_usage;
mod bench_hpke_mem_usage;
mod bench_kbkdf_mem_usage;
mod bench_lms_mem_usage;
mod bench_mldsa_composite_mem_usage;
mod bench_mldsa_mem_usage;
mod bench_mlkem_mem_usage;
mod bench_pbkdf2_mem_usage;
mod bench_poly1305_mem_usage;
mod bench_ripemd_mem_usage;
mod bench_rsa_mem_usage;
mod bench_scrypt_mem_usage;
mod bench_sha1_mem_usage;
mod bench_sha2_mem_usage;
mod bench_sha3_mem_usage;
mod bench_slhdsa_mem_usage;
mod bench_sm2_mem_usage;
mod bench_sm3_mem_usage;
mod bench_sm4_mem_usage;
mod bench_tdes_mem_usage;
mod bench_tls_mem_usage;
mod bench_tss1_mem_usage;
mod bench_x25519_mem_usage;
mod bench_x448_mem_usage;
