//! The kernels' and the CPU proof's tests. They are unit tests because nothing outside the
//! crate reaches a kernel: known answers from FIPS 197 and SP 800-38A, each kernel against the
//! steps it fuses, and the detector against the standard library's.
//!
//! `arm64_le_intrinsics_tests.rs`, beside these, is a module of `arm64_le::intrinsics`, whose
//! tests need `unsafe`.

pub(in crate::asm) mod common;

mod aes_kernel_tests;
mod arm64_le_detect_matches_std;
mod ctr_kernel_tests;
mod gcm_kernel_tests;
mod ghash_kernel_tests;
mod x86_64_detect_matches_std;
