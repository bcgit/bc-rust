//! The x86-64 back end: the AES-NI kernels for AES ([`aes`]), the `PCLMULQDQ` GHASH multiply
//! ([`ghash`]) and GCM's bulk loops with the two in one pass ([`gcm`]), the vector wrappers they
//! share ([`intrinsics`]), the VAES tier's AES on YMM registers (`wide`) and the AVX-512 tier's
//! GCM on ZMM registers (`avx512`), both in a build with `cfg(bouncycastle_asm_wide)`, and
//! [`Aes`], the proof that the CPU has the instructions, whose methods are the safe way into the
//! kernels. The `asm` module docs say when this module exists and
//! what makes the kernels safe to call.

#[forbid(unsafe_code)]
pub(crate) mod aes;
#[forbid(unsafe_code)]
pub(crate) mod ctr;
#[forbid(unsafe_code)]
pub(crate) mod gcm;
#[forbid(unsafe_code)]
pub(crate) mod ghash;
pub(crate) mod intrinsics;
// Clippy checks the crate against the workspace's minimum, 1.88; this module compiles only on
// 1.89 and later, where its intrinsics are stable.
#[cfg(bouncycastle_asm_wide)]
#[clippy::msrv = "1.89"]
#[forbid(unsafe_code)]
pub(crate) mod wide;
// The same.
#[cfg(bouncycastle_asm_wide)]
#[clippy::msrv = "1.89"]
#[forbid(unsafe_code)]
pub(crate) mod avx512;

mod cpu;
pub(crate) use cpu::Aes;

#[forbid(unsafe_code)]
pub(crate) mod trace;
