//! The AArch64 back end: the Crypto Extensions kernels for AES ([`aes`]), the GHASH multiply
//! ([`ghash`]) and GCM's bulk loops with the two in one pass ([`gcm`]), the vector wrappers they share ([`intrinsics`]), and [`Aes`], the proof that the
//! CPU has the instructions, whose methods are the safe way into the kernels. The `asm` module docs say
//! when this module exists and what makes the kernels safe to call.

#[forbid(unsafe_code)]
pub(crate) mod aes;
#[forbid(unsafe_code)]
pub(crate) mod ctr;
#[forbid(unsafe_code)]
pub(crate) mod gcm;
#[forbid(unsafe_code)]
pub(crate) mod ghash;
pub(crate) mod intrinsics;

mod cpu;
pub(crate) use cpu::Aes;
