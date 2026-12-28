//! The kernels behind the `Hardware` AES engine and GCM: AES (FIPS 197) and the GHASH
//! multiplication (NIST SP 800-38D Sec 6.3) on the CPU's instructions, one module per
//! architecture. `arm64_le` is the AArch64 Crypto Extensions (`AESE`/`AESMC`/`AESD`/`AESIMC`,
//! `PMULL`/`PMULL2`); `x86_64` is AES-NI and `PCLMULQDQ`. A build has at most one.
//!
//! The module is private to the crate and nothing of it is re-exported: a kernel is reached
//! only through an AES key, whose constructors pass the engine cap and, with `fips`, the
//! self-test gate, or, for GHASH alone, through a GCM or GMAC key over another cipher, which
//! passes the same cap and, with `fips`, the same self-test. Nothing here is a cipher. Each back end's `aes` transforms one, two, four,
//! eight or sixteen blocks, its `ctr` XORs CTR mode's key stream into whole blocks, its `ghash`
//! multiplies field elements, and its `gcm` runs GCM's bulk loops over whole blocks; the modes
//! do everything else.
//!
//! # When it has content
//!
//! With the crate's `asm` feature, on by default; without it the module is not compiled. It
//! has a back end on the targets where `aes::hazmat::engine`'s `DefaultEngine` is not the
//! portable engine, by the rule in that module's docs: little-endian AArch64 that declares the
//! instructions or has an operating system [`Aes::detect`] can ask, and x86-64 outside SGX
//! enclaves, where `CPUID` faults. Everywhere else it is empty.
//!
//! On x86-64 the [`Aes`] proof also records the widest kernels the CPU allows. Built with Rust
//! 1.89 or later, the crate's build script sets `cfg(bouncycastle_asm_wide)` and there is a VAES
//! tier (eight and sixteen blocks of AES on YMM registers, where the CPU has VAES and AVX2 and
//! the operating system saves the YMM state) and an AVX-512 tier (GCM's bulk loops sixteen
//! blocks at a time on ZMM registers, where the CPU also has AVX-512 F, BW and VL and
//! VPCLMULQDQ and the operating system saves the opmask and ZMM state). On 1.88, the
//! workspace's minimum, every call runs the AES-NI kernels.
//!
//! To run the run-time path on a host that declares `aes` by default, turn it off for rustdoc
//! as well as rustc: `RUSTFLAGS="-C target-feature=-aes" RUSTDOCFLAGS="-C target-feature=-aes"
//! cargo test`. On x86-64 the declared path is the one to ask for, the same way with
//! `+aes,+pclmulqdq,+sse4.1`.
//!
//! # `unsafe`
//!
//! This is the one module of the crate with `unsafe` code, and UNSAFE.md, beside the crate's
//! `Cargo.toml`, has its rules, the count of its `unsafe` and which files forbid it. The crate
//! denies `unsafe_code`, and here it is allowed in two modules per back end: `intrinsics`, for the two load/store
//! wrappers whose intrinsics take raw pointers, and `cpu`, for [`Aes`], whose methods call the
//! `#[target_feature]` kernels (and, on AArch64, the one operating-system call of each file
//! under `cpu/os`). The compiler requires `unsafe` there because it cannot see that the CPU
//! has the instructions; the value's existence is the proof that it does.
//!
//! An [`Aes`] comes only from [`Aes::detect`] or `Aes::declared`, and its field is private.
//! `detect` asks for every feature the kernels' `#[target_feature]` attributes name (the tables
//! in each back end's `cpu` module docs), and `declared` exists only under a cfg naming them
//! all. The proof's methods take and return byte arrays and `[u64; 2]`, so no vector type
//! crosses it. Which kernels run depends on the CPU and the engine cap alone, never on the key
//! or the data.
//!
//! # What the detector does not do
//!
//! On x86-64 it reads `CPUID` (and `XCR0` for the wide tiers) and asks no operating system. On
//! AArch64 it reads what the operating system reports and nothing else: it has no counterpart
//! to the standard library's workaround for the Samsung Exynos 9810, and no fallback to
//! `/proc/self/auxv` when `getauxval` gives two zero words, which here mean no features. On
//! macOS and iOS it reads NEON as `hw.optional.neon`, the `hw.optional.AdvSIMD` that std reads
//! being gone from macOS 26.
//!
//! Nothing in the module changes what it detects: the engine cap chooses among the proofs
//! `each_tier` gives, never a wider one, and `--cfg bouncycastle_asm_trace` only counts the
//! x86-64 kernel calls, for a test. So the `None` arms are exercised from outside the process:
//! on AArch64 by intercepting the operating-system call, on x86-64 by a hypervisor that masks
//! the `CPUID` bits.
//!
//! A build that declares `aes` (with `pclmulqdq` and `sse4.1` on x86-64) requires the
//! hardware: running it on a CPU without the instructions is undefined behaviour, in practice
//! an illegal-instruction fault. A build that cannot promise them leaves `aes` undeclared.
//!
//! # Timing
//!
//! The instructions work on register contents: no memory is indexed by the key, the state or
//! the field elements, and no branch depends on them. Whether an instruction's latency is
//! data-independent is a property of the CPU; this code neither sets nor relies on Arm's `DIT`
//! or Intel's `DOITM`.

#[forbid(unsafe_code)]
mod types;
pub(crate) use types::{Block, Element, Power, RoundKeys128, RoundKeys192, RoundKeys256, power};

// Used by every back end; on a target that compiles none, nothing uses it.
#[cfg_attr(
    not(any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )),
    allow(dead_code, reason = "no back end on this target")
)]
#[forbid(unsafe_code)]
mod aes_common;

// Used by every back end that asks at run time; a build that declares the instructions never
// probes.
#[cfg_attr(
    not(any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            not(target_feature = "aes"),
            any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(
            target_arch = "x86_64",
            not(target_env = "sgx"),
            not(all(
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            ))
        )
    )),
    allow(dead_code, reason = "nothing on this target probes")
)]
#[forbid(unsafe_code)]
mod cache;

// The operating systems in this gate are the ones `arm64_le/cpu/os/` has a back end for: the two
// lists change together.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon",
    any(
        target_feature = "aes",
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "windows"
    )
))]
pub(crate) mod arm64_le;

// `CPUID` needs no operating system, so every x86-64 target has the back end except SGX
// enclaves, where the instruction faults.
#[cfg(all(target_arch = "x86_64", not(target_env = "sgx")))]
pub(crate) mod x86_64;

/// The CPU proof for this target's back end, [`arm64_le::Aes`] on AArch64. Every back end exports
/// one under this name with the same methods (`expand_128`, `expand_192`, `expand_256`,
/// `equivalent_inverse_round_keys`, `encrypt_blocks`, `decrypt_blocks`, `ghash_mul`, `ghash_mul4`,
/// `gcm_encrypt8`, `gcm_encrypt4`, `gcm_decrypt8`, `gcm_decrypt4`, `gcm_encrypt8_interleaved`,
/// `gcm_decrypt8_interleaved`), so callers never name an architecture; the x86_64 back end
/// re-exports its own, which adds `gcm_encrypt16` and `gcm_decrypt16`; both have `ctr_xor`,
/// `ghash_blocks`, `gcm_encrypt_tail` and `gcm_decrypt_tail`. Later proofs (`Sha2`, `Sha3`, `Sm4`,
/// one per feature) are re-exported the same way.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon",
    any(
        target_feature = "aes",
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "windows"
    )
))]
pub(crate) use arm64_le::Aes;

/// The CPU proof for this target's back end, [`x86_64::Aes`] on x86-64.
#[cfg(all(target_arch = "x86_64", not(target_env = "sgx")))]
pub(crate) use x86_64::Aes;

// They use `std`: its feature detection, threads and `println!`.
#[cfg(all(test, feature = "std"))]
#[forbid(unsafe_code)]
mod tests;
