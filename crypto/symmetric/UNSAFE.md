# Rules for code that reaches `unsafe` in `bouncycastle-symmetric`'s `asm` module

These add to QUALITY_AND_STYLE.md and CONTRIBUTING.md. They cover the module (`src/asm/`, the one
place in the crate where `unsafe` is allowed) and the code of the `aes` module and GCM that builds the values its
kernels take. Across an `unsafe` boundary a wrong length or index is
not a panic but an out-of-bounds read or write, and a kernel run on a CPU without its instructions is an
illegal-instruction fault, so every value that reaches one must be in range by its type or by a tested check.

## Values

- **Typed boundary.** A kernel or proof method takes fixed-length arrays (`&[u8; 16]`, `&[Block; N]`, `[u64; 2]`),
  never `&[u8]`, a `usize` length or a raw pointer. There are three exceptions. The GCM kernels (the four-block ones,
  both forms of the eight-block ones and, on x86-64, the sixteen-block ones) take a run of whole groups, `&mut
  [[Block; G]]`: a slice whose every element is a fixed-length group, walked by iterator and never indexed. The CTR
  kernels take a run of whole blocks, `&mut [Block]`, and the hash-only GHASH kernels a read-only one, `&[Block]`,
  each walked in fixed-length chunks (`as_chunks`) and never indexed. Admissible const-generic values are checked with
  `const { assert!(..) }`. A raw pointer exists only inside the `unsafe` block, made from a typed reference for the
  call that consumes it.
- **No hand-made slices.** No `from_raw_parts`, `get_unchecked`, `set_len` or pointer arithmetic. A pointer is cast
  in three places, each from a reference to a whole array or local to the type its one call takes: x86-64's
  `V128::from_bytes` and `V128::to_bytes` (`[u8; 16]` to `__m128i`) and macOS's `sysctlbyname` (an `i32` to
  `c_void`). Bytes become words through `from_*_bytes` / `to_*_bytes`, and only `V128::from_bytes`
  and `V128::to_bytes` move a vector to or from memory.
- **Fixed-size pieces are typed, not sliced.** A key, block or tag travels as `&[u8; N]`; the one `try_into()` from a
  slice is at a validated boundary with a wrong-length test.
- **Endpoints are constants or checked.** Prefer `as_chunks`, `chunks_exact` with its remainder, `split_at_checked`
  and `get` to index arithmetic. Other arithmetic that feeds an index or length uses an explicit `checked_*`,
  `wrapping_*` or `saturating_*` operation with a comment giving the bound, and a length narrows only through `try_from`
  with the error handled, never `as`.
- **One buffer, one borrow.** In-place APIs take a single `&mut [u8]`; nothing documents "may overlap".

## CPU-feature proofs

- An `Aes` value comes only from `detect()` or `declared()`, or on x86-64 from the
  `each_tier()` of one that did, which yields that proof at its own tier and each narrower one,
  never a wider; its field stays private.
- The features `detect()` queries cover every feature the kernels' `#[target_feature]` attributes enable: the ones
  named and the ones rustc implies from them (on x86-64 `sse3` under `sse4.1`, `sse4.2` under `avx2`, `fma` and `f16c`
  under `avx512f`; `rustc --print cfg -C target-feature=...` lists them, and a new compiler's list is checked when the
  minimum or the pinned toolchain moves). They may cover more (`pmull` has no attribute of its own), never fewer.
- `declared()` exists only under a cfg that names every feature in the kernel attribute, and a
  declared proof's tier is the widest its cfg names, no wider.
- A proof's tier is set when the proof is made, from the CPU (and the build) alone, or by its
  caller's choice among `each_tier()`'s. A method picks a kernel from the tier and its const
  parameters, never from the key or the data.
- `x86_64::trace` (`--cfg bouncycastle_asm_trace`, a test's, refused beside
  `bouncycastle_fips_validated`) counts calls through a safe function, which a method that
  picks its kernel inside its `unsafe` block calls there; it decides nothing.
- Kernels for the intrinsics newer than the workspace's minimum Rust compile only under
  `cfg(bouncycastle_asm_wide)`, which `build.rs` sets from `rustc --version`; nothing else
  decides it.
- No vector type (NEON's or x86's `__m128i`) crosses the proof boundary.
- The engine is chosen from the CPU alone, once, at construction; never from key or data.
- Each `SAFETY` comment names every precondition of the callee and what discharges it: the proof for the features,
  the array type for pointer validity and length.
- Every function with a `#[target_feature]` attribute that another module calls has a one-sentence `# Safety` section
  naming the proof whose existence is its precondition, so clippy's `missing_safety_doc` stays at
  zero.

## Operating-system calls

- The crate is `#![no_std]` and stays so. On AArch64, detection asks the operating system through
  the declarations in `src/asm/arm64_le/cpu/os/`, never through std, `libc` or any other dependency, and
  a target without a back end gets no features. On x86-64 it reads `CPUID` (`__cpuid`) in
  `src/asm/x86_64/cpu.rs`'s `probe`, its one `unsafe` block, and calls no operating system. A tier
  on registers wider than XMM also needs `XCR0` (`_xgetbv`, read in the same block only when
  `CPUID` reports `XSAVE` and `OSXSAVE`) to say the operating system saves them. The table in each
  back end's `cpu` module docs lists what it reads.
- Each back end has one call site, in the `ffi` module of its file in `src/asm/arm64_le/cpu/os/`
  (`linux.rs`, `macos.rs`, `windows.rs`): an `unsafe extern` block with the documented signature and
  the one function that calls it. The file is `#![deny(unsafe_code)]` and only `ffi` allows it. On
  Windows the block carries `#[link(name = "kernel32")]`, since a `no_std` crate names its import
  library itself.
- A pointer passed to the call comes from a typed local whose size is `size_of::<T>()`, and a C
  string is a `c"..."` literal.
- Every return value and out-parameter is range-checked before use, as `sysctl_present` accepts an
  answer only if `rc == 0 && len == size_of::<i32>() && value != 0`.
- Each back end's parser has tests on crafted answers, the call itself has an error-path test where
  the operating system allows one (`os/macos.rs`'s unit test of a known and an unknown name on
  macOS), and `src/asm/tests/arm64_le_detect_matches_std.rs` checks the result against std.
- There is no `asm!` in the module. If the bare-metal opt-in that reads the ID registers is built,
  its three `mrs` reads are the only `asm!` blocks, with `options(nomem, nostack, preserves_flags)`,
  behind its cargo feature, with the EL1 contract documented and the parser tested on crafted
  register words. This rule is not yet exercised.

## The `unsafe` budget

The count is of `unsafe {`, `unsafe fn`, `unsafe impl` and `unsafe trait`, so the three
`unsafe extern` blocks are declarations and are not counted. The figure is 46 over the module's
source outside its tests (the AArch64 intrinsics' tests add one block and one function-pointer
type): 23 in `src/asm/arm64_le/` (the eighteen proof methods, the two load/store wrappers and
one operating-system call per operating system) and 23 in `src/asm/x86_64/` (the twenty proof methods,
the two wrappers and the one block that reads `CPUID` and `XCR0`); a build compiles one back end's.
A PR that changes it says why. The crate denies `unsafe_code`, and it is allowed in each back
end's `intrinsics` and `cpu` modules and, under AArch64's `cpu/os`, in the `ffi` module of each
file that calls an operating system. Every module outside `asm` forbids it, and so do `asm`'s
kernel, type, cache and trace modules and `cpu/os/bare_metal.rs`. The files that declare the allowing
modules (`lib.rs`, `asm/mod.rs`, each back end's `mod.rs`, and `cpu/os`'s other files outside `ffi`)
are under the crate's deny alone: an `unsafe` block there does not compile either, short of an `#[allow]`.

## Tests

- Each const-generic check is a `const { assert!(..) }` in the kernel or the proof method. The module is private, so
  no doctest can show a rejected value.
- Each runtime bound is tested at its maximum, one past it, zero, and at `u32::MAX` / `u64::MAX` / `usize::MAX` where
  a width changes.
- Every whole-block loop is fed each length from 0 to two blocks plus one and across each batching boundary (four
  blocks for GHASH), against the one-shot result.
- Run in the declared, run-time and portable configurations (see the `asm` module docs).
- `cargo mutants -p bouncycastle-symmetric`, scoped to `src/asm/` (CLAUDE.md has how), before a PR that touches the
  module, with survivors explained in the PR.

## Status

The module's callers meet these rules: typed keys into `RoundKeys::expand`, and GHASH's bounds
and stored proof.

A PR is held to these rules for the code it adds or changes. Two further proposals wait on decisions and are not rules yet:
denying `clippy::arithmetic_side_effects`, `indexing_slicing` and `cast_possible_truncation` (CI's clippy job
denies warnings, and the workspace's lint table does not turn these on), and `overflow-checks = true` in release (its cost on the constant-time code is unmeasured).
