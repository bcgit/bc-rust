//! With the `fips` feature: GCM over another cipher than AES passes no AES key gate, and the
//! AES self-test is what tests the GHASH kernels, so the first such key in a process on the
//! CPU's instructions runs that self-test before its GHASH uses them. One test in its own
//! binary: the status is the process's. In a build that counts the kernel calls
//! (`--cfg bouncycastle_asm_trace`, x86-64) it also checks that the kernels then ran:
//!
//! ```text
//! RUSTFLAGS='--cfg bouncycastle_asm_trace' \
//!     cargo test -p bouncycastle-symmetric --features fips --test aes_fips_ghash_gate_tests
//! ```

use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
use bouncycastle_symmetric::aes::{HARDWARE_TIERS, engine_name, self_test_status};
use bouncycastle_symmetric::modes::GCM;
use bouncycastle_symmetric::sm4::SM4Key;

/// The GHASH kernel calls this process has made, on every tier.
#[cfg(all(bouncycastle_asm_trace, feature = "asm", target_arch = "x86_64"))]
fn ghash_kernel_calls() -> u32 {
    use bouncycastle_symmetric::asm_trace::{Kernel, calls};
    let kernels = [
        Kernel::GhashMul,
        Kernel::GhashMul4,
        Kernel::GhashBlocks,
        Kernel::Avx512GhashBlocks,
        Kernel::Avx512GhashBlocksLow,
    ];
    (0..3).map(|tier| kernels.iter().map(|k| calls(tier, *k)).sum::<u32>()).sum()
}

#[test]
fn ghash_over_another_cipher_runs_the_aes_self_test_first() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    #[cfg(all(bouncycastle_asm_trace, feature = "asm", target_arch = "x86_64"))]
    assert_eq!(ghash_kernel_calls(), 0);

    let bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
    let material = KeyMaterial::<16>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a valid key");
    let key = SM4Key::<GCM>::from_key_material(&material).expect("an SM4 key");

    // Making the key chose its GHASH. On the CPU's instructions that took the AES self-test,
    // run here; on the portable engine no kernel is used and nothing was run.
    let hardware = HARDWARE_TIERS.contains(&engine_name());
    let expected = if hardware { SelfTestStatus::Passed } else { SelfTestStatus::NotRun };
    assert_eq!(self_test_status(), expected, "{}", engine_name());
    // Counted since the self-test, whose own GHASH calls are not this key's.
    #[cfg(all(bouncycastle_asm_trace, feature = "asm", target_arch = "x86_64"))]
    let before = ghash_kernel_calls();

    let (mut ct, mut pt) = ([0u8; 300], [0u8; 300]);
    let (_, tag) =
        key.encrypt_detached_nonce_out(&[7; 12], &[1; 300], &[0x5a; 300], &mut ct).expect("GCM");
    key.decrypt_detached_out(&[7; 12], &[1; 300], &ct, &tag, &mut pt).expect("its tag");
    assert_eq!(pt, [0x5a; 300]);
    assert_eq!(self_test_status(), expected);

    // The key's GHASH ran on the kernels exactly where the process is on them.
    #[cfg(all(bouncycastle_asm_trace, feature = "asm", target_arch = "x86_64"))]
    assert_eq!(ghash_kernel_calls() > before, hardware, "{}", engine_name());
}
