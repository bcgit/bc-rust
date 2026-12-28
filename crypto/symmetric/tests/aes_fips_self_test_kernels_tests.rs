//! With the `fips` feature on x86-64, in a build that counts the `asm` module's kernel calls
//! (`--cfg bouncycastle_asm_trace`): the AES self-test runs once on each tier from AES-NI up to
//! the tier the process is on, and on each it reaches every kernel a key on that tier can
//! reach, with every step of the kernels that take their input in steps, and no kernel of
//! another tier; and an ordinary key made afterwards runs on the process's tier alone, the one
//! the engine cap leaves. Empty in any other build. Run it as CI does:
//!
//! ```text
//! RUSTFLAGS='--cfg bouncycastle_asm_trace' dev_scripts/test_nonempty.sh \
//!     cargo test -p bouncycastle-symmetric --features fips --test aes_fips_self_test_kernels_tests
//! ```
//!
//! and again under `BC_AES_ENGINE=x86-aesni`, `x86-vaes` and `x86-avx512` for a process on each
//! tier the CPU has. One test in its own binary: the counts are the process's, and a step
//! inside a kernel is counted for the tier of the last call, so the calls are one thread's.
//!
//! There is no such count on AArch64: its kernels are not traced, and what the self-test
//! reaches there is argued from the code alone (`aes::self_test`'s module docs). This binary
//! holds no test there, so the commands above are for x86-64 only: `test_nonempty.sh` fails
//! on it anywhere else.

#![cfg(all(bouncycastle_asm_trace, feature = "asm", target_arch = "x86_64"))]

use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, AEADInPlaceEncryptionKey, BlockDecryptionKey,
    FromKeyMaterial, NonceMACGenerationKey, SymmetricDecryptionKey,
};
use bouncycastle_core::traits::StreamCipherDecryptor;
use bouncycastle_symmetric::aes::{AES128Key, engine_name, self_test, self_test_status};
use bouncycastle_symmetric::asm_trace::{Kernel, Step, calls, lengths, steps};
use bouncycastle_symmetric::modes::{Blocks, CBC, CTR, GCM, GMAC};
use bouncycastle_symmetric::sm4::SM4Key;

/// The kernels a key on the `tier`th tier reaches, as `Aes` dispatches (0 is AES-NI, 1 VAES,
/// 2 AVX-512). Key expansion, the one-, two- and four-block AES kernels, the GHASH multiply,
/// GCM's four- and eight-block loops and its tail are the AES-NI ones on every tier.
fn kernels_of(tier: usize) -> Vec<Kernel> {
    use Kernel::*;
    let mut kernels = vec![
        Expand, EquivalentInverse, AesEncrypt1, AesEncrypt2, AesEncrypt4, AesDecrypt1, AesDecrypt2,
        AesDecrypt4, GhashMul, GcmEncrypt4, GcmDecrypt4, GcmEncrypt8, GcmDecrypt8, GcmEncryptTail,
        GcmDecryptTail,
    ];
    // Eight and sixteen blocks of AES: XMM registers on the first tier, YMM above it.
    kernels.extend(match tier {
        0 => [AesEncrypt8, AesDecrypt8].as_slice(),
        _ => [WideEncrypt8, WideEncrypt16, WideDecrypt8, WideDecrypt16].as_slice(),
    });
    kernels.extend([ctr_xor_of(tier), ghash_blocks_of(tier)]);
    kernels.extend(gcm16_of(tier));
    kernels
}

/// The counter-mode kernel of the `tier`th tier.
fn ctr_xor_of(tier: usize) -> Kernel {
    [Kernel::CtrXor, Kernel::WideCtrXor, Kernel::Avx512CtrXor][tier]
}

/// The hash-only GHASH kernel of the `tier`th tier, whose keys hold `H` to `H^16`.
fn ghash_blocks_of(tier: usize) -> Kernel {
    if tier == 2 { Kernel::Avx512GhashBlocks } else { Kernel::GhashBlocks }
}

/// GCM's sixteen-block kernels of the `tier`th tier.
fn gcm16_of(tier: usize) -> [Kernel; 2] {
    if tier == 2 {
        [Kernel::Avx512Encrypt16, Kernel::Avx512Decrypt16]
    } else {
        [Kernel::GcmEncrypt16, Kernel::GcmDecrypt16]
    }
}

/// The steps inside the kernels that the self-test runs at the `tier`th tier, each kernel's
/// every one. A counter-mode kernel above the first tier leaves fewer than eight blocks to the
/// AES-NI passes, and the AVX-512 tier's GCM takes groups of eight and four on the AES-NI loop.
fn steps_of(tier: usize) -> Vec<Step> {
    use Step::*;
    let mut steps = vec![GcmEncryptFirst, GcmEncryptNext, GhashFour, GhashRest];
    steps.extend([CtrFour, CtrPair, CtrOne]);
    steps.extend(match tier {
        0 => [CtrEight].as_slice(),
        1 => [WideCtrSixteen, WideCtrEight].as_slice(),
        _ => [
            Avx512CtrSixteen, Avx512CtrEight, Avx512EncryptFirst, Avx512EncryptNext,
            Avx512GhashSixteen,
        ]
        .as_slice(),
    });
    steps
}

/// The set of lengths, as [`lengths`] gives one.
fn set(of: &[u32]) -> u64 {
    of.iter().fold(0, |set, len| set | 1 << len)
}

/// Every count of every tier.
fn snapshot() -> Vec<u32> {
    (0..3).flat_map(|tier| Kernel::ALL.map(|kernel| calls(tier, kernel))).collect()
}

/// A key of the default engine for the mode `M`, as an application makes one.
fn key<K: FromKeyMaterial<16>>(key_type: KeyType) -> K {
    let bytes: [u8; 16] = core::array::from_fn(|i| 0x30 + i as u8);
    let material = KeyMaterial::<16>::from_bytes_as_type(&bytes, key_type).expect("16 bytes");
    K::from_key_material(&material).expect("AES is available")
}

/// GCM with a long AAD, CTR, CBC decryption and GMAC on ordinary keys, each long enough for
/// the widest step of the kernels it reaches.
fn run_services() {
    let cipher = KeyType::SymmetricCipherKey;
    let gcm: AES128Key<GCM> = key(cipher);
    let (aad, pt) = ([0x61u8; 300], [0x62u8; 600]);
    let mut ct = [0u8; 600];
    let (_, tag) = gcm.encrypt_detached_nonce_out(&[9; 12], &aad, &pt, &mut ct).expect("GCM");
    let mut back = [0u8; 600];
    gcm.decrypt_detached_out(&[9; 12], &aad, &ct, &tag, &mut back).expect("GCM decryption");
    assert_eq!(back, pt);

    let ctr: AES128Key<CTR> = key(cipher);
    let mut data = [0x63u8; 500];
    ctr.create_decryptor(&[7; 12]).do_decrypt_inplace(&mut data).expect("CTR");

    let cbc: AES128Key<CBC<Blocks>> = key(cipher);
    let mut blocks = [0x64u8; 160];
    cbc.decrypt_inplace(&[5; 16], &mut blocks).expect("CBC decryption");

    let gmac: AES128Key<GMAC> = key(KeyType::MACKey);
    let _ = gmac.mac_nonce(&[3; 12], &[0x65u8; 400]);
}

#[test]
fn the_self_test_runs_each_tiers_kernels_and_a_key_runs_on_the_capped_tier() {
    let tiers = match engine_name() {
        "portable" => 0,
        "x86-aesni" => 1,
        "x86-vaes" => 2,
        "x86-avx512" => 3,
        other => panic!("an engine this test does not know: {other}"),
    };
    // Naming the engine made no key.
    assert!(snapshot().iter().all(|count| *count == 0), "calls before the self-test");

    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);

    for tier in 0..3 {
        let expected = if tier < tiers { kernels_of(tier) } else { Vec::new() };
        for kernel in Kernel::ALL {
            assert_eq!(
                calls(tier, kernel) > 0,
                expected.contains(&kernel),
                "{kernel:?} at tier {tier} of {tiers}: {} calls",
                calls(tier, kernel)
            );
        }
        if tier >= tiers {
            continue;
        }
        // Each step inside the kernels that have more than one, where it runs, and no step
        // of another tier's kernels.
        let expected = steps_of(tier);
        for step in Step::ALL {
            assert_eq!(
                steps(tier, step) > 0,
                expected.contains(&step),
                "{step:?} at tier {tier}: {} times",
                steps(tier, step)
            );
        }
        // The lengths the kernels that take a slice were called with, all of them. Counter
        // mode: the thirty-one blocks in one call, and the block or none a GCM stream's part
        // block or a short call leaves.
        assert_eq!(lengths(tier, ctr_xor_of(tier)), set(&[0, 1, 31]), "tier {tier}");
        // The hash-only GHASH: thirty-one blocks of AAD in one call; five and three, the
        // in-place one-shot's last blocks with the length block; one and two, a block or the
        // length block or both; and none, an empty AAD.
        let ghash = ghash_blocks_of(tier);
        assert_eq!(lengths(tier, ghash), set(&[0, 1, 2, 3, 5, 31]), "tier {tier}");
        assert_eq!(calls(tier, Kernel::Avx512GhashBlocksLow), 0, "tier {tier}");
        // The sixteen-block GCM kernels, in groups: one (256 bytes) and two (513 bytes, which
        // only the in-place one-shot gives decryption whole).
        for kernel in gcm16_of(tier) {
            assert_eq!(lengths(tier, kernel), set(&[1, 2]), "{kernel:?} at tier {tier}");
        }
        // After the sixteens there is at most one group of eight and one of four.
        for kernel in
            [Kernel::GcmEncrypt4, Kernel::GcmDecrypt4, Kernel::GcmEncrypt8, Kernel::GcmDecrypt8]
        {
            assert_eq!(lengths(tier, kernel), set(&[1]), "{kernel:?} at tier {tier}");
        }
        // The tail kernel on one, two and three blocks, each a function of its own.
        for kernel in [Kernel::GcmEncryptTail, Kernel::GcmDecryptTail] {
            assert_eq!(lengths(tier, kernel), set(&[1, 2, 3]), "{kernel:?} at tier {tier}");
        }
    }

    // GCM and CTR over another cipher take no AES kernel and none of the kernels that are
    // handed AES round keys, at any tier: only GHASH's multiplies move.
    let before = snapshot();
    let sm4: SM4Key<GCM> = key(KeyType::SymmetricCipherKey);
    let mut buf = [0x66u8; 600];
    sm4.encrypt_detached_inplace_nonce(&[4; 12], &[0x67; 40], &mut buf).expect("SM4-GCM");
    let mut out = [0u8; 600];
    sm4.encrypt_detached_nonce_out(&[4; 12], &[0x67; 40], &[0x66; 600], &mut out).expect("SM4-GCM");
    let sm4: SM4Key<CTR> = key(KeyType::SymmetricCipherKey);
    sm4.create_decryptor(&[7; 12]).do_decrypt_inplace(&mut buf).expect("SM4-CTR");
    let after = snapshot();
    let hash_only = [
        Kernel::GhashMul,
        Kernel::GhashBlocks,
        Kernel::Avx512GhashBlocks,
        Kernel::Avx512GhashBlocksLow,
    ];
    for tier in 0..3 {
        for (i, kernel) in Kernel::ALL.into_iter().enumerate() {
            let moved = after[tier * Kernel::ALL.len() + i] - before[tier * Kernel::ALL.len() + i];
            if !hash_only.contains(&kernel) {
                assert_eq!(moved, 0, "{kernel:?} at tier {tier}, over SM4");
            }
        }
    }

    // An ordinary key is on the process's tier, the widest the engine cap leaves, and on no
    // other: its services move that tier's counts alone, and none under the portable cap.
    let before = snapshot();
    run_services();
    let after = snapshot();
    for tier in 0..3 {
        for (i, kernel) in Kernel::ALL.into_iter().enumerate() {
            let moved = after[tier * Kernel::ALL.len() + i] - before[tier * Kernel::ALL.len() + i];
            if tier + 1 != tiers {
                assert_eq!(moved, 0, "{kernel:?} at tier {tier} of {tiers}, after the self-test");
            }
        }
        if tier + 1 == tiers {
            let moved = |kernel: Kernel| {
                let i = Kernel::ALL.iter().position(|k| *k == kernel).expect("a kernel");
                after[tier * Kernel::ALL.len() + i] > before[tier * Kernel::ALL.len() + i]
            };
            let mut used = vec![
                Kernel::Expand,
                Kernel::EquivalentInverse,
                Kernel::AesEncrypt1,
                Kernel::AesDecrypt4,
                Kernel::AesDecrypt2,
                ctr_xor_of(tier),
                ghash_blocks_of(tier),
            ];
            used.extend(gcm16_of(tier));
            for kernel in used {
                assert!(moved(kernel), "{kernel:?} at tier {tier}, on an ordinary key");
            }
        }
    }
}
