//! Tests for [`BLAKE3`] (`hash` mode), [`BLAKE3DeriveKey`] (`derive_key` mode) and
//! [`BLAKE3Squeezer`].
//!
//! Vector sources: the official BLAKE3 test vectors (see `blake3_vectors/mod.rs`). bc-test-data has
//! no BLAKE3 data, and Wycheproof has no BLAKE vectors (C2SP/wycheproof testvectors_v1 has no
//! blake* file), so the "against bc-test-data and wycheproof" requirement is met vacuously.

#[path = "blake3_vectors/mod.rs"]
mod vectors;

#[cfg(test)]
mod blake3_tests {
    use super::vectors::{CASES, CONTEXT, OUTPUT_LEN, input};
    use bouncycastle_core::direction::Encrypting;
    use bouncycastle_core::errors::{HashError, KDFError, SuspendableError};
    use bouncycastle_core::hazmat::finish_token;
    use bouncycastle_core::hex;
    use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::{
        Algorithm, AlgorithmInfo, Hash, HashAlgParams, HashOneShot, Suspendable, XOF, XOFOneShot,
        XOFSqueezer,
    };
    use bouncycastle_core_test_framework::hash::TestFrameworkHash;
    use bouncycastle_core_test_framework::suspendable_state::TestFrameworkSuspendableState;
    use bouncycastle_core_test_framework::xof::TestFrameworkXOF;
    use bouncycastle_digest::blake3::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /* ----------------------------------- official vectors ----------------------------------- */

    /// Every `hash` case: the 32-byte default output, the full 131 bytes through every XOF entry
    /// point, and split reads across the 64-byte output block boundary.
    #[test]
    fn official_vectors_hash() {
        for case in CASES {
            let msg = input(case.input_len);
            let expected = h(case.hash);
            assert_eq!(expected.len(), OUTPUT_LEN);
            let len = case.input_len;

            assert_eq!(BLAKE3::hash(&msg), expected[..32], "hash / len {len}");
            assert_eq!(BLAKE3::xof(&msg, OUTPUT_LEN), expected, "xof / len {len}");

            let mut b = BLAKE3::new();
            b.do_update(&msg);
            let mut in_place = b.clone();
            let got = in_place.finish_squeezer(&finish_token()).do_output(OUTPUT_LEN);
            assert_eq!(got, expected, "finish_squeezer / len {len}");
            assert_eq!(b.into_squeezer().do_output(OUTPUT_LEN), expected, "squeeze / len {len}");

            // Split reads: inside block 0, exactly at the block boundary, and across it.
            for split in [1usize, 31, 63, 64, 65, 128, 130] {
                let mut b = BLAKE3::new();
                b.do_update(&msg);
                let mut s = b.into_squeezer();
                let first = s.do_output(split);
                let second = s.do_output(OUTPUT_LEN - split);
                assert_eq!([first, second].concat(), expected, "split {split} / len {len}");
            }
        }
    }

    /// Every `derive_key` case, via [`BLAKE3DeriveKey`], at 32 and 131 bytes.
    #[test]
    fn official_vectors_derive_key() {
        for case in CASES {
            let msg = input(case.input_len);
            let expected = h(case.derive_key);
            let len = case.input_len;

            assert_eq!(BLAKE3DeriveKey::new(CONTEXT).hash(&msg), expected[..32], "len {len}");
            assert_eq!(BLAKE3DeriveKey::new(CONTEXT).xof(&msg, OUTPUT_LEN), expected, "len {len}");
            let mut out = [0xFFu8; OUTPUT_LEN];
            assert_eq!(BLAKE3DeriveKey::new(CONTEXT).xof_out(&msg, &mut out), OUTPUT_LEN);
            assert_eq!(out[..], expected[..], "xof_out / len {len}");
            let mut kdf = BLAKE3DeriveKey::new(CONTEXT);
            kdf.do_update(&msg);
            let got = kdf.finish_squeezer(&finish_token()).do_output(OUTPUT_LEN);
            assert_eq!(got, expected, "finish_squeezer / len {len}");
        }
    }

    /// [`BLAKE3DeriveKey::derive_key_out`] gives the official `derive_key` output for key material
    /// held in a `KeyMaterial`, at 32 and 131 bytes.
    #[test]
    fn official_vectors_derive_key_over_key_material() {
        let mut checked = 0;
        for case in CASES.iter().filter(|c| (2..=1024).contains(&c.input_len)) {
            let ikm = KeyMaterial::<1024>::from_bytes_as_type(
                &input(case.input_len),
                KeyType::CryptographicRandom,
            )
            .unwrap();
            let expected = h(case.derive_key);
            for len in [32, OUTPUT_LEN] {
                let mut okm = KeyMaterial::<OUTPUT_LEN>::new();
                assert_eq!(
                    BLAKE3DeriveKey::new(CONTEXT).derive_key_out(&ikm, len, &mut okm),
                    Ok(len)
                );
                assert_eq!(okm.ref_to_bytes(), &expected[..len], "input {}", case.input_len);
            }
            checked += 1;
        }
        assert!(checked >= 5, "the vector set has cases in range");
    }

    /// The output is `CryptographicRandom` from 16 bytes of full-entropy input, capped at
    /// BLAKE3's 128 bits and at the output's length, and `Unknown` from anything less.
    #[test]
    fn derive_key_out_types_its_output() {
        let derive = |ikm: &KeyMaterial<64>, len: usize| {
            let mut okm = KeyMaterial::<64>::new();
            BLAKE3DeriveKey::new(CONTEXT).derive_key_out(ikm, len, &mut okm).unwrap();
            (okm.key_len(), okm.key_type(), okm.security_strength())
        };
        let random = |len: usize| {
            KeyMaterial::<64>::from_bytes_as_type(&input(65)[1..=len], KeyType::CryptographicRandom)
                .unwrap()
        };
        let strong = (KeyType::CryptographicRandom, SecurityStrength::_128bit);
        assert_eq!(derive(&random(32), 32), (32, strong.0, strong.1));
        assert_eq!(derive(&random(64), 64), (64, strong.0, strong.1), "128 bits is BLAKE3's most");
        assert_eq!(derive(&random(16), 16), (16, strong.0, strong.1), "16 bytes is enough");
        assert_eq!(
            derive(&random(32), 14),
            (14, KeyType::CryptographicRandom, SecurityStrength::_112bit),
            "a 14-byte key carries 112 bits"
        );
        let unknown = (KeyType::Unknown, SecurityStrength::None);
        assert_eq!(derive(&random(15), 32), (32, unknown.0, unknown.1), "15 bytes is not");
        let password =
            KeyMaterial::<64>::from_bytes_as_type(&input(64)[1..33], KeyType::Unknown).unwrap();
        assert_eq!(derive(&password, 32), (32, unknown.0, unknown.1));
    }

    #[test]
    fn derive_key_out_refuses_a_bad_length_and_zeroizes() {
        let ikm =
            KeyMaterial::<32>::from_bytes_as_type(&input(33)[1..], KeyType::CryptographicRandom)
                .unwrap();
        for len in [0usize, 33] {
            let mut okm = KeyMaterial::<32>::from_bytes(&[0xEE; 32]).unwrap();
            assert!(matches!(
                BLAKE3DeriveKey::new(CONTEXT).derive_key_out(&ikm, len, &mut okm),
                Err(KDFError::InvalidLength(_))
            ));
            assert_eq!(okm.key_type(), KeyType::Zeroized, "len {len}");
            assert_eq!(okm.key_len(), 0, "len {len}");
        }
        // The whole capacity is usable.
        let mut okm = KeyMaterial::<32>::new();
        assert_eq!(BLAKE3DeriveKey::new(CONTEXT).derive_key_out(&ikm, 32, &mut okm), Ok(32));
    }

    /// The derive_key context goes through the full tree, so a context longer than one chunk must
    /// differ from one that is merely a prefix of it, and the two modes must differ from `hash`.
    #[test]
    fn derive_key_context_is_bound() {
        let long_context = input(2049);
        let a = BLAKE3DeriveKey::new(&long_context).hash(b"km");
        let b = BLAKE3DeriveKey::new(&long_context[..2048]).hash(b"km");
        assert_ne!(a, b);
        assert_ne!(BLAKE3DeriveKey::new(b"").hash(b"km"), BLAKE3::hash(b"km"));
    }

    /* --------------------------------- core-test-framework ---------------------------------- */

    #[test]
    fn core_test_framework_hash() {
        let tf = TestFrameworkHash { enable_partial_byte_tests: false };
        for case in CASES.iter().filter(|c| c.input_len <= 8193) {
            let msg = input(case.input_len);
            tf.test_hash::<BLAKE3>(&msg, &h(case.hash)[..32]);
        }
        for len in [0usize, 1, 64, 1024, 1025, 4097] {
            tf.test_hash_output_buffers(BLAKE3::new, &input(len));
            tf.test_hash_output_buffers(|| BLAKE3DeriveKey::new(CONTEXT), &input(len));
        }
    }

    #[test]
    fn core_test_framework_xof() {
        let tf = TestFrameworkXOF {
            enable_partial_byte_tests: false,
            do_final_binds_output_length: false,
        };
        for case in CASES.iter().filter(|c| c.input_len <= 8193) {
            let msg = input(case.input_len);
            tf.test_xof(BLAKE3::new, &msg, &h(case.hash));
            tf.test_one_shot::<BLAKE3>(&msg, &h(case.hash));
            tf.test_xof(|| BLAKE3DeriveKey::new(CONTEXT), &msg, &h(case.derive_key));
        }
    }

    /* ------------------------------------- behaviour ---------------------------------------- */

    /// Streaming in odd piece sizes equals the one-shot, at every vector length around the chunk
    /// and tree boundaries.
    #[test]
    fn streaming_piece_sizes() {
        for case in CASES.iter().filter(|c| c.input_len >= 1023 && c.input_len <= 8193) {
            let msg = input(case.input_len);
            let expected = h(case.hash);
            for piece in [1usize, 63, 64, 65, 1023, 1024, 1025] {
                let mut b = BLAKE3::new();
                for chunk in msg.chunks(piece) {
                    b.do_update(chunk);
                }
                assert_eq!(
                    b.into_squeezer().do_output(OUTPUT_LEN),
                    expected,
                    "len {} piece {piece}",
                    case.input_len
                );
            }
        }
    }

    /// Empty updates are no-ops, wherever they fall.
    #[test]
    fn empty_updates() {
        let msg = input(1025);
        let mut b = BLAKE3::new();
        b.do_update(&[]);
        b.do_update(&msg[..1024]);
        b.do_update(&[]);
        b.do_update(&msg[1024..]);
        b.do_update(&[]);
        assert_eq!(b.do_final(), BLAKE3::hash(&msg));
    }

    /// A clone continues independently, including from a state with a non-empty CV stack.
    #[test]
    fn clone_forks() {
        let msg = input(3073);
        let mut a = BLAKE3::new();
        a.do_update(&msg[..2500]);
        let mut b = a.clone();
        a.do_update(&msg[2500..]);
        b.do_update(&msg[2500..]);
        let expected = BLAKE3::hash(&msg);
        assert_eq!(a.clone().do_final(), expected);
        assert_eq!(b.do_final(), expected);
        a.do_update(b"x");
        assert_ne!(a.do_final(), expected);

        // A squeezer clone continues the same stream.
        let mut s = BLAKE3::new().into_squeezer();
        let _ = s.do_output(70);
        let mut t = s.clone();
        assert_eq!(s.do_output(100), t.do_output(100));
    }

    /// The partial-bit policy: 0 is the whole-byte call, 1..=7 is InvalidInput (byte-oriented),
    /// and 8+ is InvalidLength. An `_out` call zeroizes the buffer first, even when it is
    /// rejected.
    #[test]
    fn partial_bits_policy() {
        check_partial_bits(BLAKE3::new);
        check_partial_bits(|| BLAKE3DeriveKey::new(CONTEXT));
    }

    /// The partial-bit rules for one BLAKE3 mode, over "abc".
    fn check_partial_bits<X: XOF>(new: impl Fn() -> X) {
        let expected = {
            let mut x = new();
            x.do_update(b"abc");
            x.do_final()
        };
        let mk = || {
            let mut b = new();
            b.do_update(b"abc");
            b
        };

        for partial_byte in [0x00u8, 0xFF] {
            assert_eq!(mk().do_final_partial_bits(partial_byte, 0).unwrap(), expected);
            let mut out = [0xAAu8; 40];
            assert_eq!(mk().do_final_partial_bits_out(partial_byte, 0, &mut out).unwrap(), 32);
            assert_eq!(out[..32], expected);
            assert_eq!(out[32..], [0u8; 8]);
            let mut s = mk().into_squeezer_partial_bits(partial_byte, 0).unwrap();
            assert_eq!(s.do_output(32), expected);
        }

        for num_bits in 1..=7usize {
            assert!(matches!(
                mk().do_final_partial_bits(0x80, num_bits),
                Err(HashError::InvalidInput(_))
            ));
            let mut out = [0xA5u8; 32];
            assert!(matches!(
                mk().do_final_partial_bits_out(0x80, num_bits, &mut out),
                Err(HashError::InvalidInput(_))
            ));
            assert_eq!(out, [0u8; 32], "a rejected call must leave the buffer zeroized");
            assert!(matches!(
                mk().into_squeezer_partial_bits(0x80, num_bits),
                Err(HashError::InvalidInput(_))
            ));
        }

        // The frameworks' partial-bit tests are disabled for BLAKE3, so their > 7 values are pinned
        // here for every entry point.
        for num_bits in [8usize, 9, 15, 16, 64, usize::MAX] {
            assert!(matches!(
                mk().do_final_partial_bits(0, num_bits),
                Err(HashError::InvalidLength(_))
            ));
            let mut out = [0xA5u8; 32];
            assert!(matches!(
                mk().do_final_partial_bits_out(0, num_bits, &mut out),
                Err(HashError::InvalidLength(_))
            ));
            assert_eq!(out, [0u8; 32], "a rejected call must leave the buffer zeroized");
            assert!(matches!(
                mk().into_squeezer_partial_bits(0, num_bits),
                Err(HashError::InvalidLength(_))
            ));
        }
    }

    /// `Hash::do_final_out` writes at most 32 bytes and zeroizes the rest; a zero-length buffer
    /// gets nothing.
    #[test]
    fn hash_do_final_out_lengths() {
        let expected = BLAKE3::hash(b"abc");
        let mut out = [0xAAu8; 100];
        assert_eq!(BLAKE3::hash_out(b"abc", &mut out), 32);
        assert_eq!(out[..32], expected);
        assert!(out[32..].iter().all(|&b| b == 0));
        assert_eq!(BLAKE3::hash_out(b"abc", &mut []), 0);
        let mut out = [0u8; 5];
        assert_eq!(BLAKE3::hash_out(b"abc", &mut out), 5);
        assert_eq!(out, expected[..5]);
    }

    /// The same contract for the inherent `BLAKE3DeriveKey::hash_out`.
    #[test]
    fn derive_key_hash_out_lengths() {
        let expected = BLAKE3DeriveKey::new(CONTEXT).hash(b"abc");
        let mut out = [0xAAu8; 100];
        assert_eq!(BLAKE3DeriveKey::new(CONTEXT).hash_out(b"abc", &mut out), 32);
        assert_eq!(out[..32], expected);
        assert!(out[32..].iter().all(|&b| b == 0));
        assert_eq!(BLAKE3DeriveKey::new(CONTEXT).hash_out(b"abc", &mut []), 0);
        let mut out = [0u8; 5];
        assert_eq!(BLAKE3DeriveKey::new(CONTEXT).hash_out(b"abc", &mut out), 5);
        assert_eq!(out, expected[..5]);
    }

    #[test]
    fn constants_and_params() {
        assert_eq!(BLAKE3_NAME, "BLAKE3");
        assert_eq!(BLAKE3::ALG_NAME, BLAKE3_NAME);
        assert_eq!(BLAKE3::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);
        assert_eq!(BLAKE3::new().max_security_strength(), SecurityStrength::_128bit);
        assert_eq!(BLAKE3::OUTPUT_LEN, 32);
        assert_eq!(BLAKE3::BLOCK_LEN, 64);
        assert_eq!(BLAKE3::new().output_len(), 32);
        assert_eq!(BLAKE3::new().block_bitlen(), 512);
        assert_eq!(BLAKE3::hash(b"abc"), BLAKE3::hash(b"abc"));
        assert_eq!(SUSPENDED_BLAKE3_STATE_LEN, 1874);
        assert_eq!(SUSPENDED_BLAKE3_SQUEEZER_STATE_LEN, 116);
    }

    /// Prints, and pins, the `size_of` figures quoted in the module docs' Memory Usage table.
    #[test]
    fn print_sizes() {
        assert_eq!(size_of::<BLAKE3>(), 1880);
        assert_eq!(size_of::<BLAKE3KeyedHash<'static, Encrypting>>(), 1856);
        assert_eq!(size_of::<BLAKE3Squeezer>(), 192);
        assert_eq!(size_of::<BLAKE3KeyedSqueezer>(), 192);
        assert_eq!(size_of::<BLAKE3DeriveKey>(), 1880);
        assert_eq!(size_of::<BLAKE3DeriveKeySqueezer>(), 192);
        println!("size_of::<BLAKE3>() = {}", size_of::<BLAKE3>());
        println!(
            "size_of::<BLAKE3KeyedHash<'static, Encrypting>>() = {}",
            size_of::<BLAKE3KeyedHash<'static, Encrypting>>()
        );
        println!("size_of::<BLAKE3Squeezer>() = {}", size_of::<BLAKE3Squeezer>());
        println!("size_of::<BLAKE3KeyedSqueezer>() = {}", size_of::<BLAKE3KeyedSqueezer>());
    }

    /* ------------------------------------ suspend/resume ------------------------------------ */

    /// Suspends after `prefix` bytes of `msg`, resumes, absorbs the rest, and compares to the
    /// vector.
    fn round_trip(make: impl Fn() -> BLAKE3, msg: &[u8], prefix: usize, expected: &[u8]) {
        let mut b = make();
        b.do_update(&msg[..prefix]);
        let mut resumed = BLAKE3::from_suspended(b.suspend()).unwrap();
        resumed.do_update(&msg[prefix..]);
        assert_eq!(resumed.into_squeezer().do_output(OUTPUT_LEN), expected, "prefix {prefix}");
    }

    #[test]
    fn suspend_round_trip() {
        // 8193 bytes: past several chunk and tree boundaries, so the CV stack is non-empty.
        let case = CASES.iter().find(|c| c.input_len == 8193).unwrap();
        let msg = input(case.input_len);
        for prefix in [0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 3000, 4096, 7000, 8193] {
            round_trip(BLAKE3::new, &msg, prefix, &h(case.hash));
        }
    }

    #[test]
    fn core_test_framework_suspendable() {
        let tf = TestFrameworkSuspendableState::new();
        let msg = input(5000);
        for len in [0usize, 100, 1024, 1025, 5000] {
            let mut b = BLAKE3::new();
            b.do_update(&msg[..len]);
            tf.test(&b);
        }

        let mut b = BLAKE3::new();
        b.do_update(&msg);
        let mut s = b.into_squeezer();
        tf.test(&s);
        let _ = s.do_output(70);
        tf.test(&s);
    }

    /// A suspended squeezer resumes mid-stream, including exactly at and past a block boundary.
    #[test]
    fn squeezer_suspend_round_trip() {
        for case in CASES.iter().filter(|c| [0usize, 64, 1025, 4097].contains(&c.input_len)) {
            let msg = input(case.input_len);
            let expected = h(case.hash);
            for split in [0usize, 1, 63, 64, 65, 128, 131] {
                let mut b = BLAKE3::new();
                b.do_update(&msg);
                let mut s = b.into_squeezer();
                let first = s.do_output(split);
                let mut resumed = BLAKE3Squeezer::from_suspended(s.suspend()).unwrap();
                let second = resumed.do_output(OUTPUT_LEN - split);
                assert_eq!([first, second].concat(), expected, "split {split}");
            }
        }
    }

    // Offsets into a BLAKE3 state, after the 3-byte version header (see
    // SUSPENDED_BLAKE3_STATE_LEN).
    const FLAGS: usize = 3;
    const KEY_WORDS: usize = 3 + 4;
    const CHUNK_CV: usize = 3 + 36;
    const CHUNK_COUNTER: usize = 3 + 68;
    const BLOCK: usize = 3 + 76;
    const BLOCK_LEN_AT: usize = 3 + 140;
    const BLOCKS_COMPRESSED: usize = 3 + 141;
    const CV_STACK_LEN: usize = 3 + 142;
    const CV_STACK: usize = 3 + 143;

    fn state_after(len: usize) -> [u8; SUSPENDED_BLAKE3_STATE_LEN] {
        let mut b = BLAKE3::new();
        b.do_update(&input(len));
        b.suspend()
    }

    fn rejected(state: [u8; SUSPENDED_BLAKE3_STATE_LEN]) -> bool {
        matches!(BLAKE3::from_suspended(state), Err(SuspendableError::InvalidData))
    }

    /// Pins the serialized layout: the hash-mode key words are IV, the chunk CV is zero before the
    /// first compression, stale bytes and stale stack entries are not written.
    #[test]
    fn suspend_layout() {
        let iv0 = 0x6a09e667u32.to_le_bytes();
        let s = state_after(0);
        assert_eq!(s[FLAGS..FLAGS + 4], [0u8; 4]);
        assert_eq!(s[KEY_WORDS..KEY_WORDS + 4], iv0);
        assert_eq!(s[CHUNK_CV..CHUNK_CV + 32], [0u8; 32], "chunk CV omitted while it is the key");
        assert!(s[CHUNK_COUNTER..].iter().all(|&b| b == 0));

        // 1100 bytes: one chunk on the stack, 76 bytes into chunk 1: one block compressed.
        let s = state_after(1100);
        assert_eq!(s[CHUNK_COUNTER..CHUNK_COUNTER + 8], 1u64.to_le_bytes());
        assert_eq!(s[BLOCK_LEN_AT], 12);
        assert_eq!(s[BLOCKS_COMPRESSED], 1);
        assert_eq!(s[CV_STACK_LEN], 1);
        assert_ne!(s[CHUNK_CV..CHUNK_CV + 32], [0u8; 32]);
        assert_eq!(s[BLOCK..BLOCK + 12], input(1100)[1088..1100]);
        assert!(s[BLOCK + 12..BLOCK + 64].iter().all(|&b| b == 0), "no stale block bytes");
        assert_ne!(s[CV_STACK..CV_STACK + 32], [0u8; 32]);
        assert!(s[CV_STACK + 32..].iter().all(|&b| b == 0), "no stale stack entries");
    }

    /// Each InvalidData branch of `from_suspended`, with its boundary accepted.
    #[test]
    fn suspend_validation() {
        let good = state_after(3000); // chunk_counter 2 (0b10), one CV on the stack
        assert!(BLAKE3::from_suspended(good).is_ok());

        // flags: only 0 (hash mode). A derive_key (64) or keyed_hash (16) state is refused, so
        // neither can be resumed as a plain hash.
        for flags in [1u32, 16, 32, 64, 64 | 1, 128] {
            let mut s = good;
            s[FLAGS..FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            assert!(rejected(s), "flags {flags}");
        }
        // hash mode with key words other than IV.
        let mut s = good;
        s[KEY_WORDS] ^= 1;
        assert!(rejected(s), "hash mode requires IV key words");

        // block_len <= 64
        let mut s = good;
        s[BLOCK_LEN_AT] = 64;
        assert!(BLAKE3::from_suspended(s).is_ok());
        s[BLOCK_LEN_AT] = 65;
        assert!(rejected(s), "block_len 65");

        // blocks_compressed <= 15
        let mut s = good;
        s[BLOCKS_COMPRESSED] = 15;
        assert!(BLAKE3::from_suspended(s).is_ok());
        s[BLOCKS_COMPRESSED] = 16;
        assert!(rejected(s), "blocks_compressed 16");

        // cv_stack_len must equal chunk_counter.count_ones()
        let mut s = good;
        s[CV_STACK_LEN] = 2;
        assert!(rejected(s), "stack longer than the counter's 1-bits");
        s[CV_STACK_LEN] = 0;
        assert!(rejected(s), "stack shorter than the counter's 1-bits");

        // cv_stack_len <= 54, and chunk_counter < 2^54.
        let mut s = good;
        s[CHUNK_COUNTER..CHUNK_COUNTER + 8].copy_from_slice(&((1u64 << 54) - 1).to_le_bytes());
        s[CV_STACK_LEN] = 54;
        assert!(BLAKE3::from_suspended(s).is_ok(), "the largest valid counter");
        s[CHUNK_COUNTER..CHUNK_COUNTER + 8].copy_from_slice(&((1u64 << 55) - 1).to_le_bytes());
        s[CV_STACK_LEN] = 55;
        assert!(rejected(s), "cv_stack_len 55");
        // 54 one-bits, but not the low 54: the next chunk would push a 55th CV.
        s[CHUNK_COUNTER..CHUNK_COUNTER + 8]
            .copy_from_slice(&(((1u64 << 54) - 1) << 1).to_le_bytes());
        s[CV_STACK_LEN] = 54;
        assert!(rejected(s), "chunk_counter >= 2^54");
        s[CHUNK_COUNTER..CHUNK_COUNTER + 8].copy_from_slice(&(1u64 << 54).to_le_bytes());
        s[CV_STACK_LEN] = 1;
        assert!(rejected(s), "chunk_counter == 2^54");

        // A compressed block is always followed by at least one buffered byte.
        let mut s = good;
        s[BLOCK_LEN_AT] = 1;
        assert!(BLAKE3::from_suspended(s).is_ok());
        s[BLOCK_LEN_AT] = 0;
        assert!(rejected(s), "blocks_compressed > 0 with an empty block");
        // A chunk after the first is never empty: the hasher starts one only when a byte for it
        // arrives (s. 5.1.1). Only the first chunk of an empty input is.
        s[BLOCKS_COMPRESSED] = 0;
        assert!(rejected(s), "an empty chunk after the first");
        assert!(BLAKE3::from_suspended(state_after(0)).is_ok(), "the empty input");
    }

    /// While no block of the chunk is compressed, the chunk CV comes from the key words and the
    /// serialized bytes are ignored.
    #[test]
    fn suspend_ignores_chunk_cv_before_first_compression() {
        let msg = input(1030);
        let mut b = BLAKE3::new();
        b.do_update(&msg[..1025]); // chunk 1 holds 1 byte, nothing compressed
        let mut s = b.suspend();
        assert_eq!(s[BLOCKS_COMPRESSED], 0);
        s[CHUNK_CV..CHUNK_CV + 32].fill(0x5A);
        let mut resumed = BLAKE3::from_suspended(s).unwrap();
        resumed.do_update(&msg[1025..]);
        assert_eq!(resumed.do_final(), BLAKE3::hash(&msg));
    }

    /// The largest valid stack resumes and keeps absorbing: completing the current chunk merges
    /// all 54 entries without over- or underflowing.
    #[test]
    fn suspend_full_stack_resumes() {
        let mut s = state_after(0);
        s[CHUNK_COUNTER..CHUNK_COUNTER + 8].copy_from_slice(&((1u64 << 54) - 1).to_le_bytes());
        s[CV_STACK_LEN] = 54;
        s[BLOCK_LEN_AT] = 1; // a chunk after the first holds at least one byte
        let mut b = BLAKE3::from_suspended(s).unwrap();
        b.do_update(&input(2048));
        assert_eq!(b.do_final().len(), 32);
    }

    /// The 64-bit counter enters the compression as two words, t0 and t1 (spec s. 2.2). No real
    /// input reaches 2^32 chunks or output blocks, so the high word is exercised by resuming a
    /// squeezer at output block 2^32: with t1 dropped, that block would repeat block 0, and with
    /// t0 dropped, block 2^32 + 1 would repeat block 1.
    #[test]
    fn squeezer_counter_high_word() {
        let mut b = BLAKE3::new();
        b.do_update(b"abc");
        let s = b.into_squeezer();
        let blocks_0_1 = s.clone().do_output(128);
        let mut state = s.suspend();
        // output_block_counter = 2^32, buffer position 64 (the next read computes a new block).
        state[3 + 104..3 + 112].copy_from_slice(&(1u64 << 32).to_le_bytes());
        state[3 + 112] = 64;
        let mut far = BLAKE3Squeezer::from_suspended(state).unwrap();
        let far_blocks = far.do_output(128);
        assert_ne!(far_blocks[..64], blocks_0_1[..64], "block 2^32 must differ from block 0");
        assert_ne!(far_blocks[64..], blocks_0_1[64..], "block 2^32 + 1 must differ from block 1");
        assert_ne!(far_blocks[..64], far_blocks[64..]);
    }

    #[test]
    fn squeezer_suspend_validation() {
        let mut b = BLAKE3::new();
        b.do_update(b"abc");
        let mut s = b.into_squeezer();
        let _ = s.do_output(10);
        let state = s.suspend();
        assert_eq!(state[3 + 112], 10, "buffer position");

        let mut bad = state;
        bad[3 + 112] = 64;
        assert!(BLAKE3Squeezer::from_suspended(bad).is_ok());
        bad[3 + 112] = 65;
        assert!(matches!(BLAKE3Squeezer::from_suspended(bad), Err(SuspendableError::InvalidData)));

        // Root block_len <= 64 ("abc": 3).
        assert_eq!(state[3 + 96..3 + 100], 3u32.to_le_bytes());
        let mut bad = state;
        bad[3 + 96..3 + 100].copy_from_slice(&64u32.to_le_bytes());
        assert!(BLAKE3Squeezer::from_suspended(bad).is_ok());
        bad[3 + 96..3 + 100].copy_from_slice(&65u32.to_le_bytes());
        assert!(matches!(BLAKE3Squeezer::from_suspended(bad), Err(SuspendableError::InvalidData)));

        // output_block_counter == 0 is only valid at position 64 (nothing computed yet).
        assert_eq!(state[3 + 104..3 + 112], 1u64.to_le_bytes());
        let mut bad = state;
        bad[3 + 104..3 + 112].copy_from_slice(&0u64.to_le_bytes());
        assert!(matches!(BLAKE3Squeezer::from_suspended(bad), Err(SuspendableError::InvalidData)));
        bad[3 + 112] = 63;
        assert!(matches!(BLAKE3Squeezer::from_suspended(bad), Err(SuspendableError::InvalidData)));
        bad[3 + 112] = 64;
        assert!(BLAKE3Squeezer::from_suspended(bad).is_ok(), "a fresh squeezer");
        let fresh = BLAKE3::new().into_squeezer().suspend();
        assert_eq!(fresh[3 + 104..3 + 112], 0u64.to_le_bytes());
        assert_eq!(fresh[3 + 112], 64);
        assert!(BLAKE3Squeezer::from_suspended(fresh).is_ok());

        // Root flags: a parent node's (with b = 64) or a chunk's last block's (CHUNK_END, with
        // or without CHUNK_START), and no mode flag; never ROOT, KEYED_HASH or
        // DERIVE_KEY_MATERIAL. "abc" is a one-block chunk root: CHUNK_START | CHUNK_END, b = 3.
        assert_eq!(state[3 + 100..3 + 104], 3u32.to_le_bytes());
        let with_flags = |flags: u32| {
            let mut st = state;
            st[3 + 100..3 + 104].copy_from_slice(&flags.to_le_bytes());
            BLAKE3Squeezer::from_suspended(st)
        };
        for ok in [2u32, 3] {
            assert!(with_flags(ok).is_ok(), "flags {ok}");
        }
        for bad in [0u32, 1, 4, 4 | 1, 4 | 2, 4 | 3, 8, 16, 16 | 3, 32, 64, 64 | 3, 64 | 4, 128] {
            assert!(matches!(with_flags(bad), Err(SuspendableError::InvalidData)), "flags {bad}");
        }
        assert!(matches!(with_flags(1 << 31), Err(SuspendableError::InvalidData)));
        // PARENT alone is a root only with a 64-byte block.
        let mut st = state;
        st[3 + 100..3 + 104].copy_from_slice(&4u32.to_le_bytes());
        st[3 + 96..3 + 100].copy_from_slice(&64u32.to_le_bytes());
        assert!(BLAKE3Squeezer::from_suspended(st).is_ok());
        st[3 + 96..3 + 100].copy_from_slice(&63u32.to_le_bytes());
        assert!(matches!(BLAKE3Squeezer::from_suspended(st), Err(SuspendableError::InvalidData)));

        // output_block_counter <= 2^58: s. 2.6 caps output below 2^64 bytes, and a counter near
        // u64::MAX would wrap and repeat blocks already handed out.
        let with_counter = |counter: u64| {
            let mut st = state;
            st[3 + 104..3 + 112].copy_from_slice(&counter.to_le_bytes());
            BLAKE3Squeezer::from_suspended(st)
        };
        assert!(with_counter(1 << 58).is_ok());
        for bad in [(1u64 << 58) + 1, u64::MAX - 1, u64::MAX] {
            assert!(
                matches!(with_counter(bad), Err(SuspendableError::InvalidData)),
                "counter {bad}"
            );
        }
    }

    /* ------------------------- a finished value takes nothing ------------------------------ */

    /// `f` must panic with the finished-value refusal and nothing else.
    fn refused<R>(what: &str, f: impl FnOnce() -> R) {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let payload = catch_unwind(AssertUnwindSafe(f))
            .map(|_| ())
            .expect_err(&format!("{what}: a finished value was used again without a panic"));
        let msg = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(msg.contains("the hasher has been finished"), "{what}: panicked with {msg:?}");
    }

    /// After `finish` (`finish_squeezer` or a final that takes `&mut self`), every way of giving
    /// input, finishing again or suspending is refused, and no output is written.
    fn finished_takes_nothing<X: XOF + Clone>(
        name: &str,
        make: impl Fn() -> X,
        finish: impl Fn(&mut X),
        suspend: Option<fn(X)>,
    ) {
        let token = finish_token();
        let mut finished = make();
        finished.do_update(b"a secret");
        finish(&mut finished);

        for n in [0usize, 1, 64, 1025] {
            let mut x = finished.clone();
            refused(&format!("{name}: do_update of {n}"), || x.do_update(&vec![7u8; n]));
        }
        let mut out = [0xAAu8; 32];
        refused(&format!("{name}: do_final"), || finished.clone().do_final());
        refused(&format!("{name}: do_final_out"), || finished.clone().do_final_out(&mut out));
        let mut x = finished.clone();
        refused(&format!("{name}: finish_into"), || x.finish_into(&token, &mut out));
        assert_eq!(out, [0xAAu8; 32], "{name}: output after a refused final");
        refused(&format!("{name}: into_squeezer"), || drop(finished.clone().into_squeezer()));
        let mut x = finished.clone();
        refused(&format!("{name}: finish_xof_into after input"), || {
            x.do_update(b"more");
            x.finish_xof_into(&token, &mut out)
        });
        let mut x = finished.clone();
        refused(&format!("{name}: finish again"), || finish(&mut x));
        if let Some(suspend) = suspend {
            refused(&format!("{name}: suspend"), || suspend(finished.clone()));
        }
    }

    #[test]
    fn a_finished_blake3_takes_nothing() {
        let suspend: fn(BLAKE3) = |x| {
            let _ = x.suspend();
        };
        finished_takes_nothing(
            "BLAKE3 after finish_squeezer",
            BLAKE3::new,
            |x| drop(x.finish_squeezer(&finish_token())),
            Some(suspend),
        );
        finished_takes_nothing(
            "BLAKE3 after finish_into",
            BLAKE3::new,
            |x| {
                let _ = x.finish_into(&finish_token(), &mut [0u8; 32]);
            },
            Some(suspend),
        );
        finished_takes_nothing(
            "BLAKE3DeriveKey after finish_squeezer",
            || BLAKE3DeriveKey::new(CONTEXT),
            |x| drop(x.finish_squeezer(&finish_token())),
            None,
        );
        finished_takes_nothing(
            "BLAKE3DeriveKey after finish_into",
            || BLAKE3DeriveKey::new(CONTEXT),
            |x| {
                let _ = x.finish_into(&finish_token(), &mut [0u8; 32]);
            },
            None,
        );
    }
}
