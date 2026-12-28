//! Criterion benchmarks for the modes: one measurement per path that costs differently.
//!
//! The block-level costs -- `encrypt_block`, the pair and four paths, key expansion, and every key
//! length -- are measured in `aes_benches`. These benches measure only what a mode adds on top, so
//! a figure that would equal an `aes_benches` one, or another one here, is not repeated.
//!
//! The number to watch is the **decrypt/encrypt throughput ratio** in CBC, CFB and CFB8.
//! Encryption there is serial by construction (SP 800-38A Sec 6.2 and Sec 6.3: each forward cipher
//! input depends on the previous output), so it runs one `encrypt_block` per block. Decryption is
//! parallel, and this implementation hands it to the permutation in fours: `decrypt_4blocks` for
//! CBC, `encrypt_4blocks` for CFB and CFB8, since those use the forward function in both
//! directions. On the bit-sliced AES a four costs barely more than one block, so decryption should
//! run at roughly three times the throughput of encryption; if that gap closes, something has
//! stopped taking the four path. CFB never calls the inverse cipher, so its decryption should also
//! come out ahead of CBC's. OFB is serial in both directions (Sec 6.4), so its one figure should
//! match CFB *encryption*, not CTR.
//!
//! The `modes::cbc_cs::AES_128` group is CBC-CS3 (`CTS`) on 16 KiB and 5 bytes, so that the final
//! steals. The three variants differ only in the order the final writes, so one is measured; its
//! figures should be close to CBC's in each direction, though this group's one-shots write a
//! separate buffer and the CBC group works in place.
//!
//! The `modes::gcm::AES_128` group is GCM against CTR: GCM is CTR plus GHASH over the ciphertext
//! and AAD (SP 800-38D Sec 7.1), and its CTR half batches exactly as `modes::ctr::AES_128` does, so
//! the difference between the two groups' 16 KiB encrypt figures is the cost of the table-free
//! GF(2^128) multiply, one per block. The AAD-only measurement is GMAC (Sec 5.2), which is that
//! multiply with no cipher calls at all beyond the two for `H` and `J0`.
//!
//! The `modes::gcm_siv` groups are AES-GCM-SIV (RFC 8452) at 64 bytes and at 16 KiB. Every message
//! derives its own keys, four block encryptions (AES-128) or six (AES-256) and a key expansion
//! (Section 4), which the 64-byte figures show against GCM's on the same message; at 16 KiB the
//! comparison is `modes::gcm`'s.
//!
//! The cipher works in place, so each measurement runs on a fresh copy of the data made in
//! criterion's untimed setup (`iter_batched`); the copy is not part of the timing.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hazmat::{AEADInPlaceEncryptMode, ECBEncryptionKey, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADEncryptionKey, AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, BlockDecryptionKey,
    BlockEncryptionKey, FromKeyMaterial, KeyUnwrappingKey, KeyWrappingKey, MACGenerationKey,
    NonceMACGenerationKey, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{
    BlockCipherDecryptor, BlockCipherEncryptor, MACGenerator, StreamCipherDecryptor,
    StreamCipherEncryptor,
};
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::aes::{AES_GCM_SIV_128_Key, AES_GCM_SIV_256_Key, AES128Key, AES256Key};
use bouncycastle_symmetric::modes::hazmat::ecb::{ECB, ECBWorker};
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CBC_CS3, CCM, CCM_NONCE_LEN, CCM_Packet, CCM_TAG_LEN, CFB, CFB8, CFB8Worker,
    CFBWorker, CMAC, CTR, CTRWorker, GCM, GCM_NONCE_LEN, GCM_SIV_NONCE_LEN, GCM_SIV_TAG_LEN, GMAC,
    KW, KWP, OFB, OFBWorker,
};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

const BLOCK_LEN: usize = 16;
/// 16 KiB, i.e. 1024 AES blocks.
const NUM_BLOCKS: usize = 1024;
const DATA_LEN: usize = NUM_BLOCKS * BLOCK_LEN;

type Aes128Cfb<'k, Dir> = CFBWorker<'k, AES128Internal, Dir, BLOCK_LEN>;
type Aes128Cfb8<'k, Dir> = CFB8Worker<'k, AES128Internal, Dir, BLOCK_LEN>;

/// CCM at the parameters the ACVP vectors and most protocols use: a 12-byte nonce and a full
/// 16-byte tag. The mode's in-place one-shots over the keyed permutation are the direct path;
/// the frame parameters are unused by them.
type Aes128CcmMode = CCM<CCM_NONCE_LEN, CCM_TAG_LEN>;

/// The frame key takes its frame size at compile time. Its one-shots are not bound by it, but
/// using the same 4 KiB message keeps this comparison representative of the public alias a
/// packet protocol would choose.
const CCM_BUFFER_LEN: usize = 4096;
const CCM_AAD_LEN: usize = 64;
type Aes128CcmFrameKey =
    AES128Key<CCM_Packet<CCM_NONCE_LEN, CCM_TAG_LEN, CCM_AAD_LEN, CCM_BUFFER_LEN>>;
/// GCM with the full 16-byte tag, as the `AES_GCM_*` aliases fix it.
const GCM_TAG_LEN: usize = 16;
type Aes128GcmKey = AES128Key<GCM<GCM_TAG_LEN>>;
type Aes256GcmKey = AES256Key<GCM<GCM_TAG_LEN>>;
type Aes128Ctr<'k, Dir> = CTRWorker<'k, AES128Internal, Dir, BLOCK_LEN, 12>;
type Aes128Ofb<'k, Dir> = OFBWorker<'k, AES128Internal, Dir, BLOCK_LEN>;
type Aes128Ecb<'k, Dir> = ECBWorker<'k, AES128Internal, Dir, BLOCK_LEN>;

fn key<const N: usize>() -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap()
}

/// IVs and nonces for the throughput measurements come from a cheap deterministic RNG created
/// outside the timed loop, so they measure the mode and not OS entropy or DRBG construction.
fn iv_rng() -> FixedSeedRNG<[u8; BLOCK_LEN]> {
    FixedSeedRNG::new([0x24u8; BLOCK_LEN])
}

/// [`key`]'s bytes as a `KeyType::MACKey`, which is what CMAC takes.
fn mac_key<const N: usize>() -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::MACKey).unwrap()
}

fn data() -> Vec<[u8; BLOCK_LEN]> {
    (0..NUM_BLOCKS)
        .map(|i| core::array::from_fn(|j| (i.wrapping_mul(31).wrapping_add(j)) as u8))
        .collect()
}

fn bench_aes128cbc(c: &mut Criterion) {
    let key = AES128Key::<CBC<Blocks>>::from_key_material(&key::<16>()).unwrap();
    let mut rng = iv_rng();
    let blocks = data();

    let mut group = c.benchmark_group("modes::cbc::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("16KiB encrypt -- N=8", |b| {
        b.iter_batched(
            || blocks.clone(),
            |mut scratch| {
                let (_, mut enc) = key.create_encryptor(&mut rng).unwrap();
                for chunk in scratch.chunks_exact_mut(8) {
                    enc.do_encrypt_blocks_inplace(chunk).unwrap();
                }
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    // ---- decryption: parallel, uses decrypt_4blocks for every four ----
    let (iv, mut enc) = key.create_encryptor(&mut rng).unwrap();
    let mut ciphertext = blocks.clone();
    for chunk in ciphertext.chunks_exact_mut(8) {
        enc.do_encrypt_blocks_inplace(chunk).unwrap();
    }

    group.bench_function("16KiB decrypt -- N=8 (all fours)", |b| {
        b.iter_batched(
            || ciphertext.clone(),
            |mut scratch| {
                let mut dec = key.create_decryptor(&iv);
                for chunk in scratch.chunks_exact_mut(8) {
                    dec.do_decrypt_blocks_inplace(chunk).unwrap();
                }
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

fn bench_cbc_cs_aes128(c: &mut Criterion) {
    let key = AES128Key::<CBC_CS3>::from_key_material(&key::<16>()).unwrap();
    let mut rng = iv_rng();
    let plaintext: Vec<u8> = data().as_flattened().iter().copied().chain([1, 2, 3, 4, 5]).collect();
    let len = plaintext.len();

    let mut group = c.benchmark_group("modes::cbc_cs::AES_128");
    group.throughput(Throughput::Bytes(len as u64));

    let mut ciphertext = vec![0u8; len];
    group.bench_function("16KiB+5 encrypt -- CBC-CS3, one-shot", |b| {
        b.iter(|| {
            black_box(key.encrypt_out(&mut rng, black_box(&plaintext), &mut ciphertext).unwrap())
        })
    });

    let (iv, _) = key.encrypt_out(&mut rng, &plaintext, &mut ciphertext).unwrap();
    let mut recovered = vec![0u8; len];
    group.bench_function("16KiB+5 decrypt -- CBC-CS3, one-shot", |b| {
        b.iter(|| black_box(key.decrypt_out(&iv, black_box(&ciphertext), &mut recovered).unwrap()))
    });

    group.finish();
}

/// Runs the 16 KiB through a freshly made stream-cipher encryptor in `call_len`-byte calls. Used
/// by the CFB, CFB8, OFB and CTR groups: it is generic over the trait, not over the mode, and the
/// caller's key (or mode constructor) supplies the worker.
fn stream_encrypt_in_calls<E: StreamCipherEncryptor<INIT_DATA_LEN>, const INIT_DATA_LEN: usize>(
    mut enc: E,
    scratch: &mut [u8],
    call_len: usize,
) {
    for piece in scratch.chunks_mut(call_len) {
        enc.do_encrypt_inplace(piece).unwrap();
    }
}

/// Runs the 16 KiB through a freshly made stream-cipher decryptor in `call_len`-byte calls.
/// Shared as above.
fn stream_decrypt_in_calls<D: StreamCipherDecryptor<INIT_DATA_LEN>, const INIT_DATA_LEN: usize>(
    mut dec: D,
    scratch: &mut [u8],
    call_len: usize,
) {
    for piece in scratch.chunks_mut(call_len) {
        dec.do_decrypt_inplace(piece).unwrap();
    }
}

fn bench_cfb_aes128(c: &mut Criterion) {
    let key = AES128Key::<CFB>::from_key_material(&key::<16>()).unwrap();
    let mut rng = iv_rng();
    let blocks = data();
    let flat: Vec<u8> = blocks.as_flattened().to_vec();

    let mut group = c.benchmark_group("modes::cfb::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    // ---- encryption: serial. Oj+1 = CIPH_K(Cj), and Cj is the previous call's output ----
    group.bench_function("16KiB encrypt -- N=8", |b| {
        b.iter_batched(
            || flat.clone(),
            |mut scratch| {
                let (_, enc): (_, Aes128Cfb<Encrypting>) = key.create_encryptor(&mut rng).unwrap();
                stream_encrypt_in_calls(enc, &mut scratch, 8 * BLOCK_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    // ---- decryption: parallel, and uses `encrypt_4blocks` / `encrypt_2blocks` -- the FORWARD
    // batch methods ----
    let (iv, mut enc) = key.create_encryptor(&mut rng).unwrap();
    let mut ciphertext = flat.clone();
    enc.do_encrypt_inplace(&mut ciphertext).unwrap();

    group.bench_function("16KiB decrypt -- N=8 (all fours)", |b| {
        b.iter_batched(
            || ciphertext.clone(),
            |mut scratch| {
                let dec: Aes128Cfb<Decrypting> = key.create_decryptor(&iv);
                stream_decrypt_in_calls(dec, &mut scratch, 8 * BLOCK_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// CFB8: one forward cipher per byte, so ~1/16 of CFB's throughput on a 16-byte block. That is
/// inherent to `s = 8` (Sec 6.3 discards `b - s` bits of every output block).
///
/// Encryption is strictly serial. Decryption builds its input blocks in series and then runs them
/// through `encrypt_4blocks`, so it should still beat encryption by the four path's margin.
fn bench_cfb8_aes128(c: &mut Criterion) {
    let key = AES128Key::<CFB8>::from_key_material(&key::<16>()).unwrap();
    let mut rng = iv_rng();
    let flat: Vec<u8> = data().as_flattened().to_vec();

    let mut group = c.benchmark_group("modes::cfb8::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    // Serial by construction: I_{j+1} needs Cj, which this call just produced.
    group.bench_function("16KiB encrypt -- whole message in one call", |b| {
        b.iter_batched(
            || flat.clone(),
            |mut scratch| {
                let (_, enc): (_, Aes128Cfb8<Encrypting>) = key.create_encryptor(&mut rng).unwrap();
                stream_encrypt_in_calls(enc, &mut scratch, DATA_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    let (iv, mut enc) = key.create_encryptor(&mut rng).unwrap();
    let mut ciphertext = flat.clone();
    enc.do_encrypt_inplace(&mut ciphertext).unwrap();

    // One call: fours, then pairs, then the tail. This is the batched path.
    group.bench_function("16KiB decrypt -- whole message in one call (batched)", |b| {
        b.iter_batched(
            || ciphertext.clone(),
            |mut scratch| {
                let dec: Aes128Cfb8<Decrypting> = key.create_decryptor(&iv);
                stream_decrypt_in_calls(dec, &mut scratch, DATA_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// CTR: parallel in both directions (SP 800-38A Sec 6.5), and both directions are the same
/// keystream function, so one measurement covers it. It should match CFB decryption, not CFB
/// encryption.
fn bench_ctr_aes128(c: &mut Criterion) {
    let key = AES128Key::<CTR>::from_key_material(&key::<16>()).unwrap();
    let mut rng = FixedSeedRNG::new([0x24u8; 12]);
    let flat: Vec<u8> = data().as_flattened().to_vec();

    let mut group = c.benchmark_group("modes::ctr::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("16KiB encrypt -- N=8 (two fours per call)", |b| {
        b.iter_batched(
            || flat.clone(),
            |mut scratch| {
                let (_, enc): (_, Aes128Ctr<Encrypting>) = key.create_encryptor(&mut rng).unwrap();
                stream_encrypt_in_calls(enc, &mut scratch, 8 * BLOCK_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    // The same 16 KiB in one call, which reaches the widest batches (sixteen blocks, and on x86-64
    // the VAES and AVX-512 counter kernels); the 128-byte calls above are the TLS-record-like case.
    group.bench_function("16KiB encrypt -- whole buffer in one call", |b| {
        b.iter_batched(
            || flat.clone(),
            |mut scratch| {
                let (_, enc): (_, Aes128Ctr<Encrypting>) = key.create_encryptor(&mut rng).unwrap();
                stream_encrypt_in_calls(enc, &mut scratch, DATA_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// OFB: serial in both directions (SP 800-38A Sec 6.4), and both directions are the same
/// keystream function, so one measurement covers it. It should match CFB encryption.
fn bench_ofb_aes128(c: &mut Criterion) {
    let key = AES128Key::<OFB>::from_key_material(&key::<16>()).unwrap();
    let mut rng = iv_rng();
    let flat: Vec<u8> = data().as_flattened().to_vec();

    let mut group = c.benchmark_group("modes::ofb::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("16KiB encrypt -- whole message in one call", |b| {
        b.iter_batched(
            || flat.clone(),
            |mut scratch| {
                let (_, enc): (_, Aes128Ofb<Encrypting>) = key.create_encryptor(&mut rng).unwrap();
                stream_encrypt_in_calls(enc, &mut scratch, DATA_LEN);
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// ECB is a thin wrapper over the permutation's batch methods, so this should match `aes_benches`'
/// `encrypt_4blocks` figure; it is here to catch a regression in the wrapper.
fn bench_ecb_aes128(c: &mut Criterion) {
    let key = AES128Key::<ECB<Blocks>>::from_key_material(&key::<16>()).unwrap();
    let blocks = data();

    let mut group = c.benchmark_group("modes::ecb::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("16KiB encrypt -- N=8 (fours)", |b| {
        b.iter_batched(
            || blocks.clone(),
            |mut scratch| {
                let mut enc: Aes128Ecb<Encrypting> = key.create_encryptor();
                for chunk in scratch.chunks_exact_mut(8) {
                    enc.do_encrypt_blocks_inplace(chunk).unwrap();
                }
                black_box(&scratch);
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// What a message pays before its first byte, split as the key path splits it: `from_key_material`
/// is the key expansion, paid once per key; `create_encryptor` borrows the key and draws an IV,
/// and `create_decryptor` only borrows it, paid per message. The IV comes from the cheap
/// deterministic RNG, so the draw's cost is the copy and not a DRBG. Worth its own measurement,
/// because for short messages construction dominates.
fn bench_init(c: &mut Criterion) {
    let k128 = key::<16>();
    let k256 = key::<32>();
    let iv = [0u8; BLOCK_LEN];
    let mut rng = iv_rng();
    let cbc128 = AES128Key::<CBC<Blocks>>::from_key_material(&k128).unwrap();
    let cfb128 = AES128Key::<CFB>::from_key_material(&k128).unwrap();

    let mut group = c.benchmark_group("modes::init");

    group.bench_function("AES_128 from_key_material, CBC (key schedule)", |b| {
        b.iter(|| black_box(AES128Key::<CBC<Blocks>>::from_key_material(black_box(&k128)).unwrap()))
    });
    group.bench_function("AES_256 from_key_material, CBC (key schedule)", |b| {
        b.iter(|| black_box(AES256Key::<CBC<Blocks>>::from_key_material(black_box(&k256)).unwrap()))
    });
    group.bench_function("AES_128 create_encryptor, CBC (borrow + IV draw)", |b| {
        b.iter(|| black_box(black_box(&cbc128).create_encryptor(&mut rng).unwrap().0))
    });
    group.bench_function("AES_128 create_decryptor, CBC (borrow)", |b| {
        b.iter(|| black_box(black_box(&cbc128).create_decryptor(&iv)))
    });

    // CFB does exactly the same work here -- one key expansion per key, one borrow plus an IV
    // draw per encryptor -- so these should match the CBC numbers. A divergence would mean one
    // mode is doing something extra at construction time.
    group.bench_function("AES_128 from_key_material, CFB (key schedule)", |b| {
        b.iter(|| black_box(AES128Key::<CFB>::from_key_material(black_box(&k128)).unwrap()))
    });
    group.bench_function("AES_128 create_encryptor, CFB (borrow + IV draw)", |b| {
        b.iter(|| black_box(black_box(&cfb128).create_encryptor(&mut rng).unwrap().0))
    });
    group.bench_function("AES_128 create_decryptor, CFB (borrow)", |b| {
        b.iter(|| black_box(black_box(&cfb128).create_decryptor(&iv)))
    });

    group.finish();
}

/// CCM (SP 800-38C), which costs **two** forward-cipher calls per payload block, only one of which
/// batches.
///
/// Sec 5.2 builds CCM out of CTR for confidentiality and CBC-MAC for authenticity, over the same
/// key. The CBC-MAC half is serial (Sec 6.1 step 3: `Yi` is the cipher of `Bi XOR Yi-1`); the CTR
/// half batches as [`CTRWorker`] does. So a payload block costs one unbatched call plus one batched one,
/// and the AAD-only measurement -- the CBC-MAC alone, one unbatched call per block -- should sit
/// close to `aes_benches`' `encrypt_block` figure.
///
/// Decryption does the same work in the opposite order (Sec 6.1 and Sec 6.2), and AAD alongside a
/// payload costs the sum of the two measurements here, so neither is measured separately.
fn bench_ccm_aes128(c: &mut Criterion) {
    let perm = AES128Internal::new(&key::<16>()).unwrap();
    let nonce = [0x24u8; CCM_NONCE_LEN];
    let data = [0xA5u8; DATA_LEN];
    let no_aad: [u8; 0] = [];

    let mut group = c.benchmark_group("modes::ccm::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("encrypt 16KiB, no AAD", |b| {
        b.iter_batched_ref(
            || data,
            |buf| {
                black_box(
                    Aes128CcmMode::encrypt_detached_inplace_nonce(
                        black_box(&perm),
                        &nonce,
                        &no_aad,
                        buf,
                    )
                    .unwrap(),
                )
            },
            BatchSize::LargeInput,
        )
    });

    // AAD only: CCM as a pure authentication mode, which Sec 5.3's footnote calls out as the
    // empty-payload degenerate case. One cipher call per block, so this is the CTR-comparable half.
    group.bench_function("authenticate 16KiB AAD, empty payload", |b| {
        b.iter(|| {
            let mut out: [u8; 0] = [];
            black_box(
                Aes128CcmMode::encrypt_detached_inplace_nonce(
                    black_box(&perm),
                    &nonce,
                    black_box(&data),
                    &mut out,
                )
                .unwrap(),
            )
        })
    });

    group.finish();
}

/// The frame key's [`AEADEncryptionKey`] one-shot against the mode's in-place one-shot on the
/// same message.
///
/// Both end in the same `CCMWorker` implementation; the key form copies the message into the caller's
/// output buffer and draws the nonce. A cheap deterministic RNG, created once outside the timed
/// loop, isolates that draw from OS entropy and DRBG construction.
fn bench_ccm_one_shot_pair(c: &mut Criterion) {
    let material = key::<16>();
    let key = Aes128CcmFrameKey::from_key_material(&material).unwrap();
    let perm = AES128Internal::new(&material).unwrap();
    let data = [0xA5u8; CCM_BUFFER_LEN];
    let no_aad: [u8; 0] = [];
    let nonce = [0x24u8; CCM_NONCE_LEN];
    let mut rng = FixedSeedRNG::new(nonce);

    let mut group = c.benchmark_group("modes::ccm::one_shot");
    group.throughput(Throughput::Bytes(CCM_BUFFER_LEN as u64));

    group.bench_function("AEADEncryptionKey::encrypt_detached_out 4KiB", |b| {
        b.iter_batched_ref(
            || [0u8; CCM_BUFFER_LEN],
            |out| {
                black_box(
                    black_box(&key)
                        .encrypt_detached_out(&mut rng, &no_aad, black_box(&data), out)
                        .unwrap(),
                )
            },
            BatchSize::LargeInput,
        )
    });

    // The same 4 KiB and nonce through the mode's in-place one-shot, for the ratio.
    group.bench_function("CCM::encrypt_detached_inplace_nonce 4KiB", |b| {
        b.iter_batched_ref(
            || data,
            |buf| {
                black_box(
                    Aes128CcmMode::encrypt_detached_inplace_nonce(
                        black_box(&perm),
                        &nonce,
                        &no_aad,
                        buf,
                    )
                    .unwrap(),
                )
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// GCM over the same 16 KiB as the CTR and CCM groups; see the module docs for what to compare
/// it against. The nonce comes from a cheap deterministic RNG created outside the timed loop, so
/// the figures measure the mode and not OS entropy or DRBG construction.
///
/// Decryption is the same work in the other order, and AAD alongside a payload costs the sum of
/// the two measurements here, so neither is measured separately.
fn bench_gcm_aes128(c: &mut Criterion) {
    let key = Aes128GcmKey::from_key_material(&key::<16>()).unwrap();
    let data = [0xA5u8; DATA_LEN];
    let no_aad: [u8; 0] = [];
    let mut rng = FixedSeedRNG::new([0x24u8; GCM_NONCE_LEN]);

    let mut group = c.benchmark_group("modes::gcm::AES_128");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("encrypt 16KiB, no AAD", |b| {
        b.iter_batched_ref(
            || [0u8; DATA_LEN],
            |out| {
                black_box(
                    black_box(&key)
                        .encrypt_detached_out(&mut rng, &no_aad, black_box(&data), out)
                        .unwrap(),
                )
            },
            BatchSize::LargeInput,
        )
    });

    // AAD only: GMAC (Sec 5.2). GHASH over 16 KiB plus the two cipher calls for `H` and `J0`,
    // which is the GHASH cost on its own and the number the CTR comparison needs.
    group.bench_function("authenticate 16KiB AAD, empty payload (GMAC)", |b| {
        b.iter(|| {
            let mut out: [u8; 0] = [];
            black_box(
                black_box(&key)
                    .encrypt_detached_out(&mut rng, black_box(&data), &no_aad, &mut out)
                    .unwrap(),
            )
        })
    });

    group.finish();
}

/// AES-256 GCM: the one mode-level key-length point. The other modes scale with the round count
/// as `aes_benches` shows for the permutation itself.
fn bench_gcm_aes256(c: &mut Criterion) {
    let key = Aes256GcmKey::from_key_material(&key::<32>()).unwrap();
    let data = [0xA5u8; DATA_LEN];
    let no_aad: [u8; 0] = [];
    let mut rng = FixedSeedRNG::new([0x24u8; GCM_NONCE_LEN]);

    let mut group = c.benchmark_group("modes::gcm::AES_256");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    group.bench_function("encrypt 16KiB, no AAD", |b| {
        b.iter_batched_ref(
            || [0u8; DATA_LEN],
            |out| {
                black_box(
                    black_box(&key)
                        .encrypt_detached_out(&mut rng, &no_aad, black_box(&data), out)
                        .unwrap(),
                )
            },
            BatchSize::LargeInput,
        )
    });

    group.finish();
}

/// One in-place encryption of `LEN` bytes under a supplied nonce, and for GCM-SIV the decryption
/// of the result, as `"<what> encrypt <size>"` and `"<what> decrypt <size>"`.
fn bench_in_place<K, const KEY_LEN: usize, const LEN: usize>(
    group: &mut criterion::BenchmarkGroup<criterion::measurement::WallTime>,
    key: &K,
    what: &str,
    size: &str,
    decrypt: bool,
) where
    K: AEADInPlaceEncryptionKey<KEY_LEN, GCM_SIV_NONCE_LEN, GCM_SIV_TAG_LEN>
        + AEADInPlaceDecryptionKey<KEY_LEN, GCM_SIV_NONCE_LEN, GCM_SIV_TAG_LEN>,
{
    let nonce = [0x24u8; GCM_SIV_NONCE_LEN];
    let no_aad: [u8; 0] = [];
    let plaintext = [0xA5u8; LEN];
    group.throughput(Throughput::Bytes(LEN as u64));

    group.bench_function(format!("{what} encrypt {size}"), |b| {
        b.iter_batched_ref(
            || plaintext,
            |buf| {
                black_box(
                    black_box(key).encrypt_detached_inplace_nonce(&nonce, &no_aad, buf).unwrap(),
                )
            },
            BatchSize::LargeInput,
        )
    });

    if decrypt {
        let mut ciphertext = plaintext;
        let (_, tag) =
            key.encrypt_detached_inplace_nonce(&nonce, &no_aad, &mut ciphertext).unwrap();
        group.bench_function(format!("{what} decrypt {size}"), |b| {
            b.iter_batched_ref(
                || ciphertext,
                |buf| {
                    black_box(key)
                        .decrypt_detached_inplace(&nonce, &no_aad, buf, black_box(&tag))
                        .unwrap()
                },
                BatchSize::LargeInput,
            )
        });
    }
}

/// AES-GCM-SIV in place at 64 bytes, where the per-message key derivation and key expansion are
/// half the work or more, and at 16 KiB, where they are not; see the module docs. The GCM arm is
/// the same 64 bytes through GCM's in-place one-shot, for the ratio; GCM at 16 KiB is
/// `modes::gcm`'s figure.
fn bench_gcm_siv(c: &mut Criterion) {
    let mut group = c.benchmark_group("modes::gcm_siv::AES_128");
    let siv = AES_GCM_SIV_128_Key::from_key_material(&key::<16>()).unwrap();
    let gcm = Aes128GcmKey::from_key_material(&key::<16>()).unwrap();
    bench_in_place::<_, 16, 64>(&mut group, &siv, "GCM-SIV", "64B", true);
    bench_in_place::<_, 16, 64>(&mut group, &gcm, "GCM", "64B", false);
    bench_in_place::<_, 16, DATA_LEN>(&mut group, &siv, "GCM-SIV", "16KiB", true);
    group.finish();

    let mut group = c.benchmark_group("modes::gcm_siv::AES_256");
    let siv = AES_GCM_SIV_256_Key::from_key_material(&key::<32>()).unwrap();
    let gcm = Aes256GcmKey::from_key_material(&key::<32>()).unwrap();
    bench_in_place::<_, 32, 64>(&mut group, &siv, "GCM-SIV", "64B", true);
    bench_in_place::<_, 32, 64>(&mut group, &gcm, "GCM", "64B", false);
    bench_in_place::<_, 32, DATA_LEN>(&mut group, &siv, "GCM-SIV", "16KiB", true);
    group.finish();
}

/// CMAC is serial like CBC encryption (SP 800-38B Sec 6.2 step 6 chains every block), so it
/// should come out close to `modes::cbc::AES_128` encryption. Building the key once skips the
/// per-tag key expansion and subkey derivation, one block encryption, which is invisible at 16
/// KiB; the `from_key_material per tag` arms pay it every time, for the comparison.
fn bench_cmac(c: &mut Criterion) {
    let data: Vec<u8> = data().concat();
    let mut group = c.benchmark_group("modes::cmac");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));

    let key128 = mac_key::<16>();
    group.bench_function("AES_128 from_key_material per tag 16KiB", |b| {
        b.iter(|| {
            black_box(AES128Key::<CMAC>::from_key_material(&key128).unwrap().mac(black_box(&data)))
        })
    });
    let key_object_128 = AES128Key::<CMAC>::from_key_material(&key128).unwrap();
    group.bench_function("AES_128 key object 16KiB", |b| {
        b.iter(|| black_box(key_object_128.mac(black_box(&data))))
    });
    let key256 = mac_key::<32>();
    group.bench_function("AES_256 from_key_material per tag 16KiB", |b| {
        b.iter(|| {
            black_box(AES256Key::<CMAC>::from_key_material(&key256).unwrap().mac(black_box(&data)))
        })
    });
    let key_object_256 = AES256Key::<CMAC>::from_key_material(&key256).unwrap();
    group.bench_function("AES_256 key object 16KiB", |b| {
        b.iter(|| black_box(key_object_256.mac(black_box(&data))))
    });

    group.finish();
}

/// GMAC is GHASH over the message plus two cipher calls, so it is several times faster than CMAC
/// and the same as GCM's AAD-only measurement.
fn bench_gmac(c: &mut Criterion) {
    let data: Vec<u8> = data().concat();
    let mut group = c.benchmark_group("modes::gmac");
    group.throughput(Throughput::Bytes(DATA_LEN as u64));
    let mut rng = FixedSeedRNG::new([0x24u8; GCM_NONCE_LEN]);

    let key128 = mac_key::<16>();
    let key_object_128 = AES128Key::<GMAC>::from_key_material(&key128).unwrap();
    group.bench_function("AES_128 key object 16KiB", |b| {
        b.iter(|| {
            let (_, mut gen_) = key_object_128.create_generator(&mut rng).unwrap();
            gen_.do_update(black_box(&data));
            black_box(gen_.do_final())
        })
    });
    let key256 = mac_key::<32>();
    let key_object_256 = AES256Key::<GMAC>::from_key_material(&key256).unwrap();
    group.bench_function("AES_256 key object 16KiB", |b| {
        b.iter(|| {
            let (_, mut gen_) = key_object_256.create_generator(&mut rng).unwrap();
            gen_.do_update(black_box(&data));
            black_box(gen_.do_final())
        })
    });

    group.finish();
}

/// KW and KWP wrapping and unwrapping a 256-bit key -- the common case, where the cost is the
/// six passes of the wrapping function over five semiblocks -- and KWP over 4 KiB, the
/// encoded-private-key case, where it is per byte. Throughput is per byte of plaintext. Only the
/// one-shots are measured, since key wrap has no streaming API, and the key is built outside the
/// loop as it would be in use.
fn bench_kw_aes128(c: &mut Criterion) {
    let kw = AES128Key::<KW>::from_key_material(&key::<16>()).unwrap();
    let kwp = AES128Key::<KWP>::from_key_material(&key::<16>()).unwrap();
    let key_to_wrap = [0x5Au8; 32];
    let to_wrap =
        KeyMaterial::<32>::from_bytes_as_type(&key_to_wrap, KeyType::SymmetricCipherKey).unwrap();
    let kw_ct: [u8; 40] = kw.wrap_key(&to_wrap).unwrap();
    let kwp_ct: [u8; 40] = kwp.wrap_key(&to_wrap).unwrap();

    let mut group = c.benchmark_group("modes::kw::AES_128");
    group.throughput(Throughput::Bytes(key_to_wrap.len() as u64));
    group.bench_function("KW wrap 32-byte key", |b| {
        b.iter(|| black_box(kw.wrap_key::<40>(black_box(&to_wrap)).unwrap()))
    });
    group.bench_function("KW unwrap 32-byte key", |b| {
        b.iter(|| black_box(kw.unwrap_key::<32, 40>(black_box(&kw_ct)).unwrap()))
    });
    group.bench_function("KWP wrap 32-byte key", |b| {
        b.iter(|| black_box(kwp.wrap_key::<40>(black_box(&to_wrap)).unwrap()))
    });
    group.bench_function("KWP unwrap 32-byte key", |b| {
        b.iter(|| black_box(kwp.unwrap_key::<32, 40>(black_box(&kwp_ct)).unwrap()))
    });
    group.finish();

    let payload: Vec<u8> = data().as_flattened()[..4096].to_vec();
    let mut wrapped = vec![0u8; kwp.wrap_out_len(payload.len())];
    let wrapped_len = kwp.wrap_out(&payload, &mut wrapped).unwrap();
    wrapped.truncate(wrapped_len);

    let mut group = c.benchmark_group("modes::kwp::AES_128");
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("KWP wrap 4KiB", |b| {
        b.iter_batched(
            || vec![0u8; wrapped.len()],
            |mut out| {
                kwp.wrap_out(black_box(&payload), &mut out).unwrap();
                black_box(&out);
            },
            BatchSize::SmallInput,
        )
    });
    group.bench_function("KWP unwrap 4KiB", |b| {
        b.iter_batched(
            || vec![0u8; payload.len()],
            |mut out| {
                kwp.unwrap_out(black_box(&wrapped), &mut out).unwrap();
                black_box(&out);
            },
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

criterion_group!(
    benches, bench_aes128cbc, bench_cbc_cs_aes128, bench_cfb_aes128, bench_cfb8_aes128,
    bench_ctr_aes128, bench_ofb_aes128, bench_ecb_aes128, bench_ccm_aes128,
    bench_ccm_one_shot_pair, bench_gcm_aes128, bench_gcm_aes256, bench_gcm_siv, bench_init,
    bench_cmac, bench_gmac, bench_kw_aes128
);
criterion_main!(benches);
