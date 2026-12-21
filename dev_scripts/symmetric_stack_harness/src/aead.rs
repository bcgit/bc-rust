//! What GCM, GMAC, CCM, CMAC (bouncycastle_symmetric::modes), ChaCha20-Poly1305
//! (bouncycastle_symmetric::chacha20_poly1305_aead) and Poly1305 (bouncycastle_symmetric::poly1305)
//! leave on the dead stack: each one-shot, in place and from one buffer to another, and each call
//! of the streaming workers, measured on its own, then a worker's whole message and a worker
//! dropped before its final. Also every way of making a ChaCha20 or ChaCha20-Poly1305 key, and its
//! copy.
//!
//! Searched for, each computed here by hand from the permutation and checked against the
//! operation's own output: the key, the key object's image (the schedule as it is held, and its
//! planes widened to two and four lanes), the key stream and the plaintext; for GCM and GMAC `H`
//! in the forms the multiplier takes it apart into, `CIPH_K(J0)`, each `Y_i` of GHASH and what it
//! is multiplied from; for CCM each CBC-MAC state and `S_0`; for CMAC `CIPH_K(0)` and each
//! chaining value; for ChaCha20-Poly1305 block 0 of the key stream, `r`, `5r` and `s` as the
//! limbs Poly1305 holds, and its accumulator after each block. The nonce and the counter blocks
//! made from it are searched for apart, on a line of their own: to the mode they are public.
//!
//! With `STACK_DEPTHS` set, each line that finds something is followed by how far below the call
//! the furthest word of each value lies.

use super::*;
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::ElectronicCodeBook;
use bouncycastle_core::symmetric_key::{
    AEADDeclaredDecryptionKey, AEADDeclaredEncryptionKey, AEADDecryptionKey, AEADEncryptionKey,
    NonceMACGenerationKey, NonceMACVerificationKey,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Algorithm, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::aes::AES192Key;
use bouncycastle_symmetric::aes::hazmat::AES192Internal;
use bouncycastle_symmetric::aria::hazmat::{ARIA128Internal, ARIA256Internal};
use bouncycastle_symmetric::aria::{ARIA128Key, ARIA256Key};
use bouncycastle_symmetric::camellia::hazmat::{Camellia128Internal, Camellia256Internal};
use bouncycastle_symmetric::camellia::{Camellia128Key, Camellia256Key};
use bouncycastle_symmetric::chacha20::ChaCha20Key;
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::{CCM, CCM_Packet, CMAC, GCM, GMAC, ModeNames};
use bouncycastle_symmetric::poly1305::hazmat::key_from_bytes;
use bouncycastle_symmetric::sm4::SM4Key;
use bouncycastle_symmetric::sm4::hazmat::SM4Internal;

/// The message lengths run: one block, a length that takes the four-block, the two-block and the
/// one-block path with a partial block after them, and a kilobyte.
const LENGTHS: [usize; 3] = [16, 100, 1024];

/// The AEADs' and GMAC's rows fail the check, but for a block cipher key's construction, a worker
/// moved into its by-value final and the calls of a ChaCha20-Poly1305 worker before its final,
/// which wipes for them; CMAC's and Poly1305's are reported, those wiping nothing.
pub(crate) fn run(scan: &mut Scan) {
    let report_only = std::mem::replace(&mut scan.report_only, false);

    aead::<AES128Key<GCM>, 16>(scan, "AES-128-GCM", &gcm_trace::<AES128Internal, 16>);
    aead::<AES192Key<GCM>, 24>(scan, "AES-192-GCM", &gcm_trace::<AES192Internal, 24>);
    aead::<AES256Key<GCM>, 32>(scan, "AES-256-GCM", &gcm_trace::<AES256Internal, 32>);
    aead::<SM4Key<GCM>, 16>(scan, "SM4-GCM", &gcm_trace::<SM4Internal, 16>);
    aead::<ARIA128Key<GCM>, 16>(scan, "ARIA-128-GCM", &gcm_trace::<ARIA128Internal, 16>);
    aead::<ARIA256Key<GCM>, 32>(scan, "ARIA-256-GCM", &gcm_trace::<ARIA256Internal, 32>);
    aead::<Camellia128Key<GCM>, 16>(
        scan,
        "Camellia-128-GCM",
        &gcm_trace::<Camellia128Internal, 16>,
    );
    aead::<Camellia256Key<GCM>, 32>(
        scan,
        "Camellia-256-GCM",
        &gcm_trace::<Camellia256Internal, 32>,
    );

    gmac::<AES128Key<GMAC>, AES128Internal, 16>(scan, "AES-128-GMAC");
    gmac::<AES256Key<GMAC>, AES256Internal, 32>(scan, "AES-256-GMAC");
    gmac::<SM4Key<GMAC>, SM4Internal, 16>(scan, "SM4-GMAC");

    aead::<AES128Key<CCM>, 16>(scan, "AES-128-CCM", &ccm_trace::<AES128Internal, 16>);
    aead::<AES256Key<CCM>, 32>(scan, "AES-256-CCM", &ccm_trace::<AES256Internal, 32>);
    aead::<SM4Key<CCM>, 16>(scan, "SM4-CCM", &ccm_trace::<SM4Internal, 16>);
    aead::<ARIA128Key<CCM>, 16>(scan, "ARIA-128-CCM", &ccm_trace::<ARIA128Internal, 16>);
    aead::<Camellia128Key<CCM>, 16>(
        scan,
        "Camellia-128-CCM",
        &ccm_trace::<Camellia128Internal, 16>,
    );

    aead::<AES128Key<CCM_Packet<12, 16, 64, 100>>, 16>(
        scan,
        "AES-128-CCM_Packet",
        &ccm_trace::<AES128Internal, 16>,
    );
    aead::<SM4Key<CCM_Packet<12, 16, 64, 100>>, 16>(
        scan,
        "SM4-CCM_Packet",
        &ccm_trace::<SM4Internal, 16>,
    );

    chacha20_key::<ChaCha20Key>(scan, "ChaCha20");
    chacha20_key::<ChaCha20Poly1305Key>(scan, "ChaCha20-Poly1305");
    aead::<ChaCha20Poly1305Key, 32>(scan, "ChaCha20-Poly1305", &chacha_trace);

    scan.report_only = true;

    cmac::<AES128Key<CMAC>, AES128Internal, 16>(scan, "AES-128-CMAC");
    cmac::<AES256Key<CMAC>, AES256Internal, 32>(scan, "AES-256-CMAC");
    poly1305(scan);

    scan.report_only = report_only;
}

/* ---------------------------------------------------------------------------------------------
 * What is searched for
 * ------------------------------------------------------------------------------------------- */

/// An AEAD operation by hand: its output and what it handled.
struct Trace {
    ciphertext: Vec<u8>,
    tag: [u8; 16],
    /// The secrets, the plaintext among them.
    values: Values,
    /// The nonce and what is formatted from it alone.
    nonce_values: Values,
}

type TraceFn = dyn Fn(&[u8], &[u8; 12], &[u8], &[u8]) -> Trace;

/// The bytes of `value` as it lies in memory.
fn image<T>(value: &T) -> Vec<u8> {
    let at = value as *const T as *const u8;
    // SAFETY: none that Rust would recognise where `T` has padding: the bytes of a live object
    // are read as they lie, padding and all. A padding byte that is found says nothing, and a
    // word of them is left out below as a word of small integers is.
    (0..size_of::<T>()).map(|i| unsafe { core::ptr::read_volatile(at.add(i)) }).collect()
}

/// A key object's image, and its 16-bit planes as a bit-sliced round widens them: the plane in
/// each lane of a `u64`, and two planes side by side, each in both lanes of a `u32`. Words with
/// fewer than four bytes set are left out: a length or a strength, not a schedule.
fn key_object_values<K>(key: &K) -> Values {
    let image = image(key);
    let dense = |word: &[u8]| word.iter().filter(|b| **b != 0).count() >= 4;
    let held: Vec<u8> = image.chunks_exact(8).filter(|w| dense(w)).flatten().copied().collect();
    let planes: Vec<u16> = held.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
    let four: Vec<u8> = planes
        .iter()
        .flat_map(|p| (u64::from(*p) * 0x0001_0001_0001_0001).to_le_bytes())
        .filter_map(Some)
        .collect();
    let two: Vec<u8> = planes
        .chunks_exact(2)
        .flat_map(|p| [u32::from(p[0]) * 0x0001_0001, u32::from(p[1]) * 0x0001_0001])
        .flat_map(u32::to_le_bytes)
        .collect();
    vec![
        named("key object, as held", &held),
        named("schedule planes in four lanes", &four),
        named("schedule planes in two lanes", &two),
    ]
}

/// A keyed permutation's forward direction.
fn permutation<P: KeyExpansion<KL> + BlockPermutation<16>, const KL: usize>(
    key: &[u8],
) -> impl Fn(&[u8; 16]) -> [u8; 16] {
    let perm = P::new(&KeyMaterial::from_bytes_as_type(key, KeyType::SymmetricCipherKey).unwrap())
        .unwrap();
    move |block| {
        let mut out = *block;
        perm.encrypt_block(&mut out);
        out
    }
}

/// `data` in 16-byte blocks, the last padded with zeros.
fn padded_blocks(data: &[u8]) -> Vec<[u8; 16]> {
    data.chunks(16)
        .map(|chunk| {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            block
        })
        .collect()
}

/// SP 800-38D Algorithm 1, `X . Y`, a block being the integer its bytes are big-endian: bit `x_0`
/// is the most significant, and `R = 11100001 || 0^120`.
fn gf_mul(x: u128, y: u128) -> u128 {
    let (mut z, mut v) = (0u128, y);
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        v = if v & 1 == 1 { (v >> 1) ^ (0xE1 << 120) } else { v >> 1 };
    }
    z
}

/// A field element as GCM's multiplier holds and takes apart each operand
/// (`modes::gcm::ghash::mul` and `impl_mul64`): the two big-endian halves as words, each
/// bit-reversed, the XOR of the two in both orders of bits, and each of those six words under the
/// four lane masks.
fn multiplier_forms(name: &str, elements: &[u128]) -> Values {
    let (mut held, mut reversed, mut folded, mut lanes) = (vec![], vec![], vec![], vec![]);
    for element in elements {
        let (w0, w1) = ((element >> 64) as u64, *element as u64);
        held.extend([w0, w1]);
        reversed.extend([w0.reverse_bits(), w1.reverse_bits()]);
        folded.extend([w0 ^ w1, (w0 ^ w1).reverse_bits()]);
    }
    for word in held.iter().chain(&reversed).chain(&folded) {
        for mask in [
            0x1111_1111_1111_1111u64, 0x2222_2222_2222_2222, 0x4444_4444_4444_4444,
            0x8888_8888_8888_8888,
        ] {
            lanes.push(word & mask);
        }
    }
    // A word with fewer than four bytes set, which a lane of few bits is, is found by chance.
    let dense = |word: &&u64| word.to_le_bytes().iter().filter(|b| **b != 0).count() >= 4;
    let bytes = |words: &[u64]| {
        words.iter().filter(dense).flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>()
    };
    vec![
        named(name, &bytes(&held)),
        named(&format!("{name}, bit-reversed"), &bytes(&reversed)),
        named(&format!("{name}, its halves XORed"), &bytes(&folded)),
        named(&format!("{name}, in masked lanes"), &bytes(&lanes)),
    ]
}

/// GCM-AE_K(IV, P, A) (SP 800-38D Algorithm 4) under a 96-bit IV and a 128-bit tag.
fn gcm_trace<P: KeyExpansion<KL> + BlockPermutation<16>, const KL: usize>(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Trace {
    let ciph = permutation::<P, KL>(key);
    // Step 1: H = CIPH_K(0^128). Step 2: J0 = IV || 0^31 || 1.
    let h = ciph(&[0u8; 16]);
    let counter_block = |counter: u32| {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        block
    };
    let ek_j0 = ciph(&counter_block(1));
    // Step 3: C = GCTR_K(inc32(J0), P).
    let mut counter_blocks = counter_block(1).to_vec();
    let mut keystream = Vec::new();
    for j in 0..plain.len().div_ceil(16) as u32 {
        counter_blocks.extend(counter_block(2 + j));
        keystream.extend(ciph(&counter_block(2 + j)));
    }
    keystream.truncate(plain.len());
    let ciphertext: Vec<u8> = plain.iter().zip(&keystream).map(|(p, k)| p ^ k).collect();
    // Steps 4 and 5: S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64), by
    // Algorithm 2: Y_i = (Y_{i-1} xor X_i) . H.
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64 * 8).to_be_bytes());
    let mut blocks = padded_blocks(aad);
    blocks.extend(padded_blocks(&ciphertext));
    blocks.push(lengths);
    let h_element = u128::from_be_bytes(h);
    let (mut y, mut ys, mut multiplicands) = (0u128, vec![], vec![]);
    for block in &blocks {
        let x = y ^ u128::from_be_bytes(*block);
        // The first is a block of the additional data alone.
        if y != 0 {
            multiplicands.push(x);
        }
        y = gf_mul(x, h_element);
        ys.push(y);
    }
    // Step 6: T = MSB_t(GCTR_K(J0, S)).
    let s = y.to_be_bytes();
    let tag: [u8; 16] = std::array::from_fn(|i| s[i] ^ ek_j0[i]);

    let mut values = vec![named("key", key), named("H", &h)];
    values.extend(multiplier_forms("H in the multiplier", &[h_element]));
    values.push(named("CIPH_K(J0)", &ek_j0));
    values.push(named("S", &s));
    values.extend(multiplier_forms("GHASH Y_i", &ys));
    values.extend(multiplier_forms("GHASH Y_i xor X_i", &multiplicands));
    values.push(named("key stream", &keystream));
    values.push(named("plaintext", plain));
    let nonce_values = vec![named("nonce", nonce), named("counter blocks", &counter_blocks)];
    Trace { ciphertext, tag, values, nonce_values }
}

/// CCM's generation-encryption (SP 800-38C Section 6.1) under a 12-octet nonce and a 16-octet
/// tag, formatted as Appendix A has it: `q = 3`, `t = 16`.
fn ccm_trace<P: KeyExpansion<KL> + BlockPermutation<16>, const KL: usize>(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Trace {
    let ciph = permutation::<P, KL>(key);
    assert!(!aad.is_empty() && aad.len() < (1 << 16) - (1 << 8) && plain.len() < 1 << 24);
    // A.2.1: the flags of B_0 are Reserved, Adata, [(t-2)/2]_3, [q-1]_3, then N and Q.
    let mut b0 = [0u8; 16];
    b0[0] = 0x40 | (((16 - 2) / 2) << 3) | (3 - 1);
    b0[1..13].copy_from_slice(nonce);
    b0[13..].copy_from_slice(&(plain.len() as u32).to_be_bytes()[1..]);
    // A.2.2: "If 0 < a < 2^16-2^8, then a is encoded as [a]_16", then A. A.2.3: then P.
    let mut blocks = vec![b0];
    blocks.extend(padded_blocks(&[&(aad.len() as u16).to_be_bytes()[..], aad].concat()));
    blocks.extend(padded_blocks(plain));
    // 6.1 steps 2 to 4: Y_0 = CIPH_K(B_0), Y_i = CIPH_K(B_i xor Y_(i-1)), T = MSB_Tlen(Y_r).
    let (mut y, mut ys, mut inputs) = ([0u8; 16], vec![], vec![]);
    for (i, block) in blocks.iter().enumerate() {
        let input: [u8; 16] = std::array::from_fn(|j| block[j] ^ y[j]);
        if i != 0 {
            inputs.extend(input);
        }
        y = ciph(&input);
        ys.extend(y);
    }
    // A.3: Ctr_i is the flags [q-1]_3, N and [i]_8q. 6.1 steps 5 to 8.
    let counter_block = |i: u32| {
        let mut block = [0u8; 16];
        block[0] = 3 - 1;
        block[1..13].copy_from_slice(nonce);
        block[13..].copy_from_slice(&i.to_be_bytes()[1..]);
        block
    };
    let s0 = ciph(&counter_block(0));
    let mut counter_blocks = counter_block(0).to_vec();
    let mut keystream = Vec::new();
    for i in 1..=plain.len().div_ceil(16) as u32 {
        counter_blocks.extend(counter_block(i));
        keystream.extend(ciph(&counter_block(i)));
    }
    keystream.truncate(plain.len());
    let ciphertext: Vec<u8> = plain.iter().zip(&keystream).map(|(p, k)| p ^ k).collect();
    let tag: [u8; 16] = std::array::from_fn(|i| y[i] ^ s0[i]);

    let values = vec![
        named("key", key),
        named("CBC-MAC Y_i", &ys),
        named("CBC-MAC B_i xor Y_(i-1)", &inputs),
        named("S_0", &s0),
        named("key stream", &keystream),
        named("plaintext", plain),
    ];
    let nonce_values =
        vec![named("nonce", nonce), named("B_0", &b0), named("counter blocks", &counter_blocks)];
    Trace { ciphertext, tag, values, nonce_values }
}

/// RFC 8439 Section 2.3's block function: the key stream block of `counter`.
fn chacha20_block(key: &[u8], nonce: &[u8; 12], counter: u32) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for (word, bytes) in state[4..12].iter_mut().zip(key.chunks(4)) {
        *word = u32::from_le_bytes(bytes.try_into().unwrap());
    }
    state[12] = counter;
    for (word, bytes) in state[13..].iter_mut().zip(nonce.chunks(4)) {
        *word = u32::from_le_bytes(bytes.try_into().unwrap());
    }
    let mut x = state;
    let quarter_round = |x: &mut [u32; 16], [a, b, c, d]: [usize; 4]| {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    };
    for _ in 0..10 {
        for quarter in [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]] {
            quarter_round(&mut x, quarter);
        }
        for quarter in [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]] {
            quarter_round(&mut x, quarter);
        }
    }
    let mut out = [0u8; 64];
    for (i, bytes) in out.chunks_mut(4).enumerate() {
        bytes.copy_from_slice(&x[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

/// Poly1305 (RFC 8439 Section 2.5) in the five 26-bit limbs `bouncycastle_symmetric::poly1305`
/// holds `r` and its accumulator in, step for step as it computes them, since the limbs of an
/// accumulator that is not fully reduced are the implementation's own: the tag, and `r`, `5r`,
/// `s` and the accumulator after each block as they lie in memory.
fn poly1305_trace(key: &[u8; 32], message: &[u8]) -> ([u8; 16], Values) {
    const MASK: u64 = (1 << 26) - 1;
    let load32 = |bytes: &[u8], at: usize| {
        u64::from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()))
    };
    let r = [
        load32(key, 0) & 0x3ffffff,
        (load32(key, 3) >> 2) & 0x3ffff03,
        (load32(key, 6) >> 4) & 0x3ffc0ff,
        (load32(key, 9) >> 6) & 0x3f03fff,
        (load32(key, 12) >> 8) & 0x00fffff,
    ];
    let r5 = [5 * r[1], 5 * r[2], 5 * r[3], 5 * r[4]];
    let mut h = [0u64; 5];
    let mut accumulators = Vec::new();
    for chunk in message.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;
        h[0] += load32(&block, 0) & MASK;
        h[1] += (load32(&block, 3) >> 2) & MASK;
        h[2] += (load32(&block, 6) >> 4) & MASK;
        h[3] += (load32(&block, 9) >> 6) & MASK;
        h[4] += (load32(&block, 12) >> 8) | (u64::from(block[16]) << 24);
        let mut product = [0u64; 5];
        for i in 0..5 {
            for j in 0..5 {
                if i + j < 5 {
                    product[i + j] += h[i] * r[j];
                } else {
                    product[i + j - 5] += h[i] * r5[j - 1];
                }
            }
        }
        for i in 0..4 {
            h[i] = product[i] & MASK;
            product[i + 1] += product[i] >> 26;
        }
        h[4] = product[4] & MASK;
        h[0] += 5 * (product[4] >> 26);
        h[1] += h[0] >> 26;
        h[0] &= MASK;
        accumulators.extend(h);
    }
    for i in 1..4 {
        h[i + 1] += h[i] >> 26;
        h[i] &= MASK;
    }
    h[0] += 5 * (h[4] >> 26);
    h[4] &= MASK;
    h[1] += h[0] >> 26;
    h[0] &= MASK;
    let mut reduced = [h[0] + 5, 0, 0, 0, 0];
    for i in 0..4 {
        reduced[i + 1] = h[i + 1] + (reduced[i] >> 26);
        reduced[i] &= MASK;
    }
    if reduced[4] >> 26 != 0 {
        reduced[4] &= MASK;
        h = reduced;
    }
    let value = (0..5).fold(0u128, |acc, i| acc | (u128::from(h[i]) << (26 * i)));
    let s = u128::from_le_bytes(key[16..].try_into().unwrap());
    let tag = value.wrapping_add(s).to_le_bytes();

    let words = |limbs: &[u64]| limbs.iter().flat_map(|l| l.to_le_bytes()).collect::<Vec<u8>>();
    let values = vec![
        named("Poly1305 key", key),
        named("Poly1305 r, in limbs", &words(&r)),
        named("Poly1305 5r, in limbs", &words(&r5)),
        named("Poly1305 accumulators, in limbs", &words(&accumulators)),
    ];
    (tag, values)
}

/// AEAD_CHACHA20_POLY1305 (RFC 8439 Section 2.8).
fn chacha_trace(key: &[u8], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Trace {
    // Section 2.6: the one-time key is the first 32 bytes of block 0.
    let block0 = chacha20_block(key, nonce, 0);
    let otk: [u8; 32] = block0[..32].try_into().unwrap();
    let mut keystream = Vec::new();
    for j in 0..plain.len().div_ceil(64) as u32 {
        keystream.extend(chacha20_block(key, nonce, 1 + j));
    }
    keystream.truncate(plain.len());
    let ciphertext: Vec<u8> = plain.iter().zip(&keystream).map(|(p, k)| p ^ k).collect();
    // Section 2.8: aad, pad16(aad), ciphertext, pad16(ciphertext), the two lengths.
    let mut mac_data = Vec::new();
    for part in [aad, &ciphertext[..]] {
        mac_data.extend_from_slice(part);
        mac_data.resize(mac_data.len().next_multiple_of(16), 0);
    }
    mac_data.extend((aad.len() as u64).to_le_bytes());
    mac_data.extend((ciphertext.len() as u64).to_le_bytes());
    let (tag, mac_values) = poly1305_trace(&otk, &mac_data);

    let mut values = vec![named("key", key), named("key stream block 0", &block0)];
    values.extend(mac_values);
    values.push(named("key stream", &keystream));
    values.push(named("plaintext", plain));
    Trace { ciphertext, tag, values, nonce_values: vec![named("nonce", nonce)] }
}

/* ---------------------------------------------------------------------------------------------
 * The keys, under one shape
 * ------------------------------------------------------------------------------------------- */

/// An AEAD key with a 12-byte nonce and a 16-byte tag, whether or not its workers are told the
/// lengths first.
trait AeadKey<const KL: usize>:
    FromKeyMaterial<KL> + AEADInPlaceEncryptionKey<KL, 12, 16> + AEADInPlaceDecryptionKey<KL, 12, 16>
{
    type Enc<'k>: AEADCipherEncryptor<12, 16, 16>
    where
        Self: 'k;
    type Dec<'k>: AEADCipherDecryptor<12, 16, 16>
    where
        Self: 'k;
    fn enc<'k>(&'k self, nonce: &[u8; 12], aad_len: usize, len: usize) -> Self::Enc<'k>;
    fn dec<'k>(&'k self, nonce: &[u8; 12], aad_len: usize, len: usize) -> Self::Dec<'k>;
    fn seal_out(&self, nonce: &[u8; 12], aad: &[u8], plain: &[u8], out: &mut [u8]) -> usize;
    fn seal_detached_out(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
        out: &mut [u8],
    ) -> (usize, [u8; 16]);
    fn open_out(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8], out: &mut [u8]) -> usize;
    fn open_detached_out(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        out: &mut [u8],
    ) -> usize;
    /// The message lengths the key takes.
    const LENGTHS: &'static [usize] = &LENGTHS;
    /// Whether each call of a worker wipes the stack it used, and not the final alone.
    const WIPES_EACH_CALL: bool = true;
    /// Whether the key's construction is run here, reported: not where it has rows of its own.
    const CONSTRUCTION_REPORTED: bool = true;
    /// Whether the mode has a final that takes the AAD after the ciphertext.
    const LATE_AAD: bool = false;
    /// That final, by value.
    fn late_aad_final(
        _dec: Self::Dec<'_>,
        _aad: &[u8],
        _tag: &[u8; 16],
        _out: &mut [u8; 16],
    ) -> Option<usize> {
        None
    }
}

macro_rules! plain_aead_key {
    ($key:ty, [$($generics:tt)*], $kl:tt, [$($bounds:tt)*], {$($more:tt)*}) => {
        impl<$($generics)*> AeadKey<$kl> for $key
        where
            $($bounds)*
        {
            $($more)*
            type Enc<'k> = <Self as AEADEncryptionKey<$kl, 12, 16, 16>>::Encryptor<'k> where Self: 'k;
            type Dec<'k> = <Self as AEADDecryptionKey<$kl, 12, 16, 16>>::Decryptor<'k> where Self: 'k;
            fn enc<'k>(&'k self, nonce: &[u8; 12], _: usize, _: usize) -> Self::Enc<'k> {
                self.create_encryptor_nonce(nonce)
            }
            fn dec<'k>(&'k self, nonce: &[u8; 12], _: usize, _: usize) -> Self::Dec<'k> {
                self.create_decryptor(nonce)
            }
            fn seal_out(&self, nonce: &[u8; 12], aad: &[u8], plain: &[u8], out: &mut [u8]) -> usize {
                self.encrypt_nonce_out(nonce, aad, plain, out).unwrap()
            }
            fn seal_detached_out(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                plain: &[u8],
                out: &mut [u8],
            ) -> (usize, [u8; 16]) {
                self.encrypt_detached_nonce_out(nonce, aad, plain, out).unwrap()
            }
            fn open_out(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8], out: &mut [u8]) -> usize {
                self.decrypt_out(nonce, aad, ct, out).unwrap()
            }
            fn open_detached_out(
                &self,
                nonce: &[u8; 12],
                aad: &[u8],
                ct: &[u8],
                tag: &[u8; 16],
                out: &mut [u8],
            ) -> usize {
                self.decrypt_detached_out(nonce, aad, ct, tag, out).unwrap()
            }
        }
    };
}

plain_aead_key!(
    BlockCipherKey<P, GCM>,
    [P, const KL: usize],
    KL,
    [P: ElectronicCodeBook<KL, 16> + KeyExpansion<KL> + ModeNames + Algorithm + Clone + 'static],
    {
        const LATE_AAD: bool = true;
        fn late_aad_final(
            dec: Self::Dec<'_>,
            aad: &[u8],
            tag: &[u8; 16],
            out: &mut [u8; 16],
        ) -> Option<usize> {
            Some(dec.do_decrypt_final_detached_late_aad_out(aad, tag, out).unwrap())
        }
    }
);
plain_aead_key!(
    BlockCipherKey<P, CCM_Packet<12, 16, 64, 100>>,
    [P, const KL: usize],
    KL,
    [P: ElectronicCodeBook<KL, 16> + KeyExpansion<KL> + ModeNames + Algorithm + Clone + 'static],
    {
        const LENGTHS: &'static [usize] = &[100];
    }
);
plain_aead_key!(ChaCha20Poly1305Key, [], 32, [], {
    const WIPES_EACH_CALL: bool = false;
    const CONSTRUCTION_REPORTED: bool = false;
});

impl<P, const KL: usize> AeadKey<KL> for BlockCipherKey<P, CCM>
where
    P: ElectronicCodeBook<KL, 16> + KeyExpansion<KL> + ModeNames + Algorithm + Clone + 'static,
{
    type Enc<'k>
        = <Self as AEADDeclaredEncryptionKey<KL, 12, 16, 16>>::Encryptor<'k>
    where
        Self: 'k;
    type Dec<'k>
        = <Self as AEADDeclaredDecryptionKey<KL, 12, 16, 16>>::Decryptor<'k>
    where
        Self: 'k;
    fn enc<'k>(&'k self, nonce: &[u8; 12], aad_len: usize, len: usize) -> Self::Enc<'k> {
        self.create_encryptor_nonce(nonce, aad_len, len).unwrap()
    }
    fn dec<'k>(&'k self, nonce: &[u8; 12], aad_len: usize, len: usize) -> Self::Dec<'k> {
        self.create_decryptor(nonce, aad_len, len).unwrap()
    }
    fn seal_out(&self, nonce: &[u8; 12], aad: &[u8], plain: &[u8], out: &mut [u8]) -> usize {
        self.encrypt_nonce_out(nonce, aad, plain, out).unwrap()
    }
    fn seal_detached_out(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
        out: &mut [u8],
    ) -> (usize, [u8; 16]) {
        self.encrypt_detached_nonce_out(nonce, aad, plain, out).unwrap()
    }
    fn open_out(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8], out: &mut [u8]) -> usize {
        self.decrypt_out(nonce, aad, ct, out).unwrap()
    }
    fn open_detached_out(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
        out: &mut [u8],
    ) -> usize {
        self.decrypt_detached_out(nonce, aad, ct, tag, out).unwrap()
    }
}

/* ---------------------------------------------------------------------------------------------
 * The rows
 * ------------------------------------------------------------------------------------------- */

/// After an operation run for the `i`th time: the search for its secrets, the search for its
/// nonce on a line of its own, and the comparison with the other run.
fn row(scan: &mut Scan, i: usize, operation: &str, trace: &Trace, extra: &Values, public: &[u8]) {
    let mut values = without(&trace.values, public);
    values.extend(extra.iter().cloned());
    scan.clean(operation, &values);
    depths(scan, &values);
    scan.pair(i, operation, public);
    let report_only = std::mem::replace(&mut scan.report_only, true);
    let of_nonce = format!("{operation}, its nonce");
    scan.clean(&of_nonce, &trace.nonce_values);
    depths(scan, &trace.nonce_values);
    scan.report_only = report_only;
}

/// With `STACK_DEPTHS` set: how far below the call the furthest word found of each value lies.
fn depths(scan: &Scan, values: &Values) {
    if std::env::var_os("STACK_DEPTHS").is_none() {
        return;
    }
    // Where each 8-byte window of the used stack first lies, lowest address first.
    let lowest = scan.buf.iter().position(|b| *b != PAINT).unwrap_or(DEPTH);
    let mut windows: HashMap<&[u8], usize> = HashMap::new();
    for at in lowest..DEPTH - PAD {
        windows.entry(&scan.buf[at..at + 8]).or_insert(at);
    }
    for (name, image) in values {
        let words = image.chunks_exact(8).filter(|w| w.iter().any(|b| *b != w[0]));
        if let Some(at) = words.filter_map(|word| windows.get(word)).min() {
            println!("       depth {name}: {}", DEPTH - PAD - at);
        }
    }
}

/// Every way of making a ChaCha20 or ChaCha20-Poly1305 key, and its copy, each returned by value
/// to a [`Slot`]: the construction runs in a wiped frame and the copy stages nothing, so these
/// rows fail the check. The `generate` rows fail over the trait's provided form, over the
/// never-inlined frame with no wipe after it, and over a wipe too small. They do not hold the
/// frame itself: with the steps inlined and no frame, ChaCha20's row passes, and
/// ChaCha20-Poly1305's on some compilers, the material drawn being zeroized when it is dropped
/// and nothing else staged.
fn chacha20_key<K: FromKeyMaterial<32> + Clone>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let mut material = Box::new(KeyMaterial::<32>::new());
    let mut rng = Box::new(FixedSeedRNG::new([0u8; 32]));
    let mut made = Slot::<Result<K, SymmetricCipherError>>::new();
    let mut copy = Slot::<K>::new();

    for i in 0..2 {
        let raw: [u8; 32] = bytes_of(&format!("{name} key {i}"), 32).try_into().unwrap();
        let values = vec![named("key", &raw)];
        *material = KeyMaterial::from_bytes_as_type(&raw, KeyType::SymmetricCipherKey).unwrap();
        let mut made_by = |scan: &mut Scan, what: &str, f: &mut dyn FnMut() -> _| {
            scan.run_into(&mut made, f);
            assert!(made.get().is_ok());
            scan.clean(&op(what), &values);
            scan.pair(i, &op(what), &[]);
            let returned = op(&format!("{what}, the key returned"));
            scan.image(i, &returned, &made.image(), &values);
        };

        made_by(scan, "from_key_material_allow_weak", &mut || {
            K::from_key_material_allow_weak(&material)
        });
        // The fixed RNG hands back its seed, so the key drawn is the same bytes.
        *rng = FixedSeedRNG::new(raw);
        made_by(scan, "generate", &mut || K::generate(&mut *rng));
        made_by(scan, "from_key_material", &mut || K::from_key_material(&material));

        let source = made.get().as_ref().unwrap();
        scan.run_into(&mut copy, || source.clone());
        scan.clean(&op("clone"), &values);
        scan.pair(i, &op("clone"), &[]);
        scan.image(i, &op("clone, the key returned"), &copy.image(), &values);
    }
}

/// An AEAD key's one-shots and the calls of its workers, at each of [`LENGTHS`].
fn aead<K: AeadKey<KL>, const KL: usize>(scan: &mut Scan, name: &str, trace_of: &TraceFn) {
    let cipher_key =
        |bytes: &[u8]| KeyMaterial::<KL>::from_bytes_as_type(bytes, KeyType::SymmetricCipherKey);
    let nonce: [u8; 12] = bytes_of(&format!("{name} nonce"), 12).try_into().unwrap();
    let aad = bytes_of(&format!("{name} aad"), 40);
    let mut material = Box::new(KeyMaterial::<KL>::new());
    // One key, made over for each run, so that both runs use it at one address.
    let mut key = Box::new(K::from_key_material(&cipher_key(&[1; KL]).unwrap()).unwrap());
    let mut tag = Box::new([0u8; 16]);
    let mut last = Box::new([0u8; 16]);
    let mut rng = Box::new(FixedSeedRNG::new(nonce));

    for &len in K::LENGTHS {
        let op = |what: &str| format!("{name} {what}, {len} bytes");
        let mut buf = vec![0u8; len].into_boxed_slice();
        let mut inline = vec![0u8; len + 16].into_boxed_slice();
        let mut pt = vec![0u8; len].into_boxed_slice();
        let mut ct = vec![0u8; len].into_boxed_slice();
        let mut sink = vec![0u8; len + 16].into_boxed_slice();
        for i in 0..2 {
            let raw = bytes_of(&format!("{name} key {i}"), KL);
            pt.copy_from_slice(&bytes_of(&format!("{name} plaintext {i}"), len));
            let trace = trace_of(&raw, &nonce, &aad, &pt);
            ct.copy_from_slice(&trace.ciphertext);
            let ct = &ct[..];
            let public = [&trace.tag[..], ct].concat();

            *material = cipher_key(&raw).unwrap();
            if len == K::LENGTHS[0] && K::CONSTRUCTION_REPORTED {
                // A block cipher key's construction wipes nothing: reported.
                let report_only = std::mem::replace(&mut scan.report_only, true);
                *key = scan.run(|| K::from_key_material(&material)).unwrap();
                let what = format!("{name} from_key_material");
                scan.clean(&what, &vec![named("key", &raw)]);
                scan.pair(i, &what, &[]);
                scan.report_only = report_only;
            } else {
                *key = K::from_key_material(&material).unwrap();
            }
            let k = &*key;
            let held = key_object_values(k);

            // In place.
            buf.copy_from_slice(&pt);
            *tag = scan.run(|| k.encrypt_detached_inplace_nonce(&nonce, &aad, &mut buf)).unwrap().1;
            assert_eq!((*tag, &buf[..]), (trace.tag, &ct[..]), "{name}: not the specification's");
            row(scan, i, &op("encrypt_detached_inplace_nonce"), &trace, &held, &public);

            buf.copy_from_slice(&pt);
            *rng = FixedSeedRNG::new(nonce);
            let drawn = scan.run(|| k.encrypt_detached_inplace(&mut *rng, &aad, &mut buf)).unwrap();
            assert_eq!((drawn.0, drawn.2, &buf[..]), (nonce, trace.tag, &ct[..]));
            row(scan, i, &op("encrypt_detached_inplace"), &trace, &held, &public);

            buf.copy_from_slice(ct);
            scan.run(|| k.decrypt_detached_inplace(&nonce, &aad, &mut buf, &tag)).unwrap();
            assert_eq!(buf[..], pt[..]);
            row(scan, i, &op("decrypt_detached_inplace"), &trace, &held, &public);

            // A tag that does not verify: what was decrypted is zeroized, and must not be left.
            let mut wrong = trace.tag;
            wrong[0] ^= 1;
            buf.copy_from_slice(ct);
            *tag = wrong;
            assert!(scan.run(|| k.decrypt_detached_inplace(&nonce, &aad, &mut buf, &tag)).is_err());
            assert_eq!(buf[..], vec![0u8; len][..], "not zeroized");
            let what = op("decrypt_detached_inplace, a tag that does not verify");
            row(scan, i, &what, &trace, &held, &[&wrong[..], ct].concat());
            *tag = trace.tag;

            // From one buffer to another: the provided one-shots, over a worker.
            assert_eq!(scan.run(|| k.seal_out(&nonce, &aad, &pt, &mut inline)), len + 16);
            assert_eq!(inline[..], [&ct[..], &trace.tag].concat()[..]);
            row(scan, i, &op("encrypt_nonce_out"), &trace, &held, &public);

            let sealed = scan.run(|| k.seal_detached_out(&nonce, &aad, &pt, &mut buf));
            assert_eq!((sealed, &buf[..]), ((len, trace.tag), &ct[..]));
            row(scan, i, &op("encrypt_detached_nonce_out"), &trace, &held, &public);

            assert_eq!(scan.run(|| k.open_out(&nonce, &aad, &inline, &mut buf)), len);
            assert_eq!(buf[..], pt[..]);
            row(scan, i, &op("decrypt_out"), &trace, &held, &public);

            assert_eq!(scan.run(|| k.open_detached_out(&nonce, &aad, ct, &tag, &mut sink)), len);
            assert_eq!(sink[..len], pt[..]);
            row(scan, i, &op("decrypt_detached_out"), &trace, &held, &public);

            // The workers, each call on its own. They sit in this frame, at the same address
            // both runs. Where the final wipes for the calls before it, what those leave is
            // reported.
            let checked = scan.report_only;
            scan.report_only = checked || !K::WIPES_EACH_CALL;
            let mut enc = scan.run(|| k.enc(&nonce, aad.len(), len));
            row(scan, i, &op("create_encryptor_nonce"), &trace, &held, &[]);
            scan.run(|| enc.do_update_aad(&aad)).unwrap();
            row(scan, i, &op("encryptor do_update_aad"), &trace, &held, &[]);
            let written = scan.run(|| enc.do_encrypt_out(&pt, &mut sink[..len])).unwrap();
            row(scan, i, &op("encryptor do_encrypt_out"), &trace, &held, &public);
            scan.report_only = checked;
            let (more, t) =
                scan.run(|| enc.finish_encrypt_detached_into(&finish_token(), &mut last)).unwrap();
            sink[written..written + more].copy_from_slice(&last[..more]);
            assert_eq!((t, &sink[..len]), (trace.tag, &ct[..]));
            row(scan, i, &op("encryptor final in place, detached"), &trace, &held, &public);

            let mut enc = k.enc(&nonce, aad.len(), len);
            enc.do_update_aad(&aad).unwrap();
            let written = enc.do_encrypt_out(&pt, &mut sink[..len]).unwrap();
            let (end, n) = scan.run(|| enc.finish_encrypt(&finish_token())).unwrap();
            sink[written..written + n].copy_from_slice(&end[..n]);
            assert_eq!(sink[..len + 16], inline[..]);
            row(scan, i, &op("encryptor final in place, inline"), &trace, &held, &public);

            scan.report_only = checked || !K::WIPES_EACH_CALL;
            let mut dec = scan.run(|| k.dec(&nonce, aad.len(), len));
            row(scan, i, &op("create_decryptor"), &trace, &held, &[]);
            scan.run(|| dec.do_update_aad(&aad)).unwrap();
            row(scan, i, &op("decryptor do_update_aad"), &trace, &held, &[]);
            let written = scan.run(|| dec.do_decrypt_out(ct, &mut sink[..len])).unwrap();
            row(scan, i, &op("decryptor do_decrypt_out"), &trace, &held, &public);
            scan.report_only = checked;
            let more = scan
                .run(|| dec.finish_decrypt_detached_into(&finish_token(), &tag, &mut last))
                .unwrap();
            sink[written..written + more].copy_from_slice(&last[..more]);
            assert_eq!(sink[..len], pt[..]);
            row(scan, i, &op("decryptor final in place, detached"), &trace, &held, &public);

            let mut dec = k.dec(&nonce, aad.len(), len);
            dec.do_update_aad(&aad).unwrap();
            let written = dec.do_decrypt_out(&inline, &mut sink).unwrap();
            let more = scan.run(|| dec.finish_decrypt_into(&finish_token(), &mut last)).unwrap();
            sink[written..written + more].copy_from_slice(&last[..more]);
            assert_eq!(sink[..len], pt[..]);
            row(scan, i, &op("decryptor final in place, inline"), &trace, &held, &public);

            // A whole message through a worker, its calls made from one frame, and a worker
            // dropped before its final: what the earlier calls left is wiped with the last.
            let (mut t, mut end) = ([0u8; 16], 0);
            scan.run(|| {
                let mut enc = k.enc(&nonce, aad.len(), len);
                enc.do_update_aad(&aad).unwrap();
                let written = enc.do_encrypt_out(&pt, &mut sink[..len]).unwrap();
                let (more, tag) =
                    enc.finish_encrypt_detached_into(&finish_token(), &mut last).unwrap();
                sink[written..written + more].copy_from_slice(&last[..more]);
                (t, end) = (tag, written + more);
            });
            assert_eq!((t, &sink[..end]), (trace.tag, &ct[..]));
            row(scan, i, &op("encryptor, a message's calls and the final"), &trace, &held, &public);

            scan.run(|| {
                let mut dec = k.dec(&nonce, aad.len(), len);
                dec.do_update_aad(&aad).unwrap();
                let written = dec.do_decrypt_out(ct, &mut sink[..len]).unwrap();
                let more =
                    dec.finish_decrypt_detached_into(&finish_token(), &tag, &mut last).unwrap();
                sink[written..written + more].copy_from_slice(&last[..more]);
                end = written + more;
            });
            assert_eq!(sink[..end], pt[..]);
            row(scan, i, &op("decryptor, a message's calls and the final"), &trace, &held, &public);

            scan.run(|| {
                let mut enc = k.enc(&nonce, aad.len(), len);
                enc.do_update_aad(&aad).unwrap();
                enc.do_encrypt_out(&pt, &mut sink[..len]).unwrap();
            });
            assert_eq!(sink[..len], ct[..]);
            row(scan, i, &op("encryptor dropped before its final"), &trace, &held, &public);

            scan.run(|| {
                let mut dec = k.dec(&nonce, aad.len(), len);
                dec.do_update_aad(&aad).unwrap();
                dec.do_decrypt_out(&inline, &mut sink).unwrap();
            });
            assert_eq!(sink[..len], pt[..]);
            row(scan, i, &op("decryptor dropped before its final"), &trace, &held, &public);

            // A worker moved into its by-value final leaves its state where it was moved
            // from: reported. The worker is made inside the call, so that the frame it is
            // moved from is among those searched.
            let report_only = std::mem::replace(&mut scan.report_only, true);
            scan.run(|| {
                let mut enc = k.enc(&nonce, aad.len(), len);
                enc.do_update_aad(&aad).unwrap();
                enc.do_encrypt_out(&pt, &mut sink[..len]).unwrap();
                t = enc.do_encrypt_final_detached().unwrap().1;
            });
            assert_eq!(t, trace.tag);
            let what = op("encryptor, a message's calls and do_encrypt_final_detached (by value)");
            row(scan, i, &what, &trace, &held, &public);

            scan.run(|| {
                let mut dec = k.dec(&nonce, aad.len(), len);
                dec.do_update_aad(&aad).unwrap();
                dec.do_decrypt_out(ct, &mut sink[..len]).unwrap();
                dec.do_decrypt_final_detached(&tag).unwrap();
            });
            let what = op("decryptor, a message's calls and do_decrypt_final_detached (by value)");
            row(scan, i, &what, &trace, &held, &public);
            scan.report_only = report_only;

            // GCM's final with the AAD given after the ciphertext (CMS AuthEnvelopedData).
            if K::LATE_AAD {
                let mut dec = k.dec(&nonce, aad.len(), len);
                let written = dec.do_decrypt_out(ct, &mut sink[..len]).unwrap();
                let (aad_late, tag_late, end) = (&aad[..], &*tag, &mut *last);
                if let Some(more) =
                    scan.run(move || K::late_aad_final(dec, aad_late, tag_late, end))
                {
                    sink[written..written + more].copy_from_slice(&last[..more]);
                    assert_eq!(sink[..len], pt[..]);
                    row(
                        scan,
                        i,
                        &op("decryptor final by value, AAD given late"),
                        &trace,
                        &held,
                        &public,
                    );
                }
            }
        }
    }
}

/// GMAC (SP 800-38D Section 3: GCM over additional data alone): the one-shots.
fn gmac<K, P, const KL: usize>(scan: &mut Scan, name: &str)
where
    K: FromKeyMaterial<KL> + NonceMACGenerationKey<12, 16> + NonceMACVerificationKey<12, 16>,
    P: KeyExpansion<KL> + BlockPermutation<16>,
{
    let mac_key = |bytes: &[u8]| KeyMaterial::<KL>::from_bytes_as_type(bytes, KeyType::MACKey);
    let nonce: [u8; 12] = bytes_of(&format!("{name} nonce"), 12).try_into().unwrap();
    let mut key = Box::new(K::from_key_material(&mac_key(&[1; KL]).unwrap()).unwrap());
    let mut tag = Box::new([0u8; 16]);
    let mut data = vec![0u8; 100].into_boxed_slice();
    for i in 0..2 {
        let raw = bytes_of(&format!("{name} key {i}"), KL);
        data.copy_from_slice(&bytes_of(&format!("{name} data {i}"), 100));
        let trace = gcm_trace::<P, KL>(&raw, &nonce, &data, &[]);
        *key = K::from_key_material(&mac_key(&raw).unwrap()).unwrap();
        let k = &*key;
        let mut held = key_object_values(k);
        held.push(named("data", &data));

        assert_eq!(scan.run(|| k.mac_nonce_out(&nonce, &data, &mut tag)), 16);
        assert_eq!(*tag, trace.tag, "{name}: not SP 800-38D's tag");
        row(scan, i, &format!("{name} mac_nonce_out"), &trace, &held, &tag[..]);
        scan.run(|| k.verify(&nonce, &data, &tag)).unwrap();
        row(scan, i, &format!("{name} verify"), &trace, &held, &[]);
    }
}

/// CMAC (SP 800-38B): the one-shots. Searched for: the key, `CIPH_K(0^b)` from which the
/// subkeys are made (Section 6.1 step 1), and the chaining value after each block but the last
/// (Section 6.2 step 6).
fn cmac<K, P, const KL: usize>(scan: &mut Scan, name: &str)
where
    K: FromKeyMaterial<KL> + MACGenerationKey<16> + MACVerificationKey<16>,
    P: KeyExpansion<KL> + BlockPermutation<16>,
{
    let mac_key = |bytes: &[u8]| KeyMaterial::<KL>::from_bytes_as_type(bytes, KeyType::MACKey);
    let mut key = Box::new(K::from_key_material(&mac_key(&[1; KL]).unwrap()).unwrap());
    let mut tag = Box::new([0u8; 16]);
    let mut data = vec![0u8; 100].into_boxed_slice();
    for i in 0..2 {
        let raw = bytes_of(&format!("{name} key {i}"), KL);
        data.copy_from_slice(&bytes_of(&format!("{name} data {i}"), 100));
        let ciph = permutation::<P, KL>(&raw);
        let (mut c, mut chain) = ([0u8; 16], Vec::new());
        for block in data[..96].chunks(16) {
            c = ciph(&std::array::from_fn(|j| c[j] ^ block[j]));
            chain.extend(c);
        }
        *key = K::from_key_material(&mac_key(&raw).unwrap()).unwrap();
        let k = &*key;
        let trace = Trace {
            ciphertext: Vec::new(),
            tag: [0; 16],
            values: vec![
                named("key", &raw),
                named("CIPH_K(0)", &ciph(&[0u8; 16])),
                named("CMAC C_i", &chain),
                named("data", &data),
            ],
            nonce_values: Vec::new(),
        };
        let held = key_object_values(k);

        assert_eq!(scan.run(|| k.mac_out(&data, &mut tag)), 16);
        row(scan, i, &format!("{name} mac_out"), &trace, &held, &tag[..]);
        scan.run(|| k.verify(&data, &tag)).unwrap();
        row(scan, i, &format!("{name} verify"), &trace, &held, &[]);
    }
}

/// Poly1305 on its own: the key's making and its move into a worker, an update and the final.
fn poly1305(scan: &mut Scan) {
    let mut key = Box::new([0u8; 32]);
    let mut tag = Box::new([0u8; 16]);
    let mut data = vec![0u8; 100].into_boxed_slice();
    for i in 0..2 {
        key.copy_from_slice(&bytes_of(&format!("Poly1305 key {i}"), 32));
        data.copy_from_slice(&bytes_of(&format!("Poly1305 data {i}"), 100));
        let (expected, mut values) = poly1305_trace(&key, &data);
        values.push(named("data", &data));
        let trace = Trace { ciphertext: vec![], tag: expected, values, nonce_values: vec![] };

        let mut generator = scan.run(|| key_from_bytes(&key).into_generator());
        row(scan, i, "Poly1305 key_from_bytes and into_generator", &trace, &vec![], &[]);
        scan.run(|| generator.do_update(&data));
        row(scan, i, "Poly1305 do_update", &trace, &vec![], &[]);
        assert_eq!(scan.run(|| generator.finish_mac_into(&finish_token(), &mut tag)), 16);
        assert_eq!(*tag, expected, "not RFC 8439's tag");
        row(scan, i, "Poly1305 final in place", &trace, &vec![], &tag[..]);
    }
}
