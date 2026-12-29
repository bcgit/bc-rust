//! The GCM split-input driver: the reference, the split feeds in both directions, the negative
//! cases and the single-shot check, generic over the permutation. `aes_gcm_split_input_tests.rs`
//! describes the families and what each check demands; `sm4_gcm_split_input_tests.rs` runs the
//! same over SM4. Included by path, beside `split_input.rs` and `engine_pins.rs`.
//!
//! Each entry point appends the reference's output for every message, ciphertext then tag, each
//! with its length before it, to `transcript`, for a caller that pins it.

use crate::engine_pins::record;
use crate::split_input::{self, Lcg, Split, first_difference, pieces};
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    AEADDecryptMode, AEADEncryptMode, AEADInPlaceDecryptMode, AEADInPlaceEncryptMode,
    ElectronicCodeBook, Mode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::modes::{GCM, GCM_NONCE_LEN};

pub const TAG_LEN: usize = 16;
pub type Tag = [u8; TAG_LEN];
type Nonce = [u8; GCM_NONCE_LEN];

/// The large message lengths: 128 KiB, and 128 KiB plus seven, not a block multiple.
pub const LARGE: [usize; 2] = [131072, 131079];

/// The reference: the whole message in one call on a worker over `R`.
fn reference<const K: usize, R>(
    state: &<GCM as Mode<R>>::KeyState,
    nonce: &Nonce,
    aad: &[u8],
    pt: &[u8],
) -> (Vec<u8>, Tag)
where
    GCM: AEADEncryptMode<R, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let mut enc =
        <GCM as AEADEncryptMode<R, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>>::encrypt_init_nonce(
            state, nonce,
        );
    enc.do_update_aad(aad).unwrap();
    let mut ct = vec![0u8; pt.len()];
    let written = enc.do_encrypt_out(pt, &mut ct).unwrap();
    let (last, tag) = enc.do_encrypt_final_detached().unwrap();
    ct.truncate(written);
    ct.extend_from_slice(&last);
    (ct, tag)
}

/// One message and the ways its AAD is fed.
struct Message<'a> {
    ctx: String,
    nonce: Nonce,
    aad: &'a [u8],
    aad_split: &'a Split,
    pt: &'a [u8],
    ct: &'a [u8],
    tag: Tag,
}

/// Output of `call`, checked against the length promised for it; a buffer longer than the promise,
/// so that output past the reported count would not be read.
fn checked_call(
    promised: usize,
    call: impl FnOnce(&mut [u8]) -> Result<usize, SymmetricCipherError>,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; promised + 32];
    let written = call(&mut out).map_err(|e| format!("error {e:?}"))?;
    if written != promised {
        return Err(format!("wrote {written} where the out-len method promised {promised}"));
    }
    out.truncate(written);
    Ok(out)
}

fn encrypt_split<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    m: &Message,
    split: &Split,
) -> Result<(Vec<u8>, Tag), String>
where
    GCM: AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let mut enc =
        <GCM as AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>>::encrypt_init_nonce(
            state, &m.nonce,
        );
    for piece in pieces(m.aad, m.aad_split) {
        enc.do_update_aad(piece).map_err(|e| format!("AAD error {e:?}"))?;
    }
    let mut ct = Vec::with_capacity(m.pt.len());
    for piece in pieces(m.pt, split) {
        let promised = enc.do_encrypt_out_len(piece.len());
        ct.extend(checked_call(promised, |out| enc.do_encrypt_out(piece, out))?);
    }
    let (last, tag) = enc.do_encrypt_final_detached().map_err(|e| format!("final {e:?}"))?;
    ct.extend_from_slice(&last);
    Ok((ct, tag))
}

/// Decrypts `ct` fed by `split`, with the tag detached.
fn decrypt_detached<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    m: &Message,
    ct: &[u8],
    tag: &Tag,
    split: &Split,
) -> Result<Vec<u8>, String>
where
    GCM: AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let mut dec = <GCM as AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>>::decrypt_init(
        state, &m.nonce,
    );
    for piece in pieces(m.aad, m.aad_split) {
        dec.do_update_aad(piece).map_err(|e| format!("AAD error {e:?}"))?;
    }
    let mut pt = Vec::with_capacity(ct.len());
    for piece in pieces(ct, split) {
        let promised = dec.do_decrypt_out_len(piece.len());
        pt.extend(checked_call(promised, |out| dec.do_decrypt_out(piece, out))?);
    }
    let last = dec.do_decrypt_final_detached(tag).map_err(|e| format!("final {e:?}"))?;
    pt.extend_from_slice(&last);
    Ok(pt)
}

/// Decrypts `stream`, the ciphertext with the tag after it, fed by `split`.
fn decrypt_inline<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    m: &Message,
    stream: &[u8],
    split: &Split,
) -> Result<Vec<u8>, String>
where
    GCM: AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let mut dec = <GCM as AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>>::decrypt_init(
        state, &m.nonce,
    );
    for piece in pieces(m.aad, m.aad_split) {
        dec.do_update_aad(piece).map_err(|e| format!("AAD error {e:?}"))?;
    }
    let mut pt = Vec::with_capacity(stream.len());
    for piece in pieces(stream, split) {
        let promised = dec.do_decrypt_out_len(piece.len());
        pt.extend(checked_call(promised, |out| dec.do_decrypt_out(piece, out))?);
    }
    let last = dec.do_decrypt_final().map_err(|e| format!("final {e:?}"))?;
    pt.extend_from_slice(&last);
    Ok(pt)
}

/// Fails with the context, direction, split and first differing offset.
fn check(m: &Message, direction: &str, split: &Split, got: Result<Vec<u8>, String>, want: &[u8]) {
    match got {
        Ok(out) => {
            if let Some(at) = first_difference(&out, want) {
                panic!(
                    "{} {direction} {} {:?}: output differs at offset {at} (lengths {} and {})",
                    m.ctx,
                    split.family,
                    split.pieces,
                    out.len(),
                    want.len()
                );
            }
        }
        Err(e) => panic!("{} {direction} {} {:?}: {e}", m.ctx, split.family, split.pieces),
    }
}

/// Runs every split of `splits` (over the message) and `inline_splits` (over the message and its
/// tag) through encryption and both decryptions.
fn run_splits<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    m: &Message,
    splits: &[Split],
    inline_splits: &[Split],
) where
    GCM: AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    for split in splits {
        match encrypt_split::<K, P>(state, m, split) {
            Ok((ct, tag)) => {
                check(m, "encrypt", split, Ok(ct), m.ct);
                assert_eq!(
                    tag, m.tag,
                    "{} encrypt {} {:?}: tag",
                    m.ctx, split.family, split.pieces
                );
            }
            Err(e) => panic!("{} encrypt {} {:?}: {e}", m.ctx, split.family, split.pieces),
        }
        let got = decrypt_detached::<K, P>(state, m, m.ct, &m.tag, split);
        check(m, "decrypt-detached", split, got, m.pt);
    }
    let mut stream = m.ct.to_vec();
    stream.extend_from_slice(&m.tag);
    for split in inline_splits {
        let got = decrypt_inline::<K, P>(state, m, &stream, split);
        check(m, "decrypt-inline", split, got, m.pt);
    }
}

/// A one-bit change to the first, middle and last ciphertext byte and to the tag, each under
/// three splits, must fail the tag check, detached and inline, and do nothing else.
fn run_negative<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    m: &Message,
    splits: &[Split; 3],
) where
    GCM: AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let n = m.ct.len();
    let mut targets: Vec<usize> = if n == 0 { vec![] } else { vec![0, n / 2, n - 1] };
    targets.extend([n, n + TAG_LEN / 2, n + TAG_LEN - 1]);
    for at in targets {
        let mut stream = m.ct.to_vec();
        stream.extend_from_slice(&m.tag);
        stream[at] ^= 0x10;
        let (ct, tag) = stream.split_at(n);
        let tag: Tag = tag.try_into().unwrap();
        for split in splits {
            let detached = decrypt_detached::<K, P>(state, m, ct, &tag, split);
            let inline_split = Split {
                family: split.family,
                pieces: {
                    let mut p = split.pieces.clone();
                    *p.last_mut().unwrap() += TAG_LEN;
                    p
                },
            };
            let inline = decrypt_inline::<K, P>(state, m, &stream, &inline_split);
            for (form, got) in [("detached", detached), ("inline", inline)] {
                assert_eq!(
                    got,
                    Err(format!("final {:?}", SymmetricCipherError::AEADTagCheckFailed)),
                    "{} decrypt-{form} with byte {at} flipped, {} {:?}: must fail the tag check",
                    m.ctx,
                    split.family,
                    split.pieces
                );
            }
        }
    }
}

/// The ways AAD of `len` bytes is fed: one call (empty calls when there is none), and one byte,
/// then the rest, then with empty calls between its pieces.
fn aad_splits(len: usize) -> Vec<Split> {
    if len == 0 {
        return vec![
            Split { family: "aad", pieces: vec![0] },
            Split { family: "aad", pieces: vec![0, 0, 0] },
        ];
    }
    vec![
        Split { family: "aad", pieces: vec![1, len - 1] },
        Split { family: "aad", pieces: vec![0, 1, 0, len - 1, 0] },
    ]
}

/// The key, nonce and test messages for one key size, from `seed`.
fn setup<const K: usize, R, P>(
    seed: u64,
) -> (Lcg, <GCM as Mode<R>>::KeyState, <GCM as Mode<P>>::KeyState, Nonce)
where
    R: ElectronicCodeBook<K, 16>,
    P: ElectronicCodeBook<K, 16>,
    GCM: Mode<R> + Mode<P>,
{
    let mut rng = Lcg(seed);
    let key =
        KeyMaterial::<K>::from_bytes_as_type(&rng.bytes(K), KeyType::SymmetricCipherKey).unwrap();
    let strength = SecurityStrength::from_bytes(K);
    let reference = <GCM as Mode<R>>::key_state(R::new(&key).unwrap(), strength);
    let under_test = <GCM as Mode<P>>::key_state(P::new(&key).unwrap(), strength);
    let nonce: Nonce = rng.bytes(GCM_NONCE_LEN).try_into().unwrap();
    (rng, reference, under_test, nonce)
}

/// The large messages under the large families and the tag hold-back splits, with each AAD.
/// `pinned` is the reference tag and first and last 16 ciphertext bytes of the first of
/// `lengths` with no AAD, taken on c8a4147e.
pub fn large<const K: usize, R, P>(
    seed: u64,
    lengths: &[usize],
    pinned: (Tag, [u8; 16], [u8; 16]),
    transcript: &mut Vec<u8>,
) where
    R: ElectronicCodeBook<K, 16>,
    P: ElectronicCodeBook<K, 16>,
    GCM: AEADEncryptMode<R, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let (mut rng, ref_state, state, nonce) = setup::<K, R, P>(seed);
    for &len in lengths {
        let pt = rng.bytes(len);
        for aad_len in [0, 13, 37] {
            let aad = rng.bytes(aad_len);
            let (ct, tag) = reference::<K, R>(&ref_state, &nonce, &aad, &pt);
            record(transcript, &ct);
            record(transcript, &tag);
            if len == lengths[0] && aad_len == 0 {
                let first: [u8; 16] = ct[..16].try_into().unwrap();
                let last: [u8; 16] = ct[len - 16..].try_into().unwrap();
                assert_eq!(
                    (tag, first, last),
                    pinned,
                    "{} reference moved",
                    core::any::type_name::<R>()
                );
            }
            let splits = split_input::large(len, seed ^ len as u64, 32);
            let mut inline_splits = split_input::large(len + TAG_LEN, seed ^ len as u64, 32);
            inline_splits.extend(split_input::tag_hold_back(len, TAG_LEN));
            for aad_split in aad_splits(aad_len) {
                let m = Message {
                    ctx: format!(
                        "{} len={len} aad={aad_len} aad_pieces={:?}",
                        core::any::type_name::<P>(),
                        aad_split.pieces
                    ),
                    nonce,
                    aad: &aad,
                    aad_split: &aad_split,
                    pt: &pt,
                    ct: &ct,
                    tag,
                };
                run_splits::<K, P>(&state, &m, &splits, &inline_splits);
                let three =
                    [splits[5].clone(), splits[splits.len() - 1].clone(), splits[60].clone()];
                run_negative::<K, P>(&state, &m, &three);
            }
        }
    }
}

/// Long AAD fed unevenly: 4103 and 16391 bytes of AAD (not block multiples, and crossing the
/// four-, eight- and sixteen-block folds) under the large families, with a 37-byte message and
/// with an empty one, the message fed whole and, for decryption, with its tag inline.
pub fn long_aad<const K: usize, R, P>(seed: u64, transcript: &mut Vec<u8>)
where
    R: ElectronicCodeBook<K, 16>,
    P: ElectronicCodeBook<K, 16>,
    GCM: AEADEncryptMode<R, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let (mut rng, ref_state, state, nonce) = setup::<K, R, P>(seed);
    for aad_len in [4103, 16391] {
        let aad = rng.bytes(aad_len);
        for pt_len in [0, 37] {
            let pt = rng.bytes(pt_len);
            let (ct, tag) = reference::<K, R>(&ref_state, &nonce, &aad, &pt);
            record(transcript, &ct);
            record(transcript, &tag);
            let whole = [Split { family: "whole", pieces: vec![pt_len] }];
            let whole_inline = [Split { family: "whole", pieces: vec![pt_len + TAG_LEN] }];
            for aad_split in split_input::large(aad_len, seed ^ aad_len as u64, 8) {
                let m = Message {
                    ctx: format!(
                        "{} len={pt_len} aad={aad_len} aad {} {:?}",
                        core::any::type_name::<P>(),
                        aad_split.family,
                        aad_split.pieces
                    ),
                    nonce,
                    aad: &aad,
                    aad_split: &aad_split,
                    pt: &pt,
                    ct: &ct,
                    tag,
                };
                run_splits::<K, P>(&state, &m, &whole, &whole_inline);
            }
        }
    }
}

/// Every length 0..=64 under every two-way split, and 0..=33 under every three-way split, with
/// and without AAD (an empty message with AAD is GMAC's shape).
pub fn small<const K: usize, R, P>(seed: u64, transcript: &mut Vec<u8>)
where
    R: ElectronicCodeBook<K, 16>,
    P: ElectronicCodeBook<K, 16>,
    GCM: AEADEncryptMode<R, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let (mut rng, ref_state, state, nonce) = setup::<K, R, P>(seed);
    for len in 0..=64 {
        let pt = rng.bytes(len);
        for aad_len in [0, 13] {
            let aad = rng.bytes(aad_len);
            let (ct, tag) = reference::<K, R>(&ref_state, &nonce, &aad, &pt);
            record(transcript, &ct);
            record(transcript, &tag);
            let mut splits = split_input::two_way(len);
            let mut inline_splits = split_input::two_way(len + TAG_LEN);
            inline_splits.extend(split_input::tag_hold_back(len, TAG_LEN));
            if len <= 33 {
                splits.extend(split_input::three_way(len));
                inline_splits.extend(split_input::three_way(len + TAG_LEN));
            }
            for aad_split in aad_splits(aad_len) {
                let m = Message {
                    ctx: format!(
                        "{} len={len} aad={aad_len} aad_pieces={:?}",
                        core::any::type_name::<P>(),
                        aad_split.pieces
                    ),
                    nonce,
                    aad: &aad,
                    aad_split: &aad_split,
                    pt: &pt,
                    ct: &ct,
                    tag,
                };
                run_splits::<K, P>(&state, &m, &splits, &inline_splits);
                let three = [splits[0].clone(), splits[len / 2].clone(), splits[len].clone()];
                run_negative::<K, P>(&state, &m, &three);
            }
        }
    }
}

/// The in-place single-shot calls at every length 0..=300 and the large ones, with and without
/// AAD, both directions, against the reference.
pub fn single_shot<const K: usize, R, P>(seed: u64, transcript: &mut Vec<u8>)
where
    R: ElectronicCodeBook<K, 16>,
    P: ElectronicCodeBook<K, 16>,
    GCM: AEADEncryptMode<R, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADInPlaceEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>
        + AEADInPlaceDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>,
{
    let (mut rng, ref_state, state, nonce) = setup::<K, R, P>(seed);
    for len in (0..=300).chain(LARGE) {
        let pt = rng.bytes(len);
        for aad_len in [0, 13] {
            let aad = rng.bytes(aad_len);
            let ctx =
                format!("{} single-shot len={len} aad={aad_len}", core::any::type_name::<P>());
            let (ct, tag) = reference::<K, R>(&ref_state, &nonce, &aad, &pt);
            record(transcript, &ct);
            record(transcript, &tag);
            let mut buf = pt.clone();
            let (written, got_tag) = <GCM as AEADInPlaceEncryptMode<
                P,
                K,
                GCM_NONCE_LEN,
                TAG_LEN,
            >>::encrypt_detached_inplace_nonce(
                &state, &nonce, &aad, &mut buf
            )
            .unwrap();
            assert_eq!(written, len, "{ctx}: encrypt count");
            assert_eq!(first_difference(&buf, &ct), None, "{ctx}: ciphertext");
            assert_eq!(got_tag, tag, "{ctx}: tag");
            let written =
                <GCM as AEADInPlaceDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>>::decrypt_detached_inplace(
                    &state, &nonce, &aad, &mut buf, &tag,
                )
                .unwrap();
            assert_eq!(written, len, "{ctx}: decrypt count");
            assert_eq!(first_difference(&buf, &pt), None, "{ctx}: plaintext");
        }
    }
}
