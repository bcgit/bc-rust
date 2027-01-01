//! Argon2id (bouncycastle_digest::argon2): a derivation on the calling thread, in lent and in
//! allocated working memory, and one on several threads, whose stacks are searched as the
//! caller's is.
//!
//! What is searched for is computed here from RFC 9106, over the crate's BLAKE2b-512: the
//! password and the secret value, `H_0`, every `V_i` of `H'`, every block of the memory, and the
//! `R`, `Q` and `Z` of the compressions that made it. The memory is kept as the matrix of Section
//! 3.2, where the library keeps it by slices.
//!
//! A worker's stack is reached through the allocator of thread stacks: glibc keeps the stack of a
//! thread that has ended and gives it to the next that asks for its size, with the 16 KiB nearest
//! the thread's start as they were left. So [`on_stacks`] runs threads, all alive at once, over
//! what the workers left. Its control is a key left in a frame of a thread, which must be found;
//! where stacks are not handed on, that fails.

use super::{PAINT, Scan, Values, black_box, blocks, bytes_of, leak, named};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
use bouncycastle_digest::blake2::BLAKE2b_512;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::Barrier;

/// The tag is as long as BLAKE2b-512's digest, so that no other length of BLAKE2b is needed here.
const TAG_LEN: usize = 64;

type Words = [u64; 128];

fn h64(parts: &[&[u8]], what: &str, values: &mut Values) -> Vec<u8> {
    let digest = BLAKE2b_512::hash(&parts.concat());
    values.push(named(what, &digest));
    digest
}

/// `H'^(1024)` (Section 3.3).
fn h_prime_1024(a: &[u8], what: &str, values: &mut Values) -> Words {
    let mut out = Vec::new();
    let mut v = h64(&[&1024u32.to_le_bytes(), a], what, values);
    for _ in 1..31 {
        out.extend_from_slice(&v[..32]);
        v = h64(&[&v], what, values);
    }
    out.extend_from_slice(&v);
    std::array::from_fn(|i| u64::from_le_bytes(out[8 * i..8 * i + 8].try_into().unwrap()))
}

/// Section 3.6's P over the words of `z` that `at` names.
fn p(z: &mut Words, at: [usize; 16]) {
    let trunc = |x: u64| x & 0xffff_ffff;
    let f = |x: u64, y: u64| x.wrapping_add(y).wrapping_add((trunc(x) * trunc(y)).wrapping_mul(2));
    for [a, b, c, d] in [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ] {
        let [a, b, c, d] = [at[a], at[b], at[c], at[d]];
        for (r_d, r_b) in [(32, 24), (16, 63)] {
            z[a] = f(z[a], z[b]);
            z[d] = (z[d] ^ z[a]).rotate_right(r_d);
            z[c] = f(z[c], z[d]);
            z[b] = (z[b] ^ z[c]).rotate_right(r_b);
        }
    }
}

fn image(words: &Words) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Section 3.5's G, its steps to `trace`.
fn g(x: &Words, y: &Words, trace: &mut Option<&mut Values>) -> Words {
    let r: Words = std::array::from_fn(|i| x[i] ^ y[i]);
    let mut z = r;
    let mut note = |name: &str, words: &Words| {
        if let Some(values) = trace {
            values.push(named(name, &image(words)));
        }
    };
    note("an R", &r);
    (0..8).for_each(|row| p(&mut z, std::array::from_fn(|i| 16 * row + i)));
    note("a Q", &z);
    (0..8).for_each(|col| p(&mut z, std::array::from_fn(|i| 16 * (i / 2) + 2 * col + i % 2)));
    note("a Z", &z);
    std::array::from_fn(|i| z[i] ^ r[i])
}

/// Section 3.2: the tag, and every value on the way to it.
fn trace(params: &Argon2Params, password: &[u8], salt: &[u8], secret: &[u8]) -> (Vec<u8>, Values) {
    let (m, t, lanes) = (params.m(), params.t(), params.p() as usize);
    let mut values = vec![named("password", password), named("secret value", secret)];
    let le = |x: usize| (x as u32).to_le_bytes();
    let head = [params.p(), TAG_LEN as u32, m, t, 0x13, 2].map(u32::to_le_bytes).concat();
    let (pl, sl, kl, xl) = (le(password.len()), le(salt.len()), le(secret.len()), le(0));
    let h_0 = h64(&[&head, &pl, password, &sl, salt, &kl, secret, &xl], "H_0", &mut values);
    let segment = m as usize / (4 * lanes);
    let q = 4 * segment;
    let mut b = vec![vec![[0u64; 128]; q]; lanes];
    for (i, lane) in b.iter_mut().enumerate() {
        for j in 0..2 {
            lane[j] = h_prime_1024(&[&h_0[..], &le(j), &le(i)].concat(), "a V_i", &mut values);
            values.push(named("a starting block", &image(&lane[j])));
        }
    }
    for pass in 0..t as usize {
        for (slice, i) in (0..4).flat_map(|s| (0..lanes).map(move |i| (s, i))) {
            for j in slice * segment..(slice + 1) * segment {
                if pass == 0 && j < 2 {
                    continue;
                }
                let index = j % segment;
                let previous = b[i][(j + q - 1) % q];
                let x = if pass == 0 && slice < 2 {
                    let mut z = [0u64; 128];
                    let counter = index / 128 + 1;
                    for (z, v) in
                        z.iter_mut().zip([pass, i, slice, q * lanes, t as usize, 2, counter])
                    {
                        *z = v as u64;
                    }
                    let inner = g(&[0; 128], &z, &mut None);
                    g(&[0; 128], &inner, &mut None)[index % 128]
                } else {
                    previous[0]
                };
                let (j_1, j_2) = (x & 0xffff_ffff, x >> 32);
                let l = if pass == 0 && slice == 0 { i } else { j_2 as usize % lanes };
                // W as a list, oldest first.
                let first = if pass == 0 { 0 } else { (slice + 1) * segment };
                let finished = if pass == 0 { slice } else { 3 } * segment;
                let mut w: Vec<usize> = (0..finished).map(|n| (first + n) % q).collect();
                if l == i {
                    w.extend(slice * segment..j);
                }
                if l == i || index == 0 {
                    w.pop();
                }
                let y = (w.len() as u64 * ((j_1 * j_1) >> 32)) >> 32;
                let z = w[w.len() - 1 - y as usize];
                let new = g(&previous, &b[l][z], &mut Some(&mut values));
                for (b, new) in b[i][j].iter_mut().zip(new) {
                    *b = if pass == 0 { new } else { *b ^ new };
                }
                values.push(named("a block", &image(&b[i][j])));
            }
        }
    }
    let c: Words = std::array::from_fn(|n| b.iter().fold(0, |c, lane| c ^ lane[q - 1][n]));
    values.push(named("C", &image(&c)));
    let tag = BLAKE2b_512::hash(&[&le(TAG_LEN)[..], &image(&c)].concat());
    (tag, values)
}

/// How many threads [`on_stacks`] runs: more than there are workers, so that each worker's
/// stack is had by one.
const STACKS: usize = 8;
/// How much of a thread's stack is looked at, and how far below the frame that looks.
const WORKER_DEPTH: usize = 12 * 1024;

/// The `WORKER_DEPTH` bytes below this frame of each of [`STACKS`] threads alive at once, which are
/// then overwritten with the paint.
fn on_stacks() -> Vec<Vec<u8>> {
    let all = Barrier::new(STACKS);
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..STACKS)
            .map(|_| {
                let mut buf = vec![0u8; WORKER_DEPTH];
                let all = &all;
                scope.spawn(move || {
                    copy_below(&mut buf);
                    paint_below();
                    all.wait();
                    buf
                })
            })
            .collect();
        threads.into_iter().map(|thread| thread.join().unwrap()).collect()
    })
}

#[inline(never)]
fn copy_below(buf: &mut [u8]) {
    let marker = 0u8;
    let base = (black_box(&raw const marker as usize) & !15) - WORKER_DEPTH;
    for (i, b) in buf.iter_mut().enumerate() {
        // SAFETY: as `snapshot`'s in the parent module: the stack below the current frame, which
        // no live object owns and, in a thread's stack of 2 MiB, is mapped.
        *b = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
}

#[inline(never)]
fn paint_below() {
    let mut frame = [PAINT; WORKER_DEPTH + 1024];
    black_box(&mut frame);
}

/// The control's leak, far enough below the thread's first frames that the thread which then
/// looks does not run over it.
#[inline(never)]
fn leak_deeper(key: &[u8; 32]) {
    let mut pad = [0u8; 1024];
    black_box(&mut pad);
    leak(key);
}

/// Which of `values` have a word in `stacks`.
fn found_in(stacks: &[Vec<u8>], values: &Values) -> Vec<String> {
    let windows: HashSet<&[u8]> = stacks.iter().flat_map(|stack| stack.windows(8)).collect();
    let mut found: Vec<String> = values
        .iter()
        .filter(|(_, image)| {
            image.chunks_exact(8).any(|w| w.iter().any(|b| *b != w[0]) && windows.contains(w))
        })
        .map(|(name, _)| name.clone())
        .collect();
    found.dedup();
    found
}

pub(crate) fn run(scan: &mut Scan) {
    // The control of the workers' rows.
    let key: [u8; 32] = bytes_of("Argon2id control", 32).try_into().unwrap();
    on_stacks();
    std::thread::scope(|scope| (0..3).for_each(|_| drop(scope.spawn(|| leak_deeper(&key)))));
    let what = "control, a copy of a key left in a frame of a thread";
    if found_in(&on_stacks(), &vec![named("key", &key)]).is_empty() {
        println!("FAIL {what}: not found, so a worker that leaves nothing proves nothing");
        scan.failures += 1;
    } else {
        println!("ok   {what}: found");
    }

    let mut password = Box::new(KeyMaterial::<48>::new());
    let mut secret = Box::new(KeyMaterial::<32>::new());
    let mut tag = Box::new(KeyMaterial::<TAG_LEN>::new());
    let salt = [0x5A; 16];
    for (m, t, p) in [(8, 2, 1), (48, 2, 4)] {
        let params = Argon2Params::new(m, t, p).unwrap();
        let mut work = vec![0u8; params.work_len()];
        for run in 0..2 {
            let [pw, k] = [("password", 48), ("secret", 32)]
                .map(|(what, len)| bytes_of(&format!("Argon2id {what} {run}"), len));
            password.set_bytes_as_type(&pw, KeyType::Unknown).unwrap();
            secret.set_bytes_as_type(&k, KeyType::MACKey).unwrap();
            let (expected, values) = trace(&params, &pw, &salt, &k);
            let argon2 = Argon2id::new(params).with_secret(&*secret).unwrap();
            let op = |what: &str| format!("Argon2id m={m} t={t} p={p}, {what}");

            let what = op("derive_key_with_memory_out");
            scan.run(|| {
                argon2
                    .derive_key_with_memory_out(&*password, &salt, TAG_LEN, &mut work, &mut *tag)
                    .unwrap()
            });
            assert_eq!(tag.ref_to_bytes(), expected, "not Argon2id's tag");
            scan.clean(&what, &values);
            scan.pair(run, &what, &expected);

            // In a static block: the system allocator's own frames, which lie above what the
            // derivation wipes, are not the same in two runs.
            let what = op("derive_key_out");
            blocks::lend(true);
            scan.run(|| argon2.derive_key_out(&*password, &salt, TAG_LEN, &mut *tag).unwrap());
            blocks::lend(false);
            assert_eq!(tag.ref_to_bytes(), expected, "not Argon2id's tag");
            scan.clean(&what, &values);
            scan.pair(run, &what, &expected);

            if p == 1 {
                continue;
            }
            // On four threads the caller's stack is searched and not compared: it holds the
            // handles of the threads, which no two runs share.
            let what = op("four threads");
            let argon2 = argon2.with_max_threads(NonZeroUsize::new(4).unwrap());
            on_stacks();
            // Until a worker has had a lane to work on: the caller may take them all.
            let stacks = (0..100).find_map(|_| {
                scan.run(|| {
                    argon2
                        .derive_key_with_memory_out(
                            &*password, &salt, TAG_LEN, &mut work, &mut *tag,
                        )
                        .unwrap()
                });
                assert_eq!(tag.ref_to_bytes(), expected, "not Argon2id's tag");
                let stacks = on_stacks();
                // Its wipe, or without one the blocks it left: a thread given no lane uses less.
                let used = |stack: &Vec<u8>| {
                    stack[..WORKER_DEPTH - 2048].iter().any(|b| *b != PAINT && *b != 0)
                        || stack.windows(1024).any(|w| w.iter().all(|b| *b == 0))
                };
                stacks.iter().any(used).then_some(stacks)
            });
            scan.clean(&what, &values);
            let what = op("four threads, the workers' stacks");
            let found = match &stacks {
                Some(stacks) => found_in(stacks, &values),
                None => vec!["no worker had a lane".to_string()],
            };
            if found.is_empty() {
                println!("ok   {what}: none of its secrets");
            } else {
                println!("FAIL {what}: {}", found.join(", "));
                scan.failures += 1;
            }
        }
    }
}
