//! What cSHAKE, KMAC and KMACXOF (bouncycastle_digest::sha3, NIST SP 800-185) leave on the dead
//! stack, and in the padding of the values they return: cSHAKE128 and cSHAKE256 over a secret
//! message, absorbed and squeezed; KMAC128's and KMAC256's one-shots and workers; and
//! KMACXOF128 and KMACXOF256 with their squeezer, read across a block, copied and resumed.
//!
//! Searched for: the key, the message, and the sponge's 25 lanes after each permutation from the
//! first that follows a secret byte, absorbing and squeezing. The lanes are read out of the
//! crate's own cSHAKE, suspended after every eight bytes, as HMAC's pad states are out of its
//! hash; KMAC and KMACXOF are computed here by hand over that cSHAKE (SP 800-185 Sec 4.3 and
//! 4.3.1, with the encodings of Sec 2.3) and checked against the operation's output. Output that
//! was handed out is not searched for, nor are the words of a squeezing state that are that
//! output. A sponge that an operation takes by value is made in a [`Slot`] ([`Scan::make`]).
//!
//! Which lines fail the check. A search that finds one of those values fails it, on every row
//! but a KMAC worker moved into its by-value final, which is reported as HMAC's is. Nothing run
//! here ends in a wipe of its own (the permutation wipes its own frame, and nothing wipes a
//! sponge's moves), so the comparisons of two runs are reported. What a returned value's
//! padding holds ([`Scan::image`]) is reported.

use super::*;
use bouncycastle_core::errors::{MACError, SuspendableError};
use bouncycastle_core::traits::XOF;
use bouncycastle_digest::sha3::{
    CSHAKEInternal, CSHAKESqueezer, KMACKeyInternal, KMACXOFInternal, SHAKE128Params,
    SHAKE256Params, SHAKEParams, SHAKESqueezer,
};

/// The customization string `S` of every function run here.
const CUSTOMIZATION: &[u8] = b"symmetric stack harness";
/// The bytes squeezed: more than a block of either rate, so that the squeezing permutes again.
const OUT_LEN: usize = 200;
/// The first read of a squeezer read in two.
const FIRST_READ: usize = 100;

pub(crate) fn run(scan: &mut Scan) {
    cshake::<SHAKE128Params>(scan, "cSHAKE128");
    cshake::<SHAKE256Params>(scan, "cSHAKE256");
    kmac::<SHAKE128Params, 32>(scan, "KMAC128");
    kmac::<SHAKE256Params, 64>(scan, "KMAC256");
    kmacxof::<SHAKE128Params>(scan, "KMACXOF128");
    kmacxof::<SHAKE256Params>(scan, "KMACXOF256");
}

/* ---------------------------------------------------------------------------------------------
 * SP 800-185's encodings, and KMAC by hand over cSHAKE
 * ------------------------------------------------------------------------------------------- */

/// The base-256 digits of `x`, most significant first: steps 1 to 3 of `left_encode` and
/// `right_encode` (SP 800-185 Sec 2.3.1), `n` being "the smallest positive integer for which
/// 2^8n > x".
fn base_256(x: u64) -> Vec<u8> {
    let n = (1..=8).find(|n| *n == 8 || x >> (8 * n) == 0).unwrap();
    x.to_be_bytes()[8 - n..].to_vec()
}

/// `left_encode(x)`, Sec 2.3.1: `O_0 = enc8(n)` before the digits.
fn left_encode(x: u64) -> Vec<u8> {
    let digits = base_256(x);
    [&[digits.len() as u8][..], &digits].concat()
}

/// `right_encode(x)`, Sec 2.3.1: `O_n+1 = enc8(n)` after the digits.
fn right_encode(x: u64) -> Vec<u8> {
    let digits = base_256(x);
    [&digits[..], &[digits.len() as u8]].concat()
}

/// `bytepad(encode_string(s), w)`: Sec 2.3.2's `left_encode(len(S)) || S`, the length in bits,
/// under Sec 2.3.3's `z = left_encode(w) || X`, padded with zero bytes to a multiple of `w`.
fn bytepad_encoded_string(s: &[u8], w: usize) -> Vec<u8> {
    let mut z = [left_encode(w as u64), left_encode(8 * s.len() as u64), s.to_vec()].concat();
    z.resize(z.len().next_multiple_of(w), 0);
    z
}

/// The 25 lanes of a suspended cSHAKE or SHAKE squeezer, little-endian, as they lie in memory:
/// they follow the version and the variant tag.
fn lanes(suspended: &[u8]) -> Vec<u8> {
    suspended[4..4 + 200].to_vec()
}

/// A sponge's output, and its lanes after each permutation that followed a secret byte.
struct SpongeTrace {
    out: Vec<u8>,
    states: Values,
}

/// `cSHAKE(X, L, N, S)` (SP 800-185 Sec 3.3) for `L` of `len` bytes, through the crate's cSHAKE
/// taken eight bytes at a time and suspended after each, absorbing and squeezing: the output,
/// and each state the lanes pass through after the one `N` and `S` leave, which is public.
fn sponge_trace<P: SHAKEParams>(n: &[u8], s: &[u8], x: &[u8], len: usize) -> SpongeTrace {
    let mut cshake = CSHAKEInternal::<P>::new(n, s);
    let public = lanes(&cshake.clone().suspend());
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut note = |state: Vec<u8>| {
        if state != public && seen.last() != Some(&state) {
            seen.push(state);
        }
    };
    for part in x.chunks(8) {
        cshake.do_update(part);
        note(lanes(&cshake.clone().suspend()));
    }
    let mut squeezer = cshake.into_squeezer();
    note(lanes(&squeezer.clone().suspend()));
    let mut out = vec![0u8; len];
    for part in out.chunks_mut(8) {
        squeezer.do_output_out(part);
        note(lanes(&squeezer.clone().suspend()));
    }
    let states =
        seen.iter().enumerate().map(|(i, s)| named(&format!("sponge state {i}"), s)).collect();
    SpongeTrace { out, states }
}

/// KMAC by hand (SP 800-185 Sec 4.3): `newX = bytepad(encode_string(K), rate) || X ||
/// right_encode(L)` and `cSHAKE(newX, L, "KMAC", S)`, `L` being `len` bytes; or, with
/// `arbitrary_length`, KMACXOF (Sec 4.3.1), whose `newX` ends in `right_encode(0)`. The first
/// state of the trace is the one the key block leaves, which the key object holds.
fn kmac_trace<P: SHAKEParams>(
    key: &[u8],
    msg: &[u8],
    len: usize,
    arbitrary_length: bool,
) -> SpongeTrace {
    let l = if arbitrary_length { 0 } else { 8 * len as u64 };
    let new_x = [bytepad_encoded_string(key, P::RATE_BYTES), msg.to_vec(), right_encode(l)];
    sponge_trace::<P>(b"KMAC", CUSTOMIZATION, &new_x.concat(), len)
}

/// `traces`' states, under `name` and what they are states of.
fn states_of(traces: &[(&str, &SpongeTrace)]) -> Values {
    let mut values = Values::new();
    for (form, trace) in traces {
        values.extend(
            trace.states.iter().map(|(name, image)| (format!("{form} {name}"), image.clone())),
        );
    }
    values
}

/* ---------------------------------------------------------------------------------------------
 * The rows
 * ------------------------------------------------------------------------------------------- */

/// cSHAKE over a secret message: the one-shots, a cSHAKE made and moved into each; the updates
/// and the in-place final of one where it sits; and its squeezer, read across a block, copied,
/// resumed from its suspended state, and moved into its last read.
fn cshake<P: SHAKEParams>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let msgs = [0, 1].map(|i| bytes_of(&format!("{name} message {i}"), 300));
    let mut msg: Box<[u8]> = msgs[0].clone().into_boxed_slice();
    let mut out = Box::new([0u8; OUT_LEN]);
    let digest_len = CSHAKEInternal::<P>::new(&[], CUSTOMIZATION).output_len();
    let mut hasher = Slot::<CSHAKEInternal<P>>::new();
    let mut squeezer = Slot::<SHAKESqueezer<P>>::new();
    let mut copy = Slot::<SHAKESqueezer<P>>::new();
    let mut resumed = Slot::<Result<SHAKESqueezer<P>, SuspendableError>>::new();
    // A cSHAKE that has absorbed the message.
    let absorbed = |msg: &[u8]| {
        let mut cshake = CSHAKEInternal::<P>::new(&[], CUSTOMIZATION);
        cshake.do_update(msg);
        cshake
    };

    for i in 0..2 {
        msg.copy_from_slice(&msgs[i]);
        let trace = sponge_trace::<P>(&[], CUSTOMIZATION, &msgs[i], OUT_LEN);
        let mut values = trace.states.clone();
        values.push(named("message", &msgs[i]));

        // What an operation is given by value is made in a slot ([`Scan::make`]).
        let text: &[u8] = &msg;
        scan.make(&mut hasher, || CSHAKEInternal::<P>::new(&[], CUSTOMIZATION));
        let (made, to) = (hasher.take(), &mut out[..digest_len]);
        assert_eq!(scan.run(move || made.hash_out(text, to)), digest_len);
        assert_eq!(out[..digest_len], trace.out[..digest_len], "not the cSHAKE traced");
        scan.clean(&op("hash_out"), &without(&values, &out[..digest_len]));
        scan.pair_reported(i, &op("hash_out"), &out[..digest_len]);

        scan.make(&mut hasher, || CSHAKEInternal::<P>::new(&[], CUSTOMIZATION));
        let (made, to) = (hasher.take(), &mut out[..]);
        assert_eq!(scan.run(move || made.xof_out(text, to)), OUT_LEN);
        assert_eq!(out[..], trace.out[..], "not the cSHAKE traced");
        scan.clean(&op("xof_out"), &without(&values, &out[..]));
        scan.pair_reported(i, &op("xof_out"), &out[..]);

        scan.make(&mut hasher, || CSHAKEInternal::<P>::new(&[], CUSTOMIZATION));
        let streaming = hasher.get_mut();
        scan.run(|| msg.chunks(64).for_each(|part| streaming.do_update(part)));
        scan.clean(&op("do_update in 64-byte steps"), &values);
        scan.pair_reported(i, &op("do_update in 64-byte steps"), &[]);
        assert_eq!(scan.run(|| streaming.finish_xof_into(&finish_token(), &mut out[..])), OUT_LEN);
        assert_eq!(out[..], trace.out[..], "not the cSHAKE traced");
        scan.clean(&op("final in place"), &without(&values, &out[..]));
        scan.pair_reported(i, &op("final in place"), &out[..]);

        // The squeezer holds the sponge, the message's last bytes in its queue.
        scan.make(&mut squeezer, || absorbed(text).into_squeezer());
        let reading = squeezer.get_mut();
        assert_eq!(scan.run(|| reading.do_output_out(&mut out[..FIRST_READ])), FIRST_READ);
        assert_eq!(out[..FIRST_READ], trace.out[..FIRST_READ], "not the cSHAKE traced");
        scan.clean(&op("squeezer do_output_out"), &without(&values, &out[..FIRST_READ]));
        scan.pair_reported(i, &op("squeezer do_output_out"), &out[..FIRST_READ]);
        let rest = OUT_LEN - FIRST_READ;
        assert_eq!(scan.run(|| reading.do_output_out(&mut out[FIRST_READ..])), rest);
        assert_eq!(out[..], trace.out[..], "not the cSHAKE traced");
        let unread = without(&values, &out[..]);
        scan.clean(&op("squeezer do_output_out, across a block"), &unread);
        scan.pair_reported(i, &op("squeezer do_output_out, across a block"), &out[FIRST_READ..]);

        let reading = squeezer.get();
        scan.run_into(&mut copy, || reading.clone());
        scan.clean(&op("squeezer clone"), &unread);
        scan.pair_reported(i, &op("squeezer clone"), &[]);
        scan.image(i, &op("squeezer clone, the squeezer returned"), &copy.image(), &values);

        // The suspended state is moved into the call from a copy made here, as BLAKE3's is: the
        // copy that passing it by value makes is the caller's.
        let state = copy.take().suspend();
        let state_copy = state;
        scan.run_into(&mut resumed, move || SHAKESqueezer::<P>::from_suspended(state_copy));
        assert!(resumed.get().is_ok());
        scan.clean(&op("squeezer from_suspended"), &without(&unread, &state[..]));
        scan.pair_reported(i, &op("squeezer from_suspended"), &state[..]);
        let what = op("squeezer from_suspended, the squeezer returned");
        scan.image(i, &what, &resumed.image(), &values);

        scan.make(&mut squeezer, || absorbed(text).into_squeezer());
        let (moved, to) = (squeezer.take(), &mut out[..]);
        assert_eq!(scan.run(move || moved.do_output_final_out(to)), OUT_LEN);
        assert_eq!(out[..], trace.out[..], "not the cSHAKE traced");
        scan.clean(&op("squeezer do_output_final_out (by value)"), &unread);
        scan.pair_reported(i, &op("squeezer do_output_final_out (by value)"), &out[..]);
    }
}

/// KMAC with `N`-byte tags: the one-shots, the generator and the verifier where they sit, a
/// generator copied, and one moved into its by-value final.
fn kmac<P: SHAKEParams, const N: usize>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let msgs = [0, 1].map(|i| bytes_of(&format!("{name} message {i}"), 300));
    let mut msg: Box<[u8]> = msgs[0].clone().into_boxed_slice();
    let mut material = Box::new(mac_key(&msgs[0][..32]));
    let mut key = Slot::<Result<KMACKeyInternal<P, N>, MACError>>::new();
    let mut tag = Box::new([0u8; N]);
    let mut worker = Slot::new();
    let mut copy = Slot::new();

    for i in 0..2 {
        let raw = bytes_of(&format!("{name} key {i}"), 32);
        let trace = kmac_trace::<P>(&raw, &msgs[i], N, false);
        let mut values = vec![named("key", &raw), named("message", &msgs[i])];
        values.extend(trace.states.iter().cloned());
        let unreleased = without(&values, &trace.out);
        *material = mac_key(&raw);
        msg.copy_from_slice(&msgs[i]);

        scan.make(&mut key, || {
            KMACKeyInternal::<P, N>::from_key_material_with_customization(&*material, CUSTOMIZATION)
        });
        let key = key.get().as_ref().unwrap();
        assert_eq!(key.mac(&msgs[i])[..], trace.out[..], "not SP 800-185's KMAC");

        assert_eq!(scan.run(|| key.mac_out(&msg, &mut tag)), N);
        assert_eq!(tag[..], trace.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("mac_out"), &unreleased);
        scan.pair_reported(i, &op("mac_out"), &tag[..]);

        *tag = scan.run(|| key.mac(&msg));
        assert_eq!(tag[..], trace.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("mac"), &unreleased);
        scan.pair_reported(i, &op("mac"), &tag[..]);

        scan.run(|| key.verify(&msg, &tag)).unwrap();
        scan.clean(&op("verify"), &unreleased);
        scan.pair_reported(i, &op("verify"), &[]);

        let mut generator = key.create_generator();
        let generator: &mut dyn MACGenerator<N> = &mut generator;
        scan.run(|| generator.do_update(&msg));
        scan.clean(&op("generator do_update"), &values);
        scan.pair_reported(i, &op("generator do_update"), &[]);
        assert_eq!(scan.run(|| generator.finish_mac_into(&finish_token(), &mut tag)), N);
        assert_eq!(tag[..], trace.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("generator final in place"), &unreleased);
        scan.pair_reported(i, &op("generator final in place"), &tag[..]);

        let mut verifier = key.create_verifier();
        let verifier: &mut dyn MACVerifier<N> = &mut verifier;
        scan.run(|| verifier.do_update(&msg));
        scan.clean(&op("verifier do_update"), &values);
        scan.pair_reported(i, &op("verifier do_update"), &[]);
        scan.run(|| verifier.finish_mac_verify(&finish_token(), &tag)).unwrap();
        scan.clean(&op("verifier final in place"), &unreleased);
        scan.pair_reported(i, &op("verifier final in place"), &[]);

        // A worker copied: the copy holds the keyed sponge, the message's last bytes in its
        // queue.
        scan.make(&mut worker, || {
            let mut generator = key.create_generator();
            generator.do_update(&msg);
            generator
        });
        let generator = worker.get();
        scan.run_into(&mut copy, || generator.clone());
        scan.clean(&op("generator clone"), &values);
        scan.pair_reported(i, &op("generator clone"), &[]);
        scan.image(i, &op("generator clone, the generator returned"), &copy.image(), &values);

        // A worker moved into its by-value final: reported, as HMAC's is.
        let report_only = std::mem::replace(&mut scan.report_only, true);
        let moved = worker.take();
        *tag = scan.run(move || moved.do_final());
        assert_eq!(tag[..], trace.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("generator do_final (by value)"), &unreleased);
        scan.pair(i, &op("generator do_final (by value)"), &tag[..]);
        scan.report_only = report_only;
    }
}

/// KMACXOF: the updates and the in-place final of one where it sits, the one-shots, a KMACXOF
/// made and moved into each, its squeezer read across a block, copied and resumed from its
/// suspended state, and the squeezer `finish_squeezer` lends.
fn kmacxof<P: SHAKEParams>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let msgs = [0, 1].map(|i| bytes_of(&format!("{name} message {i}"), 300));
    let mut msg: Box<[u8]> = msgs[0].clone().into_boxed_slice();
    let mut material = Box::new(mac_key(&msgs[0][..32]));
    let mut out = Box::new([0u8; OUT_LEN]);
    let mut xof = Slot::<Result<KMACXOFInternal<P>, MACError>>::new();
    let mut squeezer = Slot::<CSHAKESqueezer<P>>::new();
    let mut copy = Slot::<CSHAKESqueezer<P>>::new();
    let mut resumed = Slot::<Result<CSHAKESqueezer<P>, SuspendableError>>::new();
    let mut made = Slot::<KMACXOFInternal<P>>::new();

    for i in 0..2 {
        let raw = bytes_of(&format!("{name} key {i}"), 32);
        *material = mac_key(&raw);
        msg.copy_from_slice(&msgs[i]);
        // A KMACXOF that has absorbed the message.
        let absorbed = || {
            let mut xof = KMACXOFInternal::<P>::new(&*material, CUSTOMIZATION, false).unwrap();
            xof.do_update(&msg);
            xof
        };
        let digest_len = absorbed().output_len();
        // Read as a stream it is KMACXOF; by a last read that is the first, or as a hash, it is
        // the KMAC of that length (`CSHAKESqueezer`'s documentation).
        let stream = kmac_trace::<P>(&raw, &msgs[i], OUT_LEN, true);
        let fixed = kmac_trace::<P>(&raw, &msgs[i], OUT_LEN, false);
        let digest = kmac_trace::<P>(&raw, &msgs[i], digest_len, false);
        let mut values = vec![named("key", &raw), named("message", &msgs[i])];
        values.extend(states_of(&[("stream", &stream), ("fixed", &fixed), ("digest", &digest)]));

        scan.make(&mut xof, || KMACXOFInternal::<P>::new(&*material, CUSTOMIZATION, false));
        let streaming = xof.get_mut().as_mut().unwrap();
        scan.run(|| msg.chunks(64).for_each(|part| streaming.do_update(part)));
        scan.clean(&op("do_update in 64-byte steps"), &values);
        scan.pair_reported(i, &op("do_update in 64-byte steps"), &[]);
        assert_eq!(scan.run(|| streaming.finish_xof_into(&finish_token(), &mut out[..])), OUT_LEN);
        assert_eq!(out[..], fixed.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("final in place"), &without(&values, &out[..]));
        scan.pair_reported(i, &op("final in place"), &out[..]);

        // What an operation is given by value is made in a slot ([`Scan::make`]).
        scan.make(&mut made, absorbed);
        let (moved, to) = (made.take(), &mut out[..]);
        assert_eq!(scan.run(move || moved.xof_out(&[], to)), OUT_LEN);
        assert_eq!(out[..], fixed.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("xof_out"), &without(&values, &out[..]));
        scan.pair_reported(i, &op("xof_out"), &out[..]);

        scan.make(&mut made, absorbed);
        let (moved, to) = (made.take(), &mut out[..digest_len]);
        assert_eq!(scan.run(move || moved.hash_out(&[], to)), digest_len);
        assert_eq!(out[..digest_len], digest.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("hash_out"), &without(&values, &out[..digest_len]));
        scan.pair_reported(i, &op("hash_out"), &out[..digest_len]);

        // The squeezer holds the keyed sponge, the message's last bytes in its queue. Its
        // second read, where it sits, is the one that crosses a block.
        scan.make(&mut squeezer, || absorbed().into_squeezer());
        let reading = squeezer.get_mut();
        assert_eq!(reading.do_output_out(&mut out[..FIRST_READ]), FIRST_READ);
        assert_eq!(out[..FIRST_READ], stream.out[..FIRST_READ], "not SP 800-185's KMACXOF");
        let rest = OUT_LEN - FIRST_READ;
        assert_eq!(scan.run(|| reading.do_output_out(&mut out[FIRST_READ..])), rest);
        assert_eq!(out[..], stream.out[..], "not SP 800-185's KMACXOF");
        let unread = without(&values, &out[..]);
        scan.clean(&op("squeezer do_output_out, across a block"), &unread);
        scan.pair_reported(i, &op("squeezer do_output_out, across a block"), &out[FIRST_READ..]);
        let what = op("squeezer do_output_out, across a block, the squeezer where it sits");
        scan.image(i, &what, &squeezer.image(), &values);

        let reading = squeezer.get();
        scan.run_into(&mut copy, || reading.clone());
        scan.clean(&op("squeezer clone"), &unread);
        scan.pair_reported(i, &op("squeezer clone"), &[]);
        scan.image(i, &op("squeezer clone, the squeezer returned"), &copy.image(), &values);

        let state = copy.take().suspend();
        let state_copy = state;
        scan.run_into(&mut resumed, move || CSHAKESqueezer::<P>::from_suspended(state_copy));
        assert!(resumed.get().is_ok());
        scan.clean(&op("squeezer from_suspended"), &without(&unread, &state[..]));
        scan.pair_reported(i, &op("squeezer from_suspended"), &state[..]);
        let what = op("squeezer from_suspended, the squeezer returned");
        scan.image(i, &what, &resumed.image(), &values);

        // The squeezer lent by a KMACXOF that stays where it is.
        scan.make(&mut made, absorbed);
        let mut lent = made.get_mut().finish_squeezer(&finish_token());
        assert_eq!(scan.run(|| lent.do_output_out(&mut out[..])), OUT_LEN);
        assert_eq!(out[..], stream.out[..], "not SP 800-185's KMACXOF");
        scan.clean(&op("borrowed squeezer do_output_out"), &unread);
        scan.pair_reported(i, &op("borrowed squeezer do_output_out"), &out[..]);
    }
}
