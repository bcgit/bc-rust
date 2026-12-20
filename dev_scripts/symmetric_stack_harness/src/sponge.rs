//! What cSHAKE, KMAC, KMACXOF and TupleHashXOF (bouncycastle_digest::sha3, NIST SP 800-185)
//! leave on the dead stack, and in the padding of the values they return: cSHAKE128 and
//! cSHAKE256 over a secret message, absorbed and squeezed; KMAC128's and KMAC256's key,
//! one-shots and workers; KMACXOF128 and KMACXOF256 with the squeezer they hand over by value,
//! read in pieces, copied, suspended and resumed; and TupleHashXOF128 and TupleHashXOF256,
//! suspended and resumed, with theirs; and what else returns a sponge or its state by value:
//! SHAKE's `into_squeezer`, whole and with a partial byte, SHA3-256's `suspend` and
//! ParallelHashXOF's `into_squeezer`.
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
//! but a KMAC worker moved into its by-value final, which is reported as HMAC's is. The
//! comparison of two runs fails it for a KMAC key's construction and for `KMACXOF::new`, which
//! build the keyed sponge in a frame of their own and wipe it; nothing else here ends in a wipe
//! of its own (the permutation wipes its own frame, and nothing wipes a sponge's moves), so the
//! other rows' comparisons are reported, but for SHAKE's and ParallelHashXOF's `into_squeezer`
//! and SHA3-256's `suspend`, which return a copy and zeroize what they were given or filled.
//! What a returned value's padding holds ([`Scan::image`]) is reported.

use super::*;
use bouncycastle_core::errors::{HashError, MACError, SuspendableError};
use bouncycastle_core::traits::XOF;
use bouncycastle_digest::sha3::{
    CSHAKEInternal, CSHAKESqueezer, KMACKeyInternal, KMACXOFInternal, SHAKE128Params,
    ParallelHashXOFInternal, SHAKE256Params, SHAKEInternal, SHAKEParams, SHAKESqueezer,
    TupleHashXOFInternal,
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
    tuplehashxof::<SHAKE128Params>(scan, "TupleHashXOF128");
    tuplehashxof::<SHAKE256Params>(scan, "TupleHashXOF256");
    shake::<SHAKE128Params>(scan, "SHAKE128");
    shake::<SHAKE256Params>(scan, "SHAKE256");
    sha3_suspend(scan);
    parallelhashxof::<SHAKE128Params>(scan, "ParallelHashXOF128");
    parallelhashxof::<SHAKE256Params>(scan, "ParallelHashXOF256");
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
/// and the in-place final of one where it sits; and the squeezer `into_squeezer` returns, read
/// across a block, copied, suspended, resumed, and moved into its last read.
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
    let mut suspended = Slot::new();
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

        // The squeezer, returned by value: it holds the sponge, the message's last bytes in
        // its queue.
        scan.make(&mut hasher, || absorbed(text));
        let moved = hasher.take();
        scan.run_into(&mut squeezer, move || moved.into_squeezer());
        scan.clean(&op("into_squeezer"), &values);
        scan.pair_reported(i, &op("into_squeezer"), &[]);
        scan.image(i, &op("into_squeezer, the squeezer returned"), &squeezer.image(), &values);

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

        let moved = copy.take();
        scan.run_into(&mut suspended, move || moved.suspend());
        let state = *suspended.get();
        scan.clean(&op("squeezer suspend"), &unread);
        // The suspended state is handed out.
        scan.pair_reported(i, &op("squeezer suspend"), &state[..]);
        // Moved into the call from a copy made here, as BLAKE3's is: the copy that passing it
        // by value makes is the caller's.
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

/// KMAC with `N`-byte tags: the key's construction, with and without a customization string,
/// the one-shots, the generator and the verifier where they sit, a generator copied, and one
/// moved into its by-value final.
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
        // What the key object holds: the state the key block leaves.
        let key_values = vec![named("key", &raw), trace.states[0].clone()];
        let mut values = vec![named("key", &raw), named("message", &msgs[i])];
        values.extend(trace.states.iter().cloned());
        let unreleased = without(&values, &trace.out);
        *material = mac_key(&raw);
        msg.copy_from_slice(&msgs[i]);

        // Without a customization string the states are others, which are not traced: the key
        // alone is searched for, and the comparison covers the rest.
        scan.run_into(&mut key, || KMACKeyInternal::<P, N>::from_key_material(&*material));
        assert!(key.get().is_ok());
        scan.clean(&op("from_key_material"), &vec![named("key", &raw)]);
        scan.pair(i, &op("from_key_material"), &[]);

        let what = "from_key_material_with_customization";
        scan.run_into(&mut key, || {
            KMACKeyInternal::<P, N>::from_key_material_with_customization(&*material, CUSTOMIZATION)
        });
        let image = key.image();
        let key = key.get().as_ref().unwrap();
        assert_eq!(key.mac(&msgs[i])[..], trace.out[..], "not SP 800-185's KMAC");
        scan.clean(&op(what), &key_values);
        scan.pair(i, &op(what), &[]);
        scan.image(i, &op(&format!("{what}, the key returned")), &image, &key_values);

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

/// KMACXOF: its construction, the updates and the in-place final of one where it sits, the
/// one-shots, a KMACXOF made and moved into each, the squeezer `into_squeezer` returns, read
/// across a block, copied, suspended, resumed and moved into a last read that is its first,
/// and the squeezer `finish_squeezer` lends.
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
    let mut suspended = Slot::new();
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
        let key_values = vec![named("key", &raw), stream.states[0].clone()];
        let mut values = vec![named("key", &raw), named("message", &msgs[i])];
        values.extend(states_of(&[("stream", &stream), ("fixed", &fixed), ("digest", &digest)]));

        scan.run_into(&mut xof, || KMACXOFInternal::<P>::new(&*material, CUSTOMIZATION, false));
        scan.clean(&op("new"), &key_values);
        scan.pair(i, &op("new"), &[]);
        scan.image(i, &op("new, the KMACXOF returned"), &xof.image(), &key_values);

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

        // The squeezer, returned by value: it holds the keyed sponge, the message's last
        // bytes in its queue.
        scan.make(&mut made, absorbed);
        let moved = made.take();
        scan.run_into(&mut squeezer, move || moved.into_squeezer());
        scan.clean(&op("into_squeezer"), &values);
        scan.pair_reported(i, &op("into_squeezer"), &[]);
        scan.image(i, &op("into_squeezer, the squeezer returned"), &squeezer.image(), &values);

        // Its reads, where it sits: the first absorbs the length encoding and ends the input,
        // so the squeezer is looked at again afterwards.
        let reading = squeezer.get_mut();
        assert_eq!(scan.run(|| reading.do_output_out(&mut out[..FIRST_READ])), FIRST_READ);
        assert_eq!(out[..FIRST_READ], stream.out[..FIRST_READ], "not SP 800-185's KMACXOF");
        scan.clean(&op("squeezer do_output_out"), &without(&values, &out[..FIRST_READ]));
        scan.pair_reported(i, &op("squeezer do_output_out"), &out[..FIRST_READ]);
        let what = op("squeezer do_output_out, the squeezer where it sits");
        scan.image(i, &what, &squeezer.image(), &values);
        let reading = squeezer.get_mut();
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

        let moved = copy.take();
        scan.run_into(&mut suspended, move || moved.suspend());
        let state = *suspended.get();
        scan.clean(&op("squeezer suspend"), &unread);
        // The suspended state is handed out.
        scan.pair_reported(i, &op("squeezer suspend"), &state[..]);
        let state_copy = state;
        scan.run_into(&mut resumed, move || CSHAKESqueezer::<P>::from_suspended(state_copy));
        assert!(resumed.get().is_ok());
        scan.clean(&op("squeezer from_suspended"), &without(&unread, &state[..]));
        scan.pair_reported(i, &op("squeezer from_suspended"), &state[..]);
        let what = op("squeezer from_suspended, the squeezer returned");
        scan.image(i, &what, &resumed.image(), &values);

        scan.make(&mut squeezer, || absorbed().into_squeezer());
        let (moved, to) = (squeezer.take(), &mut out[..]);
        assert_eq!(scan.run(move || moved.do_output_final_out(to)), OUT_LEN);
        assert_eq!(out[..], fixed.out[..], "not SP 800-185's KMAC");
        scan.clean(&op("squeezer do_output_final_out (by value)"), &without(&values, &out[..]));
        scan.pair_reported(i, &op("squeezer do_output_final_out (by value)"), &out[..]);

        // The squeezer lent by a KMACXOF that stays where it is.
        scan.make(&mut made, absorbed);
        let mut lent = made.get_mut().finish_squeezer(&finish_token());
        assert_eq!(scan.run(|| lent.do_output_out(&mut out[..])), OUT_LEN);
        assert_eq!(out[..], stream.out[..], "not SP 800-185's KMACXOF");
        scan.clean(&op("borrowed squeezer do_output_out"), &unread);
        scan.pair_reported(i, &op("borrowed squeezer do_output_out"), &out[..]);
    }
}

/// TupleHashXOF over a secret tuple, suspended and resumed, and the squeezer `into_squeezer`
/// returns, read, suspended and resumed. The tuple's states are those of
/// `cSHAKE(encode_string(X_1) || encode_string(X_2) || right_encode(0), L, "TupleHash", S)`
/// (SP 800-185 Sec 5.3.1).
fn tuplehashxof<P: SHAKEParams>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let mut out = Box::new([0u8; OUT_LEN]);
    let mut made = Slot::<TupleHashXOFInternal<P>>::new();
    let mut squeezer = Slot::<CSHAKESqueezer<P>>::new();
    let mut resumed = Slot::<Result<CSHAKESqueezer<P>, SuspendableError>>::new();
    let mut suspended = Slot::new();
    let mut hash_suspended = Slot::new();
    let mut hash_resumed = Slot::<Result<TupleHashXOFInternal<P>, SuspendableError>>::new();

    for i in 0..2 {
        let elements = [0, 1].map(|e| bytes_of(&format!("{name} element {e} of tuple {i}"), 150));
        let encoded = |e: &[u8]| [left_encode(8 * e.len() as u64), e.to_vec()].concat();
        let new_x = [encoded(&elements[0]), encoded(&elements[1]), right_encode(0)].concat();
        let trace = sponge_trace::<P>(b"TupleHash", CUSTOMIZATION, &new_x, OUT_LEN);
        let mut values = vec![named("element 0", &elements[0]), named("element 1", &elements[1])];
        values.extend(states_of(&[("stream", &trace)]));

        scan.make(&mut made, || {
            let mut hash = TupleHashXOFInternal::<P>::new(CUSTOMIZATION);
            elements.iter().for_each(|element| hash.do_update_element(element));
            hash
        });
        // Suspended and resumed while it takes input, and the resumed one is read from.
        let moved = made.take();
        scan.run_into(&mut hash_suspended, move || moved.suspend());
        let state = *hash_suspended.get();
        scan.clean(&op("suspend"), &values);
        scan.pair_reported(i, &op("suspend"), &state[..]);
        let state_copy = state;
        scan.run_into(&mut hash_resumed, move || {
            TupleHashXOFInternal::<P>::from_suspended(state_copy)
        });
        scan.clean(&op("from_suspended"), &without(&values, &state[..]));
        scan.pair_reported(i, &op("from_suspended"), &state[..]);
        let what = op("from_suspended, the TupleHashXOF returned");
        scan.image(i, &what, &hash_resumed.image(), &values);

        let moved = hash_resumed.take().unwrap();
        scan.run_into(&mut squeezer, move || moved.into_squeezer());
        scan.clean(&op("into_squeezer"), &values);
        scan.pair_reported(i, &op("into_squeezer"), &[]);
        scan.image(i, &op("into_squeezer, the squeezer returned"), &squeezer.image(), &values);

        let reading = squeezer.get_mut();
        assert_eq!(scan.run(|| reading.do_output_out(&mut out[..FIRST_READ])), FIRST_READ);
        assert_eq!(out[..FIRST_READ], trace.out[..FIRST_READ], "not SP 800-185's TupleHashXOF");
        let unread = without(&values, &out[..FIRST_READ]);
        scan.clean(&op("squeezer do_output_out"), &unread);
        scan.pair_reported(i, &op("squeezer do_output_out"), &out[..FIRST_READ]);

        let moved = squeezer.take();
        scan.run_into(&mut suspended, move || moved.suspend());
        let state = *suspended.get();
        scan.clean(&op("squeezer suspend"), &unread);
        // The suspended state is handed out.
        scan.pair_reported(i, &op("squeezer suspend"), &state[..]);
        let state_copy = state;
        scan.run_into(&mut resumed, move || CSHAKESqueezer::<P>::from_suspended(state_copy));
        assert!(resumed.get().is_ok());
        scan.clean(&op("squeezer from_suspended"), &without(&unread, &state[..]));
        scan.pair_reported(i, &op("squeezer from_suspended"), &state[..]);
        let what = op("squeezer from_suspended, the squeezer returned");
        scan.image(i, &what, &resumed.image(), &values);

        let reading = resumed.get_mut().as_mut().unwrap();
        let rest = OUT_LEN - FIRST_READ;
        assert_eq!(scan.run(|| reading.do_output_out(&mut out[FIRST_READ..])), rest);
        assert_eq!(out[..], trace.out[..], "not SP 800-185's TupleHashXOF");
    }
}

/// SHAKE over a secret message, moved into `into_squeezer` and into
/// `into_squeezer_partial_bits`, which return the squeezer by value.
fn shake<P: SHAKEParams>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let mut made = Slot::<SHAKEInternal<P>>::new();
    let mut squeezer = Slot::<SHAKESqueezer<P>>::new();
    let mut partial = Slot::<Result<SHAKESqueezer<P>, HashError>>::new();

    for i in 0..2 {
        let msg = bytes_of(&format!("{name} message {i}"), 300);
        // SHAKE is cSHAKE with no `N` and no `S` (SP 800-185 Sec 3.3 step 1).
        let trace = sponge_trace::<P>(&[], &[], &msg, OUT_LEN);
        let mut values = trace.states.clone();
        values.push(named("message", &msg));
        let absorbed = || {
            let mut shake = SHAKEInternal::<P>::new();
            shake.do_update(&msg);
            shake
        };

        scan.make(&mut made, absorbed);
        let moved = made.take();
        scan.run_into(&mut squeezer, move || moved.into_squeezer());
        scan.clean(&op("into_squeezer"), &values);
        scan.pair(i, &op("into_squeezer"), &[]);
        scan.image(i, &op("into_squeezer, the squeezer returned"), &squeezer.image(), &values);

        scan.make(&mut made, absorbed);
        let moved = made.take();
        scan.run_into(&mut partial, move || moved.into_squeezer_partial_bits(0b101, 3));
        assert!(partial.get().is_ok());
        scan.clean(&op("into_squeezer_partial_bits"), &values);
        scan.pair(i, &op("into_squeezer_partial_bits"), &[]);
    }
}

/// SHA3-256 over a secret message, suspended: the state is returned by value.
fn sha3_suspend(scan: &mut Scan) {
    let mut made = Slot::<SHA3_256>::new();
    let mut suspended = Slot::new();

    for i in 0..2 {
        let msg = bytes_of(&format!("SHA3-256 message {i}"), 300);
        scan.make(&mut made, || {
            let mut hash = SHA3_256::new();
            hash.do_update(&msg);
            hash
        });
        let moved = made.take();
        scan.run_into(&mut suspended, move || moved.suspend());
        let state = *suspended.get();
        // The lanes and the queue are in the state, which is handed out.
        scan.clean("SHA3-256 suspend", &vec![named("message", &msg[..136])]);
        scan.pair(i, "SHA3-256 suspend", &state[..]);
    }
}

/// ParallelHashXOF over a secret message of several blocks, the last one part filled, moved
/// into `into_squeezer`, which hashes that block and returns the squeezer by value.
fn parallelhashxof<P: SHAKEParams>(scan: &mut Scan, name: &str) {
    let op = |what: &str| format!("{name} {what}");
    let mut made = Slot::<ParallelHashXOFInternal<P>>::new();
    let mut squeezer = Slot::<CSHAKESqueezer<P>>::new();

    for i in 0..2 {
        let msg = bytes_of(&format!("{name} message {i}"), 300);
        scan.make(&mut made, || {
            let block = core::num::NonZeroUsize::new(128).unwrap();
            let mut hash = ParallelHashXOFInternal::<P>::new(block, CUSTOMIZATION);
            hash.do_update(&msg);
            hash
        });
        let moved = made.take();
        scan.run_into(&mut squeezer, move || moved.into_squeezer());
        scan.clean(&op("into_squeezer"), &vec![named("message", &msg)]);
        scan.pair(i, &op("into_squeezer"), &[]);
    }
}
