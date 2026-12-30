//! The DRBGs of bouncycastle_rng: HMAC_DRBG and Hash_DRBG (SP 800-90A Rev. 1 Sections 10.1.2
//! and 10.1.1), each over SHA-256 and SHA-512, instantiated, reseeded and asked for two and a
//! half blocks of output without and with additional input.
//!
//! Searched for: the entropy inputs and the nonce; for HMAC_DRBG every value of Key and of V,
//! with the pads, pad states and inner hashes of each HMAC that makes one (`hmac_trace`), and
//! the output blocks; for Hash_DRBG every value of V, C, the `w` and `H` added to V, and the
//! output blocks. The values are computed here, by hand from the hash, and the output checked
//! against the DRBG's own before they are searched for.
//!
//! Every line fails the check: a DRBG holds its state in `Secret` fields, takes its seeds by
//! reference or drops them zeroized, and writes its output to the caller's buffer, so nothing of
//! a call is meant to outlive it.

use super::*;
use bouncycastle_rng::{
    HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512, SP800_90A_DRBG,
};

pub(crate) fn run(scan: &mut Scan) {
    hmac_drbg::<SHA256, HMACDRBG_SHA256>(scan, "SHA-256", SecurityStrength::_128bit);
    hmac_drbg::<SHA512, HMACDRBG_SHA512>(scan, "SHA-512", SecurityStrength::_256bit);
    hash_drbg::<SHA256, HashDRBG_SHA256>(scan, "SHA-256", 55, SecurityStrength::_128bit);
    hash_drbg::<SHA512, HashDRBG_SHA512>(scan, "SHA-512", 111, SecurityStrength::_256bit);
}

/// The bytes asked of each generate: two and a half blocks of SHA-256, a block and a quarter of
/// SHA-512, so that the last block is cut short.
const OUT_LEN: usize = 80;
const ADDITIONAL_INPUT: &[u8] = b"symmetric stack harness";

/// An entropy input or a nonce, as the DRBGs take it.
fn seed<const N: usize>(bytes: &[u8]) -> KeyMaterial<N> {
    KeyMaterial::<N>::from_bytes_as_type(bytes, KeyType::Seed).unwrap()
}

/// Key and V of an HMAC_DRBG, kept by hand, with every value either has had and what each HMAC
/// that made one handled.
struct HmacDrbgState {
    k: Vec<u8>,
    v: Vec<u8>,
    seen: Values,
}

impl HmacDrbgState {
    /// `HMAC (Key, data)`, with its trace kept.
    fn hmac<H: Chaining>(&mut self, what: &str, data: &[u8]) -> Vec<u8> {
        let trace = hmac_trace::<H>("Key", &self.k, data);
        self.seen.extend(trace.key_parts);
        for (name, value) in trace.message_parts {
            self.seen.push((format!("{what}: {name}"), value));
        }
        trace.tag
    }

    /// `HMAC_DRBG_Update` (Section 10.1.2.2).
    fn update<H: Chaining>(&mut self, provided_data: &[u8]) {
        for separator in [0x00u8, 0x01] {
            // 1. Key = HMAC (Key, V || 0x00 || provided_data).
            // 4. Key = HMAC (Key, V || 0x01 || provided_data).
            let message = [&self.v[..], &[separator], provided_data].concat();
            self.k = self.hmac::<H>("the update's Key", &message);
            self.seen.push(named("Key", &self.k));
            // 2. and 5. V = HMAC (Key, V).
            let v = self.v.clone();
            self.v = self.hmac::<H>("the update's V", &v);
            self.seen.push(named("V", &self.v));
            // 3. If (provided_data = Null), then return Key and V.
            if provided_data.is_empty() {
                break;
            }
        }
    }

    /// The generate process (Section 10.1.2.5), steps 2 to 6: the output, and its blocks.
    fn generate<H: Chaining>(&mut self, additional_input: &[u8]) -> (Vec<u8>, Values) {
        // 2. If additional_input ≠ Null, then (Key, V) = HMAC_DRBG_Update (additional_input, Key, V).
        if !additional_input.is_empty() {
            self.update::<H>(additional_input);
        }
        // 4. While (len (temp) < requested_number_of_bits) do: V = HMAC (Key, V); temp = temp || V.
        let (mut temp, mut blocks) = (Vec::new(), Values::new());
        while temp.len() < OUT_LEN {
            let v = self.v.clone();
            self.v = self.hmac::<H>("an output block", &v);
            temp.extend_from_slice(&self.v);
            blocks.push(named("output block", &self.v));
        }
        // 5. returned_bits = leftmost (temp, requested_number_of_bits).
        temp.truncate(OUT_LEN);
        // 6. (Key, V) = HMAC_DRBG_Update (additional_input, Key, V).
        self.update::<H>(additional_input);
        (temp, blocks)
    }

    /// What has been seen since the last call, with Key and V as they were before it.
    fn take(&mut self, before: (&[u8], &[u8])) -> Values {
        let mut seen = std::mem::take(&mut self.seen);
        seen.push(named("Key before", before.0));
        seen.push(named("V before", before.1));
        seen
    }
}

/// HMAC_DRBG over `H`: instantiate (the entropy input taken by value), reseed, and generate
/// without and with additional input, each over two seeds.
fn hmac_drbg<H, D>(scan: &mut Scan, name: &str, strength: SecurityStrength)
where
    H: Chaining,
    D: SP800_90A_DRBG + NewUninitialized,
{
    let op = |what: &str| format!("HMAC_DRBG-{name} {what}");
    let mut drbg = Box::new(D::new_uninitialized());
    let mut nonce = Box::new(seed::<16>(&[1; 16]));
    let mut fresh = Box::new(seed::<32>(&[1; 32]));
    let mut out = Box::new([0u8; OUT_LEN]);

    for i in 0..2 {
        let entropy = bytes_of(&format!("HMAC_DRBG-{name} entropy {i}"), 32);
        let nonce_bytes = bytes_of(&format!("HMAC_DRBG-{name} nonce {i}"), 16);
        let fresh_bytes = bytes_of(&format!("HMAC_DRBG-{name} reseed {i}"), 32);
        *drbg = D::new_uninitialized();
        *nonce = seed(&nonce_bytes);
        *fresh = seed(&fresh_bytes);
        // Section 10.1.2.3 steps 2 and 3: Key = 0x00 00...00, V = 0x01 01...01.
        let mut state = HmacDrbgState {
            k: vec![0x00; H::OUTPUT_LEN],
            v: vec![0x01; H::OUTPUT_LEN],
            seen: Values::new(),
        };

        // Section 10.1.2.3 steps 1 and 4.
        state.update::<H>(&[&entropy[..], &nonce_bytes].concat());
        let mut values = std::mem::take(&mut state.seen);
        values.push(named("entropy input", &entropy));
        values.push(named("nonce", &nonce_bytes));
        let entropy_input = seed::<32>(&entropy);
        scan.run(|| drbg.instantiate(false, entropy_input, &*nonce, &[], strength)).unwrap();
        scan.clean(&op("instantiate"), &values);
        scan.pair(i, &op("instantiate"), &[]);

        // Section 10.1.2.4 steps 1 and 2.
        let before = (state.k.clone(), state.v.clone());
        state.update::<H>(&fresh_bytes);
        let mut values = state.take((&before.0, &before.1));
        values.push(named("entropy input", &fresh_bytes));
        scan.run(|| drbg.reseed(&*fresh, &[])).unwrap();
        scan.clean(&op("reseed"), &values);
        scan.pair(i, &op("reseed"), &[]);

        for (what, additional_input) in
            [("generate_out", &[][..]), ("generate_out with additional input", ADDITIONAL_INPUT)]
        {
            let before = (state.k.clone(), state.v.clone());
            let (expected, blocks) = state.generate::<H>(additional_input);
            let mut values = state.take((&before.0, &before.1));
            values.extend(blocks);
            assert_eq!(scan.run(|| drbg.generate_out(additional_input, &mut out[..])), Ok(OUT_LEN));
            assert_eq!(out[..], expected[..], "not HMAC_DRBG's output");
            // The output is the caller's; what of the last block was not asked for is not.
            scan.clean(&op(what), &without(&values, &out[..]));
            scan.pair(i, &op(what), &out[..]);
        }
    }
}

/// `Hash_df (input_string, no_of_bits_to_return)` (Section 10.3.1), `len` being the bytes to
/// return.
fn hash_df<H: Chaining>(input_string: &[&[u8]], len: usize) -> Vec<u8> {
    // 1. temp = the Null string. 3. counter = 0x01.
    let (mut temp, mut counter) = (Vec::new(), 1u8);
    let bits = ((len * 8) as u32).to_be_bytes();
    // 4.1 temp = temp || Hash (counter || no_of_bits_to_return || input_string).
    // 4.2 counter = counter + 1.
    while temp.len() < len {
        let mut parts: Vec<&[u8]> = vec![std::slice::from_ref(&counter), &bits];
        parts.extend_from_slice(input_string);
        temp.extend_from_slice(&hash_of::<H>(&parts));
        counter += 1;
    }
    // 5. requested_bits = leftmost (temp, no_of_bits_to_return).
    temp.truncate(len);
    temp
}

/// `v = (v + w) mod 2^seedlen`, both big-endian, `w` no longer than `v`.
fn add(v: &mut [u8], w: &[u8]) {
    let mut carry = 0u16;
    for i in 0..v.len() {
        let at = v.len() - 1 - i;
        let digit = if i < w.len() { w[w.len() - 1 - i] } else { 0 };
        let sum = v[at] as u16 + digit as u16 + carry;
        v[at] = sum as u8;
        carry = sum >> 8;
    }
}

/// Hash_DRBG over `H`, whose V and C are of `seedlen` bytes (Table 2: 440 bits for SHA-256 and
/// 888 for SHA-512): the calls [`hmac_drbg`] makes.
fn hash_drbg<H, D>(scan: &mut Scan, name: &str, seedlen: usize, strength: SecurityStrength)
where
    H: Chaining,
    D: SP800_90A_DRBG + NewUninitialized,
{
    let op = |what: &str| format!("Hash_DRBG-{name} {what}");
    let mut drbg = Box::new(D::new_uninitialized());
    let mut nonce = Box::new(seed::<16>(&[1; 16]));
    let mut fresh = Box::new(seed::<32>(&[1; 32]));
    let mut out = Box::new([0u8; OUT_LEN]);

    for i in 0..2 {
        let entropy = bytes_of(&format!("Hash_DRBG-{name} entropy {i}"), 32);
        let nonce_bytes = bytes_of(&format!("Hash_DRBG-{name} nonce {i}"), 16);
        let fresh_bytes = bytes_of(&format!("Hash_DRBG-{name} reseed {i}"), 32);
        *drbg = D::new_uninitialized();
        *nonce = seed(&nonce_bytes);
        *fresh = seed(&fresh_bytes);

        // Section 10.1.1.2:
        // 1. seed_material = entropy_input || nonce || personalization_string.
        // 2. seed = Hash_df (seed_material, seedlen). 3. V = seed.
        // 4. C = Hash_df ((0x00 || V), seedlen).
        let mut v = hash_df::<H>(&[&entropy, &nonce_bytes], seedlen);
        let mut c = hash_df::<H>(&[&[0x00], &v], seedlen);
        let values = vec![
            named("V", &v),
            named("C", &c),
            named("entropy input", &entropy),
            named("nonce", &nonce_bytes),
        ];
        let entropy_input = seed::<32>(&entropy);
        scan.run(|| drbg.instantiate(false, entropy_input, &*nonce, &[], strength)).unwrap();
        scan.clean(&op("instantiate"), &values);
        scan.pair(i, &op("instantiate"), &[]);

        // Section 10.1.1.3:
        // 1. seed_material = 0x01 || V || entropy_input || additional_input.
        // 2. to 4. as at instantiation.
        let mut values = vec![named("V before", &v), named("C before", &c)];
        v = hash_df::<H>(&[&[0x01], &v, &fresh_bytes], seedlen);
        c = hash_df::<H>(&[&[0x00], &v], seedlen);
        values.extend([named("V", &v), named("C", &c), named("entropy input", &fresh_bytes)]);
        scan.run(|| drbg.reseed(&*fresh, &[])).unwrap();
        scan.clean(&op("reseed"), &values);
        scan.pair(i, &op("reseed"), &[]);

        // 5. reseed_counter = 1.
        let mut reseed_counter = 1u64;
        for (what, additional_input) in
            [("generate_out", &[][..]), ("generate_out with additional input", ADDITIONAL_INPUT)]
        {
            // Section 10.1.1.4.
            let mut values = vec![named("V before", &v), named("C", &c)];
            // 2.1 w = Hash (0x02 || V || additional_input). 2.2 V = (V + w) mod 2^seedlen.
            if !additional_input.is_empty() {
                let w = hash_of::<H>(&[&[0x02], &v, additional_input]);
                add(&mut v, &w);
                values.extend([named("w", &w), named("V with w", &v)]);
            }
            // 3. Hashgen: data = V; w = Hash (data), W = W || w, data = (data + 1) mod 2^seedlen.
            let (mut expected, mut data) = (Vec::new(), v.clone());
            while expected.len() < OUT_LEN {
                let w = hash_of::<H>(&[&data]);
                expected.extend_from_slice(&w);
                values.push(named("output block", &w));
                add(&mut data, &[1]);
            }
            expected.truncate(OUT_LEN);
            // 4. H = Hash (0x03 || V). 5. V = (V + H + C + reseed_counter) mod 2^seedlen.
            let h = hash_of::<H>(&[&[0x03], &v]);
            add(&mut v, &h);
            add(&mut v, &c);
            add(&mut v, &reseed_counter.to_be_bytes());
            values.extend([named("H", &h), named("V", &v)]);
            // 6. reseed_counter = reseed_counter + 1.
            reseed_counter += 1;

            assert_eq!(scan.run(|| drbg.generate_out(additional_input, &mut out[..])), Ok(OUT_LEN));
            assert_eq!(out[..], expected[..], "not Hash_DRBG's output");
            scan.clean(&op(what), &without(&values, &out[..]));
            scan.pair(i, &op(what), &out[..]);
        }
    }
}
