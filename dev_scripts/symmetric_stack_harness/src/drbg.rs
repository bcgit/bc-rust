//! The DRBGs of bouncycastle_rng: HMAC_DRBG and Hash_DRBG (SP 800-90A Rev. 1 Sections 10.1.2
//! and 10.1.1), each over SHA-256 and SHA-512, and CTR_DRBG (Section 10.2.1) over AES-128,
//! AES-192 and AES-256 with the derivation function and over AES-256 without it, instantiated,
//! reseeded and asked for 80 bytes of output, which cuts the last block short, without and with
//! additional input; CTR_DRBG also for 1000 bytes, which takes its blocks sixteen at a time.
//! Each is run again as a [`ReseedingDRBG`] holds it: made from its entropy source and returned by
//! value, reseeded on demand, asked for output with a reseed first, and ended by a source that
//! fails, after which its own memory is searched too. And each that can be is made from the
//! operating system's entropy.
//!
//! Searched for: the entropy inputs and the nonce; for HMAC_DRBG every value of Key and of V,
//! with the pads, pad states and inner hashes of each HMAC that makes one (`hmac_trace`), and
//! the output blocks; for Hash_DRBG every value of V, C, the `w` and `H` added to V, and the
//! output blocks; for CTR_DRBG every value of Key and of V, the blocks of each update, the
//! chaining values, the key and the output of each derivation and the output blocks. The values
//! are computed here, by hand from the hash or the block cipher, and the output checked against
//! the DRBG's own before they are searched for. An AES key schedule has no name here: the
//! comparison of the two runs is what finds one.
//!
//! Every line fails the check: a DRBG holds its state in `Secret` fields, takes its seeds by
//! reference or drops them zeroized, and writes its output to the caller's buffer, so nothing of
//! a call is meant to outlive it. CTR_DRBG expands an AES key for each update, each derivation
//! and each generate, and wipes the stack under each of its three calls.

use super::*;
use bouncycastle_core::errors::{EntropySourceError, RNGError};
use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES192, CTRDRBG_AES256, CTRDRBG_AES256_NoDF, EntropySource,
    EntropySupplied, HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512,
    ReseedPolicy, ReseedingDRBG, SP800_90A_DRBG,
};
use bouncycastle_symmetric::aes::hazmat::AES192Internal;
use std::marker::PhantomData;

pub(crate) fn run(scan: &mut Scan) {
    hmac_drbg::<SHA256, HMACDRBG_SHA256>(scan, "SHA-256", SecurityStrength::_128bit);
    hmac_drbg::<SHA512, HMACDRBG_SHA512>(scan, "SHA-512", SecurityStrength::_256bit);
    hash_drbg::<SHA256, HashDRBG_SHA256>(scan, "SHA-256", 55, SecurityStrength::_128bit);
    hash_drbg::<SHA512, HashDRBG_SHA512>(scan, "SHA-512", 111, SecurityStrength::_256bit);
    ctr_drbg::<CTRDRBG_AES128>(scan, "AES-128", 16, true, SecurityStrength::_128bit);
    ctr_drbg::<CTRDRBG_AES192>(scan, "AES-192", 24, true, SecurityStrength::_192bit);
    ctr_drbg::<CTRDRBG_AES256>(scan, "AES-256", 32, true, SecurityStrength::_256bit);
    ctr_drbg::<CTRDRBG_AES256_NoDF>(
        scan,
        "AES-256 without the derivation function",
        32,
        false,
        SecurityStrength::_256bit,
    );

    from_os::<HMACDRBG_SHA256>(scan, "HMAC_DRBG-SHA-256");
    from_os::<HMACDRBG_SHA512>(scan, "HMAC_DRBG-SHA-512");
    from_os::<HashDRBG_SHA256>(scan, "Hash_DRBG-SHA-256");
    from_os::<HashDRBG_SHA512>(scan, "Hash_DRBG-SHA-512");
    from_os::<CTRDRBG_AES128>(scan, "CTR_DRBG-AES-128");
    from_os::<CTRDRBG_AES192>(scan, "CTR_DRBG-AES-192");
    from_os::<CTRDRBG_AES256>(scan, "CTR_DRBG-AES-256");

    let hmac = |outlen: usize| HmacDrbgState {
        k: vec![0x00; outlen],
        v: vec![0x01; outlen],
        seen: Values::new(),
    };
    reseeding::<HMACDRBG_SHA256, _, 128>(scan, "HMAC_DRBG-SHA-256", || {
        ByHandHMAC::<SHA256>(hmac(32), PhantomData)
    });
    reseeding::<HMACDRBG_SHA512, _, 128>(scan, "HMAC_DRBG-SHA-512", || {
        ByHandHMAC::<SHA512>(hmac(64), PhantomData)
    });
    reseeding::<HashDRBG_SHA256, _, 128>(scan, "Hash_DRBG-SHA-256", || {
        ByHandHash::<SHA256>::new(55)
    });
    reseeding::<HashDRBG_SHA512, _, 128>(scan, "Hash_DRBG-SHA-512", || {
        ByHandHash::<SHA512>::new(111)
    });
    reseeding::<HashDRBG_SHA512, _, 1024>(scan, "Hash_DRBG-SHA-512, by 1024 bytes,", || {
        ByHandHash::<SHA512>::new(111)
    });
    let ctr = |keylen: usize, df: bool| {
        move || CtrDrbgState { keylen, df, key: vec![0; keylen], v: 0, seen: Values::new() }
    };
    reseeding::<CTRDRBG_AES128, _, 128>(scan, "CTR_DRBG-AES-128", ctr(16, true));
    reseeding::<CTRDRBG_AES192, _, 128>(scan, "CTR_DRBG-AES-192", ctr(24, true));
    reseeding::<CTRDRBG_AES256, _, 128>(scan, "CTR_DRBG-AES-256", ctr(32, true));
    reseeding::<CTRDRBG_AES256_NoDF, _, 128>(
        scan,
        "CTR_DRBG-AES-256 without the derivation function",
        ctr(32, false),
    );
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

/// `Block_Encrypt (key, block)`: the library's AES, one block under a key expanded for it.
fn block_encrypt(key: &[u8], block: &mut [u8; 16]) {
    fn over<P: KeyExpansion<N> + BlockPermutation<16>, const N: usize>(
        key: &[u8],
        block: &mut [u8; 16],
    ) {
        let mut material = KeyMaterial::<N>::new();
        // Key is all zero at instantiation, which only the hazardous form types as a key.
        bouncycastle_core::hazmat::do_hazardous_operations(&mut material, |k| {
            k.set_bytes_as_type(key, KeyType::SymmetricCipherKey)
        })
        .unwrap();
        P::new_allow_weak(&material).unwrap().encrypt_block(block);
    }
    match key.len() {
        16 => over::<AES128Internal, 16>(key, block),
        24 => over::<AES192Internal, 24>(key, block),
        32 => over::<AES256Internal, 32>(key, block),
        other => unreachable!("an AES key of {other} bytes"),
    }
}

/// Key and V of a CTR_DRBG over AES with a key of `keylen` bytes, kept by hand, with every
/// value either has had and what made it.
struct CtrDrbgState {
    keylen: usize,
    /// Whether the derivation function is used.
    df: bool,
    key: Vec<u8>,
    v: u128,
    seen: Values,
}

impl CtrDrbgState {
    /// `seedlen = outlen + keylen`, in bytes (Table 3).
    fn seedlen(&self) -> usize {
        16 + self.keylen
    }

    /// Key and V as they are now: V as the block it is encrypted as, and as the integer the
    /// DRBG holds it as.
    fn state(&mut self, when: &str) {
        self.seen.push(named(&format!("Key {when}"), &self.key));
        self.seen.push(named(&format!("V {when}"), &self.v.to_be_bytes()));
        self.seen.push(named(&format!("V {when}, as an integer"), &self.v.to_ne_bytes()));
    }

    /// `V = (V+1) mod 2^blocklen; output_block = Block_Encrypt (Key, V)`.
    fn next_block(&mut self) -> [u8; 16] {
        self.v = self.v.wrapping_add(1);
        let mut block = self.v.to_be_bytes();
        block_encrypt(&self.key, &mut block);
        block
    }

    /// `CTR_DRBG_Update` (Section 10.2.1.2).
    fn update(&mut self, provided_data: &[u8]) {
        assert_eq!(provided_data.len(), self.seedlen());
        // 2. While (len (temp) < seedlen) do: V = (V+1) mod 2^blocklen;
        //    output_block = Block_Encrypt (Key, V); temp = temp || output_block.
        let mut temp = Vec::new();
        while temp.len() < self.seedlen() {
            let block = self.next_block();
            self.seen.push(named("a block of an update", &block));
            temp.extend_from_slice(&block);
        }
        // 3. temp = leftmost (temp, seedlen). 4. temp = temp ⊕ provided_data.
        temp.truncate(self.seedlen());
        temp.iter_mut().zip(provided_data).for_each(|(t, p)| *t ^= p);
        // 5. Key = leftmost (temp, keylen). 6. V = rightmost (temp, blocklen).
        self.key = temp[..self.keylen].to_vec();
        self.v = u128::from_be_bytes(temp[self.keylen..].try_into().unwrap());
        self.state("after an update");
    }

    /// `Block_Cipher_df (input_string, seedlen)` (Section 10.3.2), with `BCC` (Section 10.3.3).
    fn block_cipher_df(&mut self, input_string: &[u8]) -> Vec<u8> {
        // 2. L = len (input_string)/8. 3. N = number_of_bits_to_return/8.
        // 4. S = L || N || input_string || 0x80. 5. Pad S with zeros to a whole block.
        let mut s = (input_string.len() as u32).to_be_bytes().to_vec();
        s.extend_from_slice(&(self.seedlen() as u32).to_be_bytes());
        s.extend_from_slice(input_string);
        s.push(0x80);
        s.resize(s.len().next_multiple_of(16), 0);
        // 8. K = leftmost (0x00010203...1D1E1F, keylen).
        let k: Vec<u8> = (0u8..32).take(self.keylen).collect();
        // 9. While len (temp) < keylen + outlen, do: IV = i || 0^(outlen - len (i));
        //    temp = temp || BCC (K, (IV || S)); i = i + 1.
        let mut temp = Vec::new();
        for i in 0u32.. {
            if temp.len() >= self.seedlen() {
                break;
            }
            let mut data = i.to_be_bytes().to_vec();
            data.extend_from_slice(&[0; 12]);
            data.extend_from_slice(&s);
            // BCC: chaining_value = 0^outlen; for each block,
            // chaining_value = Block_Encrypt (Key, chaining_value ⊕ block).
            let mut chaining_value = [0u8; 16];
            for block in data.chunks(16) {
                chaining_value.iter_mut().zip(block).for_each(|(c, b)| *c ^= b);
                block_encrypt(&k, &mut chaining_value);
                self.seen.push(named("a chaining value of a derivation", &chaining_value));
            }
            temp.extend_from_slice(&chaining_value);
        }
        // 10. K = leftmost (temp, keylen). 11. X = select (temp, keylen+1, keylen+outlen).
        let k = temp[..self.keylen].to_vec();
        let mut x: [u8; 16] = temp[self.keylen..self.seedlen()].try_into().unwrap();
        self.seen.push(named("the key of a derivation", &k));
        self.seen.push(named("X of a derivation", &x));
        // 13. While len (temp) < number_of_bits_to_return, do: X = Block_Encrypt (K, X);
        //     temp = temp || X. 14. requested_bits = leftmost (temp, number_of_bits_to_return).
        let mut requested_bits = Vec::new();
        while requested_bits.len() < self.seedlen() {
            block_encrypt(&k, &mut x);
            requested_bits.extend_from_slice(&x);
        }
        requested_bits.truncate(self.seedlen());
        self.seen.push(named("the output of a derivation", &requested_bits));
        requested_bits
    }

    /// The seedlen bytes made of the parts of an input: the derivation function of their
    /// concatenation or, without it, their XOR, each padded with zeros (Sections 10.2.1.3.1
    /// and 10.2.1.4.1).
    fn to_seedlen(&mut self, parts: &[&[u8]]) -> Vec<u8> {
        if self.df {
            return self.block_cipher_df(&parts.concat());
        }
        let mut out = vec![0u8; self.seedlen()];
        for part in parts {
            assert!(part.len() <= out.len());
            out.iter_mut().zip(*part).for_each(|(o, p)| *o ^= p);
        }
        self.seen.push(named("seed material", &out));
        out
    }

    /// The generate process (Section 10.2.1.5), steps 2 to 6: `len` bytes of output, and its
    /// blocks.
    fn generate(&mut self, additional_input: &[u8], len: usize) -> (Vec<u8>, Values) {
        // 2. If (additional_input ≠ Null), then additional_input is made seedlen bits and
        //    (Key, V) = CTR_DRBG_Update (additional_input, Key, V). Else additional_input = 0^seedlen.
        let mut provided_data = vec![0u8; self.seedlen()];
        if !additional_input.is_empty() {
            provided_data = self.to_seedlen(&[additional_input]);
            self.update(&provided_data);
        }
        // 4. While (len (temp) < requested_number_of_bits) do: V = (V+1) mod 2^blocklen;
        //    output_block = Block_Encrypt (Key, V); temp = temp || output_block.
        let (mut temp, mut blocks) = (Vec::new(), Values::new());
        while temp.len() < len {
            let block = self.next_block();
            temp.extend_from_slice(&block);
            blocks.push(named("output block", &block));
        }
        // 5. returned_bits = leftmost (temp, requested_number_of_bits).
        temp.truncate(len);
        // 6. (Key, V) = CTR_DRBG_Update (additional_input, Key, V).
        self.update(&provided_data);
        (temp, blocks)
    }
}

/// The bytes asked of CTR_DRBG's long generate: more than the sixteen blocks it encrypts at a
/// time, and not a whole number of blocks.
const CTR_LONG_OUT_LEN: usize = 1000;

/// CTR_DRBG over AES with a key of `keylen` bytes, with the derivation function (`df`) or
/// without it: the calls [`hmac_drbg`] makes, and a generate of [`CTR_LONG_OUT_LEN`] bytes.
/// Without the derivation function the entropy input is seedlen bytes and there is no nonce.
fn ctr_drbg<D>(scan: &mut Scan, name: &str, keylen: usize, df: bool, strength: SecurityStrength)
where
    D: SP800_90A_DRBG + NewUninitialized,
{
    let op = |what: &str| format!("CTR_DRBG-{name} {what}");
    let (entropy_len, nonce_len) = if df { (keylen, 16) } else { (16 + keylen, 0) };
    // An empty nonce is a `KeyMaterial` that was never set.
    let seed_of = |bytes: &[u8]| {
        if bytes.is_empty() { KeyMaterial::<48>::new() } else { seed::<48>(bytes) }
    };
    let mut drbg = Box::new(D::new_uninitialized());
    let mut nonce = Box::new(seed_of(&[]));
    let mut fresh = Box::new(seed_of(&[]));
    let mut out = Box::new([0u8; CTR_LONG_OUT_LEN]);

    for i in 0..2 {
        let entropy = bytes_of(&format!("CTR_DRBG-{name} entropy {i}"), entropy_len);
        let nonce_bytes = bytes_of(&format!("CTR_DRBG-{name} nonce {i}"), nonce_len);
        let fresh_bytes = bytes_of(&format!("CTR_DRBG-{name} reseed {i}"), entropy_len);
        *drbg = D::new_uninitialized();
        *nonce = seed_of(&nonce_bytes);
        *fresh = seed_of(&fresh_bytes);
        // Section 10.2.1.3: Key = 0^keylen, V = 0^blocklen.
        let mut state =
            CtrDrbgState { keylen, df, key: vec![0; keylen], v: 0, seen: Values::new() };

        // Section 10.2.1.3: seed_material from the entropy input and the nonce, then
        // (Key, V) = CTR_DRBG_Update (seed_material, Key, V).
        let seed_material = state.to_seedlen(&[&entropy, &nonce_bytes]);
        state.update(&seed_material);
        let mut values = std::mem::take(&mut state.seen);
        values.push(named("entropy input", &entropy));
        values.push(named("nonce", &nonce_bytes));
        let entropy_input = seed_of(&entropy);
        scan.run(|| drbg.instantiate(false, entropy_input, &*nonce, &[], strength)).unwrap();
        scan.clean(&op("instantiate"), &values);
        scan.pair(i, &op("instantiate"), &[]);

        // Section 10.2.1.4: seed_material from the entropy input, then the update.
        state.state("before");
        let seed_material = state.to_seedlen(&[&fresh_bytes]);
        state.update(&seed_material);
        let mut values = std::mem::take(&mut state.seen);
        values.push(named("entropy input", &fresh_bytes));
        scan.run(|| drbg.reseed(&*fresh, &[])).unwrap();
        scan.clean(&op("reseed"), &values);
        scan.pair(i, &op("reseed"), &[]);

        for (what, additional_input, len) in [
            ("generate_out", &[][..], OUT_LEN),
            ("generate_out with additional input", ADDITIONAL_INPUT, OUT_LEN),
            ("generate_out of 1000 bytes", &[][..], CTR_LONG_OUT_LEN),
        ] {
            state.state("before");
            let (expected, blocks) = state.generate(additional_input, len);
            let mut values = std::mem::take(&mut state.seen);
            values.extend(blocks);
            let out = &mut out[..len];
            assert_eq!(scan.run(|| drbg.generate_out(additional_input, out)), Ok(len));
            assert_eq!(out[..], expected[..], "not CTR_DRBG's output");
            // The output is the caller's; what of the last block was not asked for is not.
            scan.clean(&op(what), &without(&values, out));
            scan.pair(i, &op(what), out);
        }
    }
}

/// A DRBG kept by hand, for [`reseeding`]: each call returns what it handled.
trait ByHand {
    /// Instantiates it from `entropy_input`, with no nonce and no personalization string.
    fn instantiate(&mut self, entropy_input: &[u8]) -> Values;
    fn reseed(&mut self, entropy_input: &[u8], additional_input: &[u8]) -> Values;
    /// [`OUT_LEN`] bytes, without additional input, the first after a reseed.
    fn generate(&mut self) -> (Vec<u8>, Values);
}

struct ByHandHMAC<H>(HmacDrbgState, PhantomData<H>);

impl<H: Chaining> ByHand for ByHandHMAC<H> {
    fn instantiate(&mut self, entropy_input: &[u8]) -> Values {
        self.reseed(entropy_input, &[])
    }

    fn reseed(&mut self, entropy_input: &[u8], additional_input: &[u8]) -> Values {
        let before = (self.0.k.clone(), self.0.v.clone());
        self.0.update::<H>(&[entropy_input, additional_input].concat());
        self.0.take((&before.0, &before.1))
    }

    fn generate(&mut self) -> (Vec<u8>, Values) {
        let (out, blocks) = self.0.generate::<H>(&[]);
        let mut values = std::mem::take(&mut self.0.seen);
        values.extend(blocks);
        (out, values)
    }
}

struct ByHandHash<H> {
    seedlen: usize,
    v: Vec<u8>,
    c: Vec<u8>,
    hash: PhantomData<H>,
}

impl<H: Chaining> ByHandHash<H> {
    fn new(seedlen: usize) -> Self {
        Self { seedlen, v: Vec::new(), c: Vec::new(), hash: PhantomData }
    }

    fn seed(&mut self, seed_material: &[&[u8]]) -> Values {
        self.v = hash_df::<H>(seed_material, self.seedlen);
        self.c = hash_df::<H>(&[&[0x00], &self.v], self.seedlen);
        vec![named("V", &self.v), named("C", &self.c)]
    }
}

impl<H: Chaining> ByHand for ByHandHash<H> {
    fn instantiate(&mut self, entropy_input: &[u8]) -> Values {
        self.seed(&[entropy_input])
    }

    fn reseed(&mut self, entropy_input: &[u8], additional_input: &[u8]) -> Values {
        let before = (self.v.clone(), self.c.clone());
        let mut values = self.seed(&[&[0x01], &before.0, entropy_input, additional_input]);
        values.extend([named("V before", &before.0), named("C before", &before.1)]);
        values
    }

    /// Section 10.1.1.4, as [`hash_drbg`] has it.
    fn generate(&mut self) -> (Vec<u8>, Values) {
        let (mut out, mut data, mut values) = (Vec::new(), self.v.clone(), Values::new());
        while out.len() < OUT_LEN {
            let w = hash_of::<H>(&[&data]);
            out.extend_from_slice(&w);
            values.push(named("output block", &w));
            add(&mut data, &[1]);
        }
        out.truncate(OUT_LEN);
        let h = hash_of::<H>(&[&[0x03], &self.v]);
        add(&mut self.v, &h);
        add(&mut self.v, &self.c);
        add(&mut self.v, &[1]);
        values.extend([named("H", &h), named("V", &self.v)]);
        (out, values)
    }
}

impl ByHand for CtrDrbgState {
    fn instantiate(&mut self, entropy_input: &[u8]) -> Values {
        self.reseed(entropy_input, &[])
    }

    fn reseed(&mut self, entropy_input: &[u8], additional_input: &[u8]) -> Values {
        if self.v != 0 {
            self.state("before");
        }
        let seed_material = self.to_seedlen(&[entropy_input, additional_input]);
        self.update(&seed_material);
        std::mem::take(&mut self.seen)
    }

    fn generate(&mut self) -> (Vec<u8>, Values) {
        let (out, blocks) = CtrDrbgState::generate(self, &[], OUT_LEN);
        let mut values = std::mem::take(&mut self.seen);
        values.extend(blocks);
        (out, values)
    }
}

/// A source of full entropy that gives the bytes at `next`, on the heap, and with no bytes there
/// fails.
struct HeapSource<'a> {
    next: &'a std::cell::RefCell<Vec<u8>>,
}

impl EntropySource for HeapSource<'_> {
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        let len = min_entropy_bits / 8;
        if self.next.borrow().is_empty() {
            return Err(EntropySourceError::Failed("no bytes"));
        }
        out[..len].copy_from_slice(&self.next.borrow()[..len]);
        Ok(EntropySupplied { len, entropy_bits: min_entropy_bits })
    }

    fn is_prediction_resistant(&self) -> bool {
        true
    }

    fn is_full_entropy(&self) -> bool {
        true
    }
}

/// `D` in a [`ReseedingDRBG`] with a seed buffer of `N` bytes: made, and so returned by value;
/// reseeded; and asked for [`OUT_LEN`] bytes, which it reseeds itself for first.
fn reseeding<D, T, const N: usize>(scan: &mut Scan, name: &str, by_hand: impl Fn() -> T)
where
    D: SP800_90A_DRBG + NewUninitialized,
    T: ByHand,
{
    let op = |what: &str| format!("{name} in a ReseedingDRBG {what}");
    let strength = D::MAX_SECURITY_STRENGTH.as_int() as usize;
    let first_len = D::FULL_ENTROPY_SEED_LEN.unwrap_or(strength * 3 / 16);
    let then_len = D::FULL_ENTROPY_SEED_LEN.unwrap_or(strength / 8);
    let next = Box::new(std::cell::RefCell::new(Vec::new()));
    let mut slot = Slot::<Result<ReseedingDRBG<D, HeapSource, N>, RNGError>>::new();
    let mut out = Box::new([0u8; OUT_LEN]);

    for i in 0..2 {
        let mut state = by_hand();
        let draw = |what: &str, len: usize| {
            let entropy = bytes_of(&format!("{name} {what} {i}"), len);
            // At one address in both runs.
            let mut next = next.borrow_mut();
            next.resize(128, 0);
            next[..len].copy_from_slice(&entropy);
            entropy
        };

        let entropy = draw("first", first_len);
        let mut values = state.instantiate(&entropy);
        values.push(named("entropy input", &entropy));
        scan.run_into(&mut slot, || {
            ReseedingDRBG::new(HeapSource { next: &next }, &[], ReseedPolicy::PredictionResistance)
        });
        scan.clean(&op("new"), &values);
        scan.pair(i, &op("new"), &[]);
        let drbg = slot.get_mut().as_mut().ok().expect("a DRBG");

        let entropy = draw("second", then_len);
        let mut values = state.reseed(&entropy, ADDITIONAL_INPUT);
        values.push(named("entropy input", &entropy));
        scan.run(|| drbg.reseed_now(ADDITIONAL_INPUT)).unwrap();
        scan.clean(&op("reseed_now"), &values);
        scan.pair(i, &op("reseed_now"), &[]);

        let entropy = draw("third", then_len);
        let mut values = state.reseed(&entropy, ADDITIONAL_INPUT);
        values.push(named("entropy input", &entropy));
        let (expected, generated) = state.generate();
        values.extend(generated);
        assert_eq!(scan.run(|| drbg.generate_out(ADDITIONAL_INPUT, &mut out[..])), Ok(OUT_LEN));
        assert_eq!(out[..], expected[..], "not the DRBG's output");
        scan.clean(&op("generate_out, after a reseed"), &without(&values, &out[..]));
        scan.pair(i, &op("generate_out, after a reseed"), &out[..]);

        // The failure of its source, which ends the DRBG: its state goes, from the memory the
        // DRBG is in and not to the stack.
        scan.memory(&op("holding its state"), &slot.image(), &values, true);
        let drbg = slot.get_mut().as_mut().ok().expect("a DRBG");
        next.borrow_mut().clear();
        let ended = scan.run(|| drbg.generate_out(ADDITIONAL_INPUT, &mut out[..]));
        assert!(matches!(ended, Err(RNGError::EntropySourceError(_))));
        scan.clean(&op("generate_out, its source having failed"), &values);
        scan.pair(i, &op("generate_out, its source having failed"), &[]);
        scan.memory(&op("that has ended"), &slot.image(), &values, false);

        // The caller's form `ReseedingDRBG::new`'s docs give: used in the `Result` it came in,
        // and dropped there. Both draws start at the same bytes.
        let mut state = by_hand();
        let entropy = draw("fourth", first_len);
        let mut values = state.instantiate(&entropy);
        values.extend(state.reseed(&entropy[..then_len], ADDITIONAL_INPUT));
        values.push(named("entropy input", &entropy));
        let (expected, generated) = state.generate();
        values.extend(generated);
        let used = scan.run(|| {
            let mut made = ReseedingDRBG::<D, _, N>::new(
                HeapSource { next: &next },
                &[],
                ReseedPolicy::PredictionResistance,
            );
            let drbg = match made {
                Ok(ref mut drbg) => drbg,
                Err(e) => return Err(e),
            };
            drbg.generate_out(ADDITIONAL_INPUT, &mut out[..])
        });
        assert_eq!(used, Ok(OUT_LEN));
        assert_eq!(out[..], expected[..], "not the DRBG's output");
        scan.clean(&op("made and used in its Result"), &without(&values, &out[..]));
        scan.pair(i, &op("made and used in its Result"), &out[..]);
    }
}

/// `D` seeded from the operating system and returned by value. Its entropy is not known here,
/// so what is searched for is the state it was returned with, and no two runs are compared.
fn from_os<D: Default>(scan: &mut Scan, name: &str) {
    let mut slot = Slot::<D>::new();
    scan.run_into(&mut slot, D::default);
    let state: Vec<u8> = slot
        .image()
        .chunks_exact(8)
        .filter(|word| word.iter().filter(|b| **b != 0 && **b != PAINT).count() >= 4)
        .flatten()
        .copied()
        .collect();
    assert!(state.len() >= 32, "{name}: a state of {} bytes", state.len());
    scan.clean(&format!("{name} from the operating system"), &vec![named("the state", &state)]);
}
