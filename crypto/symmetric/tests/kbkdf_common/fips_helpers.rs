//! Helpers shared by the `kbkdf_fips_*` test binaries: every mode over every PRF, derived or
//! refused.

#![allow(dead_code)]

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_symmetric::kbkdf::{
    KDF_Counter, KDF_DoublePipeline, KDF_Feedback, KDF_KMAC128, KDF_KMAC256, PRF, PRF_CMAC_AES128,
    PRF_CMAC_AES192, PRF_CMAC_AES256, PRF_HMAC,
};

/// What a derivation returned, and the output buffer after it.
pub type Derived = (Result<usize, KDFError>, KeyMaterial<64>);

fn key(len: usize) -> KeyMaterial<32> {
    KeyMaterial::from_bytes_as_type(&[0x42; 32][..len], KeyType::CryptographicRandom).unwrap()
}

/// `len` bytes through `kdf` from a `key_len`-byte key, into a buffer that held stale bytes.
fn derive(kdf: &dyn KDF, key_len: usize, len: usize) -> Derived {
    let mut out =
        KeyMaterial::from_bytes_as_type(&[0xA5; 64], KeyType::CryptographicRandom).unwrap();
    (kdf.derive_key_out(&key(key_len), b"fixed input", len, &mut out), out)
}

/// `len` bytes in each of the three modes over `P`.
pub fn modes<P: PRF>(key_len: usize, len: usize) -> [Derived; 3] {
    [
        derive(&KDF_Counter::<P>::new(), key_len, len),
        derive(&KDF_Feedback::<P>::new(b"iv"), key_len, len),
        derive(&KDF_DoublePipeline::<P>::new(), key_len, len),
    ]
}

/// `len` bytes through each KDF Using KMAC.
pub fn kmac(len: usize) -> [Derived; 2] {
    [derive(&KDF_KMAC128::new(b"label"), 32, len), derive(&KDF_KMAC256::new(b"label"), 32, len)]
}

/// `len` bytes through each KDF the KBKDF self-test gates: each mode over each such PRF, and the
/// KDF Using KMAC.
fn gated(len: usize) -> Vec<Derived> {
    let mut all = Vec::new();
    all.extend(modes::<PRF_HMAC<SHA1>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA224>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA256>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA384>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA512>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA512_224>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA512_256>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA3_224>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA3_256>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA3_384>>(32, len));
    all.extend(modes::<PRF_HMAC<SHA3_512>>(32, len));
    all.extend(modes::<PRF_CMAC_AES128>(16, len));
    all.extend(modes::<PRF_CMAC_AES192>(24, len));
    all.extend(modes::<PRF_CMAC_AES256>(32, len));
    all.extend(kmac(len));
    all
}

/// `len` bytes through each KDF that the KBKDF self-test does not gate: the modes over an HMAC
/// that is not approved.
fn not_gated(len: usize) -> Vec<Derived> {
    let mut all = Vec::new();
    all.extend(modes::<PRF_HMAC<SM3>>(32, len));
    all.extend(modes::<PRF_HMAC<RIPEMD160>>(32, len));
    all
}

fn assert_all_derive(all: Vec<Derived>) {
    for (i, (result, out)) in all.iter().enumerate() {
        assert_eq!(*result, Ok(40), "derivation {i}");
        assert_eq!(out.key_len(), 40, "derivation {i}");
    }
}

pub fn assert_every_gated_kdf_derives() {
    assert_all_derive(gated(40));
}

pub fn assert_every_other_kdf_derives() {
    assert_all_derive(not_gated(40));
}

/// Every derivation is refused with `status`, its output zeroized, for a good length and, the gate
/// being ahead of every check of the request, for a length of zero and one the output cannot hold.
fn assert_all_refused(derive_all: fn(usize) -> Vec<Derived>, status: SelfTestStatus) {
    for len in [40, 0, 65] {
        for (i, (result, out)) in derive_all(len).iter().enumerate() {
            assert_eq!(*result, Err(KDFError::SelfTestNotPassed(status)), "{i}, {len} bytes");
            assert_eq!(out.key_type(), KeyType::Zeroized, "{i}, {len} bytes");
            assert_eq!(out.key_len(), 0, "{i}, {len} bytes");
        }
    }
}

pub fn assert_every_gated_kdf_refused(status: SelfTestStatus) {
    assert_all_refused(gated, status);
}

pub fn assert_every_other_kdf_refused(status: SelfTestStatus) {
    assert_all_refused(not_gated, status);
}
