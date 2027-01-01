//! Helpers shared by the `module_gate_fips_*` and `integrity_fips_module_gate_tests` binaries:
//! every service of the crate that has no FIPS 140-3 self-test of its own, each way of making
//! it, and checks that each is made, or refused. The services are SM3, the four RIPEMD hashes,
//! BLAKE2b and BLAKE2s (hash and MAC), BLAKE3 (hash, XOF, keyed hash, key derivation), HMAC and
//! HKDF over SM3, RIPEMD-160 or a hash from another crate, the one-step and X9.63 KDFs over a
//! hash from another crate, PBKDF2 over SM3, RIPEMD-160 or such a hash, Argon2id, and scrypt, which
//! passes PBKDF2's gate.

#![allow(dead_code)]

use bouncycastle_core::errors::{HashError, KDFError, MACError, SuspendableError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey};
use bouncycastle_core::traits::{
    Algorithm, FinishToken, Hash, HashAlgParams, HashOneShot, KDF, MACGenerator, MACVerifier,
    Suspendable, XOF, XOFOneShot, XOFSqueezer,
};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
use bouncycastle_digest::blake2::{
    BLAKE2b_512, BLAKE2b_512_MACKey, BLAKE2s_256, BLAKE2s_256_MACKey,
    SUSPENDED_BLAKE2B_512_STATE_LEN, SUSPENDED_BLAKE2S_256_STATE_LEN,
};
use bouncycastle_digest::blake3::{
    BLAKE3, BLAKE3DeriveKey, BLAKE3DeriveKeySqueezer, BLAKE3KeyedHashKey, BLAKE3KeyedSqueezer,
    BLAKE3Squeezer, SUSPENDED_BLAKE3_SQUEEZER_STATE_LEN, SUSPENDED_BLAKE3_STATE_LEN,
};
use bouncycastle_digest::concatkdf::{ConcatKDF, ConcatKDFParams};
use bouncycastle_digest::hkdf::{HKDF, HKDFParams, hazmat as hkdf_hazmat};
use bouncycastle_digest::hmac::{HMACKey, HMACParams, hazmat as hmac_hazmat};
use bouncycastle_digest::pbkdf2::{PBKDF2, hazmat::pbkdf2_into};
use bouncycastle_digest::ripemd::{
    RIPEMD128, RIPEMD160, RIPEMD256, RIPEMD320, SUSPENDED_RIPEMD128_STATE_LEN,
    SUSPENDED_RIPEMD160_STATE_LEN, SUSPENDED_RIPEMD256_STATE_LEN, SUSPENDED_RIPEMD320_STATE_LEN,
};
use bouncycastle_digest::scrypt::{Scrypt, ScryptParams};
use bouncycastle_digest::sm3::{SM3, SUSPENDED_SM3_STATE_LEN};
use bouncycastle_digest::x963kdf::{X963KDF, X963KDFParams};
use core::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// A hash from outside the crate, with no gate of its own: the bytes of the message XORed into
/// 32 bytes in turn. Not a hash function; it only has to be one the module cannot gate itself.
#[derive(Clone, Default)]
pub struct Foreign {
    state: [u8; 32],
    at: usize,
}

impl Algorithm for Foreign {
    const ALG_NAME: &'static str = "Foreign";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
}

impl HashAlgParams for Foreign {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
}

impl Hash for Foreign {
    fn block_bitlen(&self) -> usize {
        512
    }

    fn output_len(&self) -> usize {
        32
    }

    fn do_update(&mut self, data: &[u8]) {
        for byte in data {
            self.state[self.at % 32] ^= byte.rotate_left((self.at / 32 % 8) as u32);
            self.at += 1;
        }
    }

    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        output.fill(0);
        let n = output.len().min(32);
        output[..n].copy_from_slice(&self.state[..n]);
        n
    }

    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        _partial_byte: u8,
        _num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        Ok(self.finish_into(token, output))
    }
}

impl HashOneShot for Foreign {}

impl HMACParams for Foreign {
    type MACKey = KeyMaterial<32>;
    const HMAC_ALG_NAME: &'static str = "HMAC-Foreign";
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
    const HMAC_OID: &'static [u32] = &[];
    const HMAC_OID_DER: &'static [u8] = &[];
}

impl HKDFParams for Foreign {
    const HKDF_ALG_NAME: &'static str = "HKDF-Foreign";
}

impl ConcatKDFParams for Foreign {
    const CONCAT_KDF_ALG_NAME: &'static str = "ConcatKDF-Foreign";
}

impl X963KDFParams for Foreign {
    const X963KDF_ALG_NAME: &'static str = "X963KDF-Foreign";
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// The message of the panic `f` ends in.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let Err(payload) = catch_unwind(AssertUnwindSafe(f)) else { panic!("not refused") };
    *payload.downcast::<String>().expect("a formatted panic message")
}

/// 32 bytes typed as a MAC key, at 256 bits.
pub fn mac_key() -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(&[0x0b; 32], KeyType::MACKey).unwrap()
}

/// 32 bytes of full-entropy keying material.
pub fn ikm() -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::CryptographicRandom).unwrap()
}

/// An output buffer holding stale bytes, so that a test can see it zeroized.
pub fn stale() -> KeyMaterial<64> {
    KeyMaterial::<64>::from_bytes_as_type(&[0xA5; 64], KeyType::CryptographicRandom).unwrap()
}

/// An HMAC key over `H`, through the weak-key constructor.
pub fn hmac_key<H: HMACParams>() -> Result<HMACKey<H>, MACError> {
    HMACKey::<H>::from_key_material_allow_weak(&mac_key())
}

/// 32 bytes through `kdf`'s `KDF` derivation into a buffer that held stale bytes, which is
/// returned with the result.
pub fn derive(kdf: &dyn KDF) -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    (kdf.derive_key_out(&ikm(), b"info", 32, &mut out), out)
}

/// PBKDF2 over HMAC with `H`: 32 bytes, two iterations.
pub fn pbkdf2<H: HMACParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    let two = NonZeroU32::new(2).unwrap();
    (PBKDF2::<H>::derive_key_out(&ikm(), b"salt", two, 32, &mut out), out)
}

/// PBKDF2's plain-buffer form over HMAC with `H`, into a buffer that held stale bytes.
pub fn pbkdf2_plain<H: HMACParams>() -> (Result<usize, KDFError>, [u8; 32]) {
    let mut out = [0xA5u8; 32];
    let password = ikm();
    let keys: [&dyn KeyMaterialTrait; 1] = [&password];
    (pbkdf2_into::<H>(&keys, b"salt", NonZeroU32::MIN, &mut out), out)
}

/// The smallest scrypt: `N = 2`, `r = 1`, `p = 1`.
pub fn scrypt_instance() -> Scrypt {
    Scrypt::new(ScryptParams::new(1, 1, 1).unwrap())
}

/// scrypt over caller memory, and, with `alloc`, over its own.
pub fn scrypt() -> Vec<(Result<usize, KDFError>, KeyMaterial<64>)> {
    let scrypt = scrypt_instance();
    let mut work = vec![0u8; scrypt.params().work_len()];
    let mut out = stale();
    let with_memory = scrypt.derive_key_with_memory_out(&ikm(), b"salt", 32, &mut work, &mut out);
    let mut results = vec![(with_memory, out)];
    #[cfg(feature = "alloc")]
    {
        let mut out = stale();
        results.push((scrypt.derive_key_out(&ikm(), b"salt", 32, &mut out), out));
    }
    results
}

/// The least Argon2id, over caller memory, and, with `alloc`, over its own. Its password is under
/// the 14 bytes that PBKDF2 and scrypt ask for.
pub fn argon2id() -> Vec<(Result<usize, KDFError>, KeyMaterial<64>)> {
    let argon2id = Argon2id::new(Argon2Params::new(8, 1, 1).unwrap());
    let password = KeyMaterial::<13>::from_bytes_as_type(&[b'p'; 13], KeyType::Unknown).unwrap();
    let mut work = vec![0u8; argon2id.params().work_len()];
    let mut out = stale();
    let with_memory =
        argon2id.derive_key_with_memory_out(&password, b"salt", 32, &mut work, &mut out);
    let refused = with_memory.is_err();
    let mut results = vec![(with_memory, out)];
    // The gate comes before the checks of the arguments.
    if refused {
        let mut out = stale();
        results.push((
            argon2id.derive_key_with_memory_out(&password, b"salt", 0, &mut [], &mut out),
            out,
        ));
    }
    #[cfg(feature = "alloc")]
    {
        let mut out = stale();
        results.push((argon2id.derive_key_out(&password, b"salt", 32, &mut out), out));
        // The gate comes before the limit on the memory.
        if refused {
            let mut out = stale();
            let limited = argon2id.with_max_work_len(0);
            results.push((limited.derive_key_out(&password, b"salt", 32, &mut out), out));
        }
    }
    results
}

/// What a test makes before the module fails, to use after it.
pub struct Made {
    pub sm3: SM3,
    pub ripemd160: RIPEMD160,
    pub ripemd256: RIPEMD256,
    pub blake2b: BLAKE2b_512,
    pub blake2s: BLAKE2s_256,
    pub blake2b_key: BLAKE2b_512_MACKey,
    pub blake2s_key: BLAKE2s_256_MACKey,
    pub blake3: BLAKE3,
    pub blake3_squeezer: BLAKE3Squeezer,
    pub blake3_key: BLAKE3KeyedHashKey,
    pub blake3_derive: BLAKE3DeriveKey,
    pub blake3_keyed_squeezer: BLAKE3KeyedSqueezer,
    pub blake3_derive_squeezer: BLAKE3DeriveKeySqueezer,
    pub hmac_sm3: HMACKey<SM3>,
    pub hmac_ripemd160: HMACKey<RIPEMD160>,
    pub hmac_foreign: HMACKey<Foreign>,
    pub hkdf_sm3: HKDF<SM3>,
    pub suspended: Suspended,
}

/// A suspended state of each suspendable service.
#[derive(Clone, Copy)]
pub struct Suspended {
    pub sm3: [u8; SUSPENDED_SM3_STATE_LEN],
    pub ripemd128: [u8; SUSPENDED_RIPEMD128_STATE_LEN],
    pub ripemd160: [u8; SUSPENDED_RIPEMD160_STATE_LEN],
    pub ripemd256: [u8; SUSPENDED_RIPEMD256_STATE_LEN],
    pub ripemd320: [u8; SUSPENDED_RIPEMD320_STATE_LEN],
    pub blake2b: [u8; SUSPENDED_BLAKE2B_512_STATE_LEN],
    pub blake2s: [u8; SUSPENDED_BLAKE2S_256_STATE_LEN],
    pub blake3: [u8; SUSPENDED_BLAKE3_STATE_LEN],
    pub blake3_squeezer: [u8; SUSPENDED_BLAKE3_SQUEEZER_STATE_LEN],
}

impl Suspended {
    /// States no service made: `from_suspended` is gated before it reads its input, so in a
    /// module that never admitted anything these do as well as real ones.
    pub fn zeros() -> Self {
        Self {
            sm3: [0; SUSPENDED_SM3_STATE_LEN],
            ripemd128: [0; SUSPENDED_RIPEMD128_STATE_LEN],
            ripemd160: [0; SUSPENDED_RIPEMD160_STATE_LEN],
            ripemd256: [0; SUSPENDED_RIPEMD256_STATE_LEN],
            ripemd320: [0; SUSPENDED_RIPEMD320_STATE_LEN],
            blake2b: [0; SUSPENDED_BLAKE2B_512_STATE_LEN],
            blake2s: [0; SUSPENDED_BLAKE2S_256_STATE_LEN],
            blake3: [0; SUSPENDED_BLAKE3_STATE_LEN],
            blake3_squeezer: [0; SUSPENDED_BLAKE3_SQUEEZER_STATE_LEN],
        }
    }
}

/// Every service is made and works; returns one of each, with input taken, for use later.
pub fn make_every_service() -> Made {
    // The hashes: `new`, `Default`, a one-shot, and a resumed state.
    let mut sm3 = SM3::new();
    sm3.do_update(b"ab");
    let _ = SM3::default().do_final();
    let _ = SM3::hash(b"abc");
    let _ = RIPEMD128::hash(b"abc");
    let _ = RIPEMD320::hash(b"abc");
    let mut ripemd160 = RIPEMD160::new();
    ripemd160.do_update(b"ab");
    let mut ripemd256 = RIPEMD256::default();
    ripemd256.do_update(b"ab");
    let mut blake2b = BLAKE2b_512::new();
    blake2b.do_update(b"ab");
    let mut blake2s = BLAKE2s_256::default();
    blake2s.do_update(b"ab");
    let _ = BLAKE2b_512::hash(b"abc");
    let mut blake3 = BLAKE3::new();
    blake3.do_update(b"ab");
    let mut xof = [0u8; 80];
    assert_eq!(BLAKE3::xof_out(b"abc", &mut xof), 80);
    let mut blake3_squeezer = BLAKE3::new().into_squeezer();
    assert_eq!(blake3_squeezer.do_output_out(&mut xof), 80);

    let suspended = Suspended {
        sm3: sm3.clone().suspend(),
        ripemd128: RIPEMD128::new().suspend(),
        ripemd160: ripemd160.clone().suspend(),
        ripemd256: ripemd256.clone().suspend(),
        ripemd320: RIPEMD320::new().suspend(),
        blake2b: blake2b.clone().suspend(),
        blake2s: blake2s.clone().suspend(),
        blake3: blake3.clone().suspend(),
        blake3_squeezer: blake3_squeezer.clone().suspend(),
    };
    let _ = SM3::from_suspended(suspended.sm3).unwrap().do_final();
    let _ = RIPEMD128::from_suspended(suspended.ripemd128).unwrap().do_final();
    let _ = RIPEMD160::from_suspended(suspended.ripemd160).unwrap().do_final();
    let _ = RIPEMD256::from_suspended(suspended.ripemd256).unwrap().do_final();
    let _ = RIPEMD320::from_suspended(suspended.ripemd320).unwrap().do_final();
    let _ = BLAKE2b_512::from_suspended(suspended.blake2b).unwrap().do_final();
    let _ = BLAKE2s_256::from_suspended(suspended.blake2s).unwrap().do_final();
    let _ = BLAKE3::from_suspended(suspended.blake3).unwrap().do_final();
    let _ = BLAKE3Squeezer::from_suspended(suspended.blake3_squeezer).unwrap().do_output(8);

    // The MACs: a key, a tag, a verification.
    let blake2b_key = BLAKE2b_512_MACKey::from_key_material(&mac_key()).unwrap();
    blake2b_key.verify(b"abc", &blake2b_key.mac(b"abc")).unwrap();
    let blake2s_key = BLAKE2s_256_MACKey::from_key_material_allow_weak(&mac_key()).unwrap();
    blake2s_key.verify(b"abc", &blake2s_key.mac(b"abc")).unwrap();
    let blake3_key = BLAKE3KeyedHashKey::from_key_material(&mac_key()).unwrap();
    blake3_key.verify(b"abc", &blake3_key.mac(b"abc")).unwrap();
    let blake3_keyed_squeezer = blake3_key.create_generator().into_squeezer();
    let hmac_sm3 = hmac_key::<SM3>().unwrap();
    hmac_sm3.verify(b"abc", &hmac_sm3.mac(b"abc")).unwrap();
    let hmac_ripemd160 = hmac_key::<RIPEMD160>().unwrap();
    hmac_ripemd160.verify(b"abc", &hmac_ripemd160.mac(b"abc")).unwrap();
    let hmac_foreign = hmac_key::<Foreign>().unwrap();
    hmac_foreign.verify(b"abc", &hmac_foreign.mac(b"abc")).unwrap();

    // The KDFs.
    let mut blake3_derive = BLAKE3DeriveKey::new(b"context");
    blake3_derive.do_update(b"ab");
    let blake3_derive_squeezer = blake3_derive.clone().into_squeezer();
    let mut out = stale();
    assert_eq!(BLAKE3DeriveKey::new(b"context").derive_key_out(&ikm(), 32, &mut out), Ok(32));
    assert_eq!(derive(&HKDF::<SM3>::new()).0, Ok(32));
    assert_eq!(derive(&HKDF::<RIPEMD160>::new()).0, Ok(32));
    assert_eq!(derive(&HKDF::<Foreign>::new()).0, Ok(32));
    assert_eq!(derive(&ConcatKDF::<Foreign>::new()).0, Ok(32));
    assert_eq!(derive(&X963KDF::<Foreign>::new()).0, Ok(32));
    assert_eq!(pbkdf2::<SM3>().0, Ok(32));
    assert_eq!(pbkdf2::<Foreign>().0, Ok(32));
    assert_eq!(pbkdf2_plain::<SM3>().0, Ok(32));
    for (result, _) in scrypt().into_iter().chain(argon2id()) {
        assert_eq!(result, Ok(32));
    }
    let mut hkdf_sm3 = HKDF::<SM3>::new();
    let salt = KeyMaterial::<16>::from_bytes_as_type(&[0x01; 16], KeyType::MACKey).unwrap();
    hkdf_sm3.do_extract_init(&salt).unwrap();
    hkdf_sm3.do_extract_update_key(&ikm()).unwrap();

    Made {
        sm3,
        ripemd160,
        ripemd256,
        blake2b,
        blake2s,
        blake2b_key,
        blake2s_key,
        blake3,
        blake3_squeezer,
        blake3_key,
        blake3_derive,
        blake3_keyed_squeezer,
        blake3_derive_squeezer,
        hmac_sm3,
        hmac_ripemd160,
        hmac_foreign,
        hkdf_sm3,
        suspended,
    }
}

/// No service is made: a constructor that returns no `Result` panics, and one that returns one
/// refuses through it with `SelfTestNotPassed(Failed)`, leaving nothing in its output.
pub fn assert_no_service_is_made(suspended: &Suspended) {
    // The hashes.
    assert!(panics(SM3::new));
    assert!(panics(SM3::default));
    assert!(panics(|| SM3::hash(b"abc")));
    assert!(panics(RIPEMD128::new));
    assert!(panics(RIPEMD160::default));
    assert!(panics(|| RIPEMD256::hash(b"abc")));
    assert!(panics(RIPEMD320::new));
    assert!(panics(BLAKE2b_512::new));
    assert!(panics(BLAKE2b_512::default));
    assert!(panics(|| BLAKE2s_256::hash(b"abc")));
    assert!(panics(BLAKE2s_256::new));
    assert!(panics(BLAKE3::new));
    assert!(panics(BLAKE3::default));
    assert!(panics(|| BLAKE3::hash(b"abc")));
    let mut xof = [0xAAu8; 80];
    assert!(panics(|| BLAKE3::xof_out(b"abc", &mut xof)));
    assert!(panics(|| BLAKE3DeriveKey::new(b"context")));

    let resumed = Some(SuspendableError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(SM3::from_suspended(suspended.sm3).err(), resumed);
    assert_eq!(RIPEMD128::from_suspended(suspended.ripemd128).err(), resumed);
    assert_eq!(RIPEMD160::from_suspended(suspended.ripemd160).err(), resumed);
    assert_eq!(RIPEMD256::from_suspended(suspended.ripemd256).err(), resumed);
    assert_eq!(RIPEMD320::from_suspended(suspended.ripemd320).err(), resumed);
    assert_eq!(BLAKE2b_512::from_suspended(suspended.blake2b).err(), resumed);
    assert_eq!(BLAKE2s_256::from_suspended(suspended.blake2s).err(), resumed);
    assert_eq!(BLAKE3::from_suspended(suspended.blake3).err(), resumed);
    assert_eq!(BLAKE3Squeezer::from_suspended(suspended.blake3_squeezer).err(), resumed);

    // The MAC keys, by each constructor.
    let key = Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(BLAKE2b_512_MACKey::from_key_material(&mac_key()).err(), key);
    assert_eq!(BLAKE2b_512_MACKey::from_key_material_allow_weak(&mac_key()).err(), key);
    assert_eq!(BLAKE2s_256_MACKey::from_key_material(&mac_key()).err(), key);
    assert_eq!(BLAKE2s_256_MACKey::from_key_material_allow_weak(&mac_key()).err(), key);
    assert_eq!(BLAKE3KeyedHashKey::from_key_material(&mac_key()).err(), key);
    assert_eq!(BLAKE3KeyedHashKey::from_key_material_allow_weak(&mac_key()).err(), key);
    assert_eq!(hmac_key::<SM3>().err(), key);
    assert_eq!(hmac_key::<RIPEMD160>().err(), key);
    assert_eq!(hmac_key::<Foreign>().err(), key);
    assert_eq!(HMACKey::<SM3>::from_key_material(&mac_key()).err(), key);
    // A key of the wrong type is refused by the gate first, not for its type.
    assert_eq!(HMACKey::<Foreign>::from_key_material(&ikm()).err(), key);
    assert_eq!(BLAKE2b_512_MACKey::from_key_material(&ikm()).err(), key);
    // Nor is one drawn: the gate answers before the RNG is asked.
    assert_eq!(BLAKE2b_512_MACKey::generate(&mut FailingRNG).err(), key);
    assert_eq!(BLAKE2s_256_MACKey::generate(&mut FailingRNG).err(), key);
    assert_eq!(BLAKE3KeyedHashKey::generate(&mut FailingRNG).err(), key);
    assert_eq!(BLAKE3KeyedHashKey::from_key_material(&ikm()).err(), key);

    // The KDFs: refused, with the output buffer zeroized.
    let refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    let mut derivations = vec![
        derive(&HKDF::<SM3>::new()),
        derive(&HKDF::<RIPEMD160>::new()),
        derive(&HKDF::<Foreign>::new()),
        derive(&ConcatKDF::<Foreign>::new()),
        derive(&X963KDF::<Foreign>::new()),
        pbkdf2::<SM3>(),
        pbkdf2::<RIPEMD160>(),
        pbkdf2::<Foreign>(),
    ];
    derivations.extend(scrypt());
    derivations.extend(argon2id());
    for (i, (result, out)) in derivations.iter().enumerate() {
        assert_eq!(*result, refused, "derivation {i}");
        assert_eq!(out.key_type(), KeyType::Zeroized, "derivation {i}");
        assert_eq!(out.key_len(), 0, "derivation {i}");
    }
    let (result, out) = pbkdf2_plain::<SM3>();
    assert_eq!(result, refused);
    assert_eq!(out, [0u8; 32]);
    // scrypt's gate comes before its checks of the arguments.
    let mut out = stale();
    assert_eq!(
        scrypt_instance().derive_key_with_memory_out(&ikm(), b"salt", 32, &mut [], &mut out),
        refused
    );
    let mut okm = [0xA5u8; 32];
    assert_eq!(hkdf_hazmat::expand_bytes_out::<SM3>(&ikm(), &[b"info"], &mut okm), refused);
    assert_eq!(
        HKDF::<SM3>::new().with_salt(&mac_key()).err(),
        Some(KDFError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(HKDF::<Foreign>::new().do_extract_init(&mac_key()).err(), key);
}

/// What was made before the module failed produces nothing more: each step that takes in or
/// gives out data panics, and a step that returns a `Result` for it refuses through that.
pub fn assert_every_made_service_has_stopped(made: Made) {
    let Made {
        mut sm3,
        mut ripemd160,
        ripemd256,
        mut blake2b,
        blake2s,
        blake2b_key,
        blake2s_key,
        mut blake3,
        mut blake3_squeezer,
        blake3_key,
        blake3_derive,
        mut blake3_keyed_squeezer,
        mut blake3_derive_squeezer,
        hmac_sm3,
        hmac_ripemd160,
        hmac_foreign,
        mut hkdf_sm3,
        suspended: _,
    } = made;

    // The hashes: an update, a final, a suspend; a partial-bit final refuses with the error and
    // leaves nothing in its buffer.
    assert!(panics(|| sm3.do_update(b"c")));
    assert!(panics(|| ripemd160.do_update(b"c")));
    assert!(panics(|| blake2b.do_update(b"c")));
    assert!(panics(|| blake3.do_update(b"c")));
    assert!(panics(|| sm3.clone().do_final()));
    assert!(panics(|| ripemd160.clone().do_final()));
    assert!(panics(|| ripemd256.clone().do_final()));
    assert!(panics(|| blake2b.clone().do_final()));
    assert!(panics(|| blake2s.clone().do_final()));
    assert!(panics(|| blake3.clone().do_final()));
    assert!(panics(|| sm3.clone().suspend()));
    assert!(panics(|| ripemd160.clone().suspend()));
    assert!(panics(|| ripemd256.clone().suspend()));
    assert!(panics(|| blake2b.clone().suspend()));
    assert!(panics(|| blake2s.clone().suspend()));
    assert!(panics(|| blake3.clone().suspend()));
    let refused = || Some(HashError::SelfTestNotPassed(SelfTestStatus::Failed));
    let mut out = [0xAAu8; 64];
    assert_eq!(sm3.clone().do_final_partial_bits_out(0x80, 1, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    out = [0xAAu8; 64];
    assert_eq!(ripemd160.clone().do_final_partial_bits_out(0x80, 1, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    out = [0xAAu8; 64];
    assert_eq!(blake2b.clone().do_final_partial_bits_out(0, 0, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    out = [0xAAu8; 64];
    assert_eq!(blake2s.clone().do_final_partial_bits_out(0, 0, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    out = [0xAAu8; 64];
    assert_eq!(blake3.clone().do_final_partial_bits_out(0, 0, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    assert_eq!(sm3.do_final_partial_bits(0, 0).err(), refused());
    assert_eq!(ripemd256.do_final_partial_bits(0, 0).err(), refused());

    // BLAKE3's output: an XOF final, a new squeezer, and a squeezer that exists.
    assert!(panics(|| blake3.clone().finish_xof_into(&finish_token(), &mut out)));
    assert!(panics(|| blake3.clone().into_squeezer()));
    assert_eq!(blake3.into_squeezer_partial_bits(0, 0).err(), refused());
    assert!(panics(|| blake3_squeezer.do_output_out(&mut out)));
    assert!(panics(|| blake3_squeezer.clone().suspend()));
    let message = panic_message(|| blake3_derive.clone().hash_out(b"c", &mut out));
    assert!(message.starts_with("BLAKE3-DeriveKey cannot "), "{message}");
    // A squeezer's refusal names its mode too.
    let message = panic_message(|| blake3_keyed_squeezer.do_output_out(&mut out));
    assert!(message.starts_with("BLAKE3-KeyedHash cannot "), "{message}");
    let message = panic_message(|| blake3_derive_squeezer.do_output_out(&mut out));
    assert!(message.starts_with("BLAKE3-DeriveKey cannot "), "{message}");
    let mut okm = stale();
    assert_eq!(
        blake3_derive.derive_key_out(&ikm(), 32, &mut okm),
        Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(okm.key_type(), KeyType::Zeroized);

    // The MAC keys make no worker, and so no tag and no verification.
    let tag64 = [0u8; 64];
    let tag32 = [0u8; 32];
    assert!(panics(|| blake2b_key.create_generator()));
    assert!(panics(|| blake2b_key.create_verifier()));
    assert!(panics(|| blake2b_key.mac(b"abc")));
    assert!(panics(|| blake2b_key.verify(b"abc", &tag64)));
    assert!(panics(|| blake2s_key.mac(b"abc")));
    assert!(panics(|| blake2s_key.verify(b"abc", &tag32)));
    assert!(panics(|| blake3_key.create_generator()));
    assert!(panics(|| blake3_key.create_verifier()));
    assert!(panics(|| blake3_key.mac(b"abc")));
    assert!(panics(|| blake3_key.verify(b"abc", &tag32)));
    assert!(panics(|| hmac_sm3.mac(b"abc")));
    assert!(panics(|| hmac_sm3.verify(b"abc", &tag32)));
    assert!(panics(|| hmac_ripemd160.mac(b"abc")));
    // Over a hash from another crate nothing but HMAC's own check can stop it.
    assert!(panics(|| hmac_foreign.mac(b"abc")));
    assert!(panics(|| hmac_foreign.verify(b"abc", &tag32)));
    assert!(panics(|| hmac_hazmat::inner_state(&hmac_foreign)));
    assert!(panics(|| hmac_hazmat::inner_state(&hmac_sm3)));
    let mut inner = Foreign::default();
    assert!(panics(|| hmac_hazmat::finish_out(&hmac_foreign, &mut inner, &mut out)));

    // The extract begun before the failure takes no more input.
    assert!(panics(|| hkdf_sm3.do_extract_update_bytes(b"more")));
}

/// A worker of each MAC, with input taken, from keys that must outlive it.
pub struct Workers<'k> {
    pub blake2b: <BLAKE2b_512_MACKey as MACGenerationKey<64>>::Generator<'k>,
    pub blake2b_verifier: <BLAKE2b_512_MACKey as MACVerificationKey<64>>::Verifier<'k>,
    pub blake2s: <BLAKE2s_256_MACKey as MACGenerationKey<32>>::Generator<'k>,
    pub blake3: <BLAKE3KeyedHashKey as MACGenerationKey<32>>::Generator<'k>,
    pub blake3_verifier: <BLAKE3KeyedHashKey as MACVerificationKey<32>>::Verifier<'k>,
    pub hmac_sm3: <HMACKey<SM3> as MACGenerationKey<32>>::Generator<'k>,
    pub hmac_foreign: <HMACKey<Foreign> as MACGenerationKey<32>>::Generator<'k>,
    pub hmac_foreign_untouched: <HMACKey<Foreign> as MACVerificationKey<32>>::Verifier<'k>,
}

/// Workers of `made`'s keys.
pub fn make_workers(made: &Made) -> Workers<'_> {
    let mut workers = Workers {
        blake2b: made.blake2b_key.create_generator(),
        blake2b_verifier: made.blake2b_key.create_verifier(),
        blake2s: made.blake2s_key.create_generator(),
        blake3: made.blake3_key.create_generator(),
        blake3_verifier: made.blake3_key.create_verifier(),
        hmac_sm3: made.hmac_sm3.create_generator(),
        hmac_foreign: made.hmac_foreign.create_generator(),
        hmac_foreign_untouched: made.hmac_foreign.create_verifier(),
    };
    workers.blake2b.do_update(b"ab");
    workers.blake2s.do_update(b"ab");
    workers.blake3.do_update(b"ab");
    workers.hmac_sm3.do_update(b"ab");
    workers.hmac_foreign.do_update(b"ab");
    workers
}

/// The workers made before the module failed take no more data and finish no tag.
pub fn assert_every_worker_has_stopped(workers: Workers<'_>) {
    let Workers {
        mut blake2b,
        mut blake2b_verifier,
        blake2s,
        mut blake3,
        blake3_verifier,
        mut hmac_sm3,
        hmac_foreign,
        mut hmac_foreign_untouched,
    } = workers;
    assert!(panics(|| blake2b.do_update(b"c")));
    assert!(panics(|| blake2b.do_final()));
    assert!(panics(|| blake2b_verifier.do_update(b"c")));
    assert!(panics(|| blake2b_verifier.do_verify_final(&[0u8; 64])));
    assert!(panics(|| blake2s.do_final()));
    // A keyed-hash worker's refusal names its mode.
    assert!(panic_message(|| blake3.do_update(b"c")).starts_with("BLAKE3-KeyedHash cannot "));
    assert!(panics(|| blake3.do_final()));
    assert!(panics(|| blake3_verifier.do_verify_final(&[0u8; 32])));
    assert!(panics(|| hmac_sm3.do_update(b"c")));
    assert!(panics(|| hmac_sm3.do_final()));
    assert!(panics(|| hmac_foreign.do_final()));
    assert!(panics(|| hmac_foreign_untouched.do_update(b"c")));
    assert!(panics(|| hmac_foreign_untouched.do_verify_final(&[0u8; 32])));
}
