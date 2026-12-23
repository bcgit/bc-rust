//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: a mode of this crate over a permutation from outside
//! it, reached through the hazmat `Mode` traits with no key object, and the stream cipher over a
//! keystream from outside it, run the software integrity test before they make a worker or give
//! out data, and are refused when it fails.
//!
//! The first refusal enters the error state, in which `BlockPermutation::assert_operational`
//! stops every later call whether it passes the gate or not. So each route is the first use of
//! the module in a process of its own: [`every_route_is_refused_as_the_first_use`] runs this
//! binary once per route, with the route named in `ROUTE_VAR`, and [`the_route_named`] is what
//! that run does.
//!
//! Empty without the `cfg`; run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test
//! -p bouncycastle-symmetric --features fips --test integrity_fips_foreign_cipher_tests`.

#![cfg(bouncycastle_fips_integrity)]

#[path = "modes/common/mod.rs"]
mod toy;

use bouncycastle_core::errors::{MACError, RNGError, SymmetricCipherError};
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::hazmat::{
    AEADDeclaredDecryptMode, AEADDeclaredEncryptMode, AEADDecryptMode, AEADEncryptMode,
    AEADInPlaceDecryptMode, AEADInPlaceEncryptMode, BlockDecryptMode, BlockEncryptMode,
    BlockPermutation, ECBDecryptMode, ECBEncryptMode, KeyExpansion, KeyStream, KeyUnwrapMode,
    KeyWrapMode, MACMode, Mode, NonceMACMode, SymmetricDecryptMode, SymmetricEncryptMode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, RNG};
use bouncycastle_digest::integrity;
use bouncycastle_symmetric::Encrypting;
use bouncycastle_symmetric::modes::hazmat::ecb::ECB;
use bouncycastle_symmetric::modes::hazmat::gcm_siv::GCMSIVPermutation;
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CBC_CS1, CCM, CCM_Packet, CFB, CFB8, CMAC, CTR, GCM, GCM_SIV, GMAC, KW, KW_INV,
    KWNames, KWP, KWP_INV, OFB, TKW,
};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::stream::StreamCipher;
use bouncycastle_symmetric::stream::hazmat::{PermutationFreeKeyStream, stream_cipher_over};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use toy::{TOY_LEN, Toy, toy_key};

const ROUTE_VAR: &str = "BC_FOREIGN_CIPHER_ROUTE";

// Not AES, which the marker asserts; the mode's gate is all that is tested over it.
impl GCMSIVPermutation for Toy {
    const GCM_SIV_ALG_NAME: &'static str = "Toy_GCM_SIV";
}

/// A 64-bit block for TKW: [`Toy`] over the first half of its key.
#[derive(Clone)]
struct Toy8(Toy);

impl Algorithm for Toy8 {
    const ALG_NAME: &'static str = "Toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl KWNames for Toy8 {
    const KW_ALG_NAME: &'static str = "Toy8_KW";
    const KWP_ALG_NAME: &'static str = "Toy8_KWP";
}

impl KeyExpansion<TOY_LEN> for Toy8 {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        Ok(Self(Toy::new(key)?))
    }
    fn new_allow_weak(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        Ok(Self(Toy::new_allow_weak(key)?))
    }
}

impl Toy8 {
    fn through(&self, block: &mut [u8; 8], f: impl Fn(&Toy, &mut [u8; TOY_LEN])) {
        let mut wide = [0u8; TOY_LEN];
        wide[..8].copy_from_slice(block);
        f(&self.0, &mut wide);
        block.copy_from_slice(&wide[..8]);
    }
}

impl BlockPermutation<8> for Toy8 {
    fn encrypt_block(&self, block: &mut [u8; 8]) {
        self.through(block, |toy, wide| toy.encrypt_block(wide));
    }
    fn decrypt_block(&self, block: &mut [u8; 8]) {
        self.through(block, |toy, wide| toy.decrypt_block(wide));
    }
    fn encrypt_2blocks(&self, blocks: &mut [[u8; 8]; 2]) {
        blocks.iter_mut().for_each(|block| self.encrypt_block(block));
    }
    fn decrypt_2blocks(&self, blocks: &mut [[u8; 8]; 2]) {
        blocks.iter_mut().for_each(|block| self.decrypt_block(block));
    }
    fn encrypt_4blocks(&self, blocks: &mut [[u8; 8]; 4]) {
        blocks.iter_mut().for_each(|block| self.encrypt_block(block));
    }
    fn decrypt_4blocks(&self, blocks: &mut [[u8; 8]; 4]) {
        blocks.iter_mut().for_each(|block| self.decrypt_block(block));
    }
}

/// A keystream from outside the crate, for `stream_cipher_over`.
struct ToyKeyStream;

impl Algorithm for ToyKeyStream {
    const ALG_NAME: &'static str = "Toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl KeyStream<12, 16> for ToyKeyStream {
    fn remaining_blocks(&self) -> u64 {
        u64::MAX
    }
    fn apply_blocks(&mut self, blocks: &mut [[u8; 16]]) {
        blocks.iter_mut().flatten().for_each(|b| *b ^= 0x5A);
    }
}

impl PermutationFreeKeyStream for ToyKeyStream {}

/// An RNG that must not be asked: the gate comes before an IV or nonce is drawn.
struct UntouchedRNG;

impl RNG for UntouchedRNG {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        panic!("the RNG was asked before the gate")
    }
    fn next_bytes_out(&mut self, _out: &mut [u8]) -> Result<usize, RNGError> {
        panic!("the RNG was asked before the gate")
    }
    fn fill_keymaterial_out(&mut self, _out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        panic!("the RNG was asked before the gate")
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// How a route says no: through its `Result`, or, having none, by the panic that says what to
/// do about the program's file.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Refusal {
    Error,
    Panic,
}

const NOT_PASSED: SymmetricCipherError =
    SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed);

/// The key state of mode `M` over a permutation the caller built: no key object, so no gate of
/// a key's constructor.
fn state<P: KeyExpansion<TOY_LEN>, M: Mode<P>>() -> M::KeyState {
    let Ok(perm) = P::new(&toy_key()) else { panic!("the toy key") };
    M::key_state(perm, SecurityStrength::_128bit)
}

fn symmetric_encrypt_init<M, const I: usize, const F: usize>()
where
    M: SymmetricEncryptMode<Toy, TOY_LEN, I, F>,
{
    assert_eq!(M::encrypt_init(&state::<Toy, M>(), &mut UntouchedRNG).err(), Some(NOT_PASSED));
}

fn symmetric_encrypt_init_nonce<M, const I: usize, const F: usize>()
where
    M: SymmetricEncryptMode<Toy, TOY_LEN, I, F>,
{
    M::encrypt_init_nonce(&state::<Toy, M>(), &[1; I]);
}

fn symmetric_decrypt_init<M, const I: usize, const F: usize>()
where
    M: SymmetricDecryptMode<Toy, TOY_LEN, I, F>,
{
    M::decrypt_init(&state::<Toy, M>(), &[1; I]);
}

fn block_encrypt_init<M: BlockEncryptMode<Toy, TOY_LEN, 16, 16>>() {
    assert_eq!(M::encrypt_init(&state::<Toy, M>(), &mut UntouchedRNG).err(), Some(NOT_PASSED));
}

fn block_encrypt_init_nonce<M: BlockEncryptMode<Toy, TOY_LEN, 16, 16>>() {
    M::encrypt_init_nonce(&state::<Toy, M>(), &[1; 16]);
}

fn block_decrypt_init<M: BlockDecryptMode<Toy, TOY_LEN, 16, 16>>() {
    M::decrypt_init(&state::<Toy, M>(), &[1; 16]);
}

fn ecb_encrypt_init() {
    <ECB<Blocks> as ECBEncryptMode<Toy, TOY_LEN, 16>>::encrypt_init(&state::<Toy, ECB<Blocks>>());
}

fn ecb_decrypt_init() {
    <ECB<Blocks> as ECBDecryptMode<Toy, TOY_LEN, 16>>::decrypt_init(&state::<Toy, ECB<Blocks>>());
}

fn aead_encrypt_init<M, const N: usize>()
where
    M: AEADEncryptMode<Toy, TOY_LEN, N, 16, 16>,
{
    assert_eq!(M::encrypt_init(&state::<Toy, M>(), &mut UntouchedRNG).err(), Some(NOT_PASSED));
}

fn aead_encrypt_init_nonce<M, const N: usize>()
where
    M: AEADEncryptMode<Toy, TOY_LEN, N, 16, 16>,
{
    M::encrypt_init_nonce(&state::<Toy, M>(), &[1; N]);
}

fn aead_decrypt_init<M, const N: usize>()
where
    M: AEADDecryptMode<Toy, TOY_LEN, N, 16, 16>,
{
    M::decrypt_init(&state::<Toy, M>(), &[1; N]);
}

fn declared_encrypt_init<M: AEADDeclaredEncryptMode<Toy, TOY_LEN, 12, 16, 16>>() {
    assert_eq!(
        M::encrypt_init(&state::<Toy, M>(), &mut UntouchedRNG, 0, 8).err(),
        Some(NOT_PASSED)
    );
}

fn declared_encrypt_init_nonce<M: AEADDeclaredEncryptMode<Toy, TOY_LEN, 12, 16, 16>>() {
    assert_eq!(M::encrypt_init_nonce(&state::<Toy, M>(), &[1; 12], 0, 8).err(), Some(NOT_PASSED));
}

fn declared_decrypt_init<M: AEADDeclaredDecryptMode<Toy, TOY_LEN, 12, 16, 16>>() {
    assert_eq!(M::decrypt_init(&state::<Toy, M>(), &[1; 12], 0, 8).err(), Some(NOT_PASSED));
}

/// The buffer a refused one-shot was given is as it was.
const DATA: [u8; 8] = [0x70; 8];

fn in_place_encrypt<M: AEADInPlaceEncryptMode<Toy, TOY_LEN, 12, 16>>() {
    let mut buf = DATA;
    assert_eq!(
        M::encrypt_detached_inplace(&state::<Toy, M>(), &mut UntouchedRNG, b"aad", &mut buf),
        Err(NOT_PASSED)
    );
    assert_eq!(buf, DATA);
}

fn in_place_encrypt_nonce<M: AEADInPlaceEncryptMode<Toy, TOY_LEN, 12, 16>>() {
    let mut buf = DATA;
    assert_eq!(
        M::encrypt_detached_inplace_nonce(&state::<Toy, M>(), &[1; 12], b"aad", &mut buf),
        Err(NOT_PASSED)
    );
    assert_eq!(buf, DATA);
}

fn in_place_decrypt<M: AEADInPlaceDecryptMode<Toy, TOY_LEN, 12, 16>>() {
    let mut buf = DATA;
    assert_eq!(
        M::decrypt_detached_inplace(&state::<Toy, M>(), &[1; 12], b"aad", &mut buf, &[2; 16]),
        Err(NOT_PASSED)
    );
    assert_eq!(buf, DATA);
}

fn mac_generate_init() {
    <CMAC as MACMode<Toy, 16>>::generate_init(&state::<Toy, CMAC>());
}

fn mac_verify_init() {
    <CMAC as MACMode<Toy, 16>>::verify_init(&state::<Toy, CMAC>());
}

fn gmac_generate_init() {
    assert_eq!(
        <GMAC as NonceMACMode<Toy, 12, 16>>::generate_init(
            &state::<Toy, GMAC>(),
            &mut UntouchedRNG
        )
        .err(),
        Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}

fn gmac_generate_init_nonce() {
    <GMAC as NonceMACMode<Toy, 12, 16>>::generate_init_nonce(&state::<Toy, GMAC>(), &[1; 12]);
}

fn gmac_verify_init() {
    <GMAC as NonceMACMode<Toy, 12, 16>>::verify_init(&state::<Toy, GMAC>(), &[1; 12]);
}

fn wrap_init<P: KeyExpansion<TOY_LEN>, M: KeyWrapMode<P, TOY_LEN>>() {
    M::wrap_init(&state::<P, M>());
}

fn unwrap_init<P: KeyExpansion<TOY_LEN>, M: KeyUnwrapMode<P, TOY_LEN>>() {
    M::unwrap_init(&state::<P, M>());
}

fn stream_cipher() {
    let _: StreamCipher<ToyKeyStream, Encrypting, 12, 16> = stream_cipher_over(ToyKeyStream);
}

use Refusal::{Error, Panic};

type Packet = CCM_Packet<12, 16, 16, 8>;

/// Every function of the crate that makes a worker of a mode, or runs a mode's one-shot, from a
/// key state alone, and the one that takes a keystream from outside.
const ROUTES: &[(&str, Refusal, fn())] = &[
    ("CBC<PKCS7> encrypt_init", Error, symmetric_encrypt_init::<CBC<PKCS7>, 16, 16>),
    ("CBC<PKCS7> encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<CBC<PKCS7>, 16, 16>),
    ("CBC<PKCS7> decrypt_init", Panic, symmetric_decrypt_init::<CBC<PKCS7>, 16, 16>),
    ("CBC<Blocks> encrypt_init", Error, block_encrypt_init::<CBC<Blocks>>),
    ("CBC<Blocks> encrypt_init_nonce", Panic, block_encrypt_init_nonce::<CBC<Blocks>>),
    ("CBC<Blocks> decrypt_init", Panic, block_decrypt_init::<CBC<Blocks>>),
    ("CBC_CS1 encrypt_init", Error, symmetric_encrypt_init::<CBC_CS1, 16, 32>),
    ("CBC_CS1 encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<CBC_CS1, 16, 32>),
    ("CBC_CS1 decrypt_init", Panic, symmetric_decrypt_init::<CBC_CS1, 16, 32>),
    ("CFB encrypt_init", Error, symmetric_encrypt_init::<CFB, 16, 0>),
    ("CFB encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<CFB, 16, 0>),
    ("CFB decrypt_init", Panic, symmetric_decrypt_init::<CFB, 16, 0>),
    ("CFB8 encrypt_init", Error, symmetric_encrypt_init::<CFB8, 16, 0>),
    ("CFB8 encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<CFB8, 16, 0>),
    ("CFB8 decrypt_init", Panic, symmetric_decrypt_init::<CFB8, 16, 0>),
    ("CTR encrypt_init", Error, symmetric_encrypt_init::<CTR, 12, 0>),
    ("CTR encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<CTR, 12, 0>),
    ("CTR decrypt_init", Panic, symmetric_decrypt_init::<CTR, 12, 0>),
    ("OFB encrypt_init", Error, symmetric_encrypt_init::<OFB, 16, 0>),
    ("OFB encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<OFB, 16, 0>),
    ("OFB decrypt_init", Panic, symmetric_decrypt_init::<OFB, 16, 0>),
    ("ECB<Blocks> encrypt_init", Panic, ecb_encrypt_init),
    ("ECB<Blocks> decrypt_init", Panic, ecb_decrypt_init),
    ("ECB<PKCS7> encrypt_init", Error, symmetric_encrypt_init::<ECB<PKCS7>, 0, 16>),
    ("ECB<PKCS7> encrypt_init_nonce", Panic, symmetric_encrypt_init_nonce::<ECB<PKCS7>, 0, 16>),
    ("ECB<PKCS7> decrypt_init", Panic, symmetric_decrypt_init::<ECB<PKCS7>, 0, 16>),
    ("GCM encrypt_init", Error, aead_encrypt_init::<GCM, 12>),
    ("GCM encrypt_init_nonce", Panic, aead_encrypt_init_nonce::<GCM, 12>),
    ("GCM decrypt_init", Panic, aead_decrypt_init::<GCM, 12>),
    ("GCM encrypt_detached_inplace", Error, in_place_encrypt::<GCM>),
    ("GCM encrypt_detached_inplace_nonce", Error, in_place_encrypt_nonce::<GCM>),
    ("GCM decrypt_detached_inplace", Error, in_place_decrypt::<GCM>),
    ("GCM_SIV encrypt_detached_inplace", Error, in_place_encrypt::<GCM_SIV>),
    ("GCM_SIV encrypt_detached_inplace_nonce", Error, in_place_encrypt_nonce::<GCM_SIV>),
    ("GCM_SIV decrypt_detached_inplace", Error, in_place_decrypt::<GCM_SIV>),
    ("CCM encrypt_init", Error, declared_encrypt_init::<CCM>),
    ("CCM encrypt_init_nonce", Error, declared_encrypt_init_nonce::<CCM>),
    ("CCM decrypt_init", Error, declared_decrypt_init::<CCM>),
    ("CCM encrypt_detached_inplace", Error, in_place_encrypt::<CCM>),
    ("CCM encrypt_detached_inplace_nonce", Error, in_place_encrypt_nonce::<CCM>),
    ("CCM decrypt_detached_inplace", Error, in_place_decrypt::<CCM>),
    ("CCM_Packet encrypt_init", Error, aead_encrypt_init::<Packet, 12>),
    ("CCM_Packet encrypt_init_nonce", Panic, aead_encrypt_init_nonce::<Packet, 12>),
    ("CCM_Packet decrypt_init", Panic, aead_decrypt_init::<Packet, 12>),
    ("CCM_Packet encrypt_detached_inplace", Error, in_place_encrypt::<Packet>),
    ("CCM_Packet encrypt_detached_inplace_nonce", Error, in_place_encrypt_nonce::<Packet>),
    ("CCM_Packet decrypt_detached_inplace", Error, in_place_decrypt::<Packet>),
    ("CMAC generate_init", Panic, mac_generate_init),
    ("CMAC verify_init", Panic, mac_verify_init),
    ("GMAC generate_init", Error, gmac_generate_init),
    ("GMAC generate_init_nonce", Panic, gmac_generate_init_nonce),
    ("GMAC verify_init", Panic, gmac_verify_init),
    ("KW wrap_init", Panic, wrap_init::<Toy, KW>),
    ("KW unwrap_init", Panic, unwrap_init::<Toy, KW>),
    ("KW_INV wrap_init", Panic, wrap_init::<Toy, KW_INV>),
    ("KW_INV unwrap_init", Panic, unwrap_init::<Toy, KW_INV>),
    ("KWP wrap_init", Panic, wrap_init::<Toy, KWP>),
    ("KWP unwrap_init", Panic, unwrap_init::<Toy, KWP>),
    ("KWP_INV wrap_init", Panic, wrap_init::<Toy, KWP_INV>),
    ("KWP_INV unwrap_init", Panic, unwrap_init::<Toy, KWP_INV>),
    ("TKW wrap_init", Panic, wrap_init::<Toy8, TKW>),
    ("TKW unwrap_init", Panic, unwrap_init::<Toy8, TKW>),
    ("stream_cipher_over", Panic, stream_cipher),
];

/// One route, as the first thing this process asks of the module. Does nothing in the run that
/// names no route, which is [`every_route_is_refused_as_the_first_use`]'s.
#[test]
fn the_route_named() {
    let Ok(name) = std::env::var(ROUTE_VAR) else { return };
    let (_, refusal, route) =
        ROUTES.iter().find(|(route, _, _)| *route == name).expect("a route of the table");
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    match refusal {
        Error => route(),
        Panic => {
            let payload = catch_unwind(AssertUnwindSafe(route)).expect_err("the route must panic");
            let message = payload.downcast_ref::<String>().cloned().unwrap_or_default();
            assert_eq!(message, format!("Toy cannot be used: {}", integrity::FAILURE_HELP));
        }
    }
    // The gate ran the integrity test, which failed on the empty slot.
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
}

#[test]
fn every_route_is_refused_as_the_first_use() {
    let program = std::env::current_exe().unwrap();
    let mut not_refused = Vec::new();
    for (name, _, _) in ROUTES {
        let run = Command::new(&program)
            .args(["--exact", "the_route_named", "--nocapture"])
            .env(ROUTE_VAR, name)
            .output()
            .unwrap();
        // A run whose filter matched no test succeeds too.
        let ran = String::from_utf8_lossy(&run.stdout).contains("test result: ok. 1 passed");
        if !(run.status.success() && ran) {
            println!("{name}:\n{}", String::from_utf8_lossy(&run.stderr));
            not_refused.push(*name);
        }
    }
    assert_eq!(not_refused, [""; 0]);
}
