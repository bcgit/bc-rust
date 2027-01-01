//! A worker whose permutation stops while the worker is alive -- as every cipher of the crate does
//! when a FIPS 140-3 module enters its error state -- releases nothing more and takes nothing
//! more in, and no worker is made over it. That includes output that needs no new block:
//! keystream left over from an earlier call (CTR, OFB, CFB, CCM's payload) and a tag masked with a
//! block computed when the worker was made (GCM, GMAC).
//!
//! [`StoppableToy`]'s block methods and its `assert_operational` panic with different messages
//! once stopped, so each test can tell that it was the mode's `assert_operational` call that
//! refused, and that it came before any block call. Where a mode makes a worker, and at each step
//! of a worker that takes in or gives out data, that call is the first statement, and nothing but
//! these tests holds it there: a step that only buffers, or that returns an error for its
//! arguments, would otherwise run to its end over a stopped permutation. An `_out` step that
//! copies its input into the output and works there asks first, in every build.
//!
//! A mode over a permutation from outside the crate has no other check, since such a
//! permutation's block methods have none; with the `fips` feature the provided body of
//! `assert_operational` is the error-state check (`module_gate_fips_failure_tests.rs`).

use super::common;

use bouncycastle_core::errors::{RNGError, SymmetricCipherError};
use bouncycastle_core::hazmat::{
    BlockIVEncryptionKey, BlockPermutation, ECBDecryptionKey, ECBEncryptionKey, FixedSeedRNG,
    KeyExpansion, SymmetricIVEncryptionKey,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADDeclaredDecryptionKey, AEADDeclaredEncryptionKey, AEADDecryptionKey, AEADEncryptionKey,
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, BlockDecryptionKey, BlockEncryptionKey,
    FromKeyMaterial, KeyUnwrappingKey, KeyWrappingKey, MACGenerationKey, MACVerificationKey,
    NonceMACGenerationKey, NonceMACVerificationKey, SymmetricDecryptionKey, SymmetricEncryptionKey,
    SymmetricNonceEncryptionKey,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Algorithm, BlockCipherDecryptor,
    BlockCipherEncryptor, KeyUnwrapper, KeyWrapper, MACGenerator, MACVerifier, RNG,
    StreamCipherDecryptor, StreamCipherEncryptor, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::modes::hazmat::ecb::ECB;
use bouncycastle_symmetric::modes::hazmat::gcm_siv::GCMSIVPermutation;
use bouncycastle_symmetric::modes::hazmat::inverse_cipher::InverseCipher;
use bouncycastle_symmetric::modes::hazmat::xts::XTSPermutation;
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CBC_CS1, CBCCSNames, CCM, CCM_Packet, CFB, CFB8, CMAC, CTR, GCM, GCM_NONCE_LEN,
    GCM_SIV, GMAC, KW, KW_INV, KWInvNames, KWNames, KWP, KWP_INV, ModeNames, OFB, TKW, XTSKey,
};
use bouncycastle_symmetric::padding::{NoPadding, PKCS7};
use common::{TOY_LEN, Toy, toy_key};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};

/// One flag per test, since the tests of this binary run in parallel and a key builds its
/// permutation from key material alone, so the flag cannot be handed to it.
static STOPPED: [AtomicBool; 32] = [const { AtomicBool::new(false) }; 32];

const HOOK_PANIC: &str = "StoppableToy: assert_operational after stop";
const BLOCK_PANIC: &str = "StoppableToy: block call after stop";

/// [`Toy`], until `STOPPED[ID]` is set; then every method panics, as an AES permutation does in
/// the FIPS error state.
#[derive(Clone)]
struct StoppableToy<const ID: usize>(Toy);

impl<const ID: usize> StoppableToy<ID> {
    fn stop() {
        STOPPED[ID].store(true, Ordering::SeqCst);
    }

    fn resume() {
        STOPPED[ID].store(false, Ordering::SeqCst);
    }

    fn block(&self) {
        if STOPPED[ID].load(Ordering::SeqCst) {
            panic!("{BLOCK_PANIC}");
        }
    }
}

// An XTS key is made over AES alone; the toy carries its marker so that the mode is tested here.
impl<const ID: usize> XTSPermutation for StoppableToy<ID> {}

impl<const ID: usize> Algorithm for StoppableToy<ID> {
    const ALG_NAME: &'static str = "StoppableToy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl<const ID: usize> ModeNames for StoppableToy<ID> {
    const CBC_ALG_NAME: &'static str = "StoppableToy_CBC";
    const CCM_ALG_NAME: &'static str = "StoppableToy_CCM";
    const CFB_ALG_NAME: &'static str = "StoppableToy_CFB";
    const CFB8_ALG_NAME: &'static str = "StoppableToy_CFB8";
    const CMAC_ALG_NAME: &'static str = "StoppableToy_CMAC";
    const CTR_ALG_NAME: &'static str = "StoppableToy_CTR";
    const ECB_ALG_NAME: &'static str = "StoppableToy_ECB";
    const GCM_ALG_NAME: &'static str = "StoppableToy_GCM";
    const GMAC_ALG_NAME: &'static str = "StoppableToy_GMAC";
    const OFB_ALG_NAME: &'static str = "StoppableToy_OFB";
}

impl<const ID: usize> KWNames for StoppableToy<ID> {
    const KW_ALG_NAME: &'static str = "StoppableToy_KW";
    const KWP_ALG_NAME: &'static str = "StoppableToy_KWP";
}

impl<const ID: usize> KWInvNames for StoppableToy<ID> {
    const KW_INV_ALG_NAME: &'static str = "StoppableToy_KW_INV";
    const KWP_INV_ALG_NAME: &'static str = "StoppableToy_KWP_INV";
}

impl<const ID: usize> CBCCSNames for StoppableToy<ID> {
    const CBC_CS1_ALG_NAME: &'static str = "StoppableToy_CBC_CS1";
    const CBC_CS2_ALG_NAME: &'static str = "StoppableToy_CBC_CS2";
    const CBC_CS3_ALG_NAME: &'static str = "StoppableToy_CBC_CS3";
}

// Not AES, which the marker asserts; the mode's structure is all that is tested over it.
impl<const ID: usize> GCMSIVPermutation for StoppableToy<ID> {
    const GCM_SIV_ALG_NAME: &'static str = "StoppableToy_GCM_SIV";
}

impl<const ID: usize> KeyExpansion<TOY_LEN> for StoppableToy<ID> {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        Ok(Self(Toy::new(key)?))
    }
}

impl<const ID: usize> BlockPermutation<TOY_LEN> for StoppableToy<ID> {
    fn encrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.block();
        self.0.encrypt_block(block)
    }
    fn decrypt_block(&self, block: &mut [u8; TOY_LEN]) {
        self.block();
        self.0.decrypt_block(block)
    }
    fn encrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.block();
        self.0.encrypt_2blocks(blocks)
    }
    fn decrypt_2blocks(&self, blocks: &mut [[u8; TOY_LEN]; 2]) {
        self.block();
        self.0.decrypt_2blocks(blocks)
    }
    fn encrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        self.block();
        self.0.encrypt_4blocks(blocks)
    }
    fn decrypt_4blocks(&self, blocks: &mut [[u8; TOY_LEN]; 4]) {
        self.block();
        self.0.decrypt_4blocks(blocks)
    }
    fn assert_operational(&self) {
        if STOPPED[ID].load(Ordering::SeqCst) {
            panic!("{HOOK_PANIC}");
        }
    }
}

/// Runs `f`, which must panic, and returns its panic message.
fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).err().expect("the stopped worker must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

fn key<K: FromKeyMaterial<TOY_LEN>>() -> K {
    K::from_key_material(&toy_key()).expect("the toy key")
}

fn mac_key<K: FromKeyMaterial<TOY_LEN>>() -> K {
    let material =
        KeyMaterial::<TOY_LEN>::from_bytes_as_type(toy_key().ref_to_bytes(), KeyType::MACKey)
            .unwrap();
    K::from_key_material(&material).expect("the toy MAC key")
}

const GCM_NONCE: [u8; GCM_NONCE_LEN] = [0x5A; GCM_NONCE_LEN];
/// The CFB and OFB IV.
const IV: [u8; TOY_LEN] = [0x3C; TOY_LEN];

/// CTR: the 11 bytes of keystream left from the first call are not used after the stop.
#[test]
fn ctr_encryptor_uses_no_buffered_keystream_after_stop() {
    type P = StoppableToy<0>;
    let key: BlockCipherKey<P, CTR> = key();
    let (_, mut enc) = key.create_encryptor(&mut FixedSeedRNG::new(&[0x3C; 12])).unwrap();
    assert_eq!(enc.do_encrypt_inplace(&mut [0u8; 5]), Ok(5));
    P::stop();
    assert_eq!(panic_message(|| enc.do_encrypt_inplace(&mut [0u8; 3])), HOOK_PANIC);
}

/// CFB encryption: the open segment's keystream is not used after the stop.
#[test]
fn cfb_encryptor_uses_no_buffered_keystream_after_stop() {
    type P = StoppableToy<1>;
    let key: BlockCipherKey<P, CFB> = key();
    let (_, mut enc) = key.create_encryptor(&mut FixedSeedRNG::new(&IV)).unwrap();
    assert_eq!(enc.do_encrypt_inplace(&mut [0u8; 5]), Ok(5));
    P::stop();
    assert_eq!(panic_message(|| enc.do_encrypt_inplace(&mut [0u8; 3])), HOOK_PANIC);
}

/// CFB decryption, whose byte path is separate code.
#[test]
fn cfb_decryptor_uses_no_buffered_keystream_after_stop() {
    type P = StoppableToy<2>;
    let key: BlockCipherKey<P, CFB> = key();
    let mut dec = key.create_decryptor(&IV);
    assert_eq!(dec.do_decrypt_inplace(&mut [0u8; 5]), Ok(5));
    P::stop();
    assert_eq!(panic_message(|| dec.do_decrypt_inplace(&mut [0u8; 3])), HOOK_PANIC);
}

/// GCM encryption: no tag after the stop, though `CIPH_K(J0)` was computed before it.
#[test]
fn gcm_encryptor_releases_no_tag_after_stop() {
    type P = StoppableToy<3>;
    let key: BlockCipherKey<P, GCM> = key();
    let mut enc = key.create_encryptor_nonce(&GCM_NONCE);
    enc.do_update_aad(b"header").unwrap();
    let mut out = [0u8; 16];
    assert_eq!(enc.do_encrypt_out(&[0u8; 16], &mut out), Ok(16));
    P::stop();
    assert_eq!(panic_message(|| enc.do_encrypt_final_detached()), HOOK_PANIC);
}

/// GCM decryption: no verdict after the stop. AAD only, so the final call makes no block call
/// (the decryptor holds the plaintext back until the tag has been checked, and there is none).
#[test]
fn gcm_decryptor_gives_no_verdict_after_stop() {
    type P = StoppableToy<4>;
    let key: BlockCipherKey<P, GCM> = key();
    let (_, tag) = key.encrypt_detached_nonce_out(&GCM_NONCE, b"header", &[], &mut []).unwrap();
    let mut dec = key.create_decryptor(&GCM_NONCE);
    dec.do_update_aad(b"header").unwrap();
    P::stop();
    assert_eq!(panic_message(|| dec.do_decrypt_final_detached(&tag)), HOOK_PANIC);
}

/// GMAC generation: no tag after the stop, though GMAC makes no block call after construction.
#[test]
fn gmac_generator_releases_no_tag_after_stop() {
    type P = StoppableToy<5>;
    let key: BlockCipherKey<P, GMAC> = mac_key();
    let mut generator = key.create_generator_nonce(&GCM_NONCE);
    generator.do_update(b"message");
    P::stop();
    assert_eq!(panic_message(|| generator.do_final()), HOOK_PANIC);
}

/// GMAC verification: no verdict after the stop.
#[test]
fn gmac_verifier_gives_no_verdict_after_stop() {
    type P = StoppableToy<6>;
    let key: BlockCipherKey<P, GMAC> = mac_key();
    let mut generator = key.create_generator_nonce(&GCM_NONCE);
    generator.do_update(b"message");
    let tag = generator.do_final();
    let mut verifier = key.create_verifier(&GCM_NONCE);
    verifier.do_update(b"message");
    P::stop();
    assert_eq!(panic_message(|| verifier.do_verify_final(&tag)), HOOK_PANIC);
}

/// CCM: the payload's leftover keystream is not used after the stop. The 8 bytes stay within one
/// CBC-MAC block, so the MAC makes no block call either.
#[test]
fn ccm_encryptor_uses_no_buffered_keystream_after_stop() {
    type P = StoppableToy<7>;
    let key: BlockCipherKey<P, CCM_Packet<12, 16, 16, 8>> = key();
    let mut enc = key.create_encryptor_nonce(&[0xA0; 12]);
    let mut out = [0u8; 5];
    assert_eq!(enc.do_encrypt_out(&[0u8; 5], &mut out), Ok(5));
    P::stop();
    assert_eq!(panic_message(|| enc.do_encrypt_out(&[0u8; 3], &mut [0u8; 3])), HOOK_PANIC);
}

/// OFB: the 11 bytes of keystream left from the first call are not used after the stop.
#[test]
fn ofb_encryptor_uses_no_buffered_keystream_after_stop() {
    type P = StoppableToy<8>;
    let key: BlockCipherKey<P, OFB> = key();
    let (_, mut enc) = key.create_encryptor(&mut FixedSeedRNG::new(&IV)).unwrap();
    assert_eq!(enc.do_encrypt_inplace(&mut [0u8; 5]), Ok(5));
    P::stop();
    assert_eq!(panic_message(|| enc.do_encrypt_inplace(&mut [0u8; 3])), HOOK_PANIC);
}

// ---------------------------------------------------------------------------------------------
// Every mode: no worker is made over a stopped permutation, and every step of a worker that
// exists refuses, before any block call and before any check of its arguments.
// ---------------------------------------------------------------------------------------------

/// Stops `StoppableToy<ID>`, runs `f`, which must be refused by the mode's
/// `assert_operational` call, and lets the permutation run again for the next step.
fn refused<const ID: usize, R>(f: impl FnOnce() -> R) {
    StoppableToy::<ID>::stop();
    let message = panic_message(f);
    StoppableToy::<ID>::resume();
    assert_eq!(message, HOOK_PANIC);
}

/// An RNG that must not be asked: a mode asks its permutation before it draws an IV or nonce.
struct UntouchedRNG;

impl RNG for UntouchedRNG {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        panic!("the RNG was asked before the permutation")
    }
    fn next_bytes_out(&mut self, _out: &mut [u8]) -> Result<usize, RNGError> {
        panic!("the RNG was asked before the permutation")
    }
    fn fill_keymaterial_out(&mut self, _out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        panic!("the RNG was asked before the permutation")
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

const BLOCK: [u8; TOY_LEN] = [0x11; TOY_LEN];
const TAG: [u8; 16] = [0x22; 16];

/// CBC with padding: the three ways a worker is made, a call that only buffers, and the finals.
#[test]
fn cbc_padded_refuses_every_init_and_step() {
    const ID: usize = 9;
    let key: BlockCipherKey<StoppableToy<ID>, CBC<PKCS7>> = key();
    refused::<ID, _>(|| SymmetricEncryptionKey::create_encryptor(&key, &mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_iv(&IV));
    refused::<ID, _>(|| key.create_decryptor(&IV));

    let mut enc = key.create_encryptor_iv(&IV);
    refused::<ID, _>(|| enc.do_encrypt_out(&[0u8; 3], &mut [0u8; 16]));
    refused::<ID, _>(|| enc.do_encrypt_final());
    let mut dec = key.create_decryptor(&IV);
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 16]));
    // Three bytes are buffered, so without the call the final is `DataNotBlockAligned`.
    dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 16]).unwrap();
    refused::<ID, _>(|| dec.do_decrypt_final());
}

/// The padded workers under a scheme that adds nothing: the final of an empty message returns
/// before any block call.
#[test]
fn unpadded_cbc_refuses_the_final_of_an_empty_message() {
    const ID: usize = 10;
    let key: BlockCipherKey<StoppableToy<ID>, CBC<NoPadding>> = key();
    let enc = key.create_encryptor_iv(&IV);
    refused::<ID, _>(|| enc.do_encrypt_final());
    let dec = key.create_decryptor(&IV);
    refused::<ID, _>(|| dec.do_decrypt_final());
}

/// CBC over whole blocks: the block worker, which the padded workers and CBC-CS are built on. An
/// empty slice makes no block call.
#[test]
fn cbc_blocks_refuses_every_init_and_step() {
    const ID: usize = 11;
    let key: BlockCipherKey<StoppableToy<ID>, CBC<Blocks>> = key();
    refused::<ID, _>(|| BlockEncryptionKey::create_encryptor(&key, &mut UntouchedRNG));
    refused::<ID, _>(|| BlockIVEncryptionKey::create_encryptor_iv(&key, &IV));
    refused::<ID, _>(|| BlockDecryptionKey::create_decryptor(&key, &IV));

    let mut enc = BlockIVEncryptionKey::create_encryptor_iv(&key, &IV);
    refused::<ID, _>(|| enc.do_encrypt_blocks_inplace(&mut []));
    refused::<ID, _>(|| enc.do_encrypt_blocks_inplace(&mut [BLOCK]));
    let mut dec = BlockDecryptionKey::create_decryptor(&key, &IV);
    refused::<ID, _>(|| dec.do_decrypt_blocks_inplace(&mut []));
    refused::<ID, _>(|| dec.do_decrypt_blocks_inplace(&mut [BLOCK; 7]));
}

/// ECB over whole blocks.
#[test]
fn ecb_blocks_refuses_every_init_and_step() {
    const ID: usize = 12;
    let key: BlockCipherKey<StoppableToy<ID>, ECB<Blocks>> = key();
    refused::<ID, _>(|| ECBEncryptionKey::create_encryptor(&key));
    refused::<ID, _>(|| ECBDecryptionKey::create_decryptor(&key));

    let mut enc = ECBEncryptionKey::create_encryptor(&key);
    refused::<ID, _>(|| enc.do_encrypt_blocks_inplace(&mut []));
    refused::<ID, _>(|| enc.do_encrypt_blocks_inplace(&mut [BLOCK; 7]));
    let mut dec = ECBDecryptionKey::create_decryptor(&key);
    refused::<ID, _>(|| dec.do_decrypt_blocks_inplace(&mut []));
    refused::<ID, _>(|| dec.do_decrypt_blocks_inplace(&mut [BLOCK; 7]));
}

/// ECB with padding, whose mode impls are separate from the whole-block ones.
#[test]
fn ecb_padded_refuses_every_init_and_step() {
    const ID: usize = 13;
    let key: BlockCipherKey<StoppableToy<ID>, ECB<PKCS7>> = key();
    refused::<ID, _>(|| SymmetricEncryptionKey::create_encryptor(&key, &mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_nonce(&[]));
    refused::<ID, _>(|| key.create_decryptor(&[]));

    let mut enc = key.create_encryptor_nonce(&[]);
    refused::<ID, _>(|| enc.do_encrypt_out(&[0u8; 3], &mut [0u8; 16]));
    let mut dec = key.create_decryptor(&[]);
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 16]));
}

/// CFB: making a worker. Its data calls are above.
#[test]
fn cfb_refuses_every_init() {
    const ID: usize = 14;
    let key: BlockCipherKey<StoppableToy<ID>, CFB> = key();
    refused::<ID, _>(|| key.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_iv(&IV));
    refused::<ID, _>(|| key.create_decryptor(&IV));
}

/// CFB8, which makes a block call for every byte and none for an empty call.
#[test]
fn cfb8_refuses_every_init_and_step() {
    const ID: usize = 15;
    let key: BlockCipherKey<StoppableToy<ID>, CFB8> = key();
    refused::<ID, _>(|| key.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_iv(&IV));
    refused::<ID, _>(|| key.create_decryptor(&IV));

    let mut enc = key.create_encryptor_iv(&IV);
    refused::<ID, _>(|| enc.do_encrypt_inplace(&mut []));
    refused::<ID, _>(|| enc.do_encrypt_inplace(&mut [0u8; 3]));
    refused::<ID, _>(|| enc.do_encrypt_out(&[0u8; 3], &mut [0u8; 3]));
    let mut dec = key.create_decryptor(&IV);
    refused::<ID, _>(|| dec.do_decrypt_inplace(&mut []));
    refused::<ID, _>(|| dec.do_decrypt_inplace(&mut [0u8; 7]));
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 3]));
}

/// CMAC: an update of less than a block only buffers.
#[test]
fn cmac_refuses_every_init_and_step() {
    const ID: usize = 16;
    let key: BlockCipherKey<StoppableToy<ID>, CMAC<TOY_LEN>> = mac_key();
    refused::<ID, _>(|| key.create_generator());
    refused::<ID, _>(|| key.create_verifier());

    let mut generator = key.create_generator();
    refused::<ID, _>(|| generator.do_update(b"abc"));
    refused::<ID, _>(|| generator.do_final());
    let mut verifier = key.create_verifier();
    refused::<ID, _>(|| verifier.do_update(b"abc"));
    refused::<ID, _>(|| verifier.do_verify_final(&TAG));
}

/// CBC-CS: a first call of less than two blocks is held back, and the final of a message
/// shorter than a block is an error with no block call.
#[test]
fn cbc_cs_refuses_every_init_and_step() {
    const ID: usize = 17;
    let key: BlockCipherKey<StoppableToy<ID>, CBC_CS1> = key();
    refused::<ID, _>(|| key.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_iv(&IV));
    refused::<ID, _>(|| key.create_decryptor(&IV));

    let mut enc = key.create_encryptor_iv(&IV);
    refused::<ID, _>(|| enc.do_encrypt_out(&[0u8; 3], &mut []));
    refused::<ID, _>(|| enc.do_encrypt_final());
    let mut dec = key.create_decryptor(&IV);
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 3], &mut []));
    refused::<ID, _>(|| dec.do_decrypt_final());
}

/// CTR and OFB: making a worker, which makes no block call, and the decrypting direction. The
/// inverse-cipher adaptor forwards the question to the permutation.
#[test]
fn ctr_and_ofb_refuse_every_init_and_step() {
    const ID: usize = 18;
    type P = StoppableToy<ID>;
    let ctr: BlockCipherKey<P, CTR> = key();
    refused::<ID, _>(|| ctr.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| ctr.create_encryptor_nonce(&[0u8; 12]));
    refused::<ID, _>(|| ctr.create_decryptor(&[0u8; 12]));
    let mut dec = ctr.create_decryptor(&[0u8; 12]);
    refused::<ID, _>(|| dec.do_decrypt_inplace(&mut []));
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 3]));

    let ofb: BlockCipherKey<P, OFB> = key();
    refused::<ID, _>(|| ofb.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| ofb.create_encryptor_nonce(&IV));
    refused::<ID, _>(|| ofb.create_decryptor(&IV));
    let mut dec = ofb.create_decryptor(&IV);
    refused::<ID, _>(|| dec.do_decrypt_inplace(&mut []));

    let perm = P::new(&toy_key()).unwrap();
    let inverse = InverseCipher::new(perm);
    refused::<ID, _>(|| BlockPermutation::<TOY_LEN>::assert_operational(&inverse));
}

/// GCM: the inits, the in-place one-shots, AAD (which GHASH alone absorbs), a data call refused
/// for its buffer, ciphertext held back as a possible tag, and a final with no tag yet.
#[test]
fn gcm_refuses_every_init_and_step() {
    const ID: usize = 19;
    let key: BlockCipherKey<StoppableToy<ID>, GCM> = key();
    refused::<ID, _>(|| key.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_nonce(&GCM_NONCE));
    refused::<ID, _>(|| key.create_decryptor(&GCM_NONCE));
    refused::<ID, _>(|| key.encrypt_detached_inplace(&mut UntouchedRNG, b"aad", &mut [0u8; 5]));
    refused::<ID, _>(|| key.encrypt_detached_inplace_nonce(&GCM_NONCE, b"aad", &mut [0u8; 5]));
    refused::<ID, _>(|| key.decrypt_detached_inplace(&GCM_NONCE, b"aad", &mut [0u8; 5], &TAG));

    let mut enc = key.create_encryptor_nonce(&GCM_NONCE);
    refused::<ID, _>(|| enc.do_update_aad(b"aad"));
    refused::<ID, _>(|| enc.do_encrypt_out(&[0u8; 5], &mut [0u8; 2]));
    let mut dec = key.create_decryptor(&GCM_NONCE);
    refused::<ID, _>(|| dec.do_update_aad(b"aad"));
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 5], &mut []));
    refused::<ID, _>(|| dec.do_decrypt_final());

    // AAD given both before and after the ciphertext is a `StateError` with no block call.
    let mut dec = key.create_decryptor(&GCM_NONCE);
    dec.do_update_aad(b"aad").unwrap();
    refused::<ID, _>(|| dec.do_decrypt_final_detached_late_aad_out(b"aad", &TAG, &mut [0u8; 16]));
}

/// GMAC: the inits and the updates. Its finals are above.
#[test]
fn gmac_refuses_every_init_and_update() {
    const ID: usize = 20;
    let key: BlockCipherKey<StoppableToy<ID>, GMAC> = mac_key();
    refused::<ID, _>(|| key.create_generator(&mut UntouchedRNG));
    refused::<ID, _>(|| key.create_generator_nonce(&GCM_NONCE));
    refused::<ID, _>(|| key.create_verifier(&GCM_NONCE));

    let mut generator = key.create_generator_nonce(&GCM_NONCE);
    refused::<ID, _>(|| generator.do_update(b"message"));
    let mut verifier = key.create_verifier(&GCM_NONCE);
    refused::<ID, _>(|| verifier.do_update(b"message"));
}

/// CCM with the lengths in the type: nothing is formatted until the payload begins, so making a
/// worker, buffering AAD and an empty data call make no block call.
#[test]
fn ccm_packet_refuses_every_init_and_step() {
    const ID: usize = 21;
    const NONCE: [u8; 12] = [0xA0; 12];
    let key: BlockCipherKey<StoppableToy<ID>, CCM_Packet<12, 16, 16, 8>> = key();
    refused::<ID, _>(|| key.create_encryptor(&mut UntouchedRNG));
    refused::<ID, _>(|| key.create_encryptor_nonce(&NONCE));
    refused::<ID, _>(|| key.create_decryptor(&NONCE));
    refused::<ID, _>(|| key.encrypt_detached_inplace(&mut UntouchedRNG, b"aad", &mut [0u8; 8]));
    refused::<ID, _>(|| key.encrypt_detached_inplace_nonce(&NONCE, b"aad", &mut [0u8; 8]));
    refused::<ID, _>(|| key.decrypt_detached_inplace(&NONCE, b"aad", &mut [0u8; 8], &TAG));

    let mut enc = key.create_encryptor_nonce(&NONCE);
    refused::<ID, _>(|| enc.do_update_aad(b"aad"));
    refused::<ID, _>(|| enc.do_encrypt_out(&[], &mut []));
    // The header is formatted at the first data or at the final, so these finals make block
    // calls; the question comes before them.
    let enc = key.create_encryptor_nonce(&NONCE);
    refused::<ID, _>(|| enc.do_encrypt_final());
    let enc = key.create_encryptor_nonce(&NONCE);
    refused::<ID, _>(|| enc.do_encrypt_final_detached());
    let mut dec = key.create_decryptor(&NONCE);
    refused::<ID, _>(|| dec.do_update_aad(b"aad"));
    refused::<ID, _>(|| dec.do_decrypt_out(&[], &mut []));
    // No tag has arrived, so without the call this final is `DecryptionFailed`.
    let dec = key.create_decryptor(&NONCE);
    refused::<ID, _>(|| dec.do_decrypt_final());
    // And so is this one, for the payload still owed.
    let dec = key.create_decryptor(&NONCE);
    refused::<ID, _>(|| dec.do_decrypt_final_detached(&TAG));
}

/// CCM with declared lengths: 2 bytes of AAD and 4 of payload. Each step below is, without the
/// call, an error for its arguments or for what is still owed, with no block call.
#[test]
fn ccm_declared_refuses_every_init_and_step() {
    const ID: usize = 22;
    const NONCE: [u8; 12] = [0xA0; 12];
    let key: BlockCipherKey<StoppableToy<ID>, CCM<12, 16>> = key();
    refused::<ID, _>(|| key.create_encryptor(&mut UntouchedRNG, 2, 4));
    refused::<ID, _>(|| key.create_encryptor_nonce(&NONCE, 2, 4));
    refused::<ID, _>(|| key.create_decryptor(&NONCE, 2, 4));
    refused::<ID, _>(|| key.encrypt_detached_inplace(&mut UntouchedRNG, b"aad", &mut [0u8; 8]));
    refused::<ID, _>(|| key.encrypt_detached_inplace_nonce(&NONCE, b"aad", &mut [0u8; 8]));
    refused::<ID, _>(|| key.decrypt_detached_inplace(&NONCE, b"aad", &mut [0u8; 8], &TAG));

    let encryptor = || key.create_encryptor_nonce(&NONCE, 2, 4).unwrap();
    let mut enc = encryptor();
    refused::<ID, _>(|| enc.do_update_aad(b"aad"));
    refused::<ID, _>(|| enc.do_encrypt_out(&[0u8; 4], &mut [0u8; 2]));
    let enc = encryptor();
    refused::<ID, _>(|| enc.do_encrypt_final());
    let enc = encryptor();
    refused::<ID, _>(|| enc.do_encrypt_final_detached());

    let decryptor = || key.create_decryptor(&NONCE, 2, 4).unwrap();
    let mut dec = decryptor();
    refused::<ID, _>(|| dec.do_update_aad(b"aad"));
    refused::<ID, _>(|| dec.do_decrypt_out(&[0u8; 4], &mut [0u8; 2]));
    let dec = decryptor();
    refused::<ID, _>(|| dec.do_decrypt_final());
    let dec = decryptor();
    refused::<ID, _>(|| dec.do_decrypt_final_detached(&TAG));
}

/// KW and KWP, over the permutation and over its inverse: making a worker makes no block call,
/// and a buffer too small is an error before any.
#[test]
fn kw_and_kwp_refuse_every_init_and_step() {
    const ID: usize = 23;
    type P = StoppableToy<ID>;
    fn check<M>()
    where
        BlockCipherKey<P, M>:
            FromKeyMaterial<TOY_LEN> + KeyWrappingKey<TOY_LEN> + KeyUnwrappingKey<TOY_LEN>,
        M: bouncycastle_core::hazmat::Mode<P>,
    {
        let key: BlockCipherKey<P, M> = key();
        refused::<ID, _>(|| key.create_wrapper());
        refused::<ID, _>(|| key.create_unwrapper());
        let wrapper = key.create_wrapper();
        refused::<ID, _>(|| wrapper.wrap_out(&[0u8; 16], &mut [0u8; 8]));
        refused::<ID, _>(|| wrapper.wrap_out(&[0u8; 16], &mut [0u8; 24]));
        let unwrapper = key.create_unwrapper();
        refused::<ID, _>(|| unwrapper.unwrap_out(&[0u8; 24], &mut [0u8; 8]));
        refused::<ID, _>(|| unwrapper.unwrap_out(&[0u8; 24], &mut [0u8; 16]));
    }
    check::<KW>();
    check::<KW_INV>();
    check::<KWP>();
    check::<KWP_INV>();
}

/// [`Toy`]'s idea over a 64-bit block, for TKW; stopped by the last flag.
#[derive(Clone)]
struct StoppableToy8([u8; 8]);

const TOY8: usize = 31;

impl Algorithm for StoppableToy8 {
    const ALG_NAME: &'static str = "StoppableToy8";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl KWNames for StoppableToy8 {
    const KW_ALG_NAME: &'static str = "StoppableToy8_TKW";
    const KWP_ALG_NAME: &'static str = "StoppableToy8_KWP";
}

impl KeyExpansion<TOY_LEN> for StoppableToy8 {
    fn new(key: &KeyMaterial<TOY_LEN>) -> Result<Self, SymmetricCipherError> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&key.ref_to_bytes()[..8]);
        Ok(Self(bytes))
    }
}

impl StoppableToy8 {
    fn block(&self) {
        if STOPPED[TOY8].load(Ordering::SeqCst) {
            panic!("{BLOCK_PANIC}");
        }
    }
}

impl BlockPermutation<8> for StoppableToy8 {
    fn encrypt_block(&self, block: &mut [u8; 8]) {
        self.block();
        for (b, k) in block.iter_mut().zip(self.0.iter()) {
            *b = b.rotate_left(1) ^ *k;
        }
    }
    fn decrypt_block(&self, block: &mut [u8; 8]) {
        self.block();
        for (b, k) in block.iter_mut().zip(self.0.iter()) {
            *b = (*b ^ *k).rotate_right(1);
        }
    }
    fn encrypt_2blocks(&self, blocks: &mut [[u8; 8]; 2]) {
        blocks.iter_mut().for_each(|b| self.encrypt_block(b))
    }
    fn decrypt_2blocks(&self, blocks: &mut [[u8; 8]; 2]) {
        blocks.iter_mut().for_each(|b| self.decrypt_block(b))
    }
    fn encrypt_4blocks(&self, blocks: &mut [[u8; 8]; 4]) {
        blocks.iter_mut().for_each(|b| self.encrypt_block(b))
    }
    fn decrypt_4blocks(&self, blocks: &mut [[u8; 8]; 4]) {
        blocks.iter_mut().for_each(|b| self.decrypt_block(b))
    }
    fn assert_operational(&self) {
        if STOPPED[TOY8].load(Ordering::SeqCst) {
            panic!("{HOOK_PANIC}");
        }
    }
}

/// TKW, over a 64-bit block.
#[test]
fn tkw_refuses_every_init_and_step() {
    fn refused<R>(f: impl FnOnce() -> R) {
        STOPPED[TOY8].store(true, Ordering::SeqCst);
        let message = panic_message(f);
        STOPPED[TOY8].store(false, Ordering::SeqCst);
        assert_eq!(message, HOOK_PANIC);
    }
    let key: BlockCipherKey<StoppableToy8, TKW> = key();
    refused(|| key.create_wrapper());
    refused(|| key.create_unwrapper());
    let wrapper = key.create_wrapper();
    refused(|| wrapper.wrap_out(&[0u8; 8], &mut [0u8; 4]));
    refused(|| wrapper.wrap_out(&[0u8; 8], &mut [0u8; 12]));
    let unwrapper = key.create_unwrapper();
    refused(|| unwrapper.unwrap_out(&[0u8; 12], &mut [0u8; 4]));
    refused(|| unwrapper.unwrap_out(&[0u8; 12], &mut [0u8; 8]));
}

/// XTS, which has no worker: a data unit shorter than a block is an error before any block call.
#[test]
fn xts_refuses_every_data_unit() {
    const ID: usize = 24;
    let mut bytes = [0x5Au8; 32];
    bytes[16..].fill(0xA5);
    let material =
        KeyMaterial::<32>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap();
    let key = XTSKey::<StoppableToy<ID>>::from_key_material(&material).unwrap();
    refused::<ID, _>(|| key.encrypt_inplace(&[0u8; 16], &mut [0u8; 3]));
    refused::<ID, _>(|| key.encrypt_inplace(&[0u8; 16], &mut [0u8; 20]));
    refused::<ID, _>(|| key.encrypt_data_unit_inplace(7, &mut [0u8; 20]));
    refused::<ID, _>(|| key.decrypt_inplace(&[0u8; 16], &mut [0u8; 3]));
    refused::<ID, _>(|| key.decrypt_inplace(&[0u8; 16], &mut [0u8; 20]));
    refused::<ID, _>(|| key.decrypt_data_unit_inplace(7, &mut [0u8; 20]));
}

/// GCM-SIV, which has the in-place one-shots only.
#[test]
fn gcm_siv_refuses_every_one_shot() {
    const ID: usize = 25;
    const NONCE: [u8; 12] = [0xA0; 12];
    let key: BlockCipherKey<StoppableToy<ID>, GCM_SIV> = key();
    refused::<ID, _>(|| key.encrypt_detached_inplace(&mut UntouchedRNG, b"aad", &mut [0u8; 5]));
    refused::<ID, _>(|| key.encrypt_detached_inplace_nonce(&NONCE, b"aad", &mut [0u8; 5]));
    refused::<ID, _>(|| key.decrypt_detached_inplace(&NONCE, b"aad", &mut [0u8; 5], &TAG));
}

// A refused `_out` call: nothing of its input is in the caller's output, and the worker is where
// it was.
// ---------------------------------------------------------------------------------------------

const UNTOUCHED: u8 = 0xEE;

/// Stops `StoppableToy<ID>` for one `step` of a worker `make` returns, over `len` bytes of input
/// into a buffer of `UNTOUCHED` bytes. The step must be refused and leave every byte of the
/// buffer `left`; the same call once the permutation runs again must then give what it gives a
/// worker that was never refused.
fn refused_out<const ID: usize, W>(
    make: impl Fn() -> W,
    step: impl Fn(&mut W, &[u8], &mut [u8]) -> Result<usize, SymmetricCipherError>,
    len: usize,
    left: u8,
) {
    let input = [0x70u8; 48];
    let input = &input[..len];
    let mut worker = make();
    let mut out = [UNTOUCHED; 64];
    refused::<ID, _>(|| step(&mut worker, input, &mut out));
    assert_eq!(out, [left; 64]);

    let mut resumed = [0u8; 64];
    let mut fresh = [0u8; 64];
    let written = step(&mut worker, input, &mut resumed).unwrap();
    assert_eq!(step(&mut make(), input, &mut fresh), Ok(written));
    assert_eq!(resumed, fresh);
}

/// The modes whose `_out` forms copy their input into the output and work there, and CBC-CS,
/// which also holds input back: all refuse before either, with the `fips` feature and without.
#[test]
fn a_refused_out_call_writes_nothing_and_holds_nothing() {
    const ID: usize = 26;
    type P = StoppableToy<ID>;

    let ctr: BlockCipherKey<P, CTR> = key();
    refused_out::<ID, _>(
        || ctr.create_encryptor_nonce(&[0x3C; 12]),
        |w, i, o| w.do_encrypt_out(i, o),
        48,
        UNTOUCHED,
    );
    refused_out::<ID, _>(
        || ctr.create_decryptor(&[0x3C; 12]),
        |w, i, o| w.do_decrypt_out(i, o),
        48,
        UNTOUCHED,
    );

    let ofb: BlockCipherKey<P, OFB> = key();
    refused_out::<ID, _>(
        || ofb.create_encryptor_nonce(&IV),
        |w, i, o| w.do_encrypt_out(i, o),
        48,
        UNTOUCHED,
    );
    refused_out::<ID, _>(
        || ofb.create_decryptor(&IV),
        |w, i, o| w.do_decrypt_out(i, o),
        48,
        UNTOUCHED,
    );

    let cfb: BlockCipherKey<P, CFB> = key();
    refused_out::<ID, _>(
        || cfb.create_encryptor_iv(&IV),
        |w, i, o| w.do_encrypt_out(i, o),
        48,
        UNTOUCHED,
    );
    refused_out::<ID, _>(
        || cfb.create_decryptor(&IV),
        |w, i, o| w.do_decrypt_out(i, o),
        48,
        UNTOUCHED,
    );

    let cfb8: BlockCipherKey<P, CFB8> = key();
    refused_out::<ID, _>(
        || cfb8.create_encryptor_iv(&IV),
        |w, i, o| w.do_encrypt_out(i, o),
        48,
        UNTOUCHED,
    );
    refused_out::<ID, _>(
        || cfb8.create_decryptor(&IV),
        |w, i, o| w.do_decrypt_out(i, o),
        48,
        UNTOUCHED,
    );

    // 48 bytes release one block and hold two; held by the refused call, the next would
    // release three.
    let cbc_cs: BlockCipherKey<P, CBC_CS1> = key();
    refused_out::<ID, _>(
        || cbc_cs.create_encryptor_iv(&IV),
        |w, i, o| w.do_encrypt_out(i, o),
        48,
        UNTOUCHED,
    );
    refused_out::<ID, _>(
        || cbc_cs.create_decryptor(&IV),
        |w, i, o| w.do_decrypt_out(i, o),
        48,
        UNTOUCHED,
    );
}

/// GCM and CCM ask before they touch the output, and the padded cipher once it has zeroized it.
#[test]
fn a_refused_aead_or_padded_out_call_leaves_no_input_in_the_output() {
    const ID: usize = 27;
    type P = StoppableToy<ID>;

    let gcm: BlockCipherKey<P, GCM> = key();
    refused_out::<ID, _>(
        || gcm.create_encryptor_nonce(&GCM_NONCE),
        |w, i, o| w.do_encrypt_out(i, o),
        48,
        UNTOUCHED,
    );
    refused_out::<ID, _>(
        || gcm.create_decryptor(&GCM_NONCE),
        |w, i, o| w.do_decrypt_out(i, o),
        48,
        UNTOUCHED,
    );

    let ccm: BlockCipherKey<P, CCM_Packet<12, 16, 16, 8>> = key();
    refused_out::<ID, _>(
        || ccm.create_encryptor_nonce(&[0xA0; 12]),
        |w, i, o| w.do_encrypt_out(i, o),
        8,
        UNTOUCHED,
    );

    // The padded cipher zeroizes its output and then asks; 40 bytes leave eight buffered.
    let cbc: BlockCipherKey<P, CBC<PKCS7>> = key();
    refused_out::<ID, _>(|| cbc.create_encryptor_iv(&IV), |w, i, o| w.do_encrypt_out(i, o), 40, 0);
    refused_out::<ID, _>(|| cbc.create_decryptor(&IV), |w, i, o| w.do_decrypt_out(i, o), 40, 0);
}
