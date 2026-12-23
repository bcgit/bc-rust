//! Ascon-AEAD128 authenticated encryption, as specified in NIST SP 800-232 §4.
//!
//! Rate = 128 bits, capacity = 192 bits, 128-bit key/nonce/tag. Initialization and finalization use
//! `Ascon-p[12]`; associated-data and plaintext/ciphertext blocks use `Ascon-p[8]`.
//!
//! Every byte of plaintext/ciphertext is transformed and emitted as soon as it is seen (no
//! held-back buffering across update calls); this is what lets the cipher's finalizers produce
//! only the tag, or only check it, with nothing left to flush.
//! Ascon-AEAD128 permits this because within a 128-bit rate block each plaintext/ciphertext byte
//! is transformed independently of the others in that block; the permutation only runs once a
//! full 16-byte block has been absorbed, or at finalization.
//!
//! [`Ascon_AEAD128<Encrypting>`](Ascon_AEAD128) / [`Ascon_AEAD128<Decrypting>`](Ascon_AEAD128) is
//! the cipher with the direction in its type, implementing [`AEADCipherEncryptor`] /
//! [`AEADCipherDecryptor`] and the symmetric-cipher traits they extend, plus an in-place pair.
//! The decrypting side holds back the trailing tag until the final; the cipher core underneath
//! emits every byte as it is seen.

use core::fmt::{self, Debug, Display, Formatter};

use crate::{Decrypting, Encrypting};
use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey,
    FromKeyMaterial, KeyStrength,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Algorithm, FinishToken, RNG, RNGExt,
    SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;
use core::marker::PhantomData;

use crate::ascon::ASCON_AEAD128_NAME;
use crate::ascon::padding::{field, fill};
use crate::ascon::permutation::{AsconState, load_u64_le, p8, p12, store_u64_le};

/// Length in bytes of the Ascon-AEAD128 key.
pub const ASCON_AEAD128_KEY_LEN: usize = 16;
/// Length in bytes of the Ascon-AEAD128 nonce.
pub const ASCON_AEAD128_NONCE_LEN: usize = 16;
/// Length in bytes of the Ascon-AEAD128 authentication tag.
pub const ASCON_AEAD128_TAG_LEN: usize = 16;
const RATE: usize = 16;

/// Ascon-AEAD128 initial value (SP 800-232 Table 14).
const ASCON_IV: u64 = 0x00001000808C0001;

/// Where the call sequence is: nothing absorbed yet, absorbing associated data, or absorbing
/// plaintext/ciphertext. The direction is not here; it is the type parameter of [`Ascon_AEAD128`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Init,
    Aad,
    Data,
}

/// Ascon-AEAD128 (NIST SP 800-232), spelled as the specification spells it, in one direction:
/// `Dir` is [`Encrypting`] or [`Decrypting`], and only that direction's methods exist on the type,
/// so the wrong direction is a compile error. One instance performs one operation under one
/// (key, nonce) pair.
///
/// Both directions are made by [`AsconAEAD128Key`], and implement [`AEADCipherEncryptor`] /
/// [`AEADCipherDecryptor`] and, through them, [`SymmetricCipherEncryptor`] /
/// [`SymmetricCipherDecryptor`] -- which is the AEAD with no associated data and the tag inline:
///
/// ```
/// use bouncycastle_symmetric::ascon::{Ascon_AEAD128, AsconAEAD128Key};
/// use bouncycastle_symmetric::{Decrypting, Encrypting};
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
/// use bouncycastle_core::traits::{SymmetricCipherDecryptor, SymmetricCipherEncryptor};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// type Enc = Ascon_AEAD128<Encrypting>;
/// type Dec = Ascon_AEAD128<Decrypting>;
///
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = AsconAEAD128Key::from_key_material(&material).expect("a valid key");
///
/// let message = b"hello";
/// let (nonce, mut enc) = key.create_encryptor(&mut HashDRBG_SHA512::new_from_os()).unwrap();
/// let mut ciphertext = [0u8; 5 + 16]; // Enc::encrypt_out_len(5): ciphertext || tag
/// let written = enc.do_encrypt_out(message, &mut ciphertext).expect("encryption");
/// let tag = enc.do_encrypt_final().expect("the tag");
/// ciphertext[written..].copy_from_slice(&tag);
///
/// let mut dec = key.create_decryptor(&nonce);
/// let mut plaintext = [0u8; 5]; // Dec::decrypt_out_len(21)
/// let n = dec.do_decrypt_out(&ciphertext, &mut plaintext).expect("decryption");
/// dec.do_decrypt_final().expect("the tag verifies");
/// assert_eq!(&plaintext[..n], message);
/// ```
///
/// The encrypting side implements [`AEADCipherEncryptor`] and [`SymmetricCipherEncryptor`]; the
/// nonce is drawn by the key's `create_encryptor` and returned, or supplied to
/// `create_encryptor_nonce` by a caller who takes on its uniqueness. `FINAL_LEN` is
/// `ASCON_AEAD128_TAG_LEN`: nothing is held back, so the inline
/// [`SymmetricCipherEncryptor::do_encrypt_final`] writes only the tag, and the detached
/// [`AEADCipherEncryptor::do_encrypt_final_detached_out`] only zeroes its buffer.
///
/// The decrypting side implements [`AEADCipherDecryptor`] and [`SymmetricCipherDecryptor`]. The
/// cipher emits every byte as it is seen, but this side holds back the last `ASCON_AEAD128_TAG_LEN`
/// bytes of ciphertext, since until the stream ends it cannot know whether they are the inline tag
/// ([`SymmetricCipherDecryptor::do_decrypt_final`]) or ciphertext with the tag carried separately
/// ([`AEADCipherDecryptor::do_decrypt_final_detached_out`]). They are ciphertext, not plaintext, so
/// they need no [`Secret`] wrapper; the encrypting side carries the same fields unused.
///
/// ```compile_fail
/// # use bouncycastle_symmetric::ascon::AsconAEAD128Key;
/// # use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// # use bouncycastle_core::symmetric_key::{AEADDecryptionKey, FromKeyMaterial};
/// # use bouncycastle_core::traits::{SymmetricCipherDecryptor, SymmetricCipherEncryptor};
/// # let material = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
/// # let key = AsconAEAD128Key::from_key_material(&material).unwrap();
/// let mut dec = key.create_decryptor(&[0u8; 16]);
/// dec.do_encrypt_out(&[0u8; 4], &mut [0u8; 4]);   // no such method on the decrypting type
/// ```
#[allow(non_camel_case_types)]
pub struct Ascon_AEAD128<Dir> {
    // 128-bit secret key (two 64-bit words). It is re-added to the state at finalization, so it must
    // be retained; wrapped in `Secret` for volatile-write zeroization on drop.
    key: Secret<[u64; 2]>,
    // 320-bit internal state (five 64-bit words). Carries keystream/plaintext-derived material, so
    // it is likewise wrapped in `Secret`.
    state: Secret<AsconState>,
    // Byte position (0..RATE) within the current rate block.
    pos: usize,
    // Where the call sequence is, for enforcing the call order.
    phase: Phase,
    /// Decrypting only: the most recent `held_len` bytes of ciphertext, not yet given to the
    /// cipher. Always `min(ASCON_AEAD128_TAG_LEN, total ciphertext seen)`.
    held: [u8; ASCON_AEAD128_TAG_LEN],
    held_len: usize,
    // Made by a key, through the FIPS 140-3 gate in `AsconAEAD128Key::from_key_material`, rather
    // than for the self-test: only then does an operation check the module error state. It takes
    // one byte of what would be pad, so it costs no space.
    #[cfg(feature = "fips")]
    gated: bool,
    // Zero bytes where the layout would otherwise have padding: see `crate::ascon::padding`.
    _pad: [u8; WORKER_PAD],
    _dir: PhantomData<Dir>,
}

/// The size of the `gated` flag, which the `fips` feature adds.
#[cfg(feature = "fips")]
const GATED: usize = field(|w: &Ascon_AEAD128<Encrypting>| &w.gated);
#[cfg(not(feature = "fips"))]
const GATED: usize = 0;

/// What fills `pos`, `held_len`, `phase` and the `gated` flag out to the alignment of the state
/// words.
const WORKER_PAD: usize =
    fill(2 * size_of::<usize>() + size_of::<Phase>() + GATED, align_of::<u64>());

const _: () = {
    type Worker = Ascon_AEAD128<Encrypting>;
    assert!(
        size_of::<Worker>()
            == field(|w: &Worker| &w.key)
                + field(|w: &Worker| &w.state)
                + field(|w: &Worker| &w.pos)
                + field(|w: &Worker| &w.phase)
                + field(|w: &Worker| &w.held)
                + field(|w: &Worker| &w.held_len)
                + GATED
                + field(|w: &Worker| &w._pad)
                + field(|w: &Worker| &w._dir),
        "Ascon_AEAD128 has padding"
    );
    assert!(size_of::<Ascon_AEAD128<Decrypting>>() == size_of::<Worker>());
};

impl<Dir> Ascon_AEAD128<Dir> {
    /// Validate a [`KeyMaterial`] for use with Ascon-AEAD128 and return its key words.
    /// The key must be tagged as a [`KeyType::SymmetricCipherKey`] and carry at least the
    /// algorithm's 128-bit security strength (SP 800-232 R1/R2), unless `allow_weak`.
    fn checked_key(
        key: &KeyMaterial<ASCON_AEAD128_KEY_LEN>,
        allow_weak: bool,
    ) -> Result<[u64; 2], SymmetricCipherError> {
        if key.key_type() != KeyType::SymmetricCipherKey {
            return Err(KeyMaterialError::InvalidKeyType(
                "Ascon-AEAD128 requires a SymmetricCipherKey",
            )
            .into());
        }
        if !allow_weak && key.security_strength() < SecurityStrength::_128bit {
            return Err(KeyMaterialError::SecurityStrength(
                "Ascon-AEAD128 requires a key with at least 128-bit security strength",
            )
            .into());
        }
        let bytes = key.ref_to_bytes();
        if bytes.len() != ASCON_AEAD128_KEY_LEN {
            return Err(KeyMaterialError::InvalidLength.into());
        }
        Ok([load_u64_le(bytes, 0), load_u64_le(bytes, 8)])
    }

    /// Step 1 from already-validated key words: what [`AsconAEAD128Key`] calls per message.
    ///
    /// # Panics
    /// With the `fips` feature, if the module is in the FIPS 140-3 error state.
    fn from_key_words(key_words: &[u64; 2], nonce: &[u8; ASCON_AEAD128_NONCE_LEN]) -> Self {
        Self::assert_module_operational();
        Self::initialized(key_words, nonce)
    }

    /// The error-state check of [`Self::from_key_words`], for a caller that draws a nonce first.
    #[inline(always)]
    fn assert_module_operational() {
        #[cfg(feature = "fips")]
        bouncycastle_core::fips::assert_operational(
            bouncycastle_core::fips::SelfTestedAlgorithm::AsconAEAD,
        );
    }

    /// SP 800-232 §4.1.1 step 1, with no check of the module's state.
    fn initialized(key_words: &[u64; 2], nonce: &[u8; ASCON_AEAD128_NONCE_LEN]) -> Self {
        let mut key_secret: Secret<[u64; 2]> = Secret::new();
        *key_secret = *key_words;

        let mut state: Secret<AsconState> = Secret::new();
        // Initialization (SP 800-232 §4.1.1 step 1 / Eq. 15-17): S = IV||K||N, then Ascon-p[12],
        // then XOR K into the last 128 bits.
        state[0] = ASCON_IV;
        state[1] = key_words[0];
        state[2] = key_words[1];
        state[3] = load_u64_le(nonce, 0);
        state[4] = load_u64_le(nonce, 8);
        p12(&mut state);
        state[3] ^= key_words[0];
        state[4] ^= key_words[1];

        Ascon_AEAD128 {
            key: key_secret,
            state,
            pos: 0,
            phase: Phase::Init,
            held: [0u8; ASCON_AEAD128_TAG_LEN],
            held_len: 0,
            #[cfg(feature = "fips")]
            gated: true,
            _pad: [0; WORKER_PAD],
            _dir: PhantomData,
        }
    }

    /// [`Self::from_key_words`] for the Ascon-AEAD128 self-test: a worker that does not check the
    /// module error state, so that the KAT reports its answer rather than panicking out of it.
    #[cfg(feature = "fips")]
    pub(in crate::ascon) fn from_key_words_ungated(
        key_words: &[u64; 2],
        nonce: &[u8; ASCON_AEAD128_NONCE_LEN],
    ) -> Self {
        Self { gated: false, ..Self::initialized(key_words, nonce) }
    }

    /// With the `fips` feature, panics once the module is in the FIPS 140-3 error state, so that
    /// a worker made before it stops: called before every step that takes in or gives out data,
    /// a final with no new data included. The self-test's own workers are not checked.
    #[inline(always)]
    fn assert_operational(&self) {
        #[cfg(feature = "fips")]
        if self.gated {
            bouncycastle_core::fips::assert_operational(
                bouncycastle_core::fips::SelfTestedAlgorithm::AsconAEAD,
            );
        }
    }

    /// Read the value of state byte `pos` (0 = LSB of word 0, ..., 15 = MSB of word 1).
    fn state_byte(&self, pos: usize) -> u8 {
        let word = if pos < 8 { self.state[0] } else { self.state[1] };
        (word >> ((pos % 8) * 8)) as u8
    }

    /// XOR `b` into state byte `pos`.
    fn xor_state_byte(&mut self, pos: usize, b: u8) {
        let shifted = (b as u64) << ((pos % 8) * 8);
        if pos < 8 { self.state[0] ^= shifted } else { self.state[1] ^= shifted }
    }

    /// Overwrite state byte `pos` with `b`.
    fn set_state_byte(&mut self, pos: usize, b: u8) {
        let shift = (pos % 8) * 8;
        let mask = !(0xFFu64 << shift);
        let shifted = (b as u64) << shift;
        if pos < 8 {
            self.state[0] = (self.state[0] & mask) | shifted;
        } else {
            self.state[1] = (self.state[1] & mask) | shifted;
        }
    }

    /// Advance to the next byte position, running `Ascon-p[8]` and wrapping back to 0 once a full
    /// rate block (16 bytes) has been absorbed.
    fn advance(&mut self) {
        self.pos += 1;
        if self.pos == RATE {
            p8(&mut self.state);
            self.pos = 0;
        }
    }

    fn absorb_aad_byte(&mut self, b: u8) {
        self.xor_state_byte(self.pos, b);
        self.advance();
    }

    fn encrypt_byte(&mut self, p: u8) -> u8 {
        self.xor_state_byte(self.pos, p);
        let c = self.state_byte(self.pos);
        self.advance();
        c
    }

    fn decrypt_byte(&mut self, c: u8) -> u8 {
        let prev = self.state_byte(self.pos);
        self.set_state_byte(self.pos, c);
        self.advance();
        prev ^ c
    }

    fn check_aad(&mut self) -> Result<(), SymmetricCipherError> {
        match self.phase {
            Phase::Init => self.phase = Phase::Aad,
            Phase::Aad => {}
            Phase::Data => {
                return Err(SymmetricCipherError::StateError(
                    "Ascon-AEAD128: associated data must be processed before plaintext/ciphertext",
                ));
            }
        }
        Ok(())
    }

    // Ends the associated-data phase (SP 800-232 §4.1.1/§4.1.2 step 2): pads and absorbs the
    // final (possibly empty) AAD block only if any AAD was actually supplied, then applies the
    // domain-separation bit unconditionally.
    fn finish_aad(&mut self) {
        if self.phase == Phase::Aad {
            self.xor_state_byte(self.pos, 0x01);
            p8(&mut self.state);
            self.pos = 0;
        }
        // Domain separation (Eq. 22/40: S ^= (0^319 || 1)).
        self.state[4] ^= 0x8000000000000000;
        self.phase = Phase::Data;
    }

    fn check_data(&mut self) {
        if self.phase != Phase::Data {
            self.finish_aad();
        }
    }

    // Finalization (SP 800-232 §4.1.1 step 4 / §4.1.2 step 4, Eq. 30-32 / 49-51): re-add the key,
    // permute with Ascon-p[12], and add the key again; the tag is the resulting last 128 bits.
    fn finish_data(&mut self, _token: &FinishToken) -> [u8; ASCON_AEAD128_TAG_LEN] {
        self.state[2] ^= self.key[0];
        self.state[3] ^= self.key[1];
        p12(&mut self.state);
        self.state[3] ^= self.key[0];
        self.state[4] ^= self.key[1];

        let mut tag = [0u8; ASCON_AEAD128_TAG_LEN];
        store_u64_le(&mut tag, 0, self.state[3]);
        store_u64_le(&mut tag, 8, self.state[4]);
        tag
    }

    /// Process associated data (AAD) bytes. May be called multiple times, but only before any
    /// plaintext/ciphertext is processed; an empty `input` is always a no-op, even after data.
    ///
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if `input` is non-empty and plaintext/ciphertext has
    /// already been processed.
    fn absorb_aad(&mut self, input: &[u8]) -> Result<(), SymmetricCipherError> {
        self.assert_operational();
        if input.is_empty() {
            return Ok(());
        }
        self.check_aad()?;

        let mut input = input;
        while !input.is_empty() {
            if self.pos == 0 && input.len() >= RATE {
                self.state[0] ^= load_u64_le(input, 0);
                self.state[1] ^= load_u64_le(input, 8);
                p8(&mut self.state);
                input = &input[RATE..];
            } else {
                self.absorb_aad_byte(input[0]);
                input = &input[1..];
            }
        }
        Ok(())
    }
}

impl Ascon_AEAD128<Encrypting> {
    /// Encrypt `data` in place (SP 800-232 §4.1.1 step 3). Every byte is transformed and emitted
    /// immediately; nothing is buffered across calls.
    fn encrypt_bytes(&mut self, data: &mut [u8]) {
        self.assert_operational();
        // An empty call is a no-op that leaves the AAD phase open: the family's rule, held by
        // the AEAD suite in the test framework; data begins with its first byte.
        if data.is_empty() {
            return;
        }
        self.check_data();

        let mut data = data;
        while !data.is_empty() {
            if self.pos == 0 && data.len() >= RATE {
                let c0 = self.state[0] ^ load_u64_le(data, 0);
                let c1 = self.state[1] ^ load_u64_le(data, 8);
                store_u64_le(data, 0, c0);
                store_u64_le(data, 8, c1);
                self.state[0] = c0;
                self.state[1] = c1;
                p8(&mut self.state);
                data = &mut data[RATE..];
            } else {
                data[0] = self.encrypt_byte(data[0]);
                data = &mut data[1..];
            }
        }
    }

    /// Finish encryption; returns the 128-bit tag (SP 800-232 §4.1.1 steps 3-4). Pads the final
    /// (possibly empty) plaintext block; no further bytes are emitted here since every
    /// plaintext/ciphertext byte was already written by `encrypt_bytes`.
    fn finish_tag(&mut self, token: &FinishToken) -> [u8; ASCON_AEAD128_TAG_LEN] {
        // Before the associated data is closed: a refused final leaves the state as it was.
        self.assert_operational();
        self.check_data();
        // Padding of the final (possibly empty) plaintext block (Eq. 27).
        self.xor_state_byte(self.pos, 0x01);
        self.finish_data(token)
    }
}

impl Ascon_AEAD128<Decrypting> {
    /// Decrypt `data` in place (SP 800-232 §4.1.2 step 3). Every byte is transformed and emitted
    /// immediately; the plaintext is **not** authenticated until `verify_tag` returns `Ok`.
    fn decrypt_bytes(&mut self, data: &mut [u8]) {
        self.assert_operational();
        // An empty call is a no-op that leaves the AAD phase open: the family's rule, held by
        // the AEAD suite in the test framework; data begins with its first byte.
        if data.is_empty() {
            return;
        }
        self.check_data();

        let mut data = data;
        while !data.is_empty() {
            if self.pos == 0 && data.len() >= RATE {
                let t0 = load_u64_le(data, 0);
                let t1 = load_u64_le(data, 8);
                store_u64_le(data, 0, self.state[0] ^ t0);
                store_u64_le(data, 8, self.state[1] ^ t1);
                self.state[0] = t0;
                self.state[1] = t1;
                p8(&mut self.state);
                data = &mut data[RATE..];
            } else {
                data[0] = self.decrypt_byte(data[0]);
                data = &mut data[1..];
            }
        }
    }

    /// Finish decryption, checking `tag` in constant time (SP 800-232 §4.1.2 steps 3-4).
    fn verify_tag(
        &mut self,
        token: &FinishToken,
        tag: &[u8; ASCON_AEAD128_TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        self.assert_operational();
        self.check_data();
        // Padding of the final (possibly empty) ciphertext block (Eq. 47).
        self.xor_state_byte(self.pos, 0x01);
        let computed = self.finish_data(token);

        if !ct_eq_bytes(&computed, tag) {
            return Err(SymmetricCipherError::AEADTagCheckFailed);
        }
        Ok(())
    }
}

impl<Dir> Algorithm for Ascon_AEAD128<Dir> {
    const ALG_NAME: &'static str = ASCON_AEAD128_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

impl SymmetricCipherEncryptor<ASCON_AEAD128_NONCE_LEN, ASCON_AEAD128_TAG_LEN>
    for Ascon_AEAD128<Encrypting>
{
    /// Ascon-AEAD128 never buffers: every byte given is a byte returned.
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        #[cfg(feature = "fips")]
        self.assert_operational();
        ciphertext.fill(0);
        if ciphertext.len() < plaintext.len() {
            return Err(SymmetricCipherError::OutputBufferTooSmall(plaintext.len()));
        }
        let out = &mut ciphertext[..plaintext.len()];
        out.copy_from_slice(plaintext);
        self.encrypt_bytes(out);
        Ok(plaintext.len())
    }

    /// The inline layout: nothing is held back, so the final buffer is exactly the tag.
    fn finish_encrypt(
        &mut self,
        token: &FinishToken,
    ) -> Result<([u8; ASCON_AEAD128_TAG_LEN], usize), SymmetricCipherError> {
        Ok((self.finish_tag(token), ASCON_AEAD128_TAG_LEN))
    }

    /// The ciphertext, which is as long as the plaintext, followed by the tag.
    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len + ASCON_AEAD128_TAG_LEN
    }
}

impl AEADCipherEncryptor<ASCON_AEAD128_NONCE_LEN, ASCON_AEAD128_TAG_LEN, ASCON_AEAD128_TAG_LEN>
    for Ascon_AEAD128<Encrypting>
{
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.absorb_aad(aad)
    }

    /// Nothing is ever held back to flush, so `ciphertext` is left zeroed.
    fn finish_encrypt_detached_into(
        &mut self,
        token: &FinishToken,
        ciphertext: &mut [u8; ASCON_AEAD128_TAG_LEN],
    ) -> Result<(usize, [u8; ASCON_AEAD128_TAG_LEN]), SymmetricCipherError> {
        ciphertext.fill(0);
        Ok((0, self.finish_tag(token)))
    }
}

impl SymmetricCipherDecryptor<ASCON_AEAD128_NONCE_LEN, ASCON_AEAD128_TAG_LEN>
    for Ascon_AEAD128<Decrypting>
{
    /// Everything but the last `ASCON_AEAD128_TAG_LEN` bytes seen so far is released.
    fn do_decrypt_out_len(&self, input_len: usize) -> usize {
        (self.held_len + input_len).saturating_sub(ASCON_AEAD128_TAG_LEN)
    }

    fn do_decrypt_out(
        &mut self,
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        #[cfg(feature = "fips")]
        self.assert_operational();
        plaintext.fill(0);
        let release = self.do_decrypt_out_len(ciphertext.len());
        if plaintext.len() < release {
            return Err(SymmetricCipherError::OutputBufferTooSmall(release));
        }
        // The oldest bytes go first: the held-back ones, then the front of `ciphertext`.
        let from_held = release.min(self.held_len);
        let from_input = release - from_held;
        let out = &mut plaintext[..release];
        out[..from_held].copy_from_slice(&self.held[..from_held]);
        out[from_held..].copy_from_slice(&ciphertext[..from_input]);
        // Data has started once any ciphertext has been seen, even while every byte of it is
        // still held back as a possible tag, so the AAD phase ends here and a later non-empty
        // `do_update_aad` is refused. An empty call, though, is a no-op that leaves it open.
        if !ciphertext.is_empty() {
            self.check_data();
        }
        self.decrypt_bytes(out);
        // Keep the newest `ASCON_AEAD128_TAG_LEN` (or fewer) bytes: what is left of `held`, then
        // the tail of `ciphertext`.
        let kept = self.held_len - from_held;
        self.held.copy_within(from_held..self.held_len, 0);
        let new_len = kept + ciphertext.len() - from_input;
        self.held[kept..new_len].copy_from_slice(&ciphertext[from_input..]);
        self.held_len = new_len;
        Ok(release)
    }

    /// The inline layout: the held-back bytes are the tag, so there is no plaintext left to
    /// release.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DecryptionFailed`] if fewer than `ASCON_AEAD128_TAG_LEN` bytes were
    /// seen in all; [`SymmetricCipherError::AEADTagCheckFailed`] if the tag does not verify.
    fn finish_decrypt_into(
        &mut self,
        token: &FinishToken,
        out: &mut [u8; ASCON_AEAD128_TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        // Asked here because a tag that is too short returns before the tag check is.
        self.assert_operational();
        out.fill(0);
        if self.held_len < ASCON_AEAD128_TAG_LEN {
            return Err(SymmetricCipherError::DecryptionFailed);
        }
        let tag = self.held;
        self.verify_tag(token, &tag)?;
        Ok(0)
    }

    /// Everything but the trailing tag.
    fn decrypt_out_len(ciphertext_len: usize) -> usize {
        ciphertext_len.saturating_sub(ASCON_AEAD128_TAG_LEN)
    }
}

impl AEADCipherDecryptor<ASCON_AEAD128_NONCE_LEN, ASCON_AEAD128_TAG_LEN, ASCON_AEAD128_TAG_LEN>
    for Ascon_AEAD128<Decrypting>
{
    /// # Errors
    /// [`SymmetricCipherError::StateError`] if `aad` is non-empty and
    /// [`SymmetricCipherDecryptor::do_decrypt_out`] has already been called.
    fn do_update_aad(&mut self, aad: &[u8]) -> Result<(), SymmetricCipherError> {
        self.absorb_aad(aad)
    }

    /// The held-back bytes are ciphertext: decrypts them into `plaintext`, then checks `tag`. On a
    /// failed check `plaintext` is zeroized, so the error leaves nothing unauthenticated behind in
    /// it (what earlier `do_update_out` calls released is the caller's to scrub).
    fn finish_decrypt_detached_into(
        &mut self,
        token: &FinishToken,
        tag: &[u8; ASCON_AEAD128_TAG_LEN],
        plaintext: &mut [u8; ASCON_AEAD128_TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        // Before the held-back bytes are copied out.
        self.assert_operational();
        plaintext.fill(0);
        let n = self.held_len;
        plaintext[..n].copy_from_slice(&self.held[..n]);
        self.decrypt_bytes(&mut plaintext[..n]);
        if let Err(e) = self.verify_tag(token, tag) {
            plaintext.fill(0);
            return Err(e);
        }
        Ok(n)
    }
}

impl Ascon_AEAD128<Encrypting> {
    /// Encrypts `data` in place: every byte is replaced by its ciphertext as it is seen and
    /// nothing is held back, so a message can stream through one buffer. The tag comes from the
    /// final as usual; this is the in-place twin of
    /// [`SymmetricCipherEncryptor::do_encrypt_out`]. Returns the number of bytes written,
    /// `data.len()`.
    pub fn do_encrypt_inplace(&mut self, data: &mut [u8]) -> usize {
        self.encrypt_bytes(data);
        data.len()
    }

    /// A whole message encrypted where it lies, tag detached: the body of the key's
    /// [`AEADInPlaceEncryptionKey`] methods, on a worker nothing has been fed to. On an error
    /// `buf` is unchanged.
    fn encrypt_message_inplace(
        &mut self,
        token: &FinishToken,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; ASCON_AEAD128_TAG_LEN], SymmetricCipherError> {
        self.absorb_aad(aad)?;
        self.encrypt_bytes(buf);
        Ok(self.finish_tag(token))
    }
}

impl Ascon_AEAD128<Decrypting> {
    /// Decrypts in place, in one buffer: the in-place twin of
    /// [`SymmetricCipherDecryptor::do_decrypt_out`], with the same hold-back. The plaintext
    /// released by this call, the oldest `(held + data.len()) - ASCON_AEAD128_TAG_LEN` bytes of
    /// ciphertext seen so far, is written to the front of `data` and its length returned; the
    /// newest `ASCON_AEAD128_TAG_LEN` bytes are held back for the final, so either final can
    /// follow. Whatever is in `data` past the returned count is not plaintext.
    pub fn do_decrypt_inplace(&mut self, data: &mut [u8]) -> usize {
        // The same phase rule as `do_decrypt_out`: data has started once any ciphertext has
        // been seen, even while all of it is held back, and an empty call is a no-op.
        self.assert_operational();
        if !data.is_empty() {
            self.check_data();
        }
        let release = self.do_decrypt_out_len(data.len());
        let from_held = release.min(self.held_len);
        let from_input = release - from_held;

        // The bytes to hold back after this call: what is left of `held`, then the tail of
        // `data`, saved before the shift below overwrites the tail.
        let kept = self.held_len - from_held;
        let input_kept = data.len() - from_input;
        let mut new_held = [0u8; ASCON_AEAD128_TAG_LEN];
        new_held[..kept].copy_from_slice(&self.held[from_held..self.held_len]);
        new_held[kept..kept + input_kept].copy_from_slice(&data[from_input..]);

        // The released ciphertext, oldest first, assembled at the front of `data`: the front of
        // the input moves right to make room for the held-back bytes ahead of it.
        data.copy_within(..from_input, from_held);
        data[..from_held].copy_from_slice(&self.held[..from_held]);
        self.decrypt_bytes(&mut data[..release]);

        self.held = new_held;
        self.held_len = kept + input_kept;
        release
    }

    /// A whole message decrypted where it lies and checked against `tag`, with nothing held
    /// back: the body of the key's [`AEADInPlaceDecryptionKey`] method, on a worker nothing has
    /// been fed to. On any error `buf` is zeroized, since it may hold plaintext the tag has not
    /// vouched for.
    fn decrypt_message_inplace(
        &mut self,
        token: &FinishToken,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; ASCON_AEAD128_TAG_LEN],
    ) -> Result<(), SymmetricCipherError> {
        let result = self.absorb_aad(aad).and_then(|()| {
            self.decrypt_bytes(buf);
            self.verify_tag(token, tag)
        });
        if result.is_err() {
            buf.fill(0);
        }
        result
    }
}

/// An Ascon-AEAD128 key: the 128-bit key validated once, from which the encryptors and
/// decryptors for each message are made. The key words live in a [`Secret`], zeroized on drop;
/// there is no `Debug` and no way to read them back.
///
/// ```
/// use bouncycastle_symmetric::ascon::AsconAEAD128Key;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey, FromKeyMaterial};
/// use bouncycastle_rng::HashDRBG_SHA512;
///
/// let mut rng = HashDRBG_SHA512::new_from_os();
/// let material = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
///     .expect("a 16-byte symmetric cipher key");
/// let key = AsconAEAD128Key::from_key_material(&material).expect("a valid Ascon-AEAD128 key");
///
/// // The nonce is drawn from `rng` and returned with the ciphertext; the tag is detached.
/// let (nonce, ciphertext, tag) = key.encrypt_detached(&mut rng, b"header", b"attack at dawn").unwrap();
/// let plaintext = key.decrypt_detached(&nonce, b"header", &ciphertext, &tag).unwrap();
/// assert_eq!(plaintext, b"attack at dawn");
/// ```
pub struct AsconAEAD128Key {
    key: Secret<[u64; 2]>,
    /// The strength of the material the key was made from, capped at the algorithm's 128 bits.
    strength: SecurityStrength,
    // Zero bytes where the layout would otherwise have padding: see `crate::ascon::padding`.
    _pad: [u8; KEY_PAD],
}

/// What fills `strength` out to the alignment of the key words.
const KEY_PAD: usize = fill(size_of::<SecurityStrength>(), align_of::<u64>());

const _: () = assert!(
    size_of::<AsconAEAD128Key>()
        == field(|k: &AsconAEAD128Key| &k.key)
            + field(|k: &AsconAEAD128Key| &k.strength)
            + field(|k: &AsconAEAD128Key| &k._pad),
    "AsconAEAD128Key has padding"
);

impl Clone for AsconAEAD128Key {
    fn clone(&self) -> Self {
        Self { key: self.key.clone(), strength: self.strength, _pad: [0; KEY_PAD] }
    }
}

impl KeyStrength for AsconAEAD128Key {
    fn security_strength(&self) -> SecurityStrength {
        self.strength
    }
}

impl AsconAEAD128Key {
    /// Both constructors: the key checks, without the strength's if `allow_weak`.
    fn checked(
        key: &KeyMaterial<ASCON_AEAD128_KEY_LEN>,
        allow_weak: bool,
    ) -> Result<Self, SymmetricCipherError> {
        #[cfg(feature = "fips")]
        crate::ascon::self_test::require_aead_passed()?;
        let mut key_secret: Secret<[u64; 2]> = Secret::new();
        *key_secret = Ascon_AEAD128::<Encrypting>::checked_key(key, allow_weak)?;
        let strength =
            SecurityStrength::weaker_of(key.security_strength(), SecurityStrength::_128bit);
        Ok(Self { key: key_secret, strength, _pad: [0; KEY_PAD] })
    }
}

// `Secret`'s equality: every byte is inspected, so the time taken does not say where two keys
// differ. The strength takes no part: two keys with the same words are the same key.
impl PartialEq for AsconAEAD128Key {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for AsconAEAD128Key {}

impl FromKeyMaterial<ASCON_AEAD128_KEY_LEN> for AsconAEAD128Key {
    const KEY_TYPE: KeyType = KeyType::SymmetricCipherKey;

    /// # Errors
    /// * [`KeyMaterialError::InvalidKeyType`] if the key is not a `SymmetricCipherKey`.
    /// * [`KeyMaterialError::InvalidLength`] if the key is not 16 bytes long.
    /// * [`KeyMaterialError::SecurityStrength`] if the key carries a strength below 128 bits.
    /// * With the `fips` feature, `SymmetricCipherError::SelfTestNotPassed` if the Ascon-AEAD128
    ///   self-test (`ascon::aead_self_test`) fails or has failed, or the module is in the FIPS
    ///   140-3 error state. The first key runs the self-test if it has not run.
    fn from_key_material(
        key: &KeyMaterial<ASCON_AEAD128_KEY_LEN>,
    ) -> Result<Self, SymmetricCipherError> {
        Self::checked(key, false)
    }

    /// As [`from_key_material`](Self::from_key_material) but for the strength: the key is
    /// taken at the strength it carries, which [`KeyStrength::security_strength`] then reports.
    fn from_key_material_allow_weak(
        key: &KeyMaterial<ASCON_AEAD128_KEY_LEN>,
    ) -> Result<Self, SymmetricCipherError> {
        Self::checked(key, true)
    }
}

impl
    AEADEncryptionKey<
        ASCON_AEAD128_KEY_LEN,
        ASCON_AEAD128_NONCE_LEN,
        ASCON_AEAD128_TAG_LEN,
        ASCON_AEAD128_TAG_LEN,
    > for AsconAEAD128Key
{
    type Encryptor<'k>
        = Ascon_AEAD128<Encrypting>
    where
        Self: 'k;

    /// # Errors
    /// [`SymmetricCipherError::RNGError`] if the nonce draw fails; nothing else can.
    fn create_encryptor<'k>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<([u8; ASCON_AEAD128_NONCE_LEN], Self::Encryptor<'k>), SymmetricCipherError> {
        // FIPS 140-3: before the draw.
        Ascon_AEAD128::<Encrypting>::assert_module_operational();
        let nonce = rng.next_array::<ASCON_AEAD128_NONCE_LEN>()?;
        Ok((nonce, Ascon_AEAD128::from_key_words(&self.key, &nonce)))
    }

    /// Under a nonce the caller supplies, who takes on the obligation that it never repeat
    /// under this key (SP 800-232 R3).
    fn create_encryptor_nonce<'k>(
        &'k self,
        nonce: &[u8; ASCON_AEAD128_NONCE_LEN],
    ) -> Self::Encryptor<'k> {
        Ascon_AEAD128::from_key_words(&self.key, nonce)
    }
}

impl
    AEADDecryptionKey<
        ASCON_AEAD128_KEY_LEN,
        ASCON_AEAD128_NONCE_LEN,
        ASCON_AEAD128_TAG_LEN,
        ASCON_AEAD128_TAG_LEN,
    > for AsconAEAD128Key
{
    type Decryptor<'k>
        = Ascon_AEAD128<Decrypting>
    where
        Self: 'k;

    fn create_decryptor<'k>(
        &'k self,
        nonce: &[u8; ASCON_AEAD128_NONCE_LEN],
    ) -> Self::Decryptor<'k> {
        Ascon_AEAD128::from_key_words(&self.key, nonce)
    }
}

impl AEADInPlaceEncryptionKey<ASCON_AEAD128_KEY_LEN, ASCON_AEAD128_NONCE_LEN, ASCON_AEAD128_TAG_LEN>
    for AsconAEAD128Key
{
    fn encrypt_detached_inplace(
        &self,
        rng: &mut dyn RNG,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<
        ([u8; ASCON_AEAD128_NONCE_LEN], usize, [u8; ASCON_AEAD128_TAG_LEN]),
        SymmetricCipherError,
    > {
        let (nonce, mut enc) = self.create_encryptor(rng)?;
        let tag = enc.encrypt_message_inplace(&finish_token(), aad, buf)?;
        Ok((nonce, buf.len(), tag))
    }

    fn encrypt_detached_inplace_nonce(
        &self,
        nonce: &[u8; ASCON_AEAD128_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(usize, [u8; ASCON_AEAD128_TAG_LEN]), SymmetricCipherError> {
        let tag = self.create_encryptor_nonce(nonce).encrypt_message_inplace(
            &finish_token(),
            aad,
            buf,
        )?;
        Ok((buf.len(), tag))
    }
}

impl AEADInPlaceDecryptionKey<ASCON_AEAD128_KEY_LEN, ASCON_AEAD128_NONCE_LEN, ASCON_AEAD128_TAG_LEN>
    for AsconAEAD128Key
{
    fn decrypt_detached_inplace(
        &self,
        nonce: &[u8; ASCON_AEAD128_NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; ASCON_AEAD128_TAG_LEN],
    ) -> Result<usize, SymmetricCipherError> {
        self.create_decryptor(nonce).decrypt_message_inplace(&finish_token(), aad, buf, tag)?;
        Ok(buf.len())
    }
}

impl<Dir> Debug for Ascon_AEAD128<Dir> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Ascon-AEAD128 (key/state masked)")
    }
}

impl<Dir> Display for Ascon_AEAD128<Dir> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "Ascon-AEAD128 (key/state masked)")
    }
}
