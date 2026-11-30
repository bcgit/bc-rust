//! The forms of the CBC and CFB key roles that take the IV from the caller. Here rather than in
//! [`crate::symmetric_key`] because the caller must then meet a requirement the type cannot
//! check, that the IV is unpredictable; the drawing forms on the roles themselves need no care.

use crate::errors::SymmetricCipherError;
use crate::symmetric_key::{BlockEncryptionKey, SymmetricEncryptionKey};
#[cfg(feature = "alloc")]
use crate::traits::SymmetricCipherEncryptor;
use crate::traits::{BlockCipherEncryptor, StreamCipherEncryptor};
#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};

/// The forms of [`SymmetricEncryptionKey`] that take the IV from the caller, for a mode whose IV
/// must be unpredictable: padded CBC, CFB and CFB8. For a known-answer vector, or a format that
/// carries its IV; the IV is not returned.
///
/// # 🚨 Security Considerations 🚨
/// "For the CBC and CFB modes, the IVs must be unpredictable" (SP 800-38A Appendix C): an IV
/// that is unique but can be guessed before the message is chosen, a counter or a timestamp,
/// does not meet it. The drawing forms on [`SymmetricEncryptionKey`] meet it by the appendix's
/// second method, "a random data block using a FIPS-approved random number generator"; a caller
/// here may meet it by the first, the forward cipher function under the same key applied to a
/// nonce unique to the message.
pub trait SymmetricIVEncryptionKey<
    const KEY_LEN: usize,
    const IV_LEN: usize,
    const FINAL_LEN: usize,
>: SymmetricEncryptionKey<KEY_LEN, IV_LEN, FINAL_LEN>
{
    /// Begins an encryption under an IV the caller supplies. Infallible, as
    /// [`SymmetricDecryptionKey::create_decryptor`](crate::symmetric_key::SymmetricDecryptionKey::create_decryptor)
    /// is.
    fn create_encryptor_iv<'k>(&'k self, iv: &[u8; IV_LEN]) -> Self::Encryptor<'k>;

    /// As [`SymmetricEncryptionKey::encrypt_out`] under an IV the caller supplies. The entire
    /// output buffer is zeroized before the ciphertext is written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::OutputBufferTooSmall`] if `ciphertext` is too short, or any error
    /// of the encryptor's streaming methods.
    fn encrypt_iv_out(
        &self,
        iv: &[u8; IV_LEN],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        let enc = self.create_encryptor_iv(iv);
        crate::provided::symmetric_encrypt_out(enc, plaintext, ciphertext)
    }

    /// As [`encrypt_iv_out`](Self::encrypt_iv_out), allocating the ciphertext.
    ///
    /// # Errors
    /// As [`encrypt_iv_out`](Self::encrypt_iv_out).
    #[cfg(feature = "alloc")]
    fn encrypt_iv(
        &self,
        iv: &[u8; IV_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SymmetricCipherError> {
        let mut ciphertext = vec![
            0u8;
            <Self::Encryptor<'_> as SymmetricCipherEncryptor<
                IV_LEN,
                FINAL_LEN,
            >>::encrypt_out_len(plaintext.len())
        ];
        let written = self.encrypt_iv_out(iv, plaintext, &mut ciphertext)?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }

    /// As [`SymmetricEncryptionKey::encrypt_inplace`] under an IV the caller supplies.
    ///
    /// # Errors
    /// [`StreamCipherEncryptor::do_encrypt_inplace`]'s.
    fn encrypt_inplace_iv<'k>(
        &'k self,
        iv: &[u8; IV_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError>
    where
        Self::Encryptor<'k>: StreamCipherEncryptor<IV_LEN>,
    {
        let mut enc = self.create_encryptor_iv(iv);
        StreamCipherEncryptor::do_encrypt_inplace(&mut enc, data)
    }
}

/// The forms of [`BlockEncryptionKey`] that take the IV from the caller: CBC over whole blocks.
///
/// # 🚨 Security Considerations 🚨
/// The IV must be unpredictable; see [`SymmetricIVEncryptionKey`].
pub trait BlockIVEncryptionKey<const KEY_LEN: usize, const IV_LEN: usize, const BLOCK_LEN: usize>:
    BlockEncryptionKey<KEY_LEN, IV_LEN, BLOCK_LEN>
{
    /// Begins an encryption under an IV the caller supplies. Infallible, as
    /// [`BlockDecryptionKey::create_decryptor`](crate::symmetric_key::BlockDecryptionKey::create_decryptor)
    /// is.
    fn create_encryptor_iv<'k>(&'k self, iv: &[u8; IV_LEN]) -> Self::Encryptor<'k>;

    /// As [`BlockEncryptionKey::encrypt_inplace`] under an IV the caller supplies; returns the
    /// number of bytes written.
    ///
    /// # Errors
    /// [`SymmetricCipherError::DataNotBlockAligned`] if `data.len()` is not a multiple of
    /// `BLOCK_LEN`; otherwise the encryptor's own refusals.
    fn encrypt_inplace_iv(
        &self,
        iv: &[u8; IV_LEN],
        data: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        let (blocks, []) = data.as_chunks_mut::<BLOCK_LEN>() else {
            return Err(SymmetricCipherError::DataNotBlockAligned);
        };
        self.create_encryptor_iv(iv).do_encrypt_blocks_inplace(blocks)
    }
}
