//! `FinalBytes`, what a cipher worker's by-value final returns: only the bytes the worker says
//! are output are reachable, whatever else its buffer holds.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, FinalBytes, FinishToken, SymmetricCipherEncryptor};

const FINAL_LEN: usize = 8;

/// An encryptor whose final hands back a buffer filled with `fill`, of which the leading `len`
/// bytes are output.
struct Toy {
    fill: u8,
    len: usize,
}

impl Algorithm for Toy {
    const ALG_NAME: &'static str = "final-bytes-toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
}

impl SymmetricCipherEncryptor<0, FINAL_LEN> for Toy {
    fn do_encrypt_out_len(&self, input_len: usize) -> usize {
        input_len
    }

    fn do_encrypt_out(
        &mut self,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, SymmetricCipherError> {
        ciphertext[..plaintext.len()].copy_from_slice(plaintext);
        Ok(plaintext.len())
    }

    fn finish_encrypt(
        &mut self,
        _token: &FinishToken,
    ) -> Result<([u8; FINAL_LEN], usize), SymmetricCipherError> {
        let mut buf = [self.fill; FINAL_LEN];
        buf[0] = 0x01;
        Ok((buf, self.len))
    }

    fn encrypt_out_len(plaintext_len: usize) -> usize {
        plaintext_len + FINAL_LEN
    }
}

fn last(fill: u8, len: usize) -> FinalBytes<FINAL_LEN> {
    Toy { fill, len }.do_encrypt_final().unwrap()
}

#[test]
fn only_the_output_bytes_are_reachable() {
    let bytes = last(0xAA, 3);
    assert_eq!(bytes.as_slice(), [0x01, 0xAA, 0xAA]);
    assert_eq!(&*bytes, [0x01, 0xAA, 0xAA]);
    assert_eq!(bytes.as_ref(), [0x01, 0xAA, 0xAA]);
    assert_eq!(bytes.len(), 3);

    let mut message = vec![0xFF];
    message.extend_from_slice(&bytes);
    assert_eq!(message, [0xFF, 0x01, 0xAA, 0xAA]);
}

#[test]
fn an_empty_final_and_a_full_one() {
    assert!(last(0xAA, 0).is_empty());
    assert_eq!(last(0xAA, FINAL_LEN).as_slice(), [0x01, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]);
}

/// A worker that reports more than its buffer holds gives the whole buffer and no more.
#[test]
fn a_count_past_the_buffer_is_the_buffer() {
    let bytes = last(0xAA, FINAL_LEN + 1);
    assert_eq!(bytes.len(), FINAL_LEN);
    assert_eq!(bytes, last(0xAA, FINAL_LEN));
}

/// Equality and `Debug` see the output and nothing past it.
#[test]
fn the_rest_of_the_buffer_is_not_compared_or_printed() {
    assert_eq!(last(0xAA, 1), last(0xBB, 1), "the bytes past the output differ");
    assert_ne!(last(0xAA, 2), last(0xBB, 2));
    assert_ne!(last(0xAA, 1), last(0xAA, 2));
    assert_eq!(format!("{:?}", last(0xAA, 2)), "FinalBytes([1, 170])");
}

#[test]
fn the_boxed_final_returns_the_same() {
    let boxed: Box<dyn SymmetricCipherEncryptor<0, FINAL_LEN>> =
        Box::new(Toy { fill: 0xAA, len: 5 });
    assert_eq!(boxed.do_encrypt_final_boxed().unwrap(), last(0xAA, 5));
}
