//! The key derivation of RFC 7292 Appendix B.2, and what the module keys with it: the MAC
//! of a file that does not use PBMAC1, and `pbeWithSHAAnd3-KeyTripleDES-CBC`.

use core::num::NonZeroU32;

use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    FromAnyKeyMaterial, FromKeyMaterial, SymmetricDecryptionKey,
};
use bouncycastle_digest::hmac::{HMACKey, HMACParams, hazmat as hmac_hazmat};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_symmetric::modes::CBC;
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::TDES3Key;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::{Asn1, OctetString};
use crate::operator::mac::MAX_MAC_LEN;

/// The longest salt the derivation of RFC 7292 Appendix B takes here; a longer one is
/// refused with [`PKIXError::NotAcceptedByPolicy`].
pub const MAX_SALT_LEN: usize = 256;

/// The longest block of a hash the derivation runs over: `v` of 1024 bits.
const MAX_V: usize = 128;
/// `S || P` at their longest: the salt and a password of
/// [`MAX_PASSWORD_LEN`](crate::pkcs12::MAX_PASSWORD_LEN), each filled out to whole blocks.
const MAX_I: usize = 256 + 384;

/// `ID` for "key material for performing encryption or decryption" (Appendix B.3).
const ID_KEY: u8 = 1;
/// `ID` for "an IV (Initial Value) for encryption or decryption".
const ID_IV: u8 = 2;
/// `ID` for "an integrity key for MACing".
const ID_MAC: u8 = 3;

/// `pkcs-12PbeParams ::= SEQUENCE { salt OCTET STRING, iterations INTEGER }` (RFC 7292
/// Appendix C).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct pkcs_12PbeParams<'a> {
    /// The salt.
    pub salt: OctetString<'a>,
    /// "The number of iterations to carry out".
    pub iterations: u32,
}

/// Appendix B.2 over `H`, whose `u` is its output length and `v` its block length: fills
/// `out` with the pseudorandom bits for the purpose `id`, from `password`, a BMPString with
/// its terminator.
fn derive<H: HMACParams>(
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: NonZeroU32,
    out: &mut [u8],
) -> Result<(), PKIXError> {
    let (u, v) = (H::OUTPUT_LEN, H::BLOCK_LEN);
    const { assert!(H::OUTPUT_LEN <= MAX_MAC_LEN && H::BLOCK_LEN <= MAX_V && H::BLOCK_LEN > 0) };
    if salt.len() > MAX_SALT_LEN {
        return Err(PKIXError::NotAcceptedByPolicy);
    }
    // Step 1: "Construct a string, D (the "diversifier"), by concatenating v/8 copies of
    // ID."
    let d = [id; MAX_V];
    // Steps 2 to 4: S and P are the salt and the password, each repeated to a whole number
    // of blocks, and I is S || P.
    let s_len = salt.len().div_ceil(v) * v;
    let i_len = s_len + password.len().div_ceil(v) * v;
    let mut i = Secret::<[u8; MAX_I]>::new();
    let filled = i.get_mut(..i_len).ok_or(PKIXError::NotAcceptedByPolicy)?;
    let (s, p) = filled.split_at_mut_checked(s_len).ok_or(PKIXError::NotAcceptedByPolicy)?;
    s.iter_mut().zip(salt.iter().cycle()).for_each(|(dst, src)| *dst = *src);
    p.iter_mut().zip(password.iter().cycle()).for_each(|(dst, src)| *dst = *src);

    let mut a = Secret::<[u8; MAX_MAC_LEN]>::new();
    let mut next = Secret::<[u8; MAX_MAC_LEN]>::new();
    let mut b = Secret::<[u8; MAX_V]>::new();
    // Steps 5 to 8: one A_i for each u bits of output.
    for chunk in out.chunks_mut(u) {
        // Step 6A: A_i is "H^r(D||I)", the hash applied r times in all.
        let mut first = H::default();
        first.do_update(d.get(..v).unwrap_or_default());
        first.do_update(i.get(..i_len).unwrap_or_default());
        first.do_final_out(a.get_mut(..u).unwrap_or_default());
        for _ in 1..iterations.get() {
            H::hash_out(a.get(..u).unwrap_or_default(), next.get_mut(..u).unwrap_or_default());
            core::mem::swap(&mut *a, &mut *next);
        }
        chunk.copy_from_slice(a.get(..chunk.len()).unwrap_or_default());
        // Step 6B: "Concatenate copies of Ai to create a string B of length v bits".
        let a_i = a.get(..u).unwrap_or_default();
        b.iter_mut().zip(a_i.iter().cycle()).for_each(|(dst, src)| *dst = *src);
        // Step 6C: "setting I_j=(I_j+B+1) mod 2^v for each j", the blocks as big-endian
        // integers.
        for block in i.get_mut(..i_len).unwrap_or_default().chunks_exact_mut(v) {
            let mut carry = 1u16;
            let addend = b.get(..v).unwrap_or_default();
            for (x, y) in block.iter_mut().rev().zip(addend.iter().rev()) {
                let sum = u16::from(*x) + u16::from(*y) + carry;
                *x = sum.to_be_bytes()[1];
                carry = sum >> 8;
            }
        }
    }
    Ok(())
}

/// The MAC of Appendix B.4 and Section 5.1 step 5B: HMAC over `H` of `data`, under a key of
/// the hash's output length derived with `ID` 3. Written to the front of `out`; returns
/// its length.
pub(in crate::pkcs12) fn mac_out<H: HMACParams>(
    password: &[u8],
    salt: &[u8],
    iterations: NonZeroU32,
    data: &[u8],
    out: &mut [u8; MAX_MAC_LEN],
) -> Result<usize, PKIXError> {
    let len = H::OUTPUT_LEN;
    let key = mac_key::<H>(password, salt, iterations)?;
    let mut inner = hmac_hazmat::inner_state(&key);
    inner.do_update(data);
    Ok(hmac_hazmat::finish_out(&key, &mut inner, out.get_mut(..len).unwrap_or_default()))
}

/// The HMAC key of [`mac_out`].
fn mac_key<H: HMACParams>(
    password: &[u8],
    salt: &[u8],
    iterations: NonZeroU32,
) -> Result<HMACKey<H>, PKIXError> {
    let len = H::OUTPUT_LEN;
    let mut k = Secret::<[u8; MAX_MAC_LEN]>::new();
    derive::<H>(ID_MAC, password, salt, iterations, k.get_mut(..len).unwrap_or_default())?;
    let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
    // The key is no longer than the buffer it is copied into. Its strength is the
    // password's, so it claims none, and is taken at that.
    let _ = dk.set_bytes_as_type(k.get(..len).unwrap_or_default(), KeyType::MACKey);
    do_hazardous_operations(&mut dk, |dk| {
        dk.set_key_type(KeyType::MACKey)?;
        dk.set_security_strength(SecurityStrength::None)
    })
    .map_err(|e| PKIXError::MAC(bouncycastle_core::errors::MACError::KeyMaterialError(e)))?;
    Ok(HMACKey::<H>::from_key_material_allow_weak(&dk)?)
}

/// Decrypts under `pbeWithSHAAnd3-KeyTripleDES-CBC`: a 24-octet key with `ID` 1 and an
/// 8-octet IV with `ID` 2, both over SHA-1, for three-key triple-DES in CBC. The parity
/// bits Appendix B.2 says to set are not looked at by the cipher.
pub(in crate::pkcs12) fn decrypt_3des_out(
    password: &[u8],
    salt: &[u8],
    iterations: NonZeroU32,
    ciphertext: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError> {
    let mut iv = Secret::<[u8; 8]>::new();
    derive::<SHA1>(ID_IV, password, salt, iterations, &mut *iv)?;
    let key = tdes_key(password, salt, iterations)?;
    Ok(key.decrypt_out(&iv, ciphertext, out)?)
}

/// The triple-DES key of [`decrypt_3des_out`].
fn tdes_key(
    password: &[u8],
    salt: &[u8],
    iterations: NonZeroU32,
) -> Result<TDES3Key<CBC<PKCS7>>, PKIXError> {
    let mut k = Secret::<[u8; 24]>::new();
    derive::<SHA1>(ID_KEY, password, salt, iterations, &mut *k)?;
    let not_a_key = |_| {
        PKIXError::Cipher(bouncycastle_core::errors::SymmetricCipherError::GenericError(
            "not a triple-DES key",
        ))
    };
    // The key's strength is the password's, so it claims none, and is taken at that.
    let mut material = KeyMaterial::<24>::from_bytes_as_type(&*k, KeyType::SymmetricCipherKey)
        .map_err(not_a_key)?;
    material.set_security_strength(SecurityStrength::None).map_err(not_a_key)?;
    Ok(TDES3Key::<CBC<PKCS7>>::from_key_material_allow_weak(&material)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bouncycastle_core::symmetric_key::KeyStrength;
    use bouncycastle_digest::sha2::SHA256;

    /// Keys derived from a password claim no strength.
    #[test]
    fn password_derived_keys_claim_no_strength() {
        let iterations = NonZeroU32::new(2).unwrap();
        let key = mac_key::<SHA256>(b"a long enough password", &[7; 8], iterations).unwrap();
        assert_eq!(key.security_strength(), SecurityStrength::None);
        let key = tdes_key(b"a long enough password", &[7; 8], iterations).unwrap();
        assert_eq!(key.security_strength(), SecurityStrength::None);
    }
}
