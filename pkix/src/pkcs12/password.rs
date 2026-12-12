//! A PKCS #12 password, in the two forms the format's algorithms take it.

use core::fmt;

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_utils::secret::Secret;

use crate::pkcs12::Pkcs12Error;

/// The longest password, in octets of UTF-8.
pub const MAX_PASSWORD_LEN: usize = 128;

/// Two octets a character and the terminator.
const BMP_CAPACITY: usize = 2 * MAX_PASSWORD_LEN + 2;

/// A password for a PKCS #12 file, held in both of the forms its algorithms use and
/// zeroized when dropped:
///
/// * the UTF-8 octets, for PBES2 and PBMAC1, which are PKCS #5's and take "an octet string
///   of arbitrary length whose interpretation as a text string is unspecified" (RFC 8018
///   Section 3);
/// * the BMPString with a NULL terminator of RFC 7292 Appendix B.1, for the key derivation
///   of Appendix B: the MAC of a file that does not use PBMAC1, and
///   `pbeWithSHAAnd3-KeyTripleDES-CBC`. A character outside the Basic Multilingual Plane,
///   which a BMPString cannot hold, goes in as its UTF-16 surrogate pair, as OpenSSL and
///   Bouncy Castle Java put it.
///
/// RFC 9579 Section 6 says a PBMAC1 password is the second form; its own test vectors
/// (Appendix A) verify under the first and not the second, and so do the files other
/// implementations write, so the first is what is used here.
pub struct Pkcs12Password {
    utf8: KeyMaterial<MAX_PASSWORD_LEN>,
    bmp: Secret<[u8; BMP_CAPACITY]>,
    /// The length of the second form.
    bmp_len: usize,
}

impl Pkcs12Password {
    /// The password `password`; the empty string is the empty password.
    ///
    /// # Errors
    /// [`Pkcs12Error::PasswordTooLong`] above [`MAX_PASSWORD_LEN`] octets.
    pub fn new(password: &str) -> Result<Self, Pkcs12Error> {
        let mut utf8 = KeyMaterial::from_bytes_as_type(password.as_bytes(), KeyType::MACKey)
            .map_err(|_| Pkcs12Error::PasswordTooLong)?;
        // A password claims no strength, whatever its length.
        let _ = utf8.set_security_strength(SecurityStrength::None);
        let mut bmp = Secret::<[u8; BMP_CAPACITY]>::new();
        let mut bmp_len = 0usize;
        // No more UTF-16 code units than octets of UTF-8, so every unit has a slot.
        for (slot, unit) in bmp.as_chunks_mut::<2>().0.iter_mut().zip(password.encode_utf16()) {
            *slot = unit.to_be_bytes();
            bmp_len += 2;
        }
        // "The 2 bytes produced from the last character in the BMPString are followed by 2
        // additional bytes with the value 0x00", which the buffer already holds.
        bmp_len += 2;
        Ok(Pkcs12Password { utf8, bmp, bmp_len })
    }

    /// The UTF-8 form, as the password of a PBES2 or PBMAC1 operator.
    pub const fn as_utf8(&self) -> &KeyMaterial<MAX_PASSWORD_LEN> {
        &self.utf8
    }

    /// The BMPString form with its terminator.
    pub(in crate::pkcs12) fn bmp(&self) -> &[u8] {
        self.bmp.get(..self.bmp_len).unwrap_or_default()
    }
}

impl fmt::Debug for Pkcs12Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pkcs12Password")
    }
}
