//! [`Password`], what the password-based operators are keyed from.

use core::fmt;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;

use crate::PKIXError;

/// The longest [`Password`], in octets.
pub const MAX_PASSWORD_LEN: usize = 128;

/// A password for PBES2, PBMAC1, PasswordBasedMac or a CMS password recipient: its octets,
/// zeroized when dropped, claiming no security strength whatever its length.
///
/// RFC 8018 Section 3: "a password is considered to be an octet string of arbitrary length
/// whose interpretation as a text string is unspecified. In the interest of
/// interoperability, however, it is recommended that applications follow some common text
/// encoding rules. ASCII and UTF-8 \[RFC3629\] are two possibilities. (ASCII is a subset of
/// UTF-8.)" [`new`](Self::new) takes the second: the string's UTF-8 octets as they are,
/// with no Unicode normalisation and no trailing NUL. Two parties that normalise
/// differently hold different passwords. The BMPString form is PKCS #12's alone
/// (`pkcs12::PKCS12Password`).
///
/// ```
/// use bouncycastle_pkix::operator::Password;
///
/// let password = Password::new("correct horse battery staple")?;
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
pub struct Password {
    octets: KeyMaterial<MAX_PASSWORD_LEN>,
}

impl Password {
    /// The password `password` as its UTF-8 octets; the empty string is the empty password.
    ///
    /// # Errors
    /// As [`from_bytes`](Self::from_bytes).
    pub fn new(password: &str) -> Result<Self, PKIXError> {
        Self::from_bytes(password.as_bytes())
    }

    /// The password whose octets are `password`, for a caller that has done the conversion
    /// from text itself or shares a secret that is not text.
    ///
    /// # Errors
    /// [`PKIXError::KDF`] with
    /// [`KeyMaterialError::InputDataLongerThanKeyCapacity`](bouncycastle_core::errors::KeyMaterialError::InputDataLongerThanKeyCapacity)
    /// above [`MAX_PASSWORD_LEN`] octets.
    pub fn from_bytes(password: &[u8]) -> Result<Self, PKIXError> {
        match KeyMaterial::from_bytes_as_type(password, KeyType::MACKey) {
            Ok(ref mut octets) => {
                // A password claims no strength, whatever its length.
                let _ = octets.set_security_strength(SecurityStrength::None);
                // A copy, and the key it is of is zeroized where it was returned to: a move
                // would leave the octets in this frame.
                Ok(Password { octets: octets.clone() })
            }
            Err(e) => Err(KDFError::KeyMaterialError(e).into()),
        }
    }

    /// The octets, typed as the key of the PRF they are and at no strength.
    pub(crate) const fn octets(&self) -> &KeyMaterial<MAX_PASSWORD_LEN> {
        &self.octets
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A password is held as the octets given and claims no strength, at a length a key
    /// would be credited for.
    #[test]
    fn a_password_claims_no_strength() {
        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        assert_eq!(password.octets().ref_to_bytes(), [0x70; 32]);
        assert_eq!(password.octets().security_strength(), SecurityStrength::None);
        assert_eq!(password.octets().key_type(), KeyType::MACKey);
        let password = Password::new(&"p".repeat(MAX_PASSWORD_LEN)).unwrap();
        assert_eq!(password.octets().security_strength(), SecurityStrength::None);
        let password = Password::new("").unwrap();
        assert_eq!(password.octets().key_len(), 0);
        assert_eq!(password.octets().security_strength(), SecurityStrength::None);
    }
}
