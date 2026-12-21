//! A helper class used across the bc-rust library to hold bytes-like key material.
//! The main purpose is to hold metadata about the contained key material such as the key type and
//! entropy content to prevent accidental misuse security bugs, such as deriving cryptographic keys
//! from uninitialized data.
//! The core idea of this wrapper is to keep track of the usage of the key material, including
//! the amount of entropy that it is presumed to contain in order to prevent users from accidentally
//! using it inappropriately in a way that could lead to security weaknesses.
//!
//! Various operations within the bc-rs library will consume or produce KeyMaterial objects with
//! specific key types. In normal use of the bc-rs APIs, users should never have to manually convert
//! the type of a KeyMaterial object because the various function calls will set the key type appropriately.
//!
//! Some typical workflows would be:
//!
//! * Hash functions take in \[u8\] byte data and return a KeyMaterial of type RawUnknownEntropy.
//! * Password-based key derivation functions (PBKDF2, scrypt) act on KeyMaterial of any type. The key derived is
//!   typed Unknown, with no strength, whatever went in: the library does not vouch for a password's entropy.
//! * Keyed KDFs that are given a key of RawFullEntropy or KeyedHashKey a KeyMaterial data of type RawLowEntropy or RawUnknownEntropy will promote it into RawFullEntropy.
//! * Symmetric ciphers or asymmetric ciphers such as X25519 or ML-KEM that accept private key seeds will expect KeyMaterial of type AsymmetricPrivateKeySeed.
//! * A key-agreement primitive (ECC CDH) returns its raw shared secret `Z` as a KeyMaterial of type SharedSecret, to be used only as the input of a KDF.
//!
//! However, there is a [`KeyMaterialTrait::set_key_type`] for cases where the user has more context knowledge than the library.
//! Some conversions, such as converting a key of type RawLowEntropy into a SymmetricCipherKey, will fail unless
//! run inside of a [`do_hazardous_operations`] closure, see below.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Additional security features:
//!   * Zeroizes on destruction.
//!   * Implementing Display and Debug to print metadata but not key material to prevent accidental logging.
//!
//! # Hazardous Operations
//!
//! This object allows several types of manual-overrides, many of which are considered
//! "hazardous operations" since by definition they are allowing you to bypass checks meant to detect
//! conditions that could lead to security vulnerabilities.
//! Consider, for example, that you are reading a symmetric key from somewhere outside the library,
//! maybe from disk or from another process, but maybe you handed in the wrong variable and instead
//! handed in an uninitialized (all-zero) buffer.
//! Since this is a common bug that has catestrophic security implications, the library will normally
//! check for all-zero KeyMoterial objects and throw an error.
//! But there will be cases in which you really do need to use an all-zero key, so you can create
//! one if you do it in hazardous operations mode.
//!
//! Examples of hazardous conversions that are required to be run inside of a do_hazardous_operations() closure:
//!
//! * Converting a KeyMaterial of type RawLowEntropy or RawUnknownEntropy into RawFullEntropy or any other full-entropy key type.
//! * Converting any algorithm-specific key type into a different algorithm-specific key type, which is considered hazardous since key reuse between different cryptographic algorithms is generally discouraged and can sometimes lead to key leakage.
//!
//! As with all wrappers of this nature, the intent is to protect the user from making silly mistakes, not to prevent expert users from doing what they need to do.
//! It as always possible, for example, to extract the bytes from a KeyMaterial object, manipulate them, and then re-wrap them in a new KeyMaterial object.
//!
//! See [`do_hazardous_operations`] for documentation and sample code.

/// The wrapper for secret bytes that carry no key type: what key unwrapping and key transport
/// hand back. Re-exported so that a caller can name it without depending on `bouncycastle-utils`.
pub use bouncycastle_utils::secret::Secret;

use crate::errors::{KeyMaterialError, SuspendableError};
use crate::hazmat::do_hazardous_operations;
use crate::security_strength::SecurityStrength;
use crate::traits::{RNG, RNGExt};
use bouncycastle_utils::{ct, min};

use core::cmp::{Ordering, PartialOrd};
use core::fmt;

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
#[cfg(feature = "alloc")]
use bouncycastle_utils::secret::zeroize_in_place;
#[cfg(feature = "alloc")]
use core::ops::{Deref, DerefMut};

/// For when it is necessary to get a zero-length dummy key (an empty HMAC salt, for example).
pub type KeyMaterial0 = KeyMaterial<0>;
/// Named type for a 128-bit (16-byte) key, for convenience.
pub type KeyMaterial128 = KeyMaterial<16>;
/// Named type for a 256-bit (32-byte) key, for convenience.
pub type KeyMaterial256 = KeyMaterial<32>;
/// Named type for a 512-bit (64-byte) key, for convenience.
pub type KeyMaterial512 = KeyMaterial<64>;

/// A helper class used across the bc-rust.test library to hold bytes-like key material.
/// See [`KeyMaterial`] for for details, such as constructors, and `KeyMaterialVec` for the
/// implementor whose buffer is on the heap.
#[allow(private_bounds)]
pub trait KeyMaterialTrait: KeyMaterialInternalTrait {
    /// Loads the provided data into a new KeyMaterial of the specified type.
    /// This is discouraged unless the caller knows the provenance of the data, such as loading it
    /// from a cryptographic private key file.
    ///
    /// This behaves differently on all-zero input key depending on whether it is run within a [`do_hazardous_operations`] closure:
    /// if not set, then it will succeed, setting the key type to [`KeyType::Zeroized`] and also return a [`KeyMaterialError::ActingOnZeroizedKey`]
    /// to indicate that you may want to perform error-handling, which could be manually setting the key type
    /// if you intend to allow zero keys, or do some other error-handling, like figure out why your RNG is broken.
    /// Note that even if a [`KeyMaterialError::ActingOnZeroizedKey`] is returned, the object is still populated and usable.
    /// For example, you could catch it like this:
    /// ```
    /// use bouncycastle_core::hazmat::do_hazardous_operations;
    /// use bouncycastle_core::key_material::{KeyMaterial256, KeyType, KeyMaterialTrait};
    /// use bouncycastle_core::key_material::KeyMaterial;
    /// use bouncycastle_core::errors::KeyMaterialError;
    ///
    /// let key_bytes = [0u8; 16];
    /// let mut key = KeyMaterial256::new();
    /// let res = key.set_bytes_as_type(&key_bytes, KeyType::Unknown);
    /// match res {
    ///   Err(KeyMaterialError::ActingOnZeroizedKey) => {
    ///     // Either figure out why your passed an all-zero key,
    ///     // or set the key type manually, if that's what you intended.
    ///     do_hazardous_operations(&mut key, |key| {
    ///         key.set_key_type(KeyType::Unknown)
    ///     }).unwrap(); // probably you should do something more elegant than .unwrap in your code ;)
    ///   },
    ///   Err(_) => { /* figure out what else went wrong */ },
    ///   Ok(_) => { /* good */ },
    /// }
    /// ```
    /// On the other hand, if run inside a [`do_hazardous_operations`] closure then it will just do what you asked without complaining.
    ///
    /// Since this zeroizes and resets the key material, this is considered a dangerous conversion.
    ///
    /// Will set the [`SecurityStrength`] automatically according to the following rules:
    /// * If [`KeyType`] is [`KeyType::Zeroized`] or [`KeyType::Unknown`] then it will be [`SecurityStrength::None`].
    /// * Otherwise it will set it based on the length of the provided source bytes.
    fn set_bytes_as_type(
        &mut self,
        source: &[u8],
        key_type: KeyType,
    ) -> Result<(), KeyMaterialError>;

    /// Get a reference to the underlying key material bytes.
    ///
    /// By reading the key bytes out of the [`KeyMaterialTrait`] object, you lose the protections that it offers,
    /// however, this does not require [`do_hazardous_operations`] in the name of API ergonomics:
    /// setting [`do_hazardous_operations`] requires a mutable reference and reading the bytes
    /// is not an operation that should require mutability.
    fn ref_to_bytes(&self) -> &[u8];

    /// Get a mutable reference to the underlying key material bytes so that you can read or write
    /// to the underlying bytes without needing to create a temporary buffer, especially useful in
    /// cases where the required size of that buffer may be tricky to figure out at compile-time.
    ///
    /// # 🚨 Hazardous Operation🚨
    /// This function needs to be run within a [`do_hazardous_operations`] closure.
    ///
    /// When writing directly to the buffer, you are responsible for setting the key_len and key_type afterward.
    fn ref_to_bytes_mut(&mut self) -> Result<&mut [u8], KeyMaterialError>;

    /// The size of the internal buffer; ie the largest key that this instance can hold.
    /// For a [`KeyMaterial`], the <KEY_LEN> constant param; for a `KeyMaterialVec`, the capacity
    /// it was made with.
    fn capacity(&self) -> usize;

    /// Length of the key material in bytes.
    fn key_len(&self) -> usize;

    /// Sets the internal key length without changing the capacity of the KeyMaterial.
    /// Primarily intended for truncation if you are provided with a key that is larger than you need,
    /// or to extend the length of an undersized KeyMaterial.
    ///
    /// If truncating, it will automatically downgrade the SecurityStrength accordingly.
    ///
    /// # 🚨 Hazardous Operation 🚨
    /// Using this function to extend the length of a key is always hazardous and needs to be run
    /// within a [`do_hazardous_operations`] closure since this can result
    /// in a key containing a large number of zeroes, or containing key material from a previous key
    /// held in the same buffer. When extending the length, you take responsibility for the security
    /// implications.
    ///
    /// Truncation (that is, reducing the length) is always safe and does not require a
    /// [`do_hazardous_operations`] closure.
    fn set_key_len(&mut self, key_len: usize) -> Result<(), KeyMaterialError>;

    /// Returns the [`KeyType`] of this KeyMaterial object.
    fn key_type(&self) -> KeyType;

    /// Sets (or safely converts) the [`KeyType`] of this KeyMaterial object.
    /// Does not perform any operations on the actual key material, other than changing the key_type field.
    ///
    /// # 🚨 Hazardous Operation 🚨
    /// Inside a [`do_hazardous_operations`] closure this will set the key to any [`KeyType`].
    /// Outside such a closure, only "safe" conversions are permitted: a [`KeyType::CryptographicRandom`]
    /// key may be converted to any type, and any type may be converted to itself (a no-op).
    /// A hazardous conversion attempted outside a [`do_hazardous_operations`] closure returns
    /// [`KeyMaterialError::HazardousOperationNotPermitted`], and converting a [`KeyType::Zeroized`] key
    /// returns [`KeyMaterialError::ActingOnZeroizedKey`]. A key converted to [`KeyType::Zeroized`],
    /// [`KeyType::Unknown`] or [`KeyType::SharedSecret`] carries no security strength afterwards: the
    /// first two cannot, and a shared secret's producer states it inside the closure.
    fn set_key_type(&mut self, key_type: KeyType) -> Result<(), KeyMaterialError>;

    /// Security Strength, as used here, aligns with NIST SP 800-90A guidance for random number generation,
    /// specifically section 8.4.
    ///
    /// The idea is to be able to track for cryptographic seeds and bytes-like key objects across the entire library,
    /// the instatiated security level of the RNG that generated it, and whether it was handled by any intermediate
    /// objects, such as Key Derivation Functions, that have a smaller internal security level and therefore result in
    /// downgrading the security level of the key material.
    ///
    /// Note that while security strength is closely related to entropy, it is a property of the algorithms
    /// that touched the key material and not of the key material data itself, and therefore it is
    /// tracked independantly from key length and entropy level / key type.
    fn security_strength(&self) -> SecurityStrength;

    /// Set the [`SecurityStrength`] of the KeyMaterial.
    ///
    /// # 🚨 Hazardous Operation🚨
    /// This function needs to be run within a [`do_hazardous_operations`] closure to raise the security
    /// strength, but not to lower it.
    ///
    /// Outside of a [`do_hazardous_operations`] closure it will throw a
    /// [`KeyMaterialError::HazardousOperationNotPermitted`] on a request to raise the security level, and
    /// throw a [`KeyMaterialError::InvalidLength`] on a request to set the security level higher than the current key length. Inside a [`do_hazardous_operations`] it will do what you asked without complaining.
    fn set_security_strength(&mut self, strength: SecurityStrength)
    -> Result<(), KeyMaterialError>;

    /// Whether the KeyMaterial is of a type a KDF credits as keying material: every type but
    /// [`KeyType::Zeroized`] and [`KeyType::Unknown`]. The security strength, not this, says how
    /// much entropy it carries; for a [`KeyType::SharedSecret`] that is less than its length.
    fn is_full_entropy(&self) -> bool;

    /// Securely resets the contents to all zeroes.
    /// Note that KeyMaterial will automatically zeroize itself when dropped, so it is not necessary
    /// to call this method simply because the object is going out of scope, but it provided
    /// in case you want to zeroize it early, or before re-using the same instance of KeyMaterial to
    /// hold a different key, potentially of a different length.
    fn zeroize(&mut self);

    /// Perform a constant-time comparison between the two key material buffers,
    /// ignoring differences in capacity, [`KeyType`], [`SecurityStrength`], etc.
    fn equals(&self, other: &dyn KeyMaterialTrait) -> bool;

    /// Truncate this key material into the provided destination.
    /// Not an error to provide a destination which is larger than the source.
    /// Consumes self, use `clone()` if you intend to make a copy.
    fn truncate(self, into: &mut dyn KeyMaterialTrait);
}

/// A wrapper for holding bytes-like key material (symmetric keys or seeds) which aims to apply a
/// strict typing system to prevent many kinds of mis-use mistakes.
/// The capacity of the internal buffer can be set at compile-time via the <KEY_LEN> param.
pub struct KeyMaterial<const KEY_LEN: usize> {
    buf: Secret<[u8; KEY_LEN]>,
    /// The length, as the bytes of a `usize`: every field then has the alignment of a byte,
    /// and the struct no padding for any `KEY_LEN`. Padding is not written when a value is
    /// made, and carries what its memory held before into every copy.
    key_len: Secret<[u8; size_of::<usize>()]>,
    key_type: KeyType,
    security_strength: SecurityStrength,
    allow_hazardous_operations: bool,
}

/// A clone never carries an open hazardous-operations window: the window belongs to the
/// `do_hazardous_operations` call that opened it, which closes only the original.
impl<const KEY_LEN: usize> Clone for KeyMaterial<KEY_LEN> {
    fn clone(&self) -> Self {
        Self {
            buf: self.buf.clone(),
            key_len: self.key_len.clone(),
            key_type: self.key_type,
            security_strength: self.security_strength,
            allow_hazardous_operations: false,
        }
    }
}

// The explicit `#[repr(u8)]` discriminants are the stable on-the-wire encoding used by
// `SerializableState` implementations (see the `TryFrom<u8>` impl below). Pin each value to its
// variant name: reordering variants is fine, but never reuse or renumber an existing discriminant,
// or previously-serialized states will be misread.
/// The set of possible types of a KeyMaterial object.
/// How different tagging affects the behaviour of the KeyMaterial object will vary by the cryptographic algorithm that is consuming it.
/// Additional key types may be added in the future to accommodate new types of algorithms or use cases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum KeyType {
    /// The KeyMaterial is zeroized and MUST NOT be used for any cryptographic operation in this state.
    Zeroized = 0,

    /// The KeyMaterial contains non-zero data of unknown key type.
    /// A KeyMaterial of key type Unknown will always have a [`SecurityStrength`] of [`SecurityStrength::None`].
    ///
    /// This is the default KeyType for data loaded via [`KeyMaterial::from_bytes`].
    /// Promotion from Unknown to any other key type is considered to be a hazardous operation
    /// and must be done within a [`do_hazardous_operations`] closure.
    /// If you want to import key material directly into a known key type, use [`KeyMaterial::from_bytes_as_type`],
    /// which does not require a hazardous operations closure.
    Unknown = 1,

    /// The KeyMaterial contains data of full entropy and can be safely converted to any other key type.
    CryptographicRandom = 2,

    /// A seed for asymmetric private keys, RNGs, and other seed-based cryptographic objects.
    Seed = 3,

    /// A MAC key.
    MACKey = 4,

    /// A key for a symmetric block or stream cipher.
    SymmetricCipherKey = 5,

    /// The raw shared secret `Z` of a key-agreement primitive: secret keying material that is not
    /// uniformly distributed, to be used only as the input of a KDF (SP 800-56Ar3, Section 5.8).
    /// Its length overstates its entropy, so [`KeyMaterialTrait::set_bytes_as_type`] gives it
    /// [`SecurityStrength::None`] rather than the length's, and the producer, which knows the
    /// scheme's strength, raises it under [`do_hazardous_operations`]. A KDF credits a `Z` with a
    /// strength as keying material, as it does the other key types, and one with none credits
    /// nothing, so a `Z` whose producer did not say what it is worth derives `Unknown` output. A KEM's shared secret is not this: it is
    /// [`KeyType::CryptographicRandom`] when the algorithm's output is uniform (ML-KEM), or the
    /// KDF's output type when the KEM derives it.
    SharedSecret = 6,
}

impl TryFrom<u8> for KeyType {
    type Error = SuspendableError;

    /// Inverse of `self as u8`; rejects unrecognized discriminants with [`SuspendableError::InvalidData`].
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::Zeroized,
            1 => Self::Unknown,
            2 => Self::CryptographicRandom,
            3 => Self::Seed,
            4 => Self::MACKey,
            5 => Self::SymmetricCipherKey,
            6 => Self::SharedSecret,
            _ => return Err(SuspendableError::InvalidData),
        })
    }
}

impl<const KEY_LEN: usize> Default for KeyMaterial<KEY_LEN> {
    /// Create a new empty (zeroized) instance.
    fn default() -> Self {
        Self::new()
    }
}

// The constructors that fill a key return a copy of the one they built, which is then dropped
// and so zeroized: a key moved out of the frame it was built in would leave its bytes there.
impl<const KEY_LEN: usize> KeyMaterial<KEY_LEN> {
    /// That the layout has no padding, for this `KEY_LEN`.
    const NO_PADDING: () =
        assert!(size_of::<Self>() == KEY_LEN + size_of::<usize>() + 3, "KeyMaterial has padding");

    fn len(&self) -> usize {
        usize::from_ne_bytes(*self.key_len)
    }

    fn store_len(&mut self, len: usize) {
        *self.key_len = len.to_ne_bytes();
    }

    /// Creates a new empty instance (key_len = 0, key_type = Zeroized).
    /// If you want a properly populated instance, use [`KeyMaterial::from_rng`].
    pub fn new() -> Self {
        let () = Self::NO_PADDING;
        Self {
            buf: Secret::new(),
            key_len: Secret::new(),
            key_type: KeyType::Zeroized,
            security_strength: SecurityStrength::None,
            allow_hazardous_operations: false,
        }
    }

    /// Creates a new instance of KeyMaterial containing random bytes from the provided random number generator.
    ///
    /// The key is tagged [`KeyType::CryptographicRandom`] at the lesser of the RNG's strength and
    /// what `KEY_LEN` bytes can carry; a `KeyMaterial<0>` comes back [`KeyType::Zeroized`]
    /// without consulting the RNG, so an RNG that would refuse (reseed required) is not reported
    /// for it.
    ///
    /// # Errors
    /// As [`KeyMaterial::from_rng_as_type`].
    pub fn from_rng(rng: &mut (impl RNG + ?Sized)) -> Result<Self, KeyMaterialError> {
        Self::from_rng_as_type(rng, KEY_LEN, KeyType::CryptographicRandom)
    }

    /// `len` random bytes from `rng`, tagged `key_type` at the lesser of the RNG's strength and
    /// what `len` bytes can carry (SP 800-90A r1 Section 8.4: "Security_strength_of_output =
    /// min(output_length, DRBG_security_strength)"): the draw behind [`Self::from_rng`] and
    /// behind a MAC key's `generate`, whose key is shorter than its buffer and a
    /// [`KeyType::MACKey`]. A `len` of 0 comes back [`KeyType::Zeroized`] without consulting the
    /// RNG.
    ///
    /// # Errors
    /// [`KeyMaterialError::InputDataLongerThanKeyCapacity`] if `len` exceeds `KEY_LEN`;
    /// [`KeyMaterialError::GenericError`] if the RNG fails or writes fewer than `len` bytes.
    pub fn from_rng_as_type(
        rng: &mut (impl RNG + ?Sized),
        len: usize,
        key_type: KeyType,
    ) -> Result<Self, KeyMaterialError> {
        let mut key = Self::new();
        if len > KEY_LEN {
            return Err(KeyMaterialError::InputDataLongerThanKeyCapacity);
        }
        if len == 0 {
            return Ok(key.clone());
        }

        do_hazardous_operations(&mut key, |key| {
            rng.next_bytes_exact_out(&mut key.ref_to_bytes_mut()?[..len])
                .map_err(|_| KeyMaterialError::GenericError("RNG failed."))?;
            key.set_key_len(len)?;
            key.set_key_type(key_type)?;
            // Mutants note: at equal strengths both arms of the min give the same value, so
            // `<` -> `<=` in `min` is an equivalent mutant.
            key.set_security_strength(*min(
                &rng.security_strength(),
                &SecurityStrength::from_bytes(len),
            ))
        })?;
        Ok(key.clone())
    }

    /// Constructor.
    /// Loads the provided data into a new KeyMaterial of type [`KeyType::Unknown`].
    /// It will detect if you give it all-zero source data and set the key type to [`KeyType::Zeroized`] instead.
    pub fn from_bytes(source: &[u8]) -> Result<Self, KeyMaterialError> {
        Self::from_bytes_as_type(source, KeyType::Unknown)
    }

    /// Constructor.
    /// Loads the provided data into a new KeyMaterial of the specified type.
    /// This is discouraged unless the caller knows the provenance of the data, such as loading it
    /// from a cryptographic private key file.
    /// It will detect if you give it all-zero source data and set the key type to [`KeyType::Zeroized`] instead.
    ///
    /// Will set the [`SecurityStrength`] automatically according to the following rules:
    /// * If [`KeyType`] is [`KeyType::Zeroized`] or [`KeyType::Unknown`] then it will be [`SecurityStrength::None`].
    /// * Otherwise it will set it based on the length of the provided source bytes.
    pub fn from_bytes_as_type(source: &[u8], key_type: KeyType) -> Result<Self, KeyMaterialError> {
        let mut key_material = Self::default();

        // Special case: catch and ignore the courtesy error about zeroized input and simply return a zeroized key.
        match key_material.set_bytes_as_type(source, key_type) {
            Ok(_) => Ok(key_material.clone()),
            Err(KeyMaterialError::ActingOnZeroizedKey) => {
                debug_assert_eq!(key_material.key_type(), KeyType::Zeroized);
                Ok(key_material.clone())
            }
            Err(e) => Err(e),
        }
    }

    /// Copy constructor
    pub fn from_key(other: &impl KeyMaterialTrait) -> Result<Self, KeyMaterialError> {
        if other.key_len() > KEY_LEN {
            return Err(KeyMaterialError::InputDataLongerThanKeyCapacity);
        }

        let mut key = Self::new();
        key.buf[..other.key_len()].copy_from_slice(other.ref_to_bytes());
        key.store_len(other.key_len());
        key.key_type = other.key_type();
        key.security_strength = other.security_strength();
        Ok(key.clone())
    }
}

/// A ciphertext and a copy of the key made beside it, for a by-value form to return in place of
/// the pair it built, whose key is then dropped and so zeroized: a move would leave the key's
/// bytes in that frame. Never inlined, and returning what its caller returns, so that the pair
/// is written where the caller's caller keeps it; and the pair itself is [`pair_of`]'s, since
/// one assembled and wrapped in `Ok` in one function goes through a temporary that keeps the
/// key. The stack checks (`dev_scripts/check_*_stack.sh`) are what says it still does not.
#[inline(never)]
pub(crate) fn copied_pair<const CT_LEN: usize, const KEY_LEN: usize, E>(
    ct: &[u8; CT_LEN],
    key: &KeyMaterial<KEY_LEN>,
) -> Result<([u8; CT_LEN], KeyMaterial<KEY_LEN>), E> {
    Ok(pair_of(ct, key))
}

/// The bare pair of [`copied_pair`], written where it is returned.
#[inline(never)]
fn pair_of<const CT_LEN: usize, const KEY_LEN: usize>(
    ct: &[u8; CT_LEN],
    key: &KeyMaterial<KEY_LEN>,
) -> ([u8; CT_LEN], KeyMaterial<KEY_LEN>) {
    (*ct, key.clone())
}

impl<const KEY_LEN: usize> KeyMaterialTrait for KeyMaterial<KEY_LEN> {
    fn set_bytes_as_type(
        &mut self,
        source: &[u8],
        key_type: KeyType,
    ) -> Result<(), KeyMaterialError> {
        let allowed_hazardous_operations = self.allow_hazardous_operations;

        if source.len() > KEY_LEN {
            return Err(KeyMaterialError::InputDataLongerThanKeyCapacity);
        }

        let new_key_type = if !allowed_hazardous_operations && ct::ct_eq_zero_bytes(source) {
            KeyType::Zeroized
        } else {
            key_type
        };

        self.buf[..source.len()].copy_from_slice(source);
        self.store_len(source.len());
        self.key_type = new_key_type;

        do_hazardous_operations(self, |s| {
            // A SharedSecret's length says nothing about its entropy (see `KeyType::SharedSecret`),
            // so its producer states the strength; every other typed key is worth its length.
            if new_key_type <= KeyType::Unknown || new_key_type == KeyType::SharedSecret {
                s.set_security_strength(SecurityStrength::None)?;
            } else {
                s.set_security_strength(SecurityStrength::from_bits(source.len() * 8))?;
            }
            Ok(())
        })?;

        // return
        if new_key_type == KeyType::Zeroized {
            Err(KeyMaterialError::ActingOnZeroizedKey)
        } else {
            Ok(())
        }
    }

    fn ref_to_bytes(&self) -> &[u8] {
        &self.buf[..self.len()]
    }

    fn ref_to_bytes_mut(&mut self) -> Result<&mut [u8], KeyMaterialError> {
        if !self.allow_hazardous_operations {
            return Err(KeyMaterialError::HazardousOperationNotPermitted);
        }
        Ok(self.buf.as_mut())
    }

    fn capacity(&self) -> usize {
        KEY_LEN
    }

    fn key_len(&self) -> usize {
        self.len()
    }

    fn set_key_len(&mut self, key_len: usize) -> Result<(), KeyMaterialError> {
        if key_len > KEY_LEN {
            return Err(KeyMaterialError::InvalidLength);
        }

        // are we extending the key length, or truncating?
        if key_len <= self.len() {
            // truncation is always allowed (not hazardous)

            self.security_strength =
                *min(&self.security_strength, &SecurityStrength::from_bits(key_len * 8));

            if key_len == 0 {
                self.key_type = KeyType::Zeroized;
            }

            self.store_len(key_len);

            Ok(())
        } else {
            if !self.allow_hazardous_operations {
                return Err(KeyMaterialError::HazardousOperationNotPermitted);
            }
            self.store_len(key_len);
            Ok(())
        }
    }

    fn key_type(&self) -> KeyType {
        self.key_type
    }

    fn set_key_type(&mut self, key_type: KeyType) -> Result<(), KeyMaterialError> {
        if !self.allow_hazardous_operations {
            match self.key_type {
                KeyType::Zeroized => return Err(KeyMaterialError::ActingOnZeroizedKey),
                // raw full entropy can be safely converted to anything.
                KeyType::CryptographicRandom => {}
                // Else: once a KeyMaterial is typed, it should stay that way.
                current if current != key_type => {
                    return Err(KeyMaterialError::HazardousOperationNotPermitted);
                }
                _ => { /* No change */ }
            }
        }

        self.key_type = key_type;
        // A Zeroized or Unknown key has no security strength (see `KeyType::Unknown`), and a
        // SharedSecret's length says nothing about its entropy: its producer states the
        // strength inside the hazardous window, as `set_bytes_as_type` leaves it to do.
        if key_type <= KeyType::Unknown || key_type == KeyType::SharedSecret {
            self.security_strength = SecurityStrength::None;
        }
        Ok(())
    }

    fn security_strength(&self) -> SecurityStrength {
        self.security_strength
    }

    fn set_security_strength(
        &mut self,
        strength: SecurityStrength,
    ) -> Result<(), KeyMaterialError> {
        if strength > self.security_strength && !self.allow_hazardous_operations {
            return Err(KeyMaterialError::HazardousOperationNotPermitted);
        };

        if self.key_type <= KeyType::Unknown && strength > SecurityStrength::None {
            return Err(KeyMaterialError::SecurityStrength(
                "BytesLowEntropy keys cannot have a security strength other than None.",
            ));
        }

        match strength {
            SecurityStrength::None => { /* fine, you can always downgrade */ }
            SecurityStrength::_112bit => {
                if self.key_len() < 14 {
                    return Err(KeyMaterialError::SecurityStrength(
                        "Security strength cannot be higher than key length.",
                    ));
                }
            }
            SecurityStrength::_128bit => {
                if self.key_len() < 16 {
                    return Err(KeyMaterialError::SecurityStrength(
                        "Security strength cannot be larger than key length.",
                    ));
                }
            }
            SecurityStrength::_192bit => {
                if self.key_len() < 24 {
                    return Err(KeyMaterialError::SecurityStrength(
                        "Security strength cannot be larger than key length.",
                    ));
                }
            }
            SecurityStrength::_256bit => {
                if self.key_len() < 32 {
                    return Err(KeyMaterialError::SecurityStrength(
                        "Security strength cannot be larger than key length.",
                    ));
                }
            }
        }

        self.security_strength = strength;

        Ok(())
    }

    fn is_full_entropy(&self) -> bool {
        match self.key_type {
            KeyType::CryptographicRandom
            | KeyType::Seed
            | KeyType::MACKey
            | KeyType::SymmetricCipherKey
            | KeyType::SharedSecret => true,
            KeyType::Zeroized | KeyType::Unknown => false,
        }
    }

    fn zeroize(&mut self) {
        self.buf.zeroize();
        self.key_len.zeroize();
        self.key_type = KeyType::Zeroized;
        self.security_strength = SecurityStrength::None;
    }

    fn equals(&self, other: &dyn KeyMaterialTrait) -> bool {
        if self.key_len() != other.key_len() {
            return false;
        }
        ct::ct_eq_bytes(self.ref_to_bytes(), other.ref_to_bytes())
    }

    fn truncate(self, into: &mut dyn KeyMaterialTrait) {
        into.zeroize();

        let bytes_to_copy = if self.len() > into.capacity() { into.capacity() } else { self.len() };

        do_hazardous_operations(into, |into| {
            // copy the bytes
            into.ref_to_bytes_mut()?[..bytes_to_copy]
                .copy_from_slice(&self.ref_to_bytes()[..bytes_to_copy]);

            // set the metadata
            into.set_key_len(bytes_to_copy)?;
            into.set_key_type(self.key_type)?;
            into.set_security_strength(*min(
                &self.security_strength(),
                &SecurityStrength::from_bytes(bytes_to_copy),
            ))?;

            Ok(())
        })
        // Infallible: inside the window the setters refuse only a strength the key cannot carry.
        // The strength is capped at what `bytes_to_copy` bytes carry, and a Zeroized or Unknown
        // source has strength None, because set_key_type and zeroize keep it so.
        .expect("truncate's metadata is consistent by construction");
    }
}

/// Checks for equality of the key data (using a constant-time comparison), but does not check that
/// the two keys have the same type.
/// Therefore, for example, two keys loaded from the same bytes, one with type [`KeyType::Unknown`] and
/// the other with [`KeyType::MACKey`] will be considered equal.
impl<const KEY_LEN: usize> PartialEq for KeyMaterial<KEY_LEN> {
    fn eq(&self, other: &Self) -> bool {
        if self.key_len != other.key_len {
            return false;
        }
        ct::ct_eq_bytes(&self.buf[..self.len()], &other.buf[..self.len()])
    }
}
impl<const KEY_LEN: usize> Eq for KeyMaterial<KEY_LEN> {}

/// Ordering is as follows:
/// Zeroized < BytesLowEntropy < BytesFullEntropy < {Seed = MACKey = SymmetricCipherKey = SharedSecret}
impl PartialOrd for KeyType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        match self {
            KeyType::Zeroized => match other {
                KeyType::Zeroized => Some(Ordering::Equal),
                _ => Some(Ordering::Less),
            },
            KeyType::Unknown => match other {
                KeyType::Zeroized => Some(Ordering::Greater),
                KeyType::Unknown => Some(Ordering::Equal),
                _ => Some(Ordering::Less),
            },
            KeyType::CryptographicRandom => match other {
                KeyType::Zeroized | KeyType::Unknown => Some(Ordering::Greater),
                KeyType::CryptographicRandom => Some(Ordering::Equal),
                _ => Some(Ordering::Less),
            },
            KeyType::Seed
            | KeyType::MACKey
            | KeyType::SymmetricCipherKey
            | KeyType::SharedSecret => match other {
                KeyType::Zeroized | KeyType::Unknown | KeyType::CryptographicRandom => {
                    Some(Ordering::Greater)
                }
                KeyType::Seed
                | KeyType::MACKey
                | KeyType::SymmetricCipherKey
                | KeyType::SharedSecret => Some(Ordering::Equal),
            },
        }
    }
}

/// Block accidental logging of the internal key material buffer.
impl<const KEY_LEN: usize> fmt::Display for KeyMaterial<KEY_LEN> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // deref the key_len explicitly so that Secret doesn't render it as "<redacted>"
        write!(
            f,
            "KeyMaterial<{}>{{ len: {}, key_type: {:?}, security_strength: {:?} }}",
            KEY_LEN,
            self.len(),
            self.key_type,
            self.security_strength
        )
    }
}

/// Block accidental logging of the internal key material buffer.
impl<const KEY_LEN: usize> fmt::Debug for KeyMaterial<KEY_LEN> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // deref the key_len explicitly so that Secret doesn't render it as "<redacted>"
        write!(
            f,
            "KeyMaterial<{}>{{ len: {}, key_type: {:?}, security_strength: {:?} }}",
            KEY_LEN,
            self.len(),
            self.key_type,
            self.security_strength
        )
    }
}

/// Secret bytes whose length is known only at run time, on the heap: what [`Secret`] is for a
/// value of fixed size. The bytes are zeroized when it is dropped, are redacted from `Debug` and
/// `Display`, and are compared in constant time. Like [`Secret`] it carries no key type and no
/// security strength: it is what a key unwrapped from a ciphertext of run-time length comes back
/// in, where nothing is known of how the bytes were made.
///
/// It dereferences to the bytes. Its length is public, and is what a comparison of two of
/// different lengths reveals.
///
/// Only available with the `alloc` feature.
///
/// # 🚨 Security Considerations 🚨
///
/// As with [`Secret`], only this copy is wiped: bytes copied out of it (`to_vec()`, a `Vec` it is
/// extended into) are the caller's to zeroize.
#[cfg(feature = "alloc")]
pub struct SecretVec {
    /// Never reallocated, and wiped in full on drop, the part past `len` included.
    buf: Vec<u8>,
    len: usize,
}

#[cfg(feature = "alloc")]
impl SecretVec {
    /// `len` zero bytes, to be written in place through `DerefMut`, so that no unprotected copy
    /// of the secret is made on the way in.
    pub fn new(len: usize) -> Self {
        Self { buf: vec![0u8; len], len }
    }

    /// Shortens the secret to its first `len` bytes; a `len` at or above the current length
    /// changes nothing. The bytes cut off stay allocated, out of reach, until the drop wipes
    /// them.
    pub fn truncate(&mut self, len: usize) {
        self.len = *min(&self.len, &len);
    }

    /// Overwrites every byte with zero, those [`truncate`](Self::truncate) cut off included;
    /// the length is unchanged. Done on drop; call it to scrub the value early.
    pub fn zeroize(&mut self) {
        for byte in self.buf.iter_mut() {
            zeroize_in_place(byte);
        }
    }
}

#[cfg(feature = "alloc")]
impl Drop for SecretVec {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "alloc")]
impl Deref for SecretVec {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[cfg(feature = "alloc")]
impl DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }
}

/// Constant-time in the bytes; two secrets of different lengths are unequal.
#[cfg(feature = "alloc")]
impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        ct::ct_eq_bytes(self, other)
    }
}

#[cfg(feature = "alloc")]
impl Eq for SecretVec {}

/// Constant-time in the bytes; a slice of another length is unequal.
#[cfg(feature = "alloc")]
impl PartialEq<[u8]> for SecretVec {
    fn eq(&self, other: &[u8]) -> bool {
        ct::ct_eq_bytes(self, other)
    }
}

/// Redacting: prints the length but never the contents.
#[cfg(feature = "alloc")]
impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec(<{} bytes redacted>)", self.len)
    }
}

/// Redacting: never prints the contents.
#[cfg(feature = "alloc")]
impl fmt::Display for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// [`KeyMaterial`] with its buffer on the heap, for a key whose length is known only at run
/// time: the output of a KDF asked for as many bytes as a message is long, say. It implements
/// [`KeyMaterialTrait`] under the rules [`KeyMaterial`] follows, so it goes wherever a
/// `&dyn KeyMaterialTrait` does.
///
/// The capacity is fixed when it is made and the buffer is never reallocated, so there is one
/// copy of the key, zeroized when it is dropped.
///
/// Only available with the `alloc` feature.
#[cfg(feature = "alloc")]
pub struct KeyMaterialVec {
    /// As long as the capacity; the key is its first `key_len` bytes.
    buf: SecretVec,
    key_len: Secret<usize>,
    key_type: KeyType,
    security_strength: SecurityStrength,
    allow_hazardous_operations: bool,
    /// Zero bytes where the layout would have padding, which is not written when a value is
    /// made and so carries what its memory held before into every copy.
    _pad: [u8; VEC_PAD],
}

/// What fills [`KeyMaterialVec`] out to its alignment after its three one-byte fields.
#[cfg(feature = "alloc")]
const VEC_PAD: usize = (align_of::<usize>() - 3 % align_of::<usize>()) % align_of::<usize>();

/// The size of the field `_` borrows from an `S`. A struct's assertion sums one call for each
/// of its fields, so that a field left out, a pad removed and a pad too short each fail to
/// compile.
// rustc 1.88 does not count a call from a `const _` item as a use.
#[allow(dead_code)]
pub(crate) const fn field<S, T>(_: fn(&S) -> &T) -> usize {
    size_of::<T>()
}

#[cfg(feature = "alloc")]
const _: () = assert!(
    size_of::<KeyMaterialVec>()
        == field(|s: &KeyMaterialVec| &s.buf)
            + field(|s: &KeyMaterialVec| &s.key_len)
            + field(|s: &KeyMaterialVec| &s.key_type)
            + field(|s: &KeyMaterialVec| &s.security_strength)
            + field(|s: &KeyMaterialVec| &s.allow_hazardous_operations)
            + field(|s: &KeyMaterialVec| &s._pad),
    "KeyMaterialVec has padding"
);

const _: () = {
    assert!(align_of::<KeyMaterial<32>>() == 1, "KeyMaterial has padding");
    let () = KeyMaterial::<16>::NO_PADDING;
    let () = KeyMaterial::<32>::NO_PADDING;
    let () = KeyMaterial::<48>::NO_PADDING;
    let () = KeyMaterial::<64>::NO_PADDING;
};

/// A clone never carries an open hazardous-operations window, as for [`KeyMaterial`].
#[cfg(feature = "alloc")]
impl Clone for KeyMaterialVec {
    fn clone(&self) -> Self {
        let mut buf = SecretVec::new(self.buf.len());
        buf.copy_from_slice(&self.buf);
        Self {
            buf,
            key_len: self.key_len.clone(),
            key_type: self.key_type,
            security_strength: self.security_strength,
            allow_hazardous_operations: false,
            _pad: [0; VEC_PAD],
        }
    }
}

#[cfg(feature = "alloc")]
impl KeyMaterialVec {
    /// An empty instance (key_len = 0, key_type = Zeroized) that can hold `capacity` bytes.
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: SecretVec::new(capacity),
            key_len: Secret::new(),
            key_type: KeyType::Zeroized,
            security_strength: SecurityStrength::None,
            allow_hazardous_operations: false,
            _pad: [0; VEC_PAD],
        }
    }

    /// `len` random bytes from `rng`, tagged [`KeyType::CryptographicRandom`]; as
    /// [`Self::from_rng_as_type`].
    pub fn from_rng(rng: &mut (impl RNG + ?Sized), len: usize) -> Result<Self, KeyMaterialError> {
        Self::from_rng_as_type(rng, len, KeyType::CryptographicRandom)
    }

    /// `len` random bytes from `rng`, tagged `key_type` at the lesser of the RNG's strength and
    /// what `len` bytes can carry, as [`KeyMaterial::from_rng_as_type`]; a `len` of 0 comes back
    /// [`KeyType::Zeroized`] without consulting the RNG.
    ///
    /// # Errors
    /// [`KeyMaterialError::GenericError`] if the RNG fails or writes fewer than `len` bytes. The
    /// bytes are one request, so a `len` above what the RNG gives in one (2^16 bytes for an
    /// SP 800-90A DRBG) is such a failure.
    pub fn from_rng_as_type(
        rng: &mut (impl RNG + ?Sized),
        len: usize,
        key_type: KeyType,
    ) -> Result<Self, KeyMaterialError> {
        let mut key = Self::new(len);
        if len == 0 {
            return Ok(key);
        }

        do_hazardous_operations(&mut key, |key| {
            rng.next_bytes_exact_out(key.ref_to_bytes_mut()?)
                .map_err(|_| KeyMaterialError::GenericError("RNG failed."))?;
            key.set_key_len(len)?;
            key.set_key_type(key_type)?;
            // Mutants note: at equal strengths both arms of the min give the same value, so
            // `<` -> `<=` in `min` is an equivalent mutant.
            key.set_security_strength(*min(
                &rng.security_strength(),
                &SecurityStrength::from_bytes(len),
            ))
        })?;
        Ok(key)
    }

    /// `source` as a key of type [`KeyType::Unknown`], or [`KeyType::Zeroized`] if it is all
    /// zero, with a capacity of its length.
    pub fn from_bytes(source: &[u8]) -> Self {
        Self::from_bytes_as_type(source, KeyType::Unknown)
    }

    /// `source` as a key of `key_type`, with a capacity of its length, typed and given its
    /// strength as [`KeyMaterial::from_bytes_as_type`] does: an all-zero `source` is
    /// [`KeyType::Zeroized`].
    pub fn from_bytes_as_type(source: &[u8], key_type: KeyType) -> Self {
        let mut key = Self::new(source.len());
        key.buf.copy_from_slice(source);
        *key.key_len = source.len();
        key.key_type = if ct::ct_eq_zero_bytes(source) { KeyType::Zeroized } else { key_type };
        // As `set_bytes_as_type`: a SharedSecret's producer states its strength, and every
        // other typed key is worth its length.
        if key.key_type > KeyType::Unknown && key.key_type != KeyType::SharedSecret {
            key.security_strength = SecurityStrength::from_bits(source.len() * 8);
        }
        key
    }

    /// A copy of `other`, with its type and strength and a capacity of its length.
    pub fn from_key(other: &(impl KeyMaterialTrait + ?Sized)) -> Self {
        let mut key = Self::new(other.key_len());
        key.buf.copy_from_slice(other.ref_to_bytes());
        *key.key_len = other.key_len();
        key.key_type = other.key_type();
        key.security_strength = other.security_strength();
        key
    }
}

#[cfg(feature = "alloc")]
impl KeyMaterialTrait for KeyMaterialVec {
    fn set_bytes_as_type(
        &mut self,
        source: &[u8],
        key_type: KeyType,
    ) -> Result<(), KeyMaterialError> {
        let allowed_hazardous_operations = self.allow_hazardous_operations;

        if source.len() > self.capacity() {
            return Err(KeyMaterialError::InputDataLongerThanKeyCapacity);
        }

        let new_key_type = if !allowed_hazardous_operations && ct::ct_eq_zero_bytes(source) {
            KeyType::Zeroized
        } else {
            key_type
        };

        self.buf[..source.len()].copy_from_slice(source);
        *self.key_len = source.len();
        self.key_type = new_key_type;

        do_hazardous_operations(self, |s| {
            // As for `KeyMaterial`: a SharedSecret's producer states its strength, and every
            // other typed key is worth its length.
            if new_key_type <= KeyType::Unknown || new_key_type == KeyType::SharedSecret {
                s.set_security_strength(SecurityStrength::None)?;
            } else {
                s.set_security_strength(SecurityStrength::from_bits(source.len() * 8))?;
            }
            Ok(())
        })?;

        if new_key_type == KeyType::Zeroized {
            Err(KeyMaterialError::ActingOnZeroizedKey)
        } else {
            Ok(())
        }
    }

    fn ref_to_bytes(&self) -> &[u8] {
        &self.buf[..*self.key_len]
    }

    fn ref_to_bytes_mut(&mut self) -> Result<&mut [u8], KeyMaterialError> {
        if !self.allow_hazardous_operations {
            return Err(KeyMaterialError::HazardousOperationNotPermitted);
        }
        Ok(&mut self.buf)
    }

    fn capacity(&self) -> usize {
        self.buf.len()
    }

    fn key_len(&self) -> usize {
        *self.key_len
    }

    fn set_key_len(&mut self, key_len: usize) -> Result<(), KeyMaterialError> {
        if key_len > self.capacity() {
            return Err(KeyMaterialError::InvalidLength);
        }

        if key_len <= *self.key_len {
            // Truncation is always allowed.
            self.security_strength =
                *min(&self.security_strength, &SecurityStrength::from_bits(key_len * 8));

            if key_len == 0 {
                self.key_type = KeyType::Zeroized;
            }

            *self.key_len = key_len;

            Ok(())
        } else {
            if !self.allow_hazardous_operations {
                return Err(KeyMaterialError::HazardousOperationNotPermitted);
            }
            *self.key_len = key_len;
            Ok(())
        }
    }

    fn key_type(&self) -> KeyType {
        self.key_type
    }

    fn set_key_type(&mut self, key_type: KeyType) -> Result<(), KeyMaterialError> {
        if !self.allow_hazardous_operations {
            match self.key_type {
                KeyType::Zeroized => return Err(KeyMaterialError::ActingOnZeroizedKey),
                // CryptographicRandom can be safely converted to anything.
                KeyType::CryptographicRandom => {}
                current if current != key_type => {
                    return Err(KeyMaterialError::HazardousOperationNotPermitted);
                }
                _ => { /* No change */ }
            }
        }

        self.key_type = key_type;
        if key_type <= KeyType::Unknown || key_type == KeyType::SharedSecret {
            self.security_strength = SecurityStrength::None;
        }
        Ok(())
    }

    fn security_strength(&self) -> SecurityStrength {
        self.security_strength
    }

    fn set_security_strength(
        &mut self,
        strength: SecurityStrength,
    ) -> Result<(), KeyMaterialError> {
        if strength > self.security_strength && !self.allow_hazardous_operations {
            return Err(KeyMaterialError::HazardousOperationNotPermitted);
        };

        if self.key_type <= KeyType::Unknown && strength > SecurityStrength::None {
            return Err(KeyMaterialError::SecurityStrength(
                "BytesLowEntropy keys cannot have a security strength other than None.",
            ));
        }

        // The same refusals, with the same messages, as `KeyMaterial`'s.
        let (least_len, refusal) = match strength {
            SecurityStrength::None => (0, ""),
            SecurityStrength::_112bit => {
                (14, "Security strength cannot be higher than key length.")
            }
            SecurityStrength::_128bit => {
                (16, "Security strength cannot be larger than key length.")
            }
            SecurityStrength::_192bit => {
                (24, "Security strength cannot be larger than key length.")
            }
            SecurityStrength::_256bit => {
                (32, "Security strength cannot be larger than key length.")
            }
        };
        if self.key_len() < least_len {
            return Err(KeyMaterialError::SecurityStrength(refusal));
        }

        self.security_strength = strength;

        Ok(())
    }

    fn is_full_entropy(&self) -> bool {
        match self.key_type {
            KeyType::CryptographicRandom
            | KeyType::Seed
            | KeyType::MACKey
            | KeyType::SymmetricCipherKey
            | KeyType::SharedSecret => true,
            KeyType::Zeroized | KeyType::Unknown => false,
        }
    }

    fn zeroize(&mut self) {
        self.buf.zeroize();
        self.key_len.zeroize();
        self.key_type = KeyType::Zeroized;
        self.security_strength = SecurityStrength::None;
    }

    fn equals(&self, other: &dyn KeyMaterialTrait) -> bool {
        if self.key_len() != other.key_len() {
            return false;
        }
        ct::ct_eq_bytes(self.ref_to_bytes(), other.ref_to_bytes())
    }

    fn truncate(self, into: &mut dyn KeyMaterialTrait) {
        into.zeroize();

        let bytes_to_copy = *min(&*self.key_len, &into.capacity());

        do_hazardous_operations(into, |into| {
            into.ref_to_bytes_mut()?[..bytes_to_copy]
                .copy_from_slice(&self.ref_to_bytes()[..bytes_to_copy]);

            into.set_key_len(bytes_to_copy)?;
            into.set_key_type(self.key_type)?;
            into.set_security_strength(*min(
                &self.security_strength(),
                &SecurityStrength::from_bytes(bytes_to_copy),
            ))?;

            Ok(())
        })
        // Infallible, as `KeyMaterial::truncate` is: the strength is capped at what
        // `bytes_to_copy` bytes carry, and a Zeroized or Unknown source has strength None.
        .expect("truncate's metadata is consistent by construction");
    }
}

/// Constant-time in the key bytes, and blind to type and strength, as for [`KeyMaterial`].
#[cfg(feature = "alloc")]
impl PartialEq for KeyMaterialVec {
    fn eq(&self, other: &Self) -> bool {
        self.equals(other)
    }
}

#[cfg(feature = "alloc")]
impl Eq for KeyMaterialVec {}

/// Prints the metadata and never the key.
#[cfg(feature = "alloc")]
impl fmt::Display for KeyMaterialVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Prints the metadata and never the key.
#[cfg(feature = "alloc")]
impl fmt::Debug for KeyMaterialVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KeyMaterialVec<{}>{{ len: {}, key_type: {:?}, security_strength: {:?} }}",
            self.capacity(),
            *self.key_len,
            self.key_type,
            self.security_strength
        )
    }
}

#[cfg(feature = "alloc")]
impl KeyMaterialInternalTrait for KeyMaterialVec {
    fn allows_hazardous_operations(&self) -> bool {
        self.allow_hazardous_operations
    }
    fn allow_hazardous_operations(&mut self) {
        self.allow_hazardous_operations = true;
    }
    fn drop_hazardous_operations(&mut self) {
        self.allow_hazardous_operations = false;
    }
}

/* Hazardous Operations Runner */

/// Internal-use trait holding the low-level hazardous-operations guard toggle.
///
/// These methods are deliberately split out of [`KeyMaterialTrait`] into a crate-private trait so
/// that they are not accessible from outside this crate; [`do_hazardous_operations`] is the only
/// way to flip the guard.
///
/// This is a supertrait of [`KeyMaterialTrait`], so anything that implements [`KeyMaterialTrait`]
/// also implements this. [`KeyMaterialTrait`] therefore stays dyn-compatible (both methods here are
/// object-safe), which matters because `&dyn KeyMaterialTrait` is what the KDF and key traits take.
pub(crate) trait KeyMaterialInternalTrait {
    /// Whether this instance is currently allowed to perform potentially hazardous operations.
    fn allows_hazardous_operations(&self) -> bool;
    /// Sets this instance to be able to perform potentially hazardous operations such as
    /// casting a KeyMaterial of type RawUnknownEntropy or RawLowEntropy into RawFullEntropy or SymmetricCipherKey,
    /// or manually setting the key bytes via [`KeyMaterialTrait::mut_ref_to_bytes`], which then requires you to be responsible
    /// for setting the key_len and key_type afterwards.
    ///
    /// The purpose of the hazardous operations guard is not to prevent the user from accessing their data,
    /// but rather to make the developer think carefully about the operation they are about to perform,
    /// and to give static analysis tools an obvious marker that a given KeyMaterial variable warrants
    /// further inspection.
    ///
    /// Prefer the scoped [`do_hazardous_operations`] wrapper, which calls this and
    /// [`KeyMaterialInternalTrait::drop_hazardous_operations`] for you so the guard can't be left set.
    fn allow_hazardous_operations(&mut self);

    /// Resets this instance to not be able to perform potentially hazardous operations.
    fn drop_hazardous_operations(&mut self);
}

impl<const KEY_LEN: usize> KeyMaterialInternalTrait for KeyMaterial<KEY_LEN> {
    fn allows_hazardous_operations(&self) -> bool {
        self.allow_hazardous_operations
    }
    fn allow_hazardous_operations(&mut self) {
        self.allow_hazardous_operations = true;
    }
    fn drop_hazardous_operations(&mut self) {
        self.allow_hazardous_operations = false;
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::SecretVec;

    /// The bytes `truncate` cuts off are out of reach through the public API, so that
    /// `zeroize`, which the drop runs, wipes them too is checked on the private buffer.
    #[test]
    fn zeroize_wipes_the_bytes_truncate_cut_off() {
        let mut secret = SecretVec::new(4);
        secret.copy_from_slice(&[1, 2, 3, 4]);
        secret.truncate(2);
        assert_eq!(secret.buf, [1, 2, 3, 4], "truncate keeps the allocation as it was");
        secret.zeroize();
        assert_eq!(secret.buf, [0, 0, 0, 0]);
        assert_eq!(secret.len, 2);
    }
}
