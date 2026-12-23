//! KMAC, the Keccak Message Authentication Code of NIST SP 800-185 Sec 4.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::padding::{Padded, WORD_ALIGN, field, fill};
use crate::sha3::cshake::{
    CSHAKE_COMPONENT_LEN, CSHAKEBorrowedSqueezer, CSHAKEInternal, CSHAKESqueezer,
};
use crate::sha3::{SHAKE128Params, SHAKE256Params, SHAKEParams};
use bouncycastle_core::direction::{Decrypting, Encrypting};
use bouncycastle_core::errors::{HashError, KeyMaterialError, MACError, SuspendableError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    FromAnyKeyMaterial, KeyStrength, MACGenerationKey, MACVerificationKey,
};
use bouncycastle_core::traits::XOFSqueezer;
use bouncycastle_core::traits::{
    Algorithm, FinishToken, Hash, MACGenerator, MACVerifier, RNG, Suspendable, XOF,
};
use bouncycastle_utils::ct;
use bouncycastle_utils::secret::Secret;
use bouncycastle_utils::stack_wipe::in_wiped_frame;
use bouncycastle_utils::suspendable_state::{
    Cursor, CursorMut, LIB_VERSION_LEN, SuspendableComponent, bounded_usize, resume_component,
    suspend_component,
};
use core::marker::PhantomData;

/// The name of the KMAC128 algorithm (NIST SP 800-185 Sec 4).
pub const KMAC128_NAME: &str = "KMAC128";
/// The name of the KMAC256 algorithm (NIST SP 800-185 Sec 4).
pub const KMAC256_NAME: &str = "KMAC256";
/// The name of the KMACXOF128 algorithm (NIST SP 800-185 Sec 4.3.1).
pub const KMACXOF128_NAME: &str = "KMACXOF128";
/// The name of the KMACXOF256 algorithm (NIST SP 800-185 Sec 4.3.1).
pub const KMACXOF256_NAME: &str = "KMACXOF256";

/// The shortest KMAC output, in bytes. SP 800-185 Sec 8.4.2: applications "shall not select an
/// output length L that is less than 32 bits". A key type with a shorter `MAC_LEN` fails to
/// compile, and so does any worker that would produce or verify a tag at one.
pub const KMAC_MIN_OUTPUT_LEN: usize = 4;
/// The longest KMAC output, in bytes: `8 * n` is what `right_encode` absorbs (Sec 4.3 step 1),
/// and it is a `u64` here.
pub const KMAC_MAX_OUTPUT_LEN: usize = (u64::MAX / 8) as usize;

/// KMAC128: the Keccak MAC of NIST SP 800-185 Sec 4, at a 128-bit security strength.
///
/// The worker a [`KMAC128Key`] hands out: `Dir` is [`Encrypting`] for the generator and
/// [`Decrypting`] for the verifier, and `MAC_LEN` the key's output length, 32 bytes by default.
/// [`KMACXOF128`] is the separate arbitrary-length function of Sec 4.3.1.
///
/// No tag is produced or verified below the Sec 8.4.2 floor, not even by a worker resumed from a
/// suspended state whose stored length says otherwise (such a worker can be resumed and fed, and
/// that is all):
///
/// ```compile_fail,E0080
/// use bouncycastle_core::direction::Decrypting;
/// use bouncycastle_core::traits::{MACVerifier, Suspendable};
/// use bouncycastle_digest::sha3::{KMAC128, SUSPENDED_KMAC_STATE_LEN};
///
/// let forged = [0u8; SUSPENDED_KMAC_STATE_LEN];
/// if let Ok(verifier) = KMAC128::<Decrypting, 0>::from_suspended(forged) {
///     let _ = verifier.do_verify_final(&[]);
/// }
/// ```
///
/// and one byte under the floor, in the other direction:
///
/// ```compile_fail,E0080
/// use bouncycastle_core::direction::Encrypting;
/// use bouncycastle_core::traits::{MACGenerator, Suspendable};
/// use bouncycastle_digest::sha3::{KMAC128, SUSPENDED_KMAC_STATE_LEN};
///
/// let forged = [0u8; SUSPENDED_KMAC_STATE_LEN];
/// if let Ok(generator) = KMAC128::<Encrypting, 3>::from_suspended(forged) {
///     let _: [u8; 3] = generator.do_final();
/// }
/// ```
pub type KMAC128<Dir, const MAC_LEN: usize = 32> = KMACInternal<SHAKE128Params, Dir, MAC_LEN>;
/// KMAC256: the Keccak MAC of NIST SP 800-185 Sec 4, at a 256-bit security strength.
///
/// See [`KMAC128`]. The nominal output length is 64 bytes.
pub type KMAC256<Dir, const MAC_LEN: usize = 64> = KMACInternal<SHAKE256Params, Dir, MAC_LEN>;

/// KMACXOF128: the arbitrary-output-length KMAC of NIST SP 800-185 Sec 4.3.1.
///
/// A keyed [`XOF`]. Distinct from [`KMAC128`], and not a longer
/// view of it: over the same inputs the two produce unrelated output.
pub type KMACXOF128 = KMACXOFInternal<SHAKE128Params>;
/// KMACXOF256: the arbitrary-output-length KMAC of NIST SP 800-185 Sec 4.3.1.
///
/// See [`KMACXOF128`].
pub type KMACXOF256 = KMACXOFInternal<SHAKE256Params>;

/// Length in bytes of the suspended state of KMAC.
pub const SUSPENDED_KMAC_STATE_LEN: usize = LIB_VERSION_LEN + CSHAKE_COMPONENT_LEN + 8;
/// Length in bytes of the suspended state of KMACXOF.
pub const SUSPENDED_KMACXOF_STATE_LEN: usize = LIB_VERSION_LEN + CSHAKE_COMPONENT_LEN;

/// The function-name string every KMAC binds, per SP 800-185 Sec 4.3. Fixed by the specification:
/// it is what separates KMAC from any other cSHAKE-derived function.
const KMAC_FUNCTION_NAME: &[u8] = b"KMAC";

/// Internal struct for the KMAC key. Use [`KMAC128Key`] or [`KMAC256Key`].
///
/// The key is the cSHAKE state after the key binding of Sec 4.3 step 1, `bytepad(encode_string(K),
/// rate)`, under the customization chosen for it, so every worker starts from that state and
/// absorbs only its message. The output length `L` is `MAC_LEN`, in bytes: a different `S` or `L`
/// is a different KMAC function (Sec 1), and so a different key type or object over the same
/// material.
#[derive(Clone)]
pub struct KMACKeyInternal<PARAMS: SHAKEParams, const MAC_LEN: usize> {
    cshake: CSHAKEInternal<PARAMS>,
    /// The strength of the material the key was made from, capped at the KMAC's.
    strength: Padded<SecurityStrength, STRENGTH_PAD>,
}

/// What fills `strength` out to the alignment of the sponge.
const STRENGTH_PAD: usize = fill(size_of::<SecurityStrength>(), WORD_ALIGN);
const _: () = Padded::<SecurityStrength, STRENGTH_PAD>::NO_PADDING;

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> KeyStrength for KMACKeyInternal<PARAMS, MAC_LEN> {
    fn security_strength(&self) -> SecurityStrength {
        self.strength.value
    }
}

/// The strength a KMAC key made from `key` operates at: the material's, capped at the KMAC's.
fn key_strength<PARAMS: SHAKEParams>(key: &dyn KeyMaterialTrait) -> SecurityStrength {
    SecurityStrength::weaker_of(
        key.security_strength(),
        SecurityStrength::from_bits(PARAMS::SIZE as usize),
    )
}

/// A KMAC128 key with `MAC_LEN`-byte tags, 32 unless named: see [`KMACKeyInternal`].
pub type KMAC128Key<const MAC_LEN: usize = 32> = KMACKeyInternal<SHAKE128Params, MAC_LEN>;
/// A KMAC256 key with `MAC_LEN`-byte tags, 64 unless named: see [`KMACKeyInternal`].
pub type KMAC256Key<const MAC_LEN: usize = 64> = KMACKeyInternal<SHAKE256Params, MAC_LEN>;

/// The key binding shared by KMAC and KMACXOF: the key-type check and, unless `allow_weak_key`,
/// the strength check, then Sec 4.3 step 1's `bytepad(encode_string(K), rate)` absorbed into a
/// cSHAKE under `"KMAC"` and `customization`.
///
/// The keyed sponge inverts to the key (the permutation is public), so the constructors build
/// the value that holds it through [`keyed_in_own_frame`].
fn keyed_cshake<PARAMS: SHAKEParams>(
    key: &dyn KeyMaterialTrait,
    customization: &[u8],
    allow_weak_key: bool,
) -> Result<CSHAKEInternal<PARAMS>, MACError> {
    // Same stance as HMAC: an all-zero key is Zeroized rather than MACKey, and is allowed
    // through so callers are not forced to re-tag it.
    if !(key.key_type() == KeyType::Zeroized || key.key_type() == KeyType::MACKey) {
        return Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(
            "Key type must be a MAC key.",
        )));
    }
    let strength = SecurityStrength::from_bits(PARAMS::SIZE as usize);
    if !allow_weak_key && key.security_strength() < strength {
        Err(KeyMaterialError::SecurityStrength(
            "KMAC: provided key has a lower security strength than the instantiated KMAC",
        ))?
    }

    let mut cshake = CSHAKEInternal::<PARAMS>::new(KMAC_FUNCTION_NAME, customization);
    // Sec 4.3 step 1: bytepad(encode_string(K), rate), absorbed rather than materialised.
    crate::sha3::cshake::absorb_bytepad_strings(&mut cshake, &[key.ref_to_bytes()]);
    Ok(cshake)
}

/// Runs `build`, which makes a value holding a keyed sponge, in a frame of its own, and
/// overwrites the stack it used, where moving the sponge into the value leaves copies of it.
/// The value is written where the caller's caller keeps it, so a constructor ends in this call:
/// one held here across the wipe and then moved would leave the sponge above the wiped stack.
#[inline(always)]
fn keyed_in_own_frame<T>(build: impl FnOnce() -> T) -> T {
    in_wiped_frame::<KEYED_WIPED_STACK_WORDS, T>(build)
}

/// How much stack is overwritten after a keyed sponge is built, in 64-bit words, without the
/// margin every wipe adds. Measured with the margin at 0 in x86-64 release builds: a KMAC
/// key's build leaves a copy of the sponge down to 1896 bytes (237 words) below the
/// constructor's caller under rustc 1.88.0 and 1.97 nightly and 1880 under 1.100.0, and
/// KMACXOF's to 1448 under all three; this is the deepest with a quarter over. arm64 is not
/// measured, and an unoptimised build's frames are not covered.
const KEYED_WIPED_STACK_WORDS: usize = 300;

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> KMACKeyInternal<PARAMS, MAC_LEN> {
    /// The struct has no padding, which a copy would carry: see `crate::padding`.
    const NO_PADDING: () =
        assert!(size_of::<Self>() == field(|s: &Self| &s.cshake) + field(|s: &Self| &s.strength));

    /// The MAC's bounds on `L`, a compile-time error where a key type is used: from
    /// [`KMAC_MIN_OUTPUT_LEN`] to [`KMAC_MAX_OUTPUT_LEN`]. It is evaluated when a constructor is
    /// monomorphised, so `cargo build` and `cargo test` report it and `cargo check` does not.
    /// KMACXOF is the `L = 0` form (Sec 4.3.1) and does not pass here.
    const LEN_CHECK: () = assert!(
        MAC_LEN >= KMAC_MIN_OUTPUT_LEN && MAC_LEN <= KMAC_MAX_OUTPUT_LEN,
        "a KMAC output length is from 4 bytes (SP 800-185 Sec 8.4.2) to what right_encode takes"
    );

    /// A key for KMAC under a customization string, which may be empty, with `MAC_LEN`-byte
    /// output. The length is bound into the computation, so the verifier's key must name the
    /// same.
    ///
    /// Sec 8.4.1 requires the key to be at least as long as the security strength for approved
    /// use; that is enforced through the key's [`SecurityStrength`] tag, exactly as HMAC does,
    /// and [`Self::from_key_material_with_customization_allow_weak`] is the escape hatch.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the key is not tagged as a MAC key, or is tagged below
    /// this KMAC's security strength. With the `fips` feature, `MACError::SelfTestNotPassed` if
    /// the SHA-3 self-test (`sha3::self_test`) fails or has failed, or the module is in the FIPS
    /// 140-3 error state; the first key or other SHA-3-family object runs the self-test if it has
    /// not run.
    pub fn from_key_material_with_customization(
        key: &dyn KeyMaterialTrait,
        customization: &[u8],
    ) -> Result<Self, MACError> {
        const { Self::LEN_CHECK };
        const { Self::NO_PADDING };
        // The SHA-3 gate, as an error: the key's sponge is made below, past the point where its
        // own gate could still return one.
        #[cfg(feature = "fips")]
        crate::sha3::self_test::passed().map_err(MACError::SelfTestNotPassed)?;
        keyed_in_own_frame(|| {
            Ok(Self {
                cshake: keyed_cshake(key, customization, false)?,
                strength: Padded::new(key_strength::<PARAMS>(key)),
            })
        })
    }

    /// As [`from_key_material_with_customization`](Self::from_key_material_with_customization)
    /// without the strength check.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the key is not tagged as a MAC key; with the `fips`
    /// feature, `MACError::SelfTestNotPassed` as there.
    pub fn from_key_material_with_customization_allow_weak(
        key: &dyn KeyMaterialTrait,
        customization: &[u8],
    ) -> Result<Self, MACError> {
        const { Self::LEN_CHECK };
        const { Self::NO_PADDING };
        // The SHA-3 gate, as an error: the key's sponge is made below, past the point where its
        // own gate could still return one.
        #[cfg(feature = "fips")]
        crate::sha3::self_test::passed().map_err(MACError::SelfTestNotPassed)?;
        keyed_in_own_frame(|| {
            Ok(Self {
                cshake: keyed_cshake(key, customization, true)?,
                strength: Padded::new(key_strength::<PARAMS>(key)),
            })
        })
    }
}

// The assertion is evaluated here for each instantiation the crate has: where it is only
// referred to from a generic function, `cargo check` does not evaluate it.
// The size does not depend on `MAC_LEN`.
const _: () = KMACKeyInternal::<SHAKE128Params, 32>::NO_PADDING;
const _: () = KMACKeyInternal::<SHAKE256Params, 64>::NO_PADDING;

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> FromAnyKeyMaterial
    for KMACKeyInternal<PARAMS, MAC_LEN>
{
    /// No customization string; the errors are those of
    /// [`from_key_material_with_customization`](Self::from_key_material_with_customization).
    fn from_key_material(key: &dyn KeyMaterialTrait) -> Result<Self, MACError> {
        Self::from_key_material_with_customization(key, &[])
    }

    /// As [`from_key_material`](Self::from_key_material) without the strength check.
    fn from_key_material_allow_weak(key: &dyn KeyMaterialTrait) -> Result<Self, MACError> {
        Self::from_key_material_with_customization_allow_weak(key, &[])
    }

    /// Draws a key of the security strength's length (Sec 8.4.1: 16 bytes for KMAC128, 32 for
    /// KMAC256) from `rng`, tagged [`KeyType::MACKey`] at the RNG's strength capped at what that
    /// length can carry, and builds the key from it with no customization.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the RNG fails, or with
    /// [`KeyMaterialError::SecurityStrength`] if its strength is below the KMAC's.
    fn generate(rng: &mut dyn RNG) -> Result<Self, MACError> {
        // The SHA-3 gate, before anything is drawn.
        #[cfg(feature = "fips")]
        crate::sha3::self_test::passed().map_err(MACError::SelfTestNotPassed)?;
        // A key of the parameter set's strength in bytes, at the RNG's strength capped by the
        // length: a 16-byte KMAC128 key from a 256-bit DRBG is a 128-bit key.
        let key =
            KeyMaterial::<32>::from_rng_as_type(rng, (PARAMS::SIZE as usize) / 8, KeyType::MACKey)?;
        Self::from_key_material(&key)
    }
}

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> MACGenerationKey<MAC_LEN>
    for KMACKeyInternal<PARAMS, MAC_LEN>
{
    type Generator<'k>
        = KMACInternal<PARAMS, Encrypting, MAC_LEN>
    where
        Self: 'k;

    fn create_generator<'k>(&'k self) -> Self::Generator<'k> {
        self.cshake.assert_operational();
        KMACInternal { cshake: self.cshake.clone(), dir: PhantomData }
    }
}

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> MACVerificationKey<MAC_LEN>
    for KMACKeyInternal<PARAMS, MAC_LEN>
{
    type Verifier<'k>
        = KMACInternal<PARAMS, Decrypting, MAC_LEN>
    where
        Self: 'k;

    fn create_verifier<'k>(&'k self) -> Self::Verifier<'k> {
        self.cshake.assert_operational();
        KMACInternal { cshake: self.cshake.clone(), dir: PhantomData }
    }
}

/// Internal struct for KMAC. Use [`KMAC128`] or [`KMAC256`].
///
/// KMAC is cSHAKE with the function name `"KMAC"`, the key bound to the front of the message and
/// the requested output length bound to the end (Sec 4.3):
///
/// ```text
/// KMAC128(K, X, L, S) = cSHAKE128(bytepad(encode_string(K), 168) || X || right_encode(L),
///                                 L, "KMAC", S)
/// ```
///
/// # Two functions, not one function truncated
///
/// The output length is *absorbed*, so KMAC at one length is unrelated to KMAC at another --
/// Sec 1 puts it as "any change in the requested output length completely changes the function".
/// That is why the length is the key type's parameter, `MAC_LEN`, and the generator's final
/// produces exactly that many bytes.
///
/// [`KMACXOFInternal`] is the separate function of Sec 4.3.1, KMACXOF, which binds
/// `right_encode(0)` instead and produces as much output as asked for. Its bytes are *not* a
/// prefix of the fixed-length KMAC over the same inputs, and are not meant to be.
#[derive(Clone)]
pub struct KMACInternal<PARAMS: SHAKEParams, Dir, const MAC_LEN: usize> {
    cshake: CSHAKEInternal<PARAMS>,
    dir: PhantomData<Dir>,
}

impl<PARAMS: SHAKEParams, Dir, const MAC_LEN: usize> Algorithm
    for KMACInternal<PARAMS, Dir, MAC_LEN>
{
    const ALG_NAME: &'static str = PARAMS::KMAC_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams, Dir, const MAC_LEN: usize> KMACInternal<PARAMS, Dir, MAC_LEN> {
    /// Sec 4.3 step 1's tail: `right_encode(L)` absorbed after the message, then `L` bytes
    /// squeezed into `out`.
    fn finish(&mut self, _token: &FinishToken, out: &mut [u8; MAC_LEN]) -> usize {
        // The floor on the worker as well as on the key: every tag in either direction passes
        // here, so none is produced or verified below it, not even by a worker resumed from a
        // state whose stored length says otherwise.
        const {
            assert!(
                MAC_LEN >= KMAC_MIN_OUTPUT_LEN && MAC_LEN <= KMAC_MAX_OUTPUT_LEN,
                "a KMAC output length is from 4 bytes (SP 800-185 Sec 8.4.2) to what right_encode takes"
            )
        };
        self.cshake.finish_out_with_length((MAC_LEN as u64) * 8, out)
    }
}

impl<'k, PARAMS: SHAKEParams, Dir, const MAC_LEN: usize> SuspendableComponent<'k>
    for KMACInternal<PARAMS, Dir, MAC_LEN>
{
    const STATE_LEN: usize = CSHAKE_COMPONENT_LEN + 8;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        let (cshake, rest) = out.split_at_mut(CSHAKE_COMPONENT_LEN);
        self.cshake.write_tagged(PARAMS::KMAC_STATE_TAG, cshake);
        let mut w = CursorMut::new(rest);
        w.u64(MAC_LEN as u64);
        debug_assert!(w.is_done());
    }

    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        let (cshake, rest) = state.split_at(CSHAKE_COMPONENT_LEN);
        let cshake = CSHAKEInternal::read_tagged_customized(cshake, PARAMS::KMAC_STATE_TAG)?;
        let mut r = Cursor::new(rest);
        // The output length is the type's: a state written at another length is another KMAC
        // function's, and was never written by this type.
        if bounded_usize(r.u64(), KMAC_MAX_OUTPUT_LEN)? != MAC_LEN {
            return Err(SuspendableError::InvalidData);
        }
        debug_assert!(r.is_done());
        Ok(Self { cshake, dir: PhantomData })
    }
}

// `Suspendable`, keyed though KMAC is: the key goes into the sponge when the key object is made
// and is never touched again, so a re-supplied key could neither rebuild anything nor be checked, which is
// why KMAC suspends where HMAC (whose key is wanted again for the outer `K xor opad` step) does
// not.
/// The suspended state is not key-free: Keccak-f is a permutation, so anyone holding the state
/// and the data absorbed so far can invert it back to the key. Store it as securely as the key.
/// It carries the output length and the customization and not the direction, so a generator's
/// state resumes as a verifier and the reverse; nothing is lost while the key type carries both
/// roles.
impl<PARAMS: SHAKEParams, Dir, const MAC_LEN: usize> Suspendable<SUSPENDED_KMAC_STATE_LEN>
    for KMACInternal<PARAMS, Dir, MAC_LEN>
{
    fn suspend(self) -> [u8; SUSPENDED_KMAC_STATE_LEN] {
        suspend_component(&self)
    }

    fn from_suspended(state: [u8; SUSPENDED_KMAC_STATE_LEN]) -> Result<Self, SuspendableError> {
        crate::service_gate::admit_resumed()?;
        resume_component(&state, &())
    }
}

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> MACGenerator<MAC_LEN>
    for KMACInternal<PARAMS, Encrypting, MAC_LEN>
{
    fn do_update(&mut self, data: &[u8]) {
        self.cshake.do_update(data);
    }

    fn finish_mac_into(&mut self, token: &FinishToken, out: &mut [u8; MAC_LEN]) -> usize {
        self.finish(token, out)
    }
}

impl<PARAMS: SHAKEParams, const MAC_LEN: usize> MACVerifier<MAC_LEN>
    for KMACInternal<PARAMS, Decrypting, MAC_LEN>
{
    fn do_update(&mut self, data: &[u8]) {
        self.cshake.do_update(data);
    }

    /// Recomputes the tag and compares it in constant time.
    fn finish_mac_verify(
        &mut self,
        token: &FinishToken,
        mac: &[u8; MAC_LEN],
    ) -> Result<(), MACError> {
        let mut computed: Secret<[u8; MAC_LEN]> = Secret::new();
        self.finish(token, &mut computed);
        if ct::ct_eq_bytes(&*computed, mac) { Ok(()) } else { Err(MACError::VerificationFailed) }
    }
}

/// Internal struct for KMACXOF. Use [`KMACXOF128`] or [`KMACXOF256`].
///
/// KMACXOF is the arbitrary-output-length function of SP 800-185 Sec 4.3.1: KMAC with
/// `right_encode(0)` bound in place of the output length.
///
/// ```text
/// KMACXOF128(K, X, L, S) = cSHAKE128(bytepad(encode_string(K), 168) || X || right_encode(0),
///                                    L, "KMAC", S)
/// ```
///
/// # Why this is a separate type from [`KMACInternal`]
///
/// The Recommendation defines them as two functions, and they are: over identical inputs KMAC and
/// KMACXOF produce unrelated output, which the published sample values demonstrate directly. They
/// also want different traits -- KMAC's length is fixed in its key type and bound into the
/// computation, which is the MAC worker pair; KMACXOF's is not bound at all, which is `XOF`.
///
/// Read as a stream -- [`XOFSqueezer::do_output`] -- the length really is not bound, so output at
/// one length is a prefix of output at a longer one, the opposite of fixed-length KMAC.
///
/// Read as a *final* read, it is bound, because a caller that names a length and will not be back
/// has said what `L` is: [`XOFSqueezer::do_output_final`] and the inherent `xof` absorb
/// `right_encode(8n)` and so produce `KMAC(K, X, 8n, S)` exactly (see [`CSHAKESqueezer`]), and
/// the [`Hash`] view -- [`Hash::do_final`] and the inherent [`hash`](Self::hash) and
/// [`hash_out`](Self::hash_out) -- does the same at the nominal [`Hash::output_len`], since a
/// hash's output length is fixed by its type.
#[derive(Clone)]
pub struct KMACXOFInternal<PARAMS: SHAKEParams> {
    cshake: CSHAKEInternal<PARAMS>,
}

impl<PARAMS: SHAKEParams> Algorithm for KMACXOFInternal<PARAMS> {
    const ALG_NAME: &'static str = PARAMS::KMACXOF_ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = PARAMS::MAX_SECURITY_STRENGTH;
}

impl<PARAMS: SHAKEParams> KMACXOFInternal<PARAMS> {
    /// A new KMACXOF under `key`, optionally customized by `customization`.
    ///
    /// The key requirements are
    /// [`KMACKeyInternal::from_key_material_with_customization`]'s: tagged as a MAC key, and at
    /// least the security strength unless `allow_weak_key`.
    ///
    /// # Errors
    /// [`MACError::KeyMaterialError`] if the key is not a MAC key, or is tagged too weak; with
    /// the `fips` feature, `MACError::SelfTestNotPassed` as for a KMAC key.
    pub fn new(
        key: &impl KeyMaterialTrait,
        customization: &[u8],
        allow_weak_key: bool,
    ) -> Result<Self, MACError> {
        // The SHA-3 gate, as an error, as for a KMAC key.
        #[cfg(feature = "fips")]
        crate::sha3::self_test::passed().map_err(MACError::SelfTestNotPassed)?;
        // The key binding is identical to KMAC's; only the length encoding differs, and that is
        // applied when output begins.
        keyed_in_own_frame(|| {
            Ok(Self { cshake: keyed_cshake(key, customization, allow_weak_key)? })
        })
    }
}

impl<'k, PARAMS: SHAKEParams> SuspendableComponent<'k> for KMACXOFInternal<PARAMS> {
    const STATE_LEN: usize = CSHAKE_COMPONENT_LEN;
    type Key = ();

    fn write_state(&self, out: &mut [u8]) {
        // A value that lent out its squeezer is finished: unread, its state would resume as one
        // still taking input, and read, as nothing.
        self.cshake.assert_not_lent();
        self.cshake.write_tagged(PARAMS::KMACXOF_STATE_TAG, out)
    }

    fn read_state(state: &[u8], _key: &'k ()) -> Result<Self, SuspendableError> {
        let cshake = CSHAKEInternal::read_tagged_customized(state, PARAMS::KMACXOF_STATE_TAG)?;
        Ok(Self { cshake })
    }
}

/// The absorbing phase; the squeezing half is a [`CSHAKESqueezer`], which suspends on its
/// own. The state inverts to the key exactly as [`KMACInternal`]'s does: store it as the key.
/// Suspending a value that `finish_squeezer` has finished panics.
impl<PARAMS: SHAKEParams> Suspendable<SUSPENDED_KMACXOF_STATE_LEN> for KMACXOFInternal<PARAMS> {
    fn suspend(self) -> [u8; SUSPENDED_KMACXOF_STATE_LEN] {
        suspend_component(&self)
    }

    fn from_suspended(state: [u8; SUSPENDED_KMACXOF_STATE_LEN]) -> Result<Self, SuspendableError> {
        crate::service_gate::admit_resumed()?;
        resume_component(&state, &())
    }
}

impl<PARAMS: SHAKEParams> Hash for KMACXOFInternal<PARAMS> {
    fn block_bitlen(&self) -> usize {
        self.cshake.block_bitlen()
    }

    /// The nominal length, 32 or 64 bytes: twice the security strength of this KMAC, which is the
    /// length at which the output carries that strength in full. Reading as a XOF does not bind
    /// it; the [`Hash`] view does, because a hash has one output length and it is this one.
    fn output_len(&self) -> usize {
        self.cshake.output_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.cshake.do_update(data);
    }

    /// A final read at the nominal length, so `L` is bound: this is `KMAC(K, X, 8n, S)` for
    /// `n = ` [`Hash::output_len`] -- the fixed-length KMAC of Sec 4.3, not a prefix of the
    /// KMACXOF stream.
    fn finish_into(&mut self, _token: &FinishToken, output: &mut [u8]) -> usize {
        let n = self.output_len();
        // Per Hash::do_final_out: a short buffer is filled and the output truncated, a long one
        // takes it in its first output_len bytes and zeros after. `n` is what reaches
        // right_encode either way, so a truncated read is this KMAC cut short rather than the
        // KMAC of the buffer's length.
        let written = n.min(output.len());
        output[written..].fill(0);
        self.cshake.finish_out_with_length((n as u64) * 8, &mut output[..written])
    }

    /// # Errors
    /// Always [`HashError::InvalidLength`] for a non-zero `num_bits`: `right_encode(0)` has to
    /// follow the message, and a partial final byte would leave the sponge unable to absorb it
    /// byte-aligned. `num_bits` of 0 means the message ended on a byte boundary and is accepted.
    fn finish_partial_bits_into(
        &mut self,
        token: &FinishToken,
        _partial_byte: u8,
        num_bits: usize,
        output: &mut [u8],
    ) -> Result<usize, HashError> {
        self.cshake.check_operational()?;
        if num_bits != 0 {
            return Err(HashError::InvalidLength(
                "KMACXOF cannot take a partial final byte: right_encode(0) must follow the message",
            ));
        }
        Ok(self.finish_into(token, output))
    }
}

impl<PARAMS: SHAKEParams> KMACXOFInternal<PARAMS> {
    /// One-shot: absorbs `data` and produces `result_len` bytes, read as
    /// [`XOFSqueezer::do_output_final`]
    /// reads them. [`XOFOneShot`](bouncycastle_core::traits::XOFOneShot) is for the XOFs that
    /// take no parameters; here they come with the instance, so the one-shot is a method.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn xof(self, data: &[u8], result_len: usize) -> alloc::vec::Vec<u8> {
        let mut output = alloc::vec![0u8; result_len];
        self.xof_out(data, &mut output);
        output
    }

    /// As [`Self::xof`], into `output`, which is zeroized first; returns the bytes written.
    pub fn xof_out(mut self, data: &[u8], output: &mut [u8]) -> usize {
        self.do_update(data);
        self.finish_xof_into(&bouncycastle_core::hazmat::finish_token(), output)
    }
}

impl<PARAMS: SHAKEParams> XOF for KMACXOFInternal<PARAMS> {
    type Squeezer = CSHAKESqueezer<PARAMS>;

    fn finish_xof_into(&mut self, token: &FinishToken, output: &mut [u8]) -> usize {
        self.finish_squeezer(token).do_output_final_out(output)
    }

    /// The `right_encode(L)` of Sec 4.3.1 step 1 is not absorbed here: which `L` it carries depends
    /// on how the first output is read, so [`CSHAKESqueezer`] decides it.
    ///
    /// # Panics
    /// If the value has been finished already, through
    /// [`finish_squeezer`](KMACXOFInternal::finish_squeezer).
    fn into_squeezer(self) -> Self::Squeezer {
        self.cshake.assert_operational();
        self.cshake.assert_not_finished();
        CSHAKESqueezer::new(&self.cshake)
    }

    fn into_squeezer_partial_bits(
        self,
        _partial_byte: u8,
        num_bits: usize,
    ) -> Result<Self::Squeezer, HashError> {
        self.cshake.check_operational()?;
        if num_bits != 0 {
            return Err(HashError::InvalidLength(
                "KMACXOF cannot take a partial final byte: right_encode(0) must follow the message",
            ));
        }
        Ok(self.into_squeezer())
    }
}

impl<PARAMS: SHAKEParams> KMACXOFInternal<PARAMS> {
    /// Ends the input phase where the sponge sits and lends out its squeezing half:
    /// [`XOF::into_squeezer`] without the move, for a sponge that holds a key.
    ///
    /// The squeezer borrows this value and reads as the one [`XOF::into_squeezer`] returns: a
    /// first read through [`XOFSqueezer::do_output_final`] is the fixed-length KMAC of that
    /// length. Afterwards the value has begun producing output: the caller lets it drop, as
    /// after a hash final, which is what the token stands for (see [`FinishToken`]). A second
    /// call continues the stream the first read chose; anything else that would absorb or
    /// finish again ([`Hash::do_update`], the hash finals, [`XOF::into_squeezer`])
    /// panics from this call on, read or not, in every build, and produces nothing.
    ///
    /// [`XOFSqueezer::do_output_final`]: bouncycastle_core::traits::XOFSqueezer::do_output_final
    pub fn finish_squeezer(&mut self, _token: &FinishToken) -> CSHAKEBorrowedSqueezer<'_, PARAMS> {
        self.cshake.finish_squeezer_unbound()
    }

    /// One-shot: hashes `data` with this instance's parameters.
    /// [`HashOneShot`](bouncycastle_core::traits::HashOneShot) is for the hashes
    /// that take none; here the parameters come with the instance, so the one-shot is a method.
    ///
    /// Only available with the `alloc` feature.
    #[cfg(feature = "alloc")]
    pub fn hash(mut self, data: &[u8]) -> Vec<u8> {
        self.do_update(data);
        let mut output = alloc::vec![0u8; self.output_len()];
        self.finish_into(&bouncycastle_core::hazmat::finish_token(), &mut output);
        output
    }

    /// As [`Self::hash`], into `output`, which is zeroized first; returns the bytes written.
    pub fn hash_out(mut self, data: &[u8], output: &mut [u8]) -> usize {
        self.do_update(data);
        self.finish_into(&bouncycastle_core::hazmat::finish_token(), output)
    }
}
