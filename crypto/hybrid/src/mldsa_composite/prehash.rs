//! RFC 10073 Section 6's pre-hash functions PH, and [`CompositeMLDSAPreHasher`], Section
//! 10.5's `Prehash`.

use crate::mldsa_composite::CompositeMLDSA;
use crate::mldsa_composite::engine::{MAX_PH_LEN, PreHashFunction};
use crate::service_gate;
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, FinishToken, Hash, XOF};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHAKE256;

/// SHA-256 as PH.
impl PreHashFunction for SHA256 {
    const PH_LEN: usize = 32;
    const NAME: &'static str = <SHA256 as Algorithm>::ALG_NAME;
    const STRENGTH: SecurityStrength = <SHA256 as Algorithm>::MAX_SECURITY_STRENGTH;

    fn update(&mut self, data: &[u8]) {
        self.do_update(data);
    }

    fn finish(&mut self, token: &FinishToken, out: &mut [u8; MAX_PH_LEN]) {
        out.fill(0);
        self.finish_into(token, &mut out[..Self::PH_LEN]);
    }
}

/// SHA-512 as PH.
impl PreHashFunction for SHA512 {
    const PH_LEN: usize = 64;
    const NAME: &'static str = <SHA512 as Algorithm>::ALG_NAME;
    const STRENGTH: SecurityStrength = <SHA512 as Algorithm>::MAX_SECURITY_STRENGTH;

    fn update(&mut self, data: &[u8]) {
        self.do_update(data);
    }

    fn finish(&mut self, token: &FinishToken, out: &mut [u8; MAX_PH_LEN]) {
        out.fill(0);
        self.finish_into(token, &mut out[..Self::PH_LEN]);
    }
}

/// SHAKE256 read for 64 bytes, RFC 10073 Section 6's "SHAKE256/64": "SHAKE256(x, 64), which is
/// SHAKE256 producing 64 bytes (512 bits) of output", Ed448ph's hash (RFC 8032).
#[derive(Clone, Default)]
#[allow(non_camel_case_types)]
pub struct SHAKE256_64(SHAKE256);

impl PreHashFunction for SHAKE256_64 {
    const PH_LEN: usize = 64;
    const NAME: &'static str = "SHAKE256/64";
    const STRENGTH: SecurityStrength = <SHAKE256 as Algorithm>::MAX_SECURITY_STRENGTH;

    fn update(&mut self, data: &[u8]) {
        self.0.do_update(data);
    }

    fn finish(&mut self, token: &FinishToken, out: &mut [u8; MAX_PH_LEN]) {
        out.fill(0);
        self.0.finish_xof_into(token, &mut out[..Self::PH_LEN]);
    }
}

/// PH of a Composite ML-DSA algorithm `A`, taken as the message arrives: RFC 10073 Section
/// 10.5's `Prehash(M)`, the digest [`sign_ph`](crate::mldsa_composite::CompositeMLDSAPrivateKey::sign_ph_out)
/// and [`verify_ph`](crate::mldsa_composite::CompositeMLDSAPublicKey::verify_ph) take.
///
/// ```
/// use bouncycastle_hybrid::mldsa_composite::{CompositeMLDSA, CompositeMLDSAPreHasher};
/// use bouncycastle_hybrid::mldsa_composite::MLDSA65_ECDSA_P256_SHA512;
///
/// let mut hasher = CompositeMLDSAPreHasher::<MLDSA65_ECDSA_P256_SHA512>::new();
/// hasher.do_update(b"the content, ");
/// hasher.do_update(b"in pieces");
/// let mut ph = [0u8; MLDSA65_ECDSA_P256_SHA512::PH_LEN];
/// hasher.do_final_out(&mut ph)?;
///
/// let mut again = [0u8; 64];
/// CompositeMLDSAPreHasher::<MLDSA65_ECDSA_P256_SHA512>::hash_out(b"the content, in pieces", &mut again)?;
/// assert_eq!(ph, again);
/// # Ok::<(), bouncycastle_core::errors::SignatureError>(())
/// ```
#[derive(Clone)]
pub struct CompositeMLDSAPreHasher<A: CompositeMLDSA> {
    ph: A::PH,
}

impl<A: CompositeMLDSA> Default for CompositeMLDSAPreHasher<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: CompositeMLDSA> CompositeMLDSAPreHasher<A> {
    /// A pre-hash of nothing yet.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module refuses.
    pub fn new() -> Self {
        service_gate::require(A::ALG_NAME);
        Self { ph: A::PH::default() }
    }

    /// Absorbs the next chunk of the message. A sequence of calls is equivalent to one call over
    /// the concatenation.
    ///
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module has entered the error state since the
    /// hasher was made.
    pub fn do_update(&mut self, data: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.ph.update(data);
    }

    /// PH of the message absorbed, into the first `A::PH_LEN` bytes of `out`, which is zeroized
    /// first; returns `A::PH_LEN`.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `out` is shorter than `A::PH_LEN`. With the `fips`
    /// feature, ahead of it, `SignatureError::SelfTestNotPassed` if the FIPS 140-3 module has
    /// entered the error state since the hasher was made.
    pub fn do_final_out(self, out: &mut [u8]) -> Result<usize, SignatureError> {
        out.fill(0);
        service_gate::check_signature()?;
        let len = A::PH_LEN;
        if out.len() < len {
            return Err(SignatureError::LengthError("output buffer is shorter than PH's output"));
        }
        let mut ph = [0u8; MAX_PH_LEN];
        // The hasher owns its function and is consumed here, so the function is finished once.
        let mut function = self.ph;
        function.finish(&finish_token(), &mut ph);
        out[..len].copy_from_slice(&ph[..len]);
        Ok(len)
    }

    /// PH of `data`, into `out`: [`new`](Self::new), [`do_update`](Self::do_update) and
    /// [`do_final_out`](Self::do_final_out).
    ///
    /// # Errors
    /// As [`do_final_out`](Self::do_final_out); with the `fips` feature, a refusal of the FIPS
    /// 140-3 module is always this error and not [`new`](Self::new)'s panic.
    pub fn hash_out(data: &[u8], out: &mut [u8]) -> Result<usize, SignatureError> {
        out.fill(0);
        service_gate::admit_signature()?;
        let mut hasher = Self::new();
        hasher.do_update(data);
        hasher.do_final_out(out)
    }
}
