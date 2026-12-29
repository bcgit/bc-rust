//! RSASSA-PSS (RFC 8017 §8.1); described on [`RSASSA_PSS`].

use crate::rsa::emsa_pss::{emsa_pss_encode_from_hash, emsa_pss_verify_from_hash};
use crate::rsa::mgf1::{MAX_HASH_LEN, mgf1};
use crate::rsa::rsassa::{
    RSADeterministicSignatureAlgorithm, RSARandomizedSignatureAlgorithm, RSASignatureAlgorithm,
};
use crate::rsa::service_gate;
use crate::rsa::size::{RSASize, min_strength};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::SignatureAlgorithm;
use bouncycastle_core::traits::{
    Algorithm, CollisionResistantHash, HashAlgParams, HashOneShot, XOF, XOFOneShot,
};
use bouncycastle_digest::sha2::{SHA256InitValue, SHA256Internal, SHA512InitValue, SHA512Internal};
use bouncycastle_digest::sha3::{SHA3Internal, SHA3Params, SHAKEInternal, SHAKEParams};
use bouncycastle_utils::const_str::ConstStr;
use core::marker::PhantomData;

/// A hash and how RSASSA-PSS conventionally uses it, which [`Conventional`] reads: SHA-2 and
/// SHA-3 through MGF1 over the same hash with a salt one output long (RFC 8017 §8.1, §9.1
/// note 4), SHAKE128 and SHAKE256 natively as the mask with a salt of the output length
/// RFC 8702 §3.2.1 fixes (32 and 64 bytes). Implemented for this workspace's SHA-2, SHA-3 and
/// SHAKE types; another hash takes spelled parameters, [`MGF1`].
pub trait PSSHash: HashOneShot + HashAlgParams {
    /// `sLen` under the conventional parameters.
    const SALT_LEN: usize;
    /// The conventional `MGF(seed, maskLen)`: `mask` filled from `seed`.
    fn mask(seed: &[u8], mask: &mut [u8]);
}

impl<P: SHA256InitValue> PSSHash for SHA256Internal<P>
where
    Self: HashOneShot + HashAlgParams,
{
    const SALT_LEN: usize = Self::OUTPUT_LEN;

    fn mask(seed: &[u8], mask: &mut [u8]) {
        mgf1::<Self>(seed, mask);
    }
}

impl<P: SHA512InitValue> PSSHash for SHA512Internal<P>
where
    Self: HashOneShot + HashAlgParams,
{
    const SALT_LEN: usize = Self::OUTPUT_LEN;

    fn mask(seed: &[u8], mask: &mut [u8]) {
        mgf1::<Self>(seed, mask);
    }
}

impl<P: SHA3Params> PSSHash for SHA3Internal<P>
where
    Self: HashOneShot + HashAlgParams,
{
    const SALT_LEN: usize = Self::OUTPUT_LEN;

    fn mask(seed: &[u8], mask: &mut [u8]) {
        mgf1::<Self>(seed, mask);
    }
}

impl<P: SHAKEParams> PSSHash for SHAKEInternal<P>
where
    Self: XOF + HashOneShot + HashAlgParams,
{
    const SALT_LEN: usize = Self::OUTPUT_LEN;

    fn mask(seed: &[u8], mask: &mut [u8]) {
        <Self as XOFOneShot>::xof_out(seed, mask);
    }
}

/// What EMSA-PSS is parameterized by beyond its hash `H` (RFC 8017 §9.1): the mask generation
/// function and the salt length. Implemented by [`Conventional`], [`MGF1`] and [`NoSalt`]; a
/// caller may implement it for a mask of its own, with [`SaltedPSS`] or [`UnsaltedPSS`] beside
/// it, which is what gives a key over the parameters its signing trait.
pub trait PSSParams<H: HashAlgParams> {
    /// `sLen`, the salt length in bytes; at most 64 (`MAX_HASH_LEN`, the signer's buffer).
    const SALT_LEN: usize;
    /// What the algorithm name says after `RSASSA-PSS-<hash>`: nothing for the conventional
    /// pairing, `-MGF1-<hash>-<sLen>` for a spelled one.
    const NAME_SUFFIX: ConstStr<32>;
    /// `MGF(seed, maskLen)`: `mask` filled from `seed`.
    fn mask(seed: &[u8], mask: &mut [u8]);
}

/// The parameters whose salt is drawn: a key over them signs through `SigningKey`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not `SaltedPSS`, the marker of RSASSA-PSS parameters whose salt is drawn, so a key over it is not a `SigningKey`",
    note = "a key over parameters with no salt (`NoSalt`, which is `UnsaltedPSS`) signs through `DeterministicSigningKey`: `create_signer_deterministic(ctx)`, and in `bouncycastle-pkix` `DeterministicKeySigner::new(&key)`",
    note = "a caller's own parameters implement `SaltedPSS` or `UnsaltedPSS` beside `PSSParams`"
)]
pub trait SaltedPSS {}

/// The parameters with no salt: a key over them signs through `DeterministicSigningKey`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not `UnsaltedPSS`, the marker of RSASSA-PSS parameters with no salt, so a key over it is not a `DeterministicSigningKey`",
    note = "a key over parameters whose salt is drawn (`Conventional` and `MGF1`, which are `SaltedPSS`) signs through `SigningKey`: `create_signer(ctx, rng)`, and in `bouncycastle-pkix` `KeySigner::new(&key, rng)`",
    note = "a caller's own parameters implement `SaltedPSS` or `UnsaltedPSS` beside `PSSParams`"
)]
pub trait UnsaltedPSS {}

/// The hash's conventional parameters ([`PSSHash`]): MGF1 over the message hash and a salt one
/// hash output long for SHA-2 and SHA-3, the XOF as the mask for SHAKE. The default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Conventional;

impl<H: PSSHash> PSSParams<H> for Conventional {
    const SALT_LEN: usize = H::SALT_LEN;
    const NAME_SUFFIX: ConstStr<32> = ConstStr::concat(&[]);

    fn mask(seed: &[u8], mask: &mut [u8]) {
        H::mask(seed, mask);
    }
}

impl SaltedPSS for Conventional {}

/// MGF1 over `M`, which need not be the message hash, and a salt of `SALT_LEN` bytes, at least
/// one: the parameters a key made elsewhere may carry (the ASN.1 parameters of RFC 8017
/// Appendix A.2.3 name the mask's hash and the salt length separately). Named
/// `-MGF1-<M>-<SALT_LEN>`.
pub struct MGF1<M, const SALT_LEN: usize> {
    _hash: PhantomData<M>,
}

impl<H: HashAlgParams, M: HashOneShot + HashAlgParams, const SALT_LEN: usize> PSSParams<H>
    for MGF1<M, SALT_LEN>
{
    const SALT_LEN: usize = {
        assert!(SALT_LEN > 0 && SALT_LEN <= MAX_HASH_LEN, "a drawn salt is 1 to 64 bytes");
        SALT_LEN
    };
    const NAME_SUFFIX: ConstStr<32> =
        ConstStr::concat(&["-MGF1-", M::ALG_NAME, "-", ConstStr::<8>::decimal(SALT_LEN).as_str()]);

    fn mask(seed: &[u8], mask: &mut [u8]) {
        mgf1::<M>(seed, mask);
    }
}

impl<M, const SALT_LEN: usize> SaltedPSS for MGF1<M, SALT_LEN> {}

/// MGF1 over `M` and no salt, RFC 8017 §9.1 note 4's other typical length: the encoding is a
/// function of the key and the message alone, so the keys sign through
/// `DeterministicSigningKey`. Named `-MGF1-<M>-0`.
pub struct NoSalt<M> {
    _hash: PhantomData<M>,
}

impl<H: HashAlgParams, M: HashOneShot + HashAlgParams> PSSParams<H> for NoSalt<M> {
    const SALT_LEN: usize = 0;
    const NAME_SUFFIX: ConstStr<32> = ConstStr::concat(&["-MGF1-", M::ALG_NAME, "-0"]);

    fn mask(seed: &[u8], mask: &mut [u8]) {
        mgf1::<M>(seed, mask);
    }
}

impl<M> UnsaltedPSS for NoSalt<M> {}

/// RSASSA-PSS over the size `K`, the hash `H` and the parameters `P` (below): the
/// algorithm marker a key names, `RSASSA-PSS-<hash>` for the conventional parameters
/// (`RSASSA-PSS-SHA256`, `RSASSA-PSS-SHAKE128`) and `RSASSA-PSS-<hash>-MGF1-<mask hash>-<sLen>`
/// for spelled ones, at the lesser of the size's and the hash's strength (§8.1: the mask's hash
/// does not enter the proof). A key over it signs through `SigningKey`,
/// `sk.sign(msg, (), &mut rng)`, or for [`NoSalt`] through `DeterministicSigningKey`,
/// `sk.sign_deterministic(msg, ())`; RSA has no context, so `ctx` is `()`.
///
/// Signing requires a [`CollisionResistantHash`] as `H` (the mask's hash is not bound by it);
/// verification does not. A key over SHA-1 verifies and does not sign, salted or not:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::OneShotSigningKey;
/// use bouncycastle_rng::DefaultRNG;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::{MGF1, RSASSA_PSS};
/// use bouncycastle_digest::sha1::SHA1;
///
/// type Alg = RSASSA_PSS<RSA2048, SHA1, MGF1<SHA1, 20>>;
/// let z = [0u64; 16];
/// let sk = RSAPrivateComponents::<RSA2048>::from_crt_components(&z, &z, &z, &z, &z, 65537).unwrap();
/// let sk = sk.key::<Alg>();
/// let _ = OneShotSigningKey::<Alg, 256>::sign(&sk, b"message", (), &mut DefaultRNG::default());
/// ```
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSAPrivateComponents;
/// use bouncycastle_modexp::rsa::{NoSalt, RSASSA_PSS};
/// use bouncycastle_digest::sha1::SHA1;
///
/// type Alg = RSASSA_PSS<RSA2048, SHA1, NoSalt<SHA1>>;
/// let z = [0u64; 16];
/// let sk = RSAPrivateComponents::<RSA2048>::from_crt_components(&z, &z, &z, &z, &z, 65537).unwrap();
/// let sk = sk.key::<Alg>();
/// let _ = DeterministicOneShotSigningKey::<Alg, 256>::sign_deterministic(&sk, b"message", ());
/// ```
///
/// # The parameters `P`
///
/// RSASSA-PSS (RFC 8017 §8.1) over the modulus size `K` ([`RSASize`]), the hash `H` and the
/// parameters `P` that EMSA-PSS is parameterized by beyond the hash (§9.1: the mask generation
/// function and the salt length): [`RSASSA_PSS<K, H, P>`] is the algorithm marker a key names.
/// `P` is [`Conventional`] unless spelled, what [`PSSHash`] says the hash is conventionally
/// paired with: MGF1 over `H` and a salt one hash output long for SHA-2 and SHA-3, the §8.1
/// recommendation and §9.1 note 4's "typical" choice, and for SHAKE128/256 the XOF itself as
/// the mask (RFC 8702 §3.2.1), so `RSASSA_PSS<K, SHAKE128>` is RSASSA-PSS-SHAKE128;
/// [`MGF1<M, SALT_LEN>`] spells another MGF1 hash or salt length, which §8.1 allows ("the provable security of
/// RSASSA-PSS does not rely on the hash function in the mask generation function being the same
/// as the hash function applied to the message"; matching them prevents hash substitution, which
/// a key that names its hash prevents anyway); and [`NoSalt<M>`] is the zero salt of §9.1 note 4,
/// which makes the scheme deterministic and its keys sign through `DeterministicSigningKey`. A
/// key is for one `(H, P)`, so a verifier never guesses the mask or the salt length. The keys,
/// the workers and the `*_from_hash` entry points are [`RSASignatureAlgorithm`]'s, once over every
/// algorithm; the encoding is `emsa_pss`'s, once over `H` and `P`.
#[allow(non_camel_case_types)]
pub struct RSASSA_PSS<K: RSASize, H, P = Conventional> {
    _params: PhantomData<(K, H, P)>,
}

impl<K: RSASize, H: HashAlgParams, P: PSSParams<H>> RSASSA_PSS<K, H, P> {
    const NAME: ConstStr<80> =
        ConstStr::concat(&["RSASSA-PSS-", H::ALG_NAME, P::NAME_SUFFIX.as_str()]);
}

impl<K: RSASize, H: HashAlgParams, P: PSSParams<H>> Algorithm for RSASSA_PSS<K, H, P> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        min_strength(K::STRENGTH, H::MAX_SECURITY_STRENGTH);
}

impl<K: RSASize, H: HashAlgParams, P: PSSParams<H>> SignatureAlgorithm for RSASSA_PSS<K, H, P> {
    type Context<'c> = ();
}

impl<K: RSASize, H: HashOneShot + HashAlgParams, P: PSSParams<H>> RSASignatureAlgorithm
    for RSASSA_PSS<K, H, P>
{
    type Size = K;
    type Hash = H;

    fn emsa_verify<const K_LEN: usize>(m_hash: &[u8], em: &[u8; K_LEN]) -> bool {
        const { assert!(K_LEN == K::K_LEN, "K_LEN is the size's modulus length") };
        // Unlike PKCS#1 v1.5's, this encoding computes: a hash and a mask, whose hashes would
        // each refuse in their own name.
        service_gate::require_signing(Self::ALG_NAME);
        emsa_pss_verify_from_hash::<H, P, K_LEN>(m_hash, em)
    }
}

impl<
    K: RSASize,
    H: HashOneShot + HashAlgParams + CollisionResistantHash,
    P: PSSParams<H> + SaltedPSS,
> RSARandomizedSignatureAlgorithm for RSASSA_PSS<K, H, P>
{
    const SALT_LEN: usize = P::SALT_LEN;

    fn emsa_encode<const K_LEN: usize>(
        m_hash: &[u8],
        salt: &[u8],
    ) -> Result<[u8; K_LEN], SignatureError> {
        const { assert!(K_LEN == K::K_LEN, "K_LEN is the size's modulus length") };
        service_gate::admit_signing()?;
        emsa_pss_encode_from_hash::<H, P, K_LEN>(m_hash, salt)
    }
}

impl<
    K: RSASize,
    H: HashOneShot + HashAlgParams + CollisionResistantHash,
    P: PSSParams<H> + UnsaltedPSS,
> RSADeterministicSignatureAlgorithm for RSASSA_PSS<K, H, P>
{
    fn emsa_encode<const K_LEN: usize>(m_hash: &[u8]) -> Result<[u8; K_LEN], SignatureError> {
        const { assert!(K_LEN == K::K_LEN, "K_LEN is the size's modulus length") };
        service_gate::admit_signing()?;
        emsa_pss_encode_from_hash::<H, P, K_LEN>(m_hash, &[])
    }
}
