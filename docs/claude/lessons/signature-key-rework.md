# Lessons from the signature key rework (November 2026)

The signature traits moved construction from the algorithm type onto the key objects, as the
cipher and MAC traits had (`local/signer_verifier_init_removal_plan.md`). Mechanics to reuse:

- **Lengths the parameter set fixes do not go on the key type.** `MLDSAPublicKey<P>` stores
  `P::VecK`, not a byte array, so the encoded lengths are needed only where a `core` trait or a
  method names a `[u8; N]`. Stable Rust cannot write `[u8; P::PK_LEN]` there, so each such impl
  or method is generic over `N` and bound through a sealed per-length trait with one impl per
  parameter set (`P: SignatureLen<SIG_LEN>`); the solver then infers `N` from `P`, and
  `sk.sign(..)` needs no annotation. One trait per length, not one trait for all of them: an
  impl's const parameter must appear in the trait reference or the self type, and
  `PublicKey<PK_LEN>` names only one. Where a whole encoding is needed with no const in
  scope (`compute_tr`, `PartialEq`), the parameter set supplies the buffer type
  (`P::PkEncoded`). The alternative, one concrete impl per parameter set, is a macro's worth of
  copies.
- **Algorithm-level operations on a key go on the key trait, not as statics on the marker.**
  `MLDSA65::verify_mu(&pk, Some(&pk.A_hat()), &mu, &sig)` became `pk.verify_mu(&mu, &sig)`: the
  key trait carries the method, each key type supplies its own cached state (the expanded key's
  matrix), and the workers hold only the key they were made from.
- **Two traits with the same method name on one type are ambiguous at every call.** A key that
  signs both randomized and deterministic variants gets `create_signer` and
  `create_signer_deterministic`, not two `create_signer`s; the arity does not help.
- **The algorithm is a trait parameter, the hash a method parameter.** One key encoding serves
  several algorithms (ML-DSA and HashML-DSA, ECDSA and RFC 6979, PKCS#1 and PSS), so the marker
  goes on the role trait, not the key type; a pre-hash's hash goes on the method
  (`create_ph_signer::<SHA512>`), with the strength rule checked at construction.
  *Superseded, November 2026:* every signature key now names one algorithm. Ed25519ph, Ed448ph
  and HashML-DSA are keys of their own, borrowing views reached by `as_prehash()` /
  `as_prehash::<H>()`, so the hash is on the view (`HashMLDSA<P, H>`) and the pre-hash traits
  keep only the digest-supplied methods, over a marker that names its hash
  (`PreHashAlgorithm::Hash`).
- **A test RNG that repeats its seed defeats a "two signatures differ" check.** `FixedSeedRNG`
  emits its seed cyclically; two 32-byte draws from a 64-byte constant seed are identical, and
  so are two 64-byte draws (a PSS/SHA-512 salt) from a 64-byte counting seed. Seed it with a
  counting pattern longer than one draw when the test relies on consecutive draws differing.
- **A signature whose length varies has roles of its own (December 2026).** `SIG_LEN` in the
  fixed roles means every byte of the array is signature, and generic code (pkix's
  `signature_value_out`) relies on it, so a longest-length array with padding is not a way to
  fit one in. `VariableLengthSigningKey`, `VariableLengthOneShotSigningKey` and the worker
  `VariableLengthSignatureSigner` take `MAX_SIG_LEN`, write into an array of it and return the
  count; there is no by-value final, and the provided finals zeroize the array after an error.
  The key traits' method names differ from the fixed roles' so that a key with one length can
  implement both; the two worker traits share theirs, so that key needs a worker type for
  each. In `core` verifying is unchanged, having always taken a slice; `pkix`'s fixed-length
  verifiers hand the worker a whole `[u8; SIG_LEN]`, so its side is a pair of its own,
  `VariableLengthKeySigner` and `VariableLengthKeyVerifierProvider` over
  `PKIXVariableLengthSignatureAlgorithm`. The suite seeds its `FixedSeedRNG` with 251 bytes:
  a 256-byte seed gives a signer that draws 64 bytes four distinct signatures, not 64.
