# Lessons from the key-object rework (October 2026)

The symmetric cipher and MAC traits lost their constructors and key-taking one-shots; keys took them.
What that taught, as mechanics for the next trait that sheds a constructor:

- **The trait describes a worker that exists.** `SymmetricCipherEncryptor`, `AEADCipherEncryptor`,
  `BlockCipherEncryptor`, `StreamCipherEncryptor`, their decrypting halves and `MACGenerator` / `MACVerifier` carry only
  streaming methods and length helpers. Construction is a key object's (`create_encryptor(rng)`,
  `create_decryptor(init)`, `create_generator()`), and the one-shots are provided on the role
  traits in `core::symmetric_key` over those. `KEY_LEN` is on the role and mode traits, never on
  a worker trait.
- **Mode types carry the role.** A key is `BlockCipherKey<P, M>` (aliased `AES128Key<M>` and the like); which role pairs it implements is
  decided by `M`'s mode-trait impls in `core::hazmat::mode` (`SymmetricEncryptMode`,
  `BlockEncryptMode`, `ECBEncryptMode`, `AEADEncryptMode`, `AEADDeclaredEncryptMode`,
  `AEADInPlaceEncryptMode`, `MACMode`), and which supplied-init forms it has by the mode's marker
  there, `NonceInitMode` or `UnpredictableIVMode`.
  Padding and frame parameters live in the mode type (`CBC<PKCS7>`, `CBC<Blocks>`,
  `ECB<Blocks>`, `CTR<12>`, `CCM_Packet<12, 16, 64, 1024>`), not on a worker alias.
- **The key length stops at the key.** `BlockPermutation<BLOCK_LEN>` carries the block methods
  and `ElectronicCodeBook<KEY_LEN, BLOCK_LEN>` adds only `new`, so a worker and a mode's
  `Mode<P>` impl bound on the former and never name a key length; the GCM, GMAC and CMAC impls
  are generic in `bouncycastle_symmetric::modes` for that reason. `KEY_LEN` stays on the mode traits' worker-producing
  halves as the tie between a key's length and its permutation's, through
  `P: ElectronicCodeBook<KEY_LEN, ..>`, which is what keeps a key object's role impls to the one
  length. A mode that must know the block length (`CMAC<BLOCK_LEN>`, `CTR<N, BLOCK_LEN>`) takes
  it as a parameter, since stable Rust cannot read it off the permutation inside the impl.
- **Test the key, not the worker pair.** The framework runners are `test_key` over a role pair
  and the construction suites in `core_test_framework::from_key_material`; a test of "a key of the
  wrong type is rejected" belongs to the construction suite, once, not to each mode's tests.
  Known-answer suites pin a nonce through `create_encryptor_nonce` and a CBC or CFB IV through
  the `hazmat` `create_encryptor_iv`.
- **Workers borrow the key.** The role and mode traits hand out workers through a generic
  associated type with a lifetime, `type Encryptor<'k>`, and the `bouncycastle_symmetric::modes` workers hold
  `&'k` to the mode's key state, so `create_encryptor` copies no schedule and a worker cannot
  outlive its key. Spell the mode traits' GAT bound `where P: 'k`, not `where Self::KeyState: 'k`:
  rustc rejects a generic impl whose key state is a struct over `P` (E0276) under the latter. A
  function handed `key: &'k K` that names the worker is generic over `'k`; one that builds its
  key locally bounds `for<'k> K::Encryptor<'k>: ..` with `K: 'static`. A test binds the key
  before the worker, since `key_fn().create_encryptor(..)` borrows a temporary.
- **A struct cannot hold a worker that borrows a key it also owns:** HKDF runs its extract-phase HMAC as the
  two halves `HMACKey::inner_state` / `finish_out`, and the MAC factory (since removed) was a
  key enum that handed out a worker enum.
- **What has no key-path twin is dropped, and said so.** `new_allow_weak_key` on a cipher-based
  MAC, a wrong-length `KeyMaterial512` into a fixed-length key, GCM's verify-before-decrypt
  one-shot override: each went with a line in the commit message rather than a shim.
  *Superseded for the weak key, December 2026:* every `FromKeyMaterial` key, the cipher-based
  MAC and key-wrap keys included, has `from_key_material_allow_weak`, and reports the strength
  it was made with; see [key-strength](key-strength.md).
