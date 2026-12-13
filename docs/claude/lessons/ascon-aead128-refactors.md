# Lessons from the Ascon-AEAD128 refactors (October 2026)

A series of PRs took `AsconAead128` from one struct serving both directions through a runtime
flag, with a parallel inherent API and two newtype wrappers, to `Ascon_AEAD128<Dir>`. What that
taught, as mechanics to apply next time a cipher type is shaped or reshaped:

- **The direction goes in the type.** `Cipher<Dir>` with `Encrypting` / `Decrypting` and one
  `impl` block per direction turns wrong-direction calls into compile errors and shrinks the
  call-order state machine to the phases alone. Reach for `Direction::Select` only when the two
  directions really are different types (padded CBC); when they share their state, one generic
  struct under the spec-spelled name (`Ascon_AEAD128<Dir>`, `#[allow(non_camel_case_types)]`)
  is the whole public type, with no CamelCase twin and no alias to it.
- **The trait pair is the API.** Do not keep an inherent streaming or one-shot API beside the
  `AEADCipher*` / `SymmetricCipher*` impls; everything a caller needs is on the traits, and
  everything that takes a key or draws a nonce, including a supplied nonce
  (`create_encryptor_nonce`, `encrypt_nonce_out`), is on the key object. The only
  inherent methods a cipher adds are for what the traits lack, in-place streaming
  (`do_*_inplace`), and their decrypt form keeps the same tag hold-back as `do_decrypt_out` so
  the two interleave.
- **Private helpers must not share a trait method's name.** An inherent `do_encrypt_final` with a
  different signature from the trait's is what forced the wrapper newtypes; name the core
  helpers for what they do (`absorb_aad`, `encrypt_bytes`, `finish_tag`, `verify_tag`).
- **Fold wrapper state into the struct.** A decrypt-only buffer (the held-back tag) is carried on
  both directions, unused when encrypting, as `GCMWorker` already does; that is cheaper than a second
  type.
- **Keyed workers do not suspend, and cipher workers do not clone.** As of #173 no cipher
  worker is `Clone`, and of the MAC workers only KMAC's are (a copied MAC computation repeats
  no nonce or keystream). No cipher or MAC worker implements `SuspendableComponent`, and
  `hazmat::ModeKey` is gone with them; `SuspendableKeyed` itself went with HMAC's and HKDF's
  impls (a worker cannot be rebuilt without its key, and its state is key-derived material
  anyway), and the hashes, XOFs and KMAC keep `Suspendable`. A message in progress is paused by
  holding its worker. A test that needs a worker at a limit the public API cannot reach (GCM at
  `MAX_DATA_LEN`, the last counter block) is a unit test in the mode's file that sets the
  private field, not a resume from a patched state.
- **When public items go, the tests follow the API, and the benches get built.** Integration
  tests move onto the trait methods rather than the inherent ones surviving for their sake.
  `cargo test --workspace` does not compile `benches/` or `mem_usage_benches`, so finish with
  `cargo test --workspace --all-targets --no-run`, and put `compile_fail` doctests on public items
  only: on a private item they pass vacuously once the import they name is gone. After rewriting
  a CLI path, run it against a known-answer vector (`--nonce` on `ascon-aead128` reproduces the
  LWC KAT tag).
- **A rename stays in the crate it was asked for.** `do_*_update` to `do_*_inplace` was done for
  Ascon; the CCM type still has its namesake. Note the follow-up rather than widening the
  change.
