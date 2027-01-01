# Lessons from the in-place finals (November 2026)

Issue #173's last steps made workers finishable where they sit, so that a `Box<dyn ..>` worker can
end its message, and took `Clone` off the cipher workers. QUALITY_AND_STYLE.md has the rule (the
`finish_ / _into` naming and the "Architecture" paragraph); the mechanics behind it:

- **A by-value final is not in the vtable.** `do_final(self)` cannot be called on `Box<dyn ..>`,
  and a `self: Box<Self>` twin written as a forward moves the worker out of its box, leaving the
  heap block unwiped. Each worker trait therefore has a required `&mut self` finishing method
  (`finish_into`, `finish_encrypt`, `finish_decrypt_into`, `finish_mac_into`,
  `finish_signature_verify`, ...; `Hash` has a second for a partial last byte); the consuming
  finals and their `_boxed` twins are provided over it, and an implementor writes only the
  `finish_` methods.
- **The token guards against accidents, not against intent.** The `finish_` methods take a
  `&FinishToken` whose constructor is private to `core`, so only a provided final calls them.
  Code that owns a worker without being one (a KDF's block loop, `MuBuilder::do_final`,
  CCM's in-place one-shots, HMAC's hazmat `finish_out`) takes a token from
  `core::hazmat::finish_token()` and with it the duty to finish once and not use the worker
  again. Crate-internal keyed helpers take the token as a parameter rather than minting one.
- **A new worker type owes the `finish_` method, not a final.** A worker that implements only
  `do_*_final` no longer compiles, the `finish_` method being the required one; convert a
  branch's workers before it merges a release tip that has the token (`feature/rsa-sig`'s
  signers and verifiers had to be).
- **Not-`Clone` is asserted at compile time, per crate.** `crypto/symmetric/tests/aes/aes_worker_not_clone_tests.rs`
  lists the `bouncycastle_symmetric::modes` workers over the AES permutation and fails to compile if one becomes
  `Clone`; add a new mode's workers to it. A worker in its own crate is asserted there, by the
  same test (Ascon) or a doctest (ChaCha20, Poly1305). A wrapper over another worker must be
  named over a `Clone` inner type, or a derived `Clone`, being conditional, passes unnoticed.
  Check a new assertion by putting `Clone` back on the type. `TKWWorker` is in that test over TDEA;
  `HMAC`, `HKDF`, the BLAKE MACs and `HPKEContext` carry `compile_fail` doctests.
- **`git stash create` fails with an intent-to-add file in the tree;** stage the file before
  pushing a work-in-progress tree to apollo for a mutants run.
