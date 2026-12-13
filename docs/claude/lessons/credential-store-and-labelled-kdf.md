# Lessons from the credential store and the labelled KDF steps (December 2026)

`pkix` gained `CredentialStore` over `dyn PrivateKeyHandle`, and DHKEM's and HPKE's labelled
KDF steps moved off a composition over HMAC and onto `digest::hkdf`.

- **A service that will be certified is called, not recomposed.** The library is to be FIPS
  validated and ACVP tests HKDF as a whole, so a protocol's KDF steps (RFC 9180's
  `LabeledExtract` / `LabeledExpand`, the TLS 1.3 key schedule) run `HKDF`, and never HMAC's
  hazmat halves with a private copy of the expand loop, even though the bytes are the same.
  When the service lacks the shape a protocol needs, extend the service's module
  (`hkdf::hazmat::expand_bytes_out`: the info in parts, the output as bytes) so that the one
  implementation does the work. The same goes for any other ACVP-tested service.
- **What HKDF accepts, for a protocol built on it.** A salt of any type but `Unknown`; an IKM
  and a PRK of any type; an output typed `Unknown` when no key was credited, which the caller
  types by the protocol's rule. `do_extract_update_key` must come before any
  `do_extract_update_bytes`, so a labelled IKM (label first, then the key) goes in as bytes
  and credits nothing. Expand refuses an `L` of zero and an all-zero PRK.
- **HKDF's own wipes do not cover its caller's frames.** With the wiped frames taken off the
  labelled steps, `check_ecdsa_stack.sh` found the salt's pad states and the IKM: the copy of
  the salt made as a key, and the moves of the `HKDF` instance, are the caller's.
- **A trait to be used as `dyn` has no GAT and no `impl Trait` return.** `PrivateKeyHandle`
  signs a whole message (`sign_out`); the borrowed signer is on a second trait,
  `StreamingPrivateKeyHandle`, and a store lists its aliases to a visitor
  (`for_each_alias(&mut dyn FnMut(&str))`), which also gives a device store an error to return.
  The concrete store keeps the typed forms as inherent methods.
- **Moving an impl loses its `#[cfg]`.** A trait split dropped the feature gates from four
  impls and only the single-feature builds showed it: run the library-only clippy for every
  single feature of `pkix`, not only `--all-features`.
- **An RSA signature's AlgorithmIdentifier does not carry the key size,** so "a key of one size
  does not sign under another size's identifier" is not a test that can be written; the size
  is read from the modulus.
- **A hybrid's claimed strength is what holds whichever half stands:** X25519MLKEM768 is 128
  bits, X25519's, not ML-KEM-768's category.
- **Stacked branches squash in order with `git restore --source=<tip> --staged --worktree -- .`**
  and one commit per branch tip; `git diff --stat HEAD <last tip>` is then empty.
