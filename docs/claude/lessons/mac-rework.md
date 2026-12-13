# Lessons from the MAC rework (November 2026)

`MAC` became `MACGenerator<MAC_LEN>` / `MACVerifier<MAC_LEN>` on feature/mac-rework, with the
direction in the worker types. Mechanics to reuse:

- **Two traits with a `do_update` each need two types.** A type implementing both makes
  `w.do_update(..)` ambiguous wherever both traits are in scope, so every MAC worker carries
  `Dir` (`HMAC<'k, H, Dir>`, `Poly1305<Dir>`) and implements one trait per marker. The
  markers live in `core::direction` so that crates `bouncycastle-symmetric` does not reach can name them.
- **A const the parameters already spell as a type reaches a const parameter through an
  associated-type equality bound.** `HMACKey<H>: MACGenerationKey<N> where
  H: HMACParams<MACKey = KeyMaterial<N>>`: the solver normalizes `MACKey` and unifies `N`, so
  `key.mac(msg)` needs no annotation, and `const { assert!(N == H::OUTPUT_LEN) }` in the worker
  makes a foreign `HMACParams` with the wrong `MACKey` a compile error.
- **A type alias's default const is not applied in a path expression.** `KMAC128Key::<32>` is
  needed at `KMAC128Key::from_key_material_with_customization(..)` in expression position;
  `let key: KMAC128Key = ..`
  takes the default. Code generic over the hash (HKDF, its tests) uses the hazmat halves
  `inner_state` / `finish_out` rather than the role, which wants the length as a const.
- **A run-time-length tag has one home, the CLI.** The `kmac*` CLI commands (which bind
  their length through KMACXOF's final read, SP 800-185 Sec 4.3.1) are where a length chosen
  at run time lives; everywhere else it is the key type's. (`MACFactory` was the library's
  home for one until the factory crate was removed.)
