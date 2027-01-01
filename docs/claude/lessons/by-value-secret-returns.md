# Lessons from the by-value secret returns (December 2026)

`KeyMaterial`'s constructors and `core`'s provided by-value forms (`agree`, `decaps`, `encaps`,
`KDF::derive_key`) built a key in a local and returned it, and the move left the key's bytes in
the frame. What fixed it, and what did not, as mechanics:

- **Safe Rust cannot build a value in its return slot.** One `Result` made holding an empty
  key, filled through `&mut` and returned, is an `alloca` copied to the return pointer at the
  end (rustc 1.100.0; `cargo rustc --release -- --emit=llvm-ir` in a scratch crate
  shows it). It came out in place once, for one function in one inlining context, and staged
  in every other.
- **Copy out and drop.** `Ok(key.clone())` where there was `Ok(key)`: the clone's fields are
  written straight to the return pointer, and the local is then dropped, which zeroizes it. No
  wipe to size, and fewer instructions than the move (95 against 155 for a 32-byte
  `from_bytes_as_type`, cachegrind, rustc 1.100.0).
- **What has no `Clone` is swapped out.** `core::mem::replace(&mut local, T::empty())` in place
  of the move does the same for a DRBG's state and for a seed handed on by value: the local is
  left empty and is dropped, whatever its size, so a buffer whose length the caller chooses
  needs no wipe sized for it.
- **A pair needs two never-inlined functions.** `Ok((ct, key.clone()))` assembles the tuple in
  a temporary that keeps the key, in the caller's frame or in a helper's red zone, wherever it
  is written. A never-inlined function returning the bare pair writes it in place, and a
  second, returning the caller's own `Result` type as `Ok(pair_of(..))`, is called in tail
  position, so that rustc passes the return pointer through. `Ok(helper(..))` in the caller
  itself went through a temporary once the caller was inlined into a larger function.
- **A call in tail position with the caller's return type is the one thing rustc itself
  forwards.** Everything else here is LLVM's doing, in a context the library does not choose,
  so each form has a row in a stack harness and the rows are what keeps it.
- **A scripted `Ok(key)` to `Ok(key.clone())` also hits `KeyMaterialVec`**, where it is a
  second allocation and nothing gained: the bytes of a `Vec` do not move with it.
- **What a library cannot reach is the caller's own move.** `?` or `unwrap` on the returned
  `Result` copies the key out of it in the caller's frame. The `_out` forms remain the answer
  there, and the harness rows keep the result in the `Result` it came in.
- **A harness row's public bytes excuse copies of them.** The two-run comparison was given the
  key as what the operation "handed out", which would have passed a staged copy; a by-value row
  whose result goes to the heap hands nothing out on the stack.
- **rustc 1.100.0 names the frame-size remark `prolog-epilog`**, 1.88 and nightly
  `prologepilog`; give both to `-C remark=`, with `-C debuginfo=1`, or the frame-chain tables
  read every frame as 0.
- **Functions the linker folds share an address and one frame remark.** Two `wipe_frame`
  instances of the same size (P-256's and P-384's of different wipes) are one function under
  two names, and the remark is under one: a frame-chain script that maps an address to one
  name reads the other's frame as 0 and loses the wipe from the chain (ECC CDH's `agree` read
  4320 B for 7176). Give every name at an address the frame any of them has.
- **A harness row that cannot pass yet waits on the branch of its fix.** A stack check must
  exit 0 on every compiler it is run under at each commit, so a row goes in beside the fix
  that makes it pass, and one that passes under some compilers only counts as failing.
- **A row per changed form, and each shown to fail with its fix taken out.** The first rows
  went through the keys' roles into `core`'s provided forms, so `DHKEM::encap_rng` and `decap`,
  `derive_key_from_multiple` and the RSA KEMs could be reverted with every check passing. A
  wrapper and the function under it are two forms: revert each alone and see its row fail.
- **`?` on a secret the library itself was returned is the same move.** The provided
  `FromKeyMaterial::generate` took the drawn material out of `from_rng`'s `Result` with `?`,
  which left it in `generate`'s frame, above the wipe of the constructor it then called. Matched
  as `Ok(ref mut key)` the material is used where it was returned to and zeroized by its own
  drop: no wipe and no helper, for every implementor.
- **A key state of more than one field is cloned in a never-inlined function.** Inlined into
  the key's `clone`, the fields of a GCM or CMAC key's state went through a temporary that
  kept the whole key; a state that is the permutation alone did not. A third field does it
  too: the pad added to `GCMSIVKeyState` made a clean derived `Clone` stage. A new key state
  owes the harness a `clone` row.
- **A returned key is searched for as well as compared.** The words of the key object's own
  image, taken from the slot it was returned to, name its schedule for the search; the words
  that are its strength, padding or a discriminant are small numbers any stack holds, and
  are left out.
