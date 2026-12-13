# A weaker key is allowed, an overclaim is not (December 2026)

QUALITY_AND_STYLE.md has the rule ("A key is as strong as the material it was made from"). It came
from a protocol that derives a 256-bit cipher key from a 128-bit key exchange, which a cipher key's
constructor refused. The first fix copied the material, relabelled the copy at full strength and
called the ordinary constructor: the label never left the function, and it was still the overclaim
the rule forbids. What replaced it, as mechanics:

- **The strength comparison is in each cipher's own validation** (`validate`, `validate_wrapper`,
  `checked_key`), so the weak path is plumbed per cipher: `KeyExpansion::new_allow_weak` on a
  permutation and `FromKeyMaterial::from_key_material_allow_weak` on the key. A new cipher owes
  both, and a line in the construction suite.
- **A key struct carries a `SecurityStrength` field**, set once at construction, and implements
  `KeyStrength`. A new key type owes the field and the impl;
  `core_test_framework::from_key_material` checks the reported strength at every label a key of the
  length can carry. Strength takes no part in key equality. The field costs a key struct 4 to 16
  bytes with its padding, so the `size_of` tests and the key-size figures in the modules' docs move
  with it.
- **`do_hazardous_operations` is not a way past a strength check.** It exists to type material a
  protocol has just derived (a KDF's output, by the KDF's own crediting rule); raising a label so
  that a constructor accepts the key is the thing not to do. In review, a `set_security_strength`
  that raises is read against where the strength came from.
- **The same relabelling was already in the tree,** often with a comment saying so: KBKDF's `K_IN`,
  GCM-SIV's per-nonce key, HPKE's AEAD key, the derived key-encryption keys of `pkix`'s KEM and key
  agreement recipients, and the CLI's all-zero keys. A comment of the form "the constructor wants X,
  so the key is given X" is the thing to search for.
- **Bytes typed as a key are credited their whole length.** `from_bytes_as_type` and
  `set_bytes_as_type` give a full-entropy type the strength its length carries. A password is not a
  key of its length: PBKDF2's PRF key, PKCS#12's password and whatever is derived from one are
  lowered to `SecurityStrength::None` before a key object is made of them, or the object reports a
  strength no password has.
- **A mode's key state is built with the key's strength.** `Mode::key_state(perm, strength)` is the
  one constructor of a mode's state, and a key object passes what its material carried; most modes
  ignore it. GCM-SIV keeps it, so that the per-nonce key is labelled as the key it came from and
  expanded through `new_allow_weak`.
- **`from_key_material_allow_weak` is a required method,** so that a new key type cannot inherit a
  body that refuses, and `KeyStrength` is a supertrait of `FromKeyMaterial` and
  `FromAnyKeyMaterial`. `KeyExpansion::new_allow_weak` is provided as `new`, which refuses; a
  permutation that checks strength overrides it, and `core_test_framework::electronic_code_book`
  fails if it does not.
- **A fix of this kind needs a test that reads the label.** The output bytes do not change when a
  relabel comes back, so the vector suites pass either way: each fixed site has a test of the
  strength the key or the key object reports, a unit test beside the code where the key is private
  to it (`pkix`'s operators, HPKE's context, KBKDF).
- **The FIPS gate on a constructor is tested as the first use in a process.** The strict constructor
  runs the self-test before it refuses a weak key, so a test that tries the strict form first has
  already passed the gate; `crypto/fips/tests/first_use_gate_tests.rs` re-runs its own binary once
  per constructor.
- **A password-based KDF credits nothing.** PBKDF2 and scrypt type their output `Unknown` with no
  strength whatever the password was typed as: iterations slow a guess and add no entropy. A caller
  holding a real key wants HKDF or KBKDF.
- **Still open:** `pkix`'s operator traits pass content-encryption keys as bytes, so a key's
  strength is lost at that boundary and the key object claims its length; HKDF's expand types the
  PRK it is handed as bytes at its length, for an HMAC key that does not leave the call; and the CLI
  raises an all-zero seed to 256 bits for asymmetric key generation, which has no weak form.
