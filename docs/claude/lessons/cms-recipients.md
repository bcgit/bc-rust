# Lessons from the CMS recipient work (December 2026)

AuthEnvelopedData, key agreement recipients (ECDH, X25519, X448) and a trait for device-held
keys went into `pkix`. Mechanics to reuse for the next recipient type or content type:

- **The sender names its algorithms in the type; the recipient reads them from the message.**
  `ECDHKeyWrapper<C, H, KEK_LEN>` fixes scheme and key wrap at compile time; the unwrapper
  takes them from the recipient information and narrows them with an optional policy
  (`with_policy`). Unsupported is `PKIXError::AlgorithmMismatch`, refused by policy is
  `NotAcceptedByPolicy`.
- **A recipient's private key is a trait with the derivation as readable data.**
  `operator::key_agree::KeyAgreePrivateKey::derive_kek_out` is handed a `KeyAgreeKDF` whose hash,
  salt and info are plain fields, for the reason CLAUDE.md gives under "KDF descriptions
  must stay readable by hardware". `core`'s `AgreementKey<KDFParams<..>>` has the same shape with
  the hash and length in the type; a message chooses them at run time, hence the enum.
  `tests/cms_recipients/cms_key_agree_token_key.rs` is the check. One unwrapper serves every key algorithm,
  deciding what it accepts from `algorithm()`: add a key type, not an unwrapper.
- **An impl-level const is allowed when an associated-type equality constrains it:**
  `impl<C, const Z_LEN: usize> .. where C: Curve<FeBytes = [u8; Z_LEN]>`.
- **A public value used as an HKDF salt is typed `KeyType::CryptographicRandom`.** HKDF
  refuses an `Unknown` salt; a ukm from the message credits no entropy either way.
- **A refusal before decryption still zeroizes the caller's output buffer.**
- **RFC 5083's "MUST NOT release plaintext before the tag verifies" is about the consumer of
  the data,** not about decrypting in chunks: a streaming opener may decrypt as it goes and
  report the tag from its final step.
- **What the interop tools can and cannot check.** OpenSSL 3.0 rejects AuthEnvelopedData with
  authAttrs (ours follows RFC 5083), has no X25519 or X448 key agreement in CMS, and defaults
  ECDH to the `sha1kdf` schemes we refuse. bc-java runs only the HKDF schemes over X25519 and
  X448; `tests/bc_java/CmsXdhInterop.java` is run as a single source file (`java -cp .. File.java`)
  and the reverse direction is opt-in through `BC_JAVA_CLASSPATH`. X9.63 over those curves is
  checked against the Python `cryptography` package's derivation only. For a password
  recipient, OpenSSL 3.0.13 and bc-java 1.88 open `id-alg-PWRI-KEK` (in enveloped-data and, both
  of them, AES-GCM auth-enveloped-data) and neither the RFC 3565 AES key wrap: OpenSSL reports an
  unsupported key encryption algorithm and bc-java throws on the absent parameters.
- **Authenticated-data (RFC 5652 Section 9) has no OpenSSL side.** `openssl cms` 3.5 has no
  operation for it; bc-java 1.88 writes and reads it, whole and as a stream, and takes an HMAC
  OID in `JceCMSMacCalculatorBuilder` (`tests/bc_java/CmsAuthenticatedInterop.java`). A MAC key
  is not always an AES key's length: the RFC 3565 AES key wrap of a password recipient takes
  any key of 16 octets or more in whole 64-bit blocks, so the 48 and 64 octets of HMAC with
  SHA-384 and SHA-512, and not bc-java's 20-octet HMAC-SHA-1 key, which `id-alg-PWRI-KEK` takes.
  bc-java has no detached authenticated-data ("Missing content") and no KEM recipient reader
  for the type, so both are checked only against this crate, and it writes NULL parameters for
  `id-hmacWithSHA3-512` (RFC 9688 Section 4 has them absent) and reads either.
- **Library-only clippy per feature has no `--all-targets`:** `cargo clippy -p
  bouncycastle-pkix --no-default-features --features <f>`; the tests and examples need more
  features than one.
- **Do not undo a temporary edit with `git checkout -- <file>`** in a tree with uncommitted
  work in that file; remove the lines.
