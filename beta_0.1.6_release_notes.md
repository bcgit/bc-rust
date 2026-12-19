# 0.1.6 Features / Changelog

## Major features

* FrodoKEM -- `bouncycastle_pqc::frodokem` and `::frodokem_lowmemory`: the eight FrodoKEM-976 and FrodoKEM-1344 sets (salted and ephemeral, A from SHAKE128 or AES128) on the KEM roles, the low-memory form holding the private key as its seed and interoperating with the standard one; operations on secrets wipe their stack; the `frodokem*` CLI commands.

## Minor features / bug fixes

* `pkix`: the PEM parser reads a block that has no line breaks, or has spaces where they were, as when one is carried in a JSON string (after RFC 7468's lax grammar): the base64 and the `-----END` boundary may follow `-----BEGIN <label>-----` on its line, and a block may follow another's END boundary on the same line. A text of blocks on lines of their own is read as before. For other texts the boundaries are now found anywhere after a BEGIN, not only at the start of a line: what follows a BEGIN boundary on its line is the body, where it was `PEMError::InvalidLabel`, an END boundary ends the body wherever it is, and a `-----BEGIN ` inside a body is `PEMError::MissingEnd`.
* `pkix`: path validation refuses a certificate with an ML-DSA key whose key usage extension has a bit for encryption or key agreement (RFC 9881 Section 5: keyEncipherment, dataEncipherment, keyAgreement, encipherOnly, decipherOnly), anywhere in the path, as the new `CertPathReason::KeyUsageNotForKey`; such a path validated before. `Certificate::key_usage_allows` and `key_usage_within`, with `KeyUsage::has_only`, ask whether a certificate's key usage has every one of some bits, or none but them.
* `pqc`: the `aux_functions` and `polynomial` modules of `mldsa_common` and `mlkem_common` are private to the crate. They were hidden from the docs and never an API, and held functions that panic on an argument no parameter set has; the parameter sets, ML-DSA's `MuBuilder` and ML-KEM's KDF pairings stay public. Two value-returning wrappers nothing used, `bit_unpack_eta` and `bit_unpack_t0`, are removed.
