# A key's ASN.1 form is pkix's (December 2026)

QUALITY_AND_STYLE.md's Architecture section has the rule. It came from a pull request that added
composite ML-DSA (RFC 10073) to `pqc` with a DER reader and writer and a CMS layer of its own:
RFC 10073's key serialization holds an `RSAPrivateKey` or an `ECPrivateKey`, `pqc` cannot call
`pkix`, and so the structures `pkix` already had were written a second time. The first step of
putting that right was the RSA key's `PrivateKeyInfo`, which `pkix` read and could not write. What
that taught, as mechanics:

- **An RSA key holds the CRT values and no `d`.** `RSAPrivateKey` (RFC 8017 Appendix A.1.2) carries
  one, so writing computes it (`RSAPrivateComponents::private_exponent_be_out`, the inverse of `e`
  modulo `LCM(p - 1, q - 1)`, which is what OpenSSL writes) and reading checks the one it is given
  (`check_private_exponent_be`, which takes any `d` below `n` that inverts `e`). A key read with
  another valid `d` is therefore not written back octet for octet, and the docs say so. Computing
  `d` is not constant time; checking it is.
- **`ExportablePrivateKey::to_private_key_info` works in the caller's scratch and nowhere else.**
  The scratch is zeroized first on every path, the working copies are at its end and are cleared
  before returning, the encoding is written from its start, and a scratch that is short in any way
  reports `InsufficientSize` with the length the type names. `mod ec`'s `info_of` and `mod rsa`'s
  `write_rsa_private_key` are the two to copy. The scratch length is a `const fn` of the key's
  lengths with the header octets counted in its doc, and a test asserts the figure.
- **A DER INTEGER from fixed-width bytes needs one octet of zero before them**, so the working copy
  of each value is laid out with that octet and `minimal` picks where the integer starts. The
  generic lengths reach the impl as const parameters bound through the size trait's associated
  types (`RSASize<Modulus = [u8; K_LEN], PrivateKeyEncoded = [u8; SK_LEN]>`).
- **The test that carries the weight is byte equality with another implementation's file.** The
  OpenSSL keys under `pkix/tests/pkcs8_data` are read and written back identical at every size.
  Their integers are all of full length, so a key was looked for whose `d` is an octet short
  (`rsa-2048-short-d.der`, about one key in 256): without it neither the padding on reading nor the
  stripping on writing was exercised.
- **Code taken out of someone's open pull request lands as its own commit under their name**, ahead
  of the work built on it, and their pull request then drops its copy.
- **ML-DSA and ML-KEM keys are written in the form the key prefers,** which is `both`, the seed
  and the expanded key, unless it is a copy `with_preferred_format` made for `SeedOnly` or
  `ExpandedKey`, and the expanded key where the key holds no seed. RFC 9881 and RFC 9935 recommend the seed alone;
  there are readers that take only an expanded key, and a file some of them cannot read is the
  worse default. The preference is on the key, in `pqc`, as BC Java has it, so that code generic
  over `ExportablePrivateKey` honours it; the ASN.1 that expresses it is `pkix`'s. All three
  forms are read.
- **An EC public key's point is written as the key prefers too** (`PointFormat` in `ec`,
  uncompressed by default, whichever form the key was read from), in a `SubjectPublicKeyInfo`.
  The public key inside an `ECPrivateKey` stays uncompressed.
