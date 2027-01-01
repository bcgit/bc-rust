# The Bouncy Castle Crypto Package For Rust

[![Rust Style](https://github.com/bcgit/bc-rust/actions/workflows/rust-style.yml/badge.svg)](https://github.com/bcgit/bc-rust/actions/workflows/rust-style.yml)
[![Rust Build](https://github.com/bcgit/bc-rust/actions/workflows/rust-build.yml/badge.svg)](https://github.com/bcgit/bc-rust/actions/workflows/rust-build.yml)
[![Rust Tests](https://github.com/bcgit/bc-rust/actions/workflows/rust-test.yml/badge.svg)](https://github.com/bcgit/bc-rust/actions/workflows/rust-test.yml)
[![Rust Docs](https://github.com/bcgit/bc-rust/actions/workflows/rust-docs.yml/badge.svg)](https://github.com/bcgit/bc-rust/actions/workflows/rust-docs.yml)

> [!WARNING]
> This package is currently in BETA, meaning that it is not complete or production-ready and will be evolving rapidly
over the coming months.
> The set of cryptographic algorithms is still growing, and we are releasing it in order to get feedback from the
community on the API and build structure.


The Bouncy Castle Crypto package is a Rust implementation of cryptographic algorithms, it was developed by the Legion of
the Bouncy Castle, a registered Australian Charity, with a little help! The Legion, and the latest goings on with this
package, can be found at https://www.bouncycastle.org.

The aim of this package is to bring the Bouncy Castle team's experience building easy-to-use and FIPS-validated
cryptography to Rust. The build system is designed so that you can build the entire library, a single family of
algorithms, or anything in between. It also comes with a command-line interface for all the supported algorithms.

If you are interested in purchasing a support contract or accelerating the development of this package, please contact
us at [feedback-crypto@bouncycastle.org](mailto:feedback-crypto@bouncycastle.org).

# Sponsors and Contributors

See [CONTRIBUTORS.md](CONTRIBUTORS.md) and [our sponsorship page](https://www.bouncycastle.org/engage/contributors/#Rust-contributors)

# Docs and Benches

During BETA, we're just publishing docs unofficially on github.

Rust crate docs are available here: https://bcgit.github.io/bc-rust/bouncycastle/

The benchmarks are too slow for the hosted runners, so their results are not published: run them with
`cargo bench --all`.

A basic script that reports lines-of-code and some basic code quality metrics is available
here: https://bcgit.github.io/bc-rust/code_stats.txt

# Portability, Performance, and Memory-Safety

This project does not attempt to be the fastest or the most constant-time. There exist excellent cryptographic libraries
that include hand-optimized assembly that will always beat Bouncy Castle Rust on performance benchmarks, as well as
having a smaller memory and code-size footprint. Many of these libraries also use formal methods to prove the
constant-time and memory-safety security properties of their code.

Bouncy Castle Rust aims to take a different approach: this is a pure-Rust implementation that strictly forbids unsafe
rust code by placing:

```rust
#![forbid(unsafe_code)]
```

at the top of every sub-crate, with three exceptions: `bouncycastle-utils` holds the constant-time and secure-zeroization
code that cannot be accomplished reliably within safe rust, jailed to two of its modules, `bouncycastle-fips-image`
reads the running program's own loaded segments for the FIPS software integrity test, in its `program` module, and
`bouncycastle-symmetric` runs AES and GCM on the CPU's AES instructions where they exist (its `asm` feature, on by
default), in two modules per architecture of its private `asm` module; every other module of the crate forbids
`unsafe`, and without the feature the crate has none. We also avoid (except where
absolutely necessary) third-party dependencies which could themselves introduce unsafe code.

This gives maximum portability because our code will compile on any platform supported by the Rust compiler. It also
means that our code automatically inherits all the memory and type safety guarantees of Rust. However, it unfortunately
means that we cannot guarantee constant-time since the Rust compiler itself does not guarantee constant-time. We do a
best-effort to write constant-time code; for example our Hex and Base64 implementations are both based on the
constant-time implementation recommended in [(Sieck, 2021)](https://arxiv.org/pdf/2108.04600.pdf), and our cryptographic
primitives use bitshift-and-XOR constructions instead of loop-and-if constructions but we cannot fully guarantee that
the Rust compiler does not make optimizations that break the constant-time properties. This means that Bouncy Castle
Rust should be constant-time enough for most applications, however, if your threat model includes resisting attacks by
bad guys with soldering irons, oscilloscopes and electron microscopes, then this might not be the cryptographic library
for you and if you get in touch with us, we would be happy to recommend an alternative project that uses
formally-verified assembly more suited to your needs.

# Roadmap

This beta release includes the following cryptographic primitives:

* Hex (constant-time)
* Base64 (constant-time)
* Hashes: SHA-2, SHA-3 and its derived functions (SHAKE, cSHAKE, KMAC, TupleHash, ParallelHash), BLAKE2, BLAKE3,
  RIPEMD, SM3, and SHA-1 for existing protocols
* MACs and KDFs: HMAC, HKDF, CMAC, GMAC, Poly1305, PBKDF2, scrypt, Argon2id, the SP 800-56C and X9.63 KDFs, and the
  SP 800-108 KDFs
* The NIST Hash_DRBG, HMAC_DRBG and CTR_DRBG random number generators
* Block ciphers (AES, ARIA, Camellia, SM4, Triple-DES) under the usual modes, including GCM, GCM-SIV, CCM, XTS and key
  wrap, plus ChaCha20-Poly1305 and Ascon
* Signatures (Ed25519, Ed448, ML-DSA, SLH-DSA, ECDSA, SM2, RSA, and the Composite ML-DSA pairings of ML-DSA with RSA,
  ECDSA and EdDSA), and the verification of LMS and HSS signatures
* Key Establishment (X25519, X448, ML-KEM, ECDH, RSA, and HPKE over them; FrodoKEM; the X25519MLKEM768 hybrid; SM2
  encryption)
* Threshold secret sharing (Shamir's scheme, as OASIS SAM TSS v1.0 specifies it)

and, in `bouncycastle-pkix`, the first of the formats built on them:

* ASN.1 (BER and DER), with no allocator needed
* X.509 certificates and CRLs, with certification path validation and building (RFC 5280 Section 6)
* PKCS #8, PKCS #10 and PKCS #12, and PEM
* CMS signed, enveloped and authenticated-enveloped data
* The Certificate Request Message Format (RFC 4211) and the Certificate Management Protocol (RFC 9810)
* The Time-Stamp Protocol (RFC 3161) and the Evidence Record Syntax (RFC 4998)

and, in `bouncycastle-tls`, TLS 1.3 (RFC 9846) clients and servers over them.

The alpha releases focused on the design of the public trait and error type system contained in the
`bouncycastle-core` crate. With the beta that design runs through every primitive, with construction on the key
objects, and the work turns to the protocols and formats built on it.

(an earlier draft of this roadmap left out RSA, ECDSA and ECDH on purpose; there has been a change of heart, and they
are implemented on the same terms as everything else: fixed-width constant-time arithmetic, no runtime-described
parameters.)

After that, we'll tackle in some kind of order (depending on public interest and funding):

* The rest of PKIX (OCSP)
* TLS 1.3
* C foreign function interface to link to openssl as a provider (rustle)
* JWT & CWT
* FIPS certification framework and test harnesses (the self-tests have begun, in `bouncycastle-fips`)
* Refining the library's build system (feature granularity, build and release packaging, etc)

## Community feedback is most welcome!

As this is a beta release, we're eagerly looking for feedback from the community. We would especially like feedback on
the following areas:

* Public API ergonomics and granularity of exposed functionality.
* Certification / compliance concerns.
* Prioritization of roadmap items above.

You can reach us at [feedback-crypto@bouncycastle.org](mailto:feedback-crypto@bouncycastle.org).

## Building

This project is structured as a cargo workspace of family crates (digests, symmetric ciphers, elliptic curves and so
on), with each cryptographic algorithm a module of its family.

You can build the main library and the `bc-rust` command-line utility with:

```
cargo build -p cli
```

The utility exposes every primitive as a streaming stdin-to-stdout subcommand; `bc-rust --help`
lists them and `bc-rust <subcommand> --help` the flags. For example:

```
echo -n abc | target/debug/bc-rust sha256 -x
target/debug/bc-rust rng --len 32 > key.bin
target/debug/bc-rust aes256-gcm -d encrypt --key-file key.bin < plain > cipher
target/debug/bc-rust aes256-gcm -d decrypt --key-file key.bin < cipher
```

Values given inline (`--key`, `--iv`, ...) are hex; files are raw bytes, or hex text with the global
`--hex-input` flag. The shell tests under `cli/tests/` (`cli/tests/test_all.sh`) show most of the
subcommands in use.

Or you can build a single family crate by name, for example:

```
cargo build -p bouncycastle-digest
```

... or any other cargo magic that you wish :)

## Testing

`cargo test --workspace` reads its vectors from two other repositories, and a test whose data is
missing fails. Clone them beside this one, or anywhere and name them in `BC_TEST_DATA_DIR` and
`BC_WYCHEPROOF_DIR` (absolute paths):

```
git clone https://github.com/bcgit/bc-test-data.git
git clone https://github.com/C2SP/wycheproof.git
```

Each is read at the commit `.github/workflows/rust-test.yml` names as its `ref:`, so check those
out.

## Legal

This software is distributed under a license based on the MIT X Consortium license. To view the
license, [see here](https://www.bouncycastle.org/licence.html).
