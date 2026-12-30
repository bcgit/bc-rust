This document lists general quality and style guidelines used across the library. Hint: ask an AI to help review your PR
against this style guide.

# Architecture

The Bounce Castle Rust project should be broken up into individual modular crates named `bouncycastle_*`.

The project aims to be completely self-contained with zero external dependencies in the runtime code. External
dependencies are ok in test or benchmarking code.

lib.rs for all crates needs to contain: `#![forbid(missing_docs)]`, `#![no_std]`.

All primitives must be accompanied by a CLI in `/cli`.

Hashes, XOFs and KMAC implement `Suspendable`, so that a computation in progress can be written to a cache and
resumed later. Keyed workers -- the encryptors, decryptors, generators and verifiers a key object hands out, HMAC's
included -- and HKDF do not: a suspended or cloned worker is a second copy of a nonce, counter or keystream position,
and two copies that both go on to encrypt reuse keystream (#173). Those workers implement neither `Suspendable` nor
`Clone` (KMAC's keep both: a copy of a MAC computation repeats no nonce and no keystream); a message is paused by
holding its worker, and the worker traits are kept `dyn`-compatible so it can be held as
`&mut dyn` or, where allocation is acceptable, `Box<dyn>`. A worker held as `Box<dyn>` is finished through the `_boxed`
twin of its consuming final (`do_encrypt_final_boxed(self: Box<Self>)`). Both are provided over the one finishing method
an implementor writes, which takes `&mut self` so that a worker can be finished, and its `Secret` fields then wiped,
where it sits: the boxed final never moves the worker out of its box. That method also takes a `&FinishToken`, whose
constructor is private to `core`, so that it is called by the provided consuming finals and not by accident a second
time; an implementor passes the token only to a worker it owns and is finishing with itself, and code that owns a worker
without being one (a KDF's block loop) takes a token from `core::hazmat::finish_token()`. A by-value final is still
handed the worker by a move, and a move, the caller's own included, may leave the vacated memory unwiped.

`Clone` belongs on the types, not on the `core` traits. Every hash and XOF type is `Clone`, so a computation can be
forked mid-stream and each copy finished on its own; `Hash` itself carries no `Clone` (and no `Default`), because both
imply `Sized` and would stop the trait from ever being a trait object. Generic code that forks or constructs a hash
says so where the need is: `H: Hash + Clone`, `H: HashOneShot`. The same rule applies to every `core` trait that is
meant to be held as `dyn` -- the hash, XOF, cipher, MAC, KEM and signature worker traits: no `Clone`, `Default` or
`Sized` supertrait, no associated constant (`AlgorithmInfo` is the run-time form of `Algorithm`'s), and
`where Self: Sized` on any receiver-less or provided by-value method, so the streaming core stays dispatchable through
`&mut dyn`.

A key in a `crypto/*` crate encodes as raw bytes of a fixed length, through `core`'s `PrivateKey<N>` and `PublicKey<N>`.
Every ASN.1 structure is `pkix`'s: a certificate's or a message's, and also the ones that go inside a `PrivateKeyInfo`'s
`privateKey` or a `SubjectPublicKeyInfo`'s key (`ECPrivateKey`, `RSAPrivateKey`, `RSAPublicKey`), which `pkix` builds
from the key's raw encoding and components. So is every binding of an algorithm to a protocol (CMS, X.509, CMP), each
behind a feature. A `crypto/*` crate has no DER reader or writer and no protocol layer; the one exception is a structure
that is the algorithm's own output (`ec::ecdsa::der`, ECDSA's `Ecdsa-Sig-Value`). What a key may carry is a choice
between representations its algorithm defines, which `pkix` reads when it writes the key and which changes neither the
key's own encoding nor what it is equal to: an ML-DSA or ML-KEM private key has a seed and an expanded key, and holds
which of them, or both, it prefers to be written as (`PreferredKeyFormat`, `both` unless it is told otherwise), and an
EC public key holds whether its point is to be written compressed (`PointFormat`, uncompressed unless it is told
otherwise). A key made of other keys follows the same rule: its raw encoding is its components' raw encodings one after
another. The exception is an ML-DSA component, which is its seed, as RFC 10073 carries it, the expanded key being unable
to give the seed back; an ML-KEM component of a composite KEM is to be its seed likewise. Where a specification gives
the key another serialization (RFC 10073's composite keys, which hold an `RSAPrivateKey` or an `ECPrivateKey`), that
serialization is `pkix`'s, and the key's docs say that its own encoding is not the specification's.

The library in general is meant to serve both embedded systems as well as workstations and servers. In a no std, no
alloc build everything that is not a static lives on the stack, which warrants particular attention to memory hygiene. A Claude
skill is available in `.claude/skills/memory-hygiene-in-rust` to assist with this. Note that "memory hygiene" (good
coding practices that reduce stack usage at no performance cost) can apply to all crates and is different from "low
memory" (such as the `pqc::mldsa_lowmemory` module), which uses a different algorithm that trades significant performance loss
for significant reduction in memory footprint.

# Quality

## Tests

All crates must have tests in `tests/`. Part of writing code that treats future maintainers as malicious is that all
functions that form part of the public interface should have their expected behaviour fully constrained with tests. In
other words, any behaviour change of the library that could cause a change in a calling application should also cause a
test in bc-rust to fail. An excellent tool for achieving this is `cargo mutants` which must be run on every crate and
each failed mutant must be investigated. We do not require `cargo mutants` to be clean because it's reasonably common,
especially in low-level crypto code, that there are multiple correct ways to write the same code; for example where
swapping an OR for an XOR results in functionally equivalent code.

Where the behaviour of a function is critical to test but cannot be tested from outside the crate because it is on a
private function, in-line tests in the source file should be used. In-file unit tests go in a single #[cfg (test)] `mod
tests {}` block at the end of the file, not as bare #[test] functions beside the code. Any helper functions needed for
testing must also be contained within the `mod tests {}` block.

All traits in `bouncycastle-core` must have corresponding tests in `bouncycastle-core-test-framework` that exercise all
behaviours and error conditions that are common to all implementations of that trait.
`bouncycastle-core-test-framework` is test infrastructure only: it goes under `[dev-dependencies]` and is never a
runtime dependency.

All crypto algorithms must have tests against the bc-test-data repo and against wycheproof.

## Performance Benchmarks

Any crate that contains an algorithm were runtime matters must have cargo-compatible performance benchmarks in a
`<crate_root>/benches` folder.

The benches must cover all algorithms. If there are multiple variants of an algorithm with different performance
characteristics (such as with pre-expanded keys), then these must each be benchmarked separately. Separate benchmarks
should not be written for different APIs for accessing the same underlying implementation; such as one-shot and
streaming APIs that use the same core algorithm implementation.

## Stack Usage Benchmarks

Bouncy Castle Rust cares about the peak stack memory usage of its algorithms. Crates should be accompanied by a memory
usage test harness in `/mem_usage_benches`.

# Style

Part of writing code that treats future maintainers as malicious is good inline comments. Anything even remotely tricky,
or where naive modification would put it out of alignment with, for example, sample code in an RFC or FIPS spec should
be commented line-by-line with the corresponding lines from the spec. This also helps with code review and
certification. Any deviations from the spec should be noted and explained / justified. A good rule-of-thumb is to ask
yourself whether this function would take 6-months-from-now-you more than 10 minutes to understand thoroughly, and are
there comments you could add that would help future you get back up to speed faster about what this code is doing and
which parts were done for a very specific reason and should not be changed on a whim.

A service the library means to certify is called, never recomposed from its parts. Validation tests a service as a
whole (ACVP tests HKDF, not "HMAC used as RFC 5869 says"), so a protocol that needs HKDF calls
`bouncycastle_digest::hkdf` and does not run the extract or the expand loop itself over HMAC, even where the output
would be the same. Where the service's API lacks the shape a protocol needs, the service's own module gains it, under
`hazmat` if it gives up a check, so that there is one implementation and it is the validated one.

A key is as strong as the material it was made from, and nothing claims more for it. A cipher or MAC may be keyed with
material weaker than the algorithm's potential (a 256-bit TLS 1.3 traffic key derived from a 128-bit key exchange); FIPS
allows that. What it does not allow is a claim that the algorithm is then operating at its maximum strength: the
strength of the system is the strength of the key. So:

- The ordinary constructor (`from_key_material`) refuses material weaker than the algorithm, and the weak form
  (`from_key_material_allow_weak`) is the explicit opt-in. The weak form skips the strength comparison and nothing else:
  the key type, the length and the algorithm's own key checks hold.
- Key material is never relabelled to get past a check. No code raises a `KeyMaterial`'s strength to the one a
  constructor wants, in a copy or otherwise; a path that needs a weaker key is given one that accepts it.
- A key object keeps the strength it was made with, the material's capped by the algorithm's maximum, and reports it
  (`KeyStrength::security_strength`). `Algorithm::MAX_SECURITY_STRENGTH` and `max_security_strength()` are the
  algorithm's ceiling and say nothing about a keyed instance; docs do not describe them as the strength in use.
- A protocol reports the strength of its keys, not that of the cipher its suite names.

## Naming Conventions

All normal rust naming conventions from clippy apply, with one exception:

* Where a type, constant or variable corresponds to something a specification (FIPS, RFC, etc) names, keep the
  specification's spelling and capitalization, and `#[allow(non_camel_case_types)]`, `#[allow(non_snake_case)]` or
  `#[allow(non_upper_case_globals)]` the item locally. So the FIPS 204 signature algorithm is `MLDSA65`, not `MlDsa44`,
  and it's `AES_CBC_128`, not `AesCbc128`, and if a specification writes `A` for a matrix and `a` for a vector then
  `let A = ...; let a = ...;` is the right thing to do for code readability and correspondence with the spec. The point
  is that a reviewer with the specification open can match names by eye; that matters more here than rust convention.

  The same holds inside a longer name: an acronym a specification writes in capitals stays in capitals in every public
  type name, and CamelCase is for the library's own words (`HMACKey`, `HKDFDescription`, `RSAPrivateKey`,
  `AEADEncryptionKey`, `KDFParams`, `AsconXOF128`; not `HmacKey`, `RsaPrivateKey`). Two acronyms that would run
  together take an underscore (`HPKE_KEM`).

In addition, some library-specific naming conventions:

* No two public types differ only in case. A mode's marker is the mode's name (`GCM`, `CBC`, `KW`) and the worker a key
  of that mode hands out is `GCMWorker`, `CBCWorker`, `KWWorker`.
* An alias that names a key ends in `Key` (`AES128Key<GCM>`, `XTS_AES_128_Key`, `AES_GCM_SIV_128_Key`); the
  `AES_<MODE>_<bits>` aliases without it are workers. An alias that fixes a size carries the size in its name, not only
  in its module (`rsa_2048::RSA2048_PSS_SHA256`).
* Lengths are `SK_LEN`, `PK_LEN`, `SIG_LEN`, `CT_LEN`, `SS_LEN`, `NONCE_LEN`, `TAG_LEN`: unprefixed in a module that
  names one algorithm (`x25519::PK_LEN`), prefixed with the algorithm where a module holds several (`MLKEM768_CT_LEN`,
  `FRODOKEM976_CT_LEN`). A length that is a mode's (`GCM_NONCE_LEN`, `CTR_NONCE_LEN`, `CCM_TAG_LEN`) is defined once, in
  `modes`, and no cipher module re-exports it; `tdes::CTR_NONCE_LEN` is TDEA's own, its block being 8 bytes.

* In constants, "LEN" is the length of a value in bytes (typically used for sizing arrays), whereas "SIZE" is a value in
  bits (typically used as a security parameter). For example SHA256 could have constants `HASH_SIZE = 256` and
  `HASH_LEN = 32`.
* Functions that are part of a stateful streaming api should be named `do_*()`.
* We use "pk" for public key and "sk" for secret key / private key. (some other libraries use "pub" and "priv", but "
  pub" is a keyword in rust, and "pubkey / privkey" is verbose :P )

## APIs

Where possible, primitives should expose "one-shot APIs" that simply take data and return a result as a static member
function that does not require object instantiation. The exception is anything keyed: a symmetric cipher or MAC is
reached through a key object (`AES128Key<GCM>`, `HMACKey<SHA256>`, `KMAC128Key`, `AsconAEAD128Key`), built once from
`KeyMaterial` by `FromKeyMaterial` / `FromAnyKeyMaterial`, and its one-shots and `create_*` constructors are methods on
that key. The cipher and MAC traits in `core::traits` describe a worker that already exists and carry no constructor
and no key-taking method, so a key's validation and expansion happen once, where the key is made, rather than per call.
A worker borrows the key it came from, for the lifetime on the role trait's associated worker type, so making one
copies no schedule and a worker cannot outlive its key.

Other version of Bouncy Castle have a design pattern where stateful objects follow a pattern of new () -> init () ->
do_update () -> do_final (), and then optionally reset () that sets the object back to an unitialized state. Instead,
bc-rust does not have init () functions (moving this logic into new () or from () as appropriate), and consequently it
also does not have reset (). Also, we take advantage of the rust borrow checker's syntax so that all do_final ()
functions are actually final, in other words they must take ownership of self `do_final(self, ...)` so that no
subsequent calls can be made to this object (as opposed to the usual pattern of taking a ref to self as in
`do_update(&self, ...)`). These tricks go a long way to reducing fallibility since now in general there is no (or very
very little) object state to track and return errors about.

Any struct that holds sensitive data must keep it in a `bouncycastle_utils::secret::Secret<T>` field (or in a
`KeyMaterial`, which is built on it, or in a `KeyMaterialVec` or `SecretVec` where the length is known only at run
time), so that it is
zeroized on drop and redacted from `Debug` and `Display`.

Every private key type implements `Debug`, which `core::traits::PrivateKey` requires, and it is always
`core::key_id::fmt_private_key` or `fmt_private_key_with_id`: the key's type, with its algorithm where the type has
parameters, and in brackets a 20-byte identifier of the public key in hex,
`X25519PrivateKey(6445d18f686b1de100ac5b7cf51ef121a0b1c2d3)`, or `(no key)` for a key made to be filled and not yet
filled. The identifier is an XOR fold to 20 bytes: of the public key's encoding, for RSA of the modulus, and for
ML-KEM, ML-DSA and FrodoKEM of the public-key hash the key holds and for SLH-DSA of PK.root, each of those four taken
as its running XOR, since the private encoding holds the hash and a plain fold would show a run of it. A key of a crate in the
FIPS 140-3 module boundary (`ec`, Ed25519, Ed448 and SM2 with the rest, `modexp`, `pqc` and `hybrid`) takes the fold and runs no hash, so
that with the `fips` feature it can be printed in every state of the module: a hash is gated, and a `Debug` that panicked in the error state would abort a process that is unwinding. A key made of two component keys
(`hybrid`'s) shows the XOR of the identifiers the two show. A public key of `pqc` implements `Debug` in the same form
and shows the identifier its private key shows, from the hash it holds (for SLH-DSA, from PK.root), so that it too
runs no hash and can be printed in every state of the module. It is for telling keys apart in a log, never for authenticating one. A
private key type that implements `Display` forwards it to `Debug`. A private key type never derives `Debug`, and the
frameworks' key suites fail one whose `Debug` is not of that form, or shows eight consecutive bytes of the private
encoding or the fold of it.

A primitive whose safe use depends on the caller composing it correctly -- a raw block permutation, a raw keystream
-- lives under a `hazmat` module in its crate or sub-module, never at the crate root or next to the safe API;
so does a single operation of an otherwise safe type whose requirement the type cannot check, as a trait the caller
imports to reach it (a CBC or CFB key takes a caller's IV only through `core::hazmat::SymmetricIVEncryptionKey`,
because the IV must be unpredictable and the library cannot tell);
`bouncycastle_core::hazmat` defines the term and the supported uses. A crate or sub-module with such items declares
`pub mod hazmat;`
in its `lib.rs` and neither the crate nor the sub-module ever `pub use`s anything out of it, since a re-export would
bypass the notice.

What a one-shot returns that is secret, it returns in a container that wipes itself: a `KeyMaterial<N>` where the
library can say what the bytes are (a derived key, a shared secret), a `Secret<[u8; N]>` where it cannot (an
unwrapped or transported key), and for a length known only at run time a `KeyMaterialVec` or a `SecretVec` on the
same division. Not a `Vec<u8>` or a bare array, and a
derivation takes the keying material it derives from as `KeyMaterialTrait`, not as `&[u8]`. Plaintext is not a
secret in this sense.

A by-value return that is only partly output is a type that shows only the output, not a buffer and a count
(`FinalBytes`). A function takes whole what the library hands out whole: `ecdsa::der::encode` takes the raw signature
`r || s`, not two halves the caller has split.

Any function that writes into a caller-provided output buffer must report how many bytes it wrote, as a `usize` in
its `Ok` value (on its own, or alongside anything else the function needs to return, such as a generated IV). This
holds even when the count is fully determined by the input -- a fixed-length `[u8; LEN]` buffer, say, always writes
exactly `LEN` -- so that callers never have to remember which output-buffer methods report their length and which
don't.

An `_inplace` method is no exception: it returns the length of the buffer it worked in
(`encrypt_detached_inplace` gives `(nonce, written, tag)`, `decrypt_detached_inplace` the count). The other side of the
rule is the caller's: code that drives a streaming worker appends what every call reports, the final one's included,
because a worker may hold bytes back until then. Sample code never writes
`let (_, tag) = ..do_encrypt_final_detached()`. A by-value final returns those last bytes as a `FinalBytes`, which
dereferences to exactly what is output, so there is no buffer-and-count pair to misuse.

A function that returns a nonce, IV or other init data together with anything else returns it first, the rest keeping
their order: `(nonce, encryptor)`, `(iv, written)`, `(nonce, written, tag)`, `(nonce, ciphertext, tag)`. A KEM's
ciphertext is what travels, so `encaps` returns `(ct, ss)`, the order `encaps_out` takes its buffers in.

What an argument may be is its type, not a run-time check. Where a method takes something an algorithm may or may not
have, the algorithm names the type, and a value that could only be ignored or refused cannot be written:

* A signature's `ctx` is the algorithm's `SignatureAlgorithm::Context`: `()` for one with no context input (ECDSA, RSA,
  Ed25519), `&[u8]` for a context string, empty where the application has none (ML-DSA, Ed448, the pre-hash forms), a
  type of the algorithm's own where the input is required and is something else (`SM2SignerId`). There is no
  `Option<&[u8]>`: it gave the empty context two spellings and made "no context here" an error at run time.
* `()` as an algorithm's parameters means it has none (ML-KEM, FrodoKEM, DHKEM). A primitive whose output is keying
  material for a KDF and not a key (ECC CDH, X25519, X448, RSASVE) is asked for it with `RawSharedSecret`, so that the
  unprocessed secret is never the shortest thing to type, and returns it typed `KeyType::SharedSecret`.

* An output length that the function binds into its computation is a const parameter of the type, since a different
  length is a different function: `KMAC128Key<16>`, `TupleHash128<16>`, `ParallelHash128<16>`, with the
  specification's usual length as the default. No constructor then fails for a length and the one-shot's result is an
  array. A length
  chosen at run time is the XOF form's final read (`do_output_final(n)`), which binds it the same way.
* Const parameters of one type that could be swapped into another valid value get defaults for the usual profile and
  a named alias for the next most common, so that the common cases have no numbers to order: `AES128Key<CCM>`,
  `AES128Key<CCM_8>`, and `CCM<13, 8>` only where a protocol asks for it.

A primitive's public items are reached at its module, and the files under it are private layout:
`bouncycastle_ec::ecdsa::ECDSAPrivateKey`, `bouncycastle_modexp::rsa::RSAPrivateKey`,
`bouncycastle_digest::sha3::KMAC128Key`, not `ecdsa::keys::..`, `rsa::keys::..` or `sha3::kmac::..`; and a primitive
is one level below its crate (`bouncycastle_ec::ed25519`, not `ec::ed::ed25519`), whatever directory it shares code
from. A sub-module stays public only where it is a namespace of its own (`ecdsa::der`, `sm2::encryption`,
the `rsa::rsa_2048` size modules, every `hazmat`).

A key pair comes from its private key type: `K::generate(rng)` and `K::generate_out(rng, &mut sk)`
(`core::traits::KeyPairGenerator`), and `K::from_seed(&seed)` where the specification defines the expansion
(`KeyPairFromSeed`: ML-KEM, ML-DSA, FrodoKEM, X25519, X448). Outside `hazmat` there is no free `keygen` function and no generator of keys on a curve or
size marker. The ML-DSA and SLH-DSA algorithm markers keep `keygen*`, for the forms that also fill a public key the
caller holds (a KEM private key holds its public key, so its marker has none), and `RSASize::keygen` gives the components a key is made of.

A one-shot is a static function where the type has no parameters (`SHA256::hash(m)` through `HashOneShot`,
`SHAKE128::xof(m, n)` through `XOFOneShot`) and a method on the instance where the instance carries them
(`CSHAKE128::new(n, s).xof(m, len)`). The worker traits (`Hash`, `XOF`, the cipher and MAC workers) carry no one-shots.

A derivation of keying material is `derive_key_out`, on the `KDF` trait and on a function that is not a `KDF`
(`PBKDF2_HMAC_SHA256::derive_key_out`, `Scrypt::derive_key_out`, `BLAKE3DeriveKey::derive_key_out`); a `KDF` type adds
no inherent twin of it. The by-value form is `derive_key::<N>(ikm, info)`, a `KeyMaterial<N>` whose length is its
type's; a length chosen at run time, a `dyn KDF` and a caller that wants no copy left by a move use `derive_key_out`.
An instance holds what a deployment fixes (HKDF's salt, scrypt's cost parameters); what belongs to one secret, a
password's salt, is an argument of the call.

An AEAD key's one-shots always take the AAD, empty where there is none, so no name says `with_aad`: the plain names
(`encrypt`, `encrypt_nonce`, `decrypt`) are the inline `ciphertext || tag` form and `_detached` is the other.

A type implements a `core` trait only if it keeps the trait's contract. `Hash::do_update` promises that the chunking of
the input does not matter, so TupleHash, where each call is one tuple element, does not implement `Hash`: its method is
`do_update_element`.

Two types with different encodings do not share a name. The low-memory ML-KEM, ML-DSA and FrodoKEM private keys encode
as their seed, so their aliases are `MLKEM768SeedPrivateKey`, `MLDSA65SeedPrivateKey` and
`FrodoKEM976SHAKESeedPrivateKey`, not the names of `pqc::mlkem`'s, `pqc::mldsa`'s and `pqc::frodokem`'s keys.

### fn prefixes and suffixes

Function prefixes and suffixes are used consistently across the library.

Take, for example a one-shot API `fn encrypt(plaintext: &[u8]) -> Result<Vec<u8>, SymmetricCipherError>`.

The following prefixes can be applied:

* `do_`: this implies that it is part of a stateful streaming API, will typically take `&mut self`, and is likely
  accompanied by a `do_encrypt_final()`; the object comes from a key's `create_encryptor()`.
* `new` / `with_`: `new(..)` takes what a value cannot be made without. `with_x(self, ..)` is a builder step on a
  value that exists and sets one optional thing: `HKDF_SHA256::new().with_salt(&salt)?`,
  `KDF_Counter::new().with_counter(r, position)`. Nothing else starts with `with_` but a key's view of itself under another parameter
  (`ECDSAPrivateKey::with_hash`), and there is no `new_with_x`. A
  second constructor is for a different set of required inputs and says which, `new_<variant>(..)`
  (`new_from_os`, `new_key_control_guard`); a keyed type is made `from_key_material`, and a form of that which takes
  more is named for it (`from_key_material_with_customization`).
* `create_`: a key object's constructor for a worker -- `create_encryptor(&self, rng)`, `create_decryptor(&self,
  init_data)`, `create_generator(&self)`, `create_verifier(&self)`. Whatever draws randomness takes a `&mut dyn RNG`
  explicitly, so a key has no `_rng` twins and no method that reaches for a default RNG.

The following suffixes can be applied

* `_init / _update / _final`: indicates phase of a stateful streaming API. Other verbs can be used here as appropriate
  to the primitive, such as `absorb / squeeze`, `encrypt / decrypt`, etc. For a keyed primitive (a cipher, a MAC, a
  signature) the worker is constructed by its key object (`create_encryptor`, `create_generator`, `create_signer`) and
  carries no `_init`; `_init` is for a primitive that builds its own state from its arguments, such as `MuBuilder`.
  `_final` indicates that this function call renders the object unusable afterwards by consuming `self` via a move:
  `_final(self, ..)`. On the `core` worker traits the finals are provided over the `finish_` method below.
* `finish_ / _into`: on a `core` worker trait, the one required method that ends the message. It takes `&mut self`,
  so that the worker is finished where it sits, and a `&FinishToken`, so that only a `_final` (or code that asks
  `core::hazmat::finish_token()` for one) calls it: `finish_into(&mut self, token: &FinishToken, out: &mut [u8])`.
  `_into` marks the ones that write their result into the caller's buffer, under the contract of the `_final_out`
  they serve (`finish_into`, `finish_mac_into`, `finish_signature_into`, `finish_encrypt_detached_into`,
  `finish_decrypt_into`); one that returns its result or only checks has no suffix (`finish_encrypt`,
  `finish_mac_verify`). It is not `_out`, which is a caller's method, nor `_inplace`, which means the input and the
  output share a buffer.
* `_rng`: indicates that this version of the function sources its random numbers from a provided `&mut dyn RNG` instead
  of from the default library RNG. `_rng(.., &mut dyn RNG)`. Keyed primitives do not have it: their constructors and
  one-shots take the RNG, full stop.
* `_nonce`: on a key whose init data need only be unique (an AEAD, CTR, OFB or stream cipher key), the twin that
  takes the nonce from the caller instead of drawing it from the RNG, and so does not return one. The caller then
  carries the obligation the drawing form discharges, that no nonce repeats under the key.
* `_iv`: the same twin on a key whose IV must be unpredictable (CBC, CFB, CFB8). A counter or a timestamp is unique
  and not unpredictable, so these forms are not on the key's role: they are on `core::hazmat::SymmetricIVEncryptionKey`
  and `BlockIVEncryptionKey`, and a caller with an IV of its own imports the trait to reach them. Which a mode's key
  has is the mode's marker, `NonceInitMode` or `UnpredictableIVMode`.
* `_out / _inplace`: indicates that the function works in the provided buffer. `_out` indicates that the function takes
  an output buffer, which may be oversized, and returns the number of bytes written to it:
  `_out(.., out: &mut [u8] -> Result<usize, SymmetricCipherError>`. `_inplace` indicates that the input and output are
  required to be the same size, and so the function uses the same buffer for input and output:
  `_inplace(.., data: &mut [u8]) -> Result<usize, SymmetricCipherError>`. It is assumed that these will be
  memory-efficient and work in the provided buffer instead of creating duplicate data on the stack.
* `_out_len`: a pair for an `_out` function that computes the minimum size of the output buffer required for the paired
  `_out` function to succeed. This may be an over-estimate in order to guarantee success, for example if the size of the
  required output buffer depends on the contents, and a subsequent call to the paired `_out` function does not actually
  fill all of the requested space.
* `_der / _ber / _dl`: on a function that reads or writes an ASN.1 encoding (`from_der`, `to_der`, `from_ber`), the
  name says which encoding rules it holds to. `_der` is strict DER and nothing else: a reader that tolerates any
  deviation (an unsorted `SET OF`, an encoded `DEFAULT`) or takes the caller's configuration is not `_der`. `_dl` is
  for where definite lengths are enforced and the rest of DER is not, even if some types may then be constructed.
  `_ber` is everything looser.

Where multiple suffixes are present on a single function, they should go in this order:

```text
_{init, update, final, etc}_{rng}_{out, out_len, inplace}
```

Any function that takes an output buffer via an `_out` function must zeroize the provided output buffer via a
`out.fill(0)` prior to writing to it. This must be done first, before even any error checking so that no stale content
is left in the output buffer, even in the case of an error. The one exception is an infallible function whose output
is a `[u8; N]` it overwrites in full: nothing stale can remain, so it does not clear first.

A step that is called many times over one message (`do_encrypt_out`, `do_decrypt_out`, `do_update_out` and the like)
clears the first `_out_len` bytes of the buffer, the most it can write, and no more: all of the buffer where it is
shorter than that, which is the error. A caller may pass the rest of a large buffer to every call, and clearing all of
it each time makes the message's cost quadratic in its length, with no error to say so (a 1 MiB message in 4096-byte
steps ran 19 times slower). What lies past `_out_len` is the caller's, and this call says nothing about it. A one-shot
and a final step clear the whole buffer, as above.

A local that holds secret-derived data -- a key or scalar's limbs, a field element or point computed from one, a
lookup's copy of a table entry -- is zeroized once, at the end of its lifetime, through its type's `zeroize` (built on
`zeroize_in_place`, whose volatile write the compiler cannot elide), and on every return path, including the error
ones (`Secret` does this on drop, so a `Secret` local needs no call). A loop-carried value is declared before the loop
so that end is after it, not once per iteration. This is defence in depth rather than a guarantee: superseded values
of a by-value accumulator, integer indices and the intermediates in callees' frames are not reached, and a function's
docs must not claim more than its zeroize calls do.

## Fallibility

As much as humanly possible, Result and unwrap () should be used for "Bad input data" type things and not "Programmer
didn't read the docs" type things.

`.unwrap()` causes system crashes. The use of `.unwrap()` should always be preceeded by testing that we're in a state
where we know the call will succeed, or else there should be an inline comment explaining why the `.unwrap()` will
always succeed.

Also, we want to avoid forcing users of the library from needing excessive amounts of `.unwrap()`. To this end, any
function that returns a `Result` should be inspected closely to ensure that

Therefore, public APIs should aim to avoid the use of Result if it is not strictly needed. This generally means that
returning a `Result` is only used for instances where bad data was handed in to the function, or where something
unrecoverable happened, like the internal RNG failed to initialize. `Result` must never be thrown out of convenience to
the maintainer of bc-rust -- instead, get creative about how to check for and resolve error conditions within the
function so that valid input will always produce valid output. Also, the rust language has a lot of features for turning
runtime error conditions into compile-time error conditions. For example, if you find yourself taking in a reference to
bytes `in: &[u8]` and then checking its length `if in.len() != LEN { return Err() }`, stop and instead change the
function signature to `in: &[u8; LEN]` so that it is simply impossible for the caller to hand you data of the wrong
length (this also has a small performance benefit since you don't need to do that if-check). In other contexts it might
be possible to use rust typing system to track state change of an object instead of carrying a member variable that
tracks it.

The other side of that: a public function over slices whose lengths the caller chooses does not panic on them. A
buffer too short for the output, or an input the algorithm is not defined on, is an error (`ecdsa::der::encode`), and
a contract of "the caller must size this or it panics" is not acceptable on a public item.

One unrecoverable condition is handled differently: the FIPS 140-3 self-test state of the `fips` feature. A hash or
DRBG constructor that otherwise cannot fail (`SHA256::new()`, `Default`, `HashDRBG80090A::new_from_os()`) panics when
its algorithm's self-test has not passed or the module is in the error state, rather than returning a `Result`.
Every hash in the library and its users would otherwise carry an `unwrap()` for a failure the caller cannot recover
from, and because `fips` must stay additive, the signature could not change with the feature, so builds without it
would pay that cost too. The panic is acceptable because an application can see the failure as an error up front:
`bouncycastle_fips::power_on_self_tests()` returns it as a `Result`. The rules that go with this:

- A function that returns a `Result` and makes a key, a worker or a derived output reports the refusal through it
  (`SelfTestNotPassed`) and does not panic.
- A key or worker made before the module failed panics when it is used, and a method of it that returns a `Result`
  need not report the failure through it: the module has failed, and nothing it was doing is to be finished.
- Every public constructor that can panic this way documents it under `# Panics`, and says that
  `power_on_self_tests()` at startup reports the failure as an `Err` instead.
- The exception covers only this module-wide state, which one call can check up front. It does not extend to
  conditions that depend on a particular call's input.

Work done on input from outside is bounded by that input's length. Putting the members of an ASN.1 `SET` in order is
the case to watch: without a buffer to sort in it is quadratic in the number of members, and a `SET` inside a `SET`
multiplies it, so a few kilobytes can ask for hours. Code that sorts, compares or re-encodes what it was handed, or
walks it more than once for each level of nesting, carries a limit that is a multiple of the input's length, returns
an error when the limit is reached, and has a test with an input built to reach it (`asn1::write_der_form`).

Use `./dev_scripts/quality_stats.sh` to see the fallibility metrics for the crate you're working on and try to get those
numbers down.

## Macros

Fundamentally, macros are an optimization that allows future maintainers to easily add existing boilerplate code to a
new type. That said, macros are typically more complex, harder to code review, and harder to debug than the unrolled
boilerplate code that they are replacing.

Any PR that uses macros will need to justify that the macros are clearly reducing future maintainer complexity compared
to the equivalent unrolled code. Simply reducing the number of lines of code is not a sufficient justification.

Note that rust macros tend not to play well with a lot of dev tooling for compiler errors, debuggers, profilers, and
`cargo mutants`, which is a good reason to avoid macros in core algorithm or data processing code. Macros can be used
more freely within test code.

## Unit tests vs integration tests

Unit tests are test code (and supporting helper functions) embedded in src/**.rs files. They have access to
crate-private or module-private functions and constants.

Integration tests are test code (and supporting helper functions) in tests/**.rs files. They test the crate's code from
the outside -- ie through its public APIs -- since tests/ is a separate crate from src/.

In general, integration tests are preferred over unit tests. This is for a number of reasons:

* To reduce reviewer burden; reviewers will typically focus more effort on the src/ than the tests/, so we want to keep
  src/ as short as is reasonable.
* Usually it is easier to determine what is the correct behaviour at the public API level. For example, this is the
  level at which we typically have KATs and test vectors.
* Tools like cargo mutants are very helpful at detecting branches that are not exercisable via the public APIs, which
  often is an indicator that the branch isn't doing what you think it's doing, or is simply not useful and can be
  deleted. Unit tests that bypass the public APIs to pin these sorts of branches obscure the fact that this code is
  unreachable.

Unit tests are reasonable to include in the following cases:

* There is high-risk code (usually meaning that it is complex code whose behaviour is not obvious from inspection) where
  unit tests help to document the behaviour and protect against accidental breakage via a benign-looking change.
* AND where known answer tests are available.
* AND where this behaviour cannot be tested from integration tests.

When writing unit tests, they should be contained with an `mod tests` at the bottom of the file, and ALL helper
functions that support the unit tests must be contained within that module. The intention is to clearly signal to a code
reviewer what is test code vs functional code.

# Docs

## Proportion

Docs are a reading cost, so default to short. Each fact has one home: the crate docs are an overview plus links, and
the detail lives on the type or module it describes. Rationale is a sentence or two next to the code; history and
derivations go in the commit message. Give a few examples, not one per variant; keep memory tables to the figures,
without a per-row essay; keep CLI docs out of library crates; and never repeat a spec quote across files. Before adding
material, check whether the crate already states it.

## No internal implementation detail in public API docs

The doc comment on a `pub` item is read by a calling application, so it says what the caller can observe and must
do: the contract, the buffers and lengths involved, the errors and when they occur. How the implementor meets that
contract -- which bytes it holds back and why, which private helper runs, how another implementor does it, the design
rationale for a trait's shape -- belongs in a `//` comment next to the code, on the private item, or in the commit
message. A trait's docs in particular describe the trait, not any one implementor. When reviewing, read each public
doc comment as a user with no access to the source and strike anything that only makes sense with it.

## Usage Examples

The crate docs needs a section "Usage Examples" with sample code for all the major usage patterns of the primitives in
the crate.

## Memory Usage

The crate docs needs a section "Memory Usage" with a table of the stack memory usage of each algorithm or primitive in
the crate.

## Security Considerations

Most crates should have a "Security Considerations" section that documents any footguns where the user of this crate
could undermine their own security; for example where providing a seed or a nonce that is not truly random would
completely undermine the algorithm.

The heading is always exactly `# 🚨 Security Considerations 🚨`, wherever it appears: crate docs, module docs, or the
docs of an individual type or function. A consistent heading makes these sections easy to spot when reading and to find
with a search.

## Release Notes

For release note entries, keep succinct, one line per significant change at most.
