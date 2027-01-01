# Approved mode

How an application, and the `bc-rust-fips` CLI, use only the module's approved services.

## What the switch is

The module boundary is the family crates, whole (design decision 9 in crypto/fips/README.md): SM2, SM3,
SM4, ARIA, Camellia, ChaCha20, BLAKE, X25519, two-key Triple-DES and the rest are
compiled into every build as **non-approved services** inside the module. No family crate has a
cargo feature that adds or removes one, so there is nothing for a build to leave out, and a
build check (fail if a boundary crate has a non-approved feature on) would have nothing to
refuse.

What remains is:

1. **`bouncycastle-fips`'s `approved-only` feature**, which adds the `approved` module. It is
   additive, adds no gate and removes nothing. It is recorded in the toolchain record
   (`toolchain.features`), which shows that the `approved` module was compiled in, not that the
   program keeps to it: cargo unifies a feature across one build, so a `bc-rust` built with
   `bc-rust-fips` (`cargo build --workspace --all-features`) records it too.
2. **The `approved` module names approved choices** where the algorithm crates are generic: HMAC,
   HKDF, PBKDF2, the one-step and X9.63 KDFs and the SP 800-108 KDFs over HMAC accept any hash that implements their parameter trait,
   and key generation and random-`k` signing accept any `&mut dyn RNG`. The module names the
   approved hashes as type aliases, and wraps ECDSA and ECC CDH key generation and ECDSA signing
   in functions that take only a Hash_DRBG, an HMAC_DRBG or a CTR_DRBG with its derivation function,
   or a `ReseedingDRBG` over one, through a sealed `ApprovedDRBG`, for key types sealed
   to the curves the module offers (`ApprovedECDSAKey`, `ApprovedECCDHKey`). It names scrypt
   beside PBKDF2, as the augmentation of it that waits for its self-test. It names Ed25519,
   Ed25519ph, Ed448 and Ed448ph, whose key generation it wraps in the same way
   (`ApprovedEdDSAKey`) and whose signing draws nothing. It names RSA key generation, at 2048, 3072,
   4096 and 8192 bits, wrapped in the same way (`ApprovedRSAKey`, for the keys of both signature
   schemes over SHA-2, SHA-3 and, for PSS, SHAKE), and RSA signatures, RSASSA-PKCS1-v1_5
   and RSASSA-PSS over SHA-256, SHA-384 and SHA-512 and PSS over SHAKE, at the
   same sizes. `rsa_pss_sign` and its siblings draw the salt from an approved DRBG, for the algorithms of a sealed trait (`ApprovedRSAPSS`: the conventional mask and salt
   length, over SHA-2, SHA-3 or SHAKE). RSA-1024 and RSA-1536 it names to verify only, as legacy use,
   and no signature over SHA-1. Verification is of an `ApprovedRSAPublicKey`, at every size: a
   public key that was received has its modulus validated where that is constructed, with an
   approved DRBG (FIPS 186-5 Section 3.3; SP 800-89 Section 5.3.3's tests of the modulus, the
   exponent's range not being tested: `RSAPublicComponents`'s docs in `bouncycastle-modexp` say
   why), and key generation returns one. It names RSAES-OAEP at the four larger sizes over the SHA-2 hashes
   (`ApprovedOAEPHash`), and not over SHA-1: `rsa_oaep_encaps`, `rsa_oaep_transport` and their `_out`
   forms draw from an approved DRBG, `ApprovedRSAKEMKey` generates a key pair and validates it
   (SP 800-56B Rev. 2 Section 6.4.1.1), and a public key that was received is validated where it
   is constructed, as an `ApprovedRSAKEMPublicKey` (Section 6.4.2.2), the only key those
   functions take. `ApprovedRSAPublicKey` and `ApprovedRSAKEMPublicKey` are the only RSA public
   keys it names: the plain `RSAPublicKey` and `RSAKEMPublicKey`, which their `from_public_key`
   takes for a key decoded elsewhere, are imported from `bouncycastle-modexp`. With
   `ApprovedRSAKEMPublicKey` it names RSASVE (`ApprovedRSASVE`), raw and
   with HKDF over SHA-256, SHA-384 and SHA-512: `rsasve_encaps` and `rsasve_encaps_out` draw the secret
   value from an approved DRBG. What is claimed of it is the shared secret computation of a key agreement
   scheme (IG D.F, Scenario 1), not a KEM nor the whole of KAS1. It does the same
   for ML-KEM, ML-DSA and SLH-DSA key generation, ML-KEM encapsulation and hedged ML-DSA and
   SLH-DSA signing, through traits sealed to those algorithms and, for the pre-hash forms, to
   SHA-256, SHA-512, SHAKE128 and SHAKE256 under their own names, which `AnyStrength` is not. It
   names the LMS and HSS public keys, which verify and draw nothing. And it
   names one service that is allowed and not an approved algorithm, X25519MLKEM768, whose ML-KEM is
   approved (IG D.S, Scenario 2): `AllowedHybridKEMKey` and `x25519mlkem768_encaps` draw from an
   approved DRBG, and the secret goes through HKDF, or the TLS 1.3 key schedule, before it keys
   anything. X25519 alone it does not name. It
   closes nothing:
   the aliases are the algorithm crates' own types, so their other methods stay one call away
   (`ECDSAPrivateKey::with_hash`, `KeyPairGenerator::generate` with any RNG,
   `HMACKey::from_key_material_allow_weak`, the `hazmat` modules, a DRBG the caller seeded;
   the module's Security Considerations list them), and an application in approved mode keeps to
   the names. It does not name AES, SHA-2, SHA-3, SHAKE, the SP 800-185 functions or Ascon.
3. **`cli-fips`**, the approved-mode `bc-rust-fips`, which offers only the subcommands of the
   approved services; see "The approved-mode CLI" below. It turns `approved-only` on but does not
   use the `approved` module. Its `fips-info` ends with `program.approved-mode on`, from the
   `bc_approved_only` cfg that its own `build.rs` sets; the full `bc-rust`'s ends with `off`.

The switch only selects what is compiled. It never rewrites, generates or deletes a file the
source pin hashes (`src/`, `Cargo.toml`, `build.rs`), so a build with `approved-only` and one
without embed the same module table and module HMAC. `tests/approved_mode_tests.rs` builds
`tests/approved_mode` both ways and checks that their module info differs in the
`toolchain.features` line alone.

## Decisions

* **Curves follow BC-FJA 3.0.X**: ECDSA on P-256, P-384, P-521, brainpoolP256r1, brainpoolP384r1,
  brainpoolP512r1 and secp256k1. SP 800-186 Appendix H allows the Brainpool curves and
  secp256k1 for stated purposes only (`src/approved.rs` quotes them). The module cannot check
  the caller's purpose, so those conditions belong in the Security Policy (IG C.A 1.b.3 asks for
  that statement for secp256k1). SM2 is not in SP 800-186.
* **Generic doors: facade names only.** The algorithm crates keep their unsealed parameter traits
  and `&mut dyn RNG`; the `approved` module names approved choices beside them, without
  newtypes that hide the other methods. Sealing them in the algorithm crates under a feature
  would be subtractive, and break any other crate of the same build that uses them.
* **The CLI: a separate binary.** `cli --features fips` is the full CLI with the self-tests;
  `cli-fips` is the approved-mode one.
* **No build check.** See above. Should a family crate ever gain a feature that adds a
  non-approved service, the check would read the boundary crates' features, which each one's
  `build.rs` already hands to this crate's (`DEP_BOUNCYCASTLE_<NAME>_FEATURES`).
* **ECC CDH key generation is in the facade too**, on the curves of the ECC CDH self-test's gate
  (the six NIST and Brainpool curves; IG C.A 1.b.1 allows secp256k1 within ECDSA only, as
  `src/approved.rs` quotes).
* **HKDF over SHA-3** is approved (SP 800-56C Rev. 2, Section 5.2, Table 4 lists SHA3-224 to
  SHA3-512) and gated, but `bouncycastle-digest` has no aliases for it, so the facade does not
  name it yet.
* **`cli-fips` is a member of the root workspace**, with its binary named `bc-rust-fips` so that
  it does not collide with `cli`'s `bc-rust`.

## The approved-mode CLI

`cli-fips/` builds `bc-rust-fips` from `cli/src`: its `main.rs` compiles the command modules and
`cli/src/commands.rs` (the one clap `Subcommands` enum and its dispatch) in by `#[path]`, against
`cli-fips/facade`, which it depends on under the name `bouncycastle` and which re-exports only
the crates of the module boundary that offer an approved service through it: not `-hybrid`,
which offers no approved algorithm (its X25519MLKEM768 is an allowed one, with no subcommand
here), or `-modexp`, inside it for RSA, which `bc-rust-fips` does not offer yet
(see below), and of `-pqc` the `lms` module and the `mlkem`, `mldsa` and `slhdsa` ones without
their three `hazmat` paths, so neither FrodoKEM nor the low-memory forms (its doctests are that
those paths do not resolve). That is all the facade removes: `core` is re-exported whole, with
`core::hazmat` (`AnyStrength`, `FixedSeedRNG`), and the generic methods take any hash or RNG, so
what keeps a weak pre-hash or a caller's RNG out of `bc-rust-fips` is the cfg on its
subcommands and options, the surface test below, and review. `cli-fips/build.rs` sets
`bc_approved_only`, and every subcommand that is not an approved service carries
`#[cfg(not(bc_approved_only))]` on its variant, its dispatch arm and the imports only it uses.
**A new subcommand that is not an approved service needs that cfg on its variant and arm**;
otherwise it is offered by the approved-mode CLI. One that names a crate outside the boundary
fails to compile there, which is the reminder; any other new subcommand, argument, alias or
accepted value fails `cli-fips`'s `the_surface_is_the_reviewed_one`, which walks the clap
definition against a reviewed allow-list, until it is added there.

A subcommand is offered when everything it runs is an approved service of the module, gated on a
self-test: AES in every mode but GCM-SIV, SHA-2 and SHA-3 (and SHAKE, cSHAKE, KMAC, TupleHash,
ParallelHash), HMAC over SHA-2 and SHA-3, HKDF and the X9.63 KDF over SHA-256, SHA-384 and
SHA-512, the one-step KDF over those and SHA3-256, SHA3-384 and SHA3-512, the Ascon hashes and
Ascon-AEAD128, PBKDF2 over HMAC with SHA-2 and SHA-3, and scrypt (see below), ECDSA and ECC CDH
on the curves of their gates (ECC CDH without its DHKEM actions), the Hash_DRBG, the HMAC_DRBG and the CTR_DRBG with its derivation function (`rng --mechanism`), ML-KEM,
ML-DSA and SLH-DSA (see below), and LMS and HSS verification (see below). Not offered although inside
the module: FrodoKEM, which is not an approved algorithm; Triple-DES, approved for legacy
decryption only while the `tdes-*` commands also encrypt; KBKDF, which is an approved service
with its self-test, but whose subcommands have not been added to the reviewed surface and take
a key of any length; Ed25519, Ed25519ph, Ed448 and Ed448ph, which are
approved services with their self-tests, but whose subcommands have not been added to the
reviewed surface; and RSA, whose signatures, key generation, OAEP and RSASVE are approved
services with their self-test, but whose subcommands have not been added either (`rsa-oaep-*`
also takes SHA-1).
An offered subcommand loses the options that would make it a service that is not approved:
HMAC generation and KMAC refuse a key under 112 bits (SP 800-131A Rev. 2 Table 9; HMAC
verification under one is legacy use and still offered), `rng` has no `--seed-file`, and AES-GCM
encryption and GMAC generation always draw their IV from the DRBG, taking `--iv` and `--iv-file`
for decryption and verification only (IG C.H), and Ascon-AEAD128 encryption draws its nonce the
same way, taking `--nonce` and `--nonce-file` for decryption only (SP 800-232 Section 4.3 R3),
and `hash-mldsa*` and `hash-slhdsa-*` have no `--allow-weak-hash`, and `pbkdf2` and `scrypt`
refuse a salt under 128 bits and a derived key under 112 (SP 800-132 Sections 5.1 and 5), and a
password under 14 bytes.
Every invocation runs the pre-operational self-tests first, before it parses its arguments
(`bouncycastle_fips::pre_operational_self_tests()`: the software integrity test, behind the
SHA-512 and HMAC CASTs), and nothing else runs if they fail, not `--help`, `--version` or a usage
error; `fips-info` then still writes its lines that need no service of the module, every status
`Failed` and no module HMAC, before the same exit status. Every other CAST runs at the first use of its algorithm, so a command runs the CASTs of
the algorithms it uses and no other; one that fails stops the command there with exit status 3.
`fips-self-test` runs them all. There is no failure hook. `fips-info` prints, as
`aes.engine`, what the process runs AES on (`portable`, `x86-aesni`, `x86-vaes`, `x86-avx512`
or `arm64-aes`), and as `aes.engine-built` what the binary has: `portable`, then the hardware
tiers compiled in, which the `asm` cargo feature (on by default), the target and the compiler
decide. The environment variable `BC_AES_ENGINE` set to `portable`, `full` or a name of the
binary's own architecture caps the engine for an invocation, `portable` being the module
without processor acceleration; a cap only lowers, so one above what the binary or the CPU has
runs what they have. Under any other value, a name of another architecture included, no
command makes an AES key: one that uses AES stops with an error naming the
variable, `fips-self-test` fails the AES CAST and says why, and `fips-info` prints
`aes.engine unavailable` and the reason as `aes.engine-refusal`. The binary needs
`--cfg bouncycastle_fips_integrity`, set by whoever builds it, and its value written by
`cargo bc-fips install` (bc-fips-tools-rust) or by `bouncycastle-fips`'s example
`install_integrity_hmac`, to run the software integrity test; without it the binary is for
testing, and says so at every
start, whatever the command: one line on stderr before anything else, beginning
`bc-rust-fips: NOT THE VALIDATED BINARY`, with stdout left to the command's output. Its
`fips-info` prints `toolchain.cfg.bouncycastle_fips_integrity off` and its `fips-self-test`
`software integrity: not compiled in`. A binary built with the cfg writes no such line.

**ML-KEM, ML-DSA and SLH-DSA** are offered on every parameter set (IG D.S Scenario 1 for
ML-KEM; FIPS 204 Table 1; IG 10.3.A Resolution 16 for the twelve of SLH-DSA), through
`bouncycastle-pqc`'s standard forms (`pqc::mlkem`, `pqc::mldsa`): the low-memory forms have
their own self-tests and no subcommand in either CLI. Key generation, encapsulation and hedged
signing draw from the Hash_DRBG over SHA-512 the module instantiates for the invocation, which
has the 256 bits of strength the largest sets ask of the RBG (FIPS 203 Section 3.3, FIPS 204
Section 3.6.1, FIPS 205 Section 10.1). What each subcommand offers, and why:

* `--deterministic` signing. FIPS 204 Section 3.4: "This document also permits a fully
  deterministic variant of the signing procedure in case the signer has no access to a fresh
  source of randomness at signing time"; FIPS 205 Section 9.2 has the same of SLH-DSA.
* `hash-mldsa*` and `hash-slhdsa-*` with `--hash` sha256, sha512, shake128 or shake256, each
  refused where it is weaker than the parameter set. FIPS 204 Section 5.4: "the digest that is
  signed needs to be generated using an approved hash function or XOF (e.g., from FIPS 180 [8]
  or FIPS 202 [7]) that provides at least λ bits of classical security strength against both
  collision and second preimage attacks"; FIPS 205 Section 10.2.2: "SHA-256 and SHAKE128 are
  only appropriate for use with SLH-DSA parameter sets that are claimed to be in security
  category 1". The full CLI's `--allow-weak-hash` lifts that check, so it is not here. The four
  hashes are the module's choice, the ones FIPS 205 Algorithm 23 names; Section 5.4.1 of FIPS
  204 and Section 10.2.2 of FIPS 205 allow other approved hash functions.
* `mlkem*-hkdf-*`, the shared secret through HKDF. FIPS 203 Section 3.3: "If further key
  derivation is needed, the final symmetric keys shall be derived from this 256-bit shared
  secret key in an approved manner, as specified in SP 800-108 and SP 800-56C", and SP 800-227
  Section 4.6.2: "As discussed in Sec. 4.3, this publication approves the application of SP
  800-56C KDMs to the shared secret keys of approved KEMs". HKDF over SHA-2 is the module's SP
  800-56C service, called as such.
* `keygen-from-seed`, and a seed as the private key of `decaps`, `sign` and `pk-from-sk`. FIPS
  203 Section 3.3: "The seed (d, z) generated in steps 1 and 2 of ML-KEM.KeyGen can be stored
  for later expansion using ML-KEM.KeyGen_internal"; FIPS 204 Section 3.6.3 says the same of ξ.
  `keygen` writes the expanded key and never the seed, so a seed here is always an imported
  one, which NIST's PQC FAQ allows ("generating the seed in one cryptographic module and then
  importing or exporting it into another cryptographic module is allowed") and for which IG
  10.3.A Additional Comment 1 asks no pair-wise consistency test: "PCT is not required by
  AS10.35 when importing a key or key pair from outside of the module's cryptographic
  boundary" (the module runs one all the same). An all-zero seed is refused. Where any other
  seed came from is a Security Policy statement, below.
* `compute-mu`, `sign-mu` and `verify-mu`, the external-mu interface. FIPS 204 Algorithm 7, line
  6, calls μ a "message representative that may optionally be computed in a different
  cryptographic module", and IG 10.3.A Resolution 15 provides for a module that "supports a
  modified version of Algorithm 7 (per PQC FAQ)". Also the maintainers' call, with its
  statement below.

Not offered, in the library either way: encapsulation or signing with the caller's randomness
(`hazmat::EncapsWithRandomness`, SLH-DSA's `hazmat::Internal*`; FIPS 203 Section 3.3: "the
sampling of random values required for key generation (as specified in ML-KEM.KeyGen) and
encapsulation (as specified in ML-KEM.Encaps) shall be performed by the cryptographic module"),
`mldsa-composite`, and anything else of `bouncycastle-hybrid`, X25519MLKEM768 included, which is
allowed and has no subcommand here. The library still runs Composite ML-DSA, HPKE and
X25519 alone under `approved-only`; refusing them there is outstanding (crypto/fips/README.md,
Deferred).

**LMS and HSS** are offered to verify, and with no other action, the library making neither
keys nor signatures: `hss` for an HSS public key (RFC 8554 Section 6.1) and `lms` for a bare LMS
one (Section 5.3), on the parameter sets of SP 800-208 Section 4 and no other, in every build.
Both wait for the one self-test, `pqc::lms`'s. In a validated module `lms` needs a CAVP
certificate for LMS, and `hss` vendor affirmation over it (IG C.O): crypto/fips/README.md,
"Scope", and its "Deferred" for the Security Policy's statements. If the certificate cannot cover
a parameter set, the set goes from the library, not from these commands alone.

**PBKDF2 and scrypt** are offered for storage applications (IG D.N): `pbkdf2` over HMAC with
SHA-224, SHA-256, SHA-384, SHA-512 and the four SHA-3 hashes, the eight the `approved` module
names (SP 800-132 Section 5.3: "This Recommendation approves PBKDF2 as the PBKDF using HMAC with
any approved hash function as the PRF"), and `scrypt`, approved as an augmentation of PBKDF2 and
not as an algorithm of its own, under PBKDF2's conditions. Each reads the whole password, from
`--password-file` or stdin, and writes the key; neither streams. `bouncycastle_digest::pbkdf2`
quotes the conditions, under "Using PBKDF2 in approved mode"; before reading the password, each
command refuses the two SP 800-132 minimums that have a fixed figure:

* a salt of less than 16 bytes, the 128 bits SP 800-132 Section 5.1 has an approved Random Bit
  Generator give. A shorter salt cannot hold them; one of 16 bytes or more is not thereby random.
* a derived key of less than 14 bytes, the 112 bits of Section 5.

Once it has read the password, and before it derives anything, each refuses one of less than 14
bytes: the same 112 bits the module asks of an HMAC key. The library refuses the same, in any
program built with the `fips` feature (`KeyMaterialError::SecurityStrength`, from PBKDF2's and
scrypt's derivations), so the full `bc-rust` built with `--features fips` does too; only the
`_allow_weak` functions of the two `hazmat` modules take a shorter one, to derive the key of data
that exists, and no subcommand calls them.

Neither has a least iteration count or least `N`, `r` and `p`: Section 5.2 recommends a minimum
count and requires none, and scrypt's own PBKDF2 steps need a count of 1. `pbkdf2`'s
`--iterations` defaults to 1000, the recommended minimum, and takes any count from 1. The count
and the other conditions stay with the operator; the statement is below.

**A caller's IV for the confidentiality modes is taken.** CBC, CBC-CS, CFB, CFB8, OFB and CTR
encryption draw a fresh IV from the DRBG and write it ahead of the ciphertext (for CTR a 12-byte
nonce, the counter block being `nonce || 00000000`), and also take one through `--iv` or
`--iv-file`, for a format that carries the IV itself. No IG asks the module to generate these
IVs, as IG C.H does GCM's; SP 800-38A puts its requirements on the IV, and with `--iv` meeting
them is the caller's responsibility, which the Security Policy should say:

* CBC (Section 6.2; CBC-CS applies CBC encryption with the IV, SP 800-38A Addendum, Section 2,
  step 3) and CFB, CFB8 among its segment sizes (Section 6.3): "The IV need not be secret, but it
  must be unpredictable". Appendix C: "for any given plaintext, it must not be possible to
  predict the IV that will be associated to the plaintext in advance of the generation of the
  IV."
* OFB (Section 6.4): "the IV must be unique for each execution of the mode under the given key".
* CTR (Section 6.5): "across all of the messages that are encrypted under the given key, all of
  the counters must be distinct"; Appendix B.2 gives two ways to choose the initial counter
  blocks.

**Plaintext before a failed tag.** `aes*-gcm` and `ascon-aead128` decryption stream: plaintext
is written to stdout as it is decrypted, before the tag at the end of the input is checked, and
a tag that does not verify is reported afterwards, by an `Error:` line on stderr and exit status
255. The caller must discard whatever was written when the exit status is not 0; each command's
`--help` says so. `aes*-ccm` reads its whole input first and writes nothing when its tag fails.
The Security Policy needs to state both.

## Security policy statements

Statements the Security Policy of a validated `bc-rust-fips` has to make, because the CLI
cannot enforce what they say. They are recorded here until that document exists. (The two
paragraphs above, on a caller's IV and on plaintext before a failed tag, are of the same kind.)

**The secret given to a KDF.** `hkdf-*`, `concatkdf-*` and `x963kdf-*` take the shared secret
through `--ikm` or `--ikm-file` and refuse only an empty one. The module cannot measure the
entropy of what it is given, and a minimum length would not show it, so there is none: SP
800-56C Rev. 2 defines the input as "Z – a byte string that represents the shared secret"
(Section 4.1) and sets no length for it. The requirement is on its strength (Section 3.1,
"Support (a security strength)"): "In this Recommendation, it is assumed that implementation
choices are intended to support a security strength of 112 bits or more". The statement:

> The key-derivation services derive keying material from a shared secret supplied by the
> operator. The module does not check its entropy. The operator shall supply only a shared
> secret produced by an approved key-agreement scheme, or a key, of at least 112 bits of
> security strength.

**A key derived from a password.** `pbkdf2` and `scrypt` refuse a salt under 128 bits, a derived
key under 112 and a password under 14 bytes, the last of which the module's own PBKDF2 and
scrypt refuse as well, and check nothing else: not what the key is used
for, where the salt came from (`rng` is an approved Random Bit Generator), what the password's
bytes are, or the cost. Those are IG D.N's and SP 800-132's conditions as
`bouncycastle_digest::pbkdf2` quotes them ("Using PBKDF2 in approved mode"), and IG D.N has the
Security Policy state them and justify the iteration count. Nobody has derived the bound on
guessing a password of that length yet (`<bound>` below). For scrypt,
whose two PBKDF2 steps have a count of 1 (RFC 7914 Section 6, steps 1 and 3), the cost is `N`,
`r` and `p`; IG D.N and SP 800-132 do not name scrypt, and the points to confirm with the
laboratory are in crypto/fips/README.md's Deferred list. The refusal the statement makes is of
a key that protects: the library's `_allow_weak` functions derive the key of existing data from
a shorter password, and what that service is, is a question of the same list. The statement:

> Keys derived by `pbkdf2` or `scrypt` shall be used in storage applications only, directly as
> the Data Protection Key (SP 800-132 Section 5.4, Option 1a). The operator shall supply a salt of
> which at least 128 bits were generated by an approved Random Bit Generator, and a password of
> at least 14 bytes, for which the probability of a random guess is at most `<bound>`; the
> module refuses to derive a key that protects from a shorter one.
> The module sets no minimum for PBKDF2's iteration count or for scrypt's `N`, `r` and `p`: the
> operator shall select them as large as the time acceptable to the users allows (SP 800-132
> Section 5.2), with an iteration count of at least 1,000 recommended.

**The AES-GCM IV.** `aes*-gcm` encryption and `aes*-gmac` generation draw a 12-byte IV from a
Hash_DRBG (SHA-512) that the module instantiates for the invocation, and take no IV from the
caller. That is IG C.H Scenario 2: "The IV may be generated internally at its entirety randomly.
In this case, the generation shall use an Approved DRBG that is internal to the module's
boundary and the IV length shall be at least 96 bits (per SP 800-38D)" (two bullets in the IG),
followed by "A statement to that effect shall be included in the Security Policy (Section 2.7)
and Validation Test Report (TE02.20.01)." Each invocation is a new process and the module keeps
nothing between them, so it cannot count the uses of a key, which SP 800-38D Section 8.3 limits
for IVs made this way: "The total number of invocations of the authenticated encryption function
shall not exceed 2^32, including all IV lengths and all instances of the authenticated
encryption function with the given key" (the exponent is a superscript in the original). The
statement:

> AES-GCM encryption and GMAC generation use a 96-bit IV generated in its entirety by the
> module's approved Hash_DRBG (IG C.H Scenario 2). The module keeps no state between
> invocations: the operator shall ensure that a key is used for no more than 2^32 encryptions
> and tag generations in total (SP 800-38D Section 8.3).

**The AES-CCM nonce.** `aes*-ccm` encryption takes its nonce from the caller, through `--nonce`
or `--nonce-file`, and generates none. The module keeps nothing between invocations, so it
cannot tell a nonce it has been given before. SP 800-38C Section 5.3: "The nonce shall be
non-repeating in the sense that any two distinct data pairs to be protected by CCM during the
lifetime of the key shall be assigned distinct nonces." The statement:

> AES-CCM encryption uses the nonce supplied by the operator. The operator shall ensure that no
> nonce is used for more than one encryption under a key (SP 800-38C Section 5.3).

**The shared secret from `eccdh-* agree`.** `agree` writes the raw shared secret Z, which SP
800-56C Rev. 2 Section 3.1 defines as "The secret byte string that is computed/generated during
the execution of an approved key-establishment scheme and used as input to a key-derivation
method as part of that transaction". The statement:

> The operator shall give the output of `eccdh-* agree` only to `hkdf-*`, `x963kdf-*` or
> `concatkdf-*` (`--ikm-file`), and shall use as a key only what those derive, never Z itself.

**The limits on an Ascon-AEAD128 key.** `ascon-aead128` always uses the 128-bit tag, and the
module keeps nothing between invocations, so it counts neither failures nor data. SP 800-232
Section 4.3, with its superscripts written out: R5, "the maximum number of decryption failures
under a fixed key shall not exceed 2^(λ−32)", λ being the tag's bit length; R6, "The total
amount of data processed during encryption and decryption, including the nonce, shall not exceed
2^54 bytes for a given key"; R7, "The key shall be updated to a new key once the total amount of
input data reaches the limit of 2^54 bytes, and should be updated when the number of decryption
failures reaches its limit." The statement:

> Under one Ascon-AEAD128 key the operator shall allow no more than 2^96 decryption failures
> (R5) and process no more than 2^54 bytes in all, nonces included (R6), and shall replace the
> key when the data limit is reached, and should when the failure limit is (R7).

**The cSHAKE function name.** `cshake128` and `cshake256` take a function name N (`-n`), of
which SP 800-185 Section 3.4 says: "This is intended for use by NIST in defining SHA-3-derived
functions, and should only be set to values defined by NIST". The statement:

> The operator shall leave the cSHAKE function name empty unless computing a function NIST has
> specified, and shall use the customization string for a separation of its own.

**A seed given to ML-KEM or ML-DSA.** `keygen-from-seed`, and `decaps`, `sign` and `pk-from-sk`
given a seed as the private key, expand what the operator supplies; the module cannot tell how
it was made, and refuses only an all-zero one. The statement:

> A seed given to the ML-KEM or ML-DSA services shall be one that the key generation of a
> validated cryptographic module produced (the (d, z) of ML-KEM.KeyGen, the ξ of
> ML-DSA.KeyGen), and shall be protected as the private key it expands to.

**An external message representative.** `sign-mu` signs, and `verify-mu` verifies over, the 64
bytes it is given as μ, and cannot tell what they were computed from. FIPS 204 computes μ from
the formatted message M′ (Algorithm 7, line 6; Algorithm 8, line 7), which Algorithm 2, line 10
or Algorithm 4, line 23 builds. NIST's response on FIPS 204 Section 6: "The signing (or
verifying) module must complete the ML-DSA SigGen (or ML-DSA SigVer) FIPS 204 tests with the
modified internal signature interface along with any prerequisite algorithm tests", so the
lab's ACVP testing of ML-DSA signing and verifying goes through this interface. The statement:

> The message representative given to `mldsa* sign-mu` or `verify-mu` shall be the μ of FIPS
> 204 Algorithm 7, line 6, computed over M′ as Algorithm 2 or Algorithm 4 forms it, by
> `compute-mu` or by another validated cryptographic module.

**Which binary is the module.** A `bc-rust-fips` built without
`--cfg bouncycastle_fips_integrity` runs every command and has no software integrity test. The
statement:

> The validated `bc-rust-fips` is the binary built with `--cfg bouncycastle_fips_integrity`
> and installed. Its `fips-info`
> prints `program.approved-mode on` and `toolchain.cfg.bouncycastle_fips_integrity on`. A binary
> whose every start writes a line beginning `bc-rust-fips: NOT THE VALIDATED BINARY` to stderr,
> or whose `fips-info` prints `off` for either, is not the validated module.
