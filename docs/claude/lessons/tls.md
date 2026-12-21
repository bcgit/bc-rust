# Lessons from the TLS work (December 2026)

`tls/` (`bouncycastle-tls`) is a sans-io TLS 1.3 client and server over caller-supplied buffers,
with `stream::Stream`, the `tls-client` / `tls-server` commands and a stack check. Mechanics:

- **The text is RFC 9846, not RFC 8446.** Every citation and quotation is 9846's, by its section
  numbers (the extensions are Section 4.3, `pre_shared_key` 4.3.11) and in its words (`MainSecret`),
  and it tightens rules: a hello's `legacy_version`, `MAX_KEY_UPDATES`. X25519MLKEM768 is RFC
  10024; the ML-KEM groups and ML-DSA schemes are drafts, cited with their numbers.
- **A mutants timeout in a state machine is a kill:** a loop that no longer advances
  (`Stream::send_waiting`, its read and write loops, `recv_out` returning 0), not a slow test.
  The real misses were boundaries: a record whose type octet is 0x80, the one value
  that tells `|` from `^` in `hazmat/record.rs`'s padding scan (`record_tests.rs`); early data
  that exactly fills the incoming buffer (`stream_tests.rs`); a server that fails with its
  flight waiting (`device_tests.rs`).
- **A default method body every implementor overrides is dead code** a mutants run finds:
  `Driver::flight_out`, `flight_sent` and `keeps_held` are required for that reason. A boundary
  no connection reaches (`Reassembly::keep`'s exact fit) is an equivalent mutant, not a unit
  test (QUALITY_AND_STYLE.md, "Unit tests vs integration tests"): one was written and removed.
- **A test using a gated item compiles in every run but the one without features.** One using
  `clock::SystemClock` did: `rust-build.yml` runs
  `cargo test -p bouncycastle-tls --no-default-features --lib --tests`, and again with
  `--features alloc`, so run them before a push. One test is `#[cfg(feature = "std")]`; a whole
  file is `required-features`.
- **Run a fix's test against the tree that will be merged.** `Stream::wants_write` after a close
  had its test committed without its fix. The mechanism: `failed()` of `None` or
  `Some(TLSError::Closed)` may still have alerts to write; any other error has not.
- **The commands return `Result<(), CliError>`;** `main.rs` denies `clippy::exit`, and
  `cli/src/error.rs` says why, so an `exit` patched in after a merge is a review blocker.
  `tls_cmd.rs` has `Stopped::{Connection, Command}`, and `CliError::Reported` for a server
  whose connections failed. A stdin error ends a server that is waiting for a client: `Input {
  chunks, failed }`, with `accept` alternating a non-blocking accept and `failed.recv_timeout`.
- **A `pkix` default feature moves the handshake's peak stack.** `mldsa_composite` raised it by
  tens of kB, in `AnyKeyVerifierProvider::from_spki`: see
  [any-private-key-stack](any-private-key-stack.md), and re-measure the crate's Memory Usage
  table (`bench_tls_mem_usage`) after a merge.
- **A record's residue fails the stack check.** The AEADs wipe their own frames, in
  `crypto/symmetric`, and the record layer holds its nonce in a `Secret`
  (`tls/src/hazmat/record.rs`): the first nonce under a key is the IV. Neither reaches a
  register: rustc 1.88 on arm64 saved one the tag check had left a value in to `process`'s
  frame, after the AEAD's wipe. So `Connection::process` runs each step in a wiped frame
  (`PROCESS_STACK_WORDS`), and nothing is allowed to differ. The wipe is sized by the residue
  measured, not by the frames: a driver's `handle` frame alone is deeper. What it covers is
  not only public: beside the transcript-hash byte the harness once allowed, a resuming
  client's `step` left bytes of the resumption PSK there on x86-64 under all three
  compilers, read out of the payload of `reading`, a `None`, by `self.reading.take()`,
  until that payload stopped holding them (the next but one point).
- **A wipe hides what the wipes around it leave.** One above masks those below: re-measure
  `CLIENT_HELLO_STACK_WORDS` and the `suite.rs` and `group.rs` sizes with
  `PROCESS_STACK_WORDS` at 0. One that follows masks one that is missing: the finished key
  lay unwiped under `verify_peer_finished` until post-handshake authentication ran a Finished
  with no step after it (`FINISHED_STACK_WORDS`). So the harness has a row for each entry
  point (`send`, `recv_out`, `close`, `update_keys`, `request_client_authentication`, a
  handshake that fails), not only for each message of a handshake. A dead frame's byte is
  named by where it occurs in the harness's public image, not guessed: `STACK_DETAIL=1` says
  of a run under four bytes whether it is a piece of what is public.
  The ML-KEM `*_STACK_WORDS` in `tls/src/group.rs` are of `tls`'s own frames, ML-KEM wiping
  its own: what sizes them is a share built by value, whose key is copied on the way out.
- **A secret moved out of a connection stays in it, and a `None` is not a clearing.**
  `Option::take` and a by-value `into_*` left the Handshake Secret, the Main Secret, the
  first client application traffic secret and a client's offered PSK in their vacated
  slots until the connection's memory was reused: a `None`'s drop clears nothing. So a
  secret is used where it lies and then dropped there (`suite::forget`, the by-reference
  `main_secret` and `next_generation`). Assigning `None` is not a clearing either: the
  compiler may write a payload with the tag, out of a temporary it never filled, which is
  the stack as it lay (rustc 1.88 wrote the secret just derived that way, and out of line
  still writes its own frame or red zone). `forget` therefore wipes the stack below it and
  assigns in a frame of its own there; every `None` over a secret, the keys, an offer or
  a key share goes through it. A register is out of a wipe's reach: nightly wrote a
  `None` `Option<SignatureScheme>` with a caller's `rbp` for its payload, eight bits of
  the Poly1305 accumulator of the record just opened, so the client's `own_scheme` is a
  code point with 0 for none, every byte of it written. Any small `Option` in a
  connection can do the same; the image comparison is what says none does. Padding is
  the third way in: `KeyMaterial` had five bytes of it, which carried octets of the Main
  or Early Secret into a slot with every copy, until it had none (a length held as bytes,
  asserted), and an `Option<TLSError>` kept its caller's result slot, so a connection
  records its error as `error::Failure`, every byte written. A block cipher key
  has zero bytes after its strength, which fill a state of alignment 4 or less
  (Camellia's is 8, and keeps four bytes of padding). And what a value never writes of itself is the stack it was built
  over: a resuming client's `reading`, a `None`, held words of the PSK from the key's
  making until the connection was dropped (`PSK_STACK_WORDS`, a wipe before the
  connection is built, not after). The same holds of a value built in a frame and moved
  in: the connection's keys, all `None`, brought a byte of whatever that frame held in
  each `None`, and inlined into a match over the suites the constructors became one run
  of stores over every suite's layout, one from a register another arm sets (rustc 1.100
  and nightly; the unpadded `KeyMaterial` moved the bytes to where they showed). Taking
  the slot as `&mut` does not make the construction in place: the keys are still put
  together in a frame and copied whole, every suite's at the largest's size (a ChaCha20
  suite's 664 bytes inside a 1094-byte copy), so `Keys::new_in` overwrites the stack
  below it and makes them in a frame of its own there, and a server opens its ticket in
  a wiped frame before it (`RESUMPTION_STACK_WORDS`; rustc 1.88 left twelve bytes of the
  PSK in a resumed server's keys). Read the assembly for where a value is built, on
  each compiler, and run the check with `MARGIN_WORDS` at 0: the margin hid this one.
  Of these fixes the x86-64 check fails, with the margin at 0 under rustc 1.88, without
  both of those two wipes and passes with either, and fails under nightly alone
  without `own_scheme`; no row of it fails without the unpadded `KeyMaterial` and
  block cipher key, `Failure`, `forget` and `forget_within` at any of their sites, or
  the keys' `update_read` and `update_write` in place. The first three are held by
  their const assertions and tests, the rest by nothing but the code.
- **The harness's image checks, and what they do not see.** `Scan::holds` searches each
  connection's memory for a secret it no longer holds or holds twice, and
  `Scan::same_memory` compares the two runs' images byte for byte outside what is held
  and what is public, which needs no name and so reaches a vacated payload and a padding
  byte. Both ends are built in place over paint, a connection moved into its slot
  carrying the caller's stack with it, which is the caller's. Images are taken as a
  connection is made, after each call from the end of its handshake on, and after it
  fails, closes and drops: not after the calls within a handshake, where the held set is
  not stated, and not of the buffers it was lent. A held set that is too wide hides a
  secret that should have gone: the resumption secret is a client's alone, and the
  exporter secret is out of it at the end's `close`. A connection closed in both
  directions keeps its traffic secrets until it is dropped; only the exporter secret goes
  at `close`.
- **An interoperation test that prints "skipped" passes, and cargo hides the print.** The OpenSSL
  tests fail without it ([testing guide](../../../.claude/guides/testing.md)), the post-quantum
  ones under 3.5. Set `BC_OPENSSL`: without it a run takes the system's `openssl`. The gitea
  runner must have 3.5 (the check step in `.gitea/workflows/rust-test.yml`).
- **A `pkix` option for TLS is a `with_*` on both concrete verifiers,** passed to `Path::verify`
  in `tls/src/verify.rs`, where the `PKIXParameters` are built (`with_crls`,
  `with_max_crl_age`). The verifier traits, which devices and applications implement, stay.
- **A `server_name` that is text but no DNS name is passed over, as if none was sent.** RFC 6066
  Section 3 lets a server go on past a name it does not recognize, and the library selects the
  credential, so "no name" is the safe report. Not UTF-8, a zero octet or over
  `MAX_HOST_NAME_LEN` is still refused. Ignoring is safe across a HelloRetryRequest because
  `repeated_digest` is over the raw extensions.
- **What a ClientHello can cost is bounded, and an output is cleared on every failure.**
  `MAX_IDENTITIES_OPENED` caps the tickets opened. `AESGCMTicketProtector::open_out` fills `out`
  with zeros on a tag failure itself: its first cut trusted the AEAD to, in a comment.
- **A key's record limit leaves room for what follows it:** `RECORDS_PAST_LIMIT` in
  `tls/src/suite.rs`, the KeyUpdate and one alert. A flight's room is checked before it is begun.
- **An extension that does not decode is `bad_certificate`;** `unsupported_certificate` is for
  one that decodes to what is not served. Key usage and its extended form both began as the latter.
- **RFC 8998's profile is the configuration's alone** (`tls/src/shangmi.rs`, which also has its
  alert): one verifier serves both, the verifiers' own `shangmi` constructors having gone. Its
  Section 3.2.1 fixes `sm2sig_sm3`'s curve; Section 3.3.3's rules are the profile's.
