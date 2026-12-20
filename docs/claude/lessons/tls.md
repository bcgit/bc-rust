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
  client's `step` leaves bytes of the resumption PSK there on x86-64 under all three
  compilers, read out of the payload of `reading`, a `None`, by `self.reading.take()`.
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
