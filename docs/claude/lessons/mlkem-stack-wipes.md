# Lessons from ML-KEM's stack wipes (December 2026)

`pqc::mlkem`, `pqc::mlkem_lowmemory` and `hybrid::x25519mlkem768` got a stack wipe at every entry
point that handles a secret, one size for each operation and form of the key, checked by
`dev_scripts/check_mlkem_stack.sh`. Mechanics to reuse for the next set of wipes:

- **The measuring build must be the checked build.** The first way of sizing built the library
  with a `cfg` under which each wipe could be left out at run time. That instantiated every wiped
  closure twice, the callees gained a second call site, and the inliner chose differently:
  low-memory encapsulation's frames came out some 900 bytes shallower than in the build the
  check runs. The sizes taken from it passed on x86-64 by their headroom and failed on arm64.
  A hook inside the never-inlined `wipe_frame` under a `cfg` moved 26 operations by up to 905
  bytes on rustc 1.88 as well. No variant of the library is a measure of it.
- **How it was found.** The arm64 check failed where the measured least said there was room;
  comparing the symbols and frame sizes of the two harness builds (`nm`, the `sub rsp` of each
  function) showed functions present in one build only and one frame of 0x208 against 0x568.
- **What replaced it.** The harness is linked with its own `memset` and `memcpy`
  (`#[unsafe(no_mangle)]`, byte loops with volatile stores so that they are not turned back into
  calls of themselves). A wipe zeroes its frame through one of them (`memset` on x86-64, a
  `memcpy` from a constant of zeros on arm64), so with the argument `measure` they copy the stack
  before the last zeroing of it: the stack before the operation's own wipe, in the executable
  that is checked. Guards that made it trustworthy: a frame zeroed twice counts once (the region
  is already zero); the copy must equal what the run left outside the wiped zone, or the line
  is `NOT SEEN` and its constant is not measured; and a zeroed-constant run must fail at the
  depth `measure` printed.
- **A size counts on the wipes below it.** The least is taken with the inner wipes done, so an
  outer wipe is sized for what they leave. Making an inner wipe smaller needs every wipe above
  it measured again; making one larger does not.
- **Operations that do not end with their wipe cannot be measured this way.** The HKDF pairing's
  `_out` forms derive after the primitive's wipe; their lines are mapped to no wipe of their own
  and the primitive's lines size the constant.
- **Measure every target the check runs on, the same way.** arm64 was deeper than x86-64 for
  nearly every constant, by up to a quarter; one set of constants is the deeper of the two. A
  colleague without shell redirection or environment variables can still run a harness that
  takes its mode as an argument.
- **A wipe's frame is real stack.** It is its full size on every target, so headroom over the
  measured depth is paid as peak stack where the wipe is the operation's deepest frame, and the
  Memory Usage rows are measured with the wipe. What shortens it is a shallower operation: the
  low-memory by-value key generation staged two copies of the key pair under its wipe, and
  building the pair where it is returned from took 4.4 to 7.5 kB off the depth
  (`MLKEMSeedPrivateKey::pair_from_seed`).
- **A key returned by value is staged once, and only once if every temporary is hunted.** rustc
  1.88 to 1.100 build a returned local in the frame and copy it out, so `pqc::mlkem`'s by-value
  key generation holds one copy of the private key under its wipe; it held two of the pair. Each
  extra copy was an `alloca` of a key's size in the function's LLVM IR (a scratch crate,
  `cargo rustc --release -- --emit=llvm-ir`), and each went a different way
  (`MLKEMPrivateKey::pair_from_seed`): `Ok((pk, sk))` assembles the tuple in a temporary, and
  `Ok(f())` of a never-inlined `f` that returns the bare tuple has `f` write to the return slot;
  taking a pair out of a `Result` with `?` copies it; a clone made field by field is a temporary
  filled by two `memcpy`s, which nothing splits or forwards, and a never-inlined copy is
  written in place; a struct literal nested in another is a temporary, and an associated
  constant is not.
- **Cachegrind counts a `rep stos` once a byte.** glibc's `memset` is a vector loop below 2,048
  bytes (0.07 instructions a byte) and `rep stosb` from there (one a byte, as valgrind counts
  it), so zeroing a key in one call where it was three shows as more instructions for less
  work. Compare the counts with libc's `memset` and `memcpy` taken out, and say so.
- **Take the frame chain at the peak before blaming the wipe.** Of the 5.5 kB the by-value row
  had over `generate_out`'s for ML-KEM-512, 1.0 kB was the wipe and 4.4 kB the bench's own copies
  of the returned pair (gdb at `wipe_frame`, the stack pointer of each frame above it).
- **A helper taken out of line moves the frames of every caller.** Packing 𝐭̂ through a
  `&mut` helper made decapsulation deeper than the depths its wipe was sized over;
  `#[inline(always)]` on the helper left those depths as they were and made eight others
  shallower. Compare every `least` line with the run before, not only the constants in hand.
- **arm64's excess over x86-64 was a constant.** 1,376 to 1,440 bytes for every low-memory
  key operation, whatever the parameter set, so a quarter over a small x86-64 depth does not
  cover it: a constant sized on x86-64 alone adds it first, and says arm64 is unmeasured.
- **Separate the bench's setup from the operation.** The memory bench runs each operation below
  padding (`mem_usage_benches/src/measure.rs`) and takes off the peak of a run with nothing under
  it, since loading a key under its own wipe reached deeper than the operation measured; massif
  needs `--peak-inaccuracy=0.0` for that to be exact. Padding below the bench function and taking
  the padding's size off left that function's frame in every row: the keys it held, up to 8.5 kB.
- **A least of 0 sizes nothing and pins nothing.** X25519MLKEM768's `_out` forms left nothing
  on x86-64 with or without their wipes, so the check passed with them deleted. Such a wipe is
  sized over the frames under it, read from the binary (`#[inline(never)]` keeps them frames),
  and held by two checks: a line whose operation has a wipe fails when none is seen to end it
  at the call, and the script audits the frames against the sizes. The frames to count are all
  of them below where the wipe starts, the closure's and the call into it included. A frame
  is every `sub` from the stack pointer in its prologue, up to the first branch: one over 4 KiB
  has a probe between two, and reading the first alone made a 6,464-byte frame 4,144.
- **arm64's frames can be read on x86-64.** `cargo rustc --release --target
  aarch64-unknown-linux-gnu -- --emit=asm -C linker=/bin/true` on the harness leaves the
  post-LTO assembly of every crate, with no cross linker; its frames were the native build's,
  or 32 bytes over where it kept a closure the native build inlined.
- **A test run under a wipe is sized with it, per build.** The `fips` pair-wise consistency test
  is an encapsulation and a decapsulation under key generation's wipe, twice its depth, so the
  key-generation sizes are chosen by `cfg(feature = "fips")` and the harness is built and run
  both ways. Its two halves are `#[inline(never)]`: rustc 1.88 merged their frames into one of
  both sizes. The gates moved the hybrid's own frames by up to 192 bytes, which the frame
  audit caught under rustc 1.88.
- **A gate is asked under the wipe, never above it.** A gate that preceded
  `in_wiped_frame_scaled`, or a provided one-shot that went through a gated `create_*`, gave
  the entry point a frame of its own between its caller and the wipe: 64 to 96 bytes on
  x86-64, which the check allowed, and 176 to 224 on arm64, which it did not (99 lines with
  "no wipe ... was seen"). The gate is the first statement inside the wiped closure, and each
  key's one-shots are overridden to call the wiped entry points directly. The harness takes a
  zeroing whose top is within 160 bytes of the call as starting at the call (`settled`), so a
  frame above a wipe counts toward its least until it is too large and then fails the line:
  `measure` prints each line's top, and the two builds should print the same ones.
- **A search needs a value that is there.** The pair-wise consistency test's 𝐾 and 𝑟 are held
  in `Secret`s and hashed in frames SHA-3 wipes, so their names cannot be found under any wipe
  size; what a short key-generation wipe leaves is arithmetic, which the two-run comparison
  finds, and in the low-memory form the matrix's XOF output, which has a name. Shrink the
  wipe in a scratch copy and see what the harness reports before trusting a name.
- **The harness's own `memcpy` must be a leaf.** With one that called a helper, it pushed a
  register holding a byte of a public key directly below a library wipe, and the two runs
  differed there. `check_mlkem_stack.sh` reads the harness's `memset` and `memcpy` and fails on
  a push or a use of the stack pointer; find such a byte's writer with a gdb watchpoint before
  resizing anything.
