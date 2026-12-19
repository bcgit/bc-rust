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
  measured depth is paid as peak stack where the wipe is the operation's deepest frame: the
  low-memory by-value key generation has 10% for that reason, and the Memory Usage rows are
  measured with the wipe.
- **Separate the bench's setup from the operation.** The memory bench runs each operation 64 kB
  below its own frame and takes the padding off, since loading a key under its own wipe reached
  deeper than the operation measured; massif needs `--peak-inaccuracy=0.0` for that to be exact.
