# Testing against bc-test-data and Wycheproof

## The rule

A test whose bc-test-data or Wycheproof data is missing fails. So does one whose file is found
but holds no vectors, or fewer than it should. No test skips, prints a note and passes, or passes
having checked nothing for want of data. A new suite follows the same rule.

The rule is about data. A cross-check against another program (`openssl`, or BC Java through
`BC_JAVA_CLASSPATH`) still prints that it is skipping and passes when the program is not there,
and CI has no BC Java, so those checks run on a developer's machine.
The TLS interoperation tests (`cli/tests/tls_openssl_tests.rs`, `tls/tests/openssl_*.rs`) are
the exception: they run the program `BC_OPENSSL` names, or `openssl` on the path when it is not
set, and fail when that is not OpenSSL 3.0 or later, or, for the post-quantum cases in the first
file (X25519MLKEM768, the ML-KEM groups, ML-DSA credentials), 3.5 or later.

## Where the data comes from

`core_test_framework::test_data_loaders` finds each repository once per test binary:

1. From `BC_TEST_DATA_DIR` (bc-test-data) or `BC_WYCHEPROOF_DIR` (the Wycheproof checkout, the
   directory holding `testvectors_v1`, not `testvectors_v1` itself), when set. Give **absolute
   paths**: a relative one is taken from each test binary's working directory, which is its
   package's, so it means something different in every crate. A path that is not the repository
   fails at once.
2. Otherwise, from the nearest directory named `bc-test-data` or `wycheproof` in the working
   directory or above it. bc-test-data is recognised by `crypto/cavp/` and Wycheproof by
   `testvectors_v1/`, and a directory without its marker is passed over.

Each binary writes what it found to standard error (`bc-test-data found at: ...`), past the
harness's capture and on a line of its own, so a run shows which directories it read.

Every suite reads through the loaders (`bc_test_data`, `wycheproof`, their `_json` forms, or
`bc_test_data_root()` / `wycheproof_root()`), never a path of its own.

**Wycheproof vectors come only from the Wycheproof checkout.** bc-test-data's `crypto/wycheproof`
holds copies of some Wycheproof files, not all of them at the pinned commit; no test reads them.

## A suite asserts its vector count

Finding the file is not enough: an empty or truncated file would otherwise run no cases and pass.
After parsing, a suite asserts how many vectors it found:

- a Wycheproof file: the loaders check that it holds the `numberOfTests` it declares; a suite
  that runs every case compares with `test_data_loaders::wycheproof_number_of_tests`, and one
  that runs the cases of one key length or one algorithm asserts the least it must find;
- any other file: equal to the count the file is known to hold, written in the test
  (`assert_eq!(cases.len(), 75, "ML-DSA-keyGen.txt: expected 75 cases")`).

The known count is asserted, not a floor. When a file legitimately changes, the count
changes with it, in the same commit.

## Getting the data

Clone both beside this repository, or anywhere, and set the two variables:

```
git clone https://github.com/bcgit/bc-test-data.git
git -C bc-test-data checkout 80e8341bb6769b713a51ef40724a1ffd622e5f8a
git clone https://github.com/C2SP/wycheproof.git
git -C wycheproof checkout 65ca494727a52944c204441c860b039e6786b99b
export BC_TEST_DATA_DIR=$PWD/bc-test-data BC_WYCHEPROOF_DIR=$PWD/wycheproof
```

Wycheproof is pinned: CI checks out the commit written as `ref:` in
`.github/workflows/rust-test.yml` and `rust-build.yml` and as `WYCHEPROOF_COMMIT` in the two
`.gitea/workflows` copies, and that is the commit above; keep a local checkout at it, and move all
four together, on purpose. bc-test-data is pinned the same way, as `ref:` and as
`BC_TEST_DATA_COMMIT` in the same four files and in both copies of `frodokem-checks.yml`, six in
all, because the suites assert exact counts: a change there that a suite should see moves the pin
and the counts in one commit here. The gitea jobs
read everything but `pqc` at that commit, and of `pqc` the `composite`, `frodo`, `lms`, `mldsa`, `mlkem` and `slhdsa` sets: a
suite over another set adds it to the two gitea workflows.

`cargo mutants` copies the tree away from the clones, so a mutants run needs the variables set
(absolute paths), or the clones symlinked at `/tmp/bc-test-data` and `/tmp/wycheproof` with
`TMPDIR=/tmp` on macOS. Without them every vector test fails in the baseline run and the run stops.

## The whole workspace, faster

`dev_scripts/test_workspace.sh <commit>` runs every test of the workspace at a commit, in a
worktree of its own, in parts side by side and over a build it keeps, so a second run rebuilds
only what changed. Its header has the variables it takes. Three things to know:

- It tests the commit, not the working tree: commit first.
- It builds under the `mutants` profile, without debug assertions, where CI's `cargo test --all`
  has them. It is for checking a change before it is pushed, and CI's run still counts.
- The kept build takes about 9 GB, under `~/.cache/bc-rust-test-workspace` unless
  `TEST_WORKSPACE_DIR` names another place. To be rid of it, `git worktree remove` its `tree`,
  then delete the directory.
