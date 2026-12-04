---
name: mutation-testing
description: How to run cargo mutants in bc-rust without getting a vacuous pass - required -p, scoping to changed files, --test-workspace for core traits, and the /tmp test-data symlink. Use before starting any cargo mutants run in this repo.
---

# Running `cargo mutants` in bc-rust

Config lives in `.cargo/mutants.toml` (output dir `custom_mutants_output/`). Things to know about running it here:

- **Always pass `-p <crate>`.** Without it only the root package is examined, which has no mutants, and the run "passes" vacuously — see "Common commands" in CLAUDE.md.
- **`-f`/`--file` does nothing while the checked-in config is in play**, because its `examine_globs` wins over the CLI filter: `cargo mutants -p bouncycastle-digest -f '**/kmac.rs'` still examines every mutant in the crate. To scope a run to the files you changed, copy `.cargo/mutants.toml` somewhere outside the repo, delete its `examine_globs` block, and pass `--config <copy>`; `-f` then filters as documented. (`--config /dev/null` also works but throws away `skip_calls`, `error_values`, `cap_lints` and the timeout multipliers with it.)
- **Add `--test-workspace true` when a crate's mutants are killed by another crate's tests.** The `core` traits are the case that matters: their default method bodies are exercised from the primitive crates (`digest`, `rng` and others), so a `-p bouncycastle-core` run alone reports them all as missed.
- **Symlink the test data into `/tmp`.** `cargo mutants` copies the tree to `$TMPDIR/cargo-mutants-<dir>-XXXX.tmp/`, `/tmp` on Linux, so the `../../../bc-test-data/...` paths the vector suites use resolve to `/tmp/bc-test-data`. Without `ln -s <path-to>/bc-test-data /tmp/bc-test-data` those tests print their "not found" warning, pass vacuously, and every mutant they would have killed is reported as missed. On macOS `$TMPDIR` is `/var/folders/…/T/`, which the symlink does not reach: run `TMPDIR=/tmp cargo mutants ..`. Use `--jobs 3`, an explicit `--timeout` and an explicit `--build-timeout`: the first mutants of a run build while the other jobs are still cold-building and trip the derived build timeout, and a `core` mutant under `--test-workspace true` rebuilds every crate's tests, so a build-phase `TIMEOUT` is re-tested with `--iterate` before it is counted; note that a mutant which makes a squeeze return no bytes hangs a fill loop for real, so some timeouts are kills rather than false alarms.
- **Builds use the `mutants` cargo profile** (`profile = "mutants"` in `.cargo/mutants.toml`, defined in the root `Cargo.toml`): release optimisation, no LTO, incremental. About 1 s rebuild + 4 s tests per mutant on the ML-DSA modules of `bouncycastle-pqc`. Do not override with `--profile dev` or `--profile release`.
