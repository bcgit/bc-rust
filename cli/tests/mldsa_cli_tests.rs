//! Tests that the `mldsa*` and `hash-mldsa*` subcommands refuse a flag given to an action that
//! does not read it, driving the built `bc-rust` binary as a subprocess with the harness in
//! `common`. The rest of the commands' behaviour is in `test_mldsa.sh`.

mod common;
use common::run_err;

/// The refusal comes before anything is read: none of the files named here exists.
#[test]
fn a_flag_an_action_does_not_read_is_refused() {
    for (args, flag) in [
        (&["mldsa65", "keygen", "--ctxfile", "none"][..], "--ctxfile"),
        (&["mldsa65", "sign-mu", "--ctxfile", "none"], "--ctxfile"),
        (&["mldsa65", "keygen", "--skfile", "none"], "--skfile"),
        (&["mldsa65", "verify", "--skfile", "none"], "--skfile"),
        (&["mldsa65", "compute-mu", "--skfile", "none"], "--skfile"),
        (&["mldsa65", "pk-from-sk", "--pkfile", "none"], "--pkfile"),
        (&["mldsa65", "sign", "--pkfile", "none"], "--pkfile"),
        (&["mldsa65", "sign", "--sigfile", "none"], "--sigfile"),
        (&["mldsa65", "compute-mu", "--sigfile", "none"], "--sigfile"),
        (&["mldsa65", "sign", "--mufile", "none"], "--mufile"),
        (&["mldsa65", "compute-mu", "--mufile", "none"], "--mufile"),
        (&["mldsa65", "verify", "--deterministic"], "--deterministic"),
        (&["mldsa65", "keygen-from-seed", "--deterministic"], "--deterministic"),
        (&["hash-mldsa65", "keygen", "--allow-weak-hash"], "--allow-weak-hash"),
        (&["hash-mldsa65", "check-consistency", "--allow-weak-hash"], "--allow-weak-hash"),
    ] {
        let err = run_err(args, b"");
        assert!(err.contains(&format!("Error: {flag} applies to ")), "{args:?}: {err}");
    }
}
