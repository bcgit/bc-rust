//! How a command fails: it returns a [`CliError`] up to `main`, which reports it and ends the
//! process once the thread that ran the command has finished.
//!
//! `exit` runs no destructors, so a command that ended the process itself would leave its keys,
//! the secret input they were read from, its workers and its DRBG in memory as they stood.
//! Returned instead, the failure drops each of them on the way out, and the containers that wipe
//! themselves (`KeyMaterial`, `Secret`, `SecretVec` and the key types built on them) clear their
//! bytes as they are dropped. That is all it does: copies the library or std made elsewhere (a
//! move's vacated memory, std's stdout buffer, a callee's stack frame) are not reached.
//! `#![deny(clippy::exit)]` in `main.rs` keeps the commands from calling `exit`: `main` does,
//! and clap for a usage error, before any secret is read.

use bouncycastle::core::errors::SymmetricCipherError;

/// Why a command stopped, and what `main` reports for it.
pub(crate) enum CliError {
    /// `Error: <message>` on stderr, and exit status -1 (255 on Unix).
    Error(String),
    /// The text on stderr as it stands, and exit status -1: a verdict that is not worded as an
    /// error (`Signature is invalid.`), or an error that opens with a line break so that it
    /// starts below output already written.
    Verbatim(String),
    /// Stdout's reader has gone away: nothing on stderr, and exit status 0. See
    /// `helpers::write_stdout`.
    BrokenPipe,
    /// What failed has been reported as it happened (each connection of `tls-server` that
    /// failed): nothing more on stderr, and exit status -1.
    Reported,
    /// A FIPS 140-3 self-test has not passed: the message on stderr after `Error: `, and exit
    /// status 3.
    #[cfg(any(feature = "fips", bc_approved_only))]
    SelfTestFailed(String),
}

impl CliError {
    /// Writes the report on stderr and returns the exit status for it.
    pub(crate) fn report(self) -> i32 {
        match self {
            CliError::Error(message) => {
                eprintln!("Error: {message}");
                // A command that needed AES in a process whose `BC_AES_ENGINE` named no engine
                // was given `EngineUnavailable`, which says nothing of the variable; a command
                // that failed otherwise in such a process gets no note.
                let unavailable = SymmetricCipherError::EngineUnavailable;
                if (message.contains(&format!("{unavailable:?}"))
                    || message.contains(&unavailable.to_string()))
                    && let Some(refusal) = bouncycastle::symmetric::aes::engine_refusal()
                {
                    eprintln!("Note: {refusal}");
                }
                -1
            }
            CliError::Verbatim(text) => {
                eprintln!("{text}");
                -1
            }
            CliError::BrokenPipe => 0,
            CliError::Reported => -1,
            #[cfg(any(feature = "fips", bc_approved_only))]
            CliError::SelfTestFailed(message) => {
                eprintln!("Error: {message}");
                3
            }
        }
    }
}
