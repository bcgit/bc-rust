//! The parameter sets, the matrix generators and the supporting functions that `pqc::frodokem`
//! and its low-memory counterpart share.
//!
//! This is not an API for callers, and every item in it is `#[doc(hidden)]` or crate-private.
//! What a caller names from here, the FrodoKEM modules re-export. Use one of those modules.
//!
//! A rule for every function here and in the two modules: a sponge that has absorbed a secret
//! is never returned, passed by value or moved into a struct, since a move copies its state,
//! the absorbed bytes still unpermuted in its queue among it, and wipes nothing. It is declared
//! where it is used, absorbs through `&mut`, and is squeezed where it sits with
//! `finish_squeezer`, whose squeezer holds only a reference to it; the sponge is wiped when that
//! local is dropped. A sponge that has absorbed only public data (𝑠𝑒𝑒𝑑A, the public key) may be
//! consumed by `into_squeezer`.

// Names follow the FrodoKEM specification, where for example 'B' and 'b', or 'S' and 's', are
// different things.
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
// The parameter trait's supertrait, which holds the implementation's types, is crate-private.
#![allow(private_bounds)]
// Every index, cast, unwrap and integer operation that could panic or overflow is either written
// so that it cannot or carries an `allow` naming its bound.
#![warn(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

#[doc(hidden)]
pub(crate) mod aux_functions;
#[doc(hidden)]
pub(crate) mod keys;
#[doc(hidden)]
pub(crate) mod matrix_gen;
#[doc(hidden)]
pub(crate) mod params;
#[doc(hidden)]
pub(crate) mod roles;
#[doc(hidden)]
pub(crate) mod service_gate;

use bouncycastle_digest::sha3::SHAKE256;

/// The stack wipe each operation that handles a secret runs under, in both forms. In the standard
/// form (`frodokem`) operations on public values alone (`pk()` and the like) hold none; in the
/// low-memory form (`frodokem_lowmemory`) `pk()` regenerates the public key through a key
/// generation pass that reads S^T, and runs under one. It is declared first in the operation's
/// entry point, which then calls the operation's body, a never-inlined function, so that what the
/// body and its callees leave lies below the entry point's frame and is overwritten when the guard
/// is dropped, after the body has returned. `COUNT` rows of the parameter set (2𝑛 bytes each) and
/// `FIXED` 64-bit words, sized by measurement beside each operation's constants.
pub(crate) use bouncycastle_utils::stack_wipe::WipeStackBelowScaledOnDrop as WipeGuard;

/// 𝑛̅ = 𝑚̅ = 8, the inner dimension of every matrix product, in every parameter set (Table A.1).
pub(crate) const NBAR: usize = 8;

/// 𝑙𝑒𝑛A = 128 bits: the length of 𝑠𝑒𝑒𝑑A, and of 𝑧, in bytes (Table A.1; Section 8.1, step 1).
pub(crate) const SEED_A_LEN: usize = 16;

/// 𝐷 = 16 in every parameter set the FrodoKEM modules implement (Table A.1), so 𝑞 = 2^16 and
/// arithmetic modulo 𝑞 is `u16` wrapping arithmetic.
pub(crate) const D: usize = 16;

/// SHAKE, the XOF of Section 6.2: SHAKE256 for the Level 3 and 5 parameter sets, which are the
/// only ones implemented.
#[allow(clippy::upper_case_acronyms)]
pub(crate) type SHAKE = SHAKE256;
