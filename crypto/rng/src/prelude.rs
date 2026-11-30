//! The traits a caller needs in scope to call this crate's methods, for a glob import:
//! `use bouncycastle_rng::prelude::*;`. It is [`bouncycastle_core::prelude`] and
//! [`SP800_90A_DRBG`](crate::SP800_90A_DRBG), imported as `_`.

pub use bouncycastle_core::prelude::*;

pub use crate::SP800_90A_DRBG as _;
