//! The traits a caller needs in scope to call this crate's methods, for a glob import:
//! `use bouncycastle_hybrid::prelude::*;`. It is [`bouncycastle_core::prelude`], HPKE's
//! setups and single-shot operations on a key, and the trait of Composite ML-DSA's algorithm
//! markers, whose lengths and identifiers it carries, all imported as `_`.

pub use bouncycastle_core::prelude::*;

pub use crate::hpke::{
    HPKEAuthRecipient as _, HPKEAuthSender as _, HPKERecipient as _, HPKESender as _,
};
pub use crate::mldsa_composite::CompositeMLDSA as _;
