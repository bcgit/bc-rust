//! Shamir's threshold secret sharing as OASIS SAM Threshold Sharing Schemes Version 1.0 (OASIS
//! Standard, 9 March 2022) specifies it for interoperation: its Threshold Sharing Scheme 1, TSS1.
//!
//! A secret of up to [`MAX_SECRET_LEN`] bytes is split into `n` shares, at most [`MAX_SHARES`],
//! any `m` of which (the threshold) recombine to it, while fewer reveal nothing of it but its
//! length. Each byte of the secret is the constant term of a random polynomial of degree at most
//! `m - 1` over GF(2^8), and a share holds every byte's polynomial evaluated at the share's ID
//! (Section 2.2.1); recombination interpolates the polynomials back at 0 (Section 2.2.2).
//!
//! A share is its one-byte ID followed by one byte per byte of the secret. A split gives its shares
//! the IDs 1 to `n`, in order.
//!
//! The field is GF(2^8) modulo one of the specification's two polynomials, chosen by the type:
//! [`TSS1_011B`] is modulo `x^8 + x^4 + x^3 + x + 1`, AES's, and [`TSS1_011D`] modulo
//! `x^8 + x^4 + x^3 + x^2 + 1`. Shares are recombined with the polynomial they were made with.
//!
//! # Usage Examples
//!
//! ## Splitting a key three ways, any two of which recover it
//!
//! ```
//! # #[cfg(feature = "alloc")] {
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_symmetric::tss1::TSS1_011B;
//! use core::num::NonZeroU8;
//!
//! let key = [0x2bu8; 32];
//! let threshold = NonZeroU8::new(2).unwrap();
//! let n = NonZeroU8::new(3).unwrap();
//!
//! let shares = TSS1_011B::split(&key, threshold, n, &mut HashDRBG_SHA512::new_from_os())?;
//! // Each share is its ID and then 32 bytes.
//! assert_eq!(shares[2][0], 3);
//! assert_eq!(shares[2].len(), 33);
//!
//! // Any two, in any order.
//! let recovered = TSS1_011B::recombine(&[&shares[2], &shares[0]], threshold)?;
//! assert_eq!(&*recovered, &key);
//! # }
//! # Ok::<(), bouncycastle_symmetric::tss1::TSS1Error>(())
//! ```
//!
//! ## Without an allocator
//!
//! The `_out` forms work in the caller's buffers, here wiped on drop by
//! [`Secret`](bouncycastle_utils::secret::Secret).
//!
//! ```
//! use bouncycastle_rng::HashDRBG_SHA512;
//! use bouncycastle_symmetric::tss1::TSS1_011D;
//! use bouncycastle_utils::secret::Secret;
//! use core::num::NonZeroU8;
//!
//! let key = [0x2bu8; 32];
//! let threshold = NonZeroU8::new(3).unwrap();
//!
//! // Five shares of a 32-byte secret.
//! const SHARE_LEN: usize = TSS1_011D::split_out_len(32);
//! let mut shares = Secret::<[[u8; SHARE_LEN]; 5]>::new();
//! let [a, b, c, d, e] = &mut *shares;
//! TSS1_011D::split_out(&key, threshold, &mut HashDRBG_SHA512::new_from_os(), &mut [a, b, c, d, e])?;
//!
//! let mut recovered = Secret::<[u8; 32]>::new();
//! let len = TSS1_011D::recombine_out(&[&shares[4], &shares[1], &shares[2]], threshold, &mut *recovered)?;
//! assert_eq!(&recovered[..len], &key);
//! # Ok::<(), bouncycastle_symmetric::tss1::TSS1Error>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing here allocates but [`TSS1::split`] and [`TSS1::recombine`], which allocate the shares
//! and the secret they return. A split holds one 256-byte block of random coefficients at a time
//! and a recombination the Lagrange coefficients of up to 255 shares, so neither's stack grows
//! with the secret, the threshold or the number of shares. Measured as the deepest frame chain
//! below each call in the release build for x86-64 Linux (return addresses included, the caller's
//! buffers not), over `mem_usage_benches/src/bench_tss1_mem_usage.rs`, on rustc 1.97 nightly,
//! the same for either polynomial:
//!
//! | Call | Stack |
//! |---|---|
//! | `split_out` | 2 440 B |
//! | `recombine_out` | 1 384 B |
//!
//! A split's figure includes the RNG's draws, here HashDRBG_SHA512's, 1 392 B of it. A
//! recombination's is the stack wipe that ends it, which overwrites 1 KiB; the interpolation
//! itself uses 568 B.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **Fewer than the threshold reveal nothing only if the RNG is unpredictable.** The
//!   coefficients are the RNG's; whoever can predict them recovers the secret from `m - 1` shares,
//!   or from none. A split that draws from the RNG refuses one of less than 256 bits of strength,
//!   whatever the secret's length.
//! * **A share carries no integrity.** An altered share, a share of another secret, or a
//!   threshold or polynomial other than the split's, recombines in general to bytes that are not
//!   the secret, with no error. Where that matters, check the secret after recombining it, with a
//!   MAC or a hash kept beside the shares.
//! * **Recombination uses the first `threshold` shares**, so a bad one among them is not outvoted
//!   by good ones after it.
//! * **A threshold of 1 copies the secret into every share**, behind the ID byte. The
//!   specification allows it.
//! * **Shares are secrets.** Any `m` of them are the secret; store and send each accordingly. A
//!   share's ID and its length, one more than the secret's, are not hidden.
//! * **What is wiped is the stack a split or a recombination used and the containers they
//!   return.** Bytes copied out of a share or the secret are the caller's to zeroize, and what an
//!   RNG leaves on the stack it drew on is the RNG's.
//!
//! # The `fips` feature
//!
//! TSS1 is not a FIPS-approved algorithm and has no self-test. It is a service of the FIPS
//! 140-3 module all the same, so with the crate's off-by-default `fips` cargo feature it is
//! behind the module-wide gate (`bouncycastle_digest::integrity::module_gate`): a split or
//! a recombination returns `TSS1Error::SelfTestNotPassed`, a variant only that feature adds,
//! before any check of its arguments and with its buffers zeroized, in the error state, and in a
//! program built with `--cfg bouncycastle_fips_integrity` unless its software integrity test
//! passes.

mod field;
mod scheme;

pub use scheme::*;
