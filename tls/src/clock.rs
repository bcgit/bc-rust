//! The time, which this crate, having no `std` of its own, is given by the caller: a
//! verifier validates a path at it, and resumption tells a ticket's age by it.

use bouncycastle_pkix::x509::Time;

/// The caller's clock. A verifier asks it once for each Certificate message, so one that
/// outlives a certificate's validity stops accepting it; a configuration with resumption
/// asks it for the age of a ticket, which is in milliseconds (RFC 9846 Section 4.3.11.1).
///
/// Implemented for every `Fn() -> Time` that is `Sync`, to the second.
///
/// A clock and a verifier are `Sync`, so one of each serves connections on any thread.
/// A configuration that holds a credential is not: its key is a
/// [`PrivateKeyHandle`](bouncycastle_pkix::operator::PrivateKeyHandle), which is not
/// required to be `Sync`, so such a configuration, a server's always, and its connections
/// stay on the thread they were made on.
///
/// # 🚨 Security Considerations 🚨
/// Certificates and tickets are judged by this clock: whoever can set it can have an
/// expired certificate accepted.
pub trait Clock: Sync {
    /// The milliseconds since 1970-01-01T00:00:00Z.
    fn unix_millis(&self) -> u64;
}

impl<F: Fn() -> Time + Sync> Clock for F {
    /// A time before 1970 is taken as 1970.
    fn unix_millis(&self) -> u64 {
        u64::try_from(self().to_unix_seconds()).unwrap_or(0).saturating_mul(1000)
    }
}

/// The calendar time `clock` gives, which a path is validated at. A clock past the year
/// 9999 is taken as that year's last second, the latest time a certificate can name.
pub(crate) fn time_of(clock: &dyn Clock) -> Time {
    Time::from_unix_seconds(clock.unix_millis() / 1000)
        .unwrap_or_else(|_| Time::no_well_defined_expiration())
}

/// The system's clock, as [`std::time::SystemTime`] gives it. One that reads before 1970
/// is taken as 1970.
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

#[cfg(feature = "std")]
impl Clock for SystemClock {
    fn unix_millis(&self) -> u64 {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        u64::try_from(since.unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
    }
}
