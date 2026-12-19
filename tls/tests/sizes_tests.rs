//! The sizes of the two connection types, pinned for the crate docs' Memory Usage
//! section, whose 19.1 kB and 2.6 kB are these (a 64-bit target).

use core::mem::size_of;

use bouncycastle_tls::client::ClientConnection;
use bouncycastle_tls::server::ServerConnection;

#[test]
#[cfg(target_pointer_width = "64")]
fn type_sizes() {
    assert_eq!(size_of::<ClientConnection<'_, '_>>(), 19112);
    assert_eq!(size_of::<ServerConnection<'_, '_>>(), 2616);
}
