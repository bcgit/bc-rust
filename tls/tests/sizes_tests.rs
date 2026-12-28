//! The sizes of the two connection types, pinned for the crate docs' Memory Usage
//! section, whose 19.0 kB and 2.6 kB are these (a 64-bit target), and 19.3 kB and 2.8 kB
//! (AArch64) or 19.6 kB and 3.1 kB (x86-64) where `bouncycastle-symmetric` has its hardware AES
//! engine, whose AES-GCM keys hold their GHASH powers and CPU proof.

use core::mem::size_of;

use bouncycastle_symmetric::aes::HARDWARE_ENGINE;
use bouncycastle_tls::client::ClientConnection;
use bouncycastle_tls::server::ServerConnection;

#[test]
#[cfg(target_pointer_width = "64")]
fn type_sizes() {
    // Where the build declares the instructions the keys are the `Hardware` engine's; found at
    // run time, they are `Detected`'s, with its tag.
    let declared = cfg!(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            target_arch = "x86_64",
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )
    ));
    let (client, server) = match (HARDWARE_ENGINE, cfg!(target_arch = "x86_64"), declared) {
        (false, _, _) => (19048, 2568),
        (true, false, true) => (19320, 2840),
        (true, false, false) => (19328, 2848),
        (true, true, true) => (19584, 3104),
        (true, true, false) => (19592, 3112),
    };
    assert_eq!(size_of::<ClientConnection<'_, '_>>(), client);
    assert_eq!(size_of::<ServerConnection<'_, '_>>(), server);
}
