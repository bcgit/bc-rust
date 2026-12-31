//! `OwnedKeySigner`'s buffer grows by doubling: a message given an octet at a time is
//! gathered whole in a number of allocations that is the logarithm of its length. The test
//! has a file of its own for the allocator that counts them.
#![cfg(all(feature = "eddsa", feature = "std"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use bouncycastle_pkix::operator::{ContentSigner, OwnedKeySigner};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_rng::DefaultRNG;

thread_local! {
    /// Whether this thread's allocations are being counted.
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call is `System`'s, with the arguments given.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.get() {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn a_message_given_an_octet_at_a_time_is_gathered_in_a_few_buffers() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/eddsa_data/ed25519.der");
    let key = std::fs::read(path).unwrap();
    let info = PrivateKeyInfo::from_der(&key).unwrap();
    let message: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let mut rng = DefaultRNG::default();
    // Ed25519 is deterministic: the signature of the message given whole.
    let whole =
        OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap().sign(&message).unwrap();

    let mut signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    COUNTING.set(true);
    for octet in message.chunks(1) {
        signer.do_update(octet);
    }
    COUNTING.set(false);
    // Fifteen doublings reach 20,000 octets from one.
    let allocations = ALLOCATIONS.load(Ordering::Relaxed);
    assert!((10..=16).contains(&allocations), "{allocations} allocations");

    let mut value = [0u8; 64];
    assert_eq!(signer.do_final_out(&mut value).unwrap(), 64);
    assert_eq!(value[..], whole[..]);
}
