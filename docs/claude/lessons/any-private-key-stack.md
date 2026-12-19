# Lessons from the AnyPrivateKey stack work (December 2026)

`pkix::operator::AnyPrivateKey` took 121 kB of stack to read a P-256 key (129 kB peak in
`bench_any_private_key_mem_usage`, less its 7.7 kB floor). It held an EC key
under four hashes and an RSA key under eight scheme-and-hash pairs, and that was taken to be
the cause. What the measurements said, as mechanics:

- **Print `size_of` of every variant before blaming one.** The enum was 23.7 kB because an
  expanded ML-DSA-87 key is, not because of eight RSA-4096 keys (14.4 kB). Holding each key
  once left the size where it was under the default features, and its docs had named the wrong
  key.
- **A constructor that reads one of many types holds one of each.** With every `info.key()?`
  inlined into one function, its frame was the sum of the arms, whichever ran: holding the keys
  once made it larger, 129 kB to 149 kB, because the inliner chose differently. What fixed it
  was a never-inlined generic function, instantiated per key type, that reads the key and puts
  it in its place, so the frame exists for the arm
  taken. A by-value final over an enum of signers is the same: `AnyKeySigner::do_final_out`
  had a 5.2 kB frame for its sixteen arms, under every signature, until each arm went through
  a never-inlined `finish`.
- **`Box::new(value)` builds the value in the frame first.** For a value fallibly made it was
  the whole 24 kB, whichever variant. `Box::new_uninit()` and then `Box::write(place, value)`
  allocates first, and the key was then written where it lies: 30.6 kB to under the harness's
  floor. `Option::insert` into a place the caller holds did the same. Both are the
  optimizer's doing, so the harness rows are what keeps them.
- **Massif reports one peak for the run.** A row that loads a key and then signs reports the
  larger, and loading was the larger for every key here before the change and for ML-DSA
  after it. `bench_any_private_key_mem_usage` signs below 512 kB of unused stack and subtracts
  a floor row; run massif with `--peak-inaccuracy=0.0` for that, or the default 1% is 5 kB.
  Massif counts every thread's stack, so loading on another thread does not hide it.
- **A signer that borrows a typed key cannot be re-typed in `pkix`, and is not rebuilt
  there.** `forbid(unsafe_code)` rules out the cast, and hashing in `pkix` and calling the
  algorithm's from-hash function with a typed copy recomposes the signing service (and moved
  the RSASSA-PSS salt draw to the final call). The key hands out its signer under the other
  parameter: `ECDSAPrivateKey::create_signer_with_hash`,
  `RSAPrivateKey::create_signer_with_algorithm`. Inherent methods on the software key, so no
  trait a device implements changes.
- **Compare signatures across the change with a fixed RNG, and pin its draws absolutely.**
  `FixedSeedRNG` made the before and after outputs of every sign row identical, the PSS ones
  included. As a test, comparing with the typed key's signer shows the two agree and nothing
  more once that signer delegates to the method under test: an extra draw passed, on both
  sides alike. So the seed is 251 counting bytes and the tests assert what the RNG gives next
  against the number of bytes the algorithm draws (the salt length, the curve's draw for `k`,
  none), and modexp's compares the signature with `sign_from_hash_with_salt` over the seed's
  first bytes. Checked by adding a draw to each method and to pkix's helper: each failed.
