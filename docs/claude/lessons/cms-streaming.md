# Lessons from the CMS streaming work (December 2026)

`pkix::cms` gained piece-at-a-time writers and readers for signed, enveloped and
authenticated-enveloped data (`cms/stream.rs` and the three `*_stream.rs` files).

- **The readers are sans-io state machines over `asn1::stream::Tokenizer`.** `step(input, eof)`
  returns how much it consumed and an event; the header and trailer TLVs are captured raw
  into caller scratch, wrapped in a SEQUENCE and decoded with a derive struct under
  `Config::BER`. A new content type is a `State` enum and a match over `(state, Seen)` by
  depth; `Scanner`, `Opening` and `Segments` are shared.
- **A worker that borrows its key cannot be handed out with it.** The streaming operator
  traits return an owned stream key (`stream_key`). Reading, the caller makes the worker
  from it: read to `Header`, then key and worker, then the content. Writing, the builder
  puts the key in an `Option` the caller holds and returns the worker, so the key is the
  builder's own.
- **GCM wants its AAD first; AuthEnvelopedData puts authAttrs last.** The reader gives the
  attributes to the worker at the end: `GCMWorker::do_decrypt_final_detached_late_aad_out`
  folds them into GHASH as `hash(A) * H^(blocks of C)` (`Ghash::prepend`). The reader
  captures `authAttrs` with its `[1]` put back to the SET tag, so the scratch holds the AAD
  as one slice, and refuses a length not in DER form. bc-java is the cross-check for
  messages with attributes (`CmsAuthEnvelopedStreamInterop.java`).
- **Signed content is digested by the caller.** The writer and reader pass content through;
  `SignerInfo::verify_digest` and `signer_out` take the digest, so a signer without signed
  attributes, which signs the content itself, has no streaming form.
- **OpenSSL is the BER cross-check:** `openssl cms -stream` writes indefinite lengths and
  `-noindef` DER, and it reads ours. It does not read authenticated attributes it did not
  write.
