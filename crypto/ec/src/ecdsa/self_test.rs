//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for ECDSA, the status that gates the
//! module's ECDSA services on it, and the pair-wise consistency test on every key pair they
//! generate. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the ECDSA one and nothing else. FIPS 140-3 IG 10.3.A Resolution 10 asks for a CAST
//! of signature generation and of verification, with "the randomization parameter" fixed for a
//! KAT, and for "a deterministic ECDSA digital signature generation CAST"; Note10 asks for both
//! generation CASTs when both methods are offered, as they are here, and by Note9 the one
//! verification CAST covers signatures of either. One curve covers every curve: Note16 ("at a
//! minimum on any one approved modulus or curve size that is supported by the module") and Note17
//! (one NIST-recommended curve "in each of the implemented two types of fields"; every curve here
//! is over a prime field). P-256 with SHA-256 is the smallest pairing in the module.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, the NIST
//! ACVP-Server `gen-val/json-files` (FIPS 186-5 revision) at release v1.1.0.39 (commit
//! `a9496ad1`; the ids change between releases), `internalProjection.json` of:
//!
//! * `ECDSA-SigGen-FIPS186-5`, `tgId` 14 (P-256, SHA2-256), `tcId` 131: signature generation
//!   with the test case's `k`;
//! * `DetECDSA-SigGen-FIPS186-5`, `tgId` 12 (P-256, SHA2-256), `tcId` 111: deterministic
//!   signature generation;
//! * `ECDSA-SigVer-FIPS186-5`, `tgId` 8 (P-256, SHA2-256), `tcId` 54 (`testPassed: true`):
//!   verification;
//! * `ECDSA-SigVer-FIPS186-5`, `tgId` 8, `tcId` 53 (`testPassed: false`, `"reason": "modify s"`):
//!   a signature the verifier must reject. Resolution 10 does not ask for it; without it, a
//!   verifier that accepted everything would pass the self-test.
//!
//! # How the KAT reaches ECDSA before it is available
//!
//! The KAT drives the signer and verifier types an application's keys hand out, through their
//! `SignatureSigner` and `SignatureVerifier` impls, made by crate-private constructors that skip
//! the creation gate; the random-`k` signer is given its `k` instead of drawing one. The keys are
//! decoded, which is not gated. The messages are hashed with SHA-256 from `bouncycastle-digest`,
//! and the deterministic signer keys RFC 6979's HMAC over it, both through that crate's public,
//! gated types, which this crate cannot bypass; so [`self_test`] runs the SHA-256 and HMAC
//! self-tests first if they have not passed, and reports a failure of either as that algorithm's.
//! If another thread puts the module in the error state while the KAT runs, the KAT's next hash
//! or worker call panics; the status is `Failed` either way.
//!
//! # The status and the gate
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answers. A failure, of the self-test or of a pair-wise consistency test,
//! puts the whole module in the error state through `bouncycastle_core::fips::enter_error_state`,
//! for the life of the process.
//!
//! ECDSA is in the module over every curve whose `Curve::FIPS_ECDSA` is set with a hash whose
//! `HMACParams::FIPS_GATED` is (SHA-1 and the SHA-2 and SHA-3 hashes): [`gated`]. For those
//! pairings, signer and verifier creation go through [`require_passed`], and signers and
//! verifiers that exist stop in the error state. Over any other hash (RIPEMD-160, SM3) signing
//! and verifying are not approved services: they do not wait for this self-test, and are behind
//! the module-wide gate instead (`bouncycastle_digest::integrity::module_gate`). Key generation
//! and the public key do not use the hash, and `ECDSAPrivateKey::with_hash` re-pairs what they
//! return with any hash, so they go through [`require_passed`] on every such curve whatever the
//! hash: [`key_gated`].
//!
//! # The pair-wise consistency test
//!
//! IG 10.3.A Additional Comment 1: "a pairwise consistency test (PCT) shall be conducted for every
//! generated public and private key pair for the applicable approved algorithm (per ISO/IEC
//! 19790:2012 Section 7.10.3.3)", "consistent with the intended use of the keys" when that is
//! known. An ECDSA key pair is a signing pair, so the test signs a fixed message under the new
//! private key, deterministically so that no RNG is drawn from, and verifies the signature under
//! the new public key ([`pairwise_consistency_test`]), before key generation returns the pair.
//! It hashes with the SHA-2 hash of the curve's strength, not the hash the key is paired with,
//! which need not be approved (`signs_and_verifies`).

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    error_state, opaque,
};
use bouncycastle_core::traits::{PrivateKey, PublicKey, SignatureSigner, SignatureVerifier};
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::sha2::{SHA256, sha256_self_test, sha256_self_test_status};

use crate::P256;
use crate::curve::{Curve, private_key_from_be_bytes};
use crate::ecdsa::ecdsa::{
    ECDSACurve, ECDSAHash, ECDSASigner, ECDSAVerifier, ECDetDSASigner, signs_and_verifies,
};
use crate::ecdsa::keys::{ECDSAPrivateKey, ECDSAPublicKey};

/// The ECDSA self-test status. Only [`self_test`] runs it, so only the ECDSA KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::ECDSA);

/// A signature generated with a given `k`.
#[derive(Clone, Copy)]
struct SigGenKat {
    d: [u8; 32],
    k: [u8; 32],
    msg: [u8; 128],
    sig: [u8; 64],
}

/// A deterministic signature.
#[derive(Clone, Copy)]
struct DetSigGenKat {
    d: [u8; 32],
    msg: [u8; 128],
    sig: [u8; 64],
}

/// A public key, a message and a signature for the verifier: one it accepts, or one it rejects.
#[derive(Clone, Copy)]
struct SigVerKat {
    qx: [u8; 32],
    qy: [u8; 32],
    msg: [u8; 128],
    sig: [u8; 64],
}

/// The four known answers.
#[derive(Clone, Copy)]
struct Kat {
    siggen: SigGenKat,
    det_siggen: DetSigGenKat,
    /// A signature that verifies.
    sigver: SigVerKat,
    /// A signature that does not.
    sigver_reject: SigVerKat,
}

/// The ECDSA known answers.
const KAT: Kat =
    Kat { siggen: SIGGEN, det_siggen: DET_SIGGEN, sigver: SIGVER, sigver_reject: SIGVER_REJECT };

const SIGGEN: SigGenKat = SigGenKat {
    d: [
        0xa8, 0x8c, 0x7a, 0x12, 0xe6, 0xcd, 0x3e, 0xc1, //
        0x46, 0x7e, 0x96, 0xdf, 0xd2, 0x30, 0xd6, 0x54, //
        0xf7, 0x86, 0xfa, 0x72, 0xef, 0xa4, 0x3c, 0xa9, //
        0x63, 0x2b, 0x8d, 0xe5, 0xbd, 0x24, 0x5c, 0xc3,
    ],
    k: [
        0x48, 0xfa, 0x4b, 0x5e, 0x8b, 0xb9, 0x17, 0x97, //
        0x3c, 0x25, 0xa0, 0xad, 0xa4, 0x1f, 0x33, 0x82, //
        0x1f, 0x68, 0xb6, 0x50, 0x56, 0x8e, 0xb1, 0x44, //
        0xbe, 0x59, 0x60, 0xda, 0x1c, 0x75, 0x6a, 0xba,
    ],
    msg: [
        0x4f, 0x1b, 0x2a, 0xba, 0x5d, 0x95, 0x2e, 0x43, //
        0x4d, 0x26, 0xb9, 0x01, 0x5c, 0xb1, 0x7f, 0xb4, //
        0xff, 0xeb, 0xd0, 0xcc, 0x7a, 0x94, 0x20, 0xf1, //
        0x91, 0x5d, 0xb0, 0xa2, 0x98, 0xfd, 0x92, 0x50, //
        0x92, 0xcd, 0x66, 0xc3, 0xd6, 0x55, 0x6b, 0x30, //
        0xdc, 0xa4, 0xc1, 0x55, 0x92, 0x47, 0xdc, 0xb2, //
        0x2d, 0xbf, 0xd7, 0x8f, 0xc9, 0xff, 0xb4, 0xb5, //
        0xdf, 0x01, 0x10, 0xc8, 0xc5, 0x0b, 0xe7, 0x0f, //
        0x7b, 0x4c, 0x48, 0x39, 0x64, 0xad, 0x74, 0xd6, //
        0x7b, 0x99, 0xcc, 0x2f, 0x4a, 0x00, 0xf2, 0xa1, //
        0x25, 0x75, 0xae, 0x80, 0x0c, 0x0e, 0x9c, 0xda, //
        0x06, 0xcb, 0x71, 0x4a, 0x2c, 0xe6, 0xca, 0xa9, //
        0xd3, 0x0b, 0x55, 0x85, 0xe8, 0x02, 0x28, 0xdc, //
        0x3f, 0xe3, 0x9d, 0x66, 0xda, 0xbb, 0x80, 0x50, //
        0x4b, 0x3c, 0xaf, 0x90, 0xb4, 0xbb, 0x1b, 0xd1, //
        0xd2, 0x30, 0x3b, 0x8d, 0x89, 0xb3, 0xba, 0x18,
    ],
    sig: [
        0x64, 0x2a, 0x2f, 0xea, 0x3f, 0xe1, 0xea, 0x23, //
        0xab, 0x69, 0x9e, 0x5e, 0xd5, 0x56, 0x8d, 0x08, //
        0x33, 0xb4, 0xce, 0xf5, 0x96, 0x76, 0x46, 0x28, //
        0xaf, 0x9c, 0x47, 0xe2, 0x3c, 0x0b, 0x40, 0x0b, //
        0x3b, 0xe6, 0x82, 0xf2, 0x65, 0xae, 0x3d, 0xb0, //
        0xd5, 0x95, 0x12, 0x8f, 0x35, 0xaf, 0x41, 0xbc, //
        0x63, 0xcb, 0x0f, 0xc4, 0xd0, 0x67, 0xce, 0xfd, //
        0xec, 0x95, 0x68, 0x7a, 0xc2, 0xb3, 0xb5, 0xaf,
    ],
};

/// ACVP `DetECDSA-SigGen-FIPS186-5`, `tgId` 12 (P-256, SHA2-256), `tcId` 111: `d`, `message`,
/// `r || s`.
const DET_SIGGEN: DetSigGenKat = DetSigGenKat {
    d: [
        0xf6, 0x9a, 0x77, 0xb5, 0x6c, 0xaf, 0x23, 0x43, //
        0x68, 0xdf, 0x0d, 0x69, 0xf9, 0x6c, 0xf0, 0x4f, //
        0x43, 0x5f, 0x96, 0x7f, 0xf3, 0x9e, 0x28, 0x37, //
        0x1c, 0x6f, 0xe7, 0xa8, 0x14, 0x6b, 0x86, 0x5d,
    ],
    msg: [
        0x0c, 0xce, 0x12, 0xcc, 0xf2, 0xf1, 0x7b, 0xda, //
        0x8c, 0x11, 0x92, 0xf4, 0x55, 0x7a, 0x84, 0x10, //
        0xfd, 0x65, 0xfa, 0x8d, 0xca, 0x17, 0x4b, 0xb5, //
        0x7c, 0x9b, 0x2a, 0x1e, 0x29, 0x59, 0x7b, 0x6a, //
        0x44, 0xad, 0x05, 0x5d, 0x23, 0xab, 0xa4, 0x92, //
        0x8b, 0x72, 0xc6, 0x7a, 0x3e, 0x00, 0x93, 0xbc, //
        0x36, 0x86, 0xf6, 0x8d, 0xe6, 0xce, 0xe2, 0x12, //
        0x2c, 0x35, 0x77, 0x96, 0x84, 0x07, 0x4c, 0x53, //
        0x8c, 0xd1, 0xf5, 0xe8, 0x36, 0xba, 0x96, 0xf4, //
        0xf3, 0xe0, 0x5c, 0xac, 0x29, 0x77, 0xeb, 0xf3, //
        0x32, 0xae, 0x25, 0x76, 0xac, 0x08, 0x3c, 0x3a, //
        0x96, 0x3c, 0x18, 0xba, 0x9f, 0x98, 0x72, 0xe7, //
        0x1e, 0xf0, 0xf2, 0x29, 0xf4, 0xc6, 0x6a, 0x5c, //
        0xfc, 0xa3, 0x95, 0x22, 0x08, 0x78, 0x4e, 0x44, //
        0xef, 0x17, 0x2f, 0xf7, 0xee, 0x6b, 0x43, 0x7e, //
        0xfb, 0xe9, 0xaf, 0xa1, 0x16, 0x93, 0x97, 0x89,
    ],
    sig: [
        0x46, 0xae, 0xb4, 0x00, 0x43, 0xea, 0xf1, 0x6d, //
        0xf4, 0x63, 0x89, 0x4f, 0xc8, 0xd3, 0x16, 0x18, //
        0x37, 0x93, 0x0a, 0xfb, 0xd6, 0x21, 0x51, 0x9f, //
        0x51, 0xd0, 0x2d, 0x5a, 0x28, 0x01, 0x2d, 0xf6, //
        0x62, 0x55, 0xbe, 0x75, 0x5f, 0xcf, 0x2e, 0x6d, //
        0xd4, 0xb7, 0x18, 0x71, 0x58, 0xdc, 0x62, 0x53, //
        0xdd, 0xe3, 0x6e, 0x81, 0xdc, 0x11, 0x4e, 0x09, //
        0xe6, 0xf6, 0xed, 0x77, 0x8a, 0xcb, 0x21, 0x28,
    ],
};

/// ACVP `ECDSA-SigVer-FIPS186-5`, `tgId` 8 (P-256, SHA2-256), `tcId` 54 (`testPassed: true`):
/// `qx`, `qy`, `message`, `r || s`.
const SIGVER: SigVerKat = SigVerKat {
    qx: [
        0x93, 0x16, 0x7a, 0x15, 0x67, 0xdf, 0xa2, 0x11, //
        0xc1, 0x08, 0x29, 0x91, 0x91, 0x13, 0xea, 0xb9, //
        0x25, 0x91, 0xce, 0x6d, 0x01, 0xca, 0x9d, 0x75, //
        0x28, 0x3a, 0x66, 0x20, 0x6c, 0xd5, 0xca, 0x0d,
    ],
    qy: [
        0xd6, 0x47, 0xda, 0x83, 0xc2, 0x55, 0x92, 0xc0, //
        0x33, 0x32, 0xdc, 0x2a, 0x05, 0x7e, 0x1e, 0xf6, //
        0x1e, 0xae, 0xd7, 0x7f, 0xa4, 0x13, 0x27, 0x5b, //
        0xee, 0xe0, 0x34, 0x51, 0x2f, 0x31, 0xc9, 0x7d,
    ],
    msg: [
        0xcf, 0x98, 0x38, 0xb2, 0xe0, 0xe9, 0x45, 0x84, //
        0xcf, 0xb7, 0xed, 0xb8, 0x6a, 0xf4, 0xea, 0x09, //
        0x45, 0x8f, 0xfd, 0xd8, 0x1c, 0x02, 0x4e, 0x54, //
        0xfe, 0x78, 0x99, 0xba, 0xbb, 0x52, 0x97, 0x77, //
        0x23, 0xfc, 0x7f, 0x04, 0x11, 0x85, 0x28, 0xa7, //
        0xfb, 0x83, 0x0a, 0xf2, 0x05, 0x78, 0x61, 0x68, //
        0x45, 0x8d, 0x85, 0xba, 0xcc, 0x0d, 0xf7, 0x4f, //
        0x9d, 0x49, 0x38, 0x09, 0x90, 0x41, 0x07, 0xd9, //
        0xaa, 0xf2, 0x30, 0xcc, 0x5c, 0x2f, 0x97, 0xca, //
        0x49, 0xc9, 0xe5, 0x14, 0x51, 0xeb, 0x9d, 0x36, //
        0x81, 0x29, 0xfb, 0xc3, 0x2c, 0x41, 0x6a, 0x53, //
        0xc9, 0xdc, 0x33, 0xa8, 0x50, 0x71, 0x70, 0xe1, //
        0x97, 0x5c, 0xde, 0xa2, 0xae, 0xe3, 0x92, 0x40, //
        0x51, 0xb2, 0xfb, 0x36, 0x60, 0xc0, 0x2b, 0xd1, //
        0xf1, 0x88, 0x7a, 0x01, 0x22, 0x9f, 0x36, 0x88, //
        0x95, 0xdf, 0xb0, 0xef, 0x6f, 0xe8, 0x7d, 0x44,
    ],
    sig: [
        0x8f, 0x3c, 0x09, 0x1e, 0xec, 0x05, 0xde, 0xec, //
        0xa8, 0x1c, 0xd5, 0xe4, 0x2a, 0xa7, 0x36, 0x57, //
        0x36, 0x01, 0x1c, 0x41, 0xfd, 0xda, 0x8b, 0x4c, //
        0x99, 0x73, 0x96, 0x26, 0x45, 0xae, 0x59, 0xbf, //
        0x59, 0x7b, 0x95, 0x06, 0x8c, 0x79, 0xb5, 0xc6, //
        0xef, 0x76, 0x3e, 0xea, 0x19, 0x83, 0x6a, 0x3a, //
        0x64, 0x78, 0x10, 0x1b, 0x3f, 0xea, 0x1c, 0x08, //
        0x11, 0x84, 0x5f, 0x73, 0x66, 0x38, 0x7d, 0x65,
    ],
};

/// ACVP `ECDSA-SigVer-FIPS186-5`, `tgId` 8 (P-256, SHA2-256), `tcId` 53
/// (`testPassed: false`, `"reason": "modify s"`): `qx`, `qy`, `message`, `r || s`. The key is a
/// point on the curve and `r` and `s` are in `[1, n-1]`, so it is the verification equation that
/// rejects the signature.
const SIGVER_REJECT: SigVerKat = SigVerKat {
    qx: [
        0xa1, 0xf3, 0x94, 0x01, 0x9a, 0x36, 0x95, 0x73, //
        0xc5, 0x30, 0x60, 0x0b, 0x7b, 0x3e, 0x85, 0x9b, //
        0x73, 0x49, 0x8d, 0xb0, 0xae, 0x94, 0x21, 0x13, //
        0x7d, 0x49, 0xb5, 0xe6, 0x7a, 0x17, 0xdc, 0x20,
    ],
    qy: [
        0x22, 0xdd, 0x01, 0x6d, 0x7b, 0x5b, 0xdf, 0xf5, //
        0x4a, 0x75, 0xbd, 0x9a, 0xc0, 0x59, 0xaa, 0x1c, //
        0xf2, 0xe7, 0x63, 0x6c, 0x44, 0x70, 0x80, 0x0b, //
        0x28, 0x7f, 0xe1, 0xee, 0xc8, 0xc1, 0x06, 0xea,
    ],
    msg: [
        0x7a, 0x4b, 0x05, 0x4d, 0x3f, 0x49, 0x1f, 0x7d, //
        0xb0, 0x94, 0xed, 0x93, 0xf8, 0x63, 0x49, 0xc0, //
        0x32, 0xff, 0xe4, 0x77, 0x9a, 0x92, 0x85, 0x8c, //
        0xb1, 0x85, 0x27, 0x42, 0x87, 0xa1, 0xda, 0x0f, //
        0xb9, 0x08, 0x75, 0xe8, 0xf4, 0xc1, 0xd6, 0xbf, //
        0x10, 0xaa, 0xf8, 0x20, 0x82, 0xb2, 0xa5, 0x48, //
        0x52, 0x5f, 0x01, 0xb4, 0xce, 0xc1, 0x6c, 0xef, //
        0x33, 0xf9, 0x0f, 0x16, 0x09, 0x30, 0x27, 0xa8, //
        0xb4, 0x6f, 0x46, 0x9e, 0xac, 0x9b, 0x20, 0x34, //
        0xb4, 0xb3, 0x38, 0x06, 0x81, 0xb9, 0x85, 0xc0, //
        0x9c, 0x31, 0x72, 0xaf, 0x4a, 0x8e, 0x7e, 0xff, //
        0xa6, 0x21, 0x83, 0x14, 0xf6, 0x8a, 0x73, 0x49, //
        0xb1, 0x7a, 0xd9, 0x08, 0x73, 0x41, 0x79, 0xc4, //
        0x0f, 0x4c, 0x43, 0x4d, 0xc1, 0x13, 0x10, 0xb7, //
        0x0e, 0x05, 0xa1, 0x7c, 0x79, 0xd8, 0x22, 0x8d, //
        0x78, 0xb9, 0xdf, 0x25, 0x60, 0x2f, 0x80, 0xf7,
    ],
    sig: [
        0x59, 0x4e, 0x22, 0x3c, 0x43, 0x8d, 0xad, 0x6e, //
        0x92, 0xfb, 0x5c, 0x9f, 0x40, 0x3b, 0x6e, 0xef, //
        0x5d, 0xda, 0xf9, 0xce, 0x33, 0xd3, 0x8f, 0xc8, //
        0x00, 0xff, 0x9f, 0x5c, 0x37, 0x3c, 0x4e, 0xec, //
        0xf4, 0x0e, 0xa0, 0x3c, 0xf2, 0x58, 0x63, 0xcc, //
        0x69, 0x70, 0x4d, 0xc8, 0x58, 0x86, 0x0b, 0x5e, //
        0x6c, 0x82, 0xa9, 0x03, 0xc5, 0x81, 0xd1, 0x50, //
        0x10, 0xd9, 0xf6, 0xdf, 0x33, 0xbd, 0x72, 0x63,
    ],
};

/// The message the pair-wise consistency test signs; any message would do.
const PCT_MESSAGE: &[u8] = b"bouncycastle-ec ECDSA pair-wise consistency test";

/// The answers [`self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="ecdsa"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the fixed-`k` signature is
/// wrong, so that the self-test fails as it would on a fault in the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "ecdsa"))]
const SELF_TEST_KAT: Kat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "ecdsa")]
const SELF_TEST_KAT: Kat = {
    let mut kat = KAT;
    kat.siggen.sig[0] ^= 0x01;
    kat
};

/// Runs the ECDSA self-test: P-256 with SHA-256, signature generation with a fixed `k`,
/// deterministic signature generation and verification, each against a compiled-in known answer,
/// and the verification of a compiled-in signature that must be rejected,
/// after the SHA-256 and HMAC self-tests if those have not passed. If it has not run when ECDSA is
/// first used in the module, that use runs it. It may be run again at any time; once it has
/// passed, ECDSA stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-256 or HMAC self-test's error, naming that algorithm, if it had not passed and
///   fails now. The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if a signature differs or does not verify, or the
///   one that must be rejected is accepted. The module
///   is then in the error state, and every self-tested algorithm in [`SelfTestStatus::Failed`],
///   until the program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the ECDSA self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs; see the module docs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_ec::ecdsa::{self_test, self_test_status};
///
/// self_test().expect("the ECDSA self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The KAT's hashes and HMACs go through their own gates, which would run their self-tests on
    // first use too, but panic inside this KAT if one failed. Run first, a failure is an error
    // naming its algorithm. In the error state the cell refuses by itself, naming ECDSA.
    if error_state().is_none() {
        if sha256_self_test_status() != SelfTestStatus::Passed {
            sha256_self_test()?;
        }
        if bouncycastle_digest::hmac::self_test_status() != SelfTestStatus::Passed {
            bouncycastle_digest::hmac::self_test()?;
        }
    }
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&SELF_TEST_KAT)))
}

/// Where the ECDSA self-test stands. ECDSA in the module can be used only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only ECDSA.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// Whether ECDSA over `C` with `H` is in the module, and so gated: an approved or allowed curve
/// (`Curve::FIPS_ECDSA`) with a hash whose HMAC is gated (`HMACParams::FIPS_GATED`: SHA-1 and the
/// SHA-2 and SHA-3 hashes), as FIPS 140-3 IG C.A requirement a asks of the allowed curves (quoted
/// in the `bouncycastle_fips::approved` module docs). SHA-1 is approved here for verification
/// only, as legacy use (SP 800-131A Rev. 2 Section 9).
pub(crate) const fn gated<C: Curve, H: HMACParams>() -> bool {
    C::FIPS_ECDSA && H::FIPS_GATED
}

/// Whether key generation and the public key over `C` are gated: on every curve in the module
/// (`Curve::FIPS_ECDSA`), whatever the hash. Neither service uses the hash, and
/// `ECDSAPrivateKey::with_hash` and `ECDSAPublicKey::with_hash` re-pair a key made with a hash
/// outside the module into a pairing inside it, so [`gated`] here would let the module's keys be
/// made before the self-test has passed or in the error state.
// An equivalent mutant at `true`, as `pct_required`'s is.
pub(crate) const fn key_gated<C: Curve>() -> bool {
    C::FIPS_ECDSA
}

/// Whether a key pair generated over `C` passes the pair-wise consistency test: on every curve in
/// the module (`Curve::FIPS_ECDSA`), whatever the hash, because
/// `ECDSAPrivateKey::with_hash` re-pairs a key generated with a hash outside the module into a
/// pairing inside it.
// Every curve ECDSA is offered on (`ECDSACurve`) sets `FIPS_ECDSA`, and `CurveSM2`, which does
// not, has no ECDSA key, so `cargo mutants`' `true` for this body is an equivalent mutant; the
// function keeps a curve added outside the module out of the test.
pub(crate) const fn pct_required<C: Curve>() -> bool {
    C::FIPS_ECDSA
}

/// The gate of every ECDSA service of the module (key generation, the public key, signer and
/// verifier creation). It admits only in `Passed`. On first use (`NotRun`) it runs the self-test
/// itself, and while another thread's first run is in progress (`Running`) it waits for that
/// run; either way it then admits or refuses on the result. `Failed`, and the module error
/// state, refuse without running anything. The KAT's workers do not come through here, so the run
/// this starts never re-enters it.
pub(crate) fn require_passed() -> Result<(), SignatureError> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => {
            bouncycastle_digest::integrity::module_gate().map_err(SignatureError::SelfTestNotPassed)
        }
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => bouncycastle_digest::integrity::module_gate()
                .map_err(SignatureError::SelfTestNotPassed),
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(SignatureError::SelfTestNotPassed(e.status())),
        },
        SelfTestStatus::Failed => Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed)),
    }
}

/// The pair-wise consistency test on a key pair key generation has just made: `Ok` if a
/// deterministic signature of [`PCT_MESSAGE`] under `sk` verifies under `pk`. Otherwise the
/// module enters the error state, naming ECDSA, and the pair must not be used.
pub(crate) fn pairwise_consistency_test<C: ECDSACurve, H: ECDSAHash>(
    sk: &ECDSAPrivateKey<C, H>,
    pk: &ECDSAPublicKey<C, H>,
) -> Result<(), SignatureError> {
    if signs_and_verifies(sk, pk, PCT_MESSAGE) {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::ECDSA);
        Err(SignatureError::ConsistencyCheckFailed)
    }
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    siggen_matches(&kat.siggen)
        && det_siggen_matches(&kat.det_siggen)
        && sigver_accepts(&kat.sigver)
        && sigver_rejects(&kat.sigver_reject)
}

type P256Sk = ECDSAPrivateKey<P256, SHA256>;
type P256Pk = ECDSAPublicKey<P256, SHA256>;

/// FIPS 186-5 Section 6.4.1 with the given `k`: the signature of `kat.msg` is `kat.sig`.
fn siggen_matches(kat: &SigGenKat) -> bool {
    let Ok(sk) = P256Sk::from_bytes(&kat.d) else {
        return false;
    };
    let Some(k) = private_key_from_be_bytes::<P256, _>(&kat.k, |k| Some(k.clone()), || None) else {
        return false;
    };
    let mut signer = ECDSASigner::with_k_ungated(&sk, k);
    signer.do_update(&kat.msg);
    matches!(signer.do_final(), Ok(sig) if sig == kat.sig)
}

/// FIPS 186-5 Section 6.4.1 with `k` from Appendix A.3.3: the signature of `kat.msg` is
/// `kat.sig`.
fn det_siggen_matches(kat: &DetSigGenKat) -> bool {
    let Ok(sk) = P256Sk::from_bytes(&kat.d) else {
        return false;
    };
    let mut signer = ECDetDSASigner::new_ungated(&sk);
    signer.do_update(&kat.msg);
    matches!(signer.do_final(), Ok(sig) if sig == kat.sig)
}

/// FIPS 186-5 Section 6.4.2: `kat.sig` verifies over `kat.msg` under the uncompressed public key
/// `04 || qx || qy`.
fn sigver_accepts(kat: &SigVerKat) -> bool {
    sigver(kat) == Some(Ok(()))
}

/// FIPS 186-5 Section 6.4.2: `kat.sig` is rejected over `kat.msg` under the uncompressed public
/// key `04 || qx || qy`, by the verifier, as a signature that does not verify. Not
/// `!sigver_accepts`: a key that does not decode never reaches the verifier, so its refusal is no
/// rejection, and would let a verifier that accepts everything pass.
fn sigver_rejects(kat: &SigVerKat) -> bool {
    sigver(kat) == Some(Err(SignatureError::SignatureVerificationFailed))
}

/// What the verifier says of `kat.sig` over `kat.msg` under the uncompressed public key
/// `04 || qx || qy`, or `None` if that is not a public key.
fn sigver(kat: &SigVerKat) -> Option<Result<(), SignatureError>> {
    let mut encoded = [0x04u8; 65];
    encoded[1..33].copy_from_slice(&kat.qx);
    encoded[33..].copy_from_slice(&kat.qy);
    let pk = P256Pk::from_bytes(&encoded).ok()?;
    let mut verifier = ECDSAVerifier::new_ungated(&pk);
    verifier.do_update(&kat.msg);
    Some(verifier.do_verify_final(&kat.sig))
}

// None of these tests fails STATUS or enters the module error state, which are process-global and
// shared with every other unit test of the crate, except in a child process: a failed pair-wise
// consistency test enters the error state, and only the crate can hand key generation's last
// step a pair that does not belong together, so the last test re-runs this test binary for the
// `#[ignore]`d one after it. The status, the gates and the error state are otherwise tested by the
// `ecdsa_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::ecdsa::keys::{accept_generated, keygen, keygen_tested};
    use bouncycastle_core::errors::HashError;
    use bouncycastle_core::key_material::KeyMaterial;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::FinishToken;
    use bouncycastle_digest::sm3::SM3;
    use bouncycastle_rng::HashDRBG_SHA512;
    use std::string::String;

    #[test]
    fn the_known_answers_pass() {
        assert!(kat_matches(&KAT));
    }

    // Each check rejects a flipped bit in every byte of its vector, so no byte is dead weight, and
    // `kat_matches` fails if any one of them does.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..32 + 32 + 128 + 64 {
            let mut bad = KAT;
            flip(
                &mut [
                    &mut bad.siggen.d, &mut bad.siggen.k, &mut bad.siggen.msg, &mut bad.siggen.sig,
                ],
                i,
            );
            assert!(!siggen_matches(&bad.siggen), "SigGen byte {i}");
            assert!(!kat_matches(&bad), "SigGen byte {i}");
        }
        for i in 0..32 + 128 + 64 {
            let mut bad = KAT;
            flip(&mut [&mut bad.det_siggen.d, &mut bad.det_siggen.msg, &mut bad.det_siggen.sig], i);
            assert!(!det_siggen_matches(&bad.det_siggen), "DetSigGen byte {i}");
            assert!(!kat_matches(&bad), "DetSigGen byte {i}");
        }
        for i in 0..32 + 32 + 128 + 64 {
            let mut bad = KAT;
            flip(
                &mut [
                    &mut bad.sigver.qx, &mut bad.sigver.qy, &mut bad.sigver.msg,
                    &mut bad.sigver.sig,
                ],
                i,
            );
            assert!(!sigver_accepts(&bad.sigver), "SigVer byte {i}");
            assert!(!kat_matches(&bad), "SigVer byte {i}");
        }
    }

    // The signature that must be rejected: a flipped byte of it is still rejected, so the test
    // above cannot show that the check is live. A signature that verifies in its place fails the
    // KAT, as a verifier that accepts everything would.
    #[test]
    fn an_accepted_signature_in_the_rejected_slot_fails() {
        assert!(sigver_rejects(&KAT.sigver_reject));
        assert!(!sigver_accepts(&KAT.sigver_reject));
        assert!(!sigver_rejects(&KAT.sigver));
        let mut bad = KAT;
        bad.sigver_reject = KAT.sigver;
        assert!(!kat_matches(&bad));
    }

    // Only the verifier's own rejection counts: a key that does not decode never reaches it.
    #[test]
    fn a_key_that_does_not_decode_is_no_rejection() {
        let mut bad = KAT;
        bad.sigver_reject.qx[31] ^= 1;
        assert_eq!(sigver(&bad.sigver_reject), None, "not a point on the curve");
        assert!(!sigver_rejects(&bad.sigver_reject));
        assert!(!kat_matches(&bad));
    }

    // The pair-wise consistency test accepts a pair that belongs together and rejects one that
    // does not, on the smallest and the largest curve.
    #[test]
    fn the_consistency_check_tells_pairs_apart() {
        let sk = P256Sk::from_bytes(&KAT.siggen.d).unwrap();
        let other = P256Sk::from_bytes(&KAT.det_siggen.d).unwrap();
        let pk = sk.pub_key_ungated().unwrap();
        assert!(signs_and_verifies(&sk, &pk, PCT_MESSAGE));
        assert!(!signs_and_verifies(&other, &pk, PCT_MESSAGE));
        type P521Sk = ECDSAPrivateKey<crate::P521, bouncycastle_digest::sha2::SHA512>;
        // Below the order, whose top byte is 0x01.
        let sk = P521Sk::from_bytes(&[1u8; 66]).unwrap();
        let other = P521Sk::from_bytes(&[[0x01; 33], [0x02; 33]].concat()).unwrap();
        let pk = sk.pub_key_ungated().unwrap();
        assert!(signs_and_verifies(&sk, &pk, PCT_MESSAGE));
        assert!(!signs_and_verifies(&other, &pk, PCT_MESSAGE));
    }

    // A pair generated with a hash outside the module still passes the consistency test, which
    // hands back the public key it checked; `with_hash` could re-pair the key with SHA-256. Its
    // gate runs the self-test, which moves STATUS only to `Passed`, where no other test of this
    // binary is affected.
    #[test]
    fn key_generation_with_a_hash_outside_the_module_runs_the_pct() {
        let mut rng = HashDRBG_SHA512::new_from_os();
        let mut sk = ECDSAPrivateKey::<P256, SM3>::zeroized();
        let tested = keygen_tested(&mut rng, &mut sk).unwrap();
        assert_eq!(tested, Some(sk.pub_key_ungated().unwrap()), "the test ran on this pair");
        let (pk, sk) = keygen::<P256, SM3>(&mut rng).unwrap();
        assert_eq!(pk, sk.pub_key_ungated().unwrap());
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "ecdsa::self_test::tests::child_a_failed_pct_enters_the_error_state",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    /// Run by [`a_failed_pct_in_key_generation_enters_the_error_state`] in a process of its own.
    #[test]
    #[ignore = "enters the process-wide error state; run in its own process by the test above"]
    fn child_a_failed_pct_enters_the_error_state() {
        let mut rng = HashDRBG_SHA512::new_from_os();
        let (pk, _) = keygen::<P256, SHA256>(&mut rng).unwrap();
        // Key generation's last step, handed the new public key with another key's scalar.
        let mut other = P256Sk::from_bytes(&KAT.siggen.d).unwrap();
        assert_eq!(accept_generated(&mut other, &pk), Err(SignatureError::ConsistencyCheckFailed));
        assert!(other == P256Sk::zeroized(), "the refused key is zeroized");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::ECDSA));
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(
            keygen::<P256, SHA256>(&mut rng).err(),
            Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
        );
    }

    /// A hash a key can be paired with and nothing may use: making one panics.
    #[derive(Clone)]
    struct Unused;

    impl Default for Unused {
        fn default() -> Self {
            panic!("the hash the key is paired with was made")
        }
    }

    impl bouncycastle_core::traits::Algorithm for Unused {
        const ALG_NAME: &'static str = "Unused";
        const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
    }

    impl bouncycastle_core::traits::HashAlgParams for Unused {
        const OUTPUT_LEN: usize = 32;
        const BLOCK_LEN: usize = 64;
    }

    impl bouncycastle_core::traits::Hash for Unused {
        fn block_bitlen(&self) -> usize {
            512
        }

        fn output_len(&self) -> usize {
            32
        }

        fn do_update(&mut self, _data: &[u8]) {
            panic!("the hash the key is paired with was updated")
        }

        fn finish_into(&mut self, _token: &FinishToken, _output: &mut [u8]) -> usize {
            panic!("the hash the key is paired with was finished")
        }

        fn finish_partial_bits_into(
            &mut self,
            _token: &FinishToken,
            _partial_byte: u8,
            _num_bits: usize,
            _output: &mut [u8],
        ) -> Result<usize, HashError> {
            panic!("the hash the key is paired with was finished")
        }
    }

    impl bouncycastle_core::traits::HashOneShot for Unused {}

    impl HMACParams for Unused {
        type MACKey = KeyMaterial<32>;
        const HMAC_ALG_NAME: &'static str = "HMAC-Unused";
        const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
        const HMAC_OID: &'static [u32] = &[];
        const HMAC_OID_DER: &'static [u8] = &[];
    }

    // The consistency test does not hash with the hash the keys are paired with, on a curve of
    // each of its three hashes: it tells pairs apart over one that panics when it is made.
    #[test]
    fn the_consistency_check_does_not_use_the_paired_hash() {
        fn check<C: ECDSACurve<ScalarBytes = [u8; N]>, const N: usize>() {
            let sk = ECDSAPrivateKey::<C, Unused>::from_bytes(&[1u8; N]).unwrap();
            let mut d = [1u8; N];
            d[N - 1] = 2;
            let other = ECDSAPrivateKey::<C, Unused>::from_bytes(&d).unwrap();
            let pk = sk.pub_key_ungated().unwrap();
            assert!(signs_and_verifies(&sk, &pk, PCT_MESSAGE));
            assert!(!signs_and_verifies(&other, &pk, PCT_MESSAGE));
        }
        check::<P256, 32>();
        check::<crate::Secp256K1, 32>();
        check::<crate::Bp256r1, 32>();
        check::<crate::P384, 48>();
        check::<crate::Bp384r1, 48>();
        check::<crate::Bp512r1, 64>();
        check::<crate::P521, 66>();
        assert!(std::panic::catch_unwind(Unused::default).is_err());
    }

    // The gate of key generation and of the public key on a curve outside the module, which no
    // ECDSA key has, is the module-wide gate: in a child process, as it is seen only in the error
    // state.
    #[test]
    fn the_key_gate_outside_the_module_is_the_module_wide_gate() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "ecdsa::self_test::tests::child_the_key_gate_outside_the_module",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    /// Run by [`the_key_gate_outside_the_module_is_the_module_wide_gate`] in a process of its own.
    #[test]
    #[ignore = "enters the process-wide error state; run in its own process by the test above"]
    fn child_the_key_gate_outside_the_module() {
        use crate::ecdsa::ecdsa::require_self_test_passed_for_key;
        assert_eq!(require_self_test_passed_for_key::<crate::CurveSM2>(), Ok(()));
        assert_eq!(self_test_status(), SelfTestStatus::NotRun, "not the ECDSA self-test");
        enter_error_state(SelfTestedAlgorithm::AES);
        assert_eq!(
            require_self_test_passed_for_key::<crate::CurveSM2>(),
            Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
        );
    }

    /// Flips the low bit of byte `i` of the fields taken end to end.
    fn flip(fields: &mut [&mut [u8]], mut i: usize) {
        for field in fields {
            if i < field.len() {
                field[i] ^= 1;
                return;
            }
            i -= field.len();
        }
        panic!("byte {i} past the end");
    }
}
