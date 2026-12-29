//! The engine cap: the most the AES engine may use, for the whole process, and the one place
//! the crate asks which CPU instructions it may run AES and GHASH on.
//!
//! One byte of state, [`STATE`], holds the cap. It starts unset and is written once, by the
//! first of [`set_engine_cap`] and the first question about the engine (a key made,
//! [`engine_name`]), which takes the cap from the `BC_AES_ENGINE` environment variable where the
//! crate has `std` and [`EngineCap::Full`] otherwise. `detect` is the `asm` module's proof of
//! what the CPU has, narrowed to the cap, and every use of the CPU's instructions in the crate
//! starts from it, so one process never mixes engines.

use bouncycastle_core::errors::SymmetricCipherError;
use core::fmt;
use core::sync::atomic::{AtomicU8, Ordering};

/// The most the AES engine may use, for the whole process. A cap only lowers what the CPU and
/// the build allow: it never turns on instructions the CPU lacks, so `X86Avx512` on a CPU with
/// AES-NI alone runs AES-NI, and any cap on a CPU without the instructions runs the portable
/// engine. Set with [`set_engine_cap`]; [`engine_name`] says what the process runs.
///
/// GCM's GHASH follows the same cap, over any block cipher (GCM-SIV's POLYVAL is portable
/// code on every CPU). With the `fips` cargo feature, GHASH over another cipher than AES runs
/// on the CPU's instructions only once the AES self-test has passed, which the first such key
/// runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineCap {
    /// The portable bit-sliced engine on every CPU: the configuration without processor
    /// acceleration.
    Portable,
    /// x86-64: AES-NI, PCLMULQDQ and SSE4.1, on XMM registers.
    X86AesNi,
    /// x86-64: `X86AesNi`, and VAES with AVX2 for eight and sixteen blocks on YMM registers.
    X86Vaes,
    /// x86-64: `X86Vaes`, and AVX-512 (F, BW, VL) with VPCLMULQDQ for GCM's bulk loops on ZMM
    /// registers.
    X86Avx512,
    /// AArch64: the Crypto Extensions (FEAT_AES and FEAT_PMULL) with NEON.
    Arm64Aes,
    /// Everything the CPU has, on either architecture. The default.
    Full,
}

/// Why [`set_engine_cap`] refused a cap. The cap in force is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineCapError {
    /// The cap names an engine of an architecture this build is not for.
    OtherArchitecture,
    /// The build declares the CPU's AES instructions (`target_feature`), so its engine is fixed
    /// when it is compiled, and the cap is below what it declares.
    BelowDeclared,
    /// The process already has another cap: one was set, or the engine was chosen without one.
    AlreadyFixed,
}

impl fmt::Display for EngineCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OtherArchitecture => "the engine cap is for another architecture than this build",
            Self::BelowDeclared => {
                "the engine cap is below the CPU instructions this build declares"
            }
            Self::AlreadyFixed => "the AES engine of this process is already fixed at another cap",
        })
    }
}

impl core::error::Error for EngineCapError {}

/// The environment variable the first question about the engine reads, in a build with `std`,
/// when no cap has been set.
#[cfg(feature = "std")]
const ENVIRONMENT_VARIABLE: &str = "BC_AES_ENGINE";

/// What an AES key constructor reports once `BC_AES_ENGINE` held a value this build cannot
/// honour.
pub(in crate::aes) const UNAVAILABLE: SymmetricCipherError =
    SymmetricCipherError::EngineUnavailable;

/// [`engine_refusal`]'s message where `BC_AES_ENGINE` holds no cap's name.
const REFUSED_MESSAGE: &str = "AES cannot be used: the BC_AES_ENGINE environment variable holds \
     no engine's name (portable, x86-aesni, x86-vaes, x86-avx512, arm64-aes or full)";
/// [`engine_refusal`]'s message where `BC_AES_ENGINE` names a cap of another architecture.
#[cfg(feature = "std")]
const OTHER_ARCHITECTURE_MESSAGE: &str = "AES cannot be used: the BC_AES_ENGINE environment \
     variable names an engine of another architecture than this build's";
/// [`engine_refusal`]'s message where `BC_AES_ENGINE` names a cap below what the build declares.
#[cfg(feature = "std")]
const BELOW_DECLARED_MESSAGE: &str = "AES cannot be used: the BC_AES_ENGINE environment variable \
     names an engine below the CPU instructions this build declares";

/// [`STATE`] before anything has set or asked for the cap.
const UNSET: u8 = 0;
/// [`STATE`] once `BC_AES_ENGINE` held a value that is no cap's name: no AES key is made.
#[cfg(feature = "std")]
const REFUSED: u8 = 7;
/// [`STATE`] once `BC_AES_ENGINE` named a cap of another architecture: no AES key is made.
#[cfg(feature = "std")]
const REFUSED_OTHER_ARCHITECTURE: u8 = 8;
/// [`STATE`] once `BC_AES_ENGINE` named a cap below what the build declares: no AES key is made.
#[cfg(feature = "std")]
const REFUSED_BELOW_DECLARED: u8 = 9;

/// The cap of this process: [`UNSET`], an [`EngineCap::code`], or one of the `REFUSED` states.
/// Written once.
static STATE: AtomicU8 = AtomicU8::new(UNSET);

impl EngineCap {
    /// Every cap, in the order of their codes.
    const ALL: [Self; 6] = [
        Self::Portable,
        Self::X86AesNi,
        Self::X86Vaes,
        Self::X86Avx512,
        Self::Arm64Aes,
        Self::Full,
    ];

    /// The cap's value in [`STATE`]: its place in [`Self::ALL`], from 1.
    const fn code(self) -> u8 {
        match self {
            Self::Portable => 1,
            Self::X86AesNi => 2,
            Self::X86Vaes => 3,
            Self::X86Avx512 => 4,
            Self::Arm64Aes => 5,
            Self::Full => 6,
        }
    }

    /// The cap as `BC_AES_ENGINE` spells it.
    const fn name(self) -> &'static str {
        match self {
            Self::Portable => "portable",
            Self::X86AesNi => "x86-aesni",
            Self::X86Vaes => "x86-vaes",
            Self::X86Avx512 => "x86-avx512",
            Self::Arm64Aes => "arm64-aes",
            Self::Full => "full",
        }
    }

    /// Whether this build can honour the cap.
    fn supported(self) -> Result<(), EngineCapError> {
        let for_this_architecture = match self {
            Self::Portable | Self::Full => true,
            Self::X86AesNi | Self::X86Vaes | Self::X86Avx512 => cfg!(target_arch = "x86_64"),
            Self::Arm64Aes => cfg!(target_arch = "aarch64"),
        };
        if !for_this_architecture {
            return Err(EngineCapError::OtherArchitecture);
        }
        if self.tiers() < declared_tiers() {
            return Err(EngineCapError::BelowDeclared);
        }
        Ok(())
    }

    /// How many of the architecture's tiers the cap allows, narrowest first: none for
    /// `Portable`, and every one for `Full` and for the widest cap of the architecture.
    const fn tiers(self) -> usize {
        match self {
            Self::Portable => 0,
            Self::X86AesNi => 1,
            Self::X86Vaes => 2,
            Self::X86Avx512 | Self::Arm64Aes | Self::Full => usize::MAX,
        }
    }
}

/// Sets the cap on the AES engine, for the whole process. It can be set once, before the engine
/// is chosen: the first AES key, the first GCM or GMAC key over any cipher, or
/// [`engine_name`] fixes the engine, and with it the cap. A call that names the cap already in
/// force succeeds and changes nothing.
///
/// With the `std` cargo feature, a process in which this is not called takes its cap from the
/// environment variable `BC_AES_ENGINE` when the engine is chosen: `portable`, `x86-aesni`,
/// `x86-vaes`, `x86-avx512`, `arm64-aes` or `full`. A call made first takes precedence over the
/// variable. A value that is none of those, or that this function would refuse, is not ignored:
/// that process makes no AES key (every AES key constructor returns
/// `SymmetricCipherError::EngineUnavailable`, and with the `fips` cargo feature a run of the
/// AES self-test fails, which puts the module in the error state), and [`engine_refusal`]
/// says why. GCM and GMAC over another cipher still work there, with GHASH on portable code.
///
/// # Errors
/// * [`EngineCapError::OtherArchitecture`] for a cap of another architecture than the build's:
///   `X86AesNi`, `X86Vaes` and `X86Avx512` anywhere but x86-64, and `Arm64Aes` anywhere but
///   AArch64. `Portable` and `Full` are for every target.
/// * [`EngineCapError::BelowDeclared`] in a build that declares the CPU's AES instructions at
///   compile time (`-C target-feature=+aes`, or a target that has it by default, such as
///   `aarch64-apple-darwin`), for a cap below what it declares: the compiler may use those
///   instructions anywhere, so that build has no portable configuration to select.
/// * [`EngineCapError::AlreadyFixed`] if the process already has another cap.
///
/// # Usage Examples
///
/// The example is a program of its own (`standalone_crate`), since the cap is the process's:
///
/// ```standalone_crate
/// use bouncycastle_symmetric::aes::{EngineCap, engine_name, set_engine_cap};
///
/// // First thing in `main`: this process is to run without processor acceleration.
/// # #[cfg(not(any(
/// #     all(target_arch = "aarch64", target_feature = "aes"),
/// #     all(target_arch = "x86_64", target_feature = "aes", target_feature = "pclmulqdq",
/// #         target_feature = "sse4.1"))))]
/// # {
/// set_engine_cap(EngineCap::Portable).expect("nothing has chosen the engine yet");
/// assert_eq!(engine_name(), "portable");
/// # }
/// ```
///
/// # 🚨 Security Considerations 🚨
///
/// The cap selects an implementation; it is not a security setting. Every engine computes the
/// same AES, and `Portable` gives up the speed of the CPU's instructions, not safety. Any code
/// in the process can set it, and the first to do so decides for all of it.
pub fn set_engine_cap(cap: EngineCap) -> Result<(), EngineCapError> {
    cap.supported()?;
    if fix(cap.code()) == cap.code() { Ok(()) } else { Err(EngineCapError::AlreadyFixed) }
}

/// Whether this build has the hardware AES engine: the `asm` cargo feature, on a target it has
/// kernels for (x86-64 outside SGX, or little-endian AArch64 with NEON where the build declares
/// the Crypto Extensions or the operating system can be asked for them). An AES key's size and
/// the frames that make it follow this, whatever engine the process then runs on
/// ([`engine_name`]): a dependent crate that sizes anything by them selects on this constant,
/// not on a feature of its own. Without it every cap the target accepts runs the portable
/// engine, and [`engine_name`] says `portable`.
pub const HARDWARE_ENGINE: bool = !HARDWARE_TIERS.is_empty();

/// The tiers of the hardware AES engine this build has, narrowest first, as [`engine_name`]
/// names them: none without [`HARDWARE_ENGINE`], `arm64-aes` on AArch64, and on x86-64
/// `x86-aesni`, with `x86-vaes` and `x86-avx512` after it where the compiler is Rust 1.89 or
/// later, the first with those target features. A cap above the last one runs the last one.
pub const HARDWARE_TIERS: &[&str] = hardware::TIERS;

/// What this process runs AES on: `portable`, `x86-aesni`, `x86-vaes`, `x86-avx512` or
/// `arm64-aes`, the names `BC_AES_ENGINE` takes (see [`set_engine_cap`]), after the cap and
/// what the CPU has. `unavailable` in a process whose `BC_AES_ENGINE` held a value the build
/// cannot honour, which makes no AES key.
///
/// The first call fixes the engine, as making a key does: [`set_engine_cap`] with another cap
/// fails after it.
pub fn engine_name() -> &'static str {
    if cap_in_force().is_none() {
        return "unavailable";
    }
    hardware_name().unwrap_or(EngineCap::Portable.name())
}

/// Why this process makes no AES key, where `BC_AES_ENGINE` held a value the build cannot
/// honour, for a program to print beside the error it was given: an AES key constructor's
/// `SymmetricCipherError::EngineUnavailable`, or with the `fips` cargo feature the failure of
/// the AES self-test. `None` in any other process.
///
/// The first call fixes the engine, as [`engine_name`] does.
pub fn engine_refusal() -> Option<&'static str> {
    if cap_in_force().is_some() {
        return None;
    }
    // `cap_in_force` has fixed the state.
    Some(match STATE.load(Ordering::Acquire) {
        #[cfg(feature = "std")]
        REFUSED_OTHER_ARCHITECTURE => OTHER_ARCHITECTURE_MESSAGE,
        #[cfg(feature = "std")]
        REFUSED_BELOW_DECLARED => BELOW_DECLARED_MESSAGE,
        _ => REFUSED_MESSAGE,
    })
}

/// `Ok` unless `BC_AES_ENGINE` held a value this build cannot honour: the check every engine
/// makes before it expands a key. It fixes the cap.
pub(in crate::aes) fn check() -> Result<(), SymmetricCipherError> {
    match cap_in_force() {
        Some(_) => Ok(()),
        None => Err(UNAVAILABLE),
    }
}

/// The cap in force, which the first call fixes: the one set, or else the environment's, or
/// else [`EngineCap::Full`]. `None` once the environment's value was refused.
fn cap_in_force() -> Option<EngineCap> {
    let state = match STATE.load(Ordering::Acquire) {
        UNSET => fix(from_environment()),
        state => state,
    };
    EngineCap::ALL.into_iter().find(|cap| cap.code() == state)
}

/// Writes `wanted` to [`STATE`] if nothing has, and returns what it then holds: `wanted`, or
/// what an earlier call wrote.
#[cfg(target_has_atomic = "8")]
fn fix(wanted: u8) -> u8 {
    match STATE.compare_exchange(UNSET, wanted, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => wanted,
        Err(earlier) => earlier,
    }
}

/// Writes `wanted` to [`STATE`] if nothing has, and returns what it then holds. This target has
/// no compare-and-swap on bytes, so two contexts that fix the cap at once may each see their
/// own; it has no hardware engine either, so every cap it accepts runs the portable one.
#[cfg(not(target_has_atomic = "8"))]
fn fix(wanted: u8) -> u8 {
    match STATE.load(Ordering::Acquire) {
        UNSET => {
            STATE.store(wanted, Ordering::Release);
            wanted
        }
        earlier => earlier,
    }
}

/// The state `BC_AES_ENGINE` asks for: [`EngineCap::Full`]'s without the variable, `REFUSED` for
/// a value that is not a cap's name, and for a cap [`EngineCap::supported`] refuses the
/// `REFUSED` state of its reason.
#[cfg(feature = "std")]
fn from_environment() -> u8 {
    let Some(value) = std::env::var_os(ENVIRONMENT_VARIABLE) else {
        return EngineCap::Full.code();
    };
    let Some(cap) = EngineCap::ALL.into_iter().find(|cap| value.to_str() == Some(cap.name()))
    else {
        return REFUSED;
    };
    match cap.supported() {
        Ok(()) => cap.code(),
        Err(EngineCapError::BelowDeclared) => REFUSED_BELOW_DECLARED,
        Err(_) => REFUSED_OTHER_ARCHITECTURE,
    }
}

/// [`EngineCap::Full`]'s state: without `std` there is no environment to read.
#[cfg(not(feature = "std"))]
fn from_environment() -> u8 {
    EngineCap::Full.code()
}

// The build has no hardware engine: every cap it accepts runs the portable one.
#[cfg(not(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
)))]
mod hardware {
    /// The build has no hardware engine.
    pub(super) const TIERS: &[&str] = &[];

    /// No tier is declared: the build has no hardware engine.
    pub(super) fn declared_tiers() -> usize {
        0
    }

    /// `None`: the build has no hardware engine.
    pub(super) fn hardware_name() -> Option<&'static str> {
        None
    }
}

#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
mod hardware {
    use super::cap_in_force;
    use crate::asm::Aes;

    /// The tiers of the build's hardware engine, narrowest first.
    #[cfg(target_arch = "aarch64")]
    pub(super) const TIERS: &[&str] = &["arm64-aes"];
    /// The tiers of the build's hardware engine, narrowest first.
    #[cfg(all(target_arch = "x86_64", bouncycastle_asm_wide))]
    pub(super) const TIERS: &[&str] = &["x86-aesni", "x86-vaes", "x86-avx512"];
    /// The tiers of the build's hardware engine: a compiler before Rust 1.89 builds one.
    #[cfg(all(target_arch = "x86_64", not(bouncycastle_asm_wide)))]
    pub(super) const TIERS: &[&str] = &["x86-aesni"];

    /// The proof that the CPU has the instructions, at the widest tier the cap in force allows:
    /// `None` on a CPU without them, under [`EngineCap::Portable`](super::EngineCap::Portable)
    /// and once the environment's cap was refused. Everything in the crate that runs on the
    /// CPU's instructions takes its proof from here and nowhere else, and the first call fixes
    /// the cap. The CPU is asked once: the `asm` module caches its answer.
    pub(crate) fn detect() -> Option<Aes> {
        let cap = cap_in_force()?;
        Aes::detect()?.each_tier().take(cap.tiers()).last()
    }

    /// [`detect`]'s proof for GHASH under a key that passed no AES gate: GCM and GMAC over
    /// another cipher. With the `fips` feature it is given only once the AES self-test has
    /// passed, since that is what tests the GHASH kernels; the first call runs it, as an AES
    /// key's gate does. Where it has not passed, and wherever [`detect`] gives no proof, the
    /// caller is left the portable multiplier.
    ///
    /// In a program built with `--cfg bouncycastle_fips_integrity` the AES self-test waits on the
    /// software integrity test, which this does not start: it returns nothing to say that the
    /// test failed, and the mode's own gate, which does, would then find the module already in
    /// the error state. So a key made before that test has passed, which only one over a cipher
    /// from outside the crate can be, keeps the portable multiplier.
    pub(crate) fn detect_self_tested() -> Option<Aes> {
        let cx = detect()?;
        #[cfg(all(feature = "fips", bouncycastle_fips_integrity))]
        if bouncycastle_digest::integrity::self_test_status()
            != bouncycastle_core::fips::SelfTestStatus::Passed
        {
            return None;
        }
        #[cfg(feature = "fips")]
        if !crate::aes::self_test::kernels_tested() {
            return None;
        }
        Some(cx)
    }

    /// How many tiers the build declares, which every CPU it runs on has and its engine uses
    /// without asking: none unless it declares the instructions.
    pub(super) fn declared_tiers() -> usize {
        #[cfg(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            all(
                target_arch = "x86_64",
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            )
        ))]
        return Aes::declared().each_tier().count();
        #[cfg(not(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            all(
                target_arch = "x86_64",
                target_feature = "aes",
                target_feature = "pclmulqdq",
                target_feature = "sse4.1"
            )
        )))]
        return 0;
    }

    /// The name of the tier [`detect`] gives, or `None` where it gives no proof.
    pub(super) fn hardware_name() -> Option<&'static str> {
        let cx = detect()?;
        #[cfg(target_arch = "x86_64")]
        let name = match cx.each_tier().count() {
            1 => "x86-aesni",
            2 => "x86-vaes",
            _ => "x86-avx512",
        };
        #[cfg(target_arch = "aarch64")]
        let name = {
            let _ = cx;
            "arm64-aes"
        };
        Some(name)
    }
}

use hardware::{declared_tiers, hardware_name};
#[cfg(all(
    feature = "asm",
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon",
            any(
                target_feature = "aes",
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "windows"
            )
        ),
        all(target_arch = "x86_64", not(target_env = "sgx"))
    )
))]
pub(crate) use hardware::{detect, detect_self_tested};
