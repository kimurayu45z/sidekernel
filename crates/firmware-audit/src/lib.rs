//! Offline static safety auditor for SideKernel's patched `edk2-stable202511`
//! `UefiPayloadPkg` firmware profile and `SideKernelPkg` C overlay package.
//!
//! Enforces four independent audit layers purely in software:
//! 1. **Level A Hermetic Offline CI**: strict `firmware/edk2.lock` schema v2, complete file
//!    inventory & raw-byte SHA-256 verification (verification NEVER mutates the lock), reviewed
//!    `firmware/policy/{modules,libraries}.toml` closure, DSC/PCD checks, and C source auditing
//!    of `firmware/SideKernelPkg/**/*.c`.
//! 2. **Level B Upstream Checkout Verification**: returns `LevelBStatus::SkippedNoUpstream` when no
//!    local upstream `edk2` checkout is supplied, and fails closed on an invalid path or commit mismatch.
//! 3. **P1-19 Source & Basic-Block Disassembly Scanning**: C comment/string-aware multi-call
//!    statement scanning, constant-expression evaluation, APIC ICR destination shorthand decoding
//!    (`bits 19..=18`), and basic-block register tracking (`dx`/`ax`/`cx`) including x2APIC ICR
//!    `wrmsr` (`ecx == 0x830`) broadcast detection.
//! 4. **P1-20 CPUID Leaf 0x15 & LAPIC Frequency Validation**: independent verification of
//!    `CpuTimerLib` TSC/crystal ratio (`eax`/`ebx`/`ecx`) and `LocalApicTimerDxe` `PcdFSBClock`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod edk2_report;

/// Pinned upstream `edk2-stable202511` commit hash.
pub const PINNED_EDK2_COMMIT: &str = "46548b1adac82211d8d11da12dd914f41e7aa775";

/// Intel x2APIC Interrupt Command Register MSR (`IA32_X2APIC_ICR`).
pub const MSR_IA32_X2APIC_ICR: u32 = 0x0000_0830;

/// Errors during lockfile parsing, policy loading, frequency resolution, or I/O.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditError {
    /// TOML lockfile or policy failed to parse.
    #[error("failed to parse firmware manifest/policy: {0}")]
    InvalidLock(String),

    /// Offline filesystem read failed inside `firmware/`.
    #[error("firmware audit I/O error at {path}: {reason}")]
    IoError { path: String, reason: String },

    /// Invalid CPUID leaf 0x15 or timer PCD frequency configuration (P1-20).
    #[error("invalid platform timer frequency configuration: {0}")]
    InvalidTimerFrequency(String),

    /// Explicitly supplied upstream `edk2` checkout failed Level B verification.
    #[error("upstream edk2 checkout verification failed: {0}")]
    InvalidUpstreamCheckout(String),
}

/// Severity of an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSeverity {
    /// Hard safety violation: firmware MUST NOT be staged or booted.
    Error,
    /// Dynamic/indirect sensitive instruction whose operand could not be statically resolved.
    NeedsManualReview,
}

/// Category of firmware safety violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditCategory {
    Provenance,
    DscOrPcd,
    ModuleClosure,
    LegacyPicIo,
    ForbiddenLegacyIo,
    BroadcastIpi,
    HpetAccess,
    UnscopedPci,
    SharedRuntime,
    UnresolvedSensitiveOp,
}

/// Single deterministic audit finding with file/line context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    pub severity: AuditSeverity,
    pub category: AuditCategory,
    pub location: String,
    pub message: String,
}

/// Aggregate result across one or more static audit passes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditReport {
    pub findings: Vec<AuditFinding>,
}

impl AuditReport {
    /// Returns true only when ZERO `Error` AND ZERO `NeedsManualReview` findings exist.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Returns true if any hard `Error` finding is present.
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f: &AuditFinding| f.severity == AuditSeverity::Error)
    }

    /// Returns true if any unresolved sensitive operation requires explicit manual review.
    pub fn needs_manual_review(&self) -> bool {
        self.findings
            .iter()
            .any(|f: &AuditFinding| f.severity == AuditSeverity::NeedsManualReview)
    }

    /// Merges another `AuditReport`'s findings into `self`.
    pub fn extend(&mut self, other: AuditReport) {
        self.findings.extend(other.findings);
    }
}

/// Parsed `firmware/edk2.lock` schema v2 provenance manifest.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Edk2Lock {
    pub schema_version: u32,
    pub upstream: UpstreamLock,
    pub attestation: BuilderAttestationLock,
    pub patches: Vec<PatchEntry>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactDigestEntry>,
}

/// Trusted builder cryptographic attestation trust anchor pinned in `firmware/edk2.lock` (`R9-P0-01`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BuilderAttestationLock {
    /// `"pending_builder_provisioning"` before M7.3c key ceremony, or `"verified"` once provisioned.
    pub status: String,
    /// Must be `"ed25519"`.
    pub algorithm: String,
    /// Relative path inside `firmware/` to the locked Ed25519 PEM public key (required when `"verified"`).
    #[serde(default)]
    pub pubkey_path: Option<String>,
    /// Lowercase 64-hex SHA-256 of the trusted Ed25519 PEM public key (required when `"verified"`).
    #[serde(default)]
    pub pubkey_sha256: Option<String>,
}

/// Upstream EDK II repository pin.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct UpstreamLock {
    pub repo: String,
    pub tag: String,
    pub commit: String,
    pub profile_id: String,
    pub toolchain: String,
}

/// Ordered mandatory safety patch entry.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PatchEntry {
    pub order: u32,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub sha256: Option<String>,
    pub targets: Vec<String>,
    pub summary: String,
}

/// Raw-byte SHA-256 digest entry for a checked-in firmware artifact.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ArtifactDigestEntry {
    pub path: String,
    pub kind: String,
    pub sha256: String,
}

/// Parsed `firmware/policy/modules.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ModulePolicy {
    pub policy: PolicyHeader,
    pub modules: ModuleRules,
}

/// Allowed and forbidden module lists inside `policy/modules.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ModuleRules {
    pub allowed: Vec<String>,
    pub forbidden: Vec<String>,
}

/// Parsed `firmware/policy/libraries.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct LibraryPolicy {
    pub policy: PolicyHeader,
    pub required_bindings: BTreeMap<String, String>,
    pub forbidden: ForbiddenLibraryRules,
}

/// Forbidden library substrings inside `policy/libraries.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ForbiddenLibraryRules {
    pub substrings: Vec<String>,
}

/// Shared metadata header for firmware policy files.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PolicyHeader {
    pub profile_id: String,
    pub schema_version: u32,
}

/// Level B upstream checkout verification outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LevelBStatus {
    /// No upstream checkout path was supplied (Level A still ran cleanly).
    SkippedNoUpstream,
    /// Upstream checkout matched pinned commit exactly.
    PinnedCommitVerified { commit: String },
}

/// Intel CPUID leaf `0x15` (Time Stamp Counter and Nominal Core Crystal Clock Information, P1-20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidLeaf15 {
    /// `EAX`: denominator of the TSC / core crystal clock ratio.
    pub eax_denom: u32,
    /// `EBX`: numerator of the TSC / core crystal clock ratio.
    pub ebx_numer: u32,
    /// `ECX`: nominal frequency of the core crystal clock in Hz (0 if not enumerated by CPUID).
    pub ecx_crystal_hz: u32,
}

/// Independently validated TSC and LAPIC timer frequencies for `CpuTimerLib` and `LocalApicTimerDxe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedTimerFrequencies {
    /// Effective core crystal clock in Hz (from `CPUID.15h:ECX` or fallback `PcdCpuCoreCrystalClockFrequency`).
    pub crystal_hz: u64,
    /// Effective TSC frequency in Hz (`crystal_hz * ebx / eax`).
    pub tsc_hz: u64,
    /// Independent `LocalApicTimerDxe` bus/FSB clock in Hz (`PcdFSBClock`).
    pub lapic_fsb_hz: u64,
}

/// Validates CPUID leaf `0x15` against `CpuTimerLib.c:57-81` AND `LocalApicTimerDxe.c:170-187` (P1-20).
///
/// Even when `PcdCpuCoreCrystalClockFrequency` is non-zero, upstream `CpuTimerLib` returns `0` Hz
/// if `EAX == 0` or `EBX == 0` (ratio missing). Both `tsc_hz` and `lapic_fsb_hz` are validated
/// independently so neither timer driver can divide by zero or freeze.
pub fn resolve_timer_frequencies(
    leaf15: CpuidLeaf15,
    pcd_crystal_hz: u64,
    pcd_fsb_clock_hz: u64,
) -> Result<ResolvedTimerFrequencies, AuditError> {
    if leaf15.eax_denom == 0 || leaf15.ebx_numer == 0 {
        return Err(AuditError::InvalidTimerFrequency(format!(
            "CPUID leaf 0x15 ratio invalid (EAX={}, EBX={}); CpuTimerLib cannot compute TSC frequency even with PcdCpuCoreCrystalClockFrequency={pcd_crystal_hz}",
            leaf15.eax_denom, leaf15.ebx_numer
        )));
    }
    let crystal_hz: u64 = if leaf15.ecx_crystal_hz != 0 {
        u64::from(leaf15.ecx_crystal_hz)
    } else {
        pcd_crystal_hz
    };
    if crystal_hz == 0 {
        return Err(AuditError::InvalidTimerFrequency(String::from(
            "both CPUID.15h:ECX and PcdCpuCoreCrystalClockFrequency are zero",
        )));
    }
    let prod: u128 = u128::from(crystal_hz) * u128::from(leaf15.ebx_numer);
    let tsc_hz_u128: u128 = prod / u128::from(leaf15.eax_denom);
    let tsc_hz: u64 = u64::try_from(tsc_hz_u128).map_err(|_| {
        AuditError::InvalidTimerFrequency(String::from("computed TSC frequency overflows u64"))
    })?;
    if tsc_hz == 0 {
        return Err(AuditError::InvalidTimerFrequency(String::from(
            "computed TSC frequency rounded to zero Hz",
        )));
    }
    if pcd_fsb_clock_hz == 0 {
        return Err(AuditError::InvalidTimerFrequency(String::from(
            "PcdFSBClock for LocalApicTimerDxe must be non-zero",
        )));
    }
    Ok(ResolvedTimerFrequencies {
        crystal_hz,
        tsc_hz,
        lapic_fsb_hz: pcd_fsb_clock_hz,
    })
}

/// Computes pure-Rust SHA-256 (`FIPS 180-4`) without external crate dependencies.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len: u64 = (data.len() as u64) * 8;
    let mut msg: Vec<u8> = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let (blocks, _): (&[[u8; 64]], &[u8]) = msg.as_chunks::<64>();
    for chunk in blocks {
        let mut w: [u32; 64] = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0: u32 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1: u32 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh]: [u32; 8] = h;
        for i in 0..64 {
            let s1: u32 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch: u32 = (e & f) ^ ((!e) & g);
            let t1: u32 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0: u32 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj: u32 = (a & b) ^ (a & c) ^ (b & c);
            let t2: u32 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let vals: [u32; 8] = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(vals[i]);
        }
    }
    let mut out: [u8; 32] = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes lowercase 64-character hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let bytes: [u8; 32] = sha256_bytes(data);
    let mut out: String = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parses and validates `firmware/edk2.lock` schema v2 against the pinned `edk2-stable202511`
/// commit, mandatory 8-patch series (`0001..0008`), and artifact digest format.
/// Parses `firmware/policy/modules.toml` into a typed `ModulePolicy`.
pub fn parse_module_policy(raw: &str) -> Result<ModulePolicy, AuditError> {
    toml::from_str::<ModulePolicy>(raw).map_err(|e| AuditError::InvalidLock(e.to_string()))
}

/// Parses `firmware/policy/libraries.toml` into a typed `LibraryPolicy`.
pub fn parse_library_policy(raw: &str) -> Result<LibraryPolicy, AuditError> {
    toml::from_str::<LibraryPolicy>(raw).map_err(|e| AuditError::InvalidLock(e.to_string()))
}

/// Parses and audits `firmware/edk2.lock` (schema v2) against `PINNED_EDK2_COMMIT`.
pub fn parse_and_audit_edk2_lock(toml_text: &str) -> Result<(Edk2Lock, AuditReport), AuditError> {
    parse_and_audit_edk2_lock_with_pin(toml_text, PINNED_EDK2_COMMIT)
}

fn parse_and_audit_edk2_lock_with_pin(
    toml_text: &str,
    expected_commit: &str,
) -> Result<(Edk2Lock, AuditReport), AuditError> {
    let lock: Edk2Lock =
        toml::from_str(toml_text).map_err(|e| AuditError::InvalidLock(e.to_string()))?;
    let mut report: AuditReport = AuditReport::default();

    if lock.schema_version != 2 {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock"),
            message: format!("expected schema_version = 2, got {}", lock.schema_version),
        });
    }

    if lock.upstream.tag != "edk2-stable202511" || lock.upstream.commit != expected_commit {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock"),
            message: format!(
                "unexpected EDK II pin: tag='{}' commit='{}' (expected edk2-stable202511 @ {expected_commit})",
                lock.upstream.tag, lock.upstream.commit
            ),
        });
    }

    if lock.attestation.algorithm != "ed25519" {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock#attestation"),
            message: format!(
                "unsupported builder attestation algorithm '{}' (expected 'ed25519')",
                lock.attestation.algorithm
            ),
        });
    }
    if lock.attestation.status == "verified" {
        let valid_pub_path: bool = lock
            .attestation
            .pubkey_path
            .as_deref()
            .is_some_and(|p: &str| !p.is_empty() && !p.starts_with('/') && !p.contains(".."));
        let valid_pub_sha: bool =
            lock.attestation
                .pubkey_sha256
                .as_deref()
                .is_some_and(|s: &str| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b: u8| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                });
        if !valid_pub_path || !valid_pub_sha {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("firmware/edk2.lock#attestation"),
                message: String::from(
                    "verified builder attestation MUST declare safe pubkey_path and 64-hex lowercase pubkey_sha256",
                ),
            });
        }
    } else if lock.attestation.status != "pending_builder_provisioning" {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock#attestation"),
            message: format!("invalid attestation status '{}'", lock.attestation.status),
        });
    }

    let required_prefixes: [&str; 8] = [
        "0001-fixed-address-elf",
        "0002-hob-workspace",
        "0003-remove-legacy-pic",
        "0004-scoped-mp-init",
        "0005-local-timers",
        "0006-scoped-pci",
        "0007-private-runtime",
        "0008-remove-shared-platform-io",
    ];
    if lock.patches.len() != required_prefixes.len() {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock"),
            message: format!(
                "expected {} mandatory patches, found {}",
                required_prefixes.len(),
                lock.patches.len()
            ),
        });
    }
    for (idx, expected_prefix) in required_prefixes.iter().enumerate() {
        let Some(patch) = lock.patches.get(idx) else {
            break;
        };
        if patch.order != (idx as u32) + 1 || !patch.name.starts_with(expected_prefix) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/edk2.lock#patch-{}", idx + 1),
                message: format!(
                    "patch {} mismatch: got order={} name='{}', expected prefix '{expected_prefix}'",
                    idx + 1,
                    patch.order,
                    patch.name
                ),
            });
        }
        if patch.targets.is_empty() {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/edk2.lock#patch-{}", idx + 1),
                message: String::from("patch entry declares zero target files"),
            });
        }
        if patch.status == "verified" {
            let valid_sha: bool = patch.sha256.as_deref().is_some_and(|s: &str| {
                s.len() == 64
                    && s.bytes()
                        .all(|b: u8| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            });
            if !valid_sha {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("firmware/edk2.lock#patch-{}", idx + 1),
                    message: String::from(
                        "patch marked 'verified' MUST supply a valid 64-hex raw patch sha256 (R7-P1-07)",
                    ),
                });
            }
        } else if patch.status != "declared_pending_upstream_checkout" {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/edk2.lock#patch-{}", idx + 1),
                message: format!("invalid patch status '{}'", patch.status),
            });
        }
    }

    if lock.artifacts.is_empty() {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock"),
            message: String::from("edk2.lock must declare SHA-256 digests under [[artifacts]]"),
        });
    }
    let mut seen_paths: BTreeSet<String> = BTreeSet::<String>::new();
    for art in &lock.artifacts {
        if art.path.is_empty()
            || art.path.starts_with('/')
            || art.path.contains("..")
            || !seen_paths.insert(art.path.clone())
        {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/edk2.lock#artifact:{}", art.path),
                message: format!("duplicate or invalid artifact path '{}'", art.path),
            });
        }
        if art.sha256.len() != 64
            || !art
                .sha256
                .bytes()
                .all(|b: u8| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/edk2.lock#artifact:{}", art.path),
                message: format!("artifact '{}' has malformed lowercase SHA-256", art.path),
            });
        }
    }

    Ok((lock, report))
}

/// Executes **Level A Hermetic Offline CI** over a checked-in `firmware/` tree:
/// 1. Validates `edk2.lock` schema v2 without mutating it.
/// 2. Verifies COMPLETE file inventory and exact raw-byte SHA-256 digests for every file under
///    `firmware/` (excluding `edk2.lock`).
/// 3. Loads `policy/modules.toml` and `policy/libraries.toml` and audits `SideKernelPayload.dsc.in`.
/// 4. Runs `audit_source_unit` over every `.c` source file in `SideKernelPkg/` (excluding `Test/`).
pub fn run_level_a_hermetic_audit(firmware_dir: &Path) -> Result<AuditReport, AuditError> {
    run_level_a_hermetic_audit_with_pin(firmware_dir, PINNED_EDK2_COMMIT)
}

fn run_level_a_hermetic_audit_with_pin(
    firmware_dir: &Path,
    expected_commit: &str,
) -> Result<AuditReport, AuditError> {
    let lock_path: PathBuf = firmware_dir.join("edk2.lock");
    let lock_text: String = read_utf8(&lock_path)?;
    let (lock, mut report): (Edk2Lock, AuditReport) =
        parse_and_audit_edk2_lock_with_pin(&lock_text, expected_commit)?;

    // Enumerate every regular file under `firmware_dir` except `edk2.lock`.
    let mut disk_files: BTreeSet<String> = BTreeSet::<String>::new();
    collect_relative_files(firmware_dir, firmware_dir, &mut disk_files)?;
    disk_files.remove("edk2.lock");

    let mut locked_paths: BTreeSet<String> = BTreeSet::<String>::new();
    for art in &lock.artifacts {
        locked_paths.insert(art.path.clone());
        let full: PathBuf = firmware_dir.join(&art.path);
        match fs::read(&full) {
            Ok(bytes) => {
                let actual: String = sha256_hex(&bytes);
                if actual != art.sha256 {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::Provenance,
                        location: format!("firmware/{}", art.path),
                        message: format!(
                            "SHA-256 digest mismatch: expected {}, got {actual}",
                            art.sha256
                        ),
                    });
                }
            }
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("firmware/{}", art.path),
                    message: format!("locked artifact missing or unreadable: {err}"),
                });
            }
        }
    }

    for extra in disk_files.difference(&locked_paths) {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: format!("firmware/{extra}"),
            message: String::from(
                "untracked file present under firmware/ is absent from edk2.lock [[artifacts]]",
            ),
        });
    }

    // Parse reviewed policies & audit SideKernelPayload.dsc.in against them!
    let mod_policy: ModulePolicy =
        toml::from_str(&read_utf8(&firmware_dir.join("policy/modules.toml"))?)
            .map_err(|e| AuditError::InvalidLock(e.to_string()))?;
    let lib_policy: LibraryPolicy =
        toml::from_str(&read_utf8(&firmware_dir.join("policy/libraries.toml"))?)
            .map_err(|e| AuditError::InvalidLock(e.to_string()))?;

    if mod_policy.policy.profile_id != lock.upstream.profile_id
        || lib_policy.policy.profile_id != lock.upstream.profile_id
    {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/policy"),
            message: String::from("policy profile_id disagrees with edk2.lock upstream.profile_id"),
        });
    }

    // R7-P1-06: Level A validates DSC template + policy consistency WITHOUT pretending that
    // `policy/modules.toml` is a build-derived `resolved_modules` report (Level C owns build closure!).
    let dsc_text: String = read_utf8(&firmware_dir.join("SideKernelPayload.dsc.in"))?;
    report.extend(audit_dsc_template_and_policies(
        &dsc_text,
        &mod_policy,
        &lib_policy,
    ));

    // Audit every runtime/library C source file inside `SideKernelPkg/` (excluding host `Test/`).
    for rel in &disk_files {
        if rel.starts_with("SideKernelPkg/")
            && rel.ends_with(".c")
            && !rel.starts_with("SideKernelPkg/Test/")
        {
            let src: String = read_utf8(&firmware_dir.join(rel))?;
            report.extend(audit_source_unit(&format!("firmware/{rel}"), &src));
        }
    }

    Ok(report)
}

/// Mandatory core modules that MUST appear in both policy allowlist AND resolved Level C closure (`R8-P1-09`).
pub const REQUIRED_CORE_MODULES: [&str; 4] = [
    "UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf",
    "OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf",
    "SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf",
    "MdeModulePkg/Universal/BdsDxe/BdsDxe.inf",
];

/// Validates a relative unified-diff target path (no leading `/`, no `..`, no empty segments).
fn validate_patch_rel_path(rel: &str) -> Result<(), AuditError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel
            .split('/')
            .any(|seg: &str| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "unsafe or non-canonical patch diff path '{rel}'"
        )));
    }
    Ok(())
}

/// Parses unified-diff headers inside `patch_bytes` (`R17-P1-01`), rejecting `GIT binary patch`,
/// unsafe paths, and path mismatches, and returns the exact sorted set of modified files.
fn extract_unified_diff_targets(
    patch_name: &str,
    patch_bytes: &[u8],
) -> Result<BTreeSet<String>, AuditError> {
    let text: &str = std::str::from_utf8(patch_bytes).map_err(|_| {
        AuditError::InvalidUpstreamCheckout(format!(
            "patch '{patch_name}' contains non-UTF-8 bytes"
        ))
    })?;
    let mut diff_targets: BTreeSet<String> = BTreeSet::<String>::new();
    let mut saw_git_header: bool = false;
    let mut cur_minus: Option<String> = None;

    for raw_line in text.lines() {
        let line: &str = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line == "GIT binary patch" || line.starts_with("Binary files ") {
            return Err(AuditError::InvalidUpstreamCheckout(format!(
                "patch '{patch_name}' contains forbidden binary patch payload"
            )));
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            saw_git_header = true;
            cur_minus = None;
            let mut parts = rest.split(' ');
            let (Some(a_tok), Some(b_tok), None) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(AuditError::InvalidUpstreamCheckout(format!(
                    "patch '{patch_name}' has malformed diff --git header: '{line}'"
                )));
            };
            let Some(a_rel) = a_tok.strip_prefix("a/") else {
                return Err(AuditError::InvalidUpstreamCheckout(format!(
                    "patch '{patch_name}' diff --git missing a/ prefix: '{line}'"
                )));
            };
            let Some(b_rel) = b_tok.strip_prefix("b/") else {
                return Err(AuditError::InvalidUpstreamCheckout(format!(
                    "patch '{patch_name}' diff --git missing b/ prefix: '{line}'"
                )));
            };
            if a_rel != b_rel {
                return Err(AuditError::InvalidUpstreamCheckout(format!(
                    "patch '{patch_name}' renames '{a_rel}' -> '{b_rel}' (not permitted)"
                )));
            }
            validate_patch_rel_path(a_rel)?;
            diff_targets.insert(String::from(a_rel));
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let p: &str = rest.split('\t').next().unwrap_or(rest);
            if p == "/dev/null" {
                cur_minus = Some(String::from("/dev/null"));
            } else if let Some(a_rel) = p.strip_prefix("a/") {
                validate_patch_rel_path(a_rel)?;
                if saw_git_header && !diff_targets.contains(a_rel) {
                    return Err(AuditError::InvalidUpstreamCheckout(format!(
                        "patch '{patch_name}' --- header '{a_rel}' disagrees with diff --git header"
                    )));
                }
                cur_minus = Some(String::from(a_rel));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let p: &str = rest.split('\t').next().unwrap_or(rest);
            if p == "/dev/null" {
                return Err(AuditError::InvalidUpstreamCheckout(format!(
                    "patch '{patch_name}' deletes file via +++ /dev/null"
                )));
            }
            if let Some(b_rel) = p.strip_prefix("b/") {
                validate_patch_rel_path(b_rel)?;
                if let Some(ref minus_p) = cur_minus
                    && minus_p != "/dev/null"
                    && minus_p != b_rel
                {
                    return Err(AuditError::InvalidUpstreamCheckout(format!(
                        "patch '{patch_name}' mismatched --- '{minus_p}' vs +++ '{b_rel}'"
                    )));
                }
                if saw_git_header && !diff_targets.contains(b_rel) {
                    return Err(AuditError::InvalidUpstreamCheckout(format!(
                        "patch '{patch_name}' +++ header '{b_rel}' disagrees with diff --git header"
                    )));
                }
                diff_targets.insert(String::from(b_rel));
            }
            cur_minus = None;
        }
    }

    if diff_targets.is_empty() {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "patch '{patch_name}' declares zero unified-diff file headers"
        )));
    }
    Ok(diff_targets)
}

/// Verifies that raw patch bytes match the SHA-256 declared in a `LockPatch` entry (`R8-P1-10`)
/// AND that the unified-diff modified file paths match `patch.targets` 1:1 (`R17-P1-01`).
///
/// Separates raw patch-byte integrity from upstream patch-application evidence.
pub fn verify_patch_file_bytes(
    patch: &PatchEntry,
    patch_bytes: &[u8],
) -> Result<String, AuditError> {
    let expected: &str = patch.sha256.as_deref().ok_or_else(|| {
        AuditError::InvalidUpstreamCheckout(format!(
            "patch '{}' has no declared sha256 digest in edk2.lock",
            patch.name
        ))
    })?;
    let actual: String = sha256_hex(patch_bytes);
    if actual != expected {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "patch '{}' byte digest mismatch (expected {}, got {})",
            patch.name, expected, actual
        )));
    }
    let diff_targets: BTreeSet<String> = extract_unified_diff_targets(&patch.name, patch_bytes)?;
    let declared_targets: BTreeSet<String> = patch.targets.iter().cloned().collect();
    if diff_targets != declared_targets {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "patch '{}' modified files {:?} do not match edk2.lock targets {:?}",
            patch.name, diff_targets, declared_targets
        )));
    }
    Ok(actual)
}

/// Executes **Level B Upstream Checkout Verification** (`R7-P1-07`, `R8-P1-10`):
/// - When `edk2_checkout` is `None`, returns `Ok(LevelBStatus::SkippedNoUpstream)`.
/// - When `edk2_checkout` is `Some(path)`, verifies:
///   1. `path` exists and is the exact git repository toplevel (`--show-toplevel`),
///   2. `git -c status.showUntrackedFiles=all -c diff.ignoreSubmodules=none status --porcelain --untracked-files=all` is completely clean,
///   3. `git submodule status --recursive` reports ZERO uninitialized (`-`), dirty (`+`), or conflicted (`U`) submodules, and
///   4. `git rev-parse HEAD` matches `lock.upstream.commit` exactly.
pub fn verify_level_b_upstream_checkout(
    edk2_checkout: Option<&Path>,
    lock: &Edk2Lock,
) -> Result<LevelBStatus, AuditError> {
    let Some(dir) = edk2_checkout else {
        return Ok(LevelBStatus::SkippedNoUpstream);
    };
    if !dir.is_dir() {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "supplied edk2 checkout '{}' does not exist or is not a directory",
            dir.display()
        )));
    }
    let canon_dir: PathBuf =
        fs::canonicalize(dir).map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    let top_out: Output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&canon_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    if !top_out.status.success() {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "git rev-parse --show-toplevel failed in '{}'",
            dir.display()
        )));
    }
    let top_path: PathBuf =
        fs::canonicalize(Path::new(String::from_utf8_lossy(&top_out.stdout).trim()))
            .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    if top_path != canon_dir {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "supplied path '{}' is not the git repository root ('{}')",
            canon_dir.display(),
            top_path.display()
        )));
    }
    // R8-P1-10 / R9-P1-04 / R13-02: Pass `--no-optional-locks` so `git status` NEVER refreshes or
    // writes `.git/index`, and override local git config + submodule ignore flags so dirty/untracked
    // files in parent OR nested submodules can NEVER be hidden!
    let status_out: Output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&canon_dir)
        .args([
            "-c",
            "status.showUntrackedFiles=all",
            "-c",
            "diff.ignoreSubmodules=none",
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ])
        .output()
        .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    if !status_out.status.success() || !status_out.stdout.is_empty() {
        return Err(AuditError::InvalidUpstreamCheckout(String::from(
            "upstream edk2 checkout has dirty or untracked working-tree state",
        )));
    }
    // R8-P1-10 / R9-P1-04 / R13-02: Explicitly verify EVERY recursive submodule is initialized, at recorded
    // commit, AND has a 100% clean working tree without mutating any index files!
    let sub_out: Output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&canon_dir)
        .args(["submodule", "status", "--recursive"])
        .output()
        .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    if !sub_out.status.success() {
        return Err(AuditError::InvalidUpstreamCheckout(String::from(
            "git submodule status --recursive failed",
        )));
    }
    for line in String::from_utf8_lossy(&sub_out.stdout).lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(prefix) = line.chars().next()
            && matches!(prefix, '-' | '+' | 'U')
        {
            return Err(AuditError::InvalidUpstreamCheckout(format!(
                "upstream edk2 checkout has uninitialized, modified, or conflicted submodule: {line}"
            )));
        }
    }
    // Use NUL-delimited `submodule foreach --recursive --quiet` so paths containing whitespace
    // and arbitrarily nested submodules are ALWAYS inspected accurately!
    let foreach_out: Output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&canon_dir)
        .args([
            "submodule",
            "foreach",
            "--recursive",
            "--quiet",
            "printf '%s\\0' \"$displaypath\"",
        ])
        .output()
        .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    if !foreach_out.status.success() {
        return Err(AuditError::InvalidUpstreamCheckout(String::from(
            "git submodule foreach --recursive failed",
        )));
    }
    for raw_path in foreach_out.stdout.split(|&b: &u8| b == 0) {
        if raw_path.is_empty() {
            continue;
        }
        let sub_rel: String = String::from_utf8_lossy(raw_path).into_owned();
        let sub_path: PathBuf = canon_dir.join(&sub_rel);
        let sub_status: Output = Command::new("git")
            .arg("--no-optional-locks")
            .arg("-C")
            .arg(&sub_path)
            .args([
                "-c",
                "status.showUntrackedFiles=all",
                "-c",
                "diff.ignoreSubmodules=none",
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignore-submodules=none",
            ])
            .output()
            .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
        if !sub_status.status.success() || !sub_status.stdout.is_empty() {
            return Err(AuditError::InvalidUpstreamCheckout(format!(
                "nested submodule '{sub_rel}' has dirty or untracked working-tree state"
            )));
        }
    }
    let out: Output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(&canon_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| AuditError::InvalidUpstreamCheckout(e.to_string()))?;
    if !out.status.success() {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "git rev-parse HEAD failed in '{}': {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let head: String = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if head != lock.upstream.commit {
        return Err(AuditError::InvalidUpstreamCheckout(format!(
            "checkout HEAD '{}' does not match pinned commit '{}'",
            head, lock.upstream.commit
        )));
    }
    Ok(LevelBStatus::PinnedCommitVerified { commit: head })
}

fn read_utf8(path: &Path) -> Result<String, AuditError> {
    fs::read_to_string(path).map_err(|e| AuditError::IoError {
        path: path.display().to_string(),
        reason: e.to_string(),
    })
}

fn collect_relative_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), AuditError> {
    let entries = fs::read_dir(dir).map_err(|e| AuditError::IoError {
        path: dir.display().to_string(),
        reason: e.to_string(),
    })?;
    for ent_res in entries {
        let ent = ent_res.map_err(|e| AuditError::IoError {
            path: dir.display().to_string(),
            reason: e.to_string(),
        })?;
        let path: PathBuf = ent.path();
        if path.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if path.is_file() {
            let rel: &Path = path.strip_prefix(root).map_err(|e| AuditError::IoError {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;
            let rel_str: String = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<String>>()
                .join("/");
            out.insert(rel_str);
        }
    }
    Ok(())
}

/// Decodes Intel SDM xAPIC/x2APIC ICR low 32-bit word (`bits 19..=18` Destination Shorthand).
///
/// Rejects `0b10` (All Including Self) and `0b11` (All Excluding Self) regardless of vector or
/// delivery mode (catching `0x000C4500`, `0x000C4600`, vector-bearing SIPIs like `0x000C4608`,
/// and bitfield-constructed ICR writes!).
pub fn audit_icr_low_value(location: &str, icr_low: u32) -> Option<AuditFinding> {
    let dest_shorthand: u32 = (icr_low >> 18) & 0b11;
    if dest_shorthand == 0b10 || dest_shorthand == 0b11 {
        let mode_str: &str = if dest_shorthand == 0b10 {
            "All Including Self (0b10)"
        } else {
            "All Excluding Self (0b11)"
        };
        return Some(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::BroadcastIpi,
            location: String::from(location),
            message: format!(
                "forbidden APIC ICR broadcast destination shorthand {mode_str} in ICR={icr_low:#010x}"
            ),
        });
    }
    None
}

/// Classifies an x86 legacy I/O port address against SideKernel's strict shared-platform exclusion list.
pub fn classify_forbidden_io_port(port: u16) -> Option<(AuditCategory, &'static str)> {
    match port {
        0x0020 | 0x0021 | 0x00A0 | 0x00A1 => Some((AuditCategory::LegacyPicIo, "legacy 8259 PIC")),
        0x0040..=0x0043 => Some((AuditCategory::ForbiddenLegacyIo, "legacy 8254 PIT")),
        0x0060 | 0x0064 => Some((AuditCategory::ForbiddenLegacyIo, "legacy i8042 keyboard")),
        0x0070 | 0x0071 => Some((AuditCategory::ForbiddenLegacyIo, "shared CMOS/RTC")),
        0x0CF8 | 0x0CFC..=0x0CFF => {
            Some((AuditCategory::UnscopedPci, "legacy PCI CF8/CFC config I/O"))
        }
        0x0CF9 => Some((AuditCategory::SharedRuntime, "motherboard reset port 0xCF9")),
        0x03F8..=0x03FF | 0x02F8..=0x02FF => Some((
            AuditCategory::ForbiddenLegacyIo,
            "unapproved legacy COM UART",
        )),
        _ => None,
    }
}

/// Level A template & policy consistency audit (`R7-P1-06`): verifies DSC defines, PCDs,
/// required LibraryClass bindings, and internal consistency of `policy/modules.toml` (non-empty,
/// includes mandatory core modules, contains zero forbidden substrings) WITHOUT circularly treating
/// the policy allowlist as a build-derived module report.
pub fn audit_dsc_template_and_policies(
    dsc_text: &str,
    module_policy: &ModulePolicy,
    library_policy: &LibraryPolicy,
) -> AuditReport {
    let mut report: AuditReport = audit_dsc_defines_and_pcds_only(dsc_text);
    report.extend(audit_library_policy_on_dsc(dsc_text, library_policy));

    for req in REQUIRED_CORE_MODULES {
        if !module_policy
            .modules
            .allowed
            .iter()
            .any(|m: &String| m == req)
        {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: String::from("firmware/policy/modules.toml"),
                message: format!("mandatory core module '{req}' missing from policy allowlist"),
            });
        }
    }
    for allowed_mod in &module_policy.modules.allowed {
        for bad in &module_policy.modules.forbidden {
            if allowed_mod.contains(bad.as_str()) {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::ModuleClosure,
                    location: String::from("firmware/policy/modules.toml"),
                    message: format!(
                        "policy contradiction: allowed module '{allowed_mod}' matches forbidden '{bad}'"
                    ),
                });
            }
        }
    }
    report
}

fn audit_library_policy_on_dsc(dsc_text: &str, library_policy: &LibraryPolicy) -> AuditReport {
    let mut report: AuditReport = AuditReport::default();
    let mut libs: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    for raw_line in dsc_text.lines() {
        let line: &str = raw_line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('|') {
            let key: &str = k.trim();
            if !key.contains('.') {
                libs.insert(key.to_string(), v.trim().to_string());
            }
        }
    }

    for (lib_class, expected_inf) in &library_policy.required_bindings {
        match libs.get(lib_class) {
            Some(actual) if actual == expected_inf => {}
            other => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::SharedRuntime,
                location: format!("POLICY:LibraryClasses:{lib_class}"),
                message: format!(
                    "expected exact binding {lib_class} = '{expected_inf}', got {other:?}"
                ),
            }),
        }
    }
    for (lib_class, actual_inf) in &libs {
        for bad in &library_policy.forbidden.substrings {
            if actual_inf.contains(bad.as_str()) {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::SharedRuntime,
                    location: format!("POLICY:LibraryClasses:{lib_class}"),
                    message: format!(
                        "forbidden library substring '{bad}' in {lib_class} -> '{actual_inf}'"
                    ),
                });
            }
        }
    }
    report
}

/// Typed Level C normalized build report extracted from an EDK II build (`R8-P1-09`, `R9-P0-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedBuildReport {
    /// Exact `.inf` paths of modules emitted in the resolved build closure.
    pub resolved_modules: Vec<String>,
    /// Per-module resolved library bindings: `module.inf -> (LibraryClass -> LibraryInstance.inf)`.
    pub module_libraries: BTreeMap<String, BTreeMap<String, String>>,
    /// Effective build-resolved PCD values (`TokenSpace.PcdName -> Value`).
    pub effective_pcds: BTreeMap<String, String>,
    /// Exact `.inf` paths emitted in the produced Universal Payload closure (the ELF entry module
    /// plus all modules packaged into embedded Firmware Volumes), reconciled 1:1 with `resolved_modules`
    /// at Level C while `BuildRecordModule::container` distinguishes `"elf_entry"` vs `"fv:<id>"`.
    pub fv_modules: BTreeSet<String>,
}

/// Authenticated build-record file reference inside a production EDK II build directory (`R9-P0-01`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BuildRecordFile {
    /// Safe relative path inside `build_output_dir` (no leading `/`, no `..`, no symlink escape).
    pub path: String,
    /// Expected lowercase 64-hex SHA-256 digest of the raw file bytes.
    pub sha256: String,
}

/// Authenticated patch entry recorded in `build-record.toml` (`R9-P0-01`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BuildRecordPatch {
    pub order: u32,
    pub name: String,
    pub sha256: String,
}

/// Authenticated compiled module binary entry bound to a validated container in the Universal
/// Payload ELF (`R9-P0-01`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BuildRecordModule {
    /// Exact `.inf` path matching `NormalizedBuildReport::resolved_modules`.
    pub inf_path: String,
    /// Safe relative path inside `build_output_dir` to the compiled module binary disassembled by `objdump`.
    pub binary_path: String,
    /// Lowercase 64-hex SHA-256 digest of `binary_path`.
    pub binary_sha256: String,
    /// Linkage to the validated Universal Payload ELF:
    /// - `"elf_entry"` (required & exclusive for `UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf`, byte-identical to `payload_elf`)
    /// - `"fv:<section_id>"` (e.g. `"fv:uefi_fv"`, `"fv:bds_fv"`) reconciled 1:1 against independent PI 1.10 FFS2/FFS3 FV enumeration.
    pub container: String,
    /// Canonical uppercase UEFI `FILE_GUID` (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`) matching the
    /// PI 1.10 `EFI_FFS_FILE_HEADER.Name` inside `.upld.<section_id>`. Required for `"fv:<section_id>"`;
    /// must be `None` for `"elf_entry"`.
    pub file_guid: Option<String>,
    /// Byte offset inside the `.upld.<section_id>` FV where the FFS section payload starts.
    /// Must be `None` for `"elf_entry"`.
    pub fv_member_offset: Option<u64>,
    /// Exact byte length of the FFS section payload matching `binary_path` length.
    /// Must be `None` for `"elf_entry"`.
    pub fv_member_size: Option<u64>,
}

/// Authenticated production build record (`<build_output_dir>/build-record.toml`, schema v1)
/// cryptographically attested via detached Ed25519 signature (`build-record.toml.sig`) under the
/// builder public key pinned in `firmware/edk2.lock` and binding the reviewed `firmware/` manifest,
/// verified patch series, exact patched upstream source tree digest, validated Universal Payload
/// ELF, effective Level C build report, and every compiled module binary (`R9-P0-01`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProductionBuildRecord {
    pub schema_version: u32,
    pub profile_id: String,
    pub upstream_commit: String,
    pub edk2_lock_sha256: String,
    pub dsc_template_sha256: String,
    /// Canonical SHA-256 over the pinned upstream tree AFTER applying all 8 verified patches in order.
    pub patched_source_tree_sha256: String,
    pub patches: Vec<BuildRecordPatch>,
    pub payload_elf: BuildRecordFile,
    pub build_report: BuildRecordFile,
    pub modules: Vec<BuildRecordModule>,
}

/// Explicit provenance separating genuine upstream-verified production firmware evidence from
/// offline synthetic fixture evidence (`R9-P0-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceProvenance {
    /// Minted strictly from an authenticated `ProductionBuildRecord` after clean Level A,
    /// all 8 verified patches (`verify_patch_file_bytes` + `git apply --check`), clean Level B
    /// pinned upstream checkout, full Universal Payload ELF64/FV structural validation, clean
    /// Level C build report, byte-for-byte ELF/FV module linkage, and direct `objdump` disassembly audit.
    ProductionVerified,
    /// Minted strictly for offline synthetic unit tests when upstream EDK II checkout/patches are
    /// absent; unconditionally rejected by production `stage_verified_partition_artifacts`.
    OfflineSyntheticFixture,
}

/// Sealed, audit-minted firmware verification evidence (`R9-P0-01`).
///
/// All fields are strictly private and can ONLY be constructed by
/// `mint_production_firmware_evidence` (production) or `mint_offline_synthetic_evidence`
/// (offline fixtures). Reviewed policies are loaded & authenticated directly from `firmware_dir`
/// (never caller-supplied), every firmware flag is derived from audited inputs (zero caller
/// booleans), full Universal Payload ELF64/FV structure and 100% per-module disassembly coverage
/// are enforced, and `build_report_digest` commits to all authenticated build artifacts and flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedFirmwareAuditEvidence {
    provenance: EvidenceProvenance,
    elf_sha256: [u8; 32],
    build_report_digest: [u8; 32],
    configured_uefi_region_size: u64,
    use_1g_page_tables: bool,
    require_below_4g_workspace: bool,
    require_bds_fv: bool,
    allow_no_pci: bool,
    patched_multi_root_segment_info: bool,
    clock_provider_wired: bool,
}

impl SealedFirmwareAuditEvidence {
    /// Whether this evidence is genuine `ProductionVerified` or `OfflineSyntheticFixture`.
    pub fn provenance(&self) -> EvidenceProvenance {
        self.provenance
    }

    /// Audited Universal Payload ELF SHA-256 digest computed over exact ELF bytes.
    pub fn elf_sha256(&self) -> &[u8; 32] {
        &self.elf_sha256
    }

    /// Canonical SHA-256 digest binding lockfile, DSC, policies, patches, build record, build report,
    /// module binaries, per-module disassembly, derived flags, and ELF identity (`R9-P0-01`).
    pub fn build_report_digest(&self) -> &[u8; 32] {
        &self.build_report_digest
    }

    /// Effective `PcdSystemMemoryUefiRegionSize` derived from audited `effective_pcds`.
    pub fn configured_uefi_region_size(&self) -> u64 {
        self.configured_uefi_region_size
    }

    /// Effective `PcdUse1GPageTable` derived from audited `effective_pcds`.
    pub fn use_1g_page_tables(&self) -> bool {
        self.use_1g_page_tables
    }

    pub fn require_below_4g_workspace(&self) -> bool {
        self.require_below_4g_workspace
    }

    pub fn require_bds_fv(&self) -> bool {
        self.require_bds_fv
    }

    pub fn allow_no_pci(&self) -> bool {
        self.allow_no_pci
    }

    pub fn patched_multi_root_segment_info(&self) -> bool {
        self.patched_multi_root_segment_info
    }

    pub fn clock_provider_wired(&self) -> bool {
        self.clock_provider_wired
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PiFvHeaderAudit {
    header_length: u16,
    is_ffs3: bool,
    ext_header_range: Option<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuditedElfFv {
    file_offset: u64,
    fv_length: u64,
    header_length: u16,
    is_ffs3: bool,
    ext_header_range: Option<(usize, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditedElfStructure {
    fvs: BTreeMap<String, AuditedElfFv>,
}

fn read_u16_le_checked(buf: &[u8], off: usize) -> Result<u16, String> {
    let slice: &[u8] = buf
        .get(off..off + 2)
        .ok_or_else(|| format!("truncated u16 at offset {off}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le_checked(buf: &[u8], off: usize) -> Result<u32, String> {
    let slice: &[u8] = buf
        .get(off..off + 4)
        .ok_or_else(|| format!("truncated u32 at offset {off}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le_checked(buf: &[u8], off: usize) -> Result<u64, String> {
    let slice: &[u8] = buf
        .get(off..off + 8)
        .ok_or_else(|| format!("truncated u64 at offset {off}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_elf_cstr(strtab: &[u8], off: usize) -> Result<&str, String> {
    if off >= strtab.len() {
        return Err(format!("string table offset {off} out of bounds"));
    }
    let rel_end: usize = strtab[off..]
        .iter()
        .position(|&b: &u8| b == 0)
        .ok_or_else(|| format!("unterminated string at offset {off}"))?;
    std::str::from_utf8(&strtab[off..off + rel_end])
        .map_err(|_| format!("non-UTF8 section name at offset {off}"))
}

fn validate_pi_fv_header_audit(fv: &[u8], section_size: u64) -> Result<PiFvHeaderAudit, String> {
    const FFS2_GUID: [u8; 16] = [
        0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D,
        0xD3,
    ];
    const FFS3_GUID: [u8; 16] = [
        0x7A, 0xC0, 0x73, 0x54, 0xCB, 0x3D, 0xCA, 0x4D, 0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7, 0x34,
        0x9A,
    ];
    if fv.len() < 72 {
        return Err(String::from("FV shorter than 72-byte minimum header"));
    }
    let fs_guid: &[u8] = &fv[16..32];
    let is_ffs3: bool = if fs_guid == FFS2_GUID {
        false
    } else if fs_guid == FFS3_GUID {
        true
    } else {
        return Err(String::from("FV FileSystemGuid is neither FFS2 nor FFS3"));
    };
    let fv_length: u64 = read_u64_le_checked(fv, 32)?;
    if fv_length != section_size {
        return Err(format!(
            "FV FvLength ({fv_length:#x}) != section size ({section_size:#x})"
        ));
    }
    if &fv[40..44] != b"_FVH" {
        return Err(String::from("missing _FVH signature at FV offset 40"));
    }
    let attributes: u32 = read_u32_le_checked(fv, 44)?;
    let align_exp: u32 = (attributes >> 16) & 0x1F;
    if align_exp > 24 {
        return Err(format!("unsupported FV alignment exponent {align_exp}"));
    }
    let header_length: u16 = read_u16_le_checked(fv, 48)?;
    let ext_header_offset: u16 = read_u16_le_checked(fv, 52)?;
    if fv[55] != 2 {
        return Err(format!("unsupported FV revision {}", fv[55]));
    }
    if header_length < 72
        || !(usize::from(header_length) - 56).is_multiple_of(8)
        || usize::from(header_length) > fv.len()
    {
        return Err(format!("invalid FV HeaderLength {header_length}"));
    }
    let mut sum: u16 = 0;
    let mut pos: usize = 0;
    while pos < usize::from(header_length) {
        sum = sum.wrapping_add(u16::from_le_bytes([fv[pos], fv[pos + 1]]));
        pos += 2;
    }
    if sum != 0 {
        return Err(format!(
            "invalid FV 16-bit header checksum (sum={sum:#06x})"
        ));
    }
    let mut map_pos: usize = 56;
    let mut total_bytes: u64 = 0;
    let mut saw_term: bool = false;
    while map_pos + 8 <= usize::from(header_length) {
        let num_blocks: u32 = read_u32_le_checked(fv, map_pos)?;
        let block_len: u32 = read_u32_le_checked(fv, map_pos + 4)?;
        map_pos += 8;
        if num_blocks == 0 && block_len == 0 {
            saw_term = true;
            break;
        }
        if num_blocks == 0 || block_len == 0 {
            return Err(String::from("degenerate FV block-map entry"));
        }
        let span: u64 = u64::from(num_blocks)
            .checked_mul(u64::from(block_len))
            .ok_or_else(|| String::from("FV block-map overflow"))?;
        total_bytes = total_bytes
            .checked_add(span)
            .ok_or_else(|| String::from("FV block-map sum overflow"))?;
    }
    if !saw_term || total_bytes != fv_length {
        return Err(String::from(
            "FV block map missing terminator or sum != FvLength",
        ));
    }
    let mut ext_header_range: Option<(usize, usize)> = None;
    if ext_header_offset != 0 {
        let ext_off: usize = usize::from(ext_header_offset);
        if ext_off < usize::from(header_length) || ext_off + 20 > fv.len() {
            return Err(format!("FV ExtHeaderOffset {ext_off:#x} out of bounds"));
        }
        let ext_size: u32 = read_u32_le_checked(fv, ext_off + 16)?;
        if ext_size < 20 || ext_off.saturating_add(ext_size as usize) > fv.len() {
            return Err(format!("FV ExtHeaderSize {ext_size} out of bounds"));
        }
        ext_header_range = Some((ext_off, ext_off + (ext_size as usize)));
    }
    Ok(PiFvHeaderAudit {
        header_length,
        is_ffs3,
        ext_header_range,
    })
}

/// Validates FULL fixed-address x86_64 Universal Payload ELF64 structure at evidence-minting time
/// (`R9-P0-01`): `ET_EXEC`, `EM_X86_64`, disjoint identity-mapped `PT_LOAD` segments, executable
/// entry point inside initialized `PT_LOAD` AND `SHF_EXECINSTR` section, zero `PT_DYNAMIC`/`PT_INTERP`/
/// relocation sections, valid `.upld_info`, and valid PI 1.10 `_FVH` `.upld.*` firmware volumes.
fn validate_universal_payload_elf_structure(
    elf_image: &[u8],
) -> Result<AuditedElfStructure, String> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const PF_X: u32 = 1;
    const SHT_PROGBITS: u32 = 1;
    const SHT_STRTAB: u32 = 3;
    const SHT_RELA: u32 = 4;
    const SHT_DYNAMIC: u32 = 6;
    const SHT_REL: u32 = 9;
    const SHT_RELR: u32 = 19;
    const SHF_EXECINSTR: u64 = 4;
    const MAX_CANONICAL_IDENTITY: u64 = 1u64 << 47;
    const KNOWN_FVS: [&str; 4] = ["uefi_fv", "bds_fv", "sec_fv", "network_fv"];

    if elf_image.len() < 64 {
        return Err(String::from("image shorter than 64-byte ELF64 header"));
    }
    if &elf_image[0..4] != b"\x7fELF" || elf_image[4] != 2 || elf_image[5] != 1 || elf_image[6] != 1
    {
        return Err(String::from("image must be ELF64 little-endian version 1"));
    }
    let e_type: u16 = read_u16_le_checked(elf_image, 16)?;
    let e_machine: u16 = read_u16_le_checked(elf_image, 18)?;
    let e_version: u32 = read_u32_le_checked(elf_image, 20)?;
    if e_type != 2 || e_machine != 62 || e_version != 1 {
        return Err(format!(
            "requires ET_EXEC(2) EM_X86_64(62) EV_CURRENT(1), got type={e_type} machine={e_machine} ver={e_version}"
        ));
    }
    let entry_phys: u64 = read_u64_le_checked(elf_image, 24)?;
    let e_phoff: u64 = read_u64_le_checked(elf_image, 32)?;
    let e_shoff: u64 = read_u64_le_checked(elf_image, 40)?;
    let e_ehsize: u16 = read_u16_le_checked(elf_image, 52)?;
    let e_phentsize: u16 = read_u16_le_checked(elf_image, 54)?;
    let e_phnum: u16 = read_u16_le_checked(elf_image, 56)?;
    let e_shentsize: u16 = read_u16_le_checked(elf_image, 58)?;
    let e_shnum: u16 = read_u16_le_checked(elf_image, 60)?;
    let e_shstrndx: u16 = read_u16_le_checked(elf_image, 62)?;

    if e_ehsize != 64 || e_phentsize != 56 || e_phnum == 0 {
        return Err(String::from("invalid ELF64 program header dimensions"));
    }
    let ph_end: u64 = e_phoff
        .checked_add(u64::from(e_phentsize) * u64::from(e_phnum))
        .ok_or_else(|| String::from("phoff overflow"))?;
    if ph_end > elf_image.len() as u64 {
        return Err(String::from("program header table exceeds image length"));
    }

    let mut seg_spans: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    let mut entry_pt_load: Option<(u64, u64, u64)> = None;
    for idx in 0..u64::from(e_phnum) {
        let off: usize = (e_phoff + idx * 56) as usize;
        let p_type: u32 = read_u32_le_checked(elf_image, off)?;
        if p_type == PT_DYNAMIC || p_type == PT_INTERP {
            return Err(String::from(
                "PT_DYNAMIC/PT_INTERP forbidden in fixed-address ET_EXEC payload",
            ));
        }
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags: u32 = read_u32_le_checked(elf_image, off + 4)?;
        let p_offset: u64 = read_u64_le_checked(elf_image, off + 8)?;
        let p_vaddr: u64 = read_u64_le_checked(elf_image, off + 16)?;
        let p_paddr: u64 = read_u64_le_checked(elf_image, off + 24)?;
        let p_filesz: u64 = read_u64_le_checked(elf_image, off + 32)?;
        let p_memsz: u64 = read_u64_le_checked(elf_image, off + 40)?;
        let p_align: u64 = read_u64_le_checked(elf_image, off + 48)?;

        if p_vaddr != p_paddr {
            return Err(format!("PT_LOAD[{idx}] not identity-mapped"));
        }
        if p_align > 1
            && (!p_align.is_power_of_two() || (p_vaddr % p_align) != (p_offset % p_align))
        {
            return Err(format!("PT_LOAD[{idx}] invalid p_align or congruence"));
        }
        if p_memsz == 0 || p_filesz > p_memsz {
            return Err(format!("PT_LOAD[{idx}] invalid filesz/memsz"));
        }
        let file_end: u64 = p_offset
            .checked_add(p_filesz)
            .ok_or_else(|| String::from("PT_LOAD file_end overflow"))?;
        if file_end > elf_image.len() as u64 {
            return Err(format!("PT_LOAD[{idx}] file slice exceeds image length"));
        }
        let mem_end: u64 = p_paddr
            .checked_add(p_memsz)
            .ok_or_else(|| String::from("PT_LOAD mem_end overflow"))?;
        if mem_end > MAX_CANONICAL_IDENTITY {
            return Err(format!("PT_LOAD[{idx}] exceeds canonical identity ceiling"));
        }
        let init_end: u64 = p_paddr
            .checked_add(p_filesz)
            .ok_or_else(|| String::from("PT_LOAD init_end overflow"))?;
        if (p_flags & PF_X) != 0 && entry_phys >= p_paddr && entry_phys < init_end {
            entry_pt_load = Some((p_paddr, p_offset, p_filesz));
        }
        seg_spans.push((p_paddr, mem_end));
    }
    if seg_spans.is_empty() {
        return Err(String::from("ELF contains zero PT_LOAD segments"));
    }
    seg_spans.sort_unstable();
    for pair in seg_spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(String::from("overlapping PT_LOAD physical segments"));
        }
    }
    let (entry_p_paddr, entry_p_offset, entry_p_filesz): (u64, u64, u64) = entry_pt_load
        .ok_or_else(|| {
            format!("entry point {entry_phys:#x} not in executable initialized PT_LOAD bytes")
        })?;

    if e_shoff == 0 || e_shentsize != 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Err(String::from(
            "missing or invalid ELF64 section header table",
        ));
    }
    let sh_end: u64 = e_shoff
        .checked_add(u64::from(e_shentsize) * u64::from(e_shnum))
        .ok_or_else(|| String::from("shoff overflow"))?;
    if sh_end > elf_image.len() as u64 {
        return Err(String::from("section header table exceeds image length"));
    }
    let strtab_hdr: usize = (e_shoff + u64::from(e_shstrndx) * 64) as usize;
    let strtab_type: u32 = read_u32_le_checked(elf_image, strtab_hdr + 4)?;
    let strtab_off: u64 = read_u64_le_checked(elf_image, strtab_hdr + 24)?;
    let strtab_size: u64 = read_u64_le_checked(elf_image, strtab_hdr + 32)?;
    let strtab_end: u64 = strtab_off
        .checked_add(strtab_size)
        .ok_or_else(|| String::from("shstrtab overflow"))?;
    if strtab_type != SHT_STRTAB || strtab_size == 0 || strtab_end > elf_image.len() as u64 {
        return Err(String::from("invalid .shstrtab section"));
    }
    let strtab: &[u8] = &elf_image[strtab_off as usize..strtab_end as usize];

    let mut fvs: BTreeMap<String, AuditedElfFv> = BTreeMap::<String, AuditedElfFv>::new();
    let mut has_upld_info: bool = false;
    let mut entry_in_exec_section: bool = false;

    for idx in 0..u64::from(e_shnum) {
        let off: usize = (e_shoff + idx * 64) as usize;
        let sh_name: u32 = read_u32_le_checked(elf_image, off)?;
        let sh_type: u32 = read_u32_le_checked(elf_image, off + 4)?;
        let sh_flags: u64 = read_u64_le_checked(elf_image, off + 8)?;
        let sh_addr: u64 = read_u64_le_checked(elf_image, off + 16)?;
        let sh_offset: u64 = read_u64_le_checked(elf_image, off + 24)?;
        let sh_size: u64 = read_u64_le_checked(elf_image, off + 32)?;

        if matches!(sh_type, SHT_REL | SHT_RELA | SHT_RELR | SHT_DYNAMIC) {
            return Err(format!(
                "forbidden runtime relocation/dynamic section sh_type={sh_type}"
            ));
        }
        if sh_type == SHT_PROGBITS && (sh_flags & SHF_EXECINSTR) != 0 && sh_size > 0 {
            let sec_end: Option<u64> = sh_addr.checked_add(sh_size);
            let sec_file_end: Option<u64> = sh_offset.checked_add(sh_size);
            let pt_file_end: u64 = entry_p_offset.saturating_add(entry_p_filesz);
            if sec_end.is_some_and(|e: u64| entry_phys >= sh_addr && entry_phys < e)
                && sec_file_end.is_some_and(|fe: u64| fe <= elf_image.len() as u64)
            {
                // R9-P0-01 D: Enforce exact file-byte correspondence between `e_entry`'s executable
                // `PT_LOAD` segment and its `SHF_EXECINSTR` section so loaded bytes == objdump bytes!
                let pt_entry_off: u64 = entry_p_offset + (entry_phys - entry_p_paddr);
                let sh_entry_off: u64 = sh_offset + (entry_phys - sh_addr);
                let sec_inside_pt_load: bool = sh_addr >= entry_p_paddr
                    && sh_offset >= entry_p_offset
                    && (sh_addr - entry_p_paddr) == (sh_offset - entry_p_offset)
                    && sec_file_end.is_some_and(|fe: u64| fe <= pt_file_end);
                if pt_entry_off == sh_entry_off && sec_inside_pt_load {
                    entry_in_exec_section = true;
                }
            }
        }
        let name: &str = read_elf_cstr(strtab, sh_name as usize)?;
        if name == ".upld_info" {
            if has_upld_info || sh_type != SHT_PROGBITS || sh_size != 56 {
                return Err(String::from("invalid or duplicate .upld_info section"));
            }
            let info_end: u64 = sh_offset
                .checked_add(sh_size)
                .ok_or_else(|| String::from(".upld_info overflow"))?;
            if info_end > elf_image.len() as u64 {
                return Err(String::from(".upld_info exceeds image length"));
            }
            let info_bytes: &[u8] = &elf_image[sh_offset as usize..info_end as usize];
            if &info_bytes[0..4] != b"PLDH" || read_u32_le_checked(info_bytes, 4)? != 56 {
                return Err(String::from(".upld_info missing PLDH magic or size 56"));
            }
            has_upld_info = true;
            continue;
        }
        if let Some(suffix) = name.strip_prefix(".upld.") {
            if !KNOWN_FVS.contains(&suffix) || fvs.contains_key(suffix) || sh_type != SHT_PROGBITS {
                return Err(format!("invalid or duplicate .upld.* section '{name}'"));
            }
            let fv_end: u64 = sh_offset
                .checked_add(sh_size)
                .ok_or_else(|| format!("{name} offset overflow"))?;
            if fv_end > elf_image.len() as u64 {
                return Err(format!("{name} exceeds image length"));
            }
            let fv_hdr: PiFvHeaderAudit = validate_pi_fv_header_audit(
                &elf_image[sh_offset as usize..fv_end as usize],
                sh_size,
            )?;
            fvs.insert(
                String::from(suffix),
                AuditedElfFv {
                    file_offset: sh_offset,
                    fv_length: sh_size,
                    header_length: fv_hdr.header_length,
                    is_ffs3: fv_hdr.is_ffs3,
                    ext_header_range: fv_hdr.ext_header_range,
                },
            );
        }
    }

    if !has_upld_info {
        return Err(String::from(
            "missing required 56-byte .upld_info (PLDH) section in Universal Payload ELF",
        ));
    }
    if !entry_in_exec_section {
        return Err(format!(
            "entry point {entry_phys:#x} is not covered by a file-byte-consistent SHT_PROGBITS + SHF_EXECINSTR section inside its executable PT_LOAD segment"
        ));
    }
    if !fvs.contains_key("uefi_fv") {
        return Err(String::from(
            "missing required .upld.uefi_fv Firmware Volume section",
        ));
    }
    Ok(AuditedElfStructure { fvs })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuditedFfsMember {
    payload_offset: u64,
    payload_size: u64,
    payload_sha256: String,
}

fn format_efi_guid_upper(bytes: &[u8]) -> String {
    let d1: u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2: u16 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3: u16 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Independently enumerates EVERY non-pad PI 1.10 FFS2/FFS3 file across all validated `.upld.*`
/// Firmware Volumes in `elf_image` (`R9-P0-01` C):
/// - Verifies 8-byte FFS alignment, 24-byte `EFI_FFS_FILE_HEADER` bounds & 8-bit header checksum
/// - Skips `EFI_FV_FILETYPE_FFS_PAD` (`0xF0`)
/// - Parses PI `EFI_COMMON_SECTION_HEADER` (`0x10` PE32 / `0x12` TE / `0x19` RAW) with exact size match
/// - Enforces erased `0xFF` trailing free space (rejecting hidden/smuggled bytes after free space)
/// - Rejects duplicate `(fv_id, file_guid)` members!
fn enumerate_pi_fv_ffs_members(
    elf_image: &[u8],
    audited_elf: &AuditedElfStructure,
) -> Result<BTreeMap<(String, String), AuditedFfsMember>, String> {
    const EFI_FV_FILETYPE_FREEFORM: u8 = 0x02;
    const EFI_FV_FILETYPE_FFS_PAD: u8 = 0xF0;
    const EFI_APRIORI_FILE_NAME_GUID_STR: &str = "FC510EE7-FFDC-11D4-BD41-0080C73C8881";
    const FFS_ATTRIB_LARGE_FILE: u8 = 0x01;
    const FFS_ATTRIB_CHECKSUM: u8 = 0x40;
    // Executable / payload PI section types (exactly one permitted per non-pad FFS file).
    const EFI_SECTION_PE32: u8 = 0x10;
    const EFI_SECTION_TE: u8 = 0x12;
    const EFI_SECTION_RAW: u8 = 0x19;
    // Benign metadata PI section types emitted by EDK II GenFds alongside DXE drivers.
    const EFI_SECTION_DXE_DEPEX: u8 = 0x13;
    const EFI_SECTION_VERSION: u8 = 0x14;
    const EFI_SECTION_USER_INTERFACE: u8 = 0x15;
    // Explicitly forbidden nested/opaque container or non-DXE depex section types.
    const EFI_SECTION_COMPRESSION: u8 = 0x01;
    const EFI_SECTION_GUID_DEFINED: u8 = 0x02;
    const EFI_SECTION_FIRMWARE_VOLUME_IMAGE: u8 = 0x17;
    const EFI_SECTION_PEI_DEPEX: u8 = 0x1B;
    const EFI_SECTION_SMM_DEPEX: u8 = 0x1C;

    let mut members: BTreeMap<(String, String), AuditedFfsMember> =
        BTreeMap::<(String, String), AuditedFfsMember>::new();
    let mut apriori_refs: Vec<(String, String)> = Vec::<(String, String)>::new();

    for (fv_id, fv) in &audited_elf.fvs {
        let fv_start: usize = fv.file_offset as usize;
        let fv_len: usize = fv.fv_length as usize;
        let fv_bytes: &[u8] = elf_image
            .get(fv_start..fv_start + fv_len)
            .ok_or_else(|| format!(".upld.{fv_id} slice out of bounds"))?;
        let mut pos: usize = (usize::from(fv.header_length) + 7) & !7;
        let mut seen_apriori: bool = false;

        while pos + 24 <= fv_len {
            let hdr: &[u8] = &fv_bytes[pos..pos + 24];
            if hdr.iter().all(|&b: &u8| b == 0xFF) {
                if !fv_bytes[pos..].iter().all(|&b: &u8| b == 0xFF) {
                    return Err(format!(
                        ".upld.{fv_id} contains non-erased bytes after FFS free-space terminator at {pos:#x}"
                    ));
                }
                break;
            }
            let file_type: u8 = hdr[18];
            let attributes: u8 = hdr[19];
            let size24: usize =
                usize::from(hdr[20]) | (usize::from(hdr[21]) << 8) | (usize::from(hdr[22]) << 16);

            // R13-03 / R14-02 / T1-P1-03: Strict PI 1.10 FFS2 / FFS3 file header validation:
            // - `FFS_ATTRIB_LARGE_FILE (0x01)` is ONLY valid inside an FFS3_GUID FV.
            // - When set: `size24` MUST be 0 AND 64-bit `ExtendedSize` MUST exceed `0x00FF_FFFF`.
            // - When clear: standard 24-byte header with `size24 >= 24`.
            let (ffs_hdr_len, file_size): (usize, usize) = if (attributes & FFS_ATTRIB_LARGE_FILE)
                != 0
            {
                if !fv.is_ffs3 {
                    return Err(format!(
                        ".upld.{fv_id} FFS file at {pos:#x} sets FFS_ATTRIB_LARGE_FILE inside an FFS2 FV (only valid in FFS3)"
                    ));
                }
                if size24 != 0 {
                    return Err(format!(
                        ".upld.{fv_id} FFS file at {pos:#x} sets FFS_ATTRIB_LARGE_FILE with non-zero 24-bit size {size24:#x}"
                    ));
                }
                if pos + 32 > fv_len {
                    return Err(format!(
                        ".upld.{fv_id} truncated FFS3 extended file header at {pos:#x}"
                    ));
                }
                let ext_sz: u64 = read_u64_le_checked(fv_bytes, pos + 24)?;
                if ext_sz <= 0x00FF_FFFF {
                    return Err(format!(
                        ".upld.{fv_id} FFS3 extended file header at {pos:#x} has ExtendedSize {ext_sz:#x} <= 0xFFFFFF"
                    ));
                }
                let ext_usize: usize = usize::try_from(ext_sz)
                    .map_err(|_| format!(".upld.{fv_id} FFS3 extended size overflow"))?;
                (32, ext_usize)
            } else {
                (24, size24)
            };

            let mut hsum: u8 = 0;
            for (idx, &b) in fv_bytes[pos..pos + ffs_hdr_len].iter().enumerate() {
                if idx != 17 && idx != 23 {
                    hsum = hsum.wrapping_add(b);
                }
            }
            if hsum != 0 {
                return Err(format!(
                    ".upld.{fv_id} FFS header at {pos:#x} failed 8-bit checksum (sum={hsum:#04x})"
                ));
            }
            if file_size < ffs_hdr_len || pos.saturating_add(file_size) > fv_len {
                return Err(format!(
                    ".upld.{fv_id} FFS file at {pos:#x} has invalid size {file_size:#x}"
                ));
            }

            // T1-P1-03: Verify IntegrityCheck.File (`hdr[17]`) per PI 1.10 Vol 3 §3.2.3.1.
            let body_start: usize = pos + ffs_hdr_len;
            let body_end: usize = pos + file_size;
            if (attributes & FFS_ATTRIB_CHECKSUM) == 0 {
                if hdr[17] != 0xAA {
                    return Err(format!(
                        ".upld.{fv_id} FFS file at {pos:#x} has IntegrityCheck.File={:#04x} != 0xAA with FFS_ATTRIB_CHECKSUM clear",
                        hdr[17]
                    ));
                }
            } else {
                let dsum: u8 = fv_bytes[body_start..body_end]
                    .iter()
                    .fold(hdr[17], |acc: u8, &b: &u8| acc.wrapping_add(b));
                if dsum != 0 {
                    return Err(format!(
                        ".upld.{fv_id} FFS file at {pos:#x} failed data checksum (sum={dsum:#04x})"
                    ));
                }
            }

            if file_type != EFI_FV_FILETYPE_FFS_PAD {
                // T1-P1-03: Non-pad FFS files must NEVER overlap the FV extended header span.
                if let Some((ext_start, ext_end)) = fv.ext_header_range
                    && pos < ext_end
                    && body_end > ext_start
                {
                    return Err(format!(
                        ".upld.{fv_id} non-pad FFS file [{pos:#x}..{body_end:#x}) overlaps FV extended header [{ext_start:#x}..{ext_end:#x})"
                    ));
                }

                // T1-P0-01: Walk 4-byte-aligned PI sections inside the FFS file body so real EDK II
                // multi-section DXE drivers (`DXE_DEPEX` + `PE32` + `UI` + `VERSION`) are accepted
                // while nested/compressed containers (`0x01`, `0x02`, `0x17`) and multi-code files
                // fail closed!
                let mut sec_pos: usize = body_start;
                let mut found_exec: Option<(usize, usize)> = None;
                let mut found_raw: Option<(usize, usize)> = None;
                while sec_pos < body_end {
                    if body_end - sec_pos < 4 {
                        return Err(format!(
                            ".upld.{fv_id} FFS file at {pos:#x} truncated 4-byte PI section header at {sec_pos:#x}"
                        ));
                    }
                    let sec_hdr: &[u8] = &fv_bytes[sec_pos..sec_pos + 4];
                    let sec_size24: usize = usize::from(sec_hdr[0])
                        | (usize::from(sec_hdr[1]) << 8)
                        | (usize::from(sec_hdr[2]) << 16);
                    let sec_type: u8 = sec_hdr[3];
                    if matches!(
                        sec_type,
                        EFI_SECTION_COMPRESSION
                            | EFI_SECTION_GUID_DEFINED
                            | EFI_SECTION_FIRMWARE_VOLUME_IMAGE
                            | EFI_SECTION_PEI_DEPEX
                            | EFI_SECTION_SMM_DEPEX
                    ) {
                        return Err(format!(
                            ".upld.{fv_id} FFS file at {pos:#x} contains forbidden nested/opaque PI section type {sec_type:#04x}"
                        ));
                    }
                    let is_exec: bool = matches!(sec_type, EFI_SECTION_PE32 | EFI_SECTION_TE);
                    let is_raw: bool = sec_type == EFI_SECTION_RAW;
                    let is_metadata: bool = matches!(
                        sec_type,
                        EFI_SECTION_DXE_DEPEX | EFI_SECTION_VERSION | EFI_SECTION_USER_INTERFACE
                    );
                    if !is_exec && !is_raw && !is_metadata {
                        return Err(format!(
                            ".upld.{fv_id} FFS file at {pos:#x} has unsupported PI section type {sec_type:#04x}"
                        ));
                    }
                    // R13-03 / R14-02: Support BOTH 4-byte `EFI_COMMON_SECTION_HEADER` AND 8-byte
                    // PI 1.10 `EFI_COMMON_SECTION_HEADER2` (`sec_size24 == 0xFFFFFF`, requiring
                    // `ExtendedSize > 0xFFFFFF`).
                    let (sec_hdr_len, sec_size): (usize, usize) = if sec_size24 == 0x00FF_FFFF {
                        if body_end - sec_pos < 8 {
                            return Err(format!(
                                ".upld.{fv_id} FFS file at {pos:#x} truncated extended section header at {sec_pos:#x}"
                            ));
                        }
                        let ext_sec: u32 = read_u32_le_checked(fv_bytes, sec_pos + 4)?;
                        if ext_sec <= 0x00FF_FFFF {
                            return Err(format!(
                                ".upld.{fv_id} FFS3 extended section header at {pos:#x} has ExtendedSize {ext_sec:#x} <= 0xFFFFFF"
                            ));
                        }
                        (8, ext_sec as usize)
                    } else {
                        (4, sec_size24)
                    };
                    if sec_size < sec_hdr_len || sec_pos.saturating_add(sec_size) > body_end {
                        return Err(format!(
                            ".upld.{fv_id} FFS file at {pos:#x} section at {sec_pos:#x} has invalid size {sec_size:#x}"
                        ));
                    }
                    if is_exec {
                        if found_exec.is_some() {
                            return Err(format!(
                                ".upld.{fv_id} FFS file at {pos:#x} contains multiple executable PE32/TE sections"
                            ));
                        }
                        found_exec = Some((sec_pos + sec_hdr_len, sec_size - sec_hdr_len));
                    } else if is_raw {
                        if found_raw.is_some() {
                            return Err(format!(
                                ".upld.{fv_id} FFS file at {pos:#x} contains multiple RAW sections"
                            ));
                        }
                        found_raw = Some((sec_pos + sec_hdr_len, sec_size - sec_hdr_len));
                    }
                    let sec_end: usize = sec_pos + sec_size;
                    if sec_end == body_end {
                        break;
                    }
                    let next_aligned: usize = (sec_end + 3) & !3;
                    if next_aligned > body_end {
                        return Err(format!(
                            ".upld.{fv_id} FFS file at {pos:#x} has unaligned trailing bytes after section at {sec_pos:#x}"
                        ));
                    }
                    if !fv_bytes[sec_end..next_aligned]
                        .iter()
                        .all(|&b: &u8| b == 0x00)
                    {
                        return Err(format!(
                            ".upld.{fv_id} FFS file at {pos:#x} contains non-zero inter-section padding at {sec_end:#x}"
                        ));
                    }
                    sec_pos = next_aligned;
                }

                let guid: String = format_efi_guid_upper(&hdr[0..16]);
                if file_type == EFI_FV_FILETYPE_FREEFORM && guid == EFI_APRIORI_FILE_NAME_GUID_STR {
                    if seen_apriori {
                        return Err(format!(
                            ".upld.{fv_id} contains duplicate APRIORI file at {pos:#x}"
                        ));
                    }
                    seen_apriori = true;
                    if found_exec.is_some() {
                        return Err(format!(
                            ".upld.{fv_id} APRIORI file at {pos:#x} must not contain executable PE32/TE code"
                        ));
                    }
                    let (raw_off, raw_sz): (usize, usize) = found_raw.ok_or_else(|| {
                        format!(".upld.{fv_id} APRIORI file at {pos:#x} missing RAW GUID list")
                    })?;
                    if raw_sz == 0 || !raw_sz.is_multiple_of(16) {
                        return Err(format!(
                            ".upld.{fv_id} APRIORI file at {pos:#x} has invalid GUID list length {raw_sz}"
                        ));
                    }
                    let mut gpos: usize = raw_off;
                    while gpos < raw_off + raw_sz {
                        apriori_refs.push((
                            fv_id.clone(),
                            format_efi_guid_upper(&fv_bytes[gpos..gpos + 16]),
                        ));
                        gpos += 16;
                    }
                    pos = (body_end + 7) & !7;
                    continue;
                }

                let (payload_off, payload_sz): (usize, usize) =
                    found_exec.or(found_raw).ok_or_else(|| {
                        format!(
                            ".upld.{fv_id} FFS file at {pos:#x} lacks a PE32/TE/RAW payload section"
                        )
                    })?;
                let payload_bytes: &[u8] = &fv_bytes[payload_off..payload_off + payload_sz];
                let key: (String, String) = (fv_id.clone(), guid.clone());
                if members
                    .insert(
                        key,
                        AuditedFfsMember {
                            payload_offset: payload_off as u64,
                            payload_size: payload_sz as u64,
                            payload_sha256: sha256_hex(payload_bytes),
                        },
                    )
                    .is_some()
                {
                    return Err(format!(
                        ".upld.{fv_id} contains duplicate FFS FILE_GUID {guid}"
                    ));
                }
            }
            pos = (pos + file_size + 7) & !7;
        }
        if pos < fv_len && !fv_bytes[pos..].iter().all(|&b: &u8| b == 0xFF) {
            return Err(format!(
                ".upld.{fv_id} has unparsed trailing non-erased bytes at {pos:#x}"
            ));
        }
    }

    for (fv_id, ref_guid) in apriori_refs {
        if !members.contains_key(&(fv_id.clone(), ref_guid.clone())) {
            return Err(format!(
                ".upld.{fv_id} APRIORI references unknown or non-member FILE_GUID={ref_guid}"
            ));
        }
    }
    Ok(members)
}

static AUDIT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_unique_audit_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let seq: u64 = AUDIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir: PathBuf =
        std::env::temp_dir().join(format!("sidekernel-{prefix}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create temp dir: {e}"))?;
    Ok(dir)
}

fn collect_tree_files_excluding_git(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir '{}': {e}", dir.display()))?;
    for ent_res in entries {
        let ent = ent_res.map_err(|e| format!("dir entry: {e}"))?;
        let path: PathBuf = ent.path();
        if path.file_name().is_some_and(|n| n == ".git") {
            continue;
        }
        if path.is_dir() {
            collect_tree_files_excluding_git(root, &path, out)?;
        } else if path.is_file() {
            let rel: &Path = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix: {e}"))?;
            let rel_str: String = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<String>>()
                .join("/");
            out.insert(rel_str);
        }
    }
    Ok(())
}

/// Computes a deterministic SHA-256 over a directory tree (sorted relative paths + exact raw file bytes).
fn compute_directory_tree_sha256(root: &Path) -> Result<String, String> {
    let mut files: BTreeSet<String> = BTreeSet::<String>::new();
    collect_tree_files_excluding_git(root, root, &mut files)?;
    let mut buf: Vec<u8> = Vec::<u8>::new();
    buf.extend_from_slice(b"SKTREE-V1\n");
    for rel in &files {
        let bytes: Vec<u8> = fs::read(root.join(rel)).map_err(|e| format!("read '{rel}': {e}"))?;
        buf.extend_from_slice(&(rel.len() as u64).to_le_bytes());
        buf.extend_from_slice(rel.as_bytes());
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(&sha256_bytes(&bytes));
    }
    Ok(sha256_hex(&buf))
}

/// Exports the clean pinned upstream `edk2_checkout` `HEAD` into a disposable temp directory
/// (100% read-only on `edk2_checkout`), applies all 8 verified patches in exact order, and computes
/// the canonical patched-tree SHA-256 digest (`R9-P0-01` A).
fn compute_patched_source_tree_sha256(
    edk2_checkout: &Path,
    verified_patch_paths: &[PathBuf],
) -> Result<String, String> {
    let tmp_root: PathBuf = make_unique_audit_temp_dir("patched-tree")?;
    let archive_path: PathBuf = tmp_root.join("head.tar");
    let tree_dir: PathBuf = tmp_root.join("tree");
    let result: Result<String, String> = (|| {
        fs::create_dir_all(&tree_dir).map_err(|e| format!("mkdir tree: {e}"))?;
        let arch_out: Output = Command::new("git")
            .arg("--no-optional-locks")
            .arg("-C")
            .arg(edk2_checkout)
            .args(["archive", "--format=tar", "-o"])
            .arg(&archive_path)
            .arg("HEAD")
            .output()
            .map_err(|e| format!("git archive failed: {e}"))?;
        if !arch_out.status.success() {
            return Err(format!(
                "git archive HEAD failed: {}",
                String::from_utf8_lossy(&arch_out.stderr).trim()
            ));
        }
        let tar_out: Output = Command::new("tar")
            .arg("-xf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&tree_dir)
            .output()
            .map_err(|e| format!("tar extract failed: {e}"))?;
        if !tar_out.status.success() {
            return Err(format!(
                "tar extract failed: {}",
                String::from_utf8_lossy(&tar_out.stderr).trim()
            ));
        }
        let init_out: Output = Command::new("git")
            .arg("-C")
            .arg(&tree_dir)
            .args(["init", "-q"])
            .output()
            .map_err(|e| format!("git init temp tree failed: {e}"))?;
        if !init_out.status.success() {
            return Err(String::from("git init temp tree failed"));
        }
        for pp in verified_patch_paths {
            let apply_out: Output = Command::new("git")
                .arg("-C")
                .arg(&tree_dir)
                .args(["apply", "--whitespace=nowarn"])
                .arg(pp)
                .output()
                .map_err(|e| format!("git apply on temp tree failed: {e}"))?;
            if !apply_out.status.success() {
                return Err(format!(
                    "applying verified patch '{}' to exported HEAD failed: {}",
                    pp.display(),
                    String::from_utf8_lossy(&apply_out.stderr).trim()
                ));
            }
        }
        compute_directory_tree_sha256(&tree_dir)
    })();
    let _ = fs::remove_dir_all(&tmp_root);
    result
}

/// Domain-separated canonical attestation message signed by the trusted EDK II builder (`R9-P0-01` A).
fn build_record_attestation_message(record_bytes: &[u8]) -> Vec<u8> {
    let mut msg: Vec<u8> = Vec::<u8>::new();
    msg.extend_from_slice(b"sidekernel-edk2-build-record-v1\n");
    msg.extend_from_slice(sha256_hex(record_bytes).as_bytes());
    msg.push(b'\n');
    msg
}

/// Verifies detached raw 64-byte Ed25519 builder attestation (`build-record.toml.sig`) against
/// the Level-A locked trusted builder public key using OpenSSL (`R9-P0-01` A).
fn verify_ed25519_build_record_attestation(
    trusted_pubkey_path: &Path,
    record_bytes: &[u8],
    sig_path: &Path,
    sig_bytes: &[u8],
) -> Result<(), String> {
    if sig_bytes.len() != 64 {
        return Err(format!(
            "Ed25519 attestation signature must be exactly 64 bytes, got {}",
            sig_bytes.len()
        ));
    }
    let tmp_dir: PathBuf = make_unique_audit_temp_dir("ed25519-verify")?;
    let msg_path: PathBuf = tmp_dir.join("attest_msg.bin");
    let res: Result<(), String> = (|| {
        let msg: Vec<u8> = build_record_attestation_message(record_bytes);
        fs::write(&msg_path, &msg).map_err(|e| format!("write attestation msg: {e}"))?;
        let out: Output = Command::new("openssl")
            .args(["pkeyutl", "-verify", "-pubin", "-inkey"])
            .arg(trusted_pubkey_path)
            .args(["-rawin", "-in"])
            .arg(&msg_path)
            .arg("-sigfile")
            .arg(sig_path)
            .output()
            .map_err(|e| format!("failed to invoke openssl pkeyutl -verify: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Ed25519 builder attestation verification failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn resolve_safe_relative_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.starts_with('/') {
        return Err(format!("path '{rel}' must be non-empty and relative"));
    }
    let rel_path: &Path = Path::new(rel);
    for comp in rel_path.components() {
        if !matches!(comp, std::path::Component::Normal(_)) {
            return Err(format!("path '{rel}' contains disallowed component"));
        }
    }
    let canon_root: PathBuf =
        fs::canonicalize(root).map_err(|e| format!("failed to canonicalize root: {e}"))?;
    let candidate: PathBuf = canon_root.join(rel_path);
    let canon_candidate: PathBuf = fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to canonicalize '{}': {e}", candidate.display()))?;
    if !canon_candidate.starts_with(&canon_root) || !canon_candidate.is_file() {
        return Err(format!(
            "path '{rel}' escapes directory root or is not a regular file"
        ));
    }
    Ok(canon_candidate)
}

/// Validates that an authenticated module binary has a genuine x86-64 machine header (`R13-01`):
/// - ELF64 little-endian `EM_X86_64` (62), OR
/// - PE32+ / COFF `IMAGE_FILE_MACHINE_AMD64` (`0x8664`) with PE32+ optional magic (`0x020B`), OR
/// - UEFI Terse Executable (`"VZ"`) `IMAGE_FILE_MACHINE_AMD64` (`0x8664`).
///
/// Rejects 32-bit i386, ARM64, and unrecognized binary formats BEFORE running `objdump`!
fn validate_x86_64_module_binary_header(bin_bytes: &[u8]) -> Result<(), String> {
    if bin_bytes.len() >= 20 && &bin_bytes[0..4] == b"\x7fELF" {
        let class: u8 = bin_bytes[4];
        let endian: u8 = bin_bytes[5];
        let machine: u16 = read_u16_le_checked(bin_bytes, 18)?;
        if class == 2 && endian == 1 && machine == 62 {
            return Ok(());
        }
        return Err(format!(
            "module ELF binary is not 64-bit little-endian EM_X86_64 (class={class}, endian={endian}, e_machine={machine})"
        ));
    }
    if bin_bytes.len() >= 64 && &bin_bytes[0..2] == b"MZ" {
        let pe_off: usize = read_u32_le_checked(bin_bytes, 0x3C)? as usize;
        if pe_off.saturating_add(26) <= bin_bytes.len()
            && &bin_bytes[pe_off..pe_off + 4] == b"PE\0\0"
        {
            let machine: u16 = read_u16_le_checked(bin_bytes, pe_off + 4)?;
            let opt_magic: u16 = read_u16_le_checked(bin_bytes, pe_off + 24)?;
            if machine == 0x8664 && opt_magic == 0x020B {
                return Ok(());
            }
            return Err(format!(
                "module PE binary is not PE32+ AMD64 (machine={machine:#06x}, opt_magic={opt_magic:#06x})"
            ));
        }
    }
    if bin_bytes.len() >= 40 && &bin_bytes[0..2] == b"VZ" {
        let machine: u16 = read_u16_le_checked(bin_bytes, 2)?;
        if machine == 0x8664 {
            return Ok(());
        }
        return Err(format!(
            "module TE binary is not AMD64 (machine={machine:#06x})"
        ));
    }
    Err(String::from(
        "module binary is not a supported x86-64 ELF64, PE32+, or UEFI TE image",
    ))
}

fn run_objdump_disassembly(binary_path: &Path) -> Result<String, String> {
    let bin_bytes: Vec<u8> = fs::read(binary_path).map_err(|e| {
        format!(
            "failed to read module binary '{}' before objdump: {e}",
            binary_path.display()
        )
    })?;
    validate_x86_64_module_binary_header(&bin_bytes)?;
    let out: Output = Command::new("objdump")
        .env("LC_ALL", "C")
        .args(["-d", "-M", "intel"])
        .arg(binary_path)
        .output()
        .map_err(|e| {
            format!(
                "failed to invoke objdump on '{}': {e}",
                binary_path.display()
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "objdump failed on '{}': {}",
            binary_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text: String = String::from_utf8_lossy(&out.stdout).into_owned();
    // R13-01: Confirm GNU objdump itself recognized an x86-64 file format banner!
    let has_x86_64_format: bool = text.lines().any(|line: &str| {
        line.contains("file format elf64-x86-64")
            || line.contains("file format pei-x86-64")
            || line.contains("file format pe-x86-64")
    });
    if !has_x86_64_format {
        return Err(format!(
            "objdump did not report an x86-64 file format for '{}'",
            binary_path.display()
        ));
    }
    // R9-P0-01 B: Require at least ONE genuine addressed & byte-encoded decoded x86-64 instruction
    // (NEVER satisfied by headers/banners like `file format elf64-x86-64` on data-only binaries!).
    let has_instruction: bool = text
        .lines()
        .any(|line: &str| extract_addressed_objdump_instruction(line).is_some());
    if !has_instruction {
        return Err(format!(
            "objdump produced zero decoded executable x86-64 instructions for '{}'",
            binary_path.display()
        ));
    }
    Ok(text)
}

/// Computes a deterministic SHA-256 digest over ALL authenticated audit inputs (`R9-P0-01`):
/// lockfile, DSC template, reviewed policies, optional build record + patches + module binary
/// digests, ELF digest, canonical `NormalizedBuildReport`, every module's disassembly digest,
/// and every derived firmware flag!
#[allow(clippy::too_many_arguments)]
fn canonical_evidence_bundle_digest(
    provenance: EvidenceProvenance,
    elf_sha256: &[u8; 32],
    lock_bytes: &[u8],
    dsc_bytes: &[u8],
    mod_policy_bytes: &[u8],
    lib_policy_bytes: &[u8],
    production_record_bytes: Option<&[u8]>,
    attestation_pubkey_bytes: Option<&[u8]>,
    attestation_sig_bytes: Option<&[u8]>,
    patched_source_tree_sha256: Option<&str>,
    patch_digests: &[(u32, String, String)],
    module_binary_digests: &BTreeMap<String, String>,
    br: &NormalizedBuildReport,
    module_disassembly: &BTreeMap<String, String>,
    configured_uefi_region_size: u64,
    use_1g_page_tables: bool,
    require_below_4g_workspace: bool,
    require_bds_fv: bool,
    allow_no_pci: bool,
    patched_multi_root_segment_info: bool,
    clock_provider_wired: bool,
) -> [u8; 32] {
    let mut buf: Vec<u8> = Vec::<u8>::new();
    buf.extend_from_slice(match provenance {
        EvidenceProvenance::ProductionVerified => b"PROV:PRODUCTION\n",
        EvidenceProvenance::OfflineSyntheticFixture => b"PROV:SYNTHETIC\n",
    });
    buf.extend_from_slice(b"ELF:");
    buf.extend_from_slice(elf_sha256);
    buf.extend_from_slice(b"LOCK:");
    buf.extend_from_slice(&sha256_bytes(lock_bytes));
    buf.extend_from_slice(b"DSC:");
    buf.extend_from_slice(&sha256_bytes(dsc_bytes));
    buf.extend_from_slice(b"MODPOL:");
    buf.extend_from_slice(&sha256_bytes(mod_policy_bytes));
    buf.extend_from_slice(b"LIBPOL:");
    buf.extend_from_slice(&sha256_bytes(lib_policy_bytes));
    if let Some(rec) = production_record_bytes {
        buf.extend_from_slice(b"BUILDREC:");
        buf.extend_from_slice(&sha256_bytes(rec));
    }
    if let Some(pk) = attestation_pubkey_bytes {
        buf.extend_from_slice(b"ATTESTPUB:");
        buf.extend_from_slice(&sha256_bytes(pk));
    }
    if let Some(sig) = attestation_sig_bytes {
        buf.extend_from_slice(b"ATTESTSIG:");
        buf.extend_from_slice(&sha256_bytes(sig));
    }
    if let Some(tree_sha) = patched_source_tree_sha256 {
        buf.extend_from_slice(b"PATCHEDTREE:");
        buf.extend_from_slice(tree_sha.as_bytes());
    }
    buf.extend_from_slice(b"PATCHES\n");
    for (order, name, digest) in patch_digests {
        buf.extend_from_slice(&order.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(digest.as_bytes());
        buf.push(b'\n');
    }
    buf.extend_from_slice(b"MODBINS\n");
    for (m, digest) in module_binary_digests {
        buf.extend_from_slice(m.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(digest.as_bytes());
        buf.push(b'\n');
    }
    let mut mods: Vec<&str> = br.resolved_modules.iter().map(String::as_str).collect();
    mods.sort_unstable();
    buf.extend_from_slice(b"MODS\n");
    for m in mods {
        buf.extend_from_slice(m.as_bytes());
        buf.push(b'\n');
    }
    buf.extend_from_slice(b"FVS\n");
    for f in &br.fv_modules {
        buf.extend_from_slice(f.as_bytes());
        buf.push(b'\n');
    }
    buf.extend_from_slice(b"LIBS\n");
    for (m, lm) in &br.module_libraries {
        buf.extend_from_slice(m.as_bytes());
        buf.push(b':');
        for (cls, inf) in lm {
            buf.extend_from_slice(cls.as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(inf.as_bytes());
            buf.push(b';');
        }
        buf.push(b'\n');
    }
    buf.extend_from_slice(b"PCDS\n");
    for (k, v) in &br.effective_pcds {
        buf.extend_from_slice(k.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(v.as_bytes());
        buf.push(b'\n');
    }
    buf.extend_from_slice(b"DISASM\n");
    for (m, dis) in module_disassembly {
        buf.extend_from_slice(m.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(&sha256_bytes(dis.as_bytes()));
        buf.push(b'\n');
    }
    buf.extend_from_slice(b"FLAGS:");
    buf.extend_from_slice(&configured_uefi_region_size.to_le_bytes());
    buf.push(u8::from(use_1g_page_tables));
    buf.push(u8::from(require_below_4g_workspace));
    buf.push(u8::from(require_bds_fv));
    buf.push(u8::from(allow_no_pci));
    buf.push(u8::from(patched_multi_root_segment_info));
    buf.push(u8::from(clock_provider_wired));
    sha256_bytes(&buf)
}

struct AuthenticatedFirmwareContext {
    lock: Edk2Lock,
    lock_text: String,
    dsc_text: String,
    mod_policy_text: String,
    lib_policy_text: String,
    module_policy: ModulePolicy,
    library_policy: LibraryPolicy,
}

fn load_authenticated_firmware_context(
    firmware_dir: &Path,
    expected_commit: &str,
    report: &mut AuditReport,
) -> Result<AuthenticatedFirmwareContext, AuditReport> {
    match run_level_a_hermetic_audit_with_pin(firmware_dir, expected_commit) {
        Ok(a_rep) => report.extend(a_rep),
        Err(err) => {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: firmware_dir.display().to_string(),
                message: format!("Level A firmware directory authentication failed: {err}"),
            });
            return Err(report.clone());
        }
    }
    let lock_text: String = read_utf8(&firmware_dir.join("edk2.lock")).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock"),
            message: e.to_string(),
        });
        report.clone()
    })?;
    let (lock, lock_rep): (Edk2Lock, AuditReport) =
        parse_and_audit_edk2_lock_with_pin(&lock_text, expected_commit).map_err(|e| {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("firmware/edk2.lock"),
                message: e.to_string(),
            });
            report.clone()
        })?;
    report.extend(lock_rep);
    let dsc_text: String =
        read_utf8(&firmware_dir.join("SideKernelPayload.dsc.in")).map_err(|e| {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("firmware/SideKernelPayload.dsc.in"),
                message: e.to_string(),
            });
            report.clone()
        })?;
    let mod_policy_text: String =
        read_utf8(&firmware_dir.join("policy/modules.toml")).map_err(|e| {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("firmware/policy/modules.toml"),
                message: e.to_string(),
            });
            report.clone()
        })?;
    let lib_policy_text: String =
        read_utf8(&firmware_dir.join("policy/libraries.toml")).map_err(|e| {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("firmware/policy/libraries.toml"),
                message: e.to_string(),
            });
            report.clone()
        })?;
    let module_policy: ModulePolicy = parse_module_policy(&mod_policy_text).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/policy/modules.toml"),
            message: e.to_string(),
        });
        report.clone()
    })?;
    let library_policy: LibraryPolicy = parse_library_policy(&lib_policy_text).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/policy/libraries.toml"),
            message: e.to_string(),
        });
        report.clone()
    })?;
    Ok(AuthenticatedFirmwareContext {
        lock,
        lock_text,
        dsc_text,
        mod_policy_text,
        lib_policy_text,
        module_policy,
        library_policy,
    })
}

/// Exclusive production constructor of `SealedFirmwareAuditEvidence` (`R9-P0-01`).
///
/// Takes ONLY filesystem roots (`firmware_dir`, `edk2_checkout`, `build_output_dir`) — NEVER
/// disconnected caller-supplied ELF bytes, pre-parsed reports, disassembly strings, or booleans!
/// Authenticates the complete chain of custody from disk:
/// 1. Level A hermetic inventory & SHA-256 verification of `firmware_dir` against `PINNED_EDK2_COMMIT`,
/// 2. All 8 mandatory patches marked `"verified"`, raw patch files verified via `verify_patch_file_bytes`,
/// 3. Clean Level B pinned upstream checkout + non-mutating `git apply --check` of all 8 patches in order,
/// 4. `<build_output_dir>/build-record.toml` cross-bound to `edk2.lock`, DSC template, and all 8 patches,
/// 5. Full Universal Payload ELF64/FV structural validation (`ET_EXEC`, `PT_LOAD`, `_FVH` FVs),
/// 6. Authenticated Level C build report parsed from disk & audited against reviewed policies,
/// 7. Exact 1:1 module binary linkage verified byte-for-byte against ELF `PT_LOAD` / `.upld.*` FV sections,
/// 8. Direct `objdump -d -M intel` disassembly and x86_64 safety audit over every verified module binary.
///
/// Unconditionally fails closed against the current checked-in `firmware/edk2.lock` until M7.3b.2/M7.3c.
pub fn mint_production_firmware_evidence(
    firmware_dir: &Path,
    edk2_checkout: &Path,
    build_output_dir: &Path,
) -> Result<SealedFirmwareAuditEvidence, AuditReport> {
    mint_production_firmware_evidence_with_pin(
        firmware_dir,
        edk2_checkout,
        build_output_dir,
        PINNED_EDK2_COMMIT,
    )
}

fn mint_production_firmware_evidence_with_pin(
    firmware_dir: &Path,
    edk2_checkout: &Path,
    build_output_dir: &Path,
    expected_commit: &str,
) -> Result<SealedFirmwareAuditEvidence, AuditReport> {
    let mut report: AuditReport = AuditReport::default();

    // 1. Authenticate reviewed policies, DSC, and lockfile directly from `firmware_dir` via Level A.
    let AuthenticatedFirmwareContext {
        lock,
        lock_text,
        dsc_text,
        mod_policy_text,
        lib_policy_text,
        module_policy,
        library_policy,
    } = load_authenticated_firmware_context(firmware_dir, expected_commit, &mut report)?;

    let actual_lock_sha: String = sha256_hex(lock_text.as_bytes());
    let actual_dsc_sha: String = sha256_hex(dsc_text.as_bytes());

    // 2. Require ALL 8 mandatory patches `"verified"` AND verify raw patch file bytes on disk!
    let mut patch6_verified: bool = false;
    let mut patch7_verified: bool = false;
    let mut verified_patch_paths: Vec<PathBuf> = Vec::<PathBuf>::new();
    let mut verified_patch_digests: Vec<(u32, String, String)> =
        Vec::<(u32, String, String)>::new();
    for p in &lock.patches {
        if p.status != "verified" {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/edk2.lock#patch-{}", p.order),
                message: format!(
                    "production evidence requires verified patch '{}' (current status: '{}')",
                    p.name, p.status
                ),
            });
            continue;
        }
        let rel_patch: String = format!("patches/{}", p.name);
        match resolve_safe_relative_path(firmware_dir, &rel_patch) {
            Ok(patch_path) => match fs::read(&patch_path) {
                Ok(patch_bytes) => match verify_patch_file_bytes(p, &patch_bytes) {
                    Ok(digest) => {
                        if p.order == 6 {
                            patch6_verified = true;
                        }
                        if p.order == 7 {
                            patch7_verified = true;
                        }
                        verified_patch_paths.push(patch_path);
                        verified_patch_digests.push((p.order, p.name.clone(), digest));
                    }
                    Err(err) => report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::Provenance,
                        location: format!("firmware/{rel_patch}"),
                        message: err.to_string(),
                    }),
                },
                Err(err) => report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("firmware/{rel_patch}"),
                    message: format!("failed to read patch file: {err}"),
                }),
            },
            Err(err) => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/{rel_patch}"),
                message: format!("verified patch file missing or unsafe: {err}"),
            }),
        }
    }

    // 3. Level B pinned upstream checkout + clean sequential `git apply --check` + independent
    //    patched-source-tree digest computation (100% read-only on `edk2_checkout`, `R9-P0-01` A)!
    let mut actual_patched_tree_sha: Option<String> = None;
    match verify_level_b_upstream_checkout(Some(edk2_checkout), &lock) {
        Ok(LevelBStatus::PinnedCommitVerified { .. }) => {
            if verified_patch_paths.len() == lock.patches.len() && !verified_patch_paths.is_empty()
            {
                // Independently export clean HEAD to a temp directory (100% read-only on `edk2_checkout`),
                // apply all 8 verified patches sequentially in order, and hash the resulting tree.
                match compute_patched_source_tree_sha256(edk2_checkout, &verified_patch_paths) {
                    Ok(tree_sha) => actual_patched_tree_sha = Some(tree_sha),
                    Err(err) => report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::Provenance,
                        location: String::from("LEVEL_B:patch_apply"),
                        message: err,
                    }),
                }
            }
        }
        Ok(LevelBStatus::SkippedNoUpstream) => report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("LEVEL_B:upstream"),
            message: String::from(
                "production firmware evidence requires verified pinned upstream edk2 checkout",
            ),
        }),
        Err(err) => report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("LEVEL_B:upstream"),
            message: err.to_string(),
        }),
    }

    // 3b. Authenticate trusted builder Ed25519 public key locked in `firmware/edk2.lock` (`R9-P0-01` A)!
    let mut trusted_pubkey: Option<(PathBuf, Vec<u8>)> = None;
    if lock.attestation.status != "verified" {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("firmware/edk2.lock#attestation"),
            message: format!(
                "production evidence requires verified builder attestation trust anchor (current status: '{}')",
                lock.attestation.status
            ),
        });
    } else if let (Some(pk_rel), Some(expected_pk_sha)) = (
        lock.attestation.pubkey_path.as_deref(),
        lock.attestation.pubkey_sha256.as_deref(),
    ) {
        match resolve_safe_relative_path(firmware_dir, pk_rel) {
            Ok(pk_path) => match fs::read(&pk_path) {
                Ok(pk_bytes) => {
                    let actual_pk_sha: String = sha256_hex(&pk_bytes);
                    if actual_pk_sha != expected_pk_sha {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: AuditCategory::Provenance,
                            location: format!("firmware/{pk_rel}"),
                            message: format!(
                                "trusted builder pubkey SHA-256 mismatch (expected '{expected_pk_sha}', got '{actual_pk_sha}')"
                            ),
                        });
                    } else {
                        trusted_pubkey = Some((pk_path, pk_bytes));
                    }
                }
                Err(err) => report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("firmware/{pk_rel}"),
                    message: format!("failed to read trusted builder pubkey: {err}"),
                }),
            },
            Err(err) => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("firmware/{pk_rel}"),
                message: format!("trusted builder pubkey missing or unsafe: {err}"),
            }),
        }
    }

    // 4. Read & authenticate `<build_output_dir>/build-record.toml`.
    let record_path: PathBuf =
        match resolve_safe_relative_path(build_output_dir, "build-record.toml") {
            Ok(p) => p,
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: String::from("build-record.toml"),
                    message: format!("missing or unsafe production build record: {err}"),
                });
                return Err(report);
            }
        };
    let record_bytes: Vec<u8> = fs::read(&record_path).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml"),
            message: format!("failed to read build-record.toml: {e}"),
        });
        report.clone()
    })?;
    let record_text: &str = std::str::from_utf8(&record_bytes).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml"),
            message: format!("build-record.toml is not valid UTF-8: {e}"),
        });
        report.clone()
    })?;
    let build_record: ProductionBuildRecord = toml::from_str(record_text).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml"),
            message: format!("failed to parse build-record.toml: {e}"),
        });
        report.clone()
    })?;

    if build_record.schema_version != 1 {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml"),
            message: format!(
                "expected build record schema_version = 1, got {}",
                build_record.schema_version
            ),
        });
    }
    if build_record.profile_id != lock.upstream.profile_id {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml#profile_id"),
            message: format!(
                "build record profile_id '{}' != edk2.lock '{}'",
                build_record.profile_id, lock.upstream.profile_id
            ),
        });
    }
    if build_record.upstream_commit != lock.upstream.commit {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml#upstream_commit"),
            message: format!(
                "build record upstream_commit '{}' != edk2.lock '{}'",
                build_record.upstream_commit, lock.upstream.commit
            ),
        });
    }
    if build_record.edk2_lock_sha256 != actual_lock_sha {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml#edk2_lock_sha256"),
            message: format!(
                "build record edk2_lock_sha256 '{}' != actual '{actual_lock_sha}'",
                build_record.edk2_lock_sha256
            ),
        });
    }
    if build_record.dsc_template_sha256 != actual_dsc_sha {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml#dsc_template_sha256"),
            message: format!(
                "build record dsc_template_sha256 '{}' != actual '{actual_dsc_sha}'",
                build_record.dsc_template_sha256
            ),
        });
    }
    if let Some(ref expected_tree_sha) = actual_patched_tree_sha {
        if build_record.patched_source_tree_sha256 != *expected_tree_sha {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("build-record.toml#patched_source_tree_sha256"),
                message: format!(
                    "build record patched_source_tree_sha256 '{}' != independently reconstructed patched tree '{expected_tree_sha}'",
                    build_record.patched_source_tree_sha256
                ),
            });
        }
    } else {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml#patched_source_tree_sha256"),
            message: String::from(
                "cannot verify patched_source_tree_sha256 without clean Level B checkout & verified patches",
            ),
        });
    }
    // 4b. Verify detached Ed25519 builder attestation (`build-record.toml.sig`) over `record_bytes`!
    let mut verified_sig_bytes: Option<Vec<u8>> = None;
    match resolve_safe_relative_path(build_output_dir, "build-record.toml.sig") {
        Ok(sig_path) => match fs::read(&sig_path) {
            Ok(sig_bytes) => {
                if let Some((ref pk_path, _)) = trusted_pubkey {
                    match verify_ed25519_build_record_attestation(
                        pk_path,
                        &record_bytes,
                        &sig_path,
                        &sig_bytes,
                    ) {
                        Ok(()) => verified_sig_bytes = Some(sig_bytes),
                        Err(err) => report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: AuditCategory::Provenance,
                            location: String::from("build-record.toml.sig"),
                            message: err,
                        }),
                    }
                }
            }
            Err(err) => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: String::from("build-record.toml.sig"),
                message: format!("failed to read detached Ed25519 attestation signature: {err}"),
            }),
        },
        Err(err) => report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml.sig"),
            message: format!("missing or unsafe detached Ed25519 attestation signature: {err}"),
        }),
    }
    if build_record.patches.len() != lock.patches.len() {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("build-record.toml#patches"),
            message: format!(
                "build record patch count {} != edk2.lock count {}",
                build_record.patches.len(),
                lock.patches.len()
            ),
        });
    } else {
        for (rec_p, lock_p) in build_record.patches.iter().zip(lock.patches.iter()) {
            let expected_sha: &str = lock_p.sha256.as_deref().unwrap_or("");
            if rec_p.order != lock_p.order
                || rec_p.name != lock_p.name
                || rec_p.sha256 != expected_sha
            {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("build-record.toml#patch-{}", rec_p.order),
                    message: format!(
                        "build record patch '{}' disagrees with edk2.lock patch '{}'",
                        rec_p.name, lock_p.name
                    ),
                });
            }
        }
    }

    // 5. Authenticate Universal Payload ELF from disk & validate FULL ELF64/FV structure!
    let elf_path: PathBuf =
        match resolve_safe_relative_path(build_output_dir, &build_record.payload_elf.path) {
            Ok(p) => p,
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: String::from("build-record.toml#payload_elf"),
                    message: err,
                });
                return Err(report);
            }
        };
    let elf_bytes: Vec<u8> = fs::read(&elf_path).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.payload_elf.path.clone(),
            message: format!("failed to read payload ELF: {e}"),
        });
        report.clone()
    })?;
    let actual_elf_hex: String = sha256_hex(&elf_bytes);
    if actual_elf_hex != build_record.payload_elf.sha256 {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.payload_elf.path.clone(),
            message: format!(
                "payload ELF SHA-256 mismatch (record '{}', actual '{actual_elf_hex}')",
                build_record.payload_elf.sha256
            ),
        });
    }
    let audited_elf: AuditedElfStructure =
        match validate_universal_payload_elf_structure(&elf_bytes) {
            Ok(st) => st,
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: build_record.payload_elf.path.clone(),
                    message: format!("Universal Payload ELF structural validation failed: {err}"),
                });
                return Err(report);
            }
        };

    // 6. Authenticate Level C build report from disk & audit against reviewed policies!
    let br_path: PathBuf =
        match resolve_safe_relative_path(build_output_dir, &build_record.build_report.path) {
            Ok(p) => p,
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: String::from("build-record.toml#build_report"),
                    message: err,
                });
                return Err(report);
            }
        };
    let br_bytes: Vec<u8> = fs::read(&br_path).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.build_report.path.clone(),
            message: format!("failed to read build report: {e}"),
        });
        report.clone()
    })?;
    let actual_br_hex: String = sha256_hex(&br_bytes);
    if actual_br_hex != build_record.build_report.sha256 {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.build_report.path.clone(),
            message: format!(
                "build report SHA-256 mismatch (record '{}', actual '{actual_br_hex}')",
                build_record.build_report.sha256
            ),
        });
    }
    let br_text: &str = std::str::from_utf8(&br_bytes).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.build_report.path.clone(),
            message: format!("build report is not valid UTF-8: {e}"),
        });
        report.clone()
    })?;
    let build_report: NormalizedBuildReport = toml::from_str(br_text).map_err(|e| {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.build_report.path.clone(),
            message: format!("failed to parse build report TOML: {e}"),
        });
        report.clone()
    })?;

    report.extend(audit_level_c_build_report(
        &build_report,
        &module_policy,
        &library_policy,
    ));

    // 7. Independently enumerate ALL PI 1.10 FFS2/FFS3 Firmware Volume members in the ELF (`R9-P0-01` C),
    //    reject duplicates in `resolved_modules`, enforce exact 1:1 module-binary + FFS bijection,
    //    and disassemble every verified binary directly via `objdump -d -M intel`!
    let actual_fv_members: BTreeMap<(String, String), AuditedFfsMember> =
        match enumerate_pi_fv_ffs_members(&elf_bytes, &audited_elf) {
            Ok(m) => m,
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: build_record.payload_elf.path.clone(),
                    message: format!("PI 1.10 FFS firmware-volume enumeration failed: {err}"),
                });
                BTreeMap::<(String, String), AuditedFfsMember>::new()
            }
        };

    let mut resolved_set: BTreeSet<&str> = BTreeSet::<&str>::new();
    for m in &build_report.resolved_modules {
        if !resolved_set.insert(m.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("BUILD_REPORT:{m}"),
                message: format!("duplicate module '{m}' in build report resolved_modules"),
            });
        }
    }
    let mut seen_record_mods: BTreeSet<String> = BTreeSet::<String>::new();
    let mut claimed_fv_members: BTreeSet<(String, String)> = BTreeSet::<(String, String)>::new();
    let mut module_binary_digests: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    let mut module_disassembly: BTreeMap<String, String> = BTreeMap::<String, String>::new();

    for m in &build_record.modules {
        if !seen_record_mods.insert(m.inf_path.clone()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("BUILDREC:{}", m.inf_path),
                message: format!(
                    "duplicate module entry '{}' in build-record.toml",
                    m.inf_path
                ),
            });
            continue;
        }
        if !resolved_set.contains(m.inf_path.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("BUILDREC:{}", m.inf_path),
                message: format!(
                    "build-record module '{}' does not appear in build report resolved_modules",
                    m.inf_path
                ),
            });
            continue;
        }
        let bin_path: PathBuf = match resolve_safe_relative_path(build_output_dir, &m.binary_path) {
            Ok(p) => p,
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("BUILDREC:{}", m.inf_path),
                    message: format!("invalid module binary path '{}': {err}", m.binary_path),
                });
                continue;
            }
        };
        let bin_bytes: Vec<u8> = match fs::read(&bin_path) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("BUILDREC:{}", m.inf_path),
                    message: String::from("module binary is empty"),
                });
                continue;
            }
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("BUILDREC:{}", m.inf_path),
                    message: format!("failed to read module binary: {err}"),
                });
                continue;
            }
        };
        let actual_bin_sha: String = sha256_hex(&bin_bytes);
        if actual_bin_sha != m.binary_sha256 {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("BUILDREC:{}", m.inf_path),
                message: format!(
                    "module binary SHA-256 mismatch (record '{}', actual '{actual_bin_sha}')",
                    m.binary_sha256
                ),
            });
            continue;
        }

        // Bidirectional `elf_entry` rule (`R9-P0-01` C): `UniversalPayloadEntry.inf` MUST use
        // `"elf_entry"`, and NO other module may use `"elf_entry"`!
        let is_entry_inf: bool =
            m.inf_path == "UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf";
        if is_entry_inf && m.container != "elf_entry" {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("BUILDREC:{}", m.inf_path),
                message: format!(
                    "UniversalPayloadEntry.inf MUST use container 'elf_entry', got '{}'",
                    m.container
                ),
            });
            continue;
        }

        // Prove cryptographic linkage between the audited module binary and the Universal Payload ELF!
        if m.container == "elf_entry" {
            if !is_entry_inf
                || m.file_guid.is_some()
                || m.fv_member_offset.is_some()
                || m.fv_member_size.is_some()
                || bin_path != elf_path
                || bin_bytes != elf_bytes
            {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("BUILDREC:{}", m.inf_path),
                    message: String::from(
                        "container 'elf_entry' is valid ONLY for UniversalPayloadEntry.inf matching payload_elf byte-for-byte with no FV metadata",
                    ),
                });
                continue;
            }
        } else if let Some(fv_id) = m.container.strip_prefix("fv:") {
            match (
                audited_elf.fvs.get(fv_id),
                m.file_guid.as_deref(),
                m.fv_member_offset,
                m.fv_member_size,
            ) {
                (Some(fv), Some(guid), Some(member_off), Some(member_sz)) => {
                    let ffs_key: (String, String) = (String::from(fv_id), String::from(guid));
                    let Some(actual_ffs) = actual_fv_members.get(&ffs_key) else {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: AuditCategory::Provenance,
                            location: format!("BUILDREC:{}", m.inf_path),
                            message: format!(
                                "declared FV member ({fv_id}, FILE_GUID={guid}) does not exist in independent PI FFS enumeration of .upld.{fv_id}"
                            ),
                        });
                        continue;
                    };
                    if !claimed_fv_members.insert(ffs_key) {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: AuditCategory::Provenance,
                            location: format!("BUILDREC:{}", m.inf_path),
                            message: format!(
                                "duplicate claim on PI FFS member ({fv_id}, FILE_GUID={guid})"
                            ),
                        });
                        continue;
                    }
                    let member_end: Option<u64> = member_off.checked_add(member_sz);
                    let elf_start: Option<u64> = fv.file_offset.checked_add(member_off);
                    let elf_end: Option<u64> =
                        elf_start.and_then(|s: u64| s.checked_add(member_sz));
                    let valid_slice: bool = member_off == actual_ffs.payload_offset
                        && member_sz == actual_ffs.payload_size
                        && member_sz == bin_bytes.len() as u64
                        && actual_ffs.payload_sha256 == actual_bin_sha
                        && member_end.is_some_and(|e: u64| e <= fv.fv_length)
                        && elf_start.is_some()
                        && elf_end.is_some_and(|e: u64| e <= elf_bytes.len() as u64);
                    if !valid_slice {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: AuditCategory::Provenance,
                            location: format!("BUILDREC:{}", m.inf_path),
                            message: format!(
                                "FV member ({fv_id}, {guid}) metadata/digest disagrees with enumerated PI FFS payload at {:#x} (len {:#x})",
                                actual_ffs.payload_offset, actual_ffs.payload_size
                            ),
                        });
                        continue;
                    }
                    let slice_start: usize = elf_start.unwrap_or(0) as usize;
                    let slice_end: usize = elf_end.unwrap_or(0) as usize;
                    if elf_bytes[slice_start..slice_end] != bin_bytes[..] {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: AuditCategory::Provenance,
                            location: format!("BUILDREC:{}", m.inf_path),
                            message: format!(
                                "module binary '{}' does NOT match embedded PI FFS bytes in .upld.{fv_id} at offset {member_off:#x}",
                                m.binary_path
                            ),
                        });
                        continue;
                    }
                }
                _ => {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::Provenance,
                        location: format!("BUILDREC:{}", m.inf_path),
                        message: format!(
                            "missing .upld.{fv_id} section or missing file_guid/fv_member_offset/fv_member_size"
                        ),
                    });
                    continue;
                }
            }
        } else {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::Provenance,
                location: format!("BUILDREC:{}", m.inf_path),
                message: format!(
                    "unsupported module container '{}' (expected 'elf_entry' or 'fv:<section_id>')",
                    m.container
                ),
            });
            continue;
        }

        // Disassemble the authenticated on-disk binary directly via `objdump -d -M intel`!
        match run_objdump_disassembly(&bin_path) {
            Ok(disasm) => {
                report.extend(audit_x86_disassembly(&m.inf_path, &disasm));
                module_binary_digests.insert(m.inf_path.clone(), actual_bin_sha);
                module_disassembly.insert(m.inf_path.clone(), disasm);
            }
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: format!("OBJDUMP:{}", m.inf_path),
                    message: err,
                });
            }
        }
    }

    // Reject ANY undeclared/hidden PI FFS member present inside ANY `.upld.*` FV!
    for (fv_id, guid) in actual_fv_members.keys() {
        if !claimed_fv_members.contains(&(fv_id.clone(), guid.clone())) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("FV:{fv_id}:{guid}"),
                message: format!(
                    "undeclared PI FFS member FILE_GUID={guid} found inside .upld.{fv_id} (absent from build-record.toml)"
                ),
            });
        }
    }

    for req_mod in &build_report.resolved_modules {
        if !seen_record_mods.contains(req_mod) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("BUILDREC:{req_mod}"),
                message: format!(
                    "resolved module '{req_mod}' is missing a verified binary entry in build-record.toml"
                ),
            });
        }
    }

    // 8. Derive EVERY firmware policy flag strictly from authenticated audit inputs & enforce
    //    minting-time `.upld.bds_fv` alignment (`R9-P0-01` D)!
    let configured_uefi_region_size: u64 = build_report
        .effective_pcds
        .get("gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize")
        .and_then(|v: &String| parse_int_literal(v))
        .unwrap_or(0);
    let use_1g_page_tables: bool = build_report
        .effective_pcds
        .get("gEfiMdeModulePkgTokenSpaceGuid.PcdUse1GPageTable")
        .is_some_and(|v: &String| v == "TRUE");
    let require_below_4g_workspace: bool = build_report
        .effective_pcds
        .get("gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi")
        .is_some_and(|v: &String| v == "FALSE");
    let allow_no_pci: bool = !build_report
        .effective_pcds
        .get("gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration")
        .is_some_and(|v: &String| v == "TRUE");
    let require_bds_fv: bool = build_report
        .fv_modules
        .contains("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf");
    if require_bds_fv && !audited_elf.fvs.contains_key("bds_fv") {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: build_record.payload_elf.path.clone(),
            message: String::from(
                "build report requires BdsDxe.inf (require_bds_fv=true) but ELF lacks .upld.bds_fv section",
            ),
        });
    }
    let patched_multi_root_segment_info: bool = patch6_verified;
    let clock_provider_wired: bool = build_report
        .fv_modules
        .contains("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf")
        && patch7_verified;

    if !report.is_clean() {
        return Err(report);
    }

    let elf_sha256: [u8; 32] = sha256_bytes(&elf_bytes);
    let build_report_digest: [u8; 32] = canonical_evidence_bundle_digest(
        EvidenceProvenance::ProductionVerified,
        &elf_sha256,
        lock_text.as_bytes(),
        dsc_text.as_bytes(),
        mod_policy_text.as_bytes(),
        lib_policy_text.as_bytes(),
        Some(&record_bytes),
        trusted_pubkey.as_ref().map(|(_, b)| b.as_slice()),
        verified_sig_bytes.as_deref(),
        actual_patched_tree_sha.as_deref(),
        &verified_patch_digests,
        &module_binary_digests,
        &build_report,
        &module_disassembly,
        configured_uefi_region_size,
        use_1g_page_tables,
        require_below_4g_workspace,
        require_bds_fv,
        allow_no_pci,
        patched_multi_root_segment_info,
        clock_provider_wired,
    );
    Ok(SealedFirmwareAuditEvidence {
        provenance: EvidenceProvenance::ProductionVerified,
        elf_sha256,
        build_report_digest,
        configured_uefi_region_size,
        use_1g_page_tables,
        require_below_4g_workspace,
        require_bds_fv,
        allow_no_pci,
        patched_multi_root_segment_info,
        clock_provider_wired,
    })
}

/// Offline synthetic fixture constructor (`R9-P0-01`): enforces authenticated `firmware_dir` policies,
/// full Universal Payload ELF64/FV structure, Level C build report, and 100% per-module disassembly
/// coverage, while explicitly tagging `EvidenceProvenance::OfflineSyntheticFixture` (unconditionally
/// rejected by production `stage_verified_partition_artifacts`).
pub fn mint_offline_synthetic_evidence(
    firmware_dir: &Path,
    elf_image: &[u8],
    build_report: &NormalizedBuildReport,
    module_disassembly: &BTreeMap<String, String>,
) -> Result<SealedFirmwareAuditEvidence, AuditReport> {
    let mut report: AuditReport = AuditReport::default();

    let AuthenticatedFirmwareContext {
        lock: _lock,
        lock_text,
        dsc_text,
        mod_policy_text,
        lib_policy_text,
        module_policy,
        library_policy,
    } = load_authenticated_firmware_context(firmware_dir, PINNED_EDK2_COMMIT, &mut report)?;

    let audited_elf: Option<AuditedElfStructure> =
        match validate_universal_payload_elf_structure(elf_image) {
            Ok(st) => Some(st),
            Err(err) => {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::Provenance,
                    location: String::from("ELF"),
                    message: format!("Universal Payload ELF structural validation failed: {err}"),
                });
                None
            }
        };

    report.extend(audit_level_c_build_report(
        build_report,
        &module_policy,
        &library_policy,
    ));

    let mut resolved_set: BTreeSet<&str> = BTreeSet::<&str>::new();
    for m in &build_report.resolved_modules {
        resolved_set.insert(m.as_str());
    }
    for m in &build_report.resolved_modules {
        match module_disassembly.get(m) {
            Some(dis) if !dis.trim().is_empty() => {
                report.extend(audit_x86_disassembly(m, dis));
            }
            _ => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("DISASM:{m}"),
                message: format!(
                    "resolved module '{m}' is missing non-empty disassembly coverage for audit"
                ),
            }),
        }
    }
    for dis_mod in module_disassembly.keys() {
        if !resolved_set.contains(dis_mod.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: format!("DISASM:{dis_mod}"),
                message: format!(
                    "disassembly unit '{dis_mod}' does not correspond to any module in resolved_modules"
                ),
            });
        }
    }

    let configured_uefi_region_size: u64 = build_report
        .effective_pcds
        .get("gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize")
        .and_then(|v: &String| parse_int_literal(v))
        .unwrap_or(0);
    let use_1g_page_tables: bool = build_report
        .effective_pcds
        .get("gEfiMdeModulePkgTokenSpaceGuid.PcdUse1GPageTable")
        .is_some_and(|v: &String| v == "TRUE");
    let require_below_4g_workspace: bool = build_report
        .effective_pcds
        .get("gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi")
        .is_some_and(|v: &String| v == "FALSE");
    let allow_no_pci: bool = !build_report
        .effective_pcds
        .get("gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration")
        .is_some_and(|v: &String| v == "TRUE");
    let require_bds_fv: bool = build_report
        .fv_modules
        .contains("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf");
    if require_bds_fv
        && audited_elf
            .as_ref()
            .is_some_and(|st: &AuditedElfStructure| !st.fvs.contains_key("bds_fv"))
    {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::Provenance,
            location: String::from("ELF"),
            message: String::from(
                "build report requires BdsDxe.inf (require_bds_fv=true) but ELF lacks .upld.bds_fv section",
            ),
        });
    }
    let patched_multi_root_segment_info: bool = true;
    let clock_provider_wired: bool = build_report
        .fv_modules
        .contains("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf");

    if !report.is_clean() {
        return Err(report);
    }

    let elf_sha256: [u8; 32] = sha256_bytes(elf_image);
    let empty_bins: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    let build_report_digest: [u8; 32] = canonical_evidence_bundle_digest(
        EvidenceProvenance::OfflineSyntheticFixture,
        &elf_sha256,
        lock_text.as_bytes(),
        dsc_text.as_bytes(),
        mod_policy_text.as_bytes(),
        lib_policy_text.as_bytes(),
        None,
        None,
        None,
        None,
        &[],
        &empty_bins,
        build_report,
        module_disassembly,
        configured_uefi_region_size,
        use_1g_page_tables,
        require_below_4g_workspace,
        require_bds_fv,
        allow_no_pci,
        patched_multi_root_segment_info,
        clock_provider_wired,
    );
    Ok(SealedFirmwareAuditEvidence {
        provenance: EvidenceProvenance::OfflineSyntheticFixture,
        elf_sha256,
        build_report_digest,
        configured_uefi_region_size,
        use_1g_page_tables,
        require_below_4g_workspace,
        require_bds_fv,
        allow_no_pci,
        patched_multi_root_segment_info,
        clock_provider_wired,
    })
}

/// Shared 14-PCD safety policy enforced identically on BOTH DSC template AND Level C effective build reports (`R9-P1-03`).
fn audit_required_pcds(
    pcds: &BTreeMap<String, String>,
    location_prefix: &str,
    report: &mut AuditReport,
) {
    let required_pcds: [(&str, &str); 11] = [
        ("gUefiPayloadPkgTokenSpaceGuid.PcdHandOffFdtEnable", "FALSE"),
        (
            "gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration",
            "TRUE",
        ),
        (
            "gEfiMdeModulePkgTokenSpaceGuid.PcdPcieResizableBarSupport",
            "FALSE",
        ),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdSrIovSupport", "FALSE"),
        (
            "gEfiMdeModulePkgTokenSpaceGuid.PcdEmuVariableNvModeEnable",
            "TRUE",
        ),
        (
            "gEfiMdeModulePkgTokenSpaceGuid.PcdStatusCodeUseSerial",
            "FALSE",
        ),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiS3Enable", "FALSE"),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdUse1GPageTable", "TRUE"),
        (
            "gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi",
            "FALSE",
        ),
        ("gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchAddress", "0"),
        (
            "gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchRegionSize",
            "0",
        ),
    ];
    for (pcd, expected) in required_pcds {
        match pcds.get(pcd) {
            Some(actual) if actual == expected => {}
            other => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::DscOrPcd,
                location: format!("{location_prefix}{pcd}"),
                message: format!("expected {pcd} = {expected}, got {other:?}"),
            }),
        }
    }

    // R7-P2-09: Require BOTH >= 64 MiB AND 4 KiB alignment matching VerifiedFirmwareProfile!
    match pcds
        .get("gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize")
        .and_then(|v: &String| parse_int_literal(v))
    {
        Some(sz) if sz >= 0x0400_0000 && sz.is_multiple_of(4096) => {}
        other => report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::DscOrPcd,
            location: format!("{location_prefix}PcdSystemMemoryUefiRegionSize"),
            message: format!("expected 4 KiB aligned >= 0x04000000, got {other:?}"),
        }),
    }

    // P1-20: Require explicit nonzero timer frequency PCDs (`LocalApicTimerDxe` & `CpuTimerLib`).
    for freq_pcd in [
        "gEfiMdePkgTokenSpaceGuid.PcdFSBClock",
        "gUefiCpuPkgTokenSpaceGuid.PcdCpuCoreCrystalClockFrequency",
    ] {
        match pcds
            .get(freq_pcd)
            .and_then(|v: &String| parse_int_literal(v))
        {
            Some(hz) if hz > 0 => {}
            other => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::DscOrPcd,
                location: format!("{location_prefix}{freq_pcd}"),
                message: format!("expected explicit nonzero Hz for {freq_pcd}, got {other:?}"),
            }),
        }
    }
}

/// Level C build-report gate (`R8-P1-09`, `R9-P1-03`): enforces complete mandatory-module closure, FV
/// reconciliation, per-module consumer library attribution, and the full shared 14-PCD safety policy!
pub fn audit_level_c_build_report(
    build_report: &NormalizedBuildReport,
    module_policy: &ModulePolicy,
    library_policy: &LibraryPolicy,
) -> AuditReport {
    let mut report: AuditReport = AuditReport::default();
    let allowlist: BTreeSet<&str> = module_policy
        .modules
        .allowed
        .iter()
        .map(String::as_str)
        .collect();
    let mut resolved_set: BTreeSet<&str> = BTreeSet::<&str>::new();
    for m in &build_report.resolved_modules {
        if !resolved_set.insert(m.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: m.clone(),
                message: format!("duplicate module '{m}' in resolved_modules"),
            });
        }
    }

    // 1. Require ALL mandatory core modules in BOTH resolved build closure AND produced FVs!
    for req in REQUIRED_CORE_MODULES {
        if !resolved_set.contains(req) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: String::from("BUILD_REPORT:Modules"),
                message: format!(
                    "mandatory core module '{req}' missing from resolved build closure"
                ),
            });
        }
        if !build_report.fv_modules.contains(req) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: String::from("BUILD_REPORT:FV"),
                message: format!(
                    "mandatory core module '{req}' missing from produced firmware volumes"
                ),
            });
        }
    }

    // 2. Enforce strict allowlist, forbidden list, and FV reconciliation for every module!
    for m in &build_report.resolved_modules {
        if !allowlist.contains(m.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: m.clone(),
                message: format!(
                    "resolved module '{m}' is not in firmware/policy/modules.toml allowlist"
                ),
            });
        }
        if !build_report.fv_modules.contains(m.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: m.clone(),
                message: format!(
                    "resolved module '{m}' is absent from produced payload closure (fv_modules)"
                ),
            });
        }
        for bad in &module_policy.modules.forbidden {
            if m.contains(bad.as_str()) {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: if bad.contains("Hpet") {
                        AuditCategory::HpetAccess
                    } else {
                        AuditCategory::SharedRuntime
                    },
                    location: m.clone(),
                    message: format!("policy-forbidden module substring '{bad}' in '{m}'"),
                });
            }
        }
    }
    for fv_mod in &build_report.fv_modules {
        if !resolved_set.contains(fv_mod.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: fv_mod.clone(),
                message: format!(
                    "FV module '{fv_mod}' is absent from normalized build report resolved_modules"
                ),
            });
        }
    }

    // 3. R9-P1-03: Strict per-module library attribution — reject orphaned keys AND missing resolved
    //    module entries, enforce exact required consumer bindings, and reject all forbidden substrings!
    for module_inf in build_report.module_libraries.keys() {
        if !resolved_set.contains(module_inf.as_str()) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::SharedRuntime,
                location: format!("BUILD_REPORT:LibraryClasses:{module_inf}"),
                message: format!(
                    "orphaned library binding map for '{module_inf}' which is not in resolved_modules"
                ),
            });
        }
    }
    for resolved_mod in &build_report.resolved_modules {
        match build_report.module_libraries.get(resolved_mod) {
            Some(lm) if !lm.is_empty() => {}
            _ => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::SharedRuntime,
                location: format!("BUILD_REPORT:LibraryClasses:{resolved_mod}"),
                message: format!(
                    "resolved module '{resolved_mod}' is missing per-module library binding evidence"
                ),
            }),
        }
    }

    // R9-P1-03: Enforce that the supplied LibraryPolicy itself declares ALL 7 mandatory classes!
    const MANDATORY_LIBRARY_CLASSES: [&str; 7] = [
        "DebugLib",
        "SerialPortLib",
        "TimerLib",
        "ResetSystemLib",
        "WorkspaceSelectionLib",
        "MtrrLib",
        "MicrocodeLib",
    ];
    for req_cls in MANDATORY_LIBRARY_CLASSES {
        if !library_policy.required_bindings.contains_key(req_cls) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::SharedRuntime,
                location: format!("POLICY:LibraryClasses:{req_cls}"),
                message: format!(
                    "LibraryPolicy is missing mandatory required_bindings entry for '{req_cls}'"
                ),
            });
        }
    }

    // Core consumer bindings: BdsDxe calls gRT->ResetSystem rather than linking ResetSystemLib;
    // ResetSystemRuntimeDxe owns ResetSystemLib, and CpuDxe owns MtrrLib + MicrocodeLib.
    let mut required_consumer_classes: Vec<(&str, &[&str])> = vec![
        (
            "UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf",
            &["WorkspaceSelectionLib", "DebugLib", "SerialPortLib"],
        ),
        (
            "OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf",
            &["TimerLib", "DebugLib"],
        ),
        (
            "SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf",
            &["DebugLib"],
        ),
        ("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf", &["DebugLib"]),
    ];
    if resolved_set
        .contains("MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe.inf")
    {
        required_consumer_classes.push((
            "MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe.inf",
            &["ResetSystemLib", "DebugLib"],
        ));
    }
    if resolved_set.contains("SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.inf") {
        required_consumer_classes.push((
            "SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.inf",
            &["Tpm2DeviceLib", "Tcg2PhysicalPresenceLib", "DebugLib"],
        ));
    }
    if resolved_set.contains("UefiCpuPkg/CpuDxe/CpuDxe.inf") {
        required_consumer_classes.push((
            "UefiCpuPkg/CpuDxe/CpuDxe.inf",
            &["MtrrLib", "MicrocodeLib", "DebugLib"],
        ));
    }
    for (consumer_inf, classes) in required_consumer_classes {
        for &cls in classes {
            let expected_inf: Option<&String> = library_policy.required_bindings.get(cls);
            let actual_inf: Option<&String> = build_report
                .module_libraries
                .get(consumer_inf)
                .and_then(|lm: &BTreeMap<String, String>| lm.get(cls));
            match (expected_inf, actual_inf) {
                (Some(exp), Some(act)) if act == exp => {}
                (Some(exp), other) => report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::SharedRuntime,
                    location: format!("BUILD_REPORT:{consumer_inf}:{cls}"),
                    message: format!(
                        "consumer '{consumer_inf}' must resolve {cls} to '{exp}', got {other:?}"
                    ),
                }),
                (None, _) => report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::SharedRuntime,
                    location: format!("BUILD_REPORT:{consumer_inf}:{cls}"),
                    message: format!(
                        "cannot validate consumer '{consumer_inf}' binding for '{cls}': missing from LibraryPolicy"
                    ),
                }),
            }
        }
    }

    let mut observed_required_classes: BTreeSet<String> = BTreeSet::<String>::new();
    for (module_inf, lib_map) in &build_report.module_libraries {
        for (lib_class, actual_inf) in lib_map {
            if let Some(expected_inf) = library_policy.required_bindings.get(lib_class) {
                observed_required_classes.insert(lib_class.clone());
                if actual_inf != expected_inf {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::SharedRuntime,
                        location: format!("BUILD_REPORT:{module_inf}:{lib_class}"),
                        message: format!(
                            "module '{module_inf}' resolved {lib_class} to '{actual_inf}' (expected '{expected_inf}')"
                        ),
                    });
                }
            }
            for bad in &library_policy.forbidden.substrings {
                if actual_inf.contains(bad.as_str()) {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::SharedRuntime,
                        location: format!("BUILD_REPORT:{module_inf}:{lib_class}"),
                        message: format!(
                            "module '{module_inf}' resolved forbidden library substring '{bad}' in {lib_class} -> '{actual_inf}'"
                        ),
                    });
                }
            }
        }
    }
    for req_class in library_policy.required_bindings.keys() {
        if !observed_required_classes.contains(req_class) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::SharedRuntime,
                location: format!("BUILD_REPORT:LibraryClasses:{req_class}"),
                message: format!(
                    "required library class '{req_class}' never observed in per-module build report bindings"
                ),
            });
        }
    }

    // 4. R9-P1-03: Enforce the EXACT SAME shared 14-PCD safety policy on effective build PCDs!
    audit_required_pcds(
        &build_report.effective_pcds,
        "BUILD_REPORT:PCD:",
        &mut report,
    );

    report
}

/// Level C build-report gate: audits DSC `DEFINE`s, PCDs, LibraryClass bindings, and an actual
/// build-derived `resolved_modules` closure against checked-in `ModulePolicy` and `LibraryPolicy`.
pub fn audit_dsc_against_policies(
    dsc_text: &str,
    resolved_modules: &[&str],
    module_policy: &ModulePolicy,
    library_policy: &LibraryPolicy,
) -> AuditReport {
    let allowlist: BTreeSet<String> = module_policy.modules.allowed.iter().cloned().collect();
    let mut report: AuditReport =
        audit_dsc_pcds_and_modules(dsc_text, resolved_modules, &allowlist);
    report.extend(audit_library_policy_on_dsc(dsc_text, library_policy));
    // R8-P1-09: Require ALL mandatory core modules in the actual resolved build closure!
    for req in REQUIRED_CORE_MODULES {
        if !resolved_modules.contains(&req) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: String::from("BUILD_REPORT:Modules"),
                message: format!(
                    "mandatory core module '{req}' missing from resolved build module closure"
                ),
            });
        }
    }
    for &module in resolved_modules {
        for bad in &module_policy.modules.forbidden {
            if module.contains(bad.as_str()) {
                let finding: AuditFinding = AuditFinding {
                    severity: AuditSeverity::Error,
                    category: if bad.contains("Hpet") {
                        AuditCategory::HpetAccess
                    } else {
                        AuditCategory::SharedRuntime
                    },
                    location: String::from(module),
                    message: format!("policy-forbidden module substring '{bad}' in '{module}'"),
                };
                if !report.findings.contains(&finding) {
                    report.findings.push(finding);
                }
            }
        }
    }

    report
}

fn audit_dsc_defines_and_pcds_only(dsc_text: &str) -> AuditReport {
    let mut report: AuditReport = AuditReport::default();

    let mut defines: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    let mut pcds: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    let mut libs: BTreeMap<String, String> = BTreeMap::<String, String>::new();

    for raw_line in dsc_text.lines() {
        let line: &str = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("DEFINE ") {
            if let Some((k, v)) = rest.split_once('=') {
                defines.insert(k.trim().to_string(), v.trim().to_string());
            }
        } else if let Some((k, v)) = line.split_once('|') {
            let key: &str = k.trim();
            let val: &str = v.trim();
            if key.contains('.') {
                pcds.insert(key.to_string(), val.to_string());
            } else {
                libs.insert(key.to_string(), val.to_string());
            }
        }
    }

    let required_defines: [(&str, &str); 15] = [
        ("UNIVERSAL_PAYLOAD", "TRUE"),
        ("UNIVERSAL_PAYLOAD_FORMAT", "ELF"),
        ("TIMER_SUPPORT", "LAPIC"),
        ("CPU_TIMER_LIB_ENABLE", "TRUE"),
        ("PCIE_BASE_SUPPORT", "TRUE"),
        ("VARIABLE_SUPPORT", "EMU"),
        ("SMM_SUPPORT", "FALSE"),
        ("CAPSULE_SUPPORT", "FALSE"),
        ("LOAD_OPTION_ROMS", "FALSE"),
        ("NETWORK_DRIVER_ENABLE", "FALSE"),
        ("SERIAL_DRIVER_ENABLE", "FALSE"),
        ("DISABLE_SERIAL_TERMINAL", "TRUE"),
        ("PS2_KEYBOARD_ENABLE", "FALSE"),
        ("PS2_MOUSE_ENABLE", "FALSE"),
        ("SIO_BUS_ENABLE", "FALSE"),
    ];
    for (name, expected) in required_defines {
        match defines.get(name) {
            Some(actual) if actual == expected => {}
            other => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::DscOrPcd,
                location: format!("DSC:DEFINE:{name}"),
                message: format!("expected DEFINE {name} = {expected}, got {other:?}"),
            }),
        }
    }

    audit_required_pcds(&pcds, "PCD:", &mut report);

    for (lib, required_substr) in [
        ("DebugLib", "BaseDebugLibNull"),
        ("SerialPortLib", "BaseSerialPortLibNull"),
        ("ResetSystemLib", "PrivateResetSystemLib"),
    ] {
        match libs.get(lib) {
            Some(path) if path.contains(required_substr) => {}
            other => report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::SharedRuntime,
                location: format!("DSC:LibraryClasses:{lib}"),
                message: format!("expected {lib} containing '{required_substr}', got {other:?}"),
            }),
        }
    }

    report
}

/// Audits resolved DSC `DEFINE`s, resolved PCD report values, and the build module/library closure.
pub fn audit_dsc_pcds_and_modules(
    dsc_text: &str,
    resolved_modules: &[&str],
    allowlisted_modules: &BTreeSet<String>,
) -> AuditReport {
    let mut report: AuditReport = audit_dsc_defines_and_pcds_only(dsc_text);

    if resolved_modules.is_empty() {
        report.findings.push(AuditFinding {
            severity: AuditSeverity::Error,
            category: AuditCategory::ModuleClosure,
            location: String::from("BUILD:Modules"),
            message: String::from(
                "resolved_modules is empty; build report is required for closure",
            ),
        });
    }

    let forbidden_modules: [&str; 8] = [
        "HpetTimerDxe",
        "PcatRealTimeClockRuntimeDxe",
        "SerialDxe",
        "SioBusDxe",
        "Ps2KeyboardDxe",
        "Ps2MouseDxe",
        "ResetSystemLibPcAt",
        "AcpiTimerLib",
    ];
    for &module in resolved_modules {
        for bad in forbidden_modules {
            if module.contains(bad) {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: if bad.contains("Hpet") {
                        AuditCategory::HpetAccess
                    } else {
                        AuditCategory::SharedRuntime
                    },
                    location: String::from(module),
                    message: format!("forbidden shared-platform module '{bad}' present in build"),
                });
            }
        }
        if !allowlisted_modules.contains(module) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::ModuleClosure,
                location: String::from(module),
                message: format!("module '{module}' is absent from the reviewed allowlist"),
            });
        }
    }

    report
}

/// Strips C `/* ... */` block comments, `// ...` line comments, and string/char literal bodies
/// while preserving newlines so line numbers stay exact (P1-19).
fn strip_c_comments_and_strings(src: &str) -> String {
    let bytes: &[u8] = src.as_bytes();
    let mut out: String = String::with_capacity(src.len());
    let mut i: usize = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    out.push(' ');
                    i += 2;
                    break;
                } else {
                    i += 1;
                }
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote: u8 = bytes[i];
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        out.push('\n');
                    }
                    i += 2;
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Audits C / preprocessed C / NASM source text for forbidden legacy I/O (handling multi-line
/// block comments, string literals, AND multiple calls per statement), broadcast IPI helpers &
/// bitfield-assembled ICR shorthand, and HPET MMIO (P1-19).
pub fn audit_source_unit(file_path: &str, source_text: &str) -> AuditReport {
    let mut report: AuditReport = AuditReport::default();
    let cleaned: String = strip_c_comments_and_strings(source_text);

    let broadcast_symbols: [&str; 5] = [
        "SendInitIpiAllExcludingSelf",
        "SendInitSipiSipiAllExcludingSelf",
        "SendStartupIpiAllExcludingSelf",
        "SendIpiAllExcludingSelf",
        "LOCAL_APIC_DESTINATION_SHORTHAND_ALL_EXCLUDING_SELF",
    ];

    // Collapse multi-line C statements terminated by `;`, `{`, or `}` (splitting multiple statements
    // on one line cleanly while preserving exact 1-based starting line numbers!).
    let mut statements: Vec<(usize, String)> = Vec::<(usize, String)>::new();
    let mut acc: String = String::new();
    let mut acc_start: usize = 1;
    for (idx, raw) in cleaned.lines().enumerate() {
        let line_no: usize = idx + 1;
        let trimmed: &str = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if !acc.is_empty() {
                statements.push((acc_start, std::mem::take(&mut acc)));
            }
            statements.push((line_no, String::from(trimmed)));
            continue;
        }
        for ch in trimmed.chars() {
            if acc.is_empty() && ch.is_whitespace() {
                continue;
            }
            if acc.is_empty() {
                acc_start = line_no;
            }
            acc.push(ch);
            if ch == ';' || ch == '{' || ch == '}' {
                statements.push((acc_start, std::mem::take(&mut acc)));
            }
        }
        if !acc.is_empty() {
            acc.push(' ');
        }
    }
    if !acc.is_empty() {
        statements.push((acc_start, acc));
    }

    for (line_num, code) in &statements {
        let loc: String = format!("{file_path}:{line_num}");

        // 1. Broadcast IPI helper names & shorthand enum constants.
        for sym in broadcast_symbols {
            if code.contains(sym) {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: AuditCategory::BroadcastIpi,
                    location: loc.clone(),
                    message: format!("forbidden broadcast IPI symbol '{sym}'"),
                });
            }
        }

        // 2. HPET MMIO aperture references (`0xFED0_0000..=0xFED0_03FF` or `PcdHpetBaseAddress`).
        if find_hpet_mmio_immediate(code).is_some() || code.contains("PcdHpetBaseAddress") {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::HpetAccess,
                location: loc.clone(),
                message: String::from(
                    "forbidden HPET MMIO aperture reference (0xFED00000..=0xFED003FF)",
                ),
            });
        }

        // 3. Port I/O calls (`IoWrite8/16/32`, `IoRead8/16/32`): inspect EVERY occurrence in the statement!
        for io_fn in [
            "IoWrite8",
            "IoWrite16",
            "IoWrite32",
            "IoRead8",
            "IoRead16",
            "IoRead32",
        ] {
            let mut search_start: usize = 0;
            while let Some(rel_pos) = code[search_start..].find(io_fn) {
                let pos: usize = search_start + rel_pos;
                search_start = pos + io_fn.len();
                // Require word boundary before `io_fn` so e.g. `MyIoWrite8` isn't mis-split.
                let before_ok: bool = pos == 0
                    || !code.as_bytes()[pos - 1].is_ascii_alphanumeric()
                        && code.as_bytes()[pos - 1] != b'_';
                if !before_ok {
                    continue;
                }
                let after_name: &str = code[search_start..].trim_start();
                let Some(after_paren) = after_name.strip_prefix('(') else {
                    continue;
                };
                let first_arg: &str = extract_first_c_arg(after_paren);
                match eval_simple_const_expr(first_arg) {
                    Some(val) if val <= u64::from(u16::MAX) => {
                        if let Some((cat, desc)) = classify_forbidden_io_port(val as u16) {
                            report.findings.push(AuditFinding {
                                severity: AuditSeverity::Error,
                                category: cat,
                                location: loc.clone(),
                                message: format!(
                                    "forbidden {desc} port I/O targeting {:#06x} via '{first_arg}'",
                                    val as u16
                                ),
                            });
                        }
                    }
                    _ => {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::NeedsManualReview,
                            category: AuditCategory::UnresolvedSensitiveOp,
                            location: loc.clone(),
                            message: format!(
                                "unresolved dynamic port operand '{first_arg}' in {io_fn}(...)"
                            ),
                        });
                    }
                }
            }
        }

        // 4. ICR constant or bitfield expression inspection on statements referencing ICR / APIC.
        let lower: String = code.to_ascii_lowercase();
        if lower.contains("icr") || lower.contains("xapic") || lower.contains("sendipi") {
            if let Some(eq_pos) = code.find("DestinationShorthand")
                && let Some(rhs_pos) = code[eq_pos..].find('=')
            {
                let rhs: &str = code[eq_pos + rhs_pos + 1..]
                    .split([';', ','])
                    .next()
                    .unwrap_or("")
                    .trim();
                if let Some(v) = eval_simple_const_expr(rhs)
                    && (v == 2 || v == 3)
                {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::BroadcastIpi,
                        location: loc.clone(),
                        message: format!(
                            "forbidden APIC ICR DestinationShorthand={v} (broadcast shorthand)"
                        ),
                    });
                }
            }

            if let Some(eq_idx) = code.find('=') {
                let rhs: &str = code[eq_idx + 1..].trim().trim_end_matches(';').trim();
                if let Some(val) = eval_simple_const_expr(rhs)
                    && val <= u64::from(u32::MAX)
                    && let Some(finding) = audit_icr_low_value(&loc, val as u32)
                {
                    report.findings.push(finding);
                }
            }

            for tok in code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if (tok.starts_with("0x") || tok.starts_with("0X"))
                    && tok.len() >= 7
                    && let Some(val) = parse_int_literal(tok)
                    && val <= u64::from(u32::MAX)
                    && let Some(finding) = audit_icr_low_value(&loc, val as u32)
                    && !report.findings.contains(&finding)
                {
                    report.findings.push(finding);
                }
            }
        }
    }

    report
}

fn extract_first_c_arg(after_open_paren: &str) -> &str {
    let mut depth: i32 = 0;
    for (i, ch) in after_open_paren.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return after_open_paren[..i].trim();
                }
                depth -= 1;
            }
            ',' if depth == 0 => return after_open_paren[..i].trim(),
            _ => {}
        }
    }
    after_open_paren.trim()
}

/// Strictly extracts a decoded instruction ONLY from a genuine addressed GNU `objdump -d` line
/// (`<hex_addr>:\t<hex_bytes>\t<mnemonic ...>`), rejecting headers/banners (`file format ...`),
/// function labels, section headers, and byte-only continuation lines (`R9-P0-01` B).
fn extract_addressed_objdump_instruction(raw_line: &str) -> Option<String> {
    let trimmed: &str = raw_line.trim();
    if trimmed.is_empty() || trimmed.ends_with(':') {
        return None;
    }
    let (addr_part, rest): (&str, &str) = trimmed.split_once(':')?;
    if addr_part.is_empty() || !addr_part.bytes().all(|b: u8| b.is_ascii_hexdigit()) {
        return None;
    }
    let inst_raw: String =
        if let Some((bytes_col, after_bytes)) = rest.trim_start().split_once('\t') {
            let byte_tokens: Vec<&str> = bytes_col.split_whitespace().collect();
            if byte_tokens.is_empty()
                || !byte_tokens
                    .iter()
                    .all(|t: &&str| t.len() == 2 && t.bytes().all(|b: u8| b.is_ascii_hexdigit()))
            {
                return None;
            }
            String::from(after_bytes.trim())
        } else {
            let mut parts: Vec<&str> = rest.split_whitespace().collect();
            let mut saw_byte: bool = false;
            while let Some(&tok) = parts.first() {
                if tok.len() == 2 && tok.bytes().all(|b: u8| b.is_ascii_hexdigit()) {
                    saw_byte = true;
                    parts.remove(0);
                } else {
                    break;
                }
            }
            if !saw_byte || parts.is_empty() {
                return None;
            }
            parts.join(" ")
        };
    let clean: String = inst_raw
        .split('#')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
        .to_ascii_lowercase();
    let first_tok: &str = clean.split_whitespace().next()?;
    if !first_tok
        .bytes()
        .next()
        .is_some_and(|b: u8| b.is_ascii_alphabetic())
    {
        return None;
    }
    Some(clean)
}

/// Extracts the mnemonic + operands from either a full GNU `objdump -d -M intel` line
/// or a bare instruction line; returns `None` on empty lines, headers, or labels (which reset
/// basic-block register state in `audit_x86_disassembly`).
fn extract_objdump_instruction(raw_line: &str) -> Option<String> {
    let trimmed: &str = raw_line.trim();
    if trimmed.is_empty() || trimmed.ends_with(':') || trimmed.starts_with("Disassembly") {
        return None;
    }
    let inst: &str = if let Some((addr_part, rest)) = trimmed.split_once(':') {
        if !addr_part.is_empty() && addr_part.bytes().all(|b: u8| b.is_ascii_hexdigit()) {
            if let Some((_, after_bytes)) = rest.trim_start().split_once('\t') {
                after_bytes.trim()
            } else {
                let mut parts: Vec<&str> = rest.split_whitespace().collect();
                while let Some(&tok) = parts.first() {
                    if tok.len() == 2 && tok.bytes().all(|b: u8| b.is_ascii_hexdigit()) {
                        parts.remove(0);
                    } else {
                        break;
                    }
                }
                // R9-P1-05 P2: Byte-only GNU objdump continuation lines carry zero instruction tokens;
                // return None cleanly so BasicBlockRegs constants are NOT clobbered!
                if parts.is_empty() {
                    return None;
                }
                return Some(parts.join(" ").to_ascii_lowercase());
            }
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let clean: String = inst
        .split('#')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
        .to_ascii_lowercase();
    if clean.is_empty() { None } else { Some(clean) }
}

/// Basic-block register constant tracker for x86_64 disassembly auditing (`P1-19`, `R8-P1-11`).
///
/// Tracks 32-bit/zero-extended 64-bit `eax`/`ecx`/`edx` separately from 16-bit `dx` (which is the
/// exact operand width of x86 `out dx, ...` and `in ..., dx`). Any 16-bit or 8-bit write preserves
/// upper bits and therefore conservatively invalidates the enclosing 32-bit constant!
#[derive(Debug, Default, Clone, Copy)]
struct BasicBlockRegs {
    eax: Option<u32>,
    ecx: Option<u32>,
    edx: Option<u32>,
    dx: Option<u16>,
    /// Tracks immediate pushed by `push <imm>` for clang `-Os`'s `push <imm8>; pop rcx` idiom.
    last_pushed_imm: Option<u64>,
    /// True when `eax` has been provably masked with `(mask & 0x000C_0000) == 0`
    /// (`DestinationShorthand == 0b00` NO_SHORTHAND for `IA32_X2APIC_ICR` 0x830).
    eax_icr_shorthand_cleared: bool,
}

impl BasicBlockRegs {
    fn clear_all(&mut self) {
        self.eax = None;
        self.ecx = None;
        self.edx = None;
        self.dx = None;
        self.last_pushed_imm = None;
        self.eax_icr_shorthand_cleared = false;
    }

    fn invalidate_reg_token(&mut self, reg: &str) {
        match reg.trim() {
            "eax" | "rax" | "ax" | "al" | "ah" => {
                self.eax = None;
                self.eax_icr_shorthand_cleared = false;
            }
            "ecx" | "rcx" | "cx" | "cl" | "ch" => self.ecx = None,
            "edx" | "rdx" | "dx" | "dl" | "dh" => {
                self.edx = None;
                self.dx = None;
            }
            _ => {}
        }
    }

    fn assign_imm(&mut self, dst: &str, imm_u64: Option<u64>) {
        let low_u32: Option<u32> = imm_u64.map(|v: u64| (v & 0xFFFF_FFFF) as u32);
        let low_u16: Option<u16> = imm_u64.map(|v: u64| (v & 0xFFFF) as u16);
        match dst {
            "eax" | "rax" => {
                self.eax = low_u32;
                self.eax_icr_shorthand_cleared =
                    low_u32.is_some_and(|v: u32| (v & 0x000C_0000) == 0);
            }
            "ecx" | "rcx" => self.ecx = low_u32,
            "edx" | "rdx" => {
                self.edx = low_u32;
                self.dx = low_u16;
            }
            "ax" | "al" | "ah" => {
                self.eax = None;
                self.eax_icr_shorthand_cleared = false;
            }
            "cx" | "cl" | "ch" => self.ecx = None,
            "dx" => {
                self.edx = None;
                self.dx = low_u16;
            }
            "dl" | "dh" => {
                self.edx = None;
                self.dx = None;
            }
            _ => {}
        }
    }

    fn update_for_insn(&mut self, line: &str) {
        let mut parts = line.splitn(2, ' ');
        let mnemonic: &str = parts.next().unwrap_or("");
        let operands: &str = parts.next().unwrap_or("").trim();

        // Track 1-deep `push <imm>; pop <reg>` before clearing `last_pushed_imm` on other ops.
        if mnemonic == "push" {
            self.last_pushed_imm = parse_int_literal(operands);
            return;
        }
        if mnemonic == "pop" {
            let pushed: Option<u64> = self.last_pushed_imm.take();
            if pushed.is_some() {
                self.assign_imm(operands, pushed);
            } else {
                self.invalidate_reg_token(operands);
            }
            return;
        }
        self.last_pushed_imm = None;

        // Control-flow boundaries & instructions with wide implicit outputs clear all tracked constants.
        if mnemonic == "call"
            || mnemonic == "ret"
            || mnemonic.starts_with('j')
            || matches!(
                mnemonic,
                "cpuid" | "rdtscp" | "syscall" | "sysenter" | "int" | "into" | "iret" | "iretq"
            )
        {
            self.clear_all();
            return;
        }
        // `rdmsr`/`rdtsc`/`rdpmc`/`xgetbv` write `edx:eax` ONLY and architecturally preserve `ecx`!
        if matches!(mnemonic, "rdmsr" | "rdtsc" | "rdpmc" | "xgetbv") {
            self.eax = None;
            self.eax_icr_shorthand_cleared = false;
            self.edx = None;
            self.dx = None;
            return;
        }
        // R9-P1-05: Implicit accumulator/data-register writes (`mul`/`div`/`idiv`/`cdq`/`cqo`/`cwd`, 1-op `imul`).
        if matches!(
            mnemonic,
            "mul" | "div" | "idiv" | "cdq" | "cqo" | "cwd" | "cbw" | "cwde" | "cdqe"
        ) || (mnemonic == "imul" && !operands.contains(','))
        {
            self.eax = None;
            self.eax_icr_shorthand_cleared = false;
            self.edx = None;
            self.dx = None;
            return;
        }
        // R9-P1-05: Multi-destination instructions (`xchg`, `xadd`, `cmpxchg`) clobber BOTH operands (+ eax for cmpxchg)!
        if matches!(mnemonic, "xchg" | "xadd" | "cmpxchg") {
            if let Some((op1, op2)) = operands.split_once(',') {
                self.invalidate_reg_token(op1);
                self.invalidate_reg_token(op2);
            } else {
                self.clear_all();
            }
            if mnemonic == "cmpxchg" {
                self.eax = None;
                self.eax_icr_shorthand_cleared = false;
            }
            return;
        }
        // Non-register-mutating instructions leave tracked constants intact.
        if matches!(
            mnemonic,
            "nop"
                | "cmp"
                | "test"
                | "out"
                | "wrmsr"
                | "mfence"
                | "lfence"
                | "sfence"
                | "pause"
                | "cli"
                | "sti"
                | "hlt"
                | "ud2"
                | "endbr64"
        ) {
            return;
        }
        if let Some((dst_raw, src_raw)) = operands.split_once(',') {
            let dst: &str = dst_raw.trim();
            let src: &str = src_raw.trim();
            if mnemonic == "xor" && dst == src {
                match dst {
                    "eax" | "rax" => {
                        self.eax = Some(0);
                        self.eax_icr_shorthand_cleared = true;
                    }
                    "ecx" | "rcx" => self.ecx = Some(0),
                    "edx" | "rdx" => {
                        self.edx = Some(0);
                        self.dx = Some(0);
                    }
                    "ax" | "al" | "ah" => {
                        self.eax = None;
                        self.eax_icr_shorthand_cleared = false;
                    }
                    "cx" | "cl" | "ch" => self.ecx = None,
                    "dx" => {
                        self.edx = None;
                        self.dx = Some(0);
                    }
                    "dl" | "dh" => {
                        self.edx = None;
                        self.dx = None;
                    }
                    _ => {}
                }
                return;
            }
            if mnemonic == "mov" || mnemonic == "movabs" {
                let imm_u64: Option<u64> = parse_int_literal(src);
                self.assign_imm(dst, imm_u64);
                return;
            }
            if mnemonic == "and"
                && (dst == "eax" || dst == "rax")
                && let Some(mask) = parse_int_literal(src)
            {
                let prev_eax: Option<u32> = self.eax;
                let mask32: u32 = (mask & 0xFFFF_FFFF) as u32;
                self.eax = prev_eax.map(|v: u32| v & mask32);
                self.eax_icr_shorthand_cleared =
                    self.eax_icr_shorthand_cleared || (mask32 & 0x000C_0000) == 0;
                return;
            }
            if matches!(
                mnemonic,
                "add"
                    | "sub"
                    | "adc"
                    | "sbb"
                    | "and"
                    | "or"
                    | "xor"
                    | "lea"
                    | "movzx"
                    | "movsx"
                    | "movsxd"
                    | "imul"
                    | "shl"
                    | "shr"
                    | "sal"
                    | "sar"
                    | "rol"
                    | "ror"
                    | "in"
                    | "cmove"
                    | "cmovne"
                    | "cmovz"
                    | "cmovnz"
                    | "cmovb"
                    | "cmovae"
                    | "cmova"
                    | "cmovbe"
                    | "cmovg"
                    | "cmovge"
                    | "cmovl"
                    | "cmovle"
                    | "bsf"
                    | "bsr"
                    | "popcnt"
                    | "tzcnt"
                    | "lzcnt"
                    | "bt"
                    | "bts"
                    | "btr"
                    | "btc"
            ) {
                self.invalidate_reg_token(dst);
            } else {
                self.clear_all();
            }
        } else if matches!(
            mnemonic,
            "inc"
                | "dec"
                | "neg"
                | "not"
                | "bswap"
                | "sete"
                | "setne"
                | "setz"
                | "setnz"
                | "setb"
                | "setae"
                | "seta"
                | "setbe"
                | "setg"
                | "setge"
                | "setl"
                | "setle"
        ) {
            self.invalidate_reg_token(operands);
        } else {
            // R9-P1-05: Conservatively clear all tracked constants on any unrecognized instruction!
            self.clear_all();
        }
    }
}

/// Audits disassembled x86_64 instructions (BOTH real `objdump -d -M intel` output and bare
/// instruction streams) using basic-block-aware register constant tracking (P1-19).
///
/// Tracks `dx`/`ax`/`cx` across a basic block (resetting on labels, jumps, calls, returns, and
/// register clobbers), catches forbidden immediate and `dx`-based `out`/`in` ports, catches
/// `0xFED00000` HPET bases AND broadcast APIC ICR immediates (both MMIO `mov` AND x2APIC
/// `wrmsr` targeting `MSR 0x830` with broadcast shorthand in `eax`!), and flags unresolved
/// dynamic `out dx`/`in dx`/`wrmsr` as `NeedsManualReview`.
pub fn audit_x86_disassembly(module_name: &str, disasm_text: &str) -> AuditReport {
    let mut report: AuditReport = AuditReport::default();
    let mut regs: BasicBlockRegs = BasicBlockRegs::default();

    for (idx, raw_line) in disasm_text.lines().enumerate() {
        let loc: String = format!("{module_name}:disasm:{}", idx + 1);
        let Some(line) = extract_objdump_instruction(raw_line) else {
            // Labels / function headers start a new basic block!
            if raw_line.trim().ends_with(':') {
                regs.clear_all();
            }
            continue;
        };

        // T1-P1-02: Strip optional `rep`/`repe`/`repz`/`repne`/`repnz` prefixes to catch string
        // port I/O (`rep insb/w/d`, `rep outsb/w/d`, `ins*`, `outs*`) targeting port `dx`!
        let insn_body: &str = strip_rep_prefix(&line);
        let is_string_out: bool = matches!(
            insn_body.split_whitespace().next().unwrap_or(""),
            "outs" | "outsb" | "outsw" | "outsd"
        );
        let is_string_in: bool = matches!(
            insn_body.split_whitespace().next().unwrap_or(""),
            "ins" | "insb" | "insw" | "insd"
        );

        // Check `out <port>, <reg>`, `in <reg>, <port>`, and `ins*`/`outs*` BEFORE updating regs.
        if is_string_out || is_string_in {
            let op_name: &str = if is_string_out { "outs*" } else { "ins*" };
            if let Some(port) = regs.dx {
                if let Some((cat, desc)) = classify_forbidden_io_port(port) {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: cat,
                        location: loc.clone(),
                        message: format!(
                            "disassembly string `{op_name}` (dx) targeting forbidden {desc} port {port:#06x}"
                        ),
                    });
                }
            } else {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::NeedsManualReview,
                    category: AuditCategory::UnresolvedSensitiveOp,
                    location: loc.clone(),
                    message: format!(
                        "unresolved dynamic string `{op_name}` (dx) port operand requires manual review"
                    ),
                });
            }
        } else if let Some(rest) = line.strip_prefix("out ") {
            if let Some((port_tok, _)) = rest.split_once(',') {
                let p: &str = port_tok.trim();
                if p == "dx" {
                    if let Some(port) = regs.dx {
                        if let Some((cat, desc)) = classify_forbidden_io_port(port) {
                            report.findings.push(AuditFinding {
                                severity: AuditSeverity::Error,
                                category: cat,
                                location: loc.clone(),
                                message: format!(
                                    "disassembly out dx targeting forbidden {desc} port {port:#06x}"
                                ),
                            });
                        }
                    } else {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::NeedsManualReview,
                            category: AuditCategory::UnresolvedSensitiveOp,
                            location: loc.clone(),
                            message: String::from(
                                "unresolved dynamic `out dx, ...` port operand requires manual review",
                            ),
                        });
                    }
                } else if let Some(val) = parse_int_literal(p)
                    && val <= u64::from(u16::MAX)
                    && let Some((cat, desc)) = classify_forbidden_io_port(val as u16)
                {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: cat,
                        location: loc.clone(),
                        message: format!(
                            "disassembly immediate `out` targeting forbidden {desc} port {:#06x}",
                            val as u16
                        ),
                    });
                }
            }
        } else if let Some(rest) = line.strip_prefix("in ")
            && let Some((_, port_tok)) = rest.split_once(',')
        {
            let p: &str = port_tok.trim();
            if p == "dx" {
                if let Some(port) = regs.dx {
                    if let Some((cat, desc)) = classify_forbidden_io_port(port) {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            category: cat,
                            location: loc.clone(),
                            message: format!(
                                "disassembly `in ..., dx` targeting forbidden {desc} port {port:#06x}"
                            ),
                        });
                    }
                } else {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::NeedsManualReview,
                        category: AuditCategory::UnresolvedSensitiveOp,
                        location: loc.clone(),
                        message: String::from(
                            "unresolved dynamic `in ..., dx` port operand requires manual review",
                        ),
                    });
                }
            } else if let Some(val) = parse_int_literal(p)
                && val <= u64::from(u16::MAX)
                && let Some((cat, desc)) = classify_forbidden_io_port(val as u16)
            {
                report.findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    category: cat,
                    location: loc.clone(),
                    message: format!(
                        "disassembly immediate `in` targeting forbidden {desc} port {:#06x}",
                        val as u16
                    ),
                });
            }
        }

        // T1-P0-03: Check `wrmsr`:
        // - `ecx == 0x830` (IA32_X2APIC_ICR): hard error on broadcast shorthand, cleanly accept
        //   proven-safe directed physical IPIs (`eax.is_some()` && no shorthand finding), manual
        //   review if `eax` is unresolved.
        // - Forbidden shared-platform MSRs (`0x1B` IA32_APIC_BASE, MTRR `0x200..=0x2FF` excl.
        //   `0x277` IA32_PAT): hard error.
        // - Partition-safe core-local MSRs (`0x80B` EOI, `0x832`/`0x838`/`0x83E` LVT timer,
        //   `0x277` PAT, `0xC000_0080..=0xC000_0084` EFER/SYSCALL): accept cleanly.
        // - Any other or unresolved `ecx`: flag `NeedsManualReview`.
        if line == "wrmsr" || line.starts_with("wrmsr ") {
            match regs.ecx {
                Some(MSR_IA32_X2APIC_ICR) => {
                    if let Some(eax_val) = regs.eax {
                        if let Some(finding) = audit_icr_low_value(&loc, eax_val) {
                            report.findings.push(finding);
                        }
                    } else if regs.eax_icr_shorthand_cleared {
                        // Provably masked `(eax & 0x000C_0000) == 0` -> NO_SHORTHAND (0b00) directed IPI.
                    } else {
                        report.findings.push(AuditFinding {
                            severity: AuditSeverity::NeedsManualReview,
                            category: AuditCategory::UnresolvedSensitiveOp,
                            location: loc.clone(),
                            message: String::from(
                                "`wrmsr` targeting x2APIC ICR (0x830) with unresolved eax requires manual review",
                            ),
                        });
                    }
                }
                Some(msr) if is_forbidden_platform_msr(msr) => {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        category: AuditCategory::ForbiddenLegacyIo,
                        location: loc.clone(),
                        message: format!(
                            "disassembly `wrmsr` targets forbidden shared-platform MSR {msr:#06x}"
                        ),
                    });
                }
                Some(msr) if is_partition_safe_msr(msr) => {}
                _ => {
                    report.findings.push(AuditFinding {
                        severity: AuditSeverity::NeedsManualReview,
                        category: AuditCategory::UnresolvedSensitiveOp,
                        location: loc.clone(),
                        message: String::from(
                            "`wrmsr` instruction requires explicit allowlist review (x2APIC ICR / MTRR safety)",
                        ),
                    });
                }
            }
        }

        // T1-P2-01: Check any HPET MMIO register offset in `[0xFED0_0000 ..= 0xFED0_03FF]`
        // (catching compiler-folded offsets like `0xfed00010` / `0xfed000f0`).
        if let Some(hpet_addr) = find_hpet_mmio_immediate(&line) {
            report.findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                category: AuditCategory::HpetAccess,
                location: loc.clone(),
                message: format!(
                    "disassembly references forbidden HPET MMIO address {hpet_addr:#010x}"
                ),
            });
        }

        // Inspect 32-bit immediates in `mov` instructions for broadcast INIT/SIPI ICR values.
        if line.starts_with("mov ")
            && let Some((_, rhs)) = line.split_once(',')
            && let Some(val) = parse_int_literal(rhs.trim())
            && val <= u64::from(u32::MAX)
        {
            let v32: u32 = val as u32;
            let shorthand: u32 = (v32 >> 18) & 0b11;
            let delivery: u32 = (v32 >> 8) & 0b111;
            if (shorthand == 0b10 || shorthand == 0b11)
                && (delivery == 5 || delivery == 6)
                && (v32 & 0xFFF0_0000) == 0
                && let Some(finding) = audit_icr_low_value(&loc, v32)
            {
                report.findings.push(finding);
            }
        }

        regs.update_for_insn(&line);
    }

    report
}

fn strip_rep_prefix(line: &str) -> &str {
    for prefix in ["rep ", "repe ", "repz ", "repne ", "repnz "] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest.trim_start();
        }
    }
    line
}

fn is_partition_safe_msr(msr: u32) -> bool {
    matches!(
        msr,
        0x0000_0277 // IA32_PAT (per-core page attribute table)
        | 0x0000_080B // IA32_X2APIC_EOI
        | 0x0000_080F // IA32_X2APIC_SIVR (per-core spurious interrupt vector)
        | 0x0000_0832 // IA32_X2APIC_LVT_TIMER
        | 0x0000_0835 // IA32_X2APIC_LVT_LINT0
        | 0x0000_0836 // IA32_X2APIC_LVT_LINT1
        | 0x0000_0838 // IA32_X2APIC_INIT_COUNT
        | 0x0000_083E // IA32_X2APIC_DIV_CONF
        | 0xC000_0080..=0xC000_0084 // IA32_EFER / STAR / LSTAR / CSTAR / FMASK
    )
}

fn is_forbidden_platform_msr(msr: u32) -> bool {
    msr == 0x0000_001B // IA32_APIC_BASE (global APIC enable/disable/relocation/BSP bit)
        || msr == 0x0000_0079 // IA32_BIOS_UPDT_TRIG (host-owned microcode update trigger)
        || ((0x0000_0200..=0x0000_02FF).contains(&msr) && msr != 0x0000_0277) // MTRR MSRs
}

fn find_hpet_mmio_immediate(text: &str) -> Option<u64> {
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if (tok.starts_with("0x") || tok.starts_with("0X"))
            && tok.len() >= 9
            && let Some(val) = parse_int_literal(tok)
            && (0xFED0_0000..=0xFED0_03FF).contains(&val)
        {
            return Some(val);
        }
    }
    None
}

fn parse_int_literal(tok: &str) -> Option<u64> {
    let cleaned: &str = tok.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if cleaned.len() > 1 && cleaned.starts_with('0') {
        // R7-P1-12: C leading-zero integer literals are octal (rejecting invalid digits like 08)!
        u64::from_str_radix(&cleaned[1..], 8).ok()
    } else {
        cleaned.parse::<u64>().ok()
    }
}

/// Evaluates simple parenthesized C constant expressions (`|`, `+`, `<<`) for static port & ICR audits.
fn eval_simple_const_expr(expr: &str) -> Option<u64> {
    let s: &str = expr.trim();
    if s.is_empty() {
        return None;
    }
    let s: &str = strip_outer_parens(s);

    if let Some(idx) = find_top_level_op(s, "|") {
        let lhs: u64 = eval_simple_const_expr(&s[..idx])?;
        let rhs: u64 = eval_simple_const_expr(&s[idx + 1..])?;
        return Some(lhs | rhs);
    }
    if let Some(idx) = find_top_level_op(s, "<<") {
        let lhs: u64 = eval_simple_const_expr(&s[..idx])?;
        let rhs: u64 = eval_simple_const_expr(&s[idx + 2..])?;
        if rhs >= 64 {
            return None;
        }
        return Some(lhs.wrapping_shl(rhs as u32));
    }
    if let Some(idx) = find_top_level_op(s, "+") {
        let lhs: u64 = eval_simple_const_expr(&s[..idx])?;
        let rhs: u64 = eval_simple_const_expr(&s[idx + 1..])?;
        return lhs.checked_add(rhs);
    }
    parse_int_literal(s)
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t: &str = s.trim();
        if !(t.starts_with('(') && t.ends_with(')')) {
            return t;
        }
        let mut depth: i32 = 0;
        let mut wraps_all: bool = true;
        for (i, ch) in t.char_indices() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth == 0 && i + 1 < t.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

/// Finds the RIGHTMOST top-level occurrence of left-associative operator `op` (`|`, `<<`, `+`)
/// so chained expressions like `1 << 2 << 3` evaluate as `(1 << 2) << 3` (`R7-P1-12`).
fn find_top_level_op(s: &str, op: &str) -> Option<usize> {
    let bytes: &[u8] = s.as_bytes();
    let op_bytes: &[u8] = op.as_bytes();
    let mut depth: i32 = 0;
    let mut found: Option<usize> = None;
    let mut i: usize = 0;
    while i + op_bytes.len() <= bytes.len() {
        if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth -= 1;
        } else if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes {
            found = Some(i);
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_firmware_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p: &Path| p.parent())
            .expect("workspace root")
            .join("firmware")
    }

    #[test]
    fn level_a_hermetic_ci_verifies_real_firmware_tree_digests_policies_and_c_sources() {
        let fw_dir: PathBuf = repo_firmware_dir();
        let report: AuditReport =
            run_level_a_hermetic_audit(&fw_dir).expect("Level A hermetic audit runs offline");
        assert!(
            report.is_clean(),
            "Level A hermetic audit findings: {:?}",
            report.findings
        );

        // Verify Level B returns SkippedNoUpstream when absent, and fails closed on invalid dir!
        let lock_text: String = read_utf8(&fw_dir.join("edk2.lock")).expect("read lock");
        let (lock, _): (Edk2Lock, AuditReport) =
            parse_and_audit_edk2_lock(&lock_text).expect("parse lock");
        assert_eq!(
            verify_level_b_upstream_checkout(None, &lock).expect("absent ok"),
            LevelBStatus::SkippedNoUpstream
        );
        assert!(
            verify_level_b_upstream_checkout(Some(Path::new("/nonexistent/edk2-checkout")), &lock)
                .is_err()
        );
    }

    #[test]
    fn p1_19_comment_string_multi_call_and_basic_block_x2apic_wrmsr_audits() {
        // Comments and string literals must NOT trigger false positives, while code AFTER a block
        // comment AND a second call on the same line MUST be caught!
        let tricky_source: &str = r#"
            /*
             * Safe comment mentioning IoWrite8(0x21, 0xFF) and 0xFED00000.
             */
            const char *msg = "IoWrite8(0x70, 0x0A) 0xFED00000";
            /* inline */ IoWrite8(0x80, 0x01); IoWrite8(0x21, 0xFF);
        "#;
        let rep: AuditReport = audit_source_unit("Tricky.c", tricky_source);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].category, AuditCategory::LegacyPicIo);

        // R7-P1-12: Verify C octal literal `041 == 0x21` (legacy PIC!) and left-associative `1 << 2 << 3 == 32`!
        assert_eq!(eval_simple_const_expr("041"), Some(0x21));
        assert_eq!(eval_simple_const_expr("08"), None);
        assert_eq!(eval_simple_const_expr("1 << 2 << 3"), Some(32));

        // R7-P1-12: Basic-block x2APIC ICR wrmsr (MSR 0x830 with delivery=0 fixed vector + shorthand 0b11,
        // which does NOT trigger the INIT/SIPI mov heuristic!) MUST emit BroadcastIpi specifically on line 4 (`wrmsr`),
        // and partial-register `mov dl, 0x01` MUST invalidate `edx` so `out dx, al` requires manual review!
        let disasm: &str = concat!(
            "0000000000401000 <X2ApicBroadcast>:\n",
            "  401000:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  401005:\tb8 40 00 0c 00      \tmov    eax,0x000c0040\n",
            "  40100a:\t0f 30               \twrmsr\n",
            "  40100c:\tba 80 00 00 00      \tmov    edx,0x80\n",
            "  401011:\tb2 01               \tmov    dl,0x01\n",
            "  401013:\tee                  \tout    dx,al\n",
        );
        let drep: AuditReport = audit_x86_disassembly("MpInit.efi", disasm);
        assert!(drep.has_errors());
        assert!(drep.needs_manual_review());
        assert!(drep.findings.iter().any(|f: &AuditFinding| {
            f.category == AuditCategory::BroadcastIpi && f.location == "MpInit.efi:disasm:4"
        }));
        assert!(drep.findings.iter().any(|f: &AuditFinding| {
            f.category == AuditCategory::UnresolvedSensitiveOp
                && f.location == "MpInit.efi:disasm:7"
        }));
    }

    #[test]
    fn p1_20_cpuid_leaf_15_and_lapic_frequency_offline_fixtures() {
        // 1. Intel Core i7-12700F style CPUID.15h (38.4 MHz crystal, 176/2 ratio -> 3.3792 GHz).
        let alder: ResolvedTimerFrequencies = resolve_timer_frequencies(
            CpuidLeaf15 {
                eax_denom: 2,
                ebx_numer: 176,
                ecx_crystal_hz: 38_400_000,
            },
            24_000_000,
            24_000_000,
        )
        .expect("Alder Lake leaf 15h");
        assert_eq!(alder.crystal_hz, 38_400_000);
        assert_eq!(alder.tsc_hz, 3_379_200_000);
        assert_eq!(alder.lapic_fsb_hz, 24_000_000);

        // 2. Skylake/Kaby Lake where CPUID.15h:ECX == 0 -> falls back to PcdCpuCoreCrystalClockFrequency!
        let fallback: ResolvedTimerFrequencies = resolve_timer_frequencies(
            CpuidLeaf15 {
                eax_denom: 2,
                ebx_numer: 250,
                ecx_crystal_hz: 0,
            },
            24_000_000,
            24_000_000,
        )
        .expect("crystal PCD fallback");
        assert_eq!(fallback.crystal_hz, 24_000_000);
        assert_eq!(fallback.tsc_hz, 3_000_000_000);

        // 3. Missing ratio (EAX==0 or EBX==0) MUST fail even with non-zero crystal PCD!
        assert!(
            resolve_timer_frequencies(
                CpuidLeaf15 {
                    eax_denom: 0,
                    ebx_numer: 200,
                    ecx_crystal_hz: 24_000_000,
                },
                24_000_000,
                24_000_000,
            )
            .is_err()
        );
        assert!(
            resolve_timer_frequencies(
                CpuidLeaf15 {
                    eax_denom: 2,
                    ebx_numer: 0,
                    ecx_crystal_hz: 24_000_000,
                },
                24_000_000,
                24_000_000,
            )
            .is_err()
        );

        // 4. Zero PcdFSBClock for LocalApicTimerDxe MUST fail independently!
        assert!(
            resolve_timer_frequencies(
                CpuidLeaf15 {
                    eax_denom: 2,
                    ebx_numer: 176,
                    ecx_crystal_hz: 38_400_000,
                },
                24_000_000,
                0,
            )
            .is_err()
        );
    }

    #[test]
    fn detects_all_forbidden_source_and_bitfield_icr_fixtures() {
        let bad_source: &str = r#"
            IoWrite8 (0x21, 0xFF);
            IoWrite8 (0xA0 + 1, 0xFF);
            IoWrite8 (0x70, 0x0A);
            IoWrite32 (0xCF8, 0x80000000);
            IoWrite8 (0xCF9, 0x06);
            SendInitSipiSipiAllExcludingSelf (Vector);
            IcrLow.Bits.DestinationShorthand = 3;
            UINT32 icr = (3 << 18) | (6 << 8) | 0x08;
            UINT32 icr_vec = 0x000C4608;
            volatile UINT32 *hpet = (volatile UINT32 *)0xFED00000;
            IoWrite8 (DynamicPort, 0x01);
        "#;
        let report: AuditReport = audit_source_unit("BadFixture.c", bad_source);
        assert!(report.has_errors());
        assert!(report.needs_manual_review());

        let cats: Vec<AuditCategory> = report
            .findings
            .iter()
            .map(|f: &AuditFinding| f.category)
            .collect();
        assert!(cats.contains(&AuditCategory::LegacyPicIo));
        assert!(cats.contains(&AuditCategory::ForbiddenLegacyIo));
        assert!(cats.contains(&AuditCategory::UnscopedPci));
        assert!(cats.contains(&AuditCategory::SharedRuntime));
        assert!(cats.contains(&AuditCategory::BroadcastIpi));
        assert!(cats.contains(&AuditCategory::HpetAccess));
        assert!(cats.contains(&AuditCategory::UnresolvedSensitiveOp));

        assert!(audit_icr_low_value("targeted", 0x0000_4608).is_none());
        assert!(audit_icr_low_value("all_incl", 0x0008_4608).is_some());
        assert!(audit_icr_low_value("all_excl", 0x000C_4500).is_some());
        assert!(audit_icr_low_value("all_excl_vec", 0x000C_4608).is_some());
    }

    #[test]
    fn detects_forbidden_modules_and_disassembly_io_and_unresolved_ops() {
        let dsc_text: &str = include_str!("../../../firmware/SideKernelPayload.dsc.in");
        let allowlist: BTreeSet<String> = BTreeSet::<String>::new();
        let mod_report: AuditReport = audit_dsc_pcds_and_modules(
            dsc_text,
            &[
                "PcAtChipsetPkg/HpetTimerDxe/HpetTimerDxe.inf",
                "PcAtChipsetPkg/PcatRealTimeClockRuntimeDxe/PcatRealTimeClockRuntimeDxe.inf",
            ],
            &allowlist,
        );
        assert!(mod_report.has_errors());
        assert!(
            mod_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::HpetAccess)
        );
        assert!(
            mod_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::ModuleClosure)
        );

        let bad_disasm: &str = concat!(
            "0000000000401200 <ResetAndInit>:\n",
            "  401200:\tba f9 0c 00 00      \tmov    edx,0xcf9\n",
            "  401205:\tee                  \tout    dx,al\n",
            "  401206:\te6 21               \tout    0x21,al\n",
            "  401208:\tc7 00 08 46 0c 00   \tmov    DWORD PTR [rax],0x000c4608\n",
            "  40120e:\te8 10 00 00 00      \tcall   401223 <get_port>\n",
            "  401213:\tee                  \tout    dx,al\n",
            "  401214:\t0f 30               \twrmsr\n",
            "  401216:\tb8 00 00 d0 fe      \tmov    eax,0xfed00000\n",
        );
        let dis_report: AuditReport = audit_x86_disassembly("DxeCore.efi", bad_disasm);
        assert!(dis_report.has_errors());
        assert!(dis_report.needs_manual_review());
        assert!(
            dis_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::SharedRuntime)
        );
        assert!(
            dis_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::LegacyPicIo)
        );
        assert!(
            dis_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::BroadcastIpi)
        );
        assert!(
            dis_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::HpetAccess)
        );
        assert!(
            dis_report
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::UnresolvedSensitiveOp)
        );

        let empty_mod_report: AuditReport = audit_dsc_pcds_and_modules(dsc_text, &[], &allowlist);
        assert!(empty_mod_report.has_errors());
    }

    fn build_valid_normalized_report(lib_pol: &LibraryPolicy) -> NormalizedBuildReport {
        let mut full_libs: BTreeMap<String, BTreeMap<String, String>> =
            BTreeMap::<String, BTreeMap<String, String>>::new();
        let req = |cls: &str| -> (String, String) {
            (
                String::from(cls),
                lib_pol
                    .required_bindings
                    .get(cls)
                    .expect("policy class")
                    .clone(),
            )
        };
        full_libs.insert(
            String::from("UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf"),
            BTreeMap::from([
                req("WorkspaceSelectionLib"),
                req("DebugLib"),
                req("SerialPortLib"),
            ]),
        );
        full_libs.insert(
            String::from("OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf"),
            BTreeMap::from([req("TimerLib"), req("DebugLib")]),
        );
        full_libs.insert(
            String::from("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf"),
            BTreeMap::from([req("DebugLib")]),
        );
        full_libs.insert(
            String::from("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf"),
            BTreeMap::from([
                req("ResetSystemLib"),
                req("MtrrLib"),
                req("MicrocodeLib"),
                req("Tpm2DeviceLib"),
                req("Tcg2PhysicalPresenceLib"),
                req("DebugLib"),
            ]),
        );
        let good_pcds: BTreeMap<String, String> = BTreeMap::from([
            (
                String::from("gUefiPayloadPkgTokenSpaceGuid.PcdHandOffFdtEnable"),
                String::from("FALSE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration"),
                String::from("TRUE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdPcieResizableBarSupport"),
                String::from("FALSE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdSrIovSupport"),
                String::from("FALSE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdEmuVariableNvModeEnable"),
                String::from("TRUE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdStatusCodeUseSerial"),
                String::from("FALSE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiS3Enable"),
                String::from("FALSE"),
            ),
            (
                String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdUse1GPageTable"),
                String::from("TRUE"),
            ),
            (
                String::from("gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi"),
                String::from("FALSE"),
            ),
            (
                String::from("gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchAddress"),
                String::from("0"),
            ),
            (
                String::from("gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchRegionSize"),
                String::from("0"),
            ),
            (
                String::from("gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize"),
                String::from("0x04000000"),
            ),
            (
                String::from("gEfiMdePkgTokenSpaceGuid.PcdFSBClock"),
                String::from("24000000"),
            ),
            (
                String::from("gUefiCpuPkgTokenSpaceGuid.PcdCpuCoreCrystalClockFrequency"),
                String::from("24000000"),
            ),
        ]);
        let good_mods: Vec<String> = REQUIRED_CORE_MODULES
            .iter()
            .map(|s: &&str| (*s).to_string())
            .collect();
        let good_fv: BTreeSet<String> = good_mods.iter().cloned().collect();
        NormalizedBuildReport {
            resolved_modules: good_mods,
            module_libraries: full_libs,
            effective_pcds: good_pcds,
            fv_modules: good_fv,
        }
    }

    #[test]
    fn r8_p1_09_level_c_normalized_build_report_enforces_core_closure_fv_and_libraries() {
        let fw_dir: PathBuf = repo_firmware_dir();
        let dsc_text: String = read_utf8(&fw_dir.join("SideKernelPayload.dsc.in")).expect("dsc");
        let mod_pol: ModulePolicy =
            toml::from_str(&read_utf8(&fw_dir.join("policy/modules.toml")).expect("modules.toml"))
                .expect("parse mod policy");
        let lib_pol: LibraryPolicy = toml::from_str(
            &read_utf8(&fw_dir.join("policy/libraries.toml")).expect("libraries.toml"),
        )
        .expect("parse lib policy");

        // 1. A report containing ONLY allowed BdsDxe.inf MUST be rejected by BOTH legacy and typed Level C gates!
        let bds_only_dsc: AuditReport = audit_dsc_against_policies(
            &dsc_text,
            &["MdeModulePkg/Universal/BdsDxe/BdsDxe.inf"],
            &mod_pol,
            &lib_pol,
        );
        assert!(bds_only_dsc.has_errors());
        assert!(
            bds_only_dsc
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::ModuleClosure)
        );

        let good_report: NormalizedBuildReport = build_valid_normalized_report(&lib_pol);
        let clean: AuditReport = audit_level_c_build_report(&good_report, &mod_pol, &lib_pol);
        assert!(clean.is_clean(), "expected clean Level C report: {clean:?}");

        // 2. R9-P1-03: Assigning all required bindings ONLY to PrivateTimeRuntimeDxe (missing other consumers) MUST fail!
        let mut misattributed: NormalizedBuildReport = good_report.clone();
        misattributed.module_libraries.clear();
        misattributed.module_libraries.insert(
            String::from("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf"),
            lib_pol.required_bindings.clone(),
        );
        assert!(audit_level_c_build_report(&misattributed, &mod_pol, &lib_pol).has_errors());

        // 3. R9-P1-03: Orphaned library map key outside resolved_modules MUST fail!
        let mut orphaned: NormalizedBuildReport = good_report.clone();
        orphaned.module_libraries.insert(
            String::from("GhostPkg/PhantomDxe.inf"),
            lib_pol.required_bindings.clone(),
        );
        assert!(audit_level_c_build_report(&orphaned, &mod_pol, &lib_pol).has_errors());

        // 4. BdsDxe-only normalized report fails mandatory-module closure!
        let mut bds_only_norm: NormalizedBuildReport = good_report.clone();
        bds_only_norm.resolved_modules =
            vec![String::from("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf")];
        bds_only_norm.fv_modules = bds_only_norm.resolved_modules.iter().cloned().collect();
        assert!(audit_level_c_build_report(&bds_only_norm, &mod_pol, &lib_pol).has_errors());

        // 5. Missing core module OR optional resolved module in `fv_modules` fails 1:1 Level C reconciliation (`R14-01`)!
        let mut missing_fv: NormalizedBuildReport = good_report.clone();
        missing_fv
            .fv_modules
            .remove("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf");
        assert!(audit_level_c_build_report(&missing_fv, &mod_pol, &lib_pol).has_errors());
        let mut missing_opt_fv: NormalizedBuildReport = good_report.clone();
        let opt_mod: String = String::from("MdeModulePkg/Core/Dxe/DxeMain.inf");
        missing_opt_fv.resolved_modules.push(opt_mod.clone());
        missing_opt_fv
            .module_libraries
            .insert(opt_mod, lib_pol.required_bindings.clone());
        assert!(audit_level_c_build_report(&missing_opt_fv, &mod_pol, &lib_pol).has_errors());

        // 6. Tampered per-module ResetSystemLib binding fails even if DSC text looked clean!
        let mut bad_lib: NormalizedBuildReport = good_report.clone();
        bad_lib
            .module_libraries
            .get_mut("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf")
            .expect("entry")
            .insert(
                String::from("ResetSystemLib"),
                String::from("PcAtChipsetPkg/Library/ResetSystemLib/ResetSystemLib.inf"),
            );
        assert!(audit_level_c_build_report(&bad_lib, &mod_pol, &lib_pol).has_errors());

        // 7. R9-P1-03: Shared 14-PCD policy catches PCI enumeration / SIPI / workspace / timer PCD regressions!
        for (pcd_k, bad_v) in [
            (
                "gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize",
                "0x01000000",
            ),
            (
                "gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration",
                "FALSE",
            ),
            (
                "gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi",
                "TRUE",
            ),
            ("gEfiMdePkgTokenSpaceGuid.PcdFSBClock", "0"),
        ] {
            let mut bad_pcd: NormalizedBuildReport = good_report.clone();
            bad_pcd
                .effective_pcds
                .insert(String::from(pcd_k), String::from(bad_v));
            assert!(
                audit_level_c_build_report(&bad_pcd, &mod_pol, &lib_pol).has_errors(),
                "contradictory PCD {pcd_k}={bad_v} MUST fail Level C gate"
            );
        }

        // R9-P1-03: A stripped LibraryPolicy missing mandatory class (e.g. ResetSystemLib) MUST fail!
        let mut stripped_pol: LibraryPolicy = lib_pol.clone();
        stripped_pol.required_bindings.remove("ResetSystemLib");
        assert!(audit_level_c_build_report(&good_report, &mod_pol, &stripped_pol).has_errors());

        // 8. R9-P0-01: Production evidence minting MUST fail closed today (absent upstream checkout +
        //    pending patches); offline synthetic evidence requires FULL Universal Payload ELF64/FV
        //    structure + 100% per-module disassembly coverage!
        let valid_elf: Vec<u8> = build_test_universal_payload_elf(0x4010_0000, &[], &[]);
        let mut header_only_stub: Vec<u8> = vec![0u8; 64];
        header_only_stub[0..4].copy_from_slice(b"\x7fELF");
        header_only_stub[4] = 2; // ELFCLASS64
        header_only_stub[5] = 1; // ELFDATA2LSB
        header_only_stub[6] = 1; // EV_CURRENT
        header_only_stub[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        header_only_stub[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        let full_disasm: BTreeMap<String, String> = REQUIRED_CORE_MODULES
            .iter()
            .map(|&m: &&str| (String::from(m), String::from("  401000:\t90\tnop\n")))
            .collect();

        // Production minting MUST fail closed against checked-in firmware/ (patches pending & no upstream checkout)!
        assert!(mint_production_firmware_evidence(&fw_dir, &fw_dir, &fw_dir).is_err());
        // Header-only 64-byte stub MUST fail FULL Universal Payload ELF/FV validation even for synthetic minting!
        assert!(
            mint_offline_synthetic_evidence(&fw_dir, &header_only_stub, &good_report, &full_disasm)
                .is_err()
        );
        // Empty disassembly coverage MUST fail!
        assert!(
            mint_offline_synthetic_evidence(
                &fw_dir,
                &valid_elf,
                &good_report,
                &BTreeMap::<String, String>::new()
            )
            .is_err()
        );
        // Complete offline synthetic evidence succeeds and is explicitly tagged OfflineSyntheticFixture!
        let sealed: SealedFirmwareAuditEvidence =
            mint_offline_synthetic_evidence(&fw_dir, &valid_elf, &good_report, &full_disasm)
                .expect("mint offline synthetic evidence");
        assert_eq!(
            sealed.provenance(),
            EvidenceProvenance::OfflineSyntheticFixture
        );
        assert_eq!(sealed.elf_sha256(), &sha256_bytes(&valid_elf));
        assert_eq!(sealed.configured_uefi_region_size(), 0x0400_0000);
        // Same ELF with tampered build report or forbidden disassembly MUST fail minting!
        assert!(
            mint_offline_synthetic_evidence(&fw_dir, &valid_elf, &bad_lib, &full_disasm).is_err()
        );
        let mut bad_disasm: BTreeMap<String, String> = full_disasm;
        bad_disasm.insert(
            String::from("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf"),
            String::from("  401000:\te6 21\tout 0x21,al\n"),
        );
        assert!(
            mint_offline_synthetic_evidence(&fw_dir, &valid_elf, &good_report, &bad_disasm)
                .is_err()
        );
    }

    /// Packs a single PI 1.10 FFS2 file (`EFI_FFS_FILE_HEADER` + 4-byte `EFI_COMMON_SECTION_HEADER`
    /// + payload bytes) with valid 8-bit header checksum and returns `(ffs_bytes, payload_rel_offset)`.
    fn build_pi_ffs2_file(guid: [u8; 16], payload: &[u8]) -> (Vec<u8>, usize) {
        let sec_size: usize = 4 + payload.len();
        let file_size: usize = 24 + sec_size;
        assert!(file_size < (1 << 24));
        let mut ffs: Vec<u8> = vec![0u8; file_size];
        ffs[0..16].copy_from_slice(&guid);
        ffs[16] = 0; // IntegrityCheck.Header placeholder
        ffs[17] = 0xAA; // IntegrityCheck.File (FFS_ATTRIB_CHECKSUM clear)
        ffs[18] = 0x07; // EFI_FV_FILETYPE_DRIVER
        ffs[19] = 0x00; // Attributes
        ffs[20] = (file_size & 0xFF) as u8;
        ffs[21] = ((file_size >> 8) & 0xFF) as u8;
        ffs[22] = ((file_size >> 16) & 0xFF) as u8;
        ffs[23] = 0xF8; // EFI_FILE_DATA_VALID in erased-1s FV
        let mut hsum: u8 = 0;
        for (idx, &b) in ffs[0..24].iter().enumerate() {
            if idx != 17 && idx != 23 {
                hsum = hsum.wrapping_add(b);
            }
        }
        ffs[16] = 0u8.wrapping_sub(hsum);
        // PI EFI_COMMON_SECTION_HEADER (EFI_SECTION_PE32 = 0x10)
        ffs[24] = (sec_size & 0xFF) as u8;
        ffs[25] = ((sec_size >> 8) & 0xFF) as u8;
        ffs[26] = ((sec_size >> 16) & 0xFF) as u8;
        ffs[27] = 0x10;
        ffs[28..28 + payload.len()].copy_from_slice(payload);
        (ffs, 28)
    }

    /// Builds a spec-valid fixed-address `ET_EXEC` Universal Payload ELF64 with real `.text`
    /// (`nop; ret`), optional `.upld_info`, `.upld.uefi_fv` (packing `uefi_ffs` as valid PI 1.10
    /// FFS2 files), and optional `.upld.bds_fv` (packing `bds_ffs` as valid PI 1.10 FFS2 files).
    /// Returns `(elf_bytes, uefi_payload_offsets, bds_payload_offsets)`.
    fn build_test_universal_payload_elf_ext(
        entry_phys: u64,
        uefi_ffs: &[([u8; 16], &[u8])],
        bds_ffs: &[([u8; 16], &[u8])],
        include_upld_info: bool,
        include_bds_fv: bool,
        corrupt_text_sh_offset: bool,
    ) -> (Vec<u8>, Vec<u64>, Vec<u64>) {
        const FFS2_GUID: [u8; 16] = [
            0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3,
            0x2D, 0xD3,
        ];
        let make_fv = |size: usize, items: &[([u8; 16], &[u8])]| -> (Vec<u8>, Vec<u64>) {
            let mut fv: Vec<u8> = vec![0xFFu8; size];
            fv[0..16].fill(0);
            fv[16..32].copy_from_slice(&FFS2_GUID);
            fv[32..40].copy_from_slice(&(size as u64).to_le_bytes());
            fv[40..44].copy_from_slice(b"_FVH");
            fv[44..48].copy_from_slice(&0x000C_FEFFu32.to_le_bytes());
            fv[48..50].copy_from_slice(&72u16.to_le_bytes());
            fv[50..52].copy_from_slice(&0u16.to_le_bytes());
            fv[52..54].copy_from_slice(&0u16.to_le_bytes());
            fv[54] = 0;
            fv[55] = 2;
            let num_blocks: u32 = (size / 4096) as u32;
            fv[56..60].copy_from_slice(&num_blocks.to_le_bytes());
            fv[60..64].copy_from_slice(&4096u32.to_le_bytes());
            fv[64..72].fill(0);
            let mut sum: u16 = 0;
            let mut i: usize = 0;
            while i < 72 {
                if i != 50 {
                    sum = sum.wrapping_add(u16::from_le_bytes([fv[i], fv[i + 1]]));
                }
                i += 2;
            }
            fv[50..52].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
            let mut pos: usize = 72;
            let mut payload_offs: Vec<u64> = Vec::<u64>::new();
            for &(guid, data) in items {
                pos = (pos + 7) & !7;
                let (ffs, rel_payload): (Vec<u8>, usize) = build_pi_ffs2_file(guid, data);
                fv[pos..pos + ffs.len()].copy_from_slice(&ffs);
                payload_offs.push((pos + rel_payload) as u64);
                pos += ffs.len();
            }
            (fv, payload_offs)
        };

        let (uefi_fv, uefi_offs): (Vec<u8>, Vec<u64>) = make_fv(0x1_0000, uefi_ffs);
        let (bds_fv, bds_offs): (Vec<u8>, Vec<u64>) = make_fv(0x1_0000, bds_ffs);
        let mut upld_info: [u8; 56] = [0u8; 56];
        upld_info[0..4].copy_from_slice(b"PLDH");
        upld_info[4..8].copy_from_slice(&56u32.to_le_bytes());

        let shstrtab: &[u8] = b"\0.shstrtab\0.text\0.upld_info\0.upld.uefi_fv\0.upld.bds_fv\0";
        let ph_off: usize = 64;
        let text_off: usize = 4096;
        let text_len: usize = 64;
        let info_off: usize = text_off + text_len;
        let uefi_fv_off: usize = info_off + upld_info.len();
        let bds_fv_off: usize = uefi_fv_off + uefi_fv.len();
        let str_off: usize = bds_fv_off + bds_fv.len();
        let sh_off: usize = (str_off + shstrtab.len() + 7) & !7;

        let mut sh_entries: Vec<(u32, u32, u64, u64, usize, usize)> =
            Vec::<(u32, u32, u64, u64, usize, usize)>::new();
        sh_entries.push((0, 0, 0, 0, 0, 0)); // SHT_NULL
        sh_entries.push((1, 3, 0, 0, str_off, shstrtab.len())); // .shstrtab
        let text_sh_off: usize = if corrupt_text_sh_offset {
            text_off + 8
        } else {
            text_off
        };
        sh_entries.push((11, 1, 6, entry_phys, text_sh_off, text_len)); // .text
        if include_upld_info {
            sh_entries.push((17, 1, 0, 0, info_off, upld_info.len())); // .upld_info
        }
        sh_entries.push((28, 1, 0, 0, uefi_fv_off, uefi_fv.len())); // .upld.uefi_fv
        if include_bds_fv {
            sh_entries.push((42, 1, 0, 0, bds_fv_off, bds_fv.len())); // .upld.bds_fv
        }
        let total_len: usize = sh_off + sh_entries.len() * 64;

        let mut elf: Vec<u8> = vec![0u8; total_len];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry_phys.to_le_bytes());
        elf[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
        elf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&(sh_entries.len() as u16).to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // .shstrtab index

        // PT_LOAD covering .text (identity-mapped, PF_R | PF_X = 5)
        elf[ph_off..ph_off + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[ph_off + 4..ph_off + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[ph_off + 8..ph_off + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
        elf[ph_off + 16..ph_off + 24].copy_from_slice(&entry_phys.to_le_bytes());
        elf[ph_off + 24..ph_off + 32].copy_from_slice(&entry_phys.to_le_bytes());
        elf[ph_off + 32..ph_off + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
        elf[ph_off + 40..ph_off + 48].copy_from_slice(&(text_len as u64).to_le_bytes());
        elf[ph_off + 48..ph_off + 56].copy_from_slice(&4096u64.to_le_bytes());

        // Real x86_64 `.text` machine code (`nop ... ret`) so `objdump -d` decodes it!
        elf[text_off..text_off + text_len].fill(0x90);
        elf[text_off + text_len - 1] = 0xC3;
        elf[info_off..info_off + upld_info.len()].copy_from_slice(&upld_info);
        elf[uefi_fv_off..uefi_fv_off + uefi_fv.len()].copy_from_slice(&uefi_fv);
        elf[bds_fv_off..bds_fv_off + bds_fv.len()].copy_from_slice(&bds_fv);
        elf[str_off..str_off + shstrtab.len()].copy_from_slice(shstrtab);

        for (idx, &(name, sh_type, flags, addr, off, sz)) in sh_entries.iter().enumerate() {
            let base: usize = sh_off + idx * 64;
            elf[base..base + 4].copy_from_slice(&name.to_le_bytes());
            elf[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes());
            elf[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
            elf[base + 16..base + 24].copy_from_slice(&addr.to_le_bytes());
            elf[base + 24..base + 32].copy_from_slice(&(off as u64).to_le_bytes());
            elf[base + 32..base + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        }
        (elf, uefi_offs, bds_offs)
    }

    fn build_test_universal_payload_elf(
        entry_phys: u64,
        uefi_ffs: &[([u8; 16], &[u8])],
        bds_ffs: &[([u8; 16], &[u8])],
    ) -> Vec<u8> {
        build_test_universal_payload_elf_ext(entry_phys, uefi_ffs, bds_ffs, true, true, false).0
    }

    #[test]
    fn r9_p0_01_production_build_record_provenance_end_to_end_and_tamper_rejection() {
        let workspace_root: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p: &Path| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let real_fw_dir: PathBuf = repo_firmware_dir();
        let base_tmp: PathBuf = workspace_root
            .join("target")
            .join(format!("firmware-audit-prod-test-{}", std::process::id()));
        let fw_mock: PathBuf = base_tmp.join("firmware");
        let edk2_mock: PathBuf = base_tmp.join("edk2");
        let patched_build_src: PathBuf = base_tmp.join("patched_src");
        let build_mock: PathBuf = base_tmp.join("build");
        let keys_dir: PathBuf = base_tmp.join("keys");
        let _ = fs::remove_dir_all(&base_tmp);
        fs::create_dir_all(fw_mock.join("patches")).expect("mkdir patches");
        fs::create_dir_all(fw_mock.join("policy")).expect("mkdir policy");
        fs::create_dir_all(&edk2_mock).expect("mkdir edk2");
        fs::create_dir_all(&patched_build_src).expect("mkdir patched_src");
        fs::create_dir_all(build_mock.join("modules")).expect("mkdir build modules");
        fs::create_dir_all(&keys_dir).expect("mkdir keys");

        // Copy real reviewed firmware policies & DSC template into disposable `fw_mock/`.
        fs::copy(
            real_fw_dir.join("SideKernelPayload.dsc.in"),
            fw_mock.join("SideKernelPayload.dsc.in"),
        )
        .expect("copy dsc");
        fs::copy(
            real_fw_dir.join("policy/modules.toml"),
            fw_mock.join("policy/modules.toml"),
        )
        .expect("copy modules.toml");
        fs::copy(
            real_fw_dir.join("policy/libraries.toml"),
            fw_mock.join("policy/libraries.toml"),
        )
        .expect("copy libraries.toml");

        // Generate real trusted & untrusted Ed25519 builder attestation keypairs via OpenSSL!
        let run_openssl = |args: &[&str]| {
            let out: Output = Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl");
            assert!(
                out.status.success(),
                "openssl {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let trusted_priv: PathBuf = keys_dir.join("builder_priv.pem");
        let trusted_pub: PathBuf = fw_mock.join("policy/builder.pub");
        let rogue_priv: PathBuf = keys_dir.join("rogue_priv.pem");
        run_openssl(&[
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            trusted_priv.to_str().expect("str"),
        ]);
        run_openssl(&[
            "pkey",
            "-in",
            trusted_priv.to_str().expect("str"),
            "-pubout",
            "-out",
            trusted_pub.to_str().expect("str"),
        ]);
        run_openssl(&[
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            rogue_priv.to_str().expect("str"),
        ]);
        let pub_sha: String = sha256_hex(&fs::read(&trusted_pub).expect("read pub"));

        let sign_record = |priv_key: &Path, rec_path: &Path, sig_path: &Path| {
            let rec_bytes: Vec<u8> = fs::read(rec_path).expect("read rec");
            let msg_path: PathBuf = keys_dir.join("sign_msg.bin");
            fs::write(&msg_path, build_record_attestation_message(&rec_bytes)).expect("write msg");
            run_openssl(&[
                "pkeyutl",
                "-sign",
                "-inkey",
                priv_key.to_str().expect("str"),
                "-rawin",
                "-in",
                msg_path.to_str().expect("str"),
                "-out",
                sig_path.to_str().expect("str"),
            ]);
            let _ = fs::remove_file(&msg_path);
        };

        // Create clean disposable upstream git repo with REAL C module sources that patches 0001..0008 modify!
        let run_git = |dir: &Path, args: &[&str]| -> String {
            let out: Output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(&edk2_mock, &["init", "-q"]);
        run_git(&edk2_mock, &["config", "user.email", "ci@sidekernel.org"]);
        run_git(&edk2_mock, &["config", "user.name", "SideKernel CI"]);

        let patch_specs: [(&str, &str, &str, &str); 8] = [
            (
                "0001-fixed-address-elf.patch",
                "UefiPayloadEntry.c",
                "int upld_entry(int x) { return x; }\n",
                "int upld_entry(int x) { return x + 10; }\n",
            ),
            (
                "0002-hob-workspace.patch",
                "WorkspaceSel.c",
                "int ws_sel(int x) { return x; }\n",
                "int ws_sel(int x) { return x + 20; }\n",
            ),
            (
                "0003-remove-legacy-pic.patch",
                "DxeLoadFunc.c",
                "void pic_mask(void) { __asm__ volatile(\"mov $0x21, %dx; out %al, %dx\"); }\n",
                "void pic_mask(void) { __asm__ volatile(\"nop\"); }\n",
            ),
            (
                "0004-scoped-mp-init.patch",
                "MpLib.c",
                "int mp_init(int x) { return x; }\n",
                "int mp_init(int x) { return x + 4; }\n",
            ),
            (
                "0005-local-timers.patch",
                "LocalApicTimerDxe.c",
                "int lapic_timer_tick(int x) { return x; }\n",
                "int lapic_timer_tick(int x) { return x + 1; }\n",
            ),
            (
                "0006-scoped-pci.patch",
                "PciHostBridge.c",
                "int pci_root(int x) { return x; }\n",
                "int pci_root(int x) { return x + 6; }\n",
            ),
            (
                "0007-private-runtime.patch",
                "PrivateTimeRuntimeDxe.c",
                "int private_clock_get(int x) { return x; }\n",
                "int private_clock_get(int x) { return x ^ 7; }\n",
            ),
            (
                "0008-remove-shared-platform-io.patch",
                "BdsDxe.c",
                "int bds_entry(int x) { return x; }\n",
                "int bds_entry(int x) { return x * 3; }\n",
            ),
        ];
        for &(_, fname, orig, _) in &patch_specs {
            fs::write(edk2_mock.join(fname), orig.as_bytes()).expect("write orig");
        }
        run_git(&edk2_mock, &["add", "."]);
        run_git(&edk2_mock, &["commit", "-q", "-m", "pinned upstream"]);
        let head_sha: String = run_git(&edk2_mock, &["rev-parse", "HEAD"]);

        let mut patch_shas: Vec<(u32, String, String)> = Vec::<(u32, String, String)>::new();
        let mut patch_paths: Vec<PathBuf> = Vec::<PathBuf>::new();
        for (i, &(pname, fname, orig, patched)) in patch_specs.iter().enumerate() {
            let idx: u32 = (i as u32) + 1;
            let diff: String =
                format!("--- a/{fname}\n+++ b/{fname}\n@@ -1 +1 @@\n-{orig}+{patched}");
            let p_path: PathBuf = fw_mock.join("patches").join(pname);
            fs::write(&p_path, diff.as_bytes()).expect("write patch");
            patch_shas.push((idx, String::from(pname), sha256_hex(diff.as_bytes())));
            patch_paths.push(p_path);
        }

        // Reproduce the patched source tree from `edk2_mock` + all 8 patches and compile the REAL
        // patched C sources into `.o` binaries (establishing genuine build-from-patched-sources)!
        let patched_tree_sha: String = compute_patched_source_tree_sha256(&edk2_mock, &patch_paths)
            .expect("compute patched tree sha");
        for &(_, fname, _, patched) in &patch_specs {
            fs::write(patched_build_src.join(fname), patched.as_bytes()).expect("write patched c");
        }
        assert_eq!(
            compute_directory_tree_sha256(&patched_build_src).expect("tree sha"),
            patched_tree_sha
        );

        let compile_from_file = |c_path: &Path, out_name: &str| -> (PathBuf, Vec<u8>) {
            let o_path: PathBuf = build_mock.join("modules").join(format!("{out_name}.o"));
            let out: Output = Command::new("gcc")
                .args(["-c", "-O2", "-fno-asynchronous-unwind-tables", "-o"])
                .arg(&o_path)
                .arg(c_path)
                .output()
                .expect("gcc");
            assert!(
                out.status.success(),
                "gcc failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let bytes: Vec<u8> = fs::read(&o_path).expect("read o");
            (o_path, bytes)
        };
        let (_t_path, timer_obj): (PathBuf, Vec<u8>) = compile_from_file(
            &patched_build_src.join("LocalApicTimerDxe.c"),
            "LocalApicTimerDxe",
        );
        let (_c_path, clock_obj): (PathBuf, Vec<u8>) = compile_from_file(
            &patched_build_src.join("PrivateTimeRuntimeDxe.c"),
            "PrivateTimeRuntimeDxe",
        );
        let (_b_path, bds_obj): (PathBuf, Vec<u8>) =
            compile_from_file(&patched_build_src.join("BdsDxe.c"), "BdsDxe");
        // Negative fixtures: (a) unpatched PIC `out dx, al` port 0x21 binary, (b) data-only zero-instruction binary!
        let (_bad_path, bad_pic_obj): (PathBuf, Vec<u8>) =
            compile_from_file(&edk2_mock.join("DxeLoadFunc.c"), "BadPicBdsDxe");
        let data_only_c: PathBuf = keys_dir.join("data_only.c");
        fs::write(&data_only_c, b"const int sidekernel_data_only = 42;\n").expect("write data c");
        let (data_only_o_path, data_only_obj): (PathBuf, Vec<u8>) =
            compile_from_file(&data_only_c, "DataOnlyBdsDxe");

        // R9-P0-01 B: Data-only `.o` MUST be rejected directly by `run_objdump_disassembly` even though
        // `objdump -d` prints `file format elf64-x86-64` and exits 0!
        assert!(run_objdump_disassembly(&data_only_o_path).is_err());

        // Write matching `fw_mock/edk2.lock` (including verified Ed25519 attestation trust anchor)
        // covering EVERY file in `fw_mock/` (including `policy/builder.pub` and all 8 patches!).
        let mut all_fw_files: BTreeSet<String> = BTreeSet::<String>::new();
        collect_relative_files(&fw_mock, &fw_mock, &mut all_fw_files).expect("collect");
        let mut lock_toml: String = format!(
            "schema_version = 2\n\n[upstream]\nrepo = \"https://github.com/tianocore/edk2.git\"\ntag = \"edk2-stable202511\"\ncommit = \"{head_sha}\"\nprofile_id = \"sidekernel-x64-et-exec-lapic-v1\"\ntoolchain = \"CLANGDWARF-NOPIE\"\n\n[attestation]\nstatus = \"verified\"\nalgorithm = \"ed25519\"\npubkey_path = \"policy/builder.pub\"\npubkey_sha256 = \"{pub_sha}\"\n\n"
        );
        for (ord, pname, psha) in &patch_shas {
            let target_file: &str = patch_specs[(*ord as usize) - 1].1;
            lock_toml.push_str(&format!(
                "[[patches]]\norder = {ord}\nname = \"{pname}\"\nstatus = \"verified\"\nsha256 = \"{psha}\"\ntargets = [\"{target_file}\"]\nsummary = \"verified test patch {ord}\"\n\n"
            ));
        }
        for rel in &all_fw_files {
            let bytes: Vec<u8> = fs::read(fw_mock.join(rel)).expect("read fw file");
            lock_toml.push_str(&format!(
                "[[artifacts]]\npath = \"{rel}\"\nkind = \"fixture\"\nsha256 = \"{}\"\n\n",
                sha256_hex(&bytes)
            ));
        }
        fs::write(fw_mock.join("edk2.lock"), lock_toml.as_bytes()).expect("write lock");

        // Distinct PI 1.10 FFS2 FILE_GUIDs for each FV module!
        let timer_guid: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01,
        ];
        let clock_guid: [u8; 16] = [
            0x21, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x02,
        ];
        let bds_guid: [u8; 16] = [
            0x31, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x03,
        ];
        let hidden_guid: [u8; 16] = [
            0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let timer_guid_str: String = format_efi_guid_upper(&timer_guid);
        let clock_guid_str: String = format_efi_guid_upper(&clock_guid);
        let bds_guid_str: String = format_efi_guid_upper(&bds_guid);

        let (elf_bytes, uefi_offs, bds_offs): (Vec<u8>, Vec<u64>, Vec<u64>) =
            build_test_universal_payload_elf_ext(
                0x4010_0000,
                &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
                &[(bds_guid, &bds_obj)],
                true,
                true,
                false,
            );
        let timer_off: u64 = uefi_offs[0];
        let clock_off: u64 = uefi_offs[1];
        let bds_off: u64 = bds_offs[0];
        let elf_path: PathBuf = build_mock.join("SideKernelPayload.elf");
        fs::write(&elf_path, &elf_bytes).expect("write elf");

        let build_report_toml: &str = concat!(
            "resolved_modules = [\n",
            "  \"UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf\",\n",
            "  \"OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf\",\n",
            "  \"SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf\",\n",
            "  \"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\",\n",
            "]\n",
            "fv_modules = [\n",
            "  \"UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf\",\n",
            "  \"OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf\",\n",
            "  \"SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf\",\n",
            "  \"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\",\n",
            "]\n\n",
            "[module_libraries.\"UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf\"]\n",
            "DebugLib = \"MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf\"\n",
            "SerialPortLib = \"MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\"\n",
            "TimerLib = \"UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf\"\n",
            "ResetSystemLib = \"SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf\"\n",
            "MtrrLib = \"SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf\"\n",
            "MicrocodeLib = \"SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf\"\n",
            "WorkspaceSelectionLib = \"SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf\"\n\n",
            "[module_libraries.\"OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf\"]\n",
            "DebugLib = \"MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf\"\n",
            "SerialPortLib = \"MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\"\n",
            "TimerLib = \"UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf\"\n",
            "ResetSystemLib = \"SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf\"\n",
            "MtrrLib = \"SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf\"\n",
            "MicrocodeLib = \"SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf\"\n",
            "WorkspaceSelectionLib = \"SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf\"\n\n",
            "[module_libraries.\"SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf\"]\n",
            "DebugLib = \"MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf\"\n",
            "SerialPortLib = \"MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\"\n",
            "TimerLib = \"UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf\"\n",
            "ResetSystemLib = \"SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf\"\n",
            "MtrrLib = \"SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf\"\n",
            "MicrocodeLib = \"SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf\"\n",
            "WorkspaceSelectionLib = \"SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf\"\n\n",
            "[module_libraries.\"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\"]\n",
            "DebugLib = \"MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf\"\n",
            "SerialPortLib = \"MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\"\n",
            "TimerLib = \"UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf\"\n",
            "ResetSystemLib = \"SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf\"\n",
            "MtrrLib = \"SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf\"\n",
            "MicrocodeLib = \"SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf\"\n",
            "WorkspaceSelectionLib = \"SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf\"\n",
            "Tpm2DeviceLib = \"SideKernelPkg/Library/PrivateTpm2DeviceLibCrb/PrivateTpm2DeviceLibCrb.inf\"\n",
            "Tcg2PhysicalPresenceLib = \"SideKernelPkg/Library/Tcg2PhysicalPresenceLibNull/Tcg2PhysicalPresenceLibNull.inf\"\n\n",
            "[effective_pcds]\n",
            "\"gUefiPayloadPkgTokenSpaceGuid.PcdHandOffFdtEnable\" = \"FALSE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration\" = \"TRUE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdPcieResizableBarSupport\" = \"FALSE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdSrIovSupport\" = \"FALSE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdEmuVariableNvModeEnable\" = \"TRUE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdStatusCodeUseSerial\" = \"FALSE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiS3Enable\" = \"FALSE\"\n",
            "\"gEfiMdeModulePkgTokenSpaceGuid.PcdUse1GPageTable\" = \"TRUE\"\n",
            "\"gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi\" = \"FALSE\"\n",
            "\"gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchAddress\" = \"0\"\n",
            "\"gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchRegionSize\" = \"0\"\n",
            "\"gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize\" = \"0x04000000\"\n",
            "\"gEfiMdePkgTokenSpaceGuid.PcdFSBClock\" = \"24000000\"\n",
            "\"gUefiCpuPkgTokenSpaceGuid.PcdCpuCoreCrystalClockFrequency\" = \"24000000\"\n",
        );
        fs::write(
            build_mock.join("build-report.toml"),
            build_report_toml.as_bytes(),
        )
        .expect("write build-report");

        let dsc_sha: String =
            sha256_hex(&fs::read(fw_mock.join("SideKernelPayload.dsc.in")).expect("read dsc"));
        let lock_sha: String = sha256_hex(lock_toml.as_bytes());
        let br_sha: String = sha256_hex(build_report_toml.as_bytes());
        let rec_path: PathBuf = build_mock.join("build-record.toml");
        let sig_path: PathBuf = build_mock.join("build-record.toml.sig");

        let write_signed_record = |elf_b: &[u8],
                                   tree_sha: &str,
                                   br_sha_arg: &str,
                                   entry_container: &str,
                                   bds_bin_rel: &str,
                                   bds_b: &[u8],
                                   bds_member_off: u64,
                                   priv_key: &Path| {
            let mut rec: String = format!(
                "schema_version = 1\nprofile_id = \"sidekernel-x64-et-exec-lapic-v1\"\nupstream_commit = \"{head_sha}\"\nedk2_lock_sha256 = \"{lock_sha}\"\ndsc_template_sha256 = \"{dsc_sha}\"\npatched_source_tree_sha256 = \"{tree_sha}\"\n\n[payload_elf]\npath = \"SideKernelPayload.elf\"\nsha256 = \"{}\"\n\n[build_report]\npath = \"build-report.toml\"\nsha256 = \"{br_sha_arg}\"\n\n",
                sha256_hex(elf_b),
            );
            for (ord, pname, psha) in &patch_shas {
                rec.push_str(&format!(
                    "[[patches]]\norder = {ord}\nname = \"{pname}\"\nsha256 = \"{psha}\"\n\n"
                ));
            }
            if entry_container == "elf_entry" {
                rec.push_str(&format!(
                    "[[modules]]\ninf_path = \"UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf\"\nbinary_path = \"SideKernelPayload.elf\"\nbinary_sha256 = \"{}\"\ncontainer = \"elf_entry\"\n\n",
                    sha256_hex(elf_b),
                ));
            } else {
                rec.push_str(&format!(
                    "[[modules]]\ninf_path = \"UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf\"\nbinary_path = \"modules/LocalApicTimerDxe.o\"\nbinary_sha256 = \"{}\"\ncontainer = \"{entry_container}\"\nfile_guid = \"{timer_guid_str}\"\nfv_member_offset = {timer_off}\nfv_member_size = {}\n\n",
                    sha256_hex(&timer_obj),
                    timer_obj.len(),
                ));
            }
            rec.push_str(&format!(
                "[[modules]]\ninf_path = \"OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf\"\nbinary_path = \"modules/LocalApicTimerDxe.o\"\nbinary_sha256 = \"{}\"\ncontainer = \"fv:uefi_fv\"\nfile_guid = \"{timer_guid_str}\"\nfv_member_offset = {timer_off}\nfv_member_size = {}\n\n",
                sha256_hex(&timer_obj),
                timer_obj.len(),
            ));
            rec.push_str(&format!(
                "[[modules]]\ninf_path = \"SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf\"\nbinary_path = \"modules/PrivateTimeRuntimeDxe.o\"\nbinary_sha256 = \"{}\"\ncontainer = \"fv:uefi_fv\"\nfile_guid = \"{clock_guid_str}\"\nfv_member_offset = {clock_off}\nfv_member_size = {}\n\n",
                sha256_hex(&clock_obj),
                clock_obj.len(),
            ));
            rec.push_str(&format!(
                "[[modules]]\ninf_path = \"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\"\nbinary_path = \"{bds_bin_rel}\"\nbinary_sha256 = \"{}\"\ncontainer = \"fv:bds_fv\"\nfile_guid = \"{bds_guid_str}\"\nfv_member_offset = {bds_member_off}\nfv_member_size = {}\n",
                sha256_hex(bds_b),
                bds_b.len(),
            ));
            fs::write(&rec_path, rec.as_bytes()).expect("write rec");
            sign_record(priv_key, &rec_path, &sig_path);
        };

        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &trusted_priv,
        );

        // 1. Public API MUST reject disposable non-pinned commit (PINNED_EDK2_COMMIT is unconditional)!
        assert!(mint_production_firmware_evidence(&fw_mock, &edk2_mock, &build_mock).is_err());

        // 2. End-to-end authenticated production minting succeeds with ProductionVerified provenance!
        let prod: SealedFirmwareAuditEvidence = mint_production_firmware_evidence_with_pin(
            &fw_mock,
            &edk2_mock,
            &build_mock,
            &head_sha,
        )
        .expect("end-to-end production minting");
        assert_eq!(prod.provenance(), EvidenceProvenance::ProductionVerified);
        assert_eq!(prod.elf_sha256(), &sha256_bytes(&elf_bytes));
        assert_ne!(prod.build_report_digest(), &[0u8; 32]);
        assert!(prod.patched_multi_root_segment_info());
        assert!(prod.clock_provider_wired());
        assert!(prod.require_bds_fv());

        // 3. Negative A1: Missing detached Ed25519 signature MUST fail!
        fs::remove_file(&sig_path).expect("rm sig");
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 4. Negative A2: Record signed by untrusted rogue Ed25519 key MUST fail!
        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &rogue_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 5. Negative A3: 1-byte tamper of `build-record.toml` AFTER valid signing MUST fail Ed25519 verify!
        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &trusted_priv,
        );
        let mut tampered_rec: Vec<u8> = fs::read(&rec_path).expect("read rec");
        tampered_rec.push(b'\n');
        fs::write(&rec_path, &tampered_rec).expect("tamper rec");
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 6. Negative A4: Wrong `patched_source_tree_sha256` (even when validly signed!) MUST fail!
        write_signed_record(
            &elf_bytes,
            "0000000000000000000000000000000000000000000000000000000000000000",
            &br_sha,
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &trusted_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 7. Negative B: Data-only module binary with ZERO decoded instructions (embedded cleanly in FFS2
        //    and validly signed!) MUST fail strict `extract_addressed_objdump_instruction` check!
        let (data_elf, _, data_bds_offs): (Vec<u8>, Vec<u64>, Vec<u64>) =
            build_test_universal_payload_elf_ext(
                0x4010_0000,
                &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
                &[(bds_guid, &data_only_obj)],
                true,
                true,
                false,
            );
        fs::write(&elf_path, &data_elf).expect("write data elf");
        write_signed_record(
            &data_elf,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/DataOnlyBdsDxe.o",
            &data_only_obj,
            data_bds_offs[0],
            &trusted_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 8. Negative C1: Duplicate module in `resolved_modules` MUST fail!
        fs::write(&elf_path, &elf_bytes).expect("restore elf");
        let dup_br: String = build_report_toml.replace(
            "  \"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\",\n]",
            "  \"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\",\n  \"MdeModulePkg/Universal/BdsDxe/BdsDxe.inf\",\n]",
        );
        fs::write(build_mock.join("build-report.toml"), dup_br.as_bytes()).expect("write dup br");
        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &sha256_hex(dup_br.as_bytes()),
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &trusted_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );
        fs::write(
            build_mock.join("build-report.toml"),
            build_report_toml.as_bytes(),
        )
        .expect("restore br");

        // 9. Negative C2: `UniversalPayloadEntry.inf` NOT using `"elf_entry"` MUST fail specifically
        //    with the bidirectional `elf_entry` rule (NOT merely via duplicate GUID claim, `R13-03`)!
        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &br_sha,
            "fv:uefi_fv",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &trusted_priv,
        );
        let entry_container_err: AuditReport = mint_production_firmware_evidence_with_pin(
            &fw_mock,
            &edk2_mock,
            &build_mock,
            &head_sha,
        )
        .expect_err("UniversalPayloadEntry.inf with non-elf_entry container must fail");
        assert!(entry_container_err.findings.iter().any(|f: &AuditFinding| {
            f.message
                .contains("UniversalPayloadEntry.inf MUST use container 'elf_entry'")
        }));

        // 9b. Negative R13-01: Real 32-bit i386 object (`gcc -m32 -c`) validly embedded as a signed
        //     PI FFS2 module MUST be rejected by x86-64 architecture validation BEFORE counting instructions!
        let i386_o_path: PathBuf = build_mock.join("modules/I386BdsDxe.o");
        let i386_out: Output = Command::new("gcc")
            .args(["-m32", "-c", "-O2", "-fno-asynchronous-unwind-tables", "-o"])
            .arg(&i386_o_path)
            .arg(patched_build_src.join("BdsDxe.c"))
            .output()
            .expect("gcc -m32");
        assert!(
            i386_out.status.success(),
            "gcc -m32 failed: {}",
            String::from_utf8_lossy(&i386_out.stderr)
        );
        let i386_obj: Vec<u8> = fs::read(&i386_o_path).expect("read i386 o");
        assert!(validate_x86_64_module_binary_header(&i386_obj).is_err());
        assert!(run_objdump_disassembly(&i386_o_path).is_err());
        let (i386_elf, _, i386_bds_offs): (Vec<u8>, Vec<u64>, Vec<u64>) =
            build_test_universal_payload_elf_ext(
                0x4010_0000,
                &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
                &[(bds_guid, &i386_obj)],
                true,
                true,
                false,
            );
        fs::write(&elf_path, &i386_elf).expect("write i386 elf");
        write_signed_record(
            &i386_elf,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/I386BdsDxe.o",
            &i386_obj,
            i386_bds_offs[0],
            &trusted_priv,
        );
        let i386_err: AuditReport = mint_production_firmware_evidence_with_pin(
            &fw_mock,
            &edk2_mock,
            &build_mock,
            &head_sha,
        )
        .expect_err("32-bit i386 module must fail x86-64 architecture gate");
        assert!(
            i386_err
                .findings
                .iter()
                .any(|f: &AuditFinding| f.message.contains("EM_X86_64"))
        );
        fs::write(&elf_path, &elf_bytes).expect("restore elf after i386");

        // 9c. R13-03 / R14-02: Specification-sized 17 MiB PI 1.10 FFS3 FV passing BOTH full
        //     `validate_pi_fv_header_audit` AND `enumerate_pi_fv_ffs_members` (with genuine >16 MiB
        //     `ExtendedSize`), plus negative rejections for inconsistent `FFS_ATTRIB_LARGE_FILE`!
        {
            const FFS3_FV_LEN: usize = 0x0110_0000; // 17 MiB (4352 x 4 KiB blocks)
            const LARGE_PAYLOAD_LEN: usize = 0x0100_0010; // > 0xFFFFFF (spec-required for FFS3 extended headers)
            const FFS3_GUID: [u8; 16] = [
                0x7A, 0xC0, 0x73, 0x54, 0xCB, 0x3D, 0xCA, 0x4D, 0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7,
                0x34, 0x9A,
            ];
            let mut ffs3_fv: Vec<u8> = vec![0xFFu8; FFS3_FV_LEN];
            ffs3_fv[0..16].fill(0);
            ffs3_fv[16..32].copy_from_slice(&FFS3_GUID);
            ffs3_fv[32..40].copy_from_slice(&(FFS3_FV_LEN as u64).to_le_bytes());
            ffs3_fv[40..44].copy_from_slice(b"_FVH");
            ffs3_fv[44..48].copy_from_slice(&0x000C_FEFFu32.to_le_bytes());
            ffs3_fv[48..50].copy_from_slice(&72u16.to_le_bytes());
            ffs3_fv[50..52].fill(0); // Checksum placeholder
            ffs3_fv[52..54].fill(0); // ExtHeaderOffset = 0 (spec-valid!)
            ffs3_fv[54] = 0; // Reserved
            ffs3_fv[55] = 2; // Revision = 2
            ffs3_fv[56..60].copy_from_slice(&((FFS3_FV_LEN / 4096) as u32).to_le_bytes());
            ffs3_fv[60..64].copy_from_slice(&4096u32.to_le_bytes());
            ffs3_fv[64..72].fill(0);
            let mut fsum: u16 = 0;
            let mut fi: usize = 0;
            while fi < 72 {
                if fi != 50 {
                    fsum = fsum.wrapping_add(u16::from_le_bytes([ffs3_fv[fi], ffs3_fv[fi + 1]]));
                }
                fi += 2;
            }
            ffs3_fv[50..52].copy_from_slice(&0u16.wrapping_sub(fsum).to_le_bytes());
            // Must pass full PI 1.10 FV header validation (checksum, GUID, ExtHeaderOffset, block map)!
            assert_eq!(
                validate_pi_fv_header_audit(&ffs3_fv, FFS3_FV_LEN as u64)
                    .expect("valid FFS3 _FVH")
                    .header_length,
                72
            );

            let ext_sec_size: usize = 8 + LARGE_PAYLOAD_LEN;
            let ext_file_size: u64 = (32 + ext_sec_size) as u64;
            let pos: usize = 72;
            ffs3_fv[pos..pos + 16].copy_from_slice(&bds_guid);
            ffs3_fv[pos + 16] = 0;
            ffs3_fv[pos + 17] = 0xAA;
            ffs3_fv[pos + 18] = 0x07;
            ffs3_fv[pos + 19] = 0x01; // FFS_ATTRIB_LARGE_FILE
            ffs3_fv[pos + 20..pos + 23].fill(0); // size24 == 0
            ffs3_fv[pos + 23] = 0xF8;
            ffs3_fv[pos + 24..pos + 32].copy_from_slice(&ext_file_size.to_le_bytes());
            let mut hsum: u8 = 0;
            for (idx, &b) in ffs3_fv[pos..pos + 32].iter().enumerate() {
                if idx != 17 && idx != 23 {
                    hsum = hsum.wrapping_add(b);
                }
            }
            ffs3_fv[pos + 16] = 0u8.wrapping_sub(hsum);
            // 8-byte EFI_COMMON_SECTION_HEADER2 (`sec_size24 == 0xFFFFFF`, PE32 = 0x10)
            ffs3_fv[pos + 32] = 0xFF;
            ffs3_fv[pos + 33] = 0xFF;
            ffs3_fv[pos + 34] = 0xFF;
            ffs3_fv[pos + 35] = 0x10;
            ffs3_fv[pos + 36..pos + 40].copy_from_slice(&(ext_sec_size as u32).to_le_bytes());
            ffs3_fv[pos + 40..pos + 40 + LARGE_PAYLOAD_LEN].fill(0x90);
            ffs3_fv[pos + 40..pos + 40 + bds_obj.len()].copy_from_slice(&bds_obj);
            let expected_large_sha: String =
                sha256_hex(&ffs3_fv[pos + 40..pos + 40 + LARGE_PAYLOAD_LEN]);

            let mut fvs_map: BTreeMap<String, AuditedElfFv> =
                BTreeMap::<String, AuditedElfFv>::new();
            fvs_map.insert(
                String::from("bds_fv"),
                AuditedElfFv {
                    file_offset: 0,
                    fv_length: FFS3_FV_LEN as u64,
                    header_length: 72,
                    is_ffs3: true,
                    ext_header_range: None,
                },
            );
            let audited_ffs3_struct: AuditedElfStructure = AuditedElfStructure { fvs: fvs_map };
            let ffs3_members: BTreeMap<(String, String), AuditedFfsMember> =
                enumerate_pi_fv_ffs_members(&ffs3_fv, &audited_ffs3_struct)
                    .expect("spec-sized FFS3 extended header enumeration");
            let found: &AuditedFfsMember = ffs3_members
                .get(&(String::from("bds_fv"), bds_guid_str.clone()))
                .expect("bds FFS3 member");
            assert_eq!(found.payload_offset, (pos + 40) as u64);
            assert_eq!(found.payload_size, LARGE_PAYLOAD_LEN as u64);
            assert_eq!(found.payload_sha256, expected_large_sha);

            // R14-02 Negative 1: `FFS_ATTRIB_LARGE_FILE` with non-zero `size24` MUST be rejected!
            let mut bad_attr_fv: Vec<u8> = vec![0xFFu8; 0x1_0000];
            bad_attr_fv[0..72].copy_from_slice(&ffs3_fv[0..72]);
            bad_attr_fv[pos..pos + 32].copy_from_slice(&ffs3_fv[pos..pos + 32]);
            bad_attr_fv[pos + 20] = 0x40; // non-zero size24 alongside FFS_ATTRIB_LARGE_FILE!
            let mut small_fvs: BTreeMap<String, AuditedElfFv> =
                BTreeMap::<String, AuditedElfFv>::new();
            small_fvs.insert(
                String::from("bds_fv"),
                AuditedElfFv {
                    file_offset: 0,
                    fv_length: 0x1_0000,
                    header_length: 72,
                    is_ffs3: true,
                    ext_header_range: None,
                },
            );
            assert!(
                enumerate_pi_fv_ffs_members(
                    &bad_attr_fv,
                    &AuditedElfStructure {
                        fvs: small_fvs.clone()
                    }
                )
                .is_err()
            );

            // R14-02 Negative 2: `FFS_ATTRIB_LARGE_FILE` with undersized `ExtendedSize <= 0xFFFFFF` MUST be rejected!
            bad_attr_fv[pos + 20] = 0x00;
            bad_attr_fv[pos + 24..pos + 32].copy_from_slice(&64u64.to_le_bytes());
            assert!(
                enumerate_pi_fv_ffs_members(&bad_attr_fv, &AuditedElfStructure { fvs: small_fvs })
                    .is_err()
            );
        }

        // 10. Negative C3: Hidden/undeclared extra PI FFS2 file smuggled inside `.upld.uefi_fv` MUST fail!
        let (hidden_elf, _, hidden_bds_offs): (Vec<u8>, Vec<u64>, Vec<u64>) =
            build_test_universal_payload_elf_ext(
                0x4010_0000,
                &[
                    (timer_guid, &timer_obj),
                    (clock_guid, &clock_obj),
                    (hidden_guid, &bds_obj),
                ],
                &[(bds_guid, &bds_obj)],
                true,
                true,
                false,
            );
        fs::write(&elf_path, &hidden_elf).expect("write hidden elf");
        write_signed_record(
            &hidden_elf,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            hidden_bds_offs[0],
            &trusted_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 11. Negative D1/D2/D3: Missing `.upld_info`, missing `.upld.bds_fv`, and mismatched
        //     `PT_LOAD` vs `SHF_EXECINSTR` file offset MUST ALL fail at minting time!
        let no_info_elf: Vec<u8> = build_test_universal_payload_elf_ext(
            0x4010_0000,
            &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
            &[(bds_guid, &bds_obj)],
            false,
            true,
            false,
        )
        .0;
        assert!(validate_universal_payload_elf_structure(&no_info_elf).is_err());
        let bad_entry_off_elf: Vec<u8> = build_test_universal_payload_elf_ext(
            0x4010_0000,
            &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
            &[(bds_guid, &bds_obj)],
            true,
            true,
            true,
        )
        .0;
        assert!(validate_universal_payload_elf_structure(&bad_entry_off_elf).is_err());
        let no_bds_elf: Vec<u8> = build_test_universal_payload_elf_ext(
            0x4010_0000,
            &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
            &[],
            true,
            false,
            false,
        )
        .0;
        let parsed_br: NormalizedBuildReport = toml::from_str(build_report_toml).expect("parse br");
        let full_disasm: BTreeMap<String, String> = REQUIRED_CORE_MODULES
            .iter()
            .map(|&m: &&str| (String::from(m), String::from("  401000:\t90\tnop\n")))
            .collect();
        assert!(
            mint_offline_synthetic_evidence(&real_fw_dir, &no_bds_elf, &parsed_br, &full_disasm)
                .is_err()
        );

        // 12. Negative E: Decoy module binary mismatching embedded FFS2 payload MUST fail!
        fs::write(&elf_path, &elf_bytes).expect("restore elf");
        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/LocalApicTimerDxe.o",
            &timer_obj,
            bds_off,
            &trusted_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        // 13. Negative F: Real gcc-compiled `out dx, al` to port 0x21 packed as valid PI FFS2 inside
        //     `.upld.bds_fv` (validly signed!) MUST be caught directly by `objdump -d` (`LegacyPicIo`)!
        let (evil_elf, _, evil_bds_offs): (Vec<u8>, Vec<u64>, Vec<u64>) =
            build_test_universal_payload_elf_ext(
                0x4010_0000,
                &[(timer_guid, &timer_obj), (clock_guid, &clock_obj)],
                &[(bds_guid, &bad_pic_obj)],
                true,
                true,
                false,
            );
        fs::write(&elf_path, &evil_elf).expect("write evil elf");
        write_signed_record(
            &evil_elf,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/BadPicBdsDxe.o",
            &bad_pic_obj,
            evil_bds_offs[0],
            &trusted_priv,
        );
        let evil_err: AuditReport = mint_production_firmware_evidence_with_pin(
            &fw_mock,
            &edk2_mock,
            &build_mock,
            &head_sha,
        )
        .expect_err("evil PIC port 0x21 binary must fail");
        assert!(
            evil_err
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::LegacyPicIo)
        );

        // Restore clean ELF & signed record, verify clean again.
        fs::write(&elf_path, &elf_bytes).expect("restore elf");
        write_signed_record(
            &elf_bytes,
            &patched_tree_sha,
            &br_sha,
            "elf_entry",
            "modules/BdsDxe.o",
            &bds_obj,
            bds_off,
            &trusted_priv,
        );
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_ok()
        );

        // 14. Negative G: Tampering a patch file on disk MUST fail `verify_patch_file_bytes` & Level A!
        let p1_path: PathBuf = fw_mock.join("patches").join(patch_specs[0].0);
        let p1_orig: Vec<u8> = fs::read(&p1_path).expect("read p1");
        fs::write(&p1_path, b"tampered patch\n").expect("tamper p1");
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );
        fs::write(&p1_path, &p1_orig).expect("restore p1");

        // 15. Negative H: Dirty upstream checkout MUST fail Level B!
        fs::write(edk2_mock.join("stray_file.txt"), b"dirty\n").expect("dirty edk2");
        assert!(
            mint_production_firmware_evidence_with_pin(
                &fw_mock,
                &edk2_mock,
                &build_mock,
                &head_sha
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn r8_p1_10_level_b_disposable_git_repo_and_patch_byte_verification() {
        let workspace_root: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p: &Path| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let base_tmp: PathBuf = workspace_root
            .join("target")
            .join(format!("firmware-audit-git-test-{}", std::process::id()));
        let tmp_repo: PathBuf = base_tmp.join("parent");
        let sub_origin: PathBuf = base_tmp.join("sub_origin");
        let grand_origin: PathBuf = base_tmp.join("grand_origin");
        let _ = fs::remove_dir_all(&base_tmp);
        fs::create_dir_all(&tmp_repo).expect("mkdir parent");
        fs::create_dir_all(&sub_origin).expect("mkdir sub_origin");
        fs::create_dir_all(&grand_origin).expect("mkdir grand_origin");

        let run_git_in = |dir: &Path, args: &[&str]| -> String {
            let out: Output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} in '{}' failed: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        // Initialize a 2-level nested local submodule hierarchy with whitespace in paths!
        run_git_in(&grand_origin, &["init", "-q"]);
        run_git_in(
            &grand_origin,
            &["config", "user.email", "test@sidekernel.invalid"],
        );
        run_git_in(&grand_origin, &["config", "user.name", "SideKernel Test"]);
        fs::write(grand_origin.join("grand.txt"), "grand-v1\n").expect("write grand");
        run_git_in(&grand_origin, &["add", "."]);
        run_git_in(&grand_origin, &["commit", "-q", "-m", "grand initial"]);

        run_git_in(&sub_origin, &["init", "-q"]);
        run_git_in(
            &sub_origin,
            &["config", "user.email", "test@sidekernel.invalid"],
        );
        run_git_in(&sub_origin, &["config", "user.name", "SideKernel Test"]);
        fs::write(sub_origin.join("sub.txt"), "sub-v1\n").expect("write sub");
        run_git_in(
            &sub_origin,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                grand_origin.to_str().expect("grand path"),
                "grand child",
            ],
        );
        run_git_in(&sub_origin, &["add", "."]);
        run_git_in(&sub_origin, &["commit", "-q", "-m", "sub with grandchild"]);

        run_git_in(&tmp_repo, &["init", "-q"]);
        run_git_in(
            &tmp_repo,
            &["config", "user.email", "test@sidekernel.invalid"],
        );
        run_git_in(&tmp_repo, &["config", "user.name", "SideKernel Test"]);
        fs::write(tmp_repo.join("tracked.txt"), "hello\n").expect("write");
        let nested_dir: PathBuf = tmp_repo.join("nested");
        fs::create_dir_all(&nested_dir).expect("nested");
        fs::write(nested_dir.join("inside.txt"), "ok\n").expect("write nested");
        run_git_in(
            &tmp_repo,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_origin.to_str().expect("sub path"),
                "sub mod",
            ],
        );
        run_git_in(
            &tmp_repo,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "update",
                "--init",
                "--recursive",
                "-q",
            ],
        );
        run_git_in(&tmp_repo, &["add", "."]);
        run_git_in(
            &tmp_repo,
            &["commit", "-q", "-m", "initial with nested submodule"],
        );
        let head_sha: String = run_git_in(&tmp_repo, &["rev-parse", "HEAD"]);

        let fw_dir: PathBuf = repo_firmware_dir();
        let lock_text: String = read_utf8(&fw_dir.join("edk2.lock")).expect("read lock");
        let (mut lock, _): (Edk2Lock, AuditReport) =
            parse_and_audit_edk2_lock(&lock_text).expect("parse lock");
        lock.upstream.commit = head_sha.clone();

        // 1. Clean pinned commit (with clean 2-level whitespace-path submodules) succeeds!
        assert_eq!(
            verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).expect("clean pinned"),
            LevelBStatus::PinnedCommitVerified {
                commit: head_sha.clone()
            }
        );

        // 2. Nested subdirectory rejected!
        assert!(verify_level_b_upstream_checkout(Some(&nested_dir), &lock).is_err());

        // 3. Wrong commit rejected!
        let mut wrong_lock: Edk2Lock = lock.clone();
        wrong_lock.upstream.commit = String::from("0000000000000000000000000000000000000000");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &wrong_lock).is_err());

        // 4. R9-P1-04: Dirty tracked & untracked files in 1st- and 2nd-level whitespace-path
        //    submodules MUST be rejected EVEN with `submodule.sub mod.ignore = all`!
        run_git_in(&tmp_repo, &["config", "submodule.sub mod.ignore", "all"]);
        let sub_path: PathBuf = tmp_repo.join("sub mod");
        let grand_path: PathBuf = sub_path.join("grand child");
        fs::write(sub_path.join("untracked_sub.txt"), "dirty\n").expect("write sub untracked");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_err());
        fs::remove_file(sub_path.join("untracked_sub.txt")).expect("rm sub stray");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_ok());

        fs::write(grand_path.join("untracked_grand.txt"), "dirty2\n").expect("write grand stray");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_err());
        fs::remove_file(grand_path.join("untracked_grand.txt")).expect("rm grand stray");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_ok());

        fs::write(grand_path.join("grand.txt"), "modified\n").expect("mod grand");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_err());
        fs::write(grand_path.join("grand.txt"), "grand-v1\n").expect("restore grand");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_ok());

        // 5. Untracked file in parent rejected EVEN when local git config sets status.showUntrackedFiles=no!
        run_git_in(&tmp_repo, &["config", "status.showUntrackedFiles", "no"]);
        fs::write(tmp_repo.join("stray.txt"), "untracked\n").expect("write stray");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_err());
        fs::remove_file(tmp_repo.join("stray.txt")).expect("rm stray");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_ok());

        // 6. Dirty tracked file in parent rejected!
        fs::write(tmp_repo.join("tracked.txt"), "modified\n").expect("modify");
        assert!(verify_level_b_upstream_checkout(Some(&tmp_repo), &lock).is_err());

        let _ = fs::remove_dir_all(&base_tmp);

        // 7. Patch-byte & unified-diff target verification (`R8-P1-10`, `R17-P1-01`)!
        let sample_patch: &[u8] = b"diff --git a/foo.c b/foo.c\n--- a/foo.c\n+++ b/foo.c\n";
        let mut p_entry: PatchEntry = lock.patches[0].clone();
        p_entry.status = String::from("verified");
        p_entry.targets = vec![String::from("foo.c")];
        p_entry.sha256 = Some(sha256_hex(sample_patch));
        assert!(verify_patch_file_bytes(&p_entry, sample_patch).is_ok());
        assert!(verify_patch_file_bytes(&p_entry, b"tampered").is_err());

        // R17-P1-01 negative: unlisted modified file, GIT binary patch, and path traversal MUST fail!
        let unlisted_patch: &[u8] = b"diff --git a/bar.c b/bar.c\n--- a/bar.c\n+++ b/bar.c\n";
        let mut bad_target_entry: PatchEntry = p_entry.clone();
        bad_target_entry.sha256 = Some(sha256_hex(unlisted_patch));
        assert!(verify_patch_file_bytes(&bad_target_entry, unlisted_patch).is_err());

        let bin_patch: &[u8] =
            b"diff --git a/foo.c b/foo.c\nGIT binary patch\nliteral 0\nHcmV?d00001\n";
        let mut bin_entry: PatchEntry = p_entry.clone();
        bin_entry.sha256 = Some(sha256_hex(bin_patch));
        assert!(verify_patch_file_bytes(&bin_entry, bin_patch).is_err());

        let traversal_patch: &[u8] =
            b"diff --git a/../escape.c b/../escape.c\n--- a/../escape.c\n+++ b/../escape.c\n";
        let mut trav_entry: PatchEntry = p_entry.clone();
        trav_entry.targets = vec![String::from("../escape.c")];
        trav_entry.sha256 = Some(sha256_hex(traversal_patch));
        assert!(verify_patch_file_bytes(&trav_entry, traversal_patch).is_err());
    }

    #[test]
    fn r8_p1_11_table_driven_8_16_32_64_bit_register_tracking_and_unary_invalidation() {
        // 1. 16-bit write `mov ax, 0x0040` preserves upper 16 bits -> `eax` MUST be None (unresolved wrmsr!).
        let case_ax: &str = concat!(
            "  401000:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  401005:\tb8 00 00 0c 00      \tmov    eax,0x000c0000\n",
            "  40100a:\t66 b8 40 00         \tmov    ax,0x0040\n",
            "  40100e:\t0f 30               \twrmsr\n",
        );
        let rep_ax: AuditReport = audit_x86_disassembly("TestAx.efi", case_ax);
        assert!(rep_ax.needs_manual_review());

        // 2. 16-bit write `mov cx, 0x830` invalidates `ecx` -> `wrmsr` MUST be unresolved!
        let case_cx: &str = concat!(
            "  401000:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  401005:\t66 b9 30 08         \tmov    cx,0x830\n",
            "  401009:\tb8 40 00 0c 00      \tmov    eax,0x000c0040\n",
            "  40100e:\t0f 30               \twrmsr\n",
        );
        let rep_cx: AuditReport = audit_x86_disassembly("TestCx.efi", case_cx);
        assert!(rep_cx.needs_manual_review());

        // 3. 16-bit write `mov dx, 0x21` DEFINES 16-bit port `dx` for `out dx, al` -> LegacyPicIo ERROR!
        let case_dx: &str = concat!(
            "  401000:\t66 ba 21 00         \tmov    dx,0x21\n",
            "  401004:\tee                  \tout    dx,al\n",
        );
        let rep_dx: AuditReport = audit_x86_disassembly("TestDx.efi", case_dx);
        assert!(
            rep_dx
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::LegacyPicIo)
        );

        // 4. R9-P1-05: Genuine 64-bit immediate (> u32::MAX), INCLUDING wrapped GNU objdump
        //    byte-only continuation lines, preserves low 16-bit `dx` projection!
        let case_64_wrapped: &str = concat!(
            "  401000:\t48 ba 21 00 00 00 01 \tmovabs rdx,0x100000021\n",
            "  401007:\t00 00 00\n",
            "  40100a:\tee                  \tout    dx,al\n",
        );
        let rep_64: AuditReport = audit_x86_disassembly("Test64.efi", case_64_wrapped);
        assert!(
            rep_64
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::LegacyPicIo)
        );
        assert!(!rep_64.needs_manual_review());

        // 5. R9-P1-05: Implicit output (`mul rbx`) and multi-destination (`xchg rbx, rdx`, `cmpxchg`)
        //    MUST invalidate affected tracked registers so subsequent sensitive ops trigger review!
        for clobber in ["mul rbx", "imul rbx", "div rbx", "cqo", "xchg rbx,rdx"] {
            let disasm: String = format!(
                "  401000:\tba 80 00 00 00      \tmov    edx,0x80\n  401005:\t48 f7 e3            \t{clobber}\n  401008:\tee                  \tout    dx,al\n"
            );
            let rep: AuditReport = audit_x86_disassembly("ImplicitClobber.efi", &disasm);
            assert!(
                rep.needs_manual_review(),
                "clobber '{clobber}' MUST invalidate dx so `out dx, al` triggers manual review"
            );
        }
        let case_cmpxchg: &str = concat!(
            "  401000:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  401005:\tb8 40 00 0c 00      \tmov    eax,0x000c0040\n",
            "  40100a:\t0f b1 d3            \tcmpxchg ebx,edx\n",
            "  40100d:\t0f 30               \twrmsr\n",
        );
        assert!(audit_x86_disassembly("Cmpxchg.efi", case_cmpxchg).needs_manual_review());

        // 6. Table-driven unary byte/word ops (`inc`/`dec`/`neg`/`not`) invalidate enclosing registers!
        for unary in ["inc dl", "dec dl", "neg dl", "not dl", "inc dh", "not dx"] {
            let disasm: String = format!(
                "  401000:\tba 80 00 00 00      \tmov    edx,0x80\n  401005:\tfe c2               \t{unary}\n  401007:\tee                  \tout    dx,al\n"
            );
            let rep: AuditReport = audit_x86_disassembly("UnaryDx.efi", &disasm);
            assert!(
                rep.needs_manual_review(),
                "unary '{unary}' MUST invalidate dx so `out dx, al` triggers manual review"
            );
        }
        for unary in ["inc al", "dec ah", "neg ax", "not al"] {
            let disasm: String = format!(
                "  401000:\tb9 30 08 00 00      \tmov    ecx,0x830\n  401005:\tb8 40 00 0c 00      \tmov    eax,0x000c0040\n  40100a:\tfe c0               \t{unary}\n  40100c:\t0f 30               \twrmsr\n"
            );
            let rep: AuditReport = audit_x86_disassembly("UnaryAx.efi", &disasm);
            assert!(
                rep.needs_manual_review(),
                "unary '{unary}' MUST invalidate eax so `wrmsr` triggers manual review"
            );
        }
    }

    #[test]
    fn t1_multi_section_ffs_ffs2_large_guard_string_io_wrmsr_and_hpet_offsets() {
        // 1. T1-P0-01: Multi-section PI FFS2 DXE driver (`DXE_DEPEX 0x13` + 4B pad + `PE32 0x10`
        //    + `USER_INTERFACE 0x15`) MUST parse cleanly and extract the exact PE32 payload!
        let mut fv: Vec<u8> = vec![0xFFu8; 4096];
        const FFS2_GUID: [u8; 16] = [
            0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3,
            0x2D, 0xD3,
        ];
        fv[0..16].fill(0);
        fv[16..32].copy_from_slice(&FFS2_GUID);
        fv[32..40].copy_from_slice(&4096u64.to_le_bytes());
        fv[40..44].copy_from_slice(b"_FVH");
        fv[44..48].copy_from_slice(&0x000C_FEFFu32.to_le_bytes());
        fv[48..50].copy_from_slice(&72u16.to_le_bytes());
        fv[50..52].fill(0);
        fv[52..54].fill(0);
        fv[54] = 0;
        fv[55] = 2;
        fv[56..60].copy_from_slice(&1u32.to_le_bytes());
        fv[60..64].copy_from_slice(&4096u32.to_le_bytes());
        fv[64..72].fill(0);
        let mut fsum: u16 = 0;
        let mut fi: usize = 0;
        while fi < 72 {
            if fi != 50 {
                fsum = fsum.wrapping_add(u16::from_le_bytes([fv[fi], fv[fi + 1]]));
            }
            fi += 2;
        }
        fv[50..52].copy_from_slice(&0u16.wrapping_sub(fsum).to_le_bytes());
        let fv_hdr: PiFvHeaderAudit =
            validate_pi_fv_header_audit(&fv, 4096).expect("valid FFS2 header");
        assert!(!fv_hdr.is_ffs3);

        // Build multi-section body:
        // - Sec 1: DXE_DEPEX (0x13), size = 5 bytes (4 hdr + 1 opcode TRUE=0x06), followed by 3x 0x00 pad -> 8 bytes
        // - Sec 2: PE32 (0x10), size = 4 + 8 = 12 bytes
        // - Sec 3: USER_INTERFACE (0x15), size = 4 + 4 = 8 bytes
        let mut body: Vec<u8> = Vec::<u8>::new();
        body.extend_from_slice(&[5, 0, 0, 0x13, 0x06, 0x00, 0x00, 0x00]); // DXE_DEPEX + 3B zero pad
        let pe_payload: [u8; 8] = [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
        let pe_sec_len: usize = 4 + pe_payload.len();
        body.extend_from_slice(&[pe_sec_len as u8, 0, 0, 0x10]);
        body.extend_from_slice(&pe_payload);
        body.extend_from_slice(&[8, 0, 0, 0x15, b'D', 0, 0, 0]); // UI section

        let pos: usize = 72;
        let file_guid: [u8; 16] = [
            0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
            0x12, 0x34,
        ];
        let file_size: usize = 24 + body.len();
        fv[pos..pos + 16].copy_from_slice(&file_guid);
        fv[pos + 16] = 0;
        fv[pos + 17] = 0xAA;
        fv[pos + 18] = 0x07; // EFI_FV_FILETYPE_DRIVER
        fv[pos + 19] = 0x00;
        fv[pos + 20] = (file_size & 0xFF) as u8;
        fv[pos + 21] = ((file_size >> 8) & 0xFF) as u8;
        fv[pos + 22] = ((file_size >> 16) & 0xFF) as u8;
        fv[pos + 23] = 0xF8;
        let mut hsum: u8 = 0;
        for (i, &b) in fv[pos..pos + 24].iter().enumerate() {
            if i != 17 && i != 23 {
                hsum = hsum.wrapping_add(b);
            }
        }
        fv[pos + 16] = 0u8.wrapping_sub(hsum);
        fv[pos + 24..pos + 24 + body.len()].copy_from_slice(&body);

        let mut fvs_map: BTreeMap<String, AuditedElfFv> = BTreeMap::<String, AuditedElfFv>::new();
        fvs_map.insert(
            String::from("uefi_fv"),
            AuditedElfFv {
                file_offset: 0,
                fv_length: 4096,
                header_length: fv_hdr.header_length,
                is_ffs3: fv_hdr.is_ffs3,
                ext_header_range: fv_hdr.ext_header_range,
            },
        );
        let members: BTreeMap<(String, String), AuditedFfsMember> = enumerate_pi_fv_ffs_members(
            &fv,
            &AuditedElfStructure {
                fvs: fvs_map.clone(),
            },
        )
        .expect("multi-section DXE_DEPEX + PE32 + UI FFS2 file must pass");
        let m: &AuditedFfsMember = members
            .get(&(String::from("uefi_fv"), format_efi_guid_upper(&file_guid)))
            .expect("extracted member");
        assert_eq!(m.payload_offset, (pos + 24 + 8 + 4) as u64);
        assert_eq!(m.payload_size, pe_payload.len() as u64);
        assert_eq!(m.payload_sha256, sha256_hex(&pe_payload));

        // 2. T1-P0-01 negative: Forbidden nested `GUID_DEFINED (0x02)` container MUST be rejected!
        let mut nested_fv: Vec<u8> = fv.clone();
        nested_fv[pos + 24 + 3] = 0x02; // replace DXE_DEPEX with GUID_DEFINED
        assert!(
            enumerate_pi_fv_ffs_members(
                &nested_fv,
                &AuditedElfStructure {
                    fvs: fvs_map.clone()
                }
            )
            .is_err()
        );

        // 3. T1-P1-03 negative: `FFS_ATTRIB_LARGE_FILE` inside `FFS2_GUID` FV MUST be rejected!
        let mut ffs2_large: Vec<u8> = fv.clone();
        ffs2_large[pos + 19] = 0x01;
        ffs2_large[pos + 20..pos + 23].fill(0);
        assert!(
            enumerate_pi_fv_ffs_members(&ffs2_large, &AuditedElfStructure { fvs: fvs_map })
                .is_err()
        );

        // 4. T1-P0-03: Proven-safe directed x2APIC ICR `wrmsr` and partition-safe LVT Timer MSR
        //    MUST pass cleanly without `NeedsManualReview`, while MTRR `0x2FF` MUST hard-error!
        let safe_wrmsr: &str = concat!(
            "  401000:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  401005:\tb8 00 45 00 00      \tmov    eax,0x00004500\n",
            "  40100a:\t0f 30               \twrmsr\n",
            "  40100c:\tb9 32 08 00 00      \tmov    ecx,0x832\n",
            "  401011:\t0f 30               \twrmsr\n",
        );
        let safe_rep: AuditReport = audit_x86_disassembly("DirectedApic.efi", safe_wrmsr);
        assert!(
            safe_rep.is_clean(),
            "proven-safe directed x2APIC & LVT Timer wrmsr must pass cleanly: {:?}",
            safe_rep.findings
        );

        let bad_mtrr: &str = concat!(
            "  401000:\tb9 ff 02 00 00      \tmov    ecx,0x2ff\n",
            "  401005:\t0f 30               \twrmsr\n",
        );
        assert!(audit_x86_disassembly("BadMtrr.efi", bad_mtrr).has_errors());

        // 5. T1-P1-02: String port I/O (`rep outsb`, `insd`) MUST be caught!
        let bad_rep_outsb: &str = concat!(
            "  401000:\tba 21 00 00 00      \tmov    edx,0x21\n",
            "  401005:\tf3 6e               \trep outsb dx,BYTE PTR ds:[rsi]\n",
        );
        let outsb_rep: AuditReport = audit_x86_disassembly("BadFifo.efi", bad_rep_outsb);
        assert!(outsb_rep.has_errors());
        assert!(
            outsb_rep
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::LegacyPicIo)
        );
        let dyn_insd: &str = "  401000:\tf3 6d               \trep insd DWORD PTR es:[rdi],dx\n";
        assert!(audit_x86_disassembly("DynFifo.efi", dyn_insd).needs_manual_review());

        // 6. T1-P2-01: Constant-folded HPET register offset (`0xfed000f0`) MUST be caught!
        let folded_hpet: &str = "  401000:\t48 c7 c0 f0 00 d0 fe\tmov    rax,0xfed000f0\n";
        let hpet_rep: AuditReport = audit_x86_disassembly("FoldedHpet.efi", folded_hpet);
        assert!(
            hpet_rep
                .findings
                .iter()
                .any(|f: &AuditFinding| f.category == AuditCategory::HpetAccess)
        );

        // 7. M7.3c real-binary regression tests:
        //    (a) `rdmsr` MUST preserve `ecx` so `mov ecx, 0xc0000080; rdmsr; or eax, 0x800; wrmsr` passes cleanly.
        let efer_rmw: &str = concat!(
            "  80177c:\tb9 80 00 00 c0      \tmov    ecx,0xc0000080\n",
            "  801781:\t0f 32               \trdmsr\n",
            "  801783:\t0d 00 08 00 00      \tor     eax,0x800\n",
            "  801788:\t0f 30               \twrmsr\n",
        );
        assert!(
            audit_x86_disassembly("EferRmw.elf", efer_rmw).is_clean(),
            "rdmsr must preserve ecx for IA32_EFER read-modify-write"
        );

        //    (b) Clang `-Os` `push <imm8>; pop rcx` MUST be caught for IA32_APIC_BASE (0x1B) and
        //        IA32_BIOS_UPDT_TRIG (0x79) as hard errors!
        let push_apic_base: &str = concat!(
            "  3549:\t6a 1b               \tpush   0x1b\n",
            "  354b:\t59                  \tpop    rcx\n",
            "  354c:\t0f 32               \trdmsr\n",
            "  354e:\t25 ff fe ff ff      \tand    eax,0xfffffeff\n",
            "  3553:\t0f 30               \twrmsr\n",
        );
        assert!(
            audit_x86_disassembly("PushApicBase.efi", push_apic_base).has_errors(),
            "push 0x1b; pop rcx; wrmsr must be flagged as forbidden IA32_APIC_BASE write"
        );
        let push_ucode: &str = concat!(
            "  8342:\t6a 79               \tpush   0x79\n",
            "  8344:\t59                  \tpop    rcx\n",
            "  8345:\t44 89 f0            \tmov    eax,r14d\n",
            "  8348:\t0f 30               \twrmsr\n",
        );
        assert!(
            audit_x86_disassembly("PushUcode.efi", push_ucode).has_errors(),
            "push 0x79; pop rcx; wrmsr must be flagged as forbidden IA32_BIOS_UPDT_TRIG write"
        );

        //    (c) Hardware-masked directed x2APIC ICR (`and eax, 0xfff3ffff` clearing bits 19:18)
        //        proves NO_SHORTHAND at the machine-code level; partial mask (0xfff7ffff) still fails!
        let masked_icr: &str = concat!(
            "  548f:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  5494:\t25 ff ff f3 ff      \tand    eax,0xfff3ffff\n",
            "  5499:\t0f 30               \twrmsr\n",
        );
        assert!(
            audit_x86_disassembly("MaskedIcr.efi", masked_icr).is_clean(),
            "and eax, 0xfff3ffff before wrmsr 0x830 proves NO_SHORTHAND"
        );
        let partial_mask_icr: &str = concat!(
            "  548f:\tb9 30 08 00 00      \tmov    ecx,0x830\n",
            "  5494:\t25 ff ff f7 ff      \tand    eax,0xfff7ffff\n",
            "  5499:\t0f 30               \twrmsr\n",
        );
        assert!(
            audit_x86_disassembly("PartialMaskIcr.efi", partial_mask_icr).needs_manual_review(),
            "mask leaving bit 18 uncleared must still require manual review"
        );
    }
}
