//! Pure-Rust parser for raw EDK II `build -y BuildReport.txt -Y PCD -Y LIBRARY -Y FLASH` output
//! (M7.3b.2 / M7.3c).
//!
//! Converts an upstream EDK II textual BuildReport directly into SideKernel's
//! `NormalizedBuildReport` + per-module `FILE_GUID` map so Level C auditing does not depend on
//! hand-transcribed TOML reports. Fails closed on duplicate modules, malformed headers, dangling
//! library instances, or conflicting effective PCD values across modules.

use std::collections::{BTreeMap, BTreeSet};

use crate::{AuditError, NormalizedBuildReport};

/// Outer Universal Payload ELF64 entry module (not packaged inside an FV; present as the ELF image).
const UNIVERSAL_PAYLOAD_ENTRY_INF: &str =
    "UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf";

/// Known top-level EDK II package roots used to strip container/workspace prefixes emitted when
/// `PACKAGES_PATH` resolves modules from outside `WORKSPACE` (e.g. `/inputs/firmware/SideKernelPkg/...`).
const KNOWN_EDK2_PKG_ROOTS: [&str; 12] = [
    "UefiPayloadPkg/",
    "SideKernelPkg/",
    "MdePkg/",
    "MdeModulePkg/",
    "UefiCpuPkg/",
    "OvmfPkg/",
    "FatPkg/",
    "PcAtChipsetPkg/",
    "SecurityPkg/",
    "CryptoPkg/",
    "NetworkPkg/",
    "ShellPkg/",
];

/// Parsed output of a raw EDK II `build -y` BuildReport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEdk2BuildReport {
    /// Normalized Level C report ready for `audit_level_c_build_report`.
    pub normalized: NormalizedBuildReport,
    /// Per-module canonical uppercase `FILE_GUID` (`inf_path -> GUID`).
    pub module_guids: BTreeMap<String, String>,
    /// Per-FV GUID inventory parsed from `>=====...` / `FV Name` Flash sections (`fv_name -> {GUID}`).
    pub fv_file_guids: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserSection {
    TopLevel,
    GlobalPcd,
    ModuleSummary,
    ModuleLibrary,
    ModulePcd,
    ModuleIgnoredSub,
    FlashFv,
}

/// Normalizes Windows/POSIX path separators to canonical EDK II forward-slash workspace-relative
/// `.inf` paths, stripping absolute `WORKSPACE`/`PACKAGES_PATH` prefixes down to a known package
/// root while rejecting empty, unknown-absolute, or `..`-traversing paths.
fn normalize_inf_path(raw: &str) -> Result<String, AuditError> {
    let trimmed: &str = raw
        .trim()
        .trim_matches('"')
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim()
        .trim_matches('"');
    let replaced: String = trimmed.replace('\\', "/");
    if replaced.contains("..") {
        return Err(AuditError::InvalidLock(format!(
            "invalid EDK II INF path '{raw}' in BuildReport"
        )));
    }
    let clean: &str = if replaced.starts_with('/') {
        let mut matched: Option<&str> = None;
        for pkg in KNOWN_EDK2_PKG_ROOTS {
            let needle: String = format!("/{pkg}");
            if let Some(pos) = replaced.rfind(&needle) {
                matched = Some(&replaced[pos + 1..]);
                break;
            }
        }
        matched.ok_or_else(|| {
            AuditError::InvalidLock(format!(
                "absolute EDK II INF path '{raw}' outside known package roots"
            ))
        })?
    } else {
        replaced.trim_start_matches("./")
    };
    if clean.is_empty() || clean.starts_with('/') {
        return Err(AuditError::InvalidLock(format!(
            "invalid EDK II INF path '{raw}' in BuildReport"
        )));
    }
    Ok(clean.to_string())
}

/// Normalizes an EDK II PCD value token (`0x04000000`, `TRUE`, `FALSE`, `24000000`, `0x0`, etc.).
/// When `is_boolean` is true (`(BOOLEAN)` in upstream `BuildReport.py`), normalizes `1`/`0x1` ->
/// `"TRUE"` and `0`/`0x0` -> `"FALSE"`.
fn normalize_pcd_value(raw: &str, is_boolean: bool) -> String {
    let no_comment: &str = raw.split('#').next().unwrap_or("").trim();
    let token: &str = no_comment.split_whitespace().next().unwrap_or("").trim();
    if token.eq_ignore_ascii_case("true") || token == "1U" {
        return String::from("TRUE");
    }
    if token.eq_ignore_ascii_case("false") {
        return String::from("FALSE");
    }
    if is_boolean {
        if token == "1" || token.eq_ignore_ascii_case("0x1") || token.eq_ignore_ascii_case("0x01") {
            return String::from("TRUE");
        }
        if token == "0" || token.eq_ignore_ascii_case("0x0") || token.eq_ignore_ascii_case("0x00") {
            return String::from("FALSE");
        }
    }
    if is_zero_hex_literal(token) {
        return String::from("0");
    }
    token.to_string()
}

fn is_zero_hex_literal(tok: &str) -> bool {
    let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) else {
        return false;
    };
    !hex.is_empty() && hex.bytes().all(|b: u8| b == b'0')
}

/// Strips upstream `BuildReport.py` PCD override markers (`*P `, `*M `, `*F `, `*D `, `*B `).
fn strip_pcd_override_prefix(key_raw: &str) -> &str {
    let trimmed: &str = key_raw.trim();
    if let Some(rest) = trimmed.strip_prefix('*')
        && rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_alphabetic()
    {
        return rest[1..].trim();
    }
    trimmed
}

/// Returns true if a PCD subsection line is an informational default-origin sub-line emitted by
/// upstream `BuildReport.py` (`DEC DEFAULT = ...`, `DSC DEFAULT = ...`, `INF DEFAULT = ...`).
fn is_pcd_default_annotation(lhs: &str) -> bool {
    let u: String = lhs.trim().to_ascii_uppercase();
    u.ends_with("DEC DEFAULT")
        || u.ends_with("DSC DEFAULT")
        || u.ends_with("INF DEFAULT")
        || u.ends_with("FDF DEFAULT")
        || u.ends_with("BUILD OPTION")
}

fn is_canonical_guid(guid: &str) -> bool {
    let bytes: &[u8] = guid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Records a library binding for `module_inf`, preserving multiple `NULL`-class constructor
/// instances under distinct keys (`NULL`, `NULL#1`, `NULL#2`, ...) so no forbidden `NULL`-class
/// library can overwrite and mask another, and failing closed on conflicting non-`NULL` bindings.
fn insert_module_library(
    module_libraries: &mut BTreeMap<String, BTreeMap<String, String>>,
    module_inf: &str,
    cls: &str,
    lib_inf: String,
    line_no: usize,
) -> Result<(), AuditError> {
    let entry: &mut BTreeMap<String, String> =
        module_libraries.entry(module_inf.to_string()).or_default();
    if cls.eq_ignore_ascii_case("NULL") {
        let mut idx: usize = 0;
        loop {
            let key: String = if idx == 0 {
                String::from("NULL")
            } else {
                format!("NULL#{idx}")
            };
            if let std::collections::btree_map::Entry::Vacant(vacant) = entry.entry(key) {
                vacant.insert(lib_inf);
                return Ok(());
            }
            idx += 1;
        }
    }
    if let Some(prev) = entry.get(cls) {
        if prev != &lib_inf {
            return Err(AuditError::InvalidLock(format!(
                "line {line_no}: conflicting library class '{cls}' binding for '{module_inf}' ('{prev}' vs '{lib_inf}')"
            )));
        }
        return Ok(());
    }
    entry.insert(cls.to_string(), lib_inf);
    Ok(())
}

/// Parses a raw EDK II textual `BuildReport.txt` (`-Y PCD -Y LIBRARY -Y FLASH`) into a
/// `ParsedEdk2BuildReport` (M7.3b.2 / M7.3c).
///
/// Supported upstream `edk2-stable202511` `BuildReport.py` constructs:
/// - `Global PCD` / `Platform Configuration Database Report` token-space blocks, including `*P`/`*M`
///   override prefixes, `(BOOLEAN)` `0`/`1` values, and `DEC DEFAULT` / `DSC DEFAULT` sub-lines
/// - `Module Summary` blocks (`Module INF Path`, `File GUID`, automatic `UniversalPayloadEntry.inf`
///   ELF-entry closure recognition)
/// - `>----...----<` / `<----...---->` subsection boundaries (`Library`, `PCD`, `DEPEX`, `Build Flags`)
/// - Per-module `Library` blocks: both `Class | Instance.inf` and 2-line `{Instance.inf}` + multiple
///   `{Class: ...}` lines, preserving all `NULL`-class constructor libraries (zero fail-open overwrite)
/// - `Flash` / `FV` blocks (`FV Name:` + both 3-column `0xOff <GUID> <Path.inf>` and upstream
///   4-column `0xOff 0xSize <GUID> <Path.inf>` rows, plus `PACKAGES_PATH` prefix normalization)
pub fn parse_edk2_build_report(raw_text: &str) -> Result<ParsedEdk2BuildReport, AuditError> {
    if raw_text.trim().is_empty() {
        return Err(AuditError::InvalidLock(String::from(
            "raw EDK II BuildReport is empty",
        )));
    }

    let mut section: ParserSection = ParserSection::TopLevel;
    let mut current_token_space: Option<String> = None;
    let mut current_module_inf: Option<String> = None;
    // `(lib_inf_path, consumed_at_least_one_class, declared_line_no)`
    let mut pending_lib_instance: Option<(String, bool, usize)> = None;
    let mut current_fv_name: Option<String> = None;
    // Buffers a 120-col wrapped `FlashFv` row whose `(/path/...)` spans two lines.
    let mut pending_fv_row: Option<String> = None;
    // Track `(fv_name, inf_path, optional_explicit_guid)` for post-pass GUID resolution.
    let mut fv_members_raw: Vec<(String, String, Option<String>)> =
        Vec::<(String, String, Option<String>)>::new();
    // Skip continuation lines of multi-line `VOID*` PCD byte arrays (`= { ... }`).
    let mut in_multiline_pcd_braces: bool = false;

    let mut resolved_modules: Vec<String> = Vec::<String>::new();
    let mut seen_modules: BTreeSet<String> = BTreeSet::<String>::new();
    let mut module_libraries: BTreeMap<String, BTreeMap<String, String>> =
        BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut effective_pcds: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    let mut fv_modules: BTreeSet<String> = BTreeSet::<String>::new();
    let mut module_guids: BTreeMap<String, String> = BTreeMap::<String, String>::new();
    let mut fv_file_guids: BTreeMap<String, BTreeSet<String>> =
        BTreeMap::<String, BTreeSet<String>>::new();

    let flush_pending_lib =
        |pending: &mut Option<(String, bool, usize)>| -> Result<(), AuditError> {
            if let Some((lib_inf, had_class, decl_line)) = pending.take()
                && !had_class
            {
                return Err(AuditError::InvalidLock(format!(
                    "line {decl_line}: library instance '{lib_inf}' had no '{{Class: ...}}' binding line"
                )));
            }
            Ok(())
        };

    for (line_idx, raw_line) in raw_text.lines().enumerate() {
        let line_no: usize = line_idx + 1;
        let line: &str = raw_line.trim();
        if line.is_empty()
            || line.starts_with("====")
            || line.starts_with("----")
            || line.starts_with(">====")
            || line.starts_with("<====")
            || line.starts_with(">----")
            || line.starts_with("<----")
        {
            if line.starts_with("<====") {
                flush_pending_lib(&mut pending_lib_instance)?;
                section = ParserSection::TopLevel;
                current_module_inf = None;
                current_token_space = None;
                current_fv_name = None;
                pending_fv_row = None;
                in_multiline_pcd_braces = false;
            } else if line.starts_with("<----") {
                flush_pending_lib(&mut pending_lib_instance)?;
                if current_module_inf.is_some() {
                    section = ParserSection::ModuleSummary;
                }
                current_token_space = None;
                pending_fv_row = None;
                in_multiline_pcd_braces = false;
            }
            continue;
        }

        // Top-level & module-subsection transitions.
        if line.eq_ignore_ascii_case("Platform Configuration Database Report")
            || line.eq_ignore_ascii_case("Global PCD")
            || line.eq_ignore_ascii_case("Conditional Directives used by the build system")
            || line.eq_ignore_ascii_case("PCDs not used by modules or in conditional directives")
        {
            flush_pending_lib(&mut pending_lib_instance)?;
            section = ParserSection::GlobalPcd;
            current_token_space = None;
            in_multiline_pcd_braces = false;
            continue;
        }
        if line.eq_ignore_ascii_case("Module Summary") {
            flush_pending_lib(&mut pending_lib_instance)?;
            section = ParserSection::ModuleSummary;
            current_module_inf = None;
            continue;
        }
        if line.eq_ignore_ascii_case("Library") && current_module_inf.is_some() {
            flush_pending_lib(&mut pending_lib_instance)?;
            section = ParserSection::ModuleLibrary;
            continue;
        }
        if line.eq_ignore_ascii_case("PCD") && current_module_inf.is_some() {
            flush_pending_lib(&mut pending_lib_instance)?;
            section = ParserSection::ModulePcd;
            current_token_space = None;
            continue;
        }
        if (line.eq_ignore_ascii_case("Final Dependency Expression (DEPEX)")
            || line.eq_ignore_ascii_case("Dependency Expression (DEPEX)")
            || line.eq_ignore_ascii_case("Build Flags"))
            && current_module_inf.is_some()
        {
            flush_pending_lib(&mut pending_lib_instance)?;
            section = ParserSection::ModuleIgnoredSub;
            continue;
        }
        if line.eq_ignore_ascii_case("Firmware Device (FD)")
            || line.eq_ignore_ascii_case("Firmware Volume (FV)")
        {
            flush_pending_lib(&mut pending_lib_instance)?;
            section = ParserSection::FlashFv;
            current_fv_name = None;
            continue;
        }

        match section {
            ParserSection::TopLevel | ParserSection::ModuleIgnoredSub => {}
            ParserSection::ModuleSummary => {
                if let Some(rest) = line.strip_prefix("Module INF Path:") {
                    let inf: String = normalize_inf_path(rest)?;
                    if !seen_modules.insert(inf.clone()) {
                        return Err(AuditError::InvalidLock(format!(
                            "line {line_no}: duplicate Module INF Path '{inf}' in BuildReport"
                        )));
                    }
                    resolved_modules.push(inf.clone());
                    module_libraries.entry(inf.clone()).or_default();
                    if inf == UNIVERSAL_PAYLOAD_ENTRY_INF {
                        // Upstream `BuildReport.py` never lists the outer ELF64 loader inside an FV.
                        fv_modules.insert(inf.clone());
                    }
                    current_module_inf = Some(inf);
                } else if let Some(rest) = line.strip_prefix("File GUID:") {
                    let guid: String = rest.trim().to_ascii_uppercase();
                    if !is_canonical_guid(&guid) {
                        return Err(AuditError::InvalidLock(format!(
                            "line {line_no}: malformed File GUID '{guid}' in BuildReport"
                        )));
                    }
                    if let Some(ref inf) = current_module_inf {
                        module_guids.insert(inf.clone(), guid);
                    }
                } else if let Some(rest) = line.strip_prefix("Payload Closure:")
                    && rest.trim().eq_ignore_ascii_case("ELF_ENTRY")
                    && let Some(ref inf) = current_module_inf
                {
                    fv_modules.insert(inf.clone());
                }
            }
            ParserSection::ModuleLibrary => {
                let Some(ref inf) = current_module_inf else {
                    continue;
                };
                // Format 1: `LibraryClass | Path/To/Lib.inf`
                if let Some((lhs, rhs)) = line.split_once('|') {
                    flush_pending_lib(&mut pending_lib_instance)?;
                    let cls: &str = lhs.trim();
                    let lib_inf: String = normalize_inf_path(rhs)?;
                    if !cls.is_empty() {
                        insert_module_library(&mut module_libraries, inf, cls, lib_inf, line_no)?;
                    }
                // Format 2 (upstream EDK II `build -y`):
                //   Path/To/LibraryInstance.inf
                //   {LibraryClassName: C = ...}
                //   {SecondClassName: C = ...}
                } else if line.ends_with(".inf") {
                    flush_pending_lib(&mut pending_lib_instance)?;
                    pending_lib_instance = Some((normalize_inf_path(line)?, false, line_no));
                } else if line.starts_with('{') {
                    // Upstream `BuildReport.py` may wrap long `Depex = ...` clauses across 2 lines,
                    // so `{LibraryClass: ...` does not always terminate with `}` on the same line.
                    let inner: &str = line.trim_start_matches('{').trim_end_matches('}');
                    let cls: &str = inner.split(':').next().unwrap_or("").trim();
                    let Some((ref lib_inf, ref mut consumed, _)) = pending_lib_instance else {
                        return Err(AuditError::InvalidLock(format!(
                            "line {line_no}: '{{Class}}' entry '{line}' without preceding library .inf path"
                        )));
                    };
                    if cls.is_empty() {
                        return Err(AuditError::InvalidLock(format!(
                            "line {line_no}: empty library class in '{line}'"
                        )));
                    }
                    insert_module_library(
                        &mut module_libraries,
                        inf,
                        cls,
                        lib_inf.clone(),
                        line_no,
                    )?;
                    *consumed = true;
                }
            }
            ParserSection::GlobalPcd | ParserSection::ModulePcd => {
                if in_multiline_pcd_braces {
                    if line.contains('}') {
                        in_multiline_pcd_braces = false;
                    }
                    continue;
                }
                if !line.contains('=') && !line.contains(':') && line.ends_with("Guid") {
                    current_token_space = Some(line.to_string());
                    continue;
                }
                if let Some((lhs, rhs)) = line.split_once('=') {
                    let rhs_trimmed: &str = rhs.trim();
                    if rhs_trimmed.starts_with('{') && !rhs_trimmed.contains('}') {
                        in_multiline_pcd_braces = true;
                    }
                    if is_pcd_default_annotation(lhs) {
                        continue;
                    }
                    if !lhs.contains(':') {
                        continue;
                    }
                    let (key_part, type_part): (&str, &str) = match lhs.split_once(':') {
                        Some((k, t)) => (k, t),
                        None => (lhs, ""),
                    };
                    let key_clean: &str = strip_pcd_override_prefix(key_part);
                    let is_boolean: bool = type_part.to_ascii_uppercase().contains("(BOOLEAN)");
                    let full_key: String = if key_clean.contains('.') {
                        key_clean.to_string()
                    } else if let Some(ref ts) = current_token_space {
                        format!("{ts}.{key_clean}")
                    } else {
                        return Err(AuditError::InvalidLock(format!(
                            "line {line_no}: PCD '{key_clean}' missing token space GUID"
                        )));
                    };
                    let val: String = normalize_pcd_value(rhs, is_boolean);
                    if val.is_empty() {
                        return Err(AuditError::InvalidLock(format!(
                            "line {line_no}: empty value for PCD '{full_key}'"
                        )));
                    }
                    if let Some(prev) = effective_pcds.get(&full_key) {
                        if prev != &val {
                            return Err(AuditError::InvalidLock(format!(
                                "line {line_no}: conflicting effective PCD value for '{full_key}' ('{prev}' vs '{val}')"
                            )));
                        }
                    } else {
                        effective_pcds.insert(full_key, val);
                    }
                }
            }
            ParserSection::FlashFv => {
                // Match both `FV Name:` and upstream `Fv Name: UEFI_FV (84.2% Full)` case-insensitively.
                if line.len() >= 8 && line[..8].eq_ignore_ascii_case("fv name:") {
                    pending_fv_row = None;
                    let rest: &str = line[8..].trim();
                    let name: String = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !name.is_empty() {
                        fv_file_guids.entry(name.clone()).or_default();
                        current_fv_name = Some(name);
                    }
                } else {
                    // Rejoin upstream 120-column wrapped rows (`0x... Name (/path/dir\n/File.inf)`).
                    let joined: String = if let Some(prev) = pending_fv_row.take() {
                        format!("{prev}{line}")
                    } else if line.starts_with("0x") && line.contains('(') && !line.contains(')') {
                        pending_fv_row = Some(line.to_string());
                        continue;
                    } else {
                        line.to_string()
                    };

                    // Support:
                    // 1. 4-column `0xOff 0xSize <GUID> <Path.inf>`
                    // 2. 3-column `0xOff <GUID> <Path.inf>`
                    // 3. Upstream `FvReport` `0xOff <BaseName> (</path/to/Module.inf>)`
                    let parts: Vec<&str> = joined.split_whitespace().collect();
                    if parts.len() >= 3 && parts[0].starts_with("0x") {
                        let tail_trimmed: &str = parts[parts.len() - 1]
                            .trim_start_matches('(')
                            .trim_end_matches(')');
                        let parsed_row: Option<(Option<String>, &str)> = if parts.len() >= 4
                            && parts[1].starts_with("0x")
                            && is_canonical_guid(&parts[2].to_ascii_uppercase())
                            && tail_trimmed.ends_with(".inf")
                        {
                            Some((Some(parts[2].to_ascii_uppercase()), parts[3]))
                        } else if is_canonical_guid(&parts[1].to_ascii_uppercase())
                            && tail_trimmed.ends_with(".inf")
                        {
                            Some((Some(parts[1].to_ascii_uppercase()), parts[2]))
                        } else if tail_trimmed.ends_with(".inf") {
                            Some((None, parts[parts.len() - 1]))
                        } else {
                            None
                        };
                        if let Some((explicit_guid, inf_raw)) = parsed_row {
                            let inf: String = normalize_inf_path(inf_raw)?;
                            fv_modules.insert(inf.clone());
                            if let Some(ref fv_name) = current_fv_name {
                                fv_members_raw.push((fv_name.clone(), inf, explicit_guid));
                            }
                        }
                    }
                }
            }
        }
    }

    flush_pending_lib(&mut pending_lib_instance)?;

    for (fv_name, inf, explicit_guid) in fv_members_raw {
        if let Some(guid) = explicit_guid.or_else(|| module_guids.get(&inf).cloned()) {
            fv_file_guids.entry(fv_name).or_default().insert(guid);
        }
    }

    if resolved_modules.is_empty() {
        return Err(AuditError::InvalidLock(String::from(
            "BuildReport contained zero resolved modules",
        )));
    }

    Ok(ParsedEdk2BuildReport {
        normalized: NormalizedBuildReport {
            resolved_modules,
            module_libraries,
            effective_pcds,
            fv_modules,
        },
        module_guids,
        fv_file_guids,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::{
        LibraryPolicy, ModulePolicy, audit_level_c_build_report, parse_library_policy,
        parse_module_policy,
    };

    fn load_repo_policies() -> (ModulePolicy, LibraryPolicy) {
        let fw_dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("firmware");
        let mod_text: String =
            fs::read_to_string(fw_dir.join("policy/modules.toml")).expect("read modules.toml");
        let lib_text: String =
            fs::read_to_string(fw_dir.join("policy/libraries.toml")).expect("read libraries.toml");
        (
            parse_module_policy(&mod_text).expect("parse modules.toml"),
            parse_library_policy(&lib_text).expect("parse libraries.toml"),
        )
    }

    #[test]
    fn parses_upstream_edk2_build_report_with_overrides_subsections_null_libs_and_4col_fv() {
        // Exercises genuine upstream `edk2-stable202511` `BuildReport.py` constructs:
        // - `*P` / `*M` override prefixes, `(BOOLEAN) = 1/0`, and `DEC DEFAULT = ...` sub-lines
        // - `>----` / `<----` module subsections including `Build Flags` (must NOT leak as PCDs!)
        // - Multi-class library `.inf` + multiple `NULL`-class constructor libraries
        // - `PACKAGES_PATH` container-absolute INF path `/inputs/firmware/SideKernelPkg/...`
        // - Automatic `UniversalPayloadEntry.inf` closure recognition without synthetic tag
        // - 4-column `Offset Size GUID Path.inf` FV rows
        let raw: &str = r#"
>==============================================================================<
Platform Configuration Database Report
================================================================================
gUefiPayloadPkgTokenSpaceGuid
  *P PcdSystemMemoryUefiRegionSize : FIXED (UINT32) = 0x04000000
                                       DEC DEFAULT = 0x02000000
  *P PcdHandOffFdtEnable           : FIXED (BOOLEAN) = 0
                                       DEC DEFAULT = 1
gEfiMdeModulePkgTokenSpaceGuid
  *P PcdPciDisableBusEnumeration   : FIXED (BOOLEAN) = 1
                                       DEC DEFAULT = 0
  *P PcdPcieResizableBarSupport    : FIXED (BOOLEAN) = 0
  *P PcdSrIovSupport               : FIXED (BOOLEAN) = 0
  *P PcdEmuVariableNvModeEnable    : FIXED (BOOLEAN) = 1
  *P PcdStatusCodeUseSerial        : FIXED (BOOLEAN) = 0
  *P PcdAcpiS3Enable               : FIXED (BOOLEAN) = 0
  *P PcdUse1GPageTable             : FIXED (BOOLEAN) = 1
gUefiCpuPkgTokenSpaceGuid
  *M PcdFirstTimeWakeUpAPsBySipi   : FIXED (BOOLEAN) = 0
                                       DEC DEFAULT = 1
  PcdCpuMicrocodePatchAddress      : FIXED (UINT64) = 0x0000000000000000
  PcdCpuMicrocodePatchRegionSize   : FIXED (UINT32) = 0x0
  *P PcdCpuCoreCrystalClockFrequency : FIXED (UINT64) = 24000000
gEfiMdePkgTokenSpaceGuid
  *P PcdFSBClock                   : FIXED (UINT32) = 24000000
<==============================================================================>

>==============================================================================<
Module Summary
Module Name:          UniversalPayloadEntry
Module INF Path:      /work/build_ws/UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf
File GUID:            11111111-1111-4111-8111-111111111111
>------------------------------------------------------------------------------<
Library
--------------------------------------------------------------------------------
MdePkg\Library\BaseDebugLibNull\BaseDebugLibNull.inf
{DebugLib: C = NULL}
{DebugPrintErrorLevelLib: C = NULL}
MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf
{SerialPortLib: C = NULL}
UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf
{TimerLib: C = NULL}
/inputs/firmware/SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf
{ResetSystemLib: C = NULL}
/inputs/firmware/SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf
{WorkspaceSelectionLib: C = NULL}
MdePkg/Library/BaseLib/BaseLib.inf
{NULL: C = BaseLibConstructor}
MdePkg/Library/BaseMemoryLib/BaseMemoryLib.inf
{NULL: C = BaseMemoryLibConstructor}
<------------------------------------------------------------------------------>
>------------------------------------------------------------------------------<
Build Flags
--------------------------------------------------------------------------------
CC_FLAGS = -target x86_64-pc-linux-gnu -fno-pie -flto
<------------------------------------------------------------------------------>
<==============================================================================>

>==============================================================================<
Module Summary
Module Name:          LocalApicTimerDxe
Module INF Path:      OvmfPkg\LocalApicTimerDxe\LocalApicTimerDxe.inf
File GUID:            22222222-2222-4222-8222-222222222222
>------------------------------------------------------------------------------<
Library
--------------------------------------------------------------------------------
DebugLib | MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
SerialPortLib | MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf
TimerLib | UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf
ResetSystemLib | SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf
MtrrLib | SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf
MicrocodeLib | SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf
WorkspaceSelectionLib | SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf
<------------------------------------------------------------------------------>
<==============================================================================>

>==============================================================================<
Module Summary
Module Name:          PrivateTimeRuntimeDxe
Module INF Path:      /inputs/firmware/SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf
File GUID:            33333333-3333-4333-8333-333333333333
>------------------------------------------------------------------------------<
Library
--------------------------------------------------------------------------------
DebugLib | MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
SerialPortLib | MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf
TimerLib | UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf
ResetSystemLib | SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf
MtrrLib | SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf
MicrocodeLib | SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf
WorkspaceSelectionLib | SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf
<------------------------------------------------------------------------------>
<==============================================================================>

>==============================================================================<
Module Summary
Module Name:          BdsDxe
Module INF Path:      MdeModulePkg/Universal/BdsDxe/BdsDxe.inf
File GUID:            44444444-4444-4444-8444-444444444444
>------------------------------------------------------------------------------<
Library
--------------------------------------------------------------------------------
DebugLib | MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
SerialPortLib | MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf
TimerLib | UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf
ResetSystemLib | SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf
MtrrLib | SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf
MicrocodeLib | SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf
WorkspaceSelectionLib | SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf
Tpm2DeviceLib | SideKernelPkg/Library/PrivateTpm2DeviceLibCrb/PrivateTpm2DeviceLibCrb.inf
Tcg2PhysicalPresenceLib | SideKernelPkg/Library/Tcg2PhysicalPresenceLibNull/Tcg2PhysicalPresenceLibNull.inf
<------------------------------------------------------------------------------>
<==============================================================================>

>==============================================================================<
Firmware Volume (FV)
Fv Name:              UEFI_FV (84.2% Full)
0x00000048 LocalApicTimerDxe (/work/build_ws/OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf)
0x00004248 0x00003800 33333333-3333-4333-8333-333333333333 /inputs/firmware/SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf
FV Name:              BDS_FV
0x00000048 0x00008000 44444444-4444-4444-8444-444444444444 MdeModulePkg/Universal/BdsDxe/BdsDxe.inf
<==============================================================================>
"#;

        let parsed: ParsedEdk2BuildReport =
            parse_edk2_build_report(raw).expect("parse upstream EDK II BuildReport");
        assert_eq!(parsed.normalized.resolved_modules.len(), 4);
        assert_eq!(parsed.normalized.fv_modules.len(), 4);
        assert_eq!(
            parsed
                .module_guids
                .get("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf")
                .map(String::as_str),
            Some("33333333-3333-4333-8333-333333333333")
        );
        // Verify multi-class library AND both NULL-class constructor libraries were preserved!
        let entry_libs: &BTreeMap<String, String> = parsed
            .normalized
            .module_libraries
            .get(UNIVERSAL_PAYLOAD_ENTRY_INF)
            .expect("entry libs");
        assert_eq!(
            entry_libs
                .get("DebugPrintErrorLevelLib")
                .map(String::as_str),
            Some("MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf")
        );
        assert_eq!(
            entry_libs.get("NULL").map(String::as_str),
            Some("MdePkg/Library/BaseLib/BaseLib.inf")
        );
        assert_eq!(
            entry_libs.get("NULL#1").map(String::as_str),
            Some("MdePkg/Library/BaseMemoryLib/BaseMemoryLib.inf")
        );
        // Verify mixed-case `Fv Name: UEFI_FV (84.2% Full)` + parenthesized BASE_NAME row resolved GUID!
        assert!(
            parsed.fv_file_guids.get("uefi_fv").is_some_and(
                |set: &BTreeSet<String>| set.contains("22222222-2222-4222-8222-222222222222")
            )
        );
        // Verify Build Flags did not leak into PCDs!
        assert!(
            !parsed
                .normalized
                .effective_pcds
                .keys()
                .any(|k: &String| k.contains("CC_FLAGS"))
        );

        let (mod_policy, lib_policy): (ModulePolicy, LibraryPolicy) = load_repo_policies();
        let audit = audit_level_c_build_report(&parsed.normalized, &mod_policy, &lib_policy);
        assert!(
            audit.is_clean(),
            "parsed upstream BuildReport must pass Level C cleanly: {:?}",
            audit.findings
        );
    }

    #[test]
    fn forbidden_null_class_library_cannot_be_masked_by_second_null_library() {
        let raw: &str = r#"
Module Summary
Module INF Path: UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf
>------------------------------------------------------------------------------<
Library
--------------------------------------------------------------------------------
MdePkg/Library/BaseSerialPortLib16550/BaseSerialPortLib16550.inf
{NULL: C = LeakSerialInit}
MdePkg/Library/BaseLib/BaseLib.inf
{NULL: C = InnocentConstructor}
DebugLib | MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
SerialPortLib | MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf
TimerLib | UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf
ResetSystemLib | SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf
MtrrLib | SideKernelPkg/Library/ReadOnlyMtrrLib/ReadOnlyMtrrLib.inf
MicrocodeLib | SideKernelPkg/Library/MicrocodeLibNull/MicrocodeLibNull.inf
WorkspaceSelectionLib | SideKernelPkg/Library/WorkspaceSelectionLib/WorkspaceSelectionLib.inf
<------------------------------------------------------------------------------>
"#;
        let parsed: ParsedEdk2BuildReport = parse_edk2_build_report(raw).expect("parse");
        let (mod_policy, lib_policy): (ModulePolicy, LibraryPolicy) = load_repo_policies();
        let audit = audit_level_c_build_report(&parsed.normalized, &mod_policy, &lib_policy);
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.message.contains("BaseSerialPortLib16550")),
            "forbidden NULL-class library must NEVER be masked by a subsequent NULL library"
        );
    }

    #[test]
    fn rejects_dangling_library_inf_conflicting_pcds_and_duplicate_modules() {
        let dangling_lib: &str = r#"
Module Summary
Module INF Path: OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf
Library
MdePkg/Library/BaseSerialPortLib16550/BaseSerialPortLib16550.inf
MdePkg/Library/BaseDebugLibNull/BaseDebugLibNull.inf
{DebugLib: C = NULL}
"#;
        assert!(parse_edk2_build_report(dangling_lib).is_err());

        let conflicting_pcd: &str = r#"
Global PCD
gEfiMdeModulePkgTokenSpaceGuid
  *P PcdPciDisableBusEnumeration : FIXED (BOOLEAN) = 1
Module Summary
Module INF Path: OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf
PCD
gEfiMdeModulePkgTokenSpaceGuid
  *M PcdPciDisableBusEnumeration : FIXED (BOOLEAN) = 0
"#;
        assert!(parse_edk2_build_report(conflicting_pcd).is_err());

        let duplicate_mod: &str = r#"
Module Summary
Module INF Path: OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf
Module INF Path: OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf
"#;
        assert!(parse_edk2_build_report(duplicate_mod).is_err());
    }
}
