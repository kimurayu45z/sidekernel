//! Offline audit & end-to-end production minting verifier for a real M7.3c Docker-built EDK II output.
//!
//! Usage:
//!   cargo run -p sidekernel-firmware-audit --example audit_real_build -- <out_dir>
//!   cargo run -p sidekernel-firmware-audit --example audit_real_build -- --mint-verify <edk2_dir> <patches_dir> <out_dir> <scratch_dir>

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sidekernel_firmware_audit::edk2_report::{ParsedEdk2BuildReport, parse_edk2_build_report};
use sidekernel_firmware_audit::{
    AuditReport, AuditSeverity, EvidenceProvenance, LibraryPolicy, ModulePolicy,
    SealedFirmwareAuditEvidence, audit_level_c_build_report, audit_x86_disassembly,
    mint_production_firmware_evidence, parse_library_policy, parse_module_policy, sha256_hex,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 6 && args[1] == "--mint-verify" {
        run_mint_verify(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
            Path::new(&args[5]),
        );
        return;
    }
    if args.len() != 2 {
        eprintln!("Usage: {} <edk2-out-dir>", args[0]);
        eprintln!(
            "   or: {} --mint-verify <edk2_dir> <patches_dir> <out_dir> <scratch_dir>",
            args[0]
        );
        std::process::exit(2);
    }
    run_basic_audit(Path::new(&args[1]));
}

fn run_basic_audit(out_dir: &Path) {
    let fw_dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("firmware");

    let raw_report: String =
        fs::read_to_string(out_dir.join("BuildReport.raw.txt")).expect("read BuildReport.raw.txt");
    let parsed: ParsedEdk2BuildReport =
        parse_edk2_build_report(&raw_report).expect("parse_edk2_build_report");
    println!(
        "[OK] parse_edk2_build_report: {} resolved_modules, {} fv_modules, {} effective_pcds, {} module_guids, {} FVs",
        parsed.normalized.resolved_modules.len(),
        parsed.normalized.fv_modules.len(),
        parsed.normalized.effective_pcds.len(),
        parsed.module_guids.len(),
        parsed.fv_file_guids.len()
    );

    let mod_policy: ModulePolicy = parse_module_policy(
        &fs::read_to_string(fw_dir.join("policy/modules.toml")).expect("read modules.toml"),
    )
    .expect("parse modules.toml");
    let lib_policy: LibraryPolicy = parse_library_policy(
        &fs::read_to_string(fw_dir.join("policy/libraries.toml")).expect("read libraries.toml"),
    )
    .expect("parse libraries.toml");
    let level_c: AuditReport =
        audit_level_c_build_report(&parsed.normalized, &mod_policy, &lib_policy);
    println!(
        "[Level C] clean={}, findings={}",
        level_c.is_clean(),
        level_c.findings.len()
    );
    for f in &level_c.findings {
        println!(
            "  [{:?} {:?}] {}: {}",
            f.severity, f.category, f.location, f.message
        );
    }

    let mut binaries: Vec<(String, PathBuf)> = vec![(
        String::from("SideKernelPayload.elf"),
        out_dir.join("SideKernelPayload.elf"),
    )];
    // R36-P2-01: Also disassemble and audit every multi-slot `SideKernelPayload-0x*.elf` image!
    let mut slot_elf_paths: Vec<PathBuf> = fs::read_dir(out_dir)
        .expect("read out_dir")
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p: &PathBuf| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name: &str| {
                    name.starts_with("SideKernelPayload-0x") && name.ends_with(".elf")
                })
        })
        .collect();
    slot_elf_paths.sort();
    for p in slot_elf_paths {
        let name: String = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("SideKernelPayload-slot.elf")
            .to_string();
        binaries.push((name, p));
    }
    let mut mod_paths: Vec<PathBuf> = fs::read_dir(out_dir.join("modules"))
        .expect("read modules dir")
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p: &PathBuf| p.extension().is_some_and(|ext| ext == "efi"))
        .collect();
    mod_paths.sort();
    for p in mod_paths {
        let name: String = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.efi")
            .to_string();
        binaries.push((name, p));
    }

    let mut total_errors: usize = 0;
    let mut total_reviews: usize = 0;
    for (name, path) in &binaries {
        let disasm: String = run_objdump(path);
        let rep: AuditReport = audit_x86_disassembly(name, &disasm);
        if !rep.is_clean() {
            let errs: usize = rep
                .findings
                .iter()
                .filter(|f| f.severity == AuditSeverity::Error)
                .count();
            let revs: usize = rep.findings.len() - errs;
            total_errors += errs;
            total_reviews += revs;
            println!("[DISASM] {name}: errors={errs}, manual_review={revs}");
            for f in rep.findings.iter().take(12) {
                println!(
                    "  [{:?} {:?}] {}: {}",
                    f.severity, f.category, f.location, f.message
                );
            }
        }
    }
    println!(
        "[SUMMARY] audited {} x86-64 binaries: total_errors={}, total_manual_review={}",
        binaries.len(),
        total_errors,
        total_reviews
    );
    if !level_c.is_clean() || total_errors > 0 || total_reviews > 0 {
        std::process::exit(1);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let p: PathBuf = entry.path();
        let target: PathBuf = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target);
        } else {
            fs::copy(&p, &target).expect("copy file");
        }
    }
}

fn run_mint_verify(edk2_dir: &Path, patches_dir: &Path, out_dir: &Path, scratch_dir: &Path) {
    let repo_root: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let repo_fw: PathBuf = repo_root.join("firmware");
    if scratch_dir.exists() {
        fs::remove_dir_all(scratch_dir).expect("clean scratch");
    }
    let staged_fw: PathBuf = scratch_dir.join("firmware");
    let staged_out: PathBuf = scratch_dir.join("out");
    let keys_dir: PathBuf = scratch_dir.join("keys");
    copy_dir_recursive(&repo_fw, &staged_fw);
    copy_dir_recursive(out_dir, &staged_out);
    fs::create_dir_all(staged_fw.join("patches")).expect("mkdir patches");
    fs::create_dir_all(staged_fw.join("keys")).expect("mkdir fw keys");
    fs::create_dir_all(&keys_dir).expect("mkdir keys");

    // 1. Copy the 8 real patches into staged_fw/patches/
    let patch_names: [&str; 8] = [
        "0001-fixed-address-elf.patch",
        "0002-hob-workspace.patch",
        "0003-remove-legacy-pic.patch",
        "0004-scoped-mp-init.patch",
        "0005-local-timers.patch",
        "0006-scoped-pci.patch",
        "0007-private-runtime.patch",
        "0008-remove-shared-platform-io.patch",
    ];
    let mut patch_shas: Vec<(usize, &str, String)> = Vec::new();
    for (idx, pname) in patch_names.iter().enumerate() {
        let src: PathBuf = patches_dir.join(pname);
        let dst: PathBuf = staged_fw.join("patches").join(pname);
        fs::copy(&src, &dst).expect("copy patch");
        let sha: String = sha256_hex(&fs::read(&dst).expect("read patch"));
        patch_shas.push((idx + 1, *pname, sha));
    }

    // 2. Generate ephemeral Ed25519 builder attestation keypair in scratch ONLY
    let priv_key: PathBuf = keys_dir.join("ephemeral-builder.pem");
    let pub_key: PathBuf = staged_fw.join("keys/builder-ed25519.pub.pem");
    let gen_out: Output = Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&priv_key)
        .output()
        .expect("openssl genpkey");
    assert!(gen_out.status.success(), "openssl genpkey failed");
    let pub_out: Output = Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&priv_key)
        .args(["-pubout", "-out"])
        .arg(&pub_key)
        .output()
        .expect("openssl pkey -pubout");
    assert!(pub_out.status.success(), "openssl pkey -pubout failed");
    let pub_sha: String = sha256_hex(&fs::read(&pub_key).expect("read pubkey"));

    // 3. Rewrite staged_fw/edk2.lock with verified patches, verified pubkey, and complete [[artifacts]]
    let orig_lock: String = fs::read_to_string(staged_fw.join("edk2.lock")).expect("read lock");
    let art_idx: usize = orig_lock.find("[[artifacts]]").expect("artifacts marker");
    let mut lock_header: String = orig_lock[..art_idx].to_string();
    lock_header = lock_header.replace(
        "status = \"pending_builder_provisioning\"",
        &format!(
            "status = \"verified\"\npubkey_path = \"keys/builder-ed25519.pub.pem\"\npubkey_sha256 = \"{pub_sha}\""
        ),
    );
    for (_, pname, psha) in &patch_shas {
        let needle: String =
            format!("name = \"{pname}\"\nstatus = \"declared_pending_upstream_checkout\"");
        let repl: String =
            format!("name = \"{pname}\"\nstatus = \"verified\"\nsha256 = \"{psha}\"");
        if lock_header.contains(&needle) {
            lock_header = lock_header.replace(&needle, &repl);
        } else {
            assert!(
                lock_header.contains(&repl),
                "missing or mismatched patch entry for {pname}"
            );
        }
    }

    let mut all_files: Vec<String> = Vec::new();
    collect_files(&staged_fw, &staged_fw, &mut all_files);
    all_files.sort();
    let mut new_lock: String = lock_header;
    for rel in all_files {
        if rel == "edk2.lock" {
            continue;
        }
        let h: String = sha256_hex(&fs::read(staged_fw.join(&rel)).expect("read fw file"));
        let kind: &str = if rel.ends_with(".patch") {
            "edk2_patch"
        } else if rel.ends_with(".pem") {
            "attestation_pubkey"
        } else if rel.ends_with(".dsc.in") {
            "dsc_template"
        } else if rel.starts_with("policy/") {
            "policy"
        } else if rel.ends_with(".dec") {
            "edk2_package_dec"
        } else if rel.ends_with(".inf") {
            "edk2_module_inf"
        } else if rel.ends_with(".h") {
            "edk2_header"
        } else if rel.ends_with(".c") {
            "edk2_source"
        } else {
            "asset"
        };
        new_lock.push_str(&format!(
            "[[artifacts]]\npath = \"{rel}\"\nkind = \"{kind}\"\nsha256 = \"{h}\"\n\n"
        ));
    }
    fs::write(staged_fw.join("edk2.lock"), new_lock.as_bytes()).expect("write staged edk2.lock");

    // 4. Normalize BuildReport.raw.txt -> staged_out/build-report.toml
    let raw_report: String =
        fs::read_to_string(staged_out.join("BuildReport.raw.txt")).expect("read BuildReport");
    let parsed: ParsedEdk2BuildReport =
        parse_edk2_build_report(&raw_report).expect("parse BuildReport");
    let br_toml: String = toml::to_string_pretty(&parsed.normalized).expect("serialize report");
    fs::write(staged_out.join("build-report.toml"), br_toml.as_bytes())
        .expect("write build-report.toml");

    // 5. Enumerate real PE32 FFS2 members and verify `mint_production_firmware_evidence`
    //    across `SideKernelPayload.elf` AND every multi-slot `SideKernelPayload-0x*.elf` (`R36-P2-01`)!
    let mut efi_by_sha: BTreeMap<String, String> = BTreeMap::new();
    for ent in fs::read_dir(staged_out.join("modules")).expect("read modules") {
        let p: PathBuf = ent.expect("ent").path();
        if p.extension().is_some_and(|e| e == "efi") {
            let b: Vec<u8> = fs::read(&p).expect("read efi");
            let name: String = p.file_name().unwrap().to_str().unwrap().to_string();
            efi_by_sha.insert(sha256_hex(&b), format!("modules/{name}"));
        }
    }

    let lock_sha: String = sha256_hex(&fs::read(staged_fw.join("edk2.lock")).expect("read lock"));
    let dsc_sha: String =
        sha256_hex(&fs::read(staged_fw.join("SideKernelPayload.dsc.in")).expect("read dsc"));
    let tree_sha: String = fs::read_to_string(staged_out.join("patched-tree.sha256"))
        .expect("read patched-tree.sha256")
        .trim()
        .to_string();
    let br_sha: String = sha256_hex(br_toml.as_bytes());
    let sign_script: PathBuf = repo_root.join("tools/edk2-builder/sign-build-record.sh");

    let mut slot_candidates: Vec<(String, PathBuf)> = vec![(
        String::from("SideKernelPayload.elf"),
        out_dir.join("SideKernelPayload.elf"),
    )];
    let mut extra_slots: Vec<PathBuf> = fs::read_dir(out_dir)
        .expect("read out_dir")
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p: &PathBuf| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name: &str| {
                    name.starts_with("SideKernelPayload-0x") && name.ends_with(".elf")
                })
        })
        .collect();
    extra_slots.sort();
    for p in extra_slots {
        let name: String = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("SideKernelPayload-slot.elf")
            .to_string();
        slot_candidates.push((name, p));
    }

    for (slot_label, slot_src_path) in &slot_candidates {
        let elf_bytes: Vec<u8> = fs::read(slot_src_path).expect("read slot ELF");
        fs::write(staged_out.join("SideKernelPayload.elf"), &elf_bytes)
            .expect("stage slot ELF as SideKernelPayload.elf");
        let ffs_map: BTreeMap<String, (String, u64, u64, String)> = scan_elf_ffs_pe32(&elf_bytes);
        let elf_sha: String = sha256_hex(&elf_bytes);

        let mut rec: String = format!(
            "schema_version = 1\nprofile_id = \"sidekernel-x64-et-exec-lapic-v1\"\nupstream_commit = \"46548b1adac82211d8d11da12dd914f41e7aa775\"\nedk2_lock_sha256 = \"{lock_sha}\"\ndsc_template_sha256 = \"{dsc_sha}\"\npatched_source_tree_sha256 = \"{tree_sha}\"\n\n[payload_elf]\npath = \"SideKernelPayload.elf\"\nsha256 = \"{elf_sha}\"\n\n[build_report]\npath = \"build-report.toml\"\nsha256 = \"{br_sha}\"\n\n"
        );
        for (ord, pname, psha) in &patch_shas {
            rec.push_str(&format!(
                "[[patches]]\norder = {ord}\nname = \"{pname}\"\nsha256 = \"{psha}\"\n\n"
            ));
        }
        for inf in &parsed.normalized.resolved_modules {
            if inf == "UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf" {
                rec.push_str(&format!(
                    "[[modules]]\ninf_path = \"{inf}\"\nbinary_path = \"SideKernelPayload.elf\"\nbinary_sha256 = \"{elf_sha}\"\ncontainer = \"elf_entry\"\n\n"
                ));
            } else {
                let guid: &String = parsed
                    .module_guids
                    .get(inf)
                    .unwrap_or_else(|| panic!("missing GUID for {inf}"));
                let (fv_id, off, sz, ffs_sha): &(String, u64, u64, String) = ffs_map
                    .get(guid)
                    .unwrap_or_else(|| panic!("missing FFS PE32 member for {inf} ({guid})"));
                let rel_efi: &String = efi_by_sha
                    .get(ffs_sha)
                    .unwrap_or_else(|| panic!("missing modules/*.efi matching FFS SHA for {inf}"));
                rec.push_str(&format!(
                    "[[modules]]\ninf_path = \"{inf}\"\nbinary_path = \"{rel_efi}\"\nbinary_sha256 = \"{ffs_sha}\"\ncontainer = \"fv:{fv_id}\"\nfile_guid = \"{guid}\"\nfv_member_offset = {off}\nfv_member_size = {sz}\n\n"
                ));
            }
        }
        let rec_path: PathBuf = staged_out.join("build-record.toml");
        fs::write(&rec_path, rec.as_bytes()).expect("write build-record.toml");

        // 6. Sign with tools/edk2-builder/sign-build-record.sh
        let sign_out: Output = Command::new("bash")
            .arg(&sign_script)
            .arg(&rec_path)
            .arg(&priv_key)
            .output()
            .expect("run sign-build-record.sh");
        assert!(
            sign_out.status.success(),
            "sign-build-record.sh failed for {slot_label}: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );

        // 7. Invoke the REAL production evidence minter against PINNED_EDK2_COMMIT!
        match mint_production_firmware_evidence(&staged_fw, edk2_dir, &staged_out) {
            Ok(sealed) => {
                assert_eq!(sealed.provenance(), EvidenceProvenance::ProductionVerified);
                println!(
                    "[PASS] {slot_label}: mint_production_firmware_evidence -> EvidenceProvenance::ProductionVerified!"
                );
                println!(
                    "  elf_sha256                 = {}",
                    hex_bytes(sealed.elf_sha256())
                );
                println!(
                    "  build_report_digest        = {}",
                    hex_bytes(sealed.build_report_digest())
                );
                println!(
                    "  configured_uefi_region_sz  = {:#x}",
                    sealed.configured_uefi_region_size()
                );
                println!(
                    "  use_1g_page_tables={} require_below_4g={} require_bds_fv={} allow_no_pci={} multi_root={} clock={}",
                    sealed.use_1g_page_tables(),
                    sealed.require_below_4g_workspace(),
                    sealed.require_bds_fv(),
                    sealed.allow_no_pci(),
                    sealed.patched_multi_root_segment_info(),
                    sealed.clock_provider_wired()
                );
                let _typed: SealedFirmwareAuditEvidence = sealed;
            }
            Err(rep) => {
                eprintln!(
                    "[FAIL] {slot_label}: mint_production_firmware_evidence returned {} findings:",
                    rep.findings.len()
                );
                for f in &rep.findings {
                    eprintln!(
                        "  [{:?} {:?}] {}: {}",
                        f.severity, f.category, f.location, f.message
                    );
                }
                std::process::exit(1);
            }
        }
    }
}

fn hex_bytes(b: &[u8; 32]) -> String {
    let mut s: String = String::with_capacity(64);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for ent in fs::read_dir(dir).expect("read_dir") {
        let p: PathBuf = ent.expect("ent").path();
        if p.is_dir() {
            collect_files(root, &p, out);
        } else if p.is_file() {
            let rel: String = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn scan_elf_ffs_pe32(elf: &[u8]) -> BTreeMap<String, (String, u64, u64, String)> {
    let mut out: BTreeMap<String, (String, u64, u64, String)> = BTreeMap::new();
    let e_shoff: usize = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
    let e_shnum: usize = u16::from_le_bytes(elf[60..62].try_into().unwrap()) as usize;
    let e_shstrndx: usize = u16::from_le_bytes(elf[62..64].try_into().unwrap()) as usize;
    let str_hdr: usize = e_shoff + e_shstrndx * 64;
    let str_off: usize =
        u64::from_le_bytes(elf[str_hdr + 24..str_hdr + 32].try_into().unwrap()) as usize;
    let str_sz: usize =
        u64::from_le_bytes(elf[str_hdr + 32..str_hdr + 40].try_into().unwrap()) as usize;
    let strtab: &[u8] = &elf[str_off..str_off + str_sz];

    for i in 0..e_shnum {
        let off: usize = e_shoff + i * 64;
        let sh_name: usize = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap()) as usize;
        let sh_offset: usize =
            u64::from_le_bytes(elf[off + 24..off + 32].try_into().unwrap()) as usize;
        let sh_size: usize =
            u64::from_le_bytes(elf[off + 32..off + 40].try_into().unwrap()) as usize;
        let nul: usize = strtab[sh_name..].iter().position(|&b| b == 0).unwrap();
        let name: &str = std::str::from_utf8(&strtab[sh_name..sh_name + nul]).unwrap();
        let Some(fv_id) = name.strip_prefix(".upld.") else {
            continue;
        };
        let fv: &[u8] = &elf[sh_offset..sh_offset + sh_size];
        let hdr_len: usize = u16::from_le_bytes(fv[48..50].try_into().unwrap()) as usize;
        let mut pos: usize = (hdr_len + 7) & !7;
        while pos + 24 <= fv.len() {
            let hdr: &[u8] = &fv[pos..pos + 24];
            if hdr.iter().all(|&b| b == 0xFF) {
                break;
            }
            let ftype: u8 = hdr[18];
            let fsize: usize =
                usize::from(hdr[20]) | (usize::from(hdr[21]) << 8) | (usize::from(hdr[22]) << 16);
            if ftype != 0xF0 && ftype != 0x02 {
                let d1: u32 = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                let d2: u16 = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
                let d3: u16 = u16::from_le_bytes(hdr[6..8].try_into().unwrap());
                let guid: String = format!(
                    "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                    hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15]
                );
                let mut sp: usize = pos + 24;
                let end: usize = pos + fsize;
                while sp + 4 <= end {
                    let ss: usize = usize::from(fv[sp])
                        | (usize::from(fv[sp + 1]) << 8)
                        | (usize::from(fv[sp + 2]) << 16);
                    let st: u8 = fv[sp + 3];
                    if st == 0x10 || st == 0x12 {
                        let po: usize = sp + 4;
                        let ps: usize = ss - 4;
                        let sha: String = sha256_hex(&fv[po..po + ps]);
                        out.insert(
                            guid.clone(),
                            (String::from(fv_id), po as u64, ps as u64, sha),
                        );
                        break;
                    }
                    sp = (sp + ss + 3) & !3;
                }
            }
            pos = (pos + fsize + 7) & !7;
        }
    }
    out
}

fn run_objdump(path: &Path) -> String {
    let out: Output = Command::new("objdump")
        .env("LC_ALL", "C")
        .arg("-d")
        .arg("-M")
        .arg("intel")
        .arg(path)
        .output()
        .expect("run objdump");
    assert!(
        out.status.success(),
        "objdump failed on {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}
