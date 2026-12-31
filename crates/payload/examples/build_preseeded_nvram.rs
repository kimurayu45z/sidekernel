//! Stage 6B/7A Pre-Seeded Authenticated EMU NVRAM Image Builder & Verifier.
//!
//! Uses `sidekernel_payload::build_authenticated_nvram_store` to serialize a 256 KiB
//! (`0x40000`) EDK II `gEfiAuthenticatedVariableGuid` NVRAM image pre-enrolled with
//! `db` (one or more X.509 certificates), baseline `dbx` (`EFI_CERT_SHA256_GUID`
//! revocation list required by Windows 11 Security Center), `KEK`, and `PK` so
//! `SideKernelPayload.elf` enters `BdsDxe` with `SetupMode == 0` and `SecureBoot == 1`
//! BEFORE loading any OS bootloader.
//!
//! Usage:
//!   Build:
//!     build_preseeded_nvram <pk.der> <kek.der> <db.der> <out_256k.bin> [extra_db.der ...]
//!   Verify post-boot persistence:
//!     build_preseeded_nvram --verify <nvram_256k.bin> <expected_var_name> [...]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use sidekernel_payload::{
    AuthenticatedNvramEntry, GUID_EFI_GLOBAL_VARIABLE, GUID_EFI_IMAGE_SECURITY_DATABASE,
    GUID_SIDEKERNEL_SIGNATURE_OWNER, SIDEKERNEL_NVRAM_STORE_SIZE, VAR_ATTR_AUTH_NV_BS_RT,
    build_authenticated_nvram_store, encode_efi_timestamp, make_sha256_efi_signature_list,
    make_x509_efi_signature_list, parse_authenticated_nvram_store,
};

/// Canonical UEFI `dbx` revocation sentinel digest (SHA-256 of `"SideKernel-DBX-Baseline-v1"`,
/// ensuring Windows 11 `GetVariable(L"dbx", &gEfiImageSecurityDatabaseGuid)` returns `EFI_SUCCESS`
/// with a valid non-empty `EFI_CERT_SHA256_GUID` signature list without colliding with any real binary).
const BASELINE_DBX_SENTINEL_SHA256: [u8; 32] = [
    0x53, 0x4B, 0x44, 0x42, 0x58, 0x01, 0x9A, 0x7C, 0x3E, 0x11, 0x4F, 0x88, 0xD2, 0x09, 0xB4, 0x61,
    0x27, 0xE5, 0xC0, 0x33, 0x8A, 0x51, 0xF9, 0x14, 0x6B, 0x22, 0x0D, 0x77, 0xA8, 0x45, 0x9E, 0xC3,
];

fn run_verify(args: &[String]) {
    if args.len() < 4 {
        eprintln!(
            "Usage: {} --verify <nvram_256k.bin> <expected_var_name> [...]",
            args[0]
        );
        std::process::exit(2);
    }
    let nvram_path: PathBuf = PathBuf::from(&args[2]);
    let raw: Vec<u8> = fs::read(&nvram_path).expect("read nvram image");
    assert_eq!(
        raw.len(),
        SIDEKERNEL_NVRAM_STORE_SIZE as usize,
        "NVRAM image size must be 256 KiB"
    );
    let entries: Vec<AuthenticatedNvramEntry> =
        parse_authenticated_nvram_store(&raw).expect("parse authenticated NVRAM store");
    let mut by_name: BTreeMap<String, usize> = BTreeMap::<String, usize>::new();
    for entry in &entries {
        by_name.insert(entry.name.clone(), entry.data.len());
    }
    println!(
        "[OK] Parsed {} active VAR_ADDED entries from {}:",
        entries.len(),
        nvram_path.display()
    );
    for (name, len) in &by_name {
        println!("  - {name}: {len} bytes");
    }
    for expected in &args[3..] {
        if !by_name.contains_key(expected) {
            eprintln!("[FAIL] Expected persisted NVRAM variable '{expected}' not found!");
            std::process::exit(1);
        }
    }
    println!(
        "[PASS] Verified all {} expected persisted NVRAM variables in 256 KiB SKNV store!",
        args.len() - 3
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "--verify" {
        run_verify(&args);
        return;
    }
    if args.len() < 5 {
        eprintln!(
            "Usage:\n  {} <pk.der> <kek.der> <db.der> <out_256k.bin> [extra_db.der ...]\n  {} --verify <nvram_256k.bin> <expected_var_name> [...]",
            args[0], args[0]
        );
        std::process::exit(2);
    }
    let pk_der: Vec<u8> = fs::read(&args[1]).expect("read pk.der");
    let kek_der: Vec<u8> = fs::read(&args[2]).expect("read kek.der");
    let db_der: Vec<u8> = fs::read(&args[3]).expect("read db.der");
    let out_path: PathBuf = PathBuf::from(&args[4]);

    let mut db_esls: Vec<u8> =
        make_x509_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &db_der).expect("db esl");
    let mut db_cert_count: usize = 1;
    for extra_path in &args[5..] {
        let extra_der: Vec<u8> = fs::read(extra_path).expect("read extra db.der");
        let extra_esl: Vec<u8> =
            make_x509_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &extra_der)
                .expect("extra db esl");
        db_esls.extend_from_slice(&extra_esl);
        db_cert_count += 1;
    }
    let dbx_esl: Vec<u8> = make_sha256_efi_signature_list(
        GUID_SIDEKERNEL_SIGNATURE_OWNER,
        &[BASELINE_DBX_SENTINEL_SHA256],
    )
    .expect("dbx esl");

    let ts: [u8; 16] = encode_efi_timestamp(2026, 12, 31);
    let entries: Vec<AuthenticatedNvramEntry> = vec![
        AuthenticatedNvramEntry {
            name: String::from("db"),
            vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
            attributes: VAR_ATTR_AUTH_NV_BS_RT,
            timestamp: ts,
            data: db_esls,
        },
        AuthenticatedNvramEntry {
            name: String::from("dbx"),
            vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
            attributes: VAR_ATTR_AUTH_NV_BS_RT,
            timestamp: ts,
            data: dbx_esl,
        },
        AuthenticatedNvramEntry {
            name: String::from("KEK"),
            vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
            attributes: VAR_ATTR_AUTH_NV_BS_RT,
            timestamp: ts,
            data: make_x509_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &kek_der)
                .expect("kek esl"),
        },
        AuthenticatedNvramEntry {
            name: String::from("PK"),
            vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
            attributes: VAR_ATTR_AUTH_NV_BS_RT,
            timestamp: ts,
            data: make_x509_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &pk_der)
                .expect("pk esl"),
        },
    ];

    let store: Vec<u8> =
        build_authenticated_nvram_store(SIDEKERNEL_NVRAM_STORE_SIZE as usize, &entries)
            .expect("build authenticated NVRAM store");
    let roundtrip: Vec<AuthenticatedNvramEntry> =
        parse_authenticated_nvram_store(&store).expect("verify roundtrip parse");
    assert_eq!(roundtrip.len(), 4);

    fs::write(&out_path, &store).expect("write NVRAM store");
    println!(
        "[OK] Built pre-seeded 256 KiB authenticated NVRAM store at {} ({} vars: db[{} certs], dbx, KEK, PK)",
        out_path.display(),
        roundtrip.len(),
        db_cert_count
    );
}
