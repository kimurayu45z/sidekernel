//! Generates a real `"KSTG"` v1 binary staging image for Stage 9 disposable QEMU Linux 6.12
//! `/dev/sidekernel` integration testing, including:
//! - Valid 4-level identity-mapped page tables at `0x4005_0000` (1 GiB pages covering `0..4 GiB`, `< 4 GiB` per `R26-P0-03`)
//! - Real 64-bit bare-metal x86_64 payload at `0x4010_0000` that writes `"OKS9"` + `RDMSR(0x1B)`
//!   into `[RCX + 0x100]` (`0x4030_0100`) and halts cleanly (`cli; hlt`) while Host Linux CPU 0 runs!
//! - 4 KiB `ZeroFill` blob at `0x4031_0000` exercising `SK_STAGE_BLOB_FLAG_ZERO_FILL` + `clflush_cache_range`.
//!
//! Usage:
//!   cargo run -p sidekernel-backend-native --example build_kstg_smoke -- <out.kstg> [bsp_cpu] [bsp_apic]

use std::env;
use std::fs;
use std::path::PathBuf;

use sidekernel_native_uapi::{KstgBlob, StagedDispatchImage, decode_kstg_file, encode_kstg_file};
use sidekernel_partition::{MemoryKind, PhysicalRange};

fn build_identity_4level_pt(pml4_phys: u64) -> Vec<u8> {
    // Two 4 KiB pages:
    //   Page 0 (`pml4_phys`):          PML4[0] -> pdpt_phys | PRESENT | RW
    //   Page 1 (`pml4_phys + 0x1000`): PDPT[0..4] -> 1 GiB identity pages covering [0..4 GiB)
    let pdpt_phys: u64 = pml4_phys + 0x1000;
    let mut pt: Vec<u8> = vec![0u8; 0x2000];
    let pml4_entry: u64 = pdpt_phys | 0x03; // PRESENT | WRITABLE
    pt[0..8].copy_from_slice(&pml4_entry.to_le_bytes());

    for gb in 0u64..4u64 {
        let pdpt_entry: u64 = (gb << 30) | 0x83; // PRESENT | WRITABLE | PS (1 GiB page)
        let off: usize = 0x1000 + (gb as usize) * 8;
        pt[off..off + 8].copy_from_slice(&pdpt_entry.to_le_bytes());
    }
    pt
}

fn build_baremetal_probe_payload64() -> Vec<u8> {
    // x86_64 machine code executed by Partition BSP CPU 1 on entry from `sidekernel_trampoline.S`:
    //   RCX = hob_phys (`0x4030_0000`) per Microsoft x64 ABI
    //
    //   mov r8, rcx                       ; 49 89 C8   (save hob_phys)
    //   mov dword ptr [r8 + 0x100], "OKS9"; 41 C7 80 00 01 00 00 4F 4B 53 39
    //   mov ecx, 0x1B                     ; B9 1B 00 00 00 (MSR_IA32_APICBASE)
    //   rdmsr                             ; 0F 32
    //   mov dword ptr [r8 + 0x104], eax   ; 41 89 80 04 01 00 00
    //   mov dword ptr [r8 + 0x108], edx   ; 41 89 90 08 01 00 00
    //   mfence                            ; 0F AE F0
    //   clflush [r8 + 0x100]              ; 41 0F AE B8 00 01 00 00
    //   mfence                            ; 0F AE F0
    // loop:
    //   cli                               ; FA
    //   hlt                               ; F4
    //   jmp loop                          ; EB FC
    let code: [u8; 53] = [
        0x49, 0x89, 0xC8, // mov r8, rcx
        0x41, 0xC7, 0x80, 0x00, 0x01, 0x00, 0x00, 0x4F, 0x4B, 0x53,
        0x39, // mov [r8+0x100], "OKS9"
        0xB9, 0x1B, 0x00, 0x00, 0x00, // mov ecx, 0x1B
        0x0F, 0x32, // rdmsr
        0x41, 0x89, 0x80, 0x04, 0x01, 0x00, 0x00, // mov [r8+0x104], eax
        0x41, 0x89, 0x90, 0x08, 0x01, 0x00, 0x00, // mov [r8+0x108], edx
        0x0F, 0xAE, 0xF0, // mfence
        0x41, 0x0F, 0xAE, 0xB8, 0x00, 0x01, 0x00, 0x00, // clflush [r8+0x100]
        0x0F, 0xAE, 0xF0, // mfence
        0xFA, // cli
        0xF4, // hlt
        0xEB, 0xFC, // jmp $-2
    ];
    let mut page: Vec<u8> = vec![0x90u8; 4096];
    page[0..code.len()].copy_from_slice(&code);
    page
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <out.kstg> [bsp_cpu=1] [bsp_apic=1]", args[0]);
        std::process::exit(2);
    }

    let out_path: PathBuf = PathBuf::from(&args[1]);
    let bsp_cpu: u32 = args
        .get(2)
        .and_then(|s: &String| s.parse::<u32>().ok())
        .unwrap_or(1);
    let bsp_apic: u32 = args
        .get(3)
        .and_then(|s: &String| s.parse::<u32>().ok())
        .unwrap_or(1);

    let manifest: StagedDispatchImage = StagedDispatchImage {
        bsp_linux_cpu: bsp_cpu,
        bsp_apic_id: bsp_apic,
        entry_phys: 0x4010_0000,
        stack_top_phys: 0x4021_0000,
        cr3_phys: 0x4005_0000,
        hob_phys: 0x4030_0000,
        staged_ranges: vec![
            PhysicalRange::new(0x4005_0000, 0x002C_0000, MemoryKind::UsableRam)
                .expect("staged usable range"),
        ],
    };

    let pt_bytes: Vec<u8> = build_identity_4level_pt(0x4005_0000);
    let entry_blob: Vec<u8> = build_baremetal_probe_payload64();

    let mut hob_blob: Vec<u8> = vec![0u8; 4096];
    hob_blob[0..8].copy_from_slice(b"SK9HOBS!");

    let blobs: Vec<KstgBlob> = vec![
        KstgBlob::Data {
            phys_addr: 0x4005_0000,
            bytes: pt_bytes,
        },
        KstgBlob::Data {
            phys_addr: 0x4010_0000,
            bytes: entry_blob,
        },
        KstgBlob::Data {
            phys_addr: 0x4030_0000,
            bytes: hob_blob,
        },
        KstgBlob::ZeroFill {
            phys_addr: 0x4031_0000,
            byte_len: 4096,
        },
    ];

    let bytes: Vec<u8> = encode_kstg_file(&manifest, &blobs).expect("encode KSTG v1");
    let decoded = decode_kstg_file(&bytes).expect("self-verify KSTG v1");
    assert_eq!(decoded.blobs.len(), 4);

    fs::write(&out_path, &bytes).expect("write KSTG file");
    println!(
        "[OK] Wrote validated KSTG v1 image ({} bytes, 4 blobs incl. 64-bit bare-metal probe + 1GiB PT) to {}",
        bytes.len(),
        out_path.display()
    );
}
