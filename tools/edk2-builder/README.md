# SideKernel Reproducible EDK II Builder (M7.3c)

This directory lives intentionally **outside** `firmware/` so `firmware/edk2.lock`'s strict Level A
hermetic inventory remains 100% clean until the 8 upstream patches (`0001`..`0008`) and builder
public key (`firmware/policy/builder.pub`) are atomically frozen into `firmware/edk2.lock`.

## Workflow

1. **Author patches `0001`..`0008`** in `/scratch/worktrees/agy/sidekernel-edk2-202511` pinned at
   `edk2-stable202511` (`46548b1adac82211d8d11da12dd914f41e7aa775`), following
   `docs/architecture/edk2-patch-series.md`.
2. **Freeze `firmware/edk2.lock` atomically** (copy `0001..0008` into `firmware/patches/`, copy
   `builder.pub` into `firmware/policy/builder.pub`, mark all 8 patches + `[attestation]` as
   `"verified"`, and record their SHA-256 digests).
3. **Build the pinned container image**:
   ```bash
   docker build -f tools/edk2-builder/Dockerfile.edk2-builder -t sidekernel-edk2-builder:202511 tools/edk2-builder
   ```
4. **Run the offline (`--network=none`) build** with clean `:ro` inputs:
   ```bash
   docker run --rm --network=none \
     -v /scratch/worktrees/agy/edk2-clean:/inputs/edk2:ro \
     -v "$PWD/firmware":/inputs/firmware:ro \
     -v "$PWD/tools/edk2-builder/build-in-container.sh":/work/build-in-container.sh:ro \
     -v /scratch/worktrees/agy/edk2-out:/out:rw \
     sidekernel-edk2-builder:202511 \
     bash /work/build-in-container.sh
   ```
5. **Normalize & Assemble `build-record.toml` on the host**:
   - Parse `/scratch/worktrees/agy/edk2-out/BuildReport.raw.txt` with `sidekernel_firmware_audit::edk2_report::parse_edk2_build_report` and write `build-report.toml`.
   - Assemble `build-record.toml` combining `patched-tree.sha256`, `firmware/edk2.lock` SHA-256, `SideKernelPayload.elf`, `build-report.toml`, and `modules/*.efi` digests.
6. **Sign `build-record.toml` on the host** (never inside Docker):
   ```bash
   ./tools/edk2-builder/sign-build-record.sh /scratch/worktrees/agy/edk2-out/build-record.toml /run/user/$UID/sk-builder.key
   ```
7. **Verify & Mint** via `sidekernel_firmware_audit::mint_production_firmware_evidence`.
