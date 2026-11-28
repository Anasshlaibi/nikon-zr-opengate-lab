# Nikon ZR 3:2 Open-Gate Firmware Research Lab

> **WARNING: EMULATOR ONLY — `DO_NOT_FLASH`**
>
> This workspace is strictly for offline reverse engineering (Ghidra) and full-system emulation (`WonderLantern/zr-qemu` / `z63-qemu`).
> **NEVER** flash unverified or modified firmware onto physical Nikon ZR hardware. A bad flash or invalid cryptographic signature can permanently brick the camera body without Nikon service intervention.
> **Platform Isolation:** Do not mix Atomos Ninja V / U-Boot / ASFW scripts or binaries into this EXPEED 7 RTOS workspace.

---

## Reference Ecosystem
1. **`RdWing/z63patch`** — Nikon Z6III (shared 24.5MP partially-stacked FX CMOS sensor lineage) 3:2 Open-Gate N-RAW (`6048x4032` / `4032x2688`) patcher & `DO_NOT_FLASH` QEMU workflow.
2. **`XinmiaoZhao/NikonFirmwarePatch`** — Nikon Z8 Python toolkit reference for strict `--check` size/SHA-256 verification, container unpacking, ELF linking, and checksum validation.
3. **`WonderLantern/zr-qemu` & `WonderLantern/z63-qemu`** — EXPEED 7 QEMU machine overlays (3x Cortex-A53 RTOS + 1x Cortex-A53 Linux + STM32F4 Body MCU, synthetic Bayer live view, virtual CFexpress card).

---

## Directory Layout
```text
nikon-zr-opengate-lab/
├── Makefile                        # Emulator-only workflow & blocked `flash` target
├── README.md                       # Safety banner & quickstart
├── .gitignore                      # Ignores all proprietary .bin/.dec/.elf/.key files
├── firmware/
│   ├── original/
│   │   └── MANIFEST.json           # Pinned SHA-256/size metadata for ZR__0200.bin
│   └── unpacked/                   # Decrypted partition outputs (gitignored, DO_NOT_FLASH)
├── analysis/
│   └── ghidra/
│       ├── GHIDRA_DIFF_GUIDE.md    # Step-by-step Z6III C2.01 -> ZR C2.00 diff checklist
│       └── find_sensor_tables.py   # Binary scanner for 6048x4032 / 6000x4000 / 6048x3402 tables
├── src/
│   └── patches/
│       ├── README.md
│       └── opengate_3x2_spec.h     # Compile-time guarded 3:2 geometry & hook definitions
├── emulator/
│   ├── QEMU_HARNESS_GUIDE.md       # EXPEED 7 QEMU setup & register logging guide
│   ├── run_zr_qemu.py              # Safe dry-run launcher & sensor trace differ
│   ├── gdb_sensor_trace.gdb        # GDB breakpoint script for sensor register logging
│   └── logs/                       # Captured QEMU serial & sensor traces (gitignored)
└── tools/
    ├── inspect_zr_firmware.py      # Read-only bin verifier, cross-version differ & BYOK unpacker
    └── verify_safety.py            # Automated DO_NOT_FLASH & platform-isolation check
```

---

## Quickstart (Windows Python or WSL/Linux Make)

### 1. Run Safety & Self-Tests
```powershell
python tools/verify_safety.py
python tools/inspect_zr_firmware.py --self-test
python analysis/ghidra/find_sensor_tables.py --self-test
python emulator/run_zr_qemu.py --dry-run
```

### 2. Inspect Official `ZR__0200.bin` (Read-Only)
`ZR__0200.bin` (`118,069,856` bytes, SHA-256 `3a0fc6a5d1de5db10075e12e9754a83717fb63457897d5c6d1f9a74db4612c50`) uses the newer EXPEED 7 end-to-end encrypted container format (~7.95 bits/byte entropy across all 4KB blocks).
```powershell
python tools/inspect_zr_firmware.py --input "C:\Users\HELIOS NEO 16\Downloads\ZR__0200.bin" --manifest firmware/original/MANIFEST.json --check
```

### 3. Cross-Version Container Diff (`ZR__0200.bin` vs `ZR__0111.bin`)
```powershell
python tools/inspect_zr_firmware.py --input "C:\Users\HELIOS NEO 16\Downloads\ZR__0200.bin" --compare "C:\Users\HELIOS NEO 16\Downloads\ZR__0111.bin" --check
```

### 4. Unpack a Locally Decrypted EXPEED 7 Image (BYOK)
```powershell
python tools/inspect_zr_firmware.py --input firmware/unpacked/ZR__0200.dec --unpack --out-dir firmware/unpacked
```
Once unpacked, follow [analysis/ghidra/GHIDRA_DIFF_GUIDE.md](analysis/ghidra/GHIDRA_DIFF_GUIDE.md) and [emulator/QEMU_HARNESS_GUIDE.md](emulator/QEMU_HARNESS_GUIDE.md).
