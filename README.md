# Nikon ZR 3:2 Open-Gate Firmware Research Lab

> **WARNING: EMULATOR ONLY — `DO_NOT_FLASH`**
>
> This workspace is strictly for offline reverse engineering (Ghidra) and emulation (`WonderLantern/zr-qemu`, `-M nikon-zr-lab`).
> **NEVER** flash unverified or modified firmware onto physical Nikon ZR hardware. A bad flash or invalid cryptographic signature can permanently brick the camera body.
> **Platform Isolation:** No Atomos Ninja V / U-Boot / ASFW scripts or binaries exist in this EXPEED 7 RTOS workspace (enforced by [`tools/verify_safety.py`](tools/verify_safety.py)).

---

## Key Reverse-Engineering Findings & Current Status

1. **Physical `6064 × 4040` (3:2) Readout Envelope & `312`-Row Vertical Crop Proven from Real `.R3D` Footage (`verify_real_zr_r3d_headers.py`):**
   - Parsed directly from real Nikon ZR R3D NE (`NR3D`) hardware footage (`ZR_Skin_Tone_Couple.mov`, `2,515,649,536` bytes):
     - `stsd` (`NR3D`): `6060 × 3410` coded
     - `NCTG` Tags `0x0022` / `0x0023`: `6048 × 3402` active
     - `NCTG` Tag `0x0200001b`: `[6, 6064, 4040, 6064, 3416, 0, 312]` — proves the full sensor readout envelope is **`6064 × 4040` (3:2)** with **312 cropped rows top/bottom** in 16:9.
     - `NRMT` `01100100`/`01100101` (`6060 × 3410`) + MakerNote IFD Tag `0x0045` (`[6, 4, 6048, 3402]`).
2. **Inside Nikon `NR3D` / IntoPIX TICO-RAW Frame Format & DaVinci Resolve `.R3D` Quirk (`generate_virtual_3x2_r3d_sample.py`):**
   - Each frame inside `mdat` (`7,750,656` B in 16:9) wraps a `0x400`-byte `NRAW`/`NRFM`/`NRFH`/`NRTH` header + `"CONTACT_INTOPIX"` `0xFF12` header + **54 vertical `0xFF20` 64-row slices** (`~145,359–145,360` B/slice) terminated by `0xFF11`.
   - Verified against DaVinci Resolve's `REDR3D-x64.dll`: Resolve routes `.mov`-named clips to QuickTime Audio-only and requires a `.R3D` extension to invoke R3D NE decoding. *(Note: the experimental 64-slice `6048×4032` generator patches all container/frame headers, while synthetic slice duplication is still WIP and crashes Resolve on decode.)*
3. **3:2 Open Gate C Engine & Compiled `Fenestra` `.wlm` Card Module (`zr_open_gate.c`, `zr_opengate_fenestra_module.c`):**
   - Implements **6K 3:2 (`6048×4032` active / `6060×4040` stored / `1920×1280` preview, `0x7FA0`)** and **4K 3:2 (`4032×2688` active / `4040×2692` stored, `0x7FA1`)** matching `Fenestra`'s `144`-byte `FxCaptureProfile`.
   - Sizes R3D NE `resource 80` (`1,086,873,600` B = `120 × 9,057,280` B) and caps N-RAW 6K High quality from factor `30` (`9,180,900` B) to factor index `8` = `25` (`7,650,816` B <= `7,763,456` B slot) via AArch64 `ldaxrh`/`stlxrh`.
   - Tested virtually inside `qemu-system-aarch64 -M nikon-zr-lab` (`run_aarch64_opengate_in_qemu.py`): unpacks compiled `opengate.wlm` via `fx_module_prepare()`, drives all 74 chunks into `Fenestra`'s 15 capture hooks (using mock stock-producer stubs), and verifies RAM reset back to `6048×3402` on simulated battery pull.
4. **Nikon ZR `C 2.00` Qualification & Hook Disambiguation (`port_and_verify_c200.py`, `auto_locate_zr_hooks.py`):**
   - Enforces strict CRC-16/XMODEM, scans `128 KiB` and `384 KiB` code caves across 6 ARM64 xref categories, disambiguates shared-preimage pairs (`raw_source`/`raw_stored` at `+0x80`, `large`/`small` at `+0x320`), and enforces a 5-level equivalence + 4-level provenance gate.
   - **What is still missing for physical `C 2.00` hardware:** (a) EXPEED 7 AES-256-CTR key/IV + 8-byte digest suffix (BYOK, local only) to decrypt `ZR__0200.bin` (`118,069,856` B, `MAIN` `89,067,221` B), (b) confirming the 15 `C 2.00` hook addresses in Ghidra, and (c) either a RAM-only `C 2.00` USB/card loader or resolving `Fenestra`'s current `DO_NOT_FLASH` warning.

---

## Upstream Reference Ecosystem (Clone Locally into `references/` & `emulator/zr-qemu/`)

To keep this repo free of third-party clones and proprietary binaries, `.gitignore` excludes `references/`, `emulator/zr-qemu/`, `firmware/original/*.bin`, `firmware/unpacked/*`, and `*.key`. Clone the upstream open-source references locally:

```bash
git clone https://github.com/WonderLantern/Fenestra.git references/Fenestra && git -C references/Fenestra checkout f1c9e089b3c5ee8ae3461b4ae15761e1024c511c
git clone https://github.com/RdWing/z63patch.git references/z63patch && git -C references/z63patch checkout 7807aab42694227d0e7e5012d3b974272e7c266b
git clone https://github.com/XinmiaoZhao/NikonFirmwarePatch.git references/NikonFirmwarePatch && git -C references/NikonFirmwarePatch checkout 8ef50cbc30fce8a0633eed94e04a4a051d036e07
git clone https://github.com/WonderLantern/nikon-fw-key-tool.git references/nikon-fw-key-tool && git -C references/nikon-fw-key-tool checkout 33426e892afd329a3b366b73776bcf53b9ac4ee8
git clone https://github.com/WonderLantern/zr-qemu.git emulator/zr-qemu && git -C emulator/zr-qemu checkout a188b3726b91eab6ae7ea217d0550f62887d10cf
```

Latest saved emulator verification output (with repo, `Fenestra`, and `zr-qemu` commit IDs): [`analysis/ghidra/qemu_aarch64_verification_result.json`](analysis/ghidra/qemu_aarch64_verification_result.json).

---

## Complete Repository Map (All 33 Tracked Files)

```text
nikon-zr-opengate-lab/
├── Makefile                              # Emulator-only workflow & blocked `flash` target
├── README.md                             # Project overview, findings & setup
├── REVERSE_ENGINEER_HANDOFF.md           # Step-by-step Ghidra 12.2 + zr-qemu RE runbook
├── .gitignore                            # Blocks proprietary .bin/.dec/.elf/.key/media commits
├── firmware/
│   └── original/MANIFEST.json            # Pinned SHA-256/size metadata (ZR__0200.bin & ZR__0111.bin)
├── analysis/ghidra/
│   ├── GHIDRA_DIFF_GUIDE.md              # Z6III C2.01 -> ZR C2.00 Ghidra diff guide
│   ├── Z63_TO_ZR_PORTING_BLUEPRINT.md    # Group 10 (10a/ENT/10b/10c/10d) -> ZR porting map
│   ├── auto_locate_zr_hooks.py           # AArch64 prologue + eDSID + OG_FACTORS + cave locator
│   ├── find_sensor_tables.py             # Binary scanner for 6048x4032 / 6000x4000 / 6048x3402 tables
│   ├── our_zr_opengate_result.json       # Verified C1.10/C1.11 hook & 3:2 Open Gate baseline
│   └── zr_reference_baseline.json        # Reference baseline metadata
├── src/patches/
│   ├── opengate_3x2_spec.h               # 144B FxCaptureProfile, sync & R3D/N-RAW pool specs
│   ├── zr_open_gate.c                    # 3:2 Open Gate engine, ldaxrh/stlxrh sync & budget cap
│   ├── zr_opengate_fenestra_module.c     # Fenestra SDK EL0 card module (6K/4K 3:2, -> opengate.wlm)
│   ├── zr_c110_pipeline_harness.c        # 15-hook pipeline, virtual .wlm loader & battery-pull harness
│   └── zr_c200_pipeline_harness.c        # C2.00 5-level hook & 4-level provenance gate harness
├── emulator/
│   ├── QEMU_HARNESS_GUIDE.md             # EXPEED 7 QEMU setup & register logging guide
│   ├── setup_wsl_zr_qemu.sh              # WSL2 zr-qemu build helper
│   ├── run_zr_qemu.py                    # Safe dry-run launcher & sensor trace differ
│   └── gdb_sensor_trace.gdb              # GDB breakpoint script for sensor register logging
└── tools/
    ├── verify_real_zr_r3d_headers.py     # Parses real ZR .R3D (NCTG 0x0200001b & NRMT IFD 0x45)
    ├── run_aarch64_opengate_in_qemu.py   # Boots bare-metal ARM64 kernel + opengate.wlm in zr-qemu
    ├── verify_zr_opengate_live.py        # Host shared-lib verification of Fenestra 15-hook pipeline
    ├── port_and_verify_c200.py           # 5-stage C2.00 MAIN qualification + CRC-16 + cave xref scan
    ├── inspect_zr_firmware.py            # 608-byte EXPEED 7 header validator, differ & BYOK unpacker
    ├── probe_zr_usb_readonly.py          # Read-only Windows WPD/MTP USB-C probe for Nikon VID_04B0
    ├── generate_virtual_3x2_r3d_sample.py# Experimental 64-slice 6048x4032 R3D container generator (WIP)
    ├── compare_re_results.py             # Compares pinned reference & C2.00 RE outputs
    └── verify_safety.py                  # Enforces DO_NOT_FLASH & platform-isolation guardrails
```

---

## Quick Verification Commands (100% Zero Risk)

```bash
# Inside WSL2 Ubuntu (after cloning references/ and building emulator/zr-qemu)
python3 tools/verify_safety.py
python3 tools/port_and_verify_c200.py --self-test
python3 tools/inspect_zr_firmware.py --self-test
python3 analysis/ghidra/auto_locate_zr_hooks.py --self-test
python3 tools/run_aarch64_opengate_in_qemu.py

# On Windows PowerShell (with Nikon ZR connected over USB-C in MTP/PTP mode, strictly read-only)
python tools/probe_zr_usb_readonly.py
```
