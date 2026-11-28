# Nikon ZR 3:2 Open-Gate Firmware Research Lab

[![Emulator & Safety CI](https://github.com/Anasshlaibi/nikon-zr-opengate-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Anasshlaibi/nikon-zr-opengate-lab/actions/workflows/ci.yml)

> **WARNING: EMULATOR ONLY — `DO_NOT_FLASH`**
>
> This workspace is strictly for offline reverse engineering (Ghidra) and emulation (`WonderLantern/zr-qemu`, `-M nikon-zr-lab`).
> **NEVER** flash unverified or modified firmware onto physical Nikon ZR hardware. A bad flash or invalid cryptographic signature can permanently brick the camera body.
> **Platform Isolation:** No Atomos Ninja V / U-Boot / ASFW scripts or binaries exist in this EXPEED 7 RTOS workspace (enforced by [`tools/verify_safety.py`](tools/verify_safety.py)).

---

## Visual Overview: Sensor Envelope & Synthetic `6048×4032` `.R3D` Decode Proof

![Sensor Envelope 3:2 vs 16:9](docs/images/sensor_envelope_3x2_vs_16x9.svg)

| Synthetic `6048×4032` (3:2) `.R3D` Decoded via `R3DSDK 9.1.1` / `REDR3D-x64.dll` (`REDline`) |
|---|
| ![Synthetic 6048x4032 REDR3D Decode Preview](docs/images/redr3d_6048x4032_decoded_preview.jpg) |
| *Synthetic container proof (`generate_virtual_3x2_r3d_sample.py`): synthesized by extending stock 16:9 `54`-slice `ZR_Skin_Tone_Couple.mov` into a `64`-slice (`63×16 + 1×2`-precinct tail) `6060×4040` / `6048×4032` `.R3D` clip and decoded at `--res 4` (`1512×1008`) through REDCINE-X `REDline.exe`. Demonstrates R3D NE 3:2 post-production compatibility; **not** camera-captured Open Gate sensor output.* |

---

## Key Reverse-Engineering Findings & Current Status

1. **Physical `6064 × 4040` (3:2) Readout Envelope & `312`-Row Vertical Crop Proven from Real `.R3D` Footage (`verify_real_zr_r3d_headers.py`):**
   - Parsed directly from real Nikon ZR R3D NE (`NR3D`) hardware footage (`ZR_Skin_Tone_Couple.mov`, `2,515,649,536` bytes):
     - `stsd` (`NR3D`): `6060 × 3410` coded
     - `NCTG` Tags `0x0022` / `0x0023`: `6048 × 3402` active
     - `NCTG` Tag `0x0200001b`: `[6, 6064, 4040, 6064, 3416, 0, 312]` — proves the full sensor readout envelope is **`6064 × 4040` (3:2)** with **312 cropped rows top/bottom** in 16:9.
     - `NRMT` `01100100`/`01100101` (`6060 × 3410`) + MakerNote IFD Tag `0x0045` (`[6, 4, 6048, 3402]`).
2. **Inside Nikon `NR3D` / IntoPIX TICO-RAW Frame Format & Decoded `6048×4032` `.R3D` Container (`generate_virtual_3x2_r3d_sample.py`):**
   - Each frame inside `mdat` (`7,750,656` B in 16:9) wraps a `0x400`-byte `NRAW`/`NRFM`/`NRFH`/`NRTH` header + `"CONTACT_INTOPIX"` `0xFF12` picture header (`Hsl = 16` precincts/slice) + **54 vertical `0xFF20` slices** (`53 × 16` precincts + `1 × 5`-precinct tail for `3410` rows) terminated by `0xFF11`.
   - Fixed 3:2 frame generation keeps untouched `16`-precinct slices (`0..62`), emits an exact **2-precinct tail slice (`63`)** for `4040 = 63 × 64 + 8` rows, sets the 32-bit `mdat` size at `0x80000`, and outputs a `.R3D` filename (since Resolve/`REDR3D-x64.dll` routes `.mov` to audio-only). Verified with REDCINE-X PRO `REDline.exe` (`R3DSDK 9.1.1`) reporting `Source Dimensions: 6048x4032` and rendering all 3 frames (`1512×1008` JPEG at `--res 4`, `9,177,088` B/frame).
3. **3:2 Open Gate C Engine & Compiled `Fenestra` `.wlm` Card Module (`zr_open_gate.c`, `zr_opengate_fenestra_module.c`):**
   - Implements **6K 3:2 (`6048×4032` active / `6060×4040` stored / `1920×1280` preview, `0x7FA0`)** matching `Fenestra`'s `144`-byte `FxCaptureProfile`. **4K 3:2 (`0x7FA1`) is currently disabled** until stock 4K records are traced; requesting `0x7FA1` preserves stock `6048×3402` and raises `FX_INTEGRITY`.
   - Sizes R3D NE `resource 80` (`1,086,873,600` B = `120 × 9,057,280` B) and rejects N-RAW quality indexes exceeding the `7,763,456` B ring slot (returning `0` on `zr_og_nraw_budget_cap()`, capping 6K High to factor index `8` = `25` / `7,650,816` B) via AArch64 `ldaxrh`/`stlxrh`.
   - Tested virtually inside `qemu-system-aarch64 -M nikon-zr-lab` (`run_aarch64_opengate_in_qemu.py`): builds `opengate.wlm` (`4,260` B) with Fenestra `f1c9e08`, unpacks via `fx_module_prepare()`, drives all **37 chunks (`18,880`-byte 1-mode config)** into mock C1.10 capture hooks, verifies buffer canary guards + `4040`-row sensor row-ID patterns in `zr_c110_pipeline_harness.c`, checks disabled-`0x7FA1` fault handling, and verifies RAM reset back to `6048×3402` on simulated battery pull.
4. **Nikon ZR `C 2.00` Qualification & Hook Disambiguation (`port_and_verify_c200.py`, `auto_locate_zr_hooks.py`):**
   - Enforces strict CRC-16/XMODEM, scans `128 KiB` and `384 KiB` code caves across 6 ARM64 xref categories, disambiguates shared-preimage pairs (`raw_source`/`raw_stored` at `+0x80`, `large`/`small` at `+0x320`), and enforces a conservative gate (caps automatic results at `INSTRUCTION_VALIDATED`; never auto-promotes pool literals without verified callers).
   - **What is still missing before physical `C 2.00` hardware use:** (a) proving whether the R3D path changes physical `3432`-row sensor readout to `4040` (trace `sensor_mode` callers from `C 1.10`/`C 1.11` / `C 2.00`), (b) BYOK local decryption of `ZR__0200.bin` (`118,069,856` B, `MAIN` `89,067,221` B) and manually confirming all 15 `C 2.00` hooks, (c) verifying real encoded 3:2 frame sizes and camera thermals, and (d) resolving `Fenestra`'s current `DO_NOT_FLASH` bricking warning or using a safe RAM-only loader.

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

## Complete Repository Map (37 Tracked Files)

```text
nikon-zr-opengate-lab/
├── .github/workflows/ci.yml              # GitHub Actions CI (safety + Python + Fenestra C harness)
├── Makefile                              # Emulator-only workflow & blocked `flash` target
├── README.md                             # Project overview, findings & safe testing guide
├── REVERSE_ENGINEER_HANDOFF.md           # Step-by-step Ghidra 12.2 + zr-qemu RE runbook
├── .gitignore                            # Blocks proprietary .bin/.dec/.elf/.key/media commits
├── docs/images/
│   ├── sensor_envelope_3x2_vs_16x9.svg   # Sensor 6064x4040 envelope vs 16:9 crop diagram
│   └── redr3d_6048x4032_decoded_preview.jpg # REDR3D 9.1.1 synthetic 6048x4032 decode preview
├── firmware/
│   └── original/MANIFEST.json            # Pinned SHA-256/size metadata (ZR__0200.bin & ZR__0111.bin)
├── analysis/ghidra/
│   ├── GHIDRA_DIFF_GUIDE.md              # Z6III C2.01 -> ZR C2.00 Ghidra diff guide
│   ├── Z63_TO_ZR_PORTING_BLUEPRINT.md    # Group 10 (10a/ENT/10b/10c/10d) -> ZR porting map
│   ├── auto_locate_zr_hooks.py           # AArch64 prologue + eDSID + OG_FACTORS + cave locator
│   ├── find_sensor_tables.py             # Binary scanner for 6048x4032 / 6000x4000 / 6048x3402 tables
│   ├── our_zr_opengate_result.json       # Verified C1.10/C1.11 hook & 3:2 Open Gate baseline
│   ├── qemu_aarch64_verification_result.json # Pinned QEMU nikon-zr-lab run output & commit IDs
│   └── zr_reference_baseline.json        # Reference baseline metadata
├── src/patches/
│   ├── README.md                         # Patch source & DO_NOT_FLASH module notes
│   ├── opengate_3x2_spec.h               # 144B FxCaptureProfile, sync & R3D/N-RAW pool specs
│   ├── zr_open_gate.c                    # 3:2 Open Gate engine, ldaxrh/stlxrh sync & budget cap
│   ├── zr_opengate_fenestra_module.c     # Fenestra SDK EL0 card module (6K 3:2 -> opengate.wlm)
│   ├── zr_c110_pipeline_harness.c        # 15-hook pipeline, row-ID/canary guards & .wlm harness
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
    ├── generate_virtual_3x2_r3d_sample.py# 64-slice (63x16+1x2 tail) 6048x4032 .R3D container builder
    ├── compare_re_results.py             # Compares pinned reference & C2.00 RE outputs
    └── verify_safety.py                  # Enforces DO_NOT_FLASH & platform-isolation guardrails
```
*(Plus `.gitkeep` placeholders in `emulator/logs/`, `firmware/original/`, and `firmware/unpacked/`.)*

---

## How Developers & ZR Owners Can Test Safely

> **Important:** There is **no** safe physical Nikon ZR `C 2.00` flashable Open Gate firmware here. All verification below is strictly **host self-tests, ARM64 QEMU emulation with mocks, stock `.R3D` file parsing, and read-only USB inspection**.

### 1. Run Host / WSL2 Self-Tests (Zero Risk, No Camera Needed)
```bash
python3 tools/verify_safety.py
python3 tools/port_and_verify_c200.py --self-test
python3 tools/inspect_zr_firmware.py --self-test
python3 analysis/ghidra/auto_locate_zr_hooks.py --self-test
python3 analysis/ghidra/find_sensor_tables.py --self-test
python3 tools/generate_virtual_3x2_r3d_sample.py --self-test
python3 tools/verify_zr_opengate_live.py
```

### 2. Build `opengate.wlm` & Run ARM64 QEMU Verification (`-M nikon-zr-lab`)
After cloning pinned `Fenestra` (`f1c9e089...`) and building `emulator/zr-qemu` (`a188b372...`, or setting `ZR_QEMU_BIN=/path/to/qemu-system-aarch64`):
```bash
python3 tools/run_aarch64_opengate_in_qemu.py
```
This builds `opengate.wlm` (`4,260` bytes), uploads the `1`-mode `18,880`-byte config (`37` chunks), checks 6K 3:2 (`6048×4032`) in virtual RAM, verifies requesting disabled 4K `0x7FA1` preserves stock `6048×3402` and raises `FX_INTEGRITY`, and confirms battery-pull resets to `3402`.

### 3. Inspect a Physical Nikon ZR `C 2.00` Over USB-C (Strictly Read-Only, Windows)
On Windows PowerShell with your Nikon ZR connected via USB-C and powered **ON** in MTP/PTP mode (creates a local `.venv` without touching global Python or camera flash/RAM):
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install comtypes
.\.venv\Scripts\python.exe tools\probe_zr_usb_readonly.py
```
This prints your camera's live firmware version (`Ver. 2.00`), vendor PTP opcodes (`0x1000..0x9FFF`), and whether any Fenestra PTP opcode (`0x95e0`) is exposed.

### 4. Inspect Stock Nikon ZR `.R3D` Footage & Open Research Questions
Run `python3 tools/verify_real_zr_r3d_headers.py` to inspect `NCTG 0x0200001b` (`6064×4040`) and `NRMT` metadata on stock ZR clips. **Contributions welcome** from anyone legally holding a decrypted `MAIN` binary in Ghidra to help trace `sensor_mode` (`0x4136acdc` in `C 1.10` / `0x4135e9f8` in `C 1.11`) down to readout row count (`3432` vs `4040`) and verify the 15 `C 2.00` hooks.
