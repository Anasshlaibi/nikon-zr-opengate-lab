# Reverse Engineer Execution Runbook — Nikon ZR 3:2 Open Gate (`DO_NOT_FLASH`)

> **Welcome!** This machine is pre-configured with **Ghidra 12.2 + JDK 25**, **WSL2 Ubuntu**, a compiled **`WonderLantern/zr-qemu` (`QEMU 10.2.4`, `-M nikon-zr-lab`)** binary passing all 33 unit tests + 259 live hardware contract checks, **`RdWing/z63patch`** cloned as reference, and automated AES-256-CTR unpacking + AArch64 signature locators.
>
> **Safety Policy:** Strictly `EMULATOR ONLY — DO_NOT_FLASH`. Never generate or flash unverified firmware for physical Nikon ZR hardware.

---

## 0. Fast-Path Checklist (Start-to-Finish in 5 Phases)

```text
[Phase 1] Decrypt & unpack ZR__0200.bin (or ZR__0111.bin) -> MAIN RTOS payload
   │
   ▼
[Phase 2] Run auto_locate_zr_hooks.py + find_sensor_tables.py on unpacked MAIN
   │
   ▼
[Phase 3] Confirm ZR addresses in Ghidra 12.2 against z63patch Group 10 (10a/ENT/10b/10c/10d)
   │
   ▼
[Phase 4] Compile & link G10 (open_gate.c) into MAIN.DO_NOT_FLASH.raw (WSL2 clang)
   │
   ▼
[Phase 5] Boot & verify 6K 3:2 Open Gate (6048x4032 / 6060x4040) inside zr-qemu
```

---

## Phase 1 — Decrypt & Unpack `MAIN` Payload (`~15 seconds`)

Both official firmware packages are on disk:
- `C:\Users\HELIOS NEO 16\Downloads\ZR__0111.bin` (`117,159,984` B, C1.11 — matches `zr-qemu` baseline)
- `C:\Users\HELIOS NEO 16\Downloads\ZR__0200.bin` (`118,069,856` B, C2.00 — SHA-256 `3a0fc6a5d1de5db10075e12e9754a83717fb63457897d5c6d1f9a74db4612c50`)

We already verified both use the **608-byte EXPEED 7 AES-256-CTR** format (`z63patch/package.py`) with the **same AES-CTR `(key, iv)` keystream**, 5 members (`ex...`, `_tpj...`, `eg...` MAIN, `vr...`, `li...` Linux), and C2.00's Member 2 (`MAIN`) is `89,067,221` bytes (`+909,872` B vs C1.11's `88,157,349` B).

### Unpack Command (run inside WSL2 Ubuntu using the pre-built venv):
```bash
cd "/mnt/c/Users/HELIOS NEO 16/Documents/framatomos/nikon-zr-opengate-lab"
"$HOME/wonderlantern-zr-venv/bin/python" tools/inspect_zr_firmware.py \
    --input "/mnt/c/Users/HELIOS NEO 16/Downloads/ZR__0200.bin" \
    --aes-key-file /path/to/your_expeed7_key.json \
    --unpack --out-dir firmware/unpacked
```
*(Or unpack `ZR__0111.bin` first if you want immediate drop-in compatibility with `zr-qemu`'s C1.11 profile addresses!)*

---

## Phase 2 — Auto-Locate ZR Open-Gate Hooks (`~10 seconds`)

Run the two automated AArch64 binary scanners on the unpacked `part_02_eg*_expeed7_rtos.bin` (`MAIN`):

```bash
MAIN_BIN="firmware/unpacked/part_02_eg2010_020000.bi_expeed7_rtos.bin"

# 1. Locate 64KB .text code caves, OG_FACTORS {10,20,30,40,50,60,70,15,25},
#    AArch64 `movz w<reg>, #3432/#3402/#2288` clusters, og_sync (3402/+8:14, 2268/+8:10),
#    and eDSID_* setting tables:
"$HOME/wonderlantern-zr-venv/bin/python" analysis/ghidra/auto_locate_zr_hooks.py \
    --input "$MAIN_BIN" \
    --out analysis/ghidra/zr_auto_hooks.json

# 2. Scan for all (6048, 4032), (6000, 4000), (6048, 3402), (4032, 2688) dimension pairs:
"$HOME/wonderlantern-zr-venv/bin/python" analysis/ghidra/find_sensor_tables.py \
    --input "$MAIN_BIN" \
    --base-addr 0x40160000 \
    --out analysis/ghidra/sensor_table_candidates.json
```

---

## Phase 3 — Resolve `.data` VA & Diff Against `z63patch` in Ghidra 12.2

Launch Ghidra 12.2 on Windows:
```powershell
C:\Tools\ghidra\ghidra_12.2_PUBLIC\ghidraRun.bat
```
Import `$MAIN_BIN` as **`AARCH64:LE:64:v8A`** at base **`0x40160000`**, and map the `.data` segment (`DATA_OFFSET` -> `DATA_VA`, around `0xA02808000` on EXPEED 7; see `references/z63patch/z63patch/image.py`).

Use `analysis/ghidra/zr_auto_hooks.json` + [Z63_TO_ZR_PORTING_BLUEPRINT.md](analysis/ghidra/Z63_TO_ZR_PORTING_BLUEPRINT.md) to confirm these 5 targets:
1. **`og_sync` 10 `.data` u16 words (`open_gate.py` lines 109–118):**
   - Look up the file offset from `og_sync_data_pattern_hits` (`3402` at `+0`, `14` at `+8`, `2268` at `+0x20`, `10` at `+0x28`), convert `file_offset -> DATA_VA`, and verify the 6 neighboring area-3 / 4K reduction row words (`3432 -> 4040`, `3432 -> 4038`, `2288 -> 2692`).
2. **Core Geometry Sites (`open_gate_geom.py`):**
   - `VALUE_SITES` / `TAIL_SITES` inside the size function (located directly by `movz_value_site_clusters`).
   - `PLAN` (`0x4105D07C` in Z6III), `DIMS` (`0x4105B32C`), `SENS_COPY` (`0x410AD7AC`), `APPLIER_BL` (`0x40F681FC`), and leaves (`EB40`, `EBC0`, `EC38`, `EE00`, `CLASSIFY`).
3. **N-RAW Ring Budget & Rate Table (`open_gate.h` / `open_gate.c`):**
   - `OG_FACTORS` (located by `og_factors_table_hits`) and its reader function (`nraw_budget` site, capping 6K 3:2 High quality from factor `30` to index `8` = `25` (`2.5` bpp = `7,650,816` B) to fit `OG_RING_SLOT = 7,763,456` B).
4. **Recording Container & R3D NE (`open_gate_rec.py`):**
   - `NRAW_BUILDER` (`NRMT 0x01100101` / `IFD 0x45`), `NCTG` descriptor table (`stride 0x40`: height `+0x30`, proxy main-size, crop tag `0x0200001B`), and `avcC` proxy SPS (`27:32` SAR).
   - Check ZR's **R3D NE** dimension/ring path (whether R3D NE reads the same `og_sync` rows and `7,763,456`-byte ring slot or has its own check).
5. **Menu Entries (`open_gate_entries.py`):**
   - Check Object 280's Frame size/frame rate initializer for the 6 hidden `bl show_row(ctx, idx, 1)` calls on `[FX 3:2]` rows (`6048x4032` & `4032x2688` at 30/25/24p).

---

## Phase 4 — Compile & Link the ARM64 Gate Patch (`MAIN.DO_NOT_FLASH.raw`)

`references/z63patch` includes the standalone AArch64 ELF linker (`z63patch/gate_linker.py`) and builder (`tools/build_arm_time.py`):
- Update a ZR copy/profile of the addresses in `src/patches/opengate_3x2_spec.h` (or a ZR gate profile in `references/z63patch/`) targeting the 64KB code cave found in `code_caves_64k`.
- Compile with `clang --target=aarch64-none-elf` in WSL2 Ubuntu using `--no-verify` (for emulator experiments) to emit `MAIN.DO_NOT_FLASH.raw`.

---

## Phase 5 — Boot & Verify Inside `WonderLantern/zr-qemu`

Everything for `zr-qemu` is already built in WSL2 Ubuntu:
- **QEMU binary:** `/home/helios_neo_16/wonderlantern-zr-build/build/qemu-system-aarch64`
- **Build manifest:** `emulator/zr-qemu/.local/build-manifest.json`
- **Pre-generated 3:2 14-bit `NZ9RAW1` CMOS inputs:**
  - `/home/helios_neo_16/wonderlantern-zr-build/zr-6016x4016-14bit.raw`
  - `/home/helios_neo_16/wonderlantern-zr-build/zr-6048x4032-14bit.raw`

Run inside WSL2 Ubuntu:
```bash
cd "/mnt/c/Users/HELIOS NEO 16/Documents/framatomos/nikon-zr-opengate-lab/emulator/zr-qemu"
"$HOME/wonderlantern-zr-venv/bin/python" tools/run_zr.py \
    --firmware /path/to/MAIN.DO_NOT_FLASH.raw \
    --resources /path/to/your-zr-c111-resources \
    --raw "$HOME/wonderlantern-zr-build/zr-6016x4016-14bit.raw" \
    --output "$HOME/zr-runs/opengate-test-001" \
    --profile r3d
```
Then inspect `$HOME/zr-runs/opengate-test-001/result.json`, `video-recording-live.json`, and the virtual NVMe card (`capture-card.raw`) to verify 3:2 (`6048x4032`) recording & live-view recovery!
