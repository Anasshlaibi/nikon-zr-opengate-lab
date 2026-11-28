# Z6III (`RdWing/z63patch`) → Nikon ZR (`zr-qemu`) 3:2 Open Gate Porting Blueprint

> **STRICTLY EMULATOR ONLY — `DO_NOT_FLASH`**
> All reference addresses below are from **Nikon Z6III C2.01** (`references/z63patch/`) and **Nikon ZR C1.11** (`emulator/zr-qemu/`). **Never** apply Z6III addresses blindly to `ZR__0200.bin` (C2.00) or flash modified images onto hardware.

---

## 1. Architecture Summary of `RdWing/z63patch` Group 10 (`open_gate`)

In `references/z63patch/`, 3:2 Open Gate (`G10`) is implemented as a modular ARM-time gate group across five sub-parts (`open_gate.py`, `open_gate.h`, `open_gate.c`):

| Part | Source Files (`references/z63patch/`) | Responsibility |
| :--- | :--- | :--- |
| **10a (Core & Geometry)** | `z63patch/gate_groups/open_gate.py`, `open_gate_geom.py`, `native/arm_time/groups/open_gate.c` | State block (`64 B` at `Z63_STATE_G10`), `og_sync` table swaps (10 words via bounded `ldaxrh`/`stlxrh` CAS), `plan`/`dims`/`sens_copy` post-fixes, `size` block-tail `B` hooks (`TAIL_SITES`), leaf & classifier `BL` post-fixes, `g10_replan` at live-view applier, N-RAW ring budget cap (`nraw_budget` / `nraw_copy`). |
| **ENT + i-menu (UI)** | `z63patch/gate_groups/open_gate_entries.py`, `open_gate_imenu.py` | Unhides 6 pre-existing hidden rows on Object 280's Frame size/frame rate page (6K `30p/25p/24p` & 4K `30p/25p/24p`), maps icons/labels (`[FX 3:2]`), and saves bit 20 through `z63s_commit`. |
| **10b (Recording)** | `z63patch/gate_groups/open_gate_rec.py` | Edits the finished `0x400`-byte N-RAW box (`NRMT 0x01100101` coded rows, `0x0190000B` ratio, `IFD 0x45` active rows), updates `NCTG` descriptor getters (`height`, `proxy main-size`, crop tag `0x0200001B`), and patches `avcC` proxy SPS to `27:32` SAR. |
| **10c (AF & Live View)** | `z63patch/gate_groups/open_gate_af.py` | Uses a `0x80000004` area sentinel on `FWD`/`INV` transform copies to skip 16:9 crop, switches AF grid/class/zoom/display/lit-points to the 3:2 photo layout (`area 4 -> 0`). |
| **10d (Playback)** | `z63patch/gate_groups/open_gate_play.py` | Clears/sets playback latch on `SETUP`/`ATTR` calls, remaps composer aspect class `1 -> 0` (`CLASS_SITES`), and fixes film classifier dims. |

---

## 2. Exact Sensor & Ring-Buffer Numbers Observed in `z63patch`

### A. Active vs Coded Sensor Rows (`og_sync` in `open_gate.py` & `open_gate.c`)
Z6III does **not** just change `6048x3402` → `6048x4032`; it updates coded rows, readout area-3 rows, reduction blocks, and active top margins together:

| Field (`open_gate.c` / `open_gate.py`) | Stock 16:9 Value | Open Gate 6K 3:2 | Open Gate 4K 3:2 | Z6III Ref Addr |
| :--- | :--- | :--- | :--- | :--- |
| RAW stream source rows (area 3) | `3432` | `4040` | `4040` | `0xA02BC7944` |
| Readout rows (area 3) | `3432` | `4040` | `4040` | `0xA02BC7970` |
| Size function rectangle rows | `3432` | `4040` | `4040` | `0xA02BC820E` |
| 6K active rows / active top | `3402` / `14` | `4032` / `4` | — | `0xA02BC80F2` / `0xA02BC80FA` |
| 4K active rows / active top | `2268` / `10` | — | `2688` / `2` | `0xA02BC8112` / `0xA02BC811A` |
| 4K reduction record / vertical input rows | `3432` | — | `4038` | `0xA0298EEBE` / `0xA0298F05A` |
| 4K vertical block output rows | `2288` | — | `2692` | `0xA0298F0B0` |
| Coded frame dimensions (`OG_WIDTH` x `OG_ROWS`) | `6060 x 3410` (6K) | `6060 x 4040` | `4040 x 2692` | — |
| NCTG crop tag `0x0200001B` | 16:9 crop | `(11, 6064, 4040, 6064, 4040, 0, 0)` | `4040 x 2692` | `0xA02993E70` |

### B. N-RAW Ring-Buffer Budget Cap (`open_gate.h` & `open_gate.c`)
- Stock N-RAW ring size on Z6III: `174 x 7,763,456` bytes (`1,350,841,344` bytes total).
- Budget formula: `bytes = ALIGN_UP_512(factor[idx] * w * h / 80)`, where `factor = {10, 20, 30, 40, 50, 60, 70, 15, 25}`.
- At `6060 x 4040`, stock High quality (`factor[2] = 30`, 3.0 bit/px) evaluates to `9,180,900` bytes > `7,763,456` ring slot!
- Therefore `og_budget_cap()` automatically lowers index `2` → index `8` (`factor[8] = 25`, 2.5 bit/px = `7,650,816` bytes <= `7,763,456`), while Normal (`15`) / Basic (`10`) fit untouched.

---

## 3. Porting Map: Z6III (`z63patch`) → Nikon ZR (`zr-qemu` + `ZR__0200.bin`)

Use `analysis/ghidra/find_sensor_tables.py` and Ghidra Version Tracking (Z6III C2.01 → ZR C2.00) to resolve each ZR equivalent:

1. **RAM/ROM Load Base & `eDSID_*` Discovery:**
   - `emulator/zr-qemu/tools/zr/firmware_diagnostic_names.py` establishes `rom_base = 0x40160000` on ZR C1.11 and uses `eDSID_Setting_ReleaseSpeedContHigh` as a unique anchor to dump the entire `eDSID_*` setting ID table without hardcoding offsets.
   - Run the same anchor technique on unpacked `ZR__0200.bin` MAIN payload to map N-RAW, R3D NE, and frame-size `eDSID_` keys cleanly.
2. **Sensor Readout & Pipeline Tables (`10a`):**
   - Scan `ZR__0200.bin` MAIN for the `3432` / `3402` / `2268` / `2288` / `6048` / `6060` clusters mirroring `VALUE_SITES` (`movz w<reg>, #3432` / `#3402` / `#2288`) and the `og_sync` RAM table.
   - In `emulator/zr-qemu/tools/zr/profiles/zr-native-r3d-he-whole.json`, note the EXPEED 7 hardware blocks already modeled for ZR: `engine151` (RAW output), `engine150c` / `config150d` / `command1508` (sensor/pipeline control), `engine1543` (video control), `engine152c` (stream receiver), and `wave5_vpu` (HEVC proxy). Watch these exact blocks during `zr-qemu` runs.
3. **Codec & Container Parity (`10b`: N-RAW + ZR-Only `R3D NE`):**
   - **N-RAW:** Locate ZR's equivalent of `NRAW_BUILDER` (`NRMT` / `IFD 0x45`), `NCTG` descriptor table (`stride 0x40`), and `avcC` proxy SPS writer.
   - **R3D NE (New on ZR, absent in Z6III):** `zr-native-r3d-he-whole.json` confirms ZR C1.11 supports both `N-RAW` and `R3D NE` in the menu and encodes `R3D NE` via the EXPEED 7 `HE` RAW pipeline (`nikon-he-public/` inverse in `zr-qemu`). Verify in Ghidra whether ZR's R3D NE dimension table shares the `6060x4040` / `6048x4032` (`32-px` aligned) pipeline or requires separate `R3D NE` frame-height entries (`6000x4000` vs `6048x4032`) and ring-slot budget checks.
4. **Menu UI (`ENT`), AF/Display (`10c`), & Playback (`10d`):**
   - Check whether ZR's Frame size/frame rate page also retains hidden `[FX 3:2]` rows (like Z6III's rows `70-72` / `82-84`) or needs explicit entries added to the `N-RAW` / `R3D NE` menu tables.
   - Reuse the `z63patch` `0x80000004` sentinel pattern for AF transform skip (`FWD`/`INV`) and composer aspect class (`1 -> 0`) playback checks.

---

## 4. `zr-qemu` End-to-End Validation Checklist (Once BYOF MAIN + `--resources` Are Supplied)

1. Generate full-frame 3:2 synthetic CMOS RAW using `zr-qemu/tools/make_cmos.py --width 6016 --height 4016 --bits 14`.
2. Boot baseline `ZR` in `zr-qemu` (`--profile preview` -> `--profile r3d`) and verify `result.json` + `video-recording-live.json`.
3. Apply the ZR C2.00 `og_sync` + `nraw_budget` + `R3D NE` hooks inside QEMU **only** (`DO_NOT_FLASH`).
4. Confirm:
   - Live view switches to 3:2 without `Z9_UNKNOWN` / assertion / ring-pool OOM faults.
   - `N-RAW` (`.NEV`) and/or `R3D NE` (`.R3D`) written to the virtual NVMe card decode cleanly with `6048x4032` (or `6000x4000`) frame dimensions.
