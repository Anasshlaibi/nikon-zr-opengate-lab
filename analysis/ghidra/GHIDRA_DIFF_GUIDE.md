# Ghidra Cross-Reference & Sensor Table Diffing Guide
## Porting 3:2 Open Gate (`6048x4032` / `6000x4000`) from `RdWing/z63patch` (Z6III) to Nikon ZR (`ZR__0200.bin`)

> **EMULATOR ONLY — `DO_NOT_FLASH`**: All discovered addresses, hooks, and table patches are strictly for execution inside `WonderLantern/zr-qemu` / `z63-qemu`.

---

## Phase 0 — Ghidra Project Setup & Load Base Recovery

1. **Unpack Decrypted Partitions (BYOK):**
   Confirm `firmware/unpacked/partition_map.json` lists the EXPEED 7 main RTOS binary, Linux ELF, and STM32F4 Body MCU binary.
2. **Import into Ghidra (`>= 11.x`):**
   - **Main EXPEED 7 RTOS (`expeed7_rtos.bin`):**
     - Language: `AARCH64:LE:64:v8A` (check also whether a secondary 32-bit `ARM:LE:32:v7` coproc blob exists).
     - **Base Address Recovery:** Before running full Auto-Analysis, inspect the first `0x1000` bytes for an ARM64 exception vector table (`B <handler>` every `0x80` bytes) and scan pointer tables (`ADR`/`ADRP` + `LDR` or 64-bit jump tables) to deduce the exact RAM load base (commonly `0x80000000` / `0x80100000` / `0x40000000` on EXPEED 7 — verify directly via string-pointer alignment in `Strings` window).
   - **Body MCU (`stm32f4_mcu.bin`):**
     - Language: `ARM:LE:32:Cortex` (Thumb-2), base `0x08000000` (Flash) with SRAM at `0x20000000`.
3. **Cross-Architecture Diffing against `RdWing/z63patch` (Nikon Z6III C2.01):**
   - Import both **Z6III C2.01 RTOS** (reference) and **ZR C2.00 RTOS** (target) into the same Ghidra project.
   - Run **Ghidra Version Tracking (VT)** (`Exact Function Bytes` -> `Exact Function Instructions` -> `Similar Symbol Name` -> `Reference` matchers) or **BinDiff / Diaphora**.
   - Priority anchor strings for alignment:
     - `"N-RAW"`, `"TicoRAW"`, `"R3D"` / `"REDCODE"`, `"NEV"`, `"6048"`, `"6000"`, `"4032"`, `"3402"`, `"SLVS"`, `"CMOS"`, `"EXPEED"`.

---

## Phase 1 — Locating the 24.5MP Partially-Stacked CMOS Sensor Register Tables

Because the Nikon ZR and Nikon Z6III share the same 24.5MP partially-stacked FX CMOS sensor lineage (`6048x4032` active 3:2 array), the still-photo readout and live-view readout already contain full-sensor 3:2 register presets.

### Target Geometry & Hex Constants
Run `python analysis/ghidra/find_sensor_tables.py --input firmware/unpacked/expeed7_rtos.bin` to bookmark candidate structs containing these little-endian `uint16`/`uint32` pairs:

| Mode | Width (dec / hex) | Height (dec / hex) | Aspect | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Native Open Gate (`z63patch` 6K)** | `6048` / `0x17A0` | `4032` / `0x0FC0` | 3:2 | 32-px aligned (`189x32` by `126x32`); matches Z6III open-gate N-RAW |
| **Normalized 3:2 Open Gate Target** | `6000` / `0x1770` | `4000` / `0x0FA0` | 3:2 | 16-px aligned (`375x16` by `250x16`); check sensor active-crop offset `(+24, +16)` |
| **Stock 6K 16:9 Active** | `6048` / `0x17A0` | `3402` / `0x0D4A` | 16:9 | Stock 6K N-RAW / R3D NE sensor readout |
| **Stock 6K 16:9 Normalized** | `6000` / `0x1770` | `3376` / `0x0D30` | 16:9 | Scaled/cropped 16:9 output |
| **4K 3:2 Oversampled (`z63patch` 4K)** | `4032` / `0x0FC0` | `2688` / `0x0A80` | 3:2 | Downsampled full-height 3:2 readout |
| **Stock 4K UHD 16:9** | `3840` / `0x0F00` | `2160` / `0x0870` | 16:9 | Standard 16:9 UHD |

### Ghidra Checklist (Sensor Readout)
1. **Locate Still 3:2 vs Movie 16:9 Mode Tables:**
   - Find XREFs to `(6048, 3402)` (`0x17A0`, `0x0D4A`). On Z6III/ZR, movie mode tables sit adjacent to still-capture (`6048x4032`) readout descriptors.
   - Compare every register tuple `(reg_addr, reg_val)` between the **still FX 3:2 continuous readout** table and the **movie 6K 16:9 24p/25p/30p** table:
     - `X_WIN_START` / `X_WIN_SIZE` (horizontal ROI)
     - `Y_WIN_START` / `Y_WIN_SIZE` (vertical ROI — expect `3402` + optical-black/margin rows vs `4032` + margin rows; `6048x3402` usually centers `Y_WIN_START` around `(4032 - 3402) / 2 = 315` rows offset)
     - `VMAX` (vertical total line count — dictates max frame rate; `4032` lines increases readout time by `4032 / 3402 = 1.1852x`, so verify 24p/25p/30p `VMAX` budgets fit within sensor readout speed!)
     - `HMAX` (horizontal clock period)
     - `SLVS-EC` / `MIPI CSI-2` lane-rate & embedded-data line count.
2. **Identify the Register-Write Dispatcher (`sensor_write_reg`):**
   - Trace the function that iterates over the `(reg_addr, reg_val)` table and writes via SPI/I2C MMIO.
   - Record its exact address in `src/patches/opengate_3x2_spec.h` and `emulator/gdb_sensor_trace.gdb` so QEMU can log every sensor write live.

---

## Phase 2 — Downstream Memory Buffers, Assertions & Codec Checks

Increasing vertical height from `3402` to `4032` (+18.52% pixels per frame) breaks any hardcoded 16:9 buffer or assertion. Check all four stages:

1. **DMA Ring-Buffer & Pool Allocations:**
   - 12-bit packed RAW line stride at `6048 px`: `6048 * 1.5 = 9072` bytes (aligned to 64/128/256-byte DMA pitch, e.g., `9216` bytes = `0x2400`).
   - Frame size delta: `~30.9 MB` (16:9) -> `~36.6 MB` (3:2) per raw buffer (or `~37.2 MB` with pitch padding).
   - Inspect the video-pipeline buffer allocator (`dma_raw_pool_alloc_fn`): verify pool block size and ring-buffer slot count can hold 3:2 frames in QEMU DRAM without hitting `ASSERT(frame_bytes <= slot_size)`.
2. **ISP Cropper, Demosaic & Live-View Scaler:**
   - Trace height parameters passed to the ISP front-end cropper (`y_start`, `y_len`) and EVF/LCD preview scaler. Ensure 3:2 live-view adds top/bottom or left/right framing rather than stretching 16:9 or panicking on `height > 3402`.
   - Check AF/AE grid divider tables (phase-detect AF pixels across `4032` rows vs `3402` rows).
3. **N-RAW (`TicoRAW`) Dimension Validator & `.NEV` Muxer:**
   - `TicoRAW` operates on macro-tiles (typically 32px or 16px alignment). `6048x4032` is divisible by **32** (`189 x 126`), matching `RdWing/z63patch`.
   - Locate the N-RAW resolution whitelist function (`nraw_dim_validator_fn`) and the QuickTime/MOV `.NEV` track header (`tkhd` / `stsd`) writer.
4. **R3D NE (Nikon ZR-Specific REDcode RAW NE) Checks:**
   - Unlike the Z6III, the Nikon ZR firmware (`ZR__0200.bin`) includes **R3D NE** recording support.
   - Search for `"R3D"` / `"REDCODE"` / `3402` / `3376` inside the ZR RTOS binary (absent in Z6III).
   - Check whether the R3D NE wavelet encoder enforces **32-pixel** (`6048x4032`) or **16-pixel** (`6000x4000`) tile alignment and whether an explicit `(width, height)` whitelist rejects `4032` or `4000` height before encoding starts.

---

## Phase 3 — Menu UI Hooks (`6K 3:2 Open Gate`, Emulator-Only)

1. Locate the Movie Recording File Type / Frame Size & Frame Rate enum table (referenced by `"N-RAW"`, `"R3D"`, `"H.265"` menu items).
2. Mirror `RdWing/z63patch`'s gating pattern:
   - Gate the new `6K 3:2 Open Gate` menu entry behind a virtual CFexpress toggle file (e.g., `/card/ZROPEN32.EMU`) AND `ZR_EMULATOR_ONLY_MAGIC` so it activates cleanly inside `zr-qemu`.
3. Verify aspect-ratio badge rendering (`3:2`) and frame-rate list (`24p`, `25p`, `30p`) without corrupting existing `16:9` modes.

---

## Cross-Reference Tracking Matrix

| Subsystem / Function | Z6III C2.01 (`z63patch`) Ref | ZR C2.00 Address (`0x...`) | Match Method (VT / BinDiff / String) | Verified in QEMU |
| :--- | :--- | :--- | :--- | :--- |
| `rtos_load_base` | TBD | `0x________` | Vector table / pointer self-ref | [ ] |
| `sensor_write_reg_fn` | TBD | `0x________` | SPI/I2C MMIO XREF | [ ] |
| `sensor_mode_table_ptr` (`6048x3402` -> `6048x4032`) | TBD | `0x________` | `find_sensor_tables.py` | [ ] |
| `dma_raw_pool_alloc_fn` | TBD | `0x________` | Heap/pool size math | [ ] |
| `nraw_dim_validator_fn` | TBD | `0x________` | `"N-RAW"` / `TicoRAW` XREF | [ ] |
| `r3d_ne_dim_validator_fn` | N/A (ZR-only) | `0x________` | `"R3D"` / `0x0D4A` XREF | [ ] |
| `movie_menu_table_ptr` | TBD | `0x________` | UI resolution enum table | [ ] |
